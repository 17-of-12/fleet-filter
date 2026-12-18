#!/usr/bin/env python3
"""CVE-2026-150387 gateway A/B: the same victim behind a gateway that carries this entry and one that
does not.

Why two arms and not one
------------------------
`poc.py` answers the victim question - does the 8.4.26 pool remember the planted markup and does its
page execute it, and does 8.4.29 escape the same bytes. That half needs no gateway. The gateway
question is different: when a request carrying the pattern arrives, does the control answer it from
the signature instead of letting it reach the pool, and does a request that does not carry it still
get through? One process cannot show both, because with the entry installed every answer is the
entry's answer. So this starts two gateways off one store:

    with      bin/render-gateway-detection.py --only    CVE-2026-150387
    without   bin/render-gateway-detection.py --exclude CVE-2026-150387

and sends the entry's declared fixture targets through each (`poc.py`'s replay, so the rows are the
store's own strings and not a hand-picked subset).

Why the origin's status board is read while the plant is in flight
------------------------------------------------------------------
For this CVE the effect is a *stored* value: the pool remembers the request target and the page
renders it. So the interesting question is not only "what did the gateway answer" but "what did the
pool end up knowing", and the two arms can be compared on that directly:

    without   the plant reaches the pool, and `/status?json&full` from the origin lists it
    with      the plant is answered by the gateway, and the same answer from the same origin does
              not list it - the markup never got there, so there is nothing for the page to render

That is the `effect_absent_through_control` half measured rather than argued, and it is written to
`<arm>/origin-status-during-plant.json` with the `request uri` values copied into arms.json. Reading
the origin directly matters: through the "with" gateway even `/status` is answered from the
signature, so a question asked of the gateway returns the deception page and tells you nothing about
the pool. The read happens while the plant is still running (the lab app holds it for 20 s via its own
`X-Lab-Sleep-Ms` header) because a finished request's row is gone a millisecond later - a snapshot
taken after the replay would show an empty board on both arms and prove nothing, which is what the
first version of this script did.

Ports 8848/8849: 8806 is this node's deployed listener, 8846/8847 belong to lab/php-150185,
8840/8841 to lab/php-128988 and 8834/8835 to lab/asaftd-131524. `start_arm` refuses a port that is
already answering rather than measuring somebody else's policy.

What it writes
--------------
    <run>/with/policy.toml + detection.toml + gateway.log + spool/ + bodies/ + origin-status-during-plant.json
    <run>/without/... the same, rendered with the entry excluded
    <run>/arms.json      one row per probe per arm: request, status, deception, body sha256
    <run>/run-command.txt  the invocation (appended, so the file lists everything in the directory)
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_store_entry as gen                                    # noqa: E402
import poc                                                       # noqa: E402

REPO = os.path.dirname(os.path.dirname(HERE))
CVE = gen.CVE                     # from the generator, so the A/B cannot test a different CVE
GATEWAY_DEFAULT = os.path.expanduser(
    "~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy head, the same shape lab/php-150185/gw-ab.py and lab/php-128988/gw-ab.py use (so a
# reviewer comparing two lanes' evidence sees one shape) with this lane's version string. Plaintext on
# purpose: gateway/policies/lab-template.toml forces a certificate and h2, which adds a TLS handshake
# the experiment does not need, and the deployed topology (behind-lb-plain) terminates TLS above the
# gateway anyway, so HTTP/1.1 cleartext is what the real path looks like here too.
HEAD = """[policy]
schema_version = 1
version = "lab-fpm-150387-{name}"
generated_at = "{generated_at}"
source_commit = "{source_commit}"
mode = "serve"

[listener]
bind = "127.0.0.1:{port}"
alpn = ["http/1.1"]

[limits]
max_connections = 128
max_connections_per_source = 16
max_body_bytes = 8388608
max_headers = 100
header_read_timeout_secs = 30

[routing]
default_backend = "{backend}"
forward_headers = true

[quarantine]
map = "{map}"
map_ttl = 60
map_memo_ttl = 300
fallback = "allow"
on_quarantined = "inline"

[posture]
active = "standard"
methods = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"]
header_names = []
content_types = []
max_path_bytes = 4096
max_query_bytes = 4096
max_path_segments = 128
min_tls_version = "1.2"
admission_cap_per_authority = 0

[deception]
detected_profile = "exploit-probe"
quarantined_profile = "generic"
max_concurrent_drips = 32
max_drip_ms = 8000
per_connection_max_bytes = 65536

[spool]
dir = "{spool}"
min_interval = 0
max_entries = 10000
"""


def sha256(text: str) -> str:
    """sha256 of a string's utf-8 bytes - and of a file when given a path that exists.

    The `str(bytes)` bug this project records (friction-109, PR #140) hashed a body as the text of its
    own repr, so `body_sha256` disagreed with the body file the same row cites. Two arguments, two
    rules, one function, same as the sibling lanes.
    """
    if os.path.isfile(text):
        with open(text, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def slug(text: str) -> str:
    """Filesystem-safe name for a request target, with a digest whenever the name loses information."""
    flat = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    if flat == text and len(text) <= 80:
        return flat
    return "%s_%s" % (flat[:71], sha256(text)[:8])


def accepting(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.5):
            return True
    except OSError:
        return False


def find_gateway(configured: str) -> str:
    """Prefer the checkout's own build, then the shared cache (the sibling's order, same reason)."""
    for candidate in (configured, os.path.join(REPO, "target", "release", "fleet-filter-gateway"),
                      GATEWAY_DEFAULT,
                      "/home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise SystemExit("gw-ab: no executable gateway at %s (build it with bin/build-gateway.sh)"
                     % configured)


def render_detection(path: str, render_args: list[str]) -> str:
    """One rule set as a file: the store, filtered by --only/--exclude, never by editing it."""
    subprocess.run([sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
                    "--store", os.path.join(REPO, "controller", "signatures", "signatures.yaml"),
                    "--out", path] + list(render_args), check=True)
    return path


def start_arm(name: str, port: int, policy: str, binary: str, log_path: str) -> subprocess.Popen:
    if accepting(port):
        sys.exit("gw-ab: %s: 127.0.0.1:%d is already accepting - an arm from an earlier run is still "
                 "running; refusing to measure somebody else's policy" % (name, port))
    proc = subprocess.Popen([binary, "--policy", policy],
                            stdout=open(log_path, "ab"), stderr=subprocess.STDOUT)
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if accepting(port) and os.path.getsize(log_path) > 0:
            time.sleep(0.3)
            return proc
        time.sleep(0.2)
    with open(log_path) as handle:
        sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s"
                 % (name, port, handle.read()[-2000:]))


def targets() -> list[tuple[str, str]]:
    """Every request the A/B sends, as (group, target) pairs - the store's own strings, all of them.

    Both `tests.positive` and `tests.negative` of both variants, which is how lab/php-150185/gw-ab.py
    does it ("all 115 stored targets") and for good reason. The positives are what the entry claims to
    match; if only they are replayed, a rule that answered *every* request inline would produce the
    same arms.json as a correct one. The negatives are the requests the entry claims to leave alone -
    a parameter the app does not have, markup that is not the first byte of a value, a bare `%3c` with
    no tag name, the page with no query - and the only way to see that the control left them alone is
    to send them and read the origin's answer. The group names the variant that declared each target,
    so a row traces back to the claim it belongs to rather than to a tier number the two variants
    share.
    """
    entry = gen.store_entry()
    if entry is None:
        raise SystemExit("gw-ab: %s is not in the store; run gen_store_entry.py --dump-entry" % CVE)
    rows: list[tuple[str, str]] = []
    for variant in entry["variants"]:
        for kind in ("positive", "negative"):
            for target in variant["tests"][kind]:
                if (variant["name"] + ":" + kind, target) not in rows:
                    rows.append((variant["name"] + ":" + kind, target))
    # A target can be declared by both variants (both declare `/index.php`); the first variant that
    # claims it wins the row, which is why the group carries the kind as well as the name.
    return rows


def plant_via_gateway() -> str:
    """The request the A/B plants, chosen from the entry's own declared fixtures.

    Three constraints decide it, all of them measured from a previous run of this script rather than
    reasoned about:

    * It has to be a target this entry matches, or the "with" arm would not demonstrate anything.
    * It has to be the **percent-encoded** spelling. `poc.PLANT` - the string the PoC needs, because
      only a raw `<` is executed by the 8.4.26 page - cannot be sent through this gateway at all: the
      gateway's HTTP parser (hyper) refuses `<` and `>` in a request target with an empty-body 400
      before any pattern is consulted, and arms.json shows those 400s on *both* arms, which is how we
      know it is the parse layer and not this entry refusing them. An nginx or Apache front end does
      forward those bytes, which is why the store still declares them.
    * It has to be a **/search.php** target, not /index.php. Three other entries (CVE-2026-129496
      mod_php_entry_paths, CVE-2026-128988 php_pages_served, CVE-2026-150185 served_pages) declare
      the bare prefix `/index.php`, so an /index.php request is answered inline on the "without" arm
      too and the pair would say nothing about this entry. `/search.php?...` is answered by the origin
      on the "without" arm and by this entry on the "with" arm - the clean pair.
    """
    entry = gen.store_entry()
    if entry is None:
        raise SystemExit("gw-ab: %s is not in the store; run gen_store_entry.py --dump-entry" % CVE)
    for variant in entry["variants"]:
        if variant["name"] != "pool_script_markup_in_query":
            continue
        for target in variant["tests"]["positive"]:
            if target.startswith("/search.php?") and "%3c" in target:
                return target
    raise SystemExit("gw-ab: no encoded /search.php fixture in the store entry")


def classify(headers: dict[str, str], status: int) -> str:
    """What answered: the gateway's deception, or the origin.

    `none` is the word the repository's own judge uses for "no deception profile on this response",
    and a naive truthiness test treated it as a block (bin/exploit-replay.py documents that bug), so
    this returns the deception header's value or the literal `none`.
    """
    deception = headers.get("x-fleet-filter-deception")
    if deception:
        return deception
    return "none"


def arm_run(name: str, port: int, render_args: list[str], arm: str, run_dir: str,
            gateway: str) -> dict:
    """Build one variant, replay the entry's requests through it, and read the origin's board."""
    arm_dir = os.path.join(run_dir, name)
    os.makedirs(os.path.join(arm_dir, "bodies"), exist_ok=True)
    # The spool is the one artefact the gateway appends to rather than rewrites, so a re-run of this
    # script into a directory it already filled would report the previous runs' entries
    # (`spool_entries: 101` for a 47-probe run) and a reviewer would try to reconcile the two numbers.
    shutil.rmtree(os.path.join(arm_dir, "spool"), ignore_errors=True)
    detection = render_detection(os.path.join(arm_dir, "detection.toml"), render_args)
    policy = os.path.join(arm_dir, "policy.toml")
    source_commit = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
    backend = gen.url(arm)
    with open(policy, "w", encoding="utf-8") as handle:
        handle.write(HEAD.format(name=name, port=port, backend=backend,
                                 map=os.path.join(arm_dir, "map.bin"),
                                 spool=os.path.join(arm_dir, "spool"),
                                 generated_at=datetime.datetime.now(datetime.timezone.utc)
                                 .strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 source_commit=source_commit))
        handle.write(open(detection, encoding="utf-8").read())
    binary = find_gateway(gateway)
    log_path = os.path.join(arm_dir, "gateway.log")
    # The request list is computed before the process is started and the process is closed in a
    # `finally`: a run that raised later used to leave the gateway listening, and the next run then
    # refused *its own* port ("127.0.0.1:8848 is already accepting"), which looks like somebody
    # else's fault and costs a debugging cycle.
    requested = targets()
    proc = start_arm(name, port, policy, binary, log_path)
    base = "http://127.0.0.1:%d" % port
    try:
        # Plant first, and read the pool while the plant is still running (see the module docstring).
        # `X-Lab-Sleep-Ms` is the lab app's own knob (src/labapp.php): the worker holds the request,
        # so `/status` lists it as Running for that long instead of the row vanishing in a millisecond.
        # The plant: why this exact string is chosen is in `plant_via_gateway()`.
        plant_target = plant_via_gateway()
        plant_handle = poc.fire(base + plant_target, "plant", ("X-Lab-Sleep-Ms:20000",),
                                "127.0.1.250")
        time.sleep(0.8)
        board_status, _bh, os_body = poc.request(gen.url(arm) + "/status?json&full")
        board_path = os.path.join(arm_dir, "origin-status-during-plant.json")
        with open(board_path, "w", encoding="utf-8") as handle:
            handle.write(os_body if os_body.endswith("\n") else os_body + "\n")
        board = []
        try:
            board = [{"pid": p.get("pid"), "state": p.get("state"),
                      "request uri": p.get("request uri")}
                     for p in json.loads(os_body).get("processes", [])
                     if (p.get("request uri") or "-") != "-"]
        except ValueError:
            pass

        rows = []
        for index, (group, target) in enumerate(requested, start=1):
            # A fresh source address per request: quarantine is keyed on the source and memoised for
            # map_memo_ttl seconds, so 16 of the sibling lane's first 18 rows measured the memo and
            # not the rule (lab/php-150185/gw-ab.py). 127.0.1.N is all local, so no `ip addr add`.
            status, headers, body = poc.request(base + target, interface="127.0.1.%d" % index)
            relative = os.path.join(name, "bodies", "GET_%s" % slug(target))
            with open(os.path.join(run_dir, relative), "wb") as handle:
                handle.write(body.encode("utf-8", "replace"))
            deception = classify(headers, status)
            rows.append({"method": "GET", "request": target, "group": group, "status": status,
                         "body_sha256": sha256(body), "response_headers": dict(headers),
                         "body_file": relative, "deception": deception,
                         "class": "gateway-inline" if deception != "none"
                                  else ("origin-answered" if any(k.startswith("x-lab-")
                                                                 or k == "x-powered-by"
                                                                 for k in headers)
                                        or status == 200 else "answered-%s" % status)})

        # The plant's own answer. On the "with" arm this is the deception page (the gateway answered
        # it); on the "without" arm it is the app's page (the pool served it) - the same request
        # string, two different answers, which is the whole A/B in one row pair across the two arms.
        plant_status, plant_headers, plant_body = poc.collect(plant_handle, "plant",
                                                             want_body=False)
        time.sleep(1.0)                               # let the spool flush before it is read
        spool_dir = os.path.join(arm_dir, "spool")
        spool_files = sorted(os.path.relpath(os.path.join(root, f), spool_dir)
                             for root, _d, names in os.walk(spool_dir) for f in names)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    return {"arm": name, "port": port, "backend": backend, "gateway": binary,
            "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
            "detection_sha256": sha256(detection), "probes": len(rows),
            "inline": sum(1 for r in rows if r["class"] == "gateway-inline"),
            "origin": sum(1 for r in rows if r["class"] == "origin-answered"),
            "spool_entries": len(spool_files), "spool_files": spool_files[:60],
            "plant": {"request": plant_target, "status": plant_status,
                      "deception": classify(plant_headers, plant_status),
                      "body_sha256": sha256(plant_body)},
            "origin_board_status": board_status,
            "origin_board_file": os.path.relpath(board_path, run_dir),
            "origin_board": board, "rows": rows}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CVE-2026-150387 gateway A/B")
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--arm", default="vuln", choices=[a["role"] for a in gen.ARMS],
                        help="which arm of the lane to front; the ledger's proof is the vulnerable one")
    parser.add_argument("--port-with", type=int, default=8848)
    parser.add_argument("--port-without", type=int, default=8849)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    args = parser.parse_args(argv)

    os.makedirs(args.run, exist_ok=True)
    with open(os.path.join(args.run, "run-command.txt"), "a", encoding="utf-8") as handle:
        handle.write(" ".join([os.path.relpath(os.path.abspath(__file__), REPO)] +
                              sys.argv[1:]) + "\n")
        handle.write("repo %s\narm %s backend %s\n" % (REPO, args.arm, gen.url(args.arm)))

    arms = [arm_run("with", args.port_with, ["--only", CVE], args.arm, args.run, args.gateway),
            arm_run("without", args.port_without, ["--exclude", CVE], args.arm, args.run,
                    args.gateway)]
    with open(os.path.join(args.run, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE,
                   "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "arm": args.arm, "backend": gen.url(args.arm), "arms": arms},
                  handle, indent=1, sort_keys=True)
        handle.write("\n")
    for arm in arms:
        print("%-8s port %s  %2d probes  %2d answered inline  %2d proxied to origin  "
              "%d spool entries  %d rows on the origin's status board"
              % (arm["arm"], arm["port"], arm["probes"], arm["inline"], arm["origin"],
                 arm["spool_entries"], len(arm["origin_board"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
