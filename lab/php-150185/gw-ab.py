#!/usr/bin/env python3
"""CVE-2026-150185 gateway A/B: the same victim behind a gateway that carries this entry and one that
does not.

Why two arms and not one
------------------------
`poc.py` answers the victim question (does the 8.4.26 ZTS build escape `%c1` the way the advisory says
and 8.4.29 / the NTS build not). That half is the counterfactual and needs no gateway. The gateway
question is different: when a request that carries the pattern arrives, does the control answer it
from the signature, and does a request that does not carry it still reach the origin? One process
cannot show both, because with the entry installed every answer is the entry's answer. So this starts
two gateways off one store:

    with      bin/render-gateway-detection.py --only   CVE-2026-150185
    without   bin/render-gateway-detection.py --exclude CVE-2026-150185

and sends the entry's declared fixture targets through each. `bin/exploit-replay.py` is the
repository-wide version of the same experiment; this lane-local copy exists because the replay drives
`bin/lab-ab.py`, which replays a *recorded session* and the session this lane records is the deployed
listener - so the A/B here is what the store's `verify` field quotes, and the session is what
`bin/exploit-upstream.py` ships (the two artefacts answer different questions and neither replaces the
other).

Ports 8846/8847: 8806 is this node's deployed listener, 8840/8841 belong to lab/php-128988 and
8834/8835 to lab/asaftd-131524. `start_arm` refuses a port that is already answering rather than
measuring somebody else's policy.

What it writes
--------------
    <run>/with/policy.toml + detection.toml + gateway.log + spool/ + bodies/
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
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_store_entry as gen                                   # noqa: E402
import poc                                                      # noqa: E402

REPO = os.path.dirname(os.path.dirname(HERE))
CVE = "CVE-2026-150185"
GATEWAY_DEFAULT = os.path.expanduser(
    "~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy head, identical to lab/php-128988/gw-ab.py's except for the version string and the port,
# so a reviewer comparing two lanes' evidence sees one shape. Plaintext on purpose: the lab template
# (gateway/policies/lab-template.toml) forces a certificate and h2, which adds a TLS handshake the
# experiment does not need and a self-signed key per run.
HEAD = """[policy]
schema_version = 1
version = "lab-php-150185-{name}"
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
    rules, one function, same as the sibling lane.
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
    """Every request the A/B sends, as (group, target) pairs.

    The positive rows are the entry's own declared fixtures - the union of the two variants'
    `tests.positive`, which is generated from the measured tables by gen_store_entry.py - so the
    "with" arm is measured on exactly the requests the signature claims, not on a hand-picked subset.
    The negative rows are requests the entry declares it does *not* match (a non-matching query on a
    declared page, an undeclared page, a tier-2 page); without them a rule that answered everything
    inline would look identical to a correct one.
    """
    entry = gen.store_entry()
    if entry is None:
        raise SystemExit("gw-ab: %s is not in the store; gen_store_entry.py --dump-entry" % CVE)
    positive: list[str] = []
    negative: list[str] = []
    for variant in entry["variants"]:
        for target in variant["tests"]["positive"]:
            if target not in positive:
                positive.append(target)
        for target in variant["tests"]["negative"]:
            if target not in negative:
                negative.append(target)
    rows = [("tier1" if "?arg=" in t else "tier2", t) for t in positive]
    # keep the negative list short but of every shape the entry declares it rejects
    keep = [t for t in negative if t in ("/index.php?arg=%41", "/index.php?x=%c1", "/index.html",
                                         "/SHELL.PHP?arg=%c1", "/index.php?arg=%c1%5c")]
    rows += [("negative", t) for t in keep]
    return rows


def probe(binary: str, base: str, target: str, source: str) -> tuple[int, dict, bytes]:
    """One request from a fresh source address, returning (status, headers, raw body bytes).

    A fresh source per request because quarantine is keyed on the source: `on_quarantined = "inline"`
    with `map_memo_ttl = 300` means the second request from an address the gateway has already
    classified is answered from the memo, so 16 of 18 rows in the first version of the sibling's
    harness measured the memo instead of the rule. `curl --interface` is how this binds one without
    needing `ip addr add` (127.0.0.0/8 is entirely local).
    """
    cmd = ["curl", "-sS", "-i", "-k", "--max-time", "15", "--interface", source, base + target]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    status, headers, body = poc._split_response(proc.stdout)
    return status, headers, body.encode("utf-8", "replace")


def classify(headers: dict[str, str], status: int) -> str:
    """What answered: the gateway's deception, or the origin.

    `none` is the word the repository's own judge uses for "no deception profile on this response", and
    a naive truthiness test treated it as a block (bin/exploit-replay.py documents that bug); so this
    returns the deception header value itself, or the literal `none` when the response came from the
    origin.
    """
    deception = headers.get("x-fleet-filter-deception")
    if deception:
        return deception
    return "none"


def arm_run(name: str, port: int, render_args: list[str], backend: str, run_dir: str,
            gateway: str) -> dict:
    arm_dir = os.path.join(run_dir, name)
    os.makedirs(os.path.join(arm_dir, "bodies"), exist_ok=True)
    detection = render_detection(os.path.join(arm_dir, "detection.toml"), render_args)
    policy = os.path.join(arm_dir, "policy.toml")
    source_commit = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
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
    proc = start_arm(name, port, policy, binary, log_path)
    base = "http://127.0.0.1:%d" % port

    rows = []
    for index, (group, target) in enumerate(targets(), start=1):
        status, headers, payload = probe(binary, base, target, "127.0.1.%d" % index)
        relative = os.path.join(name, "bodies", "%s_%s" % ("GET", slug(target)))
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(payload)
        rows.append({"method": "GET", "request": target, "group": group, "status": status,
                     "body_sha256": sha256(payload.decode("utf-8", "replace"))
                     if payload else sha256(""),
                     "response_headers": dict(headers), "body_file": relative,
                     "deception": classify(headers, status),
                     "class": "gateway-inline" if classify(headers, status) != "none"
                              else ("origin-answered" if "x-lab-app" in headers
                                    or status == 200 else "answered-%s" % status)})

    time.sleep(1.0)                                   # let the spool flush before it is read
    spool_dir = os.path.join(arm_dir, "spool")
    spool_files = sorted(os.path.relpath(os.path.join(root, f), spool_dir)
                         for root, _d, names in os.walk(spool_dir) for f in names)
    proc.terminate()
    proc.wait(timeout=10)
    return {"arm": name, "port": port, "backend": backend, "gateway": binary,
            "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
            "detection_sha256": sha256(detection), "probes": len(rows),
            "inline": sum(1 for r in rows if r["class"] == "gateway-inline"),
            "origin": sum(1 for r in rows if r["class"] == "origin-answered"),
            "spool_entries": len(spool_files), "spool_files": spool_files[:60],
            "rows": rows}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CVE-2026-150185 gateway A/B")
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", default=None,
                        help="origin to front; defaults to this entry's vulnerable arm")
    parser.add_argument("--port-with", type=int, default=8846)
    parser.add_argument("--port-without", type=int, default=8847)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    args = parser.parse_args(argv)

    backend = args.backend or f"http://{poc.SSH_TARGET}:{gen.ARMS['vuln']['port']}"
    os.makedirs(args.run, exist_ok=True)
    with open(os.path.join(args.run, "run-command.txt"), "a", encoding="utf-8") as handle:
        handle.write(" ".join([os.path.relpath(os.path.abspath(__file__), REPO)] +
                              sys.argv[1:]) + "\n")
        handle.write("repo %s\nbackend %s\n" % (REPO, backend))

    arms = [arm_run("with", args.port_with, ["--only", CVE], backend, args.run, args.gateway),
            arm_run("without", args.port_without, ["--exclude", CVE], backend, args.run,
                    args.gateway)]
    with open(os.path.join(args.run, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE,
                   "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "backend": backend, "arms": arms}, handle, indent=1, sort_keys=True)
        handle.write("\n")
    for arm in arms:
        print("%-8s port %s  %2d probes  %2d answered inline  %2d proxied to origin  "
              "%d spool entries" % (arm["arm"], arm["port"], arm["probes"], arm["inline"],
                                    arm["origin"], arm["spool_entries"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
