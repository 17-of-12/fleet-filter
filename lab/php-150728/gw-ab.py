#!/usr/bin/env python3
"""CVE-2026-150728 gateway A/B: the same victim behind a gateway that carries this entry and one that does not.

`poc.py` answers the victim question - does 8.4.26 answer a traversal Cookie differently depending on
whether the file it names exists, and does 8.4.29 stop answering that way. That half needs no gateway.
The gateway question is the other half of the definition of done: with the entry installed, does the
exploit request still reach an engine that would leak? It must not - the gateway matches the Cookie
value and answers the request itself, so the engine is never asked and no path outside the session
directory is ever stat'ed. One process cannot show both, because with the entry installed every answer
is the entry's answer and without it there is no deception to point at. So this starts two gateways off
one store, exactly as lab/php-150630 and lab/fpm-150387 do:

    with      bin/render-gateway-detection.py --only    CVE-2026-150728
    without   bin/render-gateway-detection.py --exclude CVE-2026-150728

and replays the entry's whole request table through each, then writes

    data/lab/poc-runs/<run>/arms.json          (+ <arm>/policy.toml, detection.toml, gateway.log, spool/, bodies/)

What makes this A/B differ from a path-signature's
--------------------------------------------------
A path rule is proved by showing the same *target* answered two ways. This entry matches a header value,
so its fixtures are Cookie values and the same path (`/index.php`) is requested fourteen times with
fourteen different headers. Each row therefore carries three things a reviewer needs together: the
`cookie` that was sent, what the entry says should happen to it (`expect_inline`, from
`gen_store_entry.PROBES[].kind` - `positive` means the entry claims it, `negative`/`surface` means the
entry claims nothing and the origin should answer), and what did happen (`class`, read out of the
response headers, never inferred from a status code). `mismatches` in each arm's block is the list of
rows where the two disagree, and the two arms have to be read differently:

* **the `with` arm is the one that attributes a block to this entry.** That policy contains this entry and
  nothing else (`--only`), so an inline answer there can only come from it. Measured: 9 inline, exactly
  the 9 declared positives, and the 5 remaining rows answered by the origin - `mismatches: none`. That
  empty list is the sentence "the control stopped it, and only it" written as data: it is also the
  precision check, because a rule that answered every request inline would show up here as 5 mismatches.
* **the `without` arm shows the overlap instead.** `--exclude` leaves the store's other 40 enforced
  variants in place, and `/index.php` is a literal several sibling PHP entries declare (visible at
  `without/detection.toml`, and the reason lab/php-150630 writes an overlap_note for the same path).
  So four of the five non-matching rows - every `/index.php` request, traversal-shaped or not - are
  answered inline there too, and only `/sessions/sess_present`, which no other entry declares, reaches
  the origin. The harness lists those four as mismatches against this entry's own expectation rather
  than quietly calling them blocks, so the reader sees that this entry adds a header rule on a path the
  fleet already answered, not a new path.

`expect_inline` is not the same as the *answer* the origin gives. On the `with` arm the origin never
answers a positive row, so the leak measured by `poc.py` (the differing pair) is replaced by the
gateway's response - that replacement is the whole point, and the row's body digest is the gateway's
body, written to `<arm>/bodies/<id>` so the claim can be checked without re-running anything. The rows
the `with` arm does pass through are the app working normally (`x-lab-session-start: true`, no warnings),
which is the second thing a control can get wrong - answering a request the app still needs to serve -
and is why the origin rows are recorded with their bodies, not just their statuses.

Ports 8854/8855: 8806 is this node's deployed listener, 8852/8853 belong to lab/php-150630, 8846/8847
to lab/php-150185, 8848/8849 to lab/fpm-150387, 8840/8841 to lab/php-128988, 8834/8835 to
lab/asaftd-131524. `start_arm` refuses a port that is already answering rather than measuring somebody
else's policy.

Nothing here re-declares a request: the table comes from `gen_store_entry.PROBES`, the same list
`poc.py` replays and the list the store entry's fixtures are generated from (lab/fpm-150387's correction
1 - a lane that keeps a second copy of the request table in its A/B harness drifts from the store).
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
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import gen_store_entry as gen                                   # noqa: E402
import poc                                                      # noqa: E402

CVE = gen.CVE
GATEWAY_DEFAULT = os.path.expanduser(
    "~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy head, identical to lab/php-150630/gw-ab.py's except for the version string and the ports,
# so a reviewer comparing two lanes' evidence sees one shape. Plaintext on purpose: the lab template
# (gateway/policies/lab-template.toml) forces a certificate and h2, which adds a TLS handshake the
# experiment does not need and a self-signed key per run.
HEAD = """[policy]
schema_version = 1
version = "lab-php-150728-{name}"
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

# The A/B replays the vulnerable arm: the entry's claim is about what 8.4.26 does with the header, and
# the control has to be shown stopping *that* answer, not the patched engine's. `--backend` overrides it
# the way lab/php-150630's does, for the case where the A/B is run against an arm the lane started
# elsewhere (a second port on the same origin answers differently and the row must not be attributed to
# this entry - lab/php-150630/gw-ab.py:322).
DEFAULT_ARM = "vuln"


def sha256(text: str) -> str:
    """sha256 of a string's utf-8 bytes - and of a file when given a path that exists.

    The `str(bytes)` bug this project records (friction-109, PR #140) hashed a body as the text of its
    own repr, so `body_sha256` disagreed with the body file the same row cites.
    """
    if os.path.isfile(text):
        with open(text, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def slug(text: str) -> str:
    """Filesystem-safe name for a request, with a digest whenever the name loses information.

    Body files are named by probe id rather than by path, because this entry's fourteen requests share
    one path and differ only in the header - `GET_index.php` would overwrite itself thirteen times.
    """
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
    for candidate in (configured,
                      os.path.join(REPO, "target", "release", "fleet-filter-gateway"),
                      GATEWAY_DEFAULT,
                      "/usr/local/bin/fleet-filter-gateway"):
        if candidate and os.path.exists(candidate):
            return candidate
    sys.exit("gw-ab: no gateway binary at %s; build it (cd gateway && cargo build --release) or pass "
             "--gateway" % configured)


def render_detection(path: str, render_args: list[str]) -> str:
    subprocess.run([sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
                    *render_args, "--out", path], check=True, capture_output=True)
    return path


def start_arm(name: str, port: int, policy: str, binary: str, log_path: str) -> subprocess.Popen:
    if accepting(port):
        sys.exit("gw-ab: %s arm asked for port %d, which is already answering; another lane is "
                 "running; refusing to measure somebody else's policy" % (name, port))
    with open(log_path, "w", encoding="utf-8") as handle:
        proc = subprocess.Popen([binary, "--policy", policy], stdout=handle,
                                stderr=subprocess.STDOUT)
        for _ in range(60):
            if accepting(port) and os.path.getsize(log_path) > 0:
                break
            time.sleep(0.25)
        else:
            sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s"
                     % (name, port, handle.read()[-2000:]))
    return proc


def requests() -> list[dict]:
    """Every request the A/B sends: the entry's own request table, in the order `poc.py` uses.

    `expect_inline` is what the entry claims about the request, not what the harness observes: a
    `positive` row is one the entry declares, so on the `with` arm the gateway must answer it and on the
    `without` arm the origin must. `negative` and `surface` rows must be answered by the origin on both
    arms; without them a rule that answered every request inline would look identical to a correct one.
    """
    rows = []
    for probe in gen.PROBES:
        rows.append({
            "id": probe["id"],
            "method": probe["method"],
            "path": probe["path"],
            "cookie": probe["cookie"],
            "kind": probe["kind"],
            "variants": list(probe["variants"]),
            "expect_inline": probe["kind"] == "positive",
        })
    return rows


def probe(base: str, row: dict, source: str) -> tuple[int | None, dict, bytes, int, str]:
    """One request from a fresh source address: (status, headers, body bytes, curl exit, curl stderr).

    curl runs **locally**, unlike `poc.py`, which shells out to ff-apache02 because the victim ports are
    published there. Here the thing under test is the gateway, which this process just started on
    127.0.0.1:{port} on *this* host; the remote origin is reached by the gateway, not by curl. Asking
    ff-apache02 to curl this host's port is the first version of this function's bug - it produced 14
    `curl: (7) Failed to connect` rows on each arm and, because `classify` correctly called them
    `backend-no-response`, a mismatch list that looked like a broken rule rather than a wrong host.

    `--interface` picks a distinct source address per request because the gateway's quarantine is keyed
    on the source, so reusing one address would measure the memo rather than the rule.
    """
    parts = ["curl", "-sS", "-i", "-k", "--max-time", "15", "--interface", source]
    if row["cookie"]:
        parts += ["-H", "Cookie: %s" % row["cookie"]]
    parts.append(base + row["path"])
    proc = subprocess.run(parts, capture_output=True, text=True)
    status, headers, body = _split_response(proc.stdout)
    return status, headers, body, proc.returncode, proc.stderr.strip()


def _split_response(raw: str) -> tuple[int | None, dict, bytes]:
    """Split `curl -i` output into (status, headers, body); (None, {}, b"") when there is no response."""
    head, _, body = raw.partition("\r\n\r\n")
    if "\n" in head and not head.count("\r\n"):
        head, _, body = raw.partition("\n\n")
    lines = head.splitlines()
    if not lines or not lines[0].startswith("HTTP/"):
        return None, {}, body.encode("utf-8", "replace")
    parts = lines[0].split()
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return status, headers, body.encode("utf-8", "replace")


def classify(headers: dict[str, str], status: int | None, curl_exit: int) -> tuple[str, str]:
    """What answered: the gateway's deception, the origin, or nothing at all.

    `none` is the word the repository's own judge uses for "no deception profile on this response", and
    a naive truthiness test treated it as a block (bin/exploit-replay.py documents that bug), so the
    deception header value is read directly and `none`/absent means the origin answered. For this CVE
    the origin's answer is itself the measurement - the leak is a `session_start()` result and a warning
    inside a 200 body - so `origin-answered` on a `without` row is the exploit having happened, and
    `gateway-inline` on the same id on the `with` row is the control having prevented it.
    """
    deception = headers.get("x-fleet-filter-deception") or ""
    if deception and deception != "none":
        return deception, "gateway-inline"
    if curl_exit and status is None:
        return "no-response", "backend-no-response"
    if curl_exit:
        return "truncated", "backend-truncated"
    if status is not None:
        return "origin-answered", "origin-answered"
    return "unclassified", "backend-unclassified"


def server_pids(container: str) -> list[str]:
    """The backend container's server processes only (`apache2`), as `pid cmd`.

    `poc.worker_pids` lists every process in the container, including the `sh -c` the read itself runs,
    so the unfiltered list always gains a pid (lab/php-129496's rule). For this CVE the pids are not the
    evidence - nothing crashes - they are recorded to show that the control did not kill the backend
    either, which is the failure mode a wrong fix would have (matching the header and erroring the
    request, or answering it in a way the app cannot use).
    """
    if not container:
        return []
    return [line for line in poc.worker_pids(container)
            if re.search(r"\b(apache2|php-fpm|httpd)\b", line)]


def arm_run(name: str, port: int, render_args: list[str], backend: str, run_dir: str,
            gateway: str, backend_container: str) -> dict:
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
    pids_before = server_pids(backend_container)
    proc = start_arm(name, port, policy, binary, log_path)
    base = "http://127.0.0.1:%d" % port

    rows = []
    for index, row in enumerate(requests(), start=1):
        source = "127.0.1.%d" % index
        status, headers, payload, curl_exit, curl_error = probe(base, row, source)
        relative = os.path.join(name, "bodies", "%s_%s" % (row["method"], slug(row["id"])))
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(payload)
        deception, klass = classify(headers, status, curl_exit)
        rows.append(dict(row, request="%s %s" % (row["method"], row["path"]),
                         source=source, status=status, curl_exit=curl_exit, curl_error=curl_error,
                         body_sha256=sha256(payload.decode("utf-8", "replace")) if payload
                         else sha256(""),
                         response_headers=dict(headers), body_file=relative,
                         deception=deception, **{"class": klass}))

    time.sleep(1.0)                                   # let the spool flush before it is read
    spool_dir = os.path.join(arm_dir, "spool")
    spool_files = sorted(os.path.relpath(os.path.join(root, f), spool_dir)
                         for root, _d, names in os.walk(spool_dir) for f in names)
    proc.terminate()
    proc.wait(timeout=10)
    pids_after = server_pids(backend_container)

    # The single number the entry's `verification.control_stopped_it` is built from: every row the
    # entry declares answered inline on the `with` arm, and nothing else was.
    mismatches = [r["id"] for r in rows
                  if (r["class"] == "gateway-inline") != r["expect_inline"]]
    return {"arm": name, "port": port, "backend": backend, "gateway": binary,
            "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
            "detection": os.path.relpath(detection, run_dir), "detection_sha256": sha256(detection),
            "store_sha256": gen.store_sha256(),
            "probes": len(rows),
            "inline": sum(1 for r in rows if r["class"] == "gateway-inline"),
            "declared_positive": sum(1 for r in rows if r["expect_inline"]),
            "origin": sum(1 for r in rows if r["class"] == "origin-answered"),
            "mismatches": mismatches,
            "backend_pids_before": pids_before, "backend_pids_after": pids_after,
            "spool_entries": len(spool_files), "spool_files": spool_files[:60], "rows": rows}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CVE-2026-150728 gateway A/B")
    parser.add_argument("--run", required=True,
                        help="run directory to fill (data/lab/poc-runs/<CVE>-<ts>)")
    parser.add_argument("--backend", default=None,
                        help="origin to front; defaults to this entry's vulnerable arm (%s)" % DEFAULT_ARM)
    parser.add_argument("--port-with", type=int, default=8854)
    parser.add_argument("--port-without", type=int, default=8855)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    args = parser.parse_args(argv)

    backend = args.backend or gen.urls()[DEFAULT_ARM]
    container = "" if args.backend else gen.arm(DEFAULT_ARM)["container"]
    run_dir = args.run if os.path.isabs(args.run) else os.path.join(REPO, args.run)
    os.makedirs(run_dir, exist_ok=True)
    if not gen.measured():
        sys.exit("gw-ab: lab/php-150728/measured.json is missing - run `poc.py capture` first, the A/B "
                 "records into it and the entry's verify text is generated from it")

    arms = {}
    for name, port, render_args in (
            ("with", args.port_with, ["--only", CVE]),
            ("without", args.port_without, ["--exclude", CVE])):
        print("gw-ab: %s arm on port %d (%s)" % (name, port, " ".join(render_args)))
        arms[name] = arm_run(name, port, render_args, backend, run_dir, args.gateway, container)

    summary = {
        "cve": CVE,
        "run": os.path.basename(run_dir),
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "backend": backend,
        "note": ("Both arms front the same origin (%s, the arm `arms.tsv` marks `vuln`). `with` renders "
                 "the store with this entry alone (--only: this entry and nothing else), so an inline "
                 "answer in that arm can only be this entry's; `without` renders it with this entry "
                 "excluded and the store's other enforced entries in place, so entries the two arms do "
                 "not share can surface as without-arm mismatches - the four benign /index.php rows "
                 "answered inline by the sibling `prefix:/index.php` rule are recorded as such. "
                 "The request table is the one the entry's fixtures are generated from, replayed whole."
                 % backend),
        "arms": arms,
    }
    with open(os.path.join(run_dir, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")

    # measured.json is the single source the manifest and the gates read; `poc.py capture` preserves this
    # key the same way, so running either tool twice does not lose the other's result. `summary` and
    # `control_stopped_it` are written here rather than left to the renderer's fallback, because this run
    # is the only thing that knows what it answered; gen renders its texts from these two fields.
    gateway_ab = {"run": os.path.basename(run_dir),
                  "generated_at": summary["generated_at"],
                  "backend": backend,
                  "with": {k: arms["with"][k] for k in
                           ("port", "policy_sha256", "detection_sha256", "probes", "inline",
                            "declared_positive", "origin", "mismatches")},
                  "without": {k: arms["without"][k] for k in
                              ("port", "policy_sha256", "detection_sha256", "probes",
                               "inline", "declared_positive", "origin", "mismatches")}}
    gateway_ab["summary"] = gen.gateway_ab_summary(gateway_ab)
    gateway_ab["control_stopped_it"] = gen.control_stopped_it(gateway_ab)
    measured = gen.measured()
    measured["gateway_ab"] = gateway_ab
    if not measured.get("run_dir"):
        # poc.py owns `run_dir`; gw-ab fills it only when the capture has not recorded one, so a lane whose
        # measured.json predates that key still renders a full evidence path in the manifest.
        measured["run_dir"] = os.path.relpath(run_dir, gen.REPO).replace(os.sep, "/")
    (gen.LANE / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")

    for name, arm in arms.items():
        print("gw-ab: %-7s %d probes, %d answered inline (%d declared), %d by the origin, mismatches %s"
              % (name, arm["probes"], arm["inline"], arm["declared_positive"], arm["origin"],
                 arm["mismatches"] or "none"))
    print("gw-ab: wrote %s and refreshed lab/php-150728/measured.json"
          % os.path.join(run_dir, "arms.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
