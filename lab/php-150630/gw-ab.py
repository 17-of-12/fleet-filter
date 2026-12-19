#!/usr/bin/env python3
"""CVE-2026-150630 gateway A/B: the same victim behind a gateway that carries this entry and one that does not.

`poc.py` answers the victim question - does the 8.4.26 worker die on a request that runs the app, and
does 8.4.29 answer the same request cleanly. That half needs no gateway. The gateway question is the
other half of the definition of done: with the entry installed, does the request still reach an engine
that would corrupt itself? It must not - the gateway answers the declared path from the signature, and
the exploit never runs. One process cannot show both, because with the entry installed every answer is
the entry's answer, and without it there is no deception to point at. So this starts two gateways off
one store, exactly as lab/php-150185 and lab/fpm-150387 do:

    with      bin/render-gateway-detection.py --only    CVE-2026-150630
    without   bin/render-gateway-detection.py --exclude CVE-2026-150630

and sends the entry's declared fixture targets through each, then writes

    data/lab/poc-runs/<run>/arms.json          (+ <arm>/policy.toml, detection.toml, gateway.log, spool/, bodies/)

Why the "without" arm is the interesting one here
-------------------------------------------------
For most entries the A/B compares two deception responses. For this CVE the origin's answer is itself
evidence: on the vulnerable arm a request for /index.php is answered by a worker that dies, so the
"without" rows carry `curl: (18) transfer closed with outstanding read data remaining` and the "with"
rows carry the gateway's own response and no error at all. That pair is the sentence "the control
stopped it" written as data - and it is why the harness records curl's exit code and stderr per row
(next to the status and the body digest) instead of only the status: `200 0B` is what a killed worker
and a correctly-fixed engine have in common, and only the unfinished response separates them. The
backend's worker pids are read before and after each arm for the same reason (lab/php-129496's
"connection reset, new pid" rule).

Ports 8852/8853: 8806 is this node's deployed listener, 8846/8847 belong to lab/php-150185, 8848/8849
to lab/fpm-150387, 8840/8841 to lab/php-128988, 8834/8835 to lab/asaftd-131524. `start_arm` refuses a
port that is already answering rather than measuring somebody else's policy.

Nothing here re-declares a request or a fixture: the targets come from `gen_store_entry.controller_entry`
and the backend from `arms.tsv` through `poc.py`, the same two files the store entry is generated from.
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

# The policy head, identical to lab/php-150185/gw-ab.py's except for the version string and the port,
# so a reviewer comparing two lanes' evidence sees one shape. Plaintext on purpose: the lab template
# (gateway/policies/lab-template.toml) forces a certificate and h2, which adds a TLS handshake the
# experiment does not need and a self-signed key per run.
HEAD = """[policy]
schema_version = 1
version = "lab-php-150630-{name}"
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
    own repr, so `body_sha256` disagreed with the body file the same row cites.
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
    for candidate in (configured,
                      os.path.join(REPO, "target", "release", "fleet-filter-gateway"),
                      GATEWAY_DEFAULT,
                      "/usr/local/bin/fleet-filter-gateway"):
        if candidate and os.path.exists(candidate):
            return candidate
    sys.exit("gw-ab: no gateway binary at %s; build it (bin/build-gateway.sh) or pass --gateway"
             % configured)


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


def targets() -> list[tuple[str, str]]:
    """Every request the A/B sends, as (group, target) pairs, taken from the store entry itself.

    The positive rows are the entry's declared fixtures - the paths the signature claims - so the
    "with" arm is measured on exactly what the entry says it answers, not on a hand-picked subset. The
    negative rows are the paths the entry declares it does not match; without them a rule that answered
    everything inline would look identical to a correct one.

    Only the GET spelling is replayed here. The entry also declares POST /index.php (the reference
    exploit's own request, with the ops body); a body-shaped request is exercised by `poc.py exploit`
    against the arms and by the recorded probes, because the gateway's decision does not depend on the
    body for this rule - the rule is a path match - and duplicating the body here would compare the
    harness, not the entry.
    """
    entry = gen.controller_entry(gen.measured())
    positive = list(entry["variants"][0]["tests"]["positive"])
    negative = list(entry["variants"][0]["tests"]["negative"])
    return [("positive", t) for t in positive] + [("negative", t) for t in negative]


def probe(base: str, target: str, source: str) -> tuple[int | None, dict, bytes, int, str]:
    """One request from a fresh source address: (status, headers, body bytes, curl exit, curl stderr).

    A fresh source per request because quarantine is keyed on the source: `on_quarantined = "inline"`
    with `map_memo_ttl = 300` means the second request from an address the gateway has already
    classified is answered from the memo, so a harness that reuses one address measures the memo
    instead of the rule (lab/php-150185's harness records the same rule). `curl --interface` binds one
    without needing `ip addr add`, since all of 127.0.0.0/8 is local.

    curl's exit code and stderr are part of the row because on the "without" arm the origin's answer is
    an unfinished response (see the module docstring).
    """
    proc = subprocess.run(["curl", "-sS", "-i", "-k", "--max-time", "15",
                           "--interface", source, base + target],
                          capture_output=True, text=True)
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
    status = int(lines[0].split()[1]) if len(lines[0].split()) > 1 else None
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return status, headers, body.encode("utf-8", "replace")


def classify(headers: dict[str, str], status: int | None, curl_exit: int) -> str:
    """What answered: the gateway's deception, the origin, or nothing at all.

    `none` is the word the repository's own judge uses for "no deception profile on this response", and
    a naive truthiness test treated it as a block (bin/exploit-replay.py documents that bug), so this
    returns the deception header value itself, or `none` when the response came from the origin. The
    third case is this CVE's: `no-response` when curl got nothing back, and `truncated` when the status
    line arrived and the body did not finish - the vulnerable arm's answer.
    """
    if curl_exit and status is None:
        return "no-response"
    if headers.get("x-fleet-filter-deception"):
        return headers["x-fleet-filter-deception"]
    if curl_exit:
        return "truncated"
    if status is not None:
        return "origin-answered"
    return "unclassified"


def server_pids(container: str) -> list[str]:
    """The backend container's server processes only (`apache2`, `php-fpm`), as `pid cmd`.

    `poc.worker_pids` lists every process in the container, which includes the `sh -c for p in
    /proc/...` that the read itself runs - so the "after" list always gains a pid and the pair proves
    nothing. Here the list is filtered to the server's own processes, so a change means a worker was
    replaced (lab/php-129496's "connection reset, new pid" evidence).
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
    for index, (group, target) in enumerate(targets(), start=1):
        status, headers, payload, curl_exit, curl_error = probe(base, target, "127.0.1.%d" % index)
        relative = os.path.join(name, "bodies", "%s_%s" % ("GET", slug(target)))
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(payload)
        verdict = classify(headers, status, curl_exit)
        rows.append({"method": "GET", "request": target, "group": group, "status": status,
                     "curl_exit": curl_exit, "curl_error": curl_error,
                     "body_sha256": sha256(payload.decode("utf-8", "replace")) if payload
                     else sha256(""),
                     "response_headers": dict(headers), "body_file": relative,
                     "deception": verdict,
                     "class": {"none": "origin-answered", "origin-answered": "origin-answered",
                               "no-response": "backend-no-response",
                               "truncated": "backend-truncated",
                               "unclassified": "backend-unclassified"}.get(verdict,
                                                                           "gateway-inline")})

    time.sleep(1.0)                                   # let the spool flush before it is read
    spool_dir = os.path.join(arm_dir, "spool")
    spool_files = sorted(os.path.relpath(os.path.join(root, f), spool_dir)
                         for root, _d, names in os.walk(spool_dir) for f in names)
    proc.terminate()
    proc.wait(timeout=10)
    pids_after = server_pids(backend_container)
    return {"arm": name, "port": port, "backend": backend, "gateway": binary,
            "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
            "detection_sha256": sha256(detection), "probes": len(rows),
            "inline": sum(1 for r in rows if r["class"] == "gateway-inline"),
            "origin": sum(1 for r in rows if r["class"] == "origin-answered"),
            "backend_pids_before": pids_before, "backend_pids_after": pids_after,
            "spool_entries": len(spool_files), "spool_files": spool_files[:60], "rows": rows}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CVE-2026-150630 gateway A/B")
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", default=None,
                        help="origin to front; defaults to this entry's vulnerable arm")
    parser.add_argument("--port-with", type=int, default=8852)
    parser.add_argument("--port-without", type=int, default=8853)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    args = parser.parse_args(argv)

    backend = args.backend or gen.arm("vuln")["url"]
    container = "" if args.backend else gen.arm("vuln")["container"]
    run_dir = args.run if os.path.isabs(args.run) else os.path.join(REPO, args.run)
    os.makedirs(run_dir, exist_ok=True)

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
        "note": ("Both arms front the same origin (%s). `with` renders the store with this entry, "
                 "`without` renders it with this entry excluded; every other entry is present in both, "
                 "so the two arms differ by exactly the entry under review." % backend),
        "arms": arms,
    }
    with open(os.path.join(run_dir, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")
    for name, arm in arms.items():
        print("gw-ab: %-7s %d probes, %d answered inline, %d by the origin, %d truncated/no-response"
              % (name, arm["probes"], arm["inline"], arm["origin"],
                 sum(1 for r in arm["rows"] if r["class"].startswith("backend-"))))
    print("gw-ab: wrote %s" % os.path.join(run_dir, "arms.json"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
