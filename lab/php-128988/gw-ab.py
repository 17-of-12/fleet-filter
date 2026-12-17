#!/usr/bin/env python3
"""Gateway A/B for CVE-2026-128988: the same victim behind a gateway that carries this entry and one
that does not.

Why two arms and not one
------------------------
`poc.py` answers the *victim* question - does 8.4.26 escape `%c1%5c` the way the advisory says and
8.4.29 not. That half is the counterfactual and it needs no gateway. The gateway question is
different: when a probe that carries the pattern arrives, does the control answer it from the
signature, and does a probe that does not carry it still reach the origin? One process cannot show
both, because with the entry installed every answer is the entry's answer. So this starts two
gateways on two ports off one policy source:

    with      bin/render-gateway-detection.py --only CVE-2026-128988
    without   bin/render-gateway-detection.py --exclude CVE-2026-128988

and sends `poc.store_probes()` - the same list `tests/unit/test_signatures.py` asserts on - through
each. Anything else is a different claim: `lab/asaftd-131524/gw-ab.py` measures the deployed policy,
which at this point contains 125 other signatures, and an experiment that changes the policy under
test cannot attribute its own result. (Ports here are 8840/8841 so they cannot collide with the
deployed listener on 8806 or with 131524's 8834/8835; `start_arm` refuses a port that is already
answering rather than measuring somebody else's policy.)

What it writes
--------------
    <run>/with/policy.toml          the rendered policy the arm ran, plus its sha256 in arms.json
    <run>/with/bodies/<...>         every response body, one file per row, hashed in arms.json
    <run>/with/gateway.log          that process's own log
    <run>/with/spool/               the claims it filed, drained the way the live gateway drains them
    <run>/arms.json                 one row per probe per arm: request, status, class, body sha256
    <run>/check-vuln.txt            the origin-side transcript, so one directory answers both questions
    <run>/run-command.txt           the exact invocation, so the run is reproducible (friction-109)

The body files and the hashes are the part a reviewer can re-derive; everything else is a claim about
them. `--direct` is not the default because the origin-side transcripts come from `poc.py`, which
talks to the live containers - a run without them is still a valid gateway A/B.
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
import poc                                                    # noqa: E402  shared classifier + probes

REPO_DEFAULT = os.path.dirname(os.path.dirname(HERE))
CVE = "CVE-2026-128988"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

HEAD = """[policy]
schema_version = 1
version = "lab-php-128988-{name}"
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


def sha256(path_or_text):
    """sha256 of bytes, of a file's bytes, or of a string's utf-8 bytes (friction-109, PR #140).

    Bytes hash as themselves; a path that exists hashes as the file. Folding the two into `str()` was
    a lane's bug - a `bytes` body hashed as the text of its own repr, so `body_sha256` in the row
    disagreed with the body file the same row cites.
    """
    if isinstance(path_or_text, bytes):
        return hashlib.sha256(path_or_text).hexdigest()
    if os.path.isfile(str(path_or_text)):
        with open(str(path_or_text), "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8", "replace")).hexdigest()


def slug(text):
    """Filesystem-safe name for a request target, with a digest whenever the name loses information.

    PR #140 review on the lane this copies: normalising and truncating without recording what was
    folded away let two different targets share one body file, so one file stood as the evidence for two
    rows. When normalisation or the 80-character cap loses anything, the name carries a digest.
    """
    flat = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    if flat == text and len(text) <= 80:
        return flat
    return "%s_%s" % (flat[:71], sha256(text)[:8])


def render(repo, out_path, render_args):
    """Render the `[detection]` section the arm policy carries, straight out of the store."""
    subprocess.run([sys.executable, os.path.join(repo, "bin", "render-gateway-detection.py"),
                    "--store", os.path.join(repo, "controller", "signatures", "signatures.yaml"),
                    "--out", out_path] + list(render_args), check=True)
    return out_path


def accepting(port):
    try:
        with socket.create_connection(("127.0.0.1", port), 0.5):
            return True
    except OSError:
        return False


def find_gateway(configured):
    """The gateway binary, preferring the checkout's own build over the shared cache."""
    here = os.path.join(REPO_DEFAULT, "target", "release", "fleet-filter-gateway")
    for candidate in (configured, here, os.path.expanduser(
            "~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"),
            "/home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def start_arm(name, port, policy_path, gateway, log_path):
    """Start one gateway on `port`; believe it is up only when log, process and socket agree."""
    if accepting(port):
        sys.exit("gw-ab: %s: 127.0.0.1:%d is already accepting - an arm from an earlier run is still "
                 "running (kill it or pass --port-%s); refusing to measure somebody else's policy"
                 % (name, port, name.lower()))
    binary = find_gateway(gateway)
    if binary is None:
        sys.exit("gw-ab: no executable gateway at %s (build it with bin/build-gateway.sh)" % gateway)
    with open(log_path, "a") as handle:
        handle.flush()
    proc = subprocess.Popen([binary, "--policy", policy_path],
                            stdout=open(log_path, "ab"), stderr=subprocess.STDOUT)
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if accepting(port) and os.path.getsize(log_path) > 0:
            time.sleep(0.3)
            return proc, binary
        time.sleep(0.2)
    with open(log_path) as handle:
        sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s"
                 % (name, port, handle.read()[-2000:]))


def source_for(index):
    """A fresh loopback address per probe: 127.0.1.1, 127.0.1.2, ... 127.0.1.250, 127.0.2.1, ...

    Quarantine is keyed on the source, so one source through an arm measures the arm's memo after the
    first request - every later row reads `tarpitted;source=memo` and says nothing about the rule it
    is supposed to be testing. The first version of this harness sent all 18 probes from 127.0.0.1 and
    16 of the 18 rows were memo hits; the fix is to bind, not to wait out `map_ttl`. 127.0.0.0/8 is
    all local on Linux, so this needs no extra interface (lab-session.py's two-source trick is the
    same idea for one fewer probe).
    """
    return "127.0.%d.%d" % (1 + (index - 1) // 250, 1 + (index - 1) % 250)


def run_probes(base, run_dir, arm, rows_by_group):
    """Send every declared probe through this arm, save each body, return the row records."""
    rows = []
    for index, (method, target, body) in enumerate(poc.store_probes(), start=1):
        group = "control"
        for candidate in rows_by_group:
            if any(probe == (method, target, body) for probe in rows_by_group[candidate]):
                group = candidate
        status, headers, payload = poc.ask(base, method, target, body,
                                           source_address=source_for(index))
        relative = os.path.join(arm, "bodies", "%s_%s%s" % (method, slug(target),
                                                             ("_" + sha256(body)[:8]) if body else ""))
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(payload)
        rows.append({"method": method, "request": target, "body": body, "group": group,
                     "status": status, "body_sha256": sha256(payload),
                     "response_headers": dict(headers),
                     "body_file": relative, "class": poc.classify(status, headers, payload, target)})
    return rows


def spool_summary(spool_dir):
    """The claims the arm filed, exactly as they sit in the spool (before any live drain eats them)."""
    files, entries = [], []
    for root, _dirs, names in os.walk(spool_dir):
        for name in sorted(names):
            path = os.path.join(root, name)
            files.append(os.path.relpath(path, spool_dir))
            try:
                with open(path) as handle:
                    entries.append(json.load(handle))
            except (ValueError, OSError):
                continue
    by_class = {}
    for entry in entries:
        key = json.dumps({k: entry[k] for k in sorted(entry)
                          if k in ("class", "verdict", "kind", "signature", "signature_id")},
                         sort_keys=True)
        by_class[key] = by_class.get(key, 0) + 1
    return files[:40], len(entries), by_class


def arm_run(name, port, render_args, backend, repo, run_dir, gateway, probe_groups):
    """Render, start, probe, drain and stop one arm; return its record for arms.json."""
    policy_dir = os.path.join(run_dir, name)
    os.makedirs(policy_dir, exist_ok=True)
    os.makedirs(os.path.join(policy_dir, "bodies"), exist_ok=True)
    detection = render(repo, os.path.join(policy_dir, "detection.toml"), render_args)
    generated_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    source_commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
    policy = os.path.join(policy_dir, "policy.toml")
    with open(policy, "w", encoding="utf-8") as handle:
        handle.write(HEAD.format(name=name, port=port, backend=backend,
                                 map=os.path.join(policy_dir, "map.bin"),
                                 spool=os.path.join(policy_dir, "spool"),
                                 generated_at=generated_at, source_commit=source_commit))
        handle.write(open(detection, encoding="utf-8").read())
    proc, binary = start_arm(name, port, policy, gateway, os.path.join(policy_dir, "gateway.log"))
    base = "http://127.0.0.1:%d" % port
    rows = run_probes(base, run_dir, name, probe_groups)
    time.sleep(1.0)                                   # let the spool flush before it is read
    files, count, by_class = spool_summary(os.path.join(policy_dir, "spool"))
    proc.terminate()
    proc.wait(timeout=10)
    return {"arm": name, "port": port, "backend": backend, "gateway": binary,
            "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
            "detection_sha256": sha256(detection), "probes": len(rows),
            "inline": sum(1 for r in rows if r["class"].startswith("gateway-inline")),
            "proxied": sum(1 for r in rows if r["class"].startswith("origin-")),
            "not_the_vhost_answer": sum(1 for r in rows if r["class"] == "not-the-vhost-answer"),
            "spool_entries": count, "spool_files": files, "by_class": by_class,
            "rows": rows}


def write_direct(run_dir):
    """The origin-side transcripts: what each container answered, straight from poc.py.

    The gateway rows say what the control did; these say what the victim would have done, which is the
    half `poc.py` measures and the half the manifest's `verify` block quotes. Written from
    `check()`/`exploit()` rather than copied out of `arms/`, so the file is the current answer and not a
    cached one.
    """
    written = []
    for arm in ("vuln", "patched"):
        _status, detail = poc.check(poc.DEFAULT_URLS[arm], arm)
        path = os.path.join(run_dir, "check-%s.txt" % arm)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(detail if detail.endswith("\n") else detail + "\n")
        written.append(os.path.relpath(path, run_dir))
        record = poc.exploit(poc.DEFAULT_URLS[arm], arm)
        path = os.path.join(run_dir, "exploit-direct-%s.txt" % arm)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("%s\n" % json.dumps(record, indent=1, sort_keys=True))
        written.append(os.path.relpath(path, run_dir))
    return written


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="CVE-2026-128988 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", default=poc.DEFAULT_URL,
                        help="http://host:port of the victim to front (default: the vuln arm)")
    parser.add_argument("--port-with", type=int, default=8840)
    parser.add_argument("--port-without", type=int, default=8841)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    parser.add_argument("--direct", action="store_true",
                        help="also write check-/exploit-direct transcripts for both arms from poc.py")
    args = parser.parse_args(argv)

    os.makedirs(args.run, exist_ok=True)
    with open(os.path.join(args.run, "run-command.txt"), "w", encoding="utf-8") as handle:
        handle.write(" ".join([os.path.basename(__file__)] + argv) + "\n")
        handle.write("repo %s\n" % os.path.abspath(args.repo))
        handle.write("gateway %s\n" % find_gateway(args.gateway))

    # The fixture groups come from the entry through poc.probe_groups(), so the rows in arms.json carry
    # the same groups tests/unit/test_signatures.py asserts on (63030's rule: one list, two consumers).
    groups = poc.probe_groups()

    arms = []
    for name, port, render_args in (("with", args.port_with, ["--only", CVE]),
                                    ("without", args.port_without, ["--exclude", CVE])):
        arms.append(arm_run(name, port, render_args, args.backend, args.repo, args.run, args.gateway,
                            groups))
    direct = write_direct(args.run) if args.direct else []
    with open(os.path.join(args.run, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE, "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"), "arms": arms, "direct": direct}, handle,
                  indent=1, sort_keys=True)
        handle.write("\n")
    for arm in arms:
        print("%-8s probes %3d  inline %3d  proxied %3d  not-the-vhost-answer %d  spool %d"
              % (arm["arm"], arm["probes"], arm["inline"], arm["proxied"],
                 arm["not_the_vhost_answer"], arm["spool_entries"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
