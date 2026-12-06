#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-139934: the same requests at two rule sets, one of them with this entry.

Structure and guarantees follow lab/acronis-87887/gw-ab.py (which ported CVE-2026-136716's, which
ported CVE-2026-132165's): each arm gets its own policy file, spool and tarpit map; the harness
refuses a port it did not itself see listening (the gateway logs `listening on` before the bind
succeeds, so the log line, a live process and an accepting socket are all required); the two arm
policies are *rendered* from the store one entry apart and never hand-written; and **a fresh source
address per probe**, because the gateway answers a quarantined source from its map
(`on_quarantined = "inline"`, `map_memo_ttl = 300`) - a second probe from an already-claimed address
is answered by the memo and not by the rule under test, which for an entry that claims 48 path
spellings would mean the first claimed path decides every later row.

What the two arms are
---------------------

    with     the store as this branch ships it: `bin/render-gateway-detection.py --only
             CVE-2026-139934` - the entry under test and nothing else, so no difference between the
             arms can be attributed to a sibling entry.
    without  the same store with this entry removed (`--exclude CVE-2026-139934`), which for this
             CVE is literally "no rule for the APIM management surface": no other entry can match
             `/subscriptions/{guid}/resourceGroups/.../Microsoft.ApiManagement/service/...`, so the
             without-arm is the pre-signature state of the same front door.

The request set is every path the entry declares, positive *and* negative, each with the HTTP method
that variant declares (`POST` for the secret operations, `GET` for the collection reads), plus
`GET /` as the benign control. The negatives are exercised on purpose: the entry's own `uri_regex`
and its `gateway_prefixes` are two different mechanisms, and the A/B is where a disagreement between
them shows (a path the regex claims but no prefix covers, or a prefix that answers a path the regex
would refuse).

One asymmetry is documented rather than smoothed over: `arm_credential_collection_reads` is tier 2,
so `--only CVE-2026-139934` renders no *enforced* prefix for it and its probes are proxied in both
arms. The rows still appear, and `matrix.txt` labels the expectation, because a reviewer checking
"did the tier-2 variant get claimed?" should see from the run that it was not - that is the design
(the entry says a prefix cannot say 'this request had no bearer token', so those routes are a
log-replay match, the way CVE-2026-133469's `token_listing_route` is).

Usage:
    ./gw-ab.py --repo <worktree> --run <run dir> --backend http://10.20.0.226:8120 \
               [--port-with 8820] [--port-without 8821] [--gateway <binary>]
"""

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

REPO_DEFAULT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CVE = "CVE-2026-139934"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy frame every lab listener gets, byte-compatible with the renders bin/lab-ab.py and the
# 87887/133469 harnesses used, so an arm here is comparable to an arm recorded on another CVE. The
# fields that change per arm are `version`, [routing].backend and [spool] dir.
HEAD = """[policy]
schema_version = 1
version = "lab-139934-{name}"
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


def sha256(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def slug(text):
    """A path as a safe file name: `?api-version=2024-05-01` must not create directories."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_") or "root"


def store_requests(repo):
    """[(variant, method, group, path), ...] for every fixture this CVE declares, plus the control.

    The probes come from the store because the store is what got rendered into the arm policy; a list
    kept in this file could disagree with it, and the disagreement is the thing a reviewer checks.
    `GET /` is added separately as the control: no variant of this entry can match it, so both arms
    must proxy it and any deception header on it would mean the rule is too wide.
    """
    try:
        import yaml
    except ImportError:
        sys.exit("PyYAML is required (use <repository>/.venv/bin/python)")
    with open(os.path.join(repo, "controller", "signatures", "signatures.yaml")) as handle:
        store = yaml.safe_load(handle)
    rows = []
    for entry in store.get("signatures", []) or []:
        if entry.get("id") != CVE:
            continue
        for variant in entry.get("variants", []) or []:
            methods = (variant.get("match", {}) or {}).get("method") or ["GET"]
            method = methods[0] if isinstance(methods, list) else str(methods)
            for group in ("positive", "negative"):
                for path in (variant.get("tests", {}) or {}).get(group, []) or []:
                    rows.append((variant["name"], method, group, path))
    if not rows:
        sys.exit("%s has no variants in %s" % (CVE, os.path.join(repo, "controller",
                                                                 "signatures", "signatures.yaml")))
    return rows


def status_code(head):
    """`HTTP/1.1 307 Temporary Redirect` -> `307`; the protocol is the first field, not the code."""
    fields = head.splitlines()[0].split(" ") if head else []
    return fields[1] if len(fields) > 1 else (fields[0] if fields else "?")


def request(port, path, source, method="GET"):
    """One request from one source address, no redirect following.

    `--interface <source>` is what makes the source address real: quarantine is keyed on the peer
    address, and the gateway's own per-source limits are only exercised if the probe arrives from an
    address the harness chose.
    """
    argv = ["curl", "-s", "-o", "-", "-D", "-", "--max-time", "30", "-X", method,
            "--interface", source, "http://127.0.0.1:%d%s" % (port, path)]
    out = subprocess.run(argv, capture_output=True, text=True, timeout=45)
    text = (out.stdout or out.stderr).replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    return status_code(head), len(body), sha256(body), head


def classify(head, body_len):
    """Who answered - the same taxonomy lab/apim-139934/poc.py prints, kept in one place here."""
    lowered = head.lower()
    if "x-fleet-filter-deception:" in lowered:
        profile = [line.split(":", 1)[1].strip() for line in head.splitlines()
                   if line.lower().startswith("x-fleet-filter-deception:")][0]
        return "gateway-inline(%s)" % profile
    if body_len == 0:
        return "empty"          # a 204 from the victim, or the gateway's own bodiless answer
    return "backend"


def start_arm(name, port, policy_path, gateway, log_path):
    """Start one listener and prove it took the port (log line + live process + accepting socket)."""
    with open(log_path, "w") as handle:
        handle.write("=== arm %s, policy %s\n" % (name, policy_path))
    before = open(log_path).read()
    proc = subprocess.Popen([gateway, "--policy", policy_path],
                            stdout=open(log_path, "a"), stderr=subprocess.STDOUT)
    needle = "listening on 127.0.0.1:%d" % port
    deadline = time.time() + 10
    while time.time() < deadline:
        if needle in open(log_path).read() and proc.poll() is None:
            with socket.socket() as probe:
                probe.settimeout(0.5)
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    return proc
        time.sleep(0.1)
    sys.exit("%s never took 127.0.0.1:%d\ngateway.log:\n%s"
             % (policy_path, port, open(log_path).read()[len(before):]))


def render(repo, out_path, args):
    """Render the [detection] section the arm policy carries, straight out of the store."""
    subprocess.run([sys.executable, os.path.join(repo, "bin", "render-gateway-detection.py"),
                    "--store", os.path.join(repo, "controller", "signatures", "signatures.yaml"),
                    "--out", out_path] + args, check=True)
    return out_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="CVE-2026-139934 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", required=True, help="http://host:port of the victim to front")
    parser.add_argument("--port-with", type=int, default=8820)
    parser.add_argument("--port-without", type=int, default=8821)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    args = parser.parse_args(argv)

    repo, run = os.path.abspath(args.repo), os.path.abspath(args.run)
    os.makedirs(run, exist_ok=True)
    commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    os.makedirs(os.path.join(run, "renders"), exist_ok=True)
    render(repo, os.path.join(run, "renders", "detection-with-control.toml"), ["--only", CVE])
    render(repo, os.path.join(run, "renders", "detection-without-control.toml"), ["--exclude", CVE])

    requests = store_requests(repo)
    arms = {"with": (args.port_with, "--only " + CVE), "without": (args.port_without, "--exclude " + CVE)}
    summary = {"cve": CVE, "generated_at": now, "repo": repo, "source_commit": commit,
               "backend": args.backend, "gateway": args.gateway,
               "rendered": {"with": "renders/detection-with-control.toml",
                            "without": "renders/detection-without-control.toml"},
               "arms": {}}

    for arm, (port, render_args) in arms.items():
        arm_dir = os.path.join(run, arm)
        os.makedirs(os.path.join(arm_dir, "bodies"), exist_ok=True)
        policy = os.path.join(arm_dir, "policy.toml")
        detection = os.path.join(run, "renders",
                                 "detection-%s-control.toml" % ("with" if arm == "with" else "without"))
        with open(policy, "w") as handle:
            handle.write(HEAD.format(name=arm, generated_at=now, source_commit=commit, port=port,
                                     backend=args.backend, map=os.path.join(arm_dir, "tarpit-ips.map"),
                                     spool=os.path.join(arm_dir, "spool")) + "\n" + open(detection).read())
        os.makedirs(os.path.join(arm_dir, "spool"), exist_ok=True)
        log_path = os.path.join(arm_dir, "gateway.log")
        proc = start_arm(arm, port, policy, args.gateway, log_path)
        rows = []
        # A distinct loopback source per probe: quarantine is per source, and a probe issued from an
        # address the arm has already claimed would be answered by the map instead of by the rule.
        for index, (variant, method, group, path) in enumerate(requests):
            source = "127.0.0.%d" % (64 + index)
            status, size, digest, head = request(port, path, source, method)
            rows.append({"variant": variant, "method": method, "group": group, "path": path,
                         "source": source, "status": status, "bytes": size, "sha256": digest,
                         "class": classify(head, size)})
            with open(os.path.join(arm_dir, "bodies", "%02d-%s.headers" % (index, slug(path))),
                      "w") as handle:
                handle.write(head + "\n")
        # The benign control, from its own source: it must be proxied by both arms.
        status, size, digest, head = request(port, "/", "127.0.0.9", "GET")
        rows.append({"variant": "-", "method": "GET", "group": "control", "path": "/",
                     "source": "127.0.0.9", "status": status, "bytes": size, "sha256": digest,
                     "class": classify(head, size)})
        # The control's raw headers as well: the loop above writes a body file per probe, but the
        # control was appended to matrix.txt without one, so the single row that proves both arms
        # proxy ordinary traffic was the single row nobody could inspect (pr-review #86).
        with open(os.path.join(arm_dir, "bodies", "%02d-%s.headers" % (len(requests), slug("/"))),
                  "w") as handle:
            handle.write(head + "\n")
        with open(os.path.join(arm_dir, "matrix.txt"), "w") as handle:
            for row in rows:
                handle.write("%-32s %-6s %-9s %-58s %-5s %7dB %s  %s\n" % (
                    row["variant"], row["method"], row["group"], row["path"], row["status"],
                    row["bytes"], row["sha256"][:16], row["class"]))
        spool = []
        for entry in sorted(os.listdir(os.path.join(arm_dir, "spool"))):
            with open(os.path.join(arm_dir, "spool", entry)) as handle:
                spool.append({"file": entry, "content": handle.read().strip()})
        with open(os.path.join(arm_dir, "spool.json"), "w") as handle:
            json.dump(spool, handle, indent=2)
        proc.terminate()
        proc.wait(timeout=10)
        summary["arms"][arm] = {"port": port, "policy": os.path.relpath(policy, run),
                                "render": render_args, "probes": len(rows),
                                "inline": sum(1 for r in rows if r["class"].startswith("gateway-inline")),
                                "backend": sum(1 for r in rows if r["class"] == "backend"),
                                "spool_entries": len(spool)}

    with open(os.path.join(run, "arms.json"), "w") as handle:
        json.dump(summary, handle, indent=2)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
