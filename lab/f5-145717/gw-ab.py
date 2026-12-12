#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-145717: this entry's fixtures at two rule sets, one of them with it.

Structure follows lab/spse-130196/gw-ab.py (which followed lab/apim-139934/gw-ab.py, which followed
CVE-2026-136716's), and the reasons are the reasons those files carry:

* each arm gets its own policy file, spool and tarpit map, so a claim filed by one arm cannot show up
  in the other's evidence;
* the harness refuses a port it did not itself see listening - the gateway logs `listening on` before
  the bind succeeds, so the log line, a live process and an accepting socket are all required (the
  failure this rule exists for is a gateway that exits immediately while the A/B reports "0 matches"
  and exits 0);
* both arm policies are *rendered* from the store and never hand-written, so the A/B tests the entry
  as shipped and not a copy of it;
* **a fresh source address per probe**, because the gateway answers a quarantined source from its map
  (`on_quarantined = "inline"`, `map_memo_ttl = 300`): once an address is claimed, every later request
  from it is answered from the map and not by the rule under test. With 60 fixtures on one entry, the
  first claimed path would otherwise decide every later row.

The two arms
------------

    with     `bin/render-gateway-detection.py --only CVE-2026-145717`: the entry under test and
             nothing else, so no difference between the arms can be blamed on a sibling entry.
    without  `--exclude CVE-2026-145717`: the same store with this entry removed. For this CVE that is
             exactly "no BIG-IP APM VDI rule at all" - `grep -c vdesk` over the store returns this
             entry and no other, so no sibling rule covers `/vdesk/...`, `/my.policy` or the
             `MRHSession` cookie - which makes the without-arm the pre-signature state of the same
             front door (the argument lab/apim-139934/gw-ab.py and lab/spse-130196/gw-ab.py make for
             their own surfaces).

Both arms front the **vulnerable** victim (`http://10.20.0.226:8126`), not the patched one: the
control under test is the gateway rule, and putting the patched container behind the without-arm
would quietly turn "the rule stopped it" into "the container was fixed".

What is compared is not "did the gateway answer" but *what it answered with*. Every row carries the
answer class from `poc.py` (`eval-injection(uid=0(root) ...)`, `param-rejected(01070734: ...)`,
`app-page(My Desktops - F5 BIG-IP)`, `gateway-inline(exploit-probe)`), so the file shows the
mechanism instead of asserting it: in the `with` arm the tier-1 requests are answered from the
deception profile - the virtual server never sees them, so nothing is evaluated - while in the
`without` arm the same requests reach the victim and come back as the vulnerable handler answering
them, which is the exploit still working. That pair, on the same backend and the same request set, is
the whole content of "blocked": observed without the control, absent through it, with benign traffic
(`GET /`, `/my.policy`, `/vdesk.bak`) still proxied in the `with` arm.

A tier-2 variant that the render marks log-only shows up as proxied in both arms and is recorded
rather than hidden: `/vdesk/hangup.php3` and the `MRHSession` cookie are tier 2 here for the same
reason APIM's `arm_credential_collection_reads` is - a URI rule cannot say "this request carried no
directive" - and it is the entry's *negative* fixtures (the desktop-list GET, the .bak, `/vdeskx/`)
that show whether the entry over-claims.

Usage:
    ./gw-ab.py --repo <worktree> --run <run dir> --backend http://10.20.0.226:8126 \
               [--port-with 8824] [--port-without 8825] [--gateway <binary>]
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
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc  # noqa: E402  the harness and the A/B must classify identically, so they share it

CVE = "CVE-2026-145717"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy frame every lab listener gets, byte-compatible with the renders lab/apim-139934,
# lab/spse-130196 and lab/acronis-87887 use, so an arm here is comparable to an arm recorded on
# another CVE. The fields that change per arm are `version`, [routing].backend and [spool] dir.
HEAD = """[policy]
schema_version = 1
version = "lab-145717-{name}"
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
    """Hash a file's bytes, or a string's utf-8 bytes - never a decoded read of a binary file.

    This helper used to read every path in text mode: correct for the policy.toml it was written
    for, and a UnicodeDecodeError on anything that is not valid UTF-8. friction-109 hit that on
    lab/fortinet-147577/gw-ab.py, which hashes the gateway binary as well as the policy, and every
    copy in this family now carries the same fix. A policy.toml hashes the same either way - every
    digest recorded in data/lab/poc-runs is the digest of the file's bytes - so no published
    evidence moves.
    """
    if os.path.isfile(str(path_or_text)):
        with open(path_or_text, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8", "replace")).hexdigest()


def slug(text):
    return re.sub(r"[^A-Za-z0-9._-]", "_", text)[:80]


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


def start_arm(name, port, policy_path, gateway, log_path):
    """Start one gateway on `port`; believe it is up only when log, process and socket agree."""
    with open(log_path, "a") as handle:
        handle.flush()
    proc = subprocess.Popen([gateway, "--policy", policy_path],
                            stdout=open(log_path, "ab"), stderr=subprocess.STDOUT)
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if accepting(port) and os.path.getsize(log_path) > 0:
            time.sleep(0.3)  # let the startup lines land before anyone reads the log
            return proc
        time.sleep(0.2)
    with open(log_path) as handle:
        log = handle.read()
    sys.exit("gw-ab: %s never took 127.0.0.1:%d\ngateway.log:\n%s" % (name, port, log[-2000:]))


def arm_policy(repo, arm, port, backend, run, render_args, generated_at, commit):
    """Write `<run>/<arm>/policy.toml`: the standard frame plus the rendered `[detection]` section."""
    arm_dir = os.path.join(run, arm)
    os.makedirs(arm_dir, exist_ok=True)
    detection = render(repo, os.path.join(run, "renders", "detection-%s.toml" % arm), render_args)
    with open(detection) as handle:
        body = handle.read()
    policy = HEAD.format(name=arm, generated_at=generated_at, source_commit=commit, port=port,
                         backend=backend, map=os.path.join(arm_dir, "quarantine.map"),
                         spool=os.path.join(arm_dir, "spool")) + "\n" + body
    path = os.path.join(arm_dir, "policy.toml")
    with open(path, "w") as handle:
        handle.write(policy)
    # The gateway creates the spool only when it has a claim to write, so an arm that is never
    # matched leaves no directory behind and an empty one cannot be told apart from a missing one.
    os.makedirs(os.path.join(arm_dir, "spool"), exist_ok=True)
    os.makedirs(os.path.join(arm_dir, "bodies"), exist_ok=True)
    return path, body


def probe_arm(arm, port, backend, run):
    """Send every fixture the entry declares (plus `GET /`) to one arm, each from a fresh source."""
    host_header = backend.split("://", 1)[1]
    probes = list(poc.store_probes()) + [{"variant": "benign_control", "group": "control",
                                          "method": "GET", "target": "/", "body": None,
                                          "cookie": None}]
    lines, rows = [], []
    for index, spec in enumerate(probes):
        source = "127.0.%d.%d" % (index // 250 + 2, index % 250 + 2)
        result = poc.probe("http://127.0.0.1:%d" % port, spec["target"], spec["method"],
                           host_header=host_header, body=spec["body"],
                           cookie=spec.get("cookie"), source_address=(source, 0))
        klass = poc.classify(result)
        rows.append({"variant": spec["variant"], "group": spec["group"], "method": spec["method"],
                     "target": spec["target"], "source": source, "status": result["status"],
                     "bytes": result["bytes"], "sha256": result["sha256"], "class": klass})
        lines.append("  %-6s %-58s %3d %7dB  %s  %s [%s]" % (
            spec["method"], spec["target"], result["status"], result["bytes"],
            result["sha256"][:16], klass, spec["variant"]))
        if klass.startswith("gateway-inline"):
            with open(os.path.join(run, arm, "bodies", "%02d-%s" % (index, slug(spec["target"]))),
                      "w") as handle:
                handle.write(result["body"].decode("utf-8", "replace"))
    return lines, rows


def run_arm(arm, port, backend, repo, run, render_args, generated_at, commit, gateway):
    policy, detection = arm_policy(repo, arm, port, backend, run, render_args, generated_at, commit)
    log_path = os.path.join(run, arm, "gateway.log")
    proc = start_arm(arm, port, policy, gateway, log_path)
    lines, rows = probe_arm(arm, port, backend, run)
    time.sleep(1.0)  # the spool writer flushes claims asynchronously
    spool = sorted(os.listdir(os.path.join(run, arm, "spool")))
    with open(os.path.join(run, "check-%s.txt" % arm), "w") as handle:
        handle.write("CVE-2026-145717 %s arm against %s (policy %s, sha256 %s), %d probes from "
                     "fresh source addresses\n\n%s\n" % (
                         arm, backend, os.path.relpath(policy, run), sha256(policy), len(rows),
                         "\n".join(lines)))
    proc.terminate()
    proc.wait(timeout=10)
    by_class = {}
    for row in rows:
        by_class[row["class"]] = by_class.get(row["class"], 0) + 1
    return {
        "port": port,
        "policy": os.path.relpath(policy, run),
        "policy_sha256": sha256(policy),
        "detection_sha256": sha256(detection),
        "probes": len(rows),
        "inline": sum(1 for r in rows if r["class"].startswith("gateway-inline")),
        "proxied": sum(1 for r in rows if not r["class"].startswith("gateway-inline")),
        "spool_entries": len(spool),
        "spool_files": spool[:20],
        "by_class": by_class,
    }


def main(argv=None):
    # `argv=None` means "read sys.argv" for argparse, and an empty list for the command line recorded
    # in arms.json; `argv[1:]` on None is the difference between a runnable tool and one that only
    # worked when the author passed arguments by hand.
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="CVE-2026-145717 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", required=True, help="http://host:port of the victim to front")
    parser.add_argument("--port-with", type=int, default=8824)
    parser.add_argument("--port-without", type=int, default=8825)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    args = parser.parse_args(argv)

    repo, run = os.path.abspath(args.repo), os.path.abspath(args.run)
    os.makedirs(os.path.join(run, "renders"), exist_ok=True)
    commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                            capture_output=True, text=True).stdout.strip()
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    arms = {"generated_at": now, "source_commit": commit, "backend": args.backend,
            "gateway": args.gateway, "cve": CVE,
            "command": " ".join([sys.executable, os.path.relpath(__file__, repo)] + argv),
            "arms": {}}
    for arm, port, render_args in (("with", args.port_with, ["--only", CVE]),
                                   ("without", args.port_without, ["--exclude", CVE])):
        arms["arms"][arm] = run_arm(arm, port, args.backend, repo, run, render_args, now, commit,
                                    args.gateway)
    with open(os.path.join(run, "arms.json"), "w") as handle:
        json.dump(arms, handle, indent=1, sort_keys=True)
        handle.write("\n")
    print(json.dumps(arms["arms"], indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
