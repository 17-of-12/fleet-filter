#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-145705: this entry's fixtures at two rule sets, one of them with it.

Structure follows lab/dotnet-142748/gw-ab.py (which followed lab/f5-145717/, lab/spse-130196/ and
lab/apim-139934/), and the reasons are the reasons those files carry:

* each arm gets its own policy file, spool and tarpit map, so a claim filed by one arm cannot show
  up in the other's evidence;
* the harness refuses a port it did not itself see listening - the gateway logs `listening on`
  before the bind succeeds, so the log line, a live process and an accepting socket are all required
  (dotnet-142748's second A/B measured a dead arm's predecessor; the check is now in every clone);
* both arm policies are *rendered* from the store and never hand-written, so the A/B tests the entry
  as shipped and not a copy of it;
* **a fresh source address per probe**, because the gateway answers a quarantined source from its map
  (`on_quarantined = "inline"`, `map_memo_ttl = 300`): once an address is claimed, every later request
  from it is answered from the map and not by the rule under test. With 42 fixtures here, the first
  claimed path would otherwise decide every later row. The address comes from `probe_source()` rather
  than an expression in the loop - the first version built `"127.0.0.%d.%d"`, five octets, every curl
  died with `(45) Could not bind to '127.0.0.2.2'`, and the run still exited 0 (friction-107); the
  four-octet form is the one the sibling harnesses use (lab/dotnet-142748/gw-ab.py:231,
  lab/f5-145717/gw-ab.py:208).

The two arms
------------

    with     `bin/render-gateway-detection.py --only CVE-2026-145705`: the entry under test and
             nothing else, so no difference between the arms can be blamed on a sibling entry.
    without  `--exclude CVE-2026-145705`: the same store with this entry removed. For this CVE that
             is exactly "no HTTP.sys rule at all" - the store's other entries cover .NET/IIS, F5 APM,
             APIM, Acronis, Drupal, GeoServer, SharePoint, PAN-OS and Apache httpd, and none of their
             patterns match a Windows short name or an HTTP/2 Range header - which makes the without
             arm the pre-signature state of the same front door.

Both arms front the **vulnerable** victim, not the patched one: the control under test is the gateway
rule, and putting the patched container behind the without-arm would quietly turn "the rule stopped
it" into "the container was fixed". The direct pair (`poc.py check --arm vuln` / `--arm patched`)
carries the HTTP.sys counterfactual; this script carries the gateway's.

What this entry's A/B has to show that a URI-only entry does not
----------------------------------------------------------------
This entry's trigger variant matches on three things at once - protocol (`h2`/`h2c`), method (`GET`)
and a header value (`-,' inside `Range: bytes=13338-,256-`). A single probe cannot separate those, so
each Range fixture is sent **twice**, once over HTTP/1.1 and once over h2c, and the two arms are
compared on all of them:

  * the `with` arm must inline-deceive the **h2c** trigger request (that is the request the rule
    matches) and must **proxy** the HTTP/1.1 request carrying the same header - which is the
    observable proof that the `protocol: [h2, h2c]` predicate is doing work and not decoration;
  * the `with` arm must also inline-deceive `/WEB~1.CON` (the second tier-1 variant, matched by URI)
    while the `without` arm proxies it and the victim answers its own `404 - File or directory not
    found`, the answer that proves the request reached the origin;
  * the tier-2 fixtures (`site_static_surface`) must be proxied in **both** arms, which is the
    statement that enabling this signature does not tariff honest traffic.

`without` rows also carry the leak itself: `leak-206(5ba532c3...)` on the trigger request, the same
validation key the victim's answer table and the store entry's `verify` text quote. That single string
ties four artefacts together - the app's answer table, the direct run, the A/B and the ledger.

Usage:
    ./gw-ab.py --repo <worktree> --run <run dir> --backend http://10.20.0.226:8130 \
               [--port-with 8830] [--port-without 8831] [--gateway <binary>]
"""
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

REPO_DEFAULT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import poc  # noqa: E402  the harness and the A/B must classify identically, so they share it

CVE = "CVE-2026-145705"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy frame every lab listener gets, byte-compatible with the renders lab/dotnet-142748,
# lab/f5-145717, lab/apim-139934 and lab/spse-130196 use, so an arm here is comparable to an arm
# recorded on another CVE. The fields that change per arm are `version`, [routing].backend and
# [spool].dir.
HEAD = """[policy]
schema_version = 1
version = "lab-145705-{name}"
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
    if accepting(port):
        sys.exit("gw-ab: %s: 127.0.0.1:%d is already accepting - an arm from an earlier run is "
                 "still running (kill it or pass --port-%s); refusing to measure somebody else's "
                 "policy" % (name, port, name.lower()))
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
    # Wipe whatever an earlier run left in the arm directory: the quarantine map memoises a source for
    # `map_memo_ttl` seconds, so re-running against a directory that still holds the previous map
    # answers every probe from that map instead of from the policy under test (lab/dotnet-142748
    # reproduced the previous run's numbers this way while the policy on disk had changed).
    if os.path.isdir(arm_dir):
        shutil.rmtree(arm_dir)
    os.makedirs(arm_dir)
    detection = render(repo, os.path.join(run, "renders", "detection-%s.toml" % arm), render_args)
    with open(detection) as handle:
        body = handle.read()
    policy = HEAD.format(name=arm, generated_at=generated_at, source_commit=commit, port=port,
                         backend=backend, map=os.path.join(arm_dir, "quarantine.map"),
                         spool=os.path.join(arm_dir, "spool")) + "\n" + body
    path = os.path.join(run, arm, "policy.toml")
    with open(path, "w") as handle:
        handle.write(policy)
    # The gateway creates the spool only when it has a claim to write, so an arm that is never
    # matched leaves no directory behind and an empty one cannot be told apart from a missing one.
    os.makedirs(os.path.join(arm_dir, "spool"), exist_ok=True)
    os.makedirs(os.path.join(arm_dir, "bodies"), exist_ok=True)
    return path, body


def row_line(spec, result):
    """Render one probe as the fixed-width row that `check-<arm>.txt` is made of.

    A row is the human-readable twin of the `arms.json` entry built beside it, so its columns are
    part of the artefact's contract: method (6, left), protocol (8), target (34), status (3),
    body size (8) with a literal `B`, the first 16 hex characters of the body sha, the
    classification, the variant in brackets, and - only on a `gateway-inline` answer, because the
    header only exists on the gateway's own replies - the deception profile served.

    The expression lives here rather than inline in the probe loop for one reason: a format string
    is only executed when a probe runs, so the only way to test it used to be to start a gateway.
    The first version carried `%-8` (no conversion type), which is not a format spec, so the A/B
    died on its first probe and left no report at all - friction-106, and the reason
    `tests/unit/test_gw_ab.py` can now exercise every row shape without a listener.
    """
    return "  %-6s %-8s %-34s %3d %8dB  %s  %s [%s]%s" % (
        spec["method"], spec.get("protocol", "http/1.1"), spec["target"], result["status"],
        result["bytes"], result["sha256"][:16], result["class"], spec["variant"],
        "   %s" % result["headers"].get("x-fleet-filter-deception", "")
        if result["class"].startswith("gateway-inline") else "")


def probe_source(index):
    """The source address for probe `index` - one fresh *and valid* loopback address per probe.

    Two requirements live in this one line, and both belong in a function for the reason friction-106
    established: anything that only runs when a probe runs is untested until a gateway is standing, so
    the first execution of the expression happens in front of a real arm.

    * fresh, because a gateway answers a quarantined source from its map, so a reused address measures
      the map and not the rule (the reason in the module docstring);
    * valid, because friction-107: this harness formatted two indices into a *three-octet* template,
      `"127.0.0.%d.%d"`, so probe 0 asked curl for `--interface 127.0.0.2.2` - five octets, not an
      address. Every curl died with `(45) Could not bind`, every row was recorded `no-response`, and
      the A/B still exited 0. The four-octet form the siblings use (lab/dotnet-142748/gw-ab.py:231,
      lab/f5-145717/gw-ab.py:208) is `"127.0.%d.%d"`: two indices fill it, 250 probes share a third
      octet, and the range it can name is indices 0..63499 (third octet 2..255, fourth 2..251).

    `tests/unit/test_gw_ab.py` parses every address in that range with `ipaddress` and binds the ones
    this run uses, so a five-octet address cannot come back without failing the suite.
    """
    return "127.0.%d.%d" % (index // 250 + 2, index % 250 + 2)


def answer_set_error(arm, rows):
    """Return why `rows` is not a publishable result for `arm`, or None when it is. (friction-107)

    The half of friction-107 the address fix alone does not close: that run recorded 42 rows of
    `no-response`, wrote `check-with.txt`, counted `probes: 42, inline: 0, proxied: 42`, and exited 0.
    A harness that only fails when a probe *crashes* cannot separate "the rule did not fire" from
    "nothing ever reached the rule", and the second one is a broken harness reported as a finding - the
    class of failure lab/apps/iis.md records as the expensive one, and the reason
    lab/fortinet-147577/gw-ab.py:211 refuses an arm with no probes.

    So the answer set is checked before the report is written: no rows, or rows that all failed to
    answer, is an error rather than a result. One answered row is enough - an arm whose control answers
    and whose exploits do not is a real, if unwelcome, measurement.
    """
    if not rows:
        return "%s arm produced no probe rows" % arm
    if all(row["class"] == "no-response" for row in rows):
        return "%s arm probed %d times and received no answer on any of them" % (arm, len(rows))
    return None


def probe_arm(arm, port, backend, run):
    """Send every fixture the entry declares (plus `GET /`) to one arm, each from a fresh source.

    The set comes from `poc.store_probes()` - the entry's own fixtures, with each Range fixture sent
    once over HTTP/1.1 and once over h2c, because this entry's variant matches on the protocol and an
    untested predicate is not evidence. The bodies worth keeping are the two that prove something: the
    gateway's own inline answer (which is the control's side of the row) and the victim's leaked bytes
    (which are the vulnerability's side), so both are written to `<arm>/bodies/` and named by row.
    """
    host_header = backend.split("://", 1)[1]
    probes = list(poc.store_probes(protocols=("http/1.1", "h2c")))
    if not any(p["group"] == "control" for p in probes):
        probes.append({"variant": "benign_control", "group": "control", "method": "GET",
                       "target": "/", "headers": {}, "protocol": "http/1.1"})
    lines, rows = [], []
    for index, spec in enumerate(probes):
        source = probe_source(index)
        result = poc.probe("http://127.0.0.1:%d" % port, spec["target"], spec["method"],
                           host_header=host_header, headers=spec.get("headers"),
                           protocol=spec.get("protocol", "http/1.1"), source=source)
        row = {"variant": spec["variant"], "group": spec["group"], "method": spec["method"],
               "target": spec["target"], "headers": spec.get("headers") or {},
               "protocol": spec.get("protocol", "http/1.1"), "source": source,
               "status": result["status"], "bytes": result["bytes"], "sha256": result["sha256"],
               "http_version": result.get("http_version"), "class": result["class"]}
        rows.append(row)
        lines.append(row_line(spec, result))
        if (result["class"].startswith("gateway-inline")
                or result["class"].startswith("leak-206")):
            name = "%03d-%s-%s" % (index, spec.get("protocol", "http/1.1").replace("/", "."),
                                   slug(spec["target"]))
            with open(os.path.join(run, arm, "bodies", name), "wb") as handle:
                handle.write(result["body"])
    return lines, rows


def run_arm(arm, port, backend, repo, run, render_args, generated_at, commit, gateway):
    policy, detection = arm_policy(repo, arm, port, backend, run, render_args, generated_at, commit)
    log_path = os.path.join(run, arm, "gateway.log")
    proc = start_arm(arm, port, policy, gateway, log_path)
    # `finally`, not a straight line: the first version of this harness raised inside `probe_arm`
    # (friction 106, a `%-8` format string with no conversion character) and the exception skipped
    # `proc.terminate()`, leaving a gateway holding the arm's port - so the next run died with
    # "127.0.0.1:8830 is already accepting" and every retry after that measured the stale arm.
    try:
        lines, rows = probe_arm(arm, port, backend, run)
        # Friction-107: an arm where nothing answered used to be published and exit 0. The check sits
        # inside the `try` so a refused arm still releases the port through the `finally` below.
        refused = answer_set_error(arm, rows)
        if refused:
            raise SystemExit("gw-ab: %s" % refused)
        time.sleep(1.0)  # the spool writer flushes claims asynchronously
        spool = sorted(os.listdir(os.path.join(run, arm, "spool")))
        with open(os.path.join(run, "check-%s.txt" % arm), "w") as handle:
            handle.write("CVE-2026-145705 %s arm against %s (policy %s, sha256 %s), %d probes from "
                         "fresh source addresses\n\n%s\n" % (
                             arm, backend, os.path.relpath(policy, run), sha256(policy), len(rows),
                             "\n".join(lines)))
    finally:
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
        "inline_by_protocol": {
            protocol: sum(1 for r in rows if r["protocol"] == protocol
                          and r["class"].startswith("gateway-inline"))
            for protocol in ("http/1.1", "h2c")},
        "leaks": sum(1 for r in rows if r["class"].startswith("leak-206")),
        "spool_entries": len(spool),
        "spool_files": spool[:20],
        "by_class": by_class,
    }


def main(argv=None):
    # `argv=None` means "read sys.argv" for argparse, and an empty list for the command line recorded
    # in arms.json; `argv[1:]` on None is the difference between a runnable tool and one that only
    # worked when the author passed arguments by hand.
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="CVE-2026-145705 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", required=True, help="http://host:port of the victim to front")
    parser.add_argument("--port-with", type=int, default=8830)
    parser.add_argument("--port-without", type=int, default=8831)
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
