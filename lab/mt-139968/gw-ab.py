#!/usr/bin/env python3
# ruff: noqa: E501
"""Run the CVE-2026-139968 gateway A/B: the same probes through the policy with the entry and without it.

Why the A/B is two gateways and not one
---------------------------------------
`poc.py` proves the victim is vulnerable. The ledger's claim is different and harder: that *this
signature* is what stands between an attacker and that victim. To show that, the same request has to be
answered twice - once by a gateway loaded with the policy that contains this entry, once by the
identical policy with only this entry removed - and the two answers have to differ. Anything else
proves less than it looks like: a single gateway in front of a victim proves the gateway proxied, and a
`--only CVE-2026-139960`-style render proves nothing about the entries that stay in front of a real
listener. So both arms render the whole store, and the only difference between them is one entry:

    with     (no filter)            every entry - what `bin/render-topology.py` gives the deployed listener
    without  `--exclude CVE-...`   the identical policy minus the entry under test

That is also the stricter comparison: every sibling entry - CVE-2026-144980's three Movable Type
variants, which enforce the `/mt/`, `/mt-bin/` and docroot Data API mounts this entry does not - is
present in both arms, so a difference in the two arms can only come from this entry.

What it writes
--------------
    <out>/with/policy.toml, without/policy.toml    the two rendered policies (and their gateway.logs)
    <out>/with/spool/, without/spool/              the deception claims each gateway recorded
    <out>/with/bodies, without/bodies              every answer, one file per probe
    <out>/gateway-ab.json                          every probe row with status, digest, headers
    <out>/gw-ab-command.txt                        the command, the binary, both policy digests
    lab/mt-139968/measurements.json                the `gateway_ab:` block the store entry quotes

Probes come from `session-probes.json`, which is the file `bin/lab-session.py` reads for the recorded
session, so the A/B and the session cite the same requests (lab/mt-144980's rule that a lane's
evidence files describe one set of requests). Each probe binds its own source address because the
gateway memoises the peer: 20 requests from one address are one detection and 19 cache hits
(lab/xdb-127507's lesson).

Usage
-----
    gw-ab.py --out data/lab/poc-runs/CVE-2026-139968-<stamp>          # needs poc.py's run first
    gw-ab.py --out ... --dry-run                                       # render policies, start nothing
    gw-ab.py --out ... --backend http://10.20.0.226:8192 --port-with 8838 --port-without 8839
"""

from __future__ import print_function

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import gen_store_entry as GEN  # noqa: E402  owns the store entry, the arm table and the probe list
import poc as POC  # noqa: E402  the direct-run harness: same ask(), same digests, same route table

CVE = GEN.CVE
GATEWAY = os.environ.get(
    "GATEWAY", os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"))
STORE = GEN.STORE
PROBES = os.path.join(HERE, "session-probes.json")

# The lab frame, copied from lab/mt-144980/gw-ab.py (which copies lab/node-143945's, itself the
# xdb-127507 / iis-145705 / dotnet-142748 / f5-145717 / apim-139934 frame) so an arm on this lane is
# comparable with an arm on any other. What changes per arm is `version`, `[listener].bind`,
# `[routing].default_backend`, `[quarantine].map` and `[spool].dir`; `max_body_bytes = 8388608` is the
# value deploy/topologies/behind-lb-plain/policy.toml ships, so a large body would be searched here
# exactly as it is in the deployment - which matters on this CVE, whose exploit request carries a
# 300-byte query string on every one of the nine endpoints the reference tested.
HEAD = """[policy]
schema_version = 1
version = "lab-139968-{name}"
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


def commit_sha():
    """The commit the policies were rendered from - the field that makes a policy auditable."""
    proc = subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"], capture_output=True,
                          text=True)
    return proc.stdout.strip() or "unknown"


def sha256(path_or_text):
    """Hash a file's bytes, or a string's utf-8 bytes - never a decoded read of a binary file.

    The family contract (friction-109, tests/unit/test_gw_ab.py): a path is opened `rb`, so a gateway
    binary or a CRLF policy hashes as the bytes on disk instead of raising `UnicodeDecodeError` or
    hashing the newline-normalised text.
    """
    if os.path.isfile(str(path_or_text)):
        with open(path_or_text, "rb") as handle:
            data = handle.read()
    elif isinstance(path_or_text, bytes):
        data = path_or_text
    else:
        data = str(path_or_text).encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def render_policy(variant, port, backend, workdir):
    """One arm's policy: the lab frame plus the `[detection]` section rendered from the store.

    `render-gateway-detection.py` writes only the detection section, so it is not a bootable policy -
    the frame above is what makes it one. The two arms differ by exactly the argument documented in the
    module docstring: `--exclude CVE-2026-139968` for the `without` arm, no filter for the `with` arm.
    `--only` is not used: it renders only what a selection enforces and exits 1 when the selection has
    nothing enforceable, which would drop the sibling entries a real listener still has in front of it.
    """
    command = [sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
               "--store", STORE]
    if variant == "without":
        command += ["--exclude", CVE]
    arm_dir = os.path.join(workdir, variant)
    os.makedirs(os.path.join(arm_dir, "spool"), exist_ok=True)
    section = os.path.join(arm_dir, "detection.toml")
    subprocess.run(command + ["--out", section], check=True)
    with open(section, encoding="utf-8") as handle:
        body = handle.read()
    policy = HEAD.format(name=variant,
                         generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         source_commit=commit_sha(), port=port, backend=backend,
                         map=os.path.join(arm_dir, "quarantine.map"),
                         spool=os.path.join(arm_dir, "spool")) + "\n" + body
    path = os.path.join(arm_dir, "policy.toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(policy)
    # Start every run from an empty map and an empty spool: a gateway that remembers last run's claims
    # answers this run's first request from the memo, which would let an earlier lane's quarantine
    # answer today's benign rows.
    stale_map = os.path.join(arm_dir, "quarantine.map")
    if os.path.exists(stale_map):
        os.remove(stale_map)
    for stale in os.listdir(os.path.join(arm_dir, "spool")):
        os.remove(os.path.join(arm_dir, "spool", stale))
    open(stale_map, "a").close()
    return path


def port_open(port, host="127.0.0.1", timeout=1.0):
    """Is something already accepting on this port? Asked *before* spawning, not after failing.

    friction-108's class: a gateway left holding a port makes every later run measure the stale arm -
    the run reports success and its numbers belong to a policy that no longer exists. The defaults here
    (8838/8839) were chosen by grepping every other lane's gw-ab.py for the pairs they hardcode, because
    four lanes sharing one pair is also how the 8806 listener ended up owned by another CVE's worktree.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def start_gateway(policy, port, variant):
    """Start one gateway on `port` and trust it only after it is seen listening and answering."""
    if port_open(port):
        raise SystemExit("gw-ab.py: 127.0.0.1:%d is already accepting, so arm %s would measure the "
                         "process that owns it, not the policy being tested (friction-108); stop it "
                         "with bin/gateway-stop.sh --pid <pid>" % (port, variant))
    log = os.path.join(os.path.dirname(policy), "gateway.log")
    with open(log, "w") as handle:
        proc = subprocess.Popen([GATEWAY, "--policy", policy], stdout=handle,
                                stderr=subprocess.STDOUT, cwd=os.path.dirname(policy))
    # The child is released on every path out of here, including the failure path: an unwaited child is
    # how a failed run turns into a wrong run (see port_open).
    try:
        for _ in range(50):
            time.sleep(0.2)
            try:
                POC.ask("http://127.0.0.1:%d" % port, "GET", "/robots.txt")
                break
            except OSError:
                continue
        else:
            raise SystemExit("gateway for %s on port %d never answered (log %s)" % (variant, port, log))
    except BaseException:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        raise
    if not re.search(r"listening on", open(log).read()):
        raise SystemExit("gateway for %s answered but its log has no `listening on` line: %s"
                         % (variant, port))
    return proc, log


def load_probes(path=PROBES):
    """The probe rows from session-probes.json, validated so an empty file cannot pass.

    Reading the A/B's requests from the file `bin/lab-session.py` also reads is the point: a probe in
    the A/B is then the same request as the probe in the recorded session, which is what lets the
    manifest cite one session for both the direct run and the A/B.
    """
    if not os.path.isfile(path):
        raise SystemExit("gw-ab.py: %s does not exist (run gen_store_entry.py --write-probes)" % path)
    with open(path) as handle:
        probes = json.load(handle)
    if not isinstance(probes, list) or not probes:
        raise SystemExit("gw-ab.py: %s is empty - refusing to certify an A/B that asked nothing" % path)
    sources = [probe.get("source") for probe in probes]
    if len(set(sources)) != len(sources) or not all(sources):
        raise SystemExit("gw-ab.py: %s needs one distinct source per probe (%d rows, %d addresses)"
                         % (path, len(probes), len(set(sources))))
    return probes


def slug(method, path):
    """A body filename that survives two probes of the same path with different methods.

    `GET /cgi-bin/mt/mt.cgi` and `POST /cgi-bin/mt/mt.cgi?__mode=filtered_list...` are different
    requests whose paths differ only by the query; flattening a path into a filename has to stay
    injective, so the digest rides along (lab/trendnet-155980/gw-ab.py's `slug`).
    """
    flat = re.sub(r"[^A-Za-z0-9.]+", "_", "%s%s" % (method, path)).strip("_")
    return "%s.%s" % (flat[:110], hashlib.sha256(("%s %s" % (method, path)).encode("utf-8")).hexdigest()[:8])


def probe_rows(port, variant, workdir, arm):
    """Every probe, each from its own source address, each recorded with the answer it got."""
    declared = POC.answer_map(arm)
    rows = []
    seen = set()
    os.makedirs(os.path.join(workdir, variant, "bodies"), exist_ok=True)
    for probe in load_probes():
        method, path = probe["method"], probe["path"]
        body = probe.get("data") or None
        row = {"probe": probe["group"], "source": probe["source"], "request": "%s %s" % (method, path),
               "note": probe.get("note", ""), "request_bytes": len(body or "")}
        try:
            status, headers, payload = POC.ask("http://127.0.0.1:%d" % port, method, path,
                                               body if method.upper() != "GET" else None,
                                               source_address=probe["source"])
            row.update({"status": status, "body_bytes": len(payload.encode("utf-8")),
                        "body_sha256": POC.sha256_bytes(payload.encode("utf-8")),
                        "server": headers.get("server"),
                        "deception": headers.get("x-fleet-filter-deception")})
            # For a proxied row, the body digest must equal the origin's recorded answer - the check
            # that "the without arm proxied the victim" rather than "the without arm answered its own
            # error page", which a status code alone cannot tell apart.
            answer = declared.get("%s %s" % (method, path))
            if answer and not row["deception"]:
                row["matches_origin_answer"] = (status == answer["status"]
                                                 and row["body_sha256"] == answer["body_sha256"])
            with open(os.path.join(workdir, variant, "bodies", slug(method, path)), "w",
                      encoding="utf-8") as handle:
                handle.write(payload)
        except OSError as exc:
            row["error"] = "%s: %s" % (type(exc).__name__, exc)
        time.sleep(0.2)
        # Record only the spool files that appeared for *this* request: the spool is cumulative, so a
        # plain listing would credit the first detection's claim to every row that follows it.
        present = set(os.listdir(os.path.join(workdir, variant, "spool")))
        row["new_spool_files"] = sorted(present - seen)
        seen |= present
        rows.append(row)
    return rows


def summarise(rows):
    """Counts the store entry quotes, plus the per-variant breakdown the manifest argues from."""
    inline = [row for row in rows if row.get("deception")]
    by_group = {}
    for row in rows:
        group = by_group.setdefault(row["probe"], {"probes": 0, "inline": 0, "proxied": 0, "errors": 0})
        group["probes"] += 1
        if row.get("deception"):
            group["inline"] += 1
        elif row.get("error"):
            group["errors"] += 1
        else:
            group["proxied"] += 1
    claims = sorted({name for row in rows for name in row.get("new_spool_files", [])})
    return {"probes": len(rows), "inline": len(inline), "claims": len(claims),
            "claim_files": claims, "by_group": by_group}


def merge_measurements(path, result):
    """Write the A/B's numbers into measurements.json without disturbing the PoC's own block.

    `gen_store_entry.py` renders the entry's `verify:` text from this file, so the field names here are
    the contract: `probes`, `inline_with`, `inline_without`, `claims_with`, `claims_without`,
    `with_policy_sha256`, `without_policy_sha256`. Writing them here, rather than pasting them into the
    store, is what keeps a re-render of the entry reproducing the same sentence (friction-105).

    `entry_sha256` is recomputed the way poc.py computes it, because the entry text quotes this block:
    adding it changes the entry, which changes the digest the arm files embed. Skipping that step is how
    an arm file ends up citing an entry that no longer exists (lab/mt-144980 shipped one with an empty
    field for exactly this reason).
    """
    with open(path) as handle:
        measurements = json.load(handle)
    with_arm = result["arms"]["with"]
    without_arm = result["arms"]["without"]
    measurements["gateway_ab"] = {
        "probes": with_arm["summary"]["probes"],
        "inline_with": with_arm["summary"]["inline"],
        "claims_with": with_arm["summary"]["claims"],
        "with_policy_sha256": with_arm["policy_sha256"],
        "inline_without": without_arm["summary"]["inline"],
        "claims_without": without_arm["summary"]["claims"],
        "without_policy_sha256": without_arm["policy_sha256"],
        "port_with": with_arm["port"],
        "port_without": without_arm["port"],
        "backend": result["backend"],
        "generated_by": result["generated_by"],
    }
    blank = dict(measurements)
    blank["entry_sha256"] = ""
    with open(path, "w") as handle:
        json.dump(blank, handle, indent=2, sort_keys=True)
        handle.write("\n")
    merged = dict(measurements)
    merged["entry_sha256"] = GEN.rendered_entry_sha256()
    with open(path, "w") as handle:
        json.dump(merged, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return merged


def main(argv=None):
    parser = argparse.ArgumentParser(description="run the CVE-2026-139968 gateway A/B")
    parser.add_argument("--out", required=True, help="run directory (data/lab/poc-runs/<id>-<stamp>)")
    parser.add_argument("--workdir", default=None,
                        help="where the arms are rendered (default: --out, so the run directory holds "
                             "with/ and without/ exactly as the sibling lanes' run dirs do)")
    parser.add_argument("--backend", default=None,
                        help="origin (default: the vuln arm's address from arms.tsv)")
    parser.add_argument("--port-with", type=int, default=int(os.environ.get("PORT_WITH", 8838)))
    parser.add_argument("--port-without", type=int, default=int(os.environ.get("PORT_WITHOUT", 8839)))
    parser.add_argument("--measurements", default=os.path.join(HERE, "measurements.json"),
                        help="measurements.json to merge the gateway_ab block into")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    backend = args.backend or "http://%s:%s" % (GEN.ARM_TABLE["vuln"]["ip"], GEN.ARM_TABLE["vuln"]["port"])
    workdir = os.path.abspath(args.workdir or args.out)
    os.makedirs(workdir, exist_ok=True)
    result = {"generated_by": "lab/mt-139968/gw-ab.py", "cve": CVE, "backend": backend, "arms": {}}
    for variant, port in (("with", args.port_with), ("without", args.port_without)):
        policy = render_policy(variant, port, backend, workdir)
        if args.dry_run:
            result["arms"][variant] = {"policy": policy, "policy_sha256": sha256(policy),
                                       "port": port, "rendered": True}
            continue
        proc, log = start_gateway(policy, port, variant)
        try:
            rows = probe_rows(port, variant, workdir, "vuln")
        finally:
            # Probing must never strand the arm it was probing: an exception here used to leave the
            # gateway holding the port for the next run (friction-108 again).
            proc.terminate()
            proc.wait(timeout=10)
        result["arms"][variant] = {"policy": policy, "policy_sha256": sha256(policy), "port": port,
                                   "gateway_log": log, "probes": rows, "summary": summarise(rows)}

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "gateway-ab.json"), "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    # The command line, the binary and the two policy digests, next to the artefacts they produced: a
    # reviewer's first question is "which gateway, which policy, which backend" and the answer has to
    # travel with the evidence.
    with open(os.path.join(args.out, "gw-ab-command.txt"), "w") as handle:
        handle.write("gw-ab.py %s\nrepo %s\ngateway %s\nbackend %s\n"
                     % (" ".join(sys.argv[1:]), REPO, GATEWAY, backend))
        for variant in ("with", "without"):
            handle.write("%s policy %s sha256 %s\n" % (variant, result["arms"][variant]["policy"],
                                                       result["arms"][variant]["policy_sha256"]))
    for variant in ("with", "without"):
        arm = result["arms"][variant]
        if args.dry_run:
            print("%-8s %s (dry run)" % (variant, arm["policy"]))
            continue
        summary = arm["summary"]
        print("%-8s %d probes, %d answered inline, %d spool claims (policy sha256 %s)"
              % (variant, summary["probes"], summary["inline"], summary["claims"],
                 arm["policy_sha256"][:16] + "..."))
        for group, counts in sorted(summary["by_group"].items()):
            print("           %-24s %s" % (group, json.dumps(counts, sort_keys=True)))

    if not args.dry_run and os.path.isfile(args.measurements):
        merge_measurements(args.measurements, result)
        print("merged gateway_ab into %s" % args.measurements)
        # Keep the run directory's copy (arms.json, written by poc.py) identical to the file the store
        # is rendered from, so an export and the store cannot quote different numbers.
        run_arms = os.path.join(args.out, "arms.json")
        if os.path.isfile(run_arms):
            with open(run_arms, "w") as handle:
                json.dump(json.load(open(args.measurements)), handle, indent=2, sort_keys=True)
                handle.write("\n")
    elif not args.dry_run:
        print("note: %s does not exist, so the store entry cannot quote this A/B yet (run poc.py "
              "--mode both --out <the same run dir> first)" % args.measurements)
    return 0


if __name__ == "__main__":
    sys.exit(main())
