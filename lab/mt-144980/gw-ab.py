#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-144980: the same Movable Type origin behind two rule sets, one with this entry.

    with     the full store, which is the policy the deployed listener is handed
    without  the same store with `--exclude CVE-2026-144980`, so the two policies differ by one entry

The gateway on this host listens once and serves one policy for every lane, so a lane cannot test its
own rule by editing `var/deploy/policy.toml`. The pattern every lane here uses instead
(lab/node-143945/gw-ab.py, behind it lab/xdb-127507/, lab/iis-145705/, lab/dotnet-142748/) is to render
a pair of policies from the store and run each on its own port with its own spool and quarantine map.
The three rules those files enforce are reproduced here:

* both policies are *rendered* - the with arm from the store as shipped, the without arm from the same
  store with this CVE excluded - never hand-written, so no difference between the arms can be blamed on
  a copy of the rules;
* each arm gets its own policy file, spool and map, and is trusted only once it is seen listening and
  answering: the gateway logs `listening on` before a bind succeeds, and lab/dotnet-142748 once
  measured a dead arm's predecessor and still exited 0 (friction-108);
* **a fresh source address per request.** A gateway answers a quarantined source from its map for
  `map_memo_ttl` seconds, so the second request from one address is answered by the map rather than by
  the rule under test. This lane's `session-probes.json` already assigns one address per row
  (127.0.1.1 ... 127.0.1.75), so the A/B reads that file instead of inventing a second address scheme -
  the failure class is lab/xdb-127507's friction-107, a harness that built five octets from a
  four-octet template and exited 0 with every request dead.

What the two arms are asked, and why that is the right question here
-------------------------------------------------------------------
This entry matches URIs, so the honest A/B is the whole declared route set rather than the single
exploit request: every probe in `session-probes.json` - the same file `bin/lab-session.py` replays -
sent once per arm, from 75 distinct sources. What came back (2026-12-24T00:36Z, measured, in
data/lab/poc-runs/CVE-2026-144980-20261224T002724Z/gateway-ab.json) is asymmetric in a specific way:

  with     65 of the 75 rows answered inline by the gateway with `X-Fleet-Filter-Deception:
           exploit-probe;drip_ms=2550;chunks=52` and 65 spool claims filed. 65 rather than 64 because
           the probe file declares every row the *entry* declares, and one v2 row
           (`GET /mt/mt-data-api.cgi/v2/entries?blog_id=1`) is also listed as a control row of the
           tier-2 `mt_admin_surface` variant - the cross-declaration that keeps the two tier-1
           variants from drifting into each other, seen from the other side. The remaining 10 rows
           (`/index.html`, `/robots.txt`, `/favicon.ico`, `mt.cgi`, `mt-login.cgi`, `mt-search.cgi`,
           `mt-feed.cgi`, `mt-tb.cgi` and the two `mt.cgi` spellings) are proxied to the origin
           unchanged, and their body sha256s equal the ones `app/arms/vuln.json` declares:
           `b2bc6b0f559a` for the index, `0151b9abe3e0` for the 404 pages, `e3b0c44298fc` for the
           empty 302 body. A rule that answered *everything* inline would be indistinguishable from a
           dead upstream, and those 10 rows are what `benign_control` in the manifest is argued from.
           The one row that matters most is the inline answer to the exploit request itself: 404 with
           body sha256 `4db96015023c...` (the gateway's own `exploit-probe` page) where the origin's
           answer to the identical bytes is `ccf9de0d1241...` - same request, same origin, one rule
           apart, and the answer is not the origin's.
  without  0 inline answers, 0 spool claims, and all 75 rows proxied - including the exploit row,
           whose body is `ccf9de0d1241...`, byte-for-byte the vulnerable arm's answer recorded in
           `app/arms/vuln.json`. That is the half that proves the inline answers came from the entry
           and not from the listener.

The `mt_admin_surface` variant is tier 2, so `bin/render-gateway-detection.py` renders it as log-only
("tier [2] does not include tier 1 (inline enforcement)") and it cannot turn `/index.html` into an
inline answer; the 10 proxied control rows in the with arm are the A/B's own check on that claim - a
render that enforced them would have shown up as 75 inline answers.

Output: `<out>/gateway-ab.json`, and the `gateway_ab` block of `lab/mt-144980/measurements.json`, which
is what the store entry's `verify:` text quotes (`probes`, `inline_with`, `inline_without`,
`claims_with`, `claims_without`, `with_policy_sha256`, `without_policy_sha256`). `--dry-run` prints the
two rendered policies and the request list without starting anything.
"""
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

import gen_store_entry as GEN  # noqa: E402  the generator that owns the store entry and the arm table
import poc as POC  # noqa: E402  the direct-run harness: same probe(), same digests, same route table

CVE = GEN.CVE
GATEWAY = os.environ.get(
    "GATEWAY", os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"))
STORE = GEN.STORE
PROBES = os.path.join(HERE, "session-probes.json")

# The lab frame, copied from lab/node-143945/gw-ab.py (itself byte-compatible with the xdb-127507,
# iis-145705, dotnet-142748, f5-145717 and apim-139934 frames) so an arm here is comparable with an arm
# recorded on another CVE. What changes per arm is `version`, `[listener].bind`,
# `[routing].default_backend`, `[quarantine].map` and `[spool].dir`; `max_body_bytes = 8388608` is the
# value deploy/topologies/behind-lb-plain/policy.toml ships, and keeping it here means a large body
# would be searchable in the lab exactly as it is in the deployment.
HEAD = """[policy]
schema_version = 1
version = "lab-144980-{name}"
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
    hashing the newline-normalised text; bytes are hashed as they are and anything else is encoded.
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
    the frame above is what makes it one. The two arms are the full store and the store with this entry
    removed:

        with     (no filter)            every entry, which is what the deployed listener is given
        without  `--exclude CVE-...`   the identical policy minus the one entry under test

    `--only CVE-2026-144980` is not used, and the reason is worth knowing before retrying it: that flag
    renders only what the selection enforces, and it refuses (exit 1) when the selection contains
    nothing enforceable - so it cannot isolate an entry whose only tier-2 variant has no projection,
    and it would also drop every sibling entry that the deployed listener still has in front of it.
    Full-store-minus-one is both what the tool supports here and the stricter A/B: every other entry is
    present in both arms and behaves identically in both, so the only possible difference is this entry.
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
    the run reports success and its numbers belong to a policy that no longer exists. The first A/B run
    on this lane hit exactly that: the spawn failed on a bad policy path, `SystemExit` escaped before
    `proc.terminate()`, and the next run's probes were answered by the process it had just orphaned.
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
                POC.probe("http://127.0.0.1:%d" % port, "GET", "/robots.txt")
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
    manifest cite one session for both the direct run and the A/B (lab/apps/dlink.md's rule that a
    lane's evidence files have to describe the same requests).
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


def _header(result, name):
    headers = result.get("headers", {})
    return headers.get(name.lower())


def probe_rows(port, variant, workdir, arm):
    """Every probe, each from its own source address, each recorded with the answer it got."""
    declared = POC.arm_answers(arm)
    rows = []
    seen = set()
    for probe in load_probes():
        method, path = probe["method"], probe["path"]
        body = probe.get("data") or None
        row = {"probe": probe["group"], "source": probe["source"], "request": "%s %s" % (method, path),
               "note": probe.get("note", ""), "request_bytes": len(body or "")}
        try:
            result = POC.probe("http://127.0.0.1:%d" % port, method, path, body=body,
                               source_address=probe["source"])
            row.update({"status": result["status"], "http_version": result["http_version"],
                        "body_bytes": result["bytes"], "body_sha256": result["sha256"],
                        "server": _header(result, "server"),
                        "deception": _header(result, "x-fleet-filter-deception")})
            # For a proxied row, the body digest must equal the origin's recorded answer - the check
            # that "the without arm proxied the victim" rather than "the without arm answered its own
            # error page", which a status code alone cannot tell apart.
            answer = declared.get("%s %s" % (method, path))
            if answer and not row["deception"]:
                row["matches_origin_answer"] = (
                    row["status"] == answer["status"] and row["body_sha256"] == answer["body_sha256"])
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="run the CVE-2026-144980 gateway A/B")
    parser.add_argument("--out", required=True, help="run directory (data/lab/poc-runs/<id>-<stamp>)")
    parser.add_argument("--workdir", default=None,
                        help="where the arms are rendered (default: --out, so the run directory holds "
                             "with/ and without/ exactly as data/lab/poc-runs/CVE-2026-138442-.../ does)")
    parser.add_argument("--backend", default=None,
                        help="origin (default: the vuln arm's address from arms.tsv)")
    parser.add_argument("--port-with", type=int, default=int(os.environ.get("PORT_WITH", 8897)))
    parser.add_argument("--port-without", type=int, default=int(os.environ.get("PORT_WITHOUT", 8898)))
    parser.add_argument("--measurements", default=os.path.join(HERE, "measurements.json"),
                        help="measurements.json to merge the gateway_ab block into")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    backend = args.backend or "http://%s:%s" % (GEN.ARM_TABLE["vuln"]["ip"], GEN.ARM_TABLE["vuln"]["port"])
    workdir = os.path.abspath(args.workdir or args.out)
    os.makedirs(workdir, exist_ok=True)
    result = {"generated_by": "lab/mt-144980/gw-ab.py", "cve": CVE, "backend": backend, "arms": {}}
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
            # gateway holding the port for the next run (friction-108 again, and the reason the spawn
            # above refuses a port that is already accepting).
            proc.terminate()
            proc.wait(timeout=10)
        result["arms"][variant] = {"policy": policy, "policy_sha256": sha256(policy), "port": port,
                                   "gateway_log": log, "probes": rows,
                                   "summary": summarise(rows)}

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "gateway-ab.json"), "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    # The command line, the binary and the two policy digests, next to the artefacts they produced:
    # the reason 138442's run dir carries run-command.txt is that a reviewer's first question is
    # "which gateway, which policy, which backend", and the answer has to travel with the evidence.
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
        print("note: %s does not exist, so the store entry cannot quote this A/B yet (run poc.py both "
              "--json first)" % args.measurements)
    return 0


def merge_measurements(path, result):
    """Write the A/B's numbers into measurements.json without disturbing the PoC's own block.

    `gen_store_entry.py` renders the entry's `verify:` text from this file, so the field names here are
    the contract: `probes`, `inline_with`, `inline_without`, `claims_with`, `claims_without`,
    `with_policy_sha256`, `without_policy_sha256`. Writing them here, rather than pasting them into the
    store, is what keeps a re-render of the entry reproducing the same sentence (friction-105).
    """
    with open(path) as handle:
        measurements = json.load(handle)
    with_arm = result["arms"]["with"]
    without_arm = result["arms"]["without"]
    block = {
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
    measurements["gateway_ab"] = block
    with open(path, "w") as handle:
        json.dump(measurements, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return block


if __name__ == "__main__":
    sys.exit(main())
