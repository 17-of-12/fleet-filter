#!/usr/bin/env python3
# ruff: noqa: E501
"""Run the CVE-2026-128803 gateway A/B: the same probes through the policy with the entry and without it.

Copied from lab/vnu-161211/gw-ab.py (and behind it lab/mt-139968, lab/iis-145705, lab/dotnet-142748,
lab/f5-145717, lab/catdv-156441) with the per-lane parts swapped; the reasoning that made it that way
lives in those files and in the docstrings below:

  * both arms render the WHOLE store and differ by exactly `--exclude CVE-2026-128803`, so any
    difference in the two answers can only come from this entry (a single gateway only proves the
    gateway proxied; `--only` would measure a smaller gateway than the one being shipped);
  * probes come from session-probes.json - the same file bin/lab-session.py reads - and each probe
    binds its own source address, because the gateway memoises the peer and 21 requests from one
    address are one detection and 20 cache hits (lab/xdb-127507's lesson);
  * a port that is already accepting aborts the run before spawning (friction-108: a stranded
    gateway makes the next run measure a policy that no longer exists); the pair here (8914/8915)
    was chosen by grepping every lane's gw-ab.py for the pairs they hardcode and by `ss -tln` on
    the control host - 8884/8885 are vnu's, 8908/8909 halopsa's, 8910/8911 icpdas-128801's and
    8912/8913 icpdas-128802's, and four lanes sharing one pair is how the 8806 listener ended up
    owned by another CVE's worktree;
  * every answer's body is hashed and, for proxied rows, compared with the arm file's recorded
    answer - the check that the without arm proxied the victim rather than answered its own error
    page, which a status code alone cannot tell apart (the reason vnu's answer_map keys by
    method+target+body rather than method+target: this lane has three `POST /SetHostname` rows
    whose bodies differ - the injection, the clean value and a command substitution - and a key
    without the body would collapse them into one and report the others as not matching).

Usage
-----
    gw-ab.py --direct --out data/lab/poc-runs/CVE-2026-128803-<stamp>   # needs poc.py's run first
    gw-ab.py --out ... --dry-run                             # render both policies, start nothing
    gw-ab.py --out ... --backend http://10.20.0.226:8207 --port-with 8914 --port-without 8915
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

import gen_store_entry as GEN  # noqa: E402  owns the store entry, the route table and the probe list
import poc as POC  # noqa: E402  the direct-run harness: the same ask(), the same digests, the same routes

CVE = GEN.CVE
STORE = GEN.STORE
PROBES = GEN.PROBES_JSON
MEASUREMENTS = GEN.MEASUREMENTS
# Which binary to run. The two lanes this file was copied from default to
# ~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway, and on this host that binary is
# dated 2026-12-19 while gateway/src last changed 2026-12-22 - so a lane that A/Bs against the cache
# measures an old gateway and reports it as the current one. The worktree has no dist/ of its own, so
# the search order is: $GATEWAY, then this repo's dist/, then the shared checkout's dist/ (0.1.0,
# built from 3693db9), then the cargo cache. lab/apps/icp-das.md records the same rule for the deploy.
GATEWAY = os.environ.get("GATEWAY") or next(
    path for path in (
        os.path.join(REPO, "dist", "fleet-filter-gateway"),
        "<repository>/dist/fleet-filter-gateway",
        os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"),
    ) if os.path.isfile(path))

# The lab frame, copied from lab/vnu-161211/gw-ab.py's (itself the lab/mt-139968 frame). What changes
# per arm is `version`, [routing].backend, [spool].dir and the rendered [detection] section.
# `max_body_bytes = 8388608` is the value deploy/topologies/behind-lb-plain ships, and it matters
# here because the POST rows' evidence lives in the request body: a body the gateway does not read
# is a body it cannot match, and the 1 KB cap that cost lab/vnu-161211 its body-marker match is the
# incident this line exists to prevent. The U-7526M SetHostname POST body is 20 bytes, so the cap
# is not close to biting here - but the same frame has to be the one every lane runs.
HEAD = """[policy]
schema_version = 1
version = "lab-icpdas-128803-{name}"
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

# The row contract, copied from lab/iis-145705/gw-ab.py (which tests/unit/test_gw_ab.py pins).
ROW_FORMAT = "  %-6s %-8s %-34s %3d %8dB  %s  %s [%s]%s"


def sha256(path_or_text):
    """Hash a file's bytes, or a string's utf-8 bytes - never a decoded read of a binary file.

    The family contract (friction-109, tests/unit/test_gw_ab.py): a path is opened `rb`, so a gateway
    binary or a CRLF policy hashes as the bytes on disk.
    """
    if os.path.isfile(str(path_or_text)):
        with open(path_or_text, "rb") as handle:
            data = handle.read()
    elif isinstance(path_or_text, bytes):
        data = path_or_text
    else:
        data = str(path_or_text).encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def commit_sha():
    """The commit the policies were rendered from - the field that makes a policy auditable."""
    proc = subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"], capture_output=True,
                          text=True)
    return proc.stdout.strip() or "unknown"


def row_line(spec, result):
    """Render one probe as the fixed-width row `check-<variant>.txt` is made of (see ROW_FORMAT)."""
    return ROW_FORMAT % (spec["method"], spec.get("protocol", "http/1.1"), spec["target"],
                         result["status"], result["bytes"], result["sha256"][:16], result["class"],
                         spec["variant"],
                         "   %s" % result["headers"].get("x-fleet-filter-deception", "")
                         if result["class"].startswith("gateway-inline") else "")


def render_policy(variant, port, backend, workdir):
    """One arm's policy: the lab frame plus the `[detection]` section rendered from the store.

    The two arms differ by exactly one argument: nothing for `with`, `--exclude CVE-2026-128803`
    for `without`. `--only` is what gen_store_entry.py --check-render uses (is *this* entry
    enforceable at all); an A/B arm built with `--only` would front the victim with three rules
    where the deployed listener has fifty, and the A/B would measure a smaller gateway than the one
    being shipped.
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
    # Start every run from an empty map and an empty spool: a gateway that remembers last run's
    # claims answers this run's first request from the memo (lab/xdb-127507's lesson).
    for stale in os.listdir(os.path.join(arm_dir, "spool")):
        os.remove(os.path.join(arm_dir, "spool", stale))
    map_path = os.path.join(arm_dir, "quarantine.map")
    if os.path.exists(map_path):
        os.remove(map_path)
    open(map_path, "a").close()
    return path


def port_open(port, host="127.0.0.1", timeout=1.0):
    """Is something already accepting on this port? Asked *before* spawning, not after failing."""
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
                         "with bin/gateway-stop.sh --port %d" % (port, variant, port))
    log = os.path.join(os.path.dirname(policy), "gateway.log")
    with open(log, "w") as handle:
        proc = subprocess.Popen([GATEWAY, "--policy", policy], stdout=handle,
                                stderr=subprocess.STDOUT, cwd=os.path.dirname(policy))
    # The child is released on every path out of here, including the failure path: an unwaited child
    # is how a failed run turns into a wrong run (see port_open).
    try:
        for _ in range(50):
            time.sleep(0.2)
            try:
                POC.ask("http://127.0.0.1:%d" % port, "GET", "/favicon.ico")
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
    with open(log, encoding="utf-8") as handle:
        if not re.search(r"listening on", handle.read()):
            raise SystemExit("gateway for %s answered but its log has no `listening on` line: %s"
                             % (variant, port))
    return proc, log


def load_probes(path=PROBES):
    """The probe rows from session-probes.json, validated so an empty or lazy file cannot pass.

    The freshness rule: every row names a source, and the only addresses any row may reuse are the
    ones named in `after` (whose whole point is to measure the quarantine memo).
    """
    if not os.path.isfile(path):
        raise SystemExit("gw-ab.py: %s does not exist (run gen_store_entry.py --write-probes)" % path)
    with open(path, encoding="utf-8") as handle:
        probes = json.load(handle)
    if not isinstance(probes, list) or not probes:
        raise SystemExit("gw-ab.py: %s is empty - refusing to certify an A/B that asked nothing" % path)
    sources = [probe.get("source") for probe in probes]
    if not all(sources):
        raise SystemExit("gw-ab.py: %s: %d of %d probes name no source address (a probe with no source "
                         "is a probe the harness sends from 127.0.0.1, and the first one poisons the "
                         "rest)" % (path, sum(1 for s in sources if not s), len(probes)))
    ahead = set()
    for index, probe in enumerate(probes):
        if probe["source"] in ahead and probe["group"] != "after":
            raise SystemExit("gw-ab.py: %s: probe %d (%s %s) reuses %s outside the after group, so the"
                             " answer is the quarantine memo and not the rule"
                             % (path, index, probe["method"], probe["path"], probe["source"]))
        ahead.add(probe["source"])
    return probes


def answer_map(arm="vuln"):
    """The victim's own declared answers, keyed `METHOD target body|sorted-headers`.

    vnu's fix for its six same-target `/?schema=...` rows put the body in the key; this lane needs
    the request headers too, because it has rows that differ only by `x-halo-api-key` (keyed vs
    anonymous GET /api/Tickets/43901, POST /api/EmailTemplate, POST /api/FieldInfo) - the first
    A/B here reported those rows as "not matching the origin answer" for exactly the reason vnu
    documents: the dict collapsed two rows with the same method+target+body and kept the wrong one.
    """
    with open(os.path.join(HERE, "app", "arms", "%s.json" % arm), encoding="utf-8") as handle:
        table = json.load(handle)
    return {(route["method"], route["target"], route.get("body", ""),
             tuple(sorted((route.get("request_headers") or {}).items()))): route
            for route in table["routes"]}


def classify(headers):
    """Who answered: the gateway's deception profile, the origin, or something unexplained."""
    lowered = {k.lower(): v for k, v in headers.items()}
    deception = lowered.get("x-fleet-filter-deception")
    if deception:
        return "gateway-inline(%s)" % deception.split(";")[0]
    server = lowered.get("server", "")
    if server.startswith("Microsoft-IIS") or server.startswith("ASP.NET"):
        return "origin-proxy"
    return "other"


def slug(method, path, body=""):
    """A body filename that survives two probes of the same path with different methods.

    The digest of the request - method, path *and* body - rides along (lab/trendnet-155980/gw-ab.py's
    rule), because this lane has e.g. two `POST /api/EmailTemplate` probes (keyed, anonymous) whose
    answers differ; hashing only `method path` would have them overwrite each other's file.
    """
    flat = re.sub(r"[^A-Za-z0-9.]+", "_", "%s%s" % (method, path)).strip("_")
    return "%s.%s" % (flat[:110],
                      hashlib.sha256(("%s %s %s" % (method, path, body or "")).encode("utf-8")).hexdigest()[:8])


def probe_rows(port, variant, workdir, arm="vuln"):
    """Every probe, each from its own source address, each recorded with the answer it got."""
    declared = answer_map(arm)
    rows, lines, seen = [], [], set()
    os.makedirs(os.path.join(workdir, variant, "bodies"), exist_ok=True)
    for probe in load_probes():
        method, path = probe["method"], probe["path"]
        body = probe.get("data") or None
        expected = declared.get((method, path, probe.get("data") or "",
                                 tuple(sorted((probe.get("headers") or {}).items())))) or {}
        variants = list(probe.get("variants") or expected.get("variants")
                        or [g for g in probe["group"].split(",") if g not in ("baseline", "after")])
        spec = {"method": method, "target": path, "variant": ",".join(variants) or "app_surface",
                "protocol": "http/1.1"}
        row = {"probe": probe["group"], "source": probe["source"], "request": "%s %s" % (method, path),
               "variants": variants, "note": probe.get("note", ""), "request_bytes": len(body or "")}
        try:
            status, headers, payload = POC.ask("http://127.0.0.1:%d" % port, method, path,
                                               body if method.upper() != "GET" else None,
                                               _content_type(declared, method, path, body,
                                                             probe.get("headers")),
                                               request_headers=probe.get("headers") or None,
                                               source_address=probe["source"])
            payload_bytes = payload.encode("utf-8")
            row.update({"status": status, "body_bytes": len(payload_bytes),
                        "body_sha256": hashlib.sha256(payload_bytes).hexdigest(),
                        "server": headers.get("server"),
                        "deception": headers.get("x-fleet-filter-deception"),
                        "class": classify(headers)})
            # For a proxied row the body digest has to equal the origin's recorded answer - the check
            # that the without arm proxied the victim rather than answered its own error page.
            if expected and not row["deception"]:
                row["matches_origin_answer"] = (status == expected["status"]
                                                and row["body_sha256"] == expected["response_sha256"])
            elif not expected and not row["deception"]:
                row["matches_origin_answer"] = None
                row["undeclared"] = True
            with open(os.path.join(workdir, variant, "bodies",
                                   slug(method, path, probe.get("data") or "")), "wb") as handle:
                handle.write(payload_bytes)
            lines.append(row_line(spec, {"method": method, "target": path[:34], "status": status,
                                         "bytes": len(payload_bytes),
                                         "sha256": row["body_sha256"], "class": row["class"],
                                         "variant": row["variants"] and ",".join(row["variants"])
                                         or "app_surface", "headers": headers}))
        except OSError as exc:
            row.update({"status": None, "class": "error", "error": "%s: %s" % (type(exc).__name__, exc)})
            lines.append("  %-6s %-8s %-34s %s %s" % (method, path[:34], "error", "", str(exc)[:60]))
        time.sleep(0.2)
        # Record only the spool files that appeared for *this* request: the spool is cumulative.
        present = set(os.listdir(os.path.join(workdir, variant, "spool")))
        row["new_spool_files"] = sorted(present - seen)
        seen |= present
        rows.append(row)
    with open(os.path.join(workdir, variant, "check-%s.txt" % variant), "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    return rows


def _content_type(declared, method, path, body, headers=None):
    """The Content-Type the route table declares for this request, or None."""
    route = declared.get((method, path, body or "", tuple(sorted((headers or {}).items()))))
    return (route or {}).get("content_type") or None


def summarise(rows):
    """The counts the store entry quotes, plus the per-group breakdown the manifest argues from."""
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

    gen_store_entry.py renders the entry's `verify:` text from this file, so the field names here are
    the contract (friction-105). `entry_sha256` is recomputed the way poc.py computes it - write the
    file with an empty field, then render, then rewrite - because the entry text quotes this block.
    """
    with open(path, encoding="utf-8") as handle:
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
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(blank, handle, indent=2, sort_keys=True)
        handle.write("\n")
    merged = dict(measurements)
    merged["entry_sha256"] = GEN.entry_sha256()
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(merged, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return merged


def main(argv=None):
    parser = argparse.ArgumentParser(description="run the CVE-2026-128803 gateway A/B")
    parser.add_argument("--out", required=True, help="run directory (data/lab/poc-runs/<id>-<stamp>)")
    parser.add_argument("--workdir", default=None,
                        help="where the arms are rendered (default: --out, so the run directory holds "
                             "with/ and without/ exactly as the sibling lanes' run dirs do)")
    parser.add_argument("--backend", default=None,
                        help="origin (default: the vuln arm's address from arms.tsv)")
    parser.add_argument("--port-with", type=int, default=int(os.environ.get("PORT_WITH", 8914)))
    parser.add_argument("--port-without", type=int, default=int(os.environ.get("PORT_WITHOUT", 8915)))
    parser.add_argument("--measurements", default=MEASUREMENTS,
                        help="measurements.json to merge the gateway_ab block into")
    parser.add_argument("--direct", action="store_true",
                        help="also write check-vuln.txt / check-patched.txt for both arms from poc.py,"
                             " so one run directory answers both questions the manifest is asked: what"
                             " the gateway did, and what the victim would have done")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    backend = args.backend or POC.target_for("vuln")
    workdir = os.path.abspath(args.workdir or args.out)
    os.makedirs(workdir, exist_ok=True)
    result = {"generated_by": "lab/icpdas-128803/gw-ab.py", "cve": CVE, "backend": backend,
              "arms": {}}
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
            # Probing must never strand the arm it was probing (friction-108).
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        result["arms"][variant] = {"policy": policy, "policy_sha256": sha256(policy), "port": port,
                                   "gateway_log": log, "probes": rows, "summary": summarise(rows)}

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "gateway-ab.json"), "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    with open(os.path.join(args.out, "gw-ab-command.txt"), "w", encoding="utf-8") as handle:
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
        # Keep the run directory's copy identical to the file the store is rendered from.
        run_arms = os.path.join(args.out, "arms.json")
        if os.path.isfile(run_arms):
            with open(run_arms, "w", encoding="utf-8") as handle:
                json.dump(json.load(open(args.measurements, encoding="utf-8")), handle, indent=2,
                          sort_keys=True)
                handle.write("\n")
        if args.direct:
            # The origin-side pair (lab/asaftd-131524/gw-ab.py's --direct): the same calls
            # poc.py --mode both makes, so --direct re-measures rather than restates.
            for arm in ("vuln", "patched"):
                _rows, lines = POC.check_arm(arm, POC.target_for(arm), False,
                                       POC.arm_table(arm))
                with open(os.path.join(args.out, "check-%s.txt" % arm), "w",
                          encoding="utf-8") as handle:
                    handle.write("\n".join(lines) + "\n")
    elif not args.dry_run:
        print("note: %s does not exist, so the store entry cannot quote this A/B yet (run poc.py"
              " --mode both --out <the same run dir> first)" % args.measurements)
    return 0


if __name__ == "__main__":
    sys.exit(main())
