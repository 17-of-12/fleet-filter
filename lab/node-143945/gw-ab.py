#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-143945: the same Node.js origin behind two rule sets, one with this entry.

    with     the full store, which is the policy the deployed listener is handed
    without  the same store with `--exclude CVE-2026-143945`, so the two policies differ by one entry

The gateway on this host listens once and serves one policy for every lane, so a lane cannot test its own
rule by editing `var/deploy/policy.toml`. The pattern every lane here uses instead
(lab/xdb-127507/gw-ab.py, behind it lab/iis-145705/, lab/dotnet-142748/, lab/apim-139934/) is to render a
pair of policies from the store and run each on its own port with its own spool and quarantine map. The
three rules those files enforce are reproduced here:

* both policies are *rendered* (the with arm from the store as shipped, the without arm from the same
  store with this CVE excluded), never hand-written, so no difference between the arms can be blamed on
  a copy of the rules;
* each arm has its own policy file, spool and map, and is trusted only once it is seen listening - the
  gateway logs `listening on` before the bind succeeds, and dotnet-142748 once measured a dead arm's
  predecessor and still exited 0;
* **a fresh source address per request.** A gateway answers a quarantined source from its map for
  `map_memo_ttl` seconds, so the second request from one address is answered by the map rather than by
  the rule under test - which for this CVE would mean the benign GET being answered with the exploit's
  deception header (the exact failure lab/xdb-127507 recorded as friction-107, a harness that built five
  octets from a four-octet template and exited 0 with every request dead).

What the two arms are asked, and why those requests
--------------------------------------------------
This entry matches a body marker, so the interesting contrast is not which URI or verb but whether the
body carries the marker - and a body-only rule has to be tested against bodies, not paths:

  exploit  `POST /` with the reference payload (`'[1,\n' x 10000 + '1]'`, 40002 B). `with` answers inline
           with `X-Fleet-Filter-Deception: exploit-probe;...` and the body is the gateway's own 404 page
           (sha256 4db96015023c...), not the origin's answer to those same bytes; `without` answers with
           body sha256 984747b7c735..., which is byte-for-byte what the direct run recorded in
           exploit-vuln.txt - the poisoned `parse error: SyntaxError; lines=not-array`. The two answers
           being different is the whole measurement: same request, same origin, one rule apart, and only
           the `with` arm files a spool claim for it.
  benign   `POST /` with `{"a":1}` - a POST body that parses, so nothing can be corrupted, and the same
           verb and path as the exploit row. Both arms return the origin's `parsed ok: 7 bytes; lines=1`
           (sha256 9a796956fc71...) with no deception header: the statement that the rule's cost is not
           "every POST".
  anon     `GET /` with no body - the honest traffic row; the tier-1 rule has nothing to match, and both
           arms return the origin's answer unchanged (sha256 f5dca533cc34...). Sent as GET because the
           declared row for `GET /` is answered by http-target.js with `parse error: SyntaxError;
           lines=1` - an empty body is itself malformed JSON, which is why the row is worth having.
  crlf     `POST /` with `'[1,\r\n[1,\r\n1]'` (12 B) - the CRLF spelling of the shortest corrupt shape,
           which the reference reports as parsed-but-not-crashed and an LF marker does not cover. Both
           arms proxy it (sha256 c3d3f9913be5... in both), so the coverage gap is visible in the evidence
           instead of only in the manifest prose.

`--dry-run` prints the two rendered policies and the request list without starting anything.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import poc as POC  # noqa: E402  the same send()/container_state()/table the direct run used

GATEWAY = os.environ.get(
    "GATEWAY", os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"))
CVE = "CVE-2026-143945"

# The lab frame, copied from lab/xdb-127507/gw-ab.py (itself byte-compatible with the iis-145705,
# dotnet-142748, f5-145717 and apim-139934 frames) so an arm here is comparable with an arm recorded on
# another CVE. What changes per arm is `version`, `[listener].bind`, `[routing].default_backend`,
# `[quarantine].map` and `[spool].dir`; `max_body_bytes = 8388608` is what makes a 40002-byte body
# searchable at all, and it is the same value deploy/topologies/behind-lb-plain/policy.toml ships.
HEAD = """[policy]
schema_version = 1
version = "lab-143945-{name}"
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

# (name, method, path, request row label). The rows come from the same table the direct run used, so a
# request in the A/B is byte-identical to the same request in check-vuln.txt.
PROBES = [("exploit", "POST", "/", "post-root-depth10000"),
          ("benign", "POST", "/", "post-root-valid"),
          ("anon", "GET", "/", "get-root"),
          ("crlf", "POST", "/", "post-root-crlf")]


def commit_sha() -> str:
    proc = subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"], capture_output=True,
                          text=True)
    return proc.stdout.strip() or "unknown"


def sha256(path_or_text):
    """Hash a file's bytes, or a string's utf-8 bytes - never a decoded read of a binary file.

    The family contract (friction-109, tests/unit/test_gw_ab.py): a path is opened `rb`, so a gateway
    binary or a CRLF policy hashes as the bytes on disk instead of raising `UnicodeDecodeError` or
    hashing the newline-normalised text; bytes are hashed as they are and anything else is encoded. The
    harness used to take every digest from poc.py, which left this file with no hash function a test
    could exercise - the half the family test calls untestable.
    """
    if os.path.isfile(str(path_or_text)):
        with open(path_or_text, "rb") as handle:
            data = handle.read()
    elif isinstance(path_or_text, bytes):
        data = path_or_text
    else:
        data = str(path_or_text).encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def render_policy(variant: str, port: int, backend: str, workdir: str) -> str:
    """One arm's policy: the lab frame plus the `[detection]` section rendered from the store.

    `render-gateway-detection.py` writes only the detection section, so it is not a bootable policy -
    the frame above is what makes it one. The two arms are the full store and the store with this entry
    removed:

        with     (no filter)            every entry, which is what the deployed listener is given
        without  `--exclude CVE-...`   the identical policy minus the one entry under test

    `--only CVE-2026-143945`, the flag lab/xdb-127507 and lab/iis-145705 use, does not work here and the
    reason is worth knowing before retrying it: that flag is accepted only when the selection also has a
    URI or header projection to enforce (`bin/render-gateway-detection.py:560` refuses with "no variant
    in the store is enforceable" and exits 1 while printing the section it did produce - our marker
    included - to stderr). A body-marker-only entry therefore cannot be isolated that way, and the
    full-store-minus-one form is both what the tool supports and a stricter A/B: every other entry is
    present in both arms and behaves identically in both, so the only possible difference between the
    arms is the entry under test. (Reported as friction; the doc that lists the A/B flags does not
    mention the constraint.)
    """
    command = [sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
               "--store", os.path.join(REPO, "controller", "signatures", "signatures.yaml")]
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
    # answers this run's first request from the memo, which for a body-only rule would make the benign
    # POST look like a detection.
    stale_map = os.path.join(arm_dir, "quarantine.map")
    if os.path.exists(stale_map):
        os.remove(stale_map)
    for stale in os.listdir(os.path.join(arm_dir, "spool")):
        os.remove(os.path.join(arm_dir, "spool", stale))
    open(stale_map, "a").close()
    return path


def start_gateway(policy: str, port: int, variant: str) -> tuple:
    """Start one gateway on `port` and trust it only after it is seen listening and accepting."""
    log = os.path.join(os.path.dirname(policy), "gateway.log")
    with open(log, "w") as handle:
        proc = subprocess.Popen([GATEWAY, "--policy", policy], stdout=handle,
                                stderr=subprocess.STDOUT, cwd=os.path.dirname(policy))
    ready = False
    for _ in range(50):
        time.sleep(0.2)
        try:
            POC.send_raw("http://127.0.0.1:%d" % port, "GET", "/", b"")
            ready = True
            break
        except OSError:
            continue
    if not ready:
        raise SystemExit("gateway for %s on port %d never answered (log %s)" % (variant, port, log))
    if not re.search(r"listening on", open(log).read()):
        raise SystemExit("gateway for %s answered but its log has no `listening on` line: %s"
                         % (variant, port))
    return proc, log


def probe_rows(port: int, variant: str, workdir: str) -> list:
    """The four requests, each from its own source address, each recorded with the answer it got.

    The source address is per request (`127.0.0.<60+i>`) because the gateway memoises a quarantined
    source for `map_memo_ttl` seconds; sending all four from one address would have the last three
    answered from the map, which is lab/xdb-127507's friction-107 failure class (a harness that built
    five octets from a four-octet template and exited 0 with every request dead).
    """
    rows = []
    seen = set()
    for index, (name, method, path, label) in enumerate(PROBES):
        source = "127.0.0.%d" % (60 + index)
        body = POC.gen_store_entry.request_body(
            next(r for r in POC.gen_store_entry.REQUESTS if r["label"] == label)).encode("utf-8")
        row = {"probe": name, "source": source, "request_label": label,
               "request": "%s %s" % (method, path), "request_bytes": len(body)}
        # The origin is restarted if it is not running, exactly as the direct harness does per row. The
        # first live A/B measured this: the `with` arm answered its own probes (the exploit inline, the
        # rest proxied) and the `without` arm then returned 502 to *all four* rows, because the origin
        # had segfaulted (139) between the two arms - so every row of the second arm described a dead
        # victim instead of an unfiltered one. An A/B whose arms disagree because of the origin's state
        # measures nothing.
        origin = POC.ensure_running("vuln", POC.ssh_target("vuln", ""), POC.DEFAULT_SSH_KEY, "podman")
        row["origin_before"] = origin
        try:
            result = POC.send_raw("http://127.0.0.1:%d" % port, method, path, body, source)
            row.update({"status": result.get("status"),
                        "status_line": result.get("status_line", ""),
                        "body": result.get("body", "")[:200],
                        "body_sha256": result.get("body_sha256", ""),
                        "deception": _header(result, "x-fleet-filter-deception"),
                        "server": _header(result, "server")})
        except OSError as exc:
            row["error"] = "%s: %s" % (type(exc).__name__, exc)
        time.sleep(1.0)
        # Record only the spool files that appeared for *this* request: the spool is cumulative, so a
        # plain listing would credit the exploit's claim to every row that follows it.
        present = set(os.listdir(os.path.join(workdir, variant, "spool")))
        row["new_spool_files"] = sorted(present - seen)
        row["spool_files"] = sorted(present)
        seen |= present
        rows.append(row)
    return rows


def _header(result: dict, name: str):
    for line in (result.get("headers") or "").splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip().lower() == name:
            return value.strip()
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="run the CVE-2026-143945 gateway A/B")
    parser.add_argument("--out", required=True, help="directory to write gateway-ab.json into")
    parser.add_argument("--backend", default=None, help="origin (default: the vuln arm from the table)")
    parser.add_argument("--port-with", type=int, default=int(os.environ.get("PORT_WITH", 8897)))
    parser.add_argument("--port-without", type=int, default=int(os.environ.get("PORT_WITHOUT", 8898)))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    backend = args.backend or "http://%s:%s" % (POC.arm_spec("vuln")["ip"],
                                                POC.arm_spec("vuln")["port"])
    workdir = os.path.join(REPO, "var", "ab-node-143945")
    os.makedirs(workdir, exist_ok=True)
    result = {"generated_by": "lab/node-143945/gw-ab.py", "cve": CVE, "backend": backend,
              "arms": {}}
    for variant, port in (("with", args.port_with), ("without", args.port_without)):
        policy = render_policy(variant, port, backend, workdir)
        if args.dry_run:
            result["arms"][variant] = {"policy": policy, "policy_sha256": sha256(policy),
                                       "port": port, "rendered": True}
            continue
        proc, log = start_gateway(policy, port, variant)
        rows = probe_rows(port, variant, workdir)
        proc.terminate()
        proc.wait(timeout=10)
        # The origin's state after the arm ran: for a body_marker rule the claim is "the request was
        # answered before the parser ran", and on this CVE the origin itself is the measurement - a
        # vulnerable Node that parses the body either answers `lines=not-array` or dies with 139.
        origin = POC.container_state("vuln", POC.ssh_target("vuln", ""), POC.DEFAULT_SSH_KEY, "podman")
        result["arms"][variant] = {"policy": policy, "policy_sha256": sha256(policy), "port": port,
                                   "gateway_log": log, "origin_container": origin, "probes": rows}

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "gateway-ab.json"), "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    for variant in ("with", "without"):
        arm = result["arms"][variant]
        if args.dry_run:
            print("%-8s %s (dry run)" % (variant, arm["policy"]))
            continue
        for row in arm["probes"]:
            print("%-8s %-8s %-12s -> %s%s" % (
                variant, row["probe"], "%d B" % row.get("request_bytes", 0),
                row.get("status") or row.get("error"),
                "  deception=%s" % row["deception"] if row.get("deception") else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
