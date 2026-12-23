#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-127507: the same victim behind two rule sets, one with this entry.

Structure follows lab/iis-145705/gw-ab.py (and behind it lab/dotnet-142748/, lab/f5-145717/,
lab/apim-139934/), including the three rules those files exist to enforce:

* both arm policies are *rendered* from the store with `bin/render-gateway-detection.py` and never
  hand-written, so the A/B measures the entry as shipped (`--only CVE-2026-127507` for `with`,
  `--exclude CVE-2026-127507` for `without`) and no difference between the arms can be blamed on a
  copy of the rules;
* each arm gets its own policy file, spool and quarantine map, so a claim filed by one arm cannot
  show up in the other's evidence - and each gateway is only trusted once it is seen listening,
  because the gateway logs `listening on` before the bind succeeds (dotnet-142748 measured a dead
  arm's predecessor and still exited 0);
* **a fresh source address per request.** The gateway answers a quarantined source from its map for
  `map_memo_ttl` seconds, so the second request from an address is answered by the map and not by the
  rule under test; the address comes from `probe_source()` (four octets - friction-107 was a harness
  that built five and exited 0 with every request dead).

What the two arms are asked, and why those four requests
--------------------------------------------------------
This entry's tier-1 variant matches one header value, so the interesting contrast is not "which URI"
but "the same URI with and without the credential":

  exploit     `GET /` with `Authorization: aws ":x` - the reference PoC's probe and the CVE's payload
              shape. `with` must answer inline (`X-Fleet-Filter-Deception: exploit-probe`) and must
              leave `/tmp/pwned` absent in the vulnerable container, because an inline answer never
              reaches the origin; `without` must let the origin answer `401` with the
              `Not a recovery appliance servlet.` page and must leave the file holding the oracle id.
              Those two observations are the whole claim of this lane in one table.
  basic       `GET /` with `Authorization: Basic <computed>` - a credential the victim accepts. It
              contains the literal `":` nowhere, so `with` proxies it and the origin's own 200 comes
              back: the statement that the rule's cost is not "every authenticated request".
  anon        `GET /oradb/` with no credential - the honest traffic row; tier 2 logs it, tier 1 does
              not answer it, so `with` proxies it too.
  offsite     `GET /oradbak` - a path the victim does not serve and the entry does not declare, the
              negative control that shows the tier-2 surface did not turn into a wildcard.

`--dry-run` prints the four rendered policies and the request list without starting anything.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import poc as POC  # noqa: E402  the same send()/read_effect() the direct run used, so both artefacts speak one protocol

GATEWAY = os.environ.get(
    "GATEWAY", os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"))


def sha256(path_or_text):
    """Hash a file's bytes, or a string's utf-8 bytes - never a decoded read of a binary file.

    The family contract (friction-109, tests/unit/test_gw_ab.py): a path is read in binary, so a
    gateway image or a CRLF policy hashes as the bytes on disk rather than raising
    `UnicodeDecodeError` or hashing the newline-normalised text; anything else - a response body,
    a path that does not exist - is hashed as the bytes of what it is. This lane used to call
    `hashlib` inline for bodies and had no module-level helper at all, which is the half the family
    test says is untestable.
    """
    if os.path.isfile(str(path_or_text)):
        with open(path_or_text, "rb") as handle:
            data = handle.read()
    elif isinstance(path_or_text, bytes):
        data = path_or_text
    else:
        data = str(path_or_text).encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


HEAD = """[policy]
schema_version = 1
version = "lab-127507-{name}"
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


def commit_sha() -> str:
    proc = subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"], capture_output=True,
                          text=True)
    return proc.stdout.strip() or "unknown"


def render_policy(variant: str, port: int, backend: str, workdir: str) -> str:
    """One arm's full policy: the lab frame plus the `[detection]` section rendered from the store.

    `bin/render-gateway-detection.py` writes only the detection section, so it is not a policy the
    gateway can boot - the frame every lab listener uses is copied from lab/iis-145705/gw-ab.py
    (itself byte-compatible with the dotnet-142748 / f5-145717 / apim-139934 / spse-130196 frames) so
    an arm here is comparable with an arm recorded on another CVE. What changes per arm is `version`,
    `[routing].default_backend`, `[quarantine].map` and `[spool].dir` - and the rule set:
    `--only CVE-2026-127507` for `with`, `--exclude CVE-2026-127507` for `without`.
    """
    flag = {"with": "--only", "without": "--exclude"}[variant]
    arm_dir = os.path.join(workdir, variant)
    os.makedirs(os.path.join(arm_dir, "spool"), exist_ok=True)
    section = os.path.join(arm_dir, "detection.toml")
    subprocess.run([sys.executable, os.path.join(REPO, "bin", "render-gateway-detection.py"),
                    "--store", os.path.join(REPO, "controller", "signatures", "signatures.yaml"),
                    "--out", section, flag, "CVE-2026-127507"], check=True)
    with open(section, encoding="utf-8") as handle:
        body = handle.read()
    from datetime import datetime, timezone
    policy = HEAD.format(name=variant,
                         generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         source_commit=commit_sha(), port=port, backend=backend,
                         map=os.path.join(arm_dir, "quarantine.map"),
                         spool=os.path.join(arm_dir, "spool")) + "\n" + body
    path = os.path.join(arm_dir, "policy.toml")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(policy)
    # Start every run from an empty map and an empty spool: a gateway that remembers last run's claims
    # answers this run's first request from the memo (lab/micollab-155111 records the same rule for
    # `lab-ab.py --reset-map`, and the first run of this A/B inherited a claim for 127.0.0.1).
    for stale in (os.path.join(arm_dir, "quarantine.map"),):
        if os.path.exists(stale):
            os.remove(stale)
    for stale in os.listdir(os.path.join(arm_dir, "spool")):
        os.remove(os.path.join(arm_dir, "spool", stale))
    open(os.path.join(arm_dir, "quarantine.map"), "a").close()
    return path


def start_gateway(policy: str, port: int, variant: str) -> tuple:
    """Start one gateway on `port` with its own spool and map, and wait until it answers.

    The three-way check (log line, live process, accepting socket) is the one lab/dotnet-142748 added
    after an A/B measured the process that used to own the port; the readiness wait is the same idea
    applied to timing, and a gateway that never answers makes this raise instead of writing a
    transcript of connection errors.
    """
    log = os.path.join(os.path.dirname(policy), "gateway.log")
    with open(log, "w") as fh:
        proc = subprocess.Popen([GATEWAY, "--policy", policy], stdout=fh, stderr=subprocess.STDOUT,
                                cwd=os.path.dirname(policy))
    ready = False
    for _ in range(50):
        time.sleep(0.2)
        try:
            POC.send("http://127.0.0.1:%d" % port, "GET", "/", {})
            ready = True
            break
        except OSError:
            continue
    if not ready:
        raise SystemExit("gateway for %s on port %d never answered (log %s)" % (variant, port, log))
    if not re.search(r"listening on", open(log).read()):
        raise SystemExit("gateway for %s answered but its log has no `listening on` line: %s" % (variant, log))
    return proc, log


def probe_rows(port: int, variant: str, workdir: str, ssh: str, ssh_key: str, runtime: str,
               container: str) -> list:
    """The four requests, each from its own source address, each recorded with its answer and effect."""
    spec = POC.spec_for("vuln")
    aws = next(r["value"] for r in spec["auth"]["rows"] if r["name"] == "aws_empty_token")
    basic = "Basic " + next(r["value"].split()[-1] for r in spec["auth"]["rows"]
                            if r["name"] == "basic_oracle")
    rows = []
    for index, (name, method, path, headers) in enumerate(
        [("exploit", "GET", "/", {"Authorization": aws}),
         ("basic", "GET", "/", {"Authorization": basic}),
         ("anon", "GET", "/oradb/", {}),
         ("offsite", "GET", "/oradbak", {})]):
        source = "127.0.0.%d" % (60 + index)
        # Remove the payload first, so `pwned_after` below means "this request created it": the
        # first A/B left the file from the provisioning probe and reported the same content for
        # every probe. lab/xdb-127507/poc.py records the removal as exec_before/exec_after; this
        # harness records only the after side, because the before side is what it just deleted.
        POC.rm_effect(container, ssh, ssh_key, runtime, "/tmp/pwned")
        try:
            status, head, body = POC.send("http://127.0.0.1:%d" % port, method, path, headers,
                                           source=source)
            deception = [v for k, v in resp_headers(head) if k.lower() == "x-fleet-filter-deception"]
            server = [v for k, v in resp_headers(head) if k.lower() == "server"]
            row = {"probe": name, "source": source, "request": "%s %s %s" % (
                method, path, " ".join("%s: %s" % kv for kv in sorted(headers.items())) or "-"),
                "status": status, "deception": deception[0] if deception else None,
                "server": server[0] if server else None,
                "body_sha256": sha256(body),
                "body_preview": body.decode("utf-8", "replace")[:120].replace("\n", " ")}
        except OSError as exc:
            row = {"probe": name, "source": source, "error": "%s: %s" % (type(exc).__name__, exc)}
        time.sleep(1.2)  # the container writes the payload file only if the request reached it
        row["pwned_after"] = POC.read_effect(container, ssh, ssh_key, runtime, "/tmp/pwned")
        rows.append(row)
    return rows


def resp_headers(head: str):
    """(name, value) pairs from the status line + header block `poc.send` returns."""
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            yield k.strip(), v.strip()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="run the CVE-2026-127507 gateway A/B")
    parser.add_argument("--out", required=True, help="directory to write gateway-ab.json into")
    parser.add_argument("--vuln", default=None, help="the vulnerable origin (default from arms.tsv)")
    parser.add_argument("--port-with", type=int, default=int(os.environ.get("PORT_WITH", 8895)))
    parser.add_argument("--port-without", type=int, default=int(os.environ.get("PORT_WITHOUT", 8896)))
    parser.add_argument("--ssh", default=None)
    parser.add_argument("--ssh-key", default=POC.DEFAULT_SSH_KEY)
    parser.add_argument("--runtime", default="podman", choices=("podman", "docker"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    target, ssh, container = POC.resolve("vuln")
    args.vuln = args.vuln or target
    args.ssh = args.ssh if args.ssh is not None else ssh

    workdir = os.path.join(REPO, "var", "ab-xdb-127507")
    os.makedirs(workdir, exist_ok=True)
    result = {"generated_by": "lab/xdb-127507/gw-ab.py", "cve": "CVE-2026-127507",
              "backend": args.vuln, "arms": {}}
    for variant, port in (("with", args.port_with), ("without", args.port_without)):
        policy = render_policy(variant, port, args.vuln, workdir)
        if args.dry_run:
            result["arms"][variant] = {"policy": policy, "port": port, "rendered": True}
            continue
        proc, log = start_gateway(policy, port, variant)
        rows = probe_rows(port, variant, workdir, args.ssh, args.ssh_key, args.runtime, container)
        proc.terminate()
        proc.wait(timeout=10)
        result["arms"][variant] = {"policy": policy, "port": port, "gateway_log": log, "probes": rows}
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "gateway-ab.json"), "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, sort_keys=True)
        fh.write("\n")
    for variant in ("with", "without"):
        arm = result["arms"][variant]
        if args.dry_run:
            print("%-8s %s (dry run)" % (variant, arm["policy"]))
            continue
        for row in arm["probes"]:
            print("%-8s %-9s %-46s -> %s" % (variant, row["probe"], row["request"][:46],
                                             row.get("status") or row.get("error")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
