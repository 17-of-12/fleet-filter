#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-155980: this entry's fixtures at two rule sets, one of them with it.

Structure follows lab/dlink-151073/gw-ab.py (itself the descendant of lab/iis-105519/,
lab/iis-145705/, lab/dotnet-142748/, lab/f5-145717/, lab/apim-139934/, lab/spse-130196/,
lab/acronis-87887/, lab/panos-0342/, lab/fortinet-147577/, lab/catdv-156441/), and the reasons are the
reasons those files carry:

* each arm gets its own policy file, spool and tarpit map, so a claim filed by one arm cannot show up
  in the other's evidence;
* the harness refuses a port it did not itself see listening - the gateway logs `listening on` before
  the bind succeeds, so the log line, a live process and an accepting socket are all required
  (dotnet-142748's second A/B measured a dead arm's predecessor);
* both arm policies are *rendered* from the store and never hand-written, so the A/B tests the entry as
  shipped and not a copy of it;
* **a fresh source address per probe** is what those lanes do to escape the quarantine map
  (`on_quarantined = "inline"`, `map_memo_ttl = 300`). This host's gateway binds 127.0.0.1, so every
  probe in a run shares one source address and the *first* claim decides the rest: which is why the
  `with` arm's rows are read as one statement about the whole fixture set rather than as 30 independent
  claims, and why the run directory keeps every response body. `lab/apps/trendnet.md` records this as
  the difference between this host's single-listener setup and the multi-homed lanes.

The two arms
------------

    with     `bin/render-gateway-detection.py --only CVE-2026-155980`: the entry under test and nothing
             else, so no difference between the arms can be blamed on a sibling entry.
    without  `--exclude CVE-2026-155980`: the same store with this entry removed. The store's other
             entries cover D-Link, IIS, .NET, SharePoint, F5, APIM, Acronis, Drupal, GeoServer, PAN-OS,
             php, Apache and the rest, none of which match `/json/ezmesh_connect.lua`, so the without
             arm is the pre-signature state of the same front door.

Both arms front the **vulnerable** victim: the control under test is the gateway rule, and putting the
patched container behind the without-arm would turn "the rule stopped it" into "the container was
fixed". The direct pair (poc.py check/exploit on both arms) carries the firmware counterfactual; this
script carries the gateway's.

What the two sets of rows have to show
--------------------------------------

  * on the `with` arm, the tier-1 fixtures (the `?dpp_info=<value>` URIs of `ezmesh_dpp_info_query` and
    the `dpp_info=` bodies of `ezmesh_dpp_info_body`) are answered **inline** with an
    `X-Fleet-Filter-Deception: vulnerable` header and a spool claim, while the tier-2 fixtures (`/`,
    `/index.html`, `/json/ezmesh_status.lua` - what `ezmesh_connect_surface` claims) are **proxied**:
    the benign control, which is what stops "the rule broke the site" from being the explanation for the
    tier-1 rows;
  * on the `without` arm the same fixtures reach the origin and come back as `origin-200` with the
    victim's own JSON answer, whose `command_stdout` field carries the output the injected command
    produced. That is the statement that the effect being prevented is the one the CVE describes: on the
    with arm the command never runs, because the request never reaches `ezmesh_connect.lua`.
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

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import poc                                                    # noqa: E402  shared classifier + probes

REPO_DEFAULT = os.path.dirname(os.path.dirname(HERE))
CVE = "CVE-2026-155980"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

HEAD = """[policy]
schema_version = 1
version = "lab-trendnet-155980-{name}"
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
    """Hash a file's bytes, or a string's utf-8 bytes (friction-109: never a decoded read of binary).

    PR #140 review: a `bytes` argument used to fall through to the `str(...)` branch, so it hashed
    the *repr* (`b'...'`) instead of the payload, and every `body_sha256` written from a response
    disagreed with the body file the same row cites (the response is bytes at the `sha256(payload)`
    call site below). Bytes are now hashed as themselves; `str()` remains only for paths and text.
    """
    if isinstance(path_or_text, bytes):
        if os.path.isfile(path_or_text):
            with open(path_or_text, "rb") as handle:
                return hashlib.sha256(handle.read()).hexdigest()
        return hashlib.sha256(path_or_text).hexdigest()
    if os.path.isfile(str(path_or_text)):
        with open(path_or_text, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8", "replace")).hexdigest()


def slug(text):
    """Filesystem-safe name for a request target.

    PR #140 review: the old one-liner normalised and truncated without recording what it folded
    away, so `api_page=x;id` and `api_page=x|id` both produced `..._api_page_x_id` and one body
    file stood as the evidence for two different payloads (38 rows per arm cited 37 paths). When
    normalisation or the 80-character cap loses information the name now carries a digest of the
    target, so two targets that flatten alike still write two files.
    """
    flat = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    if flat == text and len(text) <= 80:
        return flat
    return "%s_%s" % (flat[:71], hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()[:8])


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
        sys.exit("gw-ab: %s: 127.0.0.1:%d is already accepting - an arm from an earlier run is still "
                 "running (kill it or pass --port-%s); refusing to measure somebody else's policy"
                 % (name, port, name.lower()))
    for candidate in (gateway, "/home/operator/.cache/fleet-filter-gateway/target/release/"
                             "fleet-filter-gateway"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            gateway = candidate
            break
    else:
        sys.exit("gw-ab: no executable gateway at %s (build it with bin/build-gateway.sh)" % gateway)
    with open(log_path, "a") as handle:
        handle.flush()
    proc = subprocess.Popen([gateway, "--policy", policy_path],
                            stdout=open(log_path, "ab"), stderr=subprocess.STDOUT)
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if accepting(port) and os.path.getsize(log_path) > 0:
            time.sleep(0.3)
            return proc
        time.sleep(0.2)
    with open(log_path) as handle:
        sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s"
                 % (name, port, handle.read()[-2000:]))


def run_probes(base, run_dir, arm, rows_by_group):
    """Send every declared probe through this arm, save each body, return the row records."""
    rows = []
    for method, target, body in poc.store_probes():
        group = "control"
        for candidate in rows_by_group:
            if any(probe == (method, target, body) for probe in rows_by_group[candidate]):
                group = candidate
        status, headers, payload = poc.ask(base, method, target, body)
        relative = os.path.join(arm, "bodies", "%s_%s%s" % (method, slug(target),
                                                             ("_" + sha256(body)[:8]) if body else ""))
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(payload)
        rows.append({"method": method, "request": target, "body": body, "group": group,
                     "status": status, "body_sha256": sha256(payload),
                     "body_file": relative, "class": poc.classify(status, headers, payload)})
    return rows


def spool_summary(spool_dir):
    files = []
    entries = []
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
        key = json.dumps({k: entry[k] for k in sorted(entry) if k in ("class", "verdict", "kind",
                                                                      "signature", "signature_id")},
                         sort_keys=True)
        by_class[key] = by_class.get(key, 0) + 1
    return files[:40], len(entries), by_class


def arm_run(name, port, render_args, backend, repo, run_dir, gateway, probe_groups):
    policy_dir = os.path.join(run_dir, name)
    os.makedirs(policy_dir, exist_ok=True)
    # `bodies/` belongs to the arm and run_probes writes into it; creating only policy_dir was enough
    # for the lanes that let the caller pre-create the tree, and a FileNotFoundError on the first probe
    # for one that does not.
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
    proc = start_arm(name, port, policy, gateway, os.path.join(policy_dir, "gateway.log"))
    base = "http://127.0.0.1:%d" % port
    rows = run_probes(base, run_dir, name, probe_groups)
    time.sleep(1.0)                                   # let the spool flush before it is read
    files, count, by_class = spool_summary(os.path.join(policy_dir, "spool"))
    proc.terminate()
    proc.wait(timeout=10)
    return {"arm": name, "port": port, "backend": backend,
            "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
            "detection_sha256": sha256(detection), "probes": len(rows),
            "inline": sum(1 for r in rows if r["class"].startswith("gateway-inline")),
            "proxied": sum(1 for r in rows if r["class"].startswith("origin-")),
            "not_the_vhost_answer": sum(1 for r in rows if r["class"] == "not-the-vhost-answer"),
            "spool_entries": count, "spool_files": files, "by_class": by_class,
            "rows": rows}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="CVE-2026-155980 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", required=True, help="http://host:port of the victim to front")
    parser.add_argument("--port-with", type=int, default=8834)
    parser.add_argument("--port-without", type=int, default=8835)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    parser.add_argument("--direct", action="store_true",
                        help="also write check-/exploit-direct- transcripts for both arms from poc.py")
    args = parser.parse_args(argv)

    os.makedirs(args.run, exist_ok=True)
    with open(os.path.join(args.run, "run-command.txt"), "w", encoding="utf-8") as handle:
        handle.write(" ".join([os.path.basename(__file__)] + argv) + "\n")
        handle.write("repo %s\n" % os.path.abspath(args.repo))
        handle.write("gateway %s\n" % args.gateway)

    # The fixture groups come from the entry through poc.probe_groups(), so the rows in arms.json carry
    # the same groups tests/unit/test_signatures.py asserts on (63030's rule: one list, two consumers).
    groups = poc.probe_groups()

    arms = []
    for name, port, render_args in (("with", args.port_with, ["--only", CVE]),
                                    ("without", args.port_without, ["--exclude", CVE])):
        arms.append(arm_run(name, port, render_args, args.backend, args.repo, args.run, args.gateway,
                            groups))
    if args.direct:
        # The origin-side pair, written next to the gateway-side rows so one directory answers both
        # questions the manifest is asked: what the gateway did, and what the victim would have done.
        for arm in ("vuln", "patched"):
            text, _problems = poc.check(arm, poc.DEFAULT_URL[arm])
            with open(os.path.join(args.run, "check-%s.txt" % arm), "w", encoding="utf-8") as handle:
                handle.write(text)
            with open(os.path.join(args.run, "exploit-direct-%s.txt" % arm), "w",
                      encoding="utf-8") as handle:
                handle.write(poc.exploit(arm, poc.DEFAULT_URL[arm]))
    with open(os.path.join(args.run, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE, "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"), "arms": arms}, handle, indent=1, sort_keys=True)
        handle.write("\n")
    for arm in arms:
        print("%-8s probes %3d  inline %3d  proxied %3d  not-the-vhost-answer %d  spool %d"
              % (arm["arm"], arm["probes"], arm["inline"], arm["proxied"],
                 arm["not_the_vhost_answer"], arm["spool_entries"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
