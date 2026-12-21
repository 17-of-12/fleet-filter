#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-151754: this entry's fixtures at two rule sets, one of them with it.

Structure follows lab/dlink-151073/gw-ab.py (itself a clone of lab/iis-145705/, lab/acronis-87887/,
lab/panos-0342/, lab/micollab-146888/ and the rest of that family), and the reasons are the reasons
those files carry:

* each arm gets its own policy file, spool and tarpit map, so a claim filed by one arm cannot show up
  in the other's evidence;
* the harness refuses a port it did not itself see listening - the gateway logs `listening on` before
  the bind succeeds, so the log line, a live process and an accepting socket are all required
  (dotnet-142748's second A/B measured a dead arm's predecessor);
* both arm policies are *rendered* from the store and never hand-written, so the A/B tests the entry as
  shipped and not a copy of it;
* **a fresh source address per probe** (poc.bind_source_for / `curl --interface`), because the gateway
  memoises the quarantined peer for `map_memo_ttl = 300`: probe the endpoint once and every later
  request from the same address is answered from the memo, which is how a lane ends up reporting 14
  inline answers where the rule answered one (lab/apps/php.md, `lab/micollab-146888/gw-ab.py`).
  On this host the listeners bind 127.0.0.0/8, so the harness burns a distinct loopback address per
  probe exactly as the multi-homed lanes do.

The two arms
------------

    with     `bin/render-gateway-detection.py --only CVE-2026-151754`: the entry under test and nothing
             else, so no difference between the arms can be blamed on a sibling entry.
    without  `--exclude CVE-2026-151754`: the same store with this entry removed - the pre-signature
             state of the same front door.

Both arms front the **vulnerable** victim: the control under test is the gateway rule, and putting the
patched container behind the without-arm would turn "the rule stopped it" into "the container was
fixed". The direct pair (`poc.py run --arm vuln|patched`) carries the firmware counterfactual; this
script carries the gateway's.

What the two sets of rows have to show
--------------------------------------

  * on the `with` arm, every `/cgi-mod/mailq.cgi...` fixture - the honest mailids and the payloads - is
    answered **inline** (the route variant claims the whole endpoint, and the payload variant claims the
    injection spellings), while `/`, `/cgi-mod/index.cgi` and `/favicon.ico` are **proxied** and come
    back with the victim's own body: that is the benign control, the reason "the rule answered
    everything" is not the explanation for the claimed rows;
  * on the `without` arm the same fixtures reach the origin, so the payload rows return the vuln arm's
    answer with `uid=0(root)` inside the `cat:` error - the effect the rule prevents - and the spool is
    empty, which is the statement that the claim came from this entry and not from the listener.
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
import poc                                                    # noqa: E402  shared probes + classifier

REPO_DEFAULT = os.path.dirname(os.path.dirname(HERE))
CVE = poc.CVE
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

HEAD = """[policy]
schema_version = 1
version = "lab-barracuda-151754-{name}"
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

    Same contract lab/iis-145705/gw-ab.py pins in tests/unit/test_gw_ab.py: bytes hash as themselves,
    a path hashes the file's bytes, anything else hashes its utf-8 encoding.
    """
    if isinstance(path_or_text, (bytes, bytearray)):
        return hashlib.sha256(bytes(path_or_text)).hexdigest()
    if os.path.isfile(str(path_or_text)):
        with open(str(path_or_text), "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8", "replace")).hexdigest()


def slug(text):
    """Filesystem-safe name for a request target; if folding loses information the name says so.

    lab/iis-145705's PR #140 review: normalising and truncating without recording what was folded away
    let one body file stand as the evidence for two different payloads, so a name built from a folded
    or truncated target carries a digest of the original.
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


def start_arm(name, port, policy_path, gateway, log_path):
    """Start one gateway on `port`; believe it is up only when log, process and socket agree."""
    if accepting(port):
        sys.exit("gw-ab: %s: 127.0.0.1:%d is already accepting - an arm from an earlier run is still "
                 "running (stop it with bin/gateway-stop.sh --port %d); refusing to measure somebody "
                 "else's policy" % (name, port, port))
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


def run_probes(base, run_dir, arm_name, rows_by_variant):
    """Send every declared probe through this arm, save each body, return the row records.

    The rows come from `poc.DECLARED_ROWS`, i.e. the same table the store entry and the arm specs are
    rendered from - the A/B measures the entry, not a hand-written list that can flatter it.
    """
    rows = []
    for index, entry in enumerate(poc.DECLARED_ROWS):
        variant = ", ".join(entry["declared_by"]) or "app-surface"
        result = poc.ask(base, entry["method"], entry["request"], index=index)
        relative = os.path.join(arm_name, "bodies", "%s_%s" % (entry["method"], slug(entry["request"])))
        os.makedirs(os.path.dirname(os.path.join(run_dir, relative)), exist_ok=True)
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(result["body"].encode("utf-8", "replace"))
        rows.append({"method": entry["method"], "request": entry["request"], "kind": entry["kind"],
                     "variant": variant, "status": result["status"], "ms": result["ms"],
                     "bytes": len(result["body"]), "body_sha256": sha256(result["body"]),
                     "body_file": relative, "class": result["class"], "error": result["error"]})
    return rows


def spool_summary(spool_dir):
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
    by_key = {}
    for entry in entries:
        key = json.dumps({k: entry[k] for k in sorted(entry)
                          if k in ("class", "verdict", "kind", "signature", "signature_id",
                                   "claim_key", "prefix", "marker")}, sort_keys=True)
        by_key[key] = by_key.get(key, 0) + 1
    return files[:60], len(entries), by_key


def answer_set_error(arm_name, rows):
    """The pinned check: an arm whose rows are all missing answered nothing and must not be reported."""
    if not rows:
        return "%s: no rows" % arm_name
    if all(not row["status"] for row in rows):
        return "%s: %d/%d rows had no response" % (arm_name, len(rows), len(rows))
    return None


def row_line(entry, result):
    """The pinned row format: the deception header is only shown for gateway-inline classes."""
    from_line = poc.row_line({"method": entry["method"], "target": entry["request"],
                              "kind": entry["kind"], "variant": ", ".join(entry["declared_by"])},
                             result)
    return from_line


def arm_run(name, port, render_args, backend, repo, run_dir, gateway):
    policy_dir = os.path.join(run_dir, name)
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
    rows = run_probes(base, run_dir, name, None)
    error = answer_set_error(name, rows)
    if error:
        proc.terminate()
        proc.wait(timeout=10)
        sys.exit("gw-ab: %s" % error)
    time.sleep(1.0)                                   # let the spool flush before it is read
    files, count, by_key = spool_summary(os.path.join(policy_dir, "spool"))
    proc.terminate()
    proc.wait(timeout=10)
    return {"arm": name, "port": port, "backend": backend,
            "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
            "detection_sha256": sha256(detection), "probes": len(rows),
            "inline": sum(1 for r in rows if r["class"].startswith("gateway-inline")),
            "proxied": sum(1 for r in rows if r["class"].startswith("origin-")),
            "not_the_vhost_answer": sum(1 for r in rows if r["class"] == "not-the-vhost-answer"),
            "spool_entries": count, "spool_files": files, "by_key": by_key, "rows": rows}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="CVE-2026-151754 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", required=True, help="http://host:port of the victim to front")
    parser.add_argument("--port-with", type=int, default=8874)
    parser.add_argument("--port-without", type=int, default=8875)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    parser.add_argument("--direct", action="store_true",
                        help="also write check-/exploit-direct transcripts for both arms from poc.py")
    args = parser.parse_args(argv)

    os.makedirs(args.run, exist_ok=True)
    with open(os.path.join(args.run, "run-command.txt"), "w", encoding="utf-8") as handle:
        handle.write(" ".join([os.path.basename(__file__)] + argv) + "\n")
        handle.write("repo %s\n" % os.path.abspath(args.repo))
        handle.write("gateway %s\n" % args.gateway)

    arms = []
    for name, port, render_args in (("with", args.port_with, ["--only", CVE]),
                                    ("without", args.port_without, ["--exclude", CVE])):
        arms.append(arm_run(name, port, render_args, args.backend, args.repo, args.run, args.gateway))
    if args.direct:
        # The origin-side pair, written next to the gateway-side rows so one directory answers both
        # questions the manifest is asked: what the gateway did, and what the victim would have done.
        for arm in ("vuln", "patched"):
            text, _problems = poc.check(arm)
            with open(os.path.join(args.run, "check-%s.txt" % arm), "w", encoding="utf-8") as handle:
                handle.write(text)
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
