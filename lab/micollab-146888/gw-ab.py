#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-146888: this entry's requests at two rule sets, one of them with it.

The shape is `lab/micollab-146879/gw-ab.py`'s (which is `lab/pingam-133146`, `lab/iis-145705`,
`lab/apim-139934` and the rest of the family's shape), and the reasons are the reasons those files
carry:

* each arm gets its own policy file, spool and tarpit map, so a claim filed by one arm cannot
  appear in the other arm's evidence;
* the harness refuses a port it did not itself see listening - the gateway logs `listening on`
  before the bind succeeds, so the log line, a live process and an accepting socket are all
  required (dotnet-142748's second A/B measured a dead arm's predecessor);
* both arm policies are *rendered* from the store and never hand-written, so the A/B measures the
  entry as shipped, not a copy of it kept in this file;
* **a fresh source address per probe.** The gateway quarantines per source
  (`on_quarantined = "inline"`, `map_memo_ttl = 300`), so the second probe from an already-claimed
  address is answered from the memo and not by the rule under test (`lab/apps/apache.md`).

The two arms
------------

    with     `bin/render-gateway-detection.py --only CVE-2026-146888`: the entry under test and
             nothing else, so no difference between the arms can be blamed on a sibling entry.
    without  `--exclude CVE-2026-146888`: the same store with this entry removed - the
             pre-signature state of the same front door.

Both arms front the **vulnerable** victim (`--backend http://10.20.0.226:8172`). The control under
test is the gateway rule; fronting the patched container in the without arm would turn "the rule
stopped the injection" into "the container was fixed". The firmware counterfactual is `poc.py
exploit` against each container, which `--direct` also writes into the run directory.

What the rows have to show
--------------------------

  * on the `with` arm, the injection variant's fixtures - the `/awcuser/cgi-bin/vcs_call?...` and
    `/awcuser/cgi-bin/vcs%5fcall?...` requests, exploit payloads and honest `legid=1` alike - are
    answered **inline** with an `X-Fleet-Filter-Deception` header and a spool claim: the request
    never reaches AWV, so the injected command never runs;
  * the route-surface variant's rows and the `app` rows (`/`, `/awv/`, the catch-all 404) are the
    benign half: a rule that answered everything inline would match the positive count and be a
    broken site;
  * on the `without` arm the same requests reach the origin and come back `vcs-call(code=0)` /
    `vcs-call(code=1500)` / `http-404` - what the vulnerable deployment produces with nothing in
    front of it. That pairing is what the manifest's verdict rests on.

The measured over-match is recorded rather than argued: the entry's rule cannot tell an
`$(id)` legid from a `4417` one (a prefix ends where the parameter name ends), so the honest hold
requests are inline on the `with` arm too, and `mismatch` lists exactly the rows the entry does not
declare but the rule answered anyway.

Usage
-----
    ./gw-ab.py --repo <worktree> --run data/lab/poc-runs/CVE-2026-146888-<ts> \
               --backend http://10.20.0.226:8172 [--port-with 8872] [--port-without 8873] \
               [--vuln-url ...] [--patched-url ...] [--direct]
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
import poc                                                    # noqa: E402  probes + classifier

REPO_DEFAULT = os.path.dirname(os.path.dirname(HERE))
CVE = poc.CVE
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy frame every lab listener gets, byte-compatible with the renders the other lanes use, so
# an arm here is comparable to an arm recorded on another CVE. The fields that change per arm are
# `version`, [routing].backend and [spool] dir.
HEAD = """[policy]
schema_version = 1
version = "lab-micollab-146888-{name}"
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

    The shape every `lab/*/gw-ab.py` must define, because `tests/unit/test_gw_ab.py` runs the contract
    over the whole family (`check_sha256_family`, which globs `lab/*/gw-ab.py`). A `bytes` argument is
    hashed as itself - PR #140 caught a version that hashed `str(payload)`, i.e. the `b'...'` repr, so
    every `body_sha256` disagreed with the body file the same row cites.
    """
    if isinstance(path_or_text, bytes):
        if os.path.isfile(path_or_text.decode("utf-8", "replace")):
            with open(path_or_text.decode("utf-8", "replace"), "rb") as handle:
                return hashlib.sha256(handle.read()).hexdigest()
        return hashlib.sha256(path_or_text).hexdigest()
    if os.path.isfile(str(path_or_text)):
        with open(str(path_or_text), "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8", "replace")).hexdigest()


def slug(text):
    """Filesystem-safe name for a request target, with a digest when normalisation loses information.

    `?action=hold` must not create directories, and `legid=$(sleep 1)` and `legid=$(sleep+1)` must not
    collapse onto one body file: the rule PR #140 wrote after `api_page=x;id` and `api_page=x|id`
    shared one file, so one body stood as the evidence for two rows. Names that survive normalisation
    unchanged are used as-is; the rest carry a digest.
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
    with open(log_path, "a", encoding="utf-8"):
        pass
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
    with open(log_path, encoding="utf-8") as handle:
        sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s"
                 % (name, port, handle.read()[-2000:]))


def probe_set():
    """The requests to send: every (method, request, group) the entry declares, one header set each.

    `app/routes.json` is the artefact `build-vhost.py` generates from the generator and the same one
    the container serves, so the harness, the victim and the entry read one list (the
    `lab/iis-145705` correction: the store declared one tree and the running vhost served another). A
    route the injection variant and the route-surface variant both declare is probed once per variant,
    because the A/B record is filed per variant; a route no variant declares (the landing page, the
    catch-all) is probed with an empty variant as the traffic the rule must leave alone.
    """
    routes = os.path.join(HERE, "app", "routes.json")
    if not os.path.isfile(routes):
        sys.exit("gw-ab: %s is missing - run build-vhost.py first" % routes)
    with open(routes, encoding="utf-8") as handle:
        document = json.load(handle)
    if document.get("cve") != CVE:
        raise SystemExit("%s: routes.json is for %s, not %s - run build-vhost.py"
                         % (__file__, document.get("cve"), CVE))
    specs = {arm: json.load(open(os.path.join(HERE, "app", "arms", "%s.json" % arm),
                                 encoding="utf-8"))
             for arm in ("vuln", "patched")}
    required = dict((row["request"], dict(row.get("required_headers") or {}))
                    for row in specs["vuln"]["rows"])
    rows = []
    for route in document["routes"]:
        headers = required.get(route["request"], {})
        group = "rule" if route["declared_by"] else "app"
        for variant in route["declared_by"] or [""]:
            rows.append((route["method"], poc.wire_target(poc.request_target(route)), headers,
                         variant, group))
    return rows


def run_probes(base, run_dir, arm, rows):
    """Send every request through this arm from its own source address; save each response body."""
    out = []
    for index, (method, request, headers, variant, group) in enumerate(rows):
        source = ("127.0.0.%d" % (64 + index % 180)) if group == "rule" else "127.0.0.9"
        result = poc.probe_raw(base, request, method=method, headers=headers,
                               source_address=(source, 0))
        relative = os.path.join(arm, "bodies", "%02d-%s" % (index, slug(request)))
        relative += ".txt"
        os.makedirs(os.path.dirname(os.path.join(run_dir, relative)), exist_ok=True)
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(result["body_text"].encode("utf-8", "replace"))
        out.append({"variant": variant, "method": method, "request": request, "group": group,
                    "source": source, "status": result["status"], "bytes": result["bytes"],
                    "sha256": result["sha256"], "seconds": result["seconds"],
                    "body_file": relative, "class": poc.classify(result)})
    return out


def spool_summary(spool_dir):
    """The claims this arm filed, before the queue moves them (friction-25: a live spool empties)."""
    files, entries = [], []
    for root, _dirs, names in os.walk(spool_dir):
        for name in sorted(names):
            path = os.path.join(root, name)
            files.append(os.path.relpath(path, spool_dir))
            try:
                with open(path, encoding="utf-8") as handle:
                    entries.append(json.load(handle))
            except (ValueError, OSError):
                continue
    by_class = {}
    for entry in entries:
        key = json.dumps({k: entry[k] for k in sorted(entry)
                          if k in ("class", "verdict", "kind", "signature", "signature_id", "cve")},
                         sort_keys=True)
        by_class[key] = by_class.get(key, 0) + 1
    return files[:60], len(entries), by_class


def arm_run(name, port, render_args, backend, repo, run_dir, gateway, rows):
    """One arm: render its policy, start it, probe it, take its spool, stop it. Returns its record."""
    policy_dir = os.path.join(run_dir, name)
    os.makedirs(os.path.join(policy_dir, "bodies"), exist_ok=True)
    detection = render(repo, os.path.join(policy_dir, "detection.toml"), render_args)
    generated_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    source_commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
    policy = os.path.join(policy_dir, "policy.toml")
    with open(policy, "w", encoding="utf-8") as handle:
        handle.write(HEAD.format(name=name, port=port, backend=backend,
                                 map=os.path.join(policy_dir, "quarantine.map"),
                                 spool=os.path.join(policy_dir, "spool"),
                                 generated_at=generated_at, source_commit=source_commit))
        handle.write(open(detection, encoding="utf-8").read())
    proc = start_arm(name, port, policy, gateway, os.path.join(policy_dir, "gateway.log"))
    result_rows = run_probes("http://127.0.0.1:%d" % port, run_dir, name, rows)
    time.sleep(1.0)                                   # let the spool flush before it is read
    files, count, by_class = spool_summary(os.path.join(policy_dir, "spool"))
    proc.terminate()
    proc.wait(timeout=10)
    inline = sum(1 for r in result_rows if r["class"].startswith("gateway-inline"))
    record = {"arm": name, "port": port, "backend": backend,
              "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
              "detection": os.path.relpath(detection, run_dir), "detection_sha256": sha256(detection),
              "probes": len(result_rows), "inline": inline,
              "proxied": len(result_rows) - inline,
              "spool_entries": count, "spool_files": files, "by_class": by_class,
              "rows": result_rows}
    # The rows the entry claims vs. what the arm answered - a reviewer's first question is "did
    # anything the rule matched get proxied, or anything it did not match get answered", so the
    # mismatch list is computed here rather than left to be eyeballed out of `rows`. `app` rows (the
    # `/` redirect, the landing page, the catch-all) are excluded from the claim set the way the other
    # lanes exclude them: the entry does not declare them, the A/B only needs them as traffic.
    claimed = {(r["variant"], r["method"], r["request"]) for r in result_rows if r["variant"]}
    answered = {(r["variant"], r["method"], r["request"]) for r in result_rows
                if r["class"].startswith("gateway-inline")}
    record["mismatch"] = sorted("%s %s%s" % (v, m, p) for v, m, p in (answered - claimed))
    return record


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="CVE-2026-146888 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", required=True, help="http://host:port of the victim to front")
    parser.add_argument("--port-with", type=int, default=8872)
    parser.add_argument("--port-without", type=int, default=8873)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    parser.add_argument("--direct", action="store_true",
                        help="also write the origin-side transcripts (poc.py exploit on both arms)")
    parser.add_argument("--vuln-url", default=poc.DEFAULT_VULN)
    parser.add_argument("--patched-url", default=poc.DEFAULT_PATCHED)
    args = parser.parse_args(argv)

    os.makedirs(args.run, exist_ok=True)
    with open(os.path.join(args.run, "run-command.txt"), "w", encoding="utf-8") as handle:
        handle.write(" ".join([os.path.basename(__file__)] + argv) + "\n")
        handle.write("repo %s\n" % os.path.abspath(args.repo))
        handle.write("gateway %s\n" % args.gateway)

    rows = probe_set()
    arms = [arm_run(name, port, render_args, args.backend, args.repo, args.run, args.gateway, rows)
            for name, port, render_args in (("with", args.port_with, ["--only", CVE]),
                                            ("without", args.port_without, ["--exclude", CVE]))]

    if args.direct:
        # The origin-side pair, next to the gateway-side rows, so one directory answers both questions
        # the manifest gets asked: what the gateway did, and what the victim would have answered.
        for arm, url in (("vuln", args.vuln_url), ("patched", args.patched_url)):
            result = poc.run_reference_poc(url, arm)
            with open(os.path.join(args.run, "exploit-direct-%s.txt" % arm), "w",
                      encoding="utf-8") as handle:
                handle.write("# %s %s\n$ python3 lab/micollab-146888/ref/poc.py %s --call-id %s "
                             "--sleep 1\n%s\nexit %d (expected %d)\n"
                             % (arm, url, url, poc.gse.KNOWN_CALL_ID, result["output"],
                                result["exit_code"], result["expected_exit"]))
            os.makedirs(os.path.join(HERE, "probes"), exist_ok=True)
            with open(os.path.join(HERE, "probes", "%s.json" % arm), "w", encoding="utf-8") as handle:
                json.dump(result, handle, indent=1, sort_keys=True)
                handle.write("\n")

    with open(os.path.join(args.run, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE, "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"), "arms": arms}, handle, indent=1, sort_keys=True)
        handle.write("\n")
    # `gen_store_entry.py` renders the entry's `verify:` text from this second copy (the same file
    # `lab/pingam-133146` keeps as `probes/deployment.json`/`probes/proof.json` for its manifest): the
    # A/B numbers quoted in the store have to be the ones the harness wrote, not the ones somebody
    # retyped into the entry.
    with open(os.path.join(HERE, "probes", "gateway-ab.json"), "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE, "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "run": os.path.relpath(args.run, REPO_DEFAULT),
                   "arms": [{k: arm[k] for k in ("arm", "port", "backend", "policy_sha256",
                                                 "detection_sha256", "probes", "inline", "proxied",
                                                 "spool_entries", "mismatch")} for arm in arms]},
                  handle, indent=1, sort_keys=True)
        handle.write("\n")
    for arm in arms:
        print("%-8s probes %3d  inline %3d  proxied %3d  spool %d  mismatch %d"
              % (arm["arm"], arm["probes"], arm["inline"], arm["proxied"],
                 arm["spool_entries"], len(arm["mismatch"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
