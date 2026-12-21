#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-154269: this entry's requests at two rule sets, one of them with it.

The shape is `lab/micollab-146888/gw-ab.py`'s (itself `lab/pingam-133146`, `lab/iis-145705`,
`lab/apim-139934` and the rest of the family's shape), and the reasons are the reasons those files
carry: each arm gets its own policy file, spool and tarpit map, so a claim filed by one arm cannot
appear in the other arm's evidence; the harness refuses a port it did not itself see listening (the
gateway logs `listening on` before the bind succeeds, so the log line, a live process and an
accepting socket are all required - dotnet-142748's second A/B measured a dead arm's predecessor);
both arm policies are *rendered* from the store and never hand-written, so the A/B measures the
entry as shipped; and **a fresh source address per rule row**, because the gateway quarantines per
source (`on_quarantined = "inline"`, `map_memo_ttl = 300`), so the second probe from an
already-claimed address is answered from the memo and not by the rule under test.

What this lane changes about the shape, and why
----------------------------------------------

Neither Drupal lane has ever had a `gw-ab.py`: `lab/drupal-132165` ships only README/conf/poc/provision
and `lab/drupal-136716` only conf/poc/provision, and the CVE-2026-136716 run preserved its harness as
a copy inside `data/lab/poc-runs/CVE-2026-136716-20261129T002847Z/gw-ab.py`. A synthetic victim
(`lab/micollab-146888`) can read its probe set from `app/routes.json`, which `build-vhost.py`
generates from the generator that also built the container. A real Drupal site has no such file - the
routes are Drupal's own - so this harness reads the lane's measured route matrix
(`probes/route-matrix.json`, 41 paths per arm) and asks the store, per path, which variant declares
it (`poc.declared_by`). That is the same single-list rule `lab/iis-145705` records as a correction:
the store must not claim a tree the running victim does not serve, and the way to keep them honest is
for both to read one file.

The two arms
------------

    with     `bin/render-gateway-detection.py --only CVE-2026-154269`: the entry under test and
             nothing else, so no difference between the arms can be blamed on a sibling entry.
    without  `--exclude CVE-2026-154269`: the same store with this entry removed - the
             pre-signature state of the same front door.

Both arms front the **vulnerable** container (`--backend http://10.20.0.226:8176`), the same
argument `lab/drupal-136716` and `lab/micollab-146888` make: the control under test is the gateway
rule, and fronting the patched container in the without arm would turn "the rule stopped the read"
into "the container was fixed". The container-side pair - what the vendor's fix did to the response -
is `--direct`, which runs the vendored reference PoC against both containers and writes both
transcripts next to the gateway-side rows.

What the rows have to show
--------------------------

  * on the `with` arm, every path the tier-[1, 2] variant `jsonapi_collection_and_item` declares is
    answered **inline** with an `X-Fleet-Filter-Deception` header and a spool claim - the collection
    read that discloses `meta.omitted` never reaches the module, which is the half of "fails through
    the control" the manifest needs;
  * the tier-[2] variant's rows (`/jsonapi`, `/JsonApi`, `/%6aSONAPI`, `/index.php/jsonapi`,
    `//jsonapi`) and the undeclared rows (`/`, `/api`, `/jsonapi/node/page`,
    `/jsonapi/./node/article`, `///jsonapi/node/article`) are the benign half, proxied with the
    victim's own bytes. A rule that answered the entrypoint inline too would match the positive count
    and be a broken site - the reason that variant is `generic_slow` at tier 2 (`lab/dlink-151073`,
    `lab/micollab-146888:awv_vhost_route_surface`);
  * on the `without` arm the same 41 requests reach the origin and come back with the vulnerable
    build's answers, `meta.omitted` included. That pairing is what the verdict rests on.

Usage
-----
    ./gw-ab.py --repo <worktree> --run data/lab/poc-runs/CVE-2026-154269-<ts> \
               --backend http://10.20.0.226:8176 [--port-with 8876] [--port-without 8877] \
               [--vuln-url ...] [--patched-url ...] [--direct] [--no-lane-probes]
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
version = "lab-drupal-154269-{name}"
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

    `?page[limit]=50` must not create directories, and `/jsonapi/user/user` reached as
    `/JsonApi/user/user` must not collapse onto the lowercase row's body file: the rule PR #140 wrote
    after `api_page=x;id` and `api_page=x|id` shared one file, so one body stood as the evidence for
    two rows. Names that survive normalisation unchanged are used as-is; the rest carry a digest.
    """
    flat = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    if flat == text and len(text) <= 80:
        return flat
    return "%s_%s" % (flat[:71], hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()[:8])


def probe_source(index, group):
    """The client address for one probe: a real four-octet loopback, unique per rule row.

    friction-107: a harness that built sources from the five-octet template `127.0.0.%d.%d` made every
    curl die with `(45) Could not bind to 127.0.0.2.2` while the run still reported `inline 0,
    proxied 42, leaks 0` and exited 0. `http.client` raises instead of silently skipping, but the
    four-octet form is what the family uses and what `tests/unit/test_gw_ab.py` pins.
    """
    return "127.0.0.9" if group != "rule" else "127.0.%d.%d" % (64 + index // 180, index % 180 + 1)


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
    try:
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            if accepting(port) and os.path.getsize(log_path) > 0:
                time.sleep(0.3)
                return proc
            time.sleep(0.2)
    except Exception:
        proc.terminate()
        proc.wait(timeout=10)
        raise
    with open(log_path, encoding="utf-8") as handle:
        tail = handle.read()[-2000:]
    proc.terminate()
    proc.wait(timeout=10)
    sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s" % (name, port, tail))


def probe_set():
    """The requests to send: every path the lane measured, once per variant that declares it.

    `poc.known_routes()` is the recorded matrix of the *vulnerable* container's answers
    (`probes/route-matrix.json`), and `poc.declared_by(path)` asks the store the same question the
    entry's `uri_regex` answers, so the probe set cannot drift from the entry that is being rendered
    into the arm policy. A path no variant declares is probed with an empty variant - the traffic the
    rule must leave alone - and is given the shared `app` source so it cannot be mistaken for a
    claimed address.
    """
    routes = os.path.join(HERE, "probes", "route-matrix.json")
    if not os.path.isfile(routes):
        sys.exit("gw-ab: %s is missing - the measured route matrix is this lane's route set" % routes)
    with open(routes, encoding="utf-8") as handle:
        matrix = json.load(handle)
    rows = []
    for record in matrix["vuln"]:
        target = record["path"]
        headers = {"Accept": "*/*"}
        for variant in poc.declared_by(target) or [""]:
            rows.append(("GET", target, headers, variant, "rule" if variant else "app"))
    if not rows:
        sys.exit("gw-ab: %s declares no path that %s measured - nothing to A/B" % (routes, CVE))
    return rows


def answer_set_error(rows):
    """Refuse an arm whose rows carry no answers (friction-107's silent-zero class of failure).

    A run where every probe came back with status 0 used to be published as `inline 0, proxied 42,
    leaks 0` with exit 0; the harness now refuses it in `run_arm`, which is where lab/iis-145705 pins
    the behaviour.
    """
    if not rows:
        return "no probe rows were produced"
    dead = [r for r in rows if not r["status"]]
    if len(dead) == len(rows):
        return "every probe answered status 0 (%d rows): the arm never answered anything" % len(dead)
    return ""


def run_probes(base, run_dir, arm, rows):
    """Send every request through this arm from its own source address; save each response body."""
    out = []
    for index, (method, request, headers, variant, group) in enumerate(rows):
        source = probe_source(index, group)
        result = poc.probe_raw(base, request, method=method, headers=headers,
                               source_address=(source, 0))
        relative = os.path.join(arm, "bodies", "%02d-%s.txt" % (index, slug(request)))
        os.makedirs(os.path.dirname(os.path.join(run_dir, relative)), exist_ok=True)
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(result["body_text"].encode("utf-8", "replace"))
        out.append({"variant": variant, "method": method, "request": request, "group": group,
                    "source": source, "status": result["status"], "bytes": result["bytes"],
                    "sha256": result["sha256"], "seconds": result["seconds"],
                    "body_file": relative, "class": poc.classify(result),
                    "jsonapi": poc.jsonapi_facts(result)})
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


def arm_run(name, port, render_args, backend, repo, run_dir, gateway, rows, source_commit=None):
    """One arm: render its policy, start it, probe it, take its spool, stop it. Returns its record."""
    policy_dir = os.path.join(run_dir, name)
    os.makedirs(os.path.join(policy_dir, "bodies"), exist_ok=True)
    detection = render(repo, os.path.join(policy_dir, "detection.toml"), render_args)
    generated_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    source_commit = source_commit or subprocess.run(
        ["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    policy = os.path.join(policy_dir, "policy.toml")
    with open(policy, "w", encoding="utf-8") as handle:
        handle.write(HEAD.format(name=name, port=port, backend=backend,
                                 map=os.path.join(policy_dir, "quarantine.map"),
                                 spool=os.path.join(policy_dir, "spool"),
                                 generated_at=generated_at, source_commit=source_commit))
        handle.write(open(detection, encoding="utf-8").read())
    proc = start_arm(name, port, policy, gateway, os.path.join(policy_dir, "gateway.log"))
    try:
        result_rows = run_probes("http://127.0.0.1:%d" % port, run_dir, name, rows)
        error = answer_set_error(result_rows)
        if error:
            raise SystemExit("gw-ab: %s arm produced no usable answers: %s" % (name, error))
        time.sleep(1.0)                               # let the spool flush before it is read
        files, count, by_class = spool_summary(os.path.join(policy_dir, "spool"))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:                               # noqa: BLE001 - a stuck child must not leak
            proc.kill()
            proc.wait(timeout=10)
    inline = sum(1 for r in result_rows if r["class"].startswith("gateway-inline"))
    record = {"arm": name, "port": port, "backend": backend,
              "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
              "detection": os.path.relpath(detection, run_dir), "detection_sha256": sha256(detection),
              "probes": len(result_rows), "inline": inline,
              "proxied": len(result_rows) - inline,
              "inline_by_variant": {},
              "spool_entries": count, "spool_files": files, "by_class": by_class,
              "rows": result_rows}
    for row in result_rows:
        if row["class"].startswith("gateway-inline"):
            key = row["variant"] or "(undeclared)"
            record["inline_by_variant"][key] = record["inline_by_variant"].get(key, 0) + 1
    # The rows the entry claims vs. what the arm answered - a reviewer's first question is "did
    # anything the rule matched get proxied, or anything it did not match get answered", so the
    # mismatch list is computed here rather than left to be eyeballed out of `rows`. `app` rows (the
    # landing page, the 404s) are excluded from the claim set the way the other lanes exclude them.
    claimed = {(r["variant"], r["method"], r["request"]) for r in result_rows if r["variant"]}
    answered = {(r["variant"], r["method"], r["request"]) for r in result_rows
                if r["class"].startswith("gateway-inline")}
    record["mismatch"] = sorted("%s %s%s" % (v, m, p) for v, m, p in (answered - claimed))
    # The other half of the same question: a declared row the rule did NOT answer inline on the arm
    # where it is enforced (the failure mode lab/drupal-136716 records as the dot-segment spelling
    # that was proxied although the store declared it).
    if name == "with":
        enforced = {(v, m, p) for (v, m, p) in claimed if v != "jsonapi_base_document"}
        record["unanswered"] = sorted("%s %s%s" % (v, m, p) for v, m, p in (enforced - answered))
    return record


def write_direct(run_dir, repo, vuln_url, patched_url):
    """The container-side transcripts: the vendored reference PoC against each arm, verbatim.

    The gateway A/B answers "did the rule stop the read"; these two files answer "is the container the
    vulnerable one and is the fixed one actually fixed", which is the pair `bin/exploit-upstream.py`
    wants cited. The exit code comes from the completed process, never from a pipe (lab/apps/drupal.md:
    the same patched-arm command read `exit=0` through `| tee` and 2 without one).
    """
    commands = []
    for arm, url in (("vuln", vuln_url), ("patched", patched_url)):
        result = poc.run_reference_poc(url, arm)
        text = ("# %s %s\n$ python3 lab/drupal-154269/ref/poc.py %s --value FleetLabVisibleTag "
                "--value FleetLabHiddenTag --omitted\n%s\nexit %d (expected %d)\n"
                % (arm, url, url, result["output"], result["exit_code"], result["expected_exit"]))
        with open(os.path.join(run_dir, "exploit-direct-%s.txt" % arm), "w",
                  encoding="utf-8") as handle:
            handle.write(text)
        commands.append("python3 %s/poc.py check --arm %s" % (os.path.join(repo, "lab", "drupal-154269"),
                                                              arm))
    with open(os.path.join(run_dir, "run-direct.sh"), "w", encoding="utf-8") as handle:
        handle.write("#!/bin/sh\n# the container-side commands whose transcripts this run directory holds\n")
        for command in commands:
            handle.write("%s\n" % command)
        handle.write("python3 %s/ref/poc.py %s --value FleetLabVisibleTag --value "
                     "FleetLabHiddenTag --omitted\n" % (os.path.join(repo, "lab", "drupal-154269"),
                                                        vuln_url))
        handle.write("python3 %s/ref/poc.py %s --value FleetLabVisibleTag --value "
                     "FleetLabHiddenTag --omitted\n" % (os.path.join(repo, "lab", "drupal-154269"),
                                                        patched_url))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(description="CVE-2026-154269 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", required=True, help="http://host:port of the victim to front")
    parser.add_argument("--port-with", type=int, default=8876)
    parser.add_argument("--port-without", type=int, default=8877)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    parser.add_argument("--source-commit", default=None,
                        help="commit to name in the arm policies; default: git HEAD of --repo")
    parser.add_argument("--direct", action="store_true",
                        help="also write the origin-side transcripts (ref/poc.py on both containers)")
    parser.add_argument("--vuln-url", default=poc.DEFAULT_VULN)
    parser.add_argument("--patched-url", default=poc.DEFAULT_PATCHED)
    args = parser.parse_args(argv)

    os.makedirs(args.run, exist_ok=True)
    with open(os.path.join(args.run, "run-command.txt"), "w", encoding="utf-8") as handle:
        handle.write(" ".join([os.path.basename(__file__)] + argv) + "\n")
        handle.write("repo %s\n" % os.path.abspath(args.repo))
        handle.write("gateway %s\n" % args.gateway)

    rows = probe_set()
    arms = [arm_run(name, port, render_args, args.backend, args.repo, args.run, args.gateway, rows,
                    args.source_commit)
            for name, port, render_args in (("with", args.port_with, ["--only", CVE]),
                                            ("without", args.port_without, ["--exclude", CVE]))]

    if args.direct:
        write_direct(args.run, args.repo, args.vuln_url, args.patched_url)

    with open(os.path.join(args.run, "arms.json"), "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE, "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"), "arms": arms}, handle, indent=1, sort_keys=True)
        handle.write("\n")
    # The store's `verify:` text and the manifest quote the numbers from this second copy, the way
    # `lab/micollab-146888` and `lab/pingam-133146` do: the A/B numbers quoted in the entry have to be
    # the ones the harness wrote, not the ones somebody retyped into it.
    lane_copy = os.path.join(HERE, "probes", "gateway-ab.json")
    os.makedirs(os.path.dirname(lane_copy), exist_ok=True)
    with open(lane_copy, "w", encoding="utf-8") as handle:
        json.dump({"cve": CVE, "generated": datetime.datetime.now(datetime.timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "run": os.path.relpath(args.run, REPO_DEFAULT),
                   "arms": [{k: arm[k] for k in ("arm", "port", "backend", "policy_sha256",
                                                 "detection_sha256", "probes", "inline", "proxied",
                                                 "inline_by_variant", "spool_entries", "mismatch",
                                                 "unanswered")
                             if k in arm} for arm in arms]},
                  handle, indent=1, sort_keys=True)
        handle.write("\n")
    for arm in arms:
        print("%-8s probes %3d  inline %3d  proxied %3d  spool %d  mismatch %d  unanswered %d"
              % (arm["arm"], arm["probes"], arm["inline"], arm["proxied"],
                 arm["spool_entries"], len(arm["mismatch"]), len(arm.get("unanswered", []))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
