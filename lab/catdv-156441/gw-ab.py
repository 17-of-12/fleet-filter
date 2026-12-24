#!/usr/bin/env python3
r"""Gateway A/B for CVE-2026-156441: this entry's requests at two rule sets, one of them with it.

The shape is the one `lab/pingam-133146/gw-ab.py` carries (the family: lab/iis-145705,
lab/apim-139934, lab/acronis-87887, lab/node-143945, ...), and the reasons are the reasons those
files carry:

* each arm gets its own policy file, spool and quarantine map, so a claim filed by one arm cannot
  appear in the other arm's evidence;
* the harness refuses a port it did not itself see listening - log line, live process and accepting
  socket all required (lab/dotnet-142748's second A/B measured a dead arm's predecessor);
* both arm policies are *rendered* from the store and never hand-written, so the A/B measures the
  entry as shipped, not a copy of it kept in this file;
* **a fresh source address per probe** - the gateway quarantines per source (`on_quarantined =
  "inline"`, `map_memo_ttl = 300`), so a second probe from an already-claimed address is answered
  from the memo and not by the rule under test (lab/apps/dlink.md records a run that read 40 rows as
  40 claims when the first row decided all 40).

The two arms
------------
    with     `bin/render-gateway-detection.py --only CVE-2026-156441`: this entry and nothing else.
    without  `--exclude CVE-2026-156441`: the same store with this entry removed - for this CVE that
             is literally "no CatDV rule at all", since CatDV is a new product in the store.

Both arms front the **vulnerable** victim (`--backend http://10.20.0.226:8188`). The control under
test is the gateway rule; fronting the patched container in the without arm would turn "the rule
stopped the account creation" into "the container was fixed". The arm counterfactual is poc.py's
per-arm run, already in the run directory.

What this A/B measures that an answer-diff does not
---------------------------------------------------
The effect of this CVE is a row in the origin's user table, so each arm answers one more question
than "what did the client see": the harness resets the origin's state (`POST /lab/reset`, the lab
control route), runs the probe set, then reads the user list back **directly from the origin**. On the
`with` arm the list is still the seed pair - the create request was answered inline and never reached
CatDV, so no account was created; on the `without` arm the same run leaves `auditcheck` in the list.
That pair is recorded as `origin_before` / `origin_after` per arm, and it is the difference between
saying "the gateway returned a 404" and saying "the attack did not happen".

Usage
-----
    ./gw-ab.py --repo <worktree> --run data/lab/poc-runs/CVE-2026-156441-<ts> \
               --backend http://10.20.0.226:8188 [--port-with 8840] [--port-without 8841]
"""
import argparse
import datetime
import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_DEFAULT = os.path.dirname(os.path.dirname(HERE))
CVE = "CVE-2026-156441"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# The policy frame every lab listener gets, byte-compatible with the renders the other lanes use, so
# an arm here is comparable to an arm recorded on another CVE. The fields that change per arm are
# `version`, [routing].backend, [spool] dir and the rendered [detection] section.
HEAD = """[policy]
schema_version = 1
version = "lab-catdv-156441-{name}"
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

ADMIN = {"Authorization": "Basic YWRtaW46Y2hhbmdlbWU="}


def sha256(path_or_text):
    """Hash a file's bytes, or a string's utf-8 bytes (friction-109: never a decoded read of binary).

    The shape every `lab/*/gw-ab.py` must define, because `tests/unit/test_gw_ab.py` runs the contract
    over the whole family (`check_sha256_family` globs `lab/*/gw-ab.py`). A `bytes` argument is hashed
    as itself; a path is hashed as the file's bytes, which is what "hash the file" means even when the
    file is CRLF or not valid UTF-8.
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
    """Filesystem-safe name for a request target, with a digest when normalisation loses information.

    `/catdv/api/9/users/` and `/catdv/api/9/usersx` must not collapse onto one body file, and a
    `?take=1` must not create a directory: names that survive normalisation unchanged are used as-is,
    the rest carry a digest (the rule the PR #140 review wrote for the same class of collision).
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
                 "running (stop it with bin/gateway-stop.sh --port %d); refusing to measure somebody "
                 "else's policy" % (name, port, port))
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


def probe(target, path, method="GET", body=None, headers=None, source_address=None, timeout=20):
    """One HTTP request, no redirect following, everything the evidence needs back as a dict.

    `http.client`, not curl: curl follows redirects and this app's `/` answers 302, so a curl probe
    would record the landing page's bytes for `/` and never show the redirect the arm table records
    (the lab/apps/apache.md lesson about normalised request targets).
    """
    scheme, _, rest = target.partition("://")
    authority = rest.split("/")[0]
    connection = (http.client.HTTPSConnection(authority, timeout=timeout, source_address=source_address)
                  if scheme == "https"
                  else http.client.HTTPConnection(authority, timeout=timeout,
                                                  source_address=source_address))
    request_headers = {"User-Agent": "ff-lab-poc/1.0 (%s)" % CVE, "Accept": "application/json"}
    request_headers.update(headers or {})
    payload = body if (body is not None and method != "GET") else None
    if payload is not None and "Content-Type" not in request_headers:
        request_headers["Content-Type"] = "application/json"
    connection.request(method, path, body=payload, headers=request_headers)
    response = connection.getresponse()
    data = response.read()
    response_headers = dict(response.getheaders())
    connection.close()
    return {"method": method, "request": path, "headers_sent": request_headers,
            "body": body, "body_sha256": hashlib.sha256((body or "").encode()).hexdigest(),
            "status": response.status, "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "headers": response_headers, "body_text": data.decode("utf-8", "replace")}


def classify(result):
    """The answer class - who answered, and with what."""
    lowered = {k.lower(): v for k, v in result["headers"].items()}
    deception = lowered.get("x-fleet-filter-deception")
    if deception:
        return "gateway-inline(%s)" % deception.split(";")[0]
    server = lowered.get("server", "")
    if server.startswith("CatDV-Server"):
        return "origin-proxy(%d)" % result["status"]
    return "other(%d)" % result["status"]


def probe_rows(lane=HERE):
    """Every request the arm table declares, deduplicated to one row per (method, path, body).

    The rows are the store's fixtures by construction (build-vhost.py writes both from one table), so
    the A/B covers the whole entry rather than the three requests someone remembered to test. `/lab/reset`
    is excluded - it is the lab control, not product surface, and sending it through an arm would make
    the arm answer for a route the entry deliberately does not claim.
    """
    with open(os.path.join(lane, "app", "arms", "vuln.json"), encoding="utf-8") as handle:
        table = json.load(handle)
    rows, seen = [], set()
    for route in table["routes"]:
        if route["path"] == "/lab/reset":
            continue
        key = (route["method"], route["path"], route["body"])
        if key in seen:
            continue
        seen.add(key)
        rows.append({"method": route["method"], "path": route["path"], "body": route["body"],
                     "headers": route.get("headers", {}),
                     "variants": route.get("variants", []),
                     "group": "exploit" if route.get("variants") else "surface"})
    return rows


def run_probes(base, run_dir, arm, rows):
    """Send every request through this arm, each from its own source address; save every response."""
    out = []
    for index, row in enumerate(rows):
        source = "127.0.0.%d" % (64 + index % 180)
        result = probe(base, row["path"], method=row["method"], body=row["body"] or None,
                       headers=row["headers"], source_address=(source, 0))
        relative = os.path.join(arm, "bodies", "%02d-%s_%s.txt"
                                % (index, slug(row["path"]), sha256(row["body"])[:8]))
        os.makedirs(os.path.dirname(os.path.join(run_dir, relative)), exist_ok=True)
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(result["body_text"].encode("utf-8", "replace"))
        out.append({"variant": ",".join(row["variants"]) or "app_surface", "method": row["method"],
                    "request": row["path"], "group": row["group"], "source": source,
                    "status": result["status"], "bytes": result["bytes"], "sha256": result["sha256"],
                    "body_file": relative, "class": classify(result),
                    "declared_variants": row["variants"]})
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


def origin_users(backend):
    """Read the user list straight from the origin - the arm's own answer, not the gateway's."""
    result = probe(backend, "/catdv/api/9/users", method="GET", headers=ADMIN)
    return {"status": result["status"], "sha256": result["sha256"],
            "body": result["body_text"], "users": json.loads(result["body_text"] or "{}")
            .get("data", [])}


def arm_run(name, port, render_args, backend, repo, run_dir, gateway):
    """One arm: render its policy, reset the origin, start, probe, take the spool, stop."""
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

    # The origin is reset before every arm so `origin_after` describes this arm's run only: a create
    # that the `with` arm prevented must not be hidden by a create the `without` arm allowed earlier.
    probe(backend, "/lab/reset", method="POST", body="")
    before = origin_users(backend)
    proc = start_arm(name, port, policy, gateway, os.path.join(policy_dir, "gateway.log"))
    try:
        rows = run_probes("http://127.0.0.1:%d" % port, run_dir, name, probe_rows())
        time.sleep(1.0)                                   # let the spool flush before it is read
        files, count, by_class = spool_summary(os.path.join(policy_dir, "spool"))
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    after = origin_users(backend)

    inline = sum(1 for r in rows if r["class"].startswith("gateway-inline"))
    claimed = {(r["variant"], r["method"], r["request"]) for r in rows if r["variant"] != "app_surface"}
    answered = {(r["variant"], r["method"], r["request"]) for r in rows
                if r["class"].startswith("gateway-inline")}
    unclaimed_proxied = sorted("%s %s%s" % (v, m, p) for v, m, p in
                               ({(r["variant"], r["method"], r["request"]) for r in rows
                                 if r["variant"] != "app_surface"} - answered))
    record = {"arm": name, "port": port, "backend": backend,
              "policy": os.path.relpath(policy, run_dir), "policy_sha256": sha256(policy),
              "detection": os.path.relpath(detection, run_dir), "detection_sha256": sha256(detection),
              "probes": len(rows), "inline": inline, "proxied": len(rows) - inline,
              "spool_entries": count, "spool_files": files, "by_class": by_class,
              "origin_before": before, "origin_after": after,
              "effect_observed_at_origin": "auditcheck" in json.dumps(after["body"]),
              "mismatch": sorted("%s %s%s" % (v, m, p) for v, m, p in (answered - claimed)),
              "declared_but_not_claimed": unclaimed_proxied,
              "rows": rows}
    with open(os.path.join(run_dir, "check-%s.txt" % name), "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write("%-6s %-28s %-30s %s %s\n" % (row["method"], row["request"],
                                                       row["variant"][:30], row["status"],
                                                       row["class"]))
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description="CVE-2026-156441 gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--run", required=True, help="run directory to fill (data/lab/poc-runs/...)")
    parser.add_argument("--backend", default="http://10.20.0.226:8188",
                        help="http://host:port of the victim to front (the vulnerable arm)")
    parser.add_argument("--port-with", type=int, default=8840)
    parser.add_argument("--port-without", type=int, default=8841)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    args = parser.parse_args(argv)

    run_dir = args.run
    os.makedirs(run_dir, exist_ok=True)
    records = [
        arm_run("with", args.port_with, ["--only", CVE], args.backend, args.repo, run_dir,
                args.gateway),
        arm_run("without", args.port_without, ["--exclude", CVE], args.backend, args.repo, run_dir,
                args.gateway),
    ]
    summary = {"cve": CVE, "run": os.path.relpath(run_dir, args.repo),
               "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
               "arms": {r["arm"]: r for r in records},
               "verdict": {
                   "with_control": ("exploit answered inline and no account created"
                                    if records[0]["inline"] and not records[0]["effect_observed_at_origin"]
                                    else "see arms: inline=%d effect=%s"
                                    % (records[0]["inline"], records[0]["effect_observed_at_origin"])),
                   "without_control": ("account created at the origin"
                                       if records[1]["effect_observed_at_origin"]
                                       else "no account created - the rule was not the only thing stopping it"),
               }}
    with open(os.path.join(run_dir, "gateway-ab.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
    print(os.path.join(run_dir, "gateway-ab.json"))
    for record in records:
        print("%-8s port=%d probes=%d inline=%d proxied=%d spool=%d origin_users=%s"
              % (record["arm"], record["port"], record["probes"], record["inline"],
                 record["proxied"], record["spool_entries"],
                 [u["name"] for u in record["origin_after"]["users"]]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
