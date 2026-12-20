#!/usr/bin/env python3
"""Gateway A/B for CVE-2026-151070: the same victim behind a gateway that carries this entry and one that does not.

Why two arms and not one
------------------------
`poc.py` answers the victim question - does the 8.4.26 arm escape `%81%27` as `815c27` and the 8.4.29
arm as `5c815c27`. That half is the counterfactual and needs no gateway. The gateway question is
different: when a request the entry claims arrives, does the control answer it from the signature
instead of proxying it, and does a request the entry does not claim still reach the origin? One process
cannot show both, because with the entry installed every answer is the entry's answer. So this starts
two gateways on two ports from one policy source:

    with      bin/render-gateway-detection.py --only CVE-2026-151070
    without   bin/render-gateway-detection.py --exclude CVE-2026-151070

and sends every fixture the entry declares through each - the same list `tests/unit/test_signatures.py`
asserts on, read through `gen_store_entry.collect()`, so the A/B cannot silently test a different set
than the store advertises. Anything else is a different claim: measuring the deployed policy would mix
in 125 other signatures and an experiment that changes the policy under test cannot credit its own
result. Ports are 8865/8866, the pair after lab/php-151056's 8863/8864; `start_arm` refuses a port that
is already answering rather than measuring somebody else's policy.

What it writes (into the lane's run directory, the same one `poc.py` captured into)
-----------------------------------------------------------------------------------
    <run>/<arm>/policy.toml         the rendered policy the arm ran (its sha256 is in arms.json)
    <run>/<arm>/detection.toml      the rendered `[detection]` section on its own
    <run>/<arm>/gateway.log         that process's own log
    <run>/<arm>/spool/              the claims it filed, read before anything drains them
    <run>/<arm>/bodies/<...>        every response body, one file per row, hashed in arms.json
    <run>/arms.json                 one row per probe per arm: request, status, class, body sha256
    <run>/run-command.txt           the exact invocation, so the run is reproducible (friction-109)

The body files and the hashes are the part a reviewer can re-derive; everything else is a claim about
them. `--direct` additionally runs `poc.py` against the live containers and files the transcripts as
`check-vuln.txt` / `check-patched.txt`, so one directory answers both questions.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_store_entry                                              # noqa: E402  fixtures, store paths, .env

REPO_DEFAULT = os.path.dirname(os.path.dirname(HERE))
CVE = "CVE-2026-151070"
LAB_APP = "php-151070"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")
ORIGIN_BANNERS = ("apache", "nginx", "microsoft-iis", "caddy", "gunicorn", "lighttpd")

HEAD = """[policy]
schema_version = 1
version = "lab-php-151070-{name}"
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


def sha256(path_or_text) -> str:
    """sha256 of bytes, of a file's bytes, or of a string's utf-8 bytes (friction-109, PR #140).

    The three-way fold matters: `bytes` hashed as the text of its own repr was a lane's bug, so the
    `body_sha256` in a row disagreed with the body file the same row cites.
    """
    if isinstance(path_or_text, bytes):
        return hashlib.sha256(path_or_text).hexdigest()
    if os.path.isfile(str(path_or_text)):
        with open(str(path_or_text), "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8", "replace")).hexdigest()


def slug(text: str) -> str:
    """Filesystem-safe name for a request target, with a digest whenever the name loses information."""
    flat = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    if flat == text and len(text) <= 80:
        return flat
    return "%s_%s" % (flat[:71], sha256(text)[:8])


def ask(base: str, method: str, target: str, body: str | None = None, timeout: int = 10,
        source_address: str | None = None) -> tuple[int, dict, bytes]:
    """(status, headers, raw body bytes) for one request, optionally bound to a source address.

    `source_address` exists because quarantine is keyed on the source: a gateway that has classified
    127.0.0.1 answers every later request from its memo, so the second probe through an arm would
    measure the memo rather than the rule (lab/php-128988's first harness lost 16 of 18 rows that way).
    """
    scheme, _, hostport = base.partition("://")
    host, _, port = hostport.partition(":")
    port = int(port or {"http": 80, "https": 443}[scheme])
    factory = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    conn = factory(host, port, timeout=timeout,
                   source_address=(source_address, 0) if source_address else None)
    headers = {"Host": "%s:%d" % (host, port), "User-Agent": "ff-lab-poc/1.0 (%s)" % CVE, "Accept": "*/*"}
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        headers["Content-Length"] = str(len(body.encode("utf-8")))
    try:
        conn.request(method, target, body=body.encode("utf-8") if body is not None else None,
                     headers=headers)
        response = conn.getresponse()
        payload = response.read()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, payload
    finally:
        conn.close()


def classify(status: int, headers: dict, text: bytes, target: str) -> str:
    """What a response *is*, in the vocabulary the A/B compares across arms.

      `gateway-inline:<class>`  the gateway answered without the origin; the class is its own
                                `x-fleet-filter-class` (`normal;source=fallback` for a fresh detection,
                                `tarpitted;source=memo` once the source is quarantined)
      `origin-<status>`         the origin answered, with its status code
      `not-the-vhost-answer`    neither - a different server answered, so the arm is misconfigured

    The gateway is checked first: a proxied response forwards the container's `Server: Apache/...` while
    an inline one carries `Server: fleet-filter-gateway 0.1.0`, and lab/php-128988's note about the
    order (an origin answer called a foreign vhost) is the reason the banner is the tie-breaker and not
    the presence of a lab header - `/login.php` and `/quote.php` set `X-Lab-App`, an Apache error page
    does not, and both are origin answers.
    """
    server = headers.get("server", "").lower()
    if server.startswith("fleet-filter"):
        for field in ("x-fleet-filter-class", "x-fleet-filter-deception", "x-fleet-verdict",
                      "x-ff-verdict", "x-gateway-verdict", "x-verdict"):
            if headers.get(field):
                return "gateway-inline:%s" % headers[field]
        return "gateway-inline:unknown"
    if headers.get("x-lab-app", "") in (LAB_APP, CVE, "cve-2026-151070"):
        return "origin-%d" % int(status)
    if server.startswith(ORIGIN_BANNERS):
        return "origin-%d" % int(status)
    return "not-the-vhost-answer"


def render(repo: str, out_path: str, render_args: list) -> str:
    """Render the `[detection]` section an arm's policy carries, straight out of the store."""
    subprocess.run([sys.executable, os.path.join(repo, "bin", "render-gateway-detection.py"),
                    "--store", os.path.join(repo, "controller", "signatures", "signatures.yaml"),
                    "--out", out_path] + list(render_args), check=True)
    return out_path


def accepting(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), 0.5):
            return True
    except OSError:
        return False


def find_gateway(configured: str) -> str | None:
    """The gateway binary, preferring the checkout's own build over the shared cache."""
    for candidate in (configured, os.path.join(REPO_DEFAULT, "target", "release", "fleet-filter-gateway"),
                      os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"),
                      "/home/operator/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway"):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def start_arm(name: str, port: int, policy_path: str, gateway: str, log_path: str):
    """Start one gateway on `port`; believe it is up only when the process and the socket agree."""
    if accepting(port):
        sys.exit("gw-ab: %s: 127.0.0.1:%d is already accepting - an arm from an earlier run is still "
                 "running (stop it or pass --port-%s); refusing to measure somebody else's policy"
                 % (name, port, name.lower()))
    binary = find_gateway(gateway)
    if binary is None:
        sys.exit("gw-ab: no executable gateway at %s (build it with bin/build-gateway.sh)" % gateway)
    with open(log_path, "a"):
        pass
    proc = subprocess.Popen([binary, "--policy", policy_path],
                            stdout=open(log_path, "ab"), stderr=subprocess.STDOUT)
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if accepting(port) and os.path.getsize(log_path) > 0:
            time.sleep(0.3)
            return proc, binary
        time.sleep(0.2)
    with open(log_path) as handle:
        sys.exit("gw-ab: %s arm did not come up on port %d; log:\n%s"
                 % (name, port, handle.read()[-2000:]))


def source_for(index: int) -> str:
    """A fresh loopback address per probe (127.0.1.1, ...), so no row is answered from the memo.

    127.0.0.0/8 is local on Linux, so this needs no interface setup; the alternative - waiting out
    `map_ttl` between probes - measures a cold map only for the first request in any case.
    """
    return "127.0.%d.%d" % (1 + (index - 1) // 250, 1 + (index - 1) % 250)


def declared_probes() -> list:
    """Every fixture the entry declares, as (method, target, body, expectation) - both routes.

    Read through `gen_store_entry` rather than re-listed here, so the A/B sends exactly the set the store
    advertises and `tests/unit/test_signatures.py` asserts on; a harness that probes a list of its own
    can report a clean A/B on a set the entry never claimed.

    `expect_with` is what the *with-arm* must answer, computed the way the gateway computes it: the
    request is claimed when its target starts with one of the entry's declared `gateway_prefixes`
    (`gen_store_entry.all_prefixes`), because that is the rule the binary applies. So "14 rows answered
    inline, and 14 rows are declared claimed" is a checked statement rather than a counted one - the
    property lab/php-151056 states as "exactly the 17 the entry covers are answered inline - zero
    mismatches". `expect_without` is the same question asked of the other entries, read from their own
    rendered prefixes at run time instead of being asserted here.
    """
    measured = json.load(open(os.path.join(HERE, "probes", "measured.json")))
    buckets = gen_store_entry.collect(measured)
    prefixes = gen_store_entry.all_prefixes(measured)
    probes, seen = [], set()
    for path in sorted(buckets):
        for _target, _note in [(t, n) for key in ("positive", "negative") for t, n in buckets[path][key]]:
            if _target in seen:
                continue
            seen.add(_target)
            claim = next((p for p in sorted(prefixes, key=len, reverse=True)
                          if _target.startswith(p)), None)
            probes.append(("GET", _target, None, "inline" if claim else "origin", claim))
    return probes


def policy_prefixes(policy_path: str) -> list:
    """The folded literal prefixes the rendered policy enforces, read out of the policy under test.

    `bin/render-gateway-detection.py` writes the enforcement surface as a list of quoted literals
    (`prefixes = [...]`, folded the way the gateway folds a URI), so an arm's expectation is readable
    rather than remembered: a request should be answered inline exactly when its folded target starts
    with one of these strings. That is the difference between scoring a run against the policy and
    scoring it against the harness's own memory of what the rule was supposed to do.
    """
    text = open(policy_path, encoding="utf-8").read()
    block = re.search(r"^prefixes = \[\n(.*?)\n\]", text, re.S | re.M)
    # One literal per line, each ending in a comma except the last - a pattern written as `^  "(.*)"$`
    # matches nothing at all on the first nine lines and quietly makes every expectation "origin",
    # which is how an A/B scores 14 real detections as 14 disagreements.
    return [m.group(1) for m in re.finditer(r'^[ \t]+"([^"]+)"', block.group(1), re.M)] if block else []


def run_probes(base: str, run_dir: str, arm: str, policy_path: str) -> list:
    """Send every declared probe through this arm, save each body, return the row records.

    Each row carries three facts and one judgement: what the store declares for the target
    (`declared_prefix`: the entry's own prefix that matches it, or null), what the policy under test
    predicts (`expected`: inline if any of *its* prefixes match - which on the without-arm means a
    sibling entry's prefix, the overlap lab/php-128988 documents), and what came back (`status`,
    `class`). `agrees` compares the last two, so a row that changed class for a reason the policy does
    not explain is visible instead of averaged away.
    """
    prefixes = policy_prefixes(policy_path)
    our_prefixes = gen_store_entry.all_prefixes(
        json.load(open(os.path.join(HERE, "probes", "measured.json"))))
    rows = []
    for index, (method, target, body, _expect_with, claim) in enumerate(declared_probes(), start=1):
        status, headers, payload = ask(base, method, target, body, source_address=source_for(index))
        relative = os.path.join(arm, "bodies", "%s_%s%s" % (method, slug(target),
                                                             ("_" + sha256(body)[:8]) if body else ""))
        os.makedirs(os.path.dirname(os.path.join(run_dir, relative)), exist_ok=True)
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(payload)
        observed = classify(status, headers, payload, target)
        folded = target.lower()
        matched = next((p for p in sorted(prefixes, key=len, reverse=True) if folded.startswith(p)), None)
        expected = "inline" if matched else "origin"
        rows.append({"method": method, "request": target, "body": body,
                     "this_entry_claims": bool(next((p for p in sorted(our_prefixes, key=len, reverse=True)
                                                     if folded.startswith(p.lower())), None)),
                     "policy_prefix": matched, "expected": expected,
                     "agrees": (expected.startswith("inline") == observed.startswith("gateway-inline")),
                     "status": status, "body_sha256": sha256(payload),
                     "response_headers": dict(headers), "body_file": relative, "class": observed})
    return rows


def spool_summary(spool_dir: str):
    """The claims the arm filed, exactly as they sit in the spool (before any live drain eats them)."""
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
    by_class = {}
    for entry in entries:
        key = json.dumps({k: entry[k] for k in sorted(entry)
                          if k in ("class", "verdict", "kind", "signature", "signature_id")},
                         sort_keys=True)
        by_class[key] = by_class.get(key, 0) + 1
    return files[:60], len(entries), by_class


def arm_run(name: str, port: int, render_args: list, backend: str, repo: str, run_dir: str,
            gateway: str) -> dict:
    """Render, start, probe, and stop one arm; return its record for arms.json."""
    policy_dir = os.path.join(run_dir, name)
    os.makedirs(os.path.join(policy_dir, "bodies"), exist_ok=True)
    # Clear the arm's spool before it runs, otherwise a re-run reports the previous run's claims as this
    # run's (`spool_entries` doubles) and the pairing between a row and the claim it filed is lost.
    for stale in ("spool", "map.bin"):
        path = os.path.join(policy_dir, stale)
        if os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.isfile(path):
            os.remove(path)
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
    proc, binary = start_arm(name, port, policy, gateway, os.path.join(policy_dir, "gateway.log"))
    rows = run_probes("http://127.0.0.1:%d" % port, run_dir, name, policy)
    time.sleep(1.0)                                   # let the spool flush before it is read
    spool_files, spool_count, spool_classes = spool_summary(os.path.join(policy_dir, "spool"))
    proc.terminate()
    proc.wait(timeout=10)
    return {"arm": name, "port": port, "policy": os.path.relpath(policy, run_dir),
            "policy_sha256": sha256(open(policy).read()), "gateway_binary": binary,
            "render_args": " ".join(render_args) or "(whole store)",
            "backend": backend, "rows": rows,
            "inline": sum(1 for r in rows if r["class"].startswith("gateway-inline")),
            "proxied": sum(1 for r in rows if r["class"].startswith("origin-")),
            "spool_files": spool_files, "spool_entries": spool_count,
            "spool_classes": spool_classes}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gateway A/B for CVE-2026-151070")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    parser.add_argument("--backend", default="http://%s:%s" % (gen_store_entry.env_value("host"),
                                                               gen_store_entry.env_value("vuln_port")),
                        help="the origin both arms proxy to (default: the vulnerable arm)")
    parser.add_argument("--port-with", type=int, default=8865)
    parser.add_argument("--port-without", type=int, default=8866)
    parser.add_argument("--run-dir", default="", help="default: the lane's newest data/lab/poc-runs/CVE-2026-151070-*")
    parser.add_argument("--direct", action="store_true",
                        help="also run poc.py against the live arms and file check-vuln.txt / check-patched.txt")
    args = parser.parse_args(argv)

    run_dir = args.run_dir or newest_run_dir(args.repo)
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "run-command.txt"), "a") as handle:
        handle.write("gateway A/B: %s %s\n" % (os.path.basename(__file__), " ".join(argv or sys.argv[1:]) or ""))
        handle.write("policy render: bin/render-gateway-detection.py --store "
                     "controller/signatures/signatures.yaml [--only|--exclude] %s\n" % CVE)

    if args.direct:
        for role, url in (("vuln", args.backend),
                          ("patched", "http://%s:%s" % (gen_store_entry.env_value("host"),
                                                        gen_store_entry.env_value("patched_port")))):
            result = subprocess.run([sys.executable, os.path.join(HERE, "poc.py"), "--url", url, "check"],
                                    capture_output=True, text=True)
            with open(os.path.join(run_dir, "check-%s.txt" % role), "w") as handle:
                handle.write(result.stdout + (("\n" + result.stderr) if result.stderr else ""))

    arms = [arm_run("with", args.port_with, ["--only", CVE], args.backend, args.repo, run_dir, args.gateway),
            arm_run("without", args.port_without, ["--exclude", CVE], args.backend, args.repo, run_dir,
                    args.gateway)]
    with open(os.path.join(run_dir, "arms.json"), "w") as handle:
        json.dump({"schema": 1, "cve": CVE, "generated_at": datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "probes": len(arms[0]["rows"]), "arms": arms,
            "note": "the with-arm carries this entry and nothing else (--only); the without-arm carries "
                    "every other entry in the store and not this one (--exclude); both proxy to the same "
                    "backend, so a row that changed class changed because of this entry"}, handle, indent=2)
        handle.write("\n")
    for arm in arms:
        print("%-8s port %d  policy sha256 %s  %d rows: %d answered inline, %d proxied, %d spool entries"
              % (arm["arm"], arm["port"], arm["policy_sha256"][:12], len(arm["rows"]), arm["inline"],
                 arm["proxied"], arm["spool_entries"]))
    return 0


def newest_run_dir(repo: str) -> str:
    """The lane's newest recorded run directory, so a gateway run lands next to the capture it extends."""
    root = os.path.join(repo, "data", "lab", "poc-runs")
    candidates = sorted(d for d in os.listdir(root) if d.startswith(CVE + "-")) if os.path.isdir(root) else []
    if not candidates:
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return os.path.join(root, "%s-%s" % (CVE, stamp))
    return os.path.join(root, candidates[-1])



if __name__ == "__main__":
    sys.exit(main())
