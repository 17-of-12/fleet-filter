#!/usr/bin/env python3
"""Gateway A/B for CVE-2026-151113: the same victim behind a gateway that carries this entry and one that does not.

Why two arms, and why the order is `with` first
----------------------------------------------
`poc.py` answers the victim question - does the 8.4.26 arm die on this request while 8.4.29 and the
static-error-document arm answer it. That half needs no gateway. The gateway question is different: when
a request this entry's shape claims arrives, does the control answer it *before* the origin, and does the
origin then survive? One process cannot show both, because with the entry installed every answer is the
entry's answer. So this starts two gateways on two ports from one policy source:

    with      bin/render-gateway-detection.py --only CVE-2026-151113
    without   bin/render-gateway-detection.py --exclude CVE-2026-151113

and sends the same request bytes through each - the bytes `poc.build_probes()` forges, which are the
bytes `lab/php-151113/probes/measured.json` records, not a re-typed list.

The order is the experiment. The vulnerable container is one socket shared by both arms, and its crash
ledger only attributes a death to whoever caused it. `with` runs first and leaves the ledger unchanged
(the control absorbed the request), `without` runs second and its ledger delta is the crash the same
bytes cause when they reach PHP. Run in the other order and the `with` arm would be measured against a
container that has already been killed once, which is the "the arm looked dead and we called it a
detection" class in `lab/apps/php.md`.

What the expectation is computed from
-------------------------------------
For a prefix-less entry the answer cannot come from a URI list, so `policy_predicts()` parses the
rendered `[detection]` section it is about to run - both the `shapes = [...]` lines (this entry's shape
and any sibling's) and the `prefixes = [...]` list (every other entry's projection) - and answers
"would this policy answer *this request* inline?" from the same predicates the binary applies (protocol,
method, Content-Type presence, Content-Length state, header-value literal, then prefix match). So
`agrees` in every row compares the answer with the policy under test rather than with a remembered
expectation, which is the property the skill asks for: a run that scores itself against the harness's own
memory proves nothing.

Sibling overlap, stated instead of discovered: `/index.php` and `/err.php` are also named by other php
entries' `uri_regex` projections (CVE-2026-129496 `mod_php_entry_paths` among them), so on the
*without* arm those rows can be answered inline by a sibling. Those rows are then `inline-without` and
`inline-with` and neither arm's answer is attributable to this entry - which is why the run records
`claim_key` from each arm's spool and reports per-arm inline counts rather than one aggregate.

Outputs (the lane's run directory, the shape lab/php-151070 established):

    <run>/arms.json                 one row per probe per arm + per-arm summaries and ledgers
    <run>/run-command.txt           the exact invocation (friction-109)
    <run>/<arm>/policy.toml         the policy that arm ran (sha256 in arms.json)
    <run>/<arm>/detection.toml      the rendered [detection] section on its own
    <run>/<arm>/gateway.log         that process's own log
    <run>/<arm>/spool/              the claims it filed, read before anything drains them
    <run>/<arm>/bodies/<...>        every response body, hashed in arms.json
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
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
import gen_store_entry                                              # noqa: E402  .env, arms.tsv, shape, store
import poc                                                          # noqa: E402  forge/build_probes/request_raw

REPO_DEFAULT = os.path.dirname(os.path.dirname(HERE))
CVE = "CVE-2026-151113"
LAB_APP = "php-151113"
GATEWAY_DEFAULT = os.path.expanduser("~/.cache/fleet-filter-gateway/target/release/fleet-filter-gateway")

# Ports: 151070's pair is 8865/8866 and 150739's is 8866/8867 (lab/apps/php.md), so 8868/8869 is the
# first pair no php lane document names. start_arm refuses a port that is already answering.
PORT_DEFAULTS = {"with": 8868, "without": 8869}

HEAD = """[policy]
schema_version = 1
version = "lab-php-151113-{name}"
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
    """sha256 of a file's bytes or of a string's bytes - never of its repr (friction-172 class)."""
    if isinstance(path_or_text, bytes):
        return hashlib.sha256(path_or_text).hexdigest()  # bytes hash as their own bytes, never their repr
    if os.path.isfile(str(path_or_text)):
        with open(str(path_or_text), "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    return hashlib.sha256(str(path_or_text).encode("utf-8", "replace")).hexdigest()


def slug(text: str) -> str:
    flat = re.sub(r"[^A-Za-z0-9._-]", "_", text)
    return flat if flat == text and len(text) <= 80 else "%s_%s" % (flat[:71], sha256(text)[:8])


# ---------------------------------------------------------------- the policy under test

SHAPE_LINE = re.compile(r'^\s*"(?P<ref>[^"\s]+)(?P<preds>[^"]*)",?\s*$')


def parse_policy(policy_path: str) -> tuple:
    """(shapes, prefixes) as the rendered policy states them.

    `bin/render-gateway-detection.py` writes the enforcement surface as two quoted-literal lists:
    `shapes = ["ID:variant method=POST ct=present ...", ...]` and `prefixes = ["...", ...]`. Reading
    them back off the file the arm is about to run is what makes `expected` a checked statement; the
    regexes are line-anchored because the earlier version of this family of parser matched nothing on
    the first nine lines of a folded list and scored real detections as disagreements.
    """
    text = open(policy_path, encoding="utf-8").read()
    shapes = []
    block = re.search(r"^shapes = \[\n(.*?)\n\]", text, re.S | re.M)
    if block:
        for line in block.group(1).split("\n"):
            match = SHAPE_LINE.match(line)
            if not match:
                continue
            ref, predicates = match.group("ref"), match.group("preds").strip()
            pairs = dict(p.split("=", 1) for p in predicates.split() if "=" in p) if predicates else {}
            shapes.append((ref, pairs))
    prefixes = []
    block = re.search(r"^prefixes = \[\n(.*?)\n\]", text, re.S | re.M)
    # re.M is not decorative: without it `^` only matches the start of the whole block, so every
    # literal but the first is invisible and every expectation silently becomes "origin". That is the
    # bug class lab/php-151070's harness documents in a comment - and, as of this run, the bug this file
    # had itself: the 2026-12-20T050030Z run reported 0 prefixes and rule=None on every without-arm row.
    if block:
        prefixes = [m.group(1) for m in re.finditer(r'^[ \t]+"([^"]+)"', block.group(1), re.M)]
    return shapes, prefixes


def matches_shape(preds: dict, method: str, protocol: str, headers: dict, uri: str) -> bool:
    """Apply one rendered shape to one request, the way gateway/src/policy/mod.rs::Shape does.

    Every key the renderer can emit is handled; a key it cannot emit raises, because a policy the
    harness cannot evaluate is a policy the harness has no business scoring.
    """
    for key, value in preds.items():
        if key == "protocol":
            if protocol.lower() not in [v.lower() for v in value.split(",")]:
                return False
        elif key == "method":
            if method.upper() not in [v.upper() for v in value.split(",")]:
                return False
        elif key == "ct":
            present = bool(headers.get("content-type", "").strip())
            if value == "present" and not present:
                return False
            if value == "absent" and present:
                return False
        elif key == "cl":
            length = headers.get("content-length")
            state = "absent" if not length else ("zero" if length.strip() == "0" else "present")
            if state not in [v.strip() for v in value.split(",")]:
                return False
        elif key == "header_value":
            name, _, literal = value.partition("=")
            observed = headers.get(name.lower(), "")
            if literal.lower() not in (observed or "").lower():
                return False
        elif key == "header_prefix":
            if not any(h.lower().startswith(value.lower()) for h in headers):
                return False
        elif key == "min_headers":
            if len(headers) < int(value):
                return False
        else:
            raise SystemExit(f"gw-ab: shape predicate {key!r} is not one this harness can evaluate; "
                             "the renderer gained a predicate and this file was not told")
    return True


def policy_predicts(policy_path: str, method: str, target: str, headers: dict) -> tuple:
    """("inline"|""origin"", the reference that matched) for the policy at `policy_path`.

    Shapes are consulted first (a shape names the request more specifically than a path prefix does),
    then the folded prefix list. The reference returned is the sibling attribution `lab/apps/php.md`
    asks for: the row says *which* rule answered, not only that something did.
    """
    shapes, prefixes = parse_policy(policy_path)
    uri, _, _query = target.partition("?")
    for ref, preds in shapes:
        if matches_shape(preds, method, "http/1.1", headers, uri):
            return "inline", ref
    folded = uri.lower()
    match = next((p for p in sorted(prefixes, key=len, reverse=True) if folded.startswith(p)), None)
    return ("inline", match) if match else ("", None)


def classify(answer: dict) -> str:
    """What a response *is*: gateway-inline:<class>, origin-<status>, no-answer:<verdict>, or
    not-the-vhost-answer.

    `no-answer` is the crash vocabulary `poc.request_raw` already returns (empty-reply / reset /
    timeout) and it is the row that carries this CVE's effect: the peer accepted the request and died
    without answering. The gateway's own banner is the tie-breaker (lab/php-128988's note): a proxied
    answer forwards the container's `Server: Apache/...`, an inline one says `Server: fleet-filter-gateway`.
    """
    status, headers = int(answer.get("status", 0)), answer.get("headers") or {}
    if not status and not headers:
        return "no-answer:%s" % answer.get("verdict", "unknown")
    server = headers.get("server", "").lower()
    body = answer.get("body", "")
    # A gateway that refuses to *read* the request (body_read_failed, body_exceeds_max_body_bytes)
    # answers in its own name but files no claim and matches no rule, so calling it
    # "gateway-inline:normal" would credit the arm with an answer the policy does not explain. The
    # refusal is a separate class, and for this entry it is the documented gap on the PoC's exact bytes.
    if headers.get("x-fleet-filter") == "gateway" or "\nnote=" in "\n" + body:
        note = next((line.split("=", 1)[1] for line in body.split("\n") if line.startswith("note=")),
                    "unknown")
        return "gateway-refused:%s" % note.strip()
    if server.startswith("fleet-filter"):
        for field in ("x-fleet-filter-class", "x-fleet-filter-deception", "x-fleet-verdict",
                      "x-ff-verdict", "x-gateway-verdict", "x-verdict"):
            if headers.get(field):
                return "gateway-inline:%s" % headers[field]
        return "gateway-inline:unknown"
    if server.startswith(("apache/", "nginx/", "microsoft-iis")) or headers.get("x-lab-app"):
        return "origin-%d" % int(status)
    return "not-the-vhost-answer"


# ---------------------------------------------------------------- the arms

def render(repo: str, out_path: str, render_args: list) -> str:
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
    for candidate in (configured, os.path.join(REPO_DEFAULT, "target", "release",
                                               "fleet-filter-gateway"), GATEWAY_DEFAULT):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def start_arm(name: str, port: int, policy_path: str, gateway: str, log_path: str):
    """Start one gateway; believe it is up only when the process and the socket agree (friction-110)."""
    if accepting(port):
        sys.exit(f"gw-ab: {name}: 127.0.0.1:{port} is already accepting - an arm from an earlier run is "
                 f"still running; refusing to measure somebody else's policy")
    binary = find_gateway(gateway)
    if binary is None:
        sys.exit(f"gw-ab: no executable gateway at {gateway} (build it with bin/build-gateway.sh)")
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
        sys.exit(f"gw-ab: {name} arm did not come up on port {port}; log:\n{handle.read()[-2000:]}")


def source_for(index: int) -> str:
    """A fresh loopback address per request, so no row is answered from the quarantine memo."""
    return "127.0.%d.%d" % (1 + (index - 1) // 250, 1 + (index - 1) % 250)


def spool_summary(spool_dir: str):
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
    keys = sorted({json.dumps({k: e.get(k) for k in ("class", "verdict", "kind", "signature",
                                                     "signature_id", "prefix", "marker")
                               if e.get(k) is not None}, sort_keys=True) for e in entries})
    return files[:60], len(entries), keys


def probe_set(measured: dict) -> list:
    """[(probe, route, request_bytes, claimed_by_entry, note)] - the measured set, both routes.

    Read from the measurement through poc.build_probes, so the A/B sends the bytes the store's shape was
    derived from. `post_valid_then_bad_chunk` is the reference's bytes; poc.send_trigger sends the same
    bytes as two writes, which is the pattern the advisory's crash needs, and that variant is sent in
    addition (see run_arm) rather than instead.
    """
    probes = []
    for route in sorted({row["request"] for arm in measured["arms"].values() for row in arm["rows"]}):
        for probe_id, request_bytes, claimed, note in poc.build_probes(route):
            probes.append((probe_id, route, request_bytes, claimed, note))
    return probes


def headers_of(request_bytes: bytes) -> dict:
    """The request headers the forged bytes actually carry, as the gateway would see them."""
    head = request_bytes.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")[1:]
    headers = {}
    for line in head:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return headers


def run_arm(name: str, port: int, render_args: list, backend: str, repo: str, run_dir: str,
            gateway: str, measured: dict) -> dict:
    """Render, start, probe, and stop one arm; return its record for arms.json."""
    policy_dir = os.path.join(run_dir, name)
    os.makedirs(os.path.join(policy_dir, "bodies"), exist_ok=True)
    for stale in ("spool", "map.bin"):                       # a re-run must not report old claims
        path = os.path.join(policy_dir, stale)
        if os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.isfile(path):
            os.remove(path)
    detection = render(repo, os.path.join(policy_dir, "detection.toml"), render_args)
    source_commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip()
    policy = os.path.join(policy_dir, "policy.toml")
    with open(policy, "w", encoding="utf-8") as handle:
        handle.write(HEAD.format(name=name, port=port,
                                 generated_at=datetime.datetime.now(datetime.timezone.utc)
                                 .strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 source_commit=source_commit, backend=backend,
                                 map=os.path.join(policy_dir, "map.bin"),
                                 spool=os.path.join(policy_dir, "spool")))
        handle.write(open(detection, encoding="utf-8").read())
    proc, binary = start_arm(name, port, policy, gateway, os.path.join(policy_dir, "gateway.log"))

    ledger_before = poc.crash_ledger(poc.arm_target("vuln"))
    backend_host = backend.partition("://")[2].partition(":")[0]
    rows = []
    for index, (probe_id, route, forged, claimed, note) in enumerate(probe_set(measured), start=1):
        # `poc.build_probes` writes the Host header as the `{0}` placeholder the lane's own poc
        # substitutes with the target host; the A/B must substitute it too, or the bytes it sends are not
        # the measured ones and Apache answers the invalid literal `Host: {0}` with its own 400 (which is
        # what the 2026-12-20T045525Z run recorded as origin-400 on every unclaimed row).
        request_bytes = forged.replace(b"{0}", backend_host.encode("latin-1"))
        answer = poc.request_raw("127.0.0.1", port, request_bytes, timeout=10,
                                 source_address=source_for(index))
        relative = os.path.join(name, "bodies", f"{probe_id}_{slug(probe_id)}.txt")
        os.makedirs(os.path.dirname(os.path.join(run_dir, relative)), exist_ok=True)
        with open(os.path.join(run_dir, relative), "wb") as handle:
            handle.write(answer["body"].encode("latin-1"))
        predicted, rule = policy_predicts(policy, request_line_method(request_bytes), route,
                                          headers_of(request_bytes))
        observed = classify(answer)
        rows.append({"probe": probe_id, "request": route, "method": request_line_method(request_bytes),
                     "this_entry_claims": bool(claimed), "note": note,
                     "request_bytes_sha256": sha256(request_bytes),
                     "policy_predicts": predicted or "origin", "matched_rule": rule,
                     "observed": observed, "status": answer["status"],
                     "verdict": answer["verdict"], "rtt_ms": answer.get("rtt_ms"),
                     "body_sha256": answer["body_sha256"], "body_file": relative,
                     "response_headers": answer.get("headers") or {},
                     "agrees": bool(predicted) == observed.startswith("gateway-inline")})
    # The reference's own send pattern (headers + valid chunk, pause, bad chunk-size) per route: the
    # single-write rows above cannot show the *nested* request, and this entry's bug is a nested request.
    for index, route in enumerate(sorted(
            {row["request"] for arm in measured["arms"].values() for row in arm["rows"]}), start=1):
        answer = poc.send_trigger("127.0.0.1", port, route, timeout=10,
                                  source_address=source_for(len(rows) + index))
        predicted, rule = policy_predicts(policy, "POST", route,
                                          {"host": "127.0.0.1", "transfer-encoding": "chunked",
                                           "content-type": f"multipart/form-data; boundary={poc.BOUNDARY}"})
        rows.append({"probe": f"send_trigger{route}", "request": route, "method": "POST",
                     "this_entry_claims": True, "note": "poc.send_trigger: the reference's two-write "
                     "pattern through this arm", "request_bytes_sha256": "",
                     "policy_predicts": predicted or "origin",
                     "matched_rule": rule, "observed": classify(answer), "status": answer["status"],
                     "verdict": answer["verdict"], "rtt_ms": answer.get("rtt_ms"),
                     "body_sha256": answer.get("body_sha256", ""), "body_file": "",
                     "response_headers": answer.get("headers") or {},
                     "agrees": bool(predicted) == classify(answer).startswith("gateway-inline")})
    time.sleep(1.0)
    spool_files, spool_count, spool_keys = spool_summary(os.path.join(policy_dir, "spool"))
    ledger_after = poc.crash_ledger(poc.arm_target("vuln"))
    proc.terminate()
    proc.wait(timeout=10)
    return {"arm": name, "port": port, "policy": os.path.relpath(policy, run_dir),
            "policy_sha256": sha256(open(policy).read()), "gateway_binary": binary,
            "render_args": " ".join(render_args) or "(whole store)", "backend": backend,
            "rows": rows,
            "inline": sum(1 for r in rows if r["observed"].startswith("gateway-inline")),
            "origin": sum(1 for r in rows if r["observed"].startswith("origin-")),
            "mismatch": [r["probe"] for r in rows if not r["agrees"]],
            "spool_files": spool_files, "spool_entries": spool_count, "spool_claim_keys": spool_keys,
            "victim_crash_ledger_before": ledger_before,
            "victim_crash_ledger_after": ledger_after,
            "victim_crash_delta": {k: int(ledger_after.get(k, 0)) - int(ledger_before.get(k, 0))
                                   for k in set(ledger_before) | set(ledger_after)}}


def request_line_method(request_bytes: bytes) -> str:
    return request_bytes.split(b" ", 1)[0].decode("latin-1")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=f"{CVE} gateway A/B")
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--out", default="")
    parser.add_argument("--gateway", default=GATEWAY_DEFAULT)
    parser.add_argument("--backend", default="", help="defaults to the lane's vuln arm from .env")
    for arm in ("with", "without"):
        parser.add_argument(f"--{arm}-port", type=int, default=PORT_DEFAULTS[arm])
    args = parser.parse_args(argv)

    measured = poc.load_measured() if hasattr(poc, "load_measured") else json.load(
        open(os.path.join(HERE, "probes", "measured.json")))
    backend = args.backend or f"http://{gen_store_entry.env_value('host')}:" \
        f"{gen_store_entry.env_value('vuln_port')}"
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = args.out or os.path.join(args.repo, "data", "lab", "poc-runs", f"{CVE}-{stamp}")
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "run-command.txt"), "w") as handle:
        handle.write(" ".join([sys.executable, os.path.abspath(__file__)] +
                              (argv or [])) + "\nbackend: %s\n" % backend)

    arms = {}
    # `with` first: see the module docstring for why the order is part of the method.
    for name, render_args, port in (("with", ["--only", CVE], args.with_port),
                                    ("without", ["--exclude", CVE], args.without_port)):
        print(f"== arm {name} (port {port}, {'this entry only' if name == 'with' else 'the store without this entry'})")
        arms[name] = run_arm(name, port, render_args, backend, args.repo, run_dir, args.gateway,
                             measured)
        summary = arms[name]
        print(f"   rows={len(summary['rows'])} inline={summary['inline']} origin={summary['origin']} "
              f"mismatch={summary['mismatch']} spool={summary['spool_entries']} "
              f"victim_crash_delta={ {k: v for k, v in summary['victim_crash_delta'].items() if k != 'log_bytes'} }")

    with_rows, without_rows = arms["with"]["rows"], arms["without"]["rows"]
    by_probe = {r["probe"]: r for r in without_rows}
    gained = sorted(r["probe"] for r in with_rows if r["observed"].startswith("gateway-inline")
                    and not by_probe.get(r["probe"], {"observed": ""})["observed"].startswith("gateway-inline"))
    lost = sorted(r["probe"] for r in with_rows
                  if not r["observed"].startswith("gateway-inline")
                  and by_probe.get(r["probe"], {"observed": ""})["observed"].startswith("gateway-inline"))
    claimed_rows = [r for r in with_rows if r["this_entry_claims"]]
    result = {"schema": 1, "cve": CVE, "run": os.path.basename(run_dir),
              "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "store_sha256": sha256(os.path.join(args.repo, "controller", "signatures",
                                                  "signatures.yaml")),
              "backend": backend, "arms": arms,
              "verdict": {
                  "gained_by_with": gained, "lost_by_with": lost,
                  "rows": len(with_rows), "rows_this_entry_claims": len(claimed_rows),
                  "inline_with": arms["with"]["inline"], "inline_without": arms["without"]["inline"],
                  "every_claimed_row_answered_inline": bool(claimed_rows) and all(
                      r["observed"].startswith("gateway-inline") for r in claimed_rows),
                  "vuln_crash_delta": {"with": arms["with"]["victim_crash_delta"],
                                       "without": arms["without"]["victim_crash_delta"]},
                  # What the two arms do and do not prove, stated rather than implied.
                  #
                  # The with-arm proves the control answers the requests this entry declares before the
                  # origin runs: its rows carry `x-fleet-filter-class` and the victim's log gains no
                  # worker death while it is running. The without-arm proves those rows are not answered
                  # inline by somebody else's rule (they are proxied) and shows which sibling would have
                  # answered them (`matched_rule`).
                  #
                  # The crash itself cannot be produced by the without-arm on the exact PoC bytes: the
                  # gateway's own body read rejects the malformed chunk-size with a 400 (the manifest's
                  # documented gap), so the request never reaches PHP in either arm. The "it works without
                  # the control" half of this CVE's evidence is the direct request pair in
                  # lab/php-151113/probes/measured.json - vuln arm dies, patched and mitigated arms
                  # answer 400 - and the "it stops through the control" half is this file.
                  "note": "the pair of arms answers the gateway question; the victim question is answered "
                          "by probes/measured.json and the per-arm transcripts this directory sits beside"}}
    with open(os.path.join(run_dir, "arms.json"), "w") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"wrote {run_dir}/arms.json")
    print(f"verdict: rows={result['verdict']['rows']} "
          f"gained={len(gained)} lost={len(lost)} "
          f"every_claimed_row_answered_inline="
          f"{result['verdict']['every_claimed_row_answered_inline']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
