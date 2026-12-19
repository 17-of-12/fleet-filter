#!/usr/bin/env python3
"""CVE-2026-150739 - replay the declared requests on every arm and record what each one answers.

    ./poc.py capture            # replay all 31 rows on all 3 arms; write probes/ and measured.json
    ./poc.py check              # replay again, compare digests with measured.json; exit 0 iff identical
    ./poc.py show vuln          # print what one arm answers, the way probes/vuln.json records it
    ./poc.py run-dir            # the data/lab/poc-runs/<run> directory the last capture wrote

Why this file exists even though the store entry and the manifest are generated
-------------------------------------------------------------------------------
`bin/exploit-regress.py` accepts a `blocked` verdict only if a *named, replayable run* is on disk
(`proof.evidence`), and `bin/exploit-upstream.py` refuses an entry whose evidence lives outside
`data/lab/{sessions,poc-runs,smuggle-runs}` (an export ships only those three). This tool is what
produces both: the run directory and, from it, the `verify:` text the store quotes. The alternative -
writing the numbers into the manifest by hand - is lab/fpm-150387's correction 1, and the reason
lab/php-150630 and lab/php-150728 both grew a generator plus a capturer instead of a document.

Three rules the implementation follows because a lane without them lied once already:
  * `curl`, not `urllib` (lab/php-150630: "a client that hides a truncated body hides the
    vulnerability"). urllib raises on a chunked body it cannot finish; curl reports the byte count it
    got, which for a request that dies in a memory exhaustion *is* the measurement.
  * the whole response is kept: status line, every header, and the body. The `X-Lab-*` headers are the
    request's own shape as the application saw it, and a header set after the first `echo` is dropped
    by PHP (lab/apps/php.md), so the only way to know the app reported what this lane asked is to keep
    the headers - `probes/<arm>.json` stores them per row, not a summary of them.
  * the arm's identity is read from podman and from PHP (`X-Lab-PHP`), not from arms.tsv
    (friction-158: a lane whose image tag said 8.0.32 and whose `php -v` said 8.0.31).
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

LANE = Path(os.path.dirname(os.path.abspath(__file__)))
REPO = LANE.parent.parent
SPEC = importlib.util.spec_from_file_location("gen", LANE / "gen_store_entry.py")
gen = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gen)

CVE = gen.CVE
V_BEGIN = gen.V_BEGIN
V_END = gen.V_END
PROBES_DIR = LANE / "probes"
RUNS_ROOT = REPO / "data" / "lab" / "poc-runs"
SSH_TARGET = gen.HOST_IP
SSH_BASE = ["ssh", "-n", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10", SSH_TARGET]


# ---------------------------------------------------------------------------------------------
# the two primitives: run something on the victim host, run one request
# ---------------------------------------------------------------------------------------------
def ssh_run(command: str) -> str:
    """Run one command on ff-apache02 and return stdout+stderr.

    `-n` always: without it ssh consumes the caller's stdin, which is how lab/php-150185's deploy loop
    ran once and exited 0 (the "a command that exits 0 having done nothing" class).
    """
    result = subprocess.run(SSH_BASE + [command], capture_output=True, text=True)
    return (result.stdout or "") + (result.stderr or "")


# Two markers, not one. `@@R@@` separates responses and `@@S@@` separates a response from the `curl -w`
# statistics that follow it. Using one marker for both roles (the first version) meant the split found
# 62 pieces for 31 requests and `curl_many` raised `asked for 31 requests, got 62 responses` - and the
# message printed the first response, which is easy to mistake for a broken victim.
R = "@@R@@"
S = "@@S@@"
DEFAULT_TIMEOUT = 25            # seconds; every row in gen.PROBES carries its own, this is the fallback


def curl_one(url: str, timeout: int) -> dict:
    """One request, parsed the way `curl_many` parses a batch (see there for the format)."""
    return curl_many([("one", url, timeout)])[0]


def curl_many(rows: list[tuple[str, str, int]]) -> list[dict]:
    """Many requests in ONE ssh call, one parsed record per row, in order.

    The first version ran one `ssh` per request and a full capture took 20 minutes of wall time, which
    is what made the interrupted run above possible. ssh costs 0.16 s per call, and the round-trip - not
    the request - was most of it. One shell on the victim host loops over the rows and prints a marker
    before each response, so the batch is one process and the parse is a split.

    The remote command is assembled from the rows, never from a shell variable holding the caller's data,
    so a query string containing a quote or a space cannot change what gets requested (`urllib` hides a
    truncated body; `curl -w` counts it - lab/php-150630's wall).
    """
    parts = ["printf '%s%s\n' ; curl -sS -i -m %d -w '\n%s%%{http_code} %%{size_download} "
             "%%{time_total}' '%s' 2>&1" % (R, probe_id, timeout, S, url)
             for probe_id, url, timeout in rows]
    stdout = ssh_run("; ".join(parts))
    chunks = [c for c in stdout.split(R)][1:]
    if len(chunks) != len(rows):
        raise SystemExit("curl_many: asked for %d requests, got %d responses\n%s"
                         % (len(rows), len(chunks), stdout[:400]))
    return [parse_response(probe_id, url, timeout, chunk)
            for (probe_id, url, timeout), chunk in zip(rows, chunks)]


def parse_response(probe_id: str, url: str, timeout: int, chunk: str) -> dict:
    """Split one batch entry into id / status / headers / body / curl's counters.

    A row that hits its curl timeout gets `capped: true` and `gen_store_entry.answer_digest` reports it
    as `capped=3s` instead of hashing the body: a partial body is not the engine's answer, and hashing it
    would make the next capture differ for a reason that has nothing to do with the software. That is
    lab/php-150630's "a client that hides a truncated body hides the vulnerability" turned round - here
    the truncation *is* the finding, so it is recorded as one and not filed under "body".
    """
    head, sep, tail = chunk.partition(S)
    if not sep:
        return {"id": probe_id, "url": url, "error": "no-statistics-marker", "raw": chunk[:400]}
    fields = tail.strip().split()
    if len(fields) != 3:
        return {"id": probe_id, "url": url, "error": "unparsable-curl-summary:%r" % tail.strip()[:120],
                "raw": head[:400]}
    status, size, time_total = fields
    _, _, header_and_body = head.partition("\n")      # the first line is the probe id we printed
    if "\r\n\r\n" in header_and_body:
        header_block, body = header_and_body.split("\r\n\r\n", 1)
    elif "\n\n" in header_and_body:
        header_block, body = header_and_body.split("\n\n", 1)
    else:
        header_block, body = header_and_body, ""
    headers = {}
    for line in header_block.splitlines()[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
    record = {"id": probe_id, "url": url, "status": status,
              "status_line": header_block.splitlines()[0] if header_block.strip() else "",
              "bytes": size, "time_total": time_total, "timeout": timeout, "headers": headers,
              "body_sha256": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()}
    try:
        json.loads(body)
        parsed_ok = True
    except (ValueError, TypeError):
        parsed_ok = False
    if not parsed_ok and not re.search(r"(Fatal error|Warning|Deprecated|Notice)", body):
        # The only responses that are not JSON and not a PHP diagnostic are ones the engine never
        # finished answering, and those are the row the CVE is about: `capped` says so in the record,
        # which is what `check` compares instead of a body hash (see gen_store_entry.answer_digest).
        record["capped"] = float(time_total) >= timeout - 0.5
    return dict(record, app=app_fields({"headers": headers, "body": body}))


def app_fields(response: dict) -> dict:
    """What the victim said about the request, from its headers, its body, or both.

    The application's contract (src/index.php) is that the request-shape fields are in headers set
    *before* the call and the call's result in the JSON body. A row the engine fatalled has headers and
    no JSON - PHP's own error text is the body - so `fatal` is taken from that text, tags stripped, and
    the rest of the row still comes from the headers. That is why the headers come first in the app and
    why a capture is not useful if it stores only bodies (lab/php-150728's header wall).
    """
    headers = response.get("headers") or {}
    fields = {
        "php": headers.get("X-Lab-PHP"), "sapi": None, "tz": headers.get("X-Lab-Tz"),
        "since": headers.get("X-Lab-Since"), "until": headers.get("X-Lab-Until"),
        "fn": headers.get("X-Lab-Fn"), "script": headers.get("X-Lab-Script"),
        "memory_limit": headers.get("X-Lab-Memory-Limit"), "error": headers.get("X-Lab-Error"),
    }
    if fields["php"]:
        parts = fields["php"].split(None, 1)
        fields["php_version"] = parts[0]
        fields["sapi"] = parts[1] if len(parts) > 1 else None
    body = response.get("body") or ""
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, dict) and "result" in parsed:
        for key in ("call_us", "transitions", "peak_mem", "error", "invoke", "first", "last", "return"):
            fields[key] = parsed["result"].get(key)
        fields["request_us"] = parsed.get("request_us")
    else:
        # With display_errors=On the web SAPI wraps the message in markup
        # (`<br /><b>Fatal error</b>:  Allowed memory size ... in <b>/var/www/html/index.php</b> on
        # line <b>168</b><br />`), so the tags come off before the message is taken. Two wrong versions
        # of this line, both caught by reading the artefact instead of trusting the code:
        # `re.search(r"Fatal error</b>:\s*(.*?)</b>", body)` captured the message *with* a stray
        # `<b>/var/www/html/index.php` in it, and replacing tags with a *space* turns
        # `<b>Fatal error</b>:` into `Fatal error :`, which the `Fatal error:` pattern then does not
        # match at all. Tags are deleted, not substituted.
        plain = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", body)).strip()
        fatal = re.search(r"(Fatal error:\s*.*)", plain, re.S)
        if fatal:
            fields["fatal"] = fatal.group(1).strip()[:200]
    return fields


def container_facts(role: str) -> dict:
    """The arm's identity, read from the running container and from PHP rather than from arms.tsv."""
    row = gen.arm(role)
    image = ssh_run("sudo -n podman inspect -f '{{.Config.Image}}' %s" % row["container"]).strip()
    return {"container": row["container"], "image": image, "port": row["port"],
            "url": gen.urls()[role],
            "app_log": ssh_run("sudo -n podman exec %s tail -c 4000 /var/log/lab/app.jsonl"
                               % row["container"]),
            # `podman logs`, never `tail /var/log/apache2/access.log`: in the official php:apache
            # image that path is a symlink to /dev/stdout (as are error.log and
            # other_vhosts_access.log), so `podman exec ... tail -n 40 /var/log/apache2/access.log`
            # reads the container's stdout pipe and never returns - a capture that hung for three
            # minutes on the arm's own log. `podman logs --tail` gives the same lines, in the
            # `fleetlab` format the vhost declares, and returns.
            "access_log": ssh_run("sudo -n podman logs --tail 60 %s 2>&1" % row["container"])}


# ---------------------------------------------------------------------------------------------
# one arm, and the whole capture
# ---------------------------------------------------------------------------------------------
def capture_arm(role: str) -> dict:
    """One arm: its identity, then every declared request, then its logs. Three ssh calls.

    The bodies live in `probes/<arm>.requests.json`, not in measured.json: measured.json is read by
    gen_store_entry.py on every --check-sync and a 1 MB JSON body in it would make the store's own
    digest depend on how verbose the victim was (lab/php-150630 keeps bodies in probes/ for the same
    reason). `app` holds what the victim said about the request (see app_fields) and is what the digest
    is computed from, so the manifest can be checked against the recording without re-reading bodies.
    """
    row = gen.arm(role)
    facts = container_facts(role)
    rows = [(probe["id"], "%s%s" % (facts["url"], request_target_suffix(probe)),
             probe.get("timeout", DEFAULT_TIMEOUT)) for probe in gen.PROBES]
    responses = curl_many(rows)
    requests = []
    for probe, response in zip(gen.PROBES, responses):
        record = dict(response, id=probe["id"], url=response["url"],
                      variants=probe["variants"], kind=probe["kind"])
        requests.append(record)
    arm_data = {"container": facts["container"], "image": facts["image"], "port": facts["port"],
                "url": facts["url"], "version": row["version"],
                # `php_banner` is the version the SAPI reported, which is the field
                # lab/exploits/<CVE>/manifest.json entries are checked against (friction-158: a lane
                # whose image tag said 8.0.32 and whose `php -v` said 8.0.31). Every row carries its own
                # X-Lab-PHP; the arm-level value is the first one that had one.
                "php_banner": next((r["app"].get("php_version") for r in requests
                                    if r["app"].get("php_version")), None)}
    arm_data["requests"] = requests
    arm_data["requests_by_id"] = {r["id"]: r for r in requests}
    return arm_data


def request_target_suffix(probe: dict) -> str:
    return probe["path"] + ("?" + probe["query"] if probe.get("query") else "")


def capture(persist: bool = True, only: str | None = None) -> dict:
    """Replay the table and record it - one arm at a time, writing after each.

    The first version buffered all three arms and wrote at the end, so a capture interrupted by the
    25 s ceiling on one slow row left nothing on disk and `check`/`--check-sync` still saw the old
    file. Writing after each arm means a partial run is still an honest run (the manifest's status
    follows the arms that are actually recorded), and `--arm` is how a single slow arm gets recaptured
    without paying for the other two.
    """
    # Read the existing record on every path, not only on `--arm`. `deployment` and `gateway_ab` are
    # not things a capture measures, and a full capture rebuilt `measured` from an empty dict, so any
    # re-run erased the listener record that `bin/exploit-status.py --require-deploy` reads out of the
    # manifest and left the A/B summary out of the store's `verify` line. `cli_sweep` moved here from
    # the same class of bug (PR #166 finding 6: the store said the sweep was "not recorded" while the
    # file it summarises was on disk); it is now derived from probes/ rather than typed.
    previous = gen.measured()
    measured = {"run_at": previous.get("run_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "host": "%s (%s)" % (gen.HOST, gen.HOST_IP), "cve": CVE,
                "arms": dict(previous.get("arms") or {}),
                "deployment": previous.get("deployment") or {},
                "gateway_ab": previous.get("gateway_ab") or {},
                "cli_sweep": gen.cli_sweep_from_probes()}
    if only:
        measured["arms"][only] = capture_arm(only)
        measured["run_dir"] = previous.get("run_dir", "")
        measured["effect_observed"] = effect_observed(measured)
        measured["runs"] = record_runs(measured)
        (LANE / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
        return measured
    measured["run_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    measured["arms"] = {}
    run_dir = None
    for row in gen.read_arms():
        print("[%s] capturing %d requests" % (row["role"], len(gen.PROBES)), flush=True)
        arm_data = capture_arm(row["role"])
        print("[%s] %s -> %s" % (row["role"], arm_data.get("php_banner"),
                                 "; ".join(sorted({gen.answer_digest(r) for r in arm_data["requests"]})
                                           [:4])), flush=True)
        measured["arms"][row["role"]] = arm_data
        if persist:
            measured["effect_observed"] = effect_observed(measured)
            measured["run_dir"] = "data/lab/poc-runs/%s" % write_run_dir(measured, run_dir is None)
            run_dir = Path(measured["run_dir"]).name
            measured["runs"] = record_runs(measured)
            (LANE / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
    if persist:
        print("wrote %s\nwrote %s" % (LANE / "measured.json", measured["run_dir"]), flush=True)
    return measured


def effect_observed(measured: dict) -> bool:
    """Whether the recorded run shows the CVE's effect, computed rather than asserted.

    `bin/exploit-regress.py` requires proof.exploit_works_without_control == "observed" for a
    `blocked` entry, and the rule in the ledger is that the effect has to be a thing the run shows. The
    effect here is a cost, so the check is the one the request table defines: on the vulnerable arm at
    least one declared positive row must show either the memory-exhaustion fatal (the array shape,
    which is what `5000000000000` produces) or a call whose measured duration exceeds the same call on
    the patched arm by the margin the lane documented - and the patched arm must not show it.

    Two arms answering `n=1` in 125.5 ms and 0.0 ms for the same URL is the observation; anything that
    fails to record one of those two rows makes this return False, which turns the manifest back to
    `unverified` rather than letting it claim `blocked`.
    """
    vuln = (measured.get("arms") or {}).get("vuln", {})
    patched = (measured.get("arms") or {}).get("patched", {})
    if not vuln.get("requests_by_id") or not patched.get("requests_by_id"):
        return False
    for row in gen.PROBES:
        if row["kind"] != "positive":
            continue
        vuln_row = vuln["requests_by_id"].get(row["id"]) or {}
        patched_row = patched["requests_by_id"].get(row["id"]) or {}
        if vuln_row.get("app", {}).get("fatal"):
            return True                                   # the request killed the engine's request
        vuln_us = vuln_row.get("app", {}).get("call_us")
        patched_us = patched_row.get("app", {}).get("call_us")
        if isinstance(vuln_us, int) and isinstance(patched_us, int) and vuln_us > patched_us * 20 + 5000:
            return True                                   # same answer, twenty times the cost
    return False


# ---------------------------------------------------------------------------------------------
# the artefacts
# ---------------------------------------------------------------------------------------------
def record_runs(measured: dict) -> dict:
    """The `runs` table `gen_store_entry._sessions` turns into the manifest's `sessions` list.

    `bin/exploit-upstream.py` requires a proven entry to cite at least one session that exists on disk
    under data/lab/{sessions,poc-runs,smuggle-runs}, and `bin/exploit-regress.py` checks each cited path
    exists - an empty `sessions` list satisfies "the field is present" while shipping an entry with no
    evidence anyone can open. The table is keyed by the full relative path, the way lab/php-150728's
    measured.json keys it, and it lists both runs this lane produces: the `poc.py capture` directory and,
    once it exists, the `gw-ab.py` directory.
    """
    runs: dict = {}
    run_dir = measured.get("run_dir") or ""
    if run_dir:
        runs[run_dir] = {"shows": "the run poc.py capture produced: probes/<arm>.json and "
                                  "probes/<arm>.requests.json for every declared request on every arm "
                                  "(status, headers, body digest, and for this CVE the engine's own "
                                  "call_us and peak_mem), plus each container's podman log and app.jsonl"}
    ab = (measured.get("gateway_ab") or {}).get("run") or ""
    if ab:
        runs[ab] = {"shows": "the run gw-ab.py produced: the two gateways rendered from one store "
                             "(--only / --exclude CVE-2026-150739), their policy.toml, detection.toml, "
                             "gateway.log, spool and every response body, and arms.json with the "
                             "per-request inline/origin classification"}
    for path, entry in (measured.get("runs") or {}).items():
        runs.setdefault(path, entry)
    return runs


def write_run_dir(measured: dict, reuse: bool = False) -> str:
    """`data/lab/poc-runs/<CVE>-<stamp>/` with the per-arm files and the app/apache logs.

    `bin/exploit-upstream.py` only ships evidence that lives under data/lab/{sessions,poc-runs,
    smuggle-runs}, and bin/exploit-regress.py checks that the directory the manifest names exists - so
    the run directory is written from `capture` and read by the generator, never the other way round.
    """
    if reuse and measured.get("run_dir"):
        return Path(REPO / measured["run_dir"]).name
    stamp = measured["run_at"].replace("-", "").replace(":", "")
    run_dir = RUNS_ROOT / ("%s-%s" % (CVE, stamp))
    run_dir.mkdir(parents=True, exist_ok=True)
    for role, arm_data in sorted(measured["arms"].items()):
        slim = {k: v for k, v in arm_data.items() if k != "requests"}
        (run_dir / ("%s.json" % role)).write_text(json.dumps(slim, indent=2, sort_keys=True) + "\n")
        (PROBES_DIR / ("%s.json" % role)).write_text(json.dumps(slim, indent=2, sort_keys=True) + "\n")
        (PROBES_DIR / ("%s.requests.json" % role)).write_text(
            json.dumps(arm_data["requests"], indent=2, sort_keys=True) + "\n")
        with (run_dir / ("%s.requests.json" % role)).open("w") as handle:
            json.dump(arm_data["requests"], handle, indent=2, sort_keys=True)
            handle.write("\n")
        if arm_data.get("app_log"):
            (run_dir / ("%s.app.jsonl" % role)).write_text(arm_data["app_log"])
        if arm_data.get("access_log"):
            (run_dir / ("%s.apache.log" % role)).write_text(arm_data["access_log"])
    (run_dir / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
    return run_dir.name


def row_variants() -> dict:
    """probe id -> which variant's slot the row exercises ("begin", "end" or None)."""
    out = {}
    for probe in gen.PROBES:
        if V_BEGIN in probe["variants"]:
            out[probe["id"]] = "begin"
        elif V_END in probe["variants"]:
            out[probe["id"]] = "end"
    return out


V_BEGIN_NOT_ROWS = row_variants()


def comparable(record: dict) -> str:
    """The part of a recorded row that must be identical in every capture of the same lane.

    `gen_store_entry.answer_digest` deliberately includes `call_us` and `peak_mem`, because for this CVE
    the cost *is* the finding and the store's `verify:` line has to quote it. Those two numbers are not
    reproducible between runs - the same `/index.php?until=2147483647` request peaked at 2 097 152 and at
    81 788 928 bytes on two captures a minute apart, and the duration of the pair row moves between 69 ms
    and 71 ms - so comparing digests would make `check` fail on a healthy lane (the first version of this
    function stripped `call_us` only and still reported 50 of 93 rows as different).

    What is reproducible, and therefore what is compared: the status, the number of transitions, the
    message the engine used when it refused the request (that message is the version fingerprint), and
    whether the row was capped. The *cost* is compared as the claim the lane makes, in `claim_holds`.
    """
    app = (record or {}).get("app") or {}
    status = (record or {}).get("status")
    if (record or {}).get("capped"):
        return "status=%s capped" % status
    if app.get("error"):
        return "status=%s error=%s" % (status, app["error"])
    if app.get("fatal"):
        return "status=%s fatal=%s" % (status, app["fatal"])
    if app.get("transitions") is None:
        return "status=%s body=%s" % (status, (record or {}).get("body_sha256", "")[:12])
    return "status=%s n=%s" % (status, app.get("transitions"))


def claim_holds(probe: dict, vuln: dict, patched: dict) -> tuple[bool, str]:
    """For a `since=` row: does the vulnerable arm still cost what the entry claims it costs?

    The entry's claim for the begin variant is not "the answer differs" - it is identical on both arms -
    it is "the unfixed engine spends ~3 000x the time on the same answer" (71 ms against 22 us, measured).
    A replay has to re-establish *that*, which a byte comparison of two rows does not: two captures of a
    *fixed* engine would agree with each other and still lose the evidence. So the ratio is checked, with
    a factor of ten as the failure threshold - the measured ratio is 3 000, so the check would only fail
    if the fix started running the loop again, and not because the CPU was busy.
    """
    if not vuln or not patched:
        return True, "not recorded"
    if probe["kind"] != "positive" or V_BEGIN_NOT_ROWS.get(probe["id"]) != "begin":
        return True, ""
    v = (vuln.get("app") or {}).get("call_us")
    p = (patched.get("app") or {}).get("call_us")
    if not isinstance(v, int) or not isinstance(p, int):
        return True, ""
    if v >= 10 * max(p, 1):
        return True, "%s us vs %s us (%.0fx)" % (v, p, v / max(p, 1))
    return False, "%s us vs %s us (%.1fx, expected >=10x)" % (v, p, v / max(p, 1))


def check() -> int:
    """Replay the table and re-establish the entry's claims; exit 0 when they still hold.

    Writes nothing (that is `capture`'s job). Prints a row only when something is wrong, plus the two
    numbers the entry is built on, so the output is readable as a proof and not as a diff.
    """
    previous = gen.measured()
    if not previous:
        print("no measured.json - run ./poc.py capture first", file=sys.stderr)
        return 2
    current = capture(persist=False)
    problems, claims = [], []
    for row in gen.read_arms():
        old = (previous.get("arms") or {}).get(row["role"], {}).get("requests_by_id") or {}
        new = current["arms"][row["role"]]["requests_by_id"]
        for probe in gen.PROBES:
            was, now = comparable(old.get(probe["id"])), comparable(new.get(probe["id"]))
            if old.get(probe["id"]) and was != now:
                problems.append("%-10s %-24s recorded=%s now=%s" % (row["role"], probe["id"], was, now))
    for probe in gen.PROBES:
        ok, note = claim_holds(probe,
                               current["arms"]["vuln"]["requests_by_id"].get(probe["id"], {}),
                               current["arms"]["patched"]["requests_by_id"].get(probe["id"], {}))
        if note and not ok:
            problems.append("claim     %-24s %s" % (probe["id"], note))
        elif note:
            claims.append("  %-24s %s" % (probe["id"], note))
    for line in problems:
        print("FAIL " + line)
    print("the begin-variant rows the entry's claim rests on (vuln vs patched, this run):")
    print("\n".join(claims[:8]) or "  (none recorded)")
    print("%d rows compared, %d problems (%s)"
          % (len(gen.read_arms()) * len(gen.PROBES), len(problems), current["run_at"]))
    return 1 if problems else 0


def main(argv=None) -> int:
    import argparse                                          # noqa: PLC0415
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["capture", "check", "show", "run-dir"])
    parser.add_argument("arm", nargs="?", help="arm role for `show` (vuln|patched|probe-28)")
    parser.add_argument("--arm", dest="only_arm", default=None,
                        help="capture one arm only and merge it into measured.json (slower arm)")
    args = parser.parse_args(argv)

    if args.command == "capture":
        capture(only=args.only_arm)
        return 0
    if args.command == "check":
        return check()
    if args.command == "run-dir":
        print(gen.measured().get("run_dir", ""))
        return 0
    if not args.arm:
        print("show needs an arm role", file=sys.stderr)
        return 2
    data = gen.measured().get("arms", {}).get(args.arm)
    if not data:
        print("no recorded arm %r" % args.arm, file=sys.stderr)
        return 2
    print(json.dumps({k: v for k, v in data.items() if k != "requests"}, indent=2, sort_keys=True))
    for row in data["requests"]:
        print("%-26s %-6s %s" % (row["id"], row["status"], gen.answer_digest(row)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
