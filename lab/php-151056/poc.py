#!/usr/bin/env python3
"""CVE-2026-151056 - replay the declared requests on every arm and record what each one answers.

    ./poc.py capture            # replay every row on both arms; write probes/ and measured.json
    ./poc.py check              # replay again, compare digests with measured.json; exit 0 iff identical
    ./poc.py show vuln          # print what one arm answers, the way probes/vuln.json records it
    ./poc.py differential       # the table: same request, two PHP versions, the two answers
    ./poc.py run-dir            # the data/lab/poc-runs/<run> directory the last capture wrote

Why this file exists even though the store entry and the manifest are generated
-------------------------------------------------------------------------------
`bin/exploit-regress.py` accepts a `blocked` verdict only if a *named, replayable run* is on disk
(`proof.evidence`), and `bin/exploit-upstream.py` refuses an entry whose evidence lives outside
`data/lab/{sessions,poc-runs,smuggle-runs}` (an export ships only those three). This tool produces
both: the run directory, and through gen_store_entry.py the `verify:` text the store quotes.

The rules the sibling lanes' poc.py files state and this file inherits, each with the wall it came
from:

  * `curl`, not `urllib` - a client that hides a truncated body hides the vulnerability, and on this
    CVE the missing response *is* half the finding: a row whose worker segfaults has no HTTP response
    at all, and only curl reports `000` with `curl: (52) Empty reply from server` (lab/php-150630's
    curl-(18) wall, lab/php-150739's rule);
  * the whole response is kept (status line, every header, body up to 4 KB plus a sha256 of all of
    it), because the `X-Lab-*` headers are the request's own shape as the application saw it
    (lab/apps/php.md: a header set after the first echo is dropped - the 128988/126714 wall);
  * the arm's identity is read from podman and from PHP, not from arms.tsv (friction-158: a lane
    whose `victims.json` named a container that did not exist, and a tag that disagreed with the
    binary behind it);
  * `ssh -n` on every call that is not feeding a pipe (lab/php-150185/deploy.sh:31 - without -n, ssh
    eats the loop's stdin and the loop runs once with exit 0), and one ssh call for the whole batch
    rather than one per request, so a slow arm cannot be mistaken for a hanging client;
  * the segfault ledger is part of the capture: `podman logs | grep Segmentation fault` counted
    before and after each arm's batch, so a crash claimed from a request is corroborated by the
    container's own `child pid ... exit signal Segmentation fault (signal 11)` line rather than by
    curl's exit code alone.

What this lane adds to the pattern
-------------------------------------------------------------------------------
An expectation table, derived rather than typed. `gen.expected_shape(role, request)` says what each
arm must answer for each row - `crashed` where the fixture is the crash fixture and the arm is
8.4.26, the fix's own faultstring where the arm is 8.4.29, `ok` where both engines construct, the
older `recursive group/attributeGroup 'ref'` fault for the two cycle fixtures - and `check` refuses
a capture in which a row answers anything else. Without it, a vuln arm that had stopped crashing
(stopped container, wrong image, a rebuilt image answering like 8.4.29 - all of them happened in
lab/php-150185) would still produce a perfectly valid measured.json, and `check` - which only
compares one run against the last - would report success forever.

`differential` prints the table every lane must be able to print: one request, two PHP versions, the
two answers, and whether they differ the way the row claims. For an engine CVE the claim is a *pair*
of responses, not one response, and a table where every row differs is as suspicious as one where
none does - the rows that agree by design (the app's own pages, the benign fixtures, and the two
cycle fixtures the advisory says 8.4.26 already rejects) are what stop the entry claiming more than
it measured.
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
PROBES_DIR = LANE / "probes"
MEASURED = gen.MEASURED
RUNS_ROOT = REPO / "data" / "lab" / "poc-runs"
# `-n` always (lab/php-150185), the address rather than the name (ff-apache02 does not resolve
# here), and the same options deploy.sh uses so a probe and a deploy agree on how they reach the box.
SSH_BASE = ["ssh", "-n", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=10", gen.HOST_IP]
DEFAULT_TIMEOUT = 30
MAX_BODY_KEPT = 4096

R = "@@R@@"   # separates responses
S = "@@S@@"   # separates a response from the curl -w statistics that follow it


def ssh_run(command: str) -> str:
    """Run one command on ff-apache02 and return stdout+stderr; never raises on a non-zero exit.

    A 404 and a segfaulted worker both make `curl` fail, and their exit code is the finding, so it
    is captured in the statistics string (see `parse_response`) instead of aborting the batch - the
    same reason lab/php-151055's ssh_run discards nothing.
    """
    result = subprocess.run(SSH_BASE + [command], capture_output=True, text=True)
    return (result.stdout or "") + (result.stderr or "")


def curl_batch(rows: list[tuple[str, str, int, str]]) -> list[dict]:
    """Many requests in ONE ssh call, one parsed record per row, in order.

    Rows are (probe_id, url, timeout, body_arg); `body_arg` carries `-X POST` plus
    `--data-binary @<remote path>` for the POST rows, which is why one `curl_many` cannot just take
    URLs (lab/php-150739's marker comment; the remote path is the deploy directory, so the exact
    bytes the store declares as the fixture are what get sent - friction-155's inline-body rule).
    """
    parts = ["printf '%s%s\\n' ; curl -sS -i -m %d %s '%s' -w '\\n%s%%{http_code} %%{size_download} "
             "%%{time_total} %%{exitcode}' 2>&1"
             % (R, pid, timeout, body_arg, url, S) for pid, url, timeout, body_arg in rows]
    stdout = ssh_run("; ".join(parts))
    chunks = [c for c in stdout.split(R)][1:]
    if len(chunks) != len(rows):
        raise SystemExit("curl_batch: asked for %d requests, got %d responses\n%s"
                         % (len(rows), len(chunks), stdout[:400]))
    return [parse_response(pid, url, chunk) for (pid, url, _, _), chunk in zip(rows, chunks)]


def parse_response(probe_id: str, url: str, chunk: str) -> dict:
    """Split one batch entry into id / status / headers / body / curl's counters.

    A segfaulting worker answers with `curl: (52) Empty reply from server` and status 000; that is
    recorded as `crashed: true`, which is what `gen.answer_digest` reports instead of a body hash -
    the absence *is* the measurement (lab/php-150630: measure the absence, don't describe it).
    """
    head, sep, body_and_stats = chunk.partition(S)
    if not sep:
        return {"id": probe_id, "url": url, "error": "no-statistics-marker", "raw": chunk[:400]}
    lines = body_and_stats.strip().splitlines()
    stats = lines[-1].split() if lines else []
    status = int(stats[0]) if stats and stats[0].isdigit() else None
    _, _, header_and_body = head.partition("\n")          # first printed line is the probe id
    header_and_body = strip_interim_responses(header_and_body)
    if "\r\n\r\n" in header_and_body:
        header_block, full_body = header_and_body.split("\r\n\r\n", 1)
    elif "\n\n" in header_and_body:
        header_block, full_body = header_and_body.split("\n\n", 1)
    else:
        header_block, full_body = header_block_and_body_workaround(header_and_body)
    headers = {}
    for line in header_block.splitlines()[1:] if header_block.strip() else []:
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
    record = {"id": probe_id, "url": url, "status": status,
              "status_line": header_block.splitlines()[0] if header_block.strip() else "",
              "bytes": len(full_body.encode("utf-8", "replace")),
              "curl_exit": stats[3] if len(stats) > 3 else None,
              "headers": headers,
              "body_sha256": hashlib.sha256(full_body.encode("utf-8", "replace")).hexdigest(),
              "body_preview": full_body[:MAX_BODY_KEPT]}
    if status in (None, 0) or "Empty reply from server" in head:
        record["crashed"] = True
    app: dict = {}
    try:
        parsed = json.loads(full_body)
        if isinstance(parsed, dict):
            app = parsed
    except (ValueError, TypeError):
        pass
    # X-Lab-* headers are the app's own report even when the body is not JSON (the serve form answers
    # with raw WSDL bytes; the fetch and POST forms answer with the app's JSON).
    for name in ("X-Lab-App", "X-Lab-Script", "X-Lab-Route", "X-Lab-PHP", "X-Lab-Error",
                 "X-Lab-Body-Sha256", "X-Lab-Wsdl", "X-Lab-Soap-Server", "X-Lab-Soap-Client"):
        if name in headers:
            app.setdefault("headers", {})[name] = headers[name]
    if app:
        record["app"] = app
    return record


def header_block_and_body_workaround(s: str) -> tuple[str, str]:
    """A crashed response has no header block at all: curl's error line *is* the chunk."""
    return s, ""


def strip_interim_responses(s: str) -> str:
    """Drop curl's `HTTP/1.1 100 Continue` interim responses before splitting headers from body.

    Found on the first capture, on one row only: the 2.3 MB POST (`post-group-chain-32000`) makes
    curl send `Expect: 100-continue`, and `curl -i` prints the interim response as
    `HTTP/1.1 100 Continue\n\n` - with LF endings, while the real response's headers end with CRLF.
    The header/body split therefore matched the interim response's blank line and put the *real*
    header block, `Date:` included, inside the recorded body, so that row's body hash changed every
    second and `check` reported a difference on a response that had not changed at all (measured:
    `status=500 body=8ccd405f0494` -> `45fde1f43e51` on two captures eight seconds apart, while the
    response bytes were byte-identical: `sha256` of the raw reply matched). The smaller POST bodies
    never showed it because curl does not send the Expect header for them.

    The general rule this encodes: the record's body must be the *response* body. Anything the
    transport adds (an interim response, a chunk-size line, a gzip wrapper) belongs to the transport,
    because a hash of it makes "same answer" unanswerable - the same reason lab/php-150630 hashes a
    body instead of quoting a body that carries a timestamp.
    """
    while True:
        # the whole status line, not just the code: `HTTP/1.1 100 Continue` - a pattern written as
        # `1\d\d\r?\n` matches the code and then demands a newline where the reason phrase starts, and
        # silently matches nothing (the same slip lab/php-151055's answer_digest carried for its
        # `ok|fault` alternation). Both line endings are handled here; gw-ab.py's copy documents why
        # the two files cannot share one implementation.
        match = re.match(r"^HTTP/[0-9.]+ 1\d\d[^\r\n]*\r?\n\r?\n", s)
        if not match:
            break
        s = s[match.end():]
    return s


def segfault_ledger(role: str) -> tuple[int, list[str]]:
    """(count, last lines) of the container's segfault notices - the crash's own corroboration."""
    container = gen.arm(role)["container"]
    out = ssh_run("sudo -n podman logs %s 2>&1 | grep -E 'Segmentation fault|child pid'" % container)
    lines = [ln for ln in out.splitlines() if "Segmentation fault" in ln]
    return len(lines), lines[-3:]


def container_facts(role: str) -> dict:
    """The arm's identity, read from the running container and from PHP rather than from arms.tsv."""
    row = gen.arm(role)
    image = ssh_run("sudo -n podman inspect -f '{{.Config.Image}}' %s" % row["container"]).strip()
    php = ssh_run("sudo -n podman exec %s php -v 2>/dev/null | head -1" % row["container"]).strip()
    return {"container": row["container"], "image": image, "port": row["port"],
            "php_banner": php, "url": gen.urls()[role], "version": row["version"]}


def capture_arm(role: str) -> dict:
    """One arm: identity, segfault ledger, every declared request, segfault ledger again."""
    facts = container_facts(role)
    before, _ = segfault_ledger(role)
    rows = [(probe["id"], "%s%s" % (facts["url"], gen.request_url(probe)),
             probe.get("timeout", DEFAULT_TIMEOUT), gen.request_body_arg(probe))
            for probe in gen.PROBES]
    # url = arm base (http://10.20.0.226:8161) + request target (/soap.php?wsdl=...)
    responses = curl_batch(rows)
    after, last_lines = segfault_ledger(role)
    record = dict(facts)
    record["segfault_lines_before"] = before
    record["segfault_lines_after"] = after
    record["segfault_log_tail"] = last_lines
    record["requests"] = responses
    record["requests_by_id"] = {r["id"]: r for r in responses}
    return record


def effects(measured: dict) -> dict:
    """Crash counts and the effect verdict, derived from the table rather than from a magic number.

    `effect_observed` for this CVE means something narrower than "the vuln arm crashed": every row
    the table says must end the 8.4.26 worker (`gen.expected_shape` == "crashed") must in fact be
    recorded as ended, *and* the patched arm must have survived all of them (0 crashes). A lane that
    crashed on two of five crash rows, or that crashed on the patched arm too, says something else.
    """
    out: dict = {}
    for role, arm_data in (measured.get("arms") or {}).items():
        recorded = arm_data.get("requests_by_id") or {}
        expected_crash = [r["id"] for r in gen.PROBES
                          if gen.expected_shape(role, r) == "crashed"]
        observed_crash = sorted(pid for pid, rec in recorded.items() if rec.get("crashed"))
        out[role] = {"expected_crash_rows": sorted(expected_crash),
                     "observed_crash_rows": observed_crash,
                     "crashes": len(observed_crash)}
    vuln, patched = out.get("vuln", {}), out.get("patched", {})
    measured["effect_observed"] = bool(
        vuln and patched
        and sorted(vuln["observed_crash_rows"]) == sorted(vuln["expected_crash_rows"])
        and patched["crashes"] == 0)
    measured["arms_effects"] = out
    return measured


def capture(persist: bool = True) -> dict:
    arms = {}
    for row in gen.read_arms():
        print("[%s] capturing %d requests" % (row["role"], len(gen.PROBES)), flush=True)
        arms[row["role"]] = capture_arm(row["role"])

    previous = gen.measured() if MEASURED.exists() else {}
    run_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    measured = {
        "cve": CVE,
        "run_at": run_at,
        "host": gen.HOST,
        "host_ip": gen.HOST_IP,
        "arms": arms,
        "gateway_ab": previous.get("gateway_ab") or {},
        "sessions": previous.get("sessions") or {},
        "deployment": previous.get("deployment"),
        "runs": dict(previous.get("runs") or {}),
    }
    effects(measured)
    if not persist:
        return measured

    run_dir = RUNS_ROOT / ("%s-%s" % (CVE, stamp))
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
    for role, record in arms.items():
        (run_dir / ("%s.json" % role)).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        (run_dir / ("%s.requests.json" % role)).write_text(
            json.dumps(record["requests"], indent=2, sort_keys=True) + "\n")
        PROBES_DIR.mkdir(parents=True, exist_ok=True)
        (PROBES_DIR / ("%s.json" % role)).write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        (PROBES_DIR / ("%s.requests.json" % role)).write_text(
            json.dumps(record["requests"], indent=2, sort_keys=True) + "\n")
    measured["run_dir"] = "data/lab/poc-runs/%s" % run_dir.name
    measured["runs"] = record_runs(measured)
    MEASURED.write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
    print("wrote %s\nwrote %s" % (MEASURED, measured["run_dir"]), flush=True)
    return measured


def record_runs(measured: dict) -> dict:
    """The `runs` map after any update: the poc run directory plus the recorded gateway A/B.

    lab/php-150739 and lab/php-151055 keep this function in poc.py so the manifest's `sessions` list
    (built by gen_store_entry._sessions from this map) always cites both artefacts of the lane, not
    just whichever one ran last.
    """
    runs: dict = {}
    if measured.get("run_dir"):
        runs[measured["run_dir"]] = {
            "shows": "the run poc.py capture produced: <arm>.json and <arm>.requests.json for every "
                     "declared request on every arm (status, headers, body sha256+preview, curl exit "
                     "code, crashed flag), plus each container's segfault ledger before and after the "
                     "batch and the derived crash table (expected vs observed per arm)"}
    ab_run = (measured.get("gateway_ab") or {}).get("run")
    if ab_run:
        runs[ab_run] = {
            "shows": "the gateway A/B recorded by gw-ab.py: arms.json plus with/ and without/ "
                     "(policy.toml, detection.toml, gateway.log, spool/, bodies/) for the "
                     "--only/--exclude pair rendered from one commit"}
    return runs


FAULT_IN_BODY = re.compile(r'^status=(\d+) \w+=fault "(.*)"$')


def matches(shape: str, recorded: dict) -> bool:
    """Does a recorded response satisfy the row's expected shape? (see gen.expected_shape)

    Three forms, because the victim answers in two styles and one shape is intrinsically loose:

      * `page` / `crashed` - a prefix. A route the app does not parse is judged on its status alone
        (its body bytes are hashed in full in probes/*.json either way), and a dead worker is judged
        on the fact that it died: curl's exit code (`52` empty reply, `28` timeout) is recorded but
        not asserted, and the container's own segfault ledger is the corroboration.
      * an exact digest, e.g. `status=200 soap_client=ok`.
      * a **fault** expectation against the other response style. `src/index.php` answers a GET with
        its own JSON (`soap_client=fault "..."`) but answers a POST whose SoapServer construction
        fails with the engine's SOAP envelope XML, so the digest is `status=500 body=<sha>` and the
        faultstring is in the body rather than in a field. The expectation is written in the JSON
        form (that is the form the store's `verify:` text quotes), so for a body-style digest the
        check is: same status, and the expected faultstring present in the recorded body.
        lab/php-151055 has the same asymmetry in its probes (`post-server | 500 | ... ok` style rows
        carry no `app` field) and its check never compared expectations, so the divergence stayed
        invisible there; asserting it here is what stops "we recorded something" from passing as "we
        recorded the right thing".
    """
    digest = answer_digest(recorded)
    if shape == "page":
        return digest.startswith("status=200")
    if shape == "crashed":
        return digest.startswith("status=000")
    if digest == shape:
        return True
    expected = FAULT_IN_BODY.match(shape)
    if expected and digest.startswith("status=%s body=" % expected.group(1)):
        return expected.group(2) in (recorded.get("body_preview") or "")
    return False


def check() -> int:
    """Replay and compare against measured.json, and against the table's expectation for every row.

    Two questions, both answered from the capture: (1) does a fresh run reproduce the recorded
    digests (lab/php-150630's `check` contract), and (2) does every recorded digest still look the
    way `gen.expected_shape` says that arm must answer - the half that catches an arm that changed
    (rebuilt image, dead container, wrong version) while the recorded run stayed passable.
    """
    current = gen.measured()
    if not current:
        print("no measured.json - run capture first")
        return 1
    fresh = capture(persist=False)
    problems = []
    rows = 0
    for role in current.get("arms", {}):
        old = (current["arms"][role].get("requests_by_id")
               or {r["id"]: r for r in current["arms"][role].get("requests", [])})
        new = fresh["arms"][role]["requests_by_id"]
        for probe in gen.PROBES:
            rows += 1
            pid = probe["id"]
            if pid not in new:
                problems.append("%s/%s missing in new capture" % (role, pid))
                continue
            digest = gen.answer_digest(new[pid])
            if pid in old and gen.answer_digest(old[pid]) != digest:
                problems.append("%s/%s\n    was: %s\n    now: %s"
                                % (role, pid, gen.answer_digest(old[pid]), digest))
            shape = gen.expected_shape(role, probe)
            if not matches(shape, new[pid]):
                problems.append("%s/%s answers %s, the table expects %s" % (role, pid, digest, shape))
    print("checked %d rows, %d problems (run %s, effect_observed=%s)"
          % (rows, len(problems), current.get("run_at"), current.get("effect_observed")))
    for problem in problems[:12]:
        print("  " + problem)
    return 0 if not problems else 1


answer_digest = gen.answer_digest          # the lane's one digest definition, re-exported


def show(role: str) -> int:
    path = PROBES_DIR / ("%s.json" % role)
    if not path.exists():
        print("no %s" % path)
        return 1
    record = json.loads(path.read_text())
    print(json.dumps({k: v for k, v in record.items() if k != "requests"}, indent=2)[:2000])
    for r in record.get("requests", []):
        print(gen.answer_digest(r), "  <-", r["id"])
    return 0


def differential() -> int:
    """Print the table: one request, two PHP versions, the two answers, and whether they differ."""
    data = gen.measured()
    if not data:
        print("no measured.json - run capture first")
        return 1
    rows = [r for r in gen.PROBES if r["variants"]]
    plain = [r for r in gen.PROBES if not r["variants"]]
    print("differential table (%s, run %s)" % (MEASURED.name, data.get("run_at")))
    disagreements = 0
    for group, label in ((rows, "declared"), (plain, "undeclared")):
        print("\n%s rows (%d):" % (label, len(group)))
        for row in group:
            cells = {}
            for role in sorted(gen.urls()):
                recorded = (data.get("arms") or {}).get(role, {}).get("requests_by_id", {})
                cells[role] = gen.answer_digest(recorded[row["id"]]) if row["id"] in recorded \
                    else "missing"
            differing = len(set(cells.values())) > 1
            if label == "declared" and differing:
                disagreements += 1
            print("  %-30s %-26s %s  %s"
                  % (row["id"], "/".join(row["variants"]) or "-",
                     "differ" if differing else "agree ",
                     " | ".join("%s=%s" % (k, cells[k]) for k in sorted(cells))))
    print("\ndeclared rows that differ across the two arms: %d of %d" % (disagreements, len(rows)))
    for role, entry in sorted((data.get("arms_effects") or {}).items()):
        print("%s: %d crashes, expected %d (%s)"
              % (role, entry["crashes"], len(entry["expected_crash_rows"]),
                 ", ".join(entry["expected_crash_rows"])))
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 1
    cmd = argv[0]
    if cmd == "capture":
        capture()
        return 0
    if cmd == "check":
        return check()
    if cmd == "show" and len(argv) > 1:
        return show(argv[1])
    if cmd == "differential":
        return differential()
    if cmd == "run-dir":
        print(gen.measured().get("run_dir", ""))
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
