#!/usr/bin/env python3
"""CVE-2026-151055 - replay the declared requests on every arm and record what each one answers.

    ./poc.py capture            # replay all rows on both arms; write probes/ and measured.json
    ./poc.py check              # replay again, compare digests with measured.json; exit 0 iff identical
    ./poc.py show vuln          # print what one arm answers, the way probes/vuln.json records it
    ./poc.py run-dir            # the data/lab/poc-runs/<run> directory the last capture wrote

Why this file exists even though the store entry and the manifest are generated
-------------------------------------------------------------------------------
`bin/exploit-regress.py` accepts a `blocked` verdict only if a *named, replayable run* is on disk
(`proof.evidence`), and `bin/exploit-upstream.py` refuses an entry whose evidence lives outside
`data/lab/{sessions,poc-runs,smuggle-runs}` (an export ships only those three). This tool is what
produces both: the run directory and, through gen_store_entry.py, the `verify:` text the store
quotes. The three rules lab/php-150739's poc.py states and this file inherits:

  * `curl`, not `urllib` - a client that hides a truncated body hides the vulnerability, and on
    this CVE the missing response *is* the finding: a row where the worker segfaults has no HTTP
    response at all, and only curl reports `000` with `curl: (52) Empty reply from server`;
  * the whole response is kept (status line, every header, body up to 4 KB + a sha256 of all of
    it) because the `X-Lab-*` headers are the request's own shape as the application saw it
    (lab/apps/php.md: a header set after the first echo is dropped - the 128988/126714 wall this
    lane already paid for once);
  * the arm's identity is read from podman and from PHP, not from arms.tsv (friction-158).

The arm's segfault ledger is part of the capture: `podman logs | grep -c "Segmentation fault"` is
counted before and after each arm's batch, so a crash claimed from a request is corroborated by
the container's own `[core:notice] child pid ... exit signal Segmentation fault (signal 11)` line
rather than by curl's exit code alone.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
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
RUNS_ROOT = REPO / "data" / "lab" / "poc-runs"
SSH_BASE = ["ssh", "-n", "-o", "BatchMode=yes", "operator@10.20.0.226"]
DEFAULT_TIMEOUT = 15
MAX_BODY_KEPT = 4096

R = "@@R@@"   # separates responses
S = "@@S@@"   # separates a response from the curl -w statistics that follow it


def ssh_run(command: str) -> str:
    """Run one command on ff-apache02 and return stdout+stderr (`-n` always, lab/php-150185)."""
    result = subprocess.run(SSH_BASE + [command], capture_output=True, text=True)
    return (result.stdout or "") + (result.stderr or "")


def curl_batch(rows: list[tuple[str, str, int, str]]) -> list[dict]:
    """Many requests in ONE ssh call, one parsed record per row, in order.

    rows are (probe_id, url, timeout, body_arg); `body_arg` carries `-X POST` plus
    `--data-binary @<remote path>` for POST rows, which is why a single `curl_many` cannot just
    take URLs (the sibling lanes learned this; see lab/php-150739/poc.py's marker comment).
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

    A segfaulting worker answers with `curl: (52) Empty reply from server` and status 000; that
    is recorded as `crashed: true`, which is what gen_store_entry.answer_digest reports instead of
    a body hash - the absence *is* the measurement.
    """
    head, sep, body_and_stats = chunk.partition(S)
    if not sep:
        return {"id": probe_id, "url": url, "error": "no-statistics-marker", "raw": chunk[:400]}
    lines = body_and_stats.strip().splitlines()
    stats = lines[-1].split() if lines else []
    status = int(stats[0]) if stats and stats[0].isdigit() else None
    _, _, header_and_body = head.partition("\n")          # first printed line is the probe id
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
    app = {}
    try:
        parsed = json.loads(full_body)
        if isinstance(parsed, dict):
            app = parsed
    except (ValueError, TypeError):
        pass
    # X-Lab-* headers are the app's own report even when the body is not JSON (the serve form
    # answers with raw WSDL bytes; POST/fetch answers with the app's JSON).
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


def segfault_ledger(role: str) -> tuple[int, list[str]]:
    """(count, last lines) of the container's segfault notices - the crash's own corroboration."""
    container = gen.arm(role)["container"]
    out = ssh_run("sudo -n podman logs %s 2>&1 | grep -E 'Segmentation fault|child pid'"
                  % container)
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
    # url = arm base (http://10.20.0.226:8159) + request target (/soap.php?wsdl=...)
    responses = curl_batch(rows)
    after, last_lines = segfault_ledger(role)
    record = dict(facts)
    record["segfault_lines_before"] = before
    record["segfault_lines_after"] = after
    record["segfault_log_tail"] = last_lines
    record["requests"] = responses
    record["requests_by_id"] = {r["id"]: r for r in responses}
    return record


def capture(persist: bool = True) -> dict:
    arms = {}
    for row in gen.read_arms():
        print("[%s] capturing %d requests" % (row["role"], len(gen.PROBES)), flush=True)
        arms[row["role"]] = capture_arm(row["role"])

    vuln_rows = arms.get("vuln", {}).get("requests", [])
    patched_rows = arms.get("patched", {}).get("requests", [])
    vuln_crashes = sum(1 for r in vuln_rows if r.get("crashed"))
    patched_crashes = sum(1 for r in patched_rows if r.get("crashed"))
    # The claim this lane makes (see gen.NOTES): every PoC-shape request ends the vuln worker, and
    # the patched arm never crashes (it answers the fix's faultstring instead).
    effect_observed = vuln_crashes >= 6 and patched_crashes == 0

    run_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # directory-name form, as the sibling runs use (CVE-2026-150739-20261218T173642Z)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    previous = gen.measured() if gen.MEASURED.exists() else {}
    measured = {
        "cve": CVE,
        "run_at": run_at,
        "host": gen.HOST,
        "arms": arms,
        "effect_observed": bool(effect_observed),
        "vuln_crashes": vuln_crashes,
        "patched_crashes": patched_crashes,
        "gateway_ab": previous.get("gateway_ab") or {},
        "sessions": previous.get("sessions") or {},
        "deployment": previous.get("deployment"),
        "runs": dict(previous.get("runs") or {}),
    }
    if not persist:
        return measured

    run_dir = RUNS_ROOT / ("%s-%s" % (CVE, stamp))
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
    for role, record in arms.items():
        (run_dir / ("%s.json" % role)).write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n")
        (run_dir / ("%s.requests.json" % role)).write_text(
            json.dumps(record["requests"], indent=2, sort_keys=True) + "\n")
        PROBES_DIR.mkdir(parents=True, exist_ok=True)
        (PROBES_DIR / ("%s.json" % role)).write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n")
        (PROBES_DIR / ("%s.requests.json" % role)).write_text(
            json.dumps(record["requests"], indent=2, sort_keys=True) + "\n")
    measured["run_dir"] = "data/lab/poc-runs/%s" % run_dir.name
    measured["runs"] = record_runs(measured)
    gen.MEASURED.write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
    print("wrote %s\nwrote %s" % (gen.MEASURED, measured["run_dir"]), flush=True)
    return measured


def check() -> int:
    """Replay and compare digests against measured.json (the sibling lanes' `check` contract)."""
    current = gen.measured()
    if not current:
        print("no measured.json - run capture first")
        return 1
    fresh = capture(persist=False)
    problems = []
    for role in current.get("arms", {}):
        old = (current["arms"][role].get("requests_by_id")
               or {r["id"]: r for r in current["arms"][role].get("requests", [])})
        new = fresh["arms"][role]["requests_by_id"]
        for pid, rec in old.items():
            if pid not in new:
                problems.append("%s/%s missing in new capture" % (role, pid))
            elif gen.answer_digest(rec) != gen.answer_digest(new[pid]):
                problems.append("%s/%s\n    was: %s\n    now: %s"
                                % (role, pid, gen.answer_digest(rec), gen.answer_digest(new[pid])))
    print("checked %d rows, %d problems (run %s)"
          % (len(current.get("arms", {})) * len(gen.PROBES), len(problems),
             current.get("run_at")))
    for p in problems[:10]:
        print("  " + p)
    return 0 if not problems else 1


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


def record_runs(measured: dict) -> dict:
    """The `runs` map after any update: the poc run directory plus the recorded gateway A/B.

    lab/php-150739 keeps the same function in its poc.py so the manifest's `sessions` list (built
    by gen_store_entry._sessions from this map) always cites both artifacts of the lane, not just
    whichever one ran last.
    """
    runs: dict = {}
    if measured.get("run_dir"):
        runs[measured["run_dir"]] = {
            "shows": "the run poc.py capture produced: <arm>.json and <arm>.requests.json for "
                     "every declared request on every arm (status, headers, body sha256+preview, "
                     "crashed flag), plus each container's segfault ledger before and after the "
                     "batch"}
    ab_run = (measured.get("gateway_ab") or {}).get("run")
    if ab_run:
        runs[ab_run] = {
            "shows": "the gateway A/B recorded by gw-ab.py: arms.json plus with/ and without/ "
                     "(policy.toml, detection.toml, gateway.log, spool/, bodies/) for the "
                     "--only/--exclude pair rendered from one commit"}
    return runs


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
    if cmd == "run-dir":
        print(gen.measured().get("run_dir", ""))
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main())
