#!/usr/bin/env python3
"""CVE-2026-150728 PoC harness: replay the request table on every arm, record what each one said.

What this proves, and what it does not
-------------------------------------
The CVE is a *behaviour difference*, not a crash: on 8.4.26 an invalid session ID that names an
existing path outside the session directory makes `session_start()` fail, and the same-shaped ID naming
a non-existent path makes it succeed. On 8.4.29 both fail-to-validate the same way and both answer
identically. So the artefact this script produces is a table of answers per arm, and the claim is the
*difference between two rows on the same arm* (see gen_store_entry's `x-up2-index.php` /
`x-up2-missing` pair) plus the *difference between the same row on two arms*. A single response proves
nothing here, and `measured.json` says so in a field rather than leaving it to the prose.

Commands
--------
    ./poc.py capture            # every request x every arm, the CLI matrix, the logs -> probes/, cli/,
                                # measured.json, run.log, and a copy under data/lab/poc-runs/<run>/
    ./poc.py check              # replay and compare against measured.json; exit 1 if an answer moved
    ./poc.py --print-request    # the request table, as text
    ./poc.py show vuln          # print one arm's recorded table without re-running anything

Everything the script sends and expects comes from `gen_store_entry.py`: the arms (`arms.tsv`), the
requests (`PROBES`), the variants. That is the fix for lab/fpm-150387's correction 1 - the same
lane kept a second copy of the request table in poc.py and the two drifted apart.

Why `ssh` instead of a local curl
---------------------------------
The victims run in podman on ff-apache02 and the ports are published there, not here; `ssh -n` is what
lab/php-150630/deploy.sh and lab/fpm-150387/lab use (the `-n` is not cosmetic: without it ssh eats the
loop's stdin and the loop runs once with exit 0 - lab/php-150185/deploy.sh:31).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import shlex
import subprocess
import sys

import gen_store_entry as gen

LANE = gen.LANE
CVE = gen.CVE
PROBES_DIR = LANE / "probes"
CLI_DIR = LANE / "cli"
RUN_LOG = LANE / "run.log"
SSH_TARGET = gen.HOST_IP
SSH_BASE = ["ssh", "-n", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10", SSH_TARGET]

# The upstream tests, and the section name src/cli-probe.php gives each one. The mapping is here rather
# than in the PHP file because the PHP file is a copy of upstream's bodies; this is the lane's own list.
CLI_SECTIONS = {
    "phpt": "GHSA-8mvj-9vcm-2r68.phpt",
    "cookie": "GHSA-8mvj-9vcm-2r68-cookie.phpt",
    "destroy": "GHSA-8mvj-9vcm-2r68-destroy.phpt",
}


# ---------------------------------------------------------------------------------------------
# the two primitives: run something on the host, run one request
# ---------------------------------------------------------------------------------------------
def ssh_run(command: str) -> str:
    """Run a shell command on ff-apache02 and return stdout+stderr, ending the run on failure."""
    result = subprocess.run(SSH_BASE + [command], capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("ssh %s %r -> exit %d\n%s"
                         % (SSH_TARGET, command, result.returncode, (result.stdout + result.stderr)[-2000:]))
    return (result.stdout + result.stderr).rstrip("\n")


def request(row: dict, probe: dict) -> dict:
    """Send one declared request to one arm and record the answer.

    `curl -sS -i` so the header block comes back with the body: for this CVE the headers carry half the
    answer (`Set-Cookie` is present when the engine accepted or minted an id and absent when the start
    aborted), and the 150630 lane records the same pair (`status`, `bytes`, `curl_exit`, `curl_error`)
    for the same reason - a 200 with 0 bytes and a 200 that ended early are different events.
    """
    url = "%s%s" % (gen.urls()[row["role"]], probe["path"])
    parts = ["curl", "-sS", "-i", "-m", "15", "-X", probe["method"]]
    if probe["cookie"]:
        parts += ["-H", "Cookie: %s" % probe["cookie"]]
    parts.append(url)
    command = " ".join(shlex.quote(p) for p in parts)
    result = subprocess.run(SSH_BASE + [command], capture_output=True, text=True)
    raw = result.stdout + (("\n# stderr: %s" % result.stderr.strip()) if result.stderr.strip() else "")
    head, _, body = raw.replace("\r\n", "\n").partition("\n\n")
    lines = [line for line in head.split("\n") if line]
    status = None
    reason = ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
    if lines and lines[0].startswith("HTTP/"):
        bits = lines[0].split(" ", 2)
        status = int(bits[1]) if len(bits) > 1 and bits[1].isdigit() else None
        reason = bits[2] if len(bits) > 2 else ""

    record = {
        "id": probe["id"],
        "method": probe["method"],
        "path": probe["path"],
        "kind": probe["kind"],
        "variants": probe["variants"],
        "cookie": probe["cookie"],
        "summary": "%s %s -> %s%s" % (probe["method"], probe["path"], status,
                                      "" if result.returncode == 0 else " curl_exit=%d" % result.returncode),
        "status": status,
        "reason": reason,
        "curl_exit": result.returncode,
        "curl_error": result.stderr.strip() or None,
        "headers": headers,
        "body_sha256": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
    }
    # The victim answers in JSON (src/index.php), and for this CVE the body is the measurement: the
    # engine's own words (the warning text), the id it settled on, and the path it stat'ed. A non-JSON
    # answer (Apache's own 403 for the sessions directory) keeps the raw text instead, truncated.
    try:
        record["body"] = json.loads(body)
    except (ValueError, TypeError):
        record["body_raw"] = body[:1200]
    # The three fields the entry's claim is built from, hoisted out of `body` so a reader (and
    # gen_store_entry.answer_digest) can compare a row without re-parsing the app's JSON shape.
    if isinstance(record.get("body"), dict) and isinstance(record["body"].get("session"), dict):
        session = record["body"]["session"]
        record["session"] = {"session_start": session.get("session_start"),
                             "session_id": session.get("session_id"),
                             "id_equals_supplied": session.get("id_equals_supplied"),
                             "warning_count": len(session.get("warnings") or [])}
    return record


def container_facts(row: dict) -> dict:
    """The version and settings the running container reports, measured rather than read off a tag.

    friction-158 (lab/php-150185): an image tagged 8.0.32 whose `php -v` said 8.0.31, and every
    measurement after it described the wrong build. The Containerfile checks the same string at build
    time; this is the same check at measure time, so a container started from an older image cannot
    quietly produce a table labelled with a newer one.
    """
    out = ssh_run("sudo -n podman exec %s sh -c %s"
                  % (shlex.quote(row["container"]),
                     shlex.quote("php -r 'echo PHP_VERSION.\"\\t\".PHP_SAPI.\"\\t\""
                                 ".ini_get(\"session.use_strict_mode\");'")))
    version, sapi, strict = (out.split("\t") + ["", "", ""])[:3]
    return {"php_banner": version, "sapi": sapi, "strict_mode": strict}


def worker_pids(row) -> list[str]:
    """The processes inside an arm's container. Accepts an arms.tsv row or a container name, because
    gw-ab.py has only the name where capture_arm() has the whole row."""
    container = row["container"] if isinstance(row, dict) else row
    return ssh_run("sudo -n podman top %s 2>&1 | head -6" % shlex.quote(container)).splitlines()


def cli_matrix(row: dict) -> dict:
    """Run the fix's three .phpt bodies on this arm and compare each with the --EXPECT-- upstream ships.

    Upstream's evidence for this CVE is three .phpt files (ref/), and the official images have no
    run-tests.php to run them. src/cli-probe.php is those --FILE-- bodies, one per process (what the
    runner would do), and this function is the rest of the runner: run it, take stdout, compare with the
    --EXPECT-- block parsed out of the .phpt itself. `display_errors=0` keeps the engine's warnings out
    of stdout so the comparison is against the var_dump output and nothing else - the warnings the
    vulnerable arm produces are captured by src/index.php for the HTTP probes instead.
    """
    out = {}
    for section, ref_name in CLI_SECTIONS.items():
        ref = gen.LANE / "ref" / ref_name
        expected = ""
        if ref.exists():
            marker = "--EXPECT--\n"
            text = ref.read_text()
            expected = text.split(marker, 1)[1].strip() if marker in text else ""
        command = ("sudo -n podman exec %s php -d display_errors=0 -d error_reporting=E_ALL %s --section=%s"
                   % (shlex.quote(row["container"]), shlex.quote("/var/www/html/cli-probe.php"), section))
        result = subprocess.run(SSH_BASE + [command], capture_output=True, text=True)
        record = {
            "ref": "lab/php-150728/ref/%s" % ref_name,
            "command": "ssh %s %s" % (SSH_TARGET, command),
            "exit": result.returncode,
            "stdout_sha256": hashlib.sha256(result.stdout.encode()).hexdigest(),
            "expect_sha256": hashlib.sha256(expected.encode()).hexdigest() if expected else None,
            "matches_upstream_expect": bool(expected) and result.stdout.strip() == expected,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip() or None,
        }
        out[section] = record
        (CLI_DIR / ("%s-%s.txt" % (row["role"], section))).write_text(
            "# command: %s\n# exit: %d\n%s" % (record["command"], record["exit"], result.stdout))
    return out


# ---------------------------------------------------------------------------------------------
# one arm, and the whole capture
# ---------------------------------------------------------------------------------------------
def capture_arm(row: dict) -> dict:
    facts = container_facts(row)
    pids_before = worker_pids(row)
    requests = []
    for probe in gen.PROBES:
        requests.append(request(row, probe))
    pids_after = worker_pids(row)

    arm = {
        "arm": row["role"],
        "captured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "container": row["container"],
        "image": row["local_image"],
        "ini": row["lab_ini"],
        "port": row["port"],
        "sapi": facts["sapi"],
        "strict_mode": facts["strict_mode"],
        # measured from the running container, not from the image tag (friction-158: a container tagged
        # 8.0.32 whose `php -v` said 8.0.31); gen_store_entry's victims[] rows read this field.
        "php_banner": facts["php_banner"],
        "upstream": row["upstream_image"],
        "url": gen.urls()[row["role"]],
        "version": facts["php_banner"] or row["version"],
        "x_powered_by": next((r["headers"].get("x-powered-by", "") for r in requests
                             if r.get("headers")), ""),
        "worker_pids_before": pids_before,
        "worker_pids_after": pids_after,
        "requests": requests,
        "cli": cli_matrix(row),
    }
    PROBES_DIR.mkdir(exist_ok=True)
    (PROBES_DIR / ("%s.json" % row["role"])).write_text(json.dumps(arm, indent=2, sort_keys=True) + "\n")
    (PROBES_DIR / ("%s.apache.log" % row["role"])).write_text(
        ssh_run("sudo -n podman logs --tail 200 %s 2>&1" % shlex.quote(row["container"])) + "\n")
    (PROBES_DIR / ("%s.php-error.log" % row["role"])).write_text(
        ssh_run("sudo -n podman exec %s sh -c %s"
                % (shlex.quote(row["container"]), shlex.quote("tail -n 200 /var/log/php-error.log 2>&1"))) + "\n")
    return arm


# ---------------------------------------------------------------------------------------------
# the differential: the two rows a variant's claim rests on, computed rather than asserted
# ---------------------------------------------------------------------------------------------
def differential(arms: dict) -> list[dict]:
    """For each variant, the pair `known target` vs `unknown target`, per arm, and what it shows.

    The reason this is computed and stored instead of written once in prose: the claim is about a
    *difference*, and a difference has to be recomputable from the recorded rows. `poc.py check`
    recomputes it after a re-run, so a lane whose second run stops showing the leak cannot keep the entry.
    """
    rows = []
    for name in [v["name"] for v in gen.variants()]:
        pair = [p["id"] for p in gen.PROBES
                if name in p["variants"] and p["id"].endswith(("index.php", "missing"))]
        by_arm = {}
        for role, arm in arms.items():
            answers = {pid: gen.answer_digest(arm["requests_by_id"][pid])
                       for pid in pair if pid in arm["requests_by_id"]}
            by_arm[role] = {
                "answers": answers,
                # `true` when the arm answers the two probes differently, which is only possible if the
                # engine's answer depended on the file's existence - the definition of this CVE.
                "answers_differ": len(set(answers.values())) > 1,
            }
        rows.append({"variant": name, "probe_pair": pair, "arms": by_arm})
    return rows


def capture(persist: bool = True) -> dict:
    """Run everything. `persist=False` (what `check` uses) computes without writing measured.json or
    opening a new run directory, so a verification run does not leave a second artefact behind."""
    CLI_DIR.mkdir(exist_ok=True)
    run_started = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    arms: dict[str, dict] = {}
    for row in gen.read_arms():
        print("[poc] %s (%s:%s)" % (row["role"], row["container"], row["port"]))
        arm = capture_arm(row)
        arm["requests_by_id"] = {r["id"]: r for r in arm["requests"]}
        arms[row["role"]] = arm

    previous = gen.measured()
    run_dir_name = "data/lab/poc-runs/%s-%s" % (CVE, datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    diff = differential(arms)
    measured = {
        "cve": CVE,
        "run_at": run_started,
        "run_dir": run_dir_name,
        "host": "%s (%s)" % (gen.HOST, gen.HOST_IP),
        "arms": arms,
        "differential": diff,
        "cli_summary": {role: " ".join(
            "%s=%s" % (section, "expect-match" if rec["matches_upstream_expect"] else "differs")
            for section, rec in arms[role]["cli"].items()) for role in sorted(arms)},
        # The entry's whole claim as data: a vulnerable arm answers the two members of a probe pair
        # differently (that is the leak), the patched arm answers them the same (that is the fix).
        "effect_observed": bool([r for r in diff
                                 if r["arms"].get("vuln", {}).get("answers_differ")
                                 or r["arms"].get("probe-28", {}).get("answers_differ")]),
        "patched_agrees": all(not r["arms"]["patched"]["answers_differ"] for r in diff) if diff else None,
    }

    # The other tools' keys survive a re-capture: `gateway_ab` belongs to gw-ab.py and `deployment` to
    # the release step; neither is recomputed here, and `runs` is written by _write_run_dir below.
    for key in ("gateway_ab", "deployment", "notes_extra"):
        if key in previous and key not in measured:
            measured[key] = previous[key]
    if persist:
        _write_run_dir(measured, run_dir_name)
        (LANE / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
        print("[poc] wrote lab/php-150728/measured.json and %s" % run_dir_name)
    return measured


def _write_run_dir(measured: dict, run_dir_name: str) -> None:
    """Copy the lane's artefacts into data/lab/poc-runs/<CVE>-<ts>/ (bin/exploit-upstream.py wants them there)."""
    run_dir = gen.REPO / run_dir_name
    run_dir.mkdir(parents=True, exist_ok=True)
    for path in sorted(list(PROBES_DIR.glob("*")) + list(CLI_DIR.glob("*"))):
        if path.is_file():
            (run_dir / path.name).write_text(path.read_text())
    (run_dir / "measured.json").write_text(json.dumps(measured, indent=2, sort_keys=True) + "\n")
    previous = json.loads((LANE / "measured.json").read_text()) if (LANE / "measured.json").exists() else {}
    runs = dict(previous.get("runs") or {})
    runs[run_dir_name] = {"shows": "the run lab/php-150728/poc.py capture produced: probes/<arm>.json "
                                   "(every declared request, every arm, with headers and body digests), "
                                   "probes/<arm>.apache.log and .php-error.log, cli/<arm>-<section>.txt "
                                   "(the fix's own .phpt bodies run on each arm) and measured.json"}
    # `runs` is the manifest's sessions[]; keep earlier runs, they are the history.
    for key, value in (previous.get("runs") or {}).items():
        runs.setdefault(key, value)
    measured["runs"] = runs


def check() -> int:
    """Re-run everything and compare the answers against measured.json. Exit 1 on any movement."""
    baseline = gen.measured()
    if not baseline:
        print("check: no measured.json - run `poc.py capture` first")
        return 1
    drift = []
    current = capture(persist=False)
    for role, arm in current["arms"].items():
        base = (baseline.get("arms") or {}).get(role)
        if base is None:
            drift.append("%s: arm is new (was not in measured.json)" % role)
            continue
        if base.get("php_banner") != arm.get("php_banner"):
            drift.append("%s: php version moved %s -> %s"
                         % (role, base.get("php_banner"), arm.get("php_banner")))
        for probe_id, row in arm["requests_by_id"].items():
            before = (base.get("requests_by_id") or {}).get(probe_id)
            if before is None:
                drift.append("%s/%s: probe is new" % (role, probe_id))
                continue
            if gen.answer_digest(row) != gen.answer_digest(before):
                drift.append("%s/%s: %s -> %s"
                             % (role, probe_id, gen.answer_digest(before), gen.answer_digest(row)))
        for section, rec in arm["cli"].items():
            if json.dumps(baseline["arms"][role]["cli"].get(section), sort_keys=True) \
                    != json.dumps(rec, sort_keys=True):
                drift.append("%s/cli/%s: output changed" % (role, section))
    for line in drift:
        print("DRIFT %s" % line)
    if not drift:
        print("in sync: %d arms, %d requests reproduce the recorded answers"
              % (len(current["arms"]), sum(len(a["requests"]) for a in current["arms"].values())))
    return 1 if drift else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", nargs="?", default="capture",
                        choices=["capture", "check", "show"])
    parser.add_argument("arm", nargs="?", help="the arm to print, for `show`")
    parser.add_argument("--print-request", action="store_true",
                        help="print the request table and exit (the shape lab/php-150630/poc.py uses)")
    args = parser.parse_args(argv)

    if args.print_request:
        for probe in gen.PROBES:
            print("%-24s %-6s %s%s" % (probe["id"], probe["method"], gen.request_target(probe),
                                       "   Cookie: %s" % probe["cookie"] if probe["cookie"] else ""))
        return 0
    if args.action == "capture":
        capture()
        return 0
    if args.action == "check":
        return check()
    if args.action == "show":
        path = PROBES_DIR / ("%s.json" % args.arm)
        print(path.read_text() if path.exists() else "no recorded table at %s" % path)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
