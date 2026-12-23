#!/usr/bin/env python3
"""Say whether anything in the release loop is stuck right now.

The loop has many parts - a dispatcher on a ten-minute timer, lanes on cadences, worker sessions with
a four-hour ceiling, pull requests on a public repository, lifecycle records in the state directory -
and every failure this week has been one part stalled while the others looked healthy: nine release
pull requests piled up from 2026-12-17 while the review lane re-selected one of them, a record sat in
`working` beside a retired queue item, a cadence lane starved for nineteen hours behind the queue.
`bin/ops-watch.py` reports the same ground, but as prose in a log that nothing acts on.

This turns "is anything stuck?" into one exit status, so a check every quarter hour can say yes or
no and name the thing:

  0  nothing is stuck
  1  something is stuck, and each finding names it
  2  the check could not run (no token, git failure): not an answer either way

`--state DIR` / FLEET_FILTER_STATE picks the state directory, `--repo DIR` the checkout.
`--log FILE` appends one line per run (what was checked and the verdict) so a stretch of clean
checks is a record, not a memory.
"""

import argparse
import calendar
import glob
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

OWNER_REPO = "17-of-12/fleet-filter"
API = "https://api.github.com/repos/" + OWNER_REPO
BIN = os.path.dirname(os.path.abspath(__file__))
# The repository's bin/, where the modules this probe imports live. The installed copy sits in
# /usr/local/sbin, so its own directory is not it: the first timer run died on
# `No such file or directory: '/usr/local/sbin/leases.py'`. --repo (or FLEET_FILTER_REPO) sets it.
REPO_BIN = BIN


def _load(name):
    """Import a bin/ module by path, the way the dispatcher's bin_module does."""
    spec = importlib.util.spec_from_file_location(name.replace("-", "_").replace(".py", ""),
                                                  os.path.join(REPO_BIN, name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

# How long a thing may look untouched before it is called stuck. They are deliberately generous: a
# worker session is a four-hour pass whose pulled-in lanes wait behind it, and a review session runs
# for a quarter of an hour before it posts anything. A threshold that cries wolf is turned off.
RECORD_WORKING_MINUTES = 45      # a `working` record with no session and no queue item is a leftover
RECORD_REVIEWING_MINUTES = 45    # a `reviewing` record with no open pull request is stranded
PULL_IDLE_MINUTES = 300          # an open pull request untouched this long is a pileup (a pass is 4 h)
PASS_STALE_MINUTES = 45          # no lane has finished for this long and no pass is live: dead dispatch
CADENCE_GRACE_MINUTES = 240      # cadence lanes wait behind a running pass; past cadence + this, stuck
WORKER_QUEUE_MINUTES = 360       # a queued CVE waiting six hours with no worker session is starvation
RUN_MAX_MINUTES = 240            # a `started` row older than a session's four hours is a killed
                                 # attempt, not a retry in flight (see retrying)


def call(path, value):
    """One GitHub API GET, as decoded JSON."""
    request = urllib.request.Request(
        API + path, headers={"Authorization": "Bearer " + value,
                             "Accept": "application/vnd.github+json", "User-Agent": "pipeline-health"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def token(repo):
    """A fresh installation token; raises when it cannot be minted."""
    done = subprocess.run([os.path.join(repo, "bin", "github-token.py")],
                          capture_output=True, text=True)
    if done.returncode != 0 or not done.stdout.strip():
        raise RuntimeError("cannot mint a token: " + done.stderr.strip()[:200])
    return done.stdout.strip()


def stamp(text):
    """A UTC stamp as seconds, or None when the text is not one."""
    try:
        return calendar.timegm(time.strptime((text or "")[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None


def journal(state):
    """Every completed journal row, oldest first, as dicts."""
    rows = []
    try:
        with open(os.path.join(state, "journal.jsonl")) as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line).get("rec") or {}
                except ValueError:
                    continue
                if record.get("outcome") in (None, "started"):
                    continue
                rows.append(record)
    except OSError:
        pass
    return rows


def retrying(state, now=None, max_age_minutes=None):
    """Lanes whose newest journal row is a `started` row, as `{lane: started_at}`.

    A lane that failed and is being retried is not stuck - the loop is answering the failure. The
    probe used to read only completed rows, so a failed row stayed the lane's last row for the
    whole cadence grace (five hours for publish-drift) while the retry ran and passed: five STUCK
    samples on 2026-12-22 10:02-11:02Z over a lane that recovered on its own at 11:06Z.

    The exemption has to end sometime. A `started` row is written when an attempt begins and its
    outcome when it ends, so a dispatcher killed in between leaves a row that never gets a
    completion - and the first version compared the two rows with no clock at all, so that row
    exempted its lane from the "last run failed" finding forever. `now` ages the row against a
    session's own ceiling (RUN_MAX_MINUTES, overridable for tests); without `now` the caller has
    declared no clock and every open `started` row counts, the pre-fix reading.

    Which row is newest is decided by journal order, not by comparing stamps: the dispatcher appends
    the `started` row when an attempt begins and its outcome row when it ends, so the last row for a
    lane is a start only while that attempt runs. The first version compared finished_at with the
    next start's `at` and lost the handover at 2026-12-23 04:49:07Z: the CVE-2026-127507 drain failed
    with that finished_at and the CVE-2026-138442 attempt started in the same second, so `at >
    finished` was false and the probe called cve-worker stuck while it was running.
    """
    newest = {}
    started = {}
    try:
        with open(os.path.join(state, "journal.jsonl")) as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line).get("rec") or {}
                except ValueError:
                    continue
                lane = record.get("lane") or ""
                outcome = record.get("outcome")
                at = stamp(record.get("at"))
                if not lane:
                    continue
                newest[lane] = outcome
                if outcome == "started" and at is not None:
                    started[lane] = at
    except OSError:
        pass
    cap = max_age_minutes if max_age_minutes is not None else RUN_MAX_MINUTES
    in_flight = {}
    for lane, outcome in newest.items():
        if outcome != "started" or lane not in started:
            continue
        at = started[lane]
        if now is not None and now - at > cap * 60:
            continue                                  # older than a session can run: a killed attempt
        in_flight[lane] = at
    return in_flight


def records(state):
    """Every lifecycle record, keyed by CVE id."""
    found = {}
    for path in sorted(glob.glob(os.path.join(state, "lifecycle", "*.json"))):
        try:
            with open(path) as handle:
                found[os.path.basename(path)[:-5]] = json.load(handle) or {}
        except (OSError, ValueError):
            continue
    return found


def lease_holder(state, resource):
    """Whether a lease is held by a live holder, judged by bin/leases.py and not by /proc.

    The first version of this asked `exists /proc/<pid>`: it read a renewed `checkout` lease as dead
    (a false "dispatcher dead") because the probe's own /proc view is not the lease's, and a monitor
    that cries wolf is turned off. leases.lease_state owns that question.
    """
    leases = _load("leases.py")
    try:
        record, _outcome = leases.read_lease(resource, state=state)
    except Exception:
        return False
    if not record:
        return False
    live, _why = leases.lease_state(record)
    return bool(live)


def mentions(text, cve):
    """True when the text names the CVE as a whole token (`CVE-2026-14688` is not `CVE-2026-146888`)."""
    return bool(re.search(r"(?<![A-Za-z0-9])" + re.escape(cve) + r"(?!\d)", text or "", re.I))


def check_records(state, now, session_live, open_pull_text, findings):
    """Lifecycle records whose state says "in flight" but nothing is carrying them."""
    queued = [os.path.splitext(os.path.basename(p))[0]
              for p in glob.glob(os.path.join(state, "workqueue", "*.json"))]
    for cve, record in records(state).items():
        name = record.get("state")
        age_minutes = (now - (stamp(record.get("state_at")) or now)) / 60
        if name == "working" and age_minutes > RECORD_WORKING_MINUTES:
            in_queue = any(mentions(item, cve) for item in queued)
            if not in_queue and not session_live:
                findings.append(
                    "%s has been `working` %.0f min with no queue item and no worker session - "
                    "nothing will pick it up" % (cve, age_minutes))
        if name == "reviewing" and age_minutes > RECORD_REVIEWING_MINUTES:
            if not any(mentions(text, cve) for text in open_pull_text):
                findings.append("%s has been `reviewing` %.0f min with no open pull request - "
                                "stranded" % (cve, age_minutes))


def check_queue(state, now, session_live, findings):
    """Blocked queue items are a failure, and a queue that waits hours with no worker session is one.

    The founding failure of the worker/maintenance split: a dead worker dispatch with a growing queue
    produced no finding at all - the queue is not "stuck" by any other rule while nothing is claiming
    it. A CVE queued six hours with no cve-worker lease live is that shape.
    """
    for path in glob.glob(os.path.join(state, "workqueue", "blocked", "*")):
        findings.append("%s is parked in blocked/ - the loop could not finish it"
                        % os.path.basename(path))
    if session_live:
        return
    oldest = None
    for path in glob.glob(os.path.join(state, "workqueue", "*.json")):
        try:
            with open(path) as handle:
                item = json.load(handle) or {}
        except (OSError, ValueError):
            continue
        queued = stamp(item.get("queued_at"))
        if queued is None:
            continue
        if oldest is None or queued < oldest[0]:
            oldest = (queued, item.get("cve") or os.path.basename(path))
    if oldest is not None and (now - oldest[0]) / 60 > WORKER_QUEUE_MINUTES:
        findings.append("%s has waited in the work queue %.0f min with no worker session live - the "
                        "worker dispatch is not picking it up"
                        % (oldest[1], (now - oldest[0]) / 60))


def check_journal(rows, now, pass_live, findings, retries=()):
    """A failed last run of any lane, a dead dispatcher, and a cadence lane that has stopped running.

    A live pass can be a four-hour session that finishes no lane, so the staleness rule only applies
    when no pass is live. A failed last run is only a finding while it is fresh: a failure whose cause
    was closed (a pull request closed, a fix committed) would otherwise keep the probe lit for a whole
    cadence and train the operator to ignore it.
    """
    last = {}
    last_pass = None
    last_success = {}
    for row in rows:
        lane = row.get("lane") or ""
        last[lane] = row
        at = stamp(row.get("finished_at") or row.get("at"))
        if at and (last_pass is None or at > last_pass):
            last_pass = at
        if at and row.get("outcome") == "ran" and lane:
            if lane not in last_success or at > last_success[lane]:
                last_success[lane] = at
    try:
        scheduled = _load("lane-registry.py").scheduled()
    except Exception:
        scheduled = {}
    for lane, row in sorted(last.items()):
        if row.get("outcome") in ("failed", "timeout") and lane:
            # A retry already in flight is the loop's answer to the failure, not a stall. Without
            # this the probe logged STUCK every 15 min for the whole of a retry that then passed.
            if lane in retries:
                continue
            at = stamp(row.get("finished_at") or row.get("at")) or now
            # A failed last row is only a finding while it is fresh for that lane's own rhythm: a
            # scheduled lane is expected to run again inside cadence + grace, and the two non-cadence
            # lanes (cve-worker, pr-review) within two hours. A flat 12h window kept the probe lit
            # for half a day after a single failure whose cause was gone - and a day with no new row
            # (empty queue) never cleared it.
            window = (scheduled.get(lane, 0) + CADENCE_GRACE_MINUTES * 60) if lane in scheduled \
                else 7200
            if now - at < window:
                findings.append("lane %s last run failed %.0f min ago: %s"
                                % (lane, (now - at) / 60, (row.get("detail") or "")[:120]))
    if not pass_live and last_pass is not None and (now - last_pass) / 60 > PASS_STALE_MINUTES:
        findings.append("no lane has finished in %.0f minutes and no pass is running - the dispatcher "
                        "pass or its timer is dead" % ((now - last_pass) / 60))
    for lane, cadence in sorted(scheduled.items()):
        # A cadence lane with an attempt in flight is not starved, whatever its last success was: the
        # dispatcher is running it now.  On 2026-12-22 the probe logged STUCK at 13:17, 13:32 and
        # 13:47Z while a publish-drift retry was in flight (started 13:13:22Z, finished 13:56Z) - the
        # same false reading as the failed-last-run rule above, in the other branch of this function.
        # The ages those samples quoted (301/316/346 min) cannot come from one last success (they
        # imply 08:16Z, 08:16Z, 08:01Z), so the exemption keys off the in-flight row, not the
        # arithmetic; tests/unit/test_pipeline_health.py pins it at 13:32Z, 332 min after the 08:00Z
        # success the journal records.
        if lane in retries:
            continue
        last_ran = last_success.get(lane)
        overdue = CADENCE_GRACE_MINUTES * 60 + cadence
        if last_ran is None:
            if last_pass is not None and (now - last_pass) > overdue:
                findings.append("cadence lane %s has never run a successful pass" % lane)
            continue
        if now - last_ran > overdue:
            findings.append("cadence lane %s last ran successfully %.0f min ago (cadence %d min)"
                            % (lane, (now - last_ran) / 60, cadence // 60))


def check_pulls(pulls, now, findings):
    """Any open pull request that has been sitting with nothing moving it."""
    for pull in pulls:
        updated = stamp(pull.get("updated_at") or pull.get("created_at"))
        if updated is None:
            continue
        idle = (now - updated) / 60
        if idle > PULL_IDLE_MINUTES:
            findings.append("#%s %s (%s) untouched for %.0f min - a pileup"
                            % (pull.get("number"), (pull.get("head") or {}).get("ref"),
                               (pull.get("title") or "")[:60], idle))


def check_drift(repo, pass_live, session_live, findings):
    """Private commits origin does not have - a pass that did not push is a broken publish.

    A friction or review session commits locally and the push happens at the end of its pass, so unpushed
    commits are normal for hours while a pass is live; the probe only calls them stuck when nothing is
    running. Without this the probe lit STUCK for hours on any day with a session in it.
    """
    if pass_live or session_live:
        return
    fetch = subprocess.run(["git", "-C", repo, "fetch", "--quiet", "origin"],
                           capture_output=True, text=True)
    if fetch.returncode != 0:
        findings.append("could not fetch origin to measure unpushed private commits")
        return
    out = subprocess.run(["git", "-C", repo, "rev-list", "--count", "origin/main..HEAD"],
                         capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip().isdigit():
        findings.append("could not measure unpushed private commits")
        return
    count = int(out.stdout.strip())
    if count:
        findings.append("%d unpushed private commit(s) - the publish lane is not pushing" % count)


def main(argv=None):
    """Run every check; print one line per finding or 'NOTHING STUCK'."""
    parser = argparse.ArgumentParser(description="Say whether anything in the loop is stuck")
    parser.add_argument("--state", default=os.environ.get("FLEET_FILTER_STATE") or "/var/lib/fleet-filter")
    parser.add_argument("--repo", default=os.environ.get("FLEET_FILTER_REPO")
                        or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--log", default="", help="append the verdict to this file")
    args = parser.parse_args(argv)

    global REPO_BIN
    REPO_BIN = os.path.join(args.repo, "bin")
    now = time.time()
    findings = []
    def could_not_look(reason):
        """A block that says the probe ran and could not answer, so the gap in the archive is explained."""
        print("pipeline-health: %s" % reason, file=sys.stderr)
        if args.log:
            try:
                os.makedirs(os.path.dirname(args.log), exist_ok=True)
                with open(args.log, "a") as handle:
                    handle.write("== %s\nCOULD NOT LOOK: %s\n"
                                 % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), reason))
            except OSError:
                pass
        return 2

    try:
        value = token(args.repo)
    except Exception as problem:
        return could_not_look(problem)

    try:
        pulls = call("/pulls?state=open&per_page=100", value)
        if not isinstance(pulls, list):
            raise RuntimeError("the pull request list was not a list")
        rows = journal(args.state)
        session_live = lease_holder(args.state, "lane:cve-worker")
        pass_live = lease_holder(args.state, "checkout")
        open_pull_text = [(p.get("title") or "") + " " + ((p.get("head") or {}).get("ref") or "")
                          for p in pulls if isinstance(p, dict)]
        check_records(args.state, now, session_live, open_pull_text, findings)
        check_queue(args.state, now, session_live, findings)
        check_journal(rows, now, pass_live, findings, retrying(args.state, now))
        check_pulls(pulls, now, findings)
        check_drift(args.repo, pass_live, session_live, findings)
    except Exception as problem:
        return could_not_look("check could not run: %s" % problem)

    lines = ["== %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))]
    if findings:
        for finding in findings:
            lines.append("STUCK: " + finding)
    else:
        lines.append("NOTHING STUCK (open pulls %d, pass live %s, worker session %s)"
                     % (len(pulls), pass_live, session_live))
    text = "\n".join(lines)
    print(text)
    if args.log:
        try:
            os.makedirs(os.path.dirname(args.log), exist_ok=True)
            with open(args.log, "a") as handle:
                handle.write(text + "\n")
        except OSError as problem:
            print("pipeline-health: could not write %s: %s" % (args.log, problem), file=sys.stderr)
            return 2
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
