#!/usr/bin/env python3
"""Write one page a day that answers "is anything wrong" without reading nine timers' logs.

The loop is now nine timers, a queue, a ledger and a pull-request channel. Watching it by hand means
opening four places several times a day, which is how a person stops watching. This collects the state
into one file, in the order a reader should care about it:

  1. anything that failed or is parked - the only section that needs action
  2. what the last day changed - releases merged, signatures added, verdicts moved
  3. what is waiting - queue, pull requests, candidates not yet decided
  4. the loop's own health - timers, drift, disk

It writes the file even when everything is fine, because "no digest today" and "nothing to report" look
identical to a reader and mean opposite things. The same rule governs what it could not see: a source it
could not read is named in a BLIND line instead of being printed as a measured zero, a state directory
that is not there is said to be missing, and the page is written either way - "no state directory",
"0 item(s)" and "could not read it" are three different answers and none of them is silence.

Usage:
    bin/digest.py                 # write today's digest and print its path
    bin/digest.py --stdout        # print it instead
"""

import argparse
import calendar
import importlib.util
import json
import os
import subprocess
import sys
import datetime
import time

REPO = os.environ.get("FLEET_FILTER_REPO", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")
OUT_DIR = os.environ.get("FLEET_FILTER_DIGEST", os.path.join(STATE, "digest"))
# Read where the runbook documents them, defaulting to $FLEET_FILTER_STATE: the documented default
# and the code default have to be the same path, or setting the variable moves one script and leaves
# the other reading elsewhere. The candidate ledger's move (FLEET_FILTER_DECISIONS) is owned by the
# journal's candidate stream - bin/journal.py legacy_path - so every reader of it moves together.
QUEUE = os.environ.get("FLEET_FILTER_QUEUE", os.path.join(STATE, "workqueue"))
# Every timer the runtime installs, the weekly audit included. The tuple used to hold eight of the
# nine, so `timers: 8/8 active` was the best possible answer even with fleet-filter-github-audit.timer
# dead - a health check cannot report a unit it does not look at.
# One list, imported: this file's copy and the watch's had drifted to nine and five units, and the ones
# missing from the watch were the newest stages - the policy publish failed every fifteen minutes for a
# day while both monitors reported healthy.
# Resolved from the repository root, not from this file's directory: installed copies live in
# /usr/local/sbin, where a sibling import fails. Every installed script that needs a helper has to ask
# the repository where it is, and this is the third time that lesson has been paid for.
_units_spec = importlib.util.spec_from_file_location(
    "loop_units", os.path.join(REPO, "bin", "loop-units.py"))
_loop_units = importlib.util.module_from_spec(_units_spec)
_units_spec.loader.exec_module(_loop_units)
TIMERS = _loop_units.units()

# The one journal (bin/journal.py), resolved from the repository for the reason given above loop-units.
_journal_spec = importlib.util.spec_from_file_location(
    "fleet_journal", os.path.join(REPO, "bin", "journal.py"))
_journal = importlib.util.module_from_spec(_journal_spec)
_journal_spec.loader.exec_module(_journal)


# Reads that failed during this run. The banner used to be decided by a single probe, so a run whose
# per-pull-request reads failed could still print a sighted page.
BLIND = []


def note_blind(what):
    """Record that a read failed, so the page can say what it could not see."""
    BLIND.append(what)


def run(*args, cwd=None):
    """Run a command and return its stdout, or empty when it fails or is not there.

    A missing command is a failure, not a crash: the digest's job is to report what it could not read,
    and a traceback from a documented command is neither a report nor a failure it can describe.
    """
    try:
        out = subprocess.run(args, capture_output=True, text=True, cwd=cwd or REPO)
    except OSError as problem:
        note_blind("%s (%s)" % (args[0], problem.strerror or "cannot run"))
        return ""
    if out.returncode != 0:
        note_blind("%s exited %d" % (args[0], out.returncode))
        return ""
    return out.stdout


def api(path):
    """One GitHub read with a freshly minted token, or None.

    None means "could not look", and the caller prints the BLIND banner for it. The minter itself is
    not published (it carries the App's identifiers), so in the public tree this is the normal path -
    a crash there would be a documented command that fails for a reason unrelated to the document.
    """
    minter = os.path.join(REPO, "bin", "github-token.py")
    token = run(minter).strip() if os.path.exists(minter) else ""
    if not token:
        note_blind("no GitHub token")
        return None
    import urllib.error
    import urllib.request
    request = urllib.request.Request(
        "https://api.github.com/repos/17-of-12/fleet-filter" + path,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "User-Agent": "digest"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except (urllib.error.URLError, ValueError, OSError) as problem:
        # socket.timeout / TimeoutError are OSErrors, not URLErrors: the exact failure the 30s timeout
        # was added for used to propagate and kill the digest, so the day's page never existed.
        # Returning None without recording it is how a run with a minted token and an unreachable
        # GitHub still printed a sighted page: build() can only ask BLIND, it cannot see this return.
        note_blind("github api %s (%s)" % (path, problem))
        return None


def yesterday():
    """The cutoff for "changed in the last day", in UTC."""
    return time.time() - 86400


def _epoch(stamp):
    """Epoch seconds for an ISO-8601 UTC stamp written by the loop, or None when unreadable."""
    try:
        return datetime.datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def goal_episodes():
    """Read $STATE/goals/*.json written by bin/goals.py check; return (episodes, note).

    The episodes are the measurements the goal reader recorded; a directory that is not there is a
    note, not a measured zero, and one unreadable episode blinds the page instead of hiding.
    """
    directory = os.path.join(STATE, "goals")
    try:
        names = sorted(f for f in os.listdir(directory) if f.endswith(".json"))
    except FileNotFoundError:
        return None, "no goal episodes at %s (bin/goals.py check writes them)" % directory
    except OSError as problem:
        note_blind("the goal episodes at %s (%s)"
                   % (directory, getattr(problem, "strerror", None) or problem))
        return None, None
    episodes = []
    for name in names:
        try:
            with open(os.path.join(directory, name)) as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            note_blind("goal episode %s" % name)
            continue
        if isinstance(record, dict):
            episodes.append(record)
    return episodes, None


def section_failures():
    """What is not satisfied: goal episodes that are violated, stuck or blind.

    Reads the episodes bin/goals.py check writes. The journalctl error archaeology and its recovery
    arithmetic are gone with the retired probe: a failed unit is runtime-installed's fact, a parked
    item is queue-moving's, and the remedy for a stuck goal is bin/goals.py reopen.
    """
    episodes, note = goal_episodes()
    if note:
        return ["- %s" % note]
    if episodes is None:
        return ["- the goal episodes could not be read"]
    lines = []
    now = time.time()
    for record in episodes:
        name = record.get("goal") or "?"
        evidence = (record.get("evidence") or "").strip()
        attempts = record.get("attempts") or 0
        if record.get("stuck_at"):
            lines.append("- **%s** STUCK since %s: %s (attempt %s/3; reopen with "
                         "bin/goals.py reopen --goal %s --because \"...\")"
                         % (name, record.get("stuck_at"), evidence[:160], attempts, name))
        elif record.get("last_verdict") == "violated":
            started = _epoch(record.get("first_violated_at"))
            age = ("%.1fh" % ((now - started) / 3600.0)) if started else "unknown"
            lines.append("- **%s** violated for %s: %s (attempt %s/3, next retry %s)"
                         % (name, age, evidence[:160], attempts,
                            record.get("next_attempt_at") or "now"))
        elif record.get("last_verdict") == "unknown":
            lines.append("- **%s** unknown (blind): %s" % (name, evidence[:160]))
    return lines or ["- every goal satisfied or suppressed"]


def section_changed():
    """What moved in the last day: merged releases, new decisions, ledger verdicts."""
    lines = []
    pulls = api("/pulls?state=closed&per_page=20&sort=updated&direction=desc") or []
    # merged_at is UTC (the trailing Z). time.mktime reads its input in the local zone, so on an EST
    # host a pull merged 28 h ago still counted as "changed in the last day"; the other half of this
    # section already uses gmtime.
    merged = [p for p in pulls if p.get("merged_at") and
              calendar.timegm(time.strptime(p["merged_at"], "%Y-%m-%dT%H:%M:%SZ")) > yesterday()]
    for pull in merged:
        lines.append("- merged **#%d** %s" % (pull["number"], pull["title"][:70]))
    # The candidate ledger through the journal's dual read: the file the readers were told about
    # (FLEET_FILTER_DECISIONS moves it, and the journal's candidate stream moves with it), plus the
    # live rows once a writer lands them. A torn line costs itself, as before.
    for record in _journal.rows("candidate", state=STATE):
        when = record.get("at", "")
        if when >= time.strftime("%Y-%m-%d", time.gmtime(yesterday())):
            lines.append("- decision **%s** %s %s" % (
                record["id"], record["decision"], ("(%s)" % record.get("reason")) if record.get("reason") else ""))
    if not lines:
        lines.append("- nothing merged, no decisions taken")
    return lines


def queue_listing():
    """The work queue's items as `(names, note)`: note says why there is no listing, or None.

    Three answers, because they used to be one. An empty directory and a directory that is not there
    both printed `work queue: 0 item(s)`, so "the loop has nothing to do" and "the loop is not
    deployed here" read identically - the ambiguity this file exists to remove. And an unreadable one
    raised out of `build()`, which is the other half of the same defect: no page was written at all,
    so a reader saw yesterday's digest and believed it. That case is recorded in BLIND and the page
    still appears, saying it could not look.
    """
    try:
        return sorted(f for f in os.listdir(QUEUE) if f.endswith(".json")), None
    except FileNotFoundError:
        return None, "no work queue at %s" % QUEUE
    except OSError as problem:
        note_blind("the work queue at %s (%s)" % (QUEUE, getattr(problem, "strerror", None) or problem))
        return None, None


def section_waiting():
    """What is queued or awaiting a decision, so silence is distinguishable from backlog."""
    lines = []
    waiting, note = queue_listing()
    if note:
        lines.append("- work queue: %s" % note)
    elif waiting is None:
        lines.append("- work queue: unknown (could not be read)")
    else:
        lines.append("- work queue: %d item(s)%s" % (
            len(waiting), (": " + ", ".join(waiting)) if waiting else ""))
    pulls = api("/pulls?state=open&per_page=20") or []
    lines.append("- open pull requests: %s" % (
        ", ".join("#%d" % p["number"] for p in pulls) if pulls else "none"))
    triage = os.path.join(STATE, "triage")
    if os.path.isdir(triage):
        runs = sorted(os.listdir(triage))
        lines.append("- last triage run: %s" % (runs[-1] if runs else "none"))
        assessment = None
        for run in reversed(runs):
            candidate = os.path.join(triage, run, "critical-assess.json")
            if os.path.isfile(candidate):
                assessment = candidate
                break
        if assessment is None:
            lines.append("- critical window: no assessment in the newest run")
        else:
            try:
                document = json.load(open(assessment))
                summary = document.get("summary") or {}
                dispositions = summary.get("by_disposition") or {}
                lines.append(
                    "- critical window: %d assessed, %d tarpit triggers "
                    "(%d covered verified + %d candidate_http assessment only), %d research_needed"
                    % (int(summary.get("critical") or 0), int(summary.get("tarpit_triggers") or 0),
                       int(dispositions.get("covered") or 0),
                       int(dispositions.get("candidate_http") or 0),
                       int(dispositions.get("research_needed") or 0)))
            except (OSError, ValueError, TypeError):
                lines.append("- critical window: assessment unreadable at %s" % assessment)
    queue_path = os.environ.get("FLEET_FILTER_RESEARCH_QUEUE") or os.path.join(
        STATE, "critical-assess", "research-queue.json")
    try:
        queue_document = json.load(open(queue_path))
        entries = list((queue_document.get("entries") or {}).values())
        active = [entry for entry in entries if entry.get("status") == "open"]
        hot = sum(1 for entry in active if entry.get("tier") == "hot")
        new = sum(1 for entry in active if entry.get("tier") == "new")
        lines.append("- catalog research queue: %d open (%d hot, %d new)" % (len(active), hot, new))
    except FileNotFoundError:
        lines.append("- catalog research queue: none yet")
    except (OSError, ValueError, TypeError):
        lines.append("- catalog research queue: unreadable at %s" % queue_path)
    return lines


def friction_ledger_fold():
    """The friction ledger folded the same way section_friction reads it - last record per id wins.

    Read through the journal's dual read, so a ledger that is still the old file and one that has
    moved to the journal fold the same rows; only integer ids fold, for the reason section_friction
    gives. A source nobody can read folds to what was read, as before - the section that reports it
    is the one that says so.
    """
    folded = {}
    try:
        records = _journal.rows("friction", state=STATE)
    except OSError:
        return folded
    for record in records:
        if isinstance(record.get("id"), int) and not isinstance(record.get("id"), bool):
            folded[record["id"]] = record
    return folded


def park_seconds(queue, name, folded):
    """Seconds since one blocked item was parked: the ledger's defer decision, else the file mtime.

    The ledger's decided_at is the park's own record; the file mtime is the fallback for a park whose
    ledger record cannot be read back.
    """
    path = os.path.join(queue, "blocked", name)
    try:
        with open(path) as handle:
            work = json.load(handle)
    except (OSError, ValueError):
        return None
    record = folded.get(work.get("friction_id")) if isinstance(work.get("friction_id"), int) else None
    if record:
        try:
            stamp = datetime.datetime.fromisoformat(str(record.get("decided_at") or "").replace("Z", "+00:00"))
            if stamp is not None:
                return time.time() - stamp.timestamp()
        except ValueError:
            pass
    try:
        return time.time() - os.path.getmtime(path)
    except OSError:
        return None


def last_expiry():
    """What the last gate run expired, or None when the gate has not written one.

    The gate rewrites this marker on every --apply run. A missing marker is an unknown, not a zero:
    the page must not carry an expiry count it cannot see.
    """
    try:
        with open(os.path.join(STATE, "friction-last-expiry.json")) as handle:
            record = json.load(handle)
        count = record.get("count")
        if isinstance(count, int) and not isinstance(count, bool):
            return record
    except (OSError, ValueError):
        pass
    return None


def age_label(seconds):
    """A park age an operator can read at a glance."""
    if seconds is None:
        return "unknown"
    if seconds >= 86400:
        return "%d day(s)" % (seconds // 86400)
    if seconds >= 3600:
        return "%d hour(s)" % (seconds // 3600)
    return "under an hour"


def friction_queue():
    """The friction lane's own queue, root and blocked - work that is neither decided nor done.

    The digest read the friction ledger (decided/rejected) and never the queue, so 24 queued items, 11
    reasons and 11 blocked items were invisible on the one page an operator reads. A parked item nobody
    can see is the 2026-12-05 failure in a different lane.

    The park's outcome is part of the answer: which items are parked, the oldest one and how old it is,
    and how many the last gate run expired - the page an operator reads before the queue is re-checked.
    """
    queue = os.environ.get("FLEET_FILTER_FRICTION_QUEUE") or os.path.join(STATE, "friction-queue")
    lines = []
    if not os.path.isdir(queue):
        return ["- friction queue: no directory at %s" % queue]
    try:
        root = sorted(n for n in os.listdir(queue) if n.endswith(".json"))
    except OSError:
        BLIND.append("the friction queue at %s" % queue)
        return ["- friction queue: could not be read"]
    # A queue that has never had a `friction-gate --apply` has no blocked/ directory. That is an empty
    # section, not an unreadable source: sharing the try above turned it into a BLIND line and threw away
    # the root count that had been read.
    try:
        blocked = sorted(n for n in os.listdir(os.path.join(queue, "blocked"))
                         if n.endswith(".json"))
    except OSError:
        blocked = []
    lines.append("- friction queue: %d queued, %d parked" % (len(root), len(blocked)))
    if blocked:
        folded = friction_ledger_fold()
        ages = [(park_seconds(queue, name, folded), name) for name in blocked]
        ages = [(age, name) for age, name in ages if age is not None]
        if ages:
            oldest = max(ages, key=lambda row: row[0])
            lines.append("- oldest parked: %s (%s)" % (oldest[1][:-5], age_label(oldest[0])))
        else:
            lines.append("- oldest parked: unreadable")
    else:
        lines.append("- oldest parked: none")
    marker = last_expiry()
    if marker is None:
        lines.append("- expired on the last run: unknown (no expiry marker from the gate)")
    else:
        lines.append("- expired on the last run: %d (at %s)" % (
            marker["count"], (marker.get("at") or "?")[:16]))
        retired = marker.get("retired")
        if isinstance(retired, int) and not isinstance(retired, bool) and retired:
            # The retirement line is what an operator reads before the queue is re-checked: a gave-up
            # park that has gone terminal is not the same as an expired one, and conflating them makes
            # the park look younger than it is.
            lines.append("- retired on the last run: %d gave-up park(s), terminal" % retired)
    for name in blocked[:5]:
        reason_path = os.path.join(queue, "blocked", name[:-5] + ".reason")
        try:
            with open(reason_path) as handle:
                reason = handle.read().strip().splitlines()[0][:110]
        except (OSError, IndexError):
            reason = "no reason recorded"
        lines.append("- **%s** parked: %s" % (name[:-5], reason))
    return lines


def section_friction():
    """Obstacles the sessions reported, and whether anyone has ruled on them.

    A report nobody reads is worse than no report: it teaches the sessions that the channel is theatre.
    The items are recorded at the moment a session hits the obstacle (bin/friction.py), so this section
    is the loop's own account of what its environment gets wrong, not a summary written afterwards.

    The rows are the friction stream through the journal's dual read. "None recorded" means the source
    is absent everywhere, not merely empty: a ledger that exists but has no rows still answers "0
    awaiting adjudication", as it always has, and a source nobody can read says so instead of
    measuring a zero.
    """
    path = os.path.join(STATE, "friction.jsonl")
    try:
        records = _journal.rows("friction", state=STATE)
    except OSError:
        return ["- the friction ledger could not be read"]
    if not records and not os.path.exists(path) and not os.path.exists(_journal.journal_path(STATE)):
        return ["- none recorded"]
    folded = {}
    for record in records:
        # Only integer ids fold. The sort below and the "%d" both raise on a string id, and
        # build() wraps its sections in no try/except, so one hand-typed record used to cost
        # the entire day's page - the same failure mode as the 30s timeout that once killed the
        # digest by itself.
        if isinstance(record.get("id"), int) and not isinstance(record.get("id"), bool):
            folded[record["id"]] = record
    open_items = [folded[i] for i in sorted(folded) if "decision" not in folded[i]]
    lines = ["- %d awaiting adjudication" % len(open_items)]
    report = os.path.join(REPO, "bin", "friction-report.py")
    if os.path.exists(report):
        fixed, total = 0, 0
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("friction_report", report)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _, fixed, total = module.rate()
            lines.append("- of %d rejected, %d were already fixed (%.0f%%)"
                         % (total, fixed, (100.0 * fixed / total) if total else 0.0))
        except Exception:
            lines.append("- the rejection rate could not be read")
    for item in open_items[:5]:
        lines.append("- **#%d (%s)** %s%s" % (item["id"], item.get("kind", "?"), item.get("what", ""),
                                              (" — " + item["where"]) if item.get("where") else ""))
    return lines


def unit_state(unit):
    """The unit's state, or "unknown" when systemd cannot answer.

    `systemctl is-active` exits 3 for an inactive unit - that is an answer, not a failed read, and
    treating it as one put a BLIND banner on every digest once the dispatcher replaced the per-lane
    timers and they were deliberately stopped.
    """
    done = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True)
    if done.returncode in (0, 3):
        return (done.stdout or "").strip() or "inactive"
    BLIND.append("systemctl is-active %s (exit %d)" % (unit, done.returncode))
    return "unknown"


def _repair_seconds(days):
    """Mean hours from violated to satisfied per goal over the window, from each goal's history."""
    directory = os.path.join(STATE, "goals")
    cutoff = time.time() - days * 86400
    result = {}
    try:
        names = sorted(f for f in os.listdir(directory) if f.endswith(".history.jsonl"))
    except OSError:
        return result
    for name in names:
        durations = []
        started = None
        try:
            with open(os.path.join(directory, name)) as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            stamp = _epoch(row.get("at"))
            if stamp is None or stamp < cutoff:
                continue
            verdict = row.get("verdict")
            if verdict == "violated" and started is None:
                started = stamp
            elif verdict in ("satisfied", "suppressed") and started is not None:
                durations.append(stamp - started)
                started = None
        if durations:
            result[name[:-len(".history.jsonl")]] = sum(durations) / len(durations) / 3600.0
    return result


def section_interventions(days=14):
    """Per-goal uptime over the last N days, repair latency, and unstick sessions.

    Reads $STATE/goals/checks.jsonl (one aggregate sample per full check) and each goal's history for
    violation durations, plus the dispatch journal for unstick attempts. This replaces the "days with
    no lane failure" proxy, which charged harness noise like exit-75 contention as a lane failure.
    """
    path = os.path.join(STATE, "goals", "checks.jsonl")
    try:
        with open(path) as handle:
            raw = [line for line in handle.read().splitlines() if line.strip()]
    except FileNotFoundError:
        return ["- goal uptime: no goal check history yet"]
    except OSError as problem:
        note_blind("the goal history at %s (%s)" % (path, getattr(problem, "strerror", None) or problem))
        return ["- goal uptime: could not be read"]
    cutoff = time.time() - days * 86400
    counts = {}
    for line in raw:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        stamp = _epoch(row.get("at")) if isinstance(row, dict) else None
        if stamp is None or stamp < cutoff:
            continue
        for name, verdict in (row.get("verdicts") or {}).items():
            bucket = counts.setdefault(name, {"good": 0, "bad": 0, "blind": 0})
            if verdict in ("satisfied", "suppressed"):
                bucket["good"] += 1
            elif verdict == "unknown":
                bucket["blind"] += 1
            else:
                bucket["bad"] += 1
    if not counts:
        return ["- goal uptime: no goal samples in the last %d day(s)" % days]
    lines = []
    for name in sorted(counts):
        bucket = counts[name]
        total = bucket["good"] + bucket["bad"] + bucket["blind"]
        extra = (", %d blind" % bucket["blind"]) if bucket["blind"] else ""
        lines.append("- %s: %.1f%% satisfied (%d/%d samples%s)"
                     % (name, 100.0 * bucket["good"] / total, bucket["good"], total, extra))
    mttr = _repair_seconds(days)
    if mttr:
        lines.append("- mean violation-to-satisfied on repaired goals: %s"
                     % ", ".join("%s %.1fh" % pair for pair in sorted(mttr.items())))
    try:
        rows = _journal.rows("dispatch", state=STATE)
        sessions = [row for row in rows
                    if isinstance(row, dict) and row.get("lane") == "unstick"
                    and row.get("goal")
                    and row.get("outcome") in ("ran", "failed", "predicate-changed")
                    and (_epoch(row.get("at")) or 0) >= cutoff]
        lines.append("- unstick sessions in the last %d day(s): %d" % (days, len(sessions)))
    except OSError:
        lines.append("- unstick sessions: the journal could not be read")
    return lines


def section_dispatch():
    """What the dispatcher did in the last day, and what it refused to do.

    The dispatch stream through `bin/journal.py` rows - the dual read: dispatch/outcomes.jsonl while it
    exists, plus whatever the journal already holds - so a writer that has moved and one that has not
    answer the same question. A line that does not parse costs itself, the rule this section always
    applied to the old file. And a journal that exists and cannot be read is a BLIND line, not a
    measured zero: "nothing ran" and "nobody can tell" are opposite answers.
    """
    path = os.path.join(STATE, "dispatch", "outcomes.jsonl")
    try:
        rows = _journal.rows("dispatch", state=STATE)
    except OSError as problem:
        note_blind("the dispatcher journal at %s (%s)"
                   % (path, getattr(problem, "strerror", None) or problem))
        return ["- dispatcher: the dispatcher journal could not be read"]
    if not rows and not os.path.exists(path) and not os.path.exists(_journal.journal_path(STATE)):
        # "No dispatcher journal" means the source is absent everywhere. A journal that exists but is
        # empty - or an old file that is - answered "no pass in the last 24 hours" before the cut, and
        # that answer is what an empty-but-present source still means: nothing ran, and somebody can
        # tell.
        return ["- no dispatcher journal at %s" % path]
    cutoff = time.time() - 24 * 3600
    recent = []
    for row in rows:
        try:
            moment = datetime.datetime.fromisoformat(row.get("at") or "").timestamp()
        except (TypeError, ValueError):
            continue
        if moment >= cutoff:
            recent.append(row)
    if not recent:
        return ["- dispatcher: no pass in the last 24 hours"]
    counts = {}
    for row in recent:
        counts[(row.get("lane"), row.get("outcome"))] = counts.get(
            (row.get("lane"), row.get("outcome")), 0) + 1
    # The header counts closing rows only. Every item the dispatcher runs now opens with a `started` row,
    # so len(recent) reported roughly two rows per item while the per-lane lines below skip `started` for
    # exactly that reason; the header and the detail would not have been counting the same thing.
    closed = sum(count for (_, outcome), count in counts.items() if outcome != "started")
    lines = ["- dispatcher: %d outcome(s) in 24h" % closed]
    for (lane, outcome), count in sorted(counts.items()):
        # `started` is the other half of a pair: every item the dispatcher runs opens with one, so
        # reporting them would list each lane's work twice and bury the closing rows that matter.
        if outcome in ("ran", "started"):
            continue
        lines.append("- **%s** %s x%d" % (lane, outcome, count))
    return lines


def section_health():
    """The loop's own condition: units, drift, disk, ledger consistency."""
    lines = []
    states = {unit: unit_state(unit) for unit in TIMERS}
    inactive = [unit for unit, state in states.items() if state != "active"]
    # The per-lane timers are inert by design now: the dispatcher drives those lanes on one lease and
    # one work order. Saying so is the difference between a deliberate arrangement and a broken loop.
    driven = "fleet-filter-dispatch.timer"
    dispatched = [unit for unit in inactive
                  if states.get(unit) == "inactive" and unit != driven]
    lines.append("- timers: %d/%d active%s" % (
        len(TIMERS) - len(inactive), len(TIMERS),
        ("; dispatcher-driven: " + ", ".join(dispatched)) if dispatched else ""))
    lines.append("- dispatcher: %s" % states.get(driven, "unknown"))
    lines.extend(section_dispatch())
    drift = run("git", "rev-list", "--count", "origin/main..HEAD").strip()
    lines.append("- private commits unpushed: %s" % (drift or "?"))
    lint = subprocess.run([sys.executable, os.path.join(REPO, "bin", "ledger-lint.py")],
                          capture_output=True, text=True, cwd=REPO)
    lines.append("- ledger lint: %s" % (lint.stdout.strip().splitlines() or ["-"])[-1])
    for kind in ("worker", "review"):
        count = run(sys.executable, os.path.join(REPO, "bin", "budget.py"), "--kind", kind).strip()
        if count:
            lines.append("- sessions today (%s): %s" % (kind, count))
    free = subprocess.run(["df", "-h", STATE if os.path.isdir(STATE) else REPO],
                          capture_output=True, text=True)
    if free.returncode == 0:
        lines.append("- disk: %s free" % free.stdout.splitlines()[-1].split()[3])
    return lines


def build():
    """The digest as a list of lines, and the number of findings those lines report."""
    stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    # Every read happens before the banner is decided. BLIND used to be read right after the GitHub
    # probe while section_changed(), section_waiting(), section_friction() and section_health() still
    # ran afterwards and appended to it, so a run whose later sections were blind still printed a
    # sighted page - the same claim the BLIND list exists to stop.
    failures = section_failures()
    api("/pulls?state=open&per_page=1")
    changed = section_changed()
    waiting = section_waiting()
    friction = section_friction() + friction_queue()
    interventions = section_interventions()
    health = section_health()
    # An empty section because a source could not be read is not the finding of an empty section
    # because nothing happened, and the page has to say which one the reader is looking at.
    blind = bool(BLIND)
    banner = []
    if blind:
        banner = ["",
                  "> **BLIND: this run could not read %d source(s).** Anything below that depends on them "
                  "is unknown," % len(set(BLIND)),
                  "> not absent - merges, open pull requests and decisions in particular. Could not read: "
                  + "; ".join(sorted(set(BLIND))[:6]),
                  ""]
    lines = (["# fleet-filter digest — %s" % stamp, ""] + banner + ["## Needs a session", ""] + failures +
             ["", "## Changed in the last day", ""] + changed +
             ["", "## Waiting", ""] + waiting +
             ["", "## Friction reported by sessions", ""] + friction +
             ["", "## Loop health", ""] + health +
             ["", "## Running unattended", ""] + interventions + [""])
    # The count comes from the lines that were written. main() used to call section_failures() a
    # second time just to count, which doubled the GitHub and journalctl reads and could print a
    # finding count the page itself disagreed with.
    return lines, len([line for line in failures if line.startswith("- **")])


def main(argv=None):
    """CLI entry point: write today's digest, or print it."""
    parser = argparse.ArgumentParser(description="One page a day about the release loop")
    parser.add_argument("--stdout", action="store_true", help="print instead of writing a file")
    args = parser.parse_args(argv)

    lines, fails = build()
    if args.stdout:
        print("\n".join(lines))
        return 0

    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, time.strftime("%Y-%m-%d", time.gmtime()) + ".md")
    with open(path, "w") as handle:
        handle.write("\n".join(lines) + "\n")
    print("%s (%d finding(s))" % (path, fails))
    return 0


if __name__ == "__main__":
    sys.exit(main())
