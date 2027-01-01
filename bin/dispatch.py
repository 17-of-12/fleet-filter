#!/usr/bin/env python3
"""The lease table and the work order: one timer asks the lanes, instead of ten racing for the tree.

PURPOSE (operating rule 14)
---------------------------
Ten timer-driven lanes each answered "may I write the shared checkout now, and is there anything to
do?" with their own ad-hoc checks and four different exit codes. Two lanes could therefore both
believe they were allowed to write, and a lane with nothing to do was indistinguishable from a lane
that could not look. This module answers those two questions once, for every lane:

  * a **lease table** - one JSON file per named resource under `$FLEET_FILTER_STATE/leases/`, taken
    with O_EXCL, reclaimed only when its holder is provably gone, and released when the work ends.
    Resources are `checkout` (the shared git checkout, one writer at a time) and `lane:<name>` (the
    same lane must not run twice, whatever started it).
  * a **work order** - the ordered list of what should run next, with the reason for each item's
    position, read from the lifecycle records and the queue through `bin/loop-state.py` and
    `bin/queue-item.py` rather than from a second implementation of their rules.

It replaces no lane. `run` calls the existing lane scripts, unchanged, one at a time, under a
timeout, and records what each did. A lane that exits 3 (blocked, and it has written its own durable
record through `bin/lane-preconditions.py`) does not stop the dispatcher from trying the next lane.

Exit codes (the same contract the lanes use)
--------------------------------------------
    0   every item came back clean, or there was nothing to do (quiet - including the second of two
        concurrent dispatchers, which takes no work and says so)
    3   at least one lane reported BLOCKED and none failed
    1   at least one lane ran and its work failed (or timed out)
    2   nothing ran and the work order could not be built - the pull-request selector could not look

Leases
------
    $FLEET_FILTER_STATE/leases/<resource>.json        {holder, pid, pid_start, started_at,
                                                       expires_at, renewed_at, pgid, pgid_start}
    $FLEET_FILTER_STATE/leases/reclaimed.log          the reclaim stream's old file: read through
                                                      bin/journal.py, not written any more
    $FLEET_FILTER_STATE/journal.jsonl                 the dispatch stream: one start row and one
                                                      closing row per item, appended through
                                                      bin/journal.py (the legacy
                                                      dispatch/outcomes.jsonl is read, not written)

Acquire is `os.open(..., O_CREAT | O_EXCL)`: two processes cannot both create the same path, so the
claim is the file's existence and nothing else. A stale lease is unlinked and recreated under the
table lock, and the reclaim is appended to the journal's `reclaim` stream (through
bin/journal.py, beside `leases/reclaimed.log`'s history), because a lease taken from a process that
is still alive would be the bug this table exists to prevent and somebody has to be able to see that
it happened. An unreadable lease file is not reclaimed until it is `UNREADABLE_GRACE` seconds old: a
holder killed between creating and writing it leaves exactly that file, and reclaiming it instantly
would be a guess.

A lease is reclaimed only when its holder cannot prove it is alive, and the proof is a fingerprint
rather than a pid. `pid_start` is the kernel's start time for the holder (field 22 of
`/proc/<pid>/stat`), so a pid the kernel has since reused cannot inherit a lease it never took; while
the fingerprint matches, the holder is live and the lease is held *whatever the expiry says*. That
ordering is the whole point: the dispatcher renews its leases every `heartbeat_interval(ttl)` seconds
while a chain runs, but a TTL is a promise about a process that stopped renewing, and expiring a live
holder is how a second writer ends up over one worktree. `pgid`/`pgid_start` record the lane's process
group: a dispatcher killed with SIGKILL leaves the lane running in its own session, so a lease whose
group still has a member is held even though the dispatcher's pid is gone.

How a lane is run
-----------------
A lane is a chain of scripts, so three things have to be true for its own accounting to run:

  * **each step's ceiling is longer than that step's work.** A chain step is given its own declared
    ceiling (`step_timeout`): the session it owns, plus `POST_SESSION_ALLOWANCE` when it is the chain's
    last step, because the release, the 900s gate and the parking decision run after that session ends;
    a step that owns no session gets `NO_SESSION_ALLOWANCE`. Giving every step the chain's summed budget
    let one wedged step consume the pass, and giving a lane less than its own ceiling (14400 on both
    sides, as the shipped unit had) killed it before its accounting could run.
  * **it reads bytes that cannot change under it.** The chain is copied to
    `$FLEET_FILTER_STATE/dispatch/run/<pass>/bin/` when the pass begins and run from there, with
    `FLEET_FILTER_REPO` still pointing at the checkout. `bash` reads a script by byte offset, so a
    commit landing under a running lane rewrites what it has not read yet: production lost a 1925s
    review to `syntax error near unexpected token 'then'`.
  * **killing it kills what it started.** Each lane runs in its own session (`start_new_session`), so a
    timeout signals the whole process group - the session, the `timeout(1)` wrapper, the build - rather
    than the direct child alone, which left grandchildren running with the worktree open.

A lane that takes its item from the caller is told which one (`--item`), and the journal records the
CVE the lane reports it actually worked rather than the one the order named.

How a pass is recorded
----------------------
Each item gets two rows in the dispatch stream of `bin/journal.py`: `started` written before the lane
runs, and a closing row (`ran`, `failed`, `blocked`, `timeout`, `interrupted`) written *before* the
leases are released - a kill between the release and the record loses the row, and the next pass then
believes nothing happened while the worktree was already handed on. The journal fsyncs each row before
`record_outcome` returns, so "the row exists" is true before the first release; the legacy
`dispatch/outcomes.jsonl` is still read while it exists, and is not written. `run_order` installs a SIGTERM/SIGINT
handler for the length of each item: it stops the lane's process group, writes the `interrupted` row,
releases the leases and then dies of the signal it was sent, so the unit's stop is recorded rather
than leaving a lease nobody renews.

The private push at the end of a pass runs under the checkout lease as well: `bin/push-private.sh`
writes the repository's remotes, and a push that ran while another lane owned the checkout would
publish a tree that lane is still changing.

Usage
-----
    bin/dispatch.py order [--json]              # what would run, in order, and why
    bin/dispatch.py run [--dry-run] [--timeout SECONDS] [--lane NAME]
    bin/dispatch.py status [--json] [--review]  # leases, queue, blocks - one screen

Deliberately not here
---------------------
No lane's work selection, no pull request review, no timer units. `order` asks the existing selector
whether review work exists and `run` executes the existing scripts; both stay the lanes' own business.
"""

import argparse
import collections
import contextlib
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import time

STATE_ENV = "FLEET_FILTER_STATE"
REPO_ENV = "FLEET_FILTER_REPO"

# Which existing script does a lane's work. A lane the dispatcher does not know is not run: guessing a
# script from a lane name is how a typo becomes a wrong lane's work.
# Every lane the dispatcher can drive, and its chain, comes from config/lanes.json through
# bin/lane-registry.py. The order is the work order's tie-break within a kind, so the lanes that unblock
# other work come first: publishing and review finish work, the worker starts it, and the loop's own
# repair lane runs last so it never delays a release. A lane is a CHAIN of scripts, run in order under one
# lease, because several lanes are more than one step: the CVE lane is the drain (which picks the item,
# checks the budget and spawns the session), not cve-worker.sh (which needs `--item` and cannot choose
# one); the friction lane is decide -> queue -> work. Mapping a lane to its last script was the defect
# the old table made impossible: the dispatcher invoked cve-worker.sh with no --item, it exited 1 on
# every pass, and no CVE session ever ran under it.
def repo_dir():
    """The checkout whose lane scripts are run: $FLEET_FILTER_REPO, else this script's parent tree."""
    return os.environ.get(REPO_ENV) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def bin_module(filename):
    """Import a bin/ script by path: bin/ is not a package and every file name carries a hyphen.

    Resolved from the repository, not from this file's directory. The installed copy lives in
    /usr/local/sbin, where its siblings are the other installed scripts and not the repository's - the
    same defect that once crashed the installed digest on /usr/local/sbin/loop-units.py, and this is the
    fourth script to hit it. The module's own directory is the fallback, which is what a test fixture
    carrying its own copy uses.
    """
    key = "fleet_filter_" + filename.replace(".py", "").replace("-", "_")
    if key in sys.modules:
        return sys.modules[key]
    # The repository first (the installed copy needs its siblings from there), then this file's own
    # directory, which is what a test fixture carries.
    candidates = [os.path.join(repo_dir(), "bin", filename),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)]
    path = next((candidate for candidate in candidates if os.path.exists(candidate)), candidates[0])
    spec = importlib.util.spec_from_file_location(key, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    return module


_registry = bin_module("lane-registry.py")
LANES = _registry.chains()
_journal = bin_module("journal.py")

# The lease table lives in bin/leases.py, a leaf: lane-preconditions reads a lease to answer
# `no-competing-lease`, and it used to load this whole file to do it. The names are re-exported here
# because everything in this file - and the tests - address them as dispatch.something.
_leases = bin_module("leases.py")
STATE_ENV = _leases.STATE_ENV
DEFAULT_STATE = _leases.DEFAULT_STATE
CHECKOUT = _leases.CHECKOUT
LANE_PREFIX = _leases.LANE_PREFIX
# Lanes that do not take the checkout lease. The cve-worker session works in tmp/worktrees/<CVE>, and
# every write it makes to the shared checkout (release-cve's merge and publish) already goes through
# bin/worktree-lock.sh, so the checkout lease it used to hold for a whole four-hour session served
# only to stop the maintenance lanes: a 2026-12-20 pass put a 4 h worker session ahead of everything
# and release PRs piled up behind it. The worker lane runs in its own dispatch pass on its own lane
# lease; the maintenance lanes keep the checkout lease. The unstick lane takes the checkout lease too:
# it edits this checkout and runs the full gate, so it must not share the tree with publish-drift or
# another pass. See bin/loop-units.py for the two timers.
CHECKOUT_FREE_LANES = {"cve-worker"}
LEASE_GRACE = _leases.LEASE_GRACE
UNREADABLE_GRACE = _leases.UNREADABLE_GRACE
HEARTBEAT_ENV = _leases.HEARTBEAT_ENV
HEARTBEAT_MIN = _leases.HEARTBEAT_MIN
HEARTBEAT_MAX = _leases.HEARTBEAT_MAX
state_dir = _leases.state_dir
utcnow = _leases.utcnow
stamp = _leases.stamp
parse_stamp = _leases.parse_stamp
leases_dir = _leases.leases_dir
lease_path = _leases.lease_path
table_lock = _leases.table_lock
pid_alive = _leases.pid_alive
start_time = _leases.start_time
group_alive = _leases.group_alive
read_lease = _leases.read_lease
lease_state = _leases.lease_state
log_reclaim = _leases.log_reclaim
_create_lease = _leases._create_lease
_write_lease = _leases._write_lease
renew = _leases.renew
heartbeat_interval = _leases.heartbeat_interval
lease_heartbeat = _leases.lease_heartbeat
acquire = _leases.acquire
release = _leases.release
lease_rows = _leases.lease_rows

# The lifecycle states the dispatcher does not pick up, with the rule's own reason. The state names
# come from bin/loop-state.py's FINISHED_STATES, not a second hand-kept list; the reasons below must
# cover that tuple exactly or the module refuses to load (a new state silently picked up as queued
# work is how a published record could be re-worked, and a removed one would leave dead rules here).
_lifecycle = bin_module("loop-state.py")
_SKIP_REASONS = {
    "parked": "the record says parked: only a session that re-opens the record unsticks it",
    "rejected": "the record says rejected: a decision refuses this work",
    "published": "the record says published: the work is done and merged",
    "released": "the record says released: the release lane owns it now, not the worker",
    "reviewing": "the record says reviewing: the release lane owns it now, not the worker",
}
_missing = set(_lifecycle.FINISHED_STATES) - set(_SKIP_REASONS)
_extra = set(_SKIP_REASONS) - set(_lifecycle.FINISHED_STATES)
if _missing or _extra:
    raise RuntimeError("dispatch SKIP_STATES disagrees with loop-state.FINISHED_STATES: %s"
                       % ", ".join(sorted(("missing:" + x) for x in _missing)
                                   + sorted(("extra:" + x) for x in _extra)))
SKIP_STATES = collections.OrderedDict((state, _SKIP_REASONS[state])
                                      for state in _lifecycle.FINISHED_STATES)

# The ceiling a lane's own scripts put on their session(s), per lane and summed over the chain. Read
# from config/lanes.json through the registry, not copied here: the dispatcher disagreeing with the lane
# was the original defect one layer up. tests/unit/test_dispatch_and_preconditions.py still reads each
# default out of the script that enforces it and fails when the registry and the script stop agreeing.
SESSION_CEILINGS = _registry.session_ceilings()

# What a lane still has to do AFTER its last session ends, and what the dispatcher has to wait for if the
# lane is to report its own result instead of being killed in the middle of it: bin/release-cve.sh's
# checklist, its `TIMEOUT=900 bin/check.sh --all`, the pull request, the review handoff and the merge,
# then the lease release. Declared, not measured, and generous on purpose: a dispatcher that waits too
# long costs minutes, a dispatcher that gives up early costs a whole session and its accounting. The
# registry owns the number because the unit generator needs the same one.
POST_SESSION_ALLOWANCE = _registry.POST_SESSION_ALLOWANCE

# A lane that runs no session of its own still needs room for the work it does (a drift gate, a push, a
# triage sweep over the backlog). Declared for every session-less lane so none of them falls back to a
# shared default that no test asserts.
NO_SESSION_ALLOWANCE = _registry.NO_SESSION_ALLOWANCE

# Which chain step owns which declared session ceiling. The CVE lane's single step is the drain, and the
# session it owns is bin/cve-worker.sh's (the drain spawns it under CVE_WORKER_TIMEOUT), so the drain's
# own ceiling is that script's number rather than a second copy of it. A step that is not named here
# runs no session of its own and gets NO_SESSION_ALLOWANCE.
STEP_SESSIONS = _registry.step_sessions()

# How many pass snapshots are kept. They are evidence - a run can be traced to the bytes it ran - but
# they are not worth unbounded space on the state filesystem.
PASSES_KEPT = 24

# How long a lane gets between SIGTERM and SIGKILL once its timeout has fired. Its children get SIGTERM
# first because a session can shut down cleanly; a process that ignores it is killed.
KILL_GRACE = 5

DEFAULT_TIMEOUT = 3600
SELECTOR_ENV = "FLEET_FILTER_PR_SELECTOR"
DISPATCH_PID_ENV = "FLEET_FILTER_DISPATCH_PID"
# The file a lane writes the item it actually worked into. The dispatcher reads it after the chain: the
# drain can legitimately finish without starting a session (a parked or already-released item), and then
# no CVE was worked, which is not the same statement as the CVE the order named.
WORKED_ENV = "FLEET_FILTER_DISPATCH_WORKED"

# The lanes that take their work item from the caller, and the flag that names it. bin/dispatch.py chose
# the item; a lane that picks its own is the defect where the order named one CVE and the drain worked
# the oldest file by mtime. Only the first script of a chain is told: the later steps read what the
# first one wrote.
ITEM_ARGUMENT = _registry.item_arguments()
OUTCOME_NAMES = {0: "ran", 1: "failed", 2: "cannot-look", 3: "blocked", 75: "deferred"}
# 75 is EX_TEMPFAIL, the code friction-194 gave bin/check.sh for "a step could not run" (another
# lane held the cargo lock) and the code bin/publish-if-drift.sh and bin/publish-public.sh carry
# through when a gate is deferred. It is not a verdict on the tree: a lane that exits 75 is recorded
# `deferred`, the pass is not a failed pass, and the digest's clean-day count does not charge the day
# for it (its bad outcomes are failed/blocked/timeout/cannot-look). What would change the call: a
# lane that deferred every tick would be an outage of its own, which the digest still prints as
# `**lane** deferred xN` for a reader to see.

Order = collections.namedtuple("Order", "items skipped notes")














def outcomes_path(state=None):
    """Where the dispatch stream's legacy file lives: the writer appends through bin/journal.py.

    Kept because the dual read still reads this path while it exists, and the tests use it to say
    where the old writer wrote - not because anything here opens it for append any more.
    """
    return os.path.join(state or state_dir(), "dispatch", "outcomes.jsonl")


def dispatch_dir(state=None):
    """The dispatcher's own state directory."""
    return os.path.join(state or state_dir(), "dispatch")


def passes_dir(state=None):
    """Where each pass's snapshot of the lane scripts lives: dispatch/run/<pass>/bin/."""
    return os.path.join(dispatch_dir(state), "run")


def session_ceiling(lane):
    """How long a lane's own scripts let their sessions run, summed over its chain, in seconds."""
    return _registry.session_ceiling(lane)


def declared_budget(lane):
    """The seconds a lane declares it needs end to end: its sessions plus what runs after them."""
    if lane not in LANES:
        # A lane the registry does not know: the old single default is still better than a guess.
        return DEFAULT_TIMEOUT
    return _registry.declared_budget(lane)


def lane_timeout(lane, override=None):
    """The seconds the dispatcher gives one lane: its declared budget, and never less than it.

    `override` is the operator's number (`--timeout` or `FLEET_FILTER_DISPATCH_TIMEOUT`) and it is a
    floor, not a ceiling. Honouring a number at or below a lane's own session ceiling is exactly what
    killed the lane before it could release, count its attempt or park itself, and a kill is not an
    outcome the lane can record. An override above the budget is honoured: an operator may always give
    a lane more room.
    """
    budget = declared_budget(lane)
    if override is None:
        return budget
    return max(int(override), budget)


def step_ceiling(lane, script):
    """The session ceiling one chain step enforces, or None when the step runs no session of its own.

    The number is read out of `SESSION_CEILINGS` through `STEP_SESSIONS` rather than copied here, so a
    dispatcher that disagreed with the lane remains impossible: there is one place the seconds live.
    """
    owner = STEP_SESSIONS.get(lane, {}).get(script)
    if owner is None:
        return None
    for declared, seconds in SESSION_CEILINGS.get(lane, ()):
        if declared == owner:
            return seconds
    return None


def step_timeout(lane, step, position, chain_length):
    """The seconds one chain step gets: its own ceiling, not the whole chain's.

    A step that owns a session gets that session's declared ceiling plus, when it is the chain's last
    step, `POST_SESSION_ALLOWANCE` for the release, the gate and the parking decision that run after the
    session ends. Every other step gets `NO_SESSION_ALLOWANCE`: a gate, a push or a queue write is
    minutes, and handing it the summed chain budget is how one wedged step takes the whole pass. The
    operator's override is deliberately not applied here - it is a floor on the lane's total ceiling
    (`chain_timeout`), and raising a 1800s gate step to it is how a stuck gate eats the pass.
    """
    ceiling = step_ceiling(lane, step.split()[0])
    if ceiling is None:
        return NO_SESSION_ALLOWANCE
    return _registry.step_seconds(lane, step, position, chain_length)


def chain_timeout(lane, chain=None, override=None):
    """The most one lane's chain may take in total: its steps' own ceilings, summed.

    Never less than `lane_timeout`, so an operator's number above the declared budget is still
    honoured. This is the number a lease TTL and a closing row state; the steps themselves are given
    their own ceilings (`step_timeout`) and the pass budget is checked between items.
    """
    chain = LANES.get(lane, ()) if chain is None else chain
    return max(_registry.chain_seconds(lane, chain=chain), lane_timeout(lane, override))


# Re-entrancy depth per (thread, lock file), so a signal handler on the thread that already holds the
# table lock does not wait for itself. Another thread is a different key and still blocks on flock.
_HELD_LOCKS = {}
































def lifecycle_records(state=None):
    """Every lifecycle record on disk, keyed by CVE, read through bin/loop-state.py.

    `bin/loop-state.py` fixes its directory at import; it is pointed at the state directory this run
    was told about before any record is loaded, so a scratch state directory is read as the state
    directory rather than as whatever the first caller happened to set.
    """
    state = state or state_dir()
    module = bin_module("loop-state.py")
    module.RECORDS = os.path.join(state, "lifecycle")
    records = collections.OrderedDict()
    try:
        names = sorted(os.listdir(module.RECORDS))
    except OSError:
        return records
    for name in names:
        if not name.endswith(".json"):
            continue
        cve = name[:-len(".json")]
        record = module.load(cve)
        if record.get("cve") == cve:
            records[cve] = record
    return records


def queue_directory(state=None):
    """The queue the producers write: $FLEET_FILTER_QUEUE, else $FLEET_FILTER_STATE/workqueue."""
    state = state or state_dir()
    return os.environ.get("FLEET_FILTER_QUEUE") or os.path.join(state, "workqueue")


def queue_items(state=None):
    """Every readable work item, through bin/queue-item.py, which owns the schema and the reader.

    Returns `(items, broken)`. A broken item is reported rather than raised: a drain that stops on
    one truncated file is a drain that never gets to the rest of the queue.
    """
    module = bin_module("queue-item.py")
    directory = queue_directory(state)
    items, broken = [], []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return items, broken
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(directory, name)
        item, problems = module.load_item(path)
        if problems:
            broken.append({"path": path, "problems": problems})
            continue
        items.append(item)
    return items, broken


def _tail(text, lines=1):
    """The last non-empty lines of a command's output, for a reason that fits one row."""
    body = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return " | ".join(body[-lines:]) if body else ""


def review_work(repo=None):
    """Ask the existing selector whether a pull request is eligible; return (number, mode, notes).

    No `--claim`: the dispatcher asks the question, it does not take the claim. The claim belongs to
    the worker that actually starts, and claiming here would make a work order that never ran look
    like a session in progress.
    """
    repo = repo or repo_dir()
    selector = os.environ.get(SELECTOR_ENV) or os.path.join(repo, "bin", "prs-needing-review.py")
    if not os.path.exists(selector):
        return None, None, ["no pull-request selector at %s" % selector]
    try:
        out = subprocess.run([sys.executable, selector], capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as problem:
        return None, None, ["the pull-request selector could not run: %s" % problem]
    text = (out.stdout or "").strip()
    if out.returncode == 0 and text:
        number, _, mode = text.partition(" ")
        return number.strip(), (mode.strip() or "review"), []
    if out.returncode == 1:
        return None, None, []
    return None, None, ["the pull-request selector could not look (exit %d): %s"
                        % (out.returncode, _tail(out.stderr) or _tail(out.stdout))]


def _entry(kind, lane, reason, cve=None, pull=None, mode=None):
    """One work-order entry: what would run, for which lane, and why it sits where it does."""
    return {"kind": kind, "lane": lane, "cve": cve, "pull": pull, "mode": mode,
            "script": (LANES.get(lane) or (None,))[0], "scripts": LANES.get(lane) or (), "reason": reason}


# Lanes that must run on a cadence even when nothing is queued: publishing a drift, taking candidates,
# triaging the day's CVEs and deciding friction are not item-driven. Without them the dispatcher would
# be a queue runner and the project would stop updating the moment the queue emptied. Read from
# config/lanes.json, where each lane carries its cadence_seconds, so a new scheduled lane is one entry.
SCHEDULED = _registry.scheduled()


def last_run(state, lane):
    """The instant of the last outcome recorded for a lane, as parse_stamp gives it (an aware
    datetime), or None when the lane has no outcome on record.

    Read from the dispatch stream through `bin/journal.py` rows - the dual read of
    dispatch/outcomes.jsonl and the journal - which is append-only, so the answer survives a restart
    and needs no separate table that could disagree with it. A line that does not parse costs itself,
    the rule this read has always applied, and a source nobody can read is still None, as before.
    """
    newest = None
    try:
        rows = _journal.rows("dispatch", state=state)
    except OSError:
        return None
    for row in rows:
        if row.get("lane") != lane:
            continue
        moment = parse_stamp(row.get("at") or "")
        if moment is not None and (newest is None or moment > newest):
            newest = moment
    return newest


def due(state, lane, interval, now=None):
    """Whether a scheduled lane is due, and the reason either way."""
    last = last_run(state, lane)
    now = now if now is not None else utcnow()
    # `last` comes from parse_stamp(), which returns an aware datetime.
    if last is None:
        return True, "scheduled: never run by the dispatcher"
    # Both sides are datetimes: parse_stamp returns one and utcnow returns one. Subtracting epoch
    # seconds here raised TypeError on the first live run.
    waited = int((now - last).total_seconds())
    if waited >= interval:
        return True, "scheduled: last ran %d minute(s) ago, cadence is %d" % (waited // 60,
                                                                              interval // 60)
    return False, "scheduled: ran %d minute(s) ago" % (waited // 60)


def retired_marker(state, cve):
    """What the queue has instead of a readable item for one CVE: a sentence naming what is on disk.

    The reason a skipped working record is worth reading has to say which shape it found, because the
    repair differs: a `.json.done` is finished work nobody closed (the reconciler's shape), a `blocked/`
    entry is a parked item, and nothing at all is a record with no item behind it.
    """
    directory = queue_directory(state)
    for suffix, meaning in ((".json.done", "a retired queue item"),
                            (".attempts", "only an attempt counter"),
                            (".json", "a queue file that does not read as an item")):
        path = os.path.join(directory, cve + suffix)
        if os.path.exists(path):
            return "there is %s at %s" % (meaning, path)
    parked = os.path.join(directory, "blocked", cve + ".json")
    if os.path.exists(parked):
        return "its item was parked at %s" % parked
    return "there is no %s.json in %s" % (cve, directory)


def work_order(repo=None, state=None, consult_selector=True, record_skips=False):
    """Build the ordered work list, each item carrying the reason for its position.

    The order is the operating rule, not a preference: an item whose record says `working` comes first
    (a session was spawned and something has to finish what it started), then review work if a pull
    request is eligible (a merge is the only step that turns finished work into published work), then
    the cadence lanes that are due, then the queue oldest first (the CVE that has waited longest is
    the one whose window is closing).

    The queue is last because a worker session runs for hours and one queued item spends a whole pass.
    With the queue ahead of review and the cadence lanes, the ten CVEs of the 2026-12-17 PHP release
    day held every other lane off for nineteen hours: five pull requests sat unreviewed, the public
    tree fell thirty-three commits behind and intake, triage and friction never ran. A queued CVE is
    delayed by the minutes a review or a cadence lane takes; nothing else is delayed by the hours a
    worker session takes.

    One rule keeps a pass from failing for ever: a record that says `working` is ordered only when a
    readable queue item exists for it. `bin/cve-worker-drain.sh` refuses a name it cannot find rather
    than substituting another item, so a working record whose item was retired (`<CVE>.json.done`) was
    ordered first on every pass and failed it, ten minutes at a time, for as long as the record said
    working. Such a record is skipped with a reason naming its repair (`bin/loop-state.py reconcile`
    owns the `.json.done` shape), and `record_skips` appends that skip to the journal, because a skip
    that only ever existed in a printed order is a decision nobody can audit later.
    """
    repo = repo or repo_dir()
    state = state or state_dir()
    records = lifecycle_records(state)
    queued, broken = queue_items(state)
    readable = {item.get("cve") for item in queued}
    items, skipped, notes = [], [], []

    working = []
    for cve, record in records.items():
        if record.get("state") != "working":
            continue
        if cve in readable:
            working.append((record.get("state_at") or "", cve, record))
            continue
        why = ("the record says working and there is no readable queue item for it (%s), so the lane "
               "would refuse the name; skipped, not ordered - repair it with "
               "bin/loop-state.py reconcile or requeue the item" % retired_marker(state, cve))
        skipped.append({"cve": cve, "reason": why})
        if record_skips:
            record_outcome(state, {"at": stamp(), "lane": "cve-worker", "kind": "working",
                                   "cve": cve, "order_cve": cve, "pull": None,
                                   "script": (LANES.get("cve-worker") or (None,))[0],
                                   "outcome": "skipped", "detail": why})
    for _, cve, record in sorted(working):
        items.append(_entry("working", "cve-worker",
                            "the record says working since %s: finish what is started"
                            % (record.get("state_at") or "an unrecorded time"), cve=cve))

    for problem in broken:
        skipped.append({"cve": os.path.basename(problem["path"]), "reason":
                        "the item could not be read: %s" % "; ".join(problem["problems"])})

    if consult_selector:
        number, mode, selector_notes = review_work(repo)
        notes.extend(selector_notes)
        if number is not None:
            items.append(_entry("review", "pr-review",
                                "a pull request is eligible (%s mode) and a merge is the only step that "
                                "publishes finished work" % mode, pull=number, mode=mode))

    # Cadence lanes before the queue: each is minutes of maintenance (drift, intake, triage, friction)
    # while a worker session is hours, so ordering them behind a queue lets one vendor's release day
    # starve the loop's own senses until the queue empties.
    for lane, interval in SCHEDULED.items():
        running = any(entry["lane"] == lane for entry in items)
        if running:
            continue
        is_due, why = due(state, lane, interval)
        if is_due:
            items.append(_entry("schedule", lane, why))
        else:
            skipped.append({"cve": None, "reason": "%s: %s" % (lane, why)})

    started = {entry["cve"] for entry in items if entry.get("cve")}
    pending = []
    for item in queued:
        cve = item.get("cve")
        record = records.get(cve) or {}
        current = record.get("state")
        if cve in started:
            skipped.append({"cve": cve, "reason": "already first: its record says working"})
            continue
        if current in SKIP_STATES:
            skipped.append({"cve": cve, "reason": SKIP_STATES[current]})
            continue
        pending.append(item)
    pending.sort(key=lambda item: (item.get("queued_at") or "", item.get("cve") or ""))
    for position, item in enumerate(pending, start=1):
        items.append(_entry("queue", "cve-worker",
                            "queue position %d of %d, oldest first (queued %s)"
                            % (position, len(pending), item.get("queued_at") or "at an unrecorded time"),
                            cve=item.get("cve")))
    return Order(items=items, skipped=skipped, notes=notes)


def subject(entry):
    """What the row is about: a CVE, a pull request number, or the lane itself."""
    if entry.get("cve"):
        return entry["cve"]
    if entry.get("pull"):
        return "#%s" % entry["pull"]
    return "(lane)"


def push_private(repo=None, timeout=180, state=None):
    """Publish this checkout's main to the private remote at the end of a pass, under the checkout lease.

    The review lane merges on GitHub and commits its fixes locally; without this, private origin/main
    lags its own working main and "is the work checked in" stops having one answer. The pass retries it
    every tick, which a lane that then has nothing to do would not.

    The push writes the repository's remotes, so it runs under the same checkout lease as a lane:
    `run_order` has already released the checkout when this is called, and a push that ran while
    another holder owned it would publish a tree that holder is still changing. A held lease is a
    refusal with a reason, not an error - the next pass tries again.
    """
    state = state or state_dir()
    script = os.path.join(repo or repo_dir(), "bin", "push-private.sh")
    if not os.path.exists(script):
        return None
    lease, _outcome = acquire(CHECKOUT, holder="dispatch:%d:push" % os.getpid(),
                              ttl=timeout + LEASE_GRACE, state=state)
    if lease is None:
        return {"status": "unpublished", "exit": None,
                "detail": "the checkout lease is held by another holder; the private push waits for "
                          "a pass that owns the checkout"}
    # invoke() covers its own subprocess; this call did not, so a push that outlived its timeout raised
    # TimeoutExpired out of main() *after* the pass had been recorded - a traceback where the docstring
    # promised a report. Same answer as invoke(): a failure with a reason, returned, not raised.
    try:
        done = subprocess.run(["bash", script], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"status": "unpublished", "exit": None,
                "detail": "push-private.sh timed out after %ds" % timeout}
    except OSError as problem:
        return {"status": "unpublished", "exit": None,
                "detail": "push-private.sh could not run: %s" % problem}
    finally:
        release(CHECKOUT, state=state)
    detail = _tail(done.stderr) or _tail(done.stdout)
    return {"status": "pushed" if done.returncode == 0 else "unpublished",
            "exit": done.returncode, "detail": detail}


def install_runtime(repo=None, timeout=600, state=None):
    """Install the runtime scripts when an installed copy differs from the committed tree, else None.

    The timers execute the /usr/local/sbin copies, so a committed fix is not live until
    install-runtime.sh runs: on 2026-12-18 the reordered work order was committed and pushed, and the
    next pass still ran the December 15 copy of this dispatcher, because nothing in the loop looks at
    the installed files. `install-runtime.sh --check` is the comparison against the committed tree
    (exit 1 when any installed file differs); the install itself is sudo installs and a daemon-reload,
    so it runs only when that check fails - and a maintenance pass asks it after each clean item it runs
    (`install_runtime_after_item`) and again at the end of a pass that ran no lane, so it still runs
    once per change rather than once per four-hour pass.

    Only a clean committed tree is installed from (FF-02/A2): a dirty working tree answers `pending`
    with the count of tracked edits, and a tree without a readable HEAD answers `refused`; neither
    reaches the installer. A working-tree edit is work in flight, and installing it with sudo would
    make the agent's checkout the deployment.

    Under the checkout lease, like push_private: the split makes two dispatchers tick at once, and
    two concurrent `sudo install` + daemon-reload is not a thing to find out about in production. A
    held lease is a skip with a reason; the install waits for a pass that owns the checkout.
    """
    state = state or state_dir()
    lease, _outcome = acquire(CHECKOUT, holder="dispatch:%d:install" % os.getpid(),
                              ttl=timeout + LEASE_GRACE, state=state)
    if lease is None:
        return {"status": "skipped", "detail": "the checkout lease is held by another holder; the "
                                               "runtime install waits for a pass that owns it"}
    try:
        return _install_runtime(repo=repo, timeout=timeout)
    finally:
        release(CHECKOUT, state=state)


def install_runtime_after_item(repo=None, state=None, checkout_held=False, timeout=600):
    """Install the runtime following one lane, reusing the checkout lease that lane holds (friction-241).

    The moment a lane's commit exists is the moment the timers should start running it, and that moment
    is inside `run_order`, not after the last item: the pr-review pass of 2026-12-28T012220Z committed
    bin/loop-state.py at 01:35 and did not install it until the pass ended four hours later, while
    every other tick answered "the checkout lease is held by another holder" and the goals reader
    called the goal violated at 01:49. The lane that made the commit already holds the lease, so it
    installs under the lease it has instead of waiting for a pass that can get one.

    `checkout_held` says which lease the caller is standing on. A checkout-taking item holds CHECKOUT,
    so asking for a second one would fail exactly as `push_private` would - that path installs
    directly. A checkout-free lane (cve-worker) never took one, so it goes through `install_runtime`,
    which takes a lease like any other caller and refuses with a reason when it cannot. Worker-only
    passes install nothing at all either way (see `worker_only_pass`).
    """
    if checkout_held:
        return _install_runtime(repo=repo, timeout=timeout)
    return install_runtime(repo=repo, timeout=timeout, state=state)


def tree_state(repo):
    """(state, detail) for the checkout a runtime install would copy from (FF-02/A2).

    "clean" with the HEAD sha when the tracked tree matches HEAD; "dirty" with the count of tracked
    edits when it does not; "refused" when git cannot answer - not a checkout, no readable HEAD, or
    a failing status. The installer this feeds runs with sudo: an unverifiable or half-edited tree is
    not installed from, and the dispatcher verifies the same two facts install-runtime.sh enforces
    itself, so the check happens here rather than after the sudo boundary.
    """
    try:
        head = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "-q", "HEAD"],
                              capture_output=True, text=True, timeout=30)
        if head.returncode != 0:
            return "refused", "%s has no readable git HEAD" % repo
        status = subprocess.run(["git", "-C", repo, "status", "--porcelain", "--untracked-files=no"],
                                capture_output=True, text=True, timeout=30)
        if status.returncode != 0:
            return "refused", "the working tree state could not be read: %s" % (_tail(status.stderr)
                                                                                 or "exit %d" % status.returncode)
        dirty = [line for line in status.stdout.splitlines() if line.strip()]
        if dirty:
            return "dirty", "%d tracked file(s) carry uncommitted edits" % len(dirty)
        return "clean", head.stdout.strip()
    except (OSError, subprocess.SubprocessError) as problem:
        return "refused", "the tree state could not be measured: %s" % problem


def _install_runtime(repo=None, timeout=600):
    """Compare installed files with the committed tree and install when they differ (lease held).

    The tree is verified before the installer runs (FF-02/A2): a dirty working tree is pending work
    the next commit will carry, not a reason to install, and a tree whose HEAD cannot be read is not
    installed from at all. The installer compares installed files against the committed tree in
    --check mode and refuses a dirty tree itself; this is the same rule one boundary earlier, so the
    sudo install is never reached with an unverifiable tree.
    """
    repo = repo or repo_dir()
    state, detail = tree_state(repo)
    if state != "clean":
        # "dirty" is the pending-work answer FF-02/A2 names; anything else (no HEAD, a failing
        # status, an unreadable checkout) is a refusal, and neither reaches the installer.
        return {"status": "pending" if state == "dirty" else "refused",
                "detail": detail + "; the runtime install waits for a clean committed tree"}
    script = os.path.join(repo, "bin", "install-runtime.sh")
    if not os.path.exists(script):
        return None
    try:
        check = subprocess.run(["bash", script, "--check"], capture_output=True, text=True,
                               timeout=120)
    except (OSError, subprocess.SubprocessError) as problem:
        return {"status": "cannot-look", "detail": str(problem)}
    if check.returncode == 0:
        return None
    try:
        done = subprocess.run(["bash", script], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as problem:
        return {"status": "failed", "detail": "install-runtime.sh could not run: %s" % problem}
    return {"status": "installed" if done.returncode == 0 else "failed",
            "detail": _tail(done.stderr) or _tail(done.stdout)}


def record_outcome(state, entry):
    """Append one row to the dispatch stream: what ran, for how long, and how it ended.

    Step 3 of the journal migration: the row is appended through bin/journal.py, which writes it as
    one O_APPEND line under the journal lock and fsyncs it before returning - so "the row exists" is
    true when this function returns. That is the property PassGuard.finish is built on: record (and
    fsync), then release. The payload is the row itself, unchanged; the journal wraps it in its
    envelope and rows() hands every reader the object it already knew. Appended, never rewritten:
    the stream is the only place a timed-out or blocked lane is visible after its own output has
    gone, and a rewrite would lose the run before it.
    """
    _journal.append("dispatch", entry, state=state)
    return entry


def pass_identifier(moment=None):
    """The name of one pass's snapshot directory: UTC to the second plus the pid, so two passes
    cannot be mistaken for each other and a directory name sorts chronologically."""
    return "%s-%d" % ((moment or utcnow()).strftime("%Y%m%dT%H%M%SZ"), os.getpid())


def snapshot_scripts(repo, state, pass_name, chains=None):
    """Copy the chain scripts a pass will run into dispatch/run/<pass>/bin and return the copies.

    A lane is executed from this copy, not from the checkout: `bash` reads a script by byte offset, so a
    commit that lands while the lane is running rewrites bytes the interpreter has not read yet and the
    lane dies on a syntax error that is not in its own code. Production lost a 1925s review to exactly
    that (`syntax error near unexpected token 'then'`), and it was recorded as cannot-look. The copy is
    taken when the pass begins; `FLEET_FILTER_REPO` still points at the checkout, so the lane's helpers,
    worktrees and git calls stay real. Returns `(directory, {script: copy})`.
    """
    chains = LANES.values() if chains is None else chains
    root = os.path.join(passes_dir(state), pass_name)
    copied = {}
    for script in sorted({step.split()[0] for chain in chains for step in chain}):
        source = os.path.join(repo, script)
        if not os.path.exists(source):
            continue
        target = os.path.join(root, script)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.copy2(source, target)
        os.chmod(target, 0o755)
        copied[script] = target
    return root, copied


def prune_passes(state, keep=PASSES_KEPT):
    """Delete all but the newest `keep` pass snapshots; return the names removed.

    Newest is the last name in sort order, which is why `pass_identifier` starts with a UTC stamp.
    A snapshot whose pass is still held by a live lease holder (`dispatch:<pid>`, the pid in the pass
    name's suffix) is never removed: the split lets a maintenance pass tick every ten minutes while a
    worker session runs for four hours, and the worker reads `item-worked` from its own snapshot at
    the end of the session - after 24 newer maintenance snapshots had already pruned its directory.
    """
    directory = passes_dir(state)
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return []
    live = set()
    try:
        for row in _leases.lease_rows(state):
            if row.get("state") == "live" and str(row.get("holder") or "").startswith("dispatch:"):
                live.add(str(row.get("holder")).split(":", 1)[1])
    except Exception:
        pass
    removed = []
    for name in names[:-keep] if keep > 0 else names:
        if name.rsplit("-", 1)[-1] in live:
            continue
        shutil.rmtree(os.path.join(directory, name), ignore_errors=True)
        removed.append(name)
    return removed


def worked_item_path(state, pass_name=None):
    """The file a lane writes the CVE it actually worked into: this pass's own directory, so two
    passes cannot read each other's answer."""
    return os.path.join(passes_dir(state), pass_name or "no-pass", "item-worked")


def read_worked_item(path):
    """The CVE a lane reported it actually worked, or None when it reported none.

    Read from the file `FLEET_FILTER_DISPATCH_WORKED` names. bin/cve-worker-drain.sh writes it at the
    moment a session starts, so a drain that retired the named item without working it writes nothing
    and the outcome says no CVE was worked rather than naming the one the order asked for.
    """
    try:
        with open(path) as handle:
            return handle.read().strip() or None
    except OSError:
        return None


def item_arguments(entry, position):
    """The argv that hands the chosen work item to a lane's first script, and nothing for the rest.

    The order chose the item, so it is named: bin/cve-worker-drain.sh used to take the oldest queue file
    by mtime whatever the order said, which is how the dispatcher's choice and the item actually worked
    came apart.
    """
    flag = ITEM_ARGUMENT.get(entry.get("lane"))
    if not flag or position != 0 or not entry.get("cve"):
        return []
    return [flag, entry["cve"]]


def lane_environment(repo, state, extra=None):
    """The environment one lane runs with: the checkout it reads, the state, this dispatcher's pid.

    `FLEET_FILTER_REPO` is set rather than defaulted: a lane runs from the pass snapshot, so a lane that
    derived the repository from its own file's directory would read
    `$FLEET_FILTER_STATE/dispatch/run/<pass>` instead of the checkout.
    """
    environment = dict(os.environ)
    environment[REPO_ENV] = repo
    environment[STATE_ENV] = state
    # So the lane's own `no-competing-lease` precondition knows the checkout lease it sees is ours.
    environment[DISPATCH_PID_ENV] = str(os.getpid())
    environment.update(extra or {})
    return environment


def start_lane(script, repo=None, state=None, extra_args=(), extra_env=None):
    """Start one lane script in its own process group, so a timeout can reach everything it starts.

    `start_new_session` makes the lane a session and process-group leader, so its pid is the group id
    and one killpg reaches the session, the `timeout(1)` wrapper and every grandchild.
    """
    repo = repo or repo_dir()
    state = state or state_dir()
    argv = ([sys.executable, script] if script.endswith(".py") else ["bash", script])
    argv += list(extra_args)
    return subprocess.Popen(argv, cwd=repo, env=lane_environment(repo, state, extra_env),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)


def stop_group(proc, grace=None):
    """Kill a lane's whole process group - SIGTERM, then SIGKILL after `grace` seconds.

    The dispatcher used to kill only the direct child when a lane timed out, and the grandchildren it
    started (a `pi` session, a build, a `timeout(1)` wrapper) survived as orphans holding the worktree
    open - reproduced, not suspected. Returns the `(stdout, stderr)` the dead group produced, which is
    the only record a timed-out lane leaves.
    """
    grace = KILL_GRACE if grace is None else grace
    for signal_number in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, signal_number)
        except ProcessLookupError:
            break
        except OSError:
            break
        try:
            return proc.communicate(timeout=grace)
        except subprocess.TimeoutExpired:
            continue
    return proc.communicate()


def kill_group(proc, grace=None):
    """Stop a lane's process group without reading its pipes: SIGTERM, then SIGKILL after `grace`.

    The signal handler's version of `stop_group`. `communicate()` reads the pipes the interrupted caller
    may already be reading, so a handler that runs inside that call must not use it; it may also hold
    the Popen wait lock, so the handler must not call `proc.wait()` either - doing that deadlocked the
    dispatcher inside `communicate()` whenever SIGTERM landed during the wait (seen as a 120s timeout
    in `PassRecording.test_a_sigterm_mid_lane_records_interrupted_and_leaves_no_lease`). Reap the
    leader directly with `os.waitpid(pid, WNOHANG)`, which bypasses the Popen object's lock, and wait
    for the rest of the group to disappear before escalating.
    """
    grace = KILL_GRACE if grace is None else grace
    pgid = getattr(proc, "pid", None)
    if pgid is None:
        # The handler is armed by `installed()` before `invoke` hands back a process, so a signal in that
        # window has no group to stop. `os.killpg(None, ...)` raises TypeError, which the try below does
        # not catch: it escaped the handler, so the dispatcher died of a traceback instead of the signal
        # it was sent and journaled a `failed` row for an item that never started. No process is not an
        # error - it is the empty case, and the caller has already recorded what happened.
        return
    for number in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pgid, number)
        except OSError:
            break
        deadline = time.monotonic() + grace
        while True:
            try:
                os.waitpid(pgid, os.WNOHANG)
            except (ChildProcessError, OSError):
                pass
            if not group_alive(pgid) or time.monotonic() >= deadline:
                break
            time.sleep(0.02)
        if not group_alive(pgid):
            break
    try:
        os.waitpid(pgid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass


def closed_row(fields, started, code, detail, name, worked, steps=None, finished=None):
    """The row that closes one item: its start instant, how long it took, its exit and its outcome.

    One shape for every closing row, so `last_run`, the digest and a reader of the journal do not have
    to know which path wrote it. `at` is the instant the item *started*, because that is what the
    cadence reads: a lane that ran for two hours is due by when it began, not when it returned.

    `finished` exists for the caller that does work between the lane and its row - the runtime install
    of friction-241 - so the row reports the lane's duration and not the lane plus an installer.
    """
    finished = finished or utcnow()
    row = dict(fields)
    row.update({"at": stamp(started), "finished_at": stamp(finished), "cve": worked,
                "exit": code, "outcome": name,
                "seconds": int((finished - started).total_seconds()),
                "steps": list(steps if steps is not None else fields.get("steps") or []),
                "detail": detail})
    return row


class PassGuard(object):
    """The item in flight during a pass, so a stop records and releases instead of vanishing.

    A pass killed between "the lane finished" and "the outcome is recorded" loses the row, and the
    leases it still holds are then reclaimed by the next pass while the killed pass's lane may still be
    writing. This object holds what is in flight - the row fields, the leases, the lane's process group
    - and does exactly three things with it: write the closing row, release the leases, stop the group.
    The SIGTERM/SIGINT handler calls it, so a stop is a recorded outcome rather than a gap in the
    journal that the next pass can only guess at.
    """

    def __init__(self, state):
        """Hold nothing yet, for one pass against one state directory."""
        self.state = state
        self.fields = None
        self.started = None
        self.leases = []
        self.proc = None
        self.recorded = False
        self.interrupted = None
        self.previous = {}

    @contextlib.contextmanager
    def installed(self):
        """Handle SIGTERM and SIGINT for the block, and give the previous handlers back afterwards.

        Installed per item rather than for the whole pass: the window that needs guarding is exactly the
        window in which a lane is running and the leases are held.
        """
        for number in (signal.SIGTERM, signal.SIGINT):
            self.previous[number] = signal.getsignal(number)
            signal.signal(number, self.handle)
        try:
            yield self
        finally:
            for number, handler in self.previous.items():
                signal.signal(number, handler)
            self.previous = {}

    def begin(self, fields, leases):
        """Start guarding one item: the row fields it will close with, and the leases it holds."""
        self.fields = dict(fields)
        self.started = utcnow()
        self.leases = list(leases)
        self.proc = None
        self.recorded = False

    def watch(self, proc):
        """Remember the lane's process, so a stop can kill its whole group."""
        self.proc = proc

    def finish(self, row):
        """Record the closing row, then release every lease the item holds; returns the row written.

        The order is the point: recording after the release left a window in which the row could be lost
        while the worktree had already been handed on. The record is appended through bin/journal.py,
        which fsyncs the line before it returns, so the row is durable before the first release runs -
        append and fsync, then release. Writes once - a second call is a no-op, so a signal arriving
        just after the normal path cannot produce two closing rows.
        """
        if self.recorded or self.fields is None:
            return None
        entry = record_outcome(self.state, row)
        self.recorded = True
        self.fields = None
        for resource in self.leases:
            release(resource, state=self.state)
        self.leases = []
        self.proc = None
        return entry

    def handle(self, number, _frame):
        """SIGTERM/SIGINT: stop the lane, record `interrupted`, release, then die of the signal sent.

        Dying of the signal it received (default disposition, re-raised on itself) keeps systemd's view
        of the unit honest: the pass was terminated, not failed. A second signal while the first is being
        handled exits immediately, because re-entering the row-and-release path is what produces two
        closing rows.
        """
        if self.interrupted is not None:
            os._exit(128 + number)
        self.interrupted = number
        kill_group(self.proc)
        if self.fields is not None:
            fields = self.fields
            self.finish(closed_row(fields, self.started, None,
                                   "the pass was interrupted by signal %d" % number,
                                   "interrupted", None, fields.get("steps")))
        signal.signal(number, signal.SIG_DFL)
        os.kill(os.getpid(), number)
        raise SystemExit(128 + number)


def invoke(script, repo=None, timeout=None, state=None, extra_args=(), extra_env=None,
           on_start=None):
    """Run one existing lane script under a timeout; return (exit status or None, detail).

    The lane's own exit status is the measurement - 0 ran, 1 ran and failed, 3 blocked (the lane has
    written its own record), 2 could not look - and None means the timeout fired, which is a failure
    with a reason rather than a distinct kind of thing. The lane's output is passed through rather than
    summarised: the journal is where a session's log belongs. A lane that runs too long has its whole
    process group stopped, not just the direct child: see `stop_group`. `on_start` is called with the
    process as soon as it exists, which is where the pass records the lane's group in its leases and
    hands the process to the SIGTERM handler.
    """
    repo = repo or repo_dir()
    state = state or state_dir()
    timeout = DEFAULT_TIMEOUT if timeout is None else timeout
    try:
        proc = start_lane(script, repo=repo, state=state, extra_args=extra_args, extra_env=extra_env)
    except OSError as problem:
        return None, "%s could not run: %s" % (script, problem)
    if on_start is not None:
        on_start(proc)
    timed_out = False
    try:
        out_text, err_text = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        out_text, err_text = stop_group(proc)
    if out_text:
        sys.stdout.write(out_text)
        sys.stdout.flush()
    if err_text:
        sys.stderr.write(err_text)
        sys.stderr.flush()
    if timed_out:
        return None, "timed out after %ds; its process group was stopped" % timeout
    # A lane that refuses says why on stdout as often as on stderr - publish-if-drift prints "the
    # working tree has 2 path(s) differing from HEAD" with echo - so reading only stderr journalled
    # "exit 1" and left the operator to open the worker log. push_private() already asked both.
    return proc.returncode, _tail(err_text) or _tail(out_text)


def worker_only_pass(lanes):
    """True when a pass names only checkout-free lanes - a worker pass, which installs no runtime.

    `main` and `run_order` both need this answer: the pass-end install and the per-item install of
    friction-241 are one policy applied at two moments, and the policy is that a worker-only pass
    installs nothing because the maintenance pass does it. Written twice, the two copies drift.
    """
    return bool(lanes) and lanes <= CHECKOUT_FREE_LANES


def run_order(order, repo=None, state=None, timeout=None, dry_run=False, lanes=None):
    """Work the order: lease the lane and the checkout, run the chain from the pass snapshot, release.

    The checkout lease is taken per item and released before the next, so a lane the dispatcher is
    not running can write between items. If the checkout lease is held when this dispatcher tries to
    take it, another dispatcher owns the pass: this one stops, takes no work at all, and exits 0
    quietly, which is the only safe reading of "somebody else is already working".

    Each chain step gets its own declared ceiling (`step_timeout`), the chain it runs is the pass's own
    copy of the scripts (`snapshot_scripts`), and a lane that runs too long has its whole process group
    stopped (`stop_group`). The leases are renewed while the chain runs (`lease_heartbeat`, plus a
    renewal between steps) and they carry the lane's process group, so a reclaim waits for the whole
    lane rather than for this dispatcher's pid. Each item is recorded twice - `started` before the lane
    runs, and a closing row written *before* the leases are released - and a SIGTERM mid-lane writes the
    `interrupted` row and releases through `PassGuard`.

    A lane that ran cleanly is followed by a runtime install while its checkout lease is still in hand
    (`install_runtime_after_item`), which is friction-241: the pass used to install once, after its last
    item, so a commit landed at 01:35 stayed uninstalled while the rest of the pass ran and the next
    four-hour lane could not install either because the lease it needed was the one this pass held.
    """
    repo = repo or repo_dir()
    state = state or state_dir()
    installs_runtime = not worker_only_pass(lanes)
    # The operator's number is a floor for each lane, not a ceiling over them: a pass that honoured an
    # override equal to a lane's own session ceiling killed the lane before its release, its attempt
    # count and its parking decision, which is the defect the derivation in lane_timeout() fixes.
    override = timeout or int(os.environ.get("FLEET_FILTER_DISPATCH_TIMEOUT") or 0) or None
    # A pass budget: the timer fires every ten minutes, so a pass that has used its budget stops and
    # leaves the rest for the next tick rather than holding the unit for hours. It is checked between
    # items, so one lane may still run past it by its own chain ceiling - that lane has already
    # started and killing it to honour a pass budget is the same lost accounting as killing it early.
    budget = int(os.environ.get("FLEET_FILTER_DISPATCH_BUDGET") or 0)
    pass_started = utcnow()
    outcomes = []
    ran = blocked_seen = failed = absent = deferred_seen = 0
    guard = PassGuard(state)

    # One snapshot per pass, taken now: a commit that lands while a lane is running rewrites the bytes
    # bash has not read yet, and the lane then dies on a syntax error that is not in its own code.
    snapshot_pass, snapshot_dir, snapshot_files = None, None, {}
    if not dry_run and order.items:
        snapshot_pass = pass_identifier()
        try:
            snapshot_dir, snapshot_files = snapshot_scripts(repo, state, snapshot_pass)
        except OSError as problem:
            # Running from the checkout instead would put back the defect the snapshot exists to remove.
            sys.stderr.write("dispatch: the pass snapshot could not be taken (%s); no lane runs\n"
                             % problem)
            return 1, outcomes, "the pass snapshot could not be taken"
        if snapshot_files:
            prune_passes(state)
            print("dispatch: pass %s runs the lane scripts from %s" % (snapshot_pass, snapshot_dir))
        else:
            snapshot_pass = None
    noted = set()

    for item in order.items:
        if lanes and item["lane"] not in lanes:
            continue
        if budget and outcomes and (utcnow() - pass_started).total_seconds() >= budget:
            print("dispatch: the pass budget of %ds is spent; the next tick continues" % budget)
            break
        chain = item.get("scripts") or ((item["script"],) if item["script"] else ())
        missing = [step for step in chain
                   if not os.path.exists(os.path.join(repo, step.split()[0]))]
        if not chain or missing:
            # A script that is not there is a lane this checkout does not carry - the published tree
            # omits several by design. Counting that as a failure made a dispatcher run exit 1 in any
            # checkout without every lane, which reads as "the loop is broken" when nothing happened.
            outcomes.append(record_outcome(state, {
                "at": stamp(), "lane": item["lane"], "kind": item["kind"], "cve": item["cve"],
                "pull": item["pull"], "outcome": "missing-script",
                "detail": "no script at %s" % (", ".join(missing) or "(no lane)")}))
            absent += 1
            continue
        if dry_run:
            # The whole chain, not its first element: a lane is a chain now, and the dry run is the
            # operator's only preview of what a pass will actually invoke.
            print("dispatch: would run %s for %s (lane %s)"
                  % (", ".join(chain) or item["script"] or "(no lane)", subject(item), item["lane"]))
            continue

        lane_limit = chain_timeout(item["lane"], chain, override)
        lease_ttl = lane_limit + LEASE_GRACE
        if override is not None and lane_limit != override and item["lane"] not in noted:
            noted.add(item["lane"])
            print("dispatch: %s gives each of its %d step(s) that step's own ceiling (%ds for the "
                  "chain), not the %ds it was told; a step's own ceiling has to fire first"
                  % (item["lane"], len(chain), lane_limit, override))

        lane_lease = LANE_PREFIX + item["lane"]
        # A checkout-free lane takes only its own lane lease, so it never blocks a maintenance pass
        # (and is never blocked by one holding the checkout for a drift gate).
        if item["lane"] in CHECKOUT_FREE_LANES:
            checkout, checkout_outcome = None, "lane-only"
        else:
            checkout, checkout_outcome = acquire(CHECKOUT, holder="dispatch:%d" % os.getpid(),
                                                ttl=lease_ttl, state=state)
            if checkout is None:
                # Somebody else owns the pass: taking no work at all is the only safe reading of that,
                # because two dispatchers working one checkout is what the lease exists to refuse. No
                # outcome is recorded - this dispatcher did nothing, and a row here would count a
                # contended tick as work.
                sys.stderr.write("dispatch: another dispatcher holds the checkout lease; "
                                 "no work taken\n")
                return 0, outcomes, "checkout-lease-held"
        held, _lane_outcome = acquire(lane_lease, holder="dispatch:%d" % os.getpid(),
                                      ttl=lease_ttl, state=state)
        if held is None:
            # Not a failure: somebody else is already running this lane, and two copies of one lane
            # is exactly what the lease exists to refuse.
            if checkout is not None:
                release(CHECKOUT, state=state)
            print("dispatch: %s is already running; skipping its item" % lane_lease)
            continue
        leases_taken = [lane_lease] + ([CHECKOUT] if checkout is not None else [])
        started = utcnow()
        code, detail = 0, ""
        steps = []
        fields = {"lane": item["lane"], "kind": item["kind"], "pull": item["pull"],
                  "script": item["script"], "snapshot": snapshot_pass, "timeout": lane_limit,
                  "lease": checkout_outcome, "order_cve": item.get("cve"), "steps": steps}
        worked_file = worked_item_path(state, snapshot_pass)
        try:
            os.unlink(worked_file)
        except OSError:
            pass
        os.makedirs(os.path.dirname(worked_file), exist_ok=True)
        guard.begin(fields, leases_taken)

        def lane_started(proc):
            """Record the lane's process group in both leases, and let the guard stop it on a signal."""
            guard.watch(proc)
            for resource in leases_taken:
                renew(resource, ttl=lease_ttl, state=state, pgid=proc.pid)

        entry = None
        with guard.installed():
            try:
                # The start row is written before the lane runs: a pass stopped inside the lane then
                # leaves a row naming what was in flight, which the closing "interrupted" row answers.
                record_outcome(state, dict(fields, at=stamp(started), cve=item.get("cve"),
                                           exit=None, outcome="started", seconds=0, detail="",
                                           steps=[]))
                with lease_heartbeat(leases_taken, lease_ttl, state=state):
                    # Every step of the chain runs in order under its own ceiling; the first non-zero
                    # stops it, because a worker that did not get its item queued has nothing to work.
                    for position, step in enumerate(chain):
                        argv = step.split()
                        script = snapshot_files.get(argv[0]) or os.path.join(repo, argv[0])
                        step_limit = step_timeout(item["lane"], step, position, len(chain))
                        for resource in leases_taken:
                            renew(resource, ttl=lease_ttl, state=state)
                        began = utcnow()
                        code, detail = invoke(script, repo=repo, timeout=step_limit, state=state,
                                              extra_args=argv[1:] + item_arguments(item, position),
                                              extra_env={WORKED_ENV: worked_file},
                                              on_start=lane_started)
                        steps.append({"script": argv[0], "timeout": step_limit, "exit": code,
                                      "seconds": int((utcnow() - began).total_seconds())})
                        if code != 0:
                            detail = "%s: %s" % (argv[0], detail or "exit %s" % code)
                            break
                    # friction-241: a lane's commit is live the moment the lane exits, so the runtime is
                    # installed here - inside the lease this item still holds, before the pass moves on -
                    # rather than only after the pass's last item. Only a clean lane is published this
                    # way: a failed or blocked one may have left the working tree mid-edit, and shipping
                    # half an edit to /usr/local/sbin is a worse default. Such work then waits: this
                    # pass installs nothing more (main skips the pass-end install once outcomes is
                    # non-empty), so the next clean run of that lane - or a pass that ran no lane at
                    # all - is what ships it.
                    ended = utcnow()
                    runtime = None
                    if code == 0 and installs_runtime:
                        runtime = install_runtime_after_item(repo=repo, state=state,
                                                             checkout_held=checkout is not None)
                    if runtime:
                        print("dispatch: runtime %s after %s (%s)"
                              % (runtime["status"], item["lane"], runtime["detail"][:120]))

                name = OUTCOME_NAMES.get(code, "failed") if code is not None else "timeout"
                # The CVE actually worked, not the one the order named. A lane that takes its item from
                # the caller reports it; a lane that chooses its own work has no item to disagree about.
                worked = read_worked_item(worked_file)
                if worked is None and item["lane"] not in ITEM_ARGUMENT:
                    worked = item.get("cve")
                # Closing row first, then the release (inside finish): a kill between the two must not
                # lose the row, which is what recording after the release did. The row closes at the
                # instant the lane ended (`ended`), and carries the install separately.
                row = closed_row(fields, started, code, detail, name, worked, steps, finished=ended)
                if runtime is not None:
                    row["runtime"] = runtime
                entry = guard.finish(row)
            except BaseException:
                # Any other way out of the lane still writes a closing row and releases: the leases are
                # the half of this that a crash must not leak.
                guard.finish(closed_row(fields, started, None, "the pass raised out of the lane",
                                        "failed", None, steps))
                raise
        if entry is not None:
            outcomes.append(entry)
            if name in ("ran",):
                ran += 1
            elif name == "blocked":
                blocked_seen += 1
            elif name == "deferred":
                deferred_seen += 1
            else:
                failed += 1

    if failed:
        return 1, outcomes, "a lane failed"
    if blocked_seen:
        return 3, outcomes, "a lane is blocked"
    if ran == 0 and deferred_seen:
        return 0, outcomes, "%d lane(s) deferred (exit 75: busy lock, retry next tick)" % deferred_seen
    # The order of these two is the difference between an honest answer and an excuse. A work order
    # that could not be built is a measurement failure (2); answering "N lane(s) are not in this
    # checkout" with a 0 in exactly the checkouts that omit lanes by design turns a failure into a
    # result - the class of defect friction item 33 recorded for every reader in this project.
    if ran == 0 and order.notes:
        return 2, outcomes, "the work order could not be built"
    if ran == 0 and absent:
        return 0, outcomes, "%d lane(s) are not in this checkout" % absent
    return 0, outcomes, "ran %d item(s)" % ran if ran else "nothing to do"


def status(repo=None, state=None, consult_selector=False):
    """One screen: which leases are held, what is queued, and which lanes are blocked.

    The pull-request selector is not consulted by default. `status` is a look, and a look must not
    mint a credential or wait on the network; `--review` adds that question when it is wanted.
    """
    repo = repo or repo_dir()
    state = state or state_dir()
    order = work_order(repo=repo, state=state, consult_selector=consult_selector)
    preconditions = bin_module("lane-preconditions.py")
    return {"state": state, "repo": repo, "leases": lease_rows(state),
            "work_order": order.items, "skipped": order.skipped, "notes": order.notes,
            "blocked": preconditions.blocked_records(state)}


def print_status(report):
    """Print the status report as one screen: leases, then the work order, then the blocks."""
    print("== leases (%s)" % report["state"])
    if not report["leases"]:
        print("   none held")
    for row in report["leases"]:
        print("   %-18s %-8s %s" % (row["resource"], row["state"], row.get("detail") or ""))

    print("\n== work order (%d item(s))" % len(report["work_order"]))
    if not report["work_order"]:
        print("   nothing to run")
    for position, item in enumerate(report["work_order"], start=1):
        print("   %d. %-12s %-22s %s" % (position, item["lane"],
                                         subject(item), item["reason"]))
    for skipped in report["skipped"]:
        print("   skipped: %s (%s)" % (skipped["cve"], skipped["reason"]))
    for note in report["notes"]:
        print("   note: %s" % note)

    print("\n== blocked (%d lane(s))" % len(report["blocked"]))
    if not report["blocked"]:
        print("   none")
    for record in report["blocked"]:
        print("   %-12s %-14s %-18s count=%s first=%s last=%s" % (
            record.get("lane"), record.get("precondition"), record.get("reason_class"),
            record.get("count"), record.get("first_seen"), record.get("last_seen")))
        print("      %s" % (record.get("detail") or "",))


def build_parser():
    """The command line, split out so a test can parse an argv without running a lane."""
    parser = argparse.ArgumentParser(
        description="The lease table and the work order for the timer-driven lanes",
        epilog="exit: 0 ran or nothing to do, 1 a lane failed, 3 a lane blocked, 2 cannot look")
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--repo", default=None, help="the checkout whose lane scripts run")
    shared.add_argument("--state", default=None, help="the state directory (default FLEET_FILTER_STATE)")
    commands = parser.add_subparsers(dest="command")

    order = commands.add_parser("order", parents=[shared], help="print the work order and why")
    order.add_argument("--json", action="store_true", help="print the order as JSON")
    order.add_argument("--no-review", action="store_true",
                       help="do not ask the pull-request selector (no network, no token)")

    runner = commands.add_parser("run", parents=[shared], help="work the order, one lane at a time")
    runner.add_argument("--dry-run", action="store_true", help="print the order, run nothing")
    runner.add_argument("--timeout", type=int, default=None,
                        help="seconds one lane may take; a lane's declared budget wins when it is larger")
    runner.add_argument("--lane", action="append", default=None, help="only this lane (repeatable)")
    runner.add_argument("--force-due", action="store_true",
                        help="run the named lane even if its cadence is not due, for a manual pass")

    look = commands.add_parser("status", parents=[shared], help="leases, queue and blocks in one screen")
    look.add_argument("--json", action="store_true", help="print the report as JSON")
    look.add_argument("--review", action="store_true",
                      help="also ask the pull-request selector (network, mints a token)")
    return parser


def main(argv=None):
    """Run the CLI and return the exit status the module's contract promises."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_usage(sys.stderr)
        sys.stderr.write("dispatch: choose a command: order, run or status\n")
        return 2

    repo = args.repo or repo_dir()
    state = args.state or state_dir()

    if args.command == "run" and args.force_due and not args.lane:
        # The flag means "run the lane I name now, cadence aside". With no --lane there is no lane to
        # force, and accepting it silently was a flag that did nothing and answered nothing.
        sys.stderr.write("dispatch: --force-due needs --lane; there is no lane to force without one\n")
        return 2

    if args.command == "order":
        order = work_order(repo=repo, state=state, consult_selector=not args.no_review)
        if args.json:
            print(json.dumps({"items": order.items, "skipped": order.skipped,
                              "notes": order.notes}, indent=2, sort_keys=True))
        else:
            for position, item in enumerate(order.items, start=1):
                print("%d. %-12s %-22s %s" % (position, item["lane"], subject(item),
                                              item["reason"]))
            for skipped in order.skipped:
                print("skipped: %s (%s)" % (skipped["cve"], skipped["reason"]))
            for note in order.notes:
                sys.stderr.write("dispatch: %s\n" % note)
        return 2 if not order.items and order.notes else 0

    if args.command == "status":
        report = status(repo=repo, state=state, consult_selector=args.review)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print_status(report)
        return 0

    # `record_skips`: this is a pass, not a look, so a working record that cannot be ordered writes a row
    # naming why - when the pass would have run that lane at all. `order` and `status` ask the same
    # question without the journal write, and `--dry-run` runs nothing.
    lanes = set(args.lane) if args.lane else None
    # A worker-only pass does not need the review selector (that is the maintenance pass's question; the
    # selector call mints a token) and does not install the runtime - the maintenance pass does both.
    worker_only = worker_only_pass(lanes)
    order = work_order(repo=repo, state=state, consult_selector=not worker_only,
                       record_skips=not args.dry_run and (not lanes or "cve-worker" in lanes))
    if args.force_due:
        # A manual pass on the named lanes (the check above guarantees a name): their cadence is the
        # timer's business, not the operator's. Applied before the dry run too, so --dry-run prints
        # what a forced pass would run instead of the order the cadence refused.
        for entry in order.items:
            if entry["lane"] in lanes and entry["kind"] == "schedule":
                entry["reason"] = "scheduled: run on request"
        if not any(entry["lane"] in lanes for entry in order.items):
            for lane in lanes:
                if lane in LANES:
                    order.items.append(_entry("schedule", lane, "scheduled: run on request"))

    if args.dry_run:
        for position, item in enumerate(order.items, start=1):
            print("%d. %-12s %-22s %s" % (position, item["lane"], subject(item),
                                          item["reason"]))
        for note in order.notes:
            sys.stderr.write("dispatch: %s\n" % note)
        return 0

    code, outcomes, why = run_order(order, repo=repo, state=state, timeout=args.timeout,
                                    lanes=lanes)
    pushed = push_private(repo=repo, state=state)
    if pushed:
        print("dispatch: private remote %s (%s)" % (pushed["status"], pushed["detail"][:80]))
    # A pass that ran an item installed the runtime as part of that item (friction-241), so this is the
    # pass's own install for the case that ran no lane at all - a stale /usr/local/sbin with every lane
    # off-cadence still has to be caught here. Worker-only passes install nothing, as before.
    installed = None if worker_only or why == "checkout-lease-held" or outcomes else \
        install_runtime(repo=repo, state=state)
    if installed:
        print("dispatch: runtime %s (%s)" % (installed["status"], installed["detail"][:120]))
    print("dispatch: %s (%d item(s) recorded)" % (why, len(outcomes)))
    return code


if __name__ == "__main__":
    sys.exit(main())
