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
import datetime
import fcntl
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

STATE_ENV = "FLEET_FILTER_STATE"
REPO_ENV = "FLEET_FILTER_REPO"
DEFAULT_STATE = "/var/lib/fleet-filter"

CHECKOUT = "checkout"
LANE_PREFIX = "lane:"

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

# The lifecycle states the dispatcher does not pick up, with the rule's own reason. Read off
# bin/loop-state.py's table rather than invented here: `parked` needs a person, `rejected` is a
# decision, and `released`, `reviewing` and `published` have moved on to the release lanes.
SKIP_STATES = collections.OrderedDict((
    ("parked", "the record says parked: only a person unsticks it"),
    ("rejected", "the record says rejected: a decision refuses this work"),
    ("published", "the record says published: the work is done and merged"),
    ("released", "the record says released: the release lane owns it now, not the worker"),
    ("reviewing", "the record says reviewing: the release lane owns it now, not the worker"),
))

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
LEASE_GRACE = 120
UNREADABLE_GRACE = 5
# How often a held lease is renewed while a chain runs, as a fraction of its TTL, bounded either way.
# An override exists because a test cannot wait out an 18000s lease, and an operator who shortens a TTL
# wants the heartbeat to follow without a code change.
HEARTBEAT_ENV = "FLEET_FILTER_LEASE_HEARTBEAT"
HEARTBEAT_MIN = 5
HEARTBEAT_MAX = 300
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
OUTCOME_NAMES = {0: "ran", 1: "failed", 2: "cannot-look", 3: "blocked"}

Order = collections.namedtuple("Order", "items skipped notes")


def state_dir():
    """$FLEET_FILTER_STATE, read per call so a test can point one run at a scratch tree."""
    return os.environ.get(STATE_ENV) or DEFAULT_STATE


def utcnow():
    """The current UTC time, the one clock every lease and record is written against."""
    return datetime.datetime.now(datetime.timezone.utc)


def stamp(moment=None):
    """An ISO 8601 UTC stamp; the offset form, because `fromisoformat` on 3.8 cannot read a `Z`."""
    return (moment or utcnow()).isoformat(timespec="seconds")


def parse_stamp(text):
    """An ISO 8601 stamp from a record, or None when it is missing or unreadable."""
    try:
        moment = datetime.datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment


def leases_dir(state=None):
    """Where the lease table lives."""
    return os.path.join(state or state_dir(), "leases")


def lease_path(resource, state=None):
    """One resource's lease file: the resource name is the file name, so there is no index to rot."""
    return os.path.join(leases_dir(state), resource + ".json")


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


@contextlib.contextmanager
def table_lock(state=None):
    """Serialize the read-decide-reclaim-create sequence, so two dispatchers cannot both win.

    `flock` on a file beside the table rather than on the table itself: unlinking a resource's file
    during a reclaim must not release somebody else's lock. A single exclusive lock is right here
    because the critical section is microseconds and it is never held across a lane run.

    Re-entrant per thread, because a signal handler runs on the thread it interrupts: a SIGTERM
    delivered while the main thread is inside the critical section must not block on the lock that
    same thread holds, or the handler deadlocks and never records the row it exists to write. A
    different thread still waits for the lock, which is what serializes the heartbeat against the pass.
    """
    directory = leases_dir(state)
    os.makedirs(directory, exist_ok=True)
    key = (threading.current_thread().ident, os.path.join(directory, ".lock"))
    if _HELD_LOCKS.get(key):
        _HELD_LOCKS[key] += 1
        try:
            yield
        finally:
            _HELD_LOCKS[key] -= 1
        return
    handle = os.open(os.path.join(directory, ".lock"), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        _HELD_LOCKS[key] = 1
        try:
            yield
        finally:
            _HELD_LOCKS[key] = 0
            fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        os.close(handle)


def pid_alive(pid):
    """Whether a pid names a process that still exists; a pid we may not signal still counts as alive."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True
    return True


def start_time(pid):
    """A pid's start time as the kernel counts it (field 22 of /proc/<pid>/stat), or None.

    The half of a liveness proof that a pid is not. The kernel reuses pids, so "pid 4242 is alive" says
    only that *some* process holds that number; the start time says whether it is the one that took the
    lease. Reads /proc directly rather than adding a dependency, and returns None where /proc is absent
    or unreadable - which callers must treat as "cannot prove" rather than "gone".
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    try:
        with open("/proc/%d/stat" % pid) as handle:
            body = handle.read()
    except OSError:
        return None
    # The comm field (2) is the executable's name in parentheses and may itself contain spaces and
    # parentheses, so the remaining fields are counted from after the last ')'.
    try:
        fields = body[body.rindex(")") + 2:].split()
    except ValueError:
        return None
    # From there field 3 is `state`, so overall field 22 (starttime) is index 19.
    return fields[19] if len(fields) > 19 else None


def group_alive(pgid):
    """Whether any process in a process group still exists.

    The answer a reclaim needs before it hands a worktree to a second writer. A lane runs in its own
    session (`start_new_session`), so it outlives a SIGKILLed dispatcher; `killpg(pgid, 0)` succeeds
    while the group has a member and raises ProcessLookupError once it has none.
    """
    if not isinstance(pgid, int) or isinstance(pgid, bool) or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def read_lease(resource, state=None):
    """One resource's lease record and, when it could not be read, the reason it could not.

    Returns `(record, problem)`. `(None, None)` means nobody holds the resource; `(None, text)` means
    the file exists and is unreadable, which is not the same thing and must not be guessed at.
    """
    target = lease_path(resource, state)
    try:
        with open(target) as handle:
            record = json.load(handle)
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as problem:
        return None, "%s could not be read: %s" % (target, problem)
    if not isinstance(record, dict):
        return None, "%s does not hold a JSON object" % target
    return record, None


def lease_state(record, when=None):
    """Whether a lease record still binds a live holder, and the sentence saying which.

    The one place the reclaim decision is made, in the order that keeps a live holder's worktree safe.
    Four measurements, each covering a hole in the previous one:

      * the holder's fingerprint - a recorded pid *and* start time that both still match prove the
        process that took the lease is the one still running, so the lease is held whatever its expiry
        says. An expiry is a statement about a holder that stopped renewing, not about a live one;
      * a pid whose start time no longer matches was reused by another process, so it proves nothing;
      * the lane's process group - a dispatcher SIGKILLed mid-lane leaves the lane running in its own
        session, and reclaiming then starts a second writer over the same worktree;
      * the expiry, then the bare pid, for a lease written before fingerprints existed.
    """
    when = when or utcnow()
    record = record or {}
    pid = record.get("pid")
    holder = record.get("holder") or "an unnamed holder"
    until = record.get("expires_at") or "no stated expiry"
    recorded_start = record.get("pid_start")
    current_start = start_time(pid) if pid_alive(pid) else None
    if recorded_start and current_start:
        if str(recorded_start) == str(current_start):
            return True, "held by %s (pid %s, start %s) until %s" % (holder, pid, recorded_start,
                                                                     until)
        return False, "holder pid %s was reused: start time was %s, now %s" % (
            pid, recorded_start, current_start)
    pgid = record.get("pgid")
    if group_alive(pgid):
        # A group id can be reused too, but only after every member is gone; the leader's start time
        # narrows "a group with this id exists" to "this lease's group exists".
        leader_start = record.get("pgid_start")
        leader_now = start_time(pgid) if pid_alive(pgid) else None
        if not (leader_start and leader_now and str(leader_start) != str(leader_now)):
            return True, "held by %s; its lane group %s is still running" % (holder, pgid)
    expires = parse_stamp(record.get("expires_at"))
    if expires is not None and when >= expires:
        return False, "expired at %s" % record.get("expires_at")
    if not pid_alive(pid):
        return False, "holder pid %s is gone" % (pid,)
    return True, "held by %s (pid %s) until %s" % (holder, pid, until)


def log_reclaim(state, resource, previous, why, holder, pid):
    """Append one reclaim row to the journal's reclaim stream: a lease changed hands, and this is why.

    The last writer on this stream moved over: the row is appended through bin/journal.py like every
    other event row, so a reclaim has one writer and one reader. The payload is unchanged - `resource`,
    `reclaimed_at`, `why`, the `previous` lease record, `holder`, `pid` - so a report that counted
    reclaims in `leases/reclaimed.log` counts the same rows from `journal.rows("reclaim")`. The row
    never goes to the old file; `state` names the state tree, and the journal's dual read is what still
    answers from the old file while it exists. JSON rather than prose so a report counts reclaims
    instead of grepping.
    """
    rec = {"resource": resource, "reclaimed_at": stamp(), "why": why,
           "previous": previous, "holder": holder, "pid": pid}
    _journal.append("reclaim", rec, state=state)
    return rec


def _create_lease(resource, holder, ttl, pid, state, pgid=None):
    """Create the lease file exclusively and fill it in; return the record, or None when it exists.

    O_EXCL creation is the only atomic step, so the file's existence means the lease is taken before a
    single field is written; the fingerprint - and the lane's group, when the caller already knows it -
    goes in at the same moment, so a reader never has to judge a lease that has no identity yet.
    """
    target = lease_path(resource, state)
    moment = utcnow()
    record = {"holder": holder, "pid": pid, "pid_start": start_time(pid),
              "started_at": stamp(moment),
              "expires_at": stamp(moment + datetime.timedelta(seconds=ttl))}
    if pgid is not None:
        record["pgid"] = pgid
        record["pgid_start"] = start_time(pgid)
    try:
        handle = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        return None
    with os.fdopen(handle, "w") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    return record


def _write_lease(path, record):
    """Replace one lease record atomically: a reader sees the old record or the new one, never half.

    Renewals rewrite a file other processes read to decide whether they may write the checkout. A
    truncated read is an unreadable lease, and an unreadable lease is reclaimed once it is
    `UNREADABLE_GRACE` seconds old - so a non-atomic renewal would be a way to hand the checkout away.
    """
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=os.path.basename(path) + ".",
                                            suffix=".tmp")
    try:
        os.chmod(temporary, 0o644)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(record, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def renew(resource, ttl=None, pid=None, state=None, pgid=None):
    """Push a held lease's expiry forward, and record the lane group it protects; False if not ours.

    A TTL written once at acquire cannot describe a chain whose steps each get their own ceiling - the
    four-step friction chain can run far past the lease it was given - and a lease that expires under a
    live holder is what lets a second dispatcher in. Renewal is refused unless the file still names this
    process, so a lane that ends late cannot renew (or resurrect) the lease of the dispatcher that took
    it over, and it records `pgid` as soon as the lane exists so a reclaim waits for the whole group.
    """
    state = state or state_dir()
    pid = os.getpid() if pid is None else pid
    ttl = DEFAULT_TIMEOUT if ttl is None else ttl
    with table_lock(state):
        current, _problem = read_lease(resource, state=state)
        if current is None or current.get("pid") != pid:
            return False
        record = dict(current)
        moment = utcnow()
        record["expires_at"] = stamp(moment + datetime.timedelta(seconds=ttl))
        record["renewed_at"] = stamp(moment)
        record["pid_start"] = start_time(pid)
        if pgid is not None:
            record["pgid"] = pgid
            record["pgid_start"] = start_time(pgid)
        _write_lease(lease_path(resource, state), record)
        return True


def heartbeat_interval(ttl):
    """How often a held lease is renewed: a third of its life, bounded, and overridable.

    A renewal at the last moment races the reclaim, and one every second is a file write per second for
    a lease nobody is challenging; a third of the TTL leaves two chances to be late. The environment
    override exists because a test cannot wait out an 18000s lease, and an operator who shortens a TTL
    wants the heartbeat to follow without a code change.
    """
    try:
        override = float(os.environ.get(HEARTBEAT_ENV) or 0)
    except ValueError:
        override = 0.0
    if override > 0:
        return override
    return max(HEARTBEAT_MIN, min(HEARTBEAT_MAX, float(ttl) / 3.0))


@contextlib.contextmanager
def lease_heartbeat(resources, ttl, state=None):
    """Renew the leases this pass holds while the block runs, and stop renewing afterwards.

    A thread rather than a renewal between steps, because the step that overruns is the one that cannot
    renew - a session inside one `invoke()` - and a lease that expires mid-session is exactly what lets
    a second dispatcher start on the same worktree. A lost lease is not an error to fight: `renew`
    returns False and the pass keeps working, because a lease somebody else now holds is the reclaim's
    business, not this thread's.
    """
    state = state or state_dir()
    interval = heartbeat_interval(ttl)
    stop = threading.Event()

    def beat():
        """Renew every held resource until the pass says stop."""
        while not stop.wait(interval):
            for resource in resources:
                renew(resource, ttl=ttl, state=state)

    thread = threading.Thread(target=beat, name="lease-heartbeat")
    thread.daemon = True
    thread.start()
    try:
        yield interval
    finally:
        stop.set()
        thread.join(timeout=max(1.0, interval))


def acquire(resource, holder, ttl=None, pid=None, state=None, pgid=None):
    """Take one lease; return `(record, outcome)` with outcome acquired, reclaimed or held.

    O_EXCL creation is the claim. A stale lease is unlinked and recreated under the table lock, so
    the unlink and the create cannot interleave with another dispatcher's, and the reclaim is logged
    with the reason it was judged stale. An unreadable file younger than `UNREADABLE_GRACE` is
    treated as held: a holder killed between creating and writing it leaves exactly that, and
    stealing a lease from a process that may still be working is the failure this table prevents.
    `pgid` names the process group that runs under the lease, when the caller already has one.
    """
    state = state or state_dir()
    pid = os.getpid() if pid is None else pid
    ttl = DEFAULT_TIMEOUT if ttl is None else ttl
    with table_lock(state):
        record = _create_lease(resource, holder, ttl, pid, state, pgid=pgid)
        if record is not None:
            return record, "acquired"
        current, problem = read_lease(resource, state=state)
        if current is None and problem is None:
            # The file vanished between the failed create and this read: try once more.
            record = _create_lease(resource, holder, ttl, pid, state, pgid=pgid)
            return (record, "acquired") if record is not None else (None, "held")
        if current is None:
            target = lease_path(resource, state)
            try:
                age = utcnow().timestamp() - os.stat(target).st_mtime
            except OSError:
                age = 0
            if age < UNREADABLE_GRACE:
                return None, "held"
            why = "the lease record is unreadable and %ds old: %s" % (int(age), problem)
        else:
            live, why = lease_state(current)
            if live:
                return None, "held"
        try:
            os.unlink(lease_path(resource, state))
        except FileNotFoundError:
            pass
        record = _create_lease(resource, holder, ttl, pid, state, pgid=pgid)
        if record is None:
            return None, "held"
        log_reclaim(state, resource, current, why, holder, pid)
        return record, "reclaimed"


def release(resource, pid=None, state=None):
    """Drop a lease this process holds; returns True when a file was removed.

    The pid check is the whole point: a lane that ends late must not remove the lease of the
    dispatcher that took it over, which is the mistake a plain `rm` makes. The check and the unlink
    happen under the table lock, so a heartbeat renewal cannot recreate the lease between them.
    """
    state = state or state_dir()
    pid = os.getpid() if pid is None else pid
    with table_lock(state):
        current, _ = read_lease(resource, state=state)
        if current is not None and current.get("pid") != pid:
            return False
        try:
            os.unlink(lease_path(resource, state))
        except FileNotFoundError:
            return False
    return True


def lease_rows(state=None):
    """Every lease file on disk, as rows for `status`: the record plus the live/stale judgement."""
    state = state or state_dir()
    directory = leases_dir(state)
    rows = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return rows
    for name in names:
        if not name.endswith(".json"):
            continue
        resource = name[:-len(".json")]
        record, problem = read_lease(resource, state=state)
        if record is None:
            rows.append({"resource": resource, "state": "unreadable", "holder": None, "pid": None,
                         "started_at": None, "expires_at": None, "detail": problem})
            continue
        live, why = lease_state(record)
        row = {"resource": resource, "state": "live" if live else "stale", "detail": why}
        row.update({key: record.get(key) for key in ("holder", "pid", "started_at", "expires_at")})
        rows.append(row)
    return rows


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
    (a session was spawned and something has to finish what it started), then the queue oldest first
    (the CVE that has waited longest is the one whose window is closing), then review work if a pull
    request is eligible (a merge is the only step that turns finished work into published work).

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
    started = {entry["cve"] for entry in items}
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

    if consult_selector:
        number, mode, selector_notes = review_work(repo)
        notes.extend(selector_notes)
        if number is not None:
            items.append(_entry("review", "pr-review",
                                "a pull request is eligible (%s mode) and a merge is the only step that "
                                "publishes finished work" % mode, pull=number, mode=mode))

    # Cadence lanes last: they keep the project moving when there is nothing queued, and they must not
    # outrank work that a person-visible item is waiting on.
    for lane, interval in SCHEDULED.items():
        running = any(entry["lane"] == lane for entry in items)
        if running:
            continue
        is_due, why = due(state, lane, interval)
        if is_due:
            items.append(_entry("schedule", lane, why))
        else:
            skipped.append({"cve": None, "reason": "%s: %s" % (lane, why)})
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
    """
    directory = passes_dir(state)
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return []
    removed = []
    for name in names[:-keep] if keep > 0 else names:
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
    may already be reading, so a handler that runs inside that call must not use it; this kills the
    group, waits for the group to be empty and reaps the leader, which is all a dying dispatcher owes
    the lane it started.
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
        while group_alive(pgid) and time.monotonic() < deadline:
            time.sleep(0.02)
        if not group_alive(pgid):
            break
    try:
        proc.wait(timeout=grace)
    except (subprocess.TimeoutExpired, OSError):
        pass


def closed_row(fields, started, code, detail, name, worked, steps=None):
    """The row that closes one item: its start instant, how long it took, its exit and its outcome.

    One shape for every closing row, so `last_run`, the digest and a reader of the journal do not have
    to know which path wrote it. `at` is the instant the item *started*, because that is what the
    cadence reads: a lane that ran for two hours is due by when it began, not when it returned.
    """
    finished = utcnow()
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
    """
    repo = repo or repo_dir()
    state = state or state_dir()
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
    ran = blocked_seen = failed = absent = 0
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
            release(CHECKOUT, state=state)
            print("dispatch: %s is already running; skipping its item" % lane_lease)
            continue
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
        guard.begin(fields, [lane_lease, CHECKOUT])

        def lane_started(proc):
            """Record the lane's process group in both leases, and let the guard stop it on a signal."""
            guard.watch(proc)
            for resource in (lane_lease, CHECKOUT):
                renew(resource, ttl=lease_ttl, state=state, pgid=proc.pid)

        entry = None
        with guard.installed():
            try:
                # The start row is written before the lane runs: a pass stopped inside the lane then
                # leaves a row naming what was in flight, which the closing "interrupted" row answers.
                record_outcome(state, dict(fields, at=stamp(started), cve=item.get("cve"),
                                           exit=None, outcome="started", seconds=0, detail="",
                                           steps=[]))
                with lease_heartbeat([lane_lease, CHECKOUT], lease_ttl, state=state):
                    # Every step of the chain runs in order under its own ceiling; the first non-zero
                    # stops it, because a worker that did not get its item queued has nothing to work.
                    for position, step in enumerate(chain):
                        argv = step.split()
                        script = snapshot_files.get(argv[0]) or os.path.join(repo, argv[0])
                        step_limit = step_timeout(item["lane"], step, position, len(chain))
                        renew(lane_lease, ttl=lease_ttl, state=state)
                        renew(CHECKOUT, ttl=lease_ttl, state=state)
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

                name = OUTCOME_NAMES.get(code, "failed") if code is not None else "timeout"
                # The CVE actually worked, not the one the order named. A lane that takes its item from
                # the caller reports it; a lane that chooses its own work has no item to disagree about.
                worked = read_worked_item(worked_file)
                if worked is None and item["lane"] not in ITEM_ARGUMENT:
                    worked = item.get("cve")
                # Closing row first, then the release (inside finish): a kill between the two must not
                # lose the row, which is what recording after the release did.
                entry = guard.finish(closed_row(fields, started, code, detail, name, worked, steps))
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
            else:
                failed += 1

    if failed:
        return 1, outcomes, "a lane failed"
    if blocked_seen:
        return 3, outcomes, "a lane is blocked"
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
    order = work_order(repo=repo, state=state, consult_selector=True,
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
    print("dispatch: %s (%d item(s) recorded)" % (why, len(outcomes)))
    return code


if __name__ == "__main__":
    sys.exit(main())
