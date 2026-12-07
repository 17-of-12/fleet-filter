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
    $FLEET_FILTER_STATE/leases/<resource>.json        {holder, pid, started_at, expires_at}
    $FLEET_FILTER_STATE/leases/reclaimed.log          one JSON line per reclaim, with the reason
    $FLEET_FILTER_STATE/dispatch/outcomes.jsonl       one JSON line per item the dispatcher ran

Acquire is `os.open(..., O_CREAT | O_EXCL)`: two processes cannot both create the same path, so the
claim is the file's existence and nothing else. A stale lease - its holder's pid is gone, or its
expiry has passed - is unlinked and recreated, and the reclaim is appended to `reclaimed.log`,
because a lease taken from a process that is still alive would be the bug this table exists to
prevent and somebody has to be able to see that it happened. An unreadable lease file is not
reclaimed until it is `UNREADABLE_GRACE` seconds old: a holder killed between creating and writing it
leaves exactly that file, and reclaiming it instantly would be a guess.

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
import subprocess
import sys

STATE_ENV = "FLEET_FILTER_STATE"
REPO_ENV = "FLEET_FILTER_REPO"
DEFAULT_STATE = "/var/lib/fleet-filter"

CHECKOUT = "checkout"
LANE_PREFIX = "lane:"

# Which existing script does a lane's work. A lane the dispatcher does not know is not run: guessing a
# script from a lane name is how a typo becomes a wrong lane's work.
# Every lane the dispatcher can drive. The order is the work order's tie-break within a kind, so the
# lanes that unblock other work come first: publishing and review finish work, the worker starts it,
# and the loop's own repair lane runs last so it never delays a release.
# A lane is a CHAIN of scripts, run in order under one lease, because several lanes are more than one
# step: the CVE lane is the drain (which picks the item, checks the budget and spawns the session), not
# cve-worker.sh (which needs `--item` and cannot choose one); the friction lane is decide -> queue -> work.
# Mapping a lane to its last script was the defect this table now makes impossible: the dispatcher invoked
# cve-worker.sh with no --item, it exited 1 on every pass, and no CVE session ever ran under it.
LANES = collections.OrderedDict((
    ("cve-worker", ("bin/cve-worker-drain.sh",)),
    ("pr-review", ("bin/pr-review-worker.sh",)),
    ("publish-drift", ("bin/publish-if-drift.sh",)),
    ("candidate-intake", ("bin/candidate-intake.sh",)),
    ("cve-triage", ("bin/cve-daily.sh",)),
    ("friction", ("bin/friction-gate.py --apply",
                  "bin/friction-review.sh",
                  "bin/friction-dispatch.py",
                  "bin/friction-worker.sh")),
))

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

DEFAULT_TIMEOUT = 3600
LEASE_GRACE = 120
UNREADABLE_GRACE = 5
SELECTOR_ENV = "FLEET_FILTER_PR_SELECTOR"
DISPATCH_PID_ENV = "FLEET_FILTER_DISPATCH_PID"
OUTCOME_NAMES = {0: "ran", 1: "failed", 2: "cannot-look", 3: "blocked"}

Order = collections.namedtuple("Order", "items skipped notes")


def state_dir():
    """$FLEET_FILTER_STATE, read per call so a test can point one run at a scratch tree."""
    return os.environ.get(STATE_ENV) or DEFAULT_STATE


def repo_dir():
    """The checkout whose lane scripts are run: $FLEET_FILTER_REPO, else this script's parent tree."""
    return os.environ.get(REPO_ENV) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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
    """Where the dispatcher appends what each item it ran did."""
    return os.path.join(state or state_dir(), "dispatch", "outcomes.jsonl")


def dispatch_dir(state=None):
    """The dispatcher's own state directory."""
    return os.path.join(state or state_dir(), "dispatch")


@contextlib.contextmanager
def table_lock(state=None):
    """Serialize the read-decide-reclaim-create sequence, so two dispatchers cannot both win.

    `flock` on a file beside the table rather than on the table itself: unlinking a resource's file
    during a reclaim must not release somebody else's lock. A single exclusive lock is right here
    because the critical section is microseconds and it is never held across a lane run.
    """
    directory = leases_dir(state)
    os.makedirs(directory, exist_ok=True)
    handle = os.open(os.path.join(directory, ".lock"), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield
    finally:
        try:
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

    Two independent measurements, because either alone has a hole: a pid that is gone leaves an
    expired-looking file behind, and an expiry that has passed says nothing when the holder is still
    working on a long item.
    """
    when = when or utcnow()
    record = record or {}
    expires = parse_stamp(record.get("expires_at"))
    if expires is not None and when >= expires:
        return False, "expired at %s" % record.get("expires_at")
    pid = record.get("pid")
    if not pid_alive(pid):
        return False, "holder pid %s is gone" % (pid,)
    until = record.get("expires_at") or "no stated expiry"
    return True, "held by %s (pid %s) until %s" % (record.get("holder") or "an unnamed holder",
                                                   pid, until)


def log_reclaim(state, resource, previous, why, holder, pid):
    """Append one line to leases/reclaimed.log: a lease changed hands, and this is why.

    Appended with O_APPEND so a reader and a writer never need a lock for it, and JSON so a report
    counts reclaims instead of grepping prose.
    """
    directory = leases_dir(state)
    os.makedirs(directory, exist_ok=True)
    line = json.dumps({"resource": resource, "reclaimed_at": stamp(), "why": why,
                       "previous": previous, "holder": holder, "pid": pid}, sort_keys=True)
    with open(os.path.join(directory, "reclaimed.log"), "a") as handle:
        handle.write(line + "\n")


def _create_lease(resource, holder, ttl, pid, state):
    """Create the lease file exclusively and fill it in; return the record, or None when it exists."""
    target = lease_path(resource, state)
    moment = utcnow()
    record = {"holder": holder, "pid": pid, "started_at": stamp(moment),
              "expires_at": stamp(moment + datetime.timedelta(seconds=ttl))}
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


def acquire(resource, holder, ttl=None, pid=None, state=None):
    """Take one lease; return `(record, outcome)` with outcome acquired, reclaimed or held.

    O_EXCL creation is the claim. A stale lease is unlinked and recreated under the table lock, so
    the unlink and the create cannot interleave with another dispatcher's, and the reclaim is logged
    with the reason it was judged stale. An unreadable file younger than `UNREADABLE_GRACE` is
    treated as held: a holder killed between creating and writing it leaves exactly that, and
    stealing a lease from a process that may still be working is the failure this table prevents.
    """
    state = state or state_dir()
    pid = os.getpid() if pid is None else pid
    ttl = DEFAULT_TIMEOUT if ttl is None else ttl
    with table_lock(state):
        record = _create_lease(resource, holder, ttl, pid, state)
        if record is not None:
            return record, "acquired"
        current, problem = read_lease(resource, state=state)
        if current is None and problem is None:
            # The file vanished between the failed create and this read: try once more.
            record = _create_lease(resource, holder, ttl, pid, state)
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
        record = _create_lease(resource, holder, ttl, pid, state)
        if record is None:
            return None, "held"
        log_reclaim(state, resource, current, why, holder, pid)
        return record, "reclaimed"


def release(resource, pid=None, state=None):
    """Drop a lease this process holds; returns True when a file was removed.

    The pid check is the whole point: a lane that ends late must not remove the lease of the
    dispatcher that took it over, which is the mistake a plain `rm` makes.
    """
    state = state or state_dir()
    pid = os.getpid() if pid is None else pid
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


def bin_module(filename):
    """Import a bin/ script by path: bin/ is not a package and every file name carries a hyphen.

    Resolved from the repository, not from this file's directory. The installed copy lives in
    /usr/local/sbin, where its siblings are the other installed scripts and not the repository's - the
    same defect that once crashed the installed digest on /usr/local/sbin/loop-units.py, and this is the
    fourth script to hit it.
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
# be a queue runner and the project would stop updating the moment the queue emptied.
SCHEDULED = collections.OrderedDict((
    ("publish-drift", 3600),
    ("candidate-intake", 3600),
    ("cve-triage", 4 * 3600),
    ("friction", 7200),
))


def last_run(state, lane):
    """The instant of the last outcome recorded for a lane, as parse_stamp gives it (an aware
    datetime), or None when the lane has no outcome on record.

    Read from dispatch/outcomes.jsonl, which is append-only, so the answer survives a restart and needs
    no separate table that could disagree with it.
    """
    newest = None
    try:
        with open(outcomes_path(state)) as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if row.get("lane") != lane:
                    continue
                moment = parse_stamp(row.get("at") or "")
                if moment is not None and (newest is None or moment > newest):
                    newest = moment
    except OSError:
        return None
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


def work_order(repo=None, state=None, consult_selector=True):
    """Build the ordered work list, each item carrying the reason for its position.

    The order is the operating rule, not a preference: an item whose record says `working` comes first
    (a session was spawned and something has to finish what it started), then the queue oldest first
    (the CVE that has waited longest is the one whose window is closing), then review work if a pull
    request is eligible (a merge is the only step that turns finished work into published work).
    """
    repo = repo or repo_dir()
    state = state or state_dir()
    records = lifecycle_records(state)
    items, skipped, notes = [], [], []

    working = [(record.get("state_at") or "", cve, record)
               for cve, record in records.items() if record.get("state") == "working"]
    for _, cve, record in sorted(working):
        items.append(_entry("working", "cve-worker",
                            "the record says working since %s: finish what is started"
                            % (record.get("state_at") or "an unrecorded time"), cve=cve))

    queued, broken = queue_items(state)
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


def push_private(repo=None, timeout=180):
    """Publish this checkout's main to the private remote at the end of a pass, and report what happened.

    The review lane merges on GitHub and commits its fixes locally; without this, private origin/main
    lags its own working main and "is the work checked in" stops having one answer. The pass retries it
    every tick, which a lane that then has nothing to do would not.
    """
    script = os.path.join(repo or repo_dir(), "bin", "push-private.sh")
    if not os.path.exists(script):
        return None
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
    detail = _tail(done.stderr) or _tail(done.stdout)
    return {"status": "pushed" if done.returncode == 0 else "unpublished",
            "exit": done.returncode, "detail": detail}


def record_outcome(state, entry):
    """Append one line to dispatch/outcomes.jsonl: what ran, for how long, and how it ended.

    Appended, never rewritten: the journal is the only place a timed-out or blocked lane is visible
    after its own output has gone to the journal, and a rewrite would lose the run before it.
    """
    target = outcomes_path(state)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "a") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def invoke(script, repo=None, timeout=None, state=None, extra_args=()):
    """Run one existing lane script under a timeout; return (exit status or None, detail).

    The lane's own exit status is the measurement - 0 ran, 1 ran and failed, 3 blocked (the lane has
    written its own record), 2 could not look - and None means the timeout fired, which is a failure
    with a reason rather than a distinct kind of thing. The lane's output is passed through rather
    than summarised: the journal is where a session's log belongs.
    """
    repo = repo or repo_dir()
    timeout = DEFAULT_TIMEOUT if timeout is None else timeout
    argv = ([sys.executable, script] if script.endswith(".py") else ["bash", script]) + list(extra_args)
    environment = dict(os.environ)
    # So the lane's own `no-competing-lease` precondition knows the checkout lease it sees is ours.
    environment[DISPATCH_PID_ENV] = str(os.getpid())
    environment.setdefault(STATE_ENV, state or state_dir())
    environment.setdefault(REPO_ENV, repo)
    try:
        out = subprocess.run(argv, cwd=repo, timeout=timeout, env=environment,
                             capture_output=True, text=True)
    except subprocess.TimeoutExpired:
        return None, "timed out after %ds" % timeout
    except OSError as problem:
        return None, "%s could not run: %s" % (script, problem)
    if out.stdout:
        sys.stdout.write(out.stdout)
        sys.stdout.flush()
    if out.stderr:
        sys.stderr.write(out.stderr)
        sys.stderr.flush()
    return out.returncode, _tail(out.stderr)


def run_order(order, repo=None, state=None, timeout=None, dry_run=False, lanes=None):
    """Work the order: lease the lane and the checkout, run the script, release, record the outcome.

    The checkout lease is taken per item and released before the next, so a lane the dispatcher is
    not running can write between items. If the checkout lease is held when this dispatcher tries to
    take it, another dispatcher owns the pass: this one stops, takes no work at all, and exits 0
    quietly, which is the only safe reading of "somebody else is already working".
    """
    repo = repo or repo_dir()
    state = state or state_dir()
    timeout = timeout or int(os.environ.get("FLEET_FILTER_DISPATCH_TIMEOUT") or DEFAULT_TIMEOUT)
    # A pass budget: the timer fires every ten minutes, so a pass that has used its budget stops and
    # leaves the rest for the next tick rather than holding the unit for hours.
    budget = int(os.environ.get("FLEET_FILTER_DISPATCH_BUDGET") or 0)
    pass_started = utcnow()
    outcomes = []
    ran = blocked_seen = failed = absent = 0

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

        lane_lease = LANE_PREFIX + item["lane"]
        checkout, checkout_outcome = acquire(CHECKOUT, holder="dispatch:%d" % os.getpid(),
                                            ttl=timeout + LEASE_GRACE, state=state)
        if checkout is None:
            # Somebody else owns the pass: taking no work at all is the only safe reading of that,
            # because two dispatchers working one checkout is what the lease exists to refuse. No
            # outcome is recorded - this dispatcher did nothing, and a row here would count a
            # contended tick as work.
            sys.stderr.write("dispatch: another dispatcher holds the checkout lease; "
                             "no work taken\n")
            return 0, outcomes, "checkout-lease-held"
        held, _lane_outcome = acquire(lane_lease, holder="dispatch:%d" % os.getpid(),
                                      ttl=timeout + LEASE_GRACE, state=state)
        if held is None:
            # Not a failure: somebody else is already running this lane, and two copies of one lane
            # is exactly what the lease exists to refuse.
            release(CHECKOUT, state=state)
            print("dispatch: %s is already running; skipping its item" % lane_lease)
            continue
        started = utcnow()
        code, detail = 0, ""
        try:
            # Every step of the chain runs in order; the first non-zero stops it, because a worker that
            # did not get its item queued has nothing to work, and the outcome says which step.
            for step in chain:
                argv = step.split()
                code, detail = invoke(os.path.join(repo, argv[0]), repo=repo,
                                      timeout=timeout, state=state, extra_args=argv[1:])
                if code != 0:
                    detail = "%s: %s" % (argv[0], detail or "exit %s" % code)
                    break
        finally:
            release(lane_lease, state=state)
            release(CHECKOUT, state=state)

        name = OUTCOME_NAMES.get(code, "failed") if code is not None else "timeout"
        entry = record_outcome(state, {
            "at": stamp(started), "finished_at": stamp(), "lane": item["lane"],
            "kind": item["kind"], "cve": item["cve"], "pull": item["pull"],
            "script": item["script"], "exit": code, "outcome": name,
            "seconds": int((utcnow() - started).total_seconds()),
            "lease": checkout_outcome, "detail": detail})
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
    runner.add_argument("--timeout", type=int, default=None, help="seconds one lane may take")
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

    order = work_order(repo=repo, state=state, consult_selector=True)
    lanes = set(args.lane) if args.lane else None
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
    pushed = push_private(repo=repo)
    if pushed:
        print("dispatch: private remote %s (%s)" % (pushed["status"], pushed["detail"][:80]))
    print("dispatch: %s (%d item(s) recorded)" % (why, len(outcomes)))
    return code


if __name__ == "__main__":
    sys.exit(main())
