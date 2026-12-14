#!/usr/bin/env python3
"""The checkout lease table: who holds the shared checkout, and why a stale lease can be reclaimed.

A leaf module on purpose. `bin/dispatch.py` imports `bin/lane-preconditions.py` to ask whether a lane
may run, and the dispatcher's own lease is what `no-competing-lease` has to read - so when the lease lived
in the dispatcher, lane-preconditions loaded dispatch back from inside the predicate. That is a cycle
even when it is hidden behind a function call: it means the file that decides "is the dispatcher running"
cannot be imported without the dispatcher, and it made `bin/lane-preconditions.py` the second place that
knew how a lease record is shaped. Nothing here imports either of them.

Moved here from bin/dispatch.py on 2026-12-14 unchanged except for `DEFAULT_TTL`, which was
`DEFAULT_TIMEOUT` there: 3600 seconds as a lease's default life, not a lane's timeout, because the two
only looked like one number.
"""
import contextlib
import datetime
import fcntl
import importlib.util
import json
import os
import sys
import tempfile
import threading

STATE_ENV = "FLEET_FILTER_STATE"
DEFAULT_STATE = "/var/lib/fleet-filter"

CHECKOUT = "checkout"
LANE_PREFIX = "lane:"

LEASE_GRACE = 120
UNREADABLE_GRACE = 5
DEFAULT_TTL = 3600
# How often a held lease is renewed while a chain runs, as a fraction of its TTL, bounded either way.
# An override exists because a test cannot wait out an 18000s lease, and an operator who shortens a TTL
# wants the heartbeat to follow without a code change.
HEARTBEAT_ENV = "FLEET_FILTER_LEASE_HEARTBEAT"
HEARTBEAT_MIN = 5
HEARTBEAT_MAX = 300

_HELD_LOCKS = {}


def _journal_module():
    """Load bin/journal.py by path: reclaims are appended to one stream, owned by that file."""
    key = "fleet_filter_journal"
    if key in sys.modules:
        return sys.modules[key]
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(key, os.path.join(here, "journal.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    return module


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
    _journal_module().append("reclaim", rec, state=state)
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
    ttl = DEFAULT_TTL if ttl is None else ttl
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
    ttl = DEFAULT_TTL if ttl is None else ttl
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
