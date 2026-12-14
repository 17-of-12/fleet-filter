#!/usr/bin/env python3
"""Answer two questions for a lane in one vocabulary: may I write now, and is there work?

PURPOSE (operating rule 14)
---------------------------
Ten timer-driven lanes each answered "may I write the shared checkout now, and is there anything to
do?" with their own ad-hoc checks and four different exit codes. That is the direct cause of five
production failures in three days: a lane that could not tell "the tree is dirty" from "the queue is
empty" reported one as the other, and three lanes sat wedged for 29 hours on a dirty tree plus a
selector that exited 1 under `set -e`. This module replaces the ad-hoc half of that. It owns a
registry of named predicates, the three verdicts they may return, one exit contract, and one durable
record per blocked lane. It does not own the lanes: each lane still decides what its work is.

The exit contract every lane in this repository shares
------------------------------------------------------
    0   the lane ran, or there was nothing to do. NOTHING is quiet by design - no record, no alarm,
        no session spent. "Nothing to do" is the normal state of a queue and must never look like a
        failure.
    3   BLOCKED: a precondition refused the run. This is a durable fact, not a transient one, and it
        is written to $FLEET_FILTER_STATE/blocked/<lane>.json so that a repeat is countable and a
        restart does not lose it. A lane that exits 3 has not tried to do its work.
    1   the lane ran and its work failed. This is the only code that means "the work is wrong", and
        the only one worth paging somebody for.
    2   CANNOT LOOK: the lane could not evaluate its own preconditions at all - a missing tool, a bad
        argument, a measurement that timed out. Not knowing is neither "blocked" nor "nothing to do",
        and reading an outage as an empty queue is exactly the defect this contract exists to stop.

The verdicts
------------
`READY` - the predicate permits the run. `NOTHING(reason)` - there is nothing for the lane to do, so
it should exit 0 and say nothing further. `BLOCKED(reason_class, detail)` - the lane may not run;
`reason_class` is the stable word a report counts (`dirty-tree`, `budget-spent`, `lease-held`, ...)
and `detail` is the measurement that produced it. Only BLOCKED writes a record; NOTHING never writes
one, and READY removes the record of a block it has just disproved, because a resolved block that
keeps reporting itself is the same lie in the other direction.

The predicates
--------------
    clean-tree          the checkout has no changes a lane would publish or commit over
    token-mintable      bin/github-token.py can mint an installation token right now
    remote-reachable    the checkout's origin answers
    gate-green          the tree's own gate passed for this commit, recently enough to trust
    no-competing-lease  nobody else holds the checkout lease or this lane's own lease
    budget              the lane's daily session budget is not spent
    runtime-ready       the agent runtime the session lanes need answers

Each predicate measures the world rather than a remembered trace of it, returns one of the three
verdicts, and raises `CannotLook` when it cannot measure at all. Predicates run in the order the
caller names them and evaluation stops at the first BLOCKED (that is the reason) or the first
NOTHING (the lane will exit 0, so the rest cannot change anything).

CLI
---
    bin/lane-preconditions.py --list
    bin/lane-preconditions.py --lane pr-review --check clean-tree,budget,token-mintable
    bin/lane-preconditions.py --lane pr-review --check clean-tree --json

`--json` prints the same answers for a caller that parses rather than reads. Exit: 0 ready or
nothing to do, 3 blocked (record written), 2 cannot look.

Deliberately not here
---------------------
No lane's work selection, no queue, no pull request, no timers. This file answers only whether a lane
may start; `bin/dispatch.py` owns which lane runs when, and every lane script still owns its own job.
"""

import argparse
import collections
import datetime
import json
import os
import shlex
import re
import subprocess
import sys
import tempfile

STATE_ENV = "FLEET_FILTER_STATE"
DEFAULT_STATE = "/var/lib/fleet-filter"

# The three verdicts, and the contract's exit code for each. READY and NOTHING are both 0 because the
# caller's next action is the same - stop quietly - and the difference lives in the printed line.
READY = "ready"
NOTHING = "nothing"
BLOCKED = "blocked"
EXIT_CODES = {READY: 0, NOTHING: 0, BLOCKED: 3}

# The other two codes, which are not verdicts: a lane whose work failed, and a lane that could not
# measure. Named here so a reader of this file never has to guess which code is which.
EXIT_FAILED = 1
EXIT_CANNOT_LOOK = 2

# Which daily budget a lane spends, for the `budget` predicate. A lane not named here is assumed to
# use its own lane name as the budget kind, so a new lane gets a counter without a code change.
BUDGET_KINDS = {"pr-review": "review", "cve-worker": "worker", "candidate-intake": "candidate"}

# The gate caches its verdict per commit, because a gate run is minutes and a lane ticks every ten.
GATE_CMD_ENV = "FLEET_FILTER_GATE_CMD"
GATE_TTL_ENV = "FLEET_FILTER_GATE_TTL"
GATE_TIMEOUT_ENV = "FLEET_FILTER_GATE_TIMEOUT"
DEFAULT_GATE_CMD = "bin/check.sh --python"
DEFAULT_GATE_TTL = 3600
DEFAULT_GATE_TIMEOUT = 900

# The environment variable bin/dispatch.py sets while it runs a lane, so the competing-lease predicate
# does not read its own dispatcher's checkout lease as somebody else's.
DISPATCH_PID_ENV = "FLEET_FILTER_DISPATCH_PID"

Context = collections.namedtuple("Context", "lane repo state timeout")
Predicate = collections.namedtuple("Predicate", "name check help")


class CannotLook(Exception):
    """A precondition could not take its measurement: exit 2, never a verdict and never a record."""


class Verdict(object):
    """One predicate's answer: READY, NOTHING(reason) or BLOCKED(reason_class, detail).

    Kept as a class rather than three functions' return values so that "which verdict is this?" is
    asked once here instead of being re-derived from a string at every call site - three lanes
    re-deriving it from their own exit status is what this module was written to end.
    """

    __slots__ = ("kind", "reason", "reason_class", "detail", "precondition")

    def __init__(self, kind, reason=None, reason_class=None, detail=None):
        """Record the shape of one answer; callers use ready(), nothing() and blocked()."""
        if kind not in EXIT_CODES:
            raise ValueError("%r is not a verdict; one of %s" % (kind, ", ".join(sorted(EXIT_CODES))))
        self.kind = kind
        self.reason = reason
        self.reason_class = reason_class
        self.detail = detail
        # Set by evaluate() so a record can name the predicate that refused, not just its reason.
        self.precondition = None

    def exit_code(self):
        """The exit status the contract assigns to this verdict."""
        return EXIT_CODES[self.kind]

    def as_dict(self):
        """The verdict as the JSON a caller parses, with the predicate that produced it."""
        return {
            "precondition": self.precondition,
            "verdict": self.kind,
            "reason_class": self.reason_class,
            "detail": self.detail if self.detail is not None else self.reason,
            "exit": EXIT_CODES[self.kind],
        }

    def __str__(self):
        """One line, for a lane's log: the verdict, the class and the measurement."""
        if self.kind == BLOCKED:
            return "BLOCKED %s: %s" % (self.reason_class, self.detail)
        if self.kind == NOTHING:
            return "NOTHING: %s" % self.reason
        return "READY"


def ready():
    """The predicate permits the run."""
    return Verdict(READY)


def nothing(reason):
    """There is nothing for the lane to do; it should exit 0 and stay quiet."""
    return Verdict(NOTHING, reason=reason)


def blocked(reason_class, detail):
    """The lane may not run: a durable, countable block with a stable class and a measurement."""
    return Verdict(BLOCKED, reason_class=reason_class, detail=detail)


def state_dir():
    """$FLEET_FILTER_STATE, read per call so one test can point one run at a scratch tree."""
    return os.environ.get(STATE_ENV) or DEFAULT_STATE


def repo_dir():
    """The checkout the predicates measure: $FLEET_FILTER_REPO, else this script's parent tree."""
    return os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def utcnow():
    """The current UTC time, in the one format this project's records carry."""
    return datetime.datetime.now(datetime.timezone.utc)


def stamp(moment=None):
    """An ISO 8601 UTC stamp; the offset form, because `fromisoformat` on 3.8 cannot read a `Z`."""
    return (moment or utcnow()).isoformat(timespec="seconds")


def _tail(text, lines=1):
    """The last non-empty line of a command's output, for a detail that fits one line."""
    body = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return body[-1] if body else "(no output)"


STRAY = re.compile(r"^\?\? [^/]+$")


def _measure(argv, timeout, what):
    """Run one measurement, turning a missing tool or a timeout into CANNOT LOOK rather than a verdict."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise CannotLook("%s: %s is not on PATH" % (what, argv[0]))
    except subprocess.TimeoutExpired:
        raise CannotLook("%s did not finish within %ds" % (what, timeout))
    except OSError as problem:
        raise CannotLook("%s could not run: %s" % (what, problem))


def clean_tree(ctx):
    """Is the checkout free of changes a lane would publish, commit over, or merge into?

    Measured with `git status --porcelain`, which is the same question `bin/publish-if-drift.sh` and
    the fix loop ask. A dirty tree is the block that wedged three lanes for 29 hours, so it is also
    the one that must be recorded rather than printed and forgotten.
    """
    # `-uall` lists untracked files one per line; without it git collapses a directory that holds
    # only unknown files to `?? bin/`, which says a directory is dirty without saying what in it is.
    out = _measure(["git", "-C", ctx.repo, "status", "--porcelain", "-uall"], ctx.timeout, "git status")
    if out.returncode != 0:
        raise CannotLook("git status exited %d in %s: %s" % (out.returncode, ctx.repo, _tail(out.stderr)))
    changed = [line.strip() for line in out.stdout.splitlines() if line.strip()]
    # An untracked file with no directory of its own is not a change any lane can act on: no scoped
    # commit picks it up and `git archive HEAD` cannot carry it. One 22 MB ImageMagick `sys` at the
    # root, written by something outside the project, blocked three lanes on 2026-12-13 - publish-drift
    # for eight hours, pr-review, and friction - each of them correctly reporting a clean tree as
    # dirty. Those are named and left out; an untracked file inside a directory still blocks, because
    # that is plausibly a session's new file and a merge needing that path will refuse anyway.
    strays = [line for line in changed if STRAY.match(line)]
    changed = [line for line in changed if not STRAY.match(line)]
    if strays:
        print("lane-preconditions: ignoring %d untracked file(s) at the checkout root: %s"
              % (len(strays), ", ".join(strays[:3])), file=sys.stderr)
    if not changed:
        return ready()
    return blocked("dirty-tree", "%d path(s) differ from HEAD; first: %s" % (len(changed), changed[0]))


def token_mintable(ctx):
    """Can bin/github-token.py mint an installation token right now?

    The mint is the only credential the unattended lanes use, and it expires hourly, so "it worked
    this morning" says nothing about now. A missing minter is a block rather than a cannot-look: the
    published tree deliberately ships without it, and a lane that needs a token cannot run there.
    """
    minter = os.path.join(ctx.repo, "bin", "github-token.py")
    if not os.path.exists(minter):
        return blocked("no-minter", "no token minter at %s" % minter)
    out = _measure([sys.executable, minter], ctx.timeout, "token mint")
    if out.returncode == 0 and out.stdout.strip():
        return ready()
    return blocked("token-mint-failed", "bin/github-token.py exited %d: %s"
                   % (out.returncode, _tail(out.stderr) or _tail(out.stdout)))


def remote_reachable(ctx):
    """Does the checkout's origin answer at all?

    Asked with `git ls-remote`, which talks to the remote and changes nothing the way a fetch would.
    A lane that publishes, merges or pushes cannot tell a network outage from an empty queue, and
    treating the first as the second is one of the failures this contract exists to prevent.
    """
    out = _measure(["git", "-C", ctx.repo, "ls-remote", "--heads", "origin"], ctx.timeout,
                   "git ls-remote")
    if out.returncode == 0:
        return ready()
    return blocked("unreachable-remote", "git ls-remote origin exited %d: %s"
                   % (out.returncode, _tail(out.stderr)))


def head_sha(ctx):
    """The commit the checkout is on, which is what a gate verdict is true of."""
    out = _measure(["git", "-C", ctx.repo, "rev-parse", "HEAD"], ctx.timeout, "git rev-parse")
    if out.returncode != 0 or not out.stdout.strip():
        raise CannotLook("git rev-parse HEAD failed in %s: %s" % (ctx.repo, _tail(out.stderr)))
    return out.stdout.strip()


def gate_record_path(state, sha):
    """Where the gate's verdict for one commit is kept, so a lane does not re-run minutes of gate."""
    return os.path.join(state, "gate", sha + ".json")


def read_gate_record(state, sha):
    """The cached gate verdict for one commit, or None when there is none or it is unreadable."""
    try:
        with open(gate_record_path(state, sha)) as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) else None


def gate_green(ctx):
    """Did the tree's own gate pass for this commit, recently enough to trust?

    `bin/check.sh` takes minutes, and a lane ticks every ten, so a passing verdict is cached per
    commit under `$FLEET_FILTER_STATE/gate/<sha>.json` and reused for `FLEET_FILTER_GATE_TTL`
    seconds (default one hour). A cached red is a block, a run that cannot finish is a cannot-look:
    a timed-out gate has measured nothing, and reporting it as red would be a lie about the code.
    """
    sha = head_sha(ctx)
    ttl = int(os.environ.get(GATE_TTL_ENV) or DEFAULT_GATE_TTL)
    cached = read_gate_record(ctx.state, sha)
    if cached and cached.get("result") in ("pass", "fail"):
        age = (utcnow() - (parse_stamp(cached.get("at")) or utcnow())).total_seconds()
        if age <= ttl:
            if cached["result"] == "pass":
                return ready()
            return blocked("gate-red", "the gate failed for %s at %s: %s"
                           % (sha[:7], cached.get("at"), cached.get("detail") or "no detail recorded"))
    command = shlex.split(os.environ.get(GATE_CMD_ENV) or DEFAULT_GATE_CMD)
    executable = command[0]
    if "/" in executable:
        executable = os.path.join(ctx.repo, executable)
    if not os.path.exists(executable):
        raise CannotLook("the gate command %s does not exist in %s" % (command[0], ctx.repo))
    ceiling = int(os.environ.get(GATE_TIMEOUT_ENV) or DEFAULT_GATE_TIMEOUT)
    argv = [sys.executable, executable] if executable.endswith(".py") else [executable]
    out = _measure(argv + command[1:], ceiling, "the gate")
    result = "pass" if out.returncode == 0 else "fail"
    detail = _tail(out.stderr) if out.returncode else ""
    write_gate_record(ctx.state, sha, result, detail, command, out.returncode)
    if result == "pass":
        return ready()
    return blocked("gate-red", "the gate failed for %s (exit %d): %s"
                   % (sha[:7], out.returncode, detail))


def write_gate_record(state, sha, result, detail, command, status):
    """Record one gate verdict for one commit, atomically, so the next lane reuses it."""
    target = gate_record_path(state, sha)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    record = {"sha": sha, "result": result, "at": stamp(), "detail": detail,
              "command": " ".join(command), "exit": status}
    descriptor, temporary = tempfile.mkstemp(dir=os.path.dirname(target), suffix=".tmp")
    with os.fdopen(descriptor, "w") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, target)
    return record


def parse_stamp(text):
    """An ISO 8601 stamp from a record, or None when it is missing or unreadable."""
    try:
        moment = datetime.datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment


def lease_module():
    """Load bin/leases.py by path: the lease table's one reader and writer, and a leaf.

    This used to load bin/dispatch.py, which imports this file - a cycle hidden inside a function, and
    a second place that had to know a lease record's shape. bin/leases.py imports neither of them.
    """
    import importlib.util

    here = os.path.dirname(os.path.abspath(__file__))
    key = "fleet_filter_leases"
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, os.path.join(here, "leases.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    return module


def owned_pids():
    """The pids whose leases are this lane's own: itself, and the dispatcher that started it."""
    pids = {os.getpid()}
    dispatcher = os.environ.get(DISPATCH_PID_ENV) or ""
    if dispatcher.strip().isdigit():
        pids.add(int(dispatcher.strip()))
    return pids


def no_competing_lease(ctx):
    """Is somebody else holding the shared checkout, or this lane's own lease?

    A stale lease does not block: `bin/dispatch.py` reclaims it, and refusing on a dead pid would
    turn one killed session into a wedged lane - which is the failure mode three lanes spent 29 hours
    in. The leases this process or its dispatcher hold are skipped, because the dispatcher takes the
    checkout lease before it runs a lane and the lane must not read that as a conflict.
    """
    leases = lease_module()
    for resource in (leases.CHECKOUT, "lane:" + ctx.lane):
        record, problem = leases.read_lease(resource, state=ctx.state)
        if record is None:
            if problem:
                return blocked("lease-unreadable", "%s: %s" % (resource, problem))
            continue
        pid = record.get("pid")
        if isinstance(pid, int) and pid in owned_pids():
            continue
        live, why = leases.lease_state(record)
        if not live:
            continue
        return blocked("lease-held", "%s is held: %s" % (resource, why))
    return ready()


def budget(ctx):
    """Is this lane's daily session budget unspent?

    Delegated to `bin/budget.py --check`, which owns the counter and the ceiling: this predicate must
    not grow a second opinion about what a spent budget is. Exit 1 there means spent, exit 2 means the
    counter could not be read, and a counter that cannot be read is a cannot-look rather than a block.
    """
    kind = BUDGET_KINDS.get(ctx.lane, ctx.lane)
    script = os.path.join(ctx.repo, "bin", "budget.py")
    if not os.path.exists(script):
        raise CannotLook("no budget counter at %s" % script)
    out = _measure([sys.executable, script, "--kind", kind, "--check"], ctx.timeout, "budget check")
    if out.returncode == 0:
        return ready()
    if out.returncode == 1:
        return blocked("budget-spent", "budget %s: %s" % (kind, _tail(out.stderr) or _tail(out.stdout)))
    raise CannotLook("bin/budget.py --check exited %d: %s" % (out.returncode, _tail(out.stderr)))


def runtime_ready(ctx):
    """Is the agent runtime the session lanes need answering?

    `bin/pi-preflight.sh` is the project's one check for this; a lane that spawns a session without
    it spends a budget unit discovering the same thing (friction recorded that cost).
    """
    script = os.path.join(ctx.repo, "bin", "pi-preflight.sh")
    if not os.path.exists(script):
        raise CannotLook("no runtime check at %s" % script)
    out = _measure(["bash", script], ctx.timeout, "pi-preflight")
    if out.returncode == 0:
        return ready()
    return blocked("runtime-not-ready", "bin/pi-preflight.sh exited %d: %s"
                   % (out.returncode, _tail(out.stderr) or _tail(out.stdout)))


# The registry, in the order a lane normally wants to ask: the cheap measurements first, the ones that
# spawn a session last. `--list` prints this table, so a lane author reads what exists instead of
# writing a fourth private check.
PREDICATES = collections.OrderedDict((
    ("clean-tree", Predicate("clean-tree", clean_tree,
                             "the checkout has no changes a lane would publish or commit over")),
    ("token-mintable", Predicate("token-mintable", token_mintable,
                                 "bin/github-token.py can mint an installation token now")),
    ("remote-reachable", Predicate("remote-reachable", remote_reachable,
                                   "the checkout's origin answers")),
    ("gate-green", Predicate("gate-green", gate_green,
                             "the tree's own gate passed for this commit, within the cache TTL")),
    ("no-competing-lease", Predicate("no-competing-lease", no_competing_lease,
                                     "nobody else holds the checkout lease or this lane's lease")),
    ("budget", Predicate("budget", budget, "the lane's daily session budget is not spent")),
    ("runtime-ready", Predicate("runtime-ready", runtime_ready,
                                "the agent runtime the session lanes need answers")),
))


def blocked_path(state, lane):
    """The durable record for one lane's current block: $FLEET_FILTER_STATE/blocked/<lane>.json."""
    return os.path.join(state, "blocked", lane + ".json")


def read_blocked(state, lane):
    """The lane's current block record, or None when it is not blocked or the file is unreadable."""
    try:
        with open(blocked_path(state, lane)) as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return None
    return record if isinstance(record, dict) else None


def record_blocked(state, lane, verdict, when=None):
    """Write or update the record for a BLOCKED verdict, and return the record written.

    One file per lane rather than one per block, because the question an operator asks is "what is
    stopping this lane now". A repeat of the same block increments `count` and keeps `first_seen`, so
    "blocked for 29 hours, 174 times" is answerable from the file instead of from a journal nobody
    reads. A different block starts a fresh count, because adding two different reasons would produce
    a number that means nothing.
    """
    moment = stamp(when)
    previous = read_blocked(state, lane) or {}
    same = (previous.get("precondition") == verdict.precondition
            and previous.get("reason_class") == verdict.reason_class)
    record = {
        "lane": lane,
        "precondition": verdict.precondition,
        "reason_class": verdict.reason_class,
        "detail": verdict.detail,
        "first_seen": previous.get("first_seen") if same and previous.get("first_seen") else moment,
        "last_seen": moment,
        "count": int(previous.get("count", 0)) + 1 if same else 1,
    }
    target = blocked_path(state, lane)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=os.path.dirname(target),
                                             prefix=os.path.basename(target) + ".", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w") as handle:
            json.dump(record, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise
    return record


def clear_blocked(state, lane, preconditions=None):
    """Remove the lane's block record once a checked precondition has disproved it.

    Only removed when the recorded block names a predicate this run actually checked: a `--check
    clean-tree` that passes says nothing about a budget block, and clearing it would lose a fact
    nobody re-measured. Returns True when a file was removed.
    """
    record = read_blocked(state, lane)
    if record is None:
        return False
    if preconditions is not None and record.get("precondition") not in preconditions:
        return False
    try:
        os.unlink(blocked_path(state, lane))
    except OSError:
        return False
    return True


def blocked_records(state=None):
    """Every lane's current block record, for bin/dispatch.py status and for the digest."""
    state = state or state_dir()
    directory = os.path.join(state, "blocked")
    records = []
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return records
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(directory, name)) as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            records.append({"lane": name[:-len(".json")], "detail": "record unreadable"})
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def apply_verdict(state, lane, verdict, checked=None, when=None):
    """Write, clear or leave the durable record for one verdict, and return its exit code.

    BLOCKED records. READY clears the block it has just disproved. NOTHING writes nothing at all -
    "nothing to do" is the normal state of a queue, and a file that reads like a failure is how a
    quiet tick gets mistaken for an incident.
    """
    if verdict.kind == BLOCKED:
        record_blocked(state, lane, verdict, when=when)
    elif verdict.kind == READY:
        clear_blocked(state, lane, preconditions=checked)
    return verdict.exit_code()


def evaluate(ctx, names):
    """Run the named predicates in order; return the results, stopping at BLOCKED or NOTHING.

    Short-circuiting on the first BLOCKED keeps the record honest: the file names the precondition
    that actually refused, not the last one evaluated. Short-circuiting on NOTHING stops a lane from
    spending measurements on a run it is about to abandon.
    """
    results = []
    for name in names:
        verdict = PREDICATES[name].check(ctx)
        verdict.precondition = name
        results.append((name, verdict))
        if verdict.kind in (BLOCKED, NOTHING):
            break
    return results


def build_parser():
    """The command line, split out so a test can parse an argv without running anything."""
    parser = argparse.ArgumentParser(
        description="Named preconditions for the timer-driven lanes (one vocabulary, one exit contract)",
        epilog="exit: 0 ready or nothing to do, 3 blocked (record written), 2 cannot look")
    parser.add_argument("--list", action="store_true", help="print the predicate table and exit")
    parser.add_argument("--lane", help="the lane name the record is written under, e.g. pr-review")
    parser.add_argument("--check", metavar="PRECONDITION[,PRECONDITION...]",
                        help="the predicates to evaluate, in order")
    parser.add_argument("--repo", default=None, help="the checkout to measure (default FLEET_FILTER_REPO)")
    parser.add_argument("--state", default=None,
                        help="the state directory for the block record (default FLEET_FILTER_STATE)")
    parser.add_argument("--timeout", type=int, default=60,
                        help="seconds one measurement may take (default 60)")
    parser.add_argument("--json", action="store_true", help="print the answers as JSON")
    return parser


def main(argv=None):
    """Run the CLI and return the exit status the module's contract promises."""
    args = build_parser().parse_args(argv)

    if args.list:
        for predicate in PREDICATES.values():
            print("%-18s %s" % (predicate.name, predicate.help))
        return 0

    if not args.lane or not args.check:
        sys.stderr.write("lane-preconditions: --lane and --check are required "
                         "(or use --list to see the predicates)\n")
        return EXIT_CANNOT_LOOK

    names = [name.strip() for name in args.check.split(",") if name.strip()]
    unknown = [name for name in names if name not in PREDICATES]
    if not names or unknown:
        sys.stderr.write("lane-preconditions: unknown precondition(s): %s; known: %s\n"
                         % (", ".join(unknown) or "(none named)", ", ".join(PREDICATES)))
        return EXIT_CANNOT_LOOK

    ctx = Context(lane=args.lane, repo=args.repo or repo_dir(), state=args.state or state_dir(),
                  timeout=args.timeout)
    try:
        results = evaluate(ctx, names)
    except CannotLook as problem:
        # No verdict, so no record: a measurement that did not happen is not a block.
        sys.stderr.write("lane-preconditions: %s: cannot look: %s\n" % (ctx.lane, problem))
        if args.json:
            print(json.dumps({"lane": ctx.lane, "verdict": "cannot-look", "exit": EXIT_CANNOT_LOOK,
                              "detail": str(problem)}, indent=2, sort_keys=True))
        return EXIT_CANNOT_LOOK

    final = results[-1][1]
    status = apply_verdict(ctx.state, ctx.lane, final, checked=names)
    if args.json:
        print(json.dumps({"lane": ctx.lane, "verdict": final.kind, "exit": status,
                          "results": [verdict.as_dict() for _, verdict in results]},
                         indent=2, sort_keys=True))
        return status

    for name, verdict in results:
        print("%-18s %s" % (name, verdict))
    if final.kind == BLOCKED:
        print("lane %s: blocked, recorded at %s" % (ctx.lane, blocked_path(ctx.state, ctx.lane)))
    return status


if __name__ == "__main__":
    sys.exit(main())
