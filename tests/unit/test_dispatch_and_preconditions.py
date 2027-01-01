"""The exit contract, the lease table and the work order, asserted rather than assumed.

Purpose
-------
`bin/lane-preconditions.py` and `bin/dispatch.py` exist because ten timer-driven lanes each answered
"may I write the shared checkout now?" with their own checks and four exit codes. The claims worth
testing are therefore narrow and mechanical:

1. each verdict maps to exactly one exit code, and only BLOCKED leaves a durable record behind - a
   NOTHING that wrote a file, or a block that forgot to count its repeats, would recreate the
   ambiguity the module exists to remove;
2. two dispatchers running at once cannot both take work, and the loser exits 0 quietly;
3. a stale lease (dead pid, or past expiry) is reclaimed, and the reclaim is written down;
4. a lane that reports BLOCKED does not stop the dispatcher from running the next lane;
5. `status --json` reports the leases, queue items and blocks that are actually on disk;
6. `bin/pr-review-worker.sh` really calls the checker before it selects a pull request, and maps a
   block to exit 3 - the wiring, not the intention.
7. the timeout relation (D1): every lane's declared budget - its own session ceilings plus the release
   and gate that follow them - fits inside the timeout the pass gives it, with the ceilings read out of
   the scripts that enforce them rather than copied here;
8. the pass snapshot (D2): a lane runs the bytes the pass began with, so a commit landing under it
   cannot kill it, and the journal says which snapshot ran;
9. the process group (D3): a lane that times out takes every process it started with it, grandchildren
   included - the reproduced orphan defect;
10. the chosen item: the drain is told which CVE the order picked, and the journal records the CVE the
   lane reports it actually worked rather than the one the order named;
11. the lease's identity: a live holder with a matching start-time fingerprint keeps its lease past the
   expiry that was written for it, a pid the kernel reused does not, and the lease is renewed while a
   chain runs;
12. the lane's process group: a lease whose lane outlived a SIGKILLed dispatcher is held until the whole
   group is gone, because the lane - not the dispatcher - is the writer;
13. the journal: every item opens with a `started` row and closes with its outcome before the leases are
   released, and a SIGTERM mid-lane writes `interrupted` and leaves no lease behind;
14. the retired item: a working record with no readable queue item is skipped with a recorded reason
   instead of failing the pass on every tick;
15. the ceilings: each chain step gets its own declared ceiling rather than the chain's sum, and the
   unit's TimeoutStartSec covers the pass budget plus the longest lane's declared budget;
16. the runbook: a fresh host is told to enable the dispatcher, not the six timers it retires.

No network: the pull-request selector and the gate are replaced by stubs under a scratch repository,
and every state directory is under the repository's `tmp/` (never /tmp, which is a quota-limited
tmpfs on this host).
"""

import collections
import contextlib
import datetime
import importlib.util
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent.parent
BIN = REPO / "bin"
LANE_WORKER = BIN / "pr-review-worker.sh"


def load(filename):
    """Import one bin/ script by path: bin/ is not a package and every file name carries a hyphen."""
    spec = importlib.util.spec_from_file_location("tested_" + filename.replace("-", "_").replace(".", "_"),
                                                  BIN / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PRECONDITIONS = load("lane-preconditions.py")
DISPATCH = load("dispatch.py")
JOURNAL = load("journal.py")


def scratch():
    """A scratch directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(REPO, "tmp")
    os.makedirs(base, exist_ok=True)
    return Path(tempfile.mkdtemp(dir=base))


def write_script(path, body):
    """Write an executable script, so a fake lane is a lane as far as the dispatcher can tell."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(0o755)
    return path


def seed_git_checkout(path, seed="seed\n"):
    """Turn a scratch directory into a git checkout with one committed seed file.

    FF-02/A2: the dispatcher verifies the tree state and HEAD before it invokes the installer with
    sudo, so the scratch repositories the install tests drive are real (tiny) checkouts. The seed
    file is what a test edits to make the tree dirty and commits to make a clean change. Named
    apart from `git_checkout` below, which builds a measurement fixture in a different shape.
    """
    path = Path(path)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    (path / "seed.txt").write_text(seed)
    subprocess.run(["git", "-C", str(path), "add", "seed.txt"], check=True)
    subprocess.run(["git", "-C", str(path), "-c", "user.email=t@example.com",
                    "-c", "user.name=t", "commit", "-qm", "seed"], check=True)
    return path


def write_python(path, body):
    """Write an executable stand-in helper: a lane runs these through the interpreter, not through bash."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env python3\n" + (body or "import sys\nsys.exit(0)\n"))
    path.chmod(0o755)
    return path


def stamp(offset=0.0):
    """An ISO 8601 UTC stamp `offset` seconds from now, in the form the leases carry.

    Every call reads the clock again, so two calls are two instants: a test that needs one instant twice
    holds the value in a name instead of calling twice (friction-81).
    """
    moment = DISPATCH.utcnow() + datetime.timedelta(seconds=offset)
    return DISPATCH.stamp(moment)


def lifecycle_record(state, cve, status="working", at="2026-01-01T00:00:00+00:00"):
    """Write one lifecycle record, in the shape bin/loop-state.py reads and the dispatcher orders."""
    directory = Path(state) / "lifecycle"
    directory.mkdir(parents=True, exist_ok=True)
    record = {"cve": cve, "state": status, "state_at": at, "owner": "loop", "attempts": 1,
              "history": [{"from": "decided", "to": status, "at": at, "owner": "loop",
                           "because": "test"}], "measurements": {}}
    (directory / (cve + ".json")).write_text(json.dumps(record))
    return record


def queue_item(state, cve, queued_at="2026-01-02T00:00:00Z"):
    """Write one work item through bin/queue-item.py, which owns the schema and the atomic write."""
    module = DISPATCH.bin_module("queue-item.py")
    item = module.build_item(cve, "candidate-review", reason="test fixture", queued_at=queued_at)
    module.write_item(os.path.join(state, "workqueue", cve + ".json"), item)
    return item


def git_checkout(state, name="checkout", extra=None):
    """A scratch git repository with one commit, so a measurement has something real to read."""
    repo = Path(state) / name
    (repo / "bin").mkdir(parents=True)
    (repo / ".gitignore").write_text(".venv/\ntmp/\n")
    (repo / "data.txt").write_text("tracked\n")
    for relative, content in (extra or {}).items():
        (repo / relative).parent.mkdir(parents=True, exist_ok=True)
        (repo / relative).write_text(content)
    venv = repo / ".venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").symlink_to(sys.executable)
    for argv in (["init", "-q"], ["add", "-A"],
                 ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", "-C", str(repo)] + argv, check=True, capture_output=True, text=True)
    return repo


def fake_checkout(state, lane_worker_body, selector_body=None):
    """Build a scratch 'repository' with fake lane scripts and a stubbed pull-request selector."""
    repo = Path(state) / "repo"
    # Every fake logs its own name before running the shared body. The two cve fakes used to carry
    # identical text, so a LANES table that still named cve-worker.sh kept the whole suite green even
    # though the change was about *which* script the lane runs - friction 35, the fix proven only by the
    # file its author wrote. `<script>.log` is what a test reads to learn what the lane invoked.
    write_script(repo / "bin" / "cve-worker-drain.sh",
                 'echo cve-worker-drain >> "${FLEET_FILTER_REPO:-$PWD}/lane-invoked.log"\n'
                 + lane_worker_body)
    write_script(repo / "bin" / "cve-worker.sh",
                 'echo cve-worker >> "${FLEET_FILTER_REPO:-$PWD}/lane-invoked.log"\n' + lane_worker_body)
    write_script(repo / "bin" / "pr-review-worker.sh",
                 'echo pr-review >> "${FLEET_FILTER_REPO:-$PWD}/lane-invoked.log"\nexit 0\n')
    selector = repo / "bin" / "selector.py"
    selector.parent.mkdir(parents=True, exist_ok=True)
    selector.write_text(selector_body or "import sys\nsys.exit(1)\n")
    return repo


def lane_env(repo, state):
    """The environment a dispatcher runs with: scratch repo, scratch state, no network selector."""
    environment = dict(os.environ)
    environment.update({
        "FLEET_FILTER_REPO": str(repo),
        "FLEET_FILTER_STATE": str(state),
        "FLEET_FILTER_QUEUE": str(Path(state) / "workqueue"),
        "FLEET_FILTER_PR_SELECTOR": str(Path(repo) / "bin" / "selector.py"),
        "FLEET_FILTER_DISPATCH_TIMEOUT": "60",
    })
    return environment


def wait_for(predicate, timeout=20.0, interval=0.02):
    """Poll until `predicate()` is true; return whether it became true inside the timeout."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def dead_pid():
    """A pid that certainly names no process: a child this test started and reaped."""
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    return child.pid


def closing_rows(rows):
    """The journal rows that close an item: the start rows and absent-lane rows filtered out.

    Every item the dispatcher runs now writes two rows - `started` and a closing outcome - and a lane
    this checkout does not carry writes `missing-script`. A test asking "what did the pass do" wants
    one row per item, so it asks here rather than repeating the filter in every assertion.
    """
    return [row for row in rows if row.get("outcome") not in ("started", "missing-script")]


def recorded_rows(state):
    """Every row one state directory recorded for the dispatch stream, read the way readers read it.

    The writer cut over to bin/journal.py (step 3 of the migration), so a test asking "what did the
    pass record" asks the stream through the journal's dual read - the same question the digest and
    last_run ask - rather than opening the legacy file the writer no longer touches.
    """
    return JOURNAL.rows("dispatch", state=str(state))


def proc_start_time(pid):
    """A pid's kernel start time, measured here rather than through the module under test.

    A lease's fingerprint has to be the kernel's own number, so the fixtures read /proc themselves
    instead of calling the function whose judgement they are checking.
    """
    stat = Path("/proc/%d/stat" % pid).read_text()
    return stat[stat.rindex(")") + 2:].split()[19]


class Verdicts(unittest.TestCase):
    """Each verdict has one exit code, and only a block leaves a record."""

    def setUp(self):
        """Give every test its own state directory."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)

    def test_the_three_verdicts_map_to_the_documented_exit_codes(self):
        """READY and NOTHING are 0, BLOCKED is 3 - the contract the docstring publishes."""
        self.assertEqual(PRECONDITIONS.ready().exit_code(), 0)
        self.assertEqual(PRECONDITIONS.nothing("the queue is empty").exit_code(), 0)
        self.assertEqual(PRECONDITIONS.blocked("dirty-tree", "1 path").exit_code(), 3)
        self.assertEqual(PRECONDITIONS.EXIT_FAILED, 1)
        self.assertEqual(PRECONDITIONS.EXIT_CANNOT_LOOK, 2)

    def test_only_a_blocked_verdict_writes_the_record(self):
        """A quiet tick must leave nothing behind that reads like a failure."""
        target = PRECONDITIONS.blocked_path(self.state, "pr-review")
        cases = (
            (PRECONDITIONS.ready(), 0, False),
            (PRECONDITIONS.nothing("no pull request is eligible"), 0, False),
            (PRECONDITIONS.blocked("dirty-tree", "1 path different"), 3, True),
        )
        for verdict, expected_code, writes in cases:
            with self.subTest(verdict=verdict.kind):
                verdict.precondition = "clean-tree"
                code = PRECONDITIONS.apply_verdict(self.state, "pr-review", verdict,
                                                   checked=["clean-tree"])
                self.assertEqual(code, expected_code)
                self.assertEqual(os.path.exists(target), writes)

    def test_a_repeated_block_is_counted_and_keeps_its_first_sighting(self):
        """The record answers "blocked for 29 hours, how many ticks?" without reading a journal."""
        verdict = PRECONDITIONS.blocked("dirty-tree", "4 paths differ from HEAD")
        verdict.precondition = "clean-tree"
        first = PRECONDITIONS.record_blocked(self.state, "pr-review", verdict)
        second = PRECONDITIONS.record_blocked(self.state, "pr-review", verdict)
        self.assertEqual(first["count"], 1)
        self.assertEqual(second["count"], 2)
        self.assertEqual(first["first_seen"], second["first_seen"])
        self.assertEqual(second["reason_class"], "dirty-tree")
        self.assertEqual(second["lane"], "pr-review")
        self.assertGreaterEqual(second["last_seen"], first["last_seen"])

    def test_a_different_block_starts_a_fresh_count(self):
        """Adding two different reasons would produce a number that means nothing."""
        dirty = PRECONDITIONS.blocked("dirty-tree", "4 paths")
        dirty.precondition = "clean-tree"
        PRECONDITIONS.record_blocked(self.state, "pr-review", dirty)
        spent = PRECONDITIONS.blocked("budget-spent", "review: 12/12 today")
        spent.precondition = "budget"
        record = PRECONDITIONS.record_blocked(self.state, "pr-review", spent)
        self.assertEqual(record["count"], 1)
        self.assertEqual(record["precondition"], "budget")

    def test_ready_clears_the_block_it_disproved_and_only_that_one(self):
        """A resolved block that keeps reporting itself is the same lie in the other direction."""
        dirty = PRECONDITIONS.blocked("dirty-tree", "4 paths")
        dirty.precondition = "clean-tree"
        PRECONDITIONS.record_blocked(self.state, "pr-review", dirty)
        target = PRECONDITIONS.blocked_path(self.state, "pr-review")

        self.assertEqual(PRECONDITIONS.apply_verdict(self.state, "pr-review",
                                                     PRECONDITIONS.ready(), checked=["budget"]), 0)
        self.assertTrue(os.path.exists(target), "an unchecked block must not be cleared")

        self.assertEqual(PRECONDITIONS.apply_verdict(self.state, "pr-review",
                                                     PRECONDITIONS.ready(), checked=["clean-tree"]), 0)
        self.assertFalse(os.path.exists(target))

    def test_the_cli_maps_a_stub_predicate_to_the_contract(self):
        """The CLI, not just the objects: exit 0 for NOTHING, 3 for BLOCKED, and the record on disk."""
        answers = {}

        def stub(_ctx):
            """A predicate that answers whatever this test just installed."""
            return answers["verdict"]()

        PRECONDITIONS.PREDICATES["stub"] = PRECONDITIONS.Predicate("stub", stub, "a test predicate")
        self.addCleanup(PRECONDITIONS.PREDICATES.pop, "stub", None)
        target = PRECONDITIONS.blocked_path(self.state, "cve-worker")

        answers["verdict"] = lambda: PRECONDITIONS.nothing("the queue is empty")
        self.assertEqual(PRECONDITIONS.main(["--lane", "cve-worker", "--check", "stub",
                                             "--state", str(self.state), "--repo", str(REPO)]), 0)
        self.assertFalse(os.path.exists(target))

        answers["verdict"] = lambda: PRECONDITIONS.blocked("dirty-tree", "2 paths")
        self.assertEqual(PRECONDITIONS.main(["--lane", "cve-worker", "--check", "stub",
                                             "--state", str(self.state), "--repo", str(REPO)]), 3)
        self.assertTrue(os.path.exists(target))

    def test_an_unmeasurable_predicate_exits_two_and_writes_no_record(self):
        """Not knowing is neither blocked nor nothing to do, so it must not leave a block behind."""

        def stub(_ctx):
            """A predicate whose measurement cannot be taken at all."""
            raise PRECONDITIONS.CannotLook("the tool is not installed")

        PRECONDITIONS.PREDICATES["blind"] = PRECONDITIONS.Predicate("blind", stub, "cannot measure")
        self.addCleanup(PRECONDITIONS.PREDICATES.pop, "blind", None)
        code = PRECONDITIONS.main(["--lane", "cve-worker", "--check", "blind",
                                   "--state", str(self.state), "--repo", str(REPO)])
        self.assertEqual(code, PRECONDITIONS.EXIT_CANNOT_LOOK)
        self.assertFalse(os.path.exists(PRECONDITIONS.blocked_path(self.state, "cve-worker")))

    def test_an_unreadable_counter_is_cannot_look_and_not_a_block(self):
        """G2: the only branch that produced exit 2 was dead because bin/budget.py could never fail that way.

        `bin/budget.py --check` answered 0 or 1 and swallowed every read error into 0, so "I could not
        read the counter" was reported as "the day is free". The counter is now allowed to answer 2, and
        this pins the mapping end to end: the predicate's CANNOT LOOK branch runs, the CLI exits 2, and
        no block record is left behind - not knowing is neither blocked nor nothing to do.
        """
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        counter = Path(self.state) / "budget" / (day + "-review.json")
        counter.parent.mkdir(parents=True, exist_ok=True)
        counter.write_text("{\"spent\": [1, 2\n")
        # The counter is read by bin/budget.py, which takes its directory from FLEET_FILTER_STATE, so the
        # variable has to name the scratch tree for this to be a measurement of anything.
        environment = dict(os.environ, FLEET_FILTER_STATE=str(self.state))
        run = subprocess.run([sys.executable, str(BIN / "lane-preconditions.py"),
                              "--lane", "pr-review", "--check", "budget",
                              "--state", str(self.state), "--repo", str(REPO)],
                             capture_output=True, text=True, env=environment)
        self.assertEqual(run.returncode, PRECONDITIONS.EXIT_CANNOT_LOOK, run.stdout + run.stderr)
        self.assertIn("cannot look", run.stderr)
        self.assertFalse(os.path.exists(PRECONDITIONS.blocked_path(self.state, "pr-review")))

    def test_the_list_names_every_documented_predicate(self):
        """`--list` is how a lane author learns what exists instead of writing a fifth private check."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.assertEqual(PRECONDITIONS.main(["--list"]), 0)
        listing = printed.getvalue()
        for name in ("clean-tree", "token-mintable", "remote-reachable", "gate-green",
                     "no-competing-lease", "budget", "runtime-ready"):
            self.assertIn(name, listing)


class Leases(unittest.TestCase):
    """One writer at a time, and a stale holder is reclaimed rather than tolerated."""

    def setUp(self):
        """Give every test its own state directory and a live process that is not this one."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        self.addCleanup(self.other.wait)
        self.addCleanup(self.other.kill)

    def test_a_second_acquire_is_refused_while_the_first_is_live(self):
        """The file's existence is the claim; a live holder is never overridden."""
        record, outcome = DISPATCH.acquire(DISPATCH.CHECKOUT, "first", ttl=600, state=self.state)
        self.assertEqual(outcome, "acquired")
        self.assertEqual(record["holder"], "first")
        held, why = DISPATCH.acquire(DISPATCH.CHECKOUT, "second", ttl=600, state=self.state)
        self.assertIsNone(held)
        self.assertEqual(why, "held")

    def test_a_dead_holder_is_reclaimed_and_the_reclaim_is_recorded(self):
        """A killed session must not wedge the lane for ever, and the reclaim must be auditable."""
        target = DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        Path(target).write_text(json.dumps({"holder": "killed", "pid": dead_pid(),
                                            "started_at": stamp(-60), "expires_at": stamp(600)}))
        record, outcome = DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:1", ttl=60, state=self.state)
        self.assertEqual(outcome, "reclaimed")
        self.assertEqual(record["holder"], "dispatch:1")

        log = JOURNAL.rows("reclaim", state=self.state)
        self.assertEqual(len(log), 1)
        entry = log[0]
        self.assertEqual(entry["resource"], DISPATCH.CHECKOUT)
        self.assertIn("gone", entry["why"])
        self.assertEqual(entry["previous"]["holder"], "killed")
        self.assertFalse((Path(self.state) / "leases" / "reclaimed.log").exists(),
                         "the writer still appended to the legacy reclaim log")

    def test_an_expired_lease_is_reclaimed_even_when_its_pid_is_alive(self):
        """A holder that overstated its expiry has given the lease up; the expiry is the statement."""
        target = DISPATCH.lease_path("lane:pr-review", self.state)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        Path(target).write_text(json.dumps({"holder": "slow", "pid": os.getpid(),
                                            "started_at": stamp(-7200), "expires_at": stamp(-3600)}))
        _record, outcome = DISPATCH.acquire("lane:pr-review", "dispatch:2", ttl=60, state=self.state)
        self.assertEqual(outcome, "reclaimed")
        entry = JOURNAL.rows("reclaim", state=self.state)[-1]
        self.assertIn("expired", entry["why"])

    def test_the_reclaim_log_survives_and_counts(self):
        """Two reclaims are two lines: a report has to be able to count them."""
        target = DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        for _ in range(2):
            Path(target).write_text(json.dumps({"holder": "gone", "pid": dead_pid(),
                                                "started_at": stamp(-60), "expires_at": stamp(60)}))
            DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:3", ttl=60, state=self.state)
            DISPATCH.release(DISPATCH.CHECKOUT, state=self.state)
        self.assertEqual(len(JOURNAL.rows("reclaim", state=self.state)), 2)

    def test_a_lane_does_not_see_the_checkout_lease_of_its_own_dispatcher(self):
        """The dispatcher holds the checkout while a lane runs; that must not read as a conflict."""
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:other", pid=self.other.pid, ttl=600,
                         state=self.state)
        ctx = PRECONDITIONS.Context(lane="pr-review", repo=str(REPO), state=str(self.state),
                                    timeout=10)
        with mock.patch.dict(os.environ, {PRECONDITIONS.DISPATCH_PID_ENV: str(self.other.pid)}):
            self.assertEqual(PRECONDITIONS.no_competing_lease(ctx).kind, PRECONDITIONS.READY)

    def test_a_foreign_holder_blocks_the_lane(self):
        """Another dispatcher's lease is a block, and it is a record rather than a message."""
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:somebody-else", pid=self.other.pid,
                         ttl=600, state=self.state)
        ctx = PRECONDITIONS.Context(lane="pr-review", repo=str(REPO), state=str(self.state),
                                    timeout=10)
        verdict = PRECONDITIONS.no_competing_lease(ctx)
        self.assertEqual(verdict.kind, PRECONDITIONS.BLOCKED)
        self.assertEqual(verdict.reason_class, "lease-held")


class Concurrency(unittest.TestCase):
    """Two dispatchers at once: one works, the other exits 0 having taken nothing."""

    def setUp(self):
        """Build a scratch repository whose one lane writes a marker and then works slowly."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.marker = Path(self.state) / "ran.txt"
        body = 'printf "ran\\n" >> %s\nsleep 1.5\nexit 0\n' % self.marker
        self.repo = fake_checkout(self.state, body)
        # The lane under test is publish-drift, a cadence lane that still takes the checkout lease: a
        # cve-worker pass is checkout-free (it holds only its lane lease), so it cannot exercise the
        # checkout arbitration this class is about.
        write_script(self.repo / "bin" / "publish-if-drift.sh", body)
        # The record says working, so it is ordered first - and a working record is only ordered when a
        # readable queue item backs it, which is the item the drain would be told to work.
        lifecycle_record(self.state, "CVE-2026-0001")
        queue_item(self.state, "CVE-2026-0001")
        self.env = lane_env(self.repo, self.state)

    def test_exactly_one_dispatcher_takes_the_work(self):
        """The second instance cannot take the checkout lease, so it takes no work and says so."""
        argv = [sys.executable, str(BIN / "dispatch.py"), "run", "--lane", "publish-drift"]
        first = subprocess.Popen(argv, env=self.env, cwd=str(self.repo),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertTrue(wait_for(lambda: os.path.exists(
            DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state))),
            "the first dispatcher never took the checkout lease")

        # --force-due: the first pass's start row already counts as publish-drift's last run, so the
        # second would find nothing due and never reach the lease this test is about.
        second = subprocess.run(argv + ["--force-due"], env=self.env, cwd=str(self.repo),
                                capture_output=True, text=True, timeout=120)
        first_out, first_err = first.communicate(timeout=120)

        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("no work taken", second.stderr)
        self.assertEqual(first.returncode, 0, first_err)
        self.assertEqual(self.marker.read_text().splitlines(), ["ran"],
                         "both dispatchers ran the lane; the lease did not hold")
        recorded = recorded_rows(self.state)
        # Only the one item-driven outcome belongs to this pass; the cadence lanes in the scratch
        # checkout have no script and record "missing-script", and every item opens with a start row.
        # Filtered on the parsed field, not on a substring of the line: a lane whose output happened to
        # contain that word used to be dropped.
        rows = closing_rows(recorded)
        self.assertEqual(len(rows), 1, first_out)


class TheSkipStatesComeFromLoopState(unittest.TestCase):
    """The dispatcher's skip list is the lifecycle table, not a second hand-kept copy."""

    def test_skip_states_and_loop_state_finished_states_agree(self):
        """Every FINISHED_STATES name is skipped with a reason, and nothing else is."""
        finished = DISPATCH.bin_module("loop-state.py").FINISHED_STATES
        self.assertEqual(set(finished), set(DISPATCH.SKIP_STATES))
        for state in finished:
            self.assertTrue(DISPATCH.SKIP_STATES[state].strip(), state)


class CheckoutFreeWorker(unittest.TestCase):
    """The cve-worker lane takes only its lane lease, never the checkout lease.

    The defect this pins: a worker pass held the checkout lease for a whole four-hour session, so the
    review, drift, intake, triage and friction lanes could not run until the queue emptied - release
    pull requests piled up from 2026-12-17 behind one worker session after another.
    """

    def setUp(self):
        """A fake checkout whose cve-worker lane writes a marker, and one queued CVE."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.marker = Path(self.state) / "ran.txt"
        self.repo = fake_checkout(self.state, 'printf "ran\\n" >> %s\nexit 0\n' % self.marker)
        queue_item(self.state, "CVE-2026-0051")
        self.env = lane_env(self.repo, self.state)

    def test_a_worker_pass_takes_the_lane_lease_and_not_the_checkout(self):
        """The pass finishes with the lane's closing row naming lease `lane-only` and the lane ran."""
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(io.StringIO()):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state),
                                                     lanes={"cve-worker"})
        self.assertEqual(0, code, why)
        self.assertEqual(["ran"], [row["outcome"] for row in outcomes])
        self.assertEqual("lane-only", outcomes[0].get("lease"))

    def test_a_worker_pass_runs_while_another_holder_owns_the_checkout(self):
        """A foreign checkout lease stops a maintenance pass, not the worker lane."""
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:somebody-else", ttl=600, state=self.state)
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(io.StringIO()):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state),
                                                     lanes={"cve-worker"})
        self.assertEqual(0, code, why)
        self.assertEqual(["ran"], [row["outcome"] for row in outcomes])
        self.assertEqual(["ran"], self.marker.read_text().splitlines())

    def test_the_worker_dispatch_unit_runs_only_the_worker_lane(self):
        """The two timers split the lanes: maintenance without the worker, the worker on its own."""
        maintenance = (REPO / "systemd" / "fleet-filter-dispatch.service").read_text()
        worker = (REPO / "systemd" / "fleet-filter-worker-dispatch.service").read_text()
        self.assertIn("run --lane cve-worker", worker)
        start = re.search(r"^ExecStart=.*$", maintenance, re.M).group(0)
        self.assertNotIn("cve-worker", start)
        self.assertIn("--lane pr-review", start)


class Order(unittest.TestCase):
    """The order is the operating rule, and a block is not a reason to stop trying."""

    def setUp(self):
        """A scratch repository with two lanes: one that blocks, one that finishes."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.blocked_marker = Path(self.state) / "worker-ran.txt"
        self.review_marker = Path(self.state) / "review-ran.txt"
        self.repo = fake_checkout(
            self.state,
            'printf "tried\\n" >> %s\nexit 3\n' % self.blocked_marker,
            selector_body="import sys\nprint('42 machine')\nsys.exit(0)\n")
        write_script(self.repo / "bin" / "pr-review-worker.sh",
                     'printf "reviewed\\n" >> %s\nexit 0\n' % self.review_marker)
        lifecycle_record(self.state, "CVE-2026-0001")
        queue_item(self.state, "CVE-2026-0001")
        self.env = lane_env(self.repo, self.state)

    def test_a_blocked_lane_does_not_stop_the_next_lane(self):
        """Exit 3 from the worker is recorded, and the review lane still gets its turn."""
        with mock.patch.dict(os.environ, self.env):
            code = DISPATCH.main(["run"])
            outcomes = recorded_rows(self.state)

        self.assertEqual(code, 3, "a blocked lane, and nothing failed")
        self.assertEqual(self.blocked_marker.read_text().splitlines(), ["tried"])
        self.assertEqual(self.review_marker.read_text().splitlines(), ["reviewed"],
                         "the review lane never ran after the block")
        item_outcomes = closing_rows(outcomes)
        self.assertEqual([entry["outcome"] for entry in item_outcomes], ["blocked", "ran"])
        self.assertEqual([entry["lane"] for entry in item_outcomes], ["cve-worker", "pr-review"])
        self.assertIn("cve-worker-drain", (self.repo / "lane-invoked.log").read_text(),
                      "the cve-worker lane ran something other than the first step of its chain")
        self.assertFalse((self.repo / "bin" / "cve-worker.sh.log").exists(),
                         "the cve-worker lane ran cve-worker.sh, the mapping 522b0b5 replaced")

    def test_the_cve_lane_names_the_drain_on_the_work_order(self):
        """522b0b5 pinned: the cve-worker lane's script is the drain, and the chain has one step.

        The table used to map the lane to cve-worker.sh, which needs `--item`, exits 1 without one, and
        so had never run a CVE session under the dispatcher. Naming the work order's own fields is the
        shortest thing that fails when the mapping moves back, and it does not depend on a body string
        two scripts happen to share.
        """
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
        entry = [item for item in order.items if item["lane"] == "cve-worker"][0]
        self.assertEqual("bin/cve-worker-drain.sh", entry["script"])
        self.assertEqual(("bin/cve-worker-drain.sh",), tuple(entry["scripts"]))

    def test_working_items_come_first_then_review_then_the_queue_is_oldest_first(self):
        """Finish what is started, then review work, then the item that has waited longest."""
        queue_item(self.state, "CVE-2026-0002", queued_at="2026-02-02T00:00:00Z")
        queue_item(self.state, "CVE-2026-0003", queued_at="2026-02-01T00:00:00Z")
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state))
        # The review entry is item-driven and sits between the working item and the queue; the cadence
        # lanes sit between it and the queue (see the queue-starvation test below).
        driven = [item for item in order.items if item["kind"] != "schedule"]
        self.assertEqual([item["cve"] for item in driven],
                         ["CVE-2026-0001", None, "CVE-2026-0003", "CVE-2026-0002"])
        self.assertEqual(driven[1]["pull"], "42")
        self.assertIn("finish what is started", order.items[0]["reason"])
        self.assertIn("queue position 1 of 2", driven[2]["reason"])

    def test_the_queue_waits_behind_review_work_and_the_cadence_lanes(self):
        """A burst of queued CVEs must not starve review or the cadence lanes (PHP release, 2026-12-17)."""
        queue_item(self.state, "CVE-2026-0002", queued_at="2026-02-02T00:00:00Z")
        queue_item(self.state, "CVE-2026-0003", queued_at="2026-02-01T00:00:00Z")
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state))
        kinds = [item["kind"] for item in order.items]
        first_queue = kinds.index("queue")
        self.assertIn("review", kinds[:first_queue])
        self.assertIn("schedule", kinds[:first_queue])
        self.assertNotIn("queue", kinds[:first_queue])
        self.assertEqual([item["cve"] for item in order.items if item["kind"] == "queue"],
                         ["CVE-2026-0003", "CVE-2026-0002"])

    def test_a_parked_record_is_skipped_with_the_rule_s_own_reason(self):
        """The dispatcher must not work what bin/loop-state.py says only a session may unstick."""
        lifecycle_record(self.state, "CVE-2026-0004", status="parked")
        queue_item(self.state, "CVE-2026-0004")
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
        self.assertNotIn("CVE-2026-0004", [item["cve"] for item in order.items])
        self.assertIn("only a session that re-opens the record unsticks it",
                      [skipped["reason"] for skipped in order.skipped
                       if skipped["cve"] == "CVE-2026-0004"][0])


class Chain(unittest.TestCase):
    """A lane is a chain now, so the chain gets a test: every step in order, first non-zero stops it.

    Every fake lane elsewhere in this file is one step long, so the behaviour the change added - run the
    steps in order, stop at the first failure, name the step that failed, pass the step's own arguments
    through - was exercised by nothing. Here the lane has two steps and the first one fails.
    """

    def setUp(self):
        """One scratch repository with two fake steps; the first logs its arguments and fails."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = Path(self.state) / "repo"
        self.log = self.repo / "steps.log"
        write_script(self.repo / "bin" / "first.sh", 'echo "first $1" >> %s\nexit 1\n' % self.log)
        write_script(self.repo / "bin" / "second.sh", "echo second >> %s\n" % self.log)
        self.env = lane_env(self.repo, self.state)

    def test_a_chain_stops_at_the_first_failure_and_keeps_its_arguments(self):
        """`--apply` reaches the script, the failure names the step, and the next step never runs."""
        item = {"kind": "manual", "lane": "friction", "cve": None, "pull": None, "mode": None,
                "script": "bin/first.sh --apply",
                "scripts": ("bin/first.sh --apply", "bin/second.sh"),
                "reason": "two steps, the first one fails"}
        order = DISPATCH.Order(items=[item], skipped=[], notes=[])
        with mock.patch.dict(os.environ, self.env):
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                    state=str(self.state))
        self.assertEqual(1, code, why)
        self.assertEqual(["failed"], [entry["outcome"] for entry in outcomes])
        self.assertIn("first.sh", outcomes[0]["detail"])
        self.assertEqual(["first --apply"], self.log.read_text().splitlines(),
                         "the chain ran past a failed step, or dropped the step's arguments")


class DeferredLane(unittest.TestCase):
    """friction-194/208: a lane exiting 75 (busy lock) is recorded deferred, not failed.

    bin/check.sh answers 75 when a step could not run, and bin/publish-if-drift.sh carries that 75 out
    of its own gate and publish calls. OUTCOME_NAMES had no entry for 75, so the dispatcher journalled
    the lane `failed`, exited 1 and the digest charged the day to the loop's lane-failure count - a
    busy host reading as a broken loop.
    """

    def setUp(self):
        """One scratch repository whose one fake step exits 75."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = Path(self.state) / "repo"
        write_script(self.repo / "bin" / "first.sh", "exit 75\n")
        self.env = lane_env(self.repo, self.state)

    def test_a_lane_exiting_75_is_deferred_and_the_pass_is_not_a_failure(self):
        """75 -> outcome `deferred`, pass exits 0 with a message naming the deferral."""
        item = {"kind": "manual", "lane": "friction", "cve": None, "pull": None, "mode": None,
                "script": "bin/first.sh", "scripts": ("bin/first.sh",),
                "reason": "the gate deferred"}
        order = DISPATCH.Order(items=[item], skipped=[], notes=[])
        with mock.patch.dict(os.environ, self.env):
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                    state=str(self.state))
        self.assertEqual(0, code, why)
        self.assertEqual(["deferred"], [entry["outcome"] for entry in outcomes])
        self.assertIn("deferred", why)
        self.assertIn(75, DISPATCH.OUTCOME_NAMES)


class Cadence(unittest.TestCase):
    """The scheduled lanes the dispatcher gained: SCHEDULED, last_run(), due() and --force-due.

    The change added this surface and asserted none of it. The two Order tests only filtered the new
    entries out of their old assertions, so an order that scheduled the wrong lane, or scheduled none,
    still passed - the shape friction item 46 named: a suite that is green because it checks nothing.

    Friction item 81 is this class's own defect: `test_last_run_is_the_newest_row_for_that_lane...`
    recorded `stamp(-3600)` and then asserted against a *second* `stamp(-3600)`, so the two sides of the
    comparison were two reads of a moving clock and differed by a second whenever a second elapsed
    between them. The gate then spent a full re-run proving the failure was not the commit's. Each
    instant is read once and named; `tests/unit/test_test_clocks.py` now refuses the pattern anywhere.
    """

    def setUp(self):
        """A scratch state directory and a checkout whose only bin/ script is the selector stub."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = Path(self.state) / "repo"
        (self.repo / "bin").mkdir(parents=True)
        (self.repo / "bin" / "selector.py").write_text("import sys\nsys.exit(1)\n")
        self.env = lane_env(self.repo, self.state)

    def record(self, lane, at):
        """Append one outcome row for a lane at a given instant, the way run_order does it."""
        DISPATCH.record_outcome(self.state, {"at": at, "lane": lane, "kind": "schedule",
                                            "outcome": "ran", "cve": None, "pull": None})

    def test_last_run_is_the_newest_row_for_that_lane_and_none_for_another(self):
        """The cadence reads the journal, so another lane's row must not answer for this one."""
        self.assertIsNone(DISPATCH.last_run(self.state, "friction"))
        oldest, newest = stamp(-7200), stamp(-3600)
        self.record("friction", oldest)
        self.record("friction", newest)
        self.assertEqual(DISPATCH.parse_stamp(newest), DISPATCH.last_run(self.state, "friction"),
                         "the newest row is not the instant this test recorded")
        self.assertIsNone(DISPATCH.last_run(self.state, "publish-drift"),
                          "a row recorded for friction answered for publish-drift")

    def test_a_lane_that_never_ran_is_due_and_one_that_ran_a_minute_ago_is_not(self):
        """due() is the timer's whole judgement; both answers arrive with the reason behind them."""
        self.assertEqual((True, "scheduled: never run by the dispatcher"),
                         DISPATCH.due(self.state, "friction", 7200))
        self.record("friction", stamp(-60))
        is_due, why = DISPATCH.due(self.state, "friction", 7200)
        self.assertFalse(is_due, why)
        self.assertIn("minute(s) ago", why)

    def test_a_lane_past_its_interval_is_due_and_the_reason_names_that_interval(self):
        """The other side of the same comparison: past the cadence it is due, and says how long it waited."""
        self.record("friction", stamp(-7201))
        is_due, why = DISPATCH.due(self.state, "friction", 7200)
        self.assertTrue(is_due, why)
        self.assertIn("cadence is 120", why)

    def test_an_unparseable_row_and_a_missing_journal_answer_none_rather_than_crashing(self):
        """The journal is append-only text written by other runs: junk in it cannot be an exception."""
        path = DISPATCH.outcomes_path(self.state)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_text("not json\n" + json.dumps({"lane": "friction", "at": "nonsense"}) + "\n")
        self.assertIsNone(DISPATCH.last_run(self.state, "friction"))
        self.assertTrue(DISPATCH.due(self.state, "friction", 7200)[0])

    def test_schedule_entries_precede_the_queue_and_a_lane_not_due_is_reported_as_skipped(self):
        """Intake, triage, drift and friction keep their cadence behind a queue: each is due before any
        new worker session, and a lane inside its interval is skipped rather than ordered.

        The order names five lanes since b9dfb478 added the reconcile cadence; this assertion still
        listed four, so the suite was red on main's own tip while the dispatcher behaved correctly.
        """
        lifecycle_record(self.state, "CVE-2026-0001")
        queue_item(self.state, "CVE-2026-0001")
        self.record("friction", stamp(-60))
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
        self.assertEqual(["cve-worker", "publish-drift", "reconcile", "candidate-intake",
                          "cve-triage", "unstick"],
                         [item["lane"] for item in order.items])
        self.assertEqual(["working", "schedule", "schedule", "schedule", "schedule", "schedule"],
                         [item["kind"] for item in order.items])
        self.assertIn("friction: scheduled: ran",
                      " ".join(json.dumps(skip) for skip in order.skipped))

    def test_run_reports_the_work_order_failure_rather_than_the_absent_lanes(self):
        """A pass whose order could not be built used to answer 0 with "not in this checkout"."""
        (self.repo / "bin" / "selector.py").write_text("import sys\nsys.exit(2)\n")
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state))
            code, _outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                      state=str(self.state))
        self.assertEqual(2, code, why)
        self.assertIn("the work order could not be built", why)

    def test_a_sparse_checkout_still_exits_zero_when_its_order_was_built(self):
        """The behaviour the change was for: lanes this checkout does not carry are not a failure."""
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
            code, _outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                      state=str(self.state))
        self.assertEqual(0, code, why)
        self.assertIn("6 lane(s) are not in this checkout", why)

    def test_force_due_without_a_lane_is_refused_rather_than_ignored(self):
        """--force-due names the lane to run now; with no --lane it used to be accepted and ignored."""
        printed = io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stderr(printed):
            code = DISPATCH.main(["run", "--force-due"])
        self.assertEqual(2, code, printed.getvalue())
        self.assertIn("--force-due needs --lane", printed.getvalue())

    def test_force_due_dry_run_shows_a_lane_the_cadence_had_skipped(self):
        """A forced pass must show the forced lane, not the order the cadence refused to include."""
        self.record("friction", stamp(-60))
        printed, errors = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(printed), \
                contextlib.redirect_stderr(errors):
            code = DISPATCH.main(["run", "--lane", "friction", "--force-due", "--dry-run"])
        self.assertEqual(0, code, errors.getvalue())
        self.assertIn("friction", printed.getvalue())
        self.assertIn("run on request", printed.getvalue())


class Status(unittest.TestCase):
    """`status --json` reports what is on disk, not what the code hoped was there."""

    def setUp(self):
        """Put one live lease, one blocked record and one queue item into a scratch state directory."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = fake_checkout(self.state, "exit 0\n")
        self.env = lane_env(self.repo, self.state)
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:99", ttl=600, state=self.state)
        blocked = PRECONDITIONS.blocked("dirty-tree", "4 path(s) differ from HEAD")
        blocked.precondition = "clean-tree"
        PRECONDITIONS.record_blocked(self.state, "pr-review", blocked)
        queue_item(self.state, "CVE-2026-0002")

    def test_status_json_reports_the_leases_the_queue_and_the_blocks(self):
        """One screen, machine-parseable: the three questions the audit said nobody could answer."""
        printed = io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(printed):
            self.assertEqual(DISPATCH.main(["status", "--json"]), 0)
        report = json.loads(printed.getvalue())

        self.assertEqual(report["state"], str(self.state))
        self.assertEqual([row["resource"] for row in report["leases"]], [DISPATCH.CHECKOUT])
        self.assertEqual(report["leases"][0]["state"], "live")
        self.assertEqual(report["leases"][0]["holder"], "dispatch:99")
        self.assertEqual(report["blocked"][0]["lane"], "pr-review")
        self.assertEqual(report["blocked"][0]["reason_class"], "dirty-tree")
        self.assertEqual(report["blocked"][0]["count"], 1)
        queued = [item for item in report["work_order"] if item["kind"] == "queue"]
        self.assertEqual(queued[0]["cve"], "CVE-2026-0002")
        self.assertIn("queue position 1", queued[0]["reason"])

    def test_status_does_not_ask_the_pull_request_selector_unless_told_to(self):
        """A look must not mint a credential: `--review` is what asks the network question."""
        printed = io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(printed):
            DISPATCH.main(["status", "--json"])
        report = json.loads(printed.getvalue())
        self.assertEqual(report["notes"], [])
        self.assertNotIn("review", [item["kind"] for item in report["work_order"]])


class Predicates(unittest.TestCase):
    """The two predicates a unit test can afford to run for real: the tree and the gate."""

    def setUp(self):
        """A fresh state directory and a scratch checkout with one commit and a stub gate."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.counter = Path(self.state) / "gate-runs.txt"
        self.repo = git_checkout(self.state)
        self.ctx = PRECONDITIONS.Context(lane="pr-review", repo=str(self.repo),
                                        state=str(self.state), timeout=60)

    def install_gate(self, exit_code):
        """Write a stub gate that counts its runs and answers with one exit code."""
        (self.repo / "bin" / "gate.py").write_text(
            "import pathlib, sys\n"
            "counter = pathlib.Path(%r)\n"
            "counter.write_text((counter.read_text() if counter.exists() else '') + 'x')\n"
            "sys.exit(%d)\n" % (str(self.counter), exit_code))
        self.addCleanup(lambda: (self.repo / "bin" / "gate.py").unlink())
        return mock.patch.dict(os.environ, {"FLEET_FILTER_GATE_CMD": "bin/gate.py",
                                            "FLEET_FILTER_GATE_TIMEOUT": "60"})

    def gate_runs(self):
        """How many times the stub gate has actually executed."""
        return len(self.counter.read_text()) if self.counter.exists() else 0

    def test_clean_tree_sees_a_clean_checkout_and_a_dirty_one(self):
        """The measurement is git's answer, not the lane's opinion of its own edits."""
        self.assertEqual(PRECONDITIONS.clean_tree(self.ctx).kind, PRECONDITIONS.READY)
        (self.repo / "data.txt").write_text("edited\n")
        verdict = PRECONDITIONS.clean_tree(self.ctx)
        self.assertEqual(verdict.kind, PRECONDITIONS.BLOCKED)
        self.assertEqual(verdict.reason_class, "dirty-tree")
        self.assertIn("data.txt", verdict.detail)

    def test_a_stray_at_the_checkout_root_is_not_a_dirty_tree(self):
        """No scoped commit picks it up and `git archive HEAD` cannot carry it.

        One 22 MB ImageMagick `sys` at the root, written by something outside the project, blocked
        publish-drift for eight hours, then pr-review and friction, each of them correctly reporting a
        clean checkout as dirty. An untracked file inside a directory still blocks: that is plausibly a
        session's new file, and a merge that needs the path will refuse anyway.
        """
        (self.repo / "sys").write_text("%!PS-Adobe-3.0\n")
        self.assertEqual(PRECONDITIONS.clean_tree(self.ctx).kind, PRECONDITIONS.READY)
        (self.repo / "bin" / "new-file.py").write_text("# a session's work in progress\n")
        verdict = PRECONDITIONS.clean_tree(self.ctx)
        self.assertEqual(verdict.kind, PRECONDITIONS.BLOCKED)
        self.assertIn("bin/new-file.py", verdict.detail)

    def test_a_passing_gate_is_cached_per_commit(self):
        """Minutes of gate must not be re-spent on every tick; a pass is remembered for its commit."""
        patcher = self.install_gate(0)
        with patcher:
            self.assertEqual(PRECONDITIONS.gate_green(self.ctx).kind, PRECONDITIONS.READY)
            self.assertEqual(PRECONDITIONS.gate_green(self.ctx).kind, PRECONDITIONS.READY)
        self.assertEqual(self.gate_runs(), 1, "the second call re-ran the gate instead of the cache")
        record = PRECONDITIONS.read_gate_record(str(self.state), PRECONDITIONS.head_sha(self.ctx))
        self.assertEqual(record["result"], "pass")

    def test_a_red_gate_is_a_block_with_the_measurement_in_it(self):
        """A red gate is a verdict and a record; a gate that cannot run is neither (tested above)."""
        patcher = self.install_gate(1)
        with patcher:
            verdict = PRECONDITIONS.gate_green(self.ctx)
        self.assertEqual(verdict.kind, PRECONDITIONS.BLOCKED)
        self.assertEqual(verdict.reason_class, "gate-red")

    def test_an_expired_gate_verdict_is_measured_again(self):
        """The cache is a statement about a commit *now*; a TTL keeps it from living for ever."""
        patcher = self.install_gate(0)
        with patcher, mock.patch.dict(os.environ, {"FLEET_FILTER_GATE_TTL": "0"}):
            PRECONDITIONS.gate_green(self.ctx)
            PRECONDITIONS.gate_green(self.ctx)
        self.assertEqual(self.gate_runs(), 2)


class Wiring(unittest.TestCase):
    """The review lane really asks the checker, and a block really is exit 3."""

    def setUp(self):
        """A scratch checkout that is dirty on purpose, with the checker copied into it."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = git_checkout(self.state, extra={
            "bin/lane-preconditions.py": (BIN / "lane-preconditions.py").read_text()})
        (self.repo / "data.txt").write_text("tracked and now edited\n")
        self.env = lane_env(self.repo, self.state)
        self.env["FLEET_FILTER_PR_LOCK"] = str(Path(self.state) / "pr-review.lock")

    def test_the_review_worker_calls_the_checker_before_selecting_a_pull_request(self):
        """A dirty tree is a durable block, so the lane exits 3 instead of selecting anything."""
        done = subprocess.run(["bash", str(LANE_WORKER)], env=self.env, cwd=str(self.repo),
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        record = json.loads((Path(self.state) / "blocked" / "pr-review.json").read_text())
        self.assertEqual(record["lane"], "pr-review")
        self.assertEqual(record["precondition"], "clean-tree")
        self.assertEqual(record["reason_class"], "dirty-tree")
        self.assertIn("data.txt", record["detail"])
        self.assertEqual(record["count"], 1)
        self.assertIn("blocked", done.stdout + done.stderr)

    def test_the_wiring_precedes_the_selector(self):
        """Read the script: the checker is invoked, its own path, before prs-needing-review is."""
        body = LANE_WORKER.read_text()
        self.assertIn("bin/lane-preconditions.py", body)
        self.assertLess(body.index("lane-preconditions.py"), body.index("prs-needing-review.py"))


class TimeoutRelation(unittest.TestCase):
    """D1: the dispatcher can never pre-empt a lane's own ceiling and the work that follows it.

    The defect: one per-lane timeout - `FLEET_FILTER_DISPATCH_TIMEOUT=14400` in the shipped unit - equal
    to the CVE lane's own session ceiling (bin/cve-worker.sh: `CVE_WORKER_TIMEOUT=14400`), while the lane
    still has to release and run a 900s gate after the session. Under the dispatcher the lane's ceiling
    could never fire, and the kill skipped the release, the attempt count and the parking decision that
    ceiling exists to reach. The relation is asserted for every lane, and the ceilings are read out of
    the scripts that enforce them: a second literal copy of the number here would be the same defect.
    """

    # lane -> the script that enforces its session ceiling and the variable that default lives in.
    SESSION_DEFAULTS = collections.OrderedDict((
        ("cve-worker", (("bin/cve-worker.sh", "CVE_WORKER_TIMEOUT"),)),
        ("pr-review", (("bin/pr-review-worker.sh", "PR_REVIEW_TIMEOUT"),)),
        ("friction", (("bin/friction-review.sh", "FLEET_FILTER_FRICTION_REVIEW_TIMEOUT"),
                      ("bin/friction-worker.sh", "FLEET_FILTER_FRICTION_TIMEOUT"))),
    ))

    def default_of(self, script, variable):
        """The session ceiling one lane script gives itself, read from that script's own text."""
        body = (REPO / script).read_text()
        found = re.search(r"%s:-(\d+)" % re.escape(variable), body)
        self.assertIsNotNone(found, "%s no longer defaults %s" % (script, variable))
        return int(found.group(1))

    def test_every_lane_declares_the_sessions_its_scripts_enforce(self):
        """Every lane has a declared ceiling, and it is the number the lane's script enforces."""
        self.assertEqual(set(DISPATCH.SESSION_CEILINGS), set(DISPATCH.LANES),
                         "a lane without a declared ceiling falls back to one shared number")
        for lane, sources in self.SESSION_DEFAULTS.items():
            with self.subTest(lane=lane):
                declared = tuple((script, self.default_of(script, variable))
                                 for script, variable in sources)
                self.assertEqual(declared, DISPATCH.SESSION_CEILINGS[lane])

    def test_every_lane_gets_its_session_plus_the_work_that_follows(self):
        """The relation, for every lane: timeout >= session ceiling + post-session allowance."""
        for lane in DISPATCH.LANES:
            with self.subTest(lane=lane):
                session = sum(seconds for _script, seconds in DISPATCH.SESSION_CEILINGS[lane])
                after = DISPATCH.POST_SESSION_ALLOWANCE if session else DISPATCH.NO_SESSION_ALLOWANCE
                budget = DISPATCH.declared_budget(lane)
                self.assertEqual(session + after, budget)
                self.assertEqual(budget, DISPATCH.lane_timeout(lane))
                # The shipped unit's failure in one line: an override at the lane's own ceiling, which
                # is where the session stops, is raised to the budget rather than honoured.
                self.assertEqual(budget, DISPATCH.lane_timeout(lane, session))
                self.assertEqual(budget + 600, DISPATCH.lane_timeout(lane, budget + 600))

    def test_the_post_session_allowance_covers_the_gate_the_release_runs(self):
        """The 900s gate in bin/release-cve.sh has to fit in the allowance, read from that script."""
        release = (REPO / "bin" / "release-cve.sh").read_text()
        gate = re.search(r"TIMEOUT=(\d+) bin/check\.sh", release)
        self.assertIsNotNone(gate, "release-cve.sh no longer runs the gate under its own ceiling")
        self.assertGreater(DISPATCH.POST_SESSION_ALLOWANCE, int(gate.group(1)))

    def test_a_pass_gives_a_lane_its_declared_budget_not_the_number_it_was_told(self):
        """The behaviour, not just the arithmetic: the timeout the pass records is the budget.

        The environment says 60s - the shape of the shipped 14400 next to a 14400 session ceiling - and
        the lane still has to be given its declared budget, because a lane killed inside its own ceiling
        cannot release, count or park itself.
        """
        state = scratch()
        self.addCleanup(shutil.rmtree, str(state), True)
        repo = fake_checkout(state, "exit 0\n")
        lifecycle_record(state, "CVE-2026-0001")
        queue_item(state, "CVE-2026-0001")
        environment = lane_env(repo, state)
        self.assertEqual("60", environment["FLEET_FILTER_DISPATCH_TIMEOUT"])
        with mock.patch.dict(os.environ, environment):
            order = DISPATCH.work_order(repo=str(repo), state=str(state), consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(repo), state=str(state),
                                                     lanes={"cve-worker"})
        self.assertEqual(0, code, why)
        self.assertEqual([DISPATCH.declared_budget("cve-worker")],
                         [entry["timeout"] for entry in outcomes])
        self.assertGreater(outcomes[0]["timeout"], 60, "the 60s override was honoured")


class PassSnapshot(unittest.TestCase):
    """D2: a lane runs the bytes the pass began with, not whatever the checkout holds by then.

    Lanes used to be executed straight from the checkout. `bash` reads a script by byte offset, so a
    commit landing under a running lane rewrites bytes the interpreter has not read yet: production lost
    a 1925s review to `syntax error near unexpected token 'then'` and recorded it as cannot-look.
    """

    def setUp(self):
        """A lane that records the file bash is reading and rewrites the checkout's copy mid-run."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.marker = Path(self.state) / "lane.txt"
        self.body = ('printf "script=%s\\n" "$0" >> ' + str(self.marker) + "\n"
                     + 'printf "break(\\n" > "$FLEET_FILTER_REPO/bin/cve-worker-drain.sh"\n'
                     + 'printf "survived=yes\\n" >> ' + str(self.marker) + "\n"
                     + "exit 0\n")
        self.repo = fake_checkout(self.state, self.body)
        lifecycle_record(self.state, "CVE-2026-0001")
        queue_item(self.state, "CVE-2026-0001")
        self.env = lane_env(self.repo, self.state)

    def run_pass(self, lanes=("cve-worker",)):
        """Work one pass over the named lanes and return its outcomes."""
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state), lanes=set(lanes))
        self.assertEqual(0, code, why)
        return outcomes

    def test_a_lane_runs_from_the_pass_snapshot_and_the_journal_says_which(self):
        """`$0` is the file bash read: it is the pass's copy, and the row names the pass."""
        checkout_script = self.repo / "bin" / "cve-worker-drain.sh"
        original = checkout_script.read_text()
        outcomes = self.run_pass()

        fields = dict(line.split("=", 1) for line in self.marker.read_text().splitlines())
        ran = Path(fields["script"])
        self.assertNotEqual(checkout_script, ran, "the lane ran straight from the checkout")
        self.assertEqual(str(Path(self.state) / "dispatch" / "run"), str(ran.parent.parent.parent))
        self.assertEqual("cve-worker-drain.sh", ran.name)
        # The lane rewrote the checkout's copy while it ran, and kept going: the bytes it was reading
        # were the snapshot's, which still hold what the pass began with.
        self.assertIn("break(", checkout_script.read_text())
        self.assertEqual(original, ran.read_text())
        self.assertEqual("yes", fields["survived"])
        self.assertEqual(ran.parent.parent.name, outcomes[0]["snapshot"])

    def test_a_snapshot_is_immutable_after_it_is_taken(self):
        """Two passes, two copies: a commit after the first began cannot change the first."""
        _root, first = DISPATCH.snapshot_scripts(self.repo, str(self.state), "20260101T000000Z-1")
        (self.repo / "bin" / "cve-worker-drain.sh").write_text("#!/usr/bin/env bash\nexit 0\n")
        _root, second = DISPATCH.snapshot_scripts(self.repo, str(self.state), "20260101T000001Z-2")
        name = "bin/cve-worker-drain.sh"
        self.assertNotEqual(first[name], second[name])
        self.assertIn("survived=yes", Path(first[name]).read_text())
        self.assertNotIn("survived=yes", Path(second[name]).read_text())

    def test_older_pass_snapshots_are_pruned_and_the_newest_kept(self):
        """They are evidence, not unbounded state: the newest are kept, the rest removed."""
        for index in range(DISPATCH.PASSES_KEPT + 3):
            DISPATCH.snapshot_scripts(self.repo, str(self.state), "20260101T%06dZ-p" % index)
        removed = DISPATCH.prune_passes(str(self.state))
        kept = sorted(os.listdir(DISPATCH.passes_dir(str(self.state))))
        self.assertEqual(3, len(removed), removed)
        self.assertEqual(DISPATCH.PASSES_KEPT, len(kept))
        self.assertEqual("20260101T%06dZ-p" % (DISPATCH.PASSES_KEPT + 2), kept[-1])


class ProcessGroup(unittest.TestCase):
    """D3: a lane that times out takes every process it started with it, grandchildren included.

    The dispatcher killed only the direct child, so the grandchild - the `pi` session, the build, the
    `timeout(1)` wrapper - survived as an orphan holding the worktree. Reproduced, not suspected.
    """

    def setUp(self):
        """A scratch checkout directory and the pid files these lanes write."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = Path(self.state) / "repo"
        (self.repo / "bin").mkdir(parents=True)

    def test_a_refusal_printed_on_stdout_reaches_the_journal(self):
        """publish-if-drift refuses with `echo`, so a detail built from stderr alone said only `exit 1`."""
        script = write_script(self.repo / "bin" / "lane.sh",
                              "echo 'the working tree has 2 path(s) differing from HEAD'\nexit 1\n")
        code, detail = DISPATCH.invoke(str(script), repo=str(self.repo), timeout=10,
                                       state=str(self.state))
        self.assertEqual(1, code)
        self.assertIn("2 path(s) differing from HEAD", detail)

    def test_a_timed_out_lane_leaves_no_grandchild_behind(self):
        """The lane's own child has to be dead once the timeout has fired, not sleeping on."""
        pid_file = Path(self.state) / "grandchild.pid"
        script = write_script(self.repo / "bin" / "lane.sh",
                              "sleep 300 &\nprintf '%s\\n' \"$!\" > " + str(pid_file)
                              + "\nsleep 300\n")
        started = time.monotonic()
        # 6s rather than 2s: under the full gate the lane's own startup (a snapshot copy of its scripts
        # and a bash) occasionally took longer than two seconds, so the lane was killed before it wrote
        # its pid file and the case failed on "the lane never started its grandchild" - the export gate
        # ran the whole suite inside a clone on 2026-12-16 and hit it. The ceiling is the subject, not
        # the number.
        code, detail = DISPATCH.invoke(str(script), repo=str(self.repo), timeout=6,
                                       state=str(self.state))
        elapsed = time.monotonic() - started
        self.assertIsNone(code, detail)
        self.assertIn("timed out after 6s", detail)
        # The lane holds two `sleep 300` processes; if either survived, the pipes stayed open and this
        # call would still be waiting for them. Returning here is half the proof, the pid the other half.
        self.assertLess(elapsed, 30, "the timeout left a process holding the lane's pipes open")
        self.assertTrue(wait_for(lambda: os.path.exists(str(pid_file))),
                        "the lane never started its grandchild")
        grandchild = int(pid_file.read_text().strip())
        self.assertTrue(wait_for(lambda: not DISPATCH.pid_alive(grandchild), timeout=10),
                        "the grandchild survived the timeout")

    def test_a_grandchild_that_ignores_term_is_killed_anyway(self):
        """SIGTERM is a request; the ladder ends in SIGKILL for a process that will not take it."""
        pid_file = Path(self.state) / "stubborn.pid"
        stubborn = (sys.executable + " -c 'import signal, time\n"
                    + "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                    + "time.sleep(300)'")
        script = write_script(self.repo / "bin" / "stubborn.sh",
                              stubborn + " &\nprintf '%s\\n' \"$!\" > " + str(pid_file)
                              + "\nsleep 300\n")
        proc = DISPATCH.start_lane(str(script), repo=str(self.repo), state=str(self.state))
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        self.assertTrue(wait_for(lambda: os.path.exists(str(pid_file))),
                        "the lane never started its grandchild")
        grandchild = int(pid_file.read_text().strip())
        started = time.monotonic()
        DISPATCH.stop_group(proc, grace=0.5)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 20, "the group kill waited for a process it should have killed")
        self.assertTrue(wait_for(lambda: not DISPATCH.pid_alive(grandchild), timeout=10),
                        "a grandchild that ignores SIGTERM survived the group kill")

    def test_kill_group_without_a_process_stops_nothing_and_raises_nothing(self):
        """A signal that lands between the `started` row and start_lane() has no process to kill.

        `installed()` arms the handler before `invoke` hands it a process, and `handle` calls
        `kill_group(self.proc)` unconditionally. While `self.proc` was still None the call reached
        `os.killpg(None, ...)`, which raises TypeError - not the OSError that call catches - so the
        handler itself died with a traceback and the item was recorded `failed` rather than
        `interrupted`. Failing on the pre-fix code is the point of this test.
        """
        guard = DISPATCH.PassGuard(self.state)
        guard.begin({"lane": "cve-worker", "at": DISPATCH.stamp(DISPATCH.utcnow())}, [])
        self.assertIsNone(guard.proc, "a guard that has not started a lane has no process yet")
        self.assertIsNone(DISPATCH.kill_group(guard.proc),
                          "kill_group must return quietly when there is no process to stop")

    def test_kill_group_does_not_take_the_popen_wait_lock(self):
        """A signal inside communicate() must not deadlock on the Popen wait lock while stopping the lane."""
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"],
                                 start_new_session=True)
        fake = mock.Mock(pid=child.pid)
        fake.wait.side_effect = AssertionError(
            "kill_group called Popen.wait() while communicate() may hold its wait lock")
        try:
            DISPATCH.kill_group(fake, grace=1)
            self.assertTrue(wait_for(lambda: not DISPATCH.pid_alive(child.pid), timeout=10),
                            "the lane leader survived kill_group")
        finally:
            try:
                child.kill()
            except OSError:
                pass
            try:
                child.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass


class TheDrainTakesTheChosenItem(unittest.TestCase):
    """The order chooses the CVE; the drain is told which one, and refuses a name it cannot find.

    `bin/cve-worker-drain.sh` used to ignore the caller entirely and take `ls -1tr | head -1`, so the work
    order named one CVE and a session worked the oldest file instead.
    """

    def setUp(self):
        """A scratch queue with two valid items, the one `ls -1tr` would pick made the older file."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.queue = Path(self.state) / "workqueue"
        self.queue.mkdir(parents=True)
        schema = DISPATCH.bin_module("queue-item.py")
        for name in ("CVE-2026-0002", "CVE-2026-0003"):
            item = schema.build_item(name, "candidate-review", reason="test fixture",
                                     queued_at="2026-01-02T00:00:00Z")
            schema.write_item(str(self.queue / (name + ".json")), item)
        os.utime(str(self.queue / "CVE-2026-0003.json"), (1000000000, 1000000000))
        self.env = dict(os.environ)
        self.env.update({"FLEET_FILTER_REPO": str(REPO), "FLEET_FILTER_STATE": str(self.state),
                         "FLEET_FILTER_QUEUE": str(self.queue),
                         "CVE_WORKER_LOG_DIR": str(Path(self.state) / "worker-logs")})

    def drain(self, *argv):
        """Run one pass of the real bin/cve-worker-drain.sh against the scratch queue."""
        return subprocess.run(["bash", str(BIN / "cve-worker-drain.sh")] + list(argv),
                              capture_output=True, text=True, env=self.env, timeout=120,
                              cwd=str(REPO))

    def test_the_item_the_caller_named_is_the_one_it_works(self):
        """`ls -1tr` would take CVE-2026-0003; `--item CVE-2026-0002` must win."""
        done = self.drain("--dry-run", "--item", "CVE-2026-0002")
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn("would work on %s" % (self.queue / "CVE-2026-0002.json"), done.stdout)
        self.assertNotIn("CVE-2026-0003", done.stdout)

    def test_without_an_item_it_still_works_the_oldest_file(self):
        """The timer's own invocation keeps its meaning: no caller, so the oldest waiting item."""
        done = self.drain("--dry-run")
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn("would work on %s" % (self.queue / "CVE-2026-0003.json"), done.stdout)

    def test_a_name_with_no_queue_item_is_refused_rather_than_replaced(self):
        """Silently working a different item is the defect; a name that resolves to nothing is an error."""
        done = self.drain("--dry-run", "--item", "CVE-2026-999999")
        self.assertEqual(1, done.returncode, done.stdout + done.stderr)
        self.assertIn("refusing to", done.stderr)
        self.assertNotIn("would work on", done.stdout)


class TheJournalRecordsTheItemWorked(unittest.TestCase):
    """`--item` is handed to the drain, and the row carries the CVE the lane reports, not the order's."""

    def setUp(self):
        """A scratch checkout whose drain records its argv and reports the CVE it worked."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.argv_file = Path(self.state) / "argv.txt"
        self.repo = fake_checkout(self.state, (
            'printf "%s\\n" "$*" >> ' + str(self.argv_file) + "\n"
            + 'if [ -n "${REPORT_WORKED:-}" ]; then\n'
            + '  printf "%s\\n" "$REPORT_WORKED" > "$FLEET_FILTER_DISPATCH_WORKED"\n'
            + "fi\n"
            + "exit 0\n"))
        # The record says working, so the order puts CVE-2026-0004 first even though the oldest queue
        # file is CVE-2026-0002: the dispatcher's choice, not the queue's sort order.
        lifecycle_record(self.state, "CVE-2026-0004", status="working")
        queue_item(self.state, "CVE-2026-0004", queued_at="2026-03-01T00:00:00Z")
        queue_item(self.state, "CVE-2026-0002", queued_at="2026-02-01T00:00:00Z")
        self.env = lane_env(self.repo, self.state)

    def run_pass(self):
        """Work one pass over the cve-worker lane and return its outcomes."""
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state), lanes={"cve-worker"})
        self.assertEqual(0, code, why)
        return outcomes

    def test_the_drain_is_told_the_item_the_order_chose(self):
        """The order named CVE-2026-0004; the drain is given that, not the oldest queue file."""
        outcomes = self.run_pass()
        self.assertEqual(["--item CVE-2026-0004", "--item CVE-2026-0002"],
                         self.argv_file.read_text().splitlines())
        self.assertEqual("CVE-2026-0004", outcomes[0]["order_cve"])

    def test_the_journal_records_the_cve_actually_worked(self):
        """A drain that worked a different CVE says so, and the row carries that answer."""
        self.env["REPORT_WORKED"] = "CVE-2026-0009"
        outcomes = self.run_pass()
        self.assertEqual("CVE-2026-0009", outcomes[0]["cve"])
        self.assertEqual("CVE-2026-0004", outcomes[0]["order_cve"])

    def test_a_lane_that_reports_no_item_records_no_cve(self):
        """A drain that retired the named item without a session must not claim it worked one."""
        outcomes = self.run_pass()
        self.assertIsNone(outcomes[0]["cve"])
        self.assertEqual("CVE-2026-0004", outcomes[0]["order_cve"])


class TheDrainRecordsTheItemItWorked(unittest.TestCase):
    """The drain writes the CVE it actually worked, at the moment a session starts, and not before.

    The dispatcher reads that file to record the work actually done, so it has to be written where the
    session is spawned and nowhere else. The line lives in a code path only a real session reaches, which
    is why this case drives the real bin/cve-worker-drain.sh against a stand-in checkout instead of
    reading the script for it.
    """

    def setUp(self):
        """A stand-in checkout whose helpers answer, one valid queue item, and the marker path."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = Path(self.state) / "checkout"
        write_python(self.repo / "bin" / "loop-state.py",
                     "import json, os\nprint(json.dumps({'state': os.environ.get('STUB_STATE', '')}))\n")
        write_python(self.repo / "bin" / "budget.py", "import sys\nsys.exit(0)\n")
        write_python(self.repo / "bin" / "work-state.py", "print('missing')\n")
        (self.repo / "bin" / "queue-item.py").write_text((BIN / "queue-item.py").read_text())
        self.worker_args = Path(self.state) / "worker-args.txt"
        write_script(self.repo / "bin" / "cve-worker.sh",
                     'printf "%s\\n" "$*" > ' + str(self.worker_args) + "\nexit 0\n")
        self.queue = Path(self.state) / "workqueue"
        self.queue.mkdir(parents=True)
        schema = DISPATCH.bin_module("queue-item.py")
        self.item = self.queue / "CVE-2026-0007.json"
        schema.write_item(str(self.item), schema.build_item("CVE-2026-0007", "candidate-review",
                                                            reason="test fixture"))
        self.worked = Path(self.state) / "worked.txt"
        self.env = dict(os.environ)
        self.env.update({"FLEET_FILTER_REPO": str(self.repo), "FLEET_FILTER_STATE": str(self.state),
                         "FLEET_FILTER_QUEUE": str(self.queue),
                         "FLEET_FILTER_DISPATCH_WORKED": str(self.worked)})

    def drain(self):
        """Run one real drain pass over the stand-in checkout and return the completed process."""
        return subprocess.run(["bash", str(BIN / "cve-worker-drain.sh"), "--item", "CVE-2026-0007"],
                              capture_output=True, text=True, env=self.env, timeout=120,
                              cwd=str(REPO))

    def test_the_cve_a_started_session_works_is_written_down(self):
        """A session started: the marker names its CVE, and the worker got the chosen item."""
        done = self.drain()
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertEqual("CVE-2026-0007", self.worked.read_text().strip())
        self.assertIn("--item %s" % self.item, self.worker_args.read_text())

    def test_an_item_retired_without_a_session_writes_no_marker(self):
        """A released item is retired here; no session ran, so no CVE was worked."""
        self.env["STUB_STATE"] = "released"
        done = self.drain()
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertFalse(self.worked.exists(), "a run with no session claimed it worked a CVE")
        self.assertTrue((self.queue / "CVE-2026-0007.json.done").exists(), done.stderr)


class LeaseIdentity(unittest.TestCase):
    """The lease belongs to a process, not to a stamp: a live holder keeps it, a reused pid does not.

    The defect this pins: `lease_state` read `expires_at` before the holder's pid, and nothing renewed
    the expiry, so the 4-step friction chain could run far past the lease it was given (~50400s of steps
    under a ~12720s lease) and the next pass was free to start a second writer over the same worktree.
    """

    def setUp(self):
        """Give every test its own state directory and a live process that is not this one."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        self.addCleanup(self.other.wait)
        self.addCleanup(self.other.kill)

    def test_a_live_holder_with_a_matching_start_time_is_held_past_its_expiry(self):
        """An expired stamp is a statement about a holder that stopped renewing, not about a live one."""
        record = {"holder": "dispatch:7", "pid": os.getpid(),
                  "pid_start": proc_start_time(os.getpid()),
                  "started_at": stamp(-7200), "expires_at": stamp(-3600)}
        live, why = DISPATCH.lease_state(record)
        self.assertTrue(live, why)
        self.assertIn("start", why)

        target = Path(DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(record))
        held, outcome = DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:8", ttl=60, state=self.state)
        self.assertIsNone(held)
        self.assertEqual("held", outcome)
        self.assertEqual([], JOURNAL.rows("reclaim", state=self.state),
                         "a live holder's lease was reclaimed because a stamp said so")

    def test_a_pid_reused_by_another_process_does_not_prove_liveness(self):
        """The kernel reuses pids: an alive pid with the wrong start time is somebody else."""
        record = {"holder": "gone", "pid": os.getpid(), "pid_start": "1",
                  "started_at": stamp(-60), "expires_at": stamp(600)}
        live, why = DISPATCH.lease_state(record)
        self.assertFalse(live, why)
        self.assertIn("reused", why)

    def test_a_renewal_is_refused_for_a_lease_another_process_holds(self):
        """A lane that ends late must not renew - or resurrect - the lease it no longer holds."""
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:other", pid=self.other.pid, ttl=600,
                         state=self.state)
        before = DISPATCH.read_lease(DISPATCH.CHECKOUT, state=self.state)[0]["expires_at"]
        self.assertFalse(DISPATCH.renew(DISPATCH.CHECKOUT, ttl=10, state=self.state))
        self.assertEqual(before, DISPATCH.read_lease(DISPATCH.CHECKOUT, state=self.state)[0]["expires_at"])
        self.assertTrue(DISPATCH.renew(DISPATCH.CHECKOUT, ttl=1200, pid=self.other.pid,
                                      state=self.state))
        self.assertGreater(DISPATCH.read_lease(DISPATCH.CHECKOUT, state=self.state)[0]["expires_at"],
                           before)

    def test_the_lease_is_renewed_while_the_lane_runs(self):
        """A real pass over a lane that outlives the heartbeat interval: the expiry moves forward.

        The lane reads the checkout lease's `expires_at` when it starts and again after it moves, so the
        assertion is about the file on disk during the run, not about the renewal function in isolation.
        """
        state = scratch()
        self.addCleanup(shutil.rmtree, str(state), True)
        samples = Path(state) / "expiry.txt"
        # Two samples and the wait between them live in the reader, which polls until the value moves or
        # 8s pass. The first version slept a fixed 1.6s between two reads and failed the gate twice
        # under load (2026-12-22 19:46Z and 20:04Z) with both samples identical - the heartbeat thread
        # had not been scheduled inside that window. The question is the same one - does the expiry move
        # while the lane runs - asked with a deadline instead of a race against the scheduler.
        reader = write_python(Path(state) / "read-expiry.py",
                              "import json, sys, time\n"
                              "first = json.load(open(sys.argv[1])).get('expires_at')\n"
                              "second = first\n"
                              "deadline = time.time() + 8.0\n"
                              "while time.time() < deadline:\n"
                              "    time.sleep(0.05)\n"
                              "    second = json.load(open(sys.argv[1])).get('expires_at')\n"
                              "    if second != first:\n"
                              "        break\n"
                              "print(first, second)\n")
        body = ("%s %s \"$FLEET_FILTER_STATE/leases/checkout.json\" >> %s\n"
                "exit 0\n" % (sys.executable, reader, samples))
        repo = fake_checkout(state, body)
        # A cadence lane holds the checkout lease (a cve-worker pass no longer takes it), so the lease
        # this test samples belongs to publish-drift.
        write_script(repo / "bin" / "publish-if-drift.sh", body)
        queue_item(state, "CVE-2026-0021")
        environment = lane_env(repo, state)
        # The literal name, not the module constant: this test is about the behaviour a pass shows, and
        # on the code this fixes there is no such knob at all - the two samples come back identical.
        environment["FLEET_FILTER_LEASE_HEARTBEAT"] = "0.2"
        with mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()):
            order = DISPATCH.work_order(repo=str(repo), state=str(state), consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(repo), state=str(state),
                                                     lanes={"publish-drift"})
        self.assertEqual(0, code, why)
        first, second = samples.read_text().split()
        self.assertGreater(second, first,
                           "the lease was not renewed while the lane ran: %s then %s" % (first, second))


class LaneGroup(unittest.TestCase):
    """A lease names the lane's process group, so a killed dispatcher does not free the worktree.

    The defect this pins: the lease named the dispatcher's pid only. A dispatcher SIGKILL leaves the lane
    alive in its own session (`start_new_session`), and the lease read as stale by pid, so the next pass
    could start a second writer over the same worktree.
    """

    def setUp(self):
        """A live lane process group of its own, and a state directory to hold the lease."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.lane = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"],
                                     start_new_session=True)
        self.addCleanup(self.lane.wait)
        self.addCleanup(self.lane.kill)

    def write_lease(self):
        """Write the shape a SIGKILLed dispatcher leaves: its pid gone, its lane's group still there."""
        target = Path(DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps({"holder": "dispatch:4242", "pid": dead_pid(),
                                      "pid_start": None, "started_at": stamp(-60),
                                      "expires_at": stamp(-1), "pgid": self.lane.pid,
                                      "pgid_start": proc_start_time(self.lane.pid)}))
        return target

    def test_a_lease_waits_for_the_lane_group_after_its_dispatcher_is_killed(self):
        """Expired, dispatcher gone, lane still running: the lease is held until the group is empty."""
        target = self.write_lease()
        live, why = DISPATCH.lease_state(json.loads(target.read_text()))
        self.assertTrue(live, why)
        self.assertIn("group", why)
        held, outcome = DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:2", ttl=60, state=self.state)
        self.assertIsNone(held)
        self.assertEqual("held", outcome)

        os.killpg(self.lane.pid, signal.SIGKILL)
        # Reap the leader: an unreaped process still belongs to its group, and a group with a zombie in
        # it is one `killpg` can still reach - the lease is meant to be conservative about that.
        self.lane.wait()
        self.assertTrue(wait_for(lambda: not DISPATCH.group_alive(self.lane.pid)),
                        "the lane group never went away")
        live, why = DISPATCH.lease_state(json.loads(target.read_text()))
        self.assertFalse(live, why)
        record, outcome = DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:2", ttl=60, state=self.state)
        self.assertEqual("reclaimed", outcome)
        self.assertEqual("dispatch:2", record["holder"])

    def test_the_lane_group_is_recorded_in_the_lease_when_the_lane_starts(self):
        """The pass writes the group into both leases at the moment the lane process exists."""
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:1", ttl=600, state=self.state)
        self.assertTrue(DISPATCH.renew(DISPATCH.CHECKOUT, ttl=600, state=self.state,
                                       pgid=self.lane.pid))
        record = DISPATCH.read_lease(DISPATCH.CHECKOUT, state=self.state)[0]
        self.assertEqual(self.lane.pid, record["pgid"])
        self.assertEqual(proc_start_time(self.lane.pid), record["pgid_start"])
        self.assertEqual(proc_start_time(os.getpid()), DISPATCH.start_time(os.getpid()),
                         "the fingerprint is not the kernel's start time")


class PassRecording(unittest.TestCase):
    """An item opens with a `started` row and closes before its leases go - even when the pass is killed.

    The defect this pins: the outcome was recorded after both leases were released, so a kill between the
    two lost the row entirely, and no signal handler existed to write anything at all.
    """

    def setUp(self):
        """A fake lane that marks its start, runs a child and then waits on it."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.marker = Path(self.state) / "lane.txt"
        self.lane_child = Path(self.state) / "lane-child.pid"
        body = ('printf "started\\n" >> %s\n'
                'sleep 30 &\n'
                'printf "%%s\\n" "$!" > %s\n'
                'wait\n' % (self.marker, self.lane_child))
        self.repo = fake_checkout(self.state, body)
        # A cadence lane holds the checkout lease; the interrupted-pass test below uses publish-drift.
        write_script(self.repo / "bin" / "publish-if-drift.sh", body)
        queue_item(self.state, "CVE-2026-0031")
        self.env = lane_env(self.repo, self.state)

    def journal(self):
        """Every row the pass appended to the dispatch stream, read through the journal; [] when none."""
        return recorded_rows(self.state)

    def test_the_journal_opens_with_a_start_row_and_closes_with_the_outcome(self):
        """Two rows per item, in that order: the start row cannot be written after the lane."""
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(io.StringIO()):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state), lanes={"cve-worker"})
        self.assertEqual(0, code, why)
        self.assertEqual(["started", "ran"], [row["outcome"] for row in self.journal()])
        self.assertEqual(["ran"], [row["outcome"] for row in outcomes])
        self.assertEqual(str(self.state / "leases"), str(Path(DISPATCH.leases_dir(self.state))))

    def test_a_sigterm_mid_lane_records_interrupted_and_leaves_no_lease(self):
        """SIGTERM a pass inside a lane: one closing row saying interrupted, no lease, no orphan."""
        # --lane publish-drift: a cadence lane that takes the checkout lease (a cve-worker pass holds
        # only its lane lease now), and the filter keeps the cadence lanes this fixture never wrote out.
        proc = subprocess.Popen([sys.executable, str(BIN / "dispatch.py"), "run",
                                 "--lane", "publish-drift"],
                                env=self.env, cwd=str(self.repo),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertTrue(wait_for(lambda: self.lane_child.exists()
                                     and self.lane_child.read_text().strip() != ""),
                            "the fake lane never started its child")
            self.assertTrue(os.path.exists(DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state)),
                            "the pass never took the checkout lease")
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=120)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertEqual(-signal.SIGTERM, proc.returncode,
                         "the pass did not die of the signal it was sent: %s%s" % (out, err))
        rows = self.journal()
        self.assertEqual(["started", "interrupted"], [row["outcome"] for row in rows], rows)
        self.assertIn("interrupted", rows[-1]["detail"])
        leases = sorted(path.name for path in Path(DISPATCH.leases_dir(self.state)).glob("*.json"))
        self.assertEqual([], leases, "a lease was left behind by the interrupted pass")
        child = int(self.lane_child.read_text().strip())
        self.assertTrue(wait_for(lambda: not DISPATCH.pid_alive(child), timeout=10),
                        "the lane's own child outlived the pass that was stopped")


class RetiredQueueItem(unittest.TestCase):
    """A working record whose queue file became `.json.done` must be skipped, not ordered for ever.

    The defect this pins: the drain requires the queue file and refuses to substitute, so the dispatcher
    ordered that record first on every pass, the lane exited 1, and the pass failed every ten minutes
    permanently - with nothing in the journal saying which item was causing it.
    """

    def setUp(self):
        """A working record whose only queue file is a retired `.json.done`."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.marker = Path(self.state) / "ran.txt"
        self.repo = fake_checkout(self.state, 'printf "ran\\n" >> %s\nexit 1\n' % self.marker)
        lifecycle_record(self.state, "CVE-2026-0041", status="working")
        item = queue_item(self.state, "CVE-2026-0041")
        self.retired = Path(self.state) / "workqueue" / (item["cve"] + ".json.done")
        os.replace(str(Path(self.state) / "workqueue" / (item["cve"] + ".json")), str(self.retired))
        self.env = lane_env(self.repo, self.state)

    def test_one_pass_exits_zero_and_records_why_the_working_record_was_skipped(self):
        """Exit 0, no lane for the retired item, and a journal row that names the skip and its repair.

        Three separate claims in one pass, because a fix that only stopped the lane (leaving the exit
        code at 1) or only quietened the exit code would pass half of them.
        """
        printed = io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(printed):
            code = DISPATCH.main(["run", "--lane", "cve-worker"])
        self.assertEqual(0, code, printed.getvalue())
        self.assertFalse(self.marker.exists(), "a lane was started for a record with no queue item")
        skipped = [row for row in recorded_rows(self.state)
                   if row["outcome"] == "skipped"]
        self.assertEqual(1, len(skipped), skipped)
        self.assertEqual("CVE-2026-0041", skipped[0]["cve"])
        self.assertIn("no readable queue item", skipped[0]["detail"])
        self.assertIn("json.done", skipped[0]["detail"])

    def test_the_order_command_reports_the_skip_without_journaling_it(self):
        """A look is not a pass: the same skip is printed, and nothing is appended."""
        printed = io.StringIO()
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(printed):
            code = DISPATCH.main(["order", "--no-review"])
        self.assertEqual(0, code, printed.getvalue())
        self.assertIn("no readable queue item", printed.getvalue())
        self.assertEqual([], recorded_rows(self.state),
                         "an order that only looked wrote a journal row")


class StepCeilings(unittest.TestCase):
    """Every chain step gets its own declared ceiling; the unit outlasts the pass plus one lane.

    The defect this pins: every step of a chain was given the lane's summed budget, so one wedged step
    could consume the whole pass, and `TimeoutStartSec=21600` was smaller than the 14400 pass budget plus
    the 18000 longest lane - systemd could kill a lane that was still inside its own ceiling.
    """

    CHAIN = ("bin/friction-gate.py", "bin/friction-gate.py", "bin/friction-review.sh",
             "bin/friction-dispatch.py", "bin/friction-worker.sh")

    def setUp(self):
        """A scratch checkout carrying every friction step, each exiting 0 immediately."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = Path(self.state) / "repo"
        for script in set(self.CHAIN):
            if script.endswith(".py"):
                write_python(self.repo / script, "import sys\nsys.exit(0)\n")
            else:
                write_script(self.repo / script, "exit 0\n")
        write_python(self.repo / "bin" / "selector.py", "import sys\nsys.exit(1)\n")
        self.env = lane_env(self.repo, self.state)

    def test_the_five_step_chain_gets_each_step_its_own_ceiling(self):
        """The gates and the queue write get NO_SESSION_ALLOWANCE, not the chain's summed budget."""
        with mock.patch.dict(os.environ, self.env), contextlib.redirect_stdout(io.StringIO()):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state), lanes={"friction"})
        self.assertEqual(0, code, why)
        self.assertEqual(1, len(outcomes), why)
        self.assertIn("steps", outcomes[0], "the closing row does not name each step's ceiling")
        steps = outcomes[0]["steps"]
        self.assertEqual(list(self.CHAIN), [step["script"] for step in steps])
        self.assertEqual([DISPATCH.NO_SESSION_ALLOWANCE, DISPATCH.NO_SESSION_ALLOWANCE, 1800,
                          DISPATCH.NO_SESSION_ALLOWANCE, 7200 + DISPATCH.POST_SESSION_ALLOWANCE],
                         [step["timeout"] for step in steps])
        self.assertEqual(sum(step["timeout"] for step in steps), outcomes[0]["timeout"])
        self.assertGreater(outcomes[0]["timeout"], DISPATCH.declared_budget("friction"),
                           "the chain was bounded by one lane budget instead of by its steps")

    def test_the_unit_outlasts_the_pass_budget_plus_the_longest_lane(self):
        """TimeoutStartSec >= DISPATCH_BUDGET + max(declared_budget), read out of the shipped unit."""
        body = (REPO / "systemd" / "fleet-filter-dispatch.service").read_text()
        start = re.search(r"^TimeoutStartSec=(\d+)$", body, re.M)
        budget = re.search(r"^Environment=FLEET_FILTER_DISPATCH_BUDGET=(\d+)$", body, re.M)
        self.assertIsNotNone(start, "the unit no longer declares TimeoutStartSec")
        self.assertIsNotNone(budget, "the unit no longer declares the pass budget")
        longest = max(DISPATCH.declared_budget(lane) for lane in DISPATCH.LANES)
        self.assertGreaterEqual(int(start.group(1)), int(budget.group(1)) + longest,
                                "TimeoutStartSec=%s cannot cover the %ss pass budget plus the %ss "
                                "longest lane" % (start.group(1), budget.group(1), longest))


class PrivatePush(unittest.TestCase):
    """The private push writes the repository's remotes, so it runs under the checkout lease.

    The defect this pins: `push_private()` ran outside every lease, writing to the repository's remotes
    after `run_order` had released the checkout - a push over a tree another lane was still changing.
    """

    def setUp(self):
        """A scratch checkout whose push script records that it ran, and a live foreign holder."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.pushed = Path(self.state) / "pushed.txt"
        self.repo = fake_checkout(self.state, "exit 0\n")
        write_script(self.repo / "bin" / "push-private.sh",
                     'printf "pushed\\n" >> %s\nexit 0\n' % self.pushed)
        self.other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        self.addCleanup(self.other.wait)
        self.addCleanup(self.other.kill)

    def test_the_push_refuses_while_another_holder_owns_the_checkout(self):
        """A held checkout is a refusal with a reason, and the remote is not touched."""
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:other", pid=self.other.pid, ttl=600,
                         state=self.state)
        with mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": str(self.state)}):
            result = DISPATCH.push_private(repo=str(self.repo))
        self.assertEqual("unpublished", result["status"], result)
        self.assertIn("lease", result["detail"])
        self.assertFalse(self.pushed.exists(), "the push ran while another holder owned the checkout")
        self.assertTrue(os.path.exists(DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state)),
                        "the push removed a lease it did not take")

    def test_the_push_runs_and_gives_the_checkout_back_when_it_is_free(self):
        """The ordinary case still works: the remote is written and no lease is left behind afterwards."""
        with mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": str(self.state)}):
            result = DISPATCH.push_private(repo=str(self.repo))
        self.assertEqual("pushed", result["status"], result)
        self.assertEqual("pushed", self.pushed.read_text().strip())
        self.assertFalse(os.path.exists(DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state)),
                         "the push kept the checkout lease")


class TheRunbookEnablesTheDispatcher(unittest.TestCase):
    """A fresh host must be told to enable the dispatcher, not the six timers install-runtime retires."""

    def setUp(self):
        """Read the runbook once: it is a tracked document, not generated output."""
        self.body = (REPO / "docs" / "operations" / "RELEASE-LOOP.md").read_text()

    def enable_block(self):
        """The shell block holding the fresh-host enable command."""
        start = self.body.index("systemctl enable --now")
        return self.body[start:self.body.index("```", start)]

    def test_the_enable_command_names_the_dispatch_timer(self):
        """One dispatcher drives the lanes; the runbook is where a new host learns that."""
        self.assertEqual(1, self.body.count("systemctl enable --now"), self.enable_block())
        self.assertIn("fleet-filter-dispatch.timer", self.enable_block())

    def test_the_enable_command_omits_every_timer_the_installer_retires(self):
        """The installer's retired list and the runbook's enable list must not disagree.

        The installer fills `DISPATCH_DRIVEN` from the lane registry now, so the command the runbook
        must omit is the registry's answer rather than a second list parsed out of the shell.
        """
        installer = (REPO / "bin" / "install-runtime.sh").read_text()
        self.assertIn("DISPATCH_DRIVEN=", installer)
        registry = load("lane-registry.py")
        retired = registry.dispatch_driven()
        self.assertTrue(retired, "the lane registry names no dispatcher-driven timers")
        for timer in retired:
            self.assertNotIn(timer, self.enable_block(),
                             "%s is retired by bin/install-runtime.sh" % timer)


class RuntimeInstall(unittest.TestCase):
    """A committed fix in bin/ is not live until the installed copy in /usr/local/sbin is replaced."""

    def setUp(self):
        """A scratch repository whose install-runtime.sh records installs and answers --check."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = seed_git_checkout(fake_checkout(self.state, "exit 0\n"))
        self.log = Path(self.state) / "installs.log"
        self.differs = Path(self.state) / "differs"
        self.differs.write_text("1")
        write_script(self.repo / "bin" / "install-runtime.sh", (
            'if [ "${1:-}" = "--check" ]; then\n'
            '  [ "$(cat %s)" = "1" ] && exit 1\n'
            '  exit 0\n'
            'fi\n'
            'echo install >> %s\n'
            'echo 0 > %s\n'
            'exit 0\n' % (self.differs, self.log, self.differs)))

    def test_install_runs_once_when_the_installed_copy_differs(self):
        """--check answers the installed copy matches; the install happens only on a difference."""
        first = DISPATCH.install_runtime(repo=str(self.repo), state=str(self.state))
        self.assertEqual(first["status"], "installed")
        self.assertEqual(self.log.read_text().splitlines(), ["install"])
        self.assertIsNone(DISPATCH.install_runtime(repo=str(self.repo), state=str(self.state)))
        self.assertEqual(self.log.read_text().splitlines(), ["install"],
                         "a matching install was re-run")

    def test_a_dirty_edit_blocks_the_install(self):
        """FF-02/A2: an uncommitted working-tree edit is pending work, not a reason to install.

        The differs flag says the installed copy is stale, but the tree the installer would copy from
        carries an edit nobody committed - so the installer never runs and the answer is `pending`.
        """
        (self.repo / "seed.txt").write_text("an edit nobody committed\n")
        outcome = DISPATCH.install_runtime(repo=str(self.repo), state=str(self.state))
        self.assertEqual("pending", outcome["status"], outcome)
        self.assertIn("uncommitted", outcome["detail"], outcome)
        self.assertFalse(self.log.exists(), "the installer ran over a dirty working tree")

    def test_a_clean_committed_change_installs(self):
        """The same difference with the edit committed is the case the install exists for."""
        (self.repo / "seed.txt").write_text("committed change\n")
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.email=t@example.com",
                        "-c", "user.name=t", "commit", "-aqm", "a committed change"], check=True)
        outcome = DISPATCH.install_runtime(repo=str(self.repo), state=str(self.state))
        self.assertEqual("installed", outcome["status"], outcome)
        self.assertEqual(["install"], self.log.read_text().split())

    def test_a_tree_without_a_head_is_refused(self):
        """A checkout whose HEAD cannot be read is not installed from: the sudo install has nothing
        committed to point at."""
        bare = Path(self.state) / "bare"
        bare.mkdir()
        subprocess.run(["git", "init", "-q", str(bare)], check=True)
        outcome = DISPATCH.install_runtime(repo=str(bare), state=str(self.state))
        self.assertEqual("refused", outcome["status"], outcome)
        self.assertFalse(self.log.exists(), "the installer ran over a tree without a HEAD")

    def test_a_repository_without_the_installer_is_not_a_failure(self):
        """The published tree carries no installer state; a checkout without it asks nothing."""
        (self.repo / "bin" / "install-runtime.sh").unlink()
        self.assertIsNone(DISPATCH.install_runtime(repo=str(self.repo), state=str(self.state)))

    def test_install_waits_when_another_holder_owns_the_checkout(self):
        """Two dispatchers tick at once under the split; an unleased install would race the other."""
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:somebody-else", ttl=600, state=str(self.state))
        outcome = DISPATCH.install_runtime(repo=str(self.repo), state=str(self.state))
        self.assertEqual("skipped", outcome["status"])
        self.assertFalse(self.log.exists(), "the install ran while another holder owned the checkout")


class RuntimeInstallFollowsEachItem(unittest.TestCase):
    """friction-241: a pass installed the runtime after its last item, so a mid-pass commit waited hours.

    The observed shape: the pr-review pass of 2026-12-28T012220Z committed bin/loop-state.py at 01:35
    and was still running - chained into publish-drift under a 14400s ceiling - when the
    runtime-installed goal went violated at 01:49. `install_runtime()` was called once, at the end of
    `main`, and every other tick answered "the checkout lease is held by another holder; the runtime
    install waits for a pass that owns it" - the lease the install needed was the one the running pass
    held. The fix asks the lane that just committed, which already holds that lease, to install.

    The evidence these tests read is the pass's own: what the second lane found in the install log when
    it ran (an install placed after the pass would leave nothing to find), the duration the first lane's
    journal row reports, and what a worker-only pass still refuses to do.
    """

    # A lane's only work is to create the difference the installer's --check measures - the shape of a
    # lane that committed something into bin/.
    LANE = 'touch "$FLEET_FILTER_STATE/differs"\nexit 0\n'
    # The drift lane reads the pass's own install log, so it can say what existed when it ran.
    DRIFT = ('cp "$FLEET_FILTER_STATE/installs.log" '
             '"$FLEET_FILTER_STATE/seen-by-drift.log"\n')
    # The installer sleeps so that a row closed after the install is distinguishable from a row closed
    # when the lane ended; it records every install and consumes the difference, as the real one does.
    INSTALLER = ('if [ "${{1:-}}" = "--check" ]; then\n'
                 '  if [ -f "{state}/differs" ]; then exit 1; fi\n'
                 '  exit 0\n'
                 'fi\n'
                 'sleep 2\n'
                 'echo install >> {state}/installs.log\n'
                 'rm -f {state}/differs\n'
                 'exit 0\n')

    def setUp(self):
        """A scratch checkout with two checkout-taking lanes and one checkout-free lane, plus the stub."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, str(self.state), True)
        self.repo = Path(self.state) / "repo"
        self.log = Path(self.state) / "installs.log"
        for script in ("bin/pr-review-worker.sh", "bin/cve-worker-drain.sh"):
            write_script(self.repo / script, self.LANE)
        write_script(self.repo / "bin" / "publish-if-drift.sh", self.DRIFT)
        write_script(self.repo / "bin" / "install-runtime.sh",
                     self.INSTALLER.format(state=self.state))
        write_script(self.repo / "bin" / "selector.py", "import sys\nsys.exit(1)\n")
        # FF-02/A2: the pass verifies the tree state before it installs, so the scratch checkout is a
        # real (tiny) git checkout. No lane here edits a tracked file, so it stays clean throughout.
        seed_git_checkout(self.repo)

    def replace(self, script, body):
        """Swap one lane script's body, so a test can say what that lane did."""
        write_script(self.repo / script, body)

    def run_pass(self, *lanes):
        """Work one pass over the named lanes and return (rows, stdout) without running the pass tail."""
        order = DISPATCH.Order(items=[DISPATCH._entry("schedule", lane, "scheduled: test")
                                      for lane in lanes], skipped=[], notes=[])
        with mock.patch.dict(os.environ, lane_env(self.repo, self.state)), \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state), lanes=set(lanes))
        self.assertEqual(0, code, "%s: %s" % (why, printed.getvalue()))
        return outcomes, printed.getvalue()

    def test_a_lane_that_committed_is_followed_by_the_install_not_by_the_pass_end(self):
        """The second lane reads an install log the first lane's install had already written."""
        # The second lane is a `cp` of the install log: with no install between the two items - the
        # behaviour this replaces - the file does not exist yet, the lane exits 1 and run_pass fails.
        outcomes, printed = self.run_pass("pr-review", "publish-drift")
        rows = {row["lane"]: row for row in outcomes}
        self.assertEqual(["install"],
                         (Path(self.state) / "seen-by-drift.log").read_text().split(),
                         "publish-drift ran before anything was installed: %s" % printed)
        self.assertEqual("installed", rows["pr-review"]["runtime"]["status"], rows["pr-review"])
        self.assertEqual(["install"], self.log.read_text().split(),
                         "the pass installed once per item instead of once for the difference")

    def test_the_row_reports_the_lane_and_not_the_lane_plus_the_installer(self):
        """The installer sleeps 2s; the row's seconds stay the lane's and the install is its own field."""
        outcomes, _printed = self.run_pass("pr-review")
        self.assertEqual(1, len(outcomes), _printed)
        row = outcomes[0]
        self.assertEqual("pr-review", row["lane"])
        self.assertEqual("ran", row["outcome"], row)
        self.assertLess(row["seconds"], 2,
                        "the row counted the runtime install as lane time: %s" % row)
        self.assertEqual("installed", row["runtime"]["status"], row)

    def test_a_failed_lane_does_not_publish_its_own_work_in_progress(self):
        """Only a clean lane is followed by an install; a failed one waits for the pass-end install."""
        self.replace("bin/pr-review-worker.sh", "exit 4\n")
        order = DISPATCH.Order(items=[DISPATCH._entry("schedule", "pr-review", "scheduled: test")],
                               skipped=[], notes=[])
        with mock.patch.dict(os.environ, lane_env(self.repo, self.state)), \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state), lanes={"pr-review"})
        self.assertEqual(1, code, why)
        self.assertNotIn("runtime", outcomes[0], outcomes[0])
        self.assertFalse(self.log.exists(),
                         "a lane that failed installed the runtime anyway: %s" % printed.getvalue())

    def test_a_failed_lane_leaving_dirty_edits_blocks_the_empty_pass_install(self):
        """FF-02/A2: a failed lane's uncommitted leftover is pending work, not a reason to install.

        The lane edits a tracked file and then fails, leaving the working tree dirty; the pass-end
        install the maintenance lane would otherwise run finds the tree uncommitted and waits for the
        edit's commit instead of shipping it with sudo.
        """
        self.replace("bin/pr-review-worker.sh",
                     'echo "a half-finished edit" >> "$FLEET_FILTER_REPO/seed.txt"\nexit 4\n')
        order = DISPATCH.Order(items=[DISPATCH._entry("schedule", "pr-review", "scheduled: test")],
                               skipped=[], notes=[])
        with mock.patch.dict(os.environ, lane_env(self.repo, self.state)), \
                contextlib.redirect_stdout(io.StringIO()) as printed:
            code, outcomes, why = DISPATCH.run_order(order, repo=str(self.repo),
                                                     state=str(self.state), lanes={"pr-review"})
        self.assertEqual(1, code, why)
        self.assertFalse(self.log.exists(),
                         "a dirty leftover was installed: %s" % printed.getvalue())
        # The empty maintenance pass: same checkout, dirty leftover, and the install still refuses.
        outcome = DISPATCH.install_runtime(repo=str(self.repo), state=str(self.state))
        self.assertEqual("pending", outcome["status"], outcome)
        self.assertFalse(self.log.exists(),
                         "the empty pass installed over the dirty leftover: %s" % printed.getvalue())

    def test_a_worker_only_pass_still_installs_nothing(self):
        """The policy the pass-end call enforced is the policy the per-item call keeps."""
        outcomes, printed = self.run_pass("cve-worker")
        self.assertEqual("ran", outcomes[0]["outcome"], printed)
        self.assertNotIn("runtime", outcomes[0], outcomes[0])
        self.assertFalse(self.log.exists(),
                         "a worker-only pass installed the runtime: %s" % printed)

    def test_the_install_reuses_the_lease_the_lane_holds_instead_of_asking_for_another(self):
        """A lane that holds CHECKOUT installs; a lane that never took one is refused while it is held."""
        (Path(self.state) / "differs").write_text("1")
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        self.addCleanup(other.kill)
        self.addCleanup(other.wait)
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:other", pid=other.pid, ttl=600,
                         state=str(self.state))
        held = DISPATCH.install_runtime_after_item(repo=str(self.repo), state=str(self.state),
                                                   checkout_held=True)
        self.assertEqual("installed", held["status"], held)
        self.assertEqual(["install"], self.log.read_text().split(), held)
        free = DISPATCH.install_runtime_after_item(repo=str(self.repo), state=str(self.state),
                                                   checkout_held=False)
        self.assertEqual("skipped", free["status"], free)
        self.assertEqual(["install"], self.log.read_text().split(),
                         "a lane with no checkout lease installed over another holder")


class PruneSparesLivePasses(unittest.TestCase):
    """A long worker session's snapshot is not deleted by the ten-minute maintenance passes."""

    def test_a_pass_whose_holder_is_live_survives_pruning(self):
        """The split lets 24 maintenance snapshots arrive inside one four-hour worker session."""
        state = scratch()
        self.addCleanup(shutil.rmtree, str(state), True)
        passes = Path(DISPATCH.passes_dir(str(state)))
        passes.mkdir(parents=True, exist_ok=True)
        live = passes / "20260101T000000Z-4242"
        live.mkdir()
        for index in range(30):
            (passes / ("20260101T%06dZ-9999" % index)).mkdir()
        DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:4242", ttl=600, state=str(state))
        removed = DISPATCH.prune_passes(str(state), keep=24)
        self.assertTrue(live.exists(), "the live pass's snapshot was pruned")
        self.assertNotIn(live.name, removed)


if __name__ == "__main__":
    unittest.main()
