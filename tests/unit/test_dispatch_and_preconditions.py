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

No network: the pull-request selector and the gate are replaced by stubs under a scratch repository,
and every state directory is under the repository's `tmp/` (never /tmp, which is a quota-limited
tmpfs on this host).
"""

import contextlib
import importlib.util
import io
import json
import os
import shutil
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


def stamp(offset=0.0):
    """An ISO 8601 UTC stamp `offset` seconds from now, in the form the leases carry."""
    moment = DISPATCH.utcnow() + DISPATCH.datetime.timedelta(seconds=offset)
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
                 'echo cve-worker-drain >> "$0.log"\n' + lane_worker_body)
    write_script(repo / "bin" / "cve-worker.sh", 'echo cve-worker >> "$0.log"\n' + lane_worker_body)
    write_script(repo / "bin" / "pr-review-worker.sh", 'echo pr-review >> "$0.log"\nexit 0\n')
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

        log = (Path(self.state) / "leases" / "reclaimed.log").read_text().splitlines()
        self.assertEqual(len(log), 1)
        entry = json.loads(log[0])
        self.assertEqual(entry["resource"], DISPATCH.CHECKOUT)
        self.assertIn("gone", entry["why"])
        self.assertEqual(entry["previous"]["holder"], "killed")

    def test_an_expired_lease_is_reclaimed_even_when_its_pid_is_alive(self):
        """A holder that overstated its expiry has given the lease up; the expiry is the statement."""
        target = DISPATCH.lease_path("lane:pr-review", self.state)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        Path(target).write_text(json.dumps({"holder": "slow", "pid": os.getpid(),
                                            "started_at": stamp(-7200), "expires_at": stamp(-3600)}))
        _record, outcome = DISPATCH.acquire("lane:pr-review", "dispatch:2", ttl=60, state=self.state)
        self.assertEqual(outcome, "reclaimed")
        entry = json.loads((Path(self.state) / "leases" / "reclaimed.log").read_text().splitlines()[-1])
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
        self.assertEqual(len((Path(self.state) / "leases" / "reclaimed.log").read_text().splitlines()), 2)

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
        self.repo = fake_checkout(
            self.state,
            'printf "ran\\n" >> %s\nsleep 1.5\nexit 0\n' % self.marker)
        lifecycle_record(self.state, "CVE-2026-0001")
        self.env = lane_env(self.repo, self.state)

    def test_exactly_one_dispatcher_takes_the_work(self):
        """The second instance cannot take the checkout lease, so it takes no work and says so."""
        argv = [sys.executable, str(BIN / "dispatch.py"), "run"]
        first = subprocess.Popen(argv, env=self.env, cwd=str(self.repo),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertTrue(wait_for(lambda: os.path.exists(
            DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state))),
            "the first dispatcher never took the checkout lease")

        second = subprocess.run(argv, env=self.env, cwd=str(self.repo),
                                capture_output=True, text=True, timeout=120)
        first_out, first_err = first.communicate(timeout=120)

        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("no work taken", second.stderr)
        self.assertEqual(first.returncode, 0, first_err)
        self.assertEqual(self.marker.read_text().splitlines(), ["ran"],
                         "both dispatchers ran the lane; the lease did not hold")
        recorded_rows = [json.loads(line) for line in
                         (Path(self.state) / "dispatch" / "outcomes.jsonl").read_text().splitlines()]
        # Only the one item-driven outcome belongs to this pass; the cadence lanes in the scratch
        # checkout have no script and record "missing-script". Filtered on the parsed field, not on a
        # substring of the line: a lane whose output happened to contain that word used to be dropped.
        rows = [row for row in recorded_rows if row["outcome"] != "missing-script"]
        self.assertEqual(len(rows), 1, first_out)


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
        self.env = lane_env(self.repo, self.state)

    def test_a_blocked_lane_does_not_stop_the_next_lane(self):
        """Exit 3 from the worker is recorded, and the review lane still gets its turn."""
        with mock.patch.dict(os.environ, self.env):
            code = DISPATCH.main(["run"])
            outcomes = [json.loads(line) for line in
                        (Path(self.state) / "dispatch" / "outcomes.jsonl").read_text().splitlines()]

        self.assertEqual(code, 3, "a blocked lane, and nothing failed")
        self.assertEqual(self.blocked_marker.read_text().splitlines(), ["tried"])
        self.assertEqual(self.review_marker.read_text().splitlines(), ["reviewed"],
                         "the review lane never ran after the block")
        item_outcomes = [entry for entry in outcomes if entry["outcome"] != "missing-script"]
        self.assertEqual([entry["outcome"] for entry in item_outcomes], ["blocked", "ran"])
        self.assertEqual([entry["lane"] for entry in item_outcomes], ["cve-worker", "pr-review"])
        self.assertTrue((self.repo / "bin" / "cve-worker-drain.sh.log").exists(),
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

    def test_working_items_come_first_and_the_queue_is_oldest_first(self):
        """Finish what is started, then the item that has waited longest, then review work."""
        queue_item(self.state, "CVE-2026-0002", queued_at="2026-02-02T00:00:00Z")
        queue_item(self.state, "CVE-2026-0003", queued_at="2026-02-01T00:00:00Z")
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state))
        # The review entry is the last item-driven one; the cadence lanes follow it.
        driven = [item for item in order.items if item["kind"] != "schedule"]
        self.assertEqual([item["cve"] for item in driven],
                         ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002", None])
        self.assertEqual(driven[-1]["pull"], "42")
        self.assertIn("finish what is started", order.items[0]["reason"])
        self.assertIn("queue position 1 of 2", order.items[1]["reason"])

    def test_a_parked_record_is_skipped_with_the_rule_s_own_reason(self):
        """The dispatcher must not work what bin/loop-state.py says only a person may unstick."""
        lifecycle_record(self.state, "CVE-2026-0004", status="parked")
        queue_item(self.state, "CVE-2026-0004")
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
        self.assertNotIn("CVE-2026-0004", [item["cve"] for item in order.items])
        self.assertIn("only a person unsticks it",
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


class Cadence(unittest.TestCase):
    """The scheduled lanes the dispatcher gained: SCHEDULED, last_run(), due() and --force-due.

    The change added this surface and asserted none of it. The two Order tests only filtered the new
    entries out of their old assertions, so an order that scheduled the wrong lane, or scheduled none,
    still passed - the shape friction item 46 named: a suite that is green because it checks nothing.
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
        self.record("friction", stamp(-7200))
        self.record("friction", stamp(-3600))
        self.assertEqual(DISPATCH.parse_stamp(stamp(-3600)), DISPATCH.last_run(self.state, "friction"))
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

    def test_schedule_entries_come_last_and_a_lane_not_due_is_reported_as_skipped(self):
        """The comment promises cadence lanes last; before this an order that put them first passed."""
        lifecycle_record(self.state, "CVE-2026-0001")
        self.record("friction", stamp(-60))
        with mock.patch.dict(os.environ, self.env):
            order = DISPATCH.work_order(repo=str(self.repo), state=str(self.state),
                                        consult_selector=False)
        self.assertEqual(["cve-worker", "publish-drift", "candidate-intake", "cve-triage"],
                         [item["lane"] for item in order.items])
        self.assertEqual(["working", "schedule", "schedule", "schedule"],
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
        self.assertIn("4 lane(s) are not in this checkout", why)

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
        self.assertEqual(report["work_order"][0]["cve"], "CVE-2026-0002")
        self.assertIn("queue position 1", report["work_order"][0]["reason"])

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


if __name__ == "__main__":
    unittest.main()
