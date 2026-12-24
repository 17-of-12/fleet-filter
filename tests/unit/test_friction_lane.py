"""The friction work lane: accepted items become work, and work is closed by the ledger, not by a claim.

The channel recorded obstacles and the digest surfaced them, and then a person did the fixing. This lane
is the missing actuator: dispatch writes a queue file per accepted item, the worker spends one budgeted
session on the oldest, and an item is closed only when the ledger says so.
"""

import fcntl
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name, filename):
    """Import a bin/ script that is not a module."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "bin", filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read(*parts):
    """One file from the repository."""
    with open(os.path.join(ROOT, *parts)) as handle:
        return handle.read()


class Dispatch(unittest.TestCase):
    """Which items become work, and which are already spoken for."""

    def setUp(self):
        """A scratch state directory holding one ledger for the imported module to fold."""
        self.tmp = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.tmp, "lifecycle"), exist_ok=True)
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        self.dispatch = load("friction_dispatch", "friction-dispatch.py")
        self.ledger = self.dispatch.friction()
        self.queue = os.path.join(self.tmp, "friction-queue")

    def tearDown(self):
        """Restore the environment and remove the scratch tree."""
        os.environ.pop("FLEET_FILTER_STATE", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def accepted(self, item_id, what="a defect"):
        """Record one accepted item."""
        self.ledger.add("worker", what, "tool", "bin/x.py:1", "", self.tmp)
        self.ledger.decide(item_id, "accept", "worth fixing", self.tmp)

    def test_an_accepted_item_becomes_a_work_item(self):
        """The report and the definition of done travel together, so the session cannot satisfy one."""
        self.accepted(1)
        written = self.dispatch.dispatch(self.queue)
        self.assertEqual(written, [1])
        item = json.load(open(os.path.join(self.queue, "friction-1.json")))
        self.assertEqual(item["id"], "friction-1")
        self.assertIn("gate is green", item["definition_of_done"])
        self.assertEqual(item["what"], "a defect")

    def test_an_undecided_item_is_not_work(self):
        """A report nobody has accepted is a report, not a task; that is the adjudication step."""
        self.ledger.add("worker", "undecided", "tool", "", "", self.tmp)
        self.assertEqual(self.dispatch.dispatch(self.queue), [])

    def test_a_rejected_item_is_not_work(self):
        """Rejection is a decision about the environment, and the lane must honour it."""
        self.ledger.add("worker", "rejected", "tool", "", "", self.tmp)
        self.ledger.decide(1, "reject", "the prompt was unclear, not the code", self.tmp)
        self.assertEqual(self.dispatch.dispatch(self.queue), [])

    def test_dispatch_is_idempotent(self):
        """Two timer ticks must not queue the same item twice."""
        self.accepted(1)
        self.dispatch.dispatch(self.queue)
        self.assertEqual(self.dispatch.dispatch(self.queue), [])

    def test_a_closed_item_is_not_requeued(self):
        """Work that is done stays done, whatever the tick count."""
        self.accepted(1)
        self.dispatch.dispatch(self.queue)
        self.ledger.action(1, "done", "abc1234", self.tmp)
        os.unlink(os.path.join(self.queue, "friction-1.json"))
        self.assertEqual(self.dispatch.dispatch(self.queue), [])


class TheLane(unittest.TestCase):
    """The parts of the worker that can be checked without spending a session."""

    def test_the_worker_is_budgeted_and_locked(self):
        """An unbudgeted lane is how the day's ceiling stopped being a ceiling before."""
        script = read("bin", "friction-worker.sh")
        self.assertIn("--kind friction --check", script)
        self.assertIn("--kind friction --spend", script)
        self.assertIn("flock -n 9", script)

    def test_the_worker_closes_only_on_the_ledgers_word(self):
        """An agent's report is not a fix; the fold is what the next dispatch reads.

        The first version grepped the printed decision column, which says 'accept', so a session that
        correctly recorded `done` had it overwritten with `attempt` and the item reopened.
        """
        script = read("bin", "friction-worker.sh")
        self.assertIn('status "$FRICTION_ID"', script)
        self.assertIn('= "done"', script)
        self.assertIn("--what attempt", script)

    def test_the_prompt_forbids_weakening_the_gate(self):
        """The cheapest way to close an item is to weaken what found it."""
        script = read("bin", "friction-worker.sh")
        self.assertIn("Do not weaken a gate or a test", script)

    def test_the_units_are_installed_and_watched(self):
        """A lane no timer starts and no monitor counts is a script, not a lane."""
        units = load("loop_units_friction", "loop-units.py")
        self.assertIn(("fleet-filter-friction.timer", "fleet-filter-friction.service"), units.TIMERS)
        registry = units.registry()
        self.assertEqual(registry.install_pairs()["bin/friction-worker.sh"],
                         "fleet-filter-friction-worker")
        self.assertTrue(os.path.exists(os.path.join(ROOT, "systemd", "fleet-filter-friction.timer")))


class TheDirtyCheck(unittest.TestCase):
    """The refusal that decides whether a session starts must not kill the worker instead.

    `grep` exits 1 when it selects nothing, and each half of the check is an assignment from a pipeline
    under `set -e -o pipefail`. On 2026-12-13 a clean tree made the worker exit 1 in zero seconds with
    no message, so a stray file it was supposed to ignore instead stopped the lane for two hours.
    """

    def setUp(self):
        """A throwaway repository with a tracked file, a stub ledger, and a queue directory."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "bin"))
        self.write_ledger_stub()
        self.git("init", "-q")
        self.git("add", "bin/friction.py")
        self.git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init")
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(os.path.join(self.state, "friction-queue"))

    def write_ledger_stub(self):
        """A ledger with nothing to say, so the dirty check is the last thing that can fail."""
        path = os.path.join(self.repo, "bin", "friction.py")
        with open(path, "w") as handle:
            handle.write("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        os.chmod(path, 0o755)

    def git(self, *args):
        """Run git in the throwaway repository."""
        return subprocess.run(["git", "-C", self.repo] + list(args), capture_output=True, text=True)

    def run_worker(self):
        """The worker in dry-run against the throwaway repository, returning the finished process."""
        env = dict(os.environ)
        env.update({"FLEET_FILTER_REPO": self.repo, "FLEET_FILTER_STATE": self.state,
                    "FLEET_FILTER_FRICTION_QUEUE": os.path.join(self.state, "friction-queue"),
                    "FLEET_FILTER_FRICTION_LOCK": os.path.join(self.tmp, "friction.lock")})
        return subprocess.run(["bash", os.path.join(ROOT, "bin", "friction-worker.sh"), "--dry-run"],
                              capture_output=True, text=True, env=env)

    def test_a_clean_tree_exits_cleanly(self):
        """Nothing to refuse: the worker reaches its own empty-queue answer, not a silent exit 1."""
        done = self.run_worker()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("friction queue is empty", done.stdout)

    def test_a_stray_at_the_root_is_named_and_ignored(self):
        """An untracked file with no directory is foreign junk and must not stop the lane."""
        with open(os.path.join(self.repo, "sys"), "w") as handle:
            handle.write("%!PS-Adobe-3.0\n")
        done = self.run_worker()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ignoring untracked file", done.stderr)
        self.assertIn("? sys", done.stderr)

    def test_a_modified_tracked_file_still_refuses_and_says_what(self):
        """In-flight work from another session is the case the refusal exists for."""
        with open(os.path.join(self.repo, "bin", "friction.py"), "a") as handle:
            handle.write("# another session\n")
        done = self.run_worker()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("uncommitted work", done.stderr)
        self.assertIn("bin/friction.py", done.stderr)


class TheSharedSessionLock(unittest.TestCase):
    """The shared-checkout lock is held before the item is selected, counted, or budgeted.

    The old order took the lock at session launch, so every tick that found a repair session already
    in the checkout left an attempt recorded and a budget spent for work that never started, and the
    queue aged while the lane reported a skip (friction-219, 2026-12-24). The lock now sits after the
    dirty-tree check, and a busy lock is a skip that writes nothing.
    """

    def setUp(self):
        """A throwaway repository with a stub ledger, one queued item, and a scratch state."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "bin"))
        with open(os.path.join(self.repo, "bin", "friction.py"), "w") as handle:
            handle.write("#!/usr/bin/env python3\nimport sys\nprint('1 tool a defect')\nsys.exit(0)\n")
        os.chmod(os.path.join(self.repo, "bin", "friction.py"), 0o755)
        # A passing budget stub: without it the worker's budget check fails before any attempt
        # write is reachable, so a moved-write regression could not fail this test for its name.
        with open(os.path.join(self.repo, "bin", "budget.py"), "w") as handle:
            handle.write("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        os.chmod(os.path.join(self.repo, "bin", "budget.py"), 0o755)
        self.git("init", "-q")
        self.git("add", "bin/friction.py", "bin/budget.py")
        self.git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init")
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(os.path.join(self.state, "friction-queue"))
        with open(os.path.join(self.state, "friction-queue", "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "what": "a defect"}, handle)

    def git(self, *args):
        """Run git in the throwaway repository."""
        return subprocess.run(["git", "-C", self.repo] + list(args), capture_output=True, text=True)

    def run_worker(self):
        """The worker for real against the throwaway repository; no dry run, so every write the
        old order made before the lock point is reachable in this test."""
        env = dict(os.environ)
        env.update({"FLEET_FILTER_REPO": self.repo, "FLEET_FILTER_STATE": self.state,
                    "FLEET_FILTER_FRICTION_QUEUE": os.path.join(self.state, "friction-queue"),
                    "FLEET_FILTER_FRICTION_LOCK": os.path.join(self.tmp, "friction.lock")})
        return subprocess.run(["bash", os.path.join(ROOT, "bin", "friction-worker.sh")],
                              capture_output=True, text=True, env=env)

    def test_a_held_shared_lock_skips_before_attempts_or_budget(self):
        """A busy shared lock is a clean skip: no attempt counted, no budget spent, exit 0."""
        handle = open(os.path.join(self.state, "shared-session.lock"), "a+")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            done = self.run_worker()
        finally:
            handle.close()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("a shared-checkout session is already running", done.stderr)
        attempts = os.path.join(self.state, "friction-queue", "friction-1.attempts")
        self.assertFalse(os.path.exists(attempts),
                         "a skipped tick recorded an attempt for a session that never started")
        self.assertFalse(os.path.isdir(os.path.join(self.state, "budget")),
                         "a skipped tick touched the budget it never spent")

    def test_the_workers_children_do_not_hold_the_lane_locks(self):
        """The session and its watchdog are children with hours to run, and an inherited lock fd
        holds the lock long after this worker exits: the orphaned watchdog that kept the shared lock
        and the dispatch pipe open after its session died stalled every other lane (friction-219).
        Both children must get the lane's lock fds closed, and the watchdog's stdio redirected."""
        script = read("bin", "friction-worker.sh").replace("\\\n", " ")
        session_line = [line for line in script.splitlines()
                        if line.lstrip().startswith("( cd \"$REPO\" && stdbuf")]
        self.assertEqual(len(session_line), 1)
        self.assertIn("8>&- 9>&-", session_line[0], "the session child inherits the lane's locks")
        watchdog_line = [line for line in script.splitlines()
                         if "stall-watch.sh" in line and line.strip().startswith("PI_HOME=")]
        self.assertEqual(len(watchdog_line), 1)
        self.assertIn("</dev/null >/dev/null 2>&1", watchdog_line[0])
        self.assertIn("8>&- 9>&-", watchdog_line[0])


class TheReviewSharedSessionLock(unittest.TestCase):
    """The review lane asks for the shared-checkout lock before preflight, budget, or session.

    A release review edits the same checkout a friction fix or a repair session may hold. The lock
    must cost nothing when it is busy: no preflight, no review budget, no session - just a skip.
    """

    def setUp(self):
        """A throwaway repository whose stubs prove how far the worker got."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "bin"))
        def write_tool(name, body):
            """One stub tool in the throwaway repository's bin/, executable."""
            path = os.path.join(self.repo, "bin", name)
            with open(path, "w") as handle:
                handle.write(body)
            os.chmod(path, 0o755)
        write_tool("lane-preconditions.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
        write_tool("prs-needing-review.py", "#!/usr/bin/env python3\nprint('42 agent')\n")
        write_tool("repo-python.sh", "repo_python() { command -v python3; }\n")
        write_tool("pi-preflight.sh",
                   "#!/bin/sh\ntouch \"${FLEET_FILTER_TEST_PREFLIGHT:-}\"\nexit 0\n")
        write_tool("budget.py",
                   "#!/usr/bin/env python3\nimport os, sys\n"
                   "p = os.environ.get('FLEET_FILTER_TEST_BUDGET')\n"
                   "if p: open(p, 'a').close()\nsys.exit(0)\n")
        self.state = os.path.join(self.tmp, "state")
        os.makedirs(self.state)
        self.preflight_marker = os.path.join(self.tmp, "preflight-ran")
        self.budget_marker = os.path.join(self.tmp, "budget-ran")

    def run_worker(self):
        """The worker for real against the stubs: selection reaches the agent path and stops there."""
        env = dict(os.environ)
        env.update({"FLEET_FILTER_REPO": self.repo, "FLEET_FILTER_STATE": self.state,
                    "FLEET_FILTER_PR_LOCK": os.path.join(self.tmp, "pr.lock"),
                    "FLEET_FILTER_TEST_PREFLIGHT": self.preflight_marker,
                    "FLEET_FILTER_TEST_BUDGET": self.budget_marker})
        return subprocess.run(["bash", os.path.join(ROOT, "bin", "pr-review-worker.sh")],
                              capture_output=True, text=True, env=env)

    def test_a_held_shared_lock_skips_before_preflight_or_budget(self):
        """The selector picked an agent-mode pull request, then the busy lock stopped it: no
        preflight ran, no review budget was spent, and the skip is a clean exit."""
        handle = open(os.path.join(self.state, "shared-session.lock"), "a+")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            done = self.run_worker()
        finally:
            handle.close()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("pull request #42: agent", done.stderr)
        self.assertIn("a shared-checkout session is already running", done.stderr)
        self.assertFalse(os.path.exists(self.preflight_marker),
                         "a skipped pass ran the agent preflight it never needed")
        self.assertFalse(os.path.exists(self.budget_marker),
                         "a skipped pass spent review budget for a session that never started")

    def test_the_review_sessions_children_do_not_hold_the_lane_locks(self):
        """Same inheritance as the friction lane: the review session and its watchdog must not
        carry the lane's lock fds into their children."""
        script = read("bin", "pr-review-worker.sh").replace("\\\n", " ")
        session_line = [line for line in script.splitlines()
                        if line.lstrip().startswith("( cd \"$REPO\" && stdbuf")]
        self.assertEqual(len(session_line), 1)
        self.assertIn("8>&- 9>&-", session_line[0])
        watchdog_line = [line for line in script.splitlines()
                         if "stall-watch.sh" in line and line.strip().startswith("PI_HOME=")]
        self.assertEqual(len(watchdog_line), 1)
        self.assertIn("</dev/null >/dev/null 2>&1", watchdog_line[0])
        self.assertIn("8>&- 9>&-", watchdog_line[0])


if __name__ == "__main__":
    unittest.main()
