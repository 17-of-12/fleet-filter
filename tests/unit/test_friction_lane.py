"""The friction work lane: accepted items become work, and work is closed by the ledger, not by a claim.

The channel recorded obstacles and the digest surfaced them, and then a person did the fixing. This lane
is the missing actuator: dispatch writes a queue file per accepted item, the worker spends one budgeted
session on the oldest, and an item is closed only when the ledger says so.
"""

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


if __name__ == "__main__":
    unittest.main()
