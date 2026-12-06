"""A friction report carries the failure it describes, and a lane cannot bury the ledger in reports.

The measured failure: one review lane filed 29 reports in a single minute and 85% of everything rejected
named something the tree had already fixed. Both are unchecked reporting, so both are checked here - the
reproduction runs when the report is filed, and a lane that fires reports faster than it hits walls is
stopped at the third.
"""

import importlib.util
import os
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "bin", "friction.py")


def scratch():
    """A scratch directory under the repository, created if the fresh checkout has no tmp/ yet."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def load():
    """Import the ledger module, so the tests exercise the code the CLI runs."""
    spec = importlib.util.spec_from_file_location("friction", BIN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FRICTION = load()


class Evidence(unittest.TestCase):
    """What a report has to prove at the moment it is filed."""

    def setUp(self):
        """A scratch ledger per test."""
        self.state = scratch()

    def test_a_passing_reproduction_is_refused(self):
        """Nothing failed, so there is nothing to report - the report would cost a decision slot."""
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the linter says pass", "tool", "bin/x.py:1", state=self.state,
                         repro="true")
        self.assertIn("exited 0", str(caught.exception))

    def test_a_failing_reproduction_is_recorded_with_its_exit(self):
        """The evidence travels with the report, so a later reader does not have to trust the prose."""
        item = FRICTION.add("worker", "the check cannot see its subject", "gate", "bin/x.py:1",
                            state=self.state, repro="exit 3")
        self.assertEqual(item["proof"]["exit"], 3)
        self.assertIn("repro", item["proof"])
        self.assertTrue(item["head"])


class Bursts(unittest.TestCase):
    """The cap that stops a lane filing its way through a session."""

    def setUp(self):
        """A scratch ledger and a lane name unique to this test."""
        self.state = scratch()
        self.lane = "burst-%d" % int(time.time() * 1000)

    def test_the_fourth_report_in_the_window_is_refused(self):
        """Three per two hours: a session that reports more is describing what it read."""
        for n in range(FRICTION.BURST_LIMIT):
            FRICTION.add(self.lane, "obstacle %d" % n, "tool", "bin/x.py:1", state=self.state)
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add(self.lane, "obstacle 4", "tool", "bin/x.py:1", state=self.state)
        self.assertIn("in the last two hours", str(caught.exception))

    def test_another_lane_is_not_affected(self):
        """The cap is per lane: a blocked worker must not silence the reviewer."""
        for n in range(FRICTION.BURST_LIMIT):
            FRICTION.add(self.lane, "obstacle %d" % n, "tool", "bin/x.py:1", state=self.state)
        item = FRICTION.add(self.lane + "-other", "a different wall", "gate", "bin/y.py:1",
                            state=self.state)
        self.assertEqual(item["lane"], self.lane + "-other")


if __name__ == "__main__":
    unittest.main()
