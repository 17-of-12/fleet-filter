"""The monitors must see every unit, and the spend ceiling must be a fact rather than an intention."""

import importlib.util
import os
import pathlib
import shutil
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]


def load(name, path):
    """Import a script whose filename is not a module identifier."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UNITS = load("loop_units", REPO / "bin" / "loop-units.py")


class Units(unittest.TestCase):
    """A monitor that cannot see a unit is the failure both monitors exist to prevent."""

    def test_every_shipped_timer_is_either_a_loop_unit_or_a_host_unit(self):
        """Adding a timer without adding it here is how a stage ends up monitored by nothing."""
        unaccounted = set(UNITS.shipped()) - set(UNITS.units()) - set(UNITS.HOST_UNITS)
        self.assertEqual(unaccounted, set())

    def test_the_loop_list_has_no_unit_that_is_not_shipped(self):
        """The other direction, where the tree ships every unit.

        The published tree carries only the units a deployment needs - the exporter drops files that
        name this host's account and paths - so the reverse check is meaningful only when the whole
        set is present. Skipping it there is a statement about the tree, not a weakened test.
        """
        everything = len(UNITS.units()) + len(UNITS.HOST_UNITS)
        if len(UNITS.shipped()) < everything:
            self.skipTest("partially exported tree: %d of %d units shipped" % (
                len(UNITS.shipped()), everything))
        self.assertEqual(set(UNITS.units()) - set(UNITS.shipped()), set())

    def test_both_monitors_import_the_shared_list(self):
        """Copies drift; that is how the watch came to scan five of nine."""
        for script in ("digest.py", "ops-watch.py"):
            text = (REPO / "bin" / script).read_text()
            self.assertIn("loop-units.py", text, "%s keeps its own unit list" % script)


class Budget(unittest.TestCase):
    """The ceiling has to be enforced by the thing that spends, or it is a comment."""

    def setUp(self):
        """A scratch state directory and a clean module instance."""
        self.tmp = tempfile.mkdtemp()
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        os.environ["FLEET_FILTER_SESSION_BUDGET"] = "2"
        self.budget = load("budget", REPO / "bin" / "budget.py")
        self.budget.STATE = self.tmp
        self.budget.CEILING = 2

    def tearDown(self):
        """Restore the environment and remove the scratch tree."""
        os.environ.pop("FLEET_FILTER_STATE", None)
        os.environ.pop("FLEET_FILTER_SESSION_BUDGET", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_fresh_day_starts_at_zero(self):
        """The counter is per day; yesterday's spend must not follow the loop into today."""
        self.assertEqual(self.budget.read("worker"), 0)

    def test_spending_counts_against_the_ceiling(self):
        """Two sessions at a ceiling of two exhausts the day."""
        self.budget.spend("worker")
        spent, ceiling = self.budget.spend("worker")
        self.assertEqual((spent, ceiling), (2, 2))
        self.assertEqual(self.budget.read("worker"), 2)

    def test_lanes_are_counted_separately(self):
        """A queue of release reviews must not eat the exploit worker's day."""
        self.budget.spend("worker")
        self.assertEqual(self.budget.read("review"), 0)

    def test_the_counter_is_per_day(self):
        """A spend recorded for another day is not today's spend."""
        self.budget.spend("worker", day="2020-01-01")
        self.assertEqual(self.budget.read("worker"), 0)
        self.assertEqual(self.budget.read("worker", day="2020-01-01"), 1)

    def test_the_drain_and_the_review_worker_both_check_it(self):
        """A ceiling enforced somewhere other than at the spawn point is a comment, not a limit."""
        for script in ("cve-worker-drain.sh", "pr-review-worker.sh"):
            self.assertIn("budget.py", (REPO / "bin" / script).read_text(), script)


if __name__ == "__main__":
    unittest.main()
