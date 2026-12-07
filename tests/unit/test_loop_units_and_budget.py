"""The monitors must see every unit, and the spend ceiling must be a fact rather than an intention."""

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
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


class BudgetCannotLook(unittest.TestCase):
    """G2: a counter that cannot be read is exit 2, not "zero spent".

    `read()` used to catch every error and return 0, so a corrupt, truncated or unreadable counter was
    indistinguishable from a fresh day: the lane was told the budget was free and the next session ran
    against a number nobody had measured. The three answers now have three exit codes, and the third is
    the one `bin/lane-preconditions.py` maps to CANNOT LOOK.
    """

    def setUp(self):
        """A scratch state directory and the counter path the module will read."""
        self.tmp = tempfile.mkdtemp()
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        os.environ["FLEET_FILTER_SESSION_BUDGET"] = "2"
        self.addCleanup(self.restore)
        self.budget = load("budget_cannot_look", REPO / "bin" / "budget.py")
        self.budget.STATE = self.tmp
        self.budget.CEILING = 2
        self.counter = pathlib.Path(self.tmp) / "budget" / (self.day() + "-worker.json")

    def restore(self):
        """Put the environment back and remove the scratch tree."""
        os.environ.pop("FLEET_FILTER_STATE", None)
        os.environ.pop("FLEET_FILTER_SESSION_BUDGET", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def day(self):
        """Today's UTC date, as bin/budget.py names the counter file."""
        return self.budget.datetime.datetime.now(
            self.budget.datetime.timezone.utc).strftime("%Y-%m-%d")

    def write_counter(self, text):
        """Write a counter file at the path the module reads, corrupt content included."""
        self.counter.parent.mkdir(parents=True, exist_ok=True)
        self.counter.write_text(text)
        return self.counter

    def cli(self, *argv):
        """Run bin/budget.py as a command, with this test's state directory and ceiling."""
        environment = dict(os.environ, FLEET_FILTER_STATE=self.tmp, FLEET_FILTER_SESSION_BUDGET="2")
        return subprocess.run([sys.executable, str(REPO / "bin" / "budget.py"), "--kind", "worker"]
                              + list(argv), capture_output=True, text=True, env=environment)

    def test_a_missing_counter_is_zero_and_exits_available(self):
        """A lane that has not run today has written no file; that is not an unreadable counter."""
        self.assertEqual(self.budget.read("worker"), 0)
        check = self.cli("--check")
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_a_counter_that_holds_no_number_raises_instead_of_reading_as_zero(self):
        """The class of failure the old `except (OSError, ValueError): return 0` swallowed."""
        self.write_counter("{\"spent\": \"a lot\"}")
        with self.assertRaises(self.budget.Unreadable):
            self.budget.read("worker")

    def test_an_unparseable_counter_exits_two_from_check(self):
        """Exit 2 is the contract's CANNOT LOOK, and the only answer that is not a verdict."""
        self.write_counter("{\"spent\": 1")  # a counter caught mid-write
        check = self.cli("--check")
        self.assertEqual(check.returncode, 2, check.stdout + check.stderr)
        self.assertIn("cannot read the counter", check.stderr)

    def test_spend_refuses_to_overwrite_a_counter_it_could_not_read(self):
        """Writing over it would reset the day's total to 1 and hand the lane a fresh budget."""
        self.write_counter("not json at all\n")
        spent = self.cli("--spend")
        self.assertEqual(spent.returncode, 2, spent.stdout + spent.stderr)
        self.assertEqual(self.counter.read_text(), "not json at all\n")

    def test_a_spent_counter_exits_one_and_an_available_one_exits_zero(self):
        """The two answers that existed before keep their codes, so no caller is renumbered."""
        self.write_counter(json.dumps({"spent": 1, "ceiling": 2}))
        self.assertEqual(self.cli("--check").returncode, 0)
        self.write_counter(json.dumps({"spent": 2, "ceiling": 2}))
        self.assertEqual(self.cli("--check").returncode, 1)


if __name__ == "__main__":
    unittest.main()
