"""The friction decision stage is a lane, not a person.

The first design needed a human to accept each report, and that is why the ledger grew instead of the
tree improving. These tests pin the replacement: recurrence is measurable evidence, pending items carry
it, and a decision lane can reopen a park the drain could not.
"""

import importlib.util
import os
import shutil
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


class Recurrence(unittest.TestCase):
    """What counts as the same pain twice."""

    def setUp(self):
        """A scratch ledger with three items, two of them on one path."""
        self.tmp = tempfile.mkdtemp()
        self.report = load("friction_report", "friction-report.py")
        ledger = self.report.ledger()
        ledger.add("review", "the exporter rewrites silently", "tool",
                   "bin/export-public.py:1", "", self.tmp)
        ledger.add("review", "the rewrite table is undocumented", "tool",
                   "bin/export-public.py:178", "", self.tmp)
        ledger.add("worker", "a different defect", "gate", "bin/digest.py:1", "", self.tmp)

    def tearDown(self):
        """Remove the scratch ledger."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_two_reports_on_one_path_are_recurring(self):
        """Word-based grouping found nothing; the path is what a fix touches."""
        rows = self.report.recurring(self.tmp, days=14)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 2)
        self.assertEqual(rows[0][2], "bin/export-public.py")

    def test_pending_items_carry_their_recurrence(self):
        """The decision needs the count beside the report, or a twice-reported defect reads as noise."""
        items = {i["id"]: i for i in self.report.pending(self.tmp)}
        self.assertEqual(items[1]["seen"], 2)
        self.assertEqual(items[3]["seen"], 1)

    def test_a_decided_item_leaves_the_pending_list(self):
        """Deciding is what removes an item from the decision queue; working it is a later stage."""
        ledger = self.report.ledger()
        ledger.decide(3, "reject", "not a defect", self.tmp)
        self.assertNotIn(3, [i["id"] for i in self.report.pending(self.tmp)])


class TheDecisionLane(unittest.TestCase):
    """The properties that make it a lane rather than a script somebody runs."""

    def test_it_is_budgeted_and_locked(self):
        """An unbudgeted lane is how the day's ceiling stopped being a ceiling once already."""
        script = read("bin", "friction-review.sh")
        self.assertIn("--kind friction-review --check", script)
        self.assertIn("flock -n 9", script)

    def test_it_reads_recurrence_before_deciding(self):
        """A one-off and a five-times report must not look the same to the decider."""
        self.assertIn("--recurring", read("bin", "friction-review.sh"))

    def test_reject_reasons_are_a_closed_set(self):
        """An off-list reason is not a decision; the parser refuses it and leaves the item pending."""
        script = read("bin", "friction-review.sh")
        for reason in ("already-fixed", "not-a-defect", "duplicate", "scope-call", "unactionable"):
            self.assertIn(reason, script)

    def test_it_is_wired_into_the_unit_and_the_installer(self):
        """A stage no timer runs is a script, and this lane exists because that kept happening."""
        self.assertIn("fleet-filter-friction-review",
                      read("systemd", "fleet-filter-friction.service"))
        registry = load("lane_registry_friction_review", "lane-registry.py")
        self.assertEqual(registry.install_pairs()["bin/friction-review.sh"],
                         "fleet-filter-friction-review")


if __name__ == "__main__":
    unittest.main()
