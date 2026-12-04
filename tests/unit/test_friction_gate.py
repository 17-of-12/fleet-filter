"""Evidence before judgement: what a friction report has to carry to become work.

The failure this prevents is measured, not hypothetical: a required friction section produced reports in
45% of short dispatches and then a corpus of filler, so the loop must refuse a report that names no
defect it can check, and must not act on a one-off preference.
"""

import importlib.util
import os
import unittest
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/friction-gate.py, whose name is not a module identifier."""
    spec = importlib.util.spec_from_file_location("friction_gate",
                                                  os.path.join(ROOT, "bin", "friction-gate.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GATE = load()


def item(what, where="bin/thing.py:1", kind="tool"):
    """One friction report."""
    return {"id": 1, "what": what, "where": where, "kind": kind}


class Verdicts(unittest.TestCase):
    """The three answers: accept on evidence, reject on noise, defer until there is more."""

    def test_a_preference_is_rejected(self):
        """'It would be nicer if' is not a defect, however often it is filed."""
        decision, reason, _ = GATE.verdict(item("the error would be nicer with a hint", "bin/x.py:1"),
                                           Counter())
        self.assertEqual((decision, reason), ("reject", "preference"))

    def test_a_preference_with_a_demonstrable_failure_is_accepted(self):
        """The conjunction matters: a preference attached to a command that does nothing is a defect."""
        decision, _, why = GATE.verdict(
            item("wording is odd and the command exits 0 doing nothing", "bin/x.py:1"), Counter())
        self.assertEqual(decision, "accept")

    def test_a_report_naming_nothing_is_rejected(self):
        """Nothing to verify, nothing to change: it would cost a decision slot and buy nothing."""
        decision, reason, _ = GATE.verdict(item("this felt awkward to use", ""), Counter())
        self.assertEqual((decision, reason), ("reject", "unactionable"))

    def test_a_one_off_without_a_verifiable_failure_is_deferred_not_worked(self):
        """A deferral keeps the report pending, so a second sighting can turn it into an accepted defect."""
        decision, reason, _ = GATE.verdict(item("the runbook does not mention the flag", "docs/x.md:4"),
                                           Counter({"docs/x.md": 1}))
        self.assertEqual((decision, reason), ("defer", "low-evidence"))

    def test_a_second_sighting_is_accepted(self):
        """Repetition is the evidence this project can actually measure."""
        decision, _, why = GATE.verdict(item("the runbook does not mention the flag", "docs/x.md:4"),
                                        Counter({"docs/x.md": 2}))
        self.assertEqual(decision, "accept")
        self.assertIn("2 times", why)

    def test_a_gate_report_is_accepted_without_recurrence(self):
        """A check that cannot see its subject is checkable alone; a session can run it."""
        decision, _, _ = GATE.verdict(item("the gate reports pass while skipping every test", "bin/g.sh:1",
                                           kind="gate"), Counter())
        self.assertEqual(decision, "accept")


class FileWideClaims(unittest.TestCase):
    """The classes a person can check from the report alone."""

    def test_a_silent_success_is_verifiable(self):
        """The defect class this project rates highest: exit 0, nothing done."""
        self.assertIsNotNone(GATE.VERIFIABLE.search("the command exits 0 having done nothing"))

    def test_a_preference_alone_is_not(self):
        """The same sentence with no failure in it must not count as verifiable evidence."""
        self.assertIsNone(GATE.VERIFIABLE.search("the docs could be clearer about this"))


if __name__ == "__main__":
    unittest.main()
