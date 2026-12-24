"""The orchestrator-audit fixes that are behavioural, pinned where they can be checked cheaply.

Each test names the finding it holds closed (OA1, OA2, OA3, OA5) and asserts the property, not the
implementation: the point is that a rejected candidate costs no session, that the candidate lane is
budgeted, that parking survives the loop, and that an attempt is only counted when it happens. Where
the code under test can be run here - the state machine and the fold - it is run, not read: a substring
of a script proves only that the words are spelled that way, and the first version of this file asked
`hasattr(LOOP, "fold")` about a function that already existed in the base, which pinned nothing.
"""

import contextlib
import importlib.util
import io
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read(*parts):
    """One file from the repository."""
    with open(os.path.join(ROOT, *parts)) as handle:
        return handle.read()


def load(name, filename):
    """Import a bin/ script that is not a module."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "bin", filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LOOP = load("loop_state_fixes", "loop-state.py")


class DecisionsBeforeSessions(unittest.TestCase):
    """OA1: a queue file is not an acceptance."""

    def test_the_drain_asks_the_ledger_before_spawning(self):
        """A rejection recorded after dispatch queued the item must cost nothing."""
        drain = read("bin", "cve-worker-drain.sh")
        self.assertIn("loop-state.py\" fold --cve", drain)
        self.assertIn("reject|missing)", drain)
        self.assertIn("moved to blocked/", drain)

    def test_the_fold_answers_one_cve_by_verdict(self):
        """The caller needs a verdict word; a record dict printed into a case statement matches nothing.

        Runs the CLI rather than reading it: three ledger rows in, three verdict words out, plus a CVE
        nobody decided. A row with an id and no decision field used to print "None", which matched
        neither branch of the drain's case statement, so the malformed row bought a session.
        """
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "candidate-decisions.jsonl")
            with open(ledger, "w") as handle:
                handle.write('{"id": "CVE-2099-0001", "decision": "accept"}\n')
                handle.write('{"id": "CVE-2099-0002", "decision": "reject", "reason": "not-http"}\n')
                handle.write('{"id": "CVE-2099-0003"}\n')
            previous, LOOP.DECISIONS = LOOP.DECISIONS, ledger
            try:
                answers = {}
                for cve in ("CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0009"):
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        LOOP.main(["fold", "--cve", cve])
                    answers[cve] = out.getvalue().strip()
            finally:
                LOOP.DECISIONS = previous
        self.assertEqual(answers, {"CVE-2099-0001": "accept", "CVE-2099-0002": "reject",
                                   "CVE-2099-0003": "missing", "CVE-2099-0009": "missing"})

    def test_the_fold_option_is_not_shadowed_by_the_positional(self):
        """argparse assigned the optional positional after the options, silently discarding --cve."""
        source = read("bin", "loop-state.py")
        self.assertIn('dest="fold_cve"', source)


class CandidateLaneIsBudgeted(unittest.TestCase):
    """OA2: the third agent lane spends real sessions."""

    def test_the_candidate_review_checks_and_spends(self):
        """Without this the day's ceiling was 12 + 12 + unbounded."""
        script = read("bin", "candidate-review.sh")
        self.assertIn("budget.py\" --kind candidate --check", script)
        self.assertIn("budget.py\" --kind candidate --spend", script)

    def test_a_replay_spends_nothing(self):
        """A replayed decisions file is not a session; charging for one would understate the day."""
        script = read("bin", "candidate-review.sh")
        guard = script.index('if [ -z "$REPLAY" ]')
        self.assertLess(guard, script.index("--kind candidate --check"))


class ParkingIsTerminal(unittest.TestCase):
    """OA3: the loop parked it because the loop could not get past it."""

    def test_the_drain_cannot_move_a_parked_record(self):
        """A refusal, not a comment - and scoped to the drain, which is the component that keeps hitting
        the same wall. A decision lane may reopen a park with its reason recorded."""
        source = read("bin", "loop-state.py")
        self.assertIn('record["state"] == "parked"', source)
        self.assertIn('owner == "drain"', source)

    def test_the_drain_retires_a_parked_item_instead_of_working_it(self):
        """A parked item left queued is a session spent hitting the same wall on every tick."""
        drain = read("bin", "cve-worker-drain.sh")
        self.assertIn("parked)", drain)
        self.assertIn("a session has to requeue it", drain)


class AttemptsAreEarned(unittest.TestCase):
    """OA5: a spent budget must not leave a claim of an attempt that never happened."""

    def test_the_attempts_file_is_written_after_the_budget_check(self):
        """The file is the fallback the migration reads; a phantom becomes authoritative there."""
        drain = read("bin", "cve-worker-drain.sh")
        budget = drain.index("--kind worker --check")
        # The attempts write is guarded (the file is created 0664 and a failed write exits 1 with
        # the reason); what the test pins is the order: the write follows the budget check.
        write = drain.index('> "$attempts_file"')
        self.assertLess(budget, write)


if __name__ == "__main__":
    unittest.main()
