"""The intake selector: what is new, what is decided, and what has stopped answering.

The defect these cases pin: a candidate whose review produced `missing` - the session never
answered - was re-offered on every hourly run, and each offering is a fresh review session.
`missing` is not a decision (accept and reject are), but it is not free either: after three
consecutive misses the candidate is blocked with a recorded reason in the shared decision
ledger, which is what keeps every later run - and the other intake path - from offering it,
until a session re-reviews the candidate.

The cases drive the real bin/candidate-intake.sh against a scratch state root: a triage window
with one KEV-listed candidate, and a ledger the selector folds the way production does.
"""

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "bin" / "candidate-intake.sh"
CVE = "CVE-2099-0101"

# The candidate stream, read the way every reader reads it. The intake's block row goes to the journal,
# so reading the ledger file back would assert on a file the writer no longer opens.
_SPEC = importlib.util.spec_from_file_location("intake_journal", REPO / "bin" / "journal.py")
JOURNAL = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(JOURNAL)

# One KEV-listed candidate: the exploitation signal that puts a row in the window's queue.
NVD = {"vulnerabilities": [{"cve": {"id": CVE,
                                     "descriptions": [{"value": "Web command injection."}]}}]}
KEV = {"vulnerabilities": [{"cveID": CVE}]}


def scratch():
    """A scratch directory on the repository's disk: /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return pathlib.Path(tempfile.mkdtemp(dir=base))


class Intake(unittest.TestCase):
    """A triage window with one candidate, reviewed against a scratch state root."""

    def setUp(self):
        """The window, the state root, and the ledger the intake folds."""
        self.work = scratch()
        self.addCleanup(shutil.rmtree, str(self.work), True)
        self.state = self.work / "state"
        raw = self.state / "triage" / "2026-12-06" / "raw"
        raw.mkdir(parents=True)
        (raw / "nvd.json").write_text(json.dumps(NVD))
        (raw / "kev.json").write_text(json.dumps(KEV))
        self.decisions = self.state / "candidate-decisions.jsonl"

    def ledger(self, decisions):
        """One row per decision, in the shape the review writes."""
        rows = []
        for decision, reason in decisions:
            rows.append(json.dumps({"id": CVE, "decision": decision, "reason": reason,
                                    "why": "recorded by the test", "at": "2026-12-06T00:00:00Z"}))
        self.decisions.write_text("\n".join(rows) + ("\n" if rows else ""))

    def run_intake(self, *argv):
        """Run bin/candidate-intake.sh against the scratch state root."""
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin",
               "FLEET_FILTER_REPO": str(REPO), "FLEET_FILTER_STATE": str(self.state)}
        return subprocess.run(["bash", str(SCRIPT)] + list(argv), capture_output=True, text=True,
                              env=env, timeout=120, cwd=str(REPO))

    def rows(self):
        """The decision rows a reader gets, through the journal's dual read."""
        return JOURNAL.rows("candidate", state=str(self.state), old_path=str(self.decisions))

    def test_three_consecutive_missing_verdicts_block_the_candidate(self):
        """The cap is three: the offering that would be the fourth is the one the fix refuses to make."""
        self.ledger([("missing", ""), ("missing", ""), ("missing", "")])
        result = self.run_intake("--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 candidate(s), 0 new, 1 blocked", result.stdout)
        self.assertNotIn("would review", result.stdout)

    def test_two_missing_verdicts_still_get_a_review(self):
        """The cap is three, not two: below it the candidate is offered as before."""
        self.ledger([("missing", ""), ("missing", "")])
        result = self.run_intake("--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 candidate(s), 1 new, 0 blocked", result.stdout)
        self.assertIn("would review 1 candidate(s)", result.stdout)

    def test_blocking_records_the_reason_in_the_shared_ledger(self):
        """The block is a record, not a mood: the ledger carries the reason a session can act on."""
        self.ledger([("missing", ""), ("missing", ""), ("missing", "")])
        result = self.run_intake()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        blocked = [r for r in self.rows()
                   if r["decision"] == "reject" and r.get("by") == "candidate-intake"]
        self.assertEqual(len(blocked), 1, "the blocked reason was not recorded: %s" % result.stdout)
        self.assertIn("no decision", blocked[0]["why"])
        # A retraction re-offers the candidate, because the streak reset with it. It is appended the way
        # the shipped writer appends one - as a live row, newer than the block row it undoes - and not by
        # rewriting the old file, which is frozen history the moment the journal holds the decision.
        JOURNAL.append("candidate", {"id": CVE, "decision": "retracted", "reason": "",
                                     "why": "re-review requested",
                                     "at": "2026-12-07T00:00:00Z"},
                       state=str(self.state),
                       old_path=str(self.decisions))
        again = self.run_intake("--dry-run")
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        self.assertIn("would review 1 candidate(s)", again.stdout)

    def test_a_block_is_not_rewritten_on_every_run(self):
        """The block writes one row; a run that saw it folded as reject must not append another."""
        self.ledger([("missing", ""), ("missing", ""), ("missing", "")])
        self.assertEqual(self.run_intake().returncode, 0)
        again = self.run_intake()
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        blocked = [r for r in self.rows() if r.get("by") == "candidate-intake"]
        self.assertEqual(len(blocked), 1, "the block was recorded twice")

    def test_accept_and_reject_stay_decided(self):
        """The cap counts missing rows only: a real verdict is settled and never re-offered."""
        for verdict, reason in (("accept", ""), ("reject", "needs-authentication")):
            self.ledger([(verdict, reason)])
            result = self.run_intake("--dry-run")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("1 candidate(s), 0 new, 0 blocked", result.stdout)
            self.assertNotIn("would review", result.stdout)

    def test_a_missing_streak_broken_by_a_verdict_starts_over(self):
        """Consecutive means consecutive: a verdict in between resets the count.

        Two misses, a reject, two more misses: the streak is two, not five, so the candidate is
        offered again even though the ledger holds four missing rows in total.
        """
        self.ledger([("missing", ""), ("missing", ""), ("reject", "local-only"),
                     ("missing", ""), ("missing", "")])
        result = self.run_intake("--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 candidate(s), 1 new, 0 blocked", result.stdout)
        self.assertIn("would review 1 candidate(s)", result.stdout)


if __name__ == "__main__":
    unittest.main()
