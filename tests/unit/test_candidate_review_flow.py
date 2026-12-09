"""The candidate-review stage, driven end to end with recorded decisions instead of an agent.

This is the chain from candidate json to work queue: the part where a judgement becomes a queued
session, and the part that was only ever exercised by hand on live candidates.
"""

import importlib.util
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "bin" / "candidate-review.sh"

# The candidate stream, read the way every reader reads it: the old ledger while it exists, the journal
# once it does not. The review's verdicts go to the journal, so a test that read the ledger file back
# would assert on a file the writer no longer opens.
_SPEC = importlib.util.spec_from_file_location("flow_journal", REPO / "bin" / "journal.py")
JOURNAL = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(JOURNAL)

CANDIDATES = {"queue": [
    {"id": "CVE-2099-0001", "product": "drupal/drupal", "kev": True, "epss": 0.5,
     "description": "Missing authentication for a critical function"},
    {"id": "CVE-2099-0002", "product": "n-able/mail_assure", "kev": True, "epss": 0.02,
     "description": "Authenticated API user can redirect an LDAP sync"},
]}

DECISIONS = [
    {"id": "CVE-2099-0001", "decision": "accept", "reason": "",
     "why": "install.php is reachable unauthenticated at a fixed URI"},
    {"id": "CVE-2099-0002", "decision": "reject", "reason": "needs-authentication",
     "why": "PR:H; the proxy cannot tell an API user from an authorised one"},
]


class Flow(unittest.TestCase):
    """Accepted candidates become queue items; rejected ones never do."""

    def setUp(self):
        """A scratch queue, ledger, state root and log, so nothing touches the real work queue."""
        base = REPO / "tmp"
        base.mkdir(exist_ok=True)
        self.tmp = pathlib.Path(tempfile.mkdtemp(dir=str(base)))
        self.state = self.tmp / "state"
        self.queue = self.tmp / "workqueue"
        self.queue.mkdir()
        self.decisions = self.tmp / "decisions.jsonl"
        self.ledger = self.tmp / "ledger.jsonl"
        self.candidates = self.tmp / "candidates.json"
        self.candidates.write_text(json.dumps(CANDIDATES))
        self.replay = self.tmp / "replay.jsonl"
        self.replay.write_text("\n".join(json.dumps(d) for d in DECISIONS) + "\n")

    def tearDown(self):
        """Remove the scratch tree."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rows(self):
        """The verdicts a reader gets, through the journal's dual read."""
        return JOURNAL.rows("candidate", state=str(self.state), old_path=str(self.ledger))

    def run_script(self):
        """Run the review stage with the recorded decisions, and fail loudly if it did not run.

        Asserting the exit status here is the difference between testing the stage and testing that a
        file is absent: a script that dies before it writes anything also leaves the queue empty, and
        would have passed every absence-only assertion forever.
        """
        result = subprocess.run(
            ["bash", str(SCRIPT), str(self.candidates), "--replay", str(self.replay)],
            capture_output=True, text=True, env={
                "PATH": "/usr/bin:/bin", "FLEET_FILTER_REPO": str(REPO),
                "FLEET_FILTER_STATE": str(self.state),
                "FLEET_FILTER_QUEUE": str(self.queue),
                "FLEET_FILTER_DECISIONS": str(self.ledger),
                "FLEET_FILTER_REVIEW_LOG": str(self.tmp / "logs"),
            }, timeout=120)
        self.assertEqual(result.returncode, 0,
                         msg="candidate-review.sh exited %s:\n%s" % (result.returncode, result.stderr))
        return result

    def test_an_accepted_candidate_becomes_a_queue_item_the_worker_can_read(self):
        """A missing key makes the worker prompt fail at json.load, so the shape is a contract."""
        self.run_script()
        item = json.loads((self.queue / "CVE-2099-0001.json").read_text())
        for field in ("cve", "product", "kev", "epss", "definition_of_done"):
            self.assertIn(field, item)
        self.assertEqual(item["cve"], "CVE-2099-0001")
        self.assertIn("install.php", item["decision"])

    def test_a_rejected_candidate_does_not_reach_the_queue(self):
        """Rejecting is a decision, and the whole point is that no session starts."""
        self.run_script()
        self.assertFalse((self.queue / "CVE-2099-0002.json").exists())

    def test_both_outcomes_are_recorded_with_their_reason(self):
        """A rejection with no reason is an opinion; the ledger has to carry the category."""
        self.run_script()
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        rejected = next(r for r in rows if r["id"] == "CVE-2099-0002")
        self.assertEqual(rejected["reason"], "needs-authentication")
        self.assertTrue(rejected["at"])
        self.assertFalse(self.ledger.exists(),
                         "the review still appended to the old candidate ledger")

    def test_an_unanswered_candidate_is_recorded_as_missing_not_accepted(self):
        """Silence must not start work: a candidate the review did not decide is not queued."""
        self.replay.write_text(json.dumps(DECISIONS[1]) + "\n")
        self.run_script()
        self.assertFalse((self.queue / "CVE-2099-0001.json").exists())
        rows = self.rows()
        self.assertEqual(next(r for r in rows if r["id"] == "CVE-2099-0001")["decision"], "missing")

    def test_a_non_default_state_root_receives_the_review_outputs(self):
        """The producer (bin/candidate-intake.sh) derives its paths from $FLEET_FILTER_STATE; the
        review must, or on any non-default state root the intake folds a journal the review never
        wrote - and a scratch run logged its transcripts into the live state directory."""
        result = subprocess.run(
            ["bash", str(SCRIPT), str(self.candidates), "--replay", str(self.replay)],
            capture_output=True, text=True, env={
                "PATH": "/usr/bin:/bin", "FLEET_FILTER_REPO": str(REPO),
                "FLEET_FILTER_STATE": str(self.tmp),
            }, timeout=120)
        self.assertEqual(result.returncode, 0,
                         msg="candidate-review.sh exited %s:\n%s" % (result.returncode, result.stderr))
        # The journal is the state root's, and the ledger file - the stream's old file - is not written.
        self.assertTrue((self.tmp / "journal.jsonl").exists(),
                        "the verdicts are not in the state root the run was given")
        self.assertFalse((self.tmp / "candidate-decisions.jsonl").exists(),
                         "the review wrote the ledger file instead of the journal")
        rows = JOURNAL.rows("candidate", state=str(self.tmp))
        self.assertEqual(2, len(rows), "the replay's decisions did not land in the state root")
        self.assertTrue((self.tmp / "workqueue" / "CVE-2099-0001.json").exists(),
                        "the accepted item is not in the state root's queue")
        logs = list((self.tmp / "candidate-review").glob("*.log"))
        self.assertTrue(logs, "the review log is not in the state root")


if __name__ == "__main__":
    unittest.main()
