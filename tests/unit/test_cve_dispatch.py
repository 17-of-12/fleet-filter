"""Both intake paths write the same queue, so both must read the same decisions."""

import importlib.util
import json
import os
import pathlib
import shutil
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("cve_dispatch", REPO / "bin" / "cve-dispatch.py")
DISPATCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DISPATCH)


class SharedLedger(unittest.TestCase):
    """Two selectors feed one queue: the estate funnel and the web-surface review."""

    def setUp(self):
        """A scratch ledger and queue directory."""
        self.tmp = tempfile.mkdtemp()
        self.ledger = os.path.join(self.tmp, "decisions.jsonl")
        self.queue = os.path.join(self.tmp, "workqueue")
        os.makedirs(self.queue)

    def tearDown(self):
        """Remove the scratch tree."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_rejected_candidate_is_not_queued_by_dispatch(self):
        """A review's rejection is a decision, and the other selector has to respect it."""
        with open(self.ledger, "w") as handle:
            handle.write(json.dumps({"id": "CVE-1", "decision": "reject",
                                     "reason": "needs-authentication"}) + "\n")
        decided = DISPATCH.decisions(self.ledger)
        ok, why = DISPATCH.actionable({"id": "CVE-1"}, {"CVE-1": ["u"]}, set(), False, decided)
        self.assertFalse(ok)
        self.assertIn("needs-authentication", why)

    def test_acceptance_does_not_bypass_the_reference_code_requirement(self):
        """Acceptance records a judgement; it does not make an unstartable item startable."""
        with open(self.ledger, "w") as handle:
            handle.write(json.dumps({"id": "CVE-2", "decision": "accept"}) + "\n")
        decided = DISPATCH.decisions(self.ledger)
        ok, why = DISPATCH.actionable({"id": "CVE-2"}, {}, set(), False, decided)
        self.assertFalse(ok)
        self.assertIn("reference code", why)

    def test_queueing_appends_a_record_the_review_path_can_see(self):
        """Without this the review spends a session re-deciding what is already queued."""
        DISPATCH.record(self.ledger, "CVE-3", "queued by cve-dispatch", product="p", epss=0.5, kev=True)
        decided = DISPATCH.decisions(self.ledger)
        self.assertEqual(decided["CVE-3"]["decision"], "accept")
        self.assertEqual(decided["CVE-3"]["by"], "cve-dispatch")
        self.assertTrue(decided["CVE-3"]["at"])

    def test_the_newest_record_wins(self):
        """The ledger is append-only, so a later rejection must override an earlier acceptance."""
        with open(self.ledger, "w") as handle:
            handle.write(json.dumps({"id": "CVE-4", "decision": "accept"}) + "\n")
            handle.write(json.dumps({"id": "CVE-4", "decision": "reject", "reason": "local-only"}) + "\n")
        self.assertEqual(DISPATCH.decisions(self.ledger)["CVE-4"]["decision"], "reject")

    def test_a_missing_ledger_is_not_an_error(self):
        """The first run on a new host has no ledger, and must not crash the four-hourly timer."""
        self.assertEqual(DISPATCH.decisions(os.path.join(self.tmp, "absent.jsonl")), {})

    def test_a_parked_item_is_named_by_either_of_its_two_files(self):
        """Parking writes <CVE>.json and <CVE>.reason; both must yield the same CVE id."""
        os.makedirs(os.path.join(self.queue, "blocked"))
        pathlib.Path(self.queue, "blocked", "CVE-7.json").write_text("{}\n")
        pathlib.Path(self.queue, "blocked", "CVE-8.reason").write_text("no front end for it\n")
        parked = DISPATCH.parked_cves(self.queue)
        self.assertEqual(parked, {"CVE-7", "CVE-8"})
        ok, why = DISPATCH.actionable({"id": "CVE-8"}, {"CVE-8": ["u"]}, set(), False, {}, parked)
        self.assertFalse(ok)
        self.assertIn("parked", why)

    def test_an_unreadable_line_does_not_lose_the_rest(self):
        """A truncated write must not silently discard every later decision."""
        with open(self.ledger, "w") as handle:
            handle.write('{"id": "CVE-5", "decision": "acc\n')
            handle.write(json.dumps({"id": "CVE-6", "decision": "reject"}) + "\n")
        self.assertEqual(list(DISPATCH.decisions(self.ledger)), ["CVE-6"])


if __name__ == "__main__":
    unittest.main()
