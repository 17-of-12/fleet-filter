"""Both intake paths write the same queue, so both must read the same decisions."""

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

REPO = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("cve_dispatch", REPO / "bin" / "cve-dispatch.py")
DISPATCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DISPATCH)


def make_run(triage_dir, name, cves, complete=True):
    """Write one triage run directory and return its path.

    `queue.json` carries the queued CVEs and `poc.json` the reference code for them; `complete=False`
    writes only the queue, which is what a daily pass killed mid-write leaves behind.
    """
    run = os.path.join(triage_dir, name)
    os.makedirs(run)
    with open(os.path.join(run, "queue.json"), "w") as handle:
        json.dump({"queue": [{"id": cve, "product": "proxy", "kev": True, "epss": 0.9}
                             for cve in cves]}, handle)
    if complete:
        with open(os.path.join(run, "poc.json"), "w") as handle:
            json.dump({"cves": {cve: {"sources": {"nvd": ["https://example.test/" + cve]}}
                                for cve in cves}}, handle)
    return run


class SharedLedger(unittest.TestCase):
    """Two selectors feed one queue: the estate funnel and the web-surface review."""

    def setUp(self):
        """A scratch ledger, queue directory and state root - the journal lives in the last one."""
        os.makedirs(str(REPO / "tmp"), exist_ok=True)
        self.tmp = tempfile.mkdtemp(dir=str(REPO / "tmp"))
        self.ledger = os.path.join(self.tmp, "decisions.jsonl")
        self.queue = os.path.join(self.tmp, "workqueue")
        os.makedirs(self.queue)
        # The candidate stream's journal is `$FLEET_FILTER_STATE/journal.jsonl`, which is not the ledger
        # path: a writer told only where the ledger is resolves the state root from the environment, so
        # a test that named a scratch ledger and left the environment alone would append to the host's
        # real state directory. Both are pointed at the scratch tree here, and restored afterwards.
        patcher = mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": self.tmp,
                                               "FLEET_FILTER_DECISIONS": self.ledger})
        patcher.start()
        self.addCleanup(patcher.stop)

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


class TheRunArgument(unittest.TestCase):
    """The runbook shows `bin/cve-dispatch.py` with no arguments; that call used to exit 2.

    `--run` was `required=True`, so the documented bare invocation failed in argparse before reading a
    single file - the "command that cannot be run the way it is documented" class. The contract pinned
    here: an empty argv is valid, and it means "the newest complete run under $TRIAGE_DIR".
    """

    def setUp(self):
        """A scratch triage directory holding two runs, plus a scratch queue and ledger."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.triage = os.path.join(self.tmp, "triage")
        self.queue = os.path.join(self.tmp, "workqueue")
        os.makedirs(self.queue)
        self.older = make_run(self.triage, "2026-11-30", ["CVE-2026-111111"])
        self.newer = make_run(self.triage, "2026-12-01T09:00", ["CVE-2026-222222"])

    def dispatch(self, argv, triage=None):
        """Run main() against the scratch tree and return (exit code, stdout)."""
        env = {"TRIAGE_DIR": triage or self.triage,
               "FLEET_FILTER_DECISIONS": os.path.join(self.tmp, "decisions.jsonl")}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out):
            code = DISPATCH.main(argv)
        return code, out.getvalue()

    def test_an_empty_argv_is_not_an_argument_error(self):
        """The call the runbook shows parses, with --run left unset rather than demanded."""
        self.assertIsNone(DISPATCH.build_parser().parse_args([]).run)

    def test_an_omitted_run_resolves_to_the_newest_one(self):
        """Two runs on disk: the tool reads the newer, and says which run that was."""
        self.assertEqual(DISPATCH.latest_run(self.triage), self.newer)
        code, text = self.dispatch(["--dry-run", "--queue-dir", self.queue])
        self.assertEqual(code, 0)
        self.assertIn("Run: %s" % self.newer, text)
        self.assertIn("CVE-2026-222222", text)
        self.assertNotIn("CVE-2026-111111", text)

    def test_a_run_still_being_written_is_not_a_run(self):
        """A queue with no PoC index is an unfinished pass, so the last finished one is used."""
        half = make_run(self.triage, "2026-12-02T04:00", ["CVE-2026-333333"], complete=False)
        self.assertEqual(DISPATCH.latest_run(self.triage), self.newer)
        self.assertNotIn(half, self.dispatch(["--dry-run", "--queue-dir", self.queue])[1])

    def test_an_explicit_run_beats_the_triage_directory(self):
        """Naming a run still dispatches that run, not the newest one beside it."""
        code, text = self.dispatch(["--run", self.older, "--dry-run", "--queue-dir", self.queue])
        self.assertEqual(code, 0)
        self.assertIn("CVE-2026-111111", text)
        self.assertNotIn("Run:", text)  # only a resolved run is announced as such

    def test_nothing_to_read_exits_one_and_names_the_flag(self):
        """With no run to resolve, the failure says what to pass instead of exiting 2 on argparse."""
        empty = os.path.join(self.tmp, "empty-triage")
        os.makedirs(empty)
        with self.assertRaises(SystemExit) as raised:
            self.dispatch(["--dry-run", "--queue-dir", self.queue], triage=empty)
        self.assertIn("--run", str(raised.exception))
        self.assertIn(empty, str(raised.exception))


if __name__ == "__main__":
    unittest.main()
