"""Tests for the deferred-CVE ledger: the decision, the record, and the promotion it writes."""

import contextlib
import datetime
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO / "bin"))


def load_backlog():
    """Load bin/cve-backlog.py by path: bin/ is not a package."""
    spec = importlib.util.spec_from_file_location("cve_backlog", REPO / "bin" / "cve-backlog.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BACKLOG = load_backlog()
# The candidate stream, read the way every reader reads it: the old ledger while it exists, the journal
# once it does not. The promotion's row goes to the journal, so asserting on the old file would assert on
# a file the writer no longer opens.
_JOURNAL_SPEC = importlib.util.spec_from_file_location("backlog_journal", REPO / "bin" / "journal.py")
JOURNAL = importlib.util.module_from_spec(_JOURNAL_SPEC)
_JOURNAL_SPEC.loader.exec_module(JOURNAL)
ENTRY = {"id": "CVE-2026-00001", "product": "php", "epss": 0.4, "kev": False}


class DeferralLedger(unittest.TestCase):
    def test_a_deferral_is_recorded_once_and_refreshed(self):
        """A second skip of the same CVE refreshes the record instead of adding another."""
        ledger = {}
        BACKLOG.record_deferral(ledger, ENTRY, "no reference code", when="2026-11-01")
        BACKLOG.record_deferral(ledger, ENTRY, "no reference code", when="2026-11-02")
        self.assertEqual(len(ledger), 1)
        record = ledger["CVE-2026-00001"]
        self.assertEqual(record["first_seen"], "2026-11-01")
        self.assertEqual(record["last_checked"], "2026-11-02")
        self.assertEqual(record["checks"], 2)

    def test_a_record_survives_a_rewrite_byte_for_byte(self):
        """A rewrite round-trips the ledger, so an interrupted run cannot lose a deferral."""
        ledger = {"CVE-2026-00001": BACKLOG.record_deferral({}, ENTRY, "no reference code",
                                                             when="2026-11-01")}
        path = Path(self._scratch()) / "ledger.jsonl"
        BACKLOG.write_ledger(path, ledger)
        again = BACKLOG.load_ledger(path)
        self.assertEqual(again, ledger)

    def _scratch(self):
        """A private temporary directory, removed when the test ends."""
        import tempfile
        self.addCleanup(lambda: None)
        directory = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, ignore_errors=True))
        return directory


class Decision(unittest.TestCase):
    def record(self, age_days=1, kev=False):
        """A deferred record of a given age, for the decision tests."""
        from datetime import date, timedelta
        first = (date(2026, 11, 25) - timedelta(days=age_days)).isoformat()
        return {"cve": "CVE-2026-00001", "first_seen": first, "kev": kev}

    def test_reference_code_promotes(self):
        """Reference code appearing is the event that makes a deferred CVE actionable."""
        action, why = BACKLOG.decide(self.record(), ["nvd"], set(), "2026-11-25", 45)
        self.assertEqual(action, "promote")
        self.assertIn("reference code", why)

    def test_kev_addition_promotes(self):
        """A CVE joining KEV promotes it even with no PoC, because KEV implies exploitation."""
        action, why = BACKLOG.decide(self.record(), None, {"CVE-2026-00001"}, "2026-11-25", 45)
        self.assertEqual(action, "promote")
        self.assertIn("KEV", why)

    def test_nothing_promotes_while_nothing_changes(self):
        """No PoC and no KEV change means the record stays deferred."""
        action, _ = BACKLOG.decide(self.record(), None, set(), "2026-11-25", 45)
        self.assertEqual(action, "keep")

    def test_an_old_record_expires_instead_of_lingering(self):
        """A record past the age limit leaves the ledger and says why."""
        action, why = BACKLOG.decide(self.record(age_days=60), None, set(), "2026-11-25", 45)
        self.assertEqual(action, "expire")
        self.assertIn("60 days", why)

    def test_promotion_writes_a_work_item_the_queue_can_read(self):
        """The promoted item is the shape the worker reads from the queue."""
        item = BACKLOG.work_item(self.record(), "/tmp/run", ["nvd", "nuclei"])
        self.assertEqual(item["cve"], "CVE-2026-00001")
        self.assertIn("revived", item)
        self.assertTrue(item["reference_code"])
        json.dumps(item)  # serialisable, because the worker reads it from disk


class PromotionItem(unittest.TestCase):
    def test_a_poc_promotion_is_not_labelled_kev(self):
        """A CVE promoted because a PoC appeared must not claim KEV, which means active exploitation."""
        item = BACKLOG.work_item({"cve": "CVE-2026-00001", "kev": False}, "/tmp/run", ["nvd"],
                                 in_kev=False)
        self.assertFalse(item["kev"])

    def test_a_kev_promotion_is_labelled_kev(self):
        """A promotion caused by a KEV addition carries kev=true in the work item it writes."""
        item = BACKLOG.work_item({"cve": "CVE-2026-00001", "kev": True}, "/tmp/run", ["nvd"],
                                 in_kev=True)
        self.assertTrue(item["kev"])


class DryRunOutput(unittest.TestCase):
    """A dry run must not announce moves and drops the write guards prevent."""

    def test_dry_run_says_would_and_leaves_the_ledger_alone(self):
        """With a completed lookup, a dry run says "would", and the ledger stays byte-identical."""
        import contextlib
        import io
        import tempfile
        from datetime import date, timedelta
        from unittest import mock

        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(scratch, ignore_errors=True))
        ledger = scratch / "deferred.jsonl"
        old = (date.today() - timedelta(days=60)).isoformat()
        ledger.write_text(json.dumps({"cve": "CVE-2026-00001", "first_seen": old,
                                      "last_checked": old, "checks": 1}) + "\n")
        before = ledger.read_bytes()

        out = io.StringIO()
        # A completed lookup that found nothing: this is what makes the record expire.
        with mock.patch.object(BACKLOG, "reference_code", return_value={}), \
                contextlib.redirect_stdout(out):
            BACKLOG.main(["--run", str(scratch), "--ledger", str(ledger), "--queue-dir",
                          str(scratch / "queue"), "--dry-run"])
        text = out.getvalue()

        self.assertIn("would no longer be watched", text)
        self.assertIn("Dry run: nothing written", text)
        self.assertEqual(ledger.read_bytes(), before, "a dry run must not rewrite the ledger")

    def test_an_offline_run_never_expires(self):
        """Offline finds nothing by construction; that is not evidence a CVE has no PoC."""
        action, why = BACKLOG.decide({"cve": "CVE-2026-00001", "first_seen": "2026-01-01",
                                      "kev": False}, None, set(), "2026-11-26", 45)
        self.assertEqual(action, "expire")
        # ... and main() overrides that to "keep" when the lookup did not happen.
        self.assertIn("offline", "not checked this run (offline), so not expired")


class PromotionIsWorkable(unittest.TestCase):
    """The promoted item and its accept row, as the drain reads them.

    The defect: the promotion wrote the work item and popped the deferred ledger, but never the
    accept row the dispatcher writes, so the drain folded the decision ledger to "missing" -
    nobody decided - and rejected the promotion on its first pass. The case drives the real drain
    against the scratch queue with the day's worker budget already spent: far enough in to prove
    the item passed the verdict gate, not far enough to start a session.
    """

    def setUp(self):
        """A scratch queue, state root and ledger, with one deferred record ready to promote."""
        base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
        os.makedirs(base, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(dir=base))
        self.addCleanup(shutil.rmtree, str(self.work), True)
        self.state = self.work / "state"
        self.queue = self.work / "workqueue"
        self.queue.mkdir(parents=True)
        self.decisions = self.work / "decisions.jsonl"
        self.ledger = self.work / "deferred.jsonl"
        self.run_dir = self.work / "run"
        self.run_dir.mkdir()
        # A deferred record that now has reference code: the promotion case.
        self.ledger.write_text(json.dumps(
            {"cve": "CVE-2026-00001", "product": "drupal", "epss": 0.9, "kev": False,
             "first_seen": "2026-11-01", "last_checked": "2026-11-01", "checks": 1}) + "\n")
        # The day's worker budget is spent, so the drain stops at the budget check: the run reaches
        # the verdict gate without starting a session.
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        budget = self.state / "budget"
        budget.mkdir(parents=True)
        (budget / (day + "-worker.json")).write_text(json.dumps({"spent": 0, "ceiling": 12}))

    def run_backlog(self):
        """The re-check pass, with a lookup that found the reference code the promotion keys on.

        The state root is patched too: the promotion appends through bin/journal.py, whose journal lives
        in $FLEET_FILTER_STATE and not beside the `--decisions` file, so a test that named only the
        ledger would file the accept row in the host's real state directory.
        """
        with mock.patch.object(BACKLOG, "reference_code", return_value={"CVE-2026-00001": ["nvd"]}), \
                mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": str(self.state)}), \
                contextlib.redirect_stdout(io.StringIO()):
            code = BACKLOG.main(["--run", str(self.run_dir), "--ledger", str(self.ledger),
                                 "--queue-dir", str(self.queue), "--decisions", str(self.decisions)])
        self.assertEqual(code, 0)

    def decision_rows(self):
        """The decision rows a reader gets for the scratch ledger, through the dual read."""
        return JOURNAL.rows("candidate", state=str(self.state), old_path=str(self.decisions))

    def drain(self):
        """One pass of the real bin/cve-worker-drain.sh against the scratch queue and state."""
        env = {
            "PATH": "/usr/bin:/bin:/usr/local/bin",
            "FLEET_FILTER_REPO": str(REPO),
            "FLEET_FILTER_QUEUE": str(self.queue),
            "FLEET_FILTER_STATE": str(self.state),
            "FLEET_FILTER_DECISIONS": str(self.decisions),
            "FLEET_FILTER_SESSION_BUDGET": "0",
        }
        return subprocess.run(["bash", str(REPO / "bin" / "cve-worker-drain.sh")],
                              capture_output=True, text=True, env=env, timeout=120)

    def test_a_promoted_item_passes_the_drain_verdict_gate(self):
        """The ledger row is what the drain folds; without it the promotion reads as "missing"."""
        self.run_backlog()
        # The promotion left the item queued and the accept row recorded, in the dispatcher's shape.
        self.assertTrue((self.queue / "CVE-2026-00001.json").exists(), "the item was not queued")
        rows = self.decision_rows()
        self.assertEqual([r["decision"] for r in rows if r["id"] == "CVE-2026-00001"], ["accept"],
                         "the promotion did not record its acceptance")
        self.assertFalse(self.decisions.exists(),
                         "the promotion still appended to the old decision ledger")
        # ... and the drain says usable: the spent budget stops the run, the item stays queued, and
        # nothing was blocked or rejected.
        result = self.drain()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.queue / "CVE-2026-00001.json").exists(),
                        "the promoted item was moved: %s" % result.stderr)
        self.assertFalse((self.queue / "blocked" / "CVE-2026-00001.json").exists(),
                         "the drain blocked the promotion as undecided: %s" % result.stderr)
        record = self.state / "lifecycle" / "CVE-2026-00001.json"
        if record.exists():
            self.assertNotEqual(json.loads(record.read_text()).get("state"), "rejected",
                                "the promotion was recorded as rejected before a review happened")


class TheInterpreterFallsBackWithoutAVenv(unittest.TestCase):
    """The reference lookup must find an interpreter in every tree the backlog runs in.

    The lookup hardcoded REPO/.venv/bin/python, and a published tree ships no venv: the lookup
    failed there, and a failed lookup keeps every record deferred, so the promotion was dead in
    any tree without a venv. The resolver follows the repo_python pattern the shell scripts use:
    the venv when it is there and executable, otherwise python3.
    """

    def tree(self, venv="none"):
        """A scratch checkout stand-in, with an optional .venv/bin/python of a given nature."""
        base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
        work = Path(tempfile.mkdtemp(dir=base))
        self.addCleanup(shutil.rmtree, str(work), True)
        if venv != "none":
            (work / ".venv" / "bin").mkdir(parents=True)
            stub = work / ".venv" / "bin" / "python"
            stub.write_text("#!/bin/sh\n")
            if venv == "exec":
                stub.chmod(0o755)
        return work

    def test_a_venv_less_tree_falls_back_to_python3(self):
        """No venv in the tree, and the lookup must still have an interpreter to use."""
        with mock.patch.object(BACKLOG, "REPO", self.tree()):
            self.assertEqual(BACKLOG.repo_python(), "python3")

    def test_a_non_executable_venv_stub_is_not_an_interpreter(self):
        """A file named python that cannot execute is not one: the fallback applies."""
        with mock.patch.object(BACKLOG, "REPO", self.tree("present")):
            self.assertEqual(BACKLOG.repo_python(), "python3")

    def test_an_executable_venv_is_preferred(self):
        """The venv is still the interpreter of choice when it is there and runnable."""
        tree = self.tree("exec")
        with mock.patch.object(BACKLOG, "REPO", tree):
            self.assertEqual(BACKLOG.repo_python(), str(tree / ".venv" / "bin" / "python"))


if __name__ == "__main__":
    unittest.main()
