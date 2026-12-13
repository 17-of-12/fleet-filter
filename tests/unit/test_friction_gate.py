"""Evidence before judgement: what a friction report has to carry to become work.

The failure this prevents is measured, not hypothetical: a required friction section produced reports in
45% of short dispatches and then a corpus of filler, so the loop must refuse a report that names no
defect it can check, and must not act on a one-off preference.
"""

import datetime
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name="friction_gate"):
    """Import bin/friction-gate.py, whose name is not a module identifier."""
    spec = importlib.util.spec_from_file_location(name,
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


class ParkDrainer(unittest.TestCase):
    """Parked items are not dead work: a second sighting re-queues them, silence expires them.

    The gate parks a one-off report with the rule "waiting for a second sighting" and records a
    ledger decision of defer, but nothing re-read blocked/ - so the rule never fired again and the
    item sat there. These tests drive the park, then drive the two things that can happen next.
    """

    def setUp(self):
        """A scratch state directory and queue, with the environment set before import."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        self.addCleanup(os.environ.pop, "FLEET_FILTER_STATE", None)
        self.gate = load("friction_gate_drain")
        self.module = self.gate.ledger()
        self.queue = os.path.join(self.tmp, "friction-queue")
        os.makedirs(self.queue)

    def park_one(self):
        """Park one one-off report exactly the way the gate does, and confirm the park."""
        self.module.add("worker", "the runbook does not mention the flag", "doc", "docs/x.md:4",
                        "", self.tmp)
        with open(os.path.join(self.queue, "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "kind": "doc",
                       "what": "the runbook does not mention the flag", "where": "docs/x.md:4",
                       "lane": "worker", "reported_at": "2026-12-01T00:00:00Z",
                       "definition_of_done": "the runbook mentions the flag"}, handle)
        self.gate.audit_queue(self.module, self.queue, Counter({"docs/x.md": 1}), True)
        blocked = os.path.join(self.queue, "blocked", "friction-1.json")
        self.assertTrue(os.path.exists(blocked), "the item was not parked")
        self.assertTrue(os.path.exists(os.path.join(self.queue, "blocked", "friction-1.reason")))

    def backdate_park(self, days):
        """Make the gate's defer record look like it was parked `days` ago.

        The loop's journal is append-only, but this is the test's own scratch file: the backdate
        rewrites the defer row's decided_at in place, the same surgery the old test did on the ledger,
        now expressed as journal envelopes so the readers the gate uses can still see it.
        """
        rows = self.module.read(os.path.join(self.tmp, "friction.jsonl"))
        stamp = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days))
        stamp = stamp.strftime("%Y-%m-%dT%H:%M:%SZ")
        journal = self.module._journal
        with open(journal.journal_path(self.tmp), "wb") as handle:
            for record in rows:
                if record.get("decision") == "defer":
                    record = dict(record, decided_at=stamp)
                envelope = {"v": 1, "stream": "friction", "at": stamp, "src": "live", "rec": record}
                handle.write(journal.encode(envelope) + b"\n")

    def sighting(self):
        """A second report of the same wall, filed after the park."""
        return self.module.add("worker", "the runbook does not mention the flag", "doc",
                              "docs/x.md:9", "", self.tmp)

    def raw_records(self):
        """Every record in the ledger, oldest first."""
        return self.module.read(os.path.join(self.tmp, "friction.jsonl"))

    def test_a_second_sighting_re_queues_the_item(self):
        """The park's own rule - waiting for a second sighting - fires on the next audit."""
        self.park_one()
        self.backdate_park(2)
        self.sighting()
        rows = self.gate.audit_queue(self.module, self.queue, Counter({"docs/x.md": 2}), True)
        self.assertEqual([(r["id"], r["action"]) for r in rows], [(1, "requeued")])
        self.assertTrue(os.path.exists(os.path.join(self.queue, "friction-1.json")))
        self.assertFalse(os.path.exists(os.path.join(self.queue, "blocked", "friction-1.json")))
        self.assertTrue(os.path.exists(os.path.join(self.queue, "blocked", "friction-1.reason.requeued")))
        self.assertFalse(os.path.exists(os.path.join(self.queue, "blocked", "friction-1.reason")))
        folded = self.module.fold(self.module.read(os.path.join(self.tmp, "friction.jsonl")))
        self.assertEqual(folded[1]["decision"], "accept")
        # The defer decision is not erased; it is the history the second sighting answers.
        self.assertIn("defer", [r.get("decision") for r in self.raw_records()])

    def test_an_old_parked_item_expires_with_the_reason_recorded(self):
        """Silence after the park age is not evidence: the ledger rejects and the files go terminal."""
        self.park_one()
        self.backdate_park(15)
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([(r["id"], r["action"]) for r in rows], [(1, "expired")])
        blocked = os.path.join(self.queue, "blocked")
        self.assertFalse(os.path.exists(os.path.join(blocked, "friction-1.json")))
        self.assertTrue(os.path.exists(os.path.join(blocked, "friction-1.json.rejected")))
        self.assertTrue(os.path.exists(os.path.join(blocked, "friction-1.reason.rejected")))
        self.assertFalse(os.path.exists(os.path.join(blocked, "friction-1.reason")))
        folded = self.module.fold(self.module.read(os.path.join(self.tmp, "friction.jsonl")))
        self.assertEqual(folded[1]["decision"], "reject")
        self.assertEqual(folded[1]["because"], "low-evidence: no second sighting in 14 days")
        # The marker lets the digest report what the last run expired.
        with open(os.path.join(self.tmp, "friction-last-expiry.json")) as handle:
            marker = json.load(handle)
        self.assertEqual((marker["count"], marker["ids"]), (1, [1]))

    def test_the_ledger_keeps_the_deferral_history_after_expiry(self):
        """A rejection is a judgement layered on the defer, not an overwrite of it."""
        self.park_one()
        self.backdate_park(15)
        self.gate.audit_queue(self.module, self.queue, Counter(), True)
        decisions = [(r.get("decision"), r.get("because")) for r in self.raw_records()]
        decisions = [d for d in decisions if d[0]]
        self.assertEqual([d[0] for d in decisions], ["defer", "reject"])
        self.assertEqual(decisions[1][1], "low-evidence: no second sighting in 14 days")

    def test_a_young_parked_item_is_not_expired(self):
        """A park inside the age window is not a rejection - it is waiting."""
        self.park_one()
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual(rows, [])
        blocked = os.path.join(self.queue, "blocked")
        self.assertTrue(os.path.exists(os.path.join(blocked, "friction-1.json")))
        self.assertTrue(os.path.exists(os.path.join(blocked, "friction-1.reason")))
        folded = self.module.fold(self.module.read(os.path.join(self.tmp, "friction.jsonl")))
        self.assertEqual(folded[1]["decision"], "defer")
        with open(os.path.join(self.tmp, "friction-last-expiry.json")) as handle:
            marker = json.load(handle)
        self.assertEqual(marker["count"], 0)

    def test_a_park_with_no_second_sighting_is_left_alone(self):
        """Nothing re-queued or rejected happened, which is the honest answer."""
        self.park_one()
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), False)
        self.assertEqual(rows, [])
        self.assertTrue(os.path.exists(os.path.join(self.queue, "blocked", "friction-1.json")))




class AResolvedReportIsClosed(unittest.TestCase):
    """An accepted item can be fixed later by a commit that names a different id.

    Ten items describing the verdict-pin seam stayed open for four days after `f27006e` closed the
    defect they named, because nothing re-read the claim. The reported command is the evidence the
    report was accepted on, so it is also the evidence that closes it - and a command that still fails
    must leave the item exactly where it was.
    """

    def setUp(self):
        """A scratch state directory, a queue, and the environment set before the ledger is loaded."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        self.addCleanup(os.environ.pop, "FLEET_FILTER_STATE", None)
        self.gate = load("friction_gate_repro")
        self.module = self.gate.ledger()
        self.queue = os.path.join(self.tmp, "friction-queue")
        os.makedirs(self.queue)

    def file_one(self, repro):
        """File one accepted report with this reproduction command, and queue it for work."""
        self.module.add("worker", "the command fails on this host", "tool", "bin/x.sh:1", "",
                        self.tmp, repro=repro)
        self.module.decide(1, "accept", "the report names a command that fails", self.tmp)
        with open(os.path.join(self.queue, "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "kind": "tool",
                       "what": "the command fails on this host", "where": "bin/x.sh:1",
                       "lane": "worker", "reported_at": "2026-12-01T00:00:00Z",
                       "definition_of_done": "the command exits 0"}, handle)

    def test_a_command_that_now_exits_zero_closes_the_item(self):
        """The defect is gone; the item is done, and the record names the commit it was checked at."""
        self.file_one("exit 1")
        with mock.patch.object(self.gate, "repro_still_fails", return_value=False) as asked:
            rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([row["action"] for row in rows], ["done"])
        self.assertEqual(self.module.status(1, self.module.read()), "done")
        # A mock that always answers False would also answer False for an item whose recorded command was
        # never read, so pin the wiring it hides: the gate has to ask about this item's own proof.repro,
        # in the directory recorded with it (proof.cwd), and the closure has to name the commit it ran at.
        asked.assert_called_once_with("exit 1", cwd=os.getcwd())
        head = subprocess.run(["git", "-C", self.gate.REPO, "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        self.assertEqual(self.module.fold(self.module.read()).get(1, {}).get("commit"), head,
                         "the closed record names the commit the proof was re-run at")

    def test_a_command_that_still_fails_leaves_the_item_alone(self):
        """Re-running the proof must not retire a defect that is still in the tree."""
        probe = os.path.join(self.tmp, "probe.sh")
        with open(probe, "w") as handle:
            handle.write("exit 7\n")
        self.file_one("bash %s" % probe)
        seen = []
        real = self.gate.repro_still_fails

        def watching(repro, timeout=None, cwd=None):
            """Record what the gate asked about, then answer with the real judgement."""
            seen.append(repro)
            return real(repro, timeout, cwd)

        with mock.patch.object(self.gate, "repro_still_fails", watching):
            rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual(seen, ["bash %s" % probe],
                         "the gate re-ran the recorded command, not nothing at all")
        self.assertEqual([row for row in rows if row["action"] == "done"], [])
        self.assertNotEqual(self.module.status(1, self.module.read()), "done",
                            "a command that still fails must not close the item")

class AParkMissingItsDeferIsRestored(unittest.TestCase):
    """A park is only a decision if the defer that half of it is written down.

    `park_time` reads the defer record to age a park. A gate that parked a file and recorded only the
    accept left an item nothing could reach: `friction-dispatch` skips blocked ids and the worker finds
    no queue file for it, so eleven of them sat there until 2026-12-13.
    """

    def setUp(self):
        """A scratch state root and queue, with the environment set before the ledger is loaded."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        self.addCleanup(os.environ.pop, "FLEET_FILTER_STATE", None)
        self.gate = load("friction_gate_defer")
        self.module = self.gate.ledger()
        self.queue = os.path.join(self.tmp, "friction-queue")
        os.makedirs(os.path.join(self.queue, "blocked"))

    def park_without_a_defer(self):
        """Reproduce the older gate's shape: a blocked file, and an accept as the only ledger row."""
        self.module.add("worker", "one sighting only", "tool", "bin/y.sh:1", "", self.tmp)
        self.module.decide(1, "accept", "names a verifiable failure", self.tmp)
        with open(os.path.join(self.queue, "blocked", "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "what": "one sighting only"}, handle)

    def test_a_fresh_park_gets_the_defer_it_was_missing(self):
        """The file stays parked; the missing half is written so the age rule can see it."""
        self.park_without_a_defer()
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([row["action"] for row in rows], ["deferred"])
        folded = self.module.fold(self.module.read())
        self.assertEqual(folded[1]["decision"], "defer")

    def test_an_old_park_is_expired_on_the_age_of_its_file(self):
        """An item parked for longer than the window without a second sighting is rejected, not kept."""
        self.park_without_a_defer()
        path = os.path.join(self.queue, "blocked", "friction-1.json")
        old = time.time() - (self.gate.PARK_DAYS + 1) * 86400
        os.utime(path, (old, old))
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([row["action"] for row in rows], ["expired"])
        self.assertTrue(os.path.exists(path + ".rejected"))


class AWorkedItemIsNotReDecidedByTheRestore(unittest.TestCase):
    """The accept-restore is for a gate that forgot its defer, not for a worker that gave up.

    `bin/friction-worker.sh` parks an item it cannot finish by moving the queue file into `blocked/`
    and recording `gave-up`, and `friction.py`'s `revise()` merges that onto the gate's earlier
    accept, so the folded row reads `decision: accept` with `action: gave-up`. That row looked like a
    missing defer, so the restore branch rewrote it to `defer` - or rejected it as low-evidence once
    the file aged - which is the gate overruling a call the worker had already made (#134 review).
    """

    def setUp(self):
        """Scratch state root holding an item that was filed, accepted, worked and given up on."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        self.addCleanup(os.environ.pop, "FLEET_FILTER_STATE", None)
        self.gate = load("friction_gate_worked")
        self.module = self.gate.ledger()
        self.queue = os.path.join(self.tmp, "friction-queue")
        os.makedirs(os.path.join(self.queue, "blocked"))
        self.module.add("worker", "one sighting only", "tool", "bin/y.sh:1", "", self.tmp)
        self.module.decide(1, "accept", "names a verifiable failure", self.tmp)
        self.module.action(1, "gave-up", state=self.tmp)
        self.path = os.path.join(self.queue, "blocked", "friction-1.json")
        with open(self.path, "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "what": "one sighting only"}, handle)

    def test_a_fresh_worked_park_produces_no_row_and_keeps_the_gave_up(self):
        """A parked item with an action on it is left alone, not folded into a fresh defer."""
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual(rows, [], "the gate re-decided an item the worker had already closed")
        self.assertEqual(self.module.fold(self.module.read())[1]["decision"], "accept")
        self.assertEqual(self.module.status(1, self.module.read()), "gave-up")
        self.assertTrue(os.path.exists(self.path), "the parked file must not move")
        self.assertFalse(os.path.exists(self.path + ".rejected"))

    def test_an_aged_worked_park_is_not_rejected_for_the_workers_exhaustion(self):
        """The age rule belongs to gate parks; a worker's exhausted item is not low-evidence."""
        old = time.time() - (self.gate.PARK_DAYS + 1) * 86400
        os.utime(self.path, (old, old))
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual(rows, [])
        self.assertTrue(os.path.exists(self.path))
        self.assertFalse(os.path.exists(self.path + ".rejected"))
        self.assertEqual(self.module.status(1, self.module.read()), "gave-up")


if __name__ == "__main__":
    unittest.main()
