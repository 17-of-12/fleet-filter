"""Evidence before judgement: what a friction report has to carry to become work.

The failure this prevents is measured, not hypothetical: a required friction section produced reports in
45% of short dispatches and then a corpus of filler, so the loop must refuse a report that names no
defect it can check, and must not act on a one-off preference.
"""

import datetime
import importlib.util
import json
import os
import shlex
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

    def file_one(self, repro, kind="tool"):
        """File one accepted report with this reproduction command, and queue it for work.

        The filing happens from inside the repository tree (Q4-02): `proof.cwd` is where the gate
        re-runs the proof, so a report filed outside it is refused, and the record's directory is
        the repository root for the rest of these tests. `kind="gate"` keeps the verdict at accept,
        so a pass that cannot close the item leaves it at the queue root instead of parking it.
        """
        old = os.getcwd()
        os.chdir(ROOT)
        try:
            self.module.add("worker", "the command fails on this host", "tool", "bin/x.sh:1", "",
                            self.tmp, repro=repro)
        finally:
            os.chdir(old)
        self.module.decide(1, "accept", "the report names a command that fails", self.tmp)
        with open(os.path.join(self.queue, "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "kind": kind,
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
        # in the directory recorded with it (proof.cwd, which Q4-02 confines to the tree), and the
        # closure has to name the commit it ran at.
        asked.assert_called_once_with("exit 1", cwd=ROOT)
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

    def test_the_gate_reruns_the_stored_proof_as_argv_without_a_shell(self):
        """The scheduled re-execution runs the proof as argv, and only the proof's own exit closes it.

        The command fails now and passes after the fix, in one command each - no shell in between:
        the stored string is tokenised, executed directly, and its status is the only thing that
        moves the item. (Under the old `shell=True` re-execution this test could not tell a command
        that was re-run from a shell program that was interpreted.)
        """
        probe = os.path.join(self.tmp, "probe.sh")
        with open(probe, "w") as handle:
            handle.write("exit 7\n")
        self.file_one("bash %s" % probe, kind="gate")
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([row for row in rows if row["action"] == "done"], [],
                         "a failing proof must not close the item")
        with open(probe, "w") as handle:
            handle.write("exit 0\n")
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertIn("done", [row["action"] for row in rows])
        self.assertEqual(self.module.status(1, self.module.read()), "done")

    def test_a_stored_proof_that_is_not_one_command_is_not_rerun(self):
        """An old record whose repro is a shell line is not executed in any form (Q4-02).

        The ledger row is written with a compound proof the way a pre-fix record would hold it, and
        the audit must answer "cannot judge" - no done, no re-judgement of the failure, and no marker
        file the shell would have created if it had run the line.
        """
        marker = os.path.join(self.tmp, "shell-ran")
        self.module.add("worker", "the command fails on this host", "tool", "bin/x.sh:1", "",
                        self.tmp)
        self.module.decide(1, "accept", "the report names a command that fails", self.tmp)
        self.module.revise(1, {"proof": {"repro": "true; touch %s" % shlex.quote(marker),
                                         "exit": 1, "cwd": ROOT}}, self.tmp)
        with open(os.path.join(self.queue, "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "kind": "gate",
                       "what": "the command fails on this host", "where": "bin/x.sh:1"}, handle)
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual(rows, [], "a proof the gate cannot judge leaves the item alone")
        self.assertNotEqual(self.module.status(1, self.module.read()), "done")
        self.assertFalse(os.path.exists(marker), "the gate ran a shell line through a shell")

    def test_a_proof_cwd_outside_the_tree_is_not_re_run(self):
        """A recorded directory that resolves outside the repository is not a directory to run in."""
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        self.assertFalse(self.gate.ledger_module().inside_repo(outside))
        # "true" would answer False (no longer fails) if it were run; the refusal answers None.
        self.assertIsNone(self.gate.repro_still_fails("true", cwd=outside))

    def test_a_shell_shaped_stored_repro_cannot_be_judged(self):
        """Chains, pipes and `sh -c` strings answer "cannot judge", never a verdict (Q4-02)."""
        for line in ("true; touch /tmp/nope", "true | cat", "sh -c 'exit 0'"):
            with self.subTest(repro=line):
                self.assertIsNone(self.gate.repro_still_fails(line, cwd=ROOT))
        # And the same judgements a normal command gets: inside the tree, a passing command closes,
        # a failing one does not.
        # A missing program is "cannot judge" too: an item is not closed because the gate could
        # not run its proof. And the ordinary judgements still work, as argv, inside the tree.
        self.assertIsNone(self.gate.repro_still_fails("no-such-tool-ff-test", cwd=ROOT))
        self.assertFalse(self.gate.repro_still_fails("true", cwd=ROOT))
        self.assertTrue(self.gate.repro_still_fails("false", cwd=ROOT))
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


class AStaleDoneParkIsClosed(unittest.TestCase):
    """A park whose ledger already says done is retired out of blocked/, never re-judged or aged."""

    def setUp(self):
        """Scratch state, queue and a ledger row whose action the test sets."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        self.addCleanup(os.environ.pop, "FLEET_FILTER_STATE", None)
        self.gate = load("friction_gate_stale_done")
        self.module = self.gate.ledger()
        self.queue = os.path.join(self.tmp, "friction-queue")
        os.makedirs(os.path.join(self.queue, "blocked"))

    def park_done(self):
        """One deferred item whose ledger action is done and whose blocked file lingers."""
        self.module.add("worker", "already fixed", "tool", "bin/y.sh:1", "", self.tmp)
        self.module.decide(1, "defer", "seen once", self.tmp)
        self.module.action(1, "done", state=self.tmp)
        path = os.path.join(self.queue, "blocked", "friction-1.json")
        with open(path, "w") as handle:
            json.dump({"friction_id": 1, "id": "friction-1"}, handle)
        with open(os.path.join(self.queue, "blocked", "friction-1.reason"), "w") as handle:
            handle.write("low-evidence\n")
        return path

    def test_a_blocked_done_park_is_closed_without_spending_repro(self):
        """The stale done park is renamed beside its reason; no proof is re-run and no row added."""
        path = self.park_done()
        before = len(self.module.read())
        with mock.patch.object(self.gate, "repro_still_fails") as repro:
            rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([(row["id"], row["action"]) for row in rows], [(1, "closed")])
        self.assertFalse(repro.called)
        self.assertTrue(os.path.exists(path + ".done"))
        self.assertTrue(os.path.exists(path[:-5] + ".reason.done"))
        self.assertFalse(os.path.exists(path))
        self.assertEqual(len(self.module.read()), before, "closing a stale park adds no ledger row")
        folded = self.module.fold(self.module.read())[1]
        self.assertEqual((folded["decision"], folded.get("action")), ("defer", "done"))

    def test_a_root_leftover_for_a_done_item_is_closed(self):
        """The root queue's leftover file for a done ledger item is renamed .done too."""
        self.module.add("worker", "already fixed", "tool", "bin/y.sh:1", "", self.tmp)
        self.module.decide(1, "accept", "names a verifiable failure", self.tmp)
        self.module.action(1, "done", state=self.tmp)
        path = os.path.join(self.queue, "friction-1.json")
        with open(path, "w") as handle:
            json.dump({"friction_id": 1, "id": "friction-1"}, handle)
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([(row["id"], row["action"]) for row in rows], [(1, "closed")])
        self.assertTrue(os.path.exists(path + ".done"))
        self.assertFalse(os.path.exists(path))


class AParkedGaveUpIsRejudged(unittest.TestCase):
    """A worker's `gave-up` park is re-judged on its recorded proof; it is not dead work.

    `bin/friction-worker.sh` parks an item it cannot finish by moving the queue file into `blocked/`
    and recording `gave-up`: the session ceiling was spent, not the evidence judged. The old code left
    that park until the defer ageing reached it PARK_DAYS later (if it ever did), and the digest's
    "oldest parked" counted days it would never reach. The park is now re-judged on its own proof on a
    budget of its own: the failure no longer reproduces and it is done; it still reproduces and the one
    requeue is unspent and it goes back to the queue root with a fresh attempt count; the requeue is
    spent or the proof cannot be judged and it is retired terminal. Nothing is deleted: the terminal
    place is where the item is read from. The accept-restore above must still not fire on these rows:
    a worked park is not a missing defer, so the gate never re-decides it to `defer`.
    """

    def setUp(self):
        """Scratch state root, queue, and a proof whose outcome the test can move."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["FLEET_FILTER_STATE"] = self.tmp
        self.addCleanup(os.environ.pop, "FLEET_FILTER_STATE", None)
        self.gate = load("friction_gate_gaveup")
        self.module = self.gate.ledger()
        self.queue = os.path.join(self.tmp, "friction-queue")
        os.makedirs(os.path.join(self.queue, "blocked"))
        # The proof is a script that fails while its flag exists: filing it records a failing exit,
        # and the test then moves the world by removing or keeping the flag before the audit runs.
        self.flag = os.path.join(self.tmp, "broken.flag")
        open(self.flag, "w").close()
        self.script = os.path.join(self.tmp, "repro.sh")
        with open(self.script, "w") as handle:
            handle.write("#!/bin/sh\n[ ! -e %r ] && exit 0\nexit 1\n" % self.flag)
        os.chmod(self.script, 0o755)

    def park_gave_up(self, with_proof=True):
        """One filed, accepted item parked by the worker with `gave-up`, the way the worker does it.

        The filing happens from inside the repository tree (Q4-02): `proof.cwd` is where the gate
        re-runs the proof, so a report filed outside it is refused.
        """
        old = os.getcwd()
        os.chdir(ROOT)
        try:
            self.module.add("worker", "one sighting only", "tool", "bin/y.sh:1", "", self.tmp,
                            repro=("sh %s" % self.script) if with_proof else None)
        finally:
            os.chdir(old)
        self.module.decide(1, "accept", "names a verifiable failure", self.tmp)
        self.module.action(1, "gave-up", state=self.tmp)
        with open(os.path.join(self.queue, "blocked", "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "what": "one sighting only"}, handle)
        # The reason lives beside the blocked file as <name>.reason the way the gate and the worker
        # both write it (the .json is dropped, not kept).
        with open(os.path.join(self.queue, "blocked", "friction-1.reason"), "w") as handle:
            handle.write("gave up after 3 attempt(s)\n")
        return os.path.join(self.queue, "blocked", "friction-1.json")

    def test_a_park_that_no_longer_reproduces_is_done(self):
        """The evidence the item was accepted on is the evidence that closes it, on any path."""
        path = self.park_gave_up()
        os.remove(self.flag)
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([(row["id"], row["action"]) for row in rows], [(1, "done")])
        self.assertTrue(os.path.exists(path + ".done"))
        self.assertEqual(self.module.status(1, self.module.read()), "done")
        self.assertNotEqual(self.module.fold(self.module.read())[1].get("decision"), "defer",
                            "a worked park must not be folded back into the gate's defer")

    def test_a_park_that_still_reproduces_is_requeued_once(self):
        """The requeue puts the item back where the worker can take it, with the attempt count reset:
        the old count is the ceiling it already hit, and carrying it into the next pass would park the
        item again before the session had a chance."""
        self.park_gave_up()
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([(row["id"], row["action"]) for row in rows], [(1, "requeued")])
        self.assertTrue(os.path.exists(os.path.join(self.queue, "friction-1.json")))
        with open(os.path.join(self.queue, "friction-1.attempts")) as handle:
            self.assertEqual(handle.read().strip(), "0")
        folded = self.module.fold(self.module.read())[1]
        self.assertEqual((folded["decision"], folded.get("action"), folded["requeues"]),
                         ("accept", None, 1))
        self.assertTrue(folded["reopened_at"])

    def test_a_requeued_park_that_still_reproduces_is_retired(self):
        """The one requeue is the lane's second chance; after it, the park is terminal and the ledger
        says why, so the next dispatch and the digest both read the same answer."""
        self.park_gave_up()
        self.gate.audit_queue(self.module, self.queue, Counter(), True)
        # The second park: the re-queued item hit its ceiling again.
        self.module.action(1, "gave-up", state=self.tmp)
        with open(os.path.join(self.queue, "blocked", "friction-1.json"), "w") as handle:
            json.dump({"id": "friction-1", "friction_id": 1, "what": "one sighting only"}, handle)
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([(row["id"], row["action"]) for row in rows], [(1, "retired")])
        path = os.path.join(self.queue, "blocked", "friction-1.json")
        self.assertTrue(os.path.exists(path + ".gave-up"))
        with open(path[:-5] + ".reason") as handle:
            self.assertIn("audit:", handle.read())
        folded = self.module.fold(self.module.read())[1]
        self.assertEqual(folded["decision"], "reject")

    def test_a_park_without_proof_is_retired_not_left_alone(self):
        """No recorded proof is a proof that cannot be re-judged: the park goes terminal with the
        reason recorded, rather than sitting where the defer ageing would reach it only if it ever
        got that far. A new report with fresh evidence is the way back in."""
        path = self.park_gave_up(with_proof=False)
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertEqual([(row["id"], row["action"]) for row in rows], [(1, "retired")])
        self.assertTrue(os.path.exists(path + ".gave-up"))
        self.assertIn("could not be re-judged", rows[0]["why"])
        self.assertEqual(self.module.fold(self.module.read())[1]["decision"], "reject")

    def test_the_gave_up_budget_is_not_the_root_queues(self):
        """Three unevidenced root items spend the root queue's repro allowance for the pass; the
        gave-up park is still judged, on its own allowance, in the same pass."""
        self.park_gave_up()
        # Three lanes, because one lane may file at most three reports in two hours and this test
        # needs three unevidenced items to spend the root queue's whole repro allowance.
        for number, lane in ((2, "reviewer"), (3, "cve"), (4, "dispatch")):
            old = os.getcwd()
            os.chdir(ROOT)
            try:
                self.module.add(lane, "one sighting only, again", "tool", "bin/z%d.sh:1" % number,
                                "", self.tmp, repro="sh %s" % self.script)
            finally:
                os.chdir(old)
            self.module.decide(number, "accept", "names a verifiable failure", self.tmp)
            with open(os.path.join(self.queue, "friction-%d.json" % number), "w") as handle:
                json.dump({"id": "friction-%d" % number, "friction_id": number,
                           "what": "one sighting only, again"}, handle)
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), True)
        self.assertIn((1, "requeued"), [(row["id"], row["action"]) for row in rows])

    def test_the_dry_run_judges_nothing(self):
        """A dry run reports what the pass would do and moves no file, no ledger row and no count."""
        path = self.park_gave_up()
        before = self.module.read()
        rows = self.gate.audit_queue(self.module, self.queue, Counter(), False)
        self.assertEqual([(row["id"], row["action"]) for row in rows], [(1, "requeued")])
        self.assertTrue(os.path.exists(path), "a dry run must not move the parked file")
        self.assertEqual(before, self.module.read(), "a dry run must not write the ledger")


if __name__ == "__main__":
    unittest.main()
