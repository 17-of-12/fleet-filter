"""The state of record: legal moves, attempts that survive a park, and one fold both intakes share."""

import importlib.util
import json
import os
import pathlib
import shutil
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("loop_state", REPO / "bin" / "loop-state.py")
STATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STATE)


class Records(unittest.TestCase):
    """One record per CVE, and one place that may move it."""

    def setUp(self):
        """A scratch state directory, which is also the state root the journal lives in."""
        os.makedirs(str(REPO / "tmp"), exist_ok=True)
        self.tmp = tempfile.mkdtemp(dir=str(REPO / "tmp"))
        self.old_records, self.old_decisions = STATE.RECORDS, STATE.DECISIONS
        self.old_state = STATE.STATE
        STATE.RECORDS = os.path.join(self.tmp, "lifecycle")
        STATE.DECISIONS = os.path.join(self.tmp, "decisions.jsonl")
        # The ledger and the journal are two paths: the fold reads the ledger this test names, and the
        # live rows from STATE's journal. Pointing one at scratch and not the other folds the host's
        # real journal into the test's answers.
        STATE.STATE = self.tmp

    def tearDown(self):
        """Restore module paths and remove the scratch tree."""
        STATE.RECORDS, STATE.DECISIONS = self.old_records, self.old_decisions
        STATE.STATE = self.old_state
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_new_cve_starts_as_a_candidate_with_no_history(self):
        """The record is created on first sight, not by whoever happens to look first."""
        record = STATE.load("CVE-1")
        self.assertEqual((record["state"], record["attempts"], record["history"]),
                         ("candidate", 0, []))

    def test_happy_path_moves_are_legal(self):
        """candidate -> decided -> working -> released -> published is the path the loop walks."""
        STATE.transition("CVE-1", "decided", "funnel accepted")
        STATE.transition("CVE-1", "working", "session spawned")
        STATE.transition("CVE-1", "released", "merged")
        record, _ = STATE.transition("CVE-1", "published", "pull request merged")
        self.assertEqual(record["state"], "published")
        self.assertEqual([h["to"] for h in record["history"]], ["decided", "working", "released",
                                                                "published"])

    def test_an_illegal_move_is_refused(self):
        """Skipping the work - straight from decided to published - is what proxies used to allow."""
        STATE.transition("CVE-2", "decided", "accepted")
        with self.assertRaises(SystemExit):
            STATE.transition("CVE-2", "published", "wishful")

    def test_attempts_accumulate_and_survive_parking(self):
        """Parking deleted the counter file, so a re-queued CVE burned a fresh ceiling for ever."""
        STATE.transition("CVE-3", "decided", "accepted")
        STATE.transition("CVE-3", "working", "attempt 1")
        STATE.transition("CVE-3", "working", "attempt 2")
        STATE.transition("CVE-3", "parked", "gave up")
        record = STATE.load("CVE-3")
        self.assertEqual(record["attempts"], 2)
        # A person unsticks it: the move out of parked needs --force, which is the point of OA3 - the
        # loop parked it for a reason the loop cannot resolve, so re-entry is a human decision.
        STATE.transition("CVE-3", "decided", "a person unstuck it", force=True)
        STATE.transition("CVE-3", "working", "attempt 3")
        self.assertEqual(STATE.load("CVE-3")["attempts"], 3)

    def test_a_rejection_can_be_retracted(self):
        """A rejection nobody can undo is a decision nobody revisits - and the ledger is append-only."""
        STATE.transition("CVE-4", "rejected", "needs authentication")
        STATE.retract("CVE-4", "the advisory turned out to be unauthenticated")
        self.assertEqual(STATE.load("CVE-4")["state"], "candidate")
        self.assertNotIn("CVE-4", STATE.fold())

    def test_fold_takes_the_last_record_and_honours_retraction(self):
        """Two readers used two folds; a retraction changed one and not the other."""
        with open(STATE.DECISIONS, "w") as handle:
            handle.write(json.dumps({"id": "CVE-5", "decision": "accept"}) + "\n")
            handle.write(json.dumps({"id": "CVE-5", "decision": "reject", "reason": "local-only"}) + "\n")
            handle.write(json.dumps({"id": "CVE-6", "decision": "reject"}) + "\n")
            handle.write(json.dumps({"id": "CVE-6", "decision": "retracted"}) + "\n")
        folded = STATE.fold()
        self.assertEqual(folded["CVE-5"]["decision"], "reject")
        self.assertNotIn("CVE-6", folded)

    def test_a_truncated_line_does_not_lose_the_rest(self):
        """A half-written append must not discard every decision after it."""
        with open(STATE.DECISIONS, "w") as handle:
            handle.write('{"id": "CVE-7", "decision": "acc\n')
            handle.write(json.dumps({"id": "CVE-8", "decision": "accept"}) + "\n")
        self.assertEqual(list(STATE.fold()), ["CVE-8"])

    def test_observation_reports_a_missing_worktree_without_a_verdict(self):
        """Absence is measured here; whether it means "parked" depends on the attempt ceiling."""
        observation = STATE.observe("CVE-9", repo=self.tmp)
        self.assertFalse(observation["worktree"])
        self.assertIsNone(observation["suggested"])


class QueueHygiene(unittest.TestCase):
    """Duplicate and orphan queue files are swept by reconcile; real work is left alone."""

    def setUp(self):
        """A scratch queue and a scratch lifecycle directory."""
        os.makedirs(str(REPO / "tmp"), exist_ok=True)
        self.tmp = tempfile.mkdtemp(dir=str(REPO / "tmp"))
        self.old_records, self.old_state = STATE.RECORDS, STATE.STATE
        STATE.RECORDS = os.path.join(self.tmp, "lifecycle")
        STATE.STATE = self.tmp
        self.queue = os.path.join(self.tmp, "workqueue")
        os.makedirs(self.queue)
        os.makedirs(STATE.RECORDS)

    def tearDown(self):
        """Restore module paths and remove the scratch tree."""
        STATE.RECORDS, STATE.STATE = self.old_records, self.old_state
        shutil.rmtree(self.tmp, ignore_errors=True)

    def record(self, cve, state_name, attempts=0):
        """Write one lifecycle record at the given state."""
        with open(os.path.join(STATE.RECORDS, cve + ".json"), "w") as handle:
            json.dump({"cve": cve, "state": state_name, "state_at": None, "owner": None,
                       "attempts": attempts, "history": [], "measurements": {}}, handle)

    def test_a_live_item_beside_done_for_a_published_record_is_retired(self):
        """Reconcile retires the live item beside .json.done when the record is already published."""
        self.record("CVE-2026-128988", "published")
        for suffix in (".json", ".json.done"):
            open(os.path.join(self.queue, "CVE-2026-128988" + suffix), "w").close()
        done = list(STATE.queue_hygiene(self.queue))
        self.assertEqual(["CVE-2026-128988"], [cve for cve, _ in done])
        self.assertFalse(os.path.exists(os.path.join(self.queue, "CVE-2026-128988.json")))

    def test_a_live_item_for_a_published_record_is_retired_with_no_done_file(self):
        """The record alone retires an item: CVE-2026-155980, twelve hours after PR #209 merged.

        Its `.json` stayed live because the retirement lived only in bin/cve-worker-drain.sh, which the
        dispatcher stops running for a CVE it skips (`the record says published: the work is done and
        merged`), so goal `queue-moving` reported finished work as queued work on every tick past the
        six-hour grace. The attempt counter beside it is carried into the record before it goes, the way
        import_legacy() carries it, so retiring the item does not reset the attempt history.
        """
        self.record("CVE-2026-155980", "published")
        item = os.path.join(self.queue, "CVE-2026-155980.json")
        open(item, "w").close()
        with open(os.path.join(self.queue, "CVE-2026-155980.attempts"), "w") as handle:
            handle.write("2\n")
        done = list(STATE.queue_hygiene(self.queue))
        self.assertEqual(1, len(done))
        cve, what = done[0]
        self.assertEqual("CVE-2026-155980", cve)
        self.assertIn("retired the queue item", what)
        self.assertIn("attempt counter", what)
        self.assertFalse(os.path.exists(item))
        self.assertTrue(os.path.exists(os.path.join(self.queue, "CVE-2026-155980.json.done")))
        self.assertFalse(os.path.exists(os.path.join(self.queue, "CVE-2026-155980.attempts")))
        self.assertEqual(2, STATE.load("CVE-2026-155980")["attempts"])

    def test_a_live_item_for_work_the_queue_still_holds_is_never_retired(self):
        """candidate and decided are work still on the queue; hygiene may not sweep them to look clean."""
        items = {"candidate": "CVE-2026-90000", "decided": "CVE-2026-90001"}
        for state_name, cve in items.items():
            self.record(cve, state_name)
            open(os.path.join(self.queue, cve + ".json"), "w").close()
        self.assertEqual([], list(STATE.queue_hygiene(self.queue)))
        for cve in items.values():
            self.assertTrue(os.path.exists(os.path.join(self.queue, cve + ".json")))
            self.assertFalse(os.path.exists(os.path.join(self.queue, cve + ".json.done")))

    def test_a_non_numeric_attempts_field_costs_the_carry_not_the_sweep(self):
        """A malformed record cannot raise out of queue_hygiene; it loses the carry and keeps its file."""
        self.record("CVE-2026-90002", "published", attempts="x")
        item = os.path.join(self.queue, "CVE-2026-90002.json")
        counter = os.path.join(self.queue, "CVE-2026-90002.attempts")
        open(item, "w").close()
        with open(counter, "w") as handle:
            handle.write("3\n")
        done = list(STATE.queue_hygiene(self.queue))
        self.assertEqual([("CVE-2026-90002",
                           "retired the queue item; its record says published and its attempt counter")],
                         done)
        self.assertTrue(os.path.exists(os.path.join(self.queue, "CVE-2026-90002.json.done")))
        self.assertFalse(os.path.exists(counter))
        self.assertEqual("x", STATE.load("CVE-2026-90002")["attempts"])

    def test_an_orphan_attempt_counter_for_a_finished_record_is_removed(self):
        """Reconcile deletes an attempt counter whose item is gone and whose record is not working."""
        self.record("CVE-2026-150185", "published")
        open(os.path.join(self.queue, "CVE-2026-150185.attempts"), "w").close()
        self.assertEqual(["CVE-2026-150185"], [cve for cve, _ in STATE.queue_hygiene(self.queue)])
        self.assertFalse(os.path.exists(os.path.join(self.queue, "CVE-2026-150185.attempts")))

    def test_a_working_items_attempts_and_item_are_left_alone(self):
        """A working record keeps its live item and its attempt counter untouched."""
        self.record("CVE-2026-154269", "working")
        open(os.path.join(self.queue, "CVE-2026-154269.json"), "w").close()
        open(os.path.join(self.queue, "CVE-2026-154269.attempts"), "w").close()
        self.assertEqual([], list(STATE.queue_hygiene(self.queue)))
        self.assertTrue(os.path.exists(os.path.join(self.queue, "CVE-2026-154269.json")))
        self.assertTrue(os.path.exists(os.path.join(self.queue, "CVE-2026-154269.attempts")))


class Observation(unittest.TestCase):
    """The measurement must not confuse "not started" with "gave up" - a rehearsal caught that."""

    def setUp(self):
        """A scratch state directory and an empty repository root."""
        os.makedirs(str(REPO / "tmp"), exist_ok=True)
        self.tmp = tempfile.mkdtemp(dir=str(REPO / "tmp"))
        self.old_records = STATE.RECORDS
        self.old_state = STATE.STATE
        STATE.RECORDS = os.path.join(self.tmp, "lifecycle")
        STATE.STATE = self.tmp

    def tearDown(self):
        """Restore the record path and remove the scratch tree."""
        STATE.RECORDS = self.old_records
        STATE.STATE = self.old_state
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_queued_item_with_no_worktree_is_not_parked(self):
        """The worker creates the worktree when the session starts, so absence is not a verdict."""
        self.assertIsNone(STATE.observe("CVE-1", repo=self.tmp)["suggested"])

    def test_an_item_past_its_attempt_ceiling_with_no_worktree_is_parked(self):
        """Without this the loop retries a worktree it cannot build for ever, one attempt at a time."""
        for _ in range(3):
            STATE.transition("CVE-2", "decided", "accepted", force=True)
            STATE.transition("CVE-2", "working", "attempt", force=True)
        self.assertEqual(STATE.observe("CVE-2", repo=self.tmp)["suggested"], "parked")

    def test_the_drain_cannot_unpark_what_it_parked(self):
        """The component that keeps hitting the same wall may not decide the wall is gone."""
        STATE.transition("CVE-8", "decided", "accepted")
        STATE.transition("CVE-8", "working", "attempt")
        STATE.transition("CVE-8", "parked", "three attempts")
        with self.assertRaises(SystemExit):
            STATE.transition("CVE-8", "decided", "the queue file is still there", owner="drain")

    def test_the_default_owner_cannot_unpark_either(self):
        """--owner defaults to "loop"; a guard naming only "drain" unparks every unqualified call."""
        STATE.transition("CVE-10", "decided", "accepted")
        STATE.transition("CVE-10", "working", "attempt")
        STATE.transition("CVE-10", "parked", "two attempts")
        with self.assertRaises(SystemExit):
            STATE.transition("CVE-10", "decided", "retry the same wall")

    def test_a_decision_lane_may_reopen_a_park(self):
        """A session that read the record and the environment is the loop deciding, not a person."""
        STATE.transition("CVE-9", "decided", "accepted")
        STATE.transition("CVE-9", "working", "attempt")
        STATE.transition("CVE-9", "parked", "three attempts")
        record, _ = STATE.transition("CVE-9", "decided", "the cause was fixed in abc1234",
                                     owner="friction-review", force=True)
        self.assertEqual(record["state"], "decided")
        self.assertEqual(record["owner"], "friction-review")

    def test_a_person_can_reset_a_working_item_to_the_queue(self):
        """Otherwise the only way to retry a broken worktree is to forge the record by hand."""
        STATE.transition("CVE-3", "decided", "accepted")
        STATE.transition("CVE-3", "working", "session")
        STATE.transition("CVE-3", "decided", "a person fixed the worktree")
        self.assertEqual(STATE.load("CVE-3")["state"], "decided")


class ReleasedOwnership(unittest.TestCase):
    """A released CVE belongs to the review lane; the queue must not pull it back into a session."""

    def setUp(self):
        """Scratch records and a scratch repository root."""
        self.tmp = tempfile.mkdtemp()
        self.old = STATE.RECORDS
        STATE.RECORDS = os.path.join(self.tmp, "lifecycle")

    def tearDown(self):
        """Restore the record path and remove the scratch tree."""
        STATE.RECORDS = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_released_item_is_not_observed_into_another_session(self):
        """Seven releases for two CVEs in a day came from reconciling a released record back to work."""
        STATE.transition("CVE-9", "decided", "accepted")
        STATE.transition("CVE-9", "working", "session")
        STATE.transition("CVE-9", "released", "pull request open")
        self.assertIsNone(STATE.observe("CVE-9", repo=self.tmp)["suggested"])

    def test_a_reviewing_item_is_left_alone_too(self):
        """The review lane is the owner from release until the verdict, not only at release."""
        STATE.transition("CVE-9", "decided", "accepted")
        STATE.transition("CVE-9", "working", "session")
        STATE.transition("CVE-9", "released", "pull request open")
        STATE.transition("CVE-9", "reviewing", "review started")
        self.assertIsNone(STATE.observe("CVE-9", repo=self.tmp)["suggested"])

    def test_a_failed_review_can_put_the_work_back(self):
        """Reverting on a failed review is the one path that must return the CVE to a session."""
        STATE.transition("CVE-9", "decided", "accepted")
        STATE.transition("CVE-9", "working", "session")
        STATE.transition("CVE-9", "released", "pull request open")
        STATE.transition("CVE-9", "reviewing", "review started")
        record, _ = STATE.transition("CVE-9", "working", "review failed; revert and fix")
        self.assertEqual(record["state"], "working")


# The guard used to sit between Observation and ReleasedOwnership, so running this file directly
# executed the first eleven tests, reported OK, and never defined the three ReleasedOwnership tests
# at all. A main guard belongs at the end of the file for exactly that reason.
if __name__ == "__main__":
    unittest.main()
