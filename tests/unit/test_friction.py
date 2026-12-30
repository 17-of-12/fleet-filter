"""The friction channel: per-obstacle records, one fold, and a decision that does not erase history.

The research report this programme produced measured an end-of-session friction instruction at 34 of 73
short dispatches and 0 of 1 long ones. This ledger exists because this loop is the long regime: the
report has to happen where the obstacle is, not where the session ends.
"""

import contextlib
import importlib.util
import io
import os
import shutil
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/friction.py, whose name is not a module identifier only by convention."""
    spec = importlib.util.spec_from_file_location("friction", os.path.join(ROOT, "bin", "friction.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_digest():
    """Import bin/digest.py the same way, so the digest sections can be called, not quoted."""
    spec = importlib.util.spec_from_file_location("digest", os.path.join(ROOT, "bin", "digest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FRICTION = load()
DIGEST = load_digest()


class Recording(unittest.TestCase):
    """What gets written, and what a torn line costs."""

    def setUp(self):
        """A scratch state directory."""
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        """Remove the scratch tree."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_an_item_records_where_and_kind(self):
        """A report without a location cannot be turned into a change on disk."""
        record = FRICTION.add("worker", "the reload command exits 0 doing nothing", "gate",
                              "bin/gateway-reload.sh:41", "CVE-1", self.tmp)
        self.assertEqual((record["id"], record["kind"], record["lane"]), (1, "gate", "worker"))
        self.assertEqual(record["where"], "bin/gateway-reload.sh:41")

    def test_ids_are_unique_across_lanes(self):
        """Two lanes write to one ledger; a repeated id would let one decision answer both."""
        FRICTION.add("worker", "first", "tool", "", "", self.tmp)
        second = FRICTION.add("review", "second", "doc", "", "", self.tmp)
        self.assertEqual(second["id"], 2)

    def test_a_torn_line_does_not_lose_the_rest(self):
        """The ledger is appended by two processes; one bad line must not blind the digest."""
        path = FRICTION.ledger_path(self.tmp)
        os.makedirs(self.tmp, exist_ok=True)
        with open(path, "w") as handle:
            handle.write('{"id": 1, "what": "kept"}\n')
            handle.write('{"id": 2, "what": "torn"\n')
        items = FRICTION.open_items(FRICTION.read(path))
        self.assertEqual([i["id"] for i in items], [1])

    def test_a_refusal_is_recorded_rather_than_deleted(self):
        """A rejection is a judgement about the environment, and the next session should see it."""
        FRICTION.add("worker", "unclear instruction", "prompt", "", "", self.tmp)
        FRICTION.decide(1, "reject", "the instruction was clear; the agent misread it", self.tmp)
        self.assertEqual(FRICTION.open_items(FRICTION.read(FRICTION.ledger_path(self.tmp))), [])
        folded = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(self.tmp)))
        self.assertEqual(folded[1]["decision"], "reject")

    def test_a_decision_can_be_revisited(self):
        """Last record wins, so a person can change their mind without rewriting history."""
        FRICTION.add("worker", "slow reload", "host", "", "", self.tmp)
        FRICTION.decide(1, "reject", "not worth a change", self.tmp)
        FRICTION.decide(1, "accept", "reproduced twice; worth a timer", self.tmp)
        folded = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(self.tmp)))
        self.assertEqual(folded[1]["decision"], "accept")

    def test_an_empty_report_is_refused(self):
        """A blank line would record compliance without saying what went wrong."""
        with self.assertRaises(SystemExit):
            FRICTION.add("worker", "   ", "tool", "", "", self.tmp)


class TheActionableSet(unittest.TestCase):
    """What the worker may take, decided by the ledger and not by the queue directory.

    The queue directory says a file exists; the ledger says whether the item is still work. A worker
    that reads the directory takes done items again, and one that treats an attempt as closure leaves
    a failed attempt in the queue forever - the 2026-12-24 incident, where a gave-up park aged out
    unseen because nothing ever re-read it.
    """

    def setUp(self):
        """A scratch state directory."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def accepted(self, what):
        """One accepted item, returned by its id."""
        record = FRICTION.add("worker", what, "tool", "bin/x.py:1", "", self.tmp)
        FRICTION.decide(record["id"], "accept", "worth fixing", self.tmp)
        return record["id"]

    def actionable(self):
        """The ledger's own answer, read from the scratch state and nothing else."""
        return FRICTION.actionable(FRICTION.read(os.path.join(self.tmp, "friction.jsonl")))

    def test_an_attempted_item_stays_actionable(self):
        """An attempt is work that did not close the item; taking it again is the retry, and the
        attempt count on the queue file is what bounds it."""
        item_id = self.accepted("a failed attempt did not fix this")
        FRICTION.action(item_id, "attempt", "", self.tmp)
        self.assertEqual([row["id"] for row in self.actionable()], [item_id])

    def test_done_and_gave_up_items_leave_the_actionable_set(self):
        """`done` says the work is finished; `gave-up` says the lane is finished with the item and
        the queue gate's gave-up path is the only thing that moves it on."""
        done_id = self.accepted("finished")
        gave_up_id = self.accepted("could not be run")
        FRICTION.action(done_id, "done", "abc1234", self.tmp)
        FRICTION.action(gave_up_id, "gave-up", "", self.tmp)
        self.assertEqual(self.actionable(), [])

    def test_reopen_is_one_more_pass_with_a_count(self):
        """The reopen clears the closure so the worker may take the item again, resets the decision
        to accept, and counts itself - the queue gate reads that count to decide when to stop
        re-queueing."""
        item_id = self.accepted("parked after the attempt ceiling")
        FRICTION.action(item_id, "gave-up", "", self.tmp)
        reopened = FRICTION.reopen_item(item_id, "the failure still reproduces", self.tmp)
        self.assertEqual((reopened["decision"], reopened["requeues"]), ("accept", 1))
        self.assertNotIn("action", reopened)
        self.assertTrue(reopened["reopened_at"])
        self.assertEqual([row["id"] for row in self.actionable()], [item_id])

    def test_reopen_counts_again_on_a_second_pass(self):
        """The count is cumulative: a second reopen says the gate has re-queued this item twice."""
        item_id = self.accepted("parked, re-queued, parked again")
        FRICTION.reopen_item(item_id, "first requeue", self.tmp)
        FRICTION.action(item_id, "gave-up", "", self.tmp)
        reopened = FRICTION.reopen_item(item_id, "second requeue", self.tmp)
        self.assertEqual(reopened["requeues"], 2)

    def test_reopen_refuses_an_unknown_item(self):
        """A reopen without a record would mint an item the queue gate has never seen."""
        with self.assertRaises(SystemExit):
            FRICTION.reopen_item(99, "no such item", self.tmp)


class LedgerLock(unittest.TestCase):
    """friction-3: several lanes write this one file, and the fold is last-record-wins.

    `test_ids_are_unique_across_lanes` above adds two items one after the other, so it cannot see the
    defect that ticket reports: with nothing running concurrently there is nothing to race, and the
    unlocked version passed it. Measured on that version (bin/friction.py at 89c7277^), eight concurrent
    adds produced ids [1, 1, 1, 2, 3, 4, 5, 5] and `list` answered with five items, and a concurrent
    `action` and `decide` on one item lost one of their two fields in 11 of 40 runs. So the lock is
    tested by racing, not by reading the file for the word "flock".
    """

    def setUp(self):
        """A scratch ledger, and the burst cap out of the way - eight reports is past one lane's ceiling."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["FLEET_FILTER_FRICTION_FORCE"] = "1"
        self.addCleanup(os.environ.pop, "FLEET_FILTER_FRICTION_FORCE", None)

    def race(self, calls):
        """Run every callable in its own thread, all released by one barrier, and return their results.

        The barrier is the point. Without it the threads start far enough apart that a
        read-compute-append with no lock still mostly works, and the test passes on the broken code by
        timing alone - which is how a lock that only covers one function shipped green twice.
        """
        gate = threading.Barrier(len(calls))
        results = [None] * len(calls)
        errors = []

        def run(index):
            """Wait for the gate, then call one callable and keep its result or its failure."""
            gate.wait()
            try:
                results[index] = calls[index]()
            except Exception as exc:
                errors.append("%s: %s" % (type(exc).__name__, exc))

        threads = [threading.Thread(target=run, args=(index,)) for index in range(len(calls))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(errors, [])
        return results

    def test_eight_concurrent_adds_mint_eight_ids(self):
        """Two reports that share an id are one report to the fold, so half of the lane goes unread."""
        written = self.race([lambda n=n: FRICTION.add("worker", "obstacle %d" % n, "tool",
                                                      "bin/x.py:1", "", self.tmp) for n in range(8)])
        self.assertEqual(sorted(r["id"] for r in written), list(range(1, 9)))
        self.assertEqual(sorted(r["id"] for r in FRICTION.read(FRICTION.ledger_path(self.tmp))),
                         list(range(1, 9)))

    def test_every_writer_waits_for_the_ledger_lock(self):
        """add, action and decide all write through the lock; a plain open(path, "a") is not a lock.

        This is the check that keeps the fix in place: a lock inside `add` alone leaves `action` and
        `decide` free to write over a record they read before the first write landed.
        """
        FRICTION.add("worker", "an item to close", "tool", "bin/x.py:1", "", self.tmp)
        FRICTION.decide(1, "accept", "reproduced", self.tmp)
        ledger = FRICTION.ledger_path(self.tmp)
        writers = {
            "add": lambda: FRICTION.add("review", "a second report", "tool", "bin/y.py:1", "",
                                        self.tmp),
            "action": lambda: FRICTION.action(1, "done", "abc1234", self.tmp),
            "decide": lambda: FRICTION.decide(1, "accept", "decided twice", self.tmp),
        }
        for name, write in writers.items():
            with self.subTest(writer=name):
                before = len(FRICTION.read(ledger))
                with FRICTION.lock(ledger):
                    thread = threading.Thread(target=write)
                    thread.start()
                    time.sleep(0.25)
                    self.assertEqual(len(FRICTION.read(ledger)), before,
                                     "%s wrote while another writer held the lock" % name)
                thread.join(60)
                self.assertEqual(len(FRICTION.read(ledger)), before + 1,
                                 "%s never wrote once the lock was free" % name)

    def test_a_close_and_a_decision_on_one_item_both_survive(self):
        """A writer that starts from a stale read appends a record missing the other's field.

        11 of 40 runs on the unlocked version lost one of the two - usually the `done`, which is how a
        shipped fix gets redispatched. With the read inside the lock every run keeps both.
        """
        for _ in range(8):
            state = tempfile.mkdtemp()
            FRICTION.add("worker", "an item", "tool", "bin/x.py:1", "", state)
            self.race([lambda s=state: FRICTION.action(1, "done", "abc1234", s),
                       lambda s=state: FRICTION.decide(1, "accept", "reproduced", s)])
            folded = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(state)))
            self.assertEqual(folded[1].get("decision"), "accept", "the decision was lost")
            self.assertEqual(folded[1].get("action"), "done", "the close was lost")
            shutil.rmtree(state, ignore_errors=True)


class CommandLine(unittest.TestCase):
    """The subcommands themselves, because calling a function is not the same as calling the command.

    The suites above import and call the functions, so a command line that fails to parse - or a local
    in main() that shadows the function it calls - ships green. Running the command is the only way to
    catch that, and a fix the lane cannot close reads as a fix that never happened.
    """

    def setUp(self):
        """A scratch state directory, so the command writes a ledger this test owns and discards."""
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_cli(self, *argv):
        """Run one subcommand against the scratch ledger and return its exit code and its stdout."""
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = FRICTION.main(["--state", self.tmp] + list(argv))
        return code, buffer.getvalue()

    def test_add_through_the_cli_stores_the_artifact_it_was_given(self):
        """`add --artifact <file>` parsed the flag and passed it away; the API tests could not see it.

        The class docstring's own rule - running the command is the only way to catch a flag main()
        drops - and PR #206's head proved it: `main()` called `add(...)` without `artifact=args.artifact`,
        so the stated file was discarded and the record fell back to the `--where` path.
        """
        source = os.path.join(self.tmp, "structure.txt")
        with open(source, "w") as handle:
            handle.write("die() {\n}\n")
        code, printed = self.run_cli("add", "--lane", "review", "--kind", "tool",
                                     "--what", "gate answers 403 without a User-Agent",
                                     "--where", "bin/no-such-unit.sh:1",
                                     "--artifact", source)
        self.assertEqual(code, 0, printed)
        code, shown = self.run_cli("show", "1")
        self.assertEqual(code, 0, shown)
        self.assertIn('"path": "%s"' % os.path.abspath(source), shown)
        self.assertIn("die() {", shown)

    def test_the_close_command_the_runbook_shows_is_the_one_that_works(self):
        """`action <id> --what done --commit <sha>` is how every fix gets closed, so run it, don't import it."""
        FRICTION.add("worker", "gateway-reload.sh exits 0 when systemctl needs sudo", "tool",
                     "bin/gateway-reload.sh:1", "CVE-1", self.tmp)
        code, printed = self.run_cli("action", "1", "--what", "done", "--commit", "abc1234")
        self.assertEqual(code, 0, printed)
        code, printed = self.run_cli("status", "1")
        self.assertEqual((code, printed.strip()), (0, "done"))

    def test_all_prints_the_decision_and_the_action_it_stands_on(self):
        """The printed line is what other tooling greps; it once showed the decision in both columns."""
        FRICTION.add("worker", "an item worth fixing", "tool", "bin/x.py:1", "", self.tmp)
        FRICTION.decide(1, "accept", "reproduced", self.tmp)
        FRICTION.action(1, "done", "abc1234", self.tmp)
        code, printed = self.run_cli("all")
        self.assertEqual(code, 0, printed)
        self.assertIn("1    worker  tool   an item worth fixing -> accept [done]", printed)

    def test_show_prints_one_record_with_the_artifact_it_was_written_from(self):
        """`list` and `all` print one line per item; the evidence it was filed on had no reader at all.

        friction-228's adjudication needed to re-read what item 227 had quoted, and the only way was to
        parse the journal by hand - which is how a quoted number and a stored file drift apart unnoticed.
        `show` prints the folded record, so `show <id>` answers "what did this entry actually hold" and an
        unknown id is refused the way `revise` refuses one.
        """
        source = os.path.join(self.tmp, "structure.txt")
        with open(source, "w") as handle:
            handle.write("die() {\n}\n")
        FRICTION.add("review", "the section lists functions only", "doc", "%s:1" % source, "PR-204",
                     self.tmp)
        code, printed = self.run_cli("show", "1")
        self.assertEqual(code, 0, printed)
        self.assertIn("die() {", printed)
        self.assertIn('"artifact"', printed)
        self.assertIn('"lane": "review"', printed)
        with self.assertRaises(SystemExit) as caught:
            FRICTION.show(99, self.tmp)
        self.assertIn("no item 99", str(caught.exception))

    def test_list_and_status_answer_on_an_empty_ledger(self):
        """An empty ledger is the normal state of a fresh host; the commands answer instead of raising."""
        self.assertEqual((self.run_cli("list")[0], self.run_cli("list")[1].strip()),
                         (0, "friction: nothing awaiting adjudication"))
        self.assertEqual(self.run_cli("status", "1"), (0, "unknown\n"))

    def test_a_repro_with_shell_control_is_refused_by_the_cli(self):
        """Q4-02 at the command line: a pipe in --repro is refused before anything runs.

        The marker is the proof it matters: under the old `shell=True` execution the pipe would have
        run `touch` and created it. The refusal names the rule, so the lane knows what to file instead.
        """
        marker = os.path.join(self.tmp, "cli-shell-ran")
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("add", "--what", "the command fails", "--repro",
                         "true | touch %s" % marker)
        self.assertIn("without a shell", str(caught.exception))
        self.assertFalse(os.path.exists(marker), "the pipe ran under a shell that no longer exists")
        self.assertEqual(self.run_cli("list")[1].strip(), "friction: nothing awaiting adjudication")

    def test_a_report_filed_from_outside_the_tree_is_refused_by_the_cli(self):
        """`proof.cwd` is where the gate re-runs the proof, so filing from outside the checkout is
        refused rather than stored with a directory the gate would have to run in (Q4-02)."""
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        if FRICTION.inside_repo(outside):
            self.skipTest("the system temp directory is inside the repository tree")
        old = os.getcwd()
        os.chdir(outside)
        try:
            with self.assertRaises(SystemExit) as caught:
                self.run_cli("add", "--what", "the command fails", "--repro", "false")
        finally:
            os.chdir(old)
        self.assertIn("outside the repository tree", str(caught.exception))


class Wiring(unittest.TestCase):
    """The channel is only a channel if the lanes write to it and the digest reads it."""

    def test_both_session_prompts_ask_for_a_report_where_it_happens(self):
        """The measured failure mode was saving the report for the end of a long session."""
        for name in ("cve-worker.sh", "pr-review-worker.sh"):
            with open(os.path.join(ROOT, "bin", name)) as handle:
                text = handle.read()
            self.assertIn("bin/friction.py add", text, name)
            self.assertNotIn("## Friction\n\nAt the end", text, name)

    def test_the_digest_shows_items_awaiting_a_decision(self):
        """An unread channel teaches the next session that reporting is theatre.

        Reading digest.py for the word "section_friction" proves only that the word is in the file: the
        section raised on a ledger with a non-integer id while the string check still passed. So the
        ledger is seeded and the section is actually called, then its lines are asserted on.
        """
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with open(os.path.join(ROOT, "bin", "digest.py")) as handle:
            text = handle.read()
        self.assertIn("section_friction", text)
        self.assertIn("friction.jsonl", text)

        old_state = DIGEST.STATE
        self.addCleanup(setattr, DIGEST, "STATE", old_state)
        DIGEST.STATE = tmp
        self.assertEqual(DIGEST.section_friction(), ["- none recorded"])
        FRICTION.add("review", "the packet script exits 0 and writes nothing", "gate",
                     "bin/review-packet.sh:1", "CVE-1", tmp)
        lines = DIGEST.section_friction()
        self.assertIn("- 1 awaiting adjudication", lines)
        self.assertIn("- **#1 (gate)** the packet script exits 0 and writes nothing"
                      " \u2014 bin/review-packet.sh:1", lines)


if __name__ == "__main__":
    unittest.main()
