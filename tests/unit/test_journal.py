"""The journal: one envelope shape, one writer path, and the four states a migration passes through.

Purpose
-------
`bin/journal.py` replaces four separate event files with one append-only file, and its whole risk sits in
three places that a reading of the code cannot settle:

1. **The envelope.** All five keys on every row, `rec` carrying the stream's own payload untouched, and
   the discriminator being `stream` rather than any `kind` inside the payload. A row that loses a key or
   reshapes its payload breaks a reader that was promised the object it already knew.
2. **The write.** One `O_APPEND` write under one lock, fsynced before it returns. This is what lets a
   reader that does not lock see whole lines, and it is what makes "the closing row exists" true before
   `bin/dispatch.py` PassGuard.finish releases the lease. Both claims are measured here: a SIGKILL inside
   the write leaves a torn *last* line that readers skip and the next append survives, and forty
   concurrent friction `action`/`decide` calls on one item lose no field.
3. **The dual read.** Four states are legal at any moment - old file only, both, journal only, and the
   old file renamed with the backfill holding its history - and the reader must give the same rows in
   each. The same file proves the equality here; `tests/unit/test_journal_equivalence.py` proves it
   against the shipped parsers and rows copied from the live state directory.

Scratch trees live under the repository's `tmp/` (never /tmp, which is a quota-limited tmpfs here), and
every state directory is passed explicitly, so a test cannot read the host's real state directory.
"""

import datetime
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name, filename):
    """Import one bin/ script by path: bin/ is not a package and every name carries a hyphen."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "bin", filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scratch():
    """A scratch directory under the repository's tmp/, which this host does not quota."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


JOURNAL = load("journal_under_test", "journal.py")

# One row per stream in each stream's own shape, taken from the writers' own fields. Small on purpose:
# what is under test is the envelope and the read rule, and the equivalence suite carries the real rows.
SEED = {
    "dispatch": [{"at": "2026-12-08T10:00:00+00:00", "lane": "friction", "kind": "schedule",
                  "outcome": "ran", "exit": 0, "detail": ""},
                 {"at": "2026-12-08T10:10:00+00:00", "lane": "friction", "kind": "schedule",
                  "outcome": "failed", "exit": 1, "detail": "gate"}],
    "friction": [{"id": 1, "at": "2026-12-08T09:00:00Z", "lane": "worker", "kind": "tool",
                  "what": "one", "where": "bin/x.py:1"},
                 {"id": 1, "at": "2026-12-08T09:00:00Z", "decision": "accept",
                  "because": "reproducible"}],
    "candidate": [{"id": "CVE-2026-0001", "decision": "accept", "at": "2026-12-08T08:00:00+00:00"}],
    "reclaim": [{"resource": "checkout", "reclaimed_at": "2026-12-08T07:00:00+00:00",
                 "why": "expired at 2026-12-08T06:00:00+00:00", "holder": "gone", "pid": 4242}],
}


class Envelopes(unittest.TestCase):
    """One row, five keys, and a payload that is handed back unchanged."""

    def setUp(self):
        """A scratch state directory."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)

    def test_every_row_carries_the_five_keys_and_the_payload_unchanged(self):
        """The envelope is the contract: v, stream, at, src and rec, and rec is the row the writer wrote."""
        rec = dict(SEED["friction"][0])
        JOURNAL.append("friction", rec, state=self.state)
        with open(JOURNAL.journal_path(self.state)) as handle:
            line = json.loads(handle.read().splitlines()[-1])
        self.assertEqual(sorted(line), ["at", "rec", "src", "stream", "v"])
        self.assertEqual((line["v"], line["stream"], line["src"]), (1, "friction", "live"))
        self.assertEqual(line["rec"], rec, "the payload was reshaped on the way in")
        # `at` is the journal's clock, in the offset form every other record here uses, and it parses.
        self.assertIsNotNone(JOURNAL._state_for("friction", None, self.state))
        moment = datetime.datetime.fromisoformat(line["at"])
        self.assertIsNotNone(moment.tzinfo, "the envelope's at has no timezone")

    def test_the_discriminator_is_the_stream_and_every_stream_is_accepted(self):
        """A dispatch row already carries `kind`; the stream is what a reader filters on."""
        for stream, rows in SEED.items():
            JOURNAL.append(stream, rows[0], state=self.state)
        self.assertEqual(sorted(row["stream"] for row in JOURNAL._envelopes(self.state)),
                         sorted(SEED))
        with self.assertRaises(ValueError):
            JOURNAL.append("outcomes", {"lane": "x"}, state=self.state)
        self.assertFalse(os.path.exists(JOURNAL.journal_path(self.state)) and
                         JOURNAL.rows("dispatch", state=self.state) == [])

    def test_a_payload_that_is_not_an_object_is_refused_rather_than_written(self):
        """Every reader calls .get() on the payload; a list written here would crash one of them."""
        # A payload that is not a JSON object is a type error, whatever the non-object is: a list and
        # a string are refused the same way, and neither may reach the file.
        with self.assertRaises(TypeError):
            JOURNAL.append("dispatch", ["not", "an", "object"], state=self.state)
        with self.assertRaises(TypeError):
            JOURNAL.append("dispatch", "text", state=self.state)


class Writing(unittest.TestCase):
    """One lock, one write, and a killed writer that costs its own line and nothing else."""

    def setUp(self):
        """A scratch state directory."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)

    def test_append_waits_for_the_lock_instead_of_writing_through_it(self):
        """Two writers serialize on the journal lock; a writer that ignored it would splice lines."""
        worker = threading.Thread(target=JOURNAL.append,
                                  args=("dispatch", SEED["dispatch"][0]),
                                  kwargs={"state": self.state})
        with JOURNAL._lock(self.state):
            worker.start()
            worker.join(0.2)
            self.assertTrue(worker.is_alive(), "append wrote while another holder had the lock")
        worker.join(10)
        self.assertFalse(worker.is_alive(), "append never returned after the lock was released")
        self.assertEqual(len(JOURNAL.rows("dispatch", state=self.state)), 1)

    def test_twenty_threads_write_twenty_whole_lines(self):
        """The single O_APPEND write is the property; the measurement is that no line is spliced."""
        def writer(index):
            """Append one row that names its own writer, so a splice would be visible."""
            JOURNAL.append("dispatch", {"lane": "friction", "at": "2026-12-08T10:00:00+00:00",
                                        "index": index, "outcome": "ran"}, state=self.state)

        threads = [threading.Thread(target=writer, args=(index,)) for index in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        rows = JOURNAL.rows("dispatch", state=self.state)
        self.assertEqual(sorted(row["index"] for row in rows), list(range(20)))

    def test_a_torn_line_is_skipped_and_the_next_append_survives(self):
        """A killed writer leaves a prefix of the line it was writing; readers cost that line only."""
        JOURNAL.append("dispatch", SEED["dispatch"][0], state=self.state)
        with open(JOURNAL.journal_path(self.state), "a") as handle:
            handle.write('{"at": "2026-12-08T10:30:00+00:00", "rec": {"lane": "tor')
        self.assertEqual(JOURNAL.rows("dispatch", state=self.state), [SEED["dispatch"][0]])
        JOURNAL.append("dispatch", SEED["dispatch"][1], state=self.state)
        self.assertEqual(JOURNAL.rows("dispatch", state=self.state), SEED["dispatch"])
        with open(JOURNAL.journal_path(self.state)) as handle:
            self.assertIn('"lane": "tor', handle.read(),
                          "the torn bytes were repaired; this file is append-only")

    def test_a_sigkill_inside_the_write_leaves_a_torn_last_line(self):
        """The kill is injected inside the single write, which is the window the design claims to survive.

        A byte-level SIGKILL inside one `write(2)` cannot be scheduled from outside the process, so the
        child halves the buffer and kills itself before the write returns: that is the same state the
        kernel leaves a process killed mid-append in, and it is reached from the shipped append path
        rather than by writing a prefix by hand.
        """
        child = r'''
import importlib.util, os, signal, sys
spec = importlib.util.spec_from_file_location("journal_child", sys.argv[1])
journal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journal)
real_write = os.write
def halved(handle, data):
    """Write half of the line, then die of SIGKILL before the write can return."""
    real_write(handle, data[:max(1, len(data) // 2)])
    os.kill(os.getpid(), signal.SIGKILL)
    return 0
os.write = halved
journal.append("dispatch", {"lane": "friction", "outcome": "ran"}, state=sys.argv[2])
'''
        JOURNAL.append("dispatch", SEED["dispatch"][0], state=self.state)
        done = subprocess.run([sys.executable, "-c", child, os.path.join(ROOT, "bin", "journal.py"),
                               self.state], capture_output=True, text=True)
        self.assertEqual(-signal.SIGKILL, done.returncode, done.stderr)
        self.assertEqual(JOURNAL.rows("dispatch", state=self.state), [SEED["dispatch"][0]],
                         "the killed append was read as a row")
        with open(JOURNAL.journal_path(self.state)) as handle:
            lines = handle.read().splitlines()
        self.assertEqual(len(lines), 2, "the killed write did not leave its torn line behind")
        with self.assertRaises(ValueError):
            json.loads(lines[-1])
        JOURNAL.append("dispatch", SEED["dispatch"][1], state=self.state)
        self.assertEqual(len(JOURNAL.rows("dispatch", state=self.state)), 2,
                         "the append after the kill did not survive")


class Migration(unittest.TestCase):
    """The four legal states of a state directory, and the same rows in every one of them."""

    def setUp(self):
        """A scratch state directory with each stream's old file seeded, one of them torn."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        for stream, rows in SEED.items():
            path = JOURNAL.legacy_path(stream, self.state)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as handle:
                for row in rows:
                    handle.write(json.dumps(row) + "\n")
                if stream == "dispatch":
                    # The torn line is terminated: this is a simulated kill, and a reader that appends
                    # to the file later (the verify test) needs the torn line to be one line of its own.
                    handle.write('{"at": "2026-12-08T10:20:00+00:00", "lane": "frus\n')

    def old_only(self, stream):
        """The rows the old file holds, which is what the unified reader must return first."""
        with open(JOURNAL.legacy_path(stream, self.state)) as handle:
            return [json.loads(line) for line in handle.read().splitlines() if line.strip()
                    and line.startswith("{") and line.endswith("}")]

    def test_a_directory_that_is_old_only_reads_its_old_files(self):
        """Nothing has been migrated: the old files are the history and the journal does not exist."""
        self.assertFalse(os.path.exists(JOURNAL.journal_path(self.state)))
        for stream in SEED:
            self.assertEqual(JOURNAL.rows(stream, state=self.state), self.old_only(stream), stream)
            self.assertFalse(JOURNAL.verify(JOURNAL.legacy_path(stream, self.state), stream,
                                           state=self.state)["ok"],
                             "%s verified with nothing backfilled" % stream)

    def test_a_backfill_while_the_old_file_exists_changes_nothing_a_reader_sees(self):
        """Backfilling before the cutover duplicates nothing, because live rows and backfilled rows are
        read from different files in different states - both-files must equal old-only, byte for byte."""
        before = {stream: JOURNAL.rows(stream, state=self.state) for stream in SEED}
        for stream in SEED:
            self.assertEqual(JOURNAL.backfill(JOURNAL.legacy_path(stream, self.state), stream,
                                              state=self.state), len(SEED[stream]), stream)
            self.assertEqual(JOURNAL.rows(stream, state=self.state), before[stream],
                             "%s changed its rows when it was backfilled" % stream)
            self.assertTrue(JOURNAL.verify(JOURNAL.legacy_path(stream, self.state), stream,
                                          state=self.state)["ok"], stream)

    def test_a_renamed_old_file_leaves_the_backfill_as_the_history(self):
        """After the rename the journal alone answers, with the same rows and none of them twice."""
        before = {stream: JOURNAL.rows(stream, state=self.state) for stream in SEED}
        for stream in SEED:
            path = JOURNAL.legacy_path(stream, self.state)
            JOURNAL.backfill(path, stream, state=self.state)
            JOURNAL.append(stream, SEED[stream][0], state=self.state)
            os.rename(path, path + ".migrated")
            self.assertEqual(JOURNAL.rows(stream, state=self.state), before[stream] + [SEED[stream][0]],
                             "%s lost or duplicated rows when its old file was renamed" % stream)
            # The frozen copy is still the evidence: verify keeps working after the old name is gone.
            self.assertTrue(JOURNAL.verify(path, stream, state=self.state)["ok"], stream)

    def test_a_half_finished_backfill_is_legal_and_finished_by_running_it_again(self):
        """A backfill killed halfway must leave a readable state, not a requirement to start over."""
        path = JOURNAL.legacy_path("friction", self.state)
        first = SEED["friction"][0]
        with open(path, "w") as handle:
            handle.write(json.dumps(first) + "\n")
        self.assertEqual(1, JOURNAL.backfill(path, "friction", state=self.state))
        with open(path, "a") as handle:
            handle.write(json.dumps(SEED["friction"][1]) + "\n")
        self.assertEqual(JOURNAL.rows("friction", state=self.state), SEED["friction"],
                         "a partially backfilled stream stopped reading its old file")
        self.assertFalse(JOURNAL.verify(path, "friction", state=self.state)["ok"])
        self.assertEqual(1, JOURNAL.backfill(path, "friction", state=self.state),
                         "the resumed backfill copied a row it already had")
        self.assertTrue(JOURNAL.verify(path, "friction", state=self.state)["ok"])
        self.assertEqual(0, JOURNAL.backfill(path, "friction", state=self.state),
                         "a second backfill of a finished stream added rows")
        os.rename(path, path + ".migrated")
        self.assertEqual(JOURNAL.rows("friction", state=self.state), SEED["friction"])

    def test_verify_names_what_is_missing_rather_than_answering_no(self):
        """Multiset equality, not a set: these files legitimately repeat a payload."""
        path = JOURNAL.legacy_path("dispatch", self.state)
        self.assertEqual(2, len(JOURNAL.rows("dispatch", state=self.state)))
        JOURNAL.backfill(path, "dispatch", state=self.state)
        with open(path, "a") as handle:
            handle.write(json.dumps(SEED["dispatch"][0]) + "\n")
        result = JOURNAL.verify(path, "dispatch", state=self.state)
        self.assertFalse(result["ok"])
        self.assertEqual((result["legacy"], result["backfilled"]), (3, 2))
        self.assertEqual(result["missing"], [JOURNAL.payload_hash(SEED["dispatch"][0])])
        self.assertEqual(result["extra"], [])
        self.assertEqual(1, JOURNAL.backfill(path, "dispatch", state=self.state))
        self.assertTrue(JOURNAL.verify(path, "dispatch", state=self.state)["ok"])

    def test_an_unreadable_journal_is_not_an_empty_one(self):
        """An absent journal is no rows; a journal nobody can read must be distinguishable from that."""
        # The journal is absent but the old file is the history, so the stream is not empty - and the
        # answer must come from the old file, not an error and not nothing.
        self.assertEqual(JOURNAL.rows("dispatch", state=self.state), self.old_only("dispatch"))
        shutil.rmtree(os.path.join(self.state, "dispatch"))
        os.makedirs(JOURNAL.journal_path(self.state))
        with self.assertRaises(OSError):
            JOURNAL.rows("dispatch", state=self.state)


class TheDigestIsBlindNotZero(unittest.TestCase):
    """A digest that cannot read the journal says so; it must never print a measured zero."""

    def setUp(self):
        """A scratch state directory whose journal is a directory, so it cannot be read."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        os.makedirs(JOURNAL.journal_path(self.state))
        self.digest = load("digest_for_blind", "digest.py")

    def test_an_unreadable_journal_puts_a_blind_line_on_the_digest(self):
        """The page's own rule: "nothing ran" and "nobody can tell" are opposite answers."""
        self.digest.STATE = self.state
        self.digest.BLIND.clear()
        lines = self.digest.section_dispatch()
        self.assertIn("could not be read", "\n".join(lines))
        self.assertTrue(any("dispatcher journal" in note for note in self.digest.BLIND),
                        "the section answered without blinding the page: %r" % (self.digest.BLIND,))


class FortyConcurrentFrictionCalls(unittest.TestCase):
    """friction-3, after the writer moved: one item, twenty attempts and twenty decisions, no lost field.

    `bin/friction.py` holds its ledger lock across the read and the write, and `bin/journal.py` takes its
    own lock inside that one. The measurement is the property that motivated friction-3: a close that
    erased a decision reopens a fix the loop had already shipped.
    """

    def setUp(self):
        """A scratch state directory with one reported friction item."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        self.friction = load("friction_for_journal", "friction.py")
        self.item = self.friction.add("worker", "the reload command exits 0 doing nothing", "gate",
                                      "bin/gateway-reload.sh:41", "CVE-1", self.state)

    def test_forty_concurrent_action_and_decide_calls_lose_no_field(self):
        """Every subprocess is a real writer: a thread test would share one interpreter and one buffer."""
        script = os.path.join(ROOT, "bin", "friction.py")
        processes = []
        for index in range(40):
            if index % 2:
                argv = [sys.executable, script, "--state", self.state, "action", "1",
                        "--what", "attempt"]
            else:
                argv = [sys.executable, script, "--state", self.state, "adjudicate", "1",
                        "--accept", "--because", "the failure reproduces"]
            processes.append(subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                                              stderr=subprocess.PIPE, text=True))
        for done in processes:
            _out, err = done.communicate(timeout=120)
            self.assertEqual(0, done.returncode, err)
        record = self.friction.fold(
            self.friction.read(self.friction.ledger_path(self.state)))[1]
        self.assertEqual(record["decision"], "accept", "a concurrent action erased the decision")
        self.assertEqual(record["action"], "attempt", "a concurrent decision erased the action")
        self.assertEqual(record["because"], "the failure reproduces")
        self.assertEqual(record["what"], self.item["what"], "the report itself was rewritten")
        self.assertIn("decided_at", record)
        self.assertIn("actioned_at", record)
        # One row for the report and forty for the updates: the journal is where they all went.
        self.assertEqual(41, len(JOURNAL.rows("friction", state=self.state)))
        self.assertFalse(os.path.exists(self.friction.ledger_path(self.state)),
                         "a writer still wrote the old ledger")


if __name__ == "__main__":
    unittest.main()
