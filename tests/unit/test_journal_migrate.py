"""`bin/journal.py migrate`: the four states, the failed proof, the rename, and running it twice.

Purpose
-------
`migrate` is the one command that renames a stream's old file, so the claims worth pinning are the ones
where a mistake destroys evidence rather than losing a row:

1. **The four states.** A stream may be old-only (nothing migrated yet), both (the old file plus live
   rows), renamed (an earlier run did it), or journal-only (there never was an old file). Three of them
   are migrated or reported; the fourth is refused, because a command that renamed a file that does not
   exist would report success having done nothing.
2. **The failed proof refuses the rename.** `backfill` copies what is missing and `verify` compares
   payload-hash multisets. When the journal holds a row the old file does not - a stale backfill from an
   earlier, larger history - the proof fails and the old file must be *left where it is*: a rename there
   would freeze a journal that does not hold the history, and the evidence would no longer be the whole
   answer.
3. **The rename never unlinks.** The frozen `<name>.migrated` copy is byte-for-byte the old file, because
   it is what a later `verify` (and a person) compares against. A `.migrated` file that already exists is
   never written over either.
4. **Idempotency.** A second run says `already-migrated`, appends nothing, and renames nothing.
5. **`--stream all`** walks the four streams in the rollout order and stops at the first failure, so the
   streams after it keep their old files and their history instead of being half-migrated behind a
   failure nobody read.

Nothing here renames or reads the host's state directory: every state root is a scratch directory under
the repository's `tmp/`.
"""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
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


JOURNAL = load("migrate_journal", "journal.py")

# One stream's history in each stream's own shape, the way the writers wrote it.
HISTORY = {
    "dispatch": [{"at": "2026-12-08T10:00:00+00:00", "lane": "friction", "kind": "schedule",
                  "outcome": "ran", "exit": 0, "detail": ""},
                 {"at": "2026-12-08T10:10:00+00:00", "lane": "friction", "kind": "schedule",
                  "outcome": "failed", "exit": 1, "detail": "gate"}],
    "friction": [{"id": 1, "at": "2026-12-08T09:00:00Z", "lane": "worker", "kind": "tool",
                  "what": "one", "where": "bin/x.py:1"},
                 {"id": 1, "at": "2026-12-08T09:05:00Z", "decision": "accept",
                  "because": "reproducible"}],
    "candidate": [{"id": "CVE-2026-0001", "decision": "accept", "at": "2026-12-08T08:00:00+00:00"},
                  {"id": "CVE-2026-0002", "decision": "reject", "reason": "local-only",
                   "at": "2026-12-08T08:05:00+00:00"}],
    "reclaim": [{"resource": "checkout", "reclaimed_at": "2026-12-08T07:00:00+00:00",
                 "why": "holder pid 4242 is gone", "previous": {"holder": "gone"},
                 "holder": "dispatch:1", "pid": 4242}],
}


class Migrate(unittest.TestCase):
    """One scratch state directory per test, seeded per stream by the test that needs it."""

    def setUp(self):
        """A scratch state directory, empty unless the test seeds a stream's old file."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        self.output = ""

    def seed(self, stream):
        """Write one stream's history to its old file and return `(path, bytes)`."""
        path = JOURNAL.legacy_path(stream, self.state)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        body = "".join(json.dumps(row) + "\n" for row in HISTORY[stream])
        with open(path, "w") as handle:
            handle.write(body)
        return path, body

    def stale_backfill(self, stream, rec):
        """Write one `src="backfill"` envelope by hand: a journal row the old file does not have.

        This is what a backfill run against a larger old file leaves behind when that file is later
        rewritten, and it is the only cheap way to reach the refusal: `backfill` itself can only add
        what is missing, so it cannot create the mismatch.
        """
        envelope = {"v": 1, "stream": stream, "at": "2026-12-08T00:00:00+00:00", "src": "backfill",
                    "rec": rec}
        with open(JOURNAL.journal_path(self.state), "a") as handle:
            handle.write(json.dumps(envelope) + "\n")

    def run_cli(self, *argv):
        """Run the shipped command line against the scratch state, and keep what it printed on self."""
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            status = JOURNAL.main(("--state", self.state) + argv)
        self.output = printed.getvalue()
        return status

    def test_an_old_only_stream_is_backfilled_and_renamed(self):
        """The first state: the history is copied in, proved, and the old file is renamed."""
        path, body = self.seed("candidate")
        before = JOURNAL.rows("candidate", state=self.state)
        report = JOURNAL.migrate("candidate", state=self.state)
        self.assertEqual("migrated", report["status"], report["detail"])
        self.assertEqual(len(HISTORY["candidate"]), report["added"])
        self.assertEqual(len(HISTORY["candidate"]), report["legacy"])
        self.assertFalse(os.path.exists(path), "the old file was not renamed")
        with open(path + ".migrated") as handle:
            self.assertEqual(body, handle.read(), "the frozen copy is not the old file's bytes")
        self.assertEqual(before, JOURNAL.rows("candidate", state=self.state),
                         "the rename changed the rows a reader gets")
        self.assertTrue(JOURNAL.verify(path, "candidate", state=self.state)["ok"],
                        "the frozen copy no longer proves the journal")
        # The report names every path it touched, so an operator can see what moved.
        self.assertEqual((path, path + ".migrated"), (report["old"], report["frozen"]))

    def test_the_both_state_migrates_without_changing_the_rows(self):
        """The second state: the old file and live rows together; the same rows come back after."""
        self.seed("friction")
        live = {"id": 2, "at": "2026-12-08T11:00:00Z", "lane": "worker", "kind": "tool",
                "what": "a live report", "where": "bin/y.py:1"}
        JOURNAL.append("friction", live, state=self.state)
        before = JOURNAL.rows("friction", state=self.state)
        self.assertEqual("migrated", JOURNAL.migrate("friction", state=self.state)["status"])
        self.assertEqual(before, JOURNAL.rows("friction", state=self.state),
                         "a partially migrated stream and a finished one must agree")
        self.assertEqual(HISTORY["friction"] + [live], JOURNAL.rows("friction", state=self.state),
                         "the history must still come before the live rows")

    def test_the_renamed_state_is_already_migrated_and_a_second_run_changes_nothing(self):
        """The third state: the old name is gone and the frozen copy is the history - run it again."""
        path, body = self.seed("reclaim")
        self.assertEqual("migrated", JOURNAL.migrate("reclaim", state=self.state)["status"])
        with open(JOURNAL.journal_path(self.state)) as handle:
            journal_bytes = handle.read()
        again = JOURNAL.migrate("reclaim", state=self.state)
        self.assertEqual("already-migrated", again["status"], again["detail"])
        self.assertIn(path + ".migrated", again["detail"])
        with open(JOURNAL.journal_path(self.state)) as handle:
            self.assertEqual(journal_bytes, handle.read(), "the second run appended a row")
        with open(path + ".migrated") as handle:
            self.assertEqual(body, handle.read(), "the second run rewrote the evidence")
        self.assertEqual(0, self.run_cli("migrate", "--stream", "reclaim"),
                         "a second run must succeed and say it had nothing to do")

    def test_a_stream_with_no_old_file_is_refused(self):
        """The fourth state: a stream that never had an old file has nothing to migrate."""
        # One live row and no old file anywhere: the journal-only state the rollout can end in.
        JOURNAL.append("candidate", HISTORY["candidate"][0], state=self.state)
        report = JOURNAL.migrate("candidate", state=self.state)
        self.assertEqual("refused", report["status"], report["detail"])
        self.assertIn("no old file", report["detail"])
        self.assertFalse(os.path.exists(JOURNAL.legacy_path("candidate", self.state) + ".migrated"),
                         "a refused migration renamed something")
        self.assertEqual(1, self.run_cli("migrate", "--stream", "candidate"),
                         "the command line must not report success for a refusal")

    def test_a_failed_proof_refuses_the_rename(self):
        """A journal row the old file does not hold fails verify, and the old file stays put."""
        path, body = self.seed("dispatch")
        self.stale_backfill("dispatch", {"lane": "ghost", "outcome": "ran",
                                         "at": "2026-12-07T00:00:00+00:00"})
        report = JOURNAL.migrate("dispatch", state=self.state)
        self.assertEqual("verify-failed", report["status"], report["detail"])
        self.assertIn("extra", report["detail"])
        self.assertTrue(os.path.exists(path), "the old file was renamed on a failed proof")
        self.assertFalse(os.path.exists(path + ".migrated"), "the frozen copy was written anyway")
        with open(path) as handle:
            self.assertEqual(body, handle.read(), "the old file was changed by a failed run")
        self.assertFalse(JOURNAL.verify(path, "dispatch", state=self.state)["ok"])
        self.assertEqual(1, self.run_cli("migrate", "--stream", "dispatch"),
                         "the command line must fail when the proof fails")

    def test_a_frozen_copy_is_never_written_over(self):
        """A re-created old file beside a frozen copy is a refusal, not a second rename."""
        path, body = self.seed("candidate")
        self.assertEqual("migrated", JOURNAL.migrate("candidate", state=self.state)["status"])
        with open(path, "w") as handle:
            handle.write(json.dumps({"id": "CVE-2026-9999", "decision": "accept"}) + "\n")
        report = JOURNAL.migrate("candidate", state=self.state)
        self.assertEqual("refused", report["status"], report["detail"])
        self.assertIn("refusing to overwrite the frozen copy", report["detail"])
        with open(path + ".migrated") as handle:
            self.assertEqual(body, handle.read(), "the evidence was overwritten")
        self.assertTrue(os.path.exists(path), "the re-created old file was moved anyway")

    def test_a_dry_run_reports_the_work_and_changes_nothing(self):
        """`--dry-run` is what an operator reads before the irreversible step: it must write nothing."""
        path, body = self.seed("friction")
        before = JOURNAL.rows("friction", state=self.state)
        self.assertEqual(0, self.run_cli("migrate", "--stream", "friction", "--dry-run"))
        self.assertIn("journal: friction dry-run:", self.output)
        self.assertFalse(os.path.exists(JOURNAL.journal_path(self.state)),
                         "a dry run created the journal")
        self.assertTrue(os.path.exists(path), "a dry run renamed the old file")
        with open(path) as handle:
            self.assertEqual(body, handle.read(), "a dry run modified the old file")
        # The prediction is the count the real run then reports, which is what makes it useful.
        report = JOURNAL.migrate("friction", state=self.state)
        self.assertEqual("migrated", report["status"], report["detail"])
        predicted = JOURNAL.migrate("friction", state=self.state, dry_run=True)
        self.assertEqual("already-migrated", predicted["status"])
        self.assertEqual(before, JOURNAL.rows("friction", state=self.state))

    def test_a_dry_run_names_the_rows_and_the_rename(self):
        """The operator's line has to say how much would move and to which name."""
        path, _body = self.seed("dispatch")
        self.assertEqual(0, self.run_cli("migrate", "--stream", "dispatch", "--dry-run"))
        self.assertIn("would backfill %d row(s)" % len(HISTORY["dispatch"]), self.output)
        self.assertIn(path + ".migrated", self.output)
        self.assertTrue(os.path.exists(path), "a dry run renamed the old file")
        # And the CLI's own `--state` after the subcommand means the same as before it.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, JOURNAL.main(("migrate", "--stream", "dispatch",
                                              "--state", self.state, "--dry-run")))

    def test_all_migrates_the_four_streams_in_the_rollout_order(self):
        """`--stream all` walks reclaim, candidate, friction, dispatch - the order the plan names."""
        for stream in JOURNAL.STREAMS:
            self.seed(stream)
        self.assertEqual(0, self.run_cli("migrate", "--stream", "all"))
        for stream in JOURNAL.STREAMS:
            path = JOURNAL.legacy_path(stream, self.state)
            self.assertFalse(os.path.exists(path), "%s was not migrated" % stream)
            self.assertTrue(os.path.exists(path + ".migrated"), "%s has no frozen copy" % stream)
            self.assertEqual(HISTORY[stream], JOURNAL.rows(stream, state=self.state),
                             "%s lost or duplicated rows" % stream)

    def test_all_stops_at_the_first_failure_and_leaves_the_rest_alone(self):
        """A stream that cannot be proved keeps its old file, and so does everything after it."""
        for stream in JOURNAL.STREAMS:
            self.seed(stream)
        self.stale_backfill("friction", {"id": 99, "at": "2026-12-07T00:00:00Z",
                                         "lane": "ghost", "kind": "tool", "what": "ghost"})
        self.assertEqual(1, self.run_cli("migrate", "--stream", "all"))
        order = JOURNAL.MIGRATE_ORDER
        self.assertEqual(("reclaim", "candidate", "friction", "dispatch"), order)
        for stream in order[:order.index("friction")]:
            self.assertFalse(os.path.exists(JOURNAL.legacy_path(stream, self.state)),
                             "%s was not migrated before the failure" % stream)
        self.assertTrue(os.path.exists(JOURNAL.legacy_path("friction", self.state)),
                        "the failing stream's old file was renamed")
        self.assertTrue(os.path.exists(JOURNAL.legacy_path("dispatch", self.state)),
                        "the run continued past the failure")


if __name__ == "__main__":
    unittest.main()
