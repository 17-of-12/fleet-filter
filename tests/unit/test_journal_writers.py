"""Step 3 of the journal migration: the dispatch and friction writers, cut over and read back.

Purpose
-------
`bin/journal.py` is merged and every reader is cut over to `journal.rows()`; this suite pins the other
half of the migration for the two streams this lane cut over - dispatch and friction: the writers
append through `journal.append`, and the rows they write read back through the same dual read the
readers use. Four claims, each measured rather than read off the code:

1. one live dispatch row - written by `dispatch.record_outcome`, the writer the lease table and
   PassGuard use - is readable by BOTH `journal.rows("dispatch")` and `dispatch.last_run()`, with the
   legacy `dispatch/outcomes.jsonl` still present and empty (the state the migration leaves behind
   until the rename), and the legacy file is still empty afterwards: the writer no longer opens it;
2. a push detail containing a double quote produces a parseable row: the old printf in
   `bin/push-private.sh` interpolated the detail into JSON raw, so a quote wrote a torn row; the
   shipped script is run against a scratch origin on a branch name that carries the quote, and the
   journal's row parses with the detail intact;
3. a friction write is readable by `journal.rows("friction")` and the fold still sees it: the writer
   (`bin/friction.py` write_record) appends through the journal with the ledger lock taken one-way
   before the journal lock, and the last-record-wins fold must still fold what was written;
4. reverting a writer - appending to the legacy path directly, the way the pre-cutover writer did -
   still reads correctly: the dual read answers with the old file's rows plus the journal's live
   rows, and `last_run` and the fold see both.

And the four migration states (old-only, both, renamed, journal-only) still work for both streams:
the same rows read at every point of the rollout, whatever a state directory looks like mid-migration.

Scratch trees live under the repository's `tmp/` (never /tmp, which is a quota-limited tmpfs here),
and every state directory is passed explicitly, so no test can read the host's state directory.
"""

import datetime
import importlib.util
import json
import os
import shutil
import subprocess
import sys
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


def git(cwd, *args):
    """Run git as a fixed identity in `cwd`, so a commit does not depend on the host's git config."""
    return subprocess.run(["git", "-c", "user.email=t@example.com", "-c", "user.name=t",
                           "-c", "init.defaultBranch=main", "-C", str(cwd)] + list(args),
                          capture_output=True, text=True)


JOURNAL = load("journal_writers_journal", "journal.py")
DISPATCH = load("journal_writers_dispatch", "dispatch.py")
FRICTION = load("journal_writers_friction", "friction.py")


# A live dispatch row in the shape record_outcome writes: the payload is the row itself, so the test
# spells it the way the dispatcher's own closing rows are spelled.
def live_dispatch_row(lane="publish-drift", outcome="ran", code=0):
    """One dispatch row in the writer's own shape, stamped now."""
    return {"at": DISPATCH.stamp(DISPATCH.utcnow()), "lane": lane, "kind": "schedule",
            "outcome": outcome, "exit": code, "detail": ""}


class DispatchWriterCutover(unittest.TestCase):
    """The dispatcher's writer: one live row, read both ways, with the legacy file present and empty."""

    def setUp(self):
        """A scratch state directory whose legacy outcomes file exists and is empty."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        legacy = JOURNAL.legacy_path("dispatch", self.state)
        os.makedirs(os.path.dirname(legacy), exist_ok=True)
        with open(legacy, "w"):
            pass

    def test_one_live_row_reads_from_both_the_journal_and_last_run(self):
        """The cutover's whole claim, with the old file still there and empty."""
        row = live_dispatch_row()
        returned = DISPATCH.record_outcome(self.state, row)
        self.assertEqual(row, returned, "record_outcome must hand the caller its row back")
        self.assertEqual([row], JOURNAL.rows("dispatch", state=self.state),
                         "the live row did not read back through journal.rows")
        self.assertEqual(DISPATCH.parse_stamp(row["at"]),
                         DISPATCH.last_run(self.state, "publish-drift"),
                         "last_run did not see the row the writer wrote")
        with open(JOURNAL.legacy_path("dispatch", self.state)) as handle:
            self.assertEqual("", handle.read(), "the writer still appended to the legacy file")

    def test_the_row_lands_in_the_journal_envelope_unchanged(self):
        """The payload is the row itself: the journal wraps it in its envelope, it does not reshape it."""
        row = {"at": DISPATCH.stamp(DISPATCH.utcnow()), "lane": "cve-worker", "kind": "queue",
               "outcome": "blocked", "exit": 3, "detail": "the drain blocked"}
        DISPATCH.record_outcome(self.state, row)
        with open(JOURNAL.journal_path(self.state)) as handle:
            envelope = json.loads(handle.read().splitlines()[-1])
        self.assertEqual((envelope["v"], envelope["stream"], envelope["src"]),
                         (1, "dispatch", "live"))
        self.assertEqual(row, envelope["rec"], "the payload was reshaped on the way in")


class PushPrivateWriterCutover(unittest.TestCase):
    """The shell writer: a detail with a double quote must still produce one parseable row."""

    def build(self):
        """A scratch origin and work tree the shipped script can push, and the state dir it journals to.

        The work tree carries the two scripts the push sources and runs - token-file.sh the way every
        push test has always carried it, and journal.py, because the writer now appends through it -
        exactly as the real checkout does.
        """
        home = scratch()
        self.addCleanup(shutil.rmtree, home, True)
        origin, work = os.path.join(home, "origin.git"), os.path.join(home, "work")
        self.assertEqual(0, git(home, "init", "--quiet", "--bare", "origin.git").returncode)
        self.assertEqual(0, git(home, "init", "--quiet", "-b", "main", "work").returncode)
        self.assertEqual(0, git(work, "remote", "add", "origin", origin).returncode)
        os.makedirs(os.path.join(work, "bin"))
        for name in ("token-file.sh", "journal.py"):
            shutil.copy(os.path.join(ROOT, "bin", name), os.path.join(work, "bin", name))
        with open(os.path.join(work, "a.txt"), "w") as handle:
            handle.write("first\n")
        self.assertEqual(0, git(work, "add", "-A").returncode)
        self.assertEqual(0, git(work, "commit", "-qm", "first").returncode)
        self.assertEqual(0, git(work, "push", "-q", "origin", "main").returncode)
        token = os.path.join(home, "token")
        with open(token, "w") as handle:
            handle.write("s3cr3t\n")
        env = dict(os.environ, FLEET_FILTER_REPO=work, FLEET_FILTER_STATE=home,
                   FLEET_FILTER_TOKEN_FILE=token)
        return home, work, env

    def push(self, env):
        """Run the shipped script under `env`; the returncode and stderr are the measurement."""
        return subprocess.run(["bash", os.path.join(ROOT, "bin", "push-private.sh")], env=env,
                              capture_output=True, text=True)

    def test_a_quoted_detail_produces_a_parseable_row(self):
        """A branch name carrying a quote drives the script's interpolated failure detail.

        The old printf spelled the row by hand, so a detail containing `"` wrote a torn row. Git
        allows `"` in a branch name, so `feat/we"ird` is a real ref the script refuses on - and its
        refusal names the branch, which is how the quote reaches the row without any invented input.
        The success row before it pins the other half of the writer's contract (exit 0 reads `pushed`).
        """
        home, work, env = self.build()
        with open(os.path.join(work, "b.txt"), "w") as handle:
            handle.write("second\n")
        self.assertEqual(0, git(work, "add", "-A").returncode)
        self.assertEqual(0, git(work, "commit", "-qm", "second").returncode)
        pushed = self.push(env)
        self.assertEqual(0, pushed.returncode, pushed.stderr)
        self.assertEqual(0, git(work, "checkout", "-q", "-b", 'feat/we"ird').returncode)
        refused = self.push(env)
        self.assertEqual(2, refused.returncode, refused.stderr)
        self.assertIn('feat/we"ird', refused.stderr)
        with open(os.path.join(home, "journal.jsonl")) as handle:
            envelopes = [json.loads(line) for line in handle.read().splitlines() if line.strip()]
        self.assertEqual(2, len(envelopes), "the push did not journal one row per run")
        success, failure = (row["rec"] for row in envelopes)
        self.assertEqual(("pushed", 0, "pushed 1 commit(s) to origin/main"),
                         (success["outcome"], success["exit"], success["detail"]))
        self.assertEqual("unpublished", failure["outcome"])
        self.assertEqual(2, failure["exit"])
        self.assertIn('HEAD is on feat/we"ird, not main', failure["detail"],
                      "the quoted detail did not survive the row")
        for row in (success, failure):
            self.assertEqual(("schedule", "push-private"), (row["kind"], row["lane"]))
            self.assertTrue(row["at"], "the row carries no stamp")
        # The legacy file is not written by the shell writer any more; the journal is the record.
        self.assertFalse(os.path.exists(os.path.join(home, "dispatch", "outcomes.jsonl")),
                         "the shell writer still appended to the legacy outcomes file")


class ReclaimWriterCutover(unittest.TestCase):
    """The lease table's writer: a reclaim reads back through journal.rows, and the old log is untouched.

    The reclaim row is the evidence that a lease was taken from a holder somebody believed was gone, so
    the two things worth measuring are that it is readable through the one reader and that the file it
    used to land in is no longer written. The row's payload is pinned field for field: it is what a
    report counts, and the migration promised not to reshape it.
    """

    # One row of the old log, in the shape `leases/reclaimed.log` was written in.
    LEGACY_ROW = {"resource": "checkout", "reclaimed_at": "2026-12-08T07:00:00+00:00",
                  "why": "holder pid 4242 is gone", "previous": {"holder": "gone", "pid": 4242},
                  "holder": "dispatch:0", "pid": 4242}

    def setUp(self):
        """A scratch state directory whose old reclaim log already holds one row."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)
        self.legacy = JOURNAL.legacy_path("reclaim", self.state)
        os.makedirs(os.path.dirname(self.legacy), exist_ok=True)
        with open(self.legacy, "w") as handle:
            handle.write(json.dumps(self.LEGACY_ROW, sort_keys=True) + "\n")

    def dead_pid(self):
        """A pid that certainly names no process: a child this test started and reaped."""
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait()
        return child.pid

    def reclaim(self):
        """Put a stale lease on disk and take it, the way the next pass does; return the lease record."""
        target = DISPATCH.lease_path(DISPATCH.CHECKOUT, self.state)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w") as handle:
            json.dump({"holder": "killed", "pid": self.dead_pid(),
                       "started_at": DISPATCH.stamp(DISPATCH.utcnow()),
                       "expires_at": DISPATCH.stamp(DISPATCH.utcnow() + datetime.timedelta(seconds=600))},
                      handle)
        record, outcome = DISPATCH.acquire(DISPATCH.CHECKOUT, "dispatch:1", ttl=60, state=self.state)
        self.assertEqual("reclaimed", outcome)
        return record

    def test_a_reclaim_reads_back_and_the_old_log_is_untouched(self):
        """The dual read answers with the old log's history first, then the live reclaim row."""
        with open(self.legacy) as handle:
            before = handle.read()
        self.reclaim()
        rows = JOURNAL.rows("reclaim", state=self.state)
        self.assertEqual(2, len(rows), "the reclaim did not read back beside the old log's row")
        self.assertEqual(self.LEGACY_ROW, rows[0], "the old log's history moved or changed")
        row = rows[1]
        self.assertEqual(["holder", "pid", "previous", "reclaimed_at", "resource", "why"],
                         sorted(row), "the reclaim payload was reshaped on the way in")
        self.assertEqual(("checkout", "killed"), (row["resource"], row["previous"]["holder"]))
        self.assertIn("gone", row["why"])
        self.assertTrue(row["reclaimed_at"], "the row carries no stamp")
        with open(self.legacy) as handle:
            self.assertEqual(before, handle.read(),
                             "the writer still appended to the old reclaim log")

    def test_the_row_lands_in_the_reclaim_stream_of_the_journal(self):
        """The envelope's stream is `reclaim` and its src is `live`: what the dual read filters on."""
        self.reclaim()
        with open(JOURNAL.journal_path(self.state)) as handle:
            envelope = json.loads(handle.read().splitlines()[-1])
        self.assertEqual((1, "reclaim", "live"),
                         (envelope["v"], envelope["stream"], envelope["src"]))
        self.assertEqual("killed", envelope["rec"]["previous"]["holder"])


class FrictionWriterCutover(unittest.TestCase):
    """The friction writer: the journal reads the row and the fold still folds it."""

    def setUp(self):
        """A scratch state directory."""
        self.state = scratch()
        self.addCleanup(shutil.rmtree, self.state, True)

    def test_a_write_reads_from_rows_and_the_fold(self):
        """A report written through write_record reads back, and a decision folds over the same stream."""
        record = FRICTION.add("worker", "the reload command exits 0 doing nothing", "gate",
                              "bin/gateway-reload.sh:41", "CVE-1", self.state)
        self.assertEqual([record], JOURNAL.rows("friction", state=self.state),
                         "the report did not read back through journal.rows")
        ledger = FRICTION.ledger_path(self.state)
        folded = FRICTION.fold(FRICTION.read(ledger))
        self.assertEqual(record["id"], folded[1]["id"], "the fold did not see the report")
        self.assertEqual(record["what"], folded[1]["what"])
        # The last-record-wins fold, over the same stream the writer appends to.
        FRICTION.decide(1, "accept", "the failure reproduces", self.state)
        folded = FRICTION.fold(FRICTION.read(ledger))
        self.assertEqual("accept", folded[1]["decision"], "the decision did not fold")
        self.assertFalse(os.path.exists(ledger), "a writer still wrote the old ledger file")


class FrictionReviewWriterCutover(unittest.TestCase):
    """The review lane's writer: its ruling is readable, folds, and the old ledger is untouched.

    `bin/friction-review.sh` appended to the ledger from a heredoc of its own. It now files the decision
    through bin/friction.py - the one writer of the stream, which owns the fold and the lock - and the
    journal is what that writer appends to. The script is run for real against a scratch checkout whose
    four collaborators are stubs and whose session is a stub binary, so what is measured is the script's
    own wiring at the end of a run: the row that reaches the journal and the file that does not.
    """

    # The report the review rules on, in the shape bin/friction.py writes.
    REPORT = {"id": 1, "at": "2026-12-08T09:00:00Z", "lane": "worker", "kind": "gate",
              "what": "the gate cannot see what it claims to check", "where": "bin/gate.py:41",
              "proof": {}, "head": "abc1234"}

    def stub(self, repo, name, body):
        """Write one executable stand-in into the scratch checkout's bin/."""
        path = os.path.join(repo, "bin", name)
        with open(path, "w") as handle:
            handle.write(body)
        os.chmod(path, 0o755)

    def build(self):
        """A scratch checkout, state directory and session, and the environment the lane runs in."""
        home = scratch()
        self.addCleanup(shutil.rmtree, home, True)
        repo, state = os.path.join(home, "repo"), os.path.join(home, "state")
        os.makedirs(os.path.join(repo, "bin"))
        os.makedirs(os.path.join(state, "logs"))
        # The two modules the decision actually goes through, copied so the lane's REPO is the scratch
        # checkout and nothing it loads can reach the real state directory.
        for name in ("friction.py", "journal.py"):
            shutil.copy(os.path.join(ROOT, "bin", name), os.path.join(repo, "bin", name))
        self.stub(repo, "friction-gate.py", "import sys\nsys.exit(0)\n")
        self.stub(repo, "budget.py", "import sys\nsys.exit(0)\n")
        self.stub(repo, "friction-report.py", (
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "if '--pending' in args:\n"
            "    print(json.dumps([%r]))\n"
            "else:\n"
            "    print('1 gate bin/gate.py:41 [1]')\n") % (self.REPORT,))
        session = os.path.join(home, "pi")
        with open(session, "w") as handle:
            handle.write("#!/bin/bash\nprintf '%s\\n' '" + json.dumps(
                {"id": 1, "decision": "accept",
                 "why": "the gate greps prose and can never fail"}) + "'\nexit 0\n")
        os.chmod(session, 0o755)
        ledger = os.path.join(state, "friction.jsonl")
        with open(ledger, "w") as handle:
            handle.write(json.dumps(self.REPORT) + "\n")
        env = dict(os.environ, FLEET_FILTER_REPO=repo, FLEET_FILTER_STATE=state,
                   FLEET_FILTER_FRICTION=ledger,
                   FLEET_FILTER_FRICTION_LOCK=os.path.join(state, "friction.lock"),
                   FLEET_FILTER_LOG_DIR=os.path.join(state, "logs"), PI_BIN=session)
        return home, repo, state, ledger, env

    def test_a_ruling_reads_back_and_the_old_ledger_is_untouched(self):
        """The decision is in the friction stream, folds over the report, and the ledger is unchanged."""
        _home, _repo, state, ledger, env = self.build()
        with open(ledger) as handle:
            before = handle.read()
        done = subprocess.run(["bash", os.path.join(ROOT, "bin", "friction-review.sh")], env=env,
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(0, done.returncode, done.stdout + done.stderr)
        self.assertIn("friction-review: 1 decision(s) filed", done.stdout)
        rows = JOURNAL.rows("friction", state=state)
        self.assertEqual(2, len(rows), "the ruling did not read back beside the report")
        self.assertEqual(self.REPORT, rows[0], "the report was rewritten on the way out")
        ruling = rows[1]
        self.assertEqual(("accept", "friction-review"),
                         (ruling["decision"], ruling["decided_by"]))
        self.assertEqual("the gate greps prose and can never fail", ruling["why"])
        self.assertEqual(self.REPORT["what"], ruling["what"],
                         "the ruling lost the report it rules on")
        self.assertTrue(ruling["at"], "the ruling carries no stamp")
        self.assertEqual("accept", FRICTION.fold(FRICTION.read(ledger))[1]["decision"],
                         "the fold did not see the ruling")
        with open(ledger) as handle:
            self.assertEqual(before, handle.read(),
                             "the writer still appended to the old friction ledger")
        with open(JOURNAL.journal_path(state)) as handle:
            envelope = json.loads(handle.read().splitlines()[-1])
        self.assertEqual((1, "friction", "live"),
                         (envelope["v"], envelope["stream"], envelope["src"]))


class RevertedWriter(unittest.TestCase):
    """A writer that goes back to the legacy path still reads: the dual read answers with both sources."""

    def test_a_row_appended_to_the_legacy_dispatch_path_still_reads(self):
        """The escape hatch: rows written the old way are not lost to the readers.

        The dual-read rule puts the old file's rows before the journal's live rows, so a reverted
        writer's row reads as history; `last_run` is timestamp-driven, so the newest row answers
        whatever file it landed in.
        """
        state = scratch()
        self.addCleanup(shutil.rmtree, state, True)
        legacy = JOURNAL.legacy_path("dispatch", state)
        os.makedirs(os.path.dirname(legacy), exist_ok=True)
        live = live_dispatch_row(lane="pr-review")
        DISPATCH.record_outcome(state, live)
        reverted = live_dispatch_row(lane="pr-review", outcome="failed", code=1)
        reverted["at"] = DISPATCH.stamp(DISPATCH.utcnow() + datetime.timedelta(seconds=60))
        reverted["detail"] = "written by the old writer"
        with open(legacy, "a") as handle:
            handle.write(json.dumps(reverted) + "\n")
        rows = JOURNAL.rows("dispatch", state=state)
        self.assertEqual([reverted, live], rows,
                         "the dual read did not answer with the old file's rows plus the live rows")
        self.assertEqual(DISPATCH.parse_stamp(reverted["at"]), DISPATCH.last_run(state, "pr-review"),
                         "last_run missed the row the reverted writer wrote")

    def test_a_row_appended_to_the_legacy_ledger_still_folds(self):
        """The friction side of the same escape hatch: the fold sees the legacy row."""
        state = scratch()
        self.addCleanup(shutil.rmtree, state, True)
        record = FRICTION.add("worker", "an item", "tool", "bin/x.py:1", "", state)
        reverted = {"id": 2, "at": record["at"], "lane": "worker", "kind": "tool",
                    "what": "written by the old writer", "where": "bin/y.py:1", "proof": {}}
        with open(FRICTION.ledger_path(state), "a") as handle:
            handle.write(json.dumps(reverted) + "\n")
        folded = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(state)))
        self.assertEqual({1, 2}, set(folded), "the fold lost a row one of the two sources held")
        self.assertEqual(record["what"], folded[1]["what"])
        self.assertEqual(reverted["what"], folded[2]["what"])


class MigrationStates(unittest.TestCase):
    """The four legal states of a state directory, for the two streams this lane cut over."""

    # One stream's history in the old file, small and in the writers' own shapes.
    HISTORY = {
        "dispatch": [
            {"at": "2026-12-08T10:00:00+00:00", "lane": "friction", "kind": "schedule",
             "outcome": "ran", "exit": 0, "detail": ""},
            {"at": "2026-12-08T10:10:00+00:00", "lane": "friction", "kind": "schedule",
             "outcome": "failed", "exit": 1, "detail": "gate"},
        ],
        "friction": [
            {"id": 1, "at": "2026-12-08T09:00:00Z", "lane": "worker", "kind": "tool",
             "what": "one", "where": "bin/x.py:1"},
        ],
    }
    STATES = ("old-only", "both", "renamed", "journal-only")

    def build(self, name, stream):
        """Assemble one migration state for one stream and return `(state, live_row)`.

        `name` is the point of the rollout: whether the legacy file is seeded, whether the shipped
        writer adds a live row, whether the backfill runs, and whether the legacy file is renamed to
        `.migrated`. The live row is the shipped writer's own - `record_outcome` for dispatch,
        `friction.add` (through write_record, under the ledger lock) for friction - so the state is
        built the way the migration builds it, not the way a fixture would.
        """
        state = scratch()
        self.addCleanup(shutil.rmtree, state, True)
        legacy = JOURNAL.legacy_path(stream, state)
        if name != "journal-only":
            os.makedirs(os.path.dirname(legacy), exist_ok=True)
            with open(legacy, "w") as handle:
                for row in self.HISTORY[stream]:
                    handle.write(json.dumps(row) + "\n")
        live = None
        if name != "old-only":
            if stream == "dispatch":
                live = live_dispatch_row(lane="friction")
                DISPATCH.record_outcome(state, live)
            else:
                live = FRICTION.add("worker", "a live report", "tool", "bin/y.py:1", "", state)
        if name == "renamed":
            self.assertEqual(len(self.HISTORY[stream]),
                             JOURNAL.backfill(legacy, stream, state=state))
            os.rename(legacy, legacy + ".migrated")
        return state, live

    def expected(self, name, stream, live):
        """The rows a reader must get at one point of the migration: history first, in write order."""
        if name == "old-only":
            return list(self.HISTORY[stream])
        if name == "journal-only":
            return [live]
        return list(self.HISTORY[stream]) + [live]

    def test_the_four_states_read_the_same_rows_for_both_streams(self):
        """A migration is invisible to readers: the same rows at every point, both streams."""
        for stream in ("dispatch", "friction"):
            for name in self.STATES:
                state, live = self.build(name, stream)
                got = JOURNAL.rows(stream, state=state)
                self.assertEqual(self.expected(name, stream, live), got,
                                 "%s / %s: the rows a reader gets" % (stream, name))

    def test_renaming_mid_migration_changes_nothing_a_reader_sees(self):
        """The rollout's own sequence on one state directory: rows are identical before and after.

        Backfill and rename are run on the directory the live row already landed in - the order the
        journal's docstring states - so the comparison is over one writer's one row, not two builds'
        stamps, and the claim is the rollout's: the rename moves the history, not the rows.
        """
        for stream in ("dispatch", "friction"):
            state, _live = self.build("both", stream)
            before = JOURNAL.rows(stream, state=state)
            legacy = JOURNAL.legacy_path(stream, state)
            self.assertEqual(len(self.HISTORY[stream]),
                             JOURNAL.backfill(legacy, stream, state=state),
                             "%s: the backfill did not take the history" % stream)
            os.rename(legacy, legacy + ".migrated")
            self.assertEqual(before, JOURNAL.rows(stream, state=state),
                             "%s: the rename changed the rows a reader gets" % stream)

    def test_the_dispatch_stream_reads_last_run_at_every_state(self):
        """last_run answers from whichever source holds the newest row, at every point."""
        for name in self.STATES:
            state, live = self.build(name, stream="dispatch")
            newest = DISPATCH.last_run(state, "friction")
            want = max(DISPATCH.parse_stamp(row["at"])
                       for row in self.expected(name, "dispatch", live))
            self.assertEqual(want, newest, "%s: last_run over the dispatch stream" % name)

    def test_the_friction_fold_sees_every_state(self):
        """The fold answers over the same rows at every point: the history's id, then the live one."""
        for name in self.STATES:
            state, live = self.build(name, stream="friction")
            folded = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(state)))
            rows = self.expected(name, "friction", live)
            self.assertEqual({row["id"] for row in rows}, set(folded),
                             "%s: the fold's ids" % name)
            for row in rows:
                self.assertEqual(row["what"], folded[row["id"]]["what"],
                                 "%s: the folded record for id %s" % (name, row["id"]))

    def test_the_renamed_state_keeps_the_frozen_copy_as_the_evidence(self):
        """After the rename the backfill still proves against `.migrated`: the rename keeps evidence."""
        for stream in ("dispatch", "friction"):
            state, _live = self.build("renamed", stream)
            legacy = JOURNAL.legacy_path(stream, state)
            self.assertTrue(os.path.exists(legacy + ".migrated"), "%s: no frozen copy" % stream)
            result = JOURNAL.verify(legacy, stream, state=state)
            self.assertTrue(result["ok"], "%s: the backfill no longer proves against the old file"
                            % stream)


if __name__ == "__main__":
    unittest.main()
