#!/usr/bin/env python3
"""The readers cut over to the journal answer the same question, byte for byte.

Step 2 moved four readers from their own files to `bin/journal.py` rows: `bin/dispatch.py`
last_run, the digest's section_dispatch, the friction ledger fold and section_friction, and
`bin/loop-state.py` fold. The cut is only safe if a reader cannot tell the difference, so this
suite pins the difference at zero:

  * the legacy reader, verbatim from the pre-cutover code, and the shipped reader, handed the
    same rows, print the same bytes: the digest's dispatch lines, the friction ledger fold, the
    candidate fold's verdicts, and the last run per lane;
  * a migration is invisible to readers: the same state directory read old-file-only,
    old-file-plus-live, renamed-plus-backfill, or journal-only reads the same rows - the history
    first, in write order, whatever the point of the migration.

The histories are the synthetic fixtures under tests/fixtures/journal, copied into scratch, with
one torn line and the live rows the migration appends. The live state directory is never read, and
nothing here is renamed or deleted except inside scratch: the `renamed` state is how the real
rename will look.
"""

import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
BIN = os.path.join(ROOT, "bin")
FIXTURES = os.path.join(HERE, "..", "fixtures", "journal")
SCRATCH_ROOT = os.path.join(ROOT, "tmp")
STREAMS = ("dispatch", "friction", "candidate")


def _load(name, key):
    """Import a bin/ script by path under a chosen module key, so two versions can be loaded at once."""
    spec = importlib.util.spec_from_file_location(key, os.path.join(BIN, name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


JOURNAL = _load("journal.py", "equivalence_journal")
DISPATCH = _load("dispatch.py", "equivalence_dispatch")
DIGEST = _load("digest.py", "equivalence_digest")
FRICTION = _load("friction.py", "equivalence_friction")
LOOPS = _load("loop-state.py", "equivalence_loops")

# One stream's legacy file, as a path under its state directory.
LEGACY_REL = {
    "dispatch": os.path.join("dispatch", "outcomes.jsonl"),
    "friction": "friction.jsonl",
    "candidate": "candidate-decisions.jsonl",
}
FIXTURE_FILE = {
    "dispatch": "dispatch-outcomes.jsonl",
    "friction": "friction.jsonl",
    "candidate": "candidate-decisions.jsonl",
}


def _stamp(hours_ago):
    """An ISO 8601 UTC stamp `hours_ago` hours before now, inside every 24h window below."""
    moment = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    return moment.isoformat(timespec="seconds")


def _fixture_lines(stream):
    """The synthetic history for one stream, as the fixture spells it."""
    with open(os.path.join(FIXTURES, FIXTURE_FILE[stream])) as handle:
        return handle.read().splitlines()


# The legacy readers, verbatim from the pre-cutover code (commit 4811de7), parameterised on the
# rows they were handed so the comparison is over identical input.

def legacy_file_rows(path):
    """The read every one of these files' readers shared: parse the lines, skip what does not."""
    try:
        with open(path) as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def legacy_last_run(rows, lane):
    """`bin/dispatch.py` last_run before the cut: the newest parseable `at` for the lane, else None."""
    newest = None
    for row in rows:
        if row.get("lane") != lane:
            continue
        moment = DISPATCH.parse_stamp(row.get("at") or "")
        if moment is not None and (newest is None or moment > newest):
            newest = moment
    return newest


def legacy_section_dispatch(rows):
    """The digest's dispatch section before the cut, over the rows the old file read handed it."""
    cutoff = datetime.now(timezone.utc).timestamp() - 24 * 3600
    recent = []
    for row in rows:
        try:
            moment = datetime.fromisoformat(row.get("at") or "").timestamp()
        except (TypeError, ValueError):
            continue
        if moment >= cutoff:
            recent.append(row)
    if not recent:
        return ["- dispatcher: no pass in the last 24 hours"]
    counts = {}
    for row in recent:
        counts[(row.get("lane"), row.get("outcome"))] = counts.get(
            (row.get("lane"), row.get("outcome")), 0) + 1
    closed = sum(count for (_, outcome), count in counts.items() if outcome != "started")
    lines = ["- dispatcher: %d outcome(s) in 24h" % closed]
    for (lane, outcome), count in sorted(counts.items()):
        if outcome in ("ran", "started"):
            continue
        lines.append("- **%s** %s x%d" % (lane, outcome, count))
    return lines


def legacy_section_friction(rows):
    """The digest's friction section before the cut, over the rows the old ledger read handed it."""
    folded = {}
    for record in rows:
        # Only integer ids fold, the rule the section has always applied.
        if isinstance(record.get("id"), int) and not isinstance(record.get("id"), bool):
            folded[record["id"]] = record
    open_items = [folded[i] for i in sorted(folded) if "decision" not in folded[i]]
    lines = ["- %d awaiting adjudication" % len(open_items)]
    report = os.path.join(DIGEST.REPO, "bin", "friction-report.py")
    if os.path.exists(report):
        fixed, total = 0, 0
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("friction_report", report)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _, fixed, total = module.rate()
            lines.append("- of %d rejected, %d were already fixed (%.0f%%)"
                         % (total, fixed, (100.0 * fixed / total) if total else 0.0))
        except Exception:
            lines.append("- the rejection rate could not be read")
    for item in open_items[:5]:
        lines.append("- **#%d (%s)** %s%s" % (item["id"], item.get("kind", "?"), item.get("what", ""),
                                              (" — " + item.get("where")) if item.get("where") else ""))
    return lines


def legacy_candidate_fold(rows):
    """`bin/loop-state.py` fold before the cut: one verdict per CVE, a retraction pops the verdict."""
    verdicts = {}
    for record in rows:
        if not record.get("id"):
            continue
        if record.get("decision") == "retracted":
            verdicts.pop(record["id"], None)
            continue
        verdicts[record["id"]] = record
    return verdicts


def _canon(rows):
    """The byte form the claim is about: the same objects, canonically spelled."""
    return json.dumps(rows, sort_keys=True)


class ReaderEquivalence(unittest.TestCase):
    """The four readers, the four migration states, and the byte-identical claim between them."""

    @classmethod
    def setUpClass(cls):
        """Build one scratch history per migration state, outside the state directory the loop reads."""
        os.makedirs(SCRATCH_ROOT, exist_ok=True)
        cls.tmp = tempfile.mkdtemp(prefix="journal-equivalence-", dir=SCRATCH_ROOT)

        # The history, copied into scratch. The dispatch history gains a torn line at the end, the
        # way a killed writer leaves one: every reader skips it, and the cut must keep skipping it.
        cls.history_lines = {
            "dispatch": _fixture_lines("dispatch") +
            ['{"at": "2026-12-06T22:30:00+00:00", "lane": "cve-worker", "outcome": "ran"'],
            "friction": _fixture_lines("friction"),
            "candidate": _fixture_lines("candidate"),
        }
        # The rows the (not yet cut) writers add to the journal: a failed pass, the ruling on the
        # still-open friction item 3, and the retraction of the rehearsal candidate. Each one is the
        # hazard the dual read's order exists for: a row written after the backfill that a fold
        # reading the backfill last would let the older row overwrite.
        cls.live = {
            "dispatch": [{
                "at": _stamp(2), "lane": "pr-review", "kind": "review", "outcome": "failed",
                "pull": "88", "detail": "the packet build timed out", "exit": 1,
                "finished_at": _stamp(2), "lease": "acquired", "script": "bin/pr-review-worker.sh",
                "seconds": 120, "cve": None,
            }],
            "friction": [{
                "at": _stamp(1), "because": "the runbook line is fixed", "cve": "",
                "decided_at": _stamp(1), "decision": "accept", "id": 3, "kind": "tool",
                "lane": "review", "what": "friction.py add minted duplicate ids under two lanes "
                "(read-compute-append with no lock), so the last-record-wins fold dropped reports; "
                "fixed in the pr-review #70 commit", "where": "bin/friction.py:100",
            }],
            "candidate": [{
                "at": _stamp(1), "decision": "retracted", "id": "CVE-2099-99999",
                "reason": "rehearsal entry; the demo product is not in the fleet",
                "why": "withdrawn before any signature was written", "product": "demo/app",
                "kev": True, "epss": 0.42,
            }],
        }
        # The parsed history, through the legacy file read: the torn line already cost itself.
        cls.history_rows = {}
        for stream in STREAMS:
            path = os.path.join(cls.tmp, "history-" + stream)
            with open(path, "w") as handle:
                handle.write("\n".join(cls.history_lines[stream]) + "\n")
            cls.history_rows[stream] = legacy_file_rows(path)
        for stream in STREAMS:
            os.unlink(os.path.join(cls.tmp, "history-" + stream))

        # The four migration states of one state directory, in the order the rollout reaches them.
        # `renamed` builds the live rows first, for the reason the journal's docstring gives: the
        # backfill is normally run after the first live row has landed.
        cls.states = {
            "old-only": cls._build("old-only", legacy=True, live=False,
                                   backfill=False, rename=False),
            "both": cls._build("both", legacy=True, live=True,
                               backfill=False, rename=False),
            "renamed": cls._build("renamed", legacy=True, live=True,
                                  backfill=True, rename=True),
            "journal-only": cls._build("journal-only", legacy=False, live=True,
                                       backfill=False, rename=False),
        }
        # What each state's rows must be: the history first, in write order, whatever the point.
        cls.expected = {
            "old-only": cls.history_rows,
            "both": {s: cls.history_rows[s] + cls.live[s] for s in STREAMS},
            "renamed": {s: cls.history_rows[s] + cls.live[s] for s in STREAMS},
            "journal-only": cls.live,
        }
        cls.lanes = sorted({row.get("lane") for rows in cls.history_rows.values()
                            for row in rows if row.get("lane") is not None}
                           | {row.get("lane") for rows in cls.live.values()
                              for row in rows if row.get("lane") is not None})

    @classmethod
    def tearDownClass(cls):
        """Remove the per-state scratch histories; they are rebuilt on the next run."""
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _build(cls, name, legacy, live, backfill, rename):
        """Assemble one migration state: which sources exist and whether old files were renamed."""
        state = os.path.join(cls.tmp, name)
        if legacy:
            for stream in STREAMS:
                path = os.path.join(state, LEGACY_REL[stream])
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as handle:
                    handle.write("\n".join(cls.history_lines[stream]) + "\n")
        if live:
            for stream in STREAMS:
                for rec in cls.live[stream]:
                    JOURNAL.append(stream, rec, state=state)
        if backfill:
            for stream in STREAMS:
                JOURNAL.backfill(JOURNAL.legacy_path(stream, state=state), stream, state=state)
        if rename:
            for stream in STREAMS:
                path = os.path.join(state, LEGACY_REL[stream])
                os.rename(path, path + ".migrated")
        return state

    def setUp(self):
        """Remember the module globals each test repoints, so one test cannot leak state into another."""
        self._digest_state = DIGEST.STATE
        self._digest_blind = DIGEST.BLIND
        self._loops_state = LOOPS.STATE
        self._loops_decisions = LOOPS.DECISIONS

    def tearDown(self):
        """Restore the globals the test repointed, including the BLIND accumulator."""
        DIGEST.STATE = self._digest_state
        DIGEST.BLIND = self._digest_blind
        LOOPS.STATE = self._loops_state
        LOOPS.DECISIONS = self._loops_decisions

    def _patched(self, state):
        """Point the readers at one scratch state for the duration of a with-block."""
        """The environment the readers' helpers see while pointed at one scratch state."""
        import contextlib

        @contextlib.contextmanager
        def patch():
            """Set FLEET_FILTER_STATE for the block and restore the previous value afterwards."""
            old = os.environ.get("FLEET_FILTER_STATE")
            os.environ["FLEET_FILTER_STATE"] = state
            try:
                yield
            finally:
                if old is None:
                    del os.environ["FLEET_FILTER_STATE"]
                else:
                    os.environ["FLEET_FILTER_STATE"] = old
        return patch()

    def _reference_rows(self, state, stream):
        """The rows the new reader sees, as one flat list the legacy logic can be run over.

        In `renamed` the file the legacy reader would read is the frozen `.migrated` copy - the
        evidence the rename is supposed to keep. The live rows join the list only where a journal
        exists: in `old-only` there is none, and the reader sees the file alone.
        """
        path = os.path.join(state, LEGACY_REL[stream])
        if not os.path.exists(path):
            path += ".migrated"
        rows = legacy_file_rows(path)
        if os.path.exists(JOURNAL.journal_path(state)):
            rows = rows + self.live[stream]
        return rows

    def test_the_four_states_read_the_same_rows(self):
        """A migration is invisible to readers: history first, in write order, at every point."""
        for name in ("old-only", "both", "renamed", "journal-only"):
            for stream in STREAMS:
                got = JOURNAL.rows(stream, state=self.states[name])
                want = self.expected[name][stream]
                self.assertEqual(_canon(want), _canon(got),
                                 "%s / %s: the rows a reader gets" % (name, stream))
        # The point of the rule, stated: a partially migrated state and a finished one agree.
        for stream in STREAMS:
            self.assertEqual(JOURNAL.rows(stream, state=self.states["both"]),
                             JOURNAL.rows(stream, state=self.states["renamed"]))

    def test_last_run_is_byte_identical(self):
        """last_run answers from the journal the way it answered from the file."""
        for name in ("old-only", "both", "renamed"):
            state = self.states[name]
            reference = self._reference_rows(state, "dispatch")
            for lane in self.lanes:
                want = legacy_last_run(reference, lane)
                got = DISPATCH.last_run(state, lane)
                self.assertEqual(want.isoformat() if want else None,
                                 got.isoformat() if got else None,
                                 "%s / last_run(%s)" % (name, lane))

    def test_section_dispatch_is_byte_identical(self):
        """The digest's dispatch lines are the same bytes the old reader printed over the rows."""
        for name in ("old-only", "both", "renamed"):
            state = self.states[name]
            reference = self._reference_rows(state, "dispatch")
            with self._patched(state):
                DIGEST.STATE = state
                DIGEST.BLIND = []
                got = DIGEST.section_dispatch()
            self.assertEqual(legacy_section_dispatch(reference), got,
                             "%s: the digest's dispatch lines" % name)
            self.assertEqual([], DIGEST.BLIND, "%s: nothing was unreadable" % name)

    def test_no_dispatcher_journal_means_nothing_exists(self):
        """And the empty answer still means what it meant: the source is absent everywhere."""
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(empty)
        with self._patched(empty):
            DIGEST.STATE = empty
            DIGEST.BLIND = []
            got = DIGEST.section_dispatch()
        self.assertEqual(["- no dispatcher journal at %s"
                          % os.path.join(empty, "dispatch", "outcomes.jsonl")], got)

    def test_an_empty_but_present_journal_is_not_a_missing_one(self):
        """An old file that exists but is empty answered \"no pass in the last 24 hours\", not absent."""
        present = os.path.join(self.tmp, "present-empty")
        os.makedirs(os.path.join(present, "dispatch"))
        open(os.path.join(present, "dispatch", "outcomes.jsonl"), "w").close()
        with self._patched(present):
            DIGEST.STATE = present
            DIGEST.BLIND = []
            got = DIGEST.section_dispatch()
        self.assertEqual(["- dispatcher: no pass in the last 24 hours"], got)

    def test_the_friction_ledger_fold_is_identical(self):
        """The ledger folds the same way from the journal as it did from the file."""
        for name in ("old-only", "both", "renamed"):
            state = self.states[name]
            reference = self._reference_rows(state, "friction")
            want = FRICTION.fold(reference)
            got = FRICTION.fold(FRICTION.read(os.path.join(state, "friction.jsonl")))
            self.assertEqual(json.dumps(want, sort_keys=True), json.dumps(got, sort_keys=True),
                             "%s: the friction ledger fold" % name)

    def test_the_live_ruling_wins_the_fold(self):
        """The row written after the backfill is the one a last-record-wins fold keeps."""
        for name, decision in (("old-only", None), ("both", "accept"), ("renamed", "accept")):
            state = self.states[name]
            folded = FRICTION.fold(FRICTION.read(os.path.join(state, "friction.jsonl")))
            self.assertEqual(decision, folded[3].get("decision"),
                             "%s: the ruling on friction item 3" % name)

    def test_section_friction_is_byte_identical(self):
        """The section's lines - integer ids only, the same order - are the same bytes."""
        for name in ("old-only", "both", "renamed"):
            state = self.states[name]
            reference = self._reference_rows(state, "friction")
            with self._patched(state):
                DIGEST.STATE = state
                DIGEST.BLIND = []
                got = DIGEST.section_friction()
                # Inside the patch: the section's rejection-rate line loads friction-report, which
                # reads the state directory from the environment. Outside it, this reference would
                # read the production state directory, and the claim is about scratch only.
                want = legacy_section_friction(reference)
            self.assertEqual(want, got,
                             "%s: the digest's friction lines" % name)

    def test_the_friction_section_counts_what_is_still_open(self):
        """The live ruling closes item 3, so the section counts one open item, not two."""
        for name, awaiting in (("old-only", 2), ("both", 1), ("renamed", 1)):
            state = self.states[name]
            with self._patched(state):
                DIGEST.STATE = state
                DIGEST.BLIND = []
                got = DIGEST.section_friction()
            self.assertEqual("- %d awaiting adjudication" % awaiting, got[0],
                             "%s: the section should count %d open item(s)" % (name, awaiting))

    def test_the_candidate_fold_verdicts_are_identical(self):
        """One verdict per CVE from the journal, with the retraction honoured, as before."""
        for name in ("old-only", "both", "renamed"):
            state = self.states[name]
            reference = self._reference_rows(state, "candidate")
            want = legacy_candidate_fold(reference)
            LOOPS.STATE = state
            LOOPS.DECISIONS = os.path.join(state, "candidate-decisions.jsonl")
            got = LOOPS.fold()
            self.assertEqual(json.dumps(want, sort_keys=True), json.dumps(got, sort_keys=True),
                             "%s: the candidate fold's verdicts" % name)

    def test_the_live_retraction_pops_the_verdict(self):
        """The retraction written after the backfill pops the verdict the backfill carried."""
        for name, present in (("old-only", True), ("both", False), ("renamed", False)):
            state = self.states[name]
            LOOPS.STATE = state
            LOOPS.DECISIONS = os.path.join(state, "candidate-decisions.jsonl")
            got = LOOPS.fold()
            self.assertEqual(present, "CVE-2099-99999" in got,
                             "%s: the rehearsal candidate's verdict" % name)
            self.assertEqual(len(legacy_candidate_fold(self._reference_rows(state, "candidate"))),
                             len(got), "%s: the verdict count" % name)

    def test_the_journal_only_state_reads_the_live_rows(self):
        """A state that never had the old file reads what the journal holds, and nothing else."""
        state = self.states["journal-only"]
        for stream in STREAMS:
            self.assertEqual(_canon(self.live[stream]),
                             _canon(JOURNAL.rows(stream, state=state)),
                             "%s: the journal-only rows" % stream)
        got = DISPATCH.last_run(state, "pr-review")
        want = DISPATCH.parse_stamp(self.live["dispatch"][0]["at"])
        self.assertEqual(want, got)
        with self._patched(state):
            DIGEST.STATE = state
            DIGEST.BLIND = []
            lines = DIGEST.section_dispatch()
        self.assertNotIn("no dispatcher journal", "\n".join(lines))


if __name__ == "__main__":
    unittest.main()
