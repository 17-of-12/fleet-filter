#!/usr/bin/env python3
"""Check the session recorder's claim tally: the number it prints and the one it files.

Purpose
-------
`bin/lab-session.py` is the only place a live experiment gets written down, and its closing line is the
number a reader quotes. Friction-25 is the second time that number was wrong in the same direction: the
session printed `claims spooled: 0` while its own `spool/` directory and `drain.log` held the 13 claims
the run had filed, because the counter counted the live spool *after* the session's own drain had moved
those claims out of it. Two runbooks argued about the discrepancy (CVE-2026-87887, CVE-2026-136716)
before anything was tested, so this file tests it.

What is pinned here
-------------------
* `snapshot_spool()` reports both the queue and the record: the claims this call copied, and every claim
  the session directory now holds. A drained spool still reports the claims it used to hold, and a
  missing spool does not erase the record.
* the printed tally and `session.json` are produced by one function, so the console and the manifest
  cannot disagree - the exact thing the two reports had to explain away by hand.
* the old `claims_in_spool` key survives with its old meaning, so a session recorded before the fix is
  still comparable, and the ambiguous `claims spooled:` line is gone from the script.

Runs under Python 3.6+ with no third-party modules; the module is loaded by path because its file name
carries a hyphen.
"""

import importlib.util
import json
import os
import re
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/lab-session.py by path so its functions are called rather than quoted."""
    spec = importlib.util.spec_from_file_location("lab_session", os.path.join(ROOT, "bin", "lab-session.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LAB = load()


def write_spool(path, names, stray=True):
    """Create a spool directory holding one claim file per name, plus a non-claim file to be ignored."""
    os.makedirs(path, exist_ok=True)
    for name in names:
        with open(os.path.join(path, name), "w") as handle:
            json.dump({"claim": name}, handle)
    if stray:
        with open(os.path.join(path, "gateway.pid"), "w") as handle:
            handle.write("12345\n")
    return path


def session_dir_with_spool(*names):
    """A session directory whose spool/ already holds the given claim names."""
    session = tempfile.mkdtemp()
    os.makedirs(os.path.join(session, "spool"), exist_ok=True)
    for name in names:
        with open(os.path.join(session, "spool", name), "w") as handle:
            json.dump({"claim": name}, handle)
    return session


def row(seq, group, wire_ok=None):
    """One recorded request row, in the shape main() writes into requests.jsonl."""
    return {"seq": seq, "group": group, "source": "127.0.0.1", "method": "GET", "path": "/",
            "status": "200", "time_total_s": "0.012591", "size_download": 10, "deception": "",
            "wire_ok": wire_ok}


class SnapshotSpool(unittest.TestCase):
    """What one spool snapshot is allowed to claim about the session."""

    def test_a_populated_spool_reports_the_claims_it_copied(self):
        """The straightforward case: two claims and a stray file, and only the claims count."""
        session = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, session, True)
        live = write_spool(os.path.join(session, "live"), ["1796342448-a.json", "1796342468-b.json"])

        snapshot = LAB.snapshot_spool(session, live)

        self.assertEqual(snapshot["copied"], ["1796342448-a.json", "1796342468-b.json"])
        self.assertEqual(snapshot["recorded"], ["1796342448-a.json", "1796342468-b.json"])
        with open(os.path.join(session, "spool", "1796342448-a.json")) as handle:
            self.assertEqual(json.load(handle), {"claim": "1796342448-a.json"})

    def test_a_drained_spool_still_reports_the_claims_it_held(self):
        """The regression itself: the drain moves the claims, and the count used to fall to zero.

        `claims_in_spool` was `len(copied)`, so a session that snapshotted 13 claims before the drain and
        re-snapshotted afterwards reported 0 - the residue of a directory the script itself had emptied.
        """
        session = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, session, True)
        live = write_spool(os.path.join(session, "live"), ["%010d-src-prefix__x%d.json" % (1796342400 + n, n)
                                                           for n in range(13)], stray=False)
        LAB.snapshot_spool(session, live)
        for name in os.listdir(live):  # what drain-spool does to the spool
            os.remove(os.path.join(live, name))

        after = LAB.snapshot_spool(session, live)

        self.assertEqual(after["copied"], [], "the live spool is genuinely empty, and says so")
        self.assertEqual(len(after["recorded"]), 13,
                         "the session still holds all 13; the tally must be 13, not 0")

    def test_a_missing_spool_does_not_erase_the_record(self):
        """With no spool at all, the session's own spool/ is still the answer (the old code said "none")."""
        session = session_dir_with_spool("1795914310-prefix__core_install.php.json")
        live = os.path.join(session, "live-not-here")
        self.assertFalse(os.path.exists(live))

        snapshot = LAB.snapshot_spool(session, live)

        self.assertEqual(snapshot["copied"], [])
        self.assertEqual(snapshot["recorded"], ["1795914310-prefix__core_install.php.json"])


class SessionCounts(unittest.TestCase):
    """The counters session.json carries, and the schema promise to older sessions."""

    def setUp(self):
        """One recorded session: three rows, a drained spool holding 13 claims, one drain."""
        self.rows = [row(1, "signature", True), row(2, "baseline", False), row(3, "after", None)]
        self.spool = {"copied": [], "recorded": ["claim-%02d.json" % n for n in range(13)]}
        self.drains = [{"exit": 0, "output": "13 filed", "map_before": "", "map_after": "127.0.0.1\t1"}]

    def test_claims_recorded_is_the_record_and_claims_in_spool_is_the_residue(self):
        """Two numbers, each named for what it measures, instead of one number named wrongly."""
        counts = LAB.session_counts(self.rows, self.spool, self.drains)

        self.assertEqual(counts["claims_recorded"], 13)
        self.assertEqual(counts["claims_in_spool"], 0)
        self.assertEqual(counts["requests"], 3)
        self.assertEqual(counts["drains"], self.drains)
        self.assertEqual(counts["groups"], ["after", "baseline", "signature"])

    def test_the_key_recorded_before_the_fix_still_carries_its_old_meaning(self):
        """Old sessions must stay comparable: claims_in_spool still means the live spool's contents."""
        populated = {"copied": ["a.json", "b.json"], "recorded": ["a.json", "b.json", "c.json"]}
        counts = LAB.session_counts([row(1, "baseline")], populated, [])

        self.assertEqual(counts["claims_in_spool"], 2, "still the live spool, not the union")
        self.assertEqual(counts["claims_recorded"], 3, "the union is the new, honest number")


class TallyLine(unittest.TestCase):
    """The one line a session ends with, and its agreement with session.json."""

    def setUp(self):
        """Rows, spool and drains identical to the SessionCounts fixture."""
        self.rows = [row(1, "signature", True), row(2, "baseline", False), row(3, "after", None)]
        self.spool = {"copied": [], "recorded": ["claim-%02d.json" % n for n in range(13)]}
        self.drains = [{"exit": 0, "output": "13 filed", "map_before": "", "map_after": "127.0.0.1\t1"}]

    def test_the_line_reports_the_record_and_shows_the_residue(self):
        """Exact output, because this one line is the artifact a human ends up quoting in a report."""
        line = LAB.tally_line(self.rows, self.spool, "two victim lines\nsecond line\n", self.drains)

        self.assertEqual(line, "claims recorded: 13 (spool now holds 0) | victims lines: 2"
                               " | drains: 1 | wire mismatches: [2]")

    def test_the_printed_numbers_are_the_manifest_numbers(self):
        """The complaint was the console contradicting the file; one function now feeds both."""
        line = LAB.tally_line(self.rows, self.spool, "", self.drains)
        counts = LAB.session_counts(self.rows, self.spool, self.drains)
        numbers = [int(match) for match in re.findall(r"(?<![\w.])\d+(?![\w.])", line)][:2]

        self.assertEqual(numbers, [counts["claims_recorded"], counts["claims_in_spool"]])

    def test_the_ambiguous_label_is_gone_and_both_paths_route_through_the_tally(self):
        """`claims spooled: 0` was the sentence that read as a failure; neither path prints it any more."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            source = handle.read()

        self.assertNotIn("claims spooled: %d", source)
        self.assertIn("print(tally_line(rows, spool, victim_log, drains))", source, "the recording path")
        self.assertIn("print(tally_line(results, spool, victim_log, []))", source, "the replay path")

    def test_a_replay_snapshots_the_spool_after_sending_not_before(self):
        """The replay half of the same bug: counting the spool first could only ever record 0."""
        with open(os.path.join(ROOT, "bin", "lab-session.py")) as handle:
            replay_src = handle.read().split("def replay(args):", 1)[1]

        self.assertLess(replay_src.index("for row in rows:"), replay_src.index("spool = snapshot_spool("),
                        "the snapshot has to follow the requests it is supposed to capture")


if __name__ == "__main__":
    unittest.main()
