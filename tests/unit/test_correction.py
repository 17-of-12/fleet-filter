"""A claim that changes must say so, in the entry, where its reader will see it.

Technical Report 001 keeps a numbered corrections log beside its report rather than silently editing
revisions. The ledger's equivalent is a corrections list inside the manifest: the commit that changed a
claim is not visible to someone reading the entry, and a correction numbered by the tool cannot skip.
"""

import importlib.util
import json
import os
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(name):
    """Import a bin/ script that is not a module."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "bin", name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CORRECTION = load("correction")
LINT = load("ledger-lint")


class Recording(unittest.TestCase):
    """What a correction records and what it refuses to record."""

    def setUp(self):
        """A scratch ledger with one entry."""
        self.tmp = tempfile.mkdtemp()
        self.cve = "CVE-2099-0001"
        os.makedirs(os.path.join(self.tmp, self.cve))
        self.path = os.path.join(self.tmp, self.cve, "manifest.json")
        with open(self.path, "w") as handle:
            json.dump({"id": self.cve, "status": "blocked", "signatures": ["x"],
                       "sessions": ["data/lab/sessions/x"]}, handle)

    def tearDown(self):
        """Remove the scratch ledger."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_correction_is_numbered_and_keeps_the_superseded_value(self):
        """A reader needs to know what the record said before, not only what it says now."""
        CORRECTION.add(self.cve, "control read 400, not 401", "re-ran the control twice", "401",
                       ledger=self.tmp)
        manifest = json.load(open(self.path))
        self.assertEqual(manifest["corrections"][0]["n"], 1)
        self.assertEqual(manifest["corrections"][0]["was"], "401")

    def test_a_second_correction_is_numbered_two(self):
        """Numbering is the log; a tool that restarts at one loses the sequence."""
        CORRECTION.add(self.cve, "first", "why", ledger=self.tmp)
        record = CORRECTION.add(self.cve, "second", "why", ledger=self.tmp)
        self.assertEqual(record["n"], 2)

    def test_a_correction_without_a_reason_is_refused(self):
        """'what changed' without 'why' is an edit, not a correction anyone can check."""
        with self.assertRaises(SystemExit):
            CORRECTION.add(self.cve, "something changed", "  ", ledger=self.tmp)

    def test_an_unknown_entry_is_refused(self):
        """A correction naming a CVE the ledger does not hold is a typo or a wrong ledger."""
        with self.assertRaises(SystemExit):
            CORRECTION.add("CVE-2099-9999", "x", "y", ledger=self.tmp)

    def test_the_file_is_replaced_rather_than_written_in_place(self):
        """A half-written manifest is an entry the gate cannot read; it is replaced atomically."""
        CORRECTION.add(self.cve, "x", "y", ledger=self.tmp)
        self.assertFalse(os.path.exists(self.path + ".new"))
        json.load(open(self.path))


class LintRules(unittest.TestCase):
    """The shape the lint will accept, which is what makes the log usable by anything but a human."""

    def base(self, **extra):
        """A minimal entry that already passes the other rules."""
        manifest = {"id": "CVE-1", "status": "blocked", "signatures": ["x"],
                    "sessions": ["data/lab/sessions/x"]}
        manifest.update(extra)
        return manifest

    def test_a_well_formed_correction_passes(self):
        """The shape the tool writes must be the shape the lint accepts."""
        findings = LINT.problems("CVE-1", self.base(corrections=[
            {"n": 1, "at": "2026-01-01T00:00:00Z", "what": "w", "why": "y"}]))
        self.assertEqual(findings, [])

    def test_a_correction_missing_its_reason_fails(self):
        """Without 'why' the entry records that something changed and gives the reader nothing."""
        findings = LINT.problems("CVE-1", self.base(corrections=[
            {"n": 1, "at": "2026-01-01T00:00:00Z", "what": "w"}]))
        self.assertEqual([kind for kind, _ in findings], ["contradiction"])

    def test_out_of_order_numbering_fails(self):
        """The numbers are the log's sequence; a gap means a correction was removed."""
        findings = LINT.problems("CVE-1", self.base(corrections=[
            {"n": 2, "at": "2026-01-01T00:00:00Z", "what": "w", "why": "y"}]))
        self.assertTrue(any("numbered" in message for _, message in findings))


if __name__ == "__main__":
    unittest.main()
