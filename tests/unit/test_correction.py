"""A claim that changes must say so, in the entry, where its reader will see it.

Technical Report 001 keeps a numbered corrections log beside its report rather than silently editing
revisions. The ledger's equivalent is a corrections list inside the manifest: the commit that changed a
claim is not visible to someone reading the entry, and a correction numbered by the tool cannot skip.
"""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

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


class RepoTargeting(unittest.TestCase):
    """Which checkout's ledger a run edits - friction-103.

    The report, from a worker session in a CVE worktree: `python3 bin/correction.py CVE-2026-0342
    --what x --why y` answered `correction: no ledger entry CVE-2026-0342
    (<repository>/lab/exploits/CVE-2026-0342/manifest.json)` - a path in the main
    checkout, not the worktree the session was working in, because the dispatch environment sets
    FLEET_FILTER_REPO and the tool had no flag to disagree with it. The existing tests call add() with
    a `ledger=` argument, so they could not see the failure at all: the shape friction-35 names, a fix
    proven by a test around the internal shape while the command people actually run stays broken. So
    every test here drives main() with an argv, the way the report did.
    """

    cve = "CVE-2099-0002"

    def setUp(self):
        """Two checkouts holding the same entry: one acting as main, one as the worktree."""
        self.tmp = tempfile.mkdtemp()
        self.main_repo = self.checkout("main", "released")
        self.worktree = self.checkout("worktrees/CVE-2099-0002", "blocked")

    def tearDown(self):
        """Remove both scratch checkouts."""
        shutil.rmtree(self.tmp, ignore_errors=True)

    def checkout(self, name, status):
        """A scratch checkout: <tmp>/<name>/lab/exploits/<cve>/manifest.json."""
        root = os.path.join(self.tmp, name)
        os.makedirs(os.path.join(root, "lab", "exploits", self.cve))
        with open(os.path.join(root, "lab", "exploits", self.cve, "manifest.json"), "w") as handle:
            json.dump({"id": self.cve, "status": status, "signatures": ["x"],
                       "sessions": ["data/lab/sessions/x"]}, handle)
        return root

    def manifest(self, root):
        """Read back what a checkout's entry holds now."""
        with open(os.path.join(root, "lab", "exploits", self.cve, "manifest.json")) as handle:
            return json.load(handle)

    def record_via_cli(self, argv):
        """Run main() with argv, returning what it printed."""
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(CORRECTION.main(argv), 0)
        return buffer.getvalue()

    def test_repo_flag_wins_over_the_environment(self):
        """The reported case: the environment names main, the work is in the worktree, so name it."""
        with mock.patch.dict(os.environ, {"FLEET_FILTER_REPO": self.main_repo}):
            out = self.record_via_cli([self.cve, "--what", "w", "--why", "y", "--repo", self.worktree])
        self.assertIn("correction 1 recorded", out)
        self.assertEqual(len(self.manifest(self.worktree)["corrections"]), 1)
        self.assertNotIn("corrections", self.manifest(self.main_repo))

    def test_the_environment_is_still_the_default_when_no_flag_is_given(self):
        """The installed copy and the systemd unit keep working: env first among the defaults."""
        with mock.patch.dict(os.environ, {"FLEET_FILTER_REPO": self.worktree}):
            self.record_via_cli([self.cve, "--what", "w", "--why", "y"])
        self.assertEqual(len(self.manifest(self.worktree)["corrections"]), 1)

    def test_the_script_s_own_checkout_is_the_last_resort(self):
        """Run a copy that lives in a worktree, with no env and no flag, and it edits that worktree."""
        os.makedirs(os.path.join(self.worktree, "bin"))
        shutil.copy(os.path.join(ROOT, "bin", "correction.py"), os.path.join(self.worktree, "bin"))
        environment = {key: value for key, value in os.environ.items() if key != "FLEET_FILTER_REPO"}
        done = subprocess.run([sys.executable, os.path.join(self.worktree, "bin", "correction.py"),
                               self.cve, "--what", "w", "--why", "y"],
                              env=environment, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(len(self.manifest(self.worktree)["corrections"]), 1)

    def test_a_repo_without_the_entry_is_refused_and_names_the_path(self):
        """The refusal the report saw, now naming the checkout it was asked to use."""
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(os.path.join(empty, "lab", "exploits"))
        done = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "correction.py"),
                               self.cve, "--what", "w", "--why", "y", "--repo", empty],
                              env=dict(os.environ, FLEET_FILTER_REPO=self.main_repo),
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(os.path.join(empty, "lab", "exploits", self.cve, "manifest.json"),
                      done.stdout + done.stderr)

    def test_list_reads_the_named_repo_too(self):
        """--list is the other half of the tool; a correction recorded in a worktree has to be readable."""
        with mock.patch.dict(os.environ, {"FLEET_FILTER_REPO": self.worktree}):
            self.record_via_cli([self.cve, "--what", "w", "--why", "y"])
        with mock.patch.dict(os.environ, {"FLEET_FILTER_REPO": self.main_repo}):
            out = self.record_via_cli([self.cve, "--list", "--repo", self.worktree])
        self.assertIn("  w", out)
        self.assertIn("because y", out)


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
