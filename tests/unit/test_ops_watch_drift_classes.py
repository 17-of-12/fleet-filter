"""The two drift classes the watcher could not see, and the silent refusal in the reconciler.

Why this suite exists
---------------------
`ops-watch.py` reported `unpublished commits` from `origin/main..HEAD` - the *private* remote - and on
2026-12-12 04:15Z that line read `0` while six paths awaited publication to the public tree. Separately,
nothing compared `lifecycle/` with the public tree at all, so four records sat behind reality until they
were found by hand. Both are read-side checks with no repair: the watcher reports, and the lane that
owns publication fixes.

`bin/loop-state.py`'s reconcile branch had a third defect of the same family: its evidence-backed
suggestion for a stuck `working` record was `published`, `LEGAL["working"]` has no edge to it, and the
guard skipped the whole move without a word. The refusal is asserted here so it cannot go quiet again.
"""

import base64
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import urllib.error
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def load(name, filename):
    """Import a bin/ script that is not a module."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "bin" / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WATCH = load("ops_watch_drift", "ops-watch.py")
STATE = load("loop_state_refusal", "loop-state.py")


class StampNamesTheCommit(unittest.TestCase):
    def test_a_stamp_names_the_private_commit(self):
        """The second line of every export is the only record of which private commit it came from."""
        text = ("This tree is the published export of 17-of-12/fleet-filter.\n"
                "Private commit: " + "a" * 40 + "\n"
                "Files that are internal to the deployment are not present here.\n")
        self.assertEqual(WATCH.parse_published_stamp(text), "a" * 40)

    def test_a_stamp_with_an_unknown_commit_names_nothing(self):
        """An export built before the sha was known says `(unknown)`; that is not a measurement."""
        text = "This tree is the published export.\nPrivate commit: (unknown)\n"
        self.assertIsNone(WATCH.parse_published_stamp(text))

    def test_an_empty_or_missing_stamp_names_nothing(self):
        """A 404 body and an empty file both answer None, never an empty string."""
        self.assertIsNone(WATCH.parse_published_stamp(""))
        self.assertIsNone(WATCH.parse_published_stamp(None))


class PublicLagIsCounted(unittest.TestCase):
    def setUp(self):
        """A scratch repository with three commits, so a lag count has something to count."""
        self.repository = tempfile.mkdtemp()
        self.run_ = ["git", "-C", self.repository]
        subprocess.run(self.run_ + ["init", "-q"], check=True)
        # `git commit` needs an identity, and a CI runner has no ambient one (~/.gitconfig belongs to
        # the runner, not to this repository), so a fixture that inherits it is green on a developer
        # host and red in the gate (friction 120). The identity belongs to the fixture.
        identity = ["-c", "user.name=Test Fixture", "-c", "user.email=fixture@localhost"]
        for message in ("first", "second", "third"):
            subprocess.run(self.run_ + identity
                           + ["commit", "-q", "--allow-empty", "-m", message], check=True)

    def tearDown(self):
        """Remove the scratch repository this test built."""
        import shutil
        shutil.rmtree(self.repository, ignore_errors=True)

    def stamp(self, sha):
        """The contents the API would serve for a `.published-tree` naming this commit."""
        text = "This tree is the published export.\nPrivate commit: %s\n" % sha
        return {"content": base64.b64encode(text.encode()).decode()}

    def test_the_count_is_the_commits_after_the_stamp(self):
        """Two commits after the first one is a lag of two, measured by rev-list and not by a guess."""
        head = subprocess.run(self.run_ + ["rev-list", "--max-parents=0", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        with mock.patch.object(WATCH, "REPO", self.repository), \
                mock.patch.object(WATCH, "api", return_value=self.stamp(head)):
            commits, sha = WATCH.check_public_lag()
        self.assertEqual(sha, head)
        self.assertEqual(commits, 2)

    def test_a_stamp_at_head_is_no_lag(self):
        """The current export is the current tree; the watcher must not report a phantom lag."""
        head = subprocess.run(self.run_ + ["rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        with mock.patch.object(WATCH, "REPO", self.repository), \
                mock.patch.object(WATCH, "api", return_value=self.stamp(head)):
            self.assertEqual(WATCH.check_public_lag(), (0, head))

    def test_an_unreadable_stamp_is_unknown_and_not_zero(self):
        """A metadata answer with no content is 'cannot look', which is not the same as 'no lag'."""
        with mock.patch.object(WATCH, "REPO", self.repository), \
                mock.patch.object(WATCH, "api", return_value={"sha": "x"}):
            self.assertIsNone(WATCH.check_public_lag())


class LifecycleAgainstThePublicTree(unittest.TestCase):
    def setUp(self):
        """A scratch state root with an empty lifecycle directory and FLEET_FILTER_STATE pointed at it."""
        self.state = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.state, "lifecycle"))
        self.environ = mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": self.state})
        self.environ.start()

    def tearDown(self):
        """Restore the real state root and remove the scratch one."""
        self.environ.stop()
        import shutil
        shutil.rmtree(self.state, ignore_errors=True)

    def record(self, cve, state):
        """Write one lifecycle record, in the shape bin/loop-state.py stores it."""
        with open(os.path.join(self.state, "lifecycle", cve + ".json"), "w") as handle:
            json.dump({"cve": cve, "state": state, "history": []}, handle)

    def api_answering(self, present_for):
        """A stub that answers 200 for the named CVEs and 404 for everything else, as the API would."""
        def api(path):
            """Answer 200 for a named CVE's manifest and 404 for every other path, as the API does."""
            for cve in present_for:
                if "/%s/" % cve in path:
                    return {"content": ""}
            raise urllib.error.HTTPError(path, 404, "Not Found", {}, None)
        return api

    def test_a_published_record_with_no_manifest_is_a_claim_the_tree_contradicts(self):
        """`published` claims the work is out; a public tree with no manifest for it says otherwise."""
        self.record("CVE-2026-0001", "published")
        with mock.patch.object(WATCH, "api", self.api_answering(set())):
            claims, behind = WATCH.check_lifecycle()
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0][0], "CVE-2026-0001")
        self.assertIn("not on public main", claims[0][2])
        self.assertEqual(behind, [])

    def test_an_unrecorded_publication_is_debt_and_not_a_fault(self):
        """Drift publishes the whole tree hourly, so content goes public without a release merge.

        Eleven records sat in this shape when the check was first run, and none was a false claim.
        Reporting them as faults is how a watcher teaches its reader to ignore it.
        """
        self.record("CVE-2026-0002", "released")
        with mock.patch.object(WATCH, "api", self.api_answering({"CVE-2026-0002"})):
            claims, behind = WATCH.check_lifecycle()
        self.assertEqual(claims, [])
        self.assertEqual(behind, ["CVE-2026-0002"])

    def test_agreement_is_silent(self):
        """A published record with its manifest present, and a working record, are both fine."""
        self.record("CVE-2026-0003", "published")
        self.record("CVE-2026-0004", "working")
        with mock.patch.object(WATCH, "api", self.api_answering({"CVE-2026-0003"})):
            self.assertEqual(WATCH.check_lifecycle(), ([], []))

    def test_an_api_failure_is_raised_and_not_read_as_agreement(self):
        """Cannot look is reported as unknown by the caller; it must never be answered as 'no drift'."""
        self.record("CVE-2026-0005", "published")

        def broken(path):
            """Fail the way an unmintable token does, so the caller must report unknown."""
            raise RuntimeError("no token minter")
        with mock.patch.object(WATCH, "api", broken):
            with self.assertRaises(RuntimeError):
                WATCH.check_lifecycle()


class ReconcileRefusalIsVisible(unittest.TestCase):
    def setUp(self):
        """A scratch record store and queue, so a reconcile run cannot touch the live ledger."""
        self.tmp = tempfile.mkdtemp()
        self.queue = os.path.join(self.tmp, "workqueue")
        os.makedirs(self.queue)
        os.makedirs(os.path.join(self.tmp, "lifecycle"))
        self.old_records = STATE.RECORDS
        STATE.RECORDS = os.path.join(self.tmp, "lifecycle")

    def tearDown(self):
        """Point the record store back at the real one and remove the scratch tree."""
        STATE.RECORDS = self.old_records
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_a_move_the_table_forbids_is_named_instead_of_skipped(self):
        """A `working` record beside a finished queue entry suggests `published`, which is not legal.

        The guard used to drop that suggestion silently, so the one shape the branch was written for
        was indistinguishable from a record with nothing to do. The refusal prints, and nothing moves.
        """
        cve = "CVE-2026-0006"
        with open(os.path.join(STATE.RECORDS, cve + ".json"), "w") as handle:
            json.dump({"cve": cve, "state": "working", "history": [], "attempts": 1}, handle)
        open(os.path.join(self.queue, cve + ".json.done"), "w").close()
        buffer = io.StringIO()
        with mock.patch.object(STATE, "ledger_status", return_value="blocked"), \
                mock.patch.object(STATE, "observe",
                                  return_value={"worktree": False, "suggested": None}), \
                mock.patch("sys.stdout", buffer):
            code = STATE.main(["reconcile", "--queue", self.queue])
        self.assertEqual(code, 0)
        self.assertIn("refused", buffer.getvalue())
        with open(os.path.join(STATE.RECORDS, cve + ".json")) as handle:
            self.assertEqual(json.load(handle)["state"], "working")


if __name__ == "__main__":
    unittest.main()
