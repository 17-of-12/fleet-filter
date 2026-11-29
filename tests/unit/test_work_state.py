"""The drain must ask the worktree whether work is finished, not the session's exit status."""

import importlib.util
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("work_state", REPO / "bin" / "work-state.py")
WORK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORK)


class State(unittest.TestCase):
    """Two measurements, one answer, and the ordering between them matters."""

    def test_nothing_ahead_and_a_passing_checklist_is_merged(self):
        """This is the case that left nine pull requests behind: done, but still queued."""
        self.assertEqual(WORK.state(True, 0), WORK.MERGED)

    def test_commits_ahead_are_not_finished(self):
        """A passing checklist with unpublished commits still owes a release."""
        self.assertEqual(WORK.state(True, 3), WORK.AHEAD)

    def test_an_incomplete_checklist_is_never_retired(self):
        """A tree that happens to match the remote is not evidence the work was done."""
        self.assertEqual(WORK.state(False, 0), WORK.INCOMPLETE)

    def test_the_exit_codes_are_distinct(self):
        """The callers branch on the code, so two states sharing one would silently merge them."""
        self.assertEqual(len({WORK.EXIT[WORK.MERGED], WORK.EXIT[WORK.AHEAD],
                              WORK.EXIT[WORK.INCOMPLETE]}), 3)


class Ahead(unittest.TestCase):
    """Ahead is counted against origin/main on the CVE branch, not against HEAD."""

    def setUp(self):
        """A repository with a main, a CVE branch, and a remote-tracking main."""
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.com")
        self.git("config", "user.name", "t")
        (self.tmp / "file").write_text("one\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "one")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("checkout", "-q", "-b", "cve/CVE-1")

    def tearDown(self):
        """Remove the scratch repository."""
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args):
        """Run git in the scratch repository."""
        return subprocess.run(["git", "-C", str(self.tmp)] + list(args),
                              capture_output=True, text=True, check=False)

    def test_a_branch_with_no_commits_is_zero_ahead(self):
        """A branch freshly cut from main proves the count reads the remote, not the local HEAD."""
        self.assertEqual(WORK.ahead_count(str(self.tmp), "CVE-1"), 0)

    def test_a_commit_makes_the_branch_ahead(self):
        """Without this direction the guard would report every branch as already merged."""
        (self.tmp / "file").write_text("two\n")
        self.git("commit", "-q", "-am", "two")
        self.assertEqual(WORK.ahead_count(str(self.tmp), "CVE-1"), 1)


    def test_a_repository_with_no_origin_remote_still_answers(self):
        """The refresh is best effort: no origin remote must not cost the caller its answer.

        ahead_count is what the callers run, and the scratch repository above has a
        refs/remotes/origin/main ref but no origin remote, so the fetch inside it fails. The count
        still has to come back.
        """
        (self.tmp / "file").write_text("two\n")
        self.git("commit", "-q", "-am", "two")
        WORK.fetch_origin(str(self.tmp))
        self.assertEqual(WORK.ahead_count(str(self.tmp), "CVE-1"), 1)


class Guard(unittest.TestCase):
    """The drain calls this module; the release counts the same way inline, so pin both."""

    def test_the_release_refuses_to_release_nothing(self):
        """An empty release still pays for a full review, which is the waste being removed.

        Pinning the condition and not only the wording: a guard whose comparison is inverted, or
        one that always exits, contains the same message and used to satisfy the old assertion.
        """
        text = (REPO / "bin" / "release-cve.sh").read_text()
        self.assertIn('AHEAD=$(git -C "$WORKTREE" rev-list --count "origin/main..cve/${CVE}"',
                      text)
        self.assertIn('[ -n "$AHEAD" ] && [ "$AHEAD" -eq 0 ]', text)
        self.assertIn("nothing to release", text)

    def test_the_drain_asks_the_worktree_and_not_the_exit_status(self):
        """Without this the ceiling-hit case leaves the item queued and re-releases merged work."""
        text = (REPO / "bin" / "cve-worker-drain.sh").read_text()
        self.assertIn('"${REPO}/bin/work-state.py"', text)
        self.assertIn("retired despite exit", text)


if __name__ == "__main__":
    unittest.main()
