"""Carrying a dependabot bump merged on public into the private tree before the merge."""

import contextlib
import importlib.util
import io
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SPEC = importlib.util.spec_from_file_location("ingest", ROOT / "bin" / "ingest-public-bump.py")
INGEST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INGEST)


def git(repo, *args):
    """Run git in the scratch repository and return its stdout."""
    done = subprocess.run(["git", "-C", str(repo)] + list(args), capture_output=True, text=True)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return done.stdout


class Ingest(unittest.TestCase):
    """A scratch repository with one pinned dependency and a bump patch to carry."""

    def setUp(self):
        """Build a scratch repo, a bump patch for it, and a state dir for the worktree lock."""
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = pathlib.Path(self.tmp.name) / "repo"
        self.state = pathlib.Path(self.tmp.name) / "state"
        self.state.mkdir()
        (self.repo / "bin").mkdir(parents=True)
        (self.repo / "gateway").mkdir()
        shutil.copy(str(ROOT / "bin" / "worktree-lock.sh"), str(self.repo / "bin" / "worktree-lock.sh"))
        (self.repo / "gateway" / "Cargo.toml").write_text('tokio = { version = "=1.54.1" }\n')
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "t@example.com")
        git(self.repo, "config", "user.name", "t")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "init")
        (self.repo / "gateway" / "Cargo.toml").write_text('tokio = { version = "=1.54.2" }\n')
        self.patch = pathlib.Path(self.tmp.name) / "bump.patch"
        self.patch.write_text(git(self.repo, "diff"))
        git(self.repo, "checkout", "--", ".")
        self.env = mock.patch.dict(os.environ, {"FLEET_FILTER_STATE": str(self.state),
                                                "FLEET_FILTER_REPO": str(self.repo)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.old_root = INGEST.REPO_ROOT
        INGEST.REPO_ROOT = str(self.repo)
        self.addCleanup(setattr, INGEST, "REPO_ROOT", self.old_root)

    def _run(self, title, patch=None):
        """Run main() over the bump patch and return (code, output)."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = INGEST.main(["--pr", "178", "--patch-file", str(patch or self.patch),
                                "--title", title])
        return code, out.getvalue()

    def test_a_bump_is_applied_and_committed(self):
        """The patch lands in the private tree as one commit naming the pull request."""
        code, printed = self._run("chore(deps): bump the rust-minor group in /gateway")
        self.assertEqual(code, 0, printed)
        self.assertIn("=1.54.2", (self.repo / "gateway" / "Cargo.toml").read_text())
        self.assertIn("ingest public bump #178", git(self.repo, "log", "-1", "--format=%s"))
        self.assertEqual("", git(self.repo, "status", "--porcelain"))

    def test_the_ingest_is_idempotent(self):
        """A second run finds the change already in the tree and commits nothing."""
        self._run("chore(deps): bump the rust-minor group in /gateway")
        before = git(self.repo, "rev-list", "--count", "HEAD")
        code, printed = self._run("chore(deps): bump the rust-minor group in /gateway")
        self.assertEqual(code, 0, printed)
        self.assertIn("already in the private tree", printed)
        self.assertEqual(before, git(self.repo, "rev-list", "--count", "HEAD"))

    def test_a_conflicting_patch_is_refused(self):
        """A diff that does not apply leaves the tree alone and exits 1: no merge on public."""
        (self.repo / "gateway" / "Cargo.toml").write_text('tokio = { version = "=9.9.9" }\n')
        git(self.repo, "commit", "-qam", "moved on")
        code, printed = self._run("chore(deps): bump the rust-minor group in /gateway")
        self.assertEqual(code, 1)
        self.assertIn("does not apply", printed)
        self.assertEqual('tokio = { version = "=9.9.9" }\n',
                         (self.repo / "gateway" / "Cargo.toml").read_text())

    def test_a_non_bump_pull_request_is_left_alone(self):
        """A release pull request is not ingested: only dependabot's chore(deps) commits are."""
        code, printed = self._run("signatures: CVE-2026-151056")
        self.assertEqual(code, 0, printed)
        self.assertEqual('tokio = { version = "=1.54.1" }\n',
                         (self.repo / "gateway" / "Cargo.toml").read_text())


if __name__ == "__main__":
    unittest.main()
