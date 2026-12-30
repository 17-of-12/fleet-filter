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

    def _run_api(self, payload, patch_text=""):
        """Run main() over a mocked API read; return (code, output, whether the diff was fetched)."""
        out = io.StringIO()
        with mock.patch.object(INGEST, "token", return_value="tok"), \
                mock.patch.object(INGEST, "pull_payload", return_value=payload), \
                mock.patch.object(INGEST, "pull_patch", return_value=patch_text) as fetch:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                code = INGEST.main(["--pr", "178"])
        return code, out.getvalue(), fetch.called

    def test_a_title_only_attacker_pull_request_is_refused_before_its_diff_is_fetched(self):
        """FF-S2: `chore(deps):` is a prefix, not a credential. The ingest path applies a public
        PR's diff to the private tree and commits it, so the identity decides before the contents
        are even read - the old title-only gate let anyone with a public account hand arbitrary
        file changes to the private checkout."""
        pull = {"title": "chore(deps): update everything", "user": {"login": "mallory"},
                "head": {"ref": "evil", "repo": {"full_name": INGEST.REPO}}}
        code, printed, fetched = self._run_api(pull, patch_text="diff --git a/x b/x\n")
        self.assertEqual(code, 1, printed)
        self.assertIn("refused", printed)
        self.assertFalse(fetched, "the refused PR's diff was fetched anyway")
        self.assertEqual('tokio = { version = "=1.54.1" }\n',
                         (self.repo / "gateway" / "Cargo.toml").read_text())

    def test_a_legitimate_dependabot_bump_still_works_through_the_api_path(self):
        """The control for the case above: dependabot on its own branch, a manifest-only diff."""
        pull = {"title": "chore(deps): bump the rust-minor group in /gateway",
                "user": {"login": INGEST.DEPENDABOT},
                "head": {"ref": "dependabot/cargo/requirements-dev-tokio",
                         "repo": {"full_name": INGEST.REPO}}}
        code, printed, fetched = self._run_api(pull, patch_text=self.patch.read_text())
        self.assertEqual(code, 0, printed)
        self.assertTrue(fetched)
        self.assertIn("=1.54.2", (self.repo / "gateway" / "Cargo.toml").read_text())

    def test_a_bump_titled_as_one_but_touching_a_script_is_refused(self):
        """The title admits the kind; the paths admit the diff. A `chore(deps):` PR that also
        edits bin/ is not a dependency bump, whatever it is called."""
        (self.repo / "bin" / "worktree-lock.sh").write_text("# tampered\n")
        tamper = git(self.repo, "diff")
        git(self.repo, "checkout", "--", ".")
        mixed = self.patch.read_text() + tamper
        path = pathlib.Path(self.tmp.name) / "mixed.patch"
        path.write_text(mixed)
        code, printed = self._run("chore(deps): bump the rust-minor group in /gateway", patch=path)
        self.assertEqual(code, 1, printed)
        self.assertIn("not a dependency manifest", printed)
        self.assertEqual('tokio = { version = "=1.54.1" }\n',
                         (self.repo / "gateway" / "Cargo.toml").read_text(),
                         "the manifest half of a refused patch was applied anyway")

    def test_a_path_that_escapes_the_repository_is_refused(self):
        """A diff header naming `..` is refused with a reason before git apply could even see it."""
        escape = pathlib.Path(self.tmp.name) / "escape.patch"
        escape.write_text(
            "diff --git a/gateway/Cargo.toml b/../../etc/passwd\n"
            "--- a/gateway/Cargo.toml\n"
            "+++ b/../../etc/passwd\n"
            "@@ -1 +1 @@\n"
            "-tokio = { version = \"=1.54.1\" }\n"
            "+tokio = { version = \"=1.54.2\" }\n")
        code, printed = self._run("chore(deps): bump tokio", patch=escape)
        self.assertEqual(code, 1, printed)
        self.assertIn("escapes the repository", printed)

    def test_a_patch_that_deletes_a_manifest_is_refused(self):
        """A dependency bump does not delete a manifest; a patch that does is refused. Git marks
        the deletion with `+++ /dev/null` under a header that keeps the file's name on both
        sides, so the parser has to read the marker lines, not just the header."""
        delete = pathlib.Path(self.tmp.name) / "delete.patch"
        delete.write_text(
            "diff --git a/gateway/Cargo.lock b/gateway/Cargo.lock\n"
            "deleted file mode 100644\n"
            "--- a/gateway/Cargo.lock\n"
            "+++ /dev/null\n")
        code, printed = self._run("chore(deps): tidy up", patch=delete)
        self.assertEqual(code, 1, printed)
        self.assertIn("deletes", printed)

    def test_a_patch_that_names_no_files_is_refused(self):
        """Garbage that is not a diff cannot be admitted by a title."""
        junk = pathlib.Path(self.tmp.name) / "junk.patch"
        junk.write_text("this is not a diff\n")
        code, printed = self._run("chore(deps): whatever", patch=junk)
        self.assertEqual(code, 1, printed)
        self.assertIn("names no files", printed)


class ProvenanceIsTheTwoPropertiesAForkCannotForge(unittest.TestCase):
    """The identity rules, spelled out - the mirror of prs-needing-review.py classify()."""

    def test_a_forked_head_is_refused(self):
        """A PR whose head is a fork must not inherit the dependabot identity."""
        pull = {"title": "chore(deps): bump tokio", "user": {"login": INGEST.DEPENDABOT},
                "head": {"ref": "dependabot/cargo/tokio",
                         "repo": {"full_name": "mallory/fleet-filter"}}}
        ok, why = INGEST.provenance(pull)
        self.assertFalse(ok)
        self.assertIn("fork or external branch", why)

    def test_dependabot_outside_its_branch_is_refused(self):
        """A dependabot identity is only accepted on its own dependabot branch."""
        pull = {"title": "chore(deps): x", "user": {"login": INGEST.DEPENDABOT},
                "head": {"ref": "not-dependabot", "repo": {"full_name": INGEST.REPO}}}
        ok, why = INGEST.provenance(pull)
        self.assertFalse(ok)
        self.assertIn("dependabot branch", why)

    def test_the_release_app_outside_release_branches_is_refused(self):
        """A re-cut is the App's; the App outside `release/*` is not the re-cut this ingest carries."""
        pull = {"title": "chore(deps): x", "user": {"login": INGEST.RELEASE_BOT},
                "head": {"ref": "mallory-branch", "repo": {"full_name": INGEST.REPO}}}
        ok, why = INGEST.provenance(pull)
        self.assertFalse(ok)
        self.assertIn("release/*", why)

    def test_the_two_identities_that_may_be_applied_are_accepted(self):
        """Dependabot on its own branch, and the release App's re-cut of one (#178)."""
        for author, branch in ((INGEST.DEPENDABOT, "dependabot/cargo/tokio"),
                               (INGEST.RELEASE_BOT, "release/recut-178")):
            with self.subTest(author=author):
                ok, why = INGEST.provenance(
                    {"title": "chore(deps): x", "user": {"login": author},
                     "head": {"ref": branch, "repo": {"full_name": INGEST.REPO}}})
                self.assertTrue(ok, why)

    def test_a_manifest_only_patch_passes_and_anything_else_does_not(self):
        """The path rule, at unit level: the manifests dependabot.yml configures, and nothing else."""
        ok, why = INGEST.manifests_only("diff --git a/gateway/Cargo.toml b/gateway/Cargo.toml\n")
        self.assertTrue(ok, why)
        ok, why = INGEST.manifests_only("diff --git a/requirements-dev.txt b/requirements-dev.txt\n")
        self.assertTrue(ok, why)
        for relpath in ("bin/worktree-lock.sh", ".github/workflows/ci.yml", "gateway/src/main.rs",
                        "docs/operations/FRICTION.md"):
            with self.subTest(path=relpath):
                ok, why = INGEST.manifests_only(
                    "diff --git a/%s b/%s\n" % (relpath, relpath))
                self.assertFalse(ok)
                self.assertIn("not a dependency manifest", why)


if __name__ == "__main__":
    unittest.main()
