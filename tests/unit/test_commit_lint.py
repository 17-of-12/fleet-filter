"""Commit subjects as a log people read, not as essays.

The convention was written in CONTRIBUTING.md and the practice drifted, including in this session: the
subjects became sentences about the work. A rule nobody checks is a preference, so it is checked over the
commits a branch adds - existing history is not rewritten by a new rule.
"""

import importlib.util
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(repo=None):
    """Import bin/commit-lint.py, whose name is not a module identifier.

    With a repo argument the module is loaded as though it lived there, because REPO - and therefore
    where it reads .commit-lint-baseline and runs git - is decided at import time from the environment.
    """
    previous = os.environ.get("FLEET_FILTER_REPO")
    if repo is not None:
        os.environ["FLEET_FILTER_REPO"] = str(repo)
    try:
        spec = importlib.util.spec_from_file_location("commit_lint", os.path.join(ROOT, "bin", "commit-lint.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        if previous is None:
            os.environ.pop("FLEET_FILTER_REPO", None)
        else:
            os.environ["FLEET_FILTER_REPO"] = previous
    return module


LINT = load()


class Subjects(unittest.TestCase):
    """What a subject may and may not look like."""

    def test_a_conventional_subject_passes(self):
        """The shape CONTRIBUTING.md asks for, and the shape the gate now requires."""
        self.assertEqual(LINT.findings("fix(friction): close items on ledger status", []), [])

    def test_a_bare_scope_prefix_is_allowed(self):
        """Sessions label commits by the item they are fixing; that is a prefix, not an essay."""
        self.assertEqual(LINT.findings("friction-21: create the parent directory", []), [])

    def test_a_sentence_about_the_work_fails(self):
        """This is the drift: a subject that describes the thinking instead of the change."""
        problems = LINT.findings("The lane's own close check, tested rather than assumed", [])
        self.assertTrue(any("type(scope)" in p for p in problems))
        self.assertTrue(any("capital" in p for p in problems))

    def test_a_long_subject_fails(self):
        """Seventy-two characters is the width a log shows before it truncates."""
        problems = LINT.findings("fix(x): " + "word " * 20, [])
        self.assertTrue(any("characters" in p for p in problems))

    def test_a_trailing_period_fails(self):
        """A trailing period is the tell that the subject was written as prose."""
        self.assertTrue(any("period" in p for p in LINT.findings("fix(x): a thing.", [])))

    def test_first_person_fails(self):
        """The commit is the project's statement; who did it is in the author field."""
        self.assertTrue(any("first person" in p for p in LINT.findings("fix(x): we fixed it", [])))

    def test_a_long_body_line_fails(self):
        """A body wrapped at 100 reads in a terminal; one long line does not."""
        problems = LINT.findings("fix(x): a thing", ["x" * 140])
        self.assertTrue(any("body line" in p for p in problems))


class TheRange(unittest.TestCase):
    """Which commits it looks at, and that an empty range is not an error."""

    def test_the_default_range_starts_at_the_recorded_baseline(self):
        """A rule added today must not condemn the history that predates it."""
        # Any base the checkout can actually resolve: the recorded sha when it resolves, else
        # origin/main, else HEAD. The published tree does carry .commit-lint-baseline - it copies
        # the private one verbatim - so there the recorded sha is the unresolvable case, not the
        # absent one (see ABaselineFromAnotherRepository).
        self.assertRegex(LINT.baseline_range(), r"^(HEAD|origin/main|[0-9a-f]{7,40})\.\.HEAD$")

    def test_an_empty_range_reports_nothing_to_check(self):
        """A release branch with no commits of its own must not fail the gate."""
        self.assertEqual(LINT.log("HEAD..HEAD"), [])


class ABaselineFromAnotherRepository(unittest.TestCase):
    """The exported tree carries the private repository's baseline, and must not die on it.

    bin/export-public.py copies .commit-lint-baseline as it is, so the public tree names a sha its own
    history never had. The gate step then failed with `Invalid revision range` while the tree it was
    checking was fine - the check's own input was the defect (CI, 2026-12-06).
    """

    def setUp(self):
        """A scratch repository with two commits, and no origin remote."""
        self.repo = tempfile.mkdtemp(prefix="commit-lint-scratch-")
        git = ["git", "-C", self.repo]
        subprocess.run(git + ["init", "-q", "--initial-branch=main"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for text in ("first", "second"):
            with open(os.path.join(self.repo, "f"), "w") as handle:
                handle.write(text)
            subprocess.run(git + ["add", "f"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(git + ["-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit",
                                  "-q", "-m", "chore: %s" % text], check=True, stdout=subprocess.DEVNULL)
        self.head = subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    def tearDown(self):
        """Drop the scratch repository."""
        subprocess.run(["rm", "-rf", self.repo], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def with_baseline(self, sha):
        """Write the baseline file into the scratch repo and load the linter as if it lived there."""
        with open(os.path.join(self.repo, ".commit-lint-baseline"), "w") as handle:
            handle.write(sha + "\n")
        return load(self.repo)

    def test_a_sha_this_repository_cannot_name_is_not_a_baseline(self):
        """The failure we are fixing: a sha from another history, and git's unhelpful error."""
        self.assertFalse(self.with_baseline("f" * 40).resolves("f" * 40))

    def test_an_unknown_sha_falls_back_to_a_range_git_accepts(self):
        """With no origin, the widest nameable range is HEAD~1; the point is that git can use it."""
        module = self.with_baseline("f" * 40)
        self.assertEqual(module.baseline_range(), "HEAD~1..HEAD")
        done = subprocess.run(["git", "-C", self.repo, "log", "--format=%s", "HEAD~1..HEAD"],
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "chore: second")

    def test_a_sha_this_repository_can_name_is_used_as_written(self):
        """The normal path still honours the recorded baseline, so history is not retroactively linted."""
        module = self.with_baseline(self.head)
        self.assertEqual(module.baseline_range(), "%s..HEAD" % self.head)


if __name__ == "__main__":
    unittest.main()
