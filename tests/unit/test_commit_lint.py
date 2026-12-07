"""Commit subjects as a log people read, not as essays.

The convention was written in CONTRIBUTING.md and the practice drifted, including in this session: the
subjects became sentences about the work. A rule nobody checks is a preference, so it is checked over the
commits a branch adds - existing history is not rewritten by a new rule.
"""

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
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

    def test_a_scope_may_name_an_issue_number(self):
        """`fix(review #81): ...` is a scope the release path writes and the pattern could not spell.

        The old character class covered `(friction)` and `(review-90)` but neither the `#` nor the space
        in `review #81`, so the commit shape the tooling produced was refused by the check that shipped
        it (friction-49). A space is still only allowed in front of a `#` reference, so parentheses
        cannot absorb a sentence: `fix(a sentence about the work): x` stays refused.
        """
        self.assertEqual(LINT.findings("fix(review #81): restore the park guard", []), [])
        self.assertEqual(LINT.findings("docs(#89): correct the runbook", []), [])
        self.assertEqual(LINT.findings("fix(v1.2/api): answer the probe", []), [])
        self.assertTrue(any("type(scope)" in p for p in
                            LINT.findings("fix(a sentence about the work): x", [])))
        # A `#` belongs to a number, not to any word: `(#abc)` is not a reference and is not a scope.
        self.assertTrue(any("type(scope)" in p for p in LINT.findings("fix(#abc): x", [])))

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


class AMessageFromTheReleaseTool(unittest.TestCase):
    """The second half of friction-49: a script writes the message, and a script gets the subject.

    bin/publish-public.sh passed its --message straight to git, so a caller's one-line sentence became
    the subject and the published tree carried commits its own gate refuses - ac71afa, "pr-review #91
    fixes: read published blobs with errors=replace; pin structure.txt header counts", 94 characters.
    `--compose` answers what such a message should be, from the rules in this file, so the publisher
    asks the checker instead of keeping a second copy of the width and the prefix in bash.
    """

    def compose(self, message, prefix=None):
        """Compose a message and return it as (subject, body_lines), the way the check reads it."""
        composed = LINT.compose(message) if prefix is None else LINT.compose(message, prefix)
        subject, _, rest = composed.partition("\n")
        return subject.strip(), [line for line in rest.splitlines() if line.strip()]

    def run_cli(self, message, *flags):
        """Run main() with the message on stdin, the way bin/publish-public.sh does; return (exit, out)."""
        stdout, saved = io.StringIO(), sys.stdin
        sys.stdin = io.StringIO(message)
        try:
            with contextlib.redirect_stdout(stdout):
                status = LINT.main(["--message-file", "-"] + list(flags))
        finally:
            sys.stdin = saved
        return status, stdout.getvalue()

    def test_the_publish_if_drift_message_gets_the_prefix_it_lacks(self):
        """bin/publish-if-drift.sh passes "Publish the working tree, automatically" as --message."""
        subject, body = self.compose("Publish the working tree, automatically\n\n"
                                     "The private tree has moved ahead of the published one.",
                                     prefix="chore(release)")
        self.assertEqual(subject, "chore(release): Publish the working tree, automatically")
        self.assertEqual(body, ["The private tree has moved ahead of the published one."])

    def test_a_subject_of_94_characters_is_folded_and_no_word_is_lost(self):
        """The published commit the report names (94 characters), and what the rules do with it."""
        message = ("pr-review #91 fixes: read published blobs with errors=replace; pin structure.txt "
                   "header counts")
        subject, body = self.compose(message, prefix="chore(review)")
        self.assertLessEqual(len(subject), LINT.SUBJECT_LIMIT)
        self.assertEqual(LINT.findings(subject, body), [])
        kept = " ".join([subject] + body).replace(".", "").split()
        for word in message.replace(".", "").split():
            self.assertIn(word, kept, "composing dropped %r" % word)

    def test_the_composed_message_is_itself_clean(self):
        """Composing and then re-checking is the contract: the caller commits it or refuses it."""
        for message in ("fix(x): a thing.", "Fix the thing", "chore: " + "word " * 20,
                        "fix(review #81): restore the park guard"):
            subject, body = self.compose(message)
            self.assertEqual(LINT.findings(subject, body), [], "composing %r" % message)

    def test_a_message_git_authored_is_returned_as_written(self):
        """A merge or revert subject is not the caller's writing; composing it would invent a prefix."""
        subject, body = self.compose("Merge branch 'release/x' into main")
        self.assertEqual(subject, "Merge branch 'release/x' into main")
        self.assertEqual(body, [])

    def test_a_body_line_over_the_limit_is_rewrapped_without_losing_words(self):
        """compose() re-wraps body lines over BODY_LIMIT - the branch every other test here skipped.

        Every other body passed to compose() in this file is shorter than the limit, so that
        comprehension could regress to any width, or wrap every line unconditionally, and the suite
        would still pass. Assert the width and that the words survive the re-wrap.
        """
        long_body = ("the composed body carries the evidence line and the command that produced it, "
                     "which does not fit on one line and has to be wrapped at the configured width")
        self.assertGreater(len(long_body), LINT.BODY_LIMIT)
        subject, body = self.compose("chore(release): publish the working tree\n\n" + long_body)
        self.assertEqual(subject, "chore(release): publish the working tree")
        for line in body:
            self.assertLessEqual(len(line), LINT.BODY_LIMIT, "body line over the limit: %r" % line)
        self.assertEqual(" ".join(body).split(), long_body.split(), "re-wrapping changed the words")

    def test_the_cli_reads_the_message_from_stdin(self):
        """`-` means stdin, so a shell caller with the message in a variable needs no temporary file."""
        message = "chore(release): Publish the working tree\n\nThe private tree has moved.\n"
        status, output = self.run_cli(message, "--compose")
        self.assertEqual(status, 0, output)
        self.assertEqual(output.strip(), "chore(release): Publish the working tree\n\n"
                                         "The private tree has moved.")

    def test_the_cli_refuses_a_subject_composing_cannot_repair(self):
        """A first-person subject needs new words, not a new shape: say so and exit 1, print nothing."""
        status, output = self.run_cli("fix(x): we fixed it\n", "--compose")
        self.assertEqual(status, 1, output)
        self.assertIn("first person", output)
        self.assertIn("cannot compose", output)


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
