"""Commit subjects as a log people read, not as essays.

The convention was written in CONTRIBUTING.md and the practice drifted, including in this session: the
subjects became sentences about the work. A rule nobody checks is a preference, so it is checked over the
commits a branch adds - existing history is not rewritten by a new rule.
"""

import contextlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load(repo=None):
    """Import bin/commit-lint.py, whose name is not a module identifier.

    With a repo argument the module is loaded as though it lived there, because REPO - and therefore
    where it reads .commit-lint-baseline and runs git - is decided at import time. Friction-169 moved
    that decision from the environment to the tree the file stands in, so the only honest way to load
    the linter as a checkout's copy is to put the file in that checkout: a copy is written to
    `<repo>/bin/commit-lint.py` and loaded from there. The variable is still set for the duration, so a
    `repo` that is a plain directory rather than a checkout - the installed-copy shape - resolves to the
    same answer through the fallback, and no test can pass by asking one mechanism and asserting what
    the other answered.
    """
    path = os.path.join(ROOT, "bin", "commit-lint.py")
    if repo is not None:
        os.makedirs(os.path.join(str(repo), "bin"), exist_ok=True)
        path = os.path.join(str(repo), "bin", "commit-lint.py")
        shutil.copyfile(os.path.join(ROOT, "bin", "commit-lint.py"), path)
    previous = os.environ.get("FLEET_FILTER_REPO")
    if repo is not None:
        os.environ["FLEET_FILTER_REPO"] = str(repo)
    try:
        spec = importlib.util.spec_from_file_location("commit_lint", path)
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

    def test_a_bare_scope_may_carry_the_reference_the_parenthesised_one_allows(self):
        """friction-115: `pr-review #126: commit fixes` was refused while `fix(lab #126): ...` passed.

        The friction-49 fix gave the ` #123` reference to the parenthesised scope and left the bare form
        as `[a-z][a-z0-9._/-]*`, so the subject the review recipe writes - the shape `bin/commit-lint.py
        --counts` keeps rows for, at 7da9c06 and at its published copy - and the subject of the commit
        this session was asked to write - cost a refusal and a rewrite before it could land. `fix(lab
        #126): ...` passed the whole time, which is how the session knew the rules allowed the number and
        not where.

        The reference rule is the only thing the bare form gained, and this pins what stayed refused: a
        space belonging to no reference, a `#` with no number, and a leading capital. Those three are the
        conservative half of the call - the alternative was to widen the class to anything up to the
        colon, which admits `pr-review fixes:` and every other two-word subject.
        """
        self.assertEqual(LINT.findings("pr-review #126: commit fixes", []), [])
        self.assertEqual(LINT.findings("#126: commit fixes", []), [])  # `(#126)` was; `#126:` was not
        for subject in ("pr-review commits: x", "pr-review #abc: x", "Pr-review #126: x", "a b: x"):
            self.assertTrue(any("type(scope)" in p for p in LINT.findings(subject, [])), subject)

    def test_the_command_the_ledger_records_now_exits_zero(self):
        """The accepted repro, run the way the hook runs it, not only the regex behind it.

        friction-58's shape: a fix asserted an internal and left the caller path unheld, so the recorded
        command still failed. The ledger's repro is `printf 'pr-review #126: commit fixes\\n' |
        bin/commit-lint.py --message-file -`, so the test runs that command and asserts the exit code.
        It also pins what --compose answers for a message the rules already accept: the message itself.
        Before the fix compose() bolted a prefix on it (`chore: pr-review #126: commit fixes`), which is
        what bin/publish-public.sh used to publish.
        """
        done = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "commit-lint.py"),
                               "--message-file", "-"], input="pr-review #126: commit fixes\n",
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(LINT.compose("pr-review #126: commit fixes"), "pr-review #126: commit fixes")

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

    def test_a_failed_git_call_exits_two_not_one(self):
        """1 is somebody's bad commit subject, 2 is the tool failing; a caller has to tell them apart.

        The module header documents the two codes and `log` now implements them, which is what pins it.
        The first version raised `SystemExit(message)` - and `sys.exit(<str>)` exits 1 - so a tree the
        tool could not read was reported as a tree whose commits break the rules, the same word for two
        different answers (friction-58; the shape friction-35 names: a contract the file states and no
        test held, so the next change to it goes red here rather than in CI).
        """
        bogus = "deadbeef" * 5  # well-formed 40 hex with no object behind it, as an exported baseline is
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as raised:
                LINT.log(bogus)
        self.assertEqual(raised.exception.code, 2, err.getvalue())
        self.assertIn("git log %s failed" % bogus, err.getvalue())
        # The same number through main(), the entry point bin/check.sh and CI run. The range names the
        # bogus sha on the *head* side on purpose: a range with an unknown base is repaired by
        # range_spec() before it reaches git (the case above), so `deadbeef..HEAD` would exit 0 and prove
        # nothing about what git failures do.
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as raised:
                LINT.main(["--range", "HEAD..%s" % bogus])
        self.assertEqual(raised.exception.code, 2, err.getvalue())
        self.assertIn("git log HEAD..%s failed" % bogus, err.getvalue())


class WhichCheckoutGetsLinted(unittest.TestCase):
    """friction-158 and friction-169: the checkout is answered once, and it is the one being run.

    bin/check.sh derived its root from its own path and ran this file, which derived its repository from
    $FLEET_FILTER_REPO. In a lane worktree those are two trees, so the gate published a verdict about
    the main checkout while the branch it was gating went unread - a 74-character subject (9001e6c8)
    passed the gate that exists to refuse it, and nothing edited inside the worktree could fix the copy
    the gate read. friction-158 added `--repo`; friction-169 is the same release failing the same way
    afterwards, on the half a flag cannot fix - the CVE-2026-151056 lane ran the gate in its worktree
    with $FLEET_FILTER_REPO pointing at the primary checkout, and certified six commits of somebody
    else's history while its own 91-character subject (0c60dd30) sat unread until main moved onto it and
    turned the release red.

    Four tests, one per answer the resolution now gives: the flag outranks everything, the checkout the
    script stands in outranks the variable (the friction-169 half - before it, this call linted the clean
    tree the environment named and exited 0), the variable still answers for an installed copy that has
    no tree above it (the contract bin/install-runtime.sh:60's /usr/local/sbin/fleet-filter-commit-lint
    depends on, and the half a fix that deleted the variable would have broken - friction-35's shape),
    and the three checkout names move together rather than one of them still reading the old answer.
    """

    def scratch(self, subject, with_linter=False):
        """A throwaway repository holding exactly one commit, `subject`; returns its path.

        With with_linter the commit also carries a copy of bin/commit-lint.py, so the linter can be run
        the way a checkout runs its own copy rather than the way check.sh names a file with --repo.
        """
        repo = tempfile.mkdtemp(prefix="commit-lint-scratch-")
        self.addCleanup(subprocess.run, ["rm", "-rf", repo], stdout=subprocess.DEVNULL)
        git = ["git", "-C", repo]
        subprocess.run(git + ["init", "-q", "--initial-branch=main"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(os.path.join(repo, "f"), "w") as handle:
            handle.write("f")
        subprocess.run(git + ["add", "f"], check=True, stdout=subprocess.DEVNULL)
        if with_linter:
            os.makedirs(os.path.join(repo, "bin"), exist_ok=True)
            shutil.copyfile(os.path.join(ROOT, "bin", "commit-lint.py"),
                            os.path.join(repo, "bin", "commit-lint.py"))
            subprocess.run(git + ["add", "bin/commit-lint.py"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(git + ["-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit",
                              "-q", "-m", subject], check=True, stdout=subprocess.DEVNULL)
        return repo

    def run_lint(self, args, script=None, **env_overrides):
        """Run a bin/commit-lint.py the way a caller does, with the environment it hands it.

        `script` is the copy to run; it defaults to this repository's own, which is what bin/check.sh
        passes --repo to. Friction-169's question is what a copy that lives somewhere else answers, so
        the caller has to be able to name the file, not only the checkout.
        """
        return subprocess.run([sys.executable, script or os.path.join(ROOT, "bin", "commit-lint.py")]
                              + args, capture_output=True, text=True,
                              env=dict(os.environ, **env_overrides))

    def test_the_flag_overrides_the_checkout_the_environment_names(self):
        """The friction-158 failure, run as the gate runs it: a clean tree cannot answer for a dirty one."""
        dirty = self.scratch("Bad subject")  # refused on two counts: no prefix, and a capital
        clean = self.scratch("chore: nothing to report")
        done = self.run_lint(["--repo", dirty, "--range", "HEAD"], FLEET_FILTER_REPO=clean)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("Bad subject", done.stdout,
                      "the tree named by FLEET_FILTER_REPO answered for the one passed to --repo")

    def test_the_checkout_the_script_stands_in_beats_the_environment(self):
        """friction-169: no flag, and the release still graded the wrong six commits.

        The linter is run from inside the dirty checkout - what `cd $WORKTREE && bin/check.sh --all` does,
        and what `bin/release-cve.sh:141` did while $FLEET_FILTER_REPO named the pre-merge primary. The
        tree the file stands in is the answer; the environment's clean checkout is not consulted, so this
        refuses 0c60dd30's shape instead of certifying it. Run against the previous resolve_repo, this
        exits 0: the environment's tree answered for the caller's own.
        """
        dirty = self.scratch("Bad subject", with_linter=True)
        clean = self.scratch("chore: nothing to report")
        done = self.run_lint(["--range", "HEAD"], script=os.path.join(dirty, "bin", "commit-lint.py"),
                             FLEET_FILTER_REPO=clean)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("Bad subject", done.stdout,
                      "the environment named a checkout, so the checkout the script stands in was never read")

    def test_an_installed_copy_with_no_tree_above_it_asks_the_environment(self):
        """The contract the friction-158 test asserted, now asserted where it is actually true.

        /usr/local/sbin/fleet-filter-commit-lint is a plain copy in a directory that is not a repository,
        and the systemd units set $FLEET_FILTER_REPO for exactly that case - so the variable answers when
        and only when there is no tree to ask. Asserting it through the installed shape is what keeps
        friction-35's lesson (a contract deleted while another one was added) from being paid twice.
        """
        sbin = tempfile.mkdtemp(prefix="commit-lint-scratch-")
        self.addCleanup(subprocess.run, ["rm", "-rf", sbin], stdout=subprocess.DEVNULL)
        shutil.copyfile(os.path.join(ROOT, "bin", "commit-lint.py"),
                        os.path.join(sbin, "fleet-filter-commit-lint"))
        dirty = self.scratch("Bad subject")
        done = self.run_lint(["--range", "HEAD"], script=os.path.join(sbin, "fleet-filter-commit-lint"),
                             FLEET_FILTER_REPO=dirty)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("Bad subject", done.stdout,
                      "$FLEET_FILTER_REPO stopped answering for the installed copy that has no tree of its own")

    def test_the_three_checkout_names_move_together(self):
        """REPO, PUBLISHED_CLONE and BASELINE all follow the one answer - see `configure`.

        Answering `--repo` for `log` alone would have left `--counts` measuring the environment's clone
        and `baseline_range` reading the environment's baseline: the same defect with two thirds of its
        surface left, which is what this file keeps being written against (friction-37).
        """
        dirty = self.scratch("Bad subject")
        saved_clone = os.environ.pop("FLEET_FILTER_CLONE", None)
        try:
            module = load(self.scratch("chore: nothing to report"))
            with contextlib.redirect_stdout(io.StringIO()):
                module.main(["--repo", dirty, "--range", "HEAD"])
        finally:
            if saved_clone is None:
                os.environ.pop("FLEET_FILTER_CLONE", None)
            else:
                os.environ["FLEET_FILTER_CLONE"] = saved_clone
        self.assertEqual(module.REPO, dirty)
        self.assertEqual(module.PUBLISHED_CLONE, os.path.join(dirty, "tmp", "public-clone"))
        self.assertEqual(module.BASELINE, os.path.join(dirty, ".commit-lint-baseline"))


class TheMergeCommitCIChecksOut(unittest.TestCase):
    """friction-50: the commit CI lints is the one nobody wrote.

    CI checks out the pull request's merge commit, so `HEAD` reads `Merge <head> into <base>` - a subject
    git and GitHub write, that no author chooses and no convention fits. Once the range was fixed
    (friction-49) the gate found `1 commit, 1 finding`, every word of it GitHub's own line, and the
    branch's own commits went unchecked. The report is right that the two fixes were one pass: a
    depth-1 checkout hides the merge's parents, so `--no-merges` cannot see that the commit is a merge
    (measured: `git log --no-merges HEAD` still prints the subject there), and a subject pattern cannot
    name every merge a person titles by hand. Two tests, one per mechanism, so that deleting either one
    turns the suite red.
    """

    def setUp(self):
        """A repository whose head is a GitHub-shaped merge, over two branches and one titled merge."""
        self.repo = tempfile.mkdtemp(prefix="commit-lint-merge-")
        self._paths = [self.repo]
        self.authored, self.merges = [], []
        subprocess.run(["git", "-C", self.repo, "init", "-q", "--initial-branch=main"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        self.commit("a", "chore: first")
        self.git("checkout", "-q", "-b", "side-1")
        self.commit("b", "fix(side-1): adds b")
        self.git("checkout", "-q", "main")
        # A merge with a conventional subject: no subject pattern can name it, only git knows it is one.
        self.merge("chore: fold in side-1", "side-1")
        self.git("checkout", "-q", "-b", "side-2")
        side_two = self.commit("c", "fix(side-2): adds c")
        self.git("checkout", "-q", "main")
        # The head CI checks out, and the subject the report names: `Merge <head> into <base>`.
        self.pr_merge = "Merge %s into %s" % (side_two, self.head())
        self.merge(self.pr_merge, "side-2")

    def git(self, *args):
        """Run one git command in the scratch repository and return what it printed."""
        return subprocess.run(("git", "-C", self.repo) + tuple(args), capture_output=True,
                              text=True, check=True).stdout

    def head(self):
        """The sha HEAD points at, which is the value GitHub quotes in a merge subject."""
        return self.git("rev-parse", "HEAD").strip()

    def commit(self, path, subject):
        """Commit one new file as `subject`, remember it as authored, and return its sha."""
        with open(os.path.join(self.repo, path), "w") as handle:
            handle.write(path)
        self.git("add", path)
        self.git("commit", "-q", "-m", subject)
        self.authored.append(subject)
        return self.head()

    def merge(self, subject, other):
        """Merge branch `other` into the current branch with an explicit subject; return the merge's sha.

        The subject is passed rather than derived because the two shapes come from different places:
        GitHub writes `Merge <head> into <base>` on a pull request, and a person merging locally types
        whatever they like - and `--no-merges` catches both while the pattern only catches the first.
        """
        self.git("merge", "--no-ff", "-q", "-m", subject, other)
        self.merges.append(subject)
        return self.head()

    def tearDown(self):
        """Drop the scratch repository and any checkout made from it."""
        for path in self._paths:
            subprocess.run(["rm", "-rf", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def test_the_two_mechanisms_together_lint_only_authored_commits(self):
        """Dropping the flag or the pattern brings a merge back into the report; both are pinned.

        Without `--no-merges`, git hands the linter all five commits and the pattern only recognises the
        GitHub-shaped one, so `chore: fold in side-1` reappears. Without the pattern, the GitHub subject
        reappears - and it is a genuine finding (`no type(scope): prefix`, `starts with a capital`),
        which is the failure that blocked every PR this check shipped on.
        """
        linted = load(self.repo)
        subjects = [subject for _, subject, _ in linted.log("HEAD")]
        self.assertEqual(sorted(subjects), sorted(self.authored))
        for merge in self.merges:
            self.assertIn(merge, self.git("log", "--format=%s", "HEAD").splitlines(),
                          "git would hand this merge to the linter: %r" % merge)
            self.assertNotIn(merge, subjects, "a merge was linted: %r" % merge)
        self.assertNotEqual(linted.findings(self.pr_merge, []), [],
                            "the merge subject is lintable, so skipping it has to be deliberate")

    def test_a_depth1_checkout_of_a_merge_head_lints_nothing(self):
        """The CI case, reproduced: depth 1, head is the merge, and the answer is `no commits`, exit 0.

        `--no-merges` cannot help here - the merge's parents were never fetched, so git does not know the
        commit is a merge and lists it either way. The subject pattern is what empties the range, and an
        empty range exits 0 rather than reporting somebody else's subject as somebody's violation.
        """
        checkout = tempfile.mkdtemp(prefix="commit-lint-depth1-")
        self._paths.append(checkout)
        subprocess.run(["git", "clone", "-q", "--depth", "1", "file://%s" % self.repo,
                        os.path.join(checkout, "work")], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        work = os.path.join(checkout, "work")
        listed = subprocess.run(["git", "-C", work, "log", "--format=%s", "HEAD"], capture_output=True,
                                text=True, check=True).stdout.splitlines()
        self.assertEqual(listed, [self.pr_merge], "a depth-1 checkout sees only the merge it fetched")
        self.assertEqual(load(work).log("HEAD"), [])
        self.assertEqual(load(work).main(["--range", "HEAD"]), 0)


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


class TheRulesAreStatedWhereTheyRefuse(unittest.TestCase):
    """friction-65: a refusal that names one rule makes the rest of the ruleset a discovery process.

    The #87 fix commit was refused for an 80-character subject; the rewrite that fixed the subject was
    then refused for a 535-character body. Both numbers live in this file, and the recipe that tells a
    session to run `git commit -m "<what changed>"` quoted neither, so the two rounds of lock-and-commit
    bought what one line of output could have said. `rules_text()` is now generated from the constants and
    printed by `--rules`, by `--help` and by every refusal; these tests pin the surfaces and where their
    numbers come from.
    """

    def lint_message(self, message, *flags):
        """Run main() with `message` on stdin and return (exit_code, stdout), the way the hook does.

        stdin is how every caller reaches these paths (the commit-msg hook passes a file, the publisher
        pipes the message), so the tests use the same door rather than calling the internals.
        """
        stdout, saved = io.StringIO(), sys.stdin
        sys.stdin = io.StringIO(message)
        try:
            with contextlib.redirect_stdout(stdout):
                status = LINT.main(["--message-file", "-"] + list(flags))
        finally:
            sys.stdin = saved
        return status, stdout.getvalue()

    def test_the_rules_text_is_generated_from_the_constants_it_states(self):
        """A rule the code enforces and the explanation omits is a doc that lies about the gate.

        `rules_text()` builds its lines from TYPES, SUBJECT_LIMIT, BODY_LIMIT and SMELLS, so this is what
        notices when one of them is renamed, retuned or dropped without the summary noticing - the
        friction-58 shape again, a stated contract and a check that never held it.
        """
        text = LINT.rules_text()
        # Whole lines, not substrings: `assertIn(str(SUBJECT_LIMIT), text)` matched anything carrying the
        # digits - a retuned 172, a width quoted in prose - so the generated subject line could be
        # deleted and the test still passed. Pin the line the generator builds.
        self.assertIn("the rules bin/commit-lint.py enforces", text.splitlines()[0])
        self.assertIn("  types:   %s" % "|".join(LINT.TYPES), text)
        self.assertIn("  subject: at most %d characters" % LINT.SUBJECT_LIMIT, text)
        self.assertIn("  body:    every line at most %d characters" % LINT.BODY_LIMIT, text)
        self.assertIn("  refused: %s" % ", ".join(why for _, why in LINT.SMELLS), text)
        for type_name in LINT.TYPES:
            self.assertIn(type_name, text, "the rules omit %r" % type_name)
        for _, why in LINT.SMELLS:
            self.assertIn(why, text, "the rules omit %r" % why)

    def test_contributing_states_the_same_numbers_the_code_enforces(self):
        """CONTRIBUTING.md is the prose copy of these rules; check its numbers against the code's.

        The document is where a refusal used to send people ("the rules are in CONTRIBUTING.md"), so a
        number that moves in one file and not the other is the drift this repository keeps hitting -
        publish-public.sh's copied width (friction-49), liveness's command that does nothing (friction-58).
        """
        with open(os.path.join(ROOT, "CONTRIBUTING.md")) as handle:
            contributing = handle.read()
        self.assertRegex(contributing, r"%d characters or fewer" % LINT.SUBJECT_LIMIT)
        self.assertRegex(contributing, r"Wrap at %d\b" % LINT.BODY_LIMIT)

    def test_the_rules_flag_answers_without_a_git_checkout(self):
        """Asking what the gate wants cannot depend on resolving a ref - the range path can, and did.

        `--range` on a checkout git cannot answer exits 2 (see TheRange), so a rule lookup that went through
        the range would fail exactly where the answer is needed most. `--rules` returns before the range is
        resolved; the empty directory proves nothing but constants were read.
        """
        empty = tempfile.mkdtemp(prefix="commit-lint-rules-")
        try:
            module = load(empty)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = module.main(["--rules"])
        finally:
            subprocess.run(["rm", "-rf", empty], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertEqual(status, 0, stdout.getvalue())
        self.assertEqual(stdout.getvalue().strip(), module.rules_text())

    def test_a_refusal_prints_the_rules_the_message_did_not_break(self):
        """The measured cost, reproduced: one refusal has to teach both limits, not the one it hit.

        An 80-character subject with no body is the exact message friction-65's repro commits. The old
        output named the subject and sent the author to CONTRIBUTING.md, where the body limit was waiting
        for the next round; the new output states the body width on the first refusal, and states the
        subject width on a refusal whose subject was fine.
        """
        subject_only = "fix(x): " + " ".join(["word"] * 15)  # 8 + 74 = 82 characters, over SUBJECT_LIMIT
        self.assertGreater(len(subject_only), LINT.SUBJECT_LIMIT)
        status, output = self.lint_message(subject_only)
        self.assertEqual(status, 1, output)
        self.assertIn("subject is %d characters" % len(subject_only), output)
        self.assertIn("at most %d characters" % LINT.BODY_LIMIT, output,
                      "a subject-only refusal still has to state the body limit")

        good_subject_long_body = "fix(x): a thing\n\n" + "x" * 140
        status, output = self.lint_message(good_subject_long_body)
        self.assertEqual(status, 1, output)
        self.assertIn("body line", output)
        self.assertIn("at most %d characters" % LINT.SUBJECT_LIMIT, output,
                      "a body-only refusal still has to state the subject limit")

    def test_the_compose_refusal_prints_the_rules_too(self):
        """--compose refuses a message it cannot repair; that answer is printed with the same block."""
        status, output = self.lint_message("fix(x): we fixed it\n", "--compose")
        self.assertEqual(status, 1, output)
        # `assertIn("first person")` alone is circular: that string is a SMELLS entry, so it reaches the
        # output through the rules block whether or not compose said anything. Name the line only
        # print_composed emits, and the finding line only findings() emits.
        self.assertIn("cannot compose a message from", output)
        self.assertIn("subject: first person", output)
        self.assertIn("at most %d characters" % LINT.BODY_LIMIT, output)

    def test_a_failing_range_report_prints_the_rules_too(self):
        """The fifth surface: `bin/check.sh` lints a range and the commits in it fail.

        Every other test here reaches the rules through `--rules`, `--help`, `--message-file` or
        `--compose`; the range path - the one the gate actually runs - printed `FAIL <sha> <subject>` and
        the tally and nothing else, so the print the change added after `if failures:` went unheld. A
        scratch repository with one bad-subject commit pins it without touching this checkout's history.
        """
        repo = tempfile.mkdtemp(prefix="commit-lint-report-")
        try:
            git = ["git", "-C", repo]
            subprocess.run(git + ["init", "-q", "--initial-branch=main"], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with open(os.path.join(repo, "f"), "w") as handle:
                handle.write("f")
            subprocess.run(git + ["add", "f"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(git + ["-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit",
                                  "-q", "-m", "Bad subject"], check=True, stdout=subprocess.DEVNULL)
            module = load(repo)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = module.main(["--range", "HEAD"])
        finally:
            subprocess.run(["rm", "-rf", repo], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        output = stdout.getvalue()
        self.assertEqual(status, 1, output)
        self.assertIn("Bad subject", output)
        self.assertIn("1 commit(s), 1 with findings", output)
        for line in module.rules_text().splitlines():
            self.assertIn("commit-lint: %s" % line, output,
                          "the failing range report did not print the rule set: %r" % line)

    def test_the_prose_rule_lines_match_the_grammar_the_code_compiles(self):
        """Four of the rule lines are prose, and this is the file that has to keep them honest.

        `test_the_rules_text_is_generated_from_the_constants_it_states` holds the four generated lines.
        The `prefix:`, `scope:`, `skipped:` and `compose:` lines are written sentences about SUBJECT,
        SCOPE, BARE_SCOPE, AUTO_MERGE and compose() - the module docstring says this file pins them, and
        until friction-115 changed the grammar it did not, so the sentence describing the old shape could
        have stayed on the page while the code moved. Pin all four verbatim and pin that the constants
        they name are still the ones SUBJECT is built from.
        """
        text = LINT.rules_text()
        for line in (
            "  prefix:  `type(scope):`, or a bare `scope:` naming the work item "
            "(friction-21:, gh.md:, pr-review #126:)",
            "  scope:   lowercase name, optionally ` #123`, or `#123` - bare or in `()`; else it is a "
            "sentence",
            "  skipped: subjects git writes (Merge branch 'x' into y, Revert \"x\"): no author chose "
            "them",
            "  compose: `--message-file - --compose` rewrites a draft message into this shape",
        ):
            self.assertIn(" ".join(line.split()), " ".join(text.split()), "missing rule line: %r" % line)
        # The prose names two constants; if either stops being part of SUBJECT the sentence is a doc that
        # lies about the gate, which is the failure class this file keeps being written for.
        self.assertIn(LINT.SCOPE, LINT.SUBJECT.pattern)
        self.assertIn(LINT.BARE_SCOPE, LINT.SUBJECT.pattern)

    def test_the_review_recipe_asks_this_file_for_the_message(self):
        """friction-115's other half: stage 3 committed `git commit -m "<what changed>"` and got a refusal.

        The rules lived in this file and CONTRIBUTING.md while the recipe named neither, so a draft
        sentence cost a refused commit plus a rewrite - friction-65's complaint, one file later.
        bin/publish-public.sh fixed its half by calling --compose (see AMessageFromTheReleaseTool); the
        review worker's stage 3 is the same kind of caller - a script writing a message it never checks -
        and now pipes its draft through this file too. Asserted here rather than in a pr-review-worker
        test because the contract belongs to the gate the message has to satisfy, and this is the file a
        change to bin/commit-lint.py is required to run.
        """
        with open(os.path.join(ROOT, "bin", "pr-review-worker.sh")) as handle:
            recipe = " ".join(handle.read().split())
        self.assertIn("bin/commit-lint.py --message-file - --compose", recipe)
        # The prompt's heredoc is unquoted, so a literal `$()` has to be escaped to survive it - an
        # unescaped one runs while the prompt is being built and the recipe loses the message. Pinned
        # here because the escaping is the part a later edit is most likely to "tidy" away.
        self.assertIn('git commit -m "\\$(printf', recipe,
                      "the commit no longer uses the message this file composes")

    def test_the_help_output_carries_the_same_block(self):
        """`--help` prints the rules verbatim, which is what pins RawDescriptionHelpFormatter.

        argparse's default formatter re-wraps the epilog, so the block would arrive reflowed and a reader
        grepping for `subject: at most 72 characters` would find nothing; the raw formatter is the part
        this test holds.
        """
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as raised:
                LINT.main(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn(LINT.rules_text(), stdout.getvalue())


class NumbersWithTheirCommands(unittest.TestCase):
    """friction-118: a count printed without the command under it is a preference, not a measurement.

    PR #128's justification printed fourteen, a reviewer measuring the public clone reported eight, and
    a verifier measuring the private history reported thirteen - three answers to one question, because
    the file named neither the checkout it had read nor whether a subject sitting in two commits counted
    once or twice. `bin/commit-lint.py` now keeps its counts as rows in `COUNTS`, printed by
    `counts_text()` and re-measured by `--counts`. These tests hold the same ground
    `test_the_rules_text_is_generated_from_the_constants_it_states` holds for the rules, for the reason
    friction-37 names: a contract stated in prose and never executed is how a broken check ships green.
    """

    NUMBERS = (r"\d[\d,]*|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|"
               r"fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty")
    # A count is a number in front of a countable noun: `13 commits`, `13 distinct values`,
    # `fourteen subjects`. Ordinals (`the fourteenth subject`) and measurements (`an 80-character
    # subject`) are not counts of a set, so they are not caught and are not required to carry a command.
    COUNT_PHRASE = re.compile(r"\b(%s)\s+(?:distinct\s+)?(commits?|subjects?|values?|messages?)\b"
                              % NUMBERS, re.I)

    def setUp(self):
        """Track every scratch repository a test in this class builds, so tearDown can drop them."""
        self.repos = []

    def tearDown(self):
        """Remove the scratch repositories this test created."""
        for path in self.repos:
            subprocess.run(["rm", "-rf", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def fixture(self, subjects):
        """A fresh repository with one commit per subject, oldest first; returns its path."""
        repo = tempfile.mkdtemp(prefix="commit-lint-counts-")
        self.repos.append(repo)
        subprocess.run(["git", "-C", repo, "init", "-q", "--initial-branch=main"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", repo, "config", "user.email", "t@example.invalid"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "-C", repo, "config", "user.name", "t"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for index, subject in enumerate(subjects):
            with open(os.path.join(repo, "file-%d" % index), "w") as handle:
                handle.write(subject)
            subprocess.run(["git", "-C", repo, "add", "file-%d" % index], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["git", "-C", repo, "commit", "-q", "-m", subject], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return repo

    def test_a_count_in_prose_needs_its_command_on_the_same_line(self):
        """The defect, made unfashionable: any count the docstring states must be a row of the table.

        Before the fix the file could say "thirteen commits in the private history carry, eight of them
        published here" and nobody could tell which history `--format=%s` had been read, or whether the
        eight were eight commits or eight distinct subjects. A count phrase that is not one of the
        generated rows fails here.
        """
        rows = {line for line in LINT.counts_text().splitlines() if self.COUNT_PHRASE.search(line)}
        self.assertEqual(len(rows), len(LINT.COUNTS), "counts_text() does not render a count per row")
        for line in (LINT.__doc__ or "").splitlines():
            if self.COUNT_PHRASE.search(line):
                self.assertIn(line, rows, "a count with no command beside it (friction-118): %r" % line)

    def test_the_docstring_quotes_the_generated_block_verbatim(self):
        """Every line `counts_text()` prints is in the docstring, so prose and flag cannot diverge."""
        text = LINT.counts_text()
        for line in text.splitlines():
            self.assertIn(line, LINT.__doc__, "counts_text() line missing from the docstring: %r" % line)
        self.assertIn(LINT.NEWLY_ADMITTED_115_PATTERN, text)

    def test_the_recorded_numbers_still_measure_what_their_commands_print(self):
        """Run the commands the docstring quotes and compare - the check the report could not run.

        The numbers are pinned to commits, so they cannot drift the way `--all` and a release branch do;
        an edit that retypes a number without re-running the command is caught here. The
        `resolves(...)`` guard keeps the test honest in a private checkout and silent in a tree that
        carries neither of the private shas, instead of passing because nothing was measured.
        """
        measured = [(row, row.measured()) for row in LINT.COUNTS]
        if LINT.resolves("7da9c06", LINT.REPO):
            self.assertTrue([pair for pair in measured if pair[1] is not None],
                            "the private shas resolve but census measured nothing (friction-37)")
        for row, result in measured:
            if result is None:
                continue
            self.assertEqual(result, (row.commits, row.distinct),
                             "stale count: %s %s records %s, measured %s"
                             % (row.checkout, row.ref, (row.commits, row.distinct), result))

    def test_commits_and_distinct_values_are_two_answers_not_one(self):
        """The half the sentence hid: one history answers twice, and printing one number is a guess.

        Three commits carry the shape between two subjects, so the answer is "3 commits, 2 values".
        The COUNTS rows keep the same pair apart everywhere else too (13/13, 14/14, 8/8) - a linear
        history repeats a subject rarely. A census that returned only one of the two would let the
        disagreement the report argued over come back.
        """
        repo = self.fixture(["pr-review #126: commit fixes", "pr-review #126: commit fixes",
                             "#128: correct the 14-subject claim", "fix(lab #126): restore the gate"])
        self.assertEqual(LINT.census(repo, "HEAD"), (3, 2))

    def test_the_counts_flag_prints_the_block_and_its_verdict(self):
        """`--counts` is the printed answer and the re-measurement in one breath, like every refusal is.

        Asserted through main(), the way check.sh and a human reach the file. The row line is asserted
        in both of its forms - measured, or "not measurable from this checkout" - because the published
        tree has no private shas and must still answer the question instead of failing it.
        """
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = LINT.main(["--counts"])
        output = stdout.getvalue()
        self.assertEqual(status, 0, output)
        self.assertIn(LINT.counts_text(), output)
        for row in LINT.COUNTS:
            self.assertIn("commit-lint: %s %s " % (row.checkout, row.ref), output,
                          "--counts printed no verdict for %s %s" % (row.checkout, row.ref))

    def test_a_number_history_disagrees_with_fails_the_flag(self):
        """A wrong number has to fail something, or the table is decoration (friction-37 again).

        The fixture's own counts are known, so a row can be written wrong and read back as STALE with
        exit 1, then written right and read back as clean - the two branches of the comparison.
        """
        repo = self.fixture(["pr-review #126: commit fixes", "#128: correct the 14-subject claim"])
        module = load(repo)
        original = module.COUNTS
        try:
            module.COUNTS = (module.Count("HEAD", "private", 3, 2),)  # measured: 2 commits, 2 values
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = module.main(["--counts"])
            self.assertEqual(status, 1, stdout.getvalue())
            self.assertIn("STALE", stdout.getvalue())
            module.COUNTS = (module.Count("HEAD", "private", 2, 2),)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = module.main(["--counts"])
            self.assertEqual(status, 0, stdout.getvalue())
        finally:
            module.COUNTS = original

    def test_an_unmeasurable_checkout_answers_instead_of_failing(self):
        """A tree with neither private sha nor published clone still answers, and exits 0.

        Counting nothing is not the same as a stale number (see `census`): the first version of this
        file's life had a count that could not be re-measured and reported it as fact anyway, and
        reporting "not measurable" as a failure would make the published tree's CI red for a scratch
        clone only the private checkout has. Both checkout names have to be set aside to see it:
        `load()` neutralises FLEET_FILTER_REPO, and FLEET_FILTER_CLONE - the name this change
        introduces, read into PUBLISHED_CLONE at import - is cleared and restored here too, because
        leaving it set measures the real clone and answers "not measurable" twice instead of thrice.
        """
        empty = tempfile.mkdtemp(prefix="commit-lint-empty-")
        self.repos.append(empty)
        saved_clone = os.environ.pop("FLEET_FILTER_CLONE", None)
        try:
            module = load(empty)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = module.main(["--counts"])
        finally:
            if saved_clone is None:
                os.environ.pop("FLEET_FILTER_CLONE", None)
            else:
                os.environ["FLEET_FILTER_CLONE"] = saved_clone
        self.assertEqual(status, 0, stdout.getvalue())
        self.assertEqual(stdout.getvalue().count("is not measurable from this checkout"),
                         len(module.COUNTS), stdout.getvalue())

    def test_the_counted_shape_is_the_shape_the_gate_admits(self):
        """The pattern the rows count is the grammar's own, not a second one that can drift from it.

        A subject the table counts must be a subject `findings` accepts; anything the gate accepts but
        the change did not add (`friction-21:`, which predates friction-115) must stay out of the count,
        or the count measures the grammar rather than the change.
        """
        for subject in ("pr-review #126: commit fixes", "#126: commit fixes"):
            self.assertTrue(LINT.NEWLY_ADMITTED_115.match(subject), subject)
            self.assertEqual(LINT.findings(subject, []), [],
                             "%r is counted by the table but refused by the gate" % subject)
        for subject in ("fix(lab #126): restore the gate", "friction-21: create the parent directory",
                        "Pr-review #126: commit fixes", "pr-review #126 commit fixes"):
            self.assertIsNone(LINT.NEWLY_ADMITTED_115.match(subject),
                              "%r is not the shape friction-115 added" % subject)

    def test_an_unknown_checkout_is_a_bug_and_not_a_verdict(self):
        """`checkout_path` raises ValueError for a name outside CHECKOUTS, as its comment promises.

        The comment calls a bad checkout name a bug in bin/commit-lint.py rather than a verdict, so it
        raises ValueError instead of `sys.exit(str)`, which exits 1 - the code that already means "a
        commit breaks a rule" here (friction-58). This class's own docstring calls a contract stated in
        prose and never executed "how a broken check ships green" (friction-37), so the two documented
        names and what they resolve to are asserted alongside the raise.
        """
        self.assertRaises(ValueError, LINT.checkout_path, "nope")
        self.assertEqual(LINT.CHECKOUTS, {"private": "$REPO", "published": "$PUBLISHED_CLONE"})
        self.assertEqual(LINT.checkout_path("private"), LINT.REPO)
        self.assertEqual(LINT.checkout_path("published"), LINT.PUBLISHED_CLONE)


if __name__ == "__main__":
    unittest.main()
