"""`bin/recut-pr.py --plan`: what a re-cut would produce, asked without running it (friction-195).

The entry. A stage-3 fix landed on private main and had to reach the public repository, where pull
request #179 sat on a branch cut from `c774e53f` while main had moved to `60bda60a`.
`bin/publish-public.sh` refused (friction-171) and sent the session to `bin/recut-pr.py --pr 179`; that
refused too - the rebase conflicted, the two trees conflicted, it printed the refusal and exited 1 - and
the only form that would have worked, `--squash`, was named inside that refusal rather than anywhere the
session had looked, so it took the *other* escape hatch instead: `--allow-stale-base`, which published
149 files where the packet had reviewed 5, and then #179 was closed in favour of #181 to land the fix.

Two gates, two escape hatches, and neither told the caller what the other would answer. The fix is the
same shape as friction-184's fix on the other side of the same tool - carry the measurement instead of
making the caller go and take it: `--plan --base <main> --head <branch>` prints the form a re-cut of
those two commits takes and the cost of it, with no API call, no token and nothing written, and
`bin/publish-public.sh` now quotes that line inside its own refusal (asserted in
tests/unit/test_publish_public_stack.py::ABranchOffMainIsNotRepublishedOnto).

The assertions are on throwaway repositories, for the reason tests/unit/test_recut_squash.py gives: the
answer is about git objects - which tree lands, which commits are parents - and a mocked runner can only
tell you a command was spelled right. The CLI cases are here too, because a flag the function has and the
command line cannot ask for is a flag nobody can use.
"""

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

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SPEC = importlib.util.spec_from_file_location("recut", os.path.join(ROOT, "bin", "recut-pr.py"))
RECUT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECUT)


def git(repo, *args):
    """Run git in the fixture repository, returning stdout."""
    return subprocess.run(["git"] + list(args), cwd=repo, capture_output=True, text=True,
                          check=True).stdout.strip()


def new_repo(content="one\n", name="main", message="one"):
    """A throwaway repository with one commit on `name`; return (path, sha).

    `git init -b` names the first branch, because `git checkout` cannot check out a branch with no
    commits - the constraint tests/unit/test_recut_squash.py works around the same way.
    """
    path = tempfile.mkdtemp()
    git(path, "init", "-q", "-b", name)
    git(path, "config", "user.email", "t@example.invalid")
    git(path, "config", "user.name", "t")
    return path, add_commit(path, name, {"a.txt": content}, message)


def add_commit(path, branch, files, message):
    """Commit `files` on an existing `branch` and return the new sha; HEAD ends up on that branch."""
    if git(path, "branch", "--show-current") != branch:
        git(path, "checkout", "-q", branch)
    for name, content in files.items():
        pathlib.Path(path, name).write_text(content)
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", message)
    return git(path, "rev-parse", "HEAD")


def branch_at(path, name, sha):
    """Name an existing commit without moving the checked-out branch - how a fork is made from a fixture."""
    git(path, "branch", name, sha)
    return sha


def plan_of(repo, base, head):
    """The line the CLI prints for two shas in `repo`: the prefix plus `plan()`'s answer."""
    return "recut: %s" % RECUT.plan(repo, base, head)


def cost_of(repo, base, head):
    """The cost sentence for two shas, formatted the one way the tool formats it (friction-184)."""
    return RECUT.cost_line(RECUT.tree_cost(repo, base, head))


class TheForms(unittest.TestCase):
    """One plan line per shape a re-cut takes, each on the smallest repository that produces it."""

    def test_a_head_that_already_carries_main_is_a_plain_rebase(self):
        """Nothing to replay and nothing to merge: the head is ahead of main, so the form is the rebase."""
        path, main = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        ahead = add_commit(path, "main", {"a.txt": "one\n", "b.txt": "two\n"}, "the fix")
        self.assertEqual("recut: %s - %s" % (RECUT.REBASED, cost_of(path, main, ahead)),
                         plan_of(path, main, ahead))
        self.assertIn("1 added, 0 modified, 0 deleted, 0 renamed path(s)", plan_of(path, main, ahead))

    def test_a_branch_one_commit_ahead_of_a_moved_main_is_rebased(self):
        """Divergent by one commit and mergeable: the answer is REBASED, not the merged commit.

        The fixture is the ordinary shape of a release branch - cut from main, then main moves under it -
        and replaying the branch's one commit onto main *is* the three-way merge `tree_merge` computes
        (see `replayed_commits`), so `rebase_onto` rebases and never reaches the merged commit. The first
        version answered MERGED here, which is the form the tool only falls back to when the replay
        fails: for the shape every publish-public.sh cut is, the refusal named the wrong form.
        """
        path, fork = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        branch_at(path, "release/x", fork)
        head = add_commit(path, "release/x", {"a.txt": "one\n", "branch.txt": "the fix\n"}, "the fix")
        main_now = add_commit(path, "main", {"a.txt": "one\n", "main.txt": "another lane\n"},
                              "the lane that moved main")
        self.assertEqual("recut: %s - %s" % (RECUT.REBASED, cost_of(path, main_now, head)),
                         plan_of(path, main_now, head))
        self.assertIn("1 added, 0 modified, 1 deleted, 0 renamed path(s)",
                      plan_of(path, main_now, head))

    def test_a_branch_behind_main_is_rebased_onto_it(self):
        """Nothing to replay: main already carries the head, so the rebase is a no-op and still a rebase."""
        path, fork = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        main_now = add_commit(path, "main", {"a.txt": "one\n", "main.txt": "another lane\n"},
                              "the lane that moved main")
        self.assertEqual("recut: %s - %s" % (RECUT.REBASED, cost_of(path, main_now, fork)),
                         plan_of(path, main_now, fork))
        self.assertIn("0 added, 0 modified, 1 deleted, 0 renamed path(s)",
                      plan_of(path, main_now, fork))

    def test_a_branch_that_cannot_replay_but_does_merge_is_the_merged_commit(self):
        """The only shape that answers MERGED: two commits outside main, the series conflicts, the trees merge.

        The fixture is tests/unit/test_recut_squash.py MergedContent, which runs `rebase_onto` and gets
        MERGED: the branch's first commit edits a path main also edited, so replaying it conflicts, and
        its second commit takes main's content, so the two trees merge. The plan names the form the tool
        takes, not the one it falls back to - the rule the test above settled.
        """
        path, fork = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        branch_at(path, "release/x", fork)
        add_commit(path, "release/x", {"a.txt": "the branch's copy\n", "b.txt": "the fix\n"},
                   "the branch's change")
        main_now = add_commit(path, "main", {"a.txt": "main's copy\n"}, "the lane that moved main")
        head = add_commit(path, "release/x", {"a.txt": "main's copy\n", "b.txt": "the fix\n"},
                          "take main's version too")
        self.assertEqual("recut: %s - %s" % (RECUT.MERGED, cost_of(path, main_now, head)),
                         plan_of(path, main_now, head))
        self.assertIn("1 added, 0 modified, 0 deleted, 0 renamed path(s)",
                      plan_of(path, main_now, head))

    def test_a_conflict_is_answered_as_the_squash_it_would_need(self):
        """The reported shape: the trees disagree, so the plan names `--squash` instead of hiding it.

        This is the case that cost the session #179. `bin/recut-pr.py` exited 1 and the only flag that
        would have worked appeared inside the refusal's prose, so the caller had to run the command to
        learn it existed - and chose `--allow-stale-base` over the remedy it was told to use. `--plan`
        puts the flag in the answer, and the cost with it, because a decision asked for without the
        number behind it is what friction-184 filed on the other side of the same tool.
        """
        path, fork = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        branch_at(path, "release/x", fork)
        head = add_commit(path, "release/x", {"a.txt": "the branch's copy\n"}, "the fix")
        main_now = add_commit(path, "main", {"a.txt": "main's copy\n"}, "main rewrites the file")
        self.assertEqual("recut: %s, which needs --squash - %s"
                         % (RECUT.SQUASHED, cost_of(path, main_now, head)),
                         plan_of(path, main_now, head))
        self.assertIn("0 added, 1 modified, 0 deleted, 0 renamed path(s)",
                      plan_of(path, main_now, head))

    def test_a_head_that_is_main_is_nothing_to_re_cut(self):
        """Asked about main over itself, the plan says so instead of inventing a form."""
        path, main = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        self.assertEqual("recut: nothing to re-cut: the head is main - %s" % cost_of(path, main, main),
                         plan_of(path, main, main))

    def test_the_cost_is_the_same_sentence_the_refusal_prints(self):
        """friction-184's number, spelled identically in the plan and in the refusal (friction-12's rule)."""
        path, fork = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        branch_at(path, "release/x", fork)
        head = add_commit(path, "release/x", {"a.txt": "the branch's copy\n"}, "the fix")
        main_now = add_commit(path, "main", {"a.txt": "main's copy\n"}, "main rewrites the file")
        cost = RECUT.tree_cost(path, main_now, head)
        self.assertIn(RECUT.cost_line(cost), plan_of(path, main_now, head))
        self.assertEqual(RECUT.cost_line(cost), RECUT.refusal("", cost).splitlines()[0])

    def test_a_commit_the_clone_does_not_have_is_an_error_not_a_content_difference(self):
        """A sha the clone never fetched is not "0 added, 0 modified": it raises, or every plan reads as empty."""
        path, main = new_repo()
        self.addCleanup(shutil.rmtree, path, True)
        with self.assertRaises(Exception) as caught:
            RECUT.plan(path, main, "0" * 40)
        self.assertIn("bad object", str(caught.exception))


class TheCommandLine(unittest.TestCase):
    """`--plan` has to be reachable from the command line, and must not touch anything."""

    def setUp(self):
        """A repository, its two shas, and the state of its refs before any call."""
        self.path, self.main = new_repo()
        self.head = add_commit(self.path, "main", {"a.txt": "one\n", "b.txt": "two\n"}, "the fix")
        self.addCleanup(shutil.rmtree, self.path, True)
        self.refs = git(self.path, "for-each-ref", "refs/heads")

    def capture(self, argv):
        """Run main() with the GitHub API replaced by a tripwire; return (exit code, stdout and stderr).

        The API is patched rather than skipped so that a `--plan` which quietly fell through to the pull
        request path - the behaviour before this flag existed, where every answer needed a pull request -
        fails here instead of passing on a network call. stdout and stderr are collected together because
        argparse answers a bad command line on stderr, and the message is the assertion.
        """
        def no_api(*_args, **_kwargs):
            """Any API call during --plan is the bug this asserts against."""
            raise AssertionError("--plan asked GitHub something: %s" % (_args,))

        out = io.StringIO()
        with mock.patch.object(RECUT, "api", side_effect=no_api):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                try:
                    code = RECUT.main(argv)
                except SystemExit as error:  # argparse answers a bad command line with exit 2
                    code = error.code
        return code, out.getvalue()

    def test_the_plan_is_printed_and_nothing_is_written(self):
        """The line the function returns is the line the CLI prints, and the repository is untouched."""
        code, out = self.capture(["--plan", "--clone", self.path, "--base", self.main,
                                  "--head", self.head])
        self.assertEqual(0, code, out)
        self.assertEqual([plan_of(self.path, self.main, self.head)], out.splitlines(), out)
        self.assertEqual(self.refs, git(self.path, "for-each-ref", "refs/heads"), "--plan moved a ref")
        self.assertEqual("", git(self.path, "status", "--porcelain"), "--plan dirty the worktree")

    def test_plan_without_the_two_commits_is_refused_rather_than_guessed(self):
        """`--plan` with no --head cannot know what to re-cut, so it says so instead of asking GitHub."""
        code, out = self.capture(["--plan", "--clone", self.path])
        self.assertEqual(2, code, out)
        self.assertIn("--plan needs --base and --head", out)

    def test_the_pull_request_is_still_required_when_not_planning(self):
        """Adding --base/--head must not have made `--pr 23` optional for the re-cut itself."""
        code, out = self.capture([])
        self.assertEqual(2, code, out)
        self.assertIn("--pr is required", out)


if __name__ == "__main__":
    unittest.main()
