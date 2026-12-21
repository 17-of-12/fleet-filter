"""The other two forms of re-cut: a merged tree, and the branch's own tree over main.

Friction-165. `rebase_onto` used to do one thing - replay `pull/N/head`'s commits onto main - and a
branch whose commits main already carries cannot be replayed: PR #160's aab755f changed `.published-tree`
from 5665be10 to 4fcc7c23 while main replaced those same two lines with 7b799ccc, so `git rebase`
conflicted, the tool printed "a person has to resolve it" and exited 1. `bin/publish-review.py` refuses
any verdict while the base is stale (exit 3), so with the re-cut refused, the review of #160 could not be
recorded at all and the commit was built by hand with `git commit-tree <branch tree> -p main`
(ce6d00ba), opened as #167, and #160 closed.

Two of the three tests here are on throwaway repositories, the way tests/unit/test_recut.py does it,
because the assertion is about git objects: which tree the new commit holds and which commits are its
parents. A mocked runner cannot tell you a tree was kept - only that a command was spelled right. The
third class is the CLI angle tests/unit/test_recut_pr.py takes, because a form the function has but the
CLI cannot ask for is a form nobody uses.

  * a conflict with nothing to merge is refused, and the refusal names `--squash` - the same guarantee
    bin/rehearse-failures.sh case 5 pins: a conflict is a refusal, never a silent resolution;
  * `--squash` cuts one commit of the branch's tree over main - the hand-made form, with the reviewed
    commit as a second parent so the replaced pull request stays reachable from its replacement;
  * a branch that cannot be replayed but whose content merges is cut as one merged commit with no flag
    and no person, which is what a superseded drift branch needs.
"""

import importlib.util
import json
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

PARENT = "the-commit-the-branch-was-cut-from"
HEAD = "the-pull-request-head-sha"
MAIN = "the-current-main-sha"
NEW = "the-new-recut-commit"
CLONE = os.path.join(ROOT, "tmp", "recut-clone")


def git(repo, *args):
    """Run git in the fixture repository, returning stdout."""
    return subprocess.run(["git"] + list(args), cwd=repo, capture_output=True, text=True,
                          check=True).stdout.strip()


def empty_repo():
    """A throwaway repository with an identity set and nothing committed yet."""
    path = tempfile.mkdtemp()
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "user.email", "t@example.invalid")
    git(path, "config", "user.name", "t")
    return path


def add_commit(path, branch, files, message):
    """Commit `files` on `branch` and return the new sha; HEAD stays on that branch.

    The branch has to exist or be the one already checked out - `git checkout` cannot check out a branch
    with no commits, which is why the first commit of a fixture is made on the branch `git init` left
    checked out instead of being checked out.
    """
    if git(path, "branch", "--show-current") != branch:
        git(path, "checkout", "-q", branch)
    for name, content in files.items():
        pathlib.Path(path, name).write_text(content)
    git(path, "add", "-A")
    git(path, "commit", "-qm", message)
    return git(path, "rev-parse", "HEAD")


class ContentConflict(unittest.TestCase):
    """The shape PR #160 was in: main and the branch disagree about the same lines."""

    def setUp(self):
        """main and a branch, both editing `.published-tree`, and an origin to match."""
        self.repo = empty_repo()
        self.addCleanup(shutil.rmtree, self.repo, True)
        self.head = add_commit(self.repo, "main", {".published-tree": "5665be10\n"}, "base")
        git(self.repo, "checkout", "-q", "-B", "release/drift", self.head)
        self.head = add_commit(self.repo, "release/drift", {".published-tree": "4fcc7c23\n"},
                               "publish the tree the review read")
        self.main = add_commit(self.repo, "main", {".published-tree": "7b799ccc\n"},
                               "main published a newer tree")
        git(self.repo, "remote", "add", "origin", self.repo)
        git(self.repo, "fetch", "-q", "origin")

    def test_the_rebase_does_conflict_here(self):
        """Pin the premise, or the two tests below could pass without the fix existing."""
        self.assertNotEqual(git(self.repo, "rev-parse", "main"), self.head)
        self.assertEqual(RECUT.tree_merge(self.repo, self.main, self.head), None,
                         "git cannot merge the two trees: this is a real content conflict")

    def test_the_conflict_is_refused_and_points_at_the_squash_form(self):
        """A conflict is still a refusal, but now it names the form that resolves it."""
        ok, message = RECUT.rebase_onto(self.repo, self.head, "release/recut-160", main_sha=self.main)
        self.assertFalse(ok, message)
        self.assertIn("could not apply", message, "the git error is reported, not swallowed")
        self.assertIn("--squash", message, "the refusal says what the caller can do about it")
        self.assertEqual(git(self.repo, "status", "--porcelain"), "", "no half-rebase left behind")
        self.assertEqual(git(self.repo, "rev-parse", "release/recut-160"), self.head,
                         "the branch stayed where it was")

    def test_squash_cuts_one_commit_of_the_branch_tree_over_main(self):
        """`--squash` is the commit a person typed by hand: the branch's tree, parented on main."""
        ok, message = RECUT.rebase_onto(self.repo, self.head, "release/recut-160", main_sha=self.main,
                                        squash=True)
        self.assertTrue(ok, message)
        self.assertEqual(message, RECUT.SQUASHED)
        new = git(self.repo, "rev-parse", "release/recut-160")
        self.assertNotEqual(new, self.head, "the branch moved to a new commit")
        self.assertEqual(git(self.repo, "rev-parse", "%s^{tree}" % new),
                         git(self.repo, "rev-parse", "%s^{tree}" % self.head),
                         "the tree is the reviewed one: the content that was reviewed is the content "
                         "that moves")
        self.assertEqual(git(self.repo, "log", "-1", "--format=%P", new).split(), [self.main, self.head],
                         "parents are main and the reviewed commit, so the pull request that is replaced "
                         "stays reachable from the one that replaces it")
        self.assertEqual(pathlib.Path(self.repo, ".published-tree").read_text().strip(), "4fcc7c23",
                         "the branch's copy of the path is what lands")
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_the_squash_form_also_answers_a_branch_behind_main(self):
        """main holds a path the branch lacks, so the branch's tree deletes it - and says so.

        The flag is what makes that a decision rather than an accident: the caller names it, the tool
        does the git work, and the refusal for the same content without the flag is the test above.
        """
        extra = empty_repo()
        self.addCleanup(shutil.rmtree, extra, True)
        base = add_commit(extra, "main", {"shared.txt": "one\n"}, "base")
        git(extra, "checkout", "-q", "-B", "release/drift", base)
        head = add_commit(extra, "release/drift", {"shared.txt": "branch\n"}, "branch work")
        main = add_commit(extra, "main", {"shared.txt": "main\n", "main-only.txt": "x\n"},
                          "main moved on")
        git(extra, "remote", "add", "origin", extra)
        git(extra, "fetch", "-q", "origin")
        ok, message = RECUT.rebase_onto(extra, head, "release/recut-x", main_sha=main)
        self.assertFalse(ok, message)
        self.assertIn("--squash", message)
        ok, message = RECUT.rebase_onto(extra, head, "release/recut-x", main_sha=main, squash=True)
        self.assertTrue(ok, message)
        self.assertEqual(git(extra, "ls-tree", "-r", "--name-only", "release/recut-x").split(),
                         ["shared.txt"], "the branch's tree, exactly - main's own file is the cost of "
                                         "the flag, which is why the flag is what pays for it")


class MergedContent(unittest.TestCase):
    """A branch whose history cannot be replayed onto main but whose content merges with it."""

    def setUp(self):
        """The branch took main's content in a later commit, so only its first commit conflicts."""
        self.repo = empty_repo()
        self.addCleanup(shutil.rmtree, self.repo, True)
        base = add_commit(self.repo, "main", {"f.txt": "1\n"}, "base")
        git(self.repo, "checkout", "-q", "-B", "release/drift", base)
        add_commit(self.repo, "release/drift", {"f.txt": "1y\n", "branch-only.txt": "the work\n"},
                   "the branch's change")
        self.main = add_commit(self.repo, "main", {"f.txt": "1x\n", "main-only.txt": "main's work\n"},
                               "main moved on")
        self.head = add_commit(self.repo, "release/drift", {"f.txt": "1x\n"}, "take main's version too")
        git(self.repo, "remote", "add", "origin", self.repo)
        git(self.repo, "fetch", "-q", "origin")

    def test_a_branch_that_merges_is_cut_as_one_commit_without_a_flag(self):
        """The rebase fails and the content merges, so the tool cuts it and needs nobody.

        `message` being MERGED rather than REBASED is the premise *and* the result: had git replayed the
        commits the answer would say rebased, and had git been unable to merge the trees it would be a
        refusal. One assertion pins which of the three forms ran.
        """
        ok, message = RECUT.rebase_onto(self.repo, self.head, "release/recut-m", main_sha=self.main)
        self.assertTrue(ok, message)
        self.assertEqual(message, RECUT.MERGED)
        new = git(self.repo, "rev-parse", "release/recut-m")
        self.assertEqual(git(self.repo, "log", "-1", "--format=%P", new).split(), [self.main, self.head])
        self.assertEqual(git(self.repo, "rev-parse", "%s^{tree}" % new),
                         RECUT.tree_merge(self.repo, self.main, self.head),
                         "the commit holds git's own merge of the two trees")
        self.assertEqual(sorted(git(self.repo, "ls-tree", "-r", "--name-only", new).split()),
                         ["branch-only.txt", "f.txt", "main-only.txt"],
                         "main's file and the branch's file are both there: nothing is dropped")
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")

    def test_the_merged_form_is_used_without_the_flag_and_the_squash_form_beats_it(self):
        """The squashed path answers with the SQUASHED constant instead of the merged-form message,
        so a caller can tell a collapsed rebase from a replayed one without inspecting the tree."""
        ok, message = RECUT.rebase_onto(self.repo, self.head, "release/recut-m", main_sha=self.main,
                                        squash=True)
        self.assertTrue(ok, message)
        self.assertEqual(message, RECUT.SQUASHED)
        self.assertEqual(sorted(git(self.repo, "ls-tree", "-r", "--name-only",
                                   "release/recut-m").split()), ["branch-only.txt", "f.txt"],
                         "the branch's tree over main, so main-only.txt is not carried")


class CommandShape(unittest.TestCase):
    """The CLI can ask for the forms: `--squash` parses and is passed down to rebase_onto."""

    def _run(self, argv, rebase_return=(True, "the-form")):
        """Call main() with the API and the git runner replaced by recorders; return everything."""
        commands, bodies = [], []

        def fake_api(path, method="GET", body=None):
            """Answer the endpoints main() calls, and keep the bodies it posts."""
            if path.startswith("/pulls/23") and method == "GET":
                return {"number": 23, "title": "t", "body": "original", "base": {"sha": PARENT},
                        "head": {"sha": HEAD, "ref": "release/drift"}}
            if path == "/git/refs/heads/main":
                return {"object": {"sha": MAIN}}
            if path == "/pulls" and method == "POST":
                bodies.append(json.loads(json.dumps(body)))
                return {"number": 24}
            if path.startswith("/issues/23") or path.startswith("/pulls/23"):
                return {}
            return None

        def fake_run(args, cwd=None, check=True, env=None):
            """Record each command `run()` is asked to run and answer the ones that print a value.

            Answering matters: `run()` is the real boundary, and a fake that returns "" for
            `git commit-tree` lets main() push an empty sha (the lesson of
            tests/unit/test_recut_writes.py, one step past its `**kwargs` lesson).
            """
            commands.append(list(args))
            if args[:2] == ["git", "commit-tree"]:
                return NEW
            if args[:2] == ["git", "rev-parse"]:
                return "the-tree"
            return ""

        with mock.patch.object(RECUT, "api", side_effect=fake_api), \
                mock.patch.object(RECUT, "run", side_effect=fake_run), \
                mock.patch.object(RECUT.os.path, "isdir", return_value=True), \
                mock.patch.object(RECUT, "rebase_onto", return_value=rebase_return) as rebase:
            code = RECUT.main(argv)
        return code, commands, rebase, bodies

    def test_squash_is_passed_down_and_the_branch_it_cut_is_pushed(self):
        """`--pr 23 --squash`: the flag reaches rebase_onto and its branch is what gets pushed."""
        code, commands, rebase, bodies = self._run(["--pr", "23", "--squash"],
                                                    rebase_return=(True, RECUT.SQUASHED))
        self.assertEqual(code, 0)
        self.assertEqual(rebase.call_args.args, (CLONE, HEAD, "release/recut-23"))
        self.assertTrue(rebase.call_args.kwargs.get("squash"), "the flag has to reach the function")
        self.assertEqual(rebase.call_args.kwargs.get("main_sha"), MAIN,
                         "main's sha comes from the API, not from a guess")
        self.assertIn(["git", "push", "--quiet", "origin", "release/recut-23"], commands)
        self.assertIn("one commit of the branch's tree over main", bodies[0]["body"],
                      "the new pull request says which form it was cut in")

    def test_without_the_flag_the_default_still_rebases(self):
        """The default invocation is unchanged: no squash, and the rebase form is what is reported."""
        code, _commands, rebase, _bodies = self._run(["--pr", "23"], rebase_return=(True, RECUT.REBASED))
        self.assertEqual(code, 0)
        self.assertFalse(rebase.call_args.kwargs.get("squash", False))
        self.assertIn(RECUT.REBASED, _bodies[0]["body"])

    def test_a_refusal_is_exit_1_and_no_push(self):
        """When rebase_onto refuses, nothing is pushed and the pull request is left open."""
        code, commands, _rebase, bodies = self._run(
            ["--pr", "23", "--squash"], rebase_return=(False, "the branch conflicts with main"))
        self.assertEqual(code, 1)
        self.assertEqual(commands, [["git", "fetch", "--quiet", "origin", "main", "pull/23/head"]])
        self.assertEqual(bodies, [], "no new pull request, no comment, no close")


if __name__ == "__main__":
    unittest.main()
