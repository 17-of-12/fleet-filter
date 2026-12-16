#!/usr/bin/env python3
"""A republished release branch stacks on the branch it already carries.

Why this suite exists
---------------------
Friction item 73, reproduced on PR #94: a review reads commit A (the packet records A), the session
fixes something and republishes, and `bin/publish-public.sh --pr --branch <existing>` rebuilt the
branch from origin/main - so the new head B never had A as an ancestor. `bin/publish-review.py
--head A` then refuses ("it is not part of pull request #N") and the verdict is posted on the fix
commit, not on the commit the reviewer actually read.

This suite pins, against a scratch repository with real git and no network, the two properties that
keep that from happening and the first-time case that must not change:

* publishing twice onto one branch yields a second commit whose first parent is the first commit,
  and `git merge-base --is-ancestor` agrees with it;
* the tree of the second commit is the export of the second run exactly, and the diff between the
  two commits names only the paths that changed - no drift, no merge artefacts;
* a first-time branch is still cut from origin/main, so nothing about a branch nobody has reviewed
  changes.

The real script is driven end to end: the remote is a bare repository on disk (a stand-in for the
public remote), the export is a scratch directory handed over through `--export-dir` (the script's
own seam for that), and the token file is fresh by construction so the token-minting path is never
reached. Everything lives under the repository's tmp/.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "publish-public.sh")
BRANCH = "release/test-stack"
SEED_HEAD_FILE = "seed-only.txt"

# The gate the publish runs inside the export before it pushes. A stand-in here: the stacking cases
# are about the branch, not about the checks (the refusal case below runs a gate that fails).
GATE_OK = "#!/bin/bash\nexit 0\n"

EXPORT_ONE = {
    "README.md": "# Public\n\nFirst export.\n",
    "docs/note.md": "note v1\n",
    "a/file.txt": "file v1\n",
    "bin/check.sh": GATE_OK,
}
EXPORT_TWO = {
    "README.md": "# Public\n\nFirst export.\n",   # unchanged: the diff must not name it
    "docs/note.md": "note v2 - the second export is longer\n",  # changed
    "a/file.txt": "file v1\n",                    # unchanged
    "b/new.txt": "new file in the second export\n",  # added
    "bin/check.sh": GATE_OK,
}
CHANGED_PATHS = sorted({"docs/note.md", "b/new.txt"})


def scratch():
    """A throwaway directory under the repository's tmp/; never /tmp and never the state directory."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def run_cmd(argv, env=None):
    """Run one command, returning (exit code, stdout+stderr) - the assertions decide, never a raise."""
    done = subprocess.run(argv, env=env, capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def git(cwd, *args):
    """Run git in `cwd` and return the trimmed output; fail the test when git fails."""
    code, out = run_cmd(["git", "-C", cwd, *args])
    if code != 0:
        raise AssertionError("git -C %s %s failed: %s" % (cwd, " ".join(args), out))
    return out.strip()


def remote_git(remote, *args):
    """Run git against the bare remote, returning (exit code, raw stdout)."""
    done = subprocess.run(["git", "--git-dir", remote, *args], capture_output=True, text=True)
    return done.returncode, done.stdout


def remote_git_out(remote, *args):
    """Run git against the bare remote and return the trimmed output; fail the test when it fails."""
    code, out = remote_git(remote, *args)
    if code != 0:
        raise AssertionError("git --git-dir %s %s failed: %s" % (remote, " ".join(args), out))
    return out.strip()


def write(path, content):
    """Write one file under a scratch tree, creating its parents."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return content


def build_export(path, files, mtime):
    """Write an export directory holding exactly `files`, keyed by relative path.

    The files are stamped with an explicit mtime: the real script rebuilds the export from scratch on
    every publish, so each export's files carry the time of their run, and rsync -a (which preserves
    mtimes) then re-copies a file whose content changed even when the bytes are identical in size.
    A test that wrote both exports back to back would leave them with the same mtime, and rsync
    would skip a changed file that happens to be the same size - a defect of the fixture, not of the
    script.
    """
    for rel, content in files.items():
        target = os.path.join(path, rel)
        write(target, content)
        if rel.endswith(".sh"):
            os.chmod(target, 0o755)
        os.utime(target, (mtime, mtime))
    return path


def export_files(export_dir):
    """The sorted relative paths of every file under an export directory."""
    files = []
    for dirpath, _dirnames, filenames in os.walk(export_dir):
        for filename in filenames:
            files.append(os.path.relpath(os.path.join(dirpath, filename), export_dir))
    return sorted(files)


def seed_remote(root):
    """Create the seeded bare remote this publish targets, and return (remote, seed head).

    The main branch is the only thing the first-time publish is cut from, so it carries a file the
    export never re-declares - the publish must delete it, which is the rsync --delete behaviour the
    script promises.
    """
    seed = os.path.join(root, "seed")
    os.makedirs(seed)
    git(seed, "init", "--quiet", "--initial-branch", "main")
    write(os.path.join(seed, "README.md"), "seed v1 - not in any export\n")
    write(os.path.join(seed, SEED_HEAD_FILE), "only in the seed\n")
    git(seed, "add", "-A")
    git(seed, "-c", "user.name=seed", "-c", "user.email=seed@example.invalid",
        "commit", "--quiet", "-m", "chore(release): the seed main")
    remote = os.path.join(root, "remote.git")
    subprocess.run(["git", "init", "--quiet", "--bare", remote], check=True)
    # Point the bare remote's HEAD at the branch the seed pushed, so the clone the script creates
    # checks out a tree instead of warning about a nonexistent HEAD.
    subprocess.run(["git", "--git-dir", remote, "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    git(seed, "remote", "add", "origin", remote)
    git(seed, "push", "--quiet", "-u", "origin", "main")
    return remote, remote_git_out(remote, "rev-parse", "refs/heads/main")


class StackedPublish(unittest.TestCase):
    """One scratch remote, one scratch token file, and the real script driven the way a caller drives it."""

    def setUp(self):
        """Seed the remote and build the two exports; the cleanup removes the whole scratch tree."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.remote, self.seed_head = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        # --pr refuses to run without a token file, so the test passes one; it is never read by the
        # script beyond the freshness check, so no GitHub is ever reached.
        self.token_file = os.path.join(self.tmp, "token")
        write(self.token_file, "scratch-token\n")
        self.export_one = build_export(os.path.join(self.tmp, "export-one"), EXPORT_ONE, 1_600_000_000)
        self.export_two = build_export(os.path.join(self.tmp, "export-two"), EXPORT_TWO, 1_700_000_000)

    def publish(self, export_dir, message):
        """Run the real script once against the scratch remote; return (exit code, output)."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        return run_cmd(["bash", SCRIPT, "--worktree", self.worktree, "--remote", self.remote,
                        "--branch", BRANCH, "--message", message, "--export-dir", export_dir,
                        "--pr", "--token-file", self.token_file], env=env)

    def remote_tip(self):
        """The sha of the branch's head on the remote, as a plain string."""
        return remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH)

    def assert_tree_matches(self, commit, export_dir):
        """Assert the tree at `commit` is exactly the export's file set and byte contents."""
        files = export_files(export_dir)
        listed = remote_git_out(self.remote, "ls-tree", "-r", "--name-only", commit).splitlines()
        self.assertEqual(listed, sorted(files), "the published tree is not the export")
        for rel in files:
            with open(os.path.join(export_dir, rel), encoding="utf-8") as handle:
                expected = handle.read()
            _, shown = remote_git(self.remote, "show", "%s:%s" % (commit, rel))
            self.assertEqual(shown, expected, "%s is not byte-identical to the export" % rel)

    def test_a_first_time_branch_is_cut_from_origin_main(self):
        """The pre-existing rule is unchanged: a branch nobody has reviewed is cut from origin/main."""
        code, out = self.publish(self.export_one, "publish the first scratch export")
        self.assertEqual(0, code, out)
        first = self.remote_tip()
        self.assertNotEqual("", first)
        parent = remote_git_out(self.remote, "rev-parse", "%s^" % first)
        self.assertEqual(self.seed_head, parent,
                         "a first-time branch is cut from origin/main, not from the previous branch head")
        self.assert_tree_matches(first, self.export_one)

    def test_the_second_publish_stacks_on_the_first_commit(self):
        """The second publish's first parent is the first commit, and the ancestry agrees.

        This is the assertion the review fix loop depends on: the commit a reviewer already read
        (the first commit) has to be an ancestor of the head the verdict is posted on, or
        bin/publish-review.py --head <first> refuses and the verdict lands on the fix commit.
        """
        code, out = self.publish(self.export_one, "publish the first scratch export")
        self.assertEqual(0, code, out)
        first = self.remote_tip()

        code, out = self.publish(self.export_two, "publish the second scratch export")
        self.assertEqual(0, code, out)
        second = self.remote_tip()

        self.assertNotEqual(first, second, "the second publish changed nothing, so it is not a republish")
        parent = remote_git_out(self.remote, "rev-parse", "%s^" % second)
        self.assertEqual(first, parent, "the second publish's first parent is not the first commit")
        code, _ = remote_git(self.remote, "merge-base", "--is-ancestor", first, second)
        self.assertEqual(0, code, "the first commit is not an ancestor of the second head")

    def test_the_second_publish_is_byte_identical_to_its_export_with_a_minimal_diff(self):
        """The second commit's tree is the second export exactly, and its diff names only the changes."""
        code, out = self.publish(self.export_one, "publish the first scratch export")
        self.assertEqual(0, code, out)
        first = self.remote_tip()

        code, out = self.publish(self.export_two, "publish the second scratch export")
        self.assertEqual(0, code, out)
        second = self.remote_tip()

        self.assert_tree_matches(second, self.export_two)
        code, diff = remote_git(self.remote, "diff", "--name-only", first, second)
        self.assertEqual(0, code, diff)
        self.assertEqual(CHANGED_PATHS, sorted(diff.strip().splitlines()),
                         "the diff between the two commits names more than what changed")
        code, stat = remote_git(self.remote, "diff", "--stat", first, second)
        self.assertEqual(0, code, stat)
        for rel in CHANGED_PATHS:
            self.assertIn(rel, stat, "the --stat line names the path: %s" % rel)
        for rel in export_files(self.export_one):
            if rel not in CHANGED_PATHS:
                self.assertNotIn(rel, stat, "an unchanged path leaks into the diff: %s" % rel)


class AFreeExportIsNotPushed(unittest.TestCase):
    """The gate runs inside the export, before the push, and a red one stops the publish.

    Three gate failures on 2026-12-15 passed the private gate and reddened a release PR in CI: the
    exporter rewrote a callback host inside a signature regex, and two tests read the private
    checkout's tmp/ and cited files the export does not carry. CI runs `bin/check.sh --all` on the
    export; the publish now runs the same command on the same tree first.
    """

    def setUp(self):
        """One scratch remote, a clone path, and an export whose gate refuses."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.remote, self.seed_head = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        self.token_file = os.path.join(self.tmp, "token")
        write(self.token_file, "scratch-token\n")
        red = dict(EXPORT_ONE)
        red["bin/check.sh"] = "#!/bin/bash\necho 'the gate failed in the export' >&2\nexit 1\n"
        self.export = build_export(os.path.join(self.tmp, "export-red"), red, 1_600_000_000)

    def test_a_red_gate_in_the_export_refuses_the_push(self):
        """The remote does not move, and the message says which gate refused."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        code, out = run_cmd(["bash", SCRIPT, "--worktree", self.worktree, "--remote", self.remote,
                             "--branch", BRANCH, "--message", "publish a tree whose gate is red",
                             "--export-dir", self.export, "--pr", "--token-file", self.token_file],
                            env=env)
        self.assertNotEqual(0, code, out)
        self.assertIn("the gate failed in the export", out)
        code, _ = remote_git(self.remote, "rev-parse", "refs/heads/" + BRANCH)
        self.assertNotEqual(0, code, "the branch was pushed although the gate refused")


if __name__ == "__main__":
    unittest.main()
