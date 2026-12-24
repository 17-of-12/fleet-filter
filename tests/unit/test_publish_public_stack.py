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

The suite also pins the check that runs before an export replaces a published tree (friction item 143):
the tree has to be the one its own `.published-tree` says it is, or the publish stops. That case lives in
`APublicOnlyChangeIsNotPublishedOver` and its fixture is the dependabot merge on the public repository -
the change that PR #148's head carried and no private commit had.

and, third, the check that runs before the branch is stacked at all (friction item 171): a republish onto
a branch whose base is no longer `main` is refused, because the export is the whole private HEAD and
would widen the pull request instead of updating it. That case lives in
`ABranchOffMainIsNotRepublishedOnto`.

The real script is driven end to end: the remote is a bare repository on disk (a stand-in for the
public remote), the export is a scratch directory handed over through `--export-dir` (the script's
own seam for that), and the token file is fresh by construction so the token-minting path is never
reached. Everything lives under the repository's tmp/.
"""

import importlib.util
import os
import pathlib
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


@unittest.skipUnless(os.path.exists(os.path.join(ROOT, "bin", "export-public.py")),
                     "the exporter is not published; the stamp format it writes is private")
class APublicOnlyChangeIsNotPublishedOver(unittest.TestCase):
    """A published tree that is not the tree its own stamp says it is stops the publish (friction-143).

    PR #148's head was a commit dependabot had made on the public repository. The `.published-tree` it
    inherited named a private commit whose export could not produce that head, and the change only
    reached the private tree when a review reconstructed it from `diff.patch`, after the release had
    gone out. `bin/publish-public.sh` now asks the tree it is about to replace for its own hash before
    rsyncing over it, so public-side content is named at publish time instead of being quietly reverted
    by `rsync --delete` and lost a second time by nobody remembering to port it back.

    Three cases: the stamp the publish writes, the refusal when the tree has moved without it, and the
    acknowledgement that lets the ported change through - because a gate that stops every later release
    after one dependabot merge is a worse defect than the one it closes.
    """

    def setUp(self):
        """A scratch remote, a scratch token file, and the export seam every case publishes through."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.remote, self.seed_head = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        self.token_file = os.path.join(self.tmp, "token")
        write(self.token_file, "scratch-token\n")

    def publish(self, export_dir, message, env_extra=None):
        """Run the real script once against the scratch remote; return (exit code, output)."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        env.update(env_extra or {})
        return run_cmd(["bash", SCRIPT, "--worktree", self.worktree, "--remote", self.remote,
                        "--branch", BRANCH, "--message", message, "--export-dir", export_dir,
                        "--pr", "--token-file", self.token_file], env=env)

    def stamped_export(self, name, files, mtime=1_600_000_000):
        """An export directory as `bin/export-public.py` leaves one: the files, plus the stamp.

        `--export-dir` hands the script a directory it did not build, so the stamp inside it is the
        fixture's job. It is written with the exporter's own `mark_published()` rather than typed out
        here, which is the difference between a fixture that tests the script and a second copy of the
        stamp format (friction-12) that goes stale the day the exporter's changes.
        """
        directory = build_export(os.path.join(self.tmp, name), files, mtime)
        spec = importlib.util.spec_from_file_location("ff_export_public",
                                                      os.path.join(ROOT, "bin", "export-public.py"))
        exporter = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(exporter)
        exporter.mark_published(pathlib.Path(directory))
        # The stamp is written after build_export set the files' mtimes, so two exports stamped in the
        # same second carry the same mtime and size for .published-tree - and rsync -a then skips the
        # second one as unchanged, leaving the first export's stamp in the published tree. The test
        # failed that way about one run in five (2026-12-17). The fixture's mtime goes on the stamp too.
        os.utime(os.path.join(directory, ".published-tree"), (mtime, mtime))
        return directory

    def publish_one_and_move_the_tree(self):
        """Publish the first stamped export, then let something off-pipeline edit the published tree.

        The extra commit is the dependabot case made real: it is authored on the public repository, so
        the branch's tree moves while the `.published-tree` inside it still describes the export it came
        from. That is exactly the state PR #148 left behind, and the state the check exists to name.
        """
        first = self.stamped_export("export-one", EXPORT_ONE)
        code, out = self.publish(first, "publish the first stamped export")
        self.assertEqual(0, code, out)
        clone = os.path.join(self.tmp, "elsewhere")
        code, out = run_cmd(["git", "clone", "--quiet", "--branch", BRANCH, self.remote, clone])
        self.assertEqual(0, code, out)
        write(os.path.join(clone, "README.md"), EXPORT_ONE["README.md"] + "bumped on the public side\n")
        run_cmd(["git", "-C", clone, "add", "-A"])
        run_cmd(["git", "-C", clone, "-c", "user.name=dependabot",
                 "-c", "user.email=dependabot@example.invalid", "commit", "--quiet",
                 "-m", "chore(ci): bump a pin on the public repository"])
        code, out = run_cmd(["git", "-C", clone, "push", "--quiet", "origin", BRANCH])
        self.assertEqual(0, code, out)
        return first

    def test_the_publish_ships_the_stamp_the_exporter_wrote(self):
        """The committed tree carries a stamp naming both its commit and its bytes.

        Without the content line the stamp is a claim nothing can check - which is how PR #148's head
        kept quoting a private commit that had never contained its own workflow file.
        """
        first = self.stamped_export("export-one", EXPORT_ONE)
        code, out = self.publish(first, "publish the first stamped export")
        self.assertEqual(0, code, out)
        with open(os.path.join(first, ".published-tree"), encoding="utf-8") as handle:
            expected = handle.read()
        self.assertRegex(expected, r"(?m)^Content sha256: [0-9a-f]{64}$")
        _, published = remote_git(self.remote, "show",
                                  "%s:.published-tree" % self.remote_tip())
        self.assertEqual(expected, published,
                         "the published stamp is not the one the export was given")

    def test_a_public_side_edit_is_refused_before_the_next_export_reverts_it(self):
        """The tree moved and its stamp did not, so the publish stops instead of overwriting it.

        `rsync --delete` would have put the public file back to the private bytes and the log would have
        said nothing about the change being dropped - the second loss friction-143 is about.
        """
        self.publish_one_and_move_the_tree()
        second = self.stamped_export("export-two", dict(EXPORT_ONE, **{
            "README.md": EXPORT_ONE["README.md"] + "private side only\n"}), 1_700_000_000)
        code, out = self.publish(second, "publish over a tree that moved without its stamp")
        self.assertNotEqual(0, code, out)
        self.assertIn("the published tree is not the tree its .published-tree claims", out)
        self.assertIn("changed", out)
        self.assertIn("not in the export", out,
                      "the refusal did not say that the public edit would be reverted: %s" % out)

    def test_a_ported_public_edit_publishes_and_rewrites_the_stamp(self):
        """The ingested-bump path: when the export carries the public bytes, nothing is reverted.

        A dependabot bump merged on public and replayed into private is this shape exactly - every path
        that moved on public is identical in the export (the exporter rewrites apply on both sides) and
        only `.published-tree` changes. 2026-12-23: a028f07c and 31332f52 merged on public, were replayed
        into private as c72283da and 7ae05630, and every drift publish still refused with `changed`
        because the stamp on the public tree predated the bump. The run must publish without
        FLEET_FILTER_VERIFY_STAMP=0 and carry a stamp describing the tree it wrote.
        """
        self.publish_one_and_move_the_tree()
        second = self.stamped_export("export-two", dict(EXPORT_ONE, **{
            "README.md": EXPORT_ONE["README.md"] + "bumped on the public side\n"}), 1_700_000_000)
        code, out = self.publish(second, "publish the ingested public change")
        self.assertEqual(0, code, out)
        self.assertIn("carries the public change", out)
        with open(os.path.join(second, ".published-tree"), encoding="utf-8") as handle:
            expected = handle.read()
        _, published = remote_git(self.remote, "show", "%s:.published-tree" % self.remote_tip())
        self.assertEqual(expected, published,
                         "the publish that carried the public change did not rewrite the stamp")

    def test_the_refusal_is_cleared_by_the_acknowledgement_the_message_names(self):
        """The documented opt-out ships the ported change and re-stamps the tree, so it fires once.

        A refusal that never clears would stop every release after one dependabot merge, which is a worse
        defect than the one it closes; the same rule as step 3b's gate (FLEET_FILTER_EXPORT_GATE) and the
        reason both are on by default with a named override rather than off by default.
        """
        self.publish_one_and_move_the_tree()
        second = self.stamped_export("export-two", dict(EXPORT_ONE, **{
            "README.md": EXPORT_ONE["README.md"] + "bumped on the public side\n"}), 1_700_000_000)
        code, out = self.publish(second, "publish the ported change",
                                 env_extra={"FLEET_FILTER_VERIFY_STAMP": "0"})
        self.assertEqual(0, code, out)
        self.assertIn("stamp:", out, "the run did not report what it checked")
        with open(os.path.join(second, ".published-tree"), encoding="utf-8") as handle:
            expected = handle.read()
        _, published = remote_git(self.remote, "show",
                                  "%s:.published-tree" % self.remote_tip())
        self.assertEqual(expected, published,
                         "the publish that cleared the refusal did not carry the new stamp")

    def remote_tip(self):
        """The head of the release branch on the scratch remote."""
        return remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH)


class ABranchOffMainIsNotRepublishedOnto(unittest.TestCase):
    """A republish onto a branch that has moved off main is refused (friction item 171, PR #162).

    What the entry measured: PR #162's packet (`tmp/review-162/meta.json`) reviewed `cc28a603` as 365
    files over base `55ef8a05b9ca`; a stage-3 fix was committed to the private main and republished with
    `bin/publish-public.sh --pr --branch release/cve-2026-150185`, which pushed `351874a` - 1455 files
    over that same base, because the export is the whole private HEAD and the intervening 1090 were the
    php-151056 lane that had merged on main since the base. The pull request was widened instead of
    updated, and after that `bin/publish-review.py --pr 162 --verdict pass` refuses (exit 3, base stale)
    and `bin/recut-pr.py --pr 162` exits 1 ('the branch conflicts with main; a session has to resolve
    it'), so the review cannot be recorded at all even though the fix is on the branch.

    The rule this suite pins is the one that stops the widening where it starts: a branch may only be
    republished onto while its base is still `main`; anything else is a branch that needs
    `bin/recut-pr.py` first. The fixture is the same repository in miniature - one export cut from one
    main, then a second lane merged on main, then the stage-3 republish - and the assertion that matters
    is not only that the publish refuses but that the remote does not move: a refusal that publishes
    anyway is the defect being fixed.

    `--allow-stale-base` / `FLEET_FILTER_PUBLISH_BASE=0` is the escape hatch, asserted here as one
    switch with two spellings (the same rule `--no-gate` and `FLEET_FILTER_EXPORT_GATE=0` are held to in
    tests/unit/test_publish_public_gate.py), because a refusal nobody can decline stops every release
    after the first stale base - and because the 171 fix, like the 154 one before it, is only an
    interface if the caller can read it in `--help`.
    """

    def setUp(self):
        """A seeded remote, a scratch worktree and state dir, and the two exports stacked publishing uses."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.remote, self.seed_head = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        self.token_file = os.path.join(self.tmp, "token")
        write(self.token_file, "scratch-token\n")
        self.export_one = build_export(os.path.join(self.tmp, "export-one"), EXPORT_ONE, 1_600_000_000)
        self.export_two = build_export(os.path.join(self.tmp, "export-two"), EXPORT_TWO, 1_700_000_000)

    def publish(self, export_dir, message, flags=None, env_extra=None):
        """Run the real script once against the scratch remote; return (exit code, output)."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        env.update(env_extra or {})
        return run_cmd(["bash", SCRIPT, "--worktree", self.worktree, "--remote", self.remote,
                        "--branch", BRANCH, "--message", message, "--export-dir", export_dir,
                        "--pr", "--token-file", self.token_file] + list(flags or []), env=env)

    def remote_tip(self):
        """The sha of the release branch on the remote."""
        return remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH)

    def remote_main(self):
        """The sha of main on the remote."""
        return remote_git_out(self.remote, "rev-parse", "refs/heads/main")

    def publish_once_then_merge_another_lane(self):
        """Publish the first export, then move main the way any other merged release moves it.

        Returns (branch tip, main tip). The new main commit is `other-lane.txt` - the fixture's stand-in
        for the php-151056 lane in the entry: content the private tree and main both gained, and which
        the next export of the private HEAD therefore carries with it.
        """
        code, out = self.publish(self.export_one, "publish the first scratch export")
        self.assertEqual(0, code, out)
        branch_tip = self.remote_tip()
        lane = os.path.join(self.tmp, "other-lane")
        self.assertEqual(0, run_cmd(["git", "clone", "--quiet", "--branch", "main", self.remote,
                                     lane])[0], "could not clone main to advance it")
        write(os.path.join(lane, "other-lane.txt"), "a release that merged on main after the branch\n")
        git(lane, "add", "-A")
        git(lane, "-c", "user.name=release", "-c", "user.email=release@example.invalid",
            "commit", "--quiet", "-m", "chore(release): the lane that moved main")
        self.assertEqual(0, run_cmd(["git", "-C", lane, "push", "--quiet", "origin", "main"])[0],
                         "could not advance main on the scratch remote")
        return branch_tip, self.remote_main()

    def base_lines(self, output):
        """The `base:` lines one run printed - the answer the 171 check gives, and nothing else."""
        return [line for line in output.splitlines() if line.startswith("publish-public: base: ")]

    def test_a_branch_behind_main_is_refused_before_the_export_is_used(self):
        """The entry's case: the branch's base moved, so the republish stops and names bin/recut-pr.py."""
        branch_tip, main_now = self.publish_once_then_merge_another_lane()
        code, out = self.publish(self.export_two, "republish onto a branch that moved off main")
        self.assertNotEqual(0, code, out)
        self.assertIn("does not sit on origin/main", out)
        self.assertIn("friction-171", out, "the refusal does not say which entry it comes from")
        self.assertIn("bin/recut-pr.py", out, "the refusal does not name the fix the caller has to run")
        self.assertIn(self.seed_head[:12], out,
                      "the refusal does not name the base the branch was cut from")
        self.assertIn(main_now[:12], out, "the refusal does not name what main is now")
        self.assertNotIn("stamp:", out,
                         "the publish checked the tree it had already refused to use")
        self.assertEqual(branch_tip, self.remote_tip(),
                         "the branch moved even though the publish refused - a refusal must not push")
        self.assertEqual(main_now, self.remote_main(), "main moved for no reason")

    def test_the_refusal_says_what_the_recut_it_names_would_do(self):
        """195: the remedy has to be answerable from the refusal, not only from running the remedy.

        The session on CVE-2026-154269 did what this line tells it to: it ran `bin/recut-pr.py --pr 179`,
        which exited 1 and named a flag it had never seen (`--squash`), so it took `--allow-stale-base`
        instead of the remedy and shipped 149 files where the packet reviewed 5. The line now quotes
        `--plan`'s answer for the two refs the check fetched, so the caller can see whether the re-cut
        works before spending a run finding out -- and the assertion is the literal string, the way
        friction-184's test pins its numbers, so a plan that quietly changes shape is caught here.

        For this fixture the expected line is read off the repository rather than the script: main is the
        seed plus the lane that moved it and the branch is the first export - one commit outside main, so
        the re-cut replays it (`rebased onto main`, the rule in bin/recut-pr.py's `replayed_commits`) and
        costs three added paths (docs/note.md, a/file.txt, bin/check.sh), one modified (the seed's
        README.md for the export's) and two deleted (seed-only.txt, other-lane.txt).
        """
        self.publish_once_then_merge_another_lane()
        code, out = self.publish(self.export_two, "republish onto a branch that moved off main")
        self.assertNotEqual(0, code, out)
        self.assertIn(
            "bin/recut-pr.py --pr <the pull request whose head is %s> which for these two commits "
            "answers: rebased onto main - measured against main that is "
            "3 added, 1 modified, 2 deleted, 0 renamed path(s)."
            % BRANCH, out)

    def test_a_branch_that_is_on_main_still_republishes_and_says_its_base_is_current(self):
        """The anti-weakening case: the check must not refuse a branch that is where it should be.

        Without this, 'always refuse' would pass the suite - and every normal stage-3 republish, which is
        the flow friction item 71 was fixed for, would have to reach for the escape hatch.
        """
        code, out = self.publish(self.export_one, "publish the first scratch export")
        self.assertEqual(0, code, out)
        first = self.remote_tip()
        code, out = self.publish(self.export_two, "republish while the base is still main")
        self.assertEqual(0, code, out)
        self.assertEqual(["publish-public: base: %s forks from origin/main %s; the pull request updates "
                          "in place" % (BRANCH, self.seed_head[:12])], self.base_lines(out), out)
        self.assertEqual(first, git(self.worktree, "rev-parse", "HEAD^"),
                         "the republish did not stack on the commit the review read")

    def test_the_flag_and_the_variable_are_the_same_switch(self):
        """`--allow-stale-base` and `FLEET_FILTER_PUBLISH_BASE=0` publish anyway and say the same line.

        The escape hatch is the conservative half of the call: refusing everything would stop every later
        release the way friction-143's stamp refusal would, so the decline exists and is documented in
        `--help` - but the run that takes it has to say out loud that the pull request is widening.
        """
        branch_tip, _ = self.publish_once_then_merge_another_lane()
        code, out = self.publish(self.export_two, "republish with the flag",
                                 flags=["--allow-stale-base"])
        self.assertEqual(0, code, out)
        flag_lines = self.base_lines(out)
        self.assertEqual(1, len(flag_lines), out)
        self.assertIn("publishing anyway", flag_lines[0])
        self.assertIn("--allow-stale-base / FLEET_FILTER_PUBLISH_BASE=0", flag_lines[0])
        new_tip = self.remote_tip()
        self.assertNotEqual(branch_tip, new_tip, "the override published nothing")
        self.assertEqual(branch_tip, git(self.worktree, "rev-parse", "%s^" % new_tip),
                         "the override stopped stacking on the reviewed commit (friction-71)")
        listed = sorted(remote_git_out(self.remote, "ls-tree", "-r", "--name-only", new_tip).splitlines())
        self.assertEqual(export_files(self.export_two), listed,
                         "the overridden publish did not ship the export it was handed")

        env_code, env_out = self.publish(self.export_two, "republish with the variable",
                                         env_extra={"FLEET_FILTER_PUBLISH_BASE": "0"})
        self.assertEqual(0, env_code, env_out)
        self.assertEqual(flag_lines, self.base_lines(env_out),
                         "--allow-stale-base and FLEET_FILTER_PUBLISH_BASE=0 do not agree")

    def test_a_value_outside_one_and_zero_is_refused_rather_than_guessed(self):
        """`FLEET_FILTER_PUBLISH_BASE=on` is a typo, not a decision - the same rule as 154's gate switch."""
        code, out = self.publish(self.export_one, "publish with a value that is neither 1 nor 0",
                                 env_extra={"FLEET_FILTER_PUBLISH_BASE": "on"})
        self.assertNotEqual(0, code, out)
        self.assertIn("FLEET_FILTER_PUBLISH_BASE must be 1 or 0, got 'on'", out)
        code, _ = remote_git(self.remote, "rev-parse", "refs/heads/" + BRANCH)
        self.assertNotEqual(0, code, "the branch was created although the switch was refused")

    def test_the_help_advertises_the_new_switch(self):
        """A flag a caller cannot discover is the defect friction-154 filed; 171's switch is listed too."""
        code, out = run_cmd(["bash", SCRIPT, "--help"])
        self.assertEqual(0, code, out)
        for advertised in ("--allow-stale-base", "FLEET_FILTER_PUBLISH_BASE", "friction item 171"):
            self.assertIn(advertised, out, "--help does not mention %s" % advertised)


if __name__ == "__main__":
    unittest.main()
