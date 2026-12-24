#!/usr/bin/env python3
"""The scratch a publish owns comes off, and a run whose scratch survives does not report success.

Why this suite exists
---------------------
Friction item 201, filed from a review on 2026-12-22T19:22:51Z: `bin/publish-public.sh` printed eight
`cannot delete non-empty directory` lines - for tmp/tmp04qof49c, tmp/tmp03o6g4vg and tmp itself - and
exited 0 anyway, leaving the stale workdirs standing for the next session to guess about.

The mechanism is not the one the report read. Those two names are not entries in the repository's own
`tmp/`; they are entries in `tmp/public-clone/tmp/`, the scratch directory **inside the persistent
clone**, and each of them is a fixture tree some earlier run wrote there: `tmp04qof49c/checkout/.git`,
`tmp04qof49c/public-clone`. Step 3b of the script runs `bin/check.sh --all` *in the clone*, the
exported suites create their scratch under `<repo>/tmp`, and the next publish's
`rsync -a --delete --exclude .git` cannot remove one of those directories - the `.git` inside
`checkout/` is exactly what the `--exclude` protects, so the directory can never be emptied and rsync
only warns about it. Every publish therefore added another one, forever, and said nothing: the whole
cleanup was `trap 'rm -rf "$EXPORT_DIR"' EXIT`, which named only the export directory and threw away
the exit status, so a publish that left something behind still reported `0`.

What this suite pins, in the order the two rules matter
------------------------------------------------------
* the scratch directory inside the clone comes off after a publish (the reported symptom, and the half
  that no existing suite covered because every other suite drives the script through `--export-dir`
  and never looks at the clone afterwards);
* the scratch the run's own gate writes comes off with it, which is what stops the pile growing;
* a directory the caller handed in through `--export-dir` is **not** removed -
  `bin/publish-if-drift.sh:163` hands one export to its dry run and then to its live publish, so
  deleting it here would empty the second call;
* a `tmp` the export itself ships is not removed either, since that one is content, not scratch;
* a `--dry-run` honours the same cleanup, because a dry run's promise covers the commit and the push,
  and its rsync already treats that directory as garbage;
* and the half that made the silence possible: a run whose own scratch is still there afterwards exits
  1 and says so, while a run that already had an answer keeps it - 197's 75 and the `die` path's 1 are
  pinned by tests/unit/test_publish_public_gate.py and a cleanup complaint must not relabel a deferred
  release as a failed one.

Friction item 219 widened what "still there" may mean, and its two cases are here too: the run closes the
publish lock fd before it removes anything (an open descriptor is what makes an NFS/SMB client refuse the
unlink), and a path left holding nothing but that filesystem's `.nfsXXXX`/`.__smbXXXX` stub name is
reported without costing the run its exit status - the rule `ScratchTheFilesystemCannotUnlink` pins.

Everything lives under the repository's tmp/, the remote is a bare repository on disk, the export is a
scratch directory handed over through `--export-dir`, and the token file is fresh by construction, so
no network and no GitHub is ever reached - the same fixture shape
tests/unit/test_publish_public_stack.py uses, plus the pieces that file never inspects.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "publish-public.sh")
REMOTE_BRANCH = "release/test-cleanup"

# The export's only executable, and the seam step 3b runs. A stub here: which checks the export passes
# is tests/unit/test_publish_public_gate.py's job; here the stub only ever has to exist, and some cases
# make it write scratch the way a real bin/check.sh run does.
GATE_OK = "#!/bin/bash\nexit 0\n"
GITIGNORE = "__pycache__/\n.venv\ntmp/\n"
EXPORT_FILES = {
    "README.md": "# Public\n\nThe export this run publishes.\n",
    ".gitignore": GITIGNORE,
    "bin/check.sh": GATE_OK,
}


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


def remote_git_out(remote, *args):
    """Run git against the bare remote and return the trimmed output; fail the test when it fails."""
    done = subprocess.run(["git", "--git-dir", remote, *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise AssertionError("git --git-dir %s %s failed: %s" % (remote, " ".join(args), done.stdout))
    return done.stdout.strip()


def write(path, content, mode=None):
    """Write one file under a scratch tree, creating its parents, optionally setting its mode."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    if mode is not None:
        os.chmod(path, mode)
    return content


def build_export(path, files, mtime=1_600_000_000):
    """Write an export directory holding exactly `files`, keyed by relative path, all one second old."""
    for rel, content in files.items():
        target = os.path.join(path, rel)
        write(target, content, 0o755 if rel.endswith(".sh") else None)
        os.utime(target, (mtime, mtime))
    return path


def seed_remote(root):
    """Create the bare remote holding one commit, and return its path and main's sha.

    The seed commits a `.gitignore` that ignores `tmp/`, the way the real published repository does
    (`.gitignore:18`): without it, step 0's `git clean -q -fd -e .git` sweeps the clone's scratch away
    for a reason that has nothing to do with this fix, and the test passes while proving nothing about
    the rsync that is actually the thing leaving it there.
    """
    seed = os.path.join(root, "seed")
    os.makedirs(seed)
    git(seed, "init", "--quiet", "--initial-branch", "main")
    write(os.path.join(seed, "README.md"), "# Public\n\nSeed main.\n")
    write(os.path.join(seed, ".gitignore"), GITIGNORE)
    write(os.path.join(seed, "seed-only.txt"), "only in the seed\n")
    git(seed, "add", "-A")
    git(seed, "-c", "user.name=seed", "-c", "user.email=seed@example.invalid",
        "commit", "--quiet", "-m", "chore(release): the seed main")
    remote = os.path.join(root, "remote.git")
    subprocess.run(["git", "init", "--quiet", "--bare", remote], check=True)
    subprocess.run(["git", "--git-dir", remote, "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    git(seed, "remote", "add", "origin", remote)
    git(seed, "push", "--quiet", "-u", "origin", "main")
    return remote, remote_git_out(remote, "rev-parse", "refs/heads/main")


def seed_scratch(worktree, name, contents=("checkout/.git/HEAD",), mode=None):
    """Put one `tmp/<name>` fixture tree inside the clone, the way a test run there leaves it.

    `contents` are the paths a suite writes under its scratch directory; `checkout/.git/HEAD` is the
    shape the field reported and the shape `rsync --exclude .git` cannot remove, which is the whole
    reason the pile existed. `mode` chmods the scratch directory itself, for the case where it will not
    come off.
    """
    directory = os.path.join(worktree, "tmp", name)
    os.makedirs(directory, exist_ok=True)
    for rel in contents:
        write(os.path.join(directory, rel), "ref: refs/heads/main\n" if rel.endswith("HEAD") else "x\n")
    if mode is not None:
        os.chmod(directory, mode)
    return directory


class Fixture(unittest.TestCase):
    """One scratch remote, one clone, one export, and the call every case below makes."""

    def setUp(self):
        """Seed the remote and clone it, so the clone exists before the run and can be seeded."""
        self.tmp = scratch()
        self.addCleanup(self.remove_tmp)
        self.remote, self.seed_head = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        git(self.tmp, "clone", "--quiet", "--branch", "main", self.remote, self.worktree)
        self.token_file = os.path.join(self.tmp, "token")
        write(self.token_file, "scratch-token\n")
        self.export = build_export(os.path.join(self.tmp, "export-one"), EXPORT_FILES)

    def remove_tmp(self):
        """Remove the scratch tree even when a case made one of its directories unremovable on purpose.

        ScratchThatRefusesToComeOff chmods a `tmp/<name>` to 0o000 and asserts the publish leaves it
        there - and `shutil.rmtree(..., ignore_errors=True)` then left that directory in the tree the
        test was running in for good. In the export gate that tree is the clone's `tmp/`, so every
        later publish whose cleanup walked it died with `rm: cannot remove ...: Permission denied`
        (2026-12-23 15:24Z and 15:29Z, publish-drift's `Terminated` predecessor). Restore the owner
        bits first, top-down so the walk can enter what it could not read.
        """
        for base, dirs, _files in os.walk(self.tmp):
            for name in dirs:
                try:
                    os.chmod(os.path.join(base, name), 0o700)
                except OSError:
                    pass
        try:
            os.chmod(self.tmp, 0o700)
        except OSError:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def publish(self, *flags, state=None):
        """Run the real script once against the scratch remote; return (exit code, output).

        `state` overrides `FLEET_FILTER_STATE` for the case that needs the state root somewhere other than
        beside the clone - `ScratchTheFilesystemCannotUnlink` puts it inside the clone's scratch, which is
        the layout friction-219 hit.
        """
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = state or self.state
        return run_cmd(["bash", SCRIPT, "--worktree", self.worktree, "--remote", self.remote,
                        "--branch", REMOTE_BRANCH, "--message", "publish the scratch export",
                        "--export-dir", self.export, "--pr", "--token-file", self.token_file, *flags],
                       env=env)

    def assert_pushed(self, code, out):
        """Assert the run pushed the release branch, so a cleanup assertion cannot hide a failed run."""
        self.assertEqual(0, code, out)
        head = remote_git_out(self.remote, "rev-parse", "refs/heads/" + REMOTE_BRANCH)
        self.assertNotEqual("", head, "the run did not push the release branch")
        return head


class ScratchTheRunLeavesBehind(Fixture):
    """Every scratch directory the run is responsible for, and the four cases that decide it."""

    def test_the_clone_scratch_a_previous_run_left_is_gone_after_a_publish(self):
        """The reported defect: `tmp/public-clone/tmp/tmpXXXXXXXX` survived every publish (201).

        Seeded here in the shape the report named - `tmp04qof49c/checkout/.git` and
        `tmp04qof49c/public-clone`, a fixture tree the `--exclude .git` in the rsync protects, so
        rsync prints `cannot delete non-empty directory` and leaves it - and asserted gone while the
        run still exits 0 and still pushes.
        """
        seeded = seed_scratch(self.worktree, "tmp04qof49c",
                              ("checkout/.git/HEAD", "public-clone/README.md"))
        code, out = self.publish("--no-gate")
        self.assert_pushed(code, out)
        self.assertFalse(os.path.exists(seeded),
                         "the clone still holds %s after a successful publish:\n%s" % (seeded, out))

    def test_the_scratch_the_run_s_own_gate_writes_is_removed_with_the_publish(self):
        """The pile's source: step 3b runs the gate in the clone, and what that gate writes is scratch.

        The export's `bin/check.sh` stands in for a real gate run by creating `tmp/gate-run` in the
        tree it is checking - exactly what `bin/check.sh` and the suites it runs do in the real clone -
        and the publish that ran it has to be the thing that removes it.
        """
        write(os.path.join(self.export, "bin/check.sh"),
              "#!/bin/bash\nmkdir -p tmp/gate-run\nexit 0\n", 0o755)
        code, out = self.publish()
        self.assert_pushed(code, out)
        self.assertFalse(os.path.exists(os.path.join(self.worktree, "tmp", "gate-run")),
                         "the gate's scratch is still in the clone after its own publish:\n%s" % out)

    def test_an_export_directory_the_caller_handed_in_is_not_removed(self):
        """`--export-dir` is the caller's directory: using it is the script's job, deleting it is not.

        bin/publish-if-drift.sh:163 traps one export and passes the same path to its dry run and then
        to its live publish; a cleanup that deleted what it was handed would empty the second call, so
        the script removes only the export it built itself (the `trap` this suite replaced did that much,
        and the rule is pinned here so the fix cannot widen into it).
        """
        code, out = self.publish("--no-gate")
        self.assert_pushed(code, out)
        self.assertTrue(os.path.isdir(self.export),
                        "a caller-supplied --export-dir was deleted; it is not this run's to take:\n%s"
                        % out)

    def test_a_tmp_the_export_itself_ships_is_not_removed(self):
        """A `tmp` that comes from the export is content, not scratch, and the cleanup leaves it.

        The clone's scratch is only ever claimed when the shipped tree carries no `tmp` of its own;
        without that guard a tree that started tracking `tmp/` would have its contents deleted after
        the commit that added them, which is the same class of overreach this file keeps refusing.
        """
        write(os.path.join(self.export, "tmp/keep.txt"), "shipped by the export\n")
        code, out = self.publish("--no-gate")
        self.assert_pushed(code, out)
        kept = os.path.join(self.worktree, "tmp", "keep.txt")
        self.assertTrue(os.path.isfile(kept), "the export's own tmp/keep.txt was removed:\n%s" % out)


class ScratchThatRefusesToComeOff(Fixture):
    """The half that made the silence possible: an exit code that reports the residue."""

    def test_scratch_that_cannot_be_removed_turns_a_clean_run_into_exit_1(self):
        """`exits 0 after leaving its temp workdirs behind` - the entry's own wording, now refused.

        The old trap discarded `rm -rf`'s status, so a scratch directory that survived still reported
        success. The fixture makes one survive the way the field's did - a `tmp/<name>` whose mode
        denies the removal, the same trick tests/unit/test_prune_scratch.py:589 uses for the
        root-owned entries friction-133 filed - and asserts the run now says which path is still there
        and exits non-zero instead of claiming a clean publish.
        """
        if os.geteuid() == 0:
            self.skipTest("as root, a mode-000 directory still comes off, so nothing can refuse here")
        seeded = seed_scratch(self.worktree, "tmp03o6g4vg", ("checkout/.git/HEAD",), mode=0o000)
        code, out = self.publish("--no-gate")
        self.assertIn("cleanup:", out, "the run said nothing about the scratch it could not remove:\n%s"
                      % out)
        self.assertIn(seeded, out, "the report does not name the path that is still there:\n%s" % out)
        self.assertTrue(os.path.isdir(seeded), "the directory rm was told to remove is gone anyway")
        self.assertNotEqual(0, code,
                            "a publish whose own scratch survived still reported success:\n%s" % out)


class ScratchTheFilesystemCannotUnlink(Fixture):
    """friction-219: an unlink the filesystem defers must not relabel a pushed release as a failed one.

    What the entry recorded: `bin/publish-public.sh --pr` exited 1 although the export gate had passed
    and the branch had pushed - the EXIT `rm -rf` on the clone's scratch answered `Directory not empty`
    and left a `.nfsXXXX` behind, because a file that is still open cannot simply be unlinked on a
    network filesystem (the client renames it to `.nfs<inode>`, or `.__smbXXXX` on SMB, and the directory
    stays non-empty). The descriptor holding it open was the run's own publish lock, still open on fd 8
    while its cleanup ran; 201's residue rule turned that into a failed release, and the caller
    `bin/release-cve.sh` died on `set -e` at its `BRANCH=$(...)` before `bin/publish-open-pr.py` ever
    ran, so the pull request had to be opened by hand.

    One case per half of the fix, each written to fail without it:

    * the residue rule, with the gate's own stub leaving `tmp/.nfs98765` behind in a directory that
      cannot come off - the shape the field produces, and the same chmod trick
      `ScratchThatRefusesToComeOff` already uses. Without the rule the run exits 1 over a name it no
      longer owns any content in, and `assert_pushed` below is what says so;
    * the close, with the state root inside the clone's scratch so the lock file the run holds open is
      itself inside the directory it removes. On this host that file unlinks either way, so what the case
      pins is the line reporting the release plus the lock file being gone afterwards - a closed
      descriptor leaves no other trace on a filesystem that unlinks open files without complaint.
    """

    def test_an_open_file_stub_is_reported_without_costing_the_run_its_exit_status(self):
        """A scratch left as only `.nfsXXXX` is reported and the run still exits 0 (219).

        The residue comes from the gate itself: the export's `bin/check.sh` writes `tmp/.nfs98765` and
        chmods `tmp` to 0500, so `rm -rf` can read the directory but cannot unlink the entry inside it -
        the measured behaviour of a filesystem that renames an open unlink instead of finishing it. The
        run has to say which path and which entry are left without turning a push that happened into a
        publish that failed.
        """
        write(os.path.join(self.export, "bin/check.sh"),
              "#!/bin/bash\nmkdir -p tmp\ntouch tmp/.nfs98765\nchmod 500 tmp\nexit 0\n", 0o755)
        code, out = self.publish()
        self.assert_pushed(code, out)
        scratch = os.path.join(self.worktree, "tmp")
        self.assertIn("cleanup:", out, "the run said nothing about what it could not remove:\n%s" % out)
        self.assertIn(scratch, out, "the report does not name the path still on disk:\n%s" % out)
        self.assertIn(".nfs98765", out, "the report does not name the entry that is holding the "
                      "directory open:\n%s" % out)
        self.assertTrue(os.path.isdir(scratch),
                        "the stub directory the run reported is gone anyway:\n%s" % out)

    def test_the_run_releases_the_lock_fd_it_owns_before_it_removes_the_scratch(self):
        """The lock this run opened is closed before the scratch is removed (219, half (a)).

        `FLEET_FILTER_STATE` is the clone's own `tmp` here, so `$WORKTREE/tmp/publish-public.lock` is a
        file the run has open *inside* the directory its cleanup removes - the layout the entry describes,
        and the one where an open descriptor is the reason the unlink cannot finish. The script always
        opens fd 8 at the same place, so the pair of assertions is the whole contract: it says it released
        the lock, and the lock file ends up gone with the scratch it lived in.
        """
        lock_home = os.path.join(self.worktree, "tmp")
        code, out = self.publish("--no-gate", state=lock_home)
        self.assertEqual(0, code, out)
        self.assertIn("cleanup: released the publish lock (fd 8)", out,
                      "the run removed the scratch without saying it put the lock down first:\n%s" % out)
        self.assertFalse(os.path.exists(os.path.join(lock_home, "publish-public.lock")),
                         "the lock file this run opened is still in the scratch it removed:\n%s" % out)


if __name__ == "__main__":
    unittest.main()
