#!/usr/bin/env python3
"""The export gate runs once per tree, says when it is running, and can be declined by flag.

Why this suite exists
---------------------
Friction item 154, accepted from a session that ran `bin/publish-public.sh` and was killed by its own
budget while the script stood inside step 3b. The sequence the entry records: the script committed the
release, then ran `bin/check.sh --all` inline with its 1200s ceiling, and because every line of that
gate goes to a file, the session saw nothing for seven minutes - not "still running", not "how long is
left" - and could not tell a slow gate from a hung one. It was killed with the release commit made and
unpushed, and the next run would have paid the whole gate again to re-learn an answer it already had.

The entry names three defects, and this suite pins one test group per defect:

* **no way to decline the gate from the command line.** `FLEET_FILTER_EXPORT_GATE=0` existed but is
  written nowhere a caller reads, so the escape hatch was knowledge, not interface - the same shape
  friction-128 filed for the ruff path. `--no-gate` is now the flag form of that variable, and the
  suite asserts the flag and the variable produce the same sentence, so one cannot drift from the other;
* **no memory of a gate that already passed.** A pass is now recorded in
  `$FLEET_FILTER_STATE/export-gate.cache`, keyed on the *tree* the gate read rather than the commit
  carrying it, because a retry of an unpushed release re-commits the same bytes with a new timestamp
  and a cache keyed on the commit would miss exactly the case it was asked to fix. The suite asserts
  both halves: the tree published twice is gated once, and a *different* tree is still gated - which is
  the anti-weakening assertion, the one that stops a cache from shipping an unchecked tree - plus that a
  failed gate is not recorded, so one flake cannot refuse a good tree for the rest of the TTL;
* **a running gate and a silent one looked identical.** The script now states the ceiling and the output
  path before it starts, and the suite pins that line, including the fact that the number it prints is
  the number handed to `bin/check.sh` as `TIMEOUT`.

The script is driven end to end against a bare repository on disk as the public remote and a
`--export-dir` fixture as the export, the same seams `tests/unit/test_publish_public_stack.py` uses.
The gate inside the export is a stand-in `bin/check.sh` that records every invocation - its arguments,
its `TIMEOUT` and its working directory - which is how "was the gate run again?" is answered without
running the real one.

Friction item 122 (PR #130) is the fourth group, `AnUngatedRunCannotMoveAGatedHead`. The clause that
entry ends with - "publish-review/publish-public never compare the new head's gate with the reviewed one
before asking for the merge" - is not answered by the cache above: PR #130's head `979422d` carried
`gate=success`, the stage-3 republish pushed `4397424` (the export of `51b1f41`, which also carried the
content of main's `72bcfe9`), that head's gate went to failure, and the PASS stayed pinned to a commit
the pull request no longer merged from, so the merge was refused. The gate now runs before the push
(`3555cb3`), so the only remaining way to move a head with no answer of its own is `--no-gate`; step 0c
compares the two answers and refuses that. The group pins the refusal, the named override, the
creates-a-head case the rule must not touch, and the line a gated run prints when it is not refusing.

Friction item 197 is the fifth group, `AGateThatCouldNotRun`. The entry: `--pr` on a tree nobody had
gated "created and committed the export but never pushed it: the run produced no output for over 900s and
had to be killed, and the plain git push of the commit it had made took 2.0s, so the release commit had to
be pushed by hand". The 900s was `bin/check.sh` waiting on the shared cargo lock (its `LOCK_WAIT`, 900s by
default - the wait friction-194 named from the other side) while the script printed only `ceiling 1200s`,
which is the *per-step* TIMEOUT; and when that wait ends check.sh answers 75, which the script's `if !`
read as "the tree is bad", reset the fresh commit away, and died - the exact state the session had to
recover by hand. The script now passes and prints a bounded `LOCK_WAIT` (60s, `--gate-lock-wait`), and a
75 keeps the commit, prints the push that finishes the release, and exits 75 instead of 1. The group pins
the three answers apart (0 pushes, 75 defers and keeps, 1 resets and refuses), the two numbers on the
announce line against the two numbers handed to `bin/check.sh`, the flag/variable pair, and the `--help`
surface.

Friction item 238 is the sixth group, `ACommitThatWasNeverPushed`. Its entry is the same event seen from
the other end - "the first attempt was killed at 900s with commit e3e491c0 already made and no push, and
the retry re-committed the same tree as 7a639df5 - two full gate cycles for one review fix" - and the
defect is not the gate's length but the throwaway: step 0 moved the branch back onto the remote's head and
the retry wrote the same bytes under a second sha. The group pins what a run now does with a commit the
clone carries and the remote never got.

Friction item 243 is the seventh group, `AGateThatIgnoresTheCallerUmask`. Its entry: a session that runs
the publish with `umask 077` - the way bin/publish-if-drift.sh keeps a token file private - got
`tests/unit/test_gateway_reload.py` red on a tree that was not the problem, "10 passed at umask 022,
1 failed at umask 077", because that suite's fake gateway is started with `sudo` and writes its pid file
with the *caller's* umask, so at 077 the file is root-owned 0600 and the unprivileged test cannot read it.
The gate was measuring the caller's file mode, so step 3b now sets `umask 0022` in the subshell it runs
`bin/check.sh --all` in; the group drives the real script from a shell that sets 077 and asserts the
recorded gate invocation - including the umask the stand-in reports for itself - is byte for byte the
recorded invocation of a run from a 022 shell, and that the gate log carries 0644 either way.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "publish-public.sh")

# Two release branches, so the second publish in a test can be a fresh branch carrying the same tree -
# which is what a retry of an unpushed release produces.
BRANCH_ONE = "release/test-gate-one"
BRANCH_TWO = "release/test-gate-two"

GATE_OK = "#!/bin/bash\nexit 0\n"
BODY = "# Public\n\nThe tree the fixture exports.\n"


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
        raise AssertionError("git --git-dir %s %s failed: %s" % (remote, " ".join(args), done.stderr))
    return done.stdout.strip()


def remote_has_branch(remote, branch):
    """Whether the bare remote carries `branch` - without failing when it does not."""
    done = subprocess.run(["git", "--git-dir", remote, "rev-parse", "--verify", "refs/heads/" + branch],
                          capture_output=True, text=True)
    return done.returncode == 0 and bool(done.stdout.strip())


def write(path, content, executable=False):
    """Write one file under a scratch tree, creating its parents."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    if executable:
        os.chmod(path, 0o755)
    return path


def seed_remote(root):
    """Create the seeded bare remote every publish in these tests targets."""
    seed = os.path.join(root, "seed")
    os.makedirs(seed)
    git(seed, "init", "--quiet", "--initial-branch", "main")
    write(os.path.join(seed, "README.md"), "seed v1 - not in any export\n")
    git(seed, "add", "-A")
    git(seed, "-c", "user.name=seed", "-c", "user.email=seed@example.invalid",
        "commit", "--quiet", "-m", "chore(release): the seed main")
    remote = os.path.join(root, "remote.git")
    subprocess.run(["git", "init", "--quiet", "--bare", remote], check=True)
    subprocess.run(["git", "--git-dir", remote, "symbolic-ref", "HEAD", "refs/heads/main"], check=True)
    git(seed, "remote", "add", "origin", remote)
    git(seed, "push", "--quiet", "-u", "origin", "main")
    return remote


def recording_gate(counter, exit_code=0):
    """A `bin/check.sh` stand-in that appends one line per invocation to `counter`, then obeys the code.

    It records what the script actually passed - the arguments, the `TIMEOUT` the script handed it, the
    `LOCK_WAIT` it hands it since friction-197, the directory it ran in, and since friction-243 the
    `umask` the gate ran under - because the claims under test are "the gate ran", "the gate ran on the
    committed export", "the ceilings the script printed are the ceilings it passed" and "the gate's
    environment was the script's, not the caller's". A stand-in that only exits 0 can answer none of those.
    """
    return ("#!/bin/bash\n"
            "printf 'cwd=%s args=%s TIMEOUT=%s LOCK_WAIT=%s umask=%s\\n' \"$PWD\" \"$*\" "
            "\"${TIMEOUT:-unset}\" \"${LOCK_WAIT:-unset}\" \"$(umask)\" >> " +
            "'" + counter + "'\n" +
            "exit " + str(exit_code) + "\n")


def build_export(path, files, mtime):
    """Write an export directory holding exactly `files`, keyed by relative path, stamped with `mtime`.

    The explicit mtime is the sibling suite's lesson: rsync -a preserves mtimes, and two exports written
    back to back can hold a same-size, same-mtime file that rsync then skips (2026-12-17, one failure in
    five). The fixture's own clock is the difference between a fixture and a flake.
    """
    for rel, content in files.items():
        write(os.path.join(path, rel), content, executable=rel.endswith(".sh"))
        os.utime(path, (mtime, mtime))
        os.utime(os.path.join(path, rel), (mtime, mtime))
    return path


class PublishedTree(unittest.TestCase):
    """Shared fixture: one scratch remote, one state directory, and exports that differ by one file.

    Every export in this fixture carries a `bin/check.sh` that logs to the same counter file inside the
    scratch directory, so one counter answers "how many times has the gate run?" across every publish in
    a test. The counter path is part of the export's content, which is why each export is built once per
    scratch directory and reused across runs.
    """

    def setUp(self):
        """Seed the remote and build the exports one test publishes."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.remote = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        self.token_file = write(os.path.join(self.tmp, "token"), "scratch-token\n")
        self.counter = os.path.join(self.tmp, "gate-runs.log")
        self.export_one = build_export(os.path.join(self.tmp, "export-one"), {
            "README.md": BODY,
            "docs/note.md": "note v1\n",
            "bin/check.sh": recording_gate(self.counter),
        }, 1_600_000_000)
        self.export_two = build_export(os.path.join(self.tmp, "export-two"), {
            "README.md": BODY,
            "docs/note.md": "note v2\n",
            "bin/check.sh": recording_gate(self.counter),
        }, 1_700_000_000)

    def publish_argv(self, export_dir, branch, message, flags=()):
        """The command line `publish` runs, so a test that has to wrap the run still runs the same run.

        friction-243's group needs to start the script from a shell that sets a umask first, and the only
        honest way to do that is to reuse this command line - a second copy of it would be a publish that
        differs from the one every other group drives.
        """
        return ["bash", SCRIPT, *flags, "--worktree", self.worktree, "--remote", self.remote,
                "--branch", branch, "--message", message, "--export-dir", export_dir,
                "--pr", "--token-file", self.token_file]

    def publish_env(self, env_extra=None):
        """The environment `publish` runs with: the suite's own, plus the scratch state directory."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        env.update(env_extra or {})
        return env

    def publish(self, export_dir, branch, message, flags=(), env_extra=None):
        """Run the real script once, extra flags first; return (exit code, output)."""
        return run_cmd(self.publish_argv(export_dir, branch, message, flags),
                       env=self.publish_env(env_extra))

    def gate_runs(self):
        """The lines the stand-in gate has recorded, one per invocation, or [] if it never ran."""
        try:
            with open(self.counter, encoding="utf-8") as handle:
                return [line for line in handle.read().splitlines() if line.strip()]
        except FileNotFoundError:
            return []

    def cache_rows(self):
        """The rows of `$FLEET_FILTER_STATE/export-gate.cache`, or [] when there is no cache file."""
        try:
            with open(os.path.join(self.state, "export-gate.cache"), encoding="utf-8") as handle:
                return [line for line in handle.read().splitlines() if line.startswith("pass ")]
        except FileNotFoundError:
            return []

    def tree_of(self, branch):
        """The tree object id of a branch's head on the remote - the thing a gate pass is keyed on."""
        return remote_git_out(self.remote, "rev-parse", "--verify", "refs/heads/%s^{tree}" % branch)


class AGateRunIsRememberedPerTree(PublishedTree):
    """The cache (friction-154's second half): one gate per tree, and only for the tree it checked."""

    def test_a_cold_publish_prints_the_gate_it_is_running_and_records_the_pass(self):
        """The silent seven minutes now have a line: what runs, its ceiling, and where its output goes.

        Both halves of the friction entry are in this one assertion - the script used to print "gate in
        the export" and nothing else, so a caller could not tell 1200 seconds of work from a hang - and
        the recorded pass is checked against the tree the published commit carries, which pins the cache
        key to the tree rather than to the commit.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the first gated export")
        self.assertEqual(0, code, out)
        self.assertIn("gate: bin/check.sh --all in %s" % self.worktree, out)
        self.assertIn("ceiling 1200s", out, "the run did not say its ceiling (154)")
        self.assertIn("output %s/export-gate.log" % self.state, out,
                      "the run did not say where the gate's output goes (154)")

        runs = self.gate_runs()
        self.assertEqual(1, len(runs), "the gate did not run once: %r" % runs)
        self.assertIn("args=--all", runs[0], "the gate was not invoked the way CI invokes it: %s" % runs[0])
        self.assertIn("TIMEOUT=1200", runs[0],
                      "the ceiling the script printed is not the ceiling it passed to bin/check.sh")
        self.assertIn("cwd=%s" % self.worktree, runs[0],
                      "the gate ran somewhere other than the committed export: %s" % runs[0])

        rows = self.cache_rows()
        self.assertEqual(1, len(rows), "the pass was not recorded: %r" % rows)
        self.assertEqual("pass %s %s" % (self.tree_of(BRANCH_ONE), remote_git_out(
            self.remote, "rev-parse", "refs/heads/" + BRANCH_ONE)),
            rows[0].rsplit(" ", 1)[0],
            "the cached pass does not name the tree and commit that were gated: %s" % rows[0])

    def test_the_same_tree_published_on_another_branch_is_not_gated_twice(self):
        """The retry case from the entry, minus the kill.

        The session that filed 154 left a release commit made and unpushed; the next run re-exports the
        same bytes and commits them again, which yields a *different* commit id (new committer timestamp)
        over the *same* tree. Publishing export one onto a second branch reproduces exactly that: the
        trees match and the commits do not. The gate must not run again, and the run must say why not.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the first gated export")
        self.assertEqual(0, code, out)
        self.assertEqual(1, len(self.gate_runs()), out)
        first_commit = remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH_ONE)

        code, out = self.publish(self.export_one, BRANCH_TWO, "publish the same tree again")
        self.assertEqual(0, code, out)
        second_commit = remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH_TWO)
        self.assertNotEqual(first_commit, second_commit,
                            "the fixture did not reproduce the retry: the commit did not change")
        self.assertEqual(self.tree_of(BRANCH_ONE), self.tree_of(BRANCH_TWO),
                         "the fixture did not reproduce the retry: the tree changed")

        self.assertIn("gate: bin/check.sh --all not re-run", out)
        self.assertEqual(1, len([line for line in out.splitlines() if "not re-run" in line]),
                         "the cached path said more than it should have: %s" % out)
        self.assertIn("gate: cached pass for tree %s" % self.tree_of(BRANCH_TWO), out)
        self.assertIn(first_commit, out,
                      "the cached line did not name the commit whose gate is being reused")
        self.assertEqual(1, len(self.gate_runs()),
                         "the gate ran again for a tree that had already passed")

    def test_another_tree_is_still_gated_while_the_first_pass_is_cached(self):
        """The anti-weakening assertion: a warm cache never stands in for an unchecked tree.

        A cache that answered "passed" for a tree nobody gated would ship an unverified release - the
        failure mode every cache invites, and the reason this one is keyed on the tree it read.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the first gated export")
        self.assertEqual(0, code, out)

        code, out = self.publish(self.export_two, BRANCH_TWO, "publish a different tree")
        self.assertEqual(0, code, out)
        self.assertIn("gate: bin/check.sh --all in %s" % self.worktree, out,
                      "an unchecked tree rode on another tree's pass")
        self.assertEqual(2, len(self.gate_runs()), out)
        rows = self.cache_rows()
        self.assertEqual(2, len(rows), "the second tree's pass was not recorded: %r" % rows)
        self.assertIn("pass %s" % self.tree_of(BRANCH_TWO), " ".join(rows))

    def test_a_cached_pass_stops_being_reusable_when_the_ttl_expires(self):
        """`FLEET_FILTER_EXPORT_GATE_CACHE_TTL=0` means reuse nothing, so the gate runs anyway.

        The TTL is the knob that bounds a stale answer; 0 is the documented way to refuse reuse without
        skipping the gate, and a run that ignored it could not be forced to re-gate at all.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the first gated export")
        self.assertEqual(0, code, out)

        code, out = self.publish(self.export_one, BRANCH_TWO, "republish with reuse turned off",
                                 env_extra={"FLEET_FILTER_EXPORT_GATE_CACHE_TTL": "0"})
        self.assertEqual(0, code, out)
        self.assertIn("gate: bin/check.sh --all in %s" % self.worktree, out,
                      "TTL=0 did not disable the reuse of a cached pass")
        self.assertEqual(2, len(self.gate_runs()), out)

    def test_a_cached_pass_older_than_the_ttl_is_not_reused(self):
        """A pass the TTL has outlived stops answering, so the same tree is gated again.

        The case above sets `FLEET_FILTER_EXPORT_GATE_CACHE_TTL=0`, which the lookup short-circuits on
        (`n > 0`) and therefore never reaches the age comparison `now - $4 <= n`; every other case
        queries the default TTL against a stamp seconds old. This row is the one that exercises the
        comparison for real: a real TTL, a real stamp, an age past the bound - and, in the second
        half, a row with no usable stamp at all, which is what the `$4 + 0 > 0` guard exists to reject.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the first gated export")
        self.assertEqual(0, code, out)
        self.assertEqual(1, len(self.gate_runs()), out)

        expired = "pass %s %s 1000000000\n" % tuple(self.cache_rows()[0].split()[1:3])
        with open(os.path.join(self.state, "export-gate.cache"), "w", encoding="utf-8") as handle:
            handle.write(expired)

        code, out = self.publish(self.export_one, BRANCH_TWO, "republish once the pass has expired")
        self.assertEqual(0, code, out)
        self.assertIn("gate: bin/check.sh --all in %s" % self.worktree, out,
                      "an expired pass was reused in place of gating the tree")
        self.assertNotIn("not re-run", out, "the run still called an expired pass a reuse")
        self.assertEqual(2, len(self.gate_runs()), out)
        rows = self.cache_rows()
        self.assertEqual(1, len(rows), "the expired row survived the rewrite: %r" % rows)
        self.assertTrue(rows[0].startswith("pass %s %s" % (self.tree_of(BRANCH_TWO),
                                                           remote_git_out(self.remote, "rev-parse",
                                                                          "refs/heads/" + BRANCH_TWO))),
                        "the fresh pass does not name the tree and commit just gated: %r" % rows)

    def test_a_cached_pass_with_an_unusable_timestamp_is_not_reused(self):
        """A row whose timestamp field is empty is a miss, not an answer of "0 seconds old".

        `gate_cache_lookup` refuses a row unless `$4 + 0 > 0`; with 0 as the epoch the row's age is
        the whole clock, so the TTL rejects it too - but a row that is merely malformed must not be
        read as a pass, because the gate's memory is the only thing standing between a re-gate and a
        push.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the first gated export")
        self.assertEqual(0, code, out)
        self.assertEqual(1, len(self.gate_runs()), out)

        row = "pass %s %s\n" % tuple(self.cache_rows()[0].split()[1:3])
        with open(os.path.join(self.state, "export-gate.cache"), "w", encoding="utf-8") as handle:
            handle.write(row)

        code, out = self.publish(self.export_one, BRANCH_TWO, "republish with a malformed row")
        self.assertEqual(0, code, out)
        self.assertEqual(2, len(self.gate_runs()), out)
        self.assertIn("gate: bin/check.sh --all in %s" % self.worktree, out,
                      "a malformed cache row stood in for a gate")

    def test_a_published_tree_gated_once_and_pushed_reports_nothing_to_publish(self):
        """The ordinary repeat still exits before the gate, so the cache is not what silences it.

        Pinned so the new code cannot become the reason a normal second run goes quiet: the early
        "nothing to publish" exit is step 2's, and it must still be the answer when the tree has not
        changed - the cache only matters once a commit exists to be checked.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the first gated export")
        self.assertEqual(0, code, out)
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the same tree onto the same branch")
        self.assertEqual(0, code, out)
        self.assertIn("nothing to publish", out)
        self.assertEqual(1, len(self.gate_runs()), "the gate ran for a publish that changed nothing")


class AGateThatDeclines(PublishedTree):
    """`--no-gate`, the flag form of `FLEET_FILTER_EXPORT_GATE=0` (friction-154's first half)."""

    def test_no_gate_ships_the_commit_without_running_the_gate(self):
        """The release still commits and pushes; only the gate is declined, and the run says so."""
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish ungated", flags=["--no-gate"])
        self.assertEqual(0, code, out)
        self.assertIn("gate: skipped", out, "--no-gate did not report itself")
        self.assertEqual([], self.gate_runs(), "--no-gate still ran the gate")
        self.assertEqual([], self.cache_rows(), "--no-gate recorded a pass it never earned")
        self.assertTrue(remote_has_branch(self.remote, BRANCH_ONE),
                        "--no-gate did not push the release")

    def test_the_flag_and_the_environment_variable_are_the_same_switch(self):
        """`FLEET_FILTER_EXPORT_GATE=0` has to keep working, and say the same sentence.

        The flag is the interface the entry asked for; the variable is the switch the script's
        own --help advertises (friction-154). The two share one code path and one message here,
        so the flag cannot be added by quietly renaming the switch.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish ungated",
                                 env_extra={"FLEET_FILTER_EXPORT_GATE": "0"})
        self.assertEqual(0, code, out)
        env_line = [line for line in out.splitlines() if "gate: skipped" in line]
        self.assertEqual(1, len(env_line), out)
        self.assertIn("FLEET_FILTER_EXPORT_GATE=0", env_line[0])

        flag_code, flag_out = self.publish(self.export_one, BRANCH_TWO, "publish ungated",
                                           flags=["--no-gate"])
        self.assertEqual(0, flag_code, flag_out)
        self.assertEqual(env_line, [line for line in flag_out.splitlines() if "gate: skipped" in line],
                         "--no-gate and FLEET_FILTER_EXPORT_GATE=0 do not agree")

    def test_the_help_the_script_prints_advertises_the_flag_and_the_gate_knobs(self):
        """An option nobody can discover is the defect the entry filed, so pin it to `--help`.

        `--help` prints the header block, and this is the surface a caller reads before it guesses; the
        gate's environment variables lived only inside the script (friction-128's complaint about the
        ruff path, one file over). The assertion covers the range and the prose at once, the way
        tests/unit/test_publish_review_base.py:2353 does for the same script.
        """
        code, out = run_cmd(["bash", SCRIPT, "--help"])
        self.assertEqual(0, code, out)
        for advertised in ("--no-gate", "FLEET_FILTER_EXPORT_GATE", "FLEET_FILTER_EXPORT_GATE_TIMEOUT",
                           "FLEET_FILTER_EXPORT_GATE_LOG", "FLEET_FILTER_EXPORT_GATE_CACHE",
                           "FLEET_FILTER_EXPORT_GATE_CACHE_TTL", "friction item 154"):
            self.assertIn(advertised, out, "--help does not mention %s" % advertised)

    def test_an_unnamed_flag_is_still_refused(self):
        """Adding flags must not turn the parser permissive: an unknown argument still dies."""
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish", flags=["--no-candidate"])
        self.assertNotEqual(0, code)
        self.assertIn("unknown argument: --no-candidate", out)

    def test_a_gate_value_outside_one_and_zero_is_refused_not_silently_treated_as_skip(self):
        """`FLEET_FILTER_EXPORT_GATE=on` used to publish the tree ungated, and say almost nothing.

        The switch is documented as `1 | 0` and compared with `[ "$GATE" = 1 ]`, so any other value
        took the skip branch - a typo that ships an unverified tree. PR #163's review named it
        (verified against the published script), and this is the case that was missing: only `0` and
        the unset default were ever asserted.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish with a typoed gate",
                                 env_extra={"FLEET_FILTER_EXPORT_GATE": "on"})
        self.assertNotEqual(0, code, "a value outside 1|0 still published: %s" % out)
        self.assertIn("FLEET_FILTER_EXPORT_GATE must be 1 or 0", out)
        self.assertEqual([], self.gate_runs(), "the refused publish ran the gate anyway")
        self.assertFalse(remote_has_branch(self.remote, BRANCH_ONE),
                         "the refused publish pushed a release it never gated")


class AFailedGateIsNotRemembered(PublishedTree):
    """A gate that refuses is not cached - the half that keeps this cache from changing behaviour."""

    def setUp(self):
        """One scratch remote whose export carries a gate that records, then fails."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.remote = seed_remote(self.tmp)
        self.worktree = os.path.join(self.tmp, "clone")
        self.state = os.path.join(self.tmp, "state")
        self.token_file = write(os.path.join(self.tmp, "token"), "scratch-token\n")
        self.counter = os.path.join(self.tmp, "gate-runs.log")
        self.export = build_export(os.path.join(self.tmp, "export-red"), {
            "README.md": BODY,
            "bin/check.sh": recording_gate(self.counter, exit_code=1),
        }, 1_600_000_000)

    def cache_file(self):
        """`$FLEET_FILTER_STATE/export-gate.cache`, which a refused gate must not create."""
        return os.path.join(self.state, "export-gate.cache")

    def test_a_refused_gate_writes_no_cache_so_the_next_run_gates_again(self):
        """Failures stay re-runnable, the way they were before the cache existed.

        Caching a failure would save nothing - a refused gate ends the publish anyway - and one flake
        (0d17858, "two flaky tests that randomly held the export gate red") would then refuse an
        otherwise good tree for the rest of the TTL and push the caller toward --no-gate. So the red run
        commits, gates, refuses, and leaves no cache file behind.
        """
        code, out = self.publish(self.export, BRANCH_ONE, "publish a tree whose gate is red")
        self.assertNotEqual(0, code, out)
        self.assertIn("the gate failed in the export", out)
        self.assertEqual(1, len(self.gate_runs()), out)
        self.assertFalse(os.path.exists(self.cache_file()),
                         "a refused gate left a cache file behind")
        self.assertFalse(remote_has_branch(self.remote, BRANCH_ONE),
                         "the branch was pushed although the gate refused")

        code, out = self.publish(self.export, BRANCH_TWO, "publish a tree whose gate is red again")
        self.assertNotEqual(0, code, out)
        self.assertEqual(2, len(self.gate_runs()),
                         "the second run rode a cached failure instead of gating again")


class AnUngatedRunCannotMoveAGatedHead(PublishedTree):
    """Friction item 122 (PR #130): a run that gates nothing may not replace a head that was gated.

    What the entry measured, in its own words: "PR 130's head 979422d had gate=success, the republish
    pushed 4397424 (my 51b1f41 plus the content of main's 72bcfe9) and the gate went to failure, so the
    PASS is pinned to a commit the pull request no longer merges from and the merge is refused; publish-
    review/publish-public never compare the new head's gate with the reviewed one before asking for the
    merge." The first half of that was closed by `3555cb3` (the gate runs on the committed export before
    the push) and by the cache above; the comparison the entry's last clause asks for is step 0c, and it
    matters exactly where a head still moves unmeasured - `--no-gate`.

    The call recorded with the fix, and what would change it: refuse by default rather than warn, because
    a verdict posted against one head cannot be spent on another, and keep `--allow-ungated-replace` (the
    flag form of `FLEET_FILTER_PUBLISH_HEAD_GATE=0`) rather than a hard stop, the way 143's stamp check
    and 154's gate are escape-hatched. A later report showing an ungated republish that legitimately had
    to move a gated head - a tree the gate cannot run on at all - would turn this into a warning plus a
    recorded acknowledgement instead of a flag.
    """

    def gated_head(self, branch=BRANCH_ONE):
        """Publish `export_one` on `branch` with the gate on, and return the head that publish created."""
        code, out = self.publish(self.export_one, branch, "publish the first gated export")
        self.assertEqual(0, code, out)
        return remote_git_out(self.remote, "rev-parse", "refs/heads/" + branch)

    def head_gate_lines(self, output):
        """The `head-gate:` lines one run printed - the comparison step 0c makes, and nothing else."""
        return [line for line in output.splitlines() if line.startswith("publish-public: head-gate:")]

    @staticmethod
    def override_sentence(branch, sha):
        """The sentence step 0c prints when the override is taken: one string, both spellings of it.

        `--allow-ungated-replace` and `FLEET_FILTER_PUBLISH_HEAD_GATE=0` are asserted against this one
        function for the reason `AStandalonePublish` gives for `gate: skipped` - a flag added beside a
        variable is how the two drift apart, and one string is how the suite notices.
        """
        return ("publish-public: head-gate: %s %s carries a recorded pass and this run gates nothing; "
                "publishing anyway (--allow-ungated-replace / FLEET_FILTER_PUBLISH_HEAD_GATE=0)"
                % (branch, sha[:12]))

    def test_an_ungated_republish_of_a_head_the_record_gated_is_refused(self):
        """The entry's shape: the head being replaced was gated, this run measures nothing, so it stops.

        The assertion that matters is not only the refusal but that the remote does not move - a refusal
        that publishes anyway is the defect being fixed, because that is how the PASS ends up pinned to a
        commit the pull request no longer merges from.
        """
        head = self.gated_head()
        code, out = self.publish(self.export_two, BRANCH_ONE, "republish without the gate",
                                 flags=["--no-gate"])
        self.assertNotEqual(0, code, out)
        self.assertIn("head-gate:", out)
        self.assertIn(head[:12], out, "the refusal did not name the head being replaced")
        self.assertIn("gates nothing", out, "the refusal did not say that this run measures nothing")
        self.assertIn("--allow-ungated-replace", out, "the refusal did not name its own override")
        self.assertIn("(122)", out, "the refusal does not say which entry it comes from")
        self.assertEqual(head, remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH_ONE),
                         "the refused publish moved the branch anyway")
        self.assertEqual(1, len(self.gate_runs()), "the refused run ran the gate it had declined")
        self.assertEqual(["pass %s %s" % (self.tree_of(BRANCH_ONE), head)],
                         [row.rsplit(" ", 1)[0] for row in self.cache_rows()],
                         "the refusal left the gate record in a state the first publish did not write")

    def test_the_override_the_refusal_names_ships_the_ungated_publish(self):
        """The documented opt-out moves the branch, and prints the sentence the refusal named.

        Same rule as `--no-gate`/`FLEET_FILTER_EXPORT_GATE=0` and `--allow-stale-base`/
        `FLEET_FILTER_PUBLISH_BASE=0`: a refusal the caller cannot decline stops every release after the
        first mismatch, and a flag the caller cannot find is knowledge rather than interface.
        """
        head = self.gated_head()
        code, out = self.publish(self.export_two, BRANCH_ONE, "republish ungated, acknowledged",
                                 flags=["--no-gate", "--allow-ungated-replace"])
        self.assertEqual(0, code, out)
        self.assertEqual([self.override_sentence(BRANCH_ONE, head)], self.head_gate_lines(out), out)
        self.assertNotEqual(head, remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH_ONE),
                            "the override refused to publish anything")
        self.assertEqual(1, len(self.gate_runs()), "--allow-ungated-replace ran the gate it was told to skip")

    def test_the_environment_spelling_of_the_override_agrees_with_the_flag(self):
        """`FLEET_FILTER_PUBLISH_HEAD_GATE=0` ships the same publish, with the same sentence.

        The two spellings have to be one switch (the 154 suite holds `--no-gate` and
        `FLEET_FILTER_EXPORT_GATE=0` to the same line for the same reason): both are asserted against
        `override_sentence`, so neither can be reworded without the other failing.
        """
        head = self.gated_head()
        code, out = self.publish(self.export_two, BRANCH_ONE, "republish via the variable",
                                 env_extra={"FLEET_FILTER_EXPORT_GATE": "0",
                                            "FLEET_FILTER_PUBLISH_HEAD_GATE": "0"})
        self.assertEqual(0, code, out)
        self.assertEqual([self.override_sentence(BRANCH_ONE, head)], self.head_gate_lines(out), out)
        self.assertIn("gate: skipped", out,
                      "FLEET_FILTER_EXPORT_GATE=0 did not decline the gate the way its flag does")
        self.assertEqual(1, len(self.gate_runs()), "the ungated override ran the gate a second time")

    def test_a_value_outside_one_and_zero_is_refused_rather_than_guessed(self):
        """`FLEET_FILTER_PUBLISH_HEAD_GATE=on` is a typo, not a decision - the rule 154 set for its switch."""
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish with a value that is neither 1 nor 0",
                                 env_extra={"FLEET_FILTER_PUBLISH_HEAD_GATE": "on"})
        self.assertNotEqual(0, code, out)
        self.assertIn("FLEET_FILTER_PUBLISH_HEAD_GATE must be 1 or 0, got 'on'", out)
        self.assertFalse(remote_has_branch(self.remote, BRANCH_ONE),
                         "the refused switch still pushed a release")

    def test_a_gated_republish_states_both_answers_it_compared(self):
        """The anti-weakening case: the check reports the comparison instead of refusing everything.

        Without this line, "always refuse an ungated head" and "always compare" look identical from the
        outside - and a run that does measure the new head is the ordinary case every release takes.
        """
        head = self.gated_head()
        code, out = self.publish(self.export_two, BRANCH_ONE, "republish with the gate on")
        self.assertEqual(0, code, out)
        self.assertEqual(["publish-public: head-gate: %s %s carries pass in %s/export-gate.cache; "
                          "this run gates the export that replaces it (122)"
                          % (BRANCH_ONE, head[:12], self.state)], self.head_gate_lines(out), out)
        self.assertNotEqual(head, remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH_ONE),
                            "the gated republish did not move the branch")
        self.assertEqual(2, len(self.gate_runs()), out)

    def test_a_branch_this_run_creates_has_no_head_to_inherit(self):
        """A first publish does not replace a head, so the rule says so and gets out of the way.

        PR #130's defect is a verdict carried onto a replacement; a branch nobody has opened yet carries
        no verdict, and refusing there would cost every release the option of publishing ungated.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish ungated, first time",
                                 flags=["--no-gate"])
        self.assertEqual(0, code, out)
        self.assertEqual(["publish-public: head-gate: %s does not exist yet, so this run creates a head "
                          "rather than replacing one (122)" % BRANCH_ONE], self.head_gate_lines(out), out)
        self.assertTrue(remote_has_branch(self.remote, BRANCH_ONE), out)

    def test_an_ungated_run_over_an_unmeasured_head_is_allowed(self):
        """Only a head the record holds a pass for is protected; an unmeasured head may be replaced.

        This is the half that keeps the rule from refusing the world: the first ungated publish leaves no
        record, so the second one has no verdict to orphan and ships, saying as much.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish ungated", flags=["--no-gate"])
        self.assertEqual(0, code, out)
        head = remote_git_out(self.remote, "rev-parse", "refs/heads/" + BRANCH_ONE)
        code, out = self.publish(self.export_two, BRANCH_ONE, "republish ungated again", flags=["--no-gate"])
        self.assertEqual(0, code, out)
        self.assertIn("%s %s carries no recorded gate, so an ungated run replaces an unmeasured head "
                      "with another (122)" % (BRANCH_ONE, head[:12]), out)
        self.assertEqual([], self.gate_runs(), "an ungated publish ran the gate")

    def test_the_help_advertises_the_head_gate_switch(self):
        """122's flag and variable are on `--help`, the way 154's and 171's are."""
        code, out = run_cmd(["bash", SCRIPT, "--help"])
        self.assertEqual(0, code, out)
        for advertised in ("--allow-ungated-replace", "FLEET_FILTER_PUBLISH_HEAD_GATE", "friction item 122"):
            self.assertIn(advertised, out, "--help does not mention %s" % advertised)


class AGateThatCouldNotRun(PublishedTree):
    """Friction item 197: a gate that could not run keeps its commit and answers 75, not 1.

    What the entry recorded, in its own words: "publish-public.sh --pr created and committed the export
    but never pushed it: the run produced no output for over 900s and had to be killed, and the plain git
    push of the commit it had made took 2.0s, so the release commit had to be pushed by hand (friction-75
    then required the verdict to be posted on f460e0c0 as well)". Its repro -
    `timeout 45 bin/publish-public.sh --worktree tmp/public-clone --pr --branch release/drift-20261222
    --token-file tmp/token-183.txt --message no-op` - exits 124, and the two lines it prints before the
    kill are the clone line and the stamp line: the run is inside step 3b, and the push never happens.

    Two defects, both in `bin/publish-public.sh`, and one call recorded with the fix:

    * **the ceiling the run states is one of the two that bound it.** `ceiling 1200s` is bin/check.sh's
      per-step `TIMEOUT`; the 900s the session watched was the wait in front of the first step - check.sh's
      `LOCK_WAIT`, the shared cargo target, 900s by default, which friction-194 itself asked to revisit
      ("revisit it if releases routinely spend their window inside LOCK_WAIT rather than in front of a
      verdict"). The gate is now handed a bounded `LOCK_WAIT` (60s) as `FLEET_FILTER_EXPORT_GATE_LOCK_WAIT`
      / `--gate-lock-wait`, and both numbers appear on the line 154 introduced, pinned against the two
      numbers the gate actually receives.
    * **the gate's three answers were read as two.** 194 gave `bin/check.sh` 0/1/75; `if ! check.sh`
      turned 75 - "a step could not run", nothing learned about the tree - into "the tree is bad", reset
      the release commit away and exited 1. Now 0 records and pushes, 75 keeps the commit and prints the
      exact push that finishes the release before exiting 75, and anything else keeps the old behaviour
      (print the failing lines, reset, die 1).

    The call, and what would change it: an unmeasured gate *defers* the release rather than refusing it or
    shipping it. Pushing anyway would move a ref the gate never measured, which is what `AnUngatedRunCannot
    MoveAGatedHead` refuses an ungated run for (122); resetting it is the loss this entry paid for. A report
    of releases deferring on contention that would have cleared should raise the 60s wait (or move to the
    per-checkout cargo target 194 left open), not soften the rule.
    """

    def unmeasured_export(self):
        """An export whose `bin/check.sh` answers 75 - check.sh's code for "a step could not run" (194)."""
        if not hasattr(self, "_unmeasured"):
            self._unmeasured = build_export(os.path.join(self.tmp, "export-unmeasured"), {
                "README.md": "# Public\n\nThe export whose gate cannot run.\n",
                "bin/check.sh": recording_gate(self.counter, exit_code=75),
            }, 1_750_000_000)
        return self._unmeasured

    def gate_lines(self, output, prefix="publish-public: gate:"):
        """The `gate:` lines one run printed - everything step 3b has to say, and nothing else."""
        return [line for line in output.splitlines() if line.startswith(prefix)]

    def test_a_gate_that_could_not_run_defers_the_release_and_keeps_the_commit(self):
        """75 in, 75 out: nothing is pushed, nothing is cached, and the commit is named with its fix.

        The assertions that matter are the exit code and what survives: a run that exits 1 having reset the
        commit is the behaviour the entry had to work around by hand, and a run that pushes is the 122
        mistake in a new place.

        The push is asserted by *sha*, not by `HEAD` - the #191 review's finding, confirmed at
        `bin/publish-public.sh:622`. The command is run by hand, outside the script's `flock 8` publish
        lock, and a later run moves that HEAD with `reset --hard`/`checkout -B`; a push of `HEAD` issued
        after one would move a ref the gate never measured, which is the 122 mistake this branch exists to
        avoid. Pinning the sha is what makes the printed command move exactly the commit that was gated.
        """
        code, out = self.publish(self.unmeasured_export(), BRANCH_ONE,
                                 "publish while another lane holds the cargo lock")
        self.assertEqual(75, code, "an unmeasured gate did not answer 75: %s" % out)
        self.assertIn("gate: not measured", out, "the run did not say the gate measured nothing")
        self.assertNotIn("the gate failed in the export",
                         " ".join(self.gate_lines(out)),
                         "an unmeasured gate was reported as a tree that failed: %s" % out)
        self.assertFalse(remote_has_branch(self.remote, BRANCH_ONE),
                         "a tree the gate could not measure was pushed anyway")
        self.assertEqual([], self.cache_rows(), "a gate that measured nothing left a pass behind")

        committed = git(self.worktree, "log", "--format=%h", "-1")
        self.assertIn("the release commit %s stays in" % committed, out,
                      "the deferred run did not name the commit it left in the clone: %s" % out)
        self.assertIn("git -C %s push origin %s:%s" % (self.worktree, committed, BRANCH_ONE), out,
                      "the deferred run did not print the push that finishes the release, and name the "
                      "sha it measured (#191 review: HEAD moves under a deferred commit)")

        # The deferred commit is not an answer for the next run: the same tree is gated again, the same way
        # a refused gate is re-run (AFailedGateIsNotRemembered), because "could not run" is not "passed".
        code, out = self.publish(self.unmeasured_export(), BRANCH_TWO, "publish it again, still unmeasured")
        self.assertEqual(75, code, out)
        self.assertEqual(2, len(self.gate_runs()),
                         "the second run trusted a gate that had never measured a tree: %s" % out)

    def test_the_run_prints_both_numbers_that_bound_it_and_passes_what_it_prints(self):
        """The line 154 introduced now carries the lock wait too, and both numbers are the ones passed.

        The entry's session could not tell a 900s lock wait from a 1200s gate because only one number was
        ever printed; this pins the sentence and, in the recorded gate invocation, the two numbers behind it.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish with the gate on")
        self.assertEqual(0, code, out)
        announced = [line for line in self.gate_lines(out)
                     if line.startswith("publish-public: gate: bin/check.sh --all in")]
        self.assertEqual(1, len(announced), out)
        self.assertIn("ceiling 1200s per step", announced[0],
                      "the run no longer says what one step may take (154)")
        self.assertIn("60s waiting for the cargo lock", announced[0],
                      "the run does not say how long it waits for the lock (197)")
        self.assertIn("output %s/export-gate.log" % self.state, announced[0])

        runs = self.gate_runs()
        self.assertEqual(1, len(runs), out)
        self.assertIn("TIMEOUT=1200", runs[0], "the printed per-step ceiling is not the one passed")
        self.assertIn("LOCK_WAIT=60", runs[0], "the printed lock wait is not the one passed (197)")

    def test_the_flag_and_the_variable_for_the_lock_wait_are_one_switch(self):
        """`--gate-lock-wait 5` and `FLEET_FILTER_EXPORT_GATE_LOCK_WAIT=5` print and pass the same thing.

        One rule, applied to every switch this script has (154): a flag added beside a variable is how the
        two drift apart, so both spellings are compared against each other rather than asserted separately.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish", flags=["--gate-lock-wait", "5"])
        self.assertEqual(0, code, out)
        env_code, env_out = self.publish(self.export_two, BRANCH_TWO, "publish",
                                         env_extra={"FLEET_FILTER_EXPORT_GATE_LOCK_WAIT": "5"})
        self.assertEqual(0, env_code, env_out)
        self.assertEqual(self.gate_lines(out, "publish-public: gate: bin/check.sh --all in"),
                         self.gate_lines(env_out, "publish-public: gate: bin/check.sh --all in"),
                         "--gate-lock-wait and FLEET_FILTER_EXPORT_GATE_LOCK_WAIT do not agree")
        self.assertEqual(2, len(self.gate_runs()))
        for run in self.gate_runs():
            self.assertIn("LOCK_WAIT=5", run, "a spelling did not pass its own value: %s" % run)

    def test_a_lock_wait_that_is_not_a_number_is_refused_by_both_spellings(self):
        """`5x` and `soon` are typos, not values - the rule 154 set for `FLEET_FILTER_EXPORT_GATE=on`."""
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish",
                                 flags=["--gate-lock-wait", "5x"])
        self.assertNotEqual(0, code, "--gate-lock-wait accepted '5x'")
        self.assertIn("FLEET_FILTER_EXPORT_GATE_LOCK_WAIT must be a whole number of seconds, got '5x'", out)
        self.assertEqual([], self.gate_runs(), "the refused run ran the gate anyway")

        code, out = self.publish(self.export_one, BRANCH_ONE, "publish",
                                 env_extra={"FLEET_FILTER_EXPORT_GATE_LOCK_WAIT": "soon"})
        self.assertNotEqual(0, code, "the variable accepted 'soon'")
        self.assertIn("FLEET_FILTER_EXPORT_GATE_LOCK_WAIT must be a whole number of seconds, got 'soon'",
                      out)
        self.assertFalse(remote_has_branch(self.remote, BRANCH_ONE),
                         "the refused publish pushed a release it never gated")

    def test_the_help_advertises_the_lock_wait_switch(self):
        """197's flag and variable are on `--help`, the way 154's, 171's and 122's are."""
        code, out = run_cmd(["bash", SCRIPT, "--help"])
        self.assertEqual(0, code, out)
        for advertised in ("--gate-lock-wait", "FLEET_FILTER_EXPORT_GATE_LOCK_WAIT", "friction item 197"):
            self.assertIn(advertised, out, "--help does not mention %s" % advertised)
        self.assertIn("Exit status is 0 when the push succeeded or there was nothing to publish, "
                      "1 on any failure, and 75", out,
                      "--help does not document the exit code a deferred release answers with (197)")


class ACommitThatWasNeverPushed(PublishedTree):
    """Friction item 238: a run that ends with a commit and no push leaves one commit, not one per attempt.

    What the entry recorded, in its own words: "publish-public.sh runs bin/check.sh --all in the public
    clone (ceiling 1200s) after committing and before pushing, so the first attempt was killed at 900s
    with commit e3e491c0 already made and no push, and the retry re-committed the same tree as 7a639df5 -
    two full gate cycles for one review fix". Both commits were checked on the host that filed it:
    `e3e491c0` and `7a639df5` are both tree `fa052946dc16`, and `a42a6ec0`, the remote's tip at the time,
    is the parent of the first. So the first commit existed, was right, had been paid for, and was named by
    the run that made it - and the next run deleted it with `git checkout -B "$BRANCH" origin/"$BRANCH"`.

    The rule the fix records, and the call that came with it: unpushed work is inherited only from the ref
    this run moves (never from some other local branch, which is what `AGateRunIsRememberedPerTree` pins as
    a fresh commit), and the tree then decides - reuse the commit when the export still produces it, amend
    it when the tree moved, so the branch keeps "one commit per release" instead of one commit per attempt.

    The class holds five tests, and each is one of the shapes the rule has to answer for: the entry
    itself (a commit made and never pushed, shipped under the same sha), the tree that moved between the
    two attempts (amend it rather than stack a second release commit), the state 232's `--commit-only`
    produces on purpose followed by a `--dry-run` (it says `would gate and push`, because a dry run
    pushes nothing - friction-223's wording rule, filed against this same file), the anti-weakening half
    (the ordinary republish that must find nothing to reuse) and the boundary (a commit on another branch
    is not this branch's to inherit).
    """

    def head_on_remote(self, branch):
        """The sha the remote holds for `branch`; the test's own copy of what a push moved."""
        return remote_git_out(self.remote, "rev-parse", "refs/heads/" + branch)

    def commit_only(self, export_dir, branch, message):
        """The first half of a publish (232): commit and gate, stop before the push, answer 75."""
        code, out = self.publish(export_dir, branch, message, flags=("--commit-only",))
        self.assertEqual(75, code,
                         "the commit-only half did not answer 75: %s" % out)
        self.assertIn("commit-only: this run stops before the push", out,
                      "the run did not say which half it stopped at: %s" % out)
        return git(self.worktree, "log", "--format=%H", "-1"), out

    def test_the_first_attempt_was_killed_after_the_commit_and_the_retry_ships_that_commit(self):
        """The entry itself: a commit made and never pushed is shipped, not re-committed under a new sha.

        `e3e491c0` was deleted by the retry and `7a639df5` took its place with the same tree; here the
        stranded commit is the one that ends up on the remote, the gate is not run a second time (the pass
        the first run recorded still answers for that tree, 154), and the run says which commit it reused
        and why.
        """
        stranded, _ = self.commit_only(self.export_one, BRANCH_ONE, "publish the export, then stop")
        self.assertFalse(remote_has_branch(self.remote, BRANCH_ONE),
                         "a --commit-only run pushed the branch it was told not to push")
        self.assertEqual(1, len(self.gate_runs()), "the commit-only half did not gate its commit")

        code, out = self.publish(self.export_one, BRANCH_ONE, "finish the release it never pushed")
        self.assertEqual(0, code, out)
        self.assertEqual(stranded, self.head_on_remote(BRANCH_ONE),
                         "the retry pushed a different commit than the one the first run made and named: "
                         "the entry's e3e491c0 became 7a639df5 exactly this way")
        self.assertIn("nothing to commit: %s already carries this tree at %s (238)"
                      % (BRANCH_ONE, stranded), out)
        self.assertIn("commit: reuses %s (238)" % stranded, out)
        self.assertNotIn("nothing to publish", out,
                         "a half-finished release was reported as a finished one: %s" % out)
        self.assertIn("gate: bin/check.sh --all not re-run", out,
                      "the retry ran the gate again on the tree the first run had already gated")
        self.assertEqual(1, len(self.gate_runs()),
                         "two gate cycles were paid for one tree: %r" % self.gate_runs())
        self.assertIn("pushed branch %s" % BRANCH_ONE, out)

    def test_a_tree_that_moved_replaces_the_unpushed_commit_instead_of_stacking_a_second_one(self):
        """The export changed between the two attempts: amend the unpushed commit, keep one per release.

        Committing normally would leave the abandoned commit in front of the live one on the branch the
        pull request is opened from, so the fix amends in place. The sha the first run printed does not
        survive this branch of the rule - amending always mints one - and it was never pushed, so no ref
        on the remote ever carried it.
        """
        stranded, _ = self.commit_only(self.export_one, BRANCH_ONE, "publish the export, then stop")
        code, out = self.publish(self.export_two, BRANCH_ONE, "publish a tree that moved")
        self.assertEqual(0, code, out)
        self.assertIn("commit: replaces %s (238)" % stranded[:12], out)
        self.assertNotEqual(stranded, self.head_on_remote(BRANCH_ONE),
                            "the amended tree was not committed: %s" % out)
        self.assertEqual(self.tree_of(BRANCH_ONE),
                         git(self.worktree, "rev-parse", "--verify",
                             "refs/heads/%s^{tree}" % BRANCH_ONE),
                         "the branch's tree is not the export the run shipped")
        # One commit per release: the branch holds the seed and exactly one release commit, not two.
        self.assertEqual("2", git(self.worktree, "rev-list", "--count", "refs/heads/" + BRANCH_ONE),
                         "the branch carries a dead release commit beside the live one (238)")
        self.assertIn("changes to publish:", out)

    def test_a_dry_run_over_inherited_work_says_would_and_pushes_nothing(self):
        """Friction-223's half of 238: a --dry-run must not announce a push it does not perform.

        The step 2a note used to read "this run gates and pushes that commit instead of replacing it"
        even though the guard three lines below was `--dry-run: not committing or pushing`. The wording
        now splits on DRY_RUN; the fact - the ref already carries this tree at that sha - is stated in
        both branches, and neither branch pushes when the run is a dry run.
        """
        stranded, _ = self.commit_only(self.export_one, BRANCH_ONE, "publish the export, then stop")
        code, out = self.publish(self.export_one, BRANCH_ONE, "dry-run the release it never pushed",
                                 flags=("--dry-run",))
        self.assertEqual(0, code, out)
        self.assertIn("nothing to commit: %s already carries this tree at %s (238); --dry-run: would "
                      "gate and push that commit instead of replacing it" % (BRANCH_ONE, stranded), out)
        self.assertIn("--dry-run: not committing or pushing", out)
        self.assertFalse(remote_has_branch(self.remote, BRANCH_ONE),
                         "a --dry-run pushed the branch it was told not to push")
        self.assertEqual(1, len(self.gate_runs()),
                         "a --dry-run paid for a second gate on a tree already gated: %r" % self.gate_runs())

    def test_a_run_with_nothing_unpushed_never_claims_to_reuse_a_commit(self):
        """The anti-weakening half: the rule fires on unpushed work, not on every republish.

        A branch whose local tip equals the remote's has nothing to inherit, and a --pr run whose branch
        name has not been minted yet has no ref to inherit from at all - 154's suite pins that second case
        as a fresh commit, and this pins the first.
        """
        code, out = self.publish(self.export_one, BRANCH_ONE, "publish once, push it")
        self.assertEqual(0, code, out)
        self.assertNotIn("(238)", out,
                         "a run with nothing unpushed talked about 238: %s" % out)
        self.assertIn("committed ", out)
        pushed = self.head_on_remote(BRANCH_ONE)

        code, out = self.publish(self.export_one, BRANCH_ONE, "publish the same tree again")
        self.assertEqual(0, code, out)
        self.assertIn("nothing to publish", out, "the ordinary repeat lost its answer: %s" % out)
        self.assertNotIn("(238)", out, "a finished release was described as an inherited one: %s" % out)
        self.assertEqual(pushed, self.head_on_remote(BRANCH_ONE),
                         "an unchanged republish moved the branch it had nothing to change")

    def test_a_commit_on_another_branch_is_not_inherited_by_the_branch_being_published(self):
        """Work is inherited from the ref this run moves, never from whichever branch the clone is on.

        The call recorded with the fix: carrying a commit across refs would widen 232's `--push-only` from
        "the commit this clone carries" to "a commit from somewhere else", and 154's suite already pins the
        same tree on a second branch as a new commit with a cached gate. This is that boundary, stated.
        """
        stranded, _ = self.commit_only(self.export_one, BRANCH_ONE, "publish the export, then stop")

        code, out = self.publish(self.export_one, BRANCH_TWO, "publish the same tree onto another branch")
        self.assertEqual(0, code, out)
        self.assertNotIn("(238)", out,
                         "a publish of another branch inherited a commit that is not its own: %s" % out)
        self.assertNotEqual(stranded, self.head_on_remote(BRANCH_TWO),
                            "the second branch was pointed at the first branch's commit")
        self.assertEqual(stranded, git(self.worktree, "log", "--format=%H", "-1", "refs/heads/" + BRANCH_ONE),
                         "the first branch lost its commit to a publish of another branch")
        self.assertIn("gate: cached pass for tree", out,
                      "154's cached pass should answer for this tree without a second gate run")
        self.assertEqual(1, len(self.gate_runs()), "the second branch paid for a gate already recorded")



class AGateThatIgnoresTheCallerUmask(PublishedTree):
    """friction-243: a caller that masks its own files must not change what the gate measures.

    The entry's evidence was one tree measured twice - `10 passed at umask 022, 1 failed at umask 077` - and
    the failure was `tests/unit/test_gateway_reload.py` failing to read a pid file its own `sudo`-spawned
    fake gateway had created 0600. That is the caller's file mode, not the tree's, and the publish was
    refused over it. Every other group in this file drives the script with the suite's own umask, so none of
    them could ever have seen a caller wearing a different one; this group runs the same command line from a
    shell that sets the umask first, which is the only way to make "whatever the caller had set" an input a
    test controls instead of an accident of how the suite happened to be started - the same lesson
    friction-212 learned about `nohup` in tests/unit/test_gateway_reload.py.
    """

    MASKED = "077"      # what bin/publish-if-drift.sh uses for a token file, and what the entry ran with
    PLAIN = "022"       # what a plain shell on this host has, and what the gate now always runs with

    def publish_under(self, mode, export_dir, branch, message, env_extra=None):
        """Publish from a `bash -c` that sets `umask mode` before it execs the script.

        `exec` is what keeps the assertion honest: without it the wrapper's exit status is the one the test
        sees, and a wrapper that reported its own success would let a failed publish pass here.
        """
        argv = ["bash", "-c", 'umask %s && exec "$@"' % mode, "publish-public",
                *self.publish_argv(export_dir, branch, message)]
        return run_cmd(argv, env=self.publish_env(env_extra))

    def log_mode(self, path):
        """The mode of one file the run wrote, as `0oNNN`, or None when it is not there.

        The mode is compared between two runs rather than against a literal (see
        `test_the_recorded_gate_invocation_and_its_log_are_the_same_at_either_caller_umask`), because on a
        filesystem that carries a default ACL - which is where this suite runs - the ACL, not the umask,
        decides a new file's mode, so any single expected value here measures the host instead of the script.
        """
        try:
            return oct(os.stat(path).st_mode & 0o777)
        except FileNotFoundError:
            return None

    def test_a_caller_at_umask_077_still_gates_at_the_umask_the_script_sets(self):
        """The gate ran under 0022 with a caller at 077 - the whole of friction-243 in one assertion.

        The umask the gate actually ran with is the thing the entry says was wrong, and it is what the
        stand-in gate reports for itself, so this does not ask whether the fix looks right in the file - it
        asks what environment `bin/check.sh` was started in.
        """
        code, out = self.publish_under(self.MASKED, self.export_one, BRANCH_ONE,
                                       "publish from a shell that masks its token file")
        self.assertEqual(0, code, out)
        runs = self.gate_runs()
        self.assertEqual(1, len(runs), "the gate did not run: %s" % out)
        self.assertIn("umask=0022", runs[0],
                      "the gate ran under the caller's umask, which is 243's defect: %s" % runs[0])

    def test_the_recorded_gate_invocation_and_its_log_are_the_same_at_either_caller_umask(self):
        """One command, two callers, one environment - the equality form of the same fix.

        The entry's complaint is that the answer moved with the caller, so the assertion is an equality
        rather than a single observation, the way `test_the_flag_and_the_environment_variable_are_the_same_
        switch` pins two spellings of one value. The gate's log is part of the claim - a redirect is created
        with the umask in force when it is opened, which is why step 3b sets the umask *before* opening the
        log instead of writing `( umask 0022; ... ) > log` - so each run is given its own log path through
        the documented `FLEET_FILTER_EXPORT_GATE_LOG` and the two modes are compared. Reusing one path would
        prove nothing: truncating an existing file keeps the mode the first run gave it.
        """
        masked_code, masked_out = self.publish_under(
            self.MASKED, self.export_one, BRANCH_ONE, "publish from a 077 shell",
            env_extra={"FLEET_FILTER_EXPORT_GATE_LOG": os.path.join(self.state, "masked-gate.log")})
        self.assertEqual(0, masked_code, masked_out)
        masked_log = self.log_mode(os.path.join(self.state, "masked-gate.log"))

        plain_code, plain_out = self.publish_under(
            self.PLAIN, self.export_two, BRANCH_TWO, "publish from a 022 shell",
            env_extra={"FLEET_FILTER_EXPORT_GATE_LOG": os.path.join(self.state, "plain-gate.log")})
        self.assertEqual(0, plain_code, plain_out)
        plain_log = self.log_mode(os.path.join(self.state, "plain-gate.log"))

        runs = self.gate_runs()
        self.assertEqual(2, len(runs), "both publishes should have gated their own tree: %r" % runs)
        self.assertEqual(runs[0], runs[1], "the gate ran in two different environments: %r" % runs)
        self.assertIn("umask=0022", runs[0], "neither run named the script's own umask: %r" % runs)
        self.assertEqual(plain_log, masked_log,
                         "the gate log from a masked caller carries the caller's mode, not the gate's "
                         "(243: a file is created with the umask in force when it is opened)")


if __name__ == "__main__":
    unittest.main()
