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

    It records what the script actually passed - the arguments, the `TIMEOUT` the script handed it and
    the directory it ran in - because the two claims under test are "the gate ran" and "the gate ran on
    the committed export with the ceiling the script printed". A stand-in that only exits 0 can answer
    neither.
    """
    return ("#!/bin/bash\n"
            "printf 'cwd=%s args=%s TIMEOUT=%s\\n' \"$PWD\" \"$*\" \"${TIMEOUT:-unset}\" >> " +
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

    def publish(self, export_dir, branch, message, flags=(), env_extra=None):
        """Run the real script once, extra flags first; return (exit code, output)."""
        env = dict(os.environ)
        env["FLEET_FILTER_STATE"] = self.state
        env.update(env_extra or {})
        argv = ["bash", SCRIPT, *flags, "--worktree", self.worktree, "--remote", self.remote,
                "--branch", branch, "--message", message, "--export-dir", export_dir,
                "--pr", "--token-file", self.token_file]
        return run_cmd(argv, env=env)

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


if __name__ == "__main__":
    unittest.main()
