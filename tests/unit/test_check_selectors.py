#!/usr/bin/env python3
"""What each `bin/check.sh` selection actually runs, and that the cargo lock cannot fail open.

Purpose
-------
Four defects in one gate script, each invisible to a reviewer reading the diff and each proved here
by running the real script against a throwaway checkout:

1. **Selection leak.** The ledger, documentation-link, liveness, rehearsal, commit-subject and site
   ticker steps sat outside every selection branch, so `check.sh --rust` ran seven Python and
   documentation gates - and a dead documentation link failed the Rust lane, a lane whose only
   question is whether the gateway compiles and passes its tests. `--rust` must run no Python step,
   and `--python` must still run them, or the fix would be a quiet deletion rather than a scope.
2. **The cargo lock failed open.** `exec 7>lock && flock -w 900 7 || echo "waiting"` continued
   without the lock whenever the target directory or the lock could not be opened, which is the
   race the lock exists to prevent. The lock is now mandatory: its directory is created, contention
   is a failed step with a non-zero result, and no cargo command runs behind a lock nobody holds.
   Friction-194 is the other half of the same step: once contention *was* the failure, a release of a
   green commit died because another lane was mid-build in the shared target directory, so the run
   now answers 75 (`EXIT_NOT_MEASURED`, the code `bin/worktree-lock.sh` uses for a busy lock) for a
   gate that could not measure, and 1 stays reserved for a tree that was measured and failed. The
   `CargoLock` cases pin both codes and which one wins when both apply.
3. **The suite list must cover the suites.** `bin/check.sh` runs each `tests/**/test_*.py` as a
   command; the docstring rule (`tests/unit/test_docstrings.py`) is only enforced if its file is in
   that list, so the list is asserted against the files on disk rather than assumed.

4. **A lint gate with no reachable linter.** `bin/check.sh` linted through `$VENV/bin/ruff`, a path
   written nowhere else, while this host has no `ruff` on PATH (still true: `command -v ruff` is
   empty). A reviewer that typed `ruff` got "command not found" and filed the finding as "cannot
   check" - friction-128, which cost a verifier round and nearly forced a republish of a refuted
   E303 finding. The gate now resolves ruff through `ruff_path()`, prints the binary it resolved on
   the `ruff:` line, fails the step with the fix when there is no ruff at all, and offers `--lint`,
   which runs the lint steps and no test suite. The `LintOnly` cases below pin all four behaviours by
   running the script.

How it is checked
-----------------
Each case builds a checkout on the repository's disk holding the real `bin/check.sh`, a stub venv
(python is a symlink to the interpreter running this suite), stub `cargo`/`rustc` on PATH, and stub
ledger scripts that append their name to a log. Running the real script and reading the output is
the point: a selector fix could be a comment, and only executing `--rust` shows what it runs.
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CHECK_SH = REPO / "bin" / "check.sh"

# The step labels the Python selection owns. A `--rust` run that prints any of these is leaking.
PYTHON_STEPS = ("python:", "coherence:", "ledger:", "docs:", "rehearsal:", "git:", "site:")

# The Python-lane steps that are not lint. `--lint` may report `python: ruff check` and must not
# report one of these (friction-128: the fix is a lint-only path, and its cost is the suites).
NON_LINT_PYTHON_STEPS = ("coherence:", "ledger:", "docs:", "rehearsal:", "git:", "site:")

# The bin/ scripts the ledger and documentation block runs when the Python selection is on.
LEDGER_SCRIPTS = ("exploit-regress.py", "check-doc-links.py", "exploit-upstream.py", "liveness.py",
                  "commit-lint.py", "render-site-ticker.py", "ledger-lint.py")

# `for suite in tests/unit/test_*.py ...; do` - the one place the gate decides which suites it runs.
SUITE_LOOP = re.compile(r"for suite in ([^;\n]+); do")


def scratch_root():
    """A per-run directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return base


def write_exec(path, text):
    """Write one executable stub file, creating its directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def ledger_stub(name):
    """The source of one stub ledger step: it records that it ran - and `commit-lint.py` records what it was told.

    The argv half exists for friction-158. The gate's defect was not that it ran the commit linter, it
    was that it ran it without saying which checkout to lint, so a stub that notes only its own name
    cannot go red when the argument disappears. `cargo` is stubbed the same way for the same reason
    (CARGO_MARKER).
    """
    source = ('#!/usr/bin/env python3\n"""A stub ledger step that records that it ran."""\n'
              'import os\n'
              'with open(os.environ["LEDGER_LOG"], "a") as handle:\n'
              '    handle.write("%s\\n")\n' % name)
    if name == "commit-lint.py":
        source += ('import sys\n'
                   'if os.environ.get("COMMIT_LINT_ARGS"):\n'
                   '    with open(os.environ["COMMIT_LINT_ARGS"], "a") as handle:\n'
                   '        handle.write(" ".join(sys.argv[1:]) + "\\n")\n')
    return source


def build_checkout(root):
    """A throwaway checkout holding the real check.sh, a stub venv, stub cargo, and stub ledger steps.

    The stubs are the fixture's whole value: they make every step cheap and make *which* steps ran
    observable. `cargo` records its argv into `CARGO_MARKER`, and every ledger script appends its own
    name to `LEDGER_LOG`, so a case can assert that a command did not run rather than only that no
    status line was printed for it.
    """
    root.mkdir(parents=True, exist_ok=True)
    (root / "bin").mkdir(exist_ok=True)
    shutil.copy(CHECK_SH, root / "bin" / "check.sh")
    # The privilege step shells out to its own checker, so the fixture carries the real one:
    # a stub would prove nothing about the pattern, and the stub bin/ has no systemctl to find.
    shutil.copy(CHECK_SH.parent / "check-privilege.sh", root / "bin" / "check-privilege.sh")
    (root / "gateway").mkdir(exist_ok=True)
    venv = root / ".venv" / "bin"
    venv.mkdir(parents=True)
    os.symlink(sys.executable, str(venv / "python"))
    write_exec(venv / "ruff", '#!/bin/sh\ncase "$1" in --version) echo "ruff 0.0.0 (stub)" ;; esac\nexit 0\n')
    write_exec(root / "bin" / "coherence.py",
               '#!/usr/bin/env python3\n"""A stub that stands in for the coherence check."""\n'
               'print("coherence: stub")\n')
    for name in LEDGER_SCRIPTS:
        write_exec(root / "bin" / name, ledger_stub(name))
    write_exec(root / "bin" / "rehearse-failures.sh",
               '#!/bin/sh\nprintf "%s\\n" rehearse-failures.sh >> "$LEDGER_LOG"\nexit 0\n')
    tools = root / "stub-path"
    write_exec(tools / "rustc", '#!/bin/sh\necho "rustc 1.92.0 (stub)"\n')
    write_exec(tools / "cargo",
               '#!/bin/sh\n'
               'if [ -n "${CARGO_MARKER:-}" ]; then printf "%s\\n" "$*" >> "$CARGO_MARKER"; fi\n'
               'case "$1" in --version) echo "cargo 1.92.0 (stub)" ;; esac\n'
               'exit 0\n')
    return root


def run_check(root, *args, **overrides):
    """Run the checkout's real check.sh with one selection and return the completed process.

    The environment is rebuilt rather than inherited: the gate runs this suite, so `VENV`, `PYTHONS`,
    `CARGO_TARGET_DIR` and `LOCK_WAIT` are all set in the parent and would decide the fixture's
    behaviour instead of the fixture deciding it.
    """
    env = {key: value for key, value in os.environ.items()
           if key not in ("VENV", "PYTHONS", "PYTHONPATH", "CARGO_TARGET_DIR", "LOCK_WAIT", "TIMEOUT")}
    env["TMPDIR"] = str(root / "tmp")
    (root / "tmp").mkdir(exist_ok=True)
    env["PATH"] = "%s:%s" % (root / "stub-path", env.get("PATH", "/usr/bin:/bin"))
    env["LEDGER_LOG"] = str(root / "ledger.log")
    env["CARGO_MARKER"] = str(root / "cargo.log")
    env["COMMIT_LINT_ARGS"] = str(root / "commit-lint.args")
    # The fixture must not share the real gate's cargo target directory: with the lock now mandatory, a
    # concurrent gate would make the --rust case wait up to LOCK_WAIT and the suite time out at 300 s.
    # A private target dir and a short wait keep the case hermetic and fast.
    env["CARGO_TARGET_DIR"] = str(root / "target")
    env["LOCK_WAIT"] = "5"
    env.update(overrides)
    return subprocess.run(["bash", str(root / "bin" / "check.sh"), *args], cwd=str(root), env=env,
                          capture_output=True, text=True, timeout=300)


def step_lines(output):
    """The status lines the gate printed, which is its report: one line per step."""
    return [line for line in output.splitlines() if line.strip()]


def ledger_steps_run(root):
    """Which stub ledger scripts ran, read from the log they append to."""
    log = root / "ledger.log"
    if not log.exists():
        return []
    return sorted(log.read_text().split())


class Selection(unittest.TestCase):
    """`--rust` runs the Rust lane and nothing else; `--python` still runs the whole Python lane."""

    def setUp(self):
        """Give every case its own checkout, removed afterwards."""
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="check-selectors-", dir=scratch_root()))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        build_checkout(self.root / "checkout")

    def test_rust_selection_runs_no_python_or_documentation_step(self):
        """The seven non-Rust gates are Python work: a doc link must not fail the Rust lane."""
        result = run_check(self.root / "checkout", "--rust")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        leaked = [line for line in step_lines(result.stdout)
                  if line.startswith(PYTHON_STEPS)]
        self.assertEqual([], leaked, "--rust selected Python work:\n" + result.stdout)
        self.assertIn("rust: cargo test", result.stdout, result.stdout)
        self.assertEqual([], ledger_steps_run(self.root / "checkout"),
                         "--rust ran a ledger or documentation script")

    def test_python_selection_still_runs_the_ledger_and_documentation_steps(self):
        """The other half of the selector fix: scoping that block to Python must not delete it."""
        result = run_check(self.root / "checkout", "--python")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertNotIn("rust: cargo test", result.stdout, result.stdout)
        ran = ledger_steps_run(self.root / "checkout")
        for name in LEDGER_SCRIPTS:
            self.assertIn(name, ran, "--python did not run %s; log: %s" % (name, ran))
        self.assertIn("rehearse-failures.sh", ran)
        self.assertIn("ledger: exploit coverage claims", result.stdout)

    def test_the_git_step_lints_the_checkout_the_script_is_running_in(self):
        """friction-158: the git step passes `--repo "$REPO_ROOT"`; $FLEET_FILTER_REPO is not its answer.

        The gate derived its own root from the script's path and then let bin/commit-lint.py answer
        "which repository" from the environment, so a lane worktree's gate linted the main checkout's
        history and printed a verdict about commits the branch had nothing to do with - a 74-character
        subject passed, and the lanes after it failed on somebody else's history. Here the fixture's
        `FLEET_FILTER_REPO` deliberately names a different tree, so the recorded argv is the only place
        the two answers can be told apart.
        """
        checkout = self.root / "checkout"
        result = run_check(checkout, "--python", FLEET_FILTER_REPO=str(self.root / "some-other-tree"))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        args_file = checkout / "commit-lint.args"
        self.assertTrue(args_file.exists(),
                        "the git step ran commit-lint.py without recording its arguments: " + result.stdout)
        self.assertEqual(["--repo %s" % checkout], args_file.read_text().splitlines(),
                         "commit-lint.py was pointed at a checkout other than the tree check.sh is in")

    def test_a_broken_doc_link_fails_the_python_lane_only(self):
        """The defect as reported: a failing doc step is a Python failure, never a Rust one."""
        broken = self.root / "checkout" / "bin" / "check-doc-links.py"
        write_exec(broken,
                   '#!/usr/bin/env python3\n"""A stub doc-link check that fails."""\n'
                   'raise SystemExit("a relative link does not resolve")\n')
        python = run_check(self.root / "checkout", "--python")
        self.assertNotEqual(0, python.returncode, python.stdout)
        self.assertIn("docs: relative links resolve", python.stdout)
        rust = run_check(self.root / "checkout", "--rust")
        self.assertEqual(0, rust.returncode, rust.stdout + rust.stderr)
        self.assertNotIn("docs: relative links resolve", rust.stdout, rust.stdout)


class LintOnly(unittest.TestCase):
    """`--lint` (friction-128): the lint steps, no suite, and a report that says which ruff ran.

    The reported defect was not what ruff found, it was what a caller could run. `bin/check.sh` linted
    through `$VENV/bin/ruff` and nothing else on this host could answer that question - `ruff` is not
    on PATH here and never was - so a reviewer that typed `ruff` got "command not found" and filed a
    finding it could not check, which a verifier then spent a round refuting. The cases each run the
    real script: what `--lint` runs, which ruff the report names, what `RUFF=` changes, what a venv
    with no ruff prints now that it cannot print an empty version and - added by the PR 137 review -
    `--lint` combined with a lane selector, and the privilege step `--lint` also runs.
    """

    def setUp(self):
        """Give every case its own checkout, removed afterwards."""
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="check-lint-", dir=scratch_root()))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.checkout = self.root / "checkout"
        build_checkout(self.checkout)

    def cargo_commands(self):
        """Every argv the stub cargo recorded, in order (`--version` is the banner line)."""
        log = self.checkout / "cargo.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_lint_alone_runs_every_lint_step_and_no_test_suite(self):
        """`--lint` is ruff + `cargo fmt --check` + `cargo clippy`: no cargo test, no suites, no ledger.

        The name has to mean something, and the cheapest wrong version of it is a flag that prints the
        ruff line and quietly drops the Rust half, or one that runs the whole gate anyway. Both are
        caught here: the cargo argv list proves the Rust lane ran its two lint steps and not its test
        suite, and the status lines prove the Python lane ran ruff and no suite or ledger gate.
        """
        result = run_check(self.checkout, "--lint")
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("python: ruff check", result.stdout, result.stdout)
        # Friction-128's actual ask, answered off the report: the gate says which ruff it linted with.
        self.assertIn("ruff:    0.0.0 (stub) at %s" % (self.checkout / ".venv" / "bin" / "ruff"),
                      result.stdout, result.stdout)
        self.assertIn("rust: cargo fmt --check", result.stdout, result.stdout)
        self.assertIn("rust: cargo clippy", result.stdout, result.stdout)
        self.assertNotIn("rust: cargo test", result.stdout, "--lint ran the Rust test suite")
        self.assertEqual(["--version", "fmt --all -- --check", "clippy --all-targets -- -D warnings"],
                         self.cargo_commands(), "the Rust lane ran something besides its lint steps")
        lines = step_lines(result.stdout)
        self.assertEqual([], [line for line in lines if re.match(r"^python: test_", line)],
                         "--lint ran a Python test suite:\n%s" % result.stdout)
        self.assertEqual([], [line for line in lines if line.startswith(NON_LINT_PYTHON_STEPS)],
                         "--lint ran a Python gate that is not lint:\n%s" % result.stdout)
        self.assertEqual([], ledger_steps_run(self.checkout),
                         "--lint ran a ledger or documentation script")
        # PR 137 finding 2: the privilege scan runs on every invocation, `--lint` included, and the
        # report has to name it. No constant covered it, so nothing below could notice it running.
        self.assertIn("privilege: systemctl under sudo -n", result.stdout, result.stdout)

    def test_lint_with_a_lane_selector_keeps_the_other_lane_out(self):
        """`--python --lint` runs no cargo at all; `--rust --lint` runs no ruff at all.

        PR 137 finding 1: the first version of `--lint` set `DO_RUST=1 DO_PYTHON=1` whenever the flag
        was present, so `--python --lint` ran cargo fmt and clippy and `--rust --lint` ran ruff. The
        usage block promised a narrowing the code did not implement, and no case ran the combination -
        the friction-35 mistake in the fix itself, which is why the combinations are cases now.
        """
        python = run_check(self.checkout, "--python", "--lint")
        self.assertEqual(0, python.returncode, python.stdout + python.stderr)
        self.assertIn("python: ruff check", python.stdout, python.stdout)
        self.assertEqual([], self.cargo_commands(),
                         "--python --lint ran the Rust lane: %s" % self.cargo_commands())
        rust = run_check(self.checkout, "--rust", "--lint")
        self.assertEqual(0, rust.returncode, rust.stdout + rust.stderr)
        self.assertEqual(["--version", "fmt --all -- --check", "clippy --all-targets -- -D warnings"],
                         self.cargo_commands(),
                         "--rust --lint ran something besides the Rust lint steps")
        self.assertNotIn("python:", rust.stdout, rust.stdout)
        self.assertNotIn("ruff:", rust.stdout, rust.stdout)

    def test_an_explicit_RUFF_is_the_copy_that_runs_and_says_so(self):
        """`RUFF=` is the override, the banner names it, and the venv copy is not run behind it."""
        named = self.root / "named-ruff"
        write_exec(named, '#!/bin/sh\ncase "$1" in --version) echo "ruff 9.9.9 (named)" ;; esac\n'
                         'touch "%s"\nexit 0\n' % (self.root / "named-ruff-ran"))
        result = run_check(self.checkout, "--lint", RUFF=str(named))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("ruff:    9.9.9 (named) at %s" % named, result.stdout, result.stdout)
        self.assertTrue((self.root / "named-ruff-ran").exists(),
                        "the step ran the venv ruff although RUFF named another copy")

    def test_a_venv_without_ruff_fails_the_step_and_names_the_fix(self):
        """A venv with no ruff is a broken venv: the step fails and prints the command, no empty version.

        Pre-fix, the banner printed `(ruff )` with the version missing; the assertion here is that the
        report now states the path it checked and the install that fixes it, and that the step is a
        FAIL - a lint gate that skips its own absence reports green having checked nothing.
        """
        os.remove(self.checkout / ".venv" / "bin" / "ruff")
        # PATH is pinned so a ruff installed somewhere else on this host cannot answer for the fixture.
        result = run_check(self.checkout, "--lint",
                           PATH="%s:/usr/bin:/bin" % (self.root / "stub-path"))
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertIn("ruff:    unresolved", result.stdout, result.stdout)
        self.assertIn("python: ruff check", result.stdout, result.stdout)
        self.assertIn("no ruff at %s/.venv/bin/ruff" % self.checkout, result.stdout, result.stdout)
        self.assertIn("requirements-dev.txt", result.stdout,
                      "the failure names no command that would fix it:\n%s" % result.stdout)
        self.assertNotIn("(ruff )", result.stdout, "the pre-fix empty version string is back")

    def test_a_ruff_on_PATH_is_reported_but_never_linted_with_unseen(self):
        """Rule 15 pins ruff in the venv, so a PATH ruff is named as an option, not used in silence."""
        os.remove(self.checkout / ".venv" / "bin" / "ruff")
        on_path = self.root / "stub-path" / "ruff"
        write_exec(on_path, '#!/bin/sh\ntouch "%s"\necho "ruff 0.0.1 (stray)"\nexit 0\n'
                   % (self.root / "path-ruff-ran"))
        result = run_check(self.checkout, "--lint",
                           PATH="%s:/usr/bin:/bin" % (self.root / "stub-path"))
        self.assertNotEqual(0, result.returncode, result.stdout)
        self.assertIn(str(on_path), result.stdout,
                      "the report did not say which ruff it refused to use:\n%s" % result.stdout)
        self.assertIn("set RUFF=%s" % on_path, result.stdout, result.stdout)
        self.assertFalse((self.root / "path-ruff-ran").exists(),
                         "the gate linted with a PATH ruff it was never told to use")


class CargoLock(unittest.TestCase):
    """One cargo at a time per target directory, or the gate says so and runs nothing.

    Friction-194 is the second half of what this class pins. The gate used to answer contention with
    `rust: cargo lock FAIL` and exit 1 - the same answer as "the Rust code is broken" - so a release
    of a green commit died because a *different* lane was mid-build in the shared target directory.
    The cases below hold the lock in one process and run the real script against it, so "no cargo ran"
    and "which exit code" are both read off a run rather than off the source.
    """

    def setUp(self):
        """Give every case its own checkout, removed afterwards."""
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="check-lock-", dir=scratch_root()))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        build_checkout(self.root / "checkout")

    def hold_lock(self, target, hold_seconds=10):
        """Take `target/.check.lock` in a child process and wait until it is provably held.

        Returns the path of a marker the holder touches once it owns the lock: without the poll a
        case could run the gate before the child had flocked, and read a green run as the fix working.
        """
        target.mkdir(parents=True, exist_ok=True)
        ready = self.root / "holder-ready"
        holder = subprocess.Popen(
            ["flock", "-x", str(target / ".check.lock"), "-c",
             'touch "%s"; sleep %d' % (ready, hold_seconds)])
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        deadline = time.time() + hold_seconds
        while not ready.exists() and time.time() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready.exists(), "the fixture could not take the lock to hold it")
        return holder

    def cargo_commands(self, root=None):
        """Every argv the stub cargo recorded, in order (`--version` is the banner line)."""
        log = (root or self.root / "checkout") / "cargo.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_the_lock_directory_is_created_when_it_does_not_exist(self):
        """The missing directory used to make the redirect fail and the gate run cargo unlocked."""
        target = self.root / "nowhere" / "deeper" / "target"
        self.assertFalse(target.exists())
        result = run_check(self.root / "checkout", "--rust", CARGO_TARGET_DIR=str(target))
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertTrue(target.is_dir(), "the lock directory was not created: %s" % target)
        self.assertTrue((target / ".check.lock").exists(), os.listdir(str(target)))

    def test_a_held_lock_fails_the_rust_step_and_runs_no_cargo(self):
        """Contention is a failed step with no cargo behind it, not a warning and a race."""
        target = self.root / "target"
        self.hold_lock(target)
        result = run_check(self.root / "checkout", "--rust",
                           CARGO_TARGET_DIR=str(target), LOCK_WAIT="1")
        self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("rust: cargo lock", result.stdout)
        self.assertIn("refused to share", result.stdout)
        # `--version` is the banner line, printed before the lock is taken; nothing else may run.
        worked = [line for line in self.cargo_commands()
                  if line.split()[:1] not in ([], ["--version"])]
        self.assertEqual([], worked, "cargo ran a build step without the lock: %s" % worked)
        self.assertNotIn("rust: cargo test", result.stdout, result.stdout)

    def test_a_held_lock_exits_75_so_the_caller_defers_instead_of_refusing(self):
        """friction-194: contention answers 75 (EX_TEMPFAIL), the code for "not now", not 1.

        The defect was not that the gate refused to run cargo unlocked - that is correct, and the case
        above pins it - it was that the refusal was reported as a code failure, so
        `bin/release-cve.sh` died on a commit its own gate had passed 35 minutes earlier. 75 is what
        `bin/worktree-lock.sh` already returns for a busy worktree lock, so one number means "the
        measurement did not happen" everywhere, and the report line says `not measured` rather than
        counting a check as failed.
        """
        target = self.root / "target"
        self.hold_lock(target)
        result = run_check(self.root / "checkout", "--rust",
                           CARGO_TARGET_DIR=str(target), LOCK_WAIT="1")
        self.assertEqual(75, result.returncode, result.stdout + result.stderr)
        self.assertIn("not measured", result.stdout, result.stdout)
        # The pre-fix report said `<n> check(s) failed`; a run that measured nothing must not say that.
        self.assertNotIn("check(s) failed", result.stdout, result.stdout)

    def test_a_real_failure_outranks_a_step_that_could_not_run(self):
        """Red beats not-measured: a tree that fails *and* cannot take the lock still exits 1.

        Otherwise the new code becomes a way to lose a real failure behind a retry - the same mistake
        as the old `|| echo "waiting"` that let the gate report green having checked nothing.
        """
        checkout = self.root / "checkout"
        write_exec(checkout / "bin" / "check-doc-links.py",
                   '#!/usr/bin/env python3\n"""A stub doc-link check that fails."""\n'
                   'raise SystemExit("a relative link does not resolve")\n')
        self.hold_lock(self.root / "target")
        result = run_check(checkout, "--all", CARGO_TARGET_DIR=str(self.root / "target"),
                           LOCK_WAIT="1")
        self.assertEqual(1, result.returncode, result.stdout + result.stderr)
        self.assertIn("docs: relative links resolve", result.stdout, result.stdout)
        self.assertIn("1 check(s) failed", result.stdout, result.stdout)
        self.assertIn("rust: cargo lock", result.stdout, result.stdout)


class SuiteCoverage(unittest.TestCase):
    """The gate runs every test suite in the tree - including the one that enforces rule 14."""

    def test_the_suite_list_matches_the_files_on_disk(self):
        """`bin/check.sh` globs its suites, so a new directory of suites is unchecked until gated."""
        script = CHECK_SH.read_text()
        match = SUITE_LOOP.search(script)
        self.assertIsNotNone(match, "bin/check.sh no longer has a `for suite in ...` loop")
        globs = match.group(1).split()
        listed = set()
        for pattern in globs:
            for path in REPO.glob(pattern):
                listed.add(path.relative_to(REPO).as_posix())
        on_disk = {path.relative_to(REPO).as_posix()
                   for pattern in ("tests/**/test_*.py",)
                   for path in REPO.glob(pattern)}
        self.assertEqual(on_disk, listed,
                         "bin/check.sh does not run every test suite: missing %s, extra %s"
                         % (sorted(on_disk - listed), sorted(listed - on_disk)))

    def test_the_docstring_rule_is_run_by_the_gate(self):
        """Rule 14 is enforced only because this file is in the gate's suite list; say so out loud."""
        listed = set()
        match = SUITE_LOOP.search(CHECK_SH.read_text())
        self.assertIsNotNone(match, "bin/check.sh no longer has a `for suite in ...` loop")
        for pattern in match.group(1).split():
            for path in REPO.glob(pattern):
                listed.add(path.relative_to(REPO).as_posix())
        self.assertIn("tests/unit/test_docstrings.py", listed)


if __name__ == "__main__":
    unittest.main()
