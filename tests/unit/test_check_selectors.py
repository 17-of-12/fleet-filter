#!/usr/bin/env python3
"""What each `bin/check.sh` selection actually runs, and that the cargo lock cannot fail open.

Purpose
-------
Three defects in one gate script, each invisible to a reviewer reading the diff and each proved here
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
3. **The suite list must cover the suites.** `bin/check.sh` runs each `tests/**/test_*.py` as a
   command; the docstring rule (`tests/unit/test_docstrings.py`) is only enforced if its file is in
   that list, so the list is asserted against the files on disk rather than assumed.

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
        write_exec(root / "bin" / name,
                   '#!/usr/bin/env python3\n"""A stub ledger step that records that it ran."""\n'
                   'import os\n'
                   'with open(os.environ["LEDGER_LOG"], "a") as handle:\n'
                   '    handle.write("%s\\n")\n' % name)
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


class CargoLock(unittest.TestCase):
    """One cargo at a time per target directory, or the gate says so and runs nothing."""

    def setUp(self):
        """Give every case its own checkout, removed afterwards."""
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="check-lock-", dir=scratch_root()))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        build_checkout(self.root / "checkout")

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
        target.mkdir()
        ready = self.root / "holder-ready"
        holder = subprocess.Popen(
            ["flock", "-x", str(target / ".check.lock"), "-c",
             'touch "%s"; sleep 10' % ready])
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        deadline = time.time() + 10
        while not ready.exists() and time.time() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready.exists(), "the fixture could not take the lock to hold it")
        result = run_check(self.root / "checkout", "--rust",
                           CARGO_TARGET_DIR=str(target), LOCK_WAIT="1")
        self.assertNotEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("rust: cargo lock", result.stdout)
        self.assertIn("refused to share", result.stdout)
        cargo_log = self.root / "checkout" / "cargo.log"
        ran = cargo_log.read_text().splitlines() if cargo_log.exists() else []
        # `--version` is the banner line, printed before the lock is taken; nothing else may run.
        worked = [line for line in ran if line.split()[:1] not in ([], ["--version"])]
        self.assertEqual([], worked, "cargo ran a build step without the lock: %s" % worked)
        self.assertNotIn("rust: cargo test", result.stdout, result.stdout)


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
