"""A friction report carries the failure it describes, and a lane cannot bury the ledger in reports.

The measured failure: one review lane filed 29 reports in a single minute and 85% of everything rejected
named something the tree had already fixed. Both are unchecked reporting, so both are checked here - the
reproduction runs when the report is filed, and a lane that fires reports faster than it hits walls is
stopped at the third.

The third rule is friction-117: the reproduction also has to be able to *run* the file it names. An item
was accepted on the proof `<repository>/.venv/bin/python bin/check.sh --all` - a bash
script handed to CPython, which exits 1 with a SyntaxError while `./bin/check.sh --all` exits 0 - so the
ledger held a record whose evidence measured the interpreter instead of the subject, and the session
assigned to fix it spent a full gate run and git archaeology rediscovering the command. `CommandLines`
below tests the reader of a command line; `Evidence` tests what is refused and what is recorded.
"""

import importlib.util
import os
import shutil
import shlex
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "bin", "friction.py")


def scratch():
    """A scratch directory under the repository, created if the fresh checkout has no tmp/ yet."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def load():
    """Import the ledger module, so the tests exercise the code the CLI runs."""
    spec = importlib.util.spec_from_file_location("friction", BIN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FRICTION = load()


def write(directory, name, text, mode=0o755):
    """Write one fixture file into `directory` and return its path."""
    path = os.path.join(directory, name)
    with open(path, "w") as handle:
        handle.write(text)
    os.chmod(path, mode)
    return path


def command(*words):
    """Join words into one shell command, so a path with spaces cannot break the fixture."""
    return " ".join(shlex.quote(word) for word in words)


class Evidence(unittest.TestCase):
    """What a report has to prove at the moment it is filed."""

    def setUp(self):
        """A scratch ledger per test."""
        self.state = scratch()

    def test_a_passing_reproduction_is_refused(self):
        """Nothing failed, so there is nothing to report - the report would cost a decision slot."""
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the linter says pass", "tool", "bin/x.py:1", state=self.state,
                         repro="true")
        self.assertIn("exited 0", str(caught.exception))

    def test_a_failing_reproduction_is_recorded_with_its_exit(self):
        """The evidence travels with the report, so a later reader does not have to trust the prose."""
        item = FRICTION.add("worker", "the check cannot see its subject", "gate", "bin/x.py:1",
                            state=self.state, repro="exit 3")
        self.assertEqual(item["proof"]["exit"], 3)
        self.assertIn("repro", item["proof"])
        self.assertTrue(item["head"])

    def test_a_shell_script_handed_to_python_is_refused(self):
        """friction-114's proof, refiled: the exit status came from CPython, not from the script.

        The accepted record read `<repository>/.venv/bin/python bin/check.sh --all`
        and so certified a Python SyntaxError as the reproduction of a defect about the test gate. The
        refusal names the file's own `#!` line as the reason and the command that would have worked.

        It refuses without running anything. It used to execute the command and quote what it printed,
        which is how a fixture whose second line was `import sys` handed the shell ImageMagick's screen
        capture: a 22 MB PostScript called `sys` appeared in the checkout and the command blocked on the
        display for the whole 120s timeout (2026-12-13).
        """
        script = write(self.state, "gate.sh", "#!/usr/bin/env bash\ntouch %s\nexit 3\n"
                       % shlex.quote(os.path.join(self.state, "ran")))
        repro = command(sys.executable, script, "--all")
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the gate is broken", "gate", "bin/x.py:1", state=self.state,
                         repro=repro)
        message = str(caught.exception)
        self.assertIn("cannot execute", message)
        self.assertIn("it declares bash", message)
        self.assertIn("run bash %s --all instead" % shlex.quote(script), message)
        self.assertFalse(os.path.exists(os.path.join(self.state, "ran")),
                         "a command the report cannot rely on must not be executed at all")
        self.assertEqual(FRICTION.read(FRICTION.ledger_path(self.state)), [],
                         "a refused report must not be written to the ledger")

    @unittest.skipUnless(shutil.which("sh"), "the host has no /bin/sh to run the script")
    def test_the_same_script_run_by_a_shell_is_recorded(self):
        """Same file, right interpreter: nothing about the script changed, and now the status means it."""
        script = write(self.state, "gate.sh", "#!/usr/bin/env bash\nexit 3\n")
        item = FRICTION.add("worker", "the gate is broken", "gate", "bin/x.py:1", state=self.state,
                            repro=command(shutil.which("sh"), script))
        self.assertEqual(item["proof"]["exit"], 3)

    @unittest.skipUnless(shutil.which("sh"), "the host has no /bin/sh to run the script")
    def test_a_python_file_handed_to_a_shell_is_refused(self):
        """The mirror image of the same defect: a shell asked to execute python source."""
        tool = write(self.state, "tool.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(4)\n")
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the tool is broken", "tool", "bin/x.py:1", state=self.state,
                         repro=command(shutil.which("sh"), tool))
        self.assertIn("it declares python3", str(caught.exception))

    def test_a_python_file_run_by_python_is_recorded(self):
        """The normal case, so the rule cannot be satisfied by refusing everything that runs."""
        tool = write(self.state, "tool.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(4)\n")
        item = FRICTION.add("worker", "the tool is broken", "tool", "bin/x.py:1", state=self.state,
                            repro=command(sys.executable, tool))
        self.assertEqual(item["proof"]["exit"], 4)

    def test_a_file_that_declares_no_language_is_recorded(self):
        """No `#!`, no telling extension: with no evidence the tool declines to refuse one.

        Refusing a report the tool cannot read would turn the gate into a gate that invents defects, so
        an unknown file is filed on its exit status alone, exactly as it was before friction-117.
        """
        notes = write(self.state, "notes", "just text, no shebang\n")
        item = FRICTION.add("worker", "the file is broken", "tool", "bin/x.py:1", state=self.state,
                            repro=command(sys.executable, notes))
        self.assertNotIn("fault", item["proof"])
        self.assertIn("repro", item["proof"])

    def test_a_forced_report_records_the_refusal_instead_of_hiding_it(self):
        """FORCE files a weak report; the record then says so, instead of looking like a usable proof."""
        script = write(self.state, "gate.sh", "#!/usr/bin/env bash\nexit 3\n")
        os.environ["FLEET_FILTER_FRICTION_FORCE"] = "1"
        self.addCleanup(os.environ.pop, "FLEET_FILTER_FRICTION_FORCE", None)
        item = FRICTION.add("worker", "the gate is broken", "gate", "bin/x.py:1", state=self.state,
                            repro=command(sys.executable, script))
        self.assertIn("cannot execute", item["proof"]["fault"])
        self.assertEqual(item["proof"]["exit"], 1)


class Bursts(unittest.TestCase):
    """The cap that stops a lane filing its way through a session."""

    def setUp(self):
        """A scratch ledger and a lane name unique to this test."""
        self.state = scratch()
        self.lane = "burst-%d" % int(time.time() * 1000)

    def test_the_fourth_report_in_the_window_is_refused(self):
        """Three per two hours: a session that reports more is describing what it read."""
        for n in range(FRICTION.BURST_LIMIT):
            FRICTION.add(self.lane, "obstacle %d" % n, "tool", "bin/x.py:1", state=self.state)
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add(self.lane, "obstacle 4", "tool", "bin/x.py:1", state=self.state)
        self.assertIn("in the last two hours", str(caught.exception))

    def test_another_lane_is_not_affected(self):
        """The cap is per lane: a blocked worker must not silence the reviewer."""
        for n in range(FRICTION.BURST_LIMIT):
            FRICTION.add(self.lane, "obstacle %d" % n, "tool", "bin/x.py:1", state=self.state)
        item = FRICTION.add(self.lane + "-other", "a different wall", "gate", "bin/y.py:1",
                            state=self.state)
        self.assertEqual(item["lane"], self.lane + "-other")


class CommandLines(unittest.TestCase):
    """The reader behind the rule, because a --repro is a shell line and not an argv list.

    Reports in this ledger are compound - `d=$X; git archive HEAD | tar -x -C $d;
    /usr/bin/python3 $d/tests/test_x.py` is friction-116's - and the command that names the file worth
    checking is usually the last one, so the reader is tested directly on the lines lanes actually write.
    `Evidence` above tests what the ledger does with the answer.
    """

    def test_every_command_of_a_compound_repro_is_read(self):
        """An assignment, a git call, a pipe and a python call: four commands, three programs found."""
        line = "d=$X; git archive HEAD | tar -x -C $d; /usr/bin/python3 $d/tests/test_x.py"
        self.assertEqual(
            FRICTION.invocations(line),
            [("git", "archive", ["HEAD"]), ("tar", "$d", []), ("/usr/bin/python3", "$d/tests/test_x.py", [])])

    def test_a_module_or_a_command_string_is_not_read_as_a_file(self):
        """`python -m pytest` names a module and `bash -c "..."` names a string; neither is a file."""
        self.assertEqual(FRICTION.invocations("/usr/bin/python3 -m pytest tests/unit"),
                         [("/usr/bin/python3", None, [])])
        self.assertEqual(FRICTION.invocations("bash -c 'set -euo pipefail; exit 7'"), [("bash", None, [])])

    def test_a_line_that_cannot_be_tokenised_is_not_judged(self):
        """Unbalanced quoting costs a report a check, never a refusal, so the reader says nothing."""
        self.assertEqual(FRICTION.invocations("python 'unclosed"), [])

    def test_only_interpreters_are_given_a_language(self):
        """A program that does not run source code cannot be matched against a file's language."""
        for program, language in (("/usr/bin/python3.11", "python"), (".venv/bin/python", "python"),
                                  ("python3", "python"), ("/bin/bash", "shell"), ("sh", "shell"),
                                  ("pytest", None), ("make", None), ("cargo", None), ("less", None)):
            with self.subTest(program=program):
                self.assertEqual(FRICTION.program_language(program), language)

    def test_a_file_speaks_through_its_shebang_before_its_extension(self):
        """The `#!` line is the file's own answer, so it wins over the name the file was given."""
        directory = scratch()
        self.assertEqual(FRICTION.file_identity(write(directory, "plain.sh", "#!/bin/sh\nexit 0\n")),
                         ("shell", "/bin/sh"))
        self.assertEqual(
            FRICTION.file_identity(write(directory, "renamed.sh", "#!/usr/bin/env python3\nexit 0\n")),
            ("python", "python3"), "`#!/usr/bin/env X` runs X, so X is the interpreter, not /usr/bin/env")
        self.assertEqual(FRICTION.file_identity(write(directory, "noext", "nothing here\n", 0o644)),
                         (None, None))


if __name__ == "__main__":
    unittest.main()
