"""A documented command that exits 0 having done nothing must fail the check, not pass it.

Technical Report 001 rates that shape as its highest defect class: the exit status says success, the
agent records success, and the cost lands somewhere else later. These tests pin the judgement, including
the case that matters most - a command that succeeds silently.
"""

import importlib.util
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/liveness.py, whose name is not a module identifier."""
    spec = importlib.util.spec_from_file_location(
        "liveness", os.path.join(ROOT, "bin", "liveness.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LIVENESS = load()


def completed(returncode=0, stdout="", stderr=""):
    """A stand-in for subprocess.CompletedProcess."""
    return subprocess.CompletedProcess(args=["x"], returncode=returncode, stdout=stdout, stderr=stderr)


class Judgement(unittest.TestCase):
    """What counts as an effect."""

    def test_silent_success_fails(self):
        """The report's defect class: exit 0, no output, nothing established."""
        problems = LIVENESS.judge({"expect": {"exit": 0, "stdout_nonempty": True}}, completed())
        self.assertEqual(problems, ["printed nothing on stdout"])

    def test_output_without_the_expected_content_fails(self):
        """A command that prints a banner and stops has not done the work either."""
        problems = LIVENESS.judge({"expect": {"contains": ["of 8 required complete"]}},
                                  completed(stdout="nothing to do\n"))
        self.assertTrue(problems and "does not contain" in problems[0])

    def test_a_wrong_exit_status_fails_even_with_output(self):
        """Noise on stdout is not a substitute for the status the document promises."""
        problems = LIVENESS.judge({"expect": {"exit": 0}}, completed(returncode=2, stdout="usage\n"))
        self.assertEqual(problems, ["exit 2, expected 0"])

    def test_a_command_with_the_effect_passes(self):
        """The positve case, so the checker cannot pass by refusing everything."""
        problems = LIVENESS.judge(
            {"expect": {"exit": 0, "stdout_nonempty": True, "contains": ["complete"]}},
            completed(stdout="8 of 8 required complete\n"))
        self.assertEqual(problems, [])


class TheList(unittest.TestCase):
    """The shipped list, and the guard against an empty one."""

    def test_the_shipped_list_is_not_empty(self):
        """A check over an empty list protects nothing, and would report all-clear."""
        self.assertGreaterEqual(len(LIVENESS.load()), 5)

    def test_an_empty_list_is_an_error(self):
        """Silence must not be able to turn into a pass."""
        path = os.path.join(ROOT, "tmp", "empty-command-list.yaml")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write("commands: []\n")
        try:
            with self.assertRaises(SystemExit):
                LIVENESS.load(path)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
