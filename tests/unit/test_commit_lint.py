"""Commit subjects as a log people read, not as essays.

The convention was written in CONTRIBUTING.md and the practice drifted, including in this session: the
subjects became sentences about the work. A rule nobody checks is a preference, so it is checked over the
commits a branch adds - existing history is not rewritten by a new rule.
"""

import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def load():
    """Import bin/commit-lint.py, whose name is not a module identifier."""
    spec = importlib.util.spec_from_file_location("commit_lint", os.path.join(ROOT, "bin", "commit-lint.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LINT = load()


class Subjects(unittest.TestCase):
    """What a subject may and may not look like."""

    def test_a_conventional_subject_passes(self):
        """The shape CONTRIBUTING.md asks for, and the shape the gate now requires."""
        self.assertEqual(LINT.findings("fix(friction): close items on ledger status", []), [])

    def test_a_sentence_about_the_work_fails(self):
        """This is the drift: a subject that describes the thinking instead of the change."""
        problems = LINT.findings("The lane's own close check, tested rather than assumed", [])
        self.assertTrue(any("type(scope)" in p for p in problems))
        self.assertTrue(any("capital" in p for p in problems))

    def test_a_long_subject_fails(self):
        """Seventy-two characters is the width a log shows before it truncates."""
        problems = LINT.findings("fix(x): " + "word " * 20, [])
        self.assertTrue(any("characters" in p for p in problems))

    def test_a_trailing_period_fails(self):
        """A trailing period is the tell that the subject was written as prose."""
        self.assertTrue(any("period" in p for p in LINT.findings("fix(x): a thing.", [])))

    def test_first_person_fails(self):
        """The commit is the project's statement; who did it is in the author field."""
        self.assertTrue(any("first person" in p for p in LINT.findings("fix(x): we fixed it", [])))

    def test_a_long_body_line_fails(self):
        """A body wrapped at 100 reads in a terminal; one long line does not."""
        problems = LINT.findings("fix(x): a thing", ["x" * 140])
        self.assertTrue(any("body line" in p for p in problems))


class TheRange(unittest.TestCase):
    """Which commits it looks at, and that an empty range is not an error."""

    def test_an_empty_range_reports_nothing_to_check(self):
        """A release branch with no commits of its own must not fail the gate."""
        self.assertEqual(LINT.log("HEAD..HEAD"), [])


if __name__ == "__main__":
    unittest.main()
