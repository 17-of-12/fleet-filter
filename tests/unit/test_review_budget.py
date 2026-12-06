"""Which tests a fix is required to run. Friction item 35.

The first fix of #79 changed the exit-code contract of `get()` in `bin/prs-needing-review.py`, ran the
new test file, and looked clean. CI then reported `tests/unit/test_pr_queue.py` - the file that pins
that contract - with 5 errors, so the fix cost a second republish round and a red gate on itself. Both
session prompts had told the session to run one test file, which is the wrong set: the tests that guard
a change are the ones that name the changed file, not the one the change added.

The rule lives in prose in two prompts, so this file pins the prose *and* executes the command the prose
documents. Friction item 37 is the reason for both halves: a sibling test asserted a string a script
printed and never ran the check, so a broken gate shipped green.
"""

import pathlib
import re
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
REVIEW_WORKER = (REPO / "bin" / "pr-review-worker.sh").read_text()
FRICTION_WORKER = (REPO / "bin" / "friction-worker.sh").read_text()

# The lookup both prompts are required to document: a file *name* as the pattern, the tests tree as the
# search root. A test refers to `prs-needing-review.py`, never to `bin/prs-needing-review.py`, so a
# pattern written as a path matches nothing and the caller reads that as "untested".
LOOKUP = re.compile(r"""grep -rl --include='test_\*\.py' -- "([^"/]+)" "(?:\$\{REPO\}|\$REPO)/tests\"""")


def prose(script):
    """The prompt text with every run of whitespace collapsed, so a rewrap cannot break an assertion."""
    return " ".join(script.split())


def documented_lookups(script):
    """Every file name a prompt's documented lookup greps for."""
    return [name for name in LOOKUP.findall(script)]


def run_lookup(name):
    """Run the documented lookup for one file name and return the test paths it finds, repo-relative."""
    command = "grep -rl --include='test_*.py' -- \"%s\" \"%s/tests\"" % (name, REPO)
    completed = subprocess.run(command, shell=True, capture_output=True, text=True, cwd=REPO)
    if completed.returncode not in (0, 1):
        raise AssertionError("the documented lookup does not run: %s\n%s" % (command, completed.stderr))
    return sorted(str(pathlib.Path(line).relative_to(REPO)) for line in completed.stdout.split())


class TheReviewPromptNamesTheTestsThatPinTheChange(unittest.TestCase):
    """The review budget: no whole-suite run, but never a single arbitrary file either."""

    def test_the_prompt_requires_every_test_that_names_a_changed_file(self):
        """Friction-35: the session ran the new test, and the file that pinned the contract went red."""
        self.assertIn("it is every test file that names a file the diff changes", prose(REVIEW_WORKER))

    def test_the_prompt_no_longer_offers_one_test_file_as_the_answer(self):
        """The sentence that cost the second round, kept out by assertion rather than by memory."""
        self.assertNotIn("one test file you touched, nothing more", prose(REVIEW_WORKER).lower())
        self.assertNotIn("not the whole suite: one test file", prose(REVIEW_WORKER).lower())

    def test_the_prompt_still_refuses_bin_check_sh_all(self):
        """The fix widens the set of tests, it does not remove the ceiling CI is there for."""
        self.assertIn("do not run bin/check.sh --all; CI runs it.", prose(REVIEW_WORKER))

    def test_the_lookup_the_prompt_documents_finds_the_test_that_pin_get(self):
        """Run the command the prompt tells the session to run; it must name tests/unit/test_pr_queue.py."""
        lookups = documented_lookups(REVIEW_WORKER)
        self.assertTrue(lookups, "the prompt gives no runnable lookup command to test")
        for name in lookups:
            found = run_lookup(name)
            self.assertTrue(found, "the documented lookup finds no test for %s" % name)
            if name == "prs-needing-review.py":
                self.assertIn("tests/unit/test_pr_queue.py", found,
                              "the queue's own contract file is not what the prompt points at")
                self.assertIn("tests/unit/test_closure_paths.py", found)


class TheFrictionPromptCarriesTheSameRule(unittest.TestCase):
    """The same budget in the second lane, so the lesson cannot be learned in one prompt only."""

    def test_the_prompt_names_the_same_set_of_tests(self):
        """A friction fix that touches a shared script pays for the same missing lookup."""
        self.assertIn("every test file that names a file you changed", prose(FRICTION_WORKER))
        self.assertNotIn("not the whole suite: one test file plus", prose(FRICTION_WORKER))

    def test_its_documented_lookup_runs(self):
        """The command in this prompt is checked, not quoted: a wrong pattern exits 1 and says nothing."""
        lookups = documented_lookups(FRICTION_WORKER)
        self.assertTrue(lookups, "the friction prompt gives no runnable lookup command to test")
        for name in lookups:
            self.assertTrue(run_lookup(name), "no test found for %s" % name)

    def test_the_check_sh_ceiling_survives_in_this_prompt_too(self):
        """Friction sessions still do not run the whole gate unless they changed the gate."""
        self.assertIn("plus bin/check.sh --all if the change touches the gate itself",
                      prose(FRICTION_WORKER))


if __name__ == "__main__":
    unittest.main()
