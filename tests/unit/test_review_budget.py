"""Which tests a fix is required to run. Friction item 35.

The first fix of #79 changed the exit-code contract of `get()` in `bin/prs-needing-review.py`, ran the
new test file, and looked clean. CI then reported `tests/unit/test_pr_queue.py` - the file that pins
that contract - with 5 errors, so the fix cost a second republish round and a red gate on itself. Both
session prompts had told the session to run one test file, which is the wrong set: the tests that guard
a change are the ones that name the changed file, not the one the change added.

The rule lives in prose in two prompts, so this file pins the prose *and* executes the command the prose
documents. Friction item 37 is the reason for both halves: a sibling test asserted a string a script
printed and never ran the check, so a broken gate shipped green.

The second half of what a budget has to be consistent with is the commands it prescribes, so
`TheStageThreeRepublishKeepsTheBudget` pins those too (friction item 239): the review prompt forbids
running `bin/check.sh --all`, and the stage-3 republish it prescribes ran it anyway, inside
`bin/publish-public.sh`, and cost that session its 900s window and a hand-push.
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


def prescribed_commands(script, tool):
    """Every command line a prompt prescribes for `tool`, continuation lines joined into one string.

    Prompts write commands indented four spaces and prose indented two, so "starts with the tool name at
    four spaces" separates an instruction from a sentence that mentions the tool - the prose of stage 3
    names `bin/publish-public.sh` on a two-space line, and a matcher that cannot tell the two would
    assert flags against a sentence. A trailing backslash is folded so a rewrap cannot hide a flag.
    """
    lines = script.splitlines()
    commands = []
    for index, line in enumerate(lines):
        if not line.startswith("    ") or not line.strip().startswith(tool):
            continue
        command = line.strip()
        while command.endswith("\\") and index + 1 < len(lines):
            index += 1
            command = command[:-1] + " " + lines[index].strip()
        commands.append(" ".join(command.split()))
    return commands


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

    def test_the_check_sh_gate_is_mandatory_before_every_friction_commit(self):
        """friction-240/244: the filename lookup cannot see a cross-file break, so the gate is required."""
        self.assertIn("`bin/check.sh --all` before committing", prose(FRICTION_WORKER))
        self.assertIn("friction-240/244 are why the full gate is now mandatory", prose(FRICTION_WORKER))
        self.assertIn("record-gate --exit 0", prose(FRICTION_WORKER))
        self.assertIn("no verdict, so do not commit or change the tree for", prose(FRICTION_WORKER))


class TheStageThreeRepublishKeepsTheBudget(unittest.TestCase):
    """The command stage 3 prescribes has to obey the budget the same prompt states (friction 239).

    What the entry recorded: the review session ran the stage-3 republish in the form this prompt
    prescribes, `bin/publish-public.sh` answered `gate: bin/check.sh --all ... ceiling 1200s per
    step`, spent the session's whole 900s window inside that step and died with the release commit
    made and unpushed - a push finished by hand. The command it ran is the very one the BUDGET eight
    lines above refuses, "do not run bin/check.sh --all; CI runs it": for a `--pr` publish the
    pull request's own CI run measures that exact tree with that exact command, and
    `bin/publish-review.py` will not merge until it reports, so the session paid twice for one answer.
    The fix lives in the named script (239's `where`, `bin/publish-public.sh`, now documents the
    review lane's ungated form) and in the prompt above; this class is the test that would have caught
    it - before the fix the prescribed command carried neither flag - and the one that stops the two
    halves of a single prompt from disagreeing again.
    """

    def republish(self):
        """The publish-public.sh command the prompt prescribes, as one string.

        Asserting there is exactly one keeps the two assertions below honest: a matcher that found no
        command would otherwise pass by comparing nothing, the rule tests/unit/test_check_doc_links.py
        applies to a run that examined nothing.
        """
        commands = prescribed_commands(REVIEW_WORKER, "bin/publish-public.sh")
        self.assertEqual(1, len(commands),
                         "the prompt prescribes %d publish-public.sh commands, expected 1: %s"
                         % (len(commands), commands))
        return commands[0]

    def test_the_prescribed_republish_declines_the_gate_the_budget_refuses(self):
        """Friction-239: the prompt says CI runs the gate, so its own command must not run it again."""
        self.assertIn("--no-gate", self.republish(),
                      "stage 3 forbids bin/check.sh --all and still prescribes a publish that runs it")

    def test_the_ungated_republish_names_the_override_a_gated_head_needs(self):
        """Friction-122's rule, applied to the fix: a run that gates nothing may not move a head the
        record passed unless it says so. Without this second flag the new command would have died on
        its first run - the same shape as friction-142, a prescribed command the tool refuses."""
        self.assertIn("--allow-ungated-replace", self.republish(),
                      "an ungated republish of a gated head is refused unless it passes the override")

    def test_every_flag_the_prompt_prescribes_is_a_flag_the_tool_documents(self):
        """The prompt is read by a session that runs it verbatim; a flag the script does not take is a
        failed command (friction-142). Read the flags off `bin/publish-public.sh --help`, the surface
        the script itself publishes, rather than from a copy of the parser someone has to keep current."""
        completed = subprocess.run(["bash", str(REPO / "bin" / "publish-public.sh"), "--help"],
                                   capture_output=True, text=True, cwd=REPO)
        self.assertEqual(0, completed.returncode, completed.stderr)
        for flag in sorted(set(re.findall(r"--[a-z][a-z-]+", self.republish()))):
            self.assertIn(flag, completed.stdout,
                          "stage 3 prescribes %s, which bin/publish-public.sh does not document" % flag)


if __name__ == "__main__":
    unittest.main()
