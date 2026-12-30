#!/usr/bin/env python3
"""Friction-252: the skill told a lane to re-render the topologies and never mentioned the site.

The defect
----------
`skills/exploit-signature-pipeline.md` step 7 listed `bin/render-topology.py` for the three shipped
policies and stopped there, so a CVE lane that shipped a manifest and three re-rendered policies left
`site/index.html` stale and learned about it only when `bin/check.sh --all` came back red about 50
minutes later - from the `site: the coverage ticker matches the ledger` step, which is
`bin/render-site-ticker.py --check` and costs about a second. The convention existed, in git history
(`7c607898 chore(deploy): CVE-2026-139968 re-render the shipped topologies and site`) and in
`bin/check.sh:473`; it was never in the procedure a worker is told to follow, which is the difference
between a rule and a rule nobody reads. Friction-96's class again - the procedure and the enforcement
written in two files that nothing compares - and the same shape as friction-31 (a skill advertising
four packet files when the script writes eleven) and friction-203 (a stage asking for an agent the
runtime does not have): each was fixed by a test that reads the skill against the thing it documents.

What is asserted here, and why each line is not decoration
----------------------------------------------------------
* The skill contains the gate step's label **verbatim**. A worker whose run went red has the line on
  screen; grepping the docs for it has to find the instruction, or the fix is a sentence written for
  the reviewer rather than for the person who hit the failure.
* The script named is the one `bin/check.sh` actually runs for that step, read out of the script rather
  than hardcoded a second time - the failure being fixed is a doc and a gate that disagree, and a test
  holding its own copy of the path would let them disagree again.
* The named script exists and is executable, so the doc cannot pass by naming something the tree has
  dropped (friction-20's half).
* The mention sits **inside step 7** and **inside the Quick-Reference**, not merely somewhere in the
  file: the first is the procedure followed, the second is the block copied. A mention parked in an
  unrelated section would satisfy a plain grep and still leave the step incomplete - which is exactly
  how this doc read before the fix.
* Every flag the skill documents for that script is a flag the script accepts, checked against its own
  `--help`. `bin/liveness.py` covers `config/documented-commands.yaml`; a command documented only in
  prose was never in its reach, and the same class (a documented command that does nothing) is what
  Technical Report 001 rates worst.

The page itself - markers, staleness, estate leaks, escaping - belongs to
`tests/unit/test_site_ticker.py`; this file only pins what the skill says about it.
"""

import os
import pathlib
import re
import subprocess
import sys
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SKILL = REPO / "skills" / "exploit-signature-pipeline.md"
CHECK_SH = REPO / "bin" / "check.sh"

# The step label bin/check.sh prints for the site check. The skill has to carry this string, not a
# paraphrase of it: the paraphrase is what left a worker with a red line and nothing to search.
SITE_STEP = "site: the coverage ticker matches the ledger"


def skill_text():
    """The skill's contents, read fresh so the test follows the file rather than a cached copy."""
    return SKILL.read_text()


def sections(text):
    """Map every `##`/`###` heading in the skill to its body, up to the next heading of any level."""
    found = {}
    heading, body = None, []
    for line in text.splitlines():
        matched = re.match(r"#{2,3} (.+?)\s*$", line)
        if matched:
            if heading is not None:
                found[heading] = "\n".join(body)
            heading, body = matched.group(1), []
        elif heading is not None:
            body.append(line)
    if heading is not None:
        found[heading] = "\n".join(body)
    return found


def find_section(text, wanted):
    """The body of the one section whose heading contains `wanted`; fail if the heading is gone."""
    for heading, body in sections(text).items():
        if wanted.lower() in heading.lower():
            return body
    raise AssertionError("the skill has no section headed %r" % wanted)


def code_block_lines(text):
    """The lines inside fenced code blocks - the lines a worker actually runs, not the prose."""
    inside, lines = False, []
    for line in text.splitlines():
        if line.startswith("```"):
            inside = not inside
            continue
        if inside:
            lines.append(line)
    return lines


def run_step_command(label):
    """The command `bin/check.sh` runs for one `run_step "<label>"`, continuations joined."""
    lines = CHECK_SH.read_text().splitlines()
    for index, line in enumerate(lines):
        if ('run_step "%s"' % label) not in line:
            continue
        command = line.strip()
        while command.endswith("\\") and index + 1 < len(lines):
            index += 1
            command += " " + lines[index].strip()
        return command.replace("$REPO_ROOT/", "").replace('"', "")
    raise AssertionError("bin/check.sh has no run_step %r" % label)


def invoke(script, command_text):
    """Everything after one path occurrence on a single line, comment stripped - what the tool is given."""
    out = []
    for line in command_text.splitlines():
        if script not in line:
            continue
        after = line.split(script, 1)[1]
        after = re.split(r"(?<!\S)#", after, maxsplit=1)[0]  # drop the shell comment, keep its flags
        out.append(re.findall(r"(?<![\w-])-{1,2}[A-Za-z][\w-]*", after))
    return out


class GateAgreement(unittest.TestCase):
    """The skill and the gate have to name the same thing, in the gate's own words."""

    def test_the_skill_quotes_the_gate_step_verbatim(self):
        """The red line a worker sees is the string the docs must be searchable by."""
        self.assertIn(SITE_STEP, skill_text())

    def test_the_skill_names_the_script_the_gate_runs(self):
        """The path comes from check.sh, so the doc cannot drift from the gate a second time."""
        command = run_step_command(SITE_STEP)
        self.assertIn("bin/render-site-ticker.py", command,
                      "check.sh's site step runs something other than the ticker; update this test")
        self.assertIn("bin/render-site-ticker.py", skill_text())
        self.assertIn("--check", command.split("render-site-ticker.py", 1)[1],
                      "the gate's own invocation lost --check, so it writes instead of verifies")

    def test_the_named_script_exists_and_is_executable(self):
        """A document may not pass by naming a script the tree no longer carries (friction-20)."""
        script = REPO / "bin" / "render-site-ticker.py"
        self.assertTrue(script.is_file(), "%s is missing" % script)
        self.assertTrue(os.access(str(script), os.X_OK), "%s is not executable" % script)


class Placement(unittest.TestCase):
    """Where the fact lives matters as much as that it is written down."""

    def test_the_render_step_names_the_page_and_its_renderer(self):
        """Step 7 is the procedure a lane follows; it used to stop at the three topologies."""
        step = find_section(skill_text(), "Step 7: Re-render and gate")
        self.assertIn("bin/render-site-ticker.py", step)
        self.assertIn("site/index.html", step)

    def test_the_projections_row_lists_the_public_page(self):
        """The overview row is the map of what is generated; an unlisted projection is invisible."""
        row = [line for line in skill_text().splitlines() if line.startswith("| **Projections** |")]
        self.assertEqual(len(row), 1, "the overview has one Projections row")
        self.assertIn("bin/render-site-ticker.py", row[0])
        self.assertIn("site/index.html", row[0])

    def test_the_quick_reference_carries_the_command(self):
        """The block people copy from - and the only place the ticker command is ever typed."""
        reference = find_section(skill_text(), "Quick-Reference")
        self.assertTrue(any("bin/render-site-ticker.py" in line
                            for line in code_block_lines(reference)),
                        "the Quick-Reference block does not run bin/render-site-ticker.py")


class DocumentedInvocations(unittest.TestCase):
    """Every invocation the skill shows has to be one the tool accepts (liveness, in prose)."""

    @classmethod
    def setUpClass(cls):
        """Ask the script for its own flag list, once."""
        cls.usage = subprocess.run([sys.executable, str(REPO / "bin" / "render-site-ticker.py"),
                                    "--help"], capture_output=True, text=True, check=True).stdout
        cls.accepted = set(re.findall(r"(?<![\w-])-{1,2}[A-Za-z][\w-]*", cls.usage))

    def test_the_documented_invocations_are_a_non_empty_set(self):
        """An empty set here would turn the subset check below into nothing."""
        self.assertTrue(invoke("bin/render-site-ticker.py", "\n".join(code_block_lines(skill_text()))))

    def test_every_documented_flag_is_a_flag_the_script_has(self):
        """A flag the tool does not take is a command that exits 2 and teaches the wrong lesson."""
        accepted = self.accepted
        for flags in invoke("bin/render-site-ticker.py", "\n".join(code_block_lines(skill_text()))):
            for flag in flags:
                self.assertIn(flag, accepted,
                              "the skill documents `render-site-ticker.py %s`; --help has no such flag"
                              % flag)


if __name__ == "__main__":
    unittest.main()
