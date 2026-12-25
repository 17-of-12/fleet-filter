"""friction-229: a stage-1 reviewer's reply has to be judged, not paraphrased.

The defect the ledger recorded: the PR 206 review session dispatched its reviewer, got a body of nine
findings back, and the response carried none of the header the dispatch asked for. The controller read
the body, wrote `tmp/pr-206-stage1-notes.md` by hand - a `NOTE:` line where the contract wants
`VERDICT:` and `NOTES:` - and staged the verifier on findings the reviewer had never labelled. The
ledger's own repro is `grep -q '^VERDICT:' tmp/pr-206-stage1-notes.md`, and it exits 1 on the file the
controller wrote, which is the whole complaint: the answer existed only as prose the caller restated.

Two documents gave two different shapes for that reply, and nothing could tell which one a reply
satisfied. `bin/pr-review-worker.sh` said "Ask for VERDICT plus NOTES"; the agent definition
(`~/.pi/agent/agents/fleet-filter-reviewer.md`, and the skill's copy of the procedure) says end with
exactly one `VERDICT: PASS` / `VERDICT: FAIL` line and never mentions notes. This is friction-96's and
friction-203's class one stage over - one procedure written in separate files, with two answers - so the
fix follows the same shape those two took: the contract is declared once, in `bin/review-reply.py`, and
every copy quotes it instead of restating it.

Four groups of assertions, all of them answers this suite can actually check:

  * `TheContract` - the two lines `bin/review-reply.py --contract` prints are the two lines
    `bin/pr-review-worker.sh`'s STAGE 1 sends and the two lines the skill's stage-1 paragraph names, read
    from the module rather than repeated here, so a prompt cannot keep advertising a shape the tool that
    judges replies never asked for (friction-31's failure mode: a documented list and a different writer);
  * `AReplyThatAnswers` - the replies the checker accepts, by file and by `--text`, and what it prints;
  * `AReplyThatDoesNot` - the PR 206 reply itself (embedded verbatim, so the test does not depend on
    `tmp/` surviving), the template echoed back, a verdict with prose attached, two verdicts, an empty
    `NOTES:`, the singular `NOTE:` the ledger wrote, and a body with no headers at all;
  * `ACallThatCannotLook` - exit 2 for a reply that cannot be read and for a call that names two sources,
    because "no verdict" and "could not look" are different answers everywhere else in this project
    (friction-194) and must not collapse here.
"""

import contextlib
import importlib.util
import io
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "bin" / "review-reply.py"
WORKER = REPO / "bin" / "pr-review-worker.sh"
SKILL = REPO / "skills" / "exploit-signature-pipeline.md"

SPEC = importlib.util.spec_from_file_location("review_reply", SCRIPT)
REPLY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPLY)

# The stage-1 instructions, in the two files that hand them to a session. The worker's is a heredoc
# heading (`STAGE 1 - ...`); the skill's is the sentence the role is dispatched with. Both are read the
# way bin/review-packet.sh reads its own blocks: the heading line plus its wrapped lines, up to the first
# blank one - so a contract moved off the instruction and into a comment stops counting.
WORKER_STAGE1 = re.compile(r"^STAGE 1 - reviewer")
SKILL_STAGE1 = re.compile(r"^Spawn a `fleet-filter-reviewer` subagent over that directory")

# The PR 206 reply, as the friction ledger captured it (`bin/friction.py show 229` -> artifact.text,
# friction-228's capture of the file a report was written from). Embedded verbatim so the case survives
# `bin/prune-scratch.py` aging tmp/ out, and so the fixture cannot be quietly edited into a pass.
PR206_REPLY = """# PR #206 stage 1 \u2014 reviewer (adversarial) output, as received

NOTE: the dispatch returned the analysis below and ended at this point; the mandated
`VERDICT:` / `NOTES:` header was not present in the response, so the findings are
normalized here from the body. The response's shape is itself recorded in the friction
report for this session (see pr-206 notes).

## Body of the stage-1 response (verbatim)

PR contents: 4 commits:
1. `db34af27` "pr-review #206: keep an empty artifact when a --where capture cannot be read"
2. `78681b43` "pr-review #206: pass artifact=args.artifact through the add CLI, refuse..."

F9: the internal structure.txt line numbers match the diff.patch new-side line numbers.
"""


def scratch():
    """A scratch directory under the repository's tmp/ (or $FLEET_FILTER_TMP), as the other suites do."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def stage(home, name, text):
    """Write `text` into `home/name` and return the path."""
    path = os.path.join(home, name)
    with open(path, "w") as handle:
        handle.write(text)
    return path


def run(*argv):
    """Run the shipped script's `main` on argv; return `(exit_code, stdout)`, trailing newline removed.

    The stdout is stripped so a comparison says something about the answer and not about `print`.
    """
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = REPLY.main(list(argv))
    return code, buffer.getvalue().rstrip("\n")


def run_subprocess(*argv):
    """Run the shipped script the way a session does, and return (exit code, stdout).

    `run` proves the module; this proves the file: the shebang, the executable bit, and that the answer a
    caller gets from `bin/review-reply.py <file>` is the answer the module computes.
    """
    done = subprocess.run([str(SCRIPT)] + list(argv), capture_output=True, text=True, timeout=60)
    return done.returncode, done.stdout.rstrip("\n")


def paragraph(path, heading):
    """The block under the first line of `path` matching `heading`: that line plus its wrapped lines.

    Same rule `tests/unit/test_review_agent_names.py:paragraph` uses, for the same reason: a shell script
    and a markdown file both continue a paragraph by wrapping it, and a contract written on a continuation
    line still has to count as given.
    """
    lines = path.read_text().splitlines()
    start = next((i for i, line in enumerate(lines) if heading.match(line)), None)
    if start is None:
        raise AssertionError("%s no longer documents the block this check exists to police" % path)
    block = [lines[start]]
    for following in lines[start + 1:]:
        if not following.strip():
            break
        block.append(following)
    return "\n".join(block)


class ScratchCase(unittest.TestCase):
    """A test case with one scratch directory, removed whether the test passed or not."""

    def setUp(self):
        """One scratch directory per case."""
        self.home = scratch()
        self.addCleanup(shutil.rmtree, self.home, True)

    def reply(self, text, name="reply.md"):
        """Stage a reply in this case's scratch directory and return its path."""
        return stage(self.home, name, text)


class TheContract(ScratchCase):
    """One contract, declared once, quoted by every copy - the rule friction-96 set for verdict lines."""

    def test_the_tool_prints_the_contract_it_is_judged_by(self):
        """`--contract` answers with exactly the two declared lines, nothing else."""
        code, printed = run("--contract")
        self.assertEqual((code, printed.strip().splitlines()),
                         (0, [REPLY.VERDICT_TEMPLATE, REPLY.NOTES_TEMPLATE]))

    def test_contract_text_and_the_flag_agree(self):
        """The string the module exports and the string the CLI prints are the same bytes."""
        _, printed = run("--contract")
        self.assertEqual(printed.rstrip("\n"), REPLY.contract_text())

    def test_the_reviewer_dispatch_sends_the_contract_the_tool_defines(self):
        """bin/pr-review-worker.sh cannot advertise one shape and judge another (friction-31's class)."""
        block = paragraph(WORKER, WORKER_STAGE1)
        for line in (REPLY.VERDICT_TEMPLATE, REPLY.NOTES_TEMPLATE):
            self.assertIn(line, block,
                          "bin/pr-review-worker.sh STAGE 1 does not send the contract line %r" % line)
        self.assertIn("bin/review-reply.py", block,
                      "STAGE 1 names the two lines but never says to check the reply against the tool")

    def test_the_skill_states_the_same_contract_as_the_worker(self):
        """The skill and the worker prompt are one procedure written twice; stage 1 cannot disagree."""
        block = paragraph(SKILL, SKILL_STAGE1)
        for line in (REPLY.VERDICT_TEMPLATE, REPLY.NOTES_TEMPLATE):
            self.assertIn(line, block,
                          "the skill's stage-1 dispatch does not name the contract line %r" % line)

    def test_the_worker_still_says_what_the_unchecked_ask_cost(self):
        """The reason a prompt fix decays: the next rewrite drops the sentence explaining the last one."""
        block = paragraph(WORKER, WORKER_STAGE1)
        self.assertIn("friction-229", block.lower())
        self.assertIn("failed dispatch", block,
                      "STAGE 1 no longer says what a reply without the header is")


class AReplyThatAnswers(ScratchCase):
    """The replies that are verdicts, and the answer the caller gets for them."""

    def test_a_clean_reply_is_a_passing_verdict(self):
        """Findings, one verdict word, and notes: the reply the contract asks for, judged from a file."""
        path = self.reply("## Findings\n- F1: the fix is real\n\nVERDICT: PASS\nNOTES: one finding\n")
        self.assertEqual((0, "review-reply: %s is a stage-1 reply (VERDICT: PASS)" % path), run(path))

    def test_a_failure_is_the_same_answer_as_a_pass(self):
        """FAIL is a decision the reviewer made; the caller posts --verdict fail, and the check agrees."""
        code, printed = run("--text", "VERDICT: FAIL\nNOTES: three findings, see below\n")
        self.assertEqual(code, 0)
        self.assertIn("(VERDICT: FAIL)", printed)

    def test_notes_none_is_still_an_answer(self):
        """`NOTES: none` is the reviewer saying it found nothing - an answer, not a blank."""
        self.assertEqual(0, run("--text", "VERDICT: PASS\nNOTES: none\n")[0])

    def test_markdown_and_case_are_tolerated_but_the_word_is_not(self):
        """`**verdict:** pass` is the same answer written by markdown; the tolerance is only in the markup."""
        self.assertEqual((0, "review-reply: --text is a stage-1 reply (VERDICT: PASS)"),
                         run("--text", "**verdict:** pass\n**notes:** none\n"))

    def test_the_shipped_script_answers_what_the_module_answers(self):
        """Run the file, not just the module: the shebang, the mode and the printed line together."""
        path = self.reply("VERDICT: FAIL\nNOTES: none\n")
        self.assertEqual(run(path), run_subprocess(path))


class AReplyThatDoesNot(ScratchCase):
    """Every shape that is not a verdict, including the one the ledger recorded."""

    def check(self, text):
        """Problems with one reply body, as a single string, for substring assertions."""
        return " | ".join(REPLY.check(text)[1])

    def test_the_pr_206_reply_itself_is_refused(self):
        """The captured reply: nine findings, a `NOTE:` line, and no header the contract asks for."""
        code, printed = run("--text", PR206_REPLY)
        self.assertEqual(code, 1, printed)
        self.assertIn("no VERDICT: line", printed)
        self.assertIn("NOTE: where the contract is", printed)

    def test_the_ledger_repro_and_the_gate_agree_on_that_reply(self):
        """The recorded repro (`grep -q '^VERDICT:' <file>`) and bin/review-reply.py say the same thing.

        The ledger accepted this item on the strength of a grep; the gate has to refuse the same file the
        grep refuses, or the fix is a nicer-looking grep and nothing more.
        """
        path = self.reply(PR206_REPLY, "review-206-stage1.md")
        self.assertEqual(1, subprocess.run(["grep", "-q", "^VERDICT:", path]).returncode)
        self.assertEqual(1, run(path)[0])

    def test_the_template_echoed_back_is_not_a_decision(self):
        """`VERDICT: PASS|FAIL` names both options; the reviewer copied the template instead of choosing."""
        problems = self.check("VERDICT: PASS|FAIL\nNOTES: <the findings, one line each, or 'none'>\n")
        self.assertIn("names both options", problems)
        self.assertIn("holds nothing but the template", problems)

    def test_a_verdict_with_prose_attached_is_a_note_not_a_verdict(self):
        """`PASS (contingent on F5)` cannot become `--verdict pass`; the caveat belongs on the NOTES line."""
        self.assertIn("is not a verdict", self.check("VERDICT: PASS (contingent on F5)\nNOTES: none\n"))

    def test_two_verdicts_answer_no_question(self):
        """A reviewer that says PASS and FAIL has not reviewed; the caller cannot post both."""
        self.assertIn("2 verdict lines", self.check("VERDICT: PASS\nNOTES: none\nVERDICT: FAIL\n"))

    def test_an_empty_notes_line_is_the_template_left_unfilled(self):
        """`NOTES:` with nothing after it is a header claiming notes it does not have."""
        self.assertIn("holds nothing", self.check("VERDICT: PASS\nNOTES:\n"))

    def test_a_file_with_nothing_in_it_is_refused(self):
        """An empty reply is not a verdict either - it is the session that wrote nothing at all."""
        self.assertEqual(1, run(self.reply("\n\n"))[0])

    def test_a_finding_without_headers_is_refused(self):
        """Findings alone - the PR 206 shape minus even the `NOTE:` line - still have no answer in them."""
        self.assertEqual(1, run(self.reply("PR contents: 4 commits\nF1: the fix is real\n"))[0])


class ACallThatCannotLook(ScratchCase):
    """The third exit code, which every other verdict-shaped tool in this project also has (friction-194)."""

    def test_a_reply_that_cannot_be_read_is_not_reported_as_a_refusal(self):
        """Exit 2 and the path named: a missing file is not the same answer as a noncompliant reply."""
        missing = os.path.join(self.home, "review-000-stage1.md")
        code, _ = run(missing)
        self.assertEqual(2, code)

    def test_a_missing_file_says_so_on_stderr(self):
        """The cannot-look answer is printed where a caller looking for a verdict will see it."""
        missing = os.path.join(self.home, "review-000-stage1.md")
        done = subprocess.run([str(SCRIPT), missing], capture_output=True, text=True, timeout=60)
        self.assertEqual(2, done.returncode)
        self.assertIn("cannot read", done.stderr)

    def test_a_call_that_names_two_sources_is_refused(self):
        """A file and --text at once: the caller has to say which reply it means before anyone passes it."""
        path = self.reply("VERDICT: PASS\nNOTES: none\n")
        self.assertEqual(2, run_subprocess(path, "--text", "VERDICT: FAIL\nNOTES: x\n")[0])

    def test_a_call_that_names_no_source_is_refused(self):
        """No path and no --text is a usage error, not a silent pass."""
        self.assertEqual(2, run_subprocess()[0])


if __name__ == "__main__":
    unittest.main()
