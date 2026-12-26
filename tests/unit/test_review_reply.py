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

friction-231 is the rest of that fix. friction-229 corrected the two tracked copies and left the
untracked one - the definition in the runtime home, which is the text the reviewer instance is actually
run with - still teaching "one line: `VERDICT: PASS` / `VERDICT: FAIL`". Both stage-1 dispatches on
PR 209 answered in that shape and both exited 1: the first put the findings under an empty `NOTES:`, the
second carried two `VERDICT: FAIL` lines, so the second dispatch re-earned a verdict the first had
already written. `TheReviewerDefinition` is the check that was missing: it reads the definition the
runtime serves and compares its Output section to the contract in this file, so a definition can no
longer teach a shape the tool that judges its replies refuses.

Five groups of assertions, all of them answers this suite can actually check:

  * `TheContract` - the two lines `bin/review-reply.py --contract` prints are the two lines
    `bin/pr-review-worker.sh`'s STAGE 1 sends and the two lines the skill's stage-1 paragraph names, read
    from the module rather than repeated here, so a prompt cannot keep advertising a shape the tool that
    judges replies never asked for (friction-31's failure mode: a documented list and a different writer),
    and - since friction-231 - the agent definition the runtime serves for `fleet-filter-reviewer`;
  * `AReplyThatAnswers` - the replies the checker accepts, by file and by `--text`, and what it prints;
  * `AReplyThatDoesNot` - the PR 206 reply itself (embedded verbatim, so the test does not depend on
    `tmp/` surviving), the template echoed back, a verdict with prose attached, two verdicts, an empty
    `NOTES:`, the singular `NOTE:` the ledger wrote, and a body with no headers at all;
  * `ACallThatCannotLook` - exit 2 for a reply that cannot be read and exit 64 for a call that names
    the wrong sources: argparse's default usage code is 2, the documented "could not look" answer, and
    "you called me wrong" is a third answer that must not wear its code (friction-194; PR 207 finding 2).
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
PR206_REPLY = """# PR #206 stage 1 — reviewer (adversarial) output, as received

NOTE: the dispatch returned the analysis below and ended at this point; the mandated
`VERDICT:` / `NOTES:` header was not present in the response, so the findings are
normalized here from the body. The response's shape is itself recorded in the friction
report for this session (see pr-206 notes).

## Body of the stage-1 response (verbatim)

PR contents: 4 commits:
1. `db34af27` "pr-review #206: keep an empty artifact when a --where capture cannot be read" — 3 files changed, 26 insertions(+), 2 deletions(-)
2. `78681b43` "pr-review #206: pass artifact=args.artifact through the add CLI, refuse unreadable --artifact, add CLI capture test" — 3 files changed, 35 insertions(+), 5 deletions(-)
3. `9087c544` "chore(release): Publish the working tree, automatically" — 7 differing paths, 5 files changed, 248 insertions(+), 8 deletions(-)
4. `4ef9e65f` "chore(release): Publish the working tree, automatically" — 3 differing paths, 3 files changed, 11 insertions(+), 9 deletions(-)

(commits.json lists oldest-first; HEAD is db34af27, matching meta.json head_sha.)

Findings:

- F1: the published bin/friction.py implements both review fixes the branch commits
  claim: `artifact=args.artifact` pass-through in main() (diff hunk
  `@@ -651,11 +751,19 @@`), the unreadable-`--artifact` SystemExit with the
  "(PR #206, finding 3)" comment, and the `captured = captured or {}` empty-artifact
  fallback with the "(PR #206, finding 1)" comment (hunk `@@ -465,7 +477,55 @@`).
- F2: the new CLI test `test_add_through_the_cli_stores_the_artifact_it_was_given`
  asserts `'"path": "%s"' % os.path.abspath(source)` and the body text `die() {`;
  had main() dropped `artifact=args.artifact` (as it did before 78681b43), the
  artifact would be `{}` from the absent `--where` path and the test would fail —
  so it is a real test, not a tautology.
- F3: 4ef9e65f's stat (3 files, 11+/9-) is exactly the per-file totals of
  .published-tree (2+/2-), bin/review-packet.sh (6+/6-) and
  tests/unit/test_review_packet.py (3+/1-) — 2+6+3=11, 2+6+1=9 — leaving
  9087c544 (248+/8-) as the sole author of the four friction-228 files
  (118+/5-, 12+/2-, 42+/0, 129+/0 minus db34af27's 26+/2- = 247, and 5+2=7
  deletions): the per-commit stats reconcile to the head tree arithmetically.
- F4: 9087c544's message says "7 differing path(s)" but the commit changed 5 files;
  the packet holds no per-commit file lists, so this tension is not resolvable from
  the packet — observation, not a finding.
- F5: main()'s docstring now lists "add, list, all, show, action, actionable,
  status, adjudicate" and drops the old "count"; the diff does not show every
  sub.add_parser line, so docstring-vs-commands must be checked in the published
  file, not inferred.
- F6: docs/operations/FRICTION.md's second hunk header is `@@ -52,6 +52,16 @@` in
  diff.patch but `@@ -52,14 +52,24 @@` in files.json (same net +10) — the packet's
  own header says the `@@` headings in diff.patch are GitHub's, not git's (friction
  item 80), which explains differing context width but should be measured.
- F7: if origin/main's bin/friction.py is blob d47406cc (the diff's base index), the
  private fixes fbb5df96/0d770bed are already merged into main and PR #206's visible
  hunk is stale relative to main — measurable in tmp/public-clone.
- F8: no un-rewritten private identifiers (operator, example.edu, 192.168, the Wazuh administrator,
  web-team, ...) appear in the diff body — rewrites.txt respected by the seven files.
- F9: the internal structure.txt line numbers (artifact_source 487,
  artifact_snapshot 505, add 528, show 682, main 740) match the diff.patch new-side
  line numbers.
- Observation (stage 1 itself): the response carried no `VERDICT:` line despite the
  mandated format; the controller normalized it into this list.

## Stage-1 lean

No confirmed code defect; the analysis is internally consistent and reads as a pass
contingent on the F5/F6/F7/F8 measurements.
"""


# The reviewer this project dispatches for stage 1 (`config/lanes.json`, `bin/pr-review-worker.sh`
# STAGE 1, the skill's stage-1 sentence) and the definition the runtime serves for it. Its location is
# asked of `bin/lane-registry.py`'s `agent_roster` rather than globbed here - friction-211: two suites
# each wrote their own roster discovery and the one the lane contract used read a variable no host sets,
# so it skipped on a host listing 45 definitions.
REVIEWER_AGENT = "fleet-filter-reviewer"
REVIEWER_OUTPUT_HEADING = re.compile(r"^##\s+Output\s*$")


def lane_registry_module():
    """bin/lane-registry.py, loaded by path: bin/ is not a package and every file name carries a hyphen."""
    spec = importlib.util.spec_from_file_location("lane_registry_review_reply", REPO / "bin" / "lane-registry.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reviewer_definition():
    """The path of the reviewer's definition on this host, or None when the host serves no such agent.

    The definition lives in the runtime home and is not tracked in this repository
    (`docs/operations/PI-DEPENDENCY.md` is why this suite asks the registry instead of keeping a copy),
    so a host with no agents directory - or with a roster the project's reviewer is not part of - has
    nothing here to compare against. That skips the check; it does not pass it silently.
    """
    directory, names = lane_registry_module().agent_roster()
    if directory is None or REVIEWER_AGENT not in names:
        return None
    return pathlib.Path(os.path.join(directory, "%s.md" % REVIEWER_AGENT))


def markdown_section(text, heading):
    """The markdown section under the first line of `text` matching `heading`: that line down to the next.

    `paragraph` below stops at the first blank line, which is how a shell heredoc and a markdown heading
    differ - `## Output` is followed by a blank line before its body - so the section is read the
    markdown way here. A missing heading raises instead of returning nothing: a check that stops matching
    its heading passes by going blind (friction-96's failure mode).
    """
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if heading.match(line)), None)
    if start is None:
        raise AssertionError("no line matching %s - the section this check exists to police is gone"
                             % heading.pattern)
    block = [lines[start]]
    for following in lines[start + 1:]:
        if re.match(r"^#{1,6}\s", following):
            break
        block.append(following)
    return "\n".join(block)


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


class TheReviewerDefinition(unittest.TestCase):
    """friction-231: the file the reviewer is actually run with has to teach the shape it is judged on.

    friction-229 declared the contract in this script and corrected the two tracked prompts, and left the
    third copy alone: the definition in the runtime home still said "End with exactly one line:
    `VERDICT: PASS` / `VERDICT: FAIL`" and never mentioned notes. PR 209 paid for the gap twice - the
    first reply put its findings on the lines under an empty `NOTES:` (a shape asking only for a verdict
    leaves the body nowhere else to go), and the reply dispatched with the shape spelled out carried two
    `VERDICT: FAIL` lines, because a template written as two lines is copied as two. Both exited 1 and
    the second dispatch re-earned a verdict the first had already written.

    Three checks, none of them a preference:

      * the Output section states both contract lines, so the dispatch and the definition cannot hand the
        reviewer two shapes to choose between - friction-96's rule, applied to the copy nobody read;
      * it offers exactly one `VERDICT:` value, and that value is `PASS|FAIL`. The old rendering matches
        as two values (`PASS`, `FAIL`), which is precisely what PR 209's second reply echoed back, so the
        assertion is on the values the script itself reads rather than on a wording this file invents;
      * it names `bin/review-reply.py` and the friction item, so the next rewrite cannot move the shape
        back to prose without deleting the reason it stopped being prose (the same anti-decay check
        `test_the_worker_still_says_what_the_unchecked_ask_cost` makes for the worker's prompt).
    """

    def setUp(self):
        """The reviewer's Output section on this host, or a skip on a host whose roster has no reviewer."""
        path = reviewer_definition()
        if path is None:
            self.skipTest("this host's roster defines no %s, so there is no definition to compare"
                          % REVIEWER_AGENT)
        self.definition = path
        self.section = markdown_section(path.read_text(), REVIEWER_OUTPUT_HEADING)

    def test_the_definition_states_both_contract_lines(self):
        """The reviewer's own instructions end with the two lines its reply is judged against."""
        for line in (REPLY.VERDICT_TEMPLATE, REPLY.NOTES_TEMPLATE):
            self.assertIn(line, self.section,
                          "%s's Output section does not state the contract line %r"
                          % (self.definition, line))

    def test_the_definition_offers_one_verdict_word_not_two_lines(self):
        """PR 209's second reply carried two verdict lines because the doc showed the choice as two."""
        self.assertEqual(["PASS|FAIL"], REPLY.header_values(self.section, REPLY.VERDICT_LINE),
                         "the Output section offers a verdict shape other than the single line %r"
                         % REPLY.VERDICT_TEMPLATE)
        self.assertEqual([], REPLY.usable_verdicts(self.section),
                         "the definition states a chosen verdict of its own instead of offering the "
                         "template for the reviewer to fill in")

    def test_the_definition_names_the_tool_that_judges_the_reply(self):
        """Why the shape is quoted and not restated: so a later rewrite keeps the reason with the rule."""
        self.assertIn("bin/review-reply.py", self.section,
                      "the Output section no longer names the tool that judges the reply it ends with")
        self.assertIn("friction-231", self.section,
                      "the Output section no longer says why it quotes the contract instead of coining one")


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

    def test_bold_outside_the_colon_is_the_same_answer(self):
        """`**VERDICT**: PASS` bolds the word, not the header - the shape PR 207's review found refused.

        Stripping `*_` from the line ends left `VERDICT**:` and exit 1 "no VERDICT: line": a sound
        verdict re-dispatched and then, per the worker's own remedy, failed the pull request.
        """
        self.assertEqual((0, "review-reply: --text is a stage-1 reply (VERDICT: PASS)"),
                         run("--text", "**VERDICT**: PASS\n**NOTES**: none\n"))

    def test_a_utf8_bom_does_not_erase_the_header(self):
        """A BOM is invisible in a viewer and not whitespace to Python, so it must not move the anchor."""
        self.assertEqual(0, run("--text", "\ufeffVERDICT: PASS\nNOTES: none\n")[0])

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

    def test_a_reply_that_cannot_be_decoded_exits_2(self):
        """Invalid UTF-8 raises UnicodeDecodeError, a ValueError - not the caught OSError (friction-229)."""
        path = os.path.join(self.home, "review-207-stage1.md")
        with open(path, "wb") as handle:
            handle.write(b"VERDICT: PASS\nNOTES: caf\xe9 notes\n")
        self.assertEqual(2, run_subprocess(path)[0])

    def test_a_call_that_names_two_sources_is_refused(self):
        """A file and --text at once exits 64 (usage), not 2 (cannot read) - PR 207 finding 2: argparse's
        default 2 wore the code the worker and the skill reserve for "a save problem, never a failure"."""
        path = self.reply("VERDICT: PASS\nNOTES: none\n")
        self.assertEqual(64, run_subprocess(path, "--text", "VERDICT: FAIL\nNOTES: x\n")[0])

    def test_a_call_that_names_no_source_is_refused(self):
        """No path and no --text is a usage error (64), not a silent pass and not a save problem (2)."""
        self.assertEqual(64, run_subprocess()[0])


if __name__ == "__main__":
    unittest.main()
