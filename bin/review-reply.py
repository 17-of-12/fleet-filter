#!/usr/bin/env python3
"""Is a stage-1 reviewer's reply a verdict at all? (friction item 229)

Why this is a script and not a sentence in a prompt (friction item 229)
-----------------------------------------------------------------------
`bin/pr-review-worker.sh` ended its STAGE 1 instruction with four words - "Ask for VERDICT plus NOTES" -
and the agent it spawns says something else: `~/.pi/agent/agents/fleet-filter-reviewer.md` tells that
reviewer to "End with exactly one line: `VERDICT: PASS` / `VERDICT: FAIL`" and never mentions notes at
all. Two documents, two shapes, and nothing anywhere that could tell which shape a reply satisfied. On
PR 206 the reviewer answered with a body of nine findings and no header; the controller read the body,
wrote `tmp/pr-206-stage1-notes.md` by hand - with a `NOTE:` line where the contract wants `NOTES:` - and
staged the verifier on findings the reviewer had never labelled. The ledger recorded the response's own
shape as the obstacle, because there was no way to *check* it: the recorded repro is
`grep -q '^VERDICT:' tmp/pr-206-stage1-notes.md`, which exits 1 on the file the controller wrote.

The fix is to stop asking in prose and start declaring. The contract lives here once - the two lines a
dispatch sends and the rules that judge a reply against them - so the worker's prompt, the skill, the
reviewer and the caller that reads the answer all quote the same text instead of each inventing one:

    bin/review-reply.py --contract                    # the literal lines to end a stage-1 dispatch with
    bin/review-reply.py tmp/review-206-stage1.md      # judge the reply a session saved
    bin/review-reply.py --text "$REPLY"               # judge a reply the caller holds in a variable

Exit codes follow the project's three-code rule (the one `bin/check.sh` documents in friction-194 and
`bin/prs-needing-review.py --verdict-of` applies to this same question): 0 the reply is a verdict,
1 it is not - which is a failed dispatch, not something to reword - and 2 the reply could not be read.
"Nothing was written" and "I could not look" are different answers; collapsing them is what made
`tests/unit/test_review_session_verdict.py` necessary on the worker's side.

A wrong invocation - no source, two sources, an unknown flag - exits 64, not argparse's default 2
(PR 207 review, finding 2): 2 is what `bin/pr-review-worker.sh` and the skill define as "a problem
with the save, not a failed dispatch", so a mistyped call told the session to re-save a reply file
that was fine. Usage keeps its own code so 2 answers exactly one question.

Scope: the stage-1 reviewer's reply. The verifier's answer (`CONFIRMED` / `REFUTED` per finding) is not
judged here, because friction-229's cost belongs to stage 1 and `bin/publish-review.py` already refuses
notes that do not name a `verifier:` role (the rule asserted in
`tests/unit/test_publish_review_roles.py`) - a second checker for stage 2 would be a second opinion on a
rule that already has one.
"""

import argparse
import re
import sys

# The two lines a stage-1 dispatch ends with. `bin/pr-review-worker.sh` and
# `skills/exploit-signature-pipeline.md` both quote them verbatim, and
# `tests/unit/test_review_reply.py` reads them from here rather than restating them, so a prompt can no
# longer claim a shape this script does not ask for (friction-12's rule: one answer, one expression, and
# no way for two callers to disagree about it).
VERDICT_TEMPLATE = "VERDICT: PASS|FAIL"
NOTES_TEMPLATE = "NOTES: <the findings, one line each, or 'none'>"
CONTRACT = (VERDICT_TEMPLATE, NOTES_TEMPLATE)

# Markdown emphasis, stripped before anything is matched. `**VERDICT:** PASS` and `verdict: pass` are the
# same answer written with emphasis and by a model that lowercases headers, so the tolerance lives in the
# markup - never in the verdict itself, which has to stay one machine-readable word.
MARKUP = "*_"

# The header lines the contract is made of. Line-anchored, so a sentence that mentions a verdict in
# passing ("the verifier's VERDICT: unclear") is not mistaken for the reply's own header. The emphasis
# classes flank the header word itself, not only the line ends `bare()` strips: `**VERDICT**: PASS`
# bolds the word rather than `VERDICT:`, and trimming `*_` from the ends leaves `VERDICT**:`, which the
# old `^verdict:` missed - a sound verdict, discarded (PR 207 review, finding 1).
VERDICT_LINE = re.compile(r"^[\s*_]*verdict[\s*_]*:\s*(?P<value>.*)$", re.IGNORECASE)
NOTES_LINE = re.compile(r"^[\s*_]*notes[\s*_]*:\s*(?P<value>.*)$", re.IGNORECASE)
# The singular form PR 206's file used. It is not the contract; naming it is what stops the next
# controller writing `NOTE:` again and calling the reply fixed.
NOTE_LINE = re.compile(r"^[\s*_]*note[\s*_]*:\s*(?P<value>.*)$", re.IGNORECASE)

# A verdict that lists the options instead of choosing one: the template echoed back. It is refused for
# the reason `bin/publish-review.py` refuses a `--verdict` it cannot read - the caller has to be able to
# turn the answer into `pass` or `fail` without guessing which one the reviewer meant.
TEMPLATE_VERDICTS = ("PASS|FAIL", "PASS/FAIL", "PASSORFAIL", "PASSFAIL")

# A NOTES value that is still a hole in a template: `<findings>`, `...`, `TBD`. An empty value is caught
# by the same rule (the header with nothing after it), which is why `usable_notes` is a function and not
# a truthiness test on the string.
PLACEHOLDER = re.compile(r"^(?:<.*>|\.{2,}|\u2026|TBD|TODO|XXX)$", re.IGNORECASE)


def bare(value):
    """One line or one value with markdown emphasis and surrounding whitespace removed.

    `**VERDICT:** PASS` becomes `VERDICT: PASS`, and the value pulled out of it (`** PASS`) becomes
    `PASS` when this runs a second time on the value - which is how the markup tolerance is applied
    without a second regex per header.
    """
    return value.strip().strip(MARKUP).strip()


def header_values(text, pattern):
    """Every value a line-anchored header `pattern` supplies in `text`, markup-stripped, in file order.

    One reader for `VERDICT:`, `NOTES:` and the singular `NOTE:` the ledger recorded, so the three
    headers cannot be matched three different ways by three call sites.
    """
    values = []
    for line in text.replace("\r", "\n").split("\n"):
        match = pattern.match(bare(line))
        if match:
            values.append(bare(match.group("value")))
    return values


def usable_verdicts(text):
    """The `VERDICT:` lines whose value is exactly PASS or FAIL, uppercased.

    A value like `PASS (contingent on F5)` is a note wearing a verdict's clothes: `bin/publish-review.py
    --verdict` takes one word, so anything with prose attached cannot be posted and belongs on the
    `NOTES:` line instead.
    """
    return [value.upper() for value in header_values(text, VERDICT_LINE)
            if re.fullmatch(r"(?i)pass|fail", value)]


def is_template_verdict(value):
    """Whether a verdict value is the contract's `PASS|FAIL` echoed back instead of one word chosen."""
    return re.sub(r"\s+", "", value).upper() in TEMPLATE_VERDICTS


def usable_notes(text):
    """The `NOTES:` values that hold something - not an empty header and not an unfilled `<...>`."""
    return [note for note in header_values(text, NOTES_LINE) if note and not PLACEHOLDER.match(note)]


def check(text):
    """Judge one reviewer reply: `(verdict, problems)`, where no problems means the reply is usable.

    The rules, and the reason each one is a rule rather than a preference:

    * a verdict is required, and exactly one - a review that answers twice (`PASS` and `FAIL`) has not
      answered, and the caller cannot post both;
    * the verdict is one word, so the caller can turn it into `--verdict pass|fail` without guessing;
    * a `NOTES:` line is required and must hold something - `NOTES: none` is an answer ("nothing found"),
      while an empty or `<...>` value is the template left unfilled, which is how a header becomes a lie;
    * `NOTE:` (singular) does not count, because the ledger's `NOTE:` line is exactly the drift this item
      is about, and the problem message names the header the contract asks for;
    * the order is free - the agent definition puts the verdict last and PR 206's file put its note
      first, and only one of the two can be right, so the check refuses to enforce a layout that no two
      documents agree on.
    """
    if not text.strip():
        return "", ["the reply is empty: nothing was captured"]

    # A UTF-8 BOM is invisible in every viewer and not whitespace to Python, so `\ufeffVERDICT: PASS`
    # no longer matches the line anchor and the header vanishes without the reply changing meaning
    # (PR 207 review, finding 1). It only ever occurs at the start of a file, so one strip covers it.
    text = text.lstrip("\ufeff")

    verdicts = usable_verdicts(text)
    problems = []
    if verdicts:
        if len(verdicts) > 1:
            problems.append("the reply carries %s verdict lines (%s); a review answers with one"
                            % (len(verdicts), ", ".join(verdicts)))
    else:
        stated = header_values(text, VERDICT_LINE)
        if stated:
            first = stated[0]
            if is_template_verdict(first):
                problems.append("VERDICT: %s names both options - the template was echoed back instead "
                                "of a decision made" % first)
            else:
                problems.append("VERDICT: %s is not a verdict; it is one word, PASS or FAIL, and the "
                                "qualifying text belongs on the NOTES: line" % first)
        else:
            problems.append("no VERDICT: line; the contract is %s with one of the two words chosen"
                            % VERDICT_TEMPLATE)

    if not usable_notes(text):
        stated = header_values(text, NOTES_LINE)
        if stated and not stated[0]:
            problems.append("NOTES: holds nothing; write the findings or write 'none'")
        elif stated:
            problems.append("NOTES: %s holds nothing but the template; write the findings or write 'none'"
                            % stated[0])
        elif header_values(text, NOTE_LINE):
            problems.append("the reply carries NOTE: where the contract is %s" % NOTES_TEMPLATE)
        else:
            problems.append("no NOTES: line; the contract is %s" % NOTES_TEMPLATE)

    return (verdicts[0] if verdicts else ""), problems


def contract_text():
    """The two lines a stage-1 dispatch ends with, as one string the caller can paste verbatim."""
    return "\n".join(CONTRACT)


def read_reply(args):
    """The reply text, from `--text` or from the named file.

    Exactly one source is required - `main` enforces it - because a caller that passes a file *and* a
    string has to say which one it means before anyone is told their review passed.
    """
    if args.text is not None:
        return args.text
    with open(args.path) as handle:
        return handle.read()


USAGE_EXIT = 64  # the code `argparse` itself uses for usage errors, which `ArgumentParser.error` ignored


class _ArgParser(argparse.ArgumentParser):
    """A parser whose usage error exits 64 instead of the documented cannot-read code 2 (PR 207 finding 2).

    `argparse.ArgumentParser.error` exits 2 whatever the question was, and 2 here is defined as "the saved
    reply could not be read ... never on its own fail the pull request" - so `parser.error` on a wrong
    invocation answered a usage question with the save-problem code. Overriding `error` is the one hook
    that separates the two without touching `--help`, which exits 0 through `exit`, not `error`.
    """

    def error(self, message):
        """Print the usage line and the complaint, then exit 64."""
        self.print_usage(sys.stderr)
        self.exit(USAGE_EXIT, "%s: error: %s\n" % (self.prog, message))


def main(argv=None):
    """Answer, in one exit code and one printed line, whether a reviewer reply is a verdict."""
    parser = _ArgParser(
        prog="review-reply.py",
        description="Judge a stage-1 reviewer's reply against the contract in bin/review-reply.py "
                    "(friction-229).")
    parser.add_argument("path", nargs="?", help="the saved reply, e.g. tmp/review-206-stage1.md")
    parser.add_argument("--text", help="the reply itself, instead of a path to it")
    parser.add_argument("--contract", action="store_true",
                        help="print the two lines a stage-1 dispatch must end with, and stop")
    args = parser.parse_args(argv)

    if args.contract:
        print(contract_text())
        return 0
    if (args.path is None) == (args.text is None):
        parser.error("give a reply file or --text, exactly one (or --contract)")

    source = "--text" if args.text is not None else args.path
    try:
        text = read_reply(args)
    except (OSError, UnicodeDecodeError) as error:
        print("review-reply: cannot read %s: %s" % (source, error), file=sys.stderr)
        return 2

    verdict, problems = check(text)
    if problems:
        print("review-reply: %s is not a stage-1 reply:" % source)
        for problem in problems:
            print("  - %s" % problem)
        return 1
    print("review-reply: %s is a stage-1 reply (VERDICT: %s)" % (source, verdict))
    return 0


if __name__ == "__main__":
    sys.exit(main())
