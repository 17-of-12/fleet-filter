#!/usr/bin/env python3
"""Check commits against Conventional Commits, and keep the subject short enough to read in a log.

Why this exists
---------------
The convention was in CONTRIBUTING.md and the practice drifted: subjects became sentences about the work
("The lane's own close check, tested rather than assumed"), which reads well once and badly in `git log`,
in a `--oneline` review and in a changelog. A convention nobody checks is a preference.

Scope: the commits a branch adds, by default `origin/main..HEAD`, so existing history is not rewritten by
a new rule. Exit codes: 0 clean (or nothing to check); 1 a commit breaks a rule; 2 a git call failed.
Merge commits are never linted: the one GitHub writes for a pull request ("Merge <sha> into <sha>") is
not a subject anybody authored and no convention fits it, so it failed the gate on every PR once this
check shipped, hiding whatever the branch's own commits did. A depth-1 checkout also hides the merge's
parents, so --no-merges alone misses it and the subject has to identify it.

The same report (friction-49) had a second half: the rules refused shapes the repository itself writes.
`fix(review #81): ...` has a scope the old pattern could not spell, and bin/publish-public.sh commits a
caller's one-line --message as the subject, so a 94-character line became a subject no convention fits.
A scope may now carry the references the history actually contains, and `--compose` answers "what should
this message be" - so the tool that writes release commits asks this file instead of keeping a second
copy of the width and the prefix rules in bash.

friction-115 is the same defect with the brackets left off. The ` #123` form was given to the
parenthesised scope only, so `pr-review #126: commit fixes` - the subject
bin/pr-review-worker.sh's stage 3 recipe produces, and the shape thirteen commits in the private
history carry, eight of them published here - stayed refused while `fix(lab #126): ...` passed, and a
review-fix round paid a refusal plus a rewrite to find the spelling this file already allowed inside
brackets. The bare scope now takes the same reference rule, and stage 3 pipes its draft through
`--compose` instead of handing git a subject for the hook to refuse.

The report's third half (friction-65) was that the rules were only readable here or in CONTRIBUTING.md,
while the recipe that tells a session to commit names neither: the #87 fix commit was refused for an
80-character subject, and the rewrite that fixed the subject was refused for a 535-character body - two
rounds to learn two numbers. `--rules` prints the rule set as text, every refusal prints it beside the
findings, and `--help` prints it under the flags, so a message can be written once instead of learned one
refusal at a time. Four of its lines are generated from the constants they name - `types:` from TYPES,
`subject:` from SUBJECT_LIMIT, `body:` from BODY_LIMIT, `refused:` from SMELLS - so those cannot disagree
with the check the way a second copy in bash could; the `prefix:`, `scope:`, `skipped:` and `compose:`
lines are prose about SUBJECT, SCOPE, AUTO_MERGE and compose(), pinned by tests/unit/test_commit_lint.py
rather than generated.
"""

import argparse
import os
import re
import subprocess
import sys
import textwrap

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TYPES = ("feat", "fix", "docs", "test", "refactor", "perf", "chore", "security", "build", "ci")
# Two shapes are allowed. `type(scope): subject` is the convention. A bare `scope: subject` is accepted
# where the scope names the work item (`friction-21:`, `cve-2026-12345:`, `gh.md:`) - sessions label
# commits by the thing they are fixing, and demanding a type prefix for that produces churn, not
# legibility. What the rule is actually for is refusing a subject that is a sentence about the work.
#
# A scope in parentheses may also be spelled with the references this repository writes as often as the
# bare name: `(review #81)`, `(#89)`, `(v1.2/api)`. A `#` - and the single space that belongs to it, as
# in "review #81" - was not spellable, so the commit shape the release path produced was refused by the
# check that shipped it (friction-49). A space is allowed only in front of a `#` reference, so the
# parentheses still delimit a scope and cannot absorb a sentence (`fix(a sentence): x` stays refused).
# A leading `#` belongs to a number, because `(#89)` is a reference the history writes - `(#abc)` is
# not, and stays refused (PR #92 review: the first version put `#?` in front of the whole class, which
# quietly admitted `fix(#abc):`).
SCOPE = r"(?:[a-z0-9._/-]+(?: #\d+)?|#\d+)"
# The same scope written without brackets. friction-49 added the ` #123` reference to SCOPE alone, so the
# bare form stayed `[a-z][a-z0-9._/-]*` and refused `pr-review #126: commit fixes` - the subject the
# review recipe writes, and the shape thirteen commits in that history carry (the eight in the published
# tree are among them) - while `fix(lab #126): ...` passed (friction-115). The rule exists to refuse a
# subject that is a sentence about the work, and a lowercase
# name plus its ` #123` is not a sentence with or without brackets. The conservative call: extend only
# the reference rule to the bare form - a lowercase name with ` #123`, or a bare `#123` - and nothing
# else, so `CVE-2026-139934:` stays refused for its capital exactly as before, and a space that belongs
# to no reference (`pr-review fixes: x`) stays refused.
BARE_SCOPE = r"(?:[a-z][a-z0-9._/-]*(?: #\d+)?|#\d+)"
SUBJECT = re.compile(r"^(?:(?:%s)(?:%s)?!?|%s): \S"
                     % ("|".join(TYPES), r"\(" + SCOPE + r"\)", BARE_SCOPE))
# Subjects git and GitHub write for us. No author chose them, so linting them proves nothing: git's own
# "Merge branch 'x' into y" and GitHub's "Merge <sha> into <sha>".
AUTO_MERGE = re.compile(r"^Merge (branch |remote-tracking branch |pull request |[0-9a-f]{7,40} (into|the) )")
SUBJECT_LIMIT = 72
BODY_LIMIT = 100
# What --compose puts in front of a message that has no prefix of its own. `chore` is the honest answer
# for a message whose content is "this ran and produced this"; a caller writing a release can name a
# better one with --prefix.
DEFAULT_PREFIX = "chore"
# The shapes that make a log harder to read at a glance. Each is a real thing this repository's history
# contains, not a hypothetical.
SMELLS = (
    (re.compile(r"^(?!%s)" % SUBJECT.pattern), "no type(scope): prefix"),
    (re.compile(r"[.]$"), "subject ends with a period"),
    (re.compile(r"^[A-Z]"), "subject starts with a capital"),
    (re.compile(r"\b(I|we|my|our)\b", re.I), "first person"),
    (re.compile(r"[—–]|\bvery\b|\bjust\b|\breally\b|\bsimply\b"), "flowery punctuation or filler"),
)


def rules_text():
    """The rules this file enforces, as text: the answer to "why was my message refused".

    friction-65: a refusal used to name only the rule it had just hit, and the recipe that tells a
    session to run `git commit -m "<what changed>"` names no rule at all. The #87 fix commit was refused
    for an 80-character subject; the rewrite that satisfied the subject was then refused for a
    535-character body. Two lock-and-commit rounds bought two numbers that live in this file, so every
    refusal now prints the whole set beside the findings, and `--rules` prints it for anybody who wants
    to ask before writing (`--help` prints the same block under the flags).

    Generated rather than written out a second time here, for the reason bin/publish-public.sh asks this
    file instead of keeping its own copy of the width (friction-49): every extra copy of a rule is a
    future disagreement between the gate and its docs. Four lines are generated from the constants they
    name (TYPES, SUBJECT_LIMIT, BODY_LIMIT, SMELLS) and the tests pin them as whole lines; the `prefix:`,
    `scope:`, `skipped:` and `compose:` lines paraphrase SUBJECT, SCOPE, AUTO_MERGE and compose(), so a
    grammar change there has to be caught by those tests rather than by generation.
    """
    # Built as one string per rule and joined, never wrapped to the file's own 120 columns: a folded
    # `first\n person` is not findable by the reader who is looking for the rule that refused them
    # (the first version of this function wrapped it, and the suite caught it).
    lines = [
        "the rules bin/commit-lint.py enforces (full text: CONTRIBUTING.md)",
        "  types:   %s" % "|".join(TYPES),
        "  prefix:  `type(scope):`, or a bare `scope:` naming the work item (friction-21:, gh.md:, pr-review #126:)",
        "  scope:   lowercase name, optionally ` #123`, or `#123` - bare or in `()`; else it is a sentence",
        "  subject: at most %d characters" % SUBJECT_LIMIT,
        "  body:    every line at most %d characters" % BODY_LIMIT,
        "  refused: %s" % ", ".join(why for _, why in SMELLS),
        '  skipped: subjects git writes (Merge branch \'x\' into y, Revert "x"): no author chose them',
        "  compose: `--message-file - --compose` rewrites a draft message into this shape",
    ]
    return "\n".join(lines)


def print_rules():
    """Print the rule set with this tool's usual `commit-lint: ` prefix, one line per rule.

    Used by the paths that refuse a message, so a refusal explains the rules the message did not break as
    well as the one it did (friction-65); `--rules` and `--help` print the same block unprefixed.
    """
    for line in rules_text().splitlines():
        print("commit-lint: %s" % line)


def log(range_spec):
    """The commits in the range, oldest first, as (sha, subject, body lines).

    Record and field separators are the ASCII ones (0x1e, 0x1f): an empty field is still a field, which a
    NUL-split with a fixed stride is not - the first version read bodies as subjects.

    A failed git call prints its message and exits 2, the code the module header reserves for it. The
    first version raised `SystemExit(message)`, and `sys.exit(<str>)` prints the message and exits 1
    (measured: `python3 -c 'import sys; sys.exit("x")'` prints `x` and answers 1) - the code for "a commit
    breaks a rule". So every git failure answered as a lint finding, and the tool that reports on the
    tree could not tell a bad subject from a tree it could not read: friction-58's report quotes "exits
    2" while the run it recorded exited 1, and nothing pinned the number until now (friction-35's shape,
    a contract the docstring states and no test holds).
    """
    out = subprocess.run(["git", "-C", REPO, "log", "--reverse", "--no-merges",
                          "--format=%H%x1f%s%x1f%b%x1e", range_spec], capture_output=True, text=True)
    if out.returncode != 0:
        print("commit-lint: git log %s failed: %s" % (range_spec, out.stderr.strip()[:200]), file=sys.stderr)
        raise SystemExit(2)
    commits = []
    for record in out.stdout.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        sha, subject, body = (record.split("\x1f") + ["", ""])[:3]
        subject = subject.strip()
        if AUTO_MERGE.match(subject):
            continue
        commits.append((sha[:8], subject, [line for line in body.splitlines() if line.strip()]))
    return commits


def resolves(ref):
    """Whether a git ref names an object in this checkout; a depth-1 checkout has only the commit it fetched.

    `^{object}` is what makes the question mean what it says: `git rev-parse --verify <40 hex>` answers a
    well-formed sha that no object backs (measured here: it prints the string and exits 0), so without the
    suffix a baseline copied out of another history looks resolvable, range_spec keeps it, and `git log`
    then dies with `Invalid revision range` - which is how a green tree was reported as a failed gate on
    every release after 2026-12-05, by the check whose own input file was the defect.
    """
    return subprocess.run(["git", "-C", REPO, "rev-parse", "--verify", "--quiet", "%s^{object}" % ref],
                          capture_output=True).returncode == 0


def range_spec(args):
    """The range to lint, degraded rather than aborted when the base ref is not in the checkout.

    CI checks out the pull request head at depth 1, so `origin/main` is not a local ref there and the
    default range exits 2 without reading a single subject; the same script run in the private checkout
    does have it. Falling back to the first base that exists, then to the checked-out commit, keeps one
    command working in both places instead of needing a CI-only flag.
    """
    if args.all:
        return "HEAD"
    base = args.range.split("..")[0] if ".." in args.range else args.range
    if ".." not in args.range or resolves(base):
        return args.range
    for alt in ("origin/main", "main"):
        if resolves(alt):
            print("commit-lint: %s is not a ref in this checkout, using %s..HEAD" % (base, alt))
            return "%s..HEAD" % alt
    print("commit-lint: no base ref in this checkout, linting HEAD")
    return "HEAD"


def print_composed(composed, given):
    """Print what --compose produced, or why the message cannot be composed (exit 1).

    Composing and then re-checking the result is the contract: the caller gets either a message it can
    commit, or the findings that survive the repair and a non-zero status. Committing a composed message
    that still breaks a rule - a first-person subject, which no rewrite fixes without new words - would
    move the failure from the gate to a louder place.
    """
    if not composed:
        print("commit-lint: --compose has nothing to compose: the message is empty")
        return 1
    subject, _, rest = composed.partition("\n")
    subject = subject.strip()
    if AUTO_MERGE.match(subject) or subject.startswith("Revert "):
        print(composed)  # git wrote it; linting it proves nothing (see the same skip in the check)
        return 0
    problems = findings(subject, [line for line in rest.splitlines() if line.strip()])
    if not problems:
        print(composed)
        return 0
    print("commit-lint: cannot compose a message from %r" % given.split("\n")[0].strip()[:SUBJECT_LIMIT])
    for problem in problems:
        print("commit-lint: %s" % problem)
    print_rules()
    return 1


def findings(subject, body):
    """Every rule one commit breaks."""
    problems = []
    if len(subject) > SUBJECT_LIMIT:
        problems.append("subject is %d characters (limit %d)" % (len(subject), SUBJECT_LIMIT))
    for pattern, why in SMELLS:
        if pattern.search(subject):
            problems.append("subject: %s" % why)
    if body and not subject:
        problems.append("empty subject")
    for line in body:
        if len(line) > BODY_LIMIT:
            problems.append("body line is %d characters (limit %d)" % (len(line), BODY_LIMIT))
            break
    return problems


def compose(message, prefix=DEFAULT_PREFIX):
    """The message `message` should have been written as, keeping the author's words.

    A linter that can also say how to fix it is what bin/publish-public.sh needs: it commits a caller's
    --message verbatim, so every caller that passes a sentence gets a subject the gate refuses
    (friction-49). Asking this file is the alternative to copying the width and the prefix rules into
    bash, where the second copy drifts from the first the way publish-if-drift.sh's title count drifted
    from the diff it described (friction-59).

    The words are kept, the shape is corrected: a missing prefix is added, a trailing period dropped, a
    subject over SUBJECT_LIMIT folded with the overflow moved into the body, and body lines over
    BODY_LIMIT re-wrapped. What cannot be repaired without rewording - a subject in the first person -
    is still reported by `findings` on the result, so a caller can refuse it instead of committing it.
    """
    text = message.replace("\r\n", "\n").strip("\n").rstrip()
    if not text.strip():
        return ""
    lines = text.split("\n")
    subject, body = lines[0].strip(), [line.rstrip() for line in lines[1:]]
    while body and not body[0]:
        body.pop(0)  # the blank line that separates subject from body is added, not kept
    if not (AUTO_MERGE.match(subject) or subject.startswith("Revert ")):
        subject = subject.rstrip(".") if len(subject) > 1 else subject
        if not SUBJECT.match(subject):
            subject = "%s: %s" % (prefix, subject) if prefix else subject
        if len(subject) > SUBJECT_LIMIT:
            # Fold the subject at the width the rule allows. The words that do not fit are not lost:
            # they become the start of the body, which is where a subject needing two lines belongs.
            wrapped = textwrap.wrap(subject, width=SUBJECT_LIMIT, break_long_words=False) or [subject]
            subject, body = wrapped[0], wrapped[1:] + body
        body = [written for line in body
                for written in (textwrap.wrap(line, width=BODY_LIMIT, break_long_words=False)
                                if len(line) > BODY_LIMIT else [line])]
    return "\n".join([subject] + ([""] + body if body else []))


def read_message(path):
    """The message text: the file at `path`, or stdin when the path is `-`.

    `-` exists because a shell caller holding the message in a variable should not have to write a file
    to ask a question about it; bin/publish-public.sh is that caller.
    """
    if path == "-":
        return sys.stdin.read()
    with open(path) as handle:
        return handle.read()


BASELINE = os.path.join(REPO, ".commit-lint-baseline")


def baseline_range():
    """The range from the recorded baseline to HEAD, so a rule added today does not condemn yesterday.

    History written before the rule was enforced stays as it is - rewriting another session's commits to
    satisfy a linter is a worse act than living with four narrative subjects. The file holds one sha: the
    newest commit at the moment the rule was tightened. A sha this repository cannot name is not a
    baseline, it is a copy from another history (the exporter ships it verbatim), so the widest nameable
    range is used instead, and `HEAD..HEAD` - always valid, always empty - is the last resort.
    """
    try:
        with open(BASELINE) as handle:
            sha = handle.read().strip()
    except OSError:
        sha = ""
    if not sha:
        return "origin/main..HEAD"
    if resolves(sha):
        return "%s..HEAD" % sha
    for fallback in ("origin/main", "HEAD~1", "HEAD"):
        if resolves(fallback):
            return "%s..HEAD" % fallback
    return "HEAD..HEAD"


def main(argv=None):
    """Check the range and print what breaks."""
    parser = argparse.ArgumentParser(description="Lint commit messages",
                                     formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog=rules_text())
    parser.add_argument("--rules", action="store_true",
                        help="print the rules this file enforces and exit 0 - the same block a refusal "
                             "prints, and it works without a git checkout (friction-65)")
    parser.add_argument("--range", default=None,
                        help="git range to check (default: from the recorded baseline)")
    parser.add_argument("--all", action="store_true", help="check every commit, not just a range")
    parser.add_argument("--message-file", default=None,
                        help="check one message file (a commit-msg hook passes $1; '-' reads stdin)")
    parser.add_argument("--compose", action="store_true",
                        help="with --message-file, print the message these rules want, and say why the "
                             "one given cannot be used, instead of only listing findings")
    parser.add_argument("--prefix", default=None,
                        help="with --compose, the type(scope) to add when the message has none "
                             "(default: %s; pass '' to add no prefix)" % DEFAULT_PREFIX)
    args = parser.parse_args(argv)
    if args.rules:
        # Answered before the range is resolved: the rules are constants, so asking what the gate wants
        # never depends on whether this checkout can resolve a git ref.
        print(rules_text())
        return 0
    if args.message_file is None and args.compose:
        # --compose without --message-file still has to get the text from somewhere: read stdin rather
        # than ignoring the flag and falling through to a range lint that composes nothing.
        args.message_file = "-"
    if args.prefix is not None and not args.compose:
        print("commit-lint: --prefix only means something with --compose; ignoring it", file=sys.stderr)
    if args.message_file:
        text = read_message(args.message_file)
        subject, _, rest = text.partition("\n")
        subject = subject.strip()
        if args.compose:
            # An empty --prefix means "add no prefix", which compose() supports; `args.prefix or
            # DEFAULT_PREFIX` turned an explicit "" back into "chore".
            prefix = DEFAULT_PREFIX if args.prefix is None else args.prefix
            return print_composed(compose(text, prefix), text)
        if AUTO_MERGE.match(subject) or subject.startswith("Revert "):
            # git wrote this message, not a person: a merge or a revert. Linting it proves nothing and
            # refusing it blocks a merge that has already been reviewed.
            return 0
        body = [line for line in rest.splitlines() if line.strip()]
        problems = findings(subject, body)
        for problem in problems:
            print("commit-lint: %s" % problem)
        if problems:
            print_rules()
        return 1 if problems else 0
    args.range = args.range or baseline_range()

    commits = log(range_spec(args))
    if not commits:
        print("commit-lint: no commits in %s" % args.range)
        return 0

    failures = 0
    for sha, subject, body in commits:
        problems = findings(subject, body)
        if problems:
            failures += 1
            print("FAIL %s %s" % (sha, subject))
            for problem in problems:
                print("     %s" % problem)
    print("commit-lint: %d commit(s), %d with findings" % (len(commits), failures))
    if failures:
        print_rules()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
