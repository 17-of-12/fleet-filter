#!/usr/bin/env python3
# Raw because the counts block below quotes a regular expression, and `\d` in a plain string is an
# invalid escape (ruff W605) rather than the two characters it means to show.
r"""Check commits against Conventional Commits, and keep the subject short enough to read in a log.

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
bin/pr-review-worker.sh's stage 3 recipe produces - stayed refused while `fix(lab #126): ...` passed,
and a review-fix round paid a refusal plus a rewrite to find the spelling this file already allowed
inside brackets. The bare scope now takes the same reference rule, and stage 3 pipes its draft through
`--compose` instead of handing git a subject for the hook to refuse. How many commits carry the shape
that change admitted is `--counts`'s business now; this paragraph stopped keeping its own answer.

friction-118 is the same defect one line later: a count printed without the command under it, so the
answer depends on what you counted. PR #128's justification printed fourteen; the reviewer who measured
the public clone reported eight, the verifier who measured the private history reported thirteen, and
both were right under a rule the file never named - which checkout it had read, and whether a repeated
subject counts once or once per commit. The sentence that read "thirteen ... eight of them published here"
could not be re-measured, and the first attempt to file it was itself refused because the tree had
moved under the repro. So a count in this file is a row of `COUNTS` now, and `counts_text()` prints the
rows beside the command that produced them - generated from the rows `--counts` re-runs, for the reason
rules_text() gives: every second copy of a number is a future disagreement with the first. The rows are
the only counts of history this file states, and they name the ref, the checkout, and both answers:

  the counts bin/commit-lint.py keeps, each beside the command that produced it (friction-118)
  shape:   `^(?:[a-z][a-z0-9._/-]* #\d+|#\d+): \S` - the subjects friction-115 admits
  rule:    name the ref, name the checkout, and say which is counted: commits, or values
  7da9c06   private   13 commits, 13 distinct values  git -C $REPO log 7da9c06 --no-merges --format=%s
  6e0ae0b   private   14 commits, 14 distinct values  git -C $REPO log 6e0ae0b --no-merges --format=%s
  0255fb9   published 8 commits, 8 distinct values  git -C $PUBLISHED_CLONE log 0255fb9 --no-merges --format=%s

The three refs are chosen because git cannot lie about them: 7da9c06 is the commit PR #128 reviewed,
6e0ae0b is the review fix on top of it - and its own subject, `pr-review #128: correct the 14-subject
claim in the friction-115 docs`, is the fourteenth subject the change admits, which is how a correct
count and a correct command still disagreed - and 0255fb9 is that commit's exported copy in the
published repo, the eight the reviewer counted. No row uses `--all` or a moving branch: a number that
changes when somebody else commits is not a measurement either.

friction-158 is that same defect - an answer that changes with the checkout - in the tool's own input.
`bin/check.sh:395` runs this file from the tree its own `$REPO_ROOT` names, while this file answered
"which repository" from `$FLEET_FILTER_REPO`, so in a lane worktree the gate linted the main checkout's
history and never the branch under review: a 74-character subject (9001e6c8) passed, and every lane
after it failed until that checkout raised its baseline past it - which is the workaround a lane cannot
make from inside its own worktree. `--repo` is how a caller says which checkout to lint, and check.sh now
passes the same `$REPO_ROOT` every other step there uses. The variable stays the fallback it was for
bin/install-runtime.sh:60's installed copy (`/usr/local/sbin/fleet-filter-commit-lint`), which has no
tree above it to ask, and it no longer overrides a caller that named one.

friction-169 is the same defect on the half `--repo` could not close, and it was reported by the lane
that had to live with it. The CVE-2026-151056 release ran `bin/check.sh --all` inside its worktree while
`FLEET_FILTER_REPO` still named the primary checkout, so the gate certified the primary checkout's
history instead of the branch it was releasing; `0c60dd30` - 91-character subject, 102-character body
line, both over the limits - went invisible until main was fast-forwarded onto it, and then refused the
release it had already approved. The lane's remedy was the documented one (raise
`.commit-lint-baseline`, precedent `69095652`, shipped as `bb1d85b6`), and `9eb707a3` had already added
the flag - but a flag only answers a caller that speaks. The rule now lives in `resolve_repo` instead of
in one caller's habit: ask the tree this file is standing in, and fall back to the variable only when
there is no tree to ask. The recorded call, and what would reopen it: the tree outranks the environment
whenever the script is inside a checkout, which is the only reading in which a worktree's linter can
report on its own worktree; a caller that wants the other checkout from inside a checkout has to say so
with `--repo`. An environment that sets `FLEET_FILTER_REPO` to a different repository and still expects
a checkout's own copy to lint that other repository would want the old order back, and the answer there
is the flag, not the variable.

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
from collections import namedtuple


def this_tree():
    """The checkout bin/commit-lint.py is standing in: the directory above bin/, never the cwd."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def is_checkout(path):
    """True when path is a git working tree: a directory holding a `.git` directory or `.git` file.

    Both checkout shapes count. A normal clone has a `.git` directory; a `git worktree` checkout has a
    `.git` *file* pointing at the main checkout's `.git/worktrees/<name>` - which is the case
    friction-169 is about, so a worktree has to count as a tree and not only look like one.
    """
    return bool(path) and os.path.exists(os.path.join(path, ".git"))


def resolve_repo(cli=None):
    """The checkout to lint: the `--repo` a caller gave, else this file's own tree, else the variable.

    Three answers, in this order, and the order is the whole lesson of friction-158 and friction-169.
    A caller that knows what it is gating says so on the command line, and check.sh:408 does. With no
    caller speaking, the file asks the tree it is standing in, because that is the only tree its answer
    can honestly be about: the worktree's copy reports on the worktree, the primary's copy reports on
    the primary. `$FLEET_FILTER_REPO` comes third, and only when this file has no checkout above it to
    ask - the case bin/install-runtime.sh:60 ships, where /usr/local/sbin/fleet-filter-commit-lint is a
    plain copy in a directory that is not a repository and the systemd units set the variable for it.
    The variable used to come second, ahead of a tree that did exist, and that is exactly the shape
    friction-169 reported: a release certified from the primary checkout's history, which never read the
    commits it was releasing.
    """
    if cli:
        return cli
    own = this_tree()
    if is_checkout(own):
        return own
    return os.environ.get("FLEET_FILTER_REPO") or own


def configure(repo=None):
    """Point every checkout this file reads at one answer, and return it.

    Three names are set together on purpose: `log`/`resolves` read REPO, `--counts` reads
    PUBLISHED_CLONE, and `baseline_range` reads BASELINE. Answering `--repo` in one of them - the shape
    of friction-158's fix - would otherwise leave the other two reading the tree the environment named,
    which is the same bug with two thirds of the surface left. One answer, from resolve_repo, is what
    friction-169 asks for: a check whose subject rule reads one checkout and whose baseline reads
    another cannot be re-measured by the person it refuses.
    """
    global REPO, PUBLISHED_CLONE, BASELINE
    REPO = resolve_repo(repo)
    # The exported copy of this tree, under the name bin/publish-if-drift.sh:17 and
    # bin/review-packet.sh:73 give it. A count of "the published tree" has to name which clone it means
    # (friction-118), and this is the only place that answer lives.
    PUBLISHED_CLONE = os.environ.get("FLEET_FILTER_CLONE") or os.path.join(REPO, "tmp", "public-clone")
    BASELINE = os.path.join(REPO, ".commit-lint-baseline")
    return REPO


REPO = configure()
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
# review recipe writes, and the shape the rows in COUNTS below count - while `fix(lab #126): ...` passed
# (friction-115). The rule exists to refuse a subject that is a sentence about the work, and a lowercase
# name plus its ` #123` is not a sentence with or without brackets. The conservative call: extend only
# the reference rule to the bare form - a lowercase name with ` #123`, or a bare `#123` - and nothing
# else, so `CVE-2026-139934:` stays refused for its capital exactly as before, and a space that belongs
# to no reference (`pr-review fixes: x`) stays refused.
BARE_SCOPE = r"(?:[a-z][a-z0-9._/-]*(?: #\d+)?|#\d+)"
SUBJECT = re.compile(r"^(?:(?:%s)(?:%s)?!?|%s): \S"
                     % ("|".join(TYPES), r"\(" + SCOPE + r"\)", BARE_SCOPE))
# The half of BARE_SCOPE that friction-115 added - a name carrying a ` #123` reference, or a bare
# `#123` - kept as a pattern of its own so a count can name what it counted (friction-118). The same
# string is printed as the `shape:` line of counts_text(): a number and the rule behind it are one
# constant, not a sentence that can drift from the code it describes. The `: \S` ending is SUBJECT's
# own: without it the shape counted `pr-review #126: `, a prefix with no subject behind it, which the
# gate refuses - so the count would have included subjects the grammar never admitted.
NEWLY_ADMITTED_115_PATTERN = r"^(?:[a-z][a-z0-9._/-]* #\d+|#\d+): \S"
NEWLY_ADMITTED_115 = re.compile(NEWLY_ADMITTED_115_PATTERN)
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


def resolves(ref, repo=None):
    """Whether a git ref names an object in `repo` (this checkout by default).

    The repo argument exists for `census`: a count names a checkout (see CHECKOUTS) and the question "does
    this ref exist" has to be asked of the checkout the count names, not of whichever one this file lives
    in. The default keeps every existing caller - `range_spec`, `baseline_range`, the tests - asking about
    REPO.

    `^{object}` is what makes the question mean what it says: `git rev-parse --verify <40 hex>` answers a
    well-formed sha that no object backs (measured here: it prints the string and exits 0), so without the
    suffix a baseline copied out of another history looks resolvable, range_spec keeps it, and `git log`
    then dies with `Invalid revision range` - which is how a green tree was reported as a failed gate on
    every release after 2026-12-05, by the check whose own input file was the defect.
    """
    return subprocess.run(["git", "-C", repo or REPO, "rev-parse", "--verify", "--quiet",
                           "%s^{object}" % ref], capture_output=True).returncode == 0


# The two checkouts a count can name, printed as the names the rest of the project uses for them and
# resolved by checkout_path below.
CHECKOUTS = {"private": "$REPO", "published": "$PUBLISHED_CLONE"}


def checkout_path(checkout):
    """The directory a count's checkout names: this repository, or the exported clone beside it."""
    if checkout not in CHECKOUTS:
        # ValueError, not SystemExit(str): sys.exit("message") exits 1, and 1 already means "a commit
        # breaks a rule" here (friction-58). A bad checkout name is a bug in this file, not a verdict.
        raise ValueError("unknown checkout %r" % checkout)
    return REPO if checkout == "private" else PUBLISHED_CLONE


class Count(namedtuple("Count", "ref checkout commits distinct")):
    """One number this file quotes about history, stated with the command that produced it.

    The row is the unit because a number on its own is the defect (friction-118): "14" was correct in
    one checkout and wrong in another, and "commits" was correct for a history and wrong for a count of
    subjects. `command()` prints what `measured()` runs, so quoting a row quotes a runnable command.
    """

    def command(self):
        """The git command whose output this row counts."""
        return "git -C %s log %s --no-merges --format=%%s" % (CHECKOUTS[self.checkout], self.ref)

    def measured(self):
        """Re-run this row's command; (commits, distinct values), or None if it cannot run here."""
        return census(checkout_path(self.checkout), self.ref)


# Every count this file states. Refs are pinned to commits rather than to branches: `--all` and `main`
# move when anybody else commits, and a number that moves under the reader is the second half of
# friction-118 (the first attempt to file it was refused because the tree had moved under the repro).
COUNTS = (
    # The commit PR #128 reviewed - the friction-115 fix, before its own subject existed.
    Count("7da9c06", "private", 13, 13),
    # The review fix itself: its subject is the fourteenth the change admits, the reason "14" and "13"
    # were both reported as the answer to one question.
    Count("6e0ae0b", "private", 14, 14),
    # The same change as published: what the reviewer counting the public clone measured.
    Count("0255fb9", "published", 8, 8),
)


def census(repo, ref):
    """(commits, distinct subject values) whose subject matches NEWLY_ADMITTED_115, or None.

    Two numbers because they answer two questions: how many commits carry the shape, and how many
    distinct subjects. Printing one without naming which is friction-118 in full. Every ref the rows
    cover answers both the same way (13/13, 14/14, 8/8); a linear history rarely repeats a subject,
    and test_commits_and_distinct_values_are_two_answers_not_one builds the case where they part.
    An earlier revision of this docstring quoted "11 commits, 8 values" - a pair no ref in either
    history produces, which is an unrowed count in the file written to end unrowed counts, so it is
    removed rather than corrected. Merge commits are excluded for the reason `log` excludes them -
    git wrote them, nobody authored them.

    None means "this checkout cannot answer", which `--counts` prints as such rather than as a zero: a
    published tree has no tmp/public-clone and a scratch clone has no private shas, and friction-37's
    lesson is that a check which measures nothing must not hand back the number it was asked for.
    """
    if not os.path.isdir(repo) or not resolves(ref, repo):
        return None
    out = subprocess.run(["git", "-C", repo, "log", "--no-merges", "--format=%s", ref],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return None
    matched = [subject.strip() for subject in out.stdout.splitlines()
               if subject.strip() and NEWLY_ADMITTED_115.match(subject.strip())]
    return len(matched), len(set(matched))


def counts_text():
    """The COUNTS rows as text: each number with its command, and the rule the numbers apply."""
    lines = [
        "the counts bin/commit-lint.py keeps, each beside the command that produced it (friction-118)",
        "  shape:   `%s` - the subjects friction-115 admits" % NEWLY_ADMITTED_115_PATTERN,
        "  rule:    name the ref, name the checkout, and say which is counted: commits, or values",
    ]
    for row in COUNTS:
        lines.append("  %-9s %-9s %d commits, %d distinct values  %s"
                     % (row.ref, row.checkout, row.commits, row.distinct, row.command()))
    return "\n".join(lines)


def print_counts():
    """Print COUNTS and re-run every row's command: the `--counts` answer, exit 1 on a stale number.

    Re-running is the point. A number that cannot be checked is the state friction-118 was filed
    against; a number that is printed *and* measured in the same breath fails the run the moment the
    history stops agreeing with the document. A row this checkout cannot answer is reported, not
    failed - see `census`.
    """
    print(counts_text())
    stale = 0
    for row in COUNTS:
        measured = row.measured()
        if measured is None:
            print("commit-lint: %s %s is not measurable from this checkout" % (row.checkout, row.ref))
            continue
        if measured != (row.commits, row.distinct):
            stale += 1
            print("commit-lint: STALE %s %s: recorded %d commits, %d distinct values, measured %d, %d"
                  % (row.checkout, row.ref, row.commits, row.distinct, measured[0], measured[1]))
        else:
            print("commit-lint: %s %s measures %d, %d - as recorded"
                  % (row.checkout, row.ref, measured[0], measured[1]))
    return 1 if stale else 0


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
    parser.add_argument("--repo", default=None,
                        help="the checkout to lint (default: the tree this file is in, else "
                             "$FLEET_FILTER_REPO - see resolve_repo); bin/check.sh passes the root it is "
                             "gating (friction-158, friction-169)")
    parser.add_argument("--rules", action="store_true",
                        help="print the rules this file enforces and exit 0 - the same block a refusal "
                             "prints, and it works without a git checkout (friction-65)")
    parser.add_argument("--counts", action="store_true",
                        help="print every count this file states with the command that produced it, then "
                             "re-run each command and exit 1 on a number history no longer agrees with "
                             "(friction-118)")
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
    # Resolved once, before any branch below: --rules and --counts answer from the same checkout a range
    # lint reads, so `--repo` cannot be honoured by one entry point and ignored by another.
    configure(args.repo or REPO)
    if args.rules:
        # Answered before the range is resolved: the rules are constants, so asking what the gate wants
        # never depends on whether this checkout can resolve a git ref.
        print(rules_text())
        return 0
    if args.counts:
        # Same reason as --rules: the counts are the file's own numbers, and answering with them should
        # not depend on the range the gate happens to lint. Rows this checkout cannot measure are
        # reported and still exit 0 (see print_counts).
        return print_counts()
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
    # An explicit range in the environment, for a caller that knows which commits are its own: the
    # export gate in bin/publish-public.sh runs in the public clone, whose history is the whole
    # published tree, and .commit-lint-baseline names a commit that exists in *both* histories - so
    # the baseline range is the last 174 published commits, subjects written before the rule existed,
    # and the gate refuses a tree CI passes (CI's depth-1 clone cannot resolve the sha and falls back
    # to origin/main..HEAD, which is the branch's own commits). Same answer here, stated rather than
    # inherited from a shallow clone.
    args.range = args.range or os.environ.get("FLEET_FILTER_COMMIT_RANGE") or baseline_range()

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
