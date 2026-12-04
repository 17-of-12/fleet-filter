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
"""

import argparse
import os
import re
import subprocess
import sys

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TYPES = ("feat", "fix", "docs", "test", "refactor", "perf", "chore", "security", "build", "ci")
SUBJECT = re.compile(r"^(%s)(\([a-z0-9._/-]+\))?!?: \S" % "|".join(TYPES))
# Subjects git and GitHub write for us. No author chose them, so linting them proves nothing: git's own
# "Merge branch 'x' into y" and GitHub's "Merge <sha> into <sha>".
AUTO_MERGE = re.compile(r"^Merge (branch |remote-tracking branch |pull request |[0-9a-f]{7,40} (into|the) )")
SUBJECT_LIMIT = 72
BODY_LIMIT = 100
# The shapes that make a log harder to read at a glance. Each is a real thing this repository's history
# contains, not a hypothetical.
SMELLS = (
    (re.compile(r"^(?!%s)" % SUBJECT.pattern), "no type(scope): prefix"),
    (re.compile(r"[.]$"), "subject ends with a period"),
    (re.compile(r"^[A-Z]"), "subject starts with a capital"),
    (re.compile(r"\b(I|we|my|our)\b", re.I), "first person"),
    (re.compile(r"[—–]|\bvery\b|\bjust\b|\breally\b|\bsimply\b"), "flowery punctuation or filler"),
)


def log(range_spec):
    """The commits in the range, oldest first, as (sha, subject, body lines).

    Record and field separators are the ASCII ones (0x1e, 0x1f): an empty field is still a field, which a
    NUL-split with a fixed stride is not - the first version read bodies as subjects.
    """
    out = subprocess.run(["git", "-C", REPO, "log", "--reverse", "--no-merges",
                          "--format=%H%x1f%s%x1f%b%x1e", range_spec], capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit("commit-lint: git log %s failed: %s" % (range_spec, out.stderr.strip()[:200]))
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
    """Whether a git ref exists in this checkout; a depth-1 checkout has only the commit it fetched."""
    return subprocess.run(["git", "-C", REPO, "rev-parse", "--verify", "--quiet", ref],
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


def main(argv=None):
    """Check the range and print what breaks."""
    parser = argparse.ArgumentParser(description="Lint commit messages")
    parser.add_argument("--range", default="origin/main..HEAD",
                        help="git range to check (default: what this branch adds)")
    parser.add_argument("--all", action="store_true", help="check every commit, not just a range")
    args = parser.parse_args(argv)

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
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
