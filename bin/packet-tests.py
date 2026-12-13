#!/usr/bin/env python3
"""Every test file that names a changed path - the friction-35 lookup, turned into a packet product.

Why this is a script and not a line of prose (friction item 125)
----------------------------------------------------------------
The review budget tells a session to run "every test file that names a file the diff changes" and
then documents the command that answers it:

    grep -rl --include='test_*.py' -- "prs-needing-review.py" "$REPO/tests"

That is prose in two worker prompts, so every session re-derives it by hand - and the session that
filed friction item 125 was a *reviewer told to stay inside the packet*, which is exactly the
reviewer who has no reason to run anything. PR #132 names three paths, six test files name those
paths, the packet answered none of them, and the stage 1 reviewer ran two of the six. The one file
that fails on this host was among the four it did not run. Friction-35 is the same cost already
paid once: a fix changed `get()`'s exit code, its own new test passed, and `tests/unit/test_pr_queue.py` -
the file that pins that contract - went red in CI. `tests/unit/test_review_budget.py` pins the
prose and even executes the command it documents, but a pinned prompt is still a prompt: the packet
itself had nowhere to put the answer, so the answer stayed wherever the last session left it.

So the lookup moves out of the prose and into the packet, the way `bin/diff-index.py` (friction
item 123), `bin/upstream-checksums.py` (friction item 9) and `bin/private-commits.py` (friction
item 34) each moved a rule a reviewer used to re-run by hand. `bin/review-packet.sh` now runs this
and writes `tests.txt`; a reviewer that never leaves the packet still gets the list, and the
reviewer that does leave it gets the same answer the documented grep gives.

The rule, stated here because every caller depends on it being one rule
------------------------------------------------------------------------
  * a test belongs to a change when the test's **contents** contain the changed path's **file
    name**: a test holds the string `prs-needing-review.py`, never `bin/prs-needing-review.py`, so
    searching for the path matches nothing and the caller reads that as "untested" (the mistake
    `tests/unit/test_review_budget.py` names as the reason the pattern is pinned there);
  * the search set is every file named `test_*.py` under the tests tree - the same set
    `--include='test_*.py'` selects - and the tests tree is `--tests-dir`, defaulting to
    `<repo>/tests`;
  * a path with no test naming it is printed as `no test file names it` rather than omitted, which
    is friction item 33's rule that "I could not look" and "there is nothing here" are different
    answers from "it is fine", and it is what the review prompt asks for ("say so in the notes
    instead of treating the new test as proof");
  * the repository asked is the private checkout (`--repo`, default `$FLEET_FILTER_REPO`, then this
    script's own repository - the same resolution `bin/review-packet.sh:96` uses). The packet
    describes the published tree; the gate runs the private tests, and the contract that went red in
    friction-35 lives in the private tree, so the private tree is the one worth answering from.

Scope, and what would widen it
------------------------------
Only paths a test can exist for set the exit status: `.py`, `.sh` and `.bash`. A pull request that
changes `docs/EXPLOIT-CORPUS.md` or a rendered policy almost never has a test naming it, and
counting that as the finding would put a warning on every documentation change until reviewers stop
reading them - the same way a check that always warns is a check nobody runs. A `.md`, `.toml`,
`.json` or data path is still listed, with its tests when it has any, and its absence from the
counted set is visible in the file itself. What would change the call: a documented rule that every
shipped document or rendered config has a test naming it - which `bin/export-public.py` comes close
to for `docs/*.md` through `bin/check-doc-links.py`, and would be settled by counting how many
non-code paths in recent pull requests actually had one, not by guessing here.

Usage
-----
    bin/packet-tests.py --packet tmp/review-132                  # writes tmp/review-132/tests.txt
    bin/packet-tests.py --packet tmp/review-132 --out -           # the same report on stdout
    bin/packet-tests.py --paths-file paths.txt --out tests.txt    # a path list, no packet
    bin/packet-tests.py --packet tmp/review-132 --repo /repo --tests-dir /repo/tests

`--packet` reads the pull request's path list out of the packet's own `files.json` (or `files.txt`,
the same two shapes `bin/private-commits.py:255` accepts); `--paths-file` names that list directly,
for a caller holding one without a packet. One of the two is required, and `--out` is required when
there is no packet to derive a destination from.

Exit status is the answer, so a caller reports it instead of guessing it:

    0  the lookup answered, and every code path the pull request changes has a test naming it
    1  the lookup answered, and at least one code path (.py/.sh/.bash) has no test naming it
    2  the lookup could not answer: no path list (or an empty one), an unreadable list, no tests
       tree, or no way to write the report (friction item 33 - an unanswered question is not a pass)
"""

import argparse
import json
import os
import re
import sys

# The file name a test is recognised by. `bin/check.sh` runs `tests/unit/test_*.py` and
# `tests/security/test_*.py`, and the documented lookup is `--include='test_*.py'`; a test named
# anything else is invisible to the gate too, so being invisible here is consistent, not a gap.
TEST_FILE = re.compile(r"^test_.*\.py$")

# The path extensions a test can exist *for*. A path outside this set is listed but never makes the
# exit status, for the reason given in the docstring's scope section.
CODE_SUFFIXES = (".py", ".sh", ".bash")

EXIT_OK, EXIT_UNTESTED, EXIT_CANNOT_ANSWER = 0, 1, 2

# The command a reviewer can run to reproduce one line of this file, spelled the way
# tests/unit/test_review_budget.py spells it. `--repo`/`--tests-dir` fill the two blanks.
LOOKUP_COMMAND = 'grep -rl --include=\'test_*.py\' -- "{name}" "{tests_dir}"'


def repo_default():
    """The checkout to search, the way every sibling script resolves it: $FLEET_FILTER_REPO, then ours."""
    return os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_paths(spec):
    """The changed paths to look up, from `files.json` or `files.txt`, whichever `spec` holds.

    Both shapes are accepted because the packet holds both and the caller should not have to know
    which: a JSON list of the API's file objects (or plain strings) when the file starts with `[`,
    otherwise one path per line, which is how `files.txt` spells a path - as the last field of
    `<+n> <-n>  <path>`. Same rule as `bin/private-commits.py:255`, same reason: a second copy of the
    reader is how friction item 12 shipped a printed value and a computed value that disagreed.
    """
    with open(spec) as handle:
        text = handle.read()
    if text.lstrip().startswith("["):
        entries = json.loads(text)
        return [entry["filename"] if isinstance(entry, dict) else str(entry) for entry in entries]
    return [line.split()[-1] for line in text.splitlines()
            if line.strip() and not line.startswith("#")]


def paths_from(packet):
    """The path list inside a packet directory, preferring files.json and falling back to files.txt.

    `files.json` is the API's own list; `files.txt` is the same list formatted for a human. Preferring
    the JSON one means a path containing a space is read correctly, and falling back means a packet
    built before that file existed still answers.
    """
    for name in ("files.json", "files.txt"):
        candidate = os.path.join(packet, name)
        if os.path.isfile(candidate):
            return read_paths(candidate), candidate
    raise IOError("no files.json or files.txt in %s" % packet)


def relative_root(repo, tests_dir):
    """What to call a test file: the repo when the tests tree is inside it, the tree's parent otherwise.

    `tests/unit/test_pr_queue.py` is the name `bin/check.sh`, the documented grep (run from the repo,
    as `tests/unit/test_review_budget.py:41` runs it) and a reviewer all use, and a report that printed
    `/tmp/x/tests/unit/test_foo.py` could not be compared with any of them. A `--tests-dir` outside
    `--repo` still keeps the `tests/...` shape by taking the tree's own parent as the root.
    """
    repo_root = os.path.abspath(repo)
    tree = os.path.abspath(tests_dir)
    if tree.startswith(repo_root + os.sep):
        return repo_root
    return os.path.dirname(tree)


def test_files(tests_dir, repo=""):
    """Every `test_*.py` under `tests_dir`, as (relative path, content) pairs, sorted.

    The whole tree is read once and then searched for every changed path, which is what makes the file
    answer for all the paths in a pull request with one read instead of one grep per path. Content is
    read with `errors="replace"` for the reason `bin/review-packet.sh`'s `blob()` gives: a file that is
    not valid UTF-8 must not abort the answer, and a test's bytes are only ever searched, never parsed.
    """
    root = relative_root(repo, tests_dir)
    found = []
    for directory, subdirectories, file_names in os.walk(tests_dir):
        subdirectories[:] = [d for d in subdirectories if d not in ("__pycache__", ".git")]
        for file_name in file_names:
            if not TEST_FILE.match(file_name):
                continue
            path = os.path.join(directory, file_name)
            try:
                with open(path, errors="replace") as handle:
                    content = handle.read()
            except OSError:
                continue
            found.append((os.path.relpath(path, root), content))
    return sorted(found)


def lookup(paths, files):
    """[(changed path, [test paths that name it]), ...] - the whole friction-35 rule in one function.

    A test is matched on the changed path's *basename*, never on its directory: `tests/unit/test_pr_queue.py`
    contains `prs-needing-review.py`, and it contains it in a form that also matches
    `controller/prs-needing-review.py`, which is the documented behaviour of the grep this replaces
    (two changed paths sharing a basename share their tests, and the file shows both).
    """
    rows = []
    for path in paths:
        name = os.path.basename(path.rstrip("/"))
        rows.append((path, sorted(rel for rel, content in files if name and name in content)))
    return rows


def counts_of(rows):
    """{'paths': n, 'code_paths': n, 'code_without_test': n, 'test_files': distinct test count}.

    `code_paths` and `code_without_test` are the pair that decides the exit status, and both are
    printed even when the second is zero, so "3 of 3 code paths have a test" and "0 of 0" stay
    distinguishable in the file rather than inferred from the absence of a line.
    """
    tests = {test for _, found in rows for test in found}
    code = [(path, found) for path, found in rows if path.endswith(CODE_SUFFIXES)]
    return {"paths": len(rows), "code_paths": len(code),
            "code_without_test": sum(1 for _, found in code if not found),
            "test_files": len(tests)}


def render(rows, files, repo, tests_dir, source):
    """tests.txt as (text, counts): the rule at the top, then one section per changed path.

    The header repeats the command the prose used to ask a session to run, with the blanks filled in,
    so the file can be checked by running it - the standard `tests/unit/test_review_budget.py` holds
    itself to ("a wrong pattern exits 1 and says nothing"), now applied to the product instead of the
    prompt.
    """
    counts = counts_of(rows)
    lines = [
        "# tests to run for the paths this pull request changes (friction item 125)",
        "# the rule (friction item 35): every test file that names a changed path, not the one the",
        "# change added - a fix inherits the tests of every file it touches, not only its own",
        "# the lookup is by file *name*, never by path: a test holds \"prs-needing-review.py\", not",
        "# \"bin/prs-needing-review.py\", so one path's answer is:",
        "#   " + LOOKUP_COMMAND.format(name="<name>", tests_dir=tests_dir),
        "# repo: %s" % repo,
        "# paths looked up: %d (from %s)" % (counts["paths"], source),
        "# test files searched: %d test_*.py file(s) under %s" % (len(files), tests_dir),
        "# summary: %d test file(s) to run, %d of %d code path(s) with no test naming them"
        % (counts["test_files"], counts["code_without_test"], counts["code_paths"]),
        "#",
    ]
    for path, found in rows:
        lines.append("== %s" % path)
        lines.extend("  %s" % test for test in found)
        if not found:
            lines.append("  (no test file names it)")
    return "\n".join(lines) + "\n", counts


def build(packet, repo, paths_file="", tests_dir=""):
    """(text, counts) for one packet - or one `--paths-file` - answered from `repo`'s tests tree.

    Raises OSError for every case where there is no answer to write: a missing path list, one that names
    no paths, a tests tree that does not exist, an unreadable list. The caller turns those into exit 2,
    which is the difference between "nothing names this file" and "I could not look" (friction item 33).
    """
    if paths_file:
        paths, source = read_paths(paths_file), paths_file
    else:
        paths, source = paths_from(packet)
    if not paths:
        raise IOError("the path list %s names no paths" % source)
    tests_dir = tests_dir or os.path.join(repo, "tests")
    if not os.path.isdir(tests_dir):
        raise IOError("no tests tree at %s" % tests_dir)
    files = test_files(tests_dir, repo)
    if not files:
        raise IOError("no test_*.py files under %s" % tests_dir)
    return render(lookup(paths, files), files, repo, tests_dir, source)


def build_parser():
    """The command line: a packet (or a path list), a repo, a tests tree, and a destination."""
    parser = argparse.ArgumentParser(
        description="Every test file that names a path a pull request changes (friction item 125)")
    parser.add_argument("--packet", default="", help="the review packet directory to read paths from")
    parser.add_argument("--paths-file", default="",
                        help="a path list to use instead of a packet's (files.json or files.txt shape)")
    parser.add_argument("--repo", default=repo_default(),
                        help="the checkout whose tests tree answers the lookup")
    parser.add_argument("--tests-dir", default="", help="the tests tree to search (default <repo>/tests)")
    parser.add_argument("--out", default="",
                        help="file to write (default <packet>/tests.txt; - is stdout)")
    return parser


def exit_status(counts):
    """0 when every code path has a test, 1 when one of them does not.

    Only `.py`, `.sh` and `.bash` paths count here; the docstring's scope section says why, and
    `tests.txt` states the same numbers for every path, counted and uncounted, so nothing is hidden.
    """
    return EXIT_OK if counts["code_without_test"] == 0 else EXIT_UNTESTED


def main(argv=None):
    """CLI: answer the lookup, write it, and exit with the answer (0/1/2)."""
    args = build_parser().parse_args(argv)
    if not args.packet and not args.paths_file:
        sys.stderr.write("packet-tests: needs --packet DIR or --paths-file FILE\n")
        return EXIT_CANNOT_ANSWER
    if not args.out and not args.packet:
        sys.stderr.write("packet-tests: --out is required when there is no --packet to derive it from\n")
        return EXIT_CANNOT_ANSWER
    try:
        text, counts = build(args.packet, args.repo, args.paths_file, args.tests_dir)
    except (OSError, ValueError) as error:
        sys.stderr.write("packet-tests: cannot answer: %s\n" % error)
        return EXIT_CANNOT_ANSWER
    if args.out == "-":
        sys.stdout.write(text)
    else:
        destination = args.out or os.path.join(args.packet, "tests.txt")
        try:
            with open(destination, "w") as handle:
                handle.write(text)
        except OSError as error:
            sys.stderr.write("packet-tests: cannot write %s: %s\n" % (destination, error))
            return EXIT_CANNOT_ANSWER
        print("packet-tests: wrote %s (%d path(s), %d test file(s), %d code path(s) with no test)"
              % (destination, counts["paths"], counts["test_files"], counts["code_without_test"]))
    return exit_status(counts)


if __name__ == "__main__":
    sys.exit(main())
