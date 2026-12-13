#!/usr/bin/env python3
"""Tests for `bin/packet-tests.py` - which tests a change is required to run, answered from the tree.

Why this suite exists
---------------------
Friction item 125: the review packet had no test lookup, so the friction-35 rule ("run every test file
that names a changed path") was re-derived from prose by every session - and skipped by the reviewer it
was written for, a stage 1 reviewer told to stay inside the packet. PR #132 changes three paths; six
test files name them; the reviewer ran two, and the one that fails on this host was not one of the two.
`bin/review-packet.sh` now writes `tests.txt`, and `tests/unit/test_review_packet.py` checks the packet
half (the header documents the file, the skill names it, and the live packet holds it) - but that suite
can only ask about a packet it can build, which for everything but the diff needs a pull request. This
suite pins the rule itself on a throwaway checkout, the way `tests/unit/test_diff_index.py` pins
`bin/diff-index.py`: a module rule with no pull request in front of it, so it cannot report green by
running nothing (friction item 46).

What is pinned
--------------
* `lookup()` - a test is found by the changed path's **basename**, never by its path, which is the exact
  mistake friction-35 recorded (`test_pr_queue.py` holds `prs-needing-review.py`, not
  `bin/prs-needing-review.py`); two changed paths that share a basename share their tests;
* `read_paths()` / `paths_from()` - both shapes the packet holds (files.json as the API's list, files.txt
  as the formatted list) give the same paths, and the answer matches the documented
  `grep -rl --include='test_*.py'` command run for real, so the file cannot drift from the command it
  replaces;
* `render()` - every changed path gets a section, a path with no test says so in words instead of going
  missing, the header states the rule and fills the command's blanks, and the summary counts are the
  sections' own counts;
* the command line - every invocation the module documents is actually run: `--packet` (the
  `<packet>/tests.txt` default), `--packet ... --out -`, and `--paths-file ... --tests-dir ... --out ...`,
  plus the `--paths-file` form with no `--out` to derive one from; the three exit codes (0 every code
  path tested, 1 a code path with none, 2 no answer - a missing list, an empty list, a missing tests
  tree, and no list named at all), including the scope call that a document with no test is listed but
  does not set the status;
* that `bin/review-packet.sh` actually runs this script for the packet it documents (friction item 12: a
  documented behaviour and an unimplemented one are two different things).
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "packet-tests.py")

SPEC = importlib.util.spec_from_file_location("packet_tests", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def scratch():
    """A throwaway directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def write(path, text):
    """Write `text` to `path`, creating parent directories; return the path."""
    os.makedirs(os.path.dirname(path) or path, exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
    return path


def fake_checkout(root, tests, paths):
    """A checkout at `root` holding `tests` ({path under tests/: content}) and a packet listing `paths`.

    The tests are written under `tests/` because that is the tree both the documented grep and the
    default `--tests-dir` search. Returns (root, packet).
    """
    for relative, content in sorted(tests.items()):
        write(os.path.join(root, "tests", relative), content)
    packet = os.path.join(root, "packet")
    write(os.path.join(packet, "files.json"),
          json.dumps([{"filename": name} for name in sorted(paths)]))
    return root, packet


def run(*args):
    """Run the script with `args` on this interpreter; return (exit status, stdout, stderr)."""
    done = subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True)
    return done.returncode, done.stdout, done.stderr


def read(path):
    """The content of a file, for assertions about what was written."""
    with open(path) as handle:
        return handle.read()


def sections(text):
    """tests.txt as {changed path: [test paths]}, the way the file spells them (`== path`, then rows)."""
    found, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            found[current] = []
        elif current is not None and line.startswith("  ") and not line.startswith("  ("):
            found[current].append(line.strip())
    return found


class TheLookupIsByNameNotByPath(unittest.TestCase):
    """friction-35's mistake, asserted directly: a test names a file, not a path."""

    def setUp(self):
        """A checkout whose one test mentions a script by name only, in a directory nobody would guess."""
        self.root = scratch()
        write(os.path.join(self.root, "tests/unit/test_pr_queue.py"),
              '"""Queue."""\nSCRIPT = "prs-needing-review.py"\n')

    def test_a_test_naming_the_file_is_found_for_a_path_in_another_directory(self):
        """The bug class: searching for `bin/prs-needing-review.py` matches nothing and reads as untested."""
        files = MODULE.test_files(os.path.join(self.root, "tests"), self.root)
        rows = dict(MODULE.lookup(["controller/prs-needing-review.py"], files))
        self.assertEqual(["tests/unit/test_pr_queue.py"], rows["controller/prs-needing-review.py"],
                         "a test that holds the file name was not found for a path in another directory")

    def test_the_answer_matches_the_command_the_prose_documents(self):
        """Run the documented grep for real; the module's row for that path has to be its output.

        `tests/unit/test_review_budget.py` pins the command for `prs-needing-review.py`; this pins that
        `bin/packet-tests.py` answers the same question the same way, which is the only thing standing
        between this file and a second, slightly-different rule nobody noticed.
        """
        root, packet = fake_checkout(scratch(),
                                     {"unit/test_pr_queue.py": 'SCRIPT = "prs-needing-review.py"\n',
                                      "unit/test_other.py": "x = 1\n"},
                                     ["bin/prs-needing-review.py"])
        status, stdout, _ = run("--packet", packet, "--repo", root, "--out", "-")
        grepped = subprocess.run(["grep", "-rl", "--include=test_*.py", "--", "prs-needing-review.py",
                                  os.path.join(root, "tests")], capture_output=True, text=True)
        self.assertEqual(0, grepped.returncode, "the documented grep finds nothing in this fixture")
        from_grep = sorted(os.path.relpath(line, root) for line in grepped.stdout.split())
        self.assertEqual(0, status, "the lookup for a tested path should exit 0")
        self.assertEqual(from_grep, sections(stdout)["bin/prs-needing-review.py"],
                         "the module and the grep it replaces give different answers")

    def test_two_changed_paths_sharing_a_basename_share_their_tests(self):
        """A consequence of matching on the name: both paths report the one test, and both are listed."""
        files = MODULE.test_files(os.path.join(self.root, "tests"), self.root)
        rows = MODULE.lookup(["bin/prs-needing-review.py", "controller/prs-needing-review.py"], files)
        self.assertEqual([("bin/prs-needing-review.py", ["tests/unit/test_pr_queue.py"]),
                          ("controller/prs-needing-review.py", ["tests/unit/test_pr_queue.py"])],
                         [(path, found) for path, found in rows])

    def test_a_test_file_is_only_ever_read_from_the_tests_tree(self):
        """`--include='test_*.py'` is the search set; a module named anything else cannot be an answer."""
        write(os.path.join(self.root, "tests/unit/helper.py"), 'X = "prs-needing-review.py"\n')
        names = [relative for relative, _ in MODULE.test_files(os.path.join(self.root, "tests"),
                                                               self.root)]
        self.assertEqual(["tests/unit/test_pr_queue.py"], names,
                         "a file the gate never runs was pulled into the answer")


class ThePathListIsReadBothWays(unittest.TestCase):
    """files.json and files.txt are the packet's two copies of the changed set; both are accepted."""

    def setUp(self):
        """One checkout with one test and one changed path, written as both files."""
        self.root = scratch()
        write(os.path.join(self.root, "tests/unit/test_commit_lint.py"), 'X = "commit-lint.py"\n')
        self.json_paths = write(os.path.join(self.root, "files.json"),
                                json.dumps([{"filename": "bin/commit-lint.py", "additions": 1}]))
        self.txt_paths = write(os.path.join(self.root, "files.txt"), "1 1  bin/commit-lint.py\n")

    def test_files_json_is_read_as_the_api_writes_it(self):
        """The JSON list of file objects, the packet's own list."""
        self.assertEqual(["bin/commit-lint.py"], MODULE.read_paths(self.json_paths))

    def test_files_txt_is_read_as_the_formatted_list(self):
        """`<+n> <-n>  <path>`, whose path is the last field, is the same answer."""
        self.assertEqual(["bin/commit-lint.py"], MODULE.read_paths(self.txt_paths))

    def test_a_packet_directory_prefers_files_json_and_falls_back_to_files_txt(self):
        """`--packet` finds the list without the caller knowing which shape the packet holds."""
        self.assertEqual((["bin/commit-lint.py"], self.json_paths), MODULE.paths_from(self.root))
        os.remove(self.json_paths)
        self.assertEqual((["bin/commit-lint.py"], self.txt_paths), MODULE.paths_from(self.root))

    def test_a_directory_with_neither_list_cannot_answer(self):
        """An empty packet raises, which main() turns into exit 2, not into an empty report."""
        empty = os.path.join(scratch(), "packet")
        os.makedirs(empty)
        with self.assertRaises(IOError):
            MODULE.paths_from(empty)


class TheReportSaysWhatItFound(unittest.TestCase):
    """tests.txt's shape: a header stating the rule, then one section per changed path."""

    def setUp(self):
        """A checkout with two tests and three changed paths, one of them untested and one a document."""
        self.root, self.packet = fake_checkout(
            scratch(),
            {"unit/test_a.py": 'X = "one.py"\n', "unit/test_b.py": 'Y = "one.py"\n'},
            ["bin/one.py", "bin/two.py", "docs/notes.md"])
        self.text = MODULE.build(self.packet, self.root)[0]

    def test_every_changed_path_gets_a_section(self):
        """A path missing from the file is the defect this whole friction item is about."""
        self.assertEqual(["bin/one.py", "bin/two.py", "docs/notes.md"], sorted(sections(self.text)))

    def test_a_path_with_no_test_says_so_instead_of_going_missing(self):
        """friction item 33: "nothing here" is an answer, and silence is not the same answer."""
        self.assertEqual([], sections(self.text)["bin/two.py"])
        self.assertIn("== bin/two.py\n  (no test file names it)", self.text)
        self.assertIn("== docs/notes.md\n  (no test file names it)", self.text)

    def test_the_header_fills_in_the_command_a_reviewer_would_otherwise_run(self):
        """The file states the rule and the lookup with its blanks filled, so it can be checked by running."""
        header = "\n".join(line for line in self.text.splitlines() if line.startswith("#"))
        self.assertIn("friction item 125", header)
        self.assertIn("friction item 35", header)
        self.assertIn('grep -rl --include=\'test_*.py\' -- "<name>" "%s/tests"' % self.root, header)
        self.assertIn("paths looked up: 3", header)

    def test_the_summary_counts_are_the_sections_own_counts(self):
        """The counts line is the actionable answer, so it is checked against the body it summarises."""
        rendered = [line for line in self.text.splitlines() if line.startswith("# summary:")]
        self.assertEqual(1, len(rendered), "tests.txt states its summary more than once")
        counts = MODULE.counts_of(MODULE.lookup(["bin/one.py", "bin/two.py", "docs/notes.md"],
                                                 MODULE.test_files(os.path.join(self.root, "tests"),
                                                                   self.root)))
        self.assertEqual({"paths": 3, "code_paths": 2, "code_without_test": 1, "test_files": 2}, counts)
        self.assertIn("# summary: %d test file(s) to run, %d of %d code path(s) with no test naming them"
                      % (counts["test_files"], counts["code_without_test"], counts["code_paths"]),
                      self.text)


class TheExitStatusIsTheAnswer(unittest.TestCase):
    """0 every code path tested, 1 a code path with none, 2 no answer - and nothing else."""

    def test_zero_when_every_code_path_has_a_test(self):
        """A two-path change with one test naming both exits 0 and writes <packet>/tests.txt."""
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": 'X = "one.py" "two.sh"\n'},
                                     ["bin/one.py", "scripts/two.sh"])
        status, stdout, _ = run("--packet", packet, "--repo", root)
        self.assertEqual(0, status)
        self.assertIn("wrote %s" % os.path.join(packet, "tests.txt"), stdout,
                      "a run that wrote the report did not say where")
        self.assertTrue(os.path.isfile(os.path.join(packet, "tests.txt")),
                        "the default destination is <packet>/tests.txt and nothing was written there")

    def test_one_names_the_untested_code_path_without_losing_the_report(self):
        """Exit 1 still writes the file; the finding and the artefact are not alternatives."""
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": 'X = "one.py"\n'},
                                     ["bin/one.py", "bin/x.py"])
        status, _, _ = run("--packet", packet, "--repo", root)
        self.assertEqual(1, status, "an untested .py must not read as a pass")
        self.assertIn("== bin/x.py", read(os.path.join(packet, "tests.txt")))

    def test_a_document_with_no_test_is_listed_but_does_not_set_the_status(self):
        """The scope call: documents are listed, and only .py/.sh/.bash paths can make the run report 1."""
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": "x = 1\n"}, ["docs/README.md"])
        status, _, _ = run("--packet", packet, "--repo", root)
        self.assertEqual(0, status, "a documentation change is not the finding this gate exists for")
        self.assertIn("== docs/README.md", read(os.path.join(packet, "tests.txt")))

    def test_two_when_the_tests_tree_is_not_there(self):
        """No tests tree is "could not answer"; writing nothing and exiting 2 is the honest half."""
        root = scratch()
        packet = os.path.join(root, "packet")
        write(os.path.join(packet, "files.json"), json.dumps([{"filename": "bin/x.py"}]))
        status, _, stderr = run("--packet", packet, "--repo", root)
        self.assertEqual(2, status, "a missing tests tree did not exit 2: %s" % stderr.strip())
        self.assertFalse(os.path.isfile(os.path.join(packet, "tests.txt")),
                         "a run that could not answer still wrote a report")

    def test_two_when_the_caller_names_neither_a_packet_nor_a_path_list(self):
        """With no packet and no path list there is nothing to report on, so it must not guess a home.

        A tool that picks a destination from the caller's silence writes a report nobody asked for into
        whichever directory happens to be at hand - which in a shared checkout is a file another lane
        then has to explain. Exit 2 is the documented answer for "the question was not answerable".
        """
        status, _, _ = run("--repo", ROOT)
        self.assertEqual(2, status)

    def test_out_dash_answers_on_stdout_without_writing_a_file(self):
        """`--out -` is the reviewer's form and the test's form; it must not create a file."""
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": 'X = "one.py"\n'}, ["bin/one.py"])
        status, stdout, _ = run("--packet", packet, "--repo", root, "--out", "-")
        self.assertEqual(0, status)
        self.assertIn("== bin/one.py", stdout)
        self.assertFalse(os.path.isfile(os.path.join(packet, "tests.txt")),
                         "--out - still wrote the packet file")

    def test_paths_file_with_an_explicit_tests_dir_and_out_is_the_other_invocation(self):
        """`--paths-file` (with `--tests-dir` and `--out`) answers the same lookup without a packet.

        It is the second documented invocation and the one for a caller holding a path list with no
        packet; without a test it is a documented command line nobody runs and anything could be behind it.
        """
        root = scratch()
        write(os.path.join(root, "tests/unit/test_a.py"), 'X = "one.py"\n')
        paths = write(os.path.join(root, "paths.txt"), "1 0  bin/one.py\n")
        out = write(os.path.join(root, "report.txt"), "placeholder")
        status, _, stderr = run("--paths-file", paths, "--repo", root,
                                "--tests-dir", os.path.join(root, "tests"), "--out", out)
        self.assertEqual(0, status, "--paths-file could not answer: %s" % stderr.strip())
        self.assertIn("== bin/one.py", read(out))

    def test_two_when_paths_file_is_named_but_no_destination_can_be_derived(self):
        """The second guard in `main()`: no `--packet` to default `--out` to, and no `--out` given.

        `--repo` alone used to satisfy the first guard, so this is the branch the rest of the suite never
        reached; guessing a destination here would drop a report into the caller's cwd.
        """
        paths = write(os.path.join(scratch(), "paths.txt"), "1 0  bin/one.py\n")
        status, _, stderr = run("--paths-file", paths, "--repo", ROOT)
        self.assertEqual(2, status, "--paths-file without --out did not refuse: %s" % stderr.strip())
        self.assertIn("--out is required", stderr)

    def test_two_when_the_path_list_is_empty_rather_than_missing(self):
        """A `files.json` of `[]` names nothing to look up: exit 2, not a vacuous 0.

        `code_without_test` is 0 when there are no code paths, so without the guard an empty list exits
        "every code path has a test" - friction item 33's "I could not look" dressed up as "it is fine".
        """
        root = scratch()
        write(os.path.join(root, "tests/unit/test_a.py"), "x = 1\n")
        packet = os.path.join(root, "packet")
        write(os.path.join(packet, "files.json"), "[]")
        status, _, stderr = run("--packet", packet, "--repo", root)
        self.assertEqual(2, status, "an empty path list read as a pass: %s" % stderr.strip())
        self.assertFalse(os.path.isfile(os.path.join(packet, "tests.txt")),
                         "a run that could not answer still wrote a report")


class TheBuilderRunsTheLookupItDocuments(unittest.TestCase):
    """The packet has to call this module, not merely document it (friction item 12's shape)."""

    def test_review_packet_calls_this_script_with_the_packet_it_just_wrote(self):
        """A script that names a module and a script that runs it are two different things."""
        text = read(os.path.join(ROOT, "bin", "review-packet.sh"))
        collapsed = " ".join(text.split())
        self.assertIn('"$REPO/bin/packet-tests.py" --packet "$OUT" --repo "$REPO"', collapsed,
                      "bin/review-packet.sh documents tests.txt without running bin/packet-tests.py")
        self.assertIn('--out "$OUT/tests.txt")', collapsed,
                      "bin/packet-tests.py is run without writing its answer to $OUT/tests.txt")


if __name__ == "__main__":
    unittest.main()
