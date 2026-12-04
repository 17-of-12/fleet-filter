#!/usr/bin/env python3
"""Enforce operating rule 14: every function states its purpose.

Purpose
-------
A reviewer - human or AI - reviews a function by reading its stated purpose and judging
the code against it. A function with no docstring can be read but not reviewed, so logic
errors survive review. This file turns that idea into a build gate instead of a habit:
if any function in the project loses its docstring, the suite fails and names it.

Two ways to run it, and both have to work
-----------------------------------------
* `python tests/unit/test_docstrings.py` - what `bin/check.sh` does for every interpreter
  it finds. Runs the check over the repository and prints the counts it obtained.
* `pytest tests/unit/test_docstrings.py` - collects the `unittest` cases below.

The first version contained only `main()`, so pytest reported "no tests ran" and the rules
were never themselves asserted: what the rule covered was whatever the script happened to
do. Friction-17 is a session discovering that scope by failing it - a helper function
nested inside a test method needs a docstring - and finding it written down nowhere. The
rules are now stated in CONTRIBUTING.md and asserted here against small snippets, with one
case pinning exactly that surprise.

What it checks
--------------
* Every `def` / `async def` in every covered `.py` file has a docstring, including
  functions nested inside another function or method.
* Every module itself has a module-level docstring (the file's own purpose statement).
* A docstring must carry more than the function's own name, which catches the
  name-only form of compliance (`def now(): "now"`) that states nothing.
* That the directories named in CONTRIBUTING.md are the directories actually scanned, so
  the documented rule and the enforced rule cannot drift apart.

What it deliberately does not check
-----------------------------------
* Wording quality beyond the trivial-name rule - prose review stays human/AI review.
* Shell scripts: they use header comments, not docstrings, so they are out of scope here
  and are covered by their own tests (`test_ingest.py` invokes the shims directly).
* `lab/` and `detector/`: scripts that predate this gate and are not in its declared
  scope. Widening the scope is a change of its own, so this file does not widen it quietly.
"""

import ast
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest

# Directories holding project source. Test files are included on purpose: a test
# function without a docstring does not say which behaviour it is asserting, which is
# exactly the ambiguity this rule exists to remove. CONTRIBUTING.md states this list and
# TheDocumentedScope fails if the document and the code ever disagree.
SOURCE_DIRS = ("controller", "tarpit", "tests", "bin", "web")

# A docstring that is only the function's own name (plus punctuation/whitespace) is
# compliance theatre; require at least a few characters of actual content beyond it.
MIN_CONTENT_BEYOND_NAME = 8

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def find_python_files(root):
    """Yield every .py file under the source directories that actually exist.

    Skips `__pycache__` and anything under `archive/`, because archived scripts are
    frozen history and rewriting them would destroy the record they exist to keep.
    """
    for directory in SOURCE_DIRS:
        path = os.path.join(root, directory)
        if not os.path.isdir(path):
            continue
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = [d for d in dirnames if d != "__pycache__" and d != "archive"]
            for filename in filenames:
                if filename.endswith(".py"):
                    yield os.path.join(dirpath, filename)


def read_repo_file(relative_path, root=REPO_ROOT):
    """Read one tracked file as text, so a test can assert against the real document.

    `root` defaults to the repository this file lives in, which is what every in-tree caller
    wants; the argument exists so `check_repo(root)` reads the tree it is actually scanning
    instead of always reading this one - it used to hardcode `REPO_ROOT` while enumerating
    somewhere else, so any other root was checked by content of the wrong tree.
    """
    with open(os.path.join(root, relative_path), "r") as handle:
        return handle.read()


def functions_in(tree):
    """Every function, method and nested helper a parsed module declares.

    `ast.walk` descends into function bodies, which is why a helper defined inside a test
    method is visible to this rule - the behaviour friction-17 reported as a surprise, now
    pinned by `TheRules.test_a_helper_local_to_a_test_method_needs_a_docstring`.
    """
    return [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]


def check_source(source):
    """Return a list of "line:N message" findings for Python source given as text.

    One parse drives every rule, so the module rule and the function rules cannot disagree
    about what the file contains. All rules live here so they can be asserted against a
    snippet and reused verbatim by `check_file()` and `check_repo()` - a rule fixed here is
    fixed on every path, which is the thing the previous layout could not prove.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:  # an unparseable file cannot be reviewed at all
        return ["line:%d unparseable: %s" % (exc.lineno or 0, exc.msg)]

    findings = []
    if not ast.get_docstring(tree):
        findings.append("line:0 module has no docstring (what does this file exist to do?)")

    for node in functions_in(tree):
        docstring = ast.get_docstring(node)
        if not docstring or not docstring.strip():
            findings.append("line:%d %s() has no docstring" % (node.lineno, node.name))
            continue
        stripped = docstring.strip().strip("\"'").strip()
        if len(stripped) < len(node.name) + MIN_CONTENT_BEYOND_NAME:
            findings.append(
                "line:%d %s() docstring restates only the name: %r"
                % (node.lineno, node.name, docstring.strip())
            )
    return findings


def check_file(path):
    """Return the findings for one file on disk.

    Reads the file and delegates to `check_source()`, so the gate, the tests and any caller
    run one set of rules. Splitting the two is what lets a snippet be tested without
    writing it into the repository first.
    """
    with open(path, "r") as handle:
        return check_source(handle.read())


def count_functions(source):
    """How many functions, methods and nested helpers a source declares (0 if unparseable).

    Reported next to the findings so the gate cannot pass having checked nothing; a file
    that does not parse contributes zero functions and one finding from `check_source()`.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return 0
    return len(functions_in(tree))


def check_repo(root=REPO_ROOT):
    """Return `(files, functions, findings)` for every source this gate covers.

    The single entry point for "run the check", used by `main()` and by the tests, so the
    numbers the script prints are the numbers the suite asserts. Files are read from `root`,
    not from this module's own directory, so another checkout can be checked - pinned by
    `TheRepository.test_check_repo_scans_the_root_it_is_given_and_skips_archive`.
    """
    files = 0
    total_functions = 0
    failures = []
    for path in sorted(find_python_files(root)):
        source = read_repo_file(os.path.relpath(path, root), root)
        files += 1
        total_functions += count_functions(source)
        failures.extend("%s %s" % (os.path.relpath(path, root), finding)
                        for finding in check_source(source))
    return files, total_functions, failures


def main():
    """Run the check across the project and report every finding.

    Exits non-zero with the full list rather than failing on the first one, so a single
    run tells the author everything that is missing in one pass.
    """
    files, total_functions, failures = check_repo()
    if not files:
        sys.stderr.write("no python sources found under %s\n" % REPO_ROOT)
        return 1

    print("files checked: %d   functions checked: %d   findings: %d"
          % (files, total_functions, len(failures)))
    for failure in failures:
        print("  FAIL %s" % failure)
    if failures:
        print("FAIL: operating rule 14 - every function must state its purpose")
        return 1
    print("PASS: every function in the project states its purpose")
    return 0


class TheRules(unittest.TestCase):
    """Each rule the gate applies, asserted on a snippet rather than trusted from the repository.

    Snippets are used instead of real files so a violation can sit on a known line and the
    message can be matched exactly; `TheRepository` covers the real sources.
    """

    def assert_findings(self, source, expected):
        """Assert the exact finding list for a snippet - one extra finding is a failure."""
        self.assertEqual(check_source(source), expected)

    def test_a_module_without_a_docstring_is_a_finding(self):
        """A file that never says what it exists to do cannot be reviewed as a whole."""
        self.assert_findings(
            'def load_config():\n    """Read the settings file from disk."""\n    return {}\n',
            ["line:0 module has no docstring (what does this file exist to do?)"])

    def test_a_function_without_a_docstring_is_named_with_its_line(self):
        """The gate names the function and its line, so the author is not left hunting."""
        self.assert_findings(
            '"""A module with one undocumented function."""\n\n\ndef load_config():\n    return {}\n',
            ["line:4 load_config() has no docstring"])

    def test_an_async_function_is_checked_like_a_sync_one(self):
        """`async def` is a function too; a rule matching only `def` would miss half the code."""
        self.assert_findings(
            '"""A module with an undocumented coroutine."""\n\n\nasync def fetch():\n    return 0\n',
            ["line:4 fetch() has no docstring"])

    def test_a_method_in_a_class_needs_a_docstring(self):
        """Methods are functions; sitting inside a class does not exempt them."""
        self.assert_findings(
            '"""A module with one class."""\n\n\nclass Probe:\n'
            '    """Probe the endpoint."""\n\n'
            '    def run(self):\n        return 0\n',
            ["line:7 run() has no docstring"])

    def test_a_function_nested_inside_another_function_is_checked(self):
        """A helper defined inside a function body is a function, so it states its purpose."""
        self.assert_findings(
            '"""A module with a nested helper."""\n'
            '\n'
            'def outer():\n'
            '    """Do the outer thing."""\n'
            '    def inner():\n'
            '        return 0\n'
            '    return inner()\n',
            ["line:5 inner() has no docstring"])

    def test_a_helper_local_to_a_test_method_needs_a_docstring(self):
        """friction-17: a test-local `fake_run()` is a function, and the gate requires one.

        A session wrote a fake inside a test, failed the gate on both interpreters, and could
        not have known - CONTRIBUTING.md described the rule for modules, never for test-locals.
        Pinned here so the answer is a failure that names the line instead of a discovery, and
        stated in CONTRIBUTING.md so it is answerable before the gate runs.
        """
        self.assert_findings(
            '"""Tests for the thing under test."""\n'
            '\n'
            'import unittest\n'
            '\n'
            '\n'
            'class Behaviour(unittest.TestCase):\n'
            '    """The behaviour under test."""\n'
            '\n'
            '    def test_reports_a_refusal(self):\n'
            '        """A refusal from the matcher is surfaced to the caller."""\n'
            '        def fake_run():\n'
            '            return 1\n'
            '\n'
            '        self.assertEqual(fake_run(), 1)\n',
            ["line:11 fake_run() has no docstring"])

    def test_a_docstring_that_only_restates_the_name_is_rejected(self):
        """`def now(): "now"` is compliance theatre, so the gate refuses it."""
        self.assert_findings(
            '"""A module with a name-only docstring."""\n\n\ndef now():\n    "now"\n',
            ["line:4 now() docstring restates only the name: 'now'"])

    def test_a_docstring_below_the_content_floor_is_rejected(self):
        """The floor is measured in characters beyond the name, and is documented as eight."""
        self.assert_findings(
            '"""A module."""\n\n\ndef now():\n    "the time"\n',
            ["line:4 now() docstring restates only the name: 'the time'"])

    def test_the_floor_compares_length_and_does_not_subtract_the_name(self):
        """The rule is `len(docstring) >= len(name) + 8`; the name is never removed from the text.

        CONTRIBUTING.md now says so out loud, because the code does not announce it: a docstring
        that only repeats a short name still clears the floor once it is long enough. Pinned here
        so changing the comparison cannot quietly change what the guide claims - a reviewer
        measured `def now(): "now now now"` (11 >= 3 + 8) as a pass while the old wording implied
        it stated nothing and was refused.
        """
        self.assert_findings('"""A module."""\n\n\ndef now():\n    "now now now"\n', [])

    def test_a_compliant_module_produces_no_findings(self):
        """A file that satisfies every rule produces no output at all, not a warning."""
        self.assert_findings(
            '"""A module that does one thing."""\n'
            '\n'
            'def now():\n'
            '    """Return the current time, for the ledger timestamp."""\n'
            '    return 0\n',
            [])

    def test_an_unparseable_file_is_a_finding_not_a_crash(self):
        """A file the parser rejects is reported with the parser's reason, not raised out."""
        findings = check_source('"""A module that never finished."""\n\ndef broken(\n')
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].startswith("line:"), findings)
        self.assertIn("unparseable", findings[0])


class TheDocumentedScope(unittest.TestCase):
    """CONTRIBUTING.md is where a contributor learns this rule, so it must match the code.

    Friction-17 was a scope question the document could not answer. These cases make the
    document and the checker cross-assert, so widening the gate without telling anyone - or
    documenting a directory the gate does not read - fails the suite. Same shape as
    `test_commit_lint.py`, which reads the file it documents instead of quoting it.
    """

    def setUp(self):
        """The one copy of the contributing document that these cases read."""
        self.contributing = read_repo_file("CONTRIBUTING.md")

    def test_contributing_names_every_directory_the_gate_scans(self):
        """Every directory this file checks is listed in the document as being checked."""
        for directory in SOURCE_DIRS:
            self.assertIn("%s/" % directory, self.contributing,
                          "CONTRIBUTING.md does not document that %s/ is checked" % directory)

    def test_contributing_names_this_file_as_the_enforcer(self):
        """A rule with no named checker becomes a preference; the document names this file."""
        self.assertIn("tests/unit/test_docstrings.py", self.contributing)

    def test_contributing_says_functions_nested_in_tests_are_included(self):
        """The exact thing the report could not find: test-local helpers are covered."""
        self.assertIn("nested", self.contributing)
        self.assertIn("fake_run", self.contributing)

    def test_contributing_documents_the_name_only_rule(self):
        """The compliance-theatre example is stated, so an author learns it before the gate says it."""
        self.assertIn('def now(): "now"', self.contributing)

    def test_contributing_documents_the_content_floor(self):
        """The threshold is a number in code, so the document states the same number."""
        self.assertIn(str(MIN_CONTENT_BEYOND_NAME), self.contributing)

    def test_contributing_documents_the_shell_and_archive_exclusions(self):
        """What the gate refuses to look at is written down next to what it looks at."""
        self.assertIn("archive/", self.contributing)
        self.assertIn("header comments", self.contributing)

    def test_the_documented_directory_list_is_the_set_of_directories_scanned(self):
        """Assert both directions, so a directory added to the document or to the code fails.

        `test_contributing_names_every_directory_the_gate_scans` only proves the document
        mentions every scanned directory, so `lab/` could be added to `SOURCE_DIRS` and the suite
        would stay green while the same document still calls `lab/` outside the scope - the
        one-sidedness the verifier reproduced. This reads the one sentence that enumerates the
        checked directories and compares the two sets, so the list is asserted rather than quoted.
        """
        enumerated = re.search(r"the checked directories are([^\n;]+);", self.contributing)
        self.assertIsNotNone(enumerated, "CONTRIBUTING.md no longer enumerates its checked directories")
        documented = set(re.findall(r"`([A-Za-z0-9_.-]+)/`", enumerated.group(1)))
        self.assertEqual(documented, set(SOURCE_DIRS),
                         "the directories CONTRIBUTING.md says are checked are not the ones checked")


class TheRepository(unittest.TestCase):
    """The gate's actual subject: the sources in this checkout, checked the way CI checks them."""

    def test_the_repository_passes_the_gate(self):
        """The real check, run for real: no function in the project is missing its purpose."""
        files, total_functions, failures = check_repo()
        self.assertGreater(files, 0, "the gate found no sources to check, which is not a pass")
        self.assertGreater(total_functions, 0, "the gate checked files but counted no functions")
        self.assertEqual(failures, [], "operating rule 14:\n%s" % "\n".join(failures[:20]))

    def test_check_repo_scans_the_root_it_is_given_and_skips_archive(self):
        """Build a throwaway tree and check that `check_repo(root)` reads *that* tree.

        Two documented promises in one fixture. The `root` argument used to be ignored when
        reading - files were enumerated under `root` but opened from the repository this test
        lives in, so any other root raised `FileNotFoundError` or silently checked the wrong
        tree. And the `archive/` exclusion the contributing guide promises had no behavioural
        test, only a string match on the document. A tree holding one compliant module in `bin/`
        and one undocumented module in `bin/archive/` pins both: if the root is ignored the read
        raises, and if `archive/` is scanned the archived module's missing docstring surfaces.
        """
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "bin", "archive"))
            with open(os.path.join(tmp, "bin", "live.py"), "w") as handle:
                handle.write('"""A live module."""\n\n\ndef go():\n    """Do the live thing."""\n')
            with open(os.path.join(tmp, "bin", "archive", "old.py"), "w") as handle:
                handle.write("def gone():\n    return 0\n")
            scanned = check_repo(tmp)
        self.assertEqual(scanned, (1, 1, []), "the tree scanned was not the root given, or archive/ was read")

    def test_main_reports_the_counts_and_exits_zero(self):
        """`bin/check.sh` runs this file as a command, so `main()`'s exit code is the contract.

        The file used to be `main()` alone, so pytest collected nothing and a broken rule still
        looked green - the failure class recorded in friction-45 and friction-46. The report is
        re-emitted so it still reaches the check log, and its numbers are the ones `check_repo()`
        returned, which stops the script and the suite from reporting different coverage.
        """
        files, total_functions, failures = check_repo()
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            code = main()
        sys.stdout.write(captured.getvalue())
        self.assertEqual(code, 0)
        self.assertIn("files checked: %d" % files, captured.getvalue())
        self.assertIn("functions checked: %d" % total_functions, captured.getvalue())
        self.assertIn("findings: %d" % len(failures), captured.getvalue())


if __name__ == "__main__":
    unittest.main()
