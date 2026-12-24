#!/usr/bin/env python3
"""Every rule `bin/check-doc-links.py` applies, executed in a throwaway tree (friction-121).

Purpose
-------
`bin/check.sh` runs `bin/check-doc-links.py` as the `docs: relative links resolve` step, and the
published export ships the same script, so CI runs the same check against the tree a reader gets.
Before this file existed, the only thing that could notice a change to that script's rules was
`tests/unit/test_export_policy.py::ExportedTreeChecksItsOwnLinksTest`, which builds a whole export
(76 s measured here) and asserts one exit code. That is how friction-121 happened: the
tool-reference rule added at `72bcfe9` reported `413 links checked / 157 broken` in the export -
`lab/exploits/CVE-2026-87887/PUBLICATION.md:3` naming `bin/export-public.py`, a tool the export
deliberately does not carry - and every review fix stacked on that head inherited a red CI it had
not caused. `351a79b9` narrowed the rule to `docs/`; nothing tested the narrowing, so the next
widening would again cost an export build and a release round to discover. This file is the missing
half, the way friction-6 produced `tests/unit/test_root_images_are_ignored.py` and friction-128
produced `tests/unit/test_check_selectors.py`: the rule and the proof of the rule in one file named
after the script it pins, so the grep that answers friction-35 names this file first.

What the rules are, stated as a decision
----------------------------------------
* **Markdown links** - every relative link and image in a tracked markdown file must resolve, and a
  link with an anchor must point at a heading the file actually has. Absolute URLs, `mailto:` and
  in-document `#anchors` are counted but never fetched; fetching the internet would make the gate
  flaky, and a dead external link is a maintenance task rather than a build failure.
* **Tool references** - a markdown file that names a tool in a code span (`bin/dispatch.py`) is a
  document about this tree, and a renamed script is the same small lie as a dead link. The scope is
  `docs/` and only `docs/` (friction-121's decision): a generated `PUBLICATION.md` under `lab/`
  records which private tool did the work, and that record stays true after the export declines to
  publish the tool. The conservative alternative - checking every markdown file - is what shipped
  first, and it was wrong 157 times. Re-open this decision if a published document *outside*
  `docs/` starts telling a reader to run something that is not there; the right change then is the
  export's own list of published documents, not a wider glob in the checker.
* **Code references** - a `docs/something.md` named in a tracked `.py`, `.sh`, `.rs`, `.xml`,
  `.service` or `.timer` must exist, except under `tests/` (test modules fixture documents that
  deliberately do not exist) and `vendor/` (documentation whose owner is upstream).
* **Green is earned** - a run that examined nothing prints
  `check-doc-links: no links found - refusing to report success` and exits 1, because the most
  dangerous green is the one a check produces when it finds no files at all (`3e2f56e4`).

How it is checked
-----------------
Each case copies the repository's real `bin/check-doc-links.py` into a throwaway checkout and runs
it, so the assertions are about the shipped script rather than a stub that agrees with it today; the
script derives its tree from its own location, which is what lets one file be tested by putting it
somewhere else. Every "not reported" rule is paired with the sibling that *is* reported, in the same
fixture or a neighbouring one, so an exemption can never pass by checking nothing. The report lines
are asserted with the script's own format strings, because "source, line, target, reason" is part of
what makes a failure fixable rather than a hunt.

Both invocation styles have to work, because `bin/check.sh` runs this file as a command and CI runs
it under pytest: `python tests/unit/test_check_doc_links.py` and
`pytest tests/unit/test_check_doc_links.py`.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CHECKER = REPO / "bin" / "check-doc-links.py"

# The report's own line formats, repeated from the script on purpose: the wording of a failure is
# what a caller acts on, so changing it is a change to the gate and has to fail something.
OK_LINE = "ok      %-40s %s"
PLANNED_LINE = "planned %-40s %s"
BROKEN_LINE = "BROKEN  %s:%d  %s  (%s)"


def scratch_root():
    """A per-run directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or str(REPO / "tmp")
    os.makedirs(base, exist_ok=True)
    return base


def build_tree(files, git_repo=False):
    """Build a throwaway checkout holding the real checker plus the requested files.

    `files` is {relative path: content}. `git_repo=True` also initialises a repository and stages
    what exists at that moment, which is the only way to exercise the checker's git path - and the
    only way to leave one later file deliberately untracked.
    """
    root = pathlib.Path(tempfile.mkdtemp(prefix="ff-doc-links-", dir=scratch_root()))
    (root / "bin").mkdir()
    # The real script, not a stub: the rules live in it, and a stub only proves the stub agrees.
    shutil.copy2(str(CHECKER), str(root / "bin" / "check-doc-links.py"))
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    if git_repo:
        git(root, "init")
        git(root, "add", ".")
    return root


def git(root, *args):
    """Run git as a fixed identity in `root`; the harness user may have no git config at all."""
    return subprocess.run(["git", "-c", "user.name=doclinks",
                           "-c", "user.email=doclinks@example.invalid", *args],
                          cwd=str(root), capture_output=True, text=True, check=True)


def run_checker(root, *args):
    """Run the checker whose home is `root`; return `(exit status, stdout + stderr)`."""
    result = subprocess.run([sys.executable, str(root / "bin" / "check-doc-links.py"), *args],
                            capture_output=True, text=True)
    return result.returncode, result.stdout + result.stderr


class MarkdownLinks(unittest.TestCase):
    """Relative links and images in tracked markdown, and the anchors inside a linked file."""

    @classmethod
    def setUpClass(cls):
        """One tree holding the resolving and the non-resolving spelling of every link form."""
        cls.root = build_tree({
            "docs/README.md": "# Docs\n\n[Corpus](EXPLOIT-CORPUS.md)\n"
                              "[Ext](https://example.com/x)\n[Mail](mailto:ops@example.invalid)\n"
                              "[Gone](NOPE.md)\n[Here](EXPLOIT-CORPUS.md#corpus)\n"
                              "[There](EXPLOIT-CORPUS.md#nope)\n",
            "docs/EXPLOIT-CORPUS.md": "# Corpus\n\n## corpus\n\nBody.\n",
            "README.md": "# fleet-filter\n\n![logo](logo.png)\n![absent](missing.png)\n",
        })

    def test_a_relative_link_that_resolves_is_reported_ok(self):
        """The positive case every negative assertion leans on; without it `0 broken` is vacuous."""
        _status, output = run_checker(self.root, "--list")
        self.assertIn(OK_LINE % ("docs/README.md", "EXPLOIT-CORPUS.md"), output, output)

    def test_a_relative_link_that_does_not_resolve_names_the_file_and_the_line(self):
        """The report has to be actionable: source, line, target and reason, or the fix is a hunt."""
        status, output = run_checker(self.root)
        self.assertEqual(1, status, output)
        self.assertIn(BROKEN_LINE % ("docs/README.md", 6, "NOPE.md", "missing file: docs/NOPE.md"),
                      output, output)

    def test_absolute_urls_and_mailto_are_counted_but_never_fetched(self):
        """An external URL is not fetched, so a dead one is a maintenance task, not a red gate."""
        _status, output = run_checker(self.root, "--list")
        self.assertIn(OK_LINE % ("docs/README.md", "https://example.com/x"), output, output)
        self.assertIn(OK_LINE % ("docs/README.md", "mailto:ops@example.invalid"), output, output)

    def test_an_image_is_a_link_and_a_missing_one_is_broken(self):
        """`![alt](file)` ships a page too, and the sibling image that exists proves the count."""
        root = build_tree({"README.md": "# fleet-filter\n\n![logo](logo.png)\n"
                                        "![absent](missing.png)\n",
                           "logo.png": "png-bytes-not-a-real-png\n"})
        status, output = run_checker(root, "--list")
        self.assertEqual(1, status, output)
        self.assertIn(OK_LINE % ("README.md", "logo.png"), output, output)
        self.assertIn(BROKEN_LINE % ("README.md", 4, "missing.png", "missing file: missing.png"),
                      output, output)

    def test_an_anchor_is_checked_against_the_headings_the_file_actually_has(self):
        """`file.md#nope` in a file that exists is still a broken link, and is reported as one."""
        _status, output = run_checker(self.root, "--list")
        self.assertIn(OK_LINE % ("docs/README.md", "EXPLOIT-CORPUS.md#corpus"), output, output)
        self.assertIn(BROKEN_LINE % ("docs/README.md", 8, "EXPLOIT-CORPUS.md#nope",
                                     "missing anchor: docs/EXPLOIT-CORPUS.md#nope"), output, output)


class ToolReferences(unittest.TestCase):
    """friction-121: which markdown files may name a tool, and what happens when the tool is gone."""

    @classmethod
    def setUpClass(cls):
        """A tree whose docs page names a tool that exists and whose lab note names one that does not."""
        cls.root = build_tree({
            "docs/README.md": "# Docs\n\nRun [the corpus](EXPLOIT-CORPUS.md).\n"
                              "Daily work runs `bin/dispatch.py`.\n",
            "docs/EXPLOIT-CORPUS.md": "# Corpus\n\nBody.\n",
            "docs/ROADMAP.md": "# Roadmap\n\n`bin/tarpit-audit.py` is planned for the next stage.\n",
            "lab/exploits/CVE-2026-87887/PUBLICATION.md":
                "# Publication note\n\nThis ledger manifest was rewritten by "
                "`bin/export-public.py` before publication.\n",
            "bin/dispatch.py": '#!/usr/bin/env python3\n"""Dispatch work."""\n',
        })

    def test_a_missing_tool_named_under_docs_is_a_failure(self):
        """`docs/` is where a reader follows an instruction, so a tool named there has to exist."""
        root = build_tree({"docs/README.md": "# Docs\n\nRun [x](README.md).\n"
                                             "Use `bin/not-published.py`.\n"})
        status, output = run_checker(root, "--list")
        self.assertEqual(1, status, output)
        self.assertIn(BROKEN_LINE % ("docs/README.md", 4, "bin/not-published.py",
                                     "named tool does not exist"), output, output)

    def test_a_tool_the_same_line_calls_planned_is_not_a_failure(self):
        """A design document may describe a tool it has not built yet; the word on the line decides.

        The fixture's `docs/README.md` names a tool that exists, so a missing `planned` line here
        would show up as a BROKEN line and a non-zero exit rather than a silent pass.
        """
        status, output = run_checker(self.root, "--list")
        self.assertEqual(0, status, output)
        self.assertIn(PLANNED_LINE % ("docs/ROADMAP.md", "bin/tarpit-audit.py"), output, output)
        self.assertIn(OK_LINE % ("docs/README.md", "bin/dispatch.py"), output, output)

    def test_a_lab_note_naming_an_unpublished_tool_is_not_a_failure(self):
        """The exact case friction-121 reported, reproduced rather than described.

        The exported `PUBLICATION.md` records the private tool that produced it, and the export does
        not carry that tool. `351a79b9` decided a record of a private command stays true; this is the
        assertion that keeps that decision from being reversed silently, next to the sibling below
        that keeps it from passing because nothing was examined.
        """
        status, output = run_checker(self.root)
        self.assertEqual(0, status, output)
        self.assertNotIn("lab/exploits", output, output)

    def test_the_same_sentence_under_docs_is_a_failure(self):
        """The pair that makes the case above non-vacuous: same words, different directory."""
        root = build_tree({"docs/PUBLICATION.md": "# Publication note\n\n"
                                                  "Rewritten by `bin/export-public.py`.\n"})
        status, output = run_checker(root)
        self.assertEqual(1, status, output)
        self.assertIn(BROKEN_LINE % ("docs/PUBLICATION.md", 3, "bin/export-public.py",
                                     "named tool does not exist"), output, output)

    def test_a_path_inside_a_shell_command_is_not_read_as_a_tool_reference(self):
        """Only a code span holding nothing else is a promise; a command from another tree is not."""
        root = build_tree({"docs/README.md": "# Docs\n\nSee [x](README.md).\n"
                                             "`cd /opt/tree && sudo -n bin/preflight.sh` ran once.\n"})
        status, output = run_checker(root)
        self.assertEqual(0, status, output)


class CodeReferences(unittest.TestCase):
    """`docs/....md` named in code, and the two trees exempt from it."""

    @classmethod
    def setUpClass(cls):
        """A tree with one script naming one real and one missing document, plus the exempt files."""
        cls.root = build_tree({
            "docs/README.md": "# Docs\n\nBody.\n",
            "bin/digest.py": '#!/usr/bin/env python3\n"""Read docs/README.md and docs/ghost.md."""\n',
            "tests/unit/test_digest.py": '#!/usr/bin/env python3\n"""Tests docs/never.md."""\n',
            "vendor/up/tool.py": '#!/usr/bin/env python3\n"""Upstream reads docs/upstream.md."""\n',
        })

    def test_a_document_named_in_a_script_has_to_exist(self):
        """A comment naming a moved document rots exactly the way a dead link did."""
        status, output = run_checker(self.root, "--list")
        self.assertEqual(1, status, output)
        self.assertIn(OK_LINE % ("bin/digest.py", "docs/README.md"), output, output)
        self.assertIn(BROKEN_LINE % ("bin/digest.py", 2, "docs/ghost.md",
                                     "named document does not exist"), output, output)

    def test_test_modules_are_exempt_because_they_fixture_documents_that_never_exist(self):
        """Test code names documents on purpose; the sibling assertion above is what makes this real."""
        _status, output = run_checker(self.root, "--list")
        self.assertNotIn("docs/never.md", output, output)
        self.assertIn(OK_LINE % ("bin/digest.py", "docs/README.md"), output, output)

    def test_vendored_code_is_upstreams_to_fix(self):
        """`vendor/` is somebody else's documentation; failing our gate on it teaches the wrong lesson."""
        _status, output = run_checker(self.root, "--list")
        self.assertNotIn("docs/upstream.md", output, output)


class GreenIsEarned(unittest.TestCase):
    """A run that examined nothing must not look like a run that passed (`3e2f56e4`)."""

    def test_a_tree_with_no_links_refuses_to_report_success(self):
        """The export-tree failure mode in miniature: zero files found used to print a clean run."""
        status, output = run_checker(build_tree({}))
        self.assertEqual(1, status, output)
        self.assertIn("check-doc-links: no links found - refusing to report success", output,
                      output)

    def test_a_tree_of_only_vendored_markdown_refuses_to_report_success(self):
        """Excluding `vendor/` must not turn a whole tree of vendored docs into a silent pass."""
        status, output = run_checker(build_tree({"vendor/up/README.md": "# Up\n\n[Gone](gone.md)\n"}))
        self.assertEqual(1, status, output)
        self.assertIn("check-doc-links: no links found - refusing to report success", output,
                      output)

    def test_an_untracked_draft_does_not_fail_the_gate(self):
        """The gate asks git what is tracked, so a working draft cannot redden the build.

        The file is written after the tree is staged and then staged in the same fixture, so the same
        bytes are seen twice: untracked, no finding; tracked, one. That pair is the assertion - the
        exemption is git's list, not the checker overlooking the file.
        """
        root = build_tree({"docs/README.md": "# Docs\n\nSee [the corpus](EXPLOIT-CORPUS.md).\n",
                           "docs/EXPLOIT-CORPUS.md": "# Corpus\n\nBody.\n"}, git_repo=True)
        (root / "docs" / "draft.md").write_text("# Draft\n\n[Gone](missing-in-draft.md)\n")
        status, output = run_checker(root)
        self.assertEqual(0, status, output)
        git(root, "add", "docs/draft.md")
        tracked_status, tracked_output = run_checker(root)
        self.assertEqual(1, tracked_status, tracked_output)
        self.assertIn(BROKEN_LINE % ("docs/draft.md", 3, "missing-in-draft.md",
                                     "missing file: docs/missing-in-draft.md"), tracked_output,
                      tracked_output)


if __name__ == "__main__":
    unittest.main()
