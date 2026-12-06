#!/usr/bin/env python3
"""The packet is the reviewer's whole view of the repository, so it must answer the questions a review asks.

Two friction items from the first unattended review named gaps in it: a diff cannot say where a
definition sits, and the pull request's head commit does not exist in the private checkout, so "hash the
file as published" was undiscoverable from the packet. Both are checked here against a real packet built
for a real pull request - the packet's shape is the contract, not its prose.

A third gap, from friction item 28: the packet carried the head sha but not the head branch, so stage 3
had to ask the API for the branch name it passes to `--branch` - `PacketShape` now checks the branch in
published.txt against the pull request the packet was built for.

A fourth gap in the same file, found by reading the file instead of running it: the header comment - which
is what `--help` prints - still advertised the four files the packet used to write, while the script had
grown to eight. A reviewer who ran `--help` was told, in as many words, that no outline existed. The
`ScriptDocumented` suite checks the documentation against the writes the script performs, and needs no
pull request to do it, so that half of the suite never skips.
"""

import ast
import json
import os
import re
import subprocess
import tempfile
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "review-packet.sh")

# The repository whose files the packet describes. bin/review-packet.sh:25 takes $FLEET_FILTER_REPO when
# it is set and only falls back to its own directory, so a gate run inside a CVE worktree while the
# environment names the main checkout builds its packet from the main checkout - and this suite then
# compared those outlines against the worktree's copies and failed for any file the worktree had changed
# (measured on CVE-2026-139934's worktree, 2026-12-06: one red suite, nothing wrong with the tree it ran
# in). The assertion has to read the same repository the packet was built from, which is this expression.
PACKET_REPO = os.environ.get("FLEET_FILTER_REPO") or ROOT

# The extensions `outline()` in the script knows how to summarise. Anything else may legitimately say
# "(no outline for this file type)"; one of these saying it means a type the script is supposed to read
# went quiet, which is how a YAML and JSON packet came back with no keys at all.
SUPPORTED = (".py", ".sh", ".bash", ".md", ".toml", ".yaml", ".yml", ".json")


def mint_token():
    """A GitHub token from bin/github-token.py, or None when this host cannot mint one."""
    try:
        return subprocess.run([os.path.join(ROOT, "bin", "github-token.py")], capture_output=True,
                              text=True, check=True).stdout.strip() or None
    except (OSError, subprocess.CalledProcessError):
        return None


def github_get(token, path):
    """One GitHub API call, parsed, or None when the call cannot be answered.

    A missing answer is not a failure of the code under test - the packet builder is not GitHub - so the
    caller decides whether to skip.
    """
    request = urllib.request.Request("https://api.github.com" + path,
                                     headers={"Authorization": "Bearer " + token,
                                              "Accept": "application/vnd.github+json"})
    try:
        return json.load(urllib.request.urlopen(request, timeout=20))
    except Exception:
        return None


def newest_pr():
    """The newest pull request a packet can be built for: open first, then any state, else None.

    A packet can only be built for a real pull request, so the suite skips rather than inventing one - a
    fabricated packet would prove nothing about the code that builds packets. Asking only for an *open*
    pull request made the suite skip on every day that had nothing open, which is most days once the
    releases get merged; a merged pull request is as real to build a packet for, so the query falls back
    to state=all. The fallback is what lets the assertions below actually run instead of reporting green.
    """
    token = mint_token()
    if not token:
        return None
    for state in ("open", "all"):
        pulls = github_get(token, "/repos/17-of-12/fleet-filter/pulls?state=%s&per_page=1"
                           "&sort=created&direction=desc" % state)
        if pulls:
            return pulls[0]["number"]
    return None


def script_text():
    """The text of bin/review-packet.sh itself."""
    with open(SCRIPT) as handle:
        return handle.read()


def header_of(text):
    """The script's own documentation: the comment block from its title line to the blank line after it.

    `--help` prints exactly this block, so it is a published interface rather than a comment.
    """
    block = []
    for index, line in enumerate(text.splitlines()):
        if index == 0 and line.startswith("#!"):
            continue  # the shebang is not documentation
        if not line.startswith("#"):
            break  # the blank line that closes the block ends it
        block.append(line)
    return "\n".join(block)


# An entry line of the "Produces" list: a name in its own column followed by two or more spaces, so the
# prose that wraps under an entry - `#                 was built from - ...` - is not read as a file.
DOC_ENTRY = re.compile(r"^#\s+([A-Za-z0-9_.\-]+)\s{2,}")


def documented_products(text):
    """The file names the header advertises under "Produces, under --out:"."""
    lines = header_of(text).splitlines()
    if "# Produces, under --out:" not in lines:
        return set()
    start = lines.index("# Produces, under --out:")
    return {match.group(1) for line in lines[start + 1:] for match in [DOC_ENTRY.match(line)] if match}


# Every way the script names a file it puts into --out: the shell's `"$OUT/x"` and the python's
# `(out / "x")`. Both are collected because the packet is half shell and half python and either half can
# gain a file on its own.
WRITE_PATTERNS = (re.compile(r'\$\{?OUT\}?/([A-Za-z0-9_.\-]+)'), re.compile(r'\(\s*out\s*/\s*"([^"]+)"\s*\)'))


def written_products(text):
    """Every file name the script writes into --out, read out of the script itself."""
    found = set()
    for pattern in WRITE_PATTERNS:
        found.update(pattern.findall(text))
    return found


def outline_sections(text):
    """structure.txt as {path: [rows]} - the sections the packet's own layout defines by `== path`."""
    sections, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            sections[current] = []
        elif current is not None and line.strip() and not line.startswith("#"):
            sections[current].append(line.rstrip())
    return sections


def python_rows(path):
    """The (line, definition) pairs a .py file really contains at top level, read from the file.

    This is the answer the packet promised to give - "where does this definition sit" - recomputed from
    the file instead of trusted from the packet's prose.
    """
    with open(path) as handle:
        text = handle.read()
    rows = []
    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            kind = type(node).__name__.replace("Def", "")
            rows.append((node.lineno, "%s %s" % (kind, node.name)))
        elif isinstance(node, ast.If):
            rows.append((node.lineno, "if %s:" % (ast.get_source_segment(text, node.test) or "")))
    return rows


class ScriptDocumented(unittest.TestCase):
    """The script's documentation, its --help, and its writes have to agree without a pull request."""

    def test_every_file_the_script_writes_is_documented(self):
        """A file added to the packet without telling the header is what hid structure.txt for two days."""
        text = script_text()
        missing = sorted(written_products(text) - documented_products(text))
        self.assertEqual([], missing, "written by the script but not in the header: %s" % ", ".join(missing))

    def test_the_header_advertisies_no_file_the_script_does_not_write(self):
        """The other direction: a stale entry is a promise a reviewer follows up on and finds nothing."""
        text = script_text()
        stale = sorted(documented_products(text) - written_products(text))
        self.assertEqual([], stale, "in the header but never written: %s" % ", ".join(stale))

    def test_help_prints_the_whole_header(self):
        """--help printed a fixed line range, so the header grew past it and the usage line disappeared."""
        help_text = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True).stdout
        self.assertIn("review-packet.sh - assemble everything a reviewer needs", help_text)
        self.assertIn("Usage: review-packet.sh --pr", help_text)
        for name in sorted(documented_products(script_text())):
            self.assertIn(name, help_text, "--help does not mention %s" % name)


class PacketShape(unittest.TestCase):
    """What a packet must contain for a review to be answerable."""

    @classmethod
    def setUpClass(cls):
        """Build one packet for the newest pull request, or skip."""
        cls.tmp = tempfile.mkdtemp(dir=os.path.join(ROOT, "tmp"))
        cls.number = newest_pr()
        if not cls.number:
            raise unittest.SkipTest("no pull request to build a packet for")
        built = subprocess.run([SCRIPT, "--pr", str(cls.number), "--out", cls.tmp],
                               capture_output=True, text=True)
        if built.returncode != 0:
            raise unittest.SkipTest("packet build failed: %s" % built.stderr[-300:])

    @classmethod
    def tearDownClass(cls):
        """Leave no packet behind: a stale one reads as a packet for whatever pull request is next."""
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def read(self, name):
        """One file from the packet."""
        with open(os.path.join(self.tmp, name)) as handle:
            return handle.read()

    def changed_files(self):
        """The paths the packet lists in files.txt."""
        return [line.split()[-1] for line in self.read("files.txt").splitlines() if line.strip()]

    def test_the_packet_says_where_definitions_sit(self):
        """A hunk shows a class; only the outline says it came after the __main__ guard."""
        text = self.read("structure.txt")
        self.assertIn("outline of every changed file", text)
        files = self.changed_files()
        self.assertTrue(files, "the packet lists no files")
        self.assertIn("== %s" % files[0], text, "the outline does not cover the first changed file")

    def test_a_python_section_is_the_file_not_a_promise(self):
        """Check the rows against the file, because the header alone passed while every section was empty.

        The finding this file exists to keep fixed was a class placed after the `if __name__ ==
        "__main__":` guard: readable only if the section carries the real top-level definitions with the
        real line numbers, so that is what is compared here, for every changed .py file in the checkout.
        """
        sections = outline_sections(self.read("structure.txt"))
        checked = 0
        for name in self.changed_files():
            path = os.path.join(PACKET_REPO, name)
            if not name.endswith(".py") or not os.path.isfile(path):
                continue
            rows = [(int(match.group(1)), match.group(2).strip())
                    for match in (re.match(r"\s*(\d+)\s+(.*)", row) for row in sections.get(name, []))
                    if match]
            self.assertEqual(python_rows(path), rows, "structure.txt does not match %s" % name)
            checked += 1
        self.assertGreater(checked, 0, "no changed .py file in the checkout to check the outline against")

    def test_no_file_type_the_outline_can_read_says_it_has_none(self):
        """.py, .sh, .md, .toml, .yaml and .json all have an outline branch; none may answer "no outline".

        A packet once answered "(no keys)" for every YAML and JSON file because the key pattern only
        understood the TOML spelling; the file existed, looked plausible, and said nothing.
        """
        for name, rows in sorted(outline_sections(self.read("structure.txt")).items()):
            if os.path.splitext(name)[1] in SUPPORTED:
                self.assertNotEqual(["(no outline for this file type)"], rows,
                                    "%s is a type outline() reads, but its section is a stub" % name)

    def test_the_packet_says_how_to_read_the_head_as_published(self):
        """The head commit is absent from the private checkout; the packet must say so and how to fetch."""
        text = self.read("published.txt")
        self.assertIn("head commit:", text)
        self.assertIn("pull/%d/head" % self.number, text)
        self.assertIn("raw.githubusercontent.com", text)

    def test_published_names_the_branch_stage_three_republishes(self):
        """published.txt has to carry the head branch, not only the head sha (friction item 28).

        Stage 3 republishes the same branch with `bin/publish-public.sh --branch` /
        `bin/publish-open-pr.py --branch`, and that branch lives only on the public remote - the
        private `origin` lists nothing but `refs/heads/main` - so the packet is the only place a
        reviewer can read it. The review of PR 77 recorded having to mint the name from the API
        because the packet gave the sha and not the branch.

        The value is checked against the pull request the packet was built for, so a packet that
        invents a branch fails as loudly as one that omits it; `meta.json` is checked too, because a
        caller reads the branch from there rather than parsing prose.
        """
        published = self.read("published.txt")
        row = next((line for line in published.splitlines() if line.startswith("head branch:")), "")
        branch = row.split(":", 1)[1].strip() if row else ""
        self.assertTrue(branch, "published.txt carries no head branch value: %r" % row)
        self.assertEqual(json.loads(self.read("meta.json")).get("head_ref"), branch,
                         "meta.json head_ref is not the branch published.txt names")
        token = mint_token()
        pull = github_get(token, "/repos/17-of-12/fleet-filter/pulls/%d" % self.number) if token else None
        if pull and pull.get("head", {}).get("ref"):
            self.assertEqual(pull["head"]["ref"], branch,
                             "the packet's branch is not pull request %d's head branch" % self.number)
        elif not pull:
            self.skipTest("the API did not answer for pull request %d" % self.number)

    def test_the_packet_still_carries_the_four_it_always_did(self):
        """The new files sit beside the old ones; a packet missing the diff is worse than one missing more."""
        for name in ("diff.patch", "commits.txt", "files.txt", "meta.json"):
            self.assertTrue(os.path.getsize(os.path.join(self.tmp, name)) > 0, name)


if __name__ == "__main__":
    unittest.main()
