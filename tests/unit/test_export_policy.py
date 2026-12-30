#!/usr/bin/env python3
"""Tests that the public export publishes only what it is supposed to.

The rule this enforces: `docs/` is default-deny. A design record, a handoff or a working note is
internal unless someone deliberately lists it as public, because the failure mode of the other
direction - exclude what must not ship - is that the next document created in a hurry gets published.

Five things are checked, because either alone is insufficient:

1. the exporter keeps exactly the allowlisted documents and removes the directories that held the
   rest, so the public tree does not advertise that `handoffs/` ever existed;
2. no public document links to an internal one, because a link to something unpublished is a 404 a
   reader finds instead of an answer;
3. every command a published document prints is runnable in the published tree - the venv and the
   `bin/` scripts it names have to be files the export actually contains (friction item 15);
4. no published test module reads a file the export drops at import time - a module that does dies
   there with `FileNotFoundError` (friction item 116); importability itself is
   `tests/unit/test_test_modules_import.py`'s gate, this file checks the read half of it; and
5. this file's own source survives the export's rewrite untouched - the table is applied to the text of
   a published Python file, so a mapped token spelled here is published as its replacement, which is how
   a reviewer and a verifier came to read two different tests at one line number (friction item 92).
"""

import ast
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Assembled, never spelled. bin/export-public.py's rewrite() applies its table to the *text* of every
# published file - this one included - and its verify() refuses a published file that still carries an
# estate token. Spelling a mapped value out here does two things. It can make the exporter refuse the
# whole tree: a fixture that spelled the address out did exactly that on 2026-12-11, publishing stopped
# for six hours and the gates on three open release pull requests went red. And it publishes the
# fixture as whatever the table maps it to, so the copy a reader gets asserts over a value the private
# test never mentions - friction item 92, and the reason the rule covers every mapped token now, not
# addresses alone. The fixtures still have to carry the real tokens, because they test that rewrite()
# maps them, so every one of them is built at run time. `SourceLiteralTest` enforces it on this file.
ESTATE = "192" + ".168.7.226"
ESTATE_OTHER = "192" + ".168.6.9"
PRIVATE_WEB_HOST = "tool" + "box01"                  # published as `lab-web01`
CHECKOUT = "/home/" + "user/projects/fleet-filter"   # published as `<repository>`
PRIVATE_PROXY_RANGE = "192" + ".168.0.0/16"          # published as `10.30.0.0/16`


def exporter_present():
    """Whether the exporter exists in this tree.

    It is deliberately not published, so this test cannot run in the public tree - but a test that
    errors there makes the public CI red for a reason that is not a defect. Skip, and say why.
    """
    return os.path.isfile(os.path.join(ROOT, "bin", "export-public.py"))


def cargo_present():
    """Whether an export can be built here.

    The exporter formats the exported gateway with cargo, so building one needs the toolchain
    ADR-0001 pins; rustup installs it in ~/.cargo/bin, which a plain `bin/check.sh --python` run does
    not always have on PATH. Skip with a reason rather than fail on a missing toolchain, which is not
    what this test is about.
    """
    return os.path.exists(os.path.expanduser("~/.cargo/bin/cargo")) or shutil.which("cargo")


def load_exporter():
    """Import bin/export-public.py, whose name is not a valid module identifier."""
    path = os.path.join(ROOT, "bin", "export-public.py")
    spec = importlib.util.spec_from_file_location("ff_export_public", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tracked_paths():
    """Every tracked path in this checkout, from the index.

    The index rather than the working tree: an untracked draft is not a file the export would publish,
    and the same rule is what `bin/check-doc-links.py` applies for the same reason.
    """
    out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True,
                         check=True).stdout
    return [os.path.normpath(line) for line in out.split() if line]


# The roots a document can cite that the export has an opinion about, and why the answer is asked of
# the exporter instead of matched here. Four roots were spelled out inside the test and read as one
# rule - "everything under them is pruned" - which is true of var/, docs/design/ and docs/handoffs/
# and false of data/, because KEPT excepts three of its subdirectories (friction item 12's complaint
# about a second copy of an exclusion list, in a new place). Friction item 113 is what that cost: the
# export ships `data/lab/sessions/cve-2026-105519-deploy-20261211T124947Z`, `bin/exploit-upstream.py`
# told the lane to cite that session in the corpus, and the corpus row was refused by a test quoting a
# rule the exporter does not apply - a full `bin/check.sh` to find out. The covered set is unchanged;
# what changed is that `published_name()` decides, exactly as `published_paths()` and
# `bin/private-commits.py` already let it decide.
CITABLE_ROOTS = ("data/", "var/", "docs/design/", "docs/handoffs/")
# Every root keeps its trailing slash so a word like `variants` is not read as a citation of `var`.
CITATION = re.compile(r"`((?:%s)[^`]*)`" % "|".join(re.escape(root) for root in CITABLE_ROOTS))


def cited_unpublished_paths(text, module):
    """Every quoted path in `text` that the export does not ship, as (line number, path) pairs.

    Backticks are what makes a mention a promise: prose that names a directory without them is not
    quoting a file, and a fenced command block is the command's own text - `bin/check.sh` checks the
    commands themselves through `bin/liveness.py` and `PublishedLayoutReferenceTest`, not through
    here. A directory citation ends in a slash; `os.path.normpath` inside `published_name()` drops it,
    so the spelling and the name are handled by one call.
    """
    return [(lineno, span) for lineno, line in enumerate(text.splitlines(), 1) for span in
            CITATION.findall(line) if module.published_name(span) is None]


def published_paths():
    """Every path the export publishes, asked of the exporter's own predicate.

    `prune_docs()` and `prune()` apply exactly these rules to a real tree; building one takes about a
    minute and needs the Rust toolchain (68.0s at e9184741, the commit that fixed friction item 191; the
    same build cost 336.8s at 12c46063, of which the quadratic `prune()` was 321.7s), so membership is
    asked here from PUBLIC_DOCS, EXCLUDED,
    KEPT and RENAMES through `bin/export-public.py`'s `published_name()`. This used to re-spell the
    rules inline, which is the pattern friction item 12 blames - a second copy of an exclusion list
    that drifts from the first - and it is also the question `bin/private-commits.py` now asks the same
    function. `ExportedTreeChecksItsOwnLinksTest` in this file builds the real export, so this
    derivation and the tool cannot drift apart unnoticed - a wrong set here would be caught by a test
    that already ships the artifact.
    """
    module = load_exporter()
    return {name for name in (module.published_name(path) for path in tracked_paths())
            if name is not None}


# The repo files a test module touches when it is merely imported (friction item 116), and the
# findings that makes against the export. The public gate imports every test module it ships, so a
# module that loads a private script at import time - rather than inside a guarded method - ships
# broken; `unpublished_import_reads()` is the rule, readable and assertable, and the cases below run
# it over the real modules and over inline sources written for the purpose, the same shape
# tests/unit/test_test_modules_import.py uses so a rule that stops biting fails here, not in CI.

# Functions whose return value *is* a path (or a join of paths), in the spellings test modules use.
PATH_BUILDERS = ("join", "Path", "abspath", "normpath", "realpath", "expanduser", "str")
# Functions that read a file's contents when called; `spec_from_file_location` names its file in
# the second positional argument or the `location` keyword, the others in their first.
FILE_READERS = ("open", "run_path", "module_from_spec", "spec_from_file_location")


def _norm(path):
    """Normalise a path fragment; the empty string is the repository root."""
    return os.path.normpath(path) if path not in ("", None) else "."


def _join(left, right):
    """Join two normalised fragments the way `Path(a) / b` and `os.path.join(a, b)` do."""
    if left in ("", "."):
        return _norm(right) if right not in ("", None) else "."
    if right in ("", "."):
        return left
    return _norm(os.path.join(left, right))


def _string_value(node):
    """The string a literal node carries, across interpreter versions (`ast.Str` to `ast.Constant`).

    The constant node a bare string parses to was renamed once already, and `ast.Str` is gone from
    the interpreters that only know `ast.Constant`; the same trap `test_test_modules_import.py`
    documents for its own gate is documented here by reference instead of being hit twice.
    """
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    legacy = getattr(ast, "Str", None)
    if legacy is not None and isinstance(node, legacy):
        return node.s
    return None


def _joined_strings(node, names, limit=32):
    """The strings an f-string can evaluate to, the way `f"{ROOT}/bin/x.py"` spells a path.

    Parts are concatenated, because that is what an f-string does - `os.path.join` would drop the
    left side whenever the right one looks absolute. A part this rule cannot resolve makes the whole
    f-string unknown rather than partly known, so `f"{untracked}/x.py"` cannot invent a path.
    """
    options = [""]
    for part in node.values:
        if isinstance(part, ast.FormattedValue):
            values = path_expression(part.value, names)
        else:
            literal = _string_value(part)
            values = {literal} if literal is not None else set()
        if not values:
            return set()
        options = sorted({joined + value for joined in options for value in values})[:limit]
    return set(options)


def _dirname(path):
    """The parent directory of a normalised path; `Path('bin').parent` is the repository root."""
    head = os.path.dirname(_norm(path))
    return _norm(head) if head else "."


def path_expression(node, names):
    """Every repository path the expression can evaluate to, given module-level `names`.

    Recognises the spellings test modules actually use: string constants, f-strings built from
    them, `Path(...)`, `str(...)`, `os.path.join(...)`, `/`-joins, `__file__`, `.parent`,
    `os.path.dirname(...)`, and names bound by module-level assignments. An unknown subexpression
    contributes nothing, so a variable holding a non-path never becomes a finding by accident - and
    the same silence is the expensive direction of this rule (friction item 116 shipped a suite that
    could not be imported), which is why `str()` and f-strings are folded rather than skipped: every
    spelling left out here is a read the gate cannot see.
    """
    literal = _string_value(node)
    if literal is not None:
        return {_norm(literal)}
    if isinstance(node, ast.Name):
        return set(names.get(node.id, ()))
    if isinstance(node, ast.JoinedStr):
        return {_norm(s) for s in _joined_strings(node, names)}
    if isinstance(node, ast.Attribute):
        if node.attr == "parent":
            return {_dirname(p) for p in path_expression(node.value, names)}
        return set()
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = path_expression(node.left, names)
        right = path_expression(node.right, names)
        if not left:
            return set(right)
        if not right:
            return set(left)
        return {_join(a, b) for a in left for b in right}
    if isinstance(node, ast.Call):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else None)
        if name in ("resolve", "absolute") and isinstance(func, ast.Attribute):
            return path_expression(func.value, names)
        if name == "dirname" and node.args:
            return {_dirname(p) for p in path_expression(node.args[0], names)}
        if name in PATH_BUILDERS:
            parts = [path_expression(arg, names) for arg in node.args]
            parts = [part for part in parts if part]
            if not parts:
                return set()
            joined = parts[0]
            for part in parts[1:]:
                joined = {_join(a, b) for a in joined for b in part}
            return joined
    return set()


def _executed_calls(node):
    """Call nodes that run when `node` runs: a function body executes only when called, a class
    body executes at import, so the distinction is the same one Python's own import rules make."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        children = list(node.decorator_list) + list(node.args.defaults)
        children += [d for d in node.args.kw_defaults if d is not None]
        for child in children:
            for call in _executed_calls(child):
                yield call
        return
    if isinstance(node, ast.Lambda):
        return
    if isinstance(node, ast.Call):
        yield node
    for child in ast.iter_child_nodes(node):
        for call in _executed_calls(child):
            yield call


def read_paths(node, names):
    """Repo paths whose contents `node` reads when it executes.

    `open(...)`, `Path(x).read_text()`, `importlib.util.spec_from_file_location(name, x)` and
    `module_from_spec(spec)` all pull a file's bytes in; a mention of a path without a read - a
    constant, a comment, a docstring - is not one, which is the difference between
    `tests/unit/test_review_packet.py` (which stores the exporter's path and skips when it is
    absent) and the suite that broke the public gate (which loaded it at import).
    """
    found = set()
    for call in _executed_calls(node):
        func = call.func
        name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else None)
        if name in ("read_text", "read_bytes") and isinstance(func, ast.Attribute):
            found |= path_expression(func.value, names)
            continue
        if name not in FILE_READERS:
            continue
        args = list(call.args)
        if name == "spec_from_file_location":
            args = args[1:] + [kw.value for kw in call.keywords if kw.arg == "location"]
        elif name == "open":
            # `open(path, mode)`: the first positional argument names the file and everything after
            # it is a setting, so reading every argument as a path made the mode one too - a tree
            # with a tracked file named `w` would report it as read by every `open(..., "w")`.
            args = args[:1] + [kw.value for kw in call.keywords if kw.arg == "file"]
        for arg in args:
            found |= path_expression(arg, names)
    return found


def is_main_guard(statement):
    """Whether a top-level statement is the `if __name__ == "__main__":` block.

    That block runs when the file is executed and never when it is imported, so a read that lives
    only inside it cannot break the public tree. `ast.dump` matches both operand orders, the same
    way `is_main_guard()` at `tests/unit/test_test_modules_import.py:47` does it.
    """
    return isinstance(statement, ast.If) and "__main__" in ast.dump(statement.test)


def module_reads(tree, relpath):
    """Every path this module reads at import time: top-level statements and class bodies.

    Names bound by module-level assignments (`ROOT = ...`, `SPEC = spec_from_file_location(...)`)
    are resolved, because the shape that broke (friction item 116) stored the path in a module
    constant and handed the constant to the loader on the next line. The `__main__` guard is a
    top-level statement that is not import time, so it is excluded; any other top-level `if` body
    does run on import and stays in.
    """
    body = [statement for statement in tree.body if not is_main_guard(statement)]
    names = {"__file__": {_norm(relpath)}}
    for statement in body:
        if isinstance(statement, ast.Assign):
            value = path_expression(statement.value, names) | read_paths(statement.value, names)
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    names[target.id] = set(names.get(target.id, ())) | value
    reads = set()
    for statement in body:
        reads |= read_paths(statement, names)
    return reads


def unpublished_import_reads(source, relpath, module, tracked):
    """The tracked-but-unpublished files `source` reads merely by being imported as `relpath`.

    The file's own path is never a finding; a path that is not tracked is not a finding either,
    because only tracked files can ever appear in the export, so a fixture writing a temp file
    cannot make this rule fail for the wrong reason. An unparseable module returns no findings.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    return sorted(p for p in module_reads(tree, relpath)
                  if p != _norm(relpath) and p in tracked and module.published_name(p) is None)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class PublishedNameTest(unittest.TestCase):
    """`published_name()`, the one answer every consumer asks - pinned path by path (friction item 40).

    `bin/private-commits.py` now tells a reviewer that the paths an annotated commit touched were
    excluded from the export rather than lost - PR 80 named commit 57b93b2, which changed only
    `bin/publish-review.py` and its tests, all excluded, and nothing in the packet said so. That claim
    is only as good as this function, and the tests a reviewer would write for it were written here
    instead: four shapes a wrong answer breaks, two of which a quick implementation gets wrong. A path
    under an excluded root that `KEPT` excepts is published (a naive prefix check over EXCLUDED calls it
    hidden), and a renamed file is published under a *different* name (a lookup by private path returns
    nothing and reads as "not published").
    """

    @classmethod
    def setUpClass(cls):
        """Load the exporter whose predicate is under test."""
        cls.mod = load_exporter()

    def test_a_published_script_answers_with_itself(self):
        """The common case: a tracked script nobody excludes is published under its own name."""
        for path in ("bin/check.sh", "bin/review-packet.sh", "bin/private-commits.py",
                     "tests/unit/test_review_packet.py"):
            self.assertEqual(path, self.mod.published_name(path),
                             "published_name() does not confirm %s is published" % path)

    def test_an_excluded_script_answers_none_and_names_no_name(self):
        """The answer the packet was missing: bin/publish-review.py is excluded, and must read as so."""
        for path in ("bin/publish-review.py", "bin/github-token.py", "bin/publish-open-pr.py",
                     "tests/unit/test_publish_review_base.py"):
            self.assertIn(path, self.mod.EXCLUDED, "%s is no longer excluded; this fixture lies" % path)
            self.assertIsNone(self.mod.published_name(path),
                              "published_name() gives %s a published name though EXCLUDED names it" % path)

    def test_a_kept_path_under_an_excluded_root_is_still_published(self):
        """`data` is excluded and `data/lab/sessions` is kept; matching only EXCLUDED calls it hidden.

        This is the shape that makes the packet's claim safe to automate: a run directory the ledger
        cites sits inside a root the export drops, and calling it unpublished would put a false "not
        published" note on a file a reader can open.
        """
        self.assertIn("data", self.mod.EXCLUDED, "the `data` exclusion is gone; this fixture lies")
        path = "data/lab/sessions/example.json"
        self.assertIn("data/lab/sessions", self.mod.KEPT, "KEPT no longer excepts sessions; this lies")
        self.assertEqual(path, self.mod.published_name(path),
                         "a KEPT path inside an excluded root was reported as unpublished")

    def test_a_document_off_the_allowlist_is_not_published(self):
        """`docs/` is default-deny, so a document no row names is still unpublished.

        The answer has to come from PUBLIC_DOCS, not only from EXCLUDED: half the unpublished documents
        are unpublished because nothing lists them, which no amount of EXCLUDED lookups would find.
        """
        self.assertNotIn("docs/PUBLISHING.md", self.mod.PUBLIC_DOCS,
                         "docs/PUBLISHING.md is allowlisted now; this fixture lies")
        self.assertIsNone(self.mod.published_name("docs/PUBLISHING.md"))
        listed = sorted(p for p in self.mod.PUBLIC_DOCS if p.endswith(".md"))[0]
        self.assertEqual(listed, self.mod.published_name(listed),
                         "an allowlisted document does not answer with its own name")

    def test_a_renamed_file_is_published_under_the_name_the_export_gives_it(self):
        """A body rewrite under a leaking filename publishes the same fact, so two files get new names."""
        for old, new in self.mod.RENAMES.items():
            self.assertEqual(new, self.mod.published_name(old),
                             "published_name() cannot say what %s is published as" % old)
        # `var/` is excluded outright, so nothing under it is published at any name.
        self.assertIsNone(self.mod.published_name("var/state/db.sqlite"))


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class InternalBookkeepingTest(unittest.TestCase):
    """Build bookkeeping in a published document is a leak of the process, not of a secret.

    Bundle numbers and work-item ids are how this project tracks its own build, and a quoted `data/`
    path is only useful if the export ships it: three of its subdirectories are published and the rest
    is not, so the third check asks the exporter which side a citation falls on rather than assuming
    (friction item 113). All three of these rot silently, so all three are checked.
    """

    @classmethod
    def setUpClass(cls):
        """Load the exporter for the public list."""
        cls.mod = load_exporter()

    def published_files(self):
        """Every published document, including the three outside docs/."""
        return [p for p in self.mod.PUBLIC_DOCS if p.endswith(".md")]

    def test_published_documents_do_not_discuss_unpublished_material(self):
        """Telling a reader about documents they cannot open reads as a gap in the project.

        A public page that says "design records are not published" addresses an internal decision to
        an external audience: the reader never knew those documents existed and cannot act on the
        note. Either describe the thing, or leave it out.
        """
        banned = (r"\bnot published\b", r"\bunpublished\b", r"\binternal (?:document|doc)s?\b",
                  r"\bdesign records?\b", r"\bhandoffs?\b",
                  # Notes addressed to the maintainer: a decision we have not taken, or a host only
                  # our deployment has.
                  r"\bowner (?:decision|directive)\b", r"\b" + PRIVATE_WEB_HOST + r"\b",
                  r"\butility\.is\b", r"\blab-web01\b", r"\bff-(?:apache|control|wp|fpm)\b")
        offenders = []
        for doc in self.published_files():
            for lineno, line in enumerate(open(os.path.join(ROOT, doc)).read().splitlines(), 1):
                for pattern in banned:
                    if re.search(pattern, line, re.IGNORECASE):
                        offenders.append((doc, lineno, re.search(pattern, line, re.I).group(0)))
        self.assertEqual(offenders, [], "published docs discuss unpublished material: %s" % offenders)

    def test_no_bundle_ids_in_published_documents(self):
        """A bundle id is a pointer to a plan only the maintainers can see."""
        offenders = []
        for doc in self.published_files():
            for lineno, line in enumerate(open(os.path.join(ROOT, doc)).read().splitlines(), 1):
                if re.search(r"Bundle\s+[A-Z][0-9]?\b", line):
                    offenders.append((doc, lineno, line.strip()[:60]))
        self.assertEqual(offenders, [], "build bookkeeping published: %s" % offenders)

    def test_no_published_document_cites_an_unpublished_path(self):
        """A quoted path promises the export has the file; the exporter decides whether it does.

        The old version of this check asked "does the path start with data/, var/, docs/design/ and
        docs/handoffs/" and called all of them pruned, so it refused a citation of a run directory the
        export ships (friction item 113). The question it is meant to ask is the one `published_name()`
        answers: is this path in the tree a reader gets.
        """
        offenders = []
        for doc in self.published_files():
            text = open(os.path.join(ROOT, doc), errors="replace").read()
            offenders.extend((doc, lineno, path) for lineno, path in
                             cited_unpublished_paths(text, self.mod))
        self.assertEqual(offenders, [],
                         "published documents cite paths the export does not ship: %s" % offenders)

    def test_the_citation_rule_separates_a_shipped_run_directory_from_a_dropped_one(self):
        """Both sides of the rule, pinned (friction item 113).

        A rule that flags everything protects nothing, so the fixture carries the exact citation the
        refusing lane wrote and every shape a careless implementation still gets wrong here: a `data`
        sibling that is not kept, a `var` match on the word `variants`, and a `docs/` path outside the
        three evidence roots. A renamed file's private name cannot be one of those shapes - the
        citation pattern only matches spans under the citable roots, and the exporter renames only
        files under `apache/` and `gateway/` - so that direction is pinned by the published_name()
        tests above, not by this fixture. Asserting the accepted side is the point - a check that
        only ever fails cannot tell the two apart.
        """
        fixture = "\n".join((
            "The run: `data/lab/poc-runs/CVE-2026-105519-20261211T123111Z/` and the deploy session",
            "`data/lab/sessions/cve-2026-105519-deploy-20261211T124947Z`, the capture",
            "`data/lab/posture/report.json`, the log `var/replay/cron.log`, the record",
            "`docs/design/ADR-0001.md` and the note `docs/handoffs/HANDOFF.md`.",
            "The word `variants` is not a path and `lab/exploits/CVE-2026-105519/manifest.json` is.",
        ))
        self.assertEqual([(3, "data/lab/posture/report.json"), (3, "var/replay/cron.log"),
                          (4, "docs/design/ADR-0001.md"), (4, "docs/handoffs/HANDOFF.md")],
                         cited_unpublished_paths(fixture, self.mod))
        # The accepted side on its own: three assertions over two shapes (a shipped `data/` directory
        # and the word `variants`), so the fix cannot be "match nothing" or "match everything".
        self.assertEqual([], cited_unpublished_paths(
            "the session lives in `data/lab/sessions/x`", self.mod))
        self.assertEqual([], cited_unpublished_paths("several `variants` were probed", self.mod))
        self.assertEqual([], cited_unpublished_paths(
            "the ledger row is `data/lab/poc-runs/CVE-2026-105519-20261211T123111Z/`", self.mod))


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class PublishedLayoutReferenceTest(unittest.TestCase):
    """A command printed in a published document has to run in the published tree (friction item 15).

    The export rewrites *identifiers* - hostnames, addresses, account names, this checkout's path - and
    nothing else, so prose that names a file can only be fixed at the source. Two shipped examples:
    `docs/EXPLOIT-CORPUS.md` told readers to run `.venv/bin/python bin/exploit-replay.py` although
    `.venv` is gitignored and no export has ever contained that interpreter, and `requirements-dev.txt`
    cited `bin/publish-review.py` and `bin/github-token.py`, both excluded from the export. Both read
    as instructions for a tree the reader does not have.

    The scope is a decision and is stated as one: the covered set is the documents the export's
    allowlist publishes (PUBLIC_DOCS) plus `requirements-dev.txt`. The root-level documents (README,
    CONTRIBUTING, CHANGELOG) and `skills/*.md` ship through the archive rather than the allowlist and
    carry the same two patterns - README's `source .venv/bin/activate` is legitimate, CONTRIBUTING's and
    CHANGELOG's `bin/export-public.py` are not - so widening the set moves four more files and is left
    to the item that names them instead of folded in here.
    """

    # A relative `.venv/bin/python` used as a command prefix. The forms a published document may use
    # are excluded instead of matched: `[ -x .venv/bin/python ]` and `echo .venv/bin/python` *resolve*
    # the interpreter the way the scripts in bin/ do, and `source .venv/bin/activate` activates a venv
    # the reader made. `${REPO}/.venv/bin/python` is the absolute form `repo_python()` prints.
    VENV_PREFIX = re.compile(r"(?<![\w$/.])\.venv/bin/python\s+(?![\]);|])(\S+)")
    # Any `bin/<script>` on a line, backticked or inside a code block: a reader copies what is inside a
    # fenced block, so it counts as much as prose does.
    BIN_SCRIPT = re.compile(r"(?<![\w/.-])(bin/[A-Za-z0-9._-]+\.(?:py|sh))")

    @classmethod
    def setUpClass(cls):
        """Load the exporter once and build the two sets the checks need."""
        cls.mod = load_exporter()
        cls.published = published_paths()
        cls.docs = sorted(p for p in cls.mod.PUBLIC_DOCS if p.endswith(".md")) + ["requirements-dev.txt"]

    def lines(self, doc):
        """The lines of one covered document, so a failure can name a line number."""
        with open(os.path.join(ROOT, doc), errors="replace") as handle:
            return handle.read().splitlines()

    def test_no_document_runs_a_script_with_the_checkout_venv(self):
        """`.venv` is never published, so `.venv/bin/python script.py` is a private-tree command."""
        offenders = []
        for doc in self.docs:
            for lineno, line in enumerate(self.lines(doc), 1):
                for match in self.VENV_PREFIX.finditer(line):
                    offenders.append((doc, lineno, match.group(0).strip()))
        self.assertEqual(offenders, [], "published docs invoke a script through the private venv: %s"
                         % offenders)

    def test_every_bin_script_a_document_names_is_published(self):
        """Naming `bin/x.py` promises a file; an excluded script is a promise the tree cannot keep."""
        offenders = []
        for doc in self.docs:
            for lineno, line in enumerate(self.lines(doc), 1):
                for script in self.BIN_SCRIPT.findall(line):
                    if os.path.normpath(script) not in self.published:
                        offenders.append((doc, lineno, script))
        self.assertEqual(offenders, [], "published docs name scripts the export does not publish: %s"
                         % offenders)

    def test_the_venv_pattern_rejects_the_broken_form_and_accepts_the_resolved_one(self):
        """A regex that matches nothing also passes everything, so pin both of its sides.

        The shipped defect was wording, and wording is what this pins: the broken invocation matches,
        the resolved one does not, and neither the venv-creation nor the activation line does.
        """
        broken = "0 4 * * 1  cd %s && .venv/bin/python bin/x.py" % CHECKOUT
        resolved = "  PYTHON=$([ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)"
        self.assertEqual([m.group(1) for m in self.VENV_PREFIX.finditer(broken)], ["bin/x.py"])
        self.assertEqual(list(self.VENV_PREFIX.finditer(resolved)), [])
        for fine in ("python3 -m venv .venv", ". .venv/bin/activate", "${REPO}/.venv/bin/python -c ''",
                     "`.venv/bin/pip` installs nothing here"):
            self.assertEqual(list(self.VENV_PREFIX.finditer(fine)), [], "legitimate form flagged: %s" % fine)

    def test_the_bin_pattern_separates_a_published_script_from_an_excluded_one(self):
        """Two names on one line, one offender: `bin/check.sh` ships, `bin/publish-review.py` does not.

        That pair is the exact mistake `requirements-dev.txt` shipped with - it cited two scripts and
        only one of them reaches the published tree - so the pattern has to separate them, not just
        exist.
        """
        found = self.BIN_SCRIPT.findall("run `bin/check.sh` or `bin/publish-review.py`")
        self.assertEqual(found, ["bin/check.sh", "bin/publish-review.py"])
        self.assertIn("bin/check.sh", self.published)
        self.assertNotIn("bin/publish-review.py", self.published,
                         "bin/publish-review.py is excluded; if that changes, this test must change")


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class PublishedTestImportTest(unittest.TestCase):
    """A published test module must import in the exported tree (friction item 116).

    The public gate runs every test module the export ships. `tests/unit/test_publish_records_published.py`
    was committed (1e885e3) loading `bin/publish-review.py` at import time - a file in `EXCLUDED` -
    and the PR #127 republish shipped a suite that died with FileNotFoundError, taking
    `tests/unit/test_test_modules_import.py` and six gate checks with it. The stage 3 lookup
    ("every test file that names a file the diff changes") matches test *names*, and no test name
    can say that the new file reads a script the export drops; the break lives in the export's file
    list, and nothing used to diff the outgoing list against `EXCLUDED`.

    Item 12 asked for `EXCLUDED` to be derived rather than hand-listed and was rejected - each entry
    is prose with a per-file reason - so the derivable half lives here: `unpublished_import_reads()`
    answers which repo files a module reads by being imported, and no published test module may
    have any. When a suite does, the two fixes are the ones already on the record: join `EXCLUDED`
    (17757f9's move for this file's own subject) or move the read behind a method or an `isfile`
    skip (17757f9's move for `tests/unit/test_closure_paths.py`). The fixtures below pin both sides
    of every shape, so the rule itself fails here rather than in the gate it protects.
    """

    EXCLUDED_SCRIPT = "bin/publish-review.py"      # in EXCLUDED: the file that broke the gate
    PUBLISHED_SCRIPT = "bin/check.sh"              # published: the accepted side of the same rule

    @classmethod
    def setUpClass(cls):
        """Load the exporter and the tracked list once; the fixtures are judged against both."""
        cls.mod = load_exporter()
        cls.tracked = set(tracked_paths())
        for script in (cls.EXCLUDED_SCRIPT, cls.PUBLISHED_SCRIPT):
            assert script in cls.tracked, "fixture presupposes %s is tracked" % script

    def findings(self, source, relpath="tests/unit/test_shape_fixture.py"):
        """What the rule says about `source` standing at `relpath`."""
        return unpublished_import_reads(source, relpath, self.mod, self.tracked)

    def test_a_module_level_load_of_an_excluded_script_is_a_finding(self):
        """The exact shape of 1e885e3: a module constant built from `__file__` and handed to the loader.

        `Path(__file__).resolve().parent... / "bin" / "publish-review.py"` evaluates to
        `bin/publish-review.py`, which the export does not ship, so importing this module in a
        public checkout raises FileNotFoundError. A rule that missed this shape - and the first
        attempt at it did, because the path is spelled from fragments - would not have caught the
        failure this suite exists for.
        """
        source = "\n".join((
            "import importlib.util, pathlib",
            "ROOT = pathlib.Path(__file__).resolve().parent.parent.parent",
            "SPEC = importlib.util.spec_from_file_location(",
            "    'subject', ROOT / 'bin' / 'publish-review.py')",
        ))
        self.assertEqual(self.findings(source), [self.EXCLUDED_SCRIPT])

    def test_the_same_load_inside_a_test_method_is_not_a_finding(self):
        """A method body runs when the suite runs it, not when the module is imported.

        `tests/unit/test_closure_paths.py` reads an excluded script inside one method and stays
        published with an `isfile` skip; the import that the public gate performs succeeds whether
        or not the file is there, so only module-level and class-level reads are findings.
        """
        source = "\n".join((
            "import importlib.util, pathlib",
            "ROOT = pathlib.Path(__file__).resolve().parent.parent.parent",
            "class OneCase(unittest.TestCase):",
            "    def test_one(self):",
            "        importlib.util.spec_from_file_location(",
            "            'subject', ROOT / 'bin' / 'publish-review.py')",
        ))
        self.assertEqual(self.findings(source), [])

    def test_a_load_of_a_published_script_is_not_a_finding(self):
        """The accepted side: a module that reads a published file imports fine in both trees."""
        source = "\n".join((
            "import importlib.util, pathlib, unittest",
            "ROOT = pathlib.Path(__file__).resolve().parent.parent.parent",
            "SPEC = importlib.util.module_from_spec(  # not really, but the read shape is the one",
            "    importlib.util.spec_from_file_location('s', ROOT / 'bin' / 'check.sh'))",
        ))
        self.assertEqual(self.findings(source), [])

    def test_a_path_stored_without_being_read_is_not_a_finding(self):
        """`tests/unit/test_review_packet.py` keeps `bin/export-public.py` in a constant and skips
        when the export has none; storing a path is not reading it, and only reads are findings.
        """
        stored = "\n".join((
            "import os, unittest",
            "ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            "SCRIPT = os.path.join(ROOT, 'bin', 'publish-review.py')",
            "class OneCase(unittest.TestCase):",
            "    def test_one(self):",
            "        pass",
        ))
        self.assertEqual(self.findings(stored), [],
                         "an assignment that spells the path but never reads it must stay silent")
        read = "\n".join((
            "import os, unittest",
            "ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            "open(os.path.join(ROOT, 'bin', 'publish-review.py'))",
            "class OneCase(unittest.TestCase):",
            "    def test_one(self):",
            "        pass",
        ))
        self.assertEqual(self.findings(read), [self.EXCLUDED_SCRIPT],
                         "the same path, actually opened at module level, IS a finding")

    def test_an_untracked_path_is_never_a_finding(self):
        """Only tracked files can appear in an export, so a fixture reading a temp path is silent."""
        source = "\n".join((
            "import os, unittest",
            "ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            "open(os.path.join(ROOT, 'not-a-tracked-file.json'))",
        ))
        self.assertEqual(self.findings(source), [])

    def test_a_class_level_read_is_a_finding(self):
        """Class bodies execute at import, so a read there runs in the public tree."""
        source = "\n".join((
            "import os, unittest",
            "ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            "class OneCase(unittest.TestCase):",
            "    DATA = open(os.path.join(ROOT, 'bin', 'publish-review.py'))",
            "    def test_one(self):",
            "        pass",
        ))
        self.assertEqual(self.findings(source), [self.EXCLUDED_SCRIPT])

    def test_a_read_inside_the_main_guard_is_not_a_finding(self):
        """`if __name__ == "__main__":` executes the file, it does not import it.

        The same statement ungated is a finding (the fixture above), so this pins the exclusion
        rather than passing because nothing is recognised at all.
        """
        guarded = "\n".join((
            "import os",
            "ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            'if __name__ == "__main__":',
            "    open(os.path.join(ROOT, 'bin', 'publish-review.py'))",
        ))
        self.assertEqual(self.findings(guarded), [],
                         "a read only inside the main guard never runs when the module is imported")

    def test_an_open_mode_is_not_mistaken_for_a_path(self):
        """`open(path, 'w')` reads one file; the mode is a setting, not a second file."""
        source = "\n".join((
            "import os",
            "ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            "open(os.path.join(ROOT, 'bin', 'check.sh'), 'w')",
        ))
        self.assertEqual(module_reads(ast.parse(source), "tests/unit/test_shape_fixture.py"),
                         {"bin/check.sh"}, "the 'w' mode must not be read as a path")

    def test_a_path_spelled_as_an_f_string_or_with_str_still_resolves(self):
        """The expensive direction is a read the rule cannot see, so the common spellings resolve.

        `f"{ROOT}/bin/x.py"` and `str(os.path.join(ROOT, "bin", "x.py"))` name the same file as
        `Path(...) / "bin" / "x.py"`; a rule that recognised only the last two reported nothing for
        the first two, and the failure it exists for (friction item 116) is exactly a miss.
        """
        prefix = ("import os",
                  "ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))")
        for line in ("open(f'{ROOT}/bin/publish-review.py')",
                     "open(str(os.path.join(ROOT, 'bin', 'publish-review.py')))"):
            self.assertEqual(self.findings("\n".join(prefix + (line,))), [self.EXCLUDED_SCRIPT], line)

    def test_no_published_test_module_reads_a_file_the_export_drops(self):
        """The gate itself: run the rule over every tracked test module the export ships.

        An offender means one of two fixes, both already precedented: add the module to `EXCLUDED`
        beside its subject, or move the offending read out of import time. The failure message names
        the file and the path it reads, so the next session does not have to rediscover the pattern.
        """
        candidates = sorted(p for p in self.tracked
                            if p.startswith("tests/") and os.path.basename(p).startswith("test_")
                            and p.endswith(".py") and self.mod.published_name(p) is not None)
        self.assertGreater(len(candidates), 40,
                           "the gate is about to check almost nothing: a gate that iterates an empty "
                           "list passes and protects nothing, which is the guard "
                           "tests/unit/test_test_modules_import.py:167 pins for its own module list")
        offenders = []
        for path in candidates:
            if not os.path.isfile(os.path.join(ROOT, path)):
                continue  # tracked but absent from the worktree: nothing to read, so not a finding
            with open(os.path.join(ROOT, path), errors="replace") as handle:
                source = handle.read()
            for read in unpublished_import_reads(source, path, self.mod, self.tracked):
                offenders.append("%s reads %s at import time" % (path, read))
        self.assertEqual(offenders, [],
                         "published test modules import files the export does not ship (friction "
                         "item 116): %s" % offenders)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class PublicDocsAllowlistTest(unittest.TestCase):
    """The allowlist is the contract; these tests describe what it means in practice."""

    @classmethod
    def setUpClass(cls):
        """Load the exporter once and read the public list."""
        cls.mod = load_exporter()
        cls.public = set(cls.mod.PUBLIC_DOCS)

    def test_every_allowlisted_document_exists(self):
        """An allowlist naming a missing file publishes nothing and hides the mistake."""
        missing = [p for p in self.public if not os.path.isfile(os.path.join(ROOT, p))]
        self.assertEqual(missing, [], "allowlisted but absent: %s" % missing)

    def test_an_internal_document_is_dropped_and_its_directory_removed(self):
        """Default-deny: a new file under docs/ is internal until someone says otherwise."""
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "export")
            for rel in ("docs/README.md", "docs/design/ADR-0001.md",
                        "docs/handoffs/HANDOFF.md", "docs/new-internal-note.md"):
                path = os.path.join(dest, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                open(path, "w").write("# %s\n" % rel)
            dropped = dict(self.mod.prune_docs(__import__("pathlib").Path(dest)))
            self.assertIn("docs/design/ADR-0001.md", dropped)
            self.assertIn("docs/handoffs/HANDOFF.md", dropped)
            self.assertIn("docs/new-internal-note.md", dropped)
            self.assertNotIn("docs/README.md", dropped)
            self.assertFalse(os.path.exists(os.path.join(dest, "docs/design")),
                             "an emptied internal directory must not survive: its name is a hint")

    def test_no_public_document_links_to_an_internal_one(self):
        """A link to an unpublished file is a 404 the reader finds instead of an answer."""
        link = re.compile(r"\[[^\]]*\]\(([^)\s#]+)")
        allowed = {os.path.normpath(p) for p in self.public}
        offenders = []
        for doc in self.public:
            try:
                text = open(os.path.join(ROOT, doc)).read()
            except OSError:
                continue
            for target in link.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                resolved = os.path.normpath(os.path.join(os.path.dirname(doc), target))
                if not resolved.startswith("docs/"):
                    continue
                if resolved not in allowed:
                    # An anchor on an allowed document resolves to that document.
                    if resolved.split("#")[0] in allowed:
                        continue
                    offenders.append((doc, target, resolved))
        self.assertEqual(offenders, [],
                         "public docs link to unpublished files: %s" % offenders)

    def test_the_public_root_readme_does_not_link_to_internal_documents(self):
        """The front door is the most likely place to leak a link to a design record."""
        public = {os.path.normpath(p) for p in self.public}
        text = open(os.path.join(ROOT, "README.md")).read()
        offenders = []
        for target in re.findall(r"\[[^\]]*\]\(([^)\s#]+)", text):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            resolved = os.path.normpath(target)
            if resolved.startswith("docs/") and resolved not in public:
                offenders.append(target)
        self.assertEqual(offenders, [], "README links to unpublished docs: %s" % offenders)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class PruneTest(unittest.TestCase):
    """`prune()`: what an excluded root leaves behind, and how many walks it takes to find out.

    Until friction item 191 this function had no test: `published_name()` and `prune_docs()` were
    pinned here and `prune()` was not - `grep 'mod.prune(' tests/` answered nothing - and that is how
    its cost went unnoticed. It called `target.rglob("*")` once per directory to ask whether that
    directory still held a file, so pruning `data` walked 6059 paths 572 times: 321s of a 337s export,
    which put this suite past the 300s per-file ceiling `bin/packet-tests.py` gives any one suite and
    left the release record reading `failed (timed out after 300s)` - a cost bug reported as a missing
    answer, and the reason the number now has a test instead of a stopwatch.

    Two claims, because either alone would not have caught it:

      * the rules - a refused file under an excluded root is deleted and reported, a `KEPT` file stays
        along with the directories above it, and a directory is removed exactly when nothing below it
        survived. That is the friction-12 shape, executed rather than only asserted through the
        predicate `PublishedNameTest` checks;
      * the cost - one listing per existing excluded root. The count of walks is the assertion, not a
        duration: a wall clock disagrees on every loaded host, and the number of walks is the defect
        itself rather than a proxy for it.
    """

    @classmethod
    def setUpClass(cls):
        """Load the exporter whose `prune()` is under test."""
        cls.mod = load_exporter()

    def export_with(self, tmp, rels):
        """An export directory holding `rels`, each file containing its own path."""
        dest = os.path.join(tmp, "export")
        for rel in rels:
            path = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("%s\n" % rel)
        return dest

    def test_prune_reports_and_deletes_exactly_the_files_the_export_refuses(self):
        """Refuse means unlink and report; keep means stay; and an emptied directory goes with it.

        One fixture, three shapes, each a different wrong answer: an excluded file beside a published
        one (report it, leave its neighbour alone), a `KEPT` file inside the excluded `data` root (stay,
        and keep `data/lab/sessions` and `data/lab` alive above it), and a run directory in that same
        root whose only file is refused (the file goes, and so do the two directories that held it).
        `bin/publish-review.py` is excluded as a file rather than a root, so the fixture also covers
        the branch that unlinks a named file and reports it under its own name.
        """
        with tempfile.TemporaryDirectory() as tmp:
            sizes = {rel: len(rel) + 1 for rel in
                     ("bin/check.sh", "bin/publish-review.py", "data/lab/sessions/example.json",
                      "data/runs/2026-12-01/log.txt", "var/state/db.sqlite")}
            dest = self.export_with(tmp, sorted(sizes))
            rows = {rel: (count, size) for rel, count, size in self.mod.prune(pathlib.Path(dest))}
            self.assertEqual({"bin/publish-review.py": (1, sizes["bin/publish-review.py"]),
                              "data": (1, sizes["data/runs/2026-12-01/log.txt"]),
                              "var": (1, sizes["var/state/db.sqlite"])}, rows,
                             "prune() reported something other than what it was asked to remove")
            self.assertTrue(os.path.isfile(os.path.join(dest, "bin/check.sh")),
                            "a published script next to an excluded one must survive")
            self.assertFalse(os.path.exists(os.path.join(dest, "bin/publish-review.py")),
                             "an excluded script was reported but left on disk")
            self.assertTrue(os.path.isfile(os.path.join(dest, "data/lab/sessions/example.json")),
                            "a KEPT file inside an excluded root must survive")
            self.assertTrue(os.path.isdir(os.path.join(dest, "data/lab")),
                            "the directories above a kept file must survive")
            self.assertFalse(os.path.exists(os.path.join(dest, "data/runs")),
                             "a directory emptied by the prune must not advertise the run it held")

    def test_prune_lists_each_excluded_root_once_not_once_per_directory(self):
        """One `rglob` per existing excluded root, which is what "linear in the tree" means here.

        The fixture is 11 directories holding 9 files under `data`; the old shape listed it once for
        its own loop and then once more per directory to answer "is this directory still empty" - 12
        listings, where 573 of them over 6631 paths on the real tree cost the 321s. Fixing the cost
        without a test for it would leave the same regression to be rediscovered as another timeout
        (friction item 191), so the count is asserted next to the result of the walk.
        """
        with tempfile.TemporaryDirectory() as tmp:
            rels = ["data/lab/sessions/example.json"]  # KEPT, so `data` itself survives
            rels += ["data/runs/d%02d/log.txt" % index for index in range(8)]
            dest = self.export_with(tmp, sorted(rels))
            walked = []
            real_rglob = pathlib.Path.rglob

            def counting_rglob(path, *args, **kwargs):
                """Count every listing of `path`, then list it for real."""
                walked.append(str(path))
                return list(real_rglob(path, *args, **kwargs))

            pathlib.Path.rglob = counting_rglob
            try:
                rows = {rel: count for rel, count, _size in self.mod.prune(pathlib.Path(dest))}
            finally:
                pathlib.Path.rglob = real_rglob
            self.assertEqual([os.path.join(dest, "data")], walked,
                             "prune() walked the tree %d time(s); one listing per excluded root is the "
                             "fix for friction item 191 and one per directory is the defect" % len(walked))
            self.assertEqual({"data": 8}, rows,
                             "the single walk did not remove the eight refused files")


def write_export(module, tmp, pre, post=None):
    """An export directory plus the snapshot `main()` takes, as (dest, before).

    `pre` maps a relative path to the file's pre-export text; `post` names the files `rewrite()`
    would have replaced, written over afterwards. The order is the one main() uses - write,
    snapshot with `evidence_hashes`, rewrite - so a file's recorded digest and its bytes differ
    exactly when the export changed it, and the snapshot comes from the function main() calls
    rather than a map the test could get wrong. Shared by `PublicationNoteTest` and
    `RecordedDigestAuditTest`, which differ only in what the files hold.
    """
    dest = pathlib.Path(tmp) / "export"
    for rel, text in pre.items():
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    before = module.evidence_hashes(dest)
    for rel, text in (post or {}).items():
        (dest / rel).write_text(text)
    return dest, before


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class PublicationNoteTest(unittest.TestCase):
    """Which note the exporter writes, beside which file, and when it writes none.

    Two defects shipped before this test existed, and the release that fixed them shipped without
    one, so both could have regressed silently:

    * the note *text* was chosen with `path.parts[:2]`, and `path` is absolute - so for an export
      in any directory but one literally named `lab`, the comparison failed and every ledger
      manifest got the run-directory wording;
    * the pre-export snapshot covered `data/lab/**` only, so a rewritten `lab/exploits/<CVE>/
      manifest.json` had nothing to compare against, and a file is only noted when its bytes
      changed - so the published ledger entry quoted private hashes with no note beside them.

    The first is caught by building the destination anywhere other than a directory named `lab`
    (a temporary directory is), the second by calling the same snapshot function `main()` calls
    rather than by hand-building the map it returns.
    """

    @classmethod
    def setUpClass(cls):
        """Load the exporter once."""
        cls.mod = load_exporter()

    def build(self, tmp, files, rewritten):
        """A destination tree plus the snapshot `main()` would have taken before the rewrite.

        `files` are written, the snapshot is taken over them, then `rewritten` are overwritten - the
        order main() uses, so a file's recorded digest and its bytes differ exactly when the export
        changed it. The work lives in `write_export`, shared with `RecordedDigestAuditTest`; the
        placeholder text is what this class cares about (it asserts wording, not digests).
        """
        return write_export(self.mod, tmp,
                            dict((rel, '{"pre-export": "%s"}\n' % rel) for rel in files),
                            dict((rel, '{"post-export": "%s"}\n' % rel) for rel in rewritten))

    def test_a_rewritten_ledger_manifest_gets_the_ledger_note(self):
        """The ledger gets its own wording even when the export lives nowhere near `lab`."""
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = self.build(tmp, ["lab/exploits/FOO/manifest.json",
                                            "data/lab/sessions/s1/session.json"],
                                     ["lab/exploits/FOO/manifest.json",
                                      "data/lab/sessions/s1/session.json"])
            # The regression this pins is f732dbf choosing the note *text* with
            # `path.parts[:2]` on an absolute path; d7ab6a6 fixed it to
            # `path.relative_to(dest).parts[:2]`. That bug wrote the right files with the wrong
            # wording, so the assertions that fail if it comes back are the two wording checks
            # below. What this line replaces - `assertNotEqual(dest.parts[0], "lab")` - could not
            # fail in either version, because an absolute path always starts with `/`; and neither
            # could the check that stood in its place for one commit,
            # `assertFalse((dest / "PUBLICATION.md").exists())`: the candidate globs are
            # `data/lab/**` and `lab/exploits/**/manifest.json`, so the directory a note is
            # written to is never the export root. Naming the whole set of notes is the form that
            # does say something: it fails if the count or the placement of notes ever moves.
            self.assertEqual(self.mod.note_rewritten_evidence(dest, before), 2)
            self.assertEqual(sorted(str(p.relative_to(dest)) for p in dest.rglob("PUBLICATION.md")),
                             ["data/lab/sessions/s1/PUBLICATION.md",
                              "lab/exploits/FOO/PUBLICATION.md"])
            ledger = (dest / "lab/exploits/FOO/PUBLICATION.md").read_text()
            run = (dest / "data/lab/sessions/s1/PUBLICATION.md").read_text()
            self.assertIn("This ledger manifest was rewritten", ledger)
            self.assertIn("**private**", ledger)  # the note that names the private tree
            self.assertIn("Identifiers in this run directory were rewritten", run)
            self.assertNotEqual(ledger, run, "one note text for both kinds is how the bug looked")

    def test_a_file_the_export_did_not_change_gets_no_note(self):
        """No rewrite, no note: the note is a statement about a change, not about the directory."""
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = self.build(tmp, ["data/lab/poc-runs/r1/summary.json", "docs/README.md"],
                                      [])
            self.assertEqual(self.mod.note_rewritten_evidence(dest, before), 0)
            self.assertFalse((dest / "data/lab/poc-runs/r1/PUBLICATION.md").exists())

    def test_the_snapshot_covers_the_ledger_manifests_and_the_run_directories(self):
        """The snapshot is what makes a manifest `changed`; leaving it out published a silent note.

        Only the four published evidence families count; a stray json beside a manifest is not
        evidence and must not create a note of its own.
        """
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = self.build(tmp, ["data/lab/sessions/s1/session.json",
                                            "data/lab/sessions/s1/requests.jsonl",
                                            "data/lab/poc-runs/r1/summary.json",
                                            "data/lab/smuggle-runs/g1/summary.json",
                                            "lab/exploits/FOO/manifest.json",
                                            "lab/exploits/FOO/other.json",
                                            "controller/signatures/signatures.yaml",
                                            "README.md"], [])
            self.assertEqual(set(before), {
                "data/lab/sessions/s1/session.json", "data/lab/sessions/s1/requests.jsonl",
                "data/lab/poc-runs/r1/summary.json", "data/lab/smuggle-runs/g1/summary.json",
                "lab/exploits/FOO/manifest.json"})

    def test_an_existing_note_is_left_alone(self):
        """A note written by an earlier export of the same tree is not rewritten every run."""
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = self.build(tmp, ["lab/exploits/FOO/manifest.json"],
                                      ["lab/exploits/FOO/manifest.json"])
            note = dest / "lab/exploits/FOO/PUBLICATION.md"
            note.write_text("# Written by the previous export\n")
            self.assertEqual(self.mod.note_rewritten_evidence(dest, before), 0)
            self.assertEqual(note.read_text(), "# Written by the previous export\n")


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class RecordedDigestAuditTest(unittest.TestCase):
    """A run-directory note reports the digests it checked instead of promising them (friction-135).

    The shipped sentence was "a file that carried none [an estate identifier] is published byte for
    byte, so most of the recorded hashes still verify exactly". PR #140's run directory disproved
    it: 0 of its 76 `body_sha256` values were the digest of the body file their own row cites,
    because the harness had hashed `str(payload)`, the `b'...'` repr - fixed for future runs in
    `lab/dlink-151073/gw-ab.py` at e3d0706, and nothing fixed the published copy or the note over
    it. A reviewer read the sentence, hashed a body file, and reported "published bodies are not the
    recorded bytes" as a refuted finding that cost a verifier round: the third entry of the class
    friction-92 opened (a generated document asserting something its own bytes refute).

    The fix is a check, so the test is one too rather than a wording preference. The fixture below
    is an export whose record holds one digest in each of the six buckets `digest_audit`
    distinguishes; the assertions pin the tally and pin the old promise *out* of the text. If the
    exporter ever goes back to describing a file it has not read, the assertion that the promise is
    absent is the one that fails, which is the point.
    """

    POLICY_PRIVATE = "policy = private\n"
    BODY_OK = "HTTP/1.1 200 OK\r\n\r\n<html>ok</html>\n"
    BODY_REPR = "HTTP/1.1 404 Not Found\r\n\r\n<!DOCTYPE html>\n"

    @classmethod
    def setUpClass(cls):
        """Load the exporter once."""
        cls.mod = load_exporter()

    @staticmethod
    def digest(text):
        """The sha256 a record would hold for a file whose bytes are `text`."""
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def six_bucket(self, tmp):
        """An export holding one recorded digest in each bucket the audit knows, as (dest, before).

        `arms.json` is rewritten (so it gets a note) and every digest in it is placed so it can only
        land in one bucket: `with/policy.toml` rewritten and its private digest recorded
        (`pre_export`), a body published unchanged (`matching`), a body whose row holds
        `sha256(str(bytes))` (`repr_of_bytes`, the friction-135 shape), a body whose row holds an
        unrelated digest (`foreign`), a body the export does not publish (`unpublished`), and a
        `detection_sha256` with no `detection` beside it (`unresolved`).
        """
        digest = self.digest
        record = {"arms": [{
            "policy": "with/policy.toml",
            "policy_sha256": digest(self.POLICY_PRIVATE),
            "detection_sha256": "b" * 64,
            "rows": [
                {"body_file": "with/bodies/GET_ok", "body_sha256": digest(self.BODY_OK)},
                {"body": "a=1&b=2", "body_file": "with/bodies/GET_repr",
                 "body_sha256": digest(str(self.BODY_REPR.encode("utf-8")))},
                {"body_file": "with/bodies/GET_other", "body_sha256": "f" * 64},
                {"body_file": "with/bodies/GET_absent", "body_sha256": "a" * 64},
            ],
        }]}
        return write_export(
            self.mod, tmp,
            {"data/lab/poc-runs/r1/arms.json": '{"pre-export": "the private record"}\n',
             "data/lab/poc-runs/r1/with/policy.toml": self.POLICY_PRIVATE,
             "data/lab/poc-runs/r1/with/bodies/GET_ok": self.BODY_OK,
             "data/lab/poc-runs/r1/with/bodies/GET_repr": self.BODY_REPR,
             "data/lab/poc-runs/r1/with/bodies/GET_other": "HTTP/1.1 200 OK\r\n\r\nother\r\n"},
            {"data/lab/poc-runs/r1/arms.json": json.dumps(record, indent=1) + "\n",
             "data/lab/poc-runs/r1/with/policy.toml": "policy = published\n"})

    def test_every_digest_names_the_file_it_is_the_digest_of(self):
        """`<name>_sha256` is paired the way the project's own records pair them, not guessed.

        `body_sha256` resolves through `body_file` even in a row that also carries a `body` field
        holding the request payload as text - hashing that text is the friction-135 mistake - a
        `detection_sha256` with no `detection` key resolves to nothing rather than to a plausible
        file, and a value that is not a hex digest is not a digest record at all.
        """
        with tempfile.TemporaryDirectory() as tmp:
            dest, _before = self.six_bucket(tmp)
            record = dest / "data/lab/poc-runs/r1/arms.json"
            self.assertEqual(
                [("arms[0]/policy_sha256", "with/policy.toml"),
                 ("arms[0]/detection_sha256", None),
                 ("arms[0]/rows[0]/body_sha256", "with/bodies/GET_ok"),
                 ("arms[0]/rows[1]/body_sha256", "with/bodies/GET_repr"),
                 ("arms[0]/rows[2]/body_sha256", "with/bodies/GET_other"),
                 ("arms[0]/rows[3]/body_sha256", "with/bodies/GET_absent")],
                [(where, cited) for where, _value, cited in self.mod.recorded_digests(record)])

    def test_the_audit_sorts_six_digests_into_six_answers(self):
        """One digest per bucket, and none of the six counts is allowed to borrow another's value."""
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = self.six_bucket(tmp)
            self.assertEqual(
                {"total": 6, "matching": 1, "pre_export": 1, "repr_of_bytes": 1, "foreign": 1,
                 "unpublished": 1, "unresolved": 1},
                self.mod.digest_audit(dest / "data/lab/poc-runs/r1/arms.json", dest, before))

    def test_the_note_prints_the_tally_and_drops_the_promise(self):
        """The note quotes numbers, and the sentence friction-135 reported is gone from it."""
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = self.six_bucket(tmp)
            # Two notes, not one: arms.json sits in `r1/` and the rewritten policy.toml in `r1/with/`,
            # and a note belongs to every directory whose published bytes differ from the private ones.
            self.assertEqual(2, self.mod.note_rewritten_evidence(dest, before))
            note = (dest / "data/lab/poc-runs/r1/PUBLICATION.md").read_text()
            self.assertIn("Identifiers in this run directory were rewritten", note)
            self.assertIn("Digest audit of `arms.json`", note)
            self.assertIn("Of the 6 `sha256` values in that file", note)
            self.assertIn("* 1 - the digest of the published file the record names", note)
            self.assertIn("* 1 - the digest of its Python repr", note)
            self.assertIn("* 1 - the digest of its pre-export bytes", note)
            self.assertNotIn("most of the recorded hashes still verify exactly", note,
                             "the note is back to promising what it has not measured")

    def test_a_note_written_from_an_all_matching_record_still_shows_every_count(self):
        """A clean record prints the same six counts, so a silent line cannot hide a zero.

        The failure mode this guards is the one the old note had in reverse: a note that lists only
        what it found invites a reader to read silence as "nothing wrong here" without knowing what
        was counted.
        """
        with tempfile.TemporaryDirectory() as tmp:
            body = "HTTP/1.1 200 OK\r\n\r\nonly body\r\n"
            record = {"arms": [{"rows": [{"body_file": "with/bodies/GET_one",
                                          "body_sha256": self.digest(body)}]}]}
            dest, before = write_export(
                self.mod, tmp,
                {"data/lab/poc-runs/r2/arms.json": '{"pre-export": "private"}\n',
                 "data/lab/poc-runs/r2/with/bodies/GET_one": body},
                {"data/lab/poc-runs/r2/arms.json": json.dumps(record, indent=1) + "\n"})
            self.assertEqual(1, self.mod.note_rewritten_evidence(dest, before))
            note = (dest / "data/lab/poc-runs/r2/PUBLICATION.md").read_text()
            self.assertIn("* 1 - the digest of the published file the record names", note)
            for line in ("* 0 - the digest of its pre-export bytes",
                         "* 0 - the digest of its Python repr",
                         "* 0 - none of the above",
                         "* 0 - the file it names is not published here",
                         "* 0 - the record gives a digest and names no file"):
                self.assertIn(line, note)

    def test_a_log_that_quotes_a_hash_says_it_cannot_be_rechecked(self):
        """A non-JSON evidence file has no field pairing to audit, so the note stops claiming.

        Hashing a guessed file and reporting the result is how a note re-joins the friction-92 class,
        so the wording says the values name the private file and leaves the arithmetic alone.
        """
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = write_export(
                self.mod, tmp,
                {"data/lab/poc-runs/r3/response.log": "HTTP/1.1 200 OK\r\nx-sha256: private\n"},
                {"data/lab/poc-runs/r3/response.log": "HTTP/1.1 200 OK\r\nx-sha256: " + "c" * 64 +
                 "\n"})
            self.assertEqual(1, self.mod.note_rewritten_evidence(dest, before))
            note = (dest / "data/lab/poc-runs/r3/PUBLICATION.md").read_text()
            self.assertIn("cannot be re-checked from the published tree", note)
            self.assertNotIn("Digest audit of", note)
            self.assertNotIn("most of the recorded hashes still verify exactly", note)

    def test_a_directory_with_nothing_to_report_says_exactly_that(self):
        """No digest, no hash-shaped string: the short note, unchanged from the one that was right."""
        with tempfile.TemporaryDirectory() as tmp:
            dest, before = write_export(
                self.mod, tmp,
                {"data/lab/poc-runs/r4/notes.txt": "provisioned, nothing hashed\n"},
                {"data/lab/poc-runs/r4/notes.txt": "provisioned, nothing hashed (published)\n"})
            self.assertEqual(1, self.mod.note_rewritten_evidence(dest, before))
            note = (dest / "data/lab/poc-runs/r4/PUBLICATION.md").read_text()
            self.assertIn("Nothing in this directory records a `sha256` of its own", note)
            self.assertNotIn("Digest audit of", note)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class ManifestAndCheckTest(unittest.TestCase):
    """`--manifest` and `--check`: what the export publishes, and whether a tree holds all of it.

    Friction-68. PR #88's head (4533a05f) was published from an export carrying seven paths where the
    tree it was built from published eleven, and every review of that packet was unanimous about a
    release that had not shipped them. `bin/publish-if-drift.sh` had one test on the export directory:
    that `README.md` exists - and a short export always has one. `--check` is the exporter's own list
    (`published_name()` over `git ls-tree`), so the publisher can measure an export against the tree it
    claims to be without restating the publish rule in bash (friction-12), and this class is the test
    that would have caught it.

    Both flags are exercised on a scratch checkout with the exporter copied into its `bin/`: `REPO` is
    derived from the script's own location, so the copy answers for its own repository, and neither
    flag builds a tree, so neither needs the Rust toolchain.
    """

    # The six shapes `published_name()` answers for, in seven entries: a published script, an excluded
    # one, an allowlisted document, an internal document, a kept file under an excluded root, and a
    # rename - the vhost whose private name is `PRIVATE_WEB_HOST` and whose published name the
    # `PUBLISHED` list spells out below, so neither side of that pair is inferred from the other.
    TREE = {
        "bin/check.sh": "#!/bin/sh\n",
        "bin/publish-review.py": "#!/usr/bin/env python3\n",
        "docs/README.md": "# docs\n",
        "docs/PUBLISHING.md": "# publishing\n",
        "data/run.log": "a run log under an excluded root\n",
        "data/lab/sessions/example.json": "{}\n",
        "apache/" + PRIVATE_WEB_HOST + ".httpd.conf": "# a vhost that ships as lab-web01\n",
    }
    PUBLISHED = ["bin/check.sh", "docs/README.md", "data/lab/sessions/example.json",
                 "apache/lab-web01.httpd.conf"]

    @classmethod
    def setUpClass(cls):
        """A scratch repository at `bin/export-public.py`, committed as one revision."""
        scratch = os.path.join(ROOT, "tmp") if os.path.isdir(os.path.join(ROOT, "tmp")) else None
        cls._tmp = tempfile.TemporaryDirectory(prefix="ff-manifest-", dir=scratch)
        cls.repo = cls._tmp.name
        cls.git("init", "-q", "-b", "main")
        os.makedirs(os.path.join(cls.repo, "bin"), exist_ok=True)
        shutil.copy(os.path.join(ROOT, "bin", "export-public.py"),
                    os.path.join(cls.repo, "bin", "export-public.py"))
        for rel, body in cls.TREE.items():
            path = os.path.join(cls.repo, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(body)
        cls.git("add", "-A")
        cls.git("commit", "-q", "-m", "chore(test): a tree with one of each publish shape")
        cls.first_rev = cls.git("rev-parse", "HEAD").strip()

    @classmethod
    def tearDownClass(cls):
        """Drop the scratch repository built for this class."""
        cls._tmp.cleanup()

    @classmethod
    def git(cls, *args):
        """Run git in the scratch repository, or fail the test with git's own words."""
        done = subprocess.run(["git", "-C", cls.repo,
                               "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
                              capture_output=True, text=True)
        if done.returncode != 0:
            raise AssertionError("git %s failed: %s" % (" ".join(args), done.stderr.strip()))
        return done.stdout

    @classmethod
    def add(cls, rel, body=""):
        """Commit one new file, so a revision can be compared with the one before it."""
        path = os.path.join(cls.repo, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(body)
        cls.git("add", "-A")
        cls.git("commit", "-q", "-m", "chore(test): add %s" % rel)

    def export(self, *args):
        """Run the scratch exporter with `args`, returning (exit status, stdout+stderr)."""
        done = subprocess.run([sys.executable,
                               os.path.join(self.repo, "bin", "export-public.py"), *args],
                              capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    def export_at(self, rev):
        """The manifest lines for `rev`."""
        status, output = self.export("--manifest", "--rev", rev)
        self.assertEqual(0, status, output)
        return output.split()

    def test_manifest_lists_exactly_the_paths_the_exporter_publishes(self):
        """The list is `published_name()` over the revision, not a shorter list someone maintained.

        The four answers that a careless list gets wrong are all here: the excluded script and the
        non-allowlisted document must be absent, the kept file under the excluded `data` root must be
        present, and the renamed file must appear under its published name, never its private one.
        """
        self.assertEqual(sorted(self.PUBLISHED), self.export_at(self.first_rev))

    def test_manifest_names_a_revision_and_answers_for_that_revision_alone(self):
        """`--rev` is the tree being asked about, which is how a stale export shows up.

        PR #88's export was built from one commit while the tree had moved to another, and nothing in
        the pipeline could say which tree the export came from. Asking for a revision explicitly is what
        makes the comparison possible at all.
        """
        self.add("tests/unit/test_review_claim.py", "# the four cases of an expired claim\n")
        self.assertNotIn("tests/unit/test_review_claim.py", self.export_at(self.first_rev),
                         "--rev still answers for HEAD; the first revision had no such file")
        self.assertIn("tests/unit/test_review_claim.py", self.export("--manifest")[1],
                      "the manifest does not follow HEAD")

    def test_a_path_the_tree_has_and_the_export_lacks_is_refused(self):
        """The friction-68 failure, reproduced: an export narrower than the tree it was built from.

        The export holds everything but `tests/unit/test_review_claim.py` - the exact path the ledger
        records as `exists on disk, but not in 4533a05f` - so the publisher cannot call the tree
        published and move on.
        """
        self.add("tests/unit/test_review_claim.py", "# the four cases of an expired claim\n")
        missing_path = os.path.join(self.repo, "export")
        for rel in [p for p in self.export("--manifest")[1].split()
                    if p != "tests/unit/test_review_claim.py"]:
            path = os.path.join(missing_path, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("# exported\n")
        with open(os.path.join(missing_path, ".published-tree"), "w", encoding="utf-8") as handle:
            handle.write("Private commit: %s\n" % self.git("rev-parse", "HEAD").strip())
        status, output = self.export("--check", missing_path)
        self.assertEqual(1, status, output)
        self.assertIn("missing    tests/unit/test_review_claim.py", output)
        self.assertIn("refuse", output.lower())

    def test_a_complete_export_is_accepted_and_generated_files_are_not_refused(self):
        """A directory holding every published path passes, and the extras an export writes are noted.

        `.published-tree` and the `PUBLICATION.md` notices are generated rather than tracked, so the
        guard refuses only what is missing; a guard that also refused the extras would invent a new
        failure mode instead of closing the one it was written for.
        """
        complete = os.path.join(self.repo, "complete")
        for rel in self.export("--manifest")[1].split():
            path = os.path.join(complete, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("# exported\n")
        for extra in (".published-tree", "data/lab/sessions/PUBLICATION.md"):
            path = os.path.join(complete, extra)
            os.makedirs(os.path.dirname(path) or complete, exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("# generated by the exporter\n")
        status, output = self.export("--check", complete)
        self.assertEqual(0, status, output)
        self.assertIn("complete", output)
        self.assertIn("generated  1 path", output, "PUBLICATION.md is generated, and must not be refused")

    def test_the_export_command_still_needs_a_destination(self):
        """Making --out optional must not turn a bare call into a silent success."""
        status, output = self.export()
        self.assertEqual(2, status, output)
        self.assertIn("--out", output)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class StampedContentTest(unittest.TestCase):
    """The stamp records what the tree contains, and `--verify-stamp` checks the claim (friction-143).

    `--check` compares path names against a revision and stops there, so it accepted a published file
    whose bytes came from somewhere else: PR #148's head was a dependabot commit merged on the public
    repository, the `.published-tree` it inherited still named the private commit before it, and no
    export of that commit could reproduce the head it stamped - the change reached the private tree only
    when a review reconstructed it from `diff.patch`, after the release had gone out. The stamp now
    carries a `Content sha256:` line and `--verify-stamp` recomputes it, which is the difference between
    a provenance that can be checked and one that is merely asserted.

    Every answer the check gives is a case here, including the soft one: a tree whose stamp predates
    content lines is reported and accepted rather than refused, because refusing a publication for the
    age of its stamp would be a new failure invented by this fix instead of one it closes.
    """

    LADDER = {"README.md": "# fleet-filter\n", "bin/check.sh": "#!/bin/sh\nexit 0\n"}

    def export_dir(self, files):
        """A scratch directory holding `files`, keyed by relative path, under the repository's tmp/."""
        scratch = os.path.join(ROOT, "tmp") if os.path.isdir(os.path.join(ROOT, "tmp")) else None
        directory = tempfile.mkdtemp(prefix="ff-stamp-", dir=scratch)
        self.addCleanup(shutil.rmtree, directory, True)
        for rel, body in files.items():
            path = os.path.join(directory, rel)
            os.makedirs(os.path.dirname(path) or directory, exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(body)
        return directory

    def stamp(self, directory):
        """Write the export's stamp into `directory` the way the exporter itself does."""
        load_exporter().mark_published(pathlib.Path(directory))
        return self.marker(directory)

    @staticmethod
    def marker(directory):
        """The text of `directory`'s `.published-tree`, or an empty string when it has none."""
        path = os.path.join(directory, ".published-tree")
        if not os.path.isfile(path):
            return ""
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    @staticmethod
    def verify(directory):
        """Run the exporter's CLI with `--verify-stamp DIR`; return (exit status, stdout+stderr)."""
        done = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "export-public.py"),
                               "--verify-stamp", directory], capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    @staticmethod
    def carried(worktree, export):
        """Run the exporter's `--public-changes-carried WORKTREE EXPORT`; return (status, output)."""
        done = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "export-public.py"),
                               "--public-changes-carried", worktree, export],
                              capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr

    def move_public_side(self, directory, rel, body):
        """Commit one edit on the public tree without rewriting its stamp - the dependabot shape.

        The file is written, added and committed with `.published-tree` untouched, so `--verify-stamp`
        answers `changed` afterwards and the diff since the last stamp-touching commit is this path.
        """
        with open(os.path.join(directory, rel), "w", encoding="utf-8") as handle:
            handle.write(body)
        self.git(directory, "add", "-A")
        self.git(directory, "commit", "-q", "-m", "chore(ci): bump a pin on the public repository")

    @staticmethod
    def git(directory, *args):
        """Run git in `directory` with its own identity, so the host's config is never a dependency."""
        done = subprocess.run(["git", "-C", directory,
                               "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
                              capture_output=True, text=True)
        if done.returncode != 0:
            raise AssertionError("git %s failed: %s" % (" ".join(args), done.stderr.strip()))
        return done.stdout

    def checkout(self, files):
        """A stamped export committed into a real git repository - the shape of a public clone."""
        directory = self.export_dir(files)
        expected = re.search(r"(?m)^Content sha256: ([0-9a-f]{64})$", self.stamp(directory)).group(1)
        self.git(directory, "init", "-q", "-b", "main")
        self.git(directory, "add", "-A")
        self.git(directory, "commit", "-q", "-m", "chore(release): the stamped export")
        return directory, expected

    def test_the_stamp_names_the_commit_and_the_bytes_and_the_check_accepts_them(self):
        """A stamped tree verifies, and the value the check prints is the value the stamp carries.

        The two have to be one value: `mark_published()` writes the fingerprint and `--verify-stamp`
        reads it back, so a test that only ran one of them could not see the writer and the reader
        disagree - which is friction-12's shape, a second answer to one question. The fingerprint is
        recomputed here by re-running the check, and two runs of it print the same hash, which is what
        proves the stamp does not hash itself into its own value.
        """
        directory = self.export_dir(self.LADDER)
        marker = self.stamp(directory)
        self.assertRegex(marker, r"(?m)^Private commit: [0-9a-f]{7,40}$")
        stamped = re.search(r"(?m)^Content sha256: ([0-9a-f]{64})$", marker)
        self.assertIsNotNone(stamped, "the stamp names a commit but records no content:\n%s" % marker)

        status, output = self.verify(directory)
        self.assertEqual(0, status, output)
        self.assertIn(stamped.group(1), output, "the check did not answer with the stamped hash")
        self.assertEqual(output.splitlines()[0], self.verify(directory)[1].splitlines()[0],
                         "two checks of one tree answered differently")

    def test_a_checkout_around_the_export_does_not_change_its_fingerprint(self):
        """`.git` and the caches a gate run leaves are not part of what an export published.

        The stamp is written in a bare export directory and read back from a git clone of it, which
        always holds `.git` and, after the export gate has run in it, `__pycache__`. Hashing those made
        every stamped clone read as `changed` and blocked publishing for ever after the first stamped
        release (2026-12-17).
        """
        directory = self.export_dir(self.LADDER)
        marker = self.stamp(directory)
        expected = re.search(r"(?m)^Content sha256: ([0-9a-f]{64})$", marker).group(1)
        os.makedirs(os.path.join(directory, ".git", "objects"))
        with open(os.path.join(directory, ".git", "HEAD"), "w", encoding="utf-8") as handle:
            handle.write("ref: refs/heads/main\n")
        os.makedirs(os.path.join(directory, "tests", "__pycache__"))
        with open(os.path.join(directory, "tests", "__pycache__", "x.pyc"), "wb") as handle:
            handle.write(b"\x00\x01cache")
        status, output = self.verify(directory)
        self.assertEqual(0, status, output)
        self.assertIn(expected, output)
        self.assertTrue(output.startswith("verified"))

    def test_the_ignored_scratch_a_clone_holds_alongside_the_export_still_verifies(self):
        """Friction item 149: a clone git calls clean is not the file list the stamp was written over.

        The published clone PR #155 was republished from holds 426 files beyond the export it was
        stamped from - the `tmp/run/*.sh` worker scripts and the `tmp/tmpXXXX/` packet directories other
        scripts write - and `.gitignore` hides all of them, so `git status` reports a clean tree while a
        walk of the disk finds them and the step-0b gate of `bin/publish-public.sh` answered `changed`
        for a tree that had not moved. The gate refused the publish outright.

        The test above pins the first answer to this, which named `.git` and the python caches; this one
        pins the general rule the fix replaced the list with: in a checkout, ask git which files the tree
        contains, because that is the set the next commit publishes and the set the stamp is a claim
        about. A fixture repository is used rather than a fifth name on the list, so the next directory
        some script invents cannot cost another session.
        """
        directory, expected = self.checkout(dict(self.LADDER, **{".gitignore": "tmp/\n"}))
        os.makedirs(os.path.join(directory, "tmp", "run"))
        with open(os.path.join(directory, "tmp", "run", "cve-worker-1.sh"), "w",
                  encoding="utf-8") as handle:
            handle.write("#!/bin/sh\n")
        self.assertEqual("", self.git(directory, "status", "--porcelain").strip(),
                         "the scratch has to be the kind git hides, which is what makes it invisible")

        status, output = self.verify(directory)
        self.assertEqual(0, status, output)
        self.assertTrue(output.startswith("verified"), output)
        self.assertIn(expected, output)

    def test_a_stray_file_a_clone_would_commit_is_still_a_changed_tree(self):
        """The half of the rule that keeps the check strong: git's answer includes untracked files.

        `--cached --others --exclude-standard` is what `git add -A` would publish, so a file dropped into
        a clone without being ignored is content the next release ships and must move the fingerprint -
        the shape friction-96 recorded when a stray `tmp-b.json` at the root was committed and shipped in
        PR #96. An implementation that hashed only the commits would pass the test above and miss this
        one, which is why both are here.
        """
        directory, expected = self.checkout(dict(self.LADDER, **{".gitignore": "tmp/\n"}))
        with open(os.path.join(directory, "notes.txt"), "w", encoding="utf-8") as handle:
            handle.write("a file nothing committed\n")
        status, output = self.verify(directory)
        self.assertEqual(1, status, output)
        self.assertIn("changed", output)
        self.assertIn("the tree hashes to", output)

    def test_a_tracked_file_missing_from_the_working_tree_is_refused_not_crashed(self):
        """A file the index holds and the disk does not is the answer, not an exception.

        A deleted-but-not-committed tracked file is the tree moving, which is what the check reports; it
        has to be reported rather than raised, because a FileNotFoundError on the one path the caller is
        asking about would turn a `changed` into no answer at all.
        """
        directory, expected = self.checkout(dict(self.LADDER, **{".gitignore": "tmp/\n"}))
        os.remove(os.path.join(directory, "bin", "check.sh"))
        status, output = self.verify(directory)
        self.assertEqual(1, status, output)
        self.assertIn("changed", output)
        self.assertIn("the stamp records %s" % expected, output)

    def test_one_byte_changed_after_publication_is_refused(self):
        """The PR #148 failure, in one file: the tree moved and the stamp did not.

        A dependabot edit landed on the public copy of a published file while the stamp still described
        the tree from before it. `--check` could not see it (the path was there, under the right name);
        the content hash can, and the publish that was about to rsync over it now stops.
        """
        directory = self.export_dir(self.LADDER)
        self.stamp(directory)
        with open(os.path.join(directory, "README.md"), "a", encoding="utf-8") as handle:
            handle.write("# bumped by something that did not run the exporter\n")
        status, output = self.verify(directory)
        self.assertEqual(1, status, output)
        self.assertIn("changed", output)
        self.assertIn("the tree hashes to", output)

    def test_a_file_moved_without_changing_its_bytes_is_still_a_changed_tree(self):
        """Content alone is not the tree. `RENAMES` publishes files under other names, so a move without
        an edit has to change the fingerprint too, or a renamed publication reads as an unchanged one."""
        directory = self.export_dir(self.LADDER)
        self.stamp(directory)
        os.rename(os.path.join(directory, "README.md"), os.path.join(directory, "README.rst"))
        status, output = self.verify(directory)
        self.assertEqual(1, status, output)
        self.assertIn("changed", output)

    def test_a_tree_with_no_stamp_is_reported_and_accepted(self):
        """A directory the exporter never stamped makes no claim about its bytes, so nothing is refused.

        This is the answer that keeps the check out of the way of the case it cannot judge; a directory
        published before the stamp existed is not a defect, and the publish continues.
        """
        directory = self.export_dir(self.LADDER)
        status, output = self.verify(directory)
        self.assertEqual(0, status, output)
        self.assertIn("unstamped", output)
        self.assertIn("no .published-tree", output)

    def test_a_stamp_without_a_content_line_is_unverified_rather_than_wrong(self):
        """An export stamped before content hashes were written names its commit and nothing else.

        The old three-line stamp is still the provenance of every tree published so far, and refusing
        those would stop a release for the date of a file rather than for a change - so the commit is
        quoted back, the check says it cannot verify, and it exits 0.
        """
        directory = self.export_dir(self.LADDER)
        with open(os.path.join(directory, ".published-tree"), "w", encoding="utf-8") as handle:
            handle.write("This tree is the published export of 17-of-12/fleet-filter.\n"
                         "Private commit: %s\n" % ("c" * 40))
        status, output = self.verify(directory)
        self.assertEqual(0, status, output)
        self.assertIn("unstamped", output)
        self.assertIn("c" * 40, output, "the answer did not say which stamp it could not verify")

    def test_a_directory_that_does_not_exist_is_refused_not_answered(self):
        """"I cannot read that" is an error, not a verdict - the rule every other read-only flag follows."""
        status, output = self.verify(os.path.join(ROOT, "tmp", "no-such-export-dir"))
        self.assertNotEqual(0, status, output)
        self.assertIn("no such directory", output)

    def test_a_public_side_edit_identical_in_the_export_is_carried(self):
        """The ingested dependabot bump: every public-side change is byte-identical in the export.

        This is the question bin/publish-public.sh asks after a `changed` stamp before refusing: the
        commit that last wrote .published-tree is the baseline, every path `git diff <base> HEAD` names
        must hold the same bytes in the export, and then overwriting the public tree reverts nothing.
        """
        directory, _expected = self.checkout(self.LADDER)
        bumped = "# fleet-filter\nbumped by dependabot\n"
        self.move_public_side(directory, "README.md", bumped)
        export = self.export_dir(dict(self.LADDER, **{"README.md": bumped}))
        status, output = self.carried(directory, export)
        self.assertEqual(0, status, output)
        self.assertIn("carried", output)
        self.assertIn("(1: README.md)", output, "the answer did not name the path changed on public")

    def test_a_public_side_edit_missing_from_the_export_is_a_revert(self):
        """The friction item 143 case: the export still holds the pre-bump bytes, so it would revert it."""
        directory, _expected = self.checkout(self.LADDER)
        self.move_public_side(directory, "README.md", "# fleet-filter\nbumped by dependabot\n")
        export = self.export_dir(self.LADDER)
        status, output = self.carried(directory, export)
        self.assertEqual(1, status, output)
        self.assertIn("reverts", output)
        self.assertIn("README.md", output)

    def test_a_public_tree_without_git_history_is_unknown_not_carried(self):
        """I could not look must never answer `carried`, which would accept an unchecked publish."""
        directory = self.export_dir(self.LADDER)
        export = self.export_dir(self.LADDER)
        status, output = self.carried(directory, export)
        self.assertEqual(2, status, output)
        self.assertIn("unknown", output)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
@unittest.skipUnless(cargo_present(), "cargo is not reachable, so no export can be built here")
class ExportedTreeChecksItsOwnLinksTest(unittest.TestCase):
    """Check the artifact that ships, not only the tree it is built from.

    The failure this catches: PR 12 passed `bin/check.sh --all` here and came back red from CI, which
    runs the same check inside the export. Three shipped unit files named their runbook by its path
    in the private checkout - `.../docs/operations/CVE-TRIAGE.md` - and the export does not ship that
    runbook, so the published copy of the unit held a reference its own tree could not resolve. Here
    the file exists, so nothing was broken; over there it did not, and that is the tree a reader gets.

    `bin/check-doc-links.py` derives its root from its own location, so running the copy *inside* the
    export checks the export. The export is built with `git archive HEAD`, which is what a release
    branch would carry, so a dirty working tree cannot make this green.
    """

    @classmethod
    def setUpClass(cls):
        """Build one export for the class; it is the artifact under test, so build it for real."""
        scratch = os.path.join(ROOT, "tmp")
        os.makedirs(scratch, exist_ok=True)
        cls._tmp = tempfile.TemporaryDirectory(prefix="ff-export-", dir=scratch)
        cls.dest = os.path.join(cls._tmp.name, "export")
        built = subprocess.run(
            [sys.executable, os.path.join(ROOT, "bin", "export-public.py"), "--out", cls.dest,
             "--force"], capture_output=True, text=True)
        if built.returncode != 0:
            cls._tmp.cleanup()
            raise AssertionError("the exporter refused HEAD:\n%s" % (built.stderr[-2000:]))

    @classmethod
    def tearDownClass(cls):
        """Drop the export built for this class."""
        cls._tmp.cleanup()

    def test_the_exported_tree_has_no_broken_document_reference(self):
        """Run the same link check CI runs, against the tree CI checks out."""
        ran = subprocess.run([sys.executable, os.path.join(self.dest, "bin", "check-doc-links.py")],
                             capture_output=True, text=True)
        self.assertEqual(ran.returncode, 0,
                         "links broken in the export:\n%s\n%s" % (ran.stdout[-2000:], ran.stderr[-500:]))


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class IsTextTest(unittest.TestCase):
    """`is_text()`, `rewrite()` and `verify()`: a text file containing NUL bytes is still text (friction-108).

    The defect this pins down: the four CVE-2026-145705 poc-run transcripts embed raw response-body
    previews, so `check-patched.txt` and `check-vuln.txt` carry 10 NUL bytes each in their first
    8192 and `exploit-direct-patched.txt` / `exploit-direct-vuln.txt` carry 7. The NUL-only rule
    classified them binary, so `rewrite()` left the estate address in the published copies while
    their own `run-command.txt` was rewritten to its public form, and `verify()` - the gate that
    names an estate address a failed export - skipped the same files and stayed green. The rule now
    is two signals: a suffix in TEXT_SUFFIXES is decisive, and the NUL sniff decides everything else.
    This test reproduces the exact shape (a `.txt` with embedded NULs) and the exact consequence (an
    unmapped estate address surviving both the rewrite and the verification).
    """

    @classmethod
    def setUpClass(cls):
        """Load the exporter under test and a scratch directory for the fixture tree."""
        cls.mod = load_exporter()
        scratch = os.path.join(ROOT, "tmp") if os.path.isdir(os.path.join(ROOT, "tmp")) else None
        cls._tmp = tempfile.TemporaryDirectory(prefix="ff-istext-", dir=scratch)

    @classmethod
    def tearDownClass(cls):
        """Drop the fixture directory."""
        cls._tmp.cleanup()

    def write(self, rel, body):
        """Write one fixture file and return its Path."""
        path = pathlib.Path(self._tmp.name) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        return path

    def test_a_txt_transcript_with_nul_bytes_is_text(self):
        """The regression itself: an embedded binary preview does not make a .txt binary.

        The old classifier read the first 8192 bytes, saw a NUL, and returned False - so rewrite()
        and verify() both skipped the file. A .txt is text whatever byte it contains.
        """
        fixture = self.write("check-patched.txt",
                            ("arm http://%s:8131\n\x00\x00png-preview\x00" % ESTATE).encode())
        self.assertTrue(self.mod.is_text(fixture),
                        "a .txt with NUL bytes was classified binary again - the friction-108 skip")
        self.assertTrue(self.mod.is_text(self.write("plain.txt", b"no nul here\n")),
                        "a plain .txt must be text")
        self.assertTrue(self.mod.is_text(self.write("rules.conf",
                                                    ("server %s\x00\n" % ESTATE_OTHER).encode())),
                        "a .conf with NUL bytes was classified binary")

    def test_the_nul_sniff_still_decides_unlisted_suffixes(self):
        """The .xml lesson and the PNG lesson: unrecognised names fall back to the sniff, not to True."""
        self.assertFalse(self.mod.is_text(self.write("iisstart.png", b"\x89PNG\r\n\x1a\n\x00\x00")),
                         "a .png - a suffix the rewrite table rewrites nothing in - must stay binary")
        self.assertFalse(self.mod.is_text(self.write("mystery.bin", b"data\x00blob")),
                         "an unlisted suffix with a NUL must not be force-read as text")
        self.assertTrue(self.mod.is_text(self.write("mystery2.unknown", b"plain text, no nul")),
                        "an unlisted suffix without a NUL is text, as it was before the fix")

    def test_rewrite_and_verify_cover_a_transcript_with_nul_bytes(self):
        """The consequence of the defect, as a gate: the estate address must not survive the export.

        Before the fix this fixture produced zero rewrites and zero verify hits - a green check over a
        published file still saying the estate address. Now rewrite() maps it and verify() is silent
        only because the mapping ran.
        """
        dest = pathlib.Path(self._tmp.name) / "export"
        dest.mkdir()
        (dest / "run-command.txt").write_bytes(("GET http://%s:8131\n" % ESTATE).encode())
        (dest / "check-patched.txt").write_bytes(
            ("CVE-2026-145705 patched arm against http://%s:8131, 33 requests\n" % ESTATE).encode()
            + b"000 GET /iisstart.png 206\x00\x89PNG\x00preview\n")
        changed = dict(self.mod.rewrite(dest))
        self.assertEqual(2, changed.get(r"192\.168\.7\.(\d+)", 0),
                         "rewrite() did not map both estate addresses: %s" % (changed,))
        self.assertNotIn(ESTATE.encode(),
                         (dest / "check-patched.txt").read_bytes(),
                         "a .txt with embedded NULs kept its estate address through the rewrite")
        self.assertIn(b"10.20.0.226", (dest / "check-patched.txt").read_bytes(),
                      "the rewrite mapped the address to the wrong public form")
        self.assertEqual([], self.mod.verify(dest),
                         "verify() still refuses something after the rewrite: %s")


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class RerenderedTopologyInputsTest(unittest.TestCase):
    """The re-rendered policies come from the renderer's record, and the export keeps no copy (friction-235).

    `bin/export-public.py` used to answer one question twice. `bin/render-topology.py` records the inputs
    each shipped example was rendered with (that record is friction-233's fix), and the exporter kept a
    second table beside it, shaped as `(host, cert, key, proxies)` tuples instead of the renderer's
    dicts. The two disagreed about behind-lb-plain: the renderer and the committed policy say
    `PRIVATE_PROXY_RANGE`, and the exporter's row said `10.30.0.0/16` - the value `REWRITES` turns that
    CIDR into, written out by hand. Both readings were defensible and the entry still cost a `git log`
    plus a published-tree comparison to work out which one was canonical, because nothing compared the
    pair: `tests/unit/test_topologies.py` checks the committed policy against the committed renderer, and
    the published copy of that test checks the published policy against the published renderer. The
    policy the export writes was the one artefact whose inputs no test read.

    The fix deletes the second answer rather than correcting it - `rerender()` already imports the
    exported `bin/render-topology.py` in order to render with it, and that module is the record - so this
    class checks the relationship instead of the value. Correcting the constant alone would have left the
    same failure one rename away: a copy has to be re-copied forever, and the copy that gets checked is
    not the copy that ships. What would change the call: an export that ships policies rendered from
    something other than `bin/render-topology.py` - a generated example set, say - in which case the
    second answer is real and belongs behind a name that says so, not beside this function.
    """

    # The three files a re-render reads: the renderer, the detection renderer it imports, and the
    # signature store whose hash every policy records. Nothing else can change a rendered policy.
    INPUT_FILES = ("bin/render-topology.py", "bin/render-gateway-detection.py",
                   "controller/signatures/signatures.yaml")
    # The two ways a destination can hold them - as this checkout carries them, and as the export
    # publishes them - and both are checked, for the reason `setUpClass` gives.
    DESTS = ("private", "published")

    @classmethod
    def setUpClass(cls):
        """Build both destinations and record, for each, what a render of its own inputs produces.

        `published` is `main()`'s actual state at the moment it calls `rerender()`: the extracted files
        with `REWRITES` applied, done here with the exporter's own `rewrite()` over three files rather
        than the 68.0s full export `published_paths()` quotes. `private` is the same files unmapped.
        Two destinations are the point: with only the published one, a hand-copied table and the
        renderer's record agree by luck and the test cannot tell them apart, while an unmapped
        destination is the case where a copied value and a read value are different strings.
        """
        cls.mod = load_exporter()
        scratch = os.path.join(ROOT, "tmp") if os.path.isdir(os.path.join(ROOT, "tmp")) else None
        cls._tmps, cls.dests, cls.renderers, cls.expected = [], {}, {}, {}
        stamp = cls.mod.commit_stamp()
        for kind in cls.DESTS:
            work = tempfile.TemporaryDirectory(prefix="ff-rerender-%s-" % kind, dir=scratch)
            cls._tmps.append(work)
            dest = cls.dests[kind] = pathlib.Path(work.name)
            for rel in cls.INPUT_FILES:
                target = dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(pathlib.Path(os.path.join(ROOT, *rel.split("/"))).read_text())
            if kind != "private":
                cls.mod.rewrite(dest)
            renderer = cls.renderers[kind] = cls.load_module(dest / "bin" / "render-topology.py")
            cls.expected[kind] = {}
            for name, example in renderer.EXAMPLE_INPUTS.items():
                (dest / "deploy" / "topologies" / name).mkdir(parents=True, exist_ok=True)
                cls.expected[kind][name] = renderer.render_policy(
                    name, example["host"], example["backend"], cert=example["cert"],
                    key=example["key"], trusted_proxies=tuple(example["trusted_proxies"]),
                    source_commit="export", generated_at=stamp,
                )

    @classmethod
    def tearDownClass(cls):
        """Remove the two scratch trees the class built."""
        for work in cls._tmps:
            work.cleanup()

    @staticmethod
    def load_module(path):
        """Import one of the `bin/` scripts, whose names are not valid module identifiers."""
        spec = importlib.util.spec_from_file_location("ff_rerender_" + path.stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_export_keeps_no_input_table_of_its_own(self):
        """The exporter has no `EXAMPLE_INPUTS`, so the renderer's record is the only answer.

        A module-level assignment is what a duplicate looks like, whichever name it wears; the sibling
        test below catches a wrong value, and this one catches the copy coming back at all - the shape
        friction-235 was filed against.
        """
        source = pathlib.Path(os.path.join(ROOT, "bin", "export-public.py")).read_text()
        assigned = [getattr(target, "id", None)
                    for node in ast.parse(source).body if isinstance(node, ast.Assign)
                    for target in node.targets]
        self.assertNotIn("EXAMPLE_INPUTS", assigned,
                         "bin/export-public.py restates the shipped topology inputs instead of reading "
                         "them from bin/render-topology.py, which is friction-235")
        self.assertIn("render-topology.py", source,
                      "bin/export-public.py no longer imports the renderer it re-renders from")

    def test_every_shipped_policy_is_a_render_of_the_inputs_the_renderer_records(self):
        """Whatever `rerender()` writes, it writes from the `bin/render-topology.py` in the same tree.

        Checked in both destinations and for every topology the renderer records, so a value that
        matches one table and not the other cannot pass by covering one case.
        """
        for kind in self.DESTS:
            with self.subTest(destination=kind):
                dest = self.dests[kind]
                written = self.mod.rerender(dest)
                self.assertEqual(sorted(self.expected[kind]), sorted(written),
                                 "%s: rerender() wrote a different set of topologies than the "
                                 "renderer records" % kind)
                for name, expected in self.expected[kind].items():
                    path = dest / "deploy" / "topologies" / name / "policy.toml"
                    self.assertEqual(
                        expected, path.read_text(),
                        "%s: deploy/topologies/%s/policy.toml is not a render of the inputs "
                        "bin/render-topology.py in that tree records" % (kind, name))

    def test_the_published_policies_hold_no_forbidden_token(self):
        """The published-side render is what `verify()` is meant to pass, not merely compile.

        This is the assertion that turns `10.30.0.0/16` from an argument into a checked fact: a policy
        rendered from the unmapped address is a refused export, so the value the export ships has to be
        the mapped one, and the only way to be sure of that is to ask the exporter's own `verify()`.
        """
        dest = self.dests["published"]
        self.mod.rerender(dest)
        self.assertEqual([], self.mod.verify(dest),
                         "the re-rendered policies publish something the export itself refuses")


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class DeployExclusionTest(unittest.TestCase):
    """C2/FF-03: internal deploy handoffs and account records must not be published.

    `deploy/` used to be published wholesale except for the harvest tree, so the account record
    (the service account and sudoers record) and session handoffs shipped in the public tree. The
    root is now default-deny like `docs/`, with `deploy/topologies/` kept because the rendered
    example policies are the one part a reader needs and the exporter re-renders them. Path
    literals are assembled below so this published test does not itself trip the forbidden check.
    """

    PRIVATE_DEPLOY_DOCS = ("deploy/" + "AGENT-ACCOUNT.md",
                           "deploy/" + "HANDOFF-20261212-POLKIT.md",
                           "deploy/" + "HANDOFF-20990101-FUTURE.md")
    HARVEST = "deploy/" + "harvest"
    KEPT_TOPOLOGY = "deploy/topologies/edge-tls/policy.toml"

    @classmethod
    def setUpClass(cls):
        """Load the exporter whose predicate and prune() are under test."""
        cls.mod = load_exporter()

    def test_deploy_handoffs_and_account_records_are_not_published(self):
        """Every internal deploy document answers None from the one publish rule."""
        for path in self.PRIVATE_DEPLOY_DOCS:
            self.assertIsNone(self.mod.published_name(path),
                              "%s is published; internal deploy material must be excluded" % path)
        self.assertIsNone(self.mod.published_name(self.HARVEST + "/2026-11-24-host/MANIFEST.md"))

    def test_deploy_topologies_are_still_published(self):
        """The accepted side: the rendered example policies survive the deploy exclusion."""
        self.assertEqual(self.KEPT_TOPOLOGY, self.mod.published_name(self.KEPT_TOPOLOGY))
        self.assertEqual("deploy/topologies/README.md",
                         self.mod.published_name("deploy/topologies/README.md"))

    def test_prune_drops_deploy_internals_and_keeps_topologies(self):
        """prune(), not just the predicate: the files are actually removed from the export tree."""
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp) / "export"
            rels = list(self.PRIVATE_DEPLOY_DOCS) + [
                self.HARVEST + "/2026-11-24-host/MANIFEST.md", self.KEPT_TOPOLOGY,
                "deploy/topologies/README.md"]
            for rel in rels:
                target = dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("# %s\n" % rel)
            self.mod.prune(dest)
            for path in self.PRIVATE_DEPLOY_DOCS:
                self.assertFalse((dest / path).exists(), "%s survived prune()" % path)
            self.assertFalse((dest / self.HARVEST).exists(), "the harvest tree survived prune()")
            self.assertTrue((dest / self.KEPT_TOPOLOGY).is_file(),
                            "a kept topology was deleted with the rest of deploy/")
            self.assertTrue((dest / "deploy/topologies/README.md").is_file())


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class ForbiddenIdentifierTest(unittest.TestCase):
    """C2/FF-03: the estate "banner" database host was missing from the forbidden identifier table.

    Every other estate host had a rewrite and a FORBIDDEN entry; this one had neither, so its name
    reached the published install registry. It is now mapped to a role-free name like the rest of the
    remaining estate hosts and refused by verify() if it survives. The identifier is assembled here
    rather than spelled, per SourceLiteralTest below, because it is now a rewritten token.
    """

    BANNER = "banner" + "db01"

    @classmethod
    def setUpClass(cls):
        """Load the exporter whose rewrite and verify gates are under test."""
        cls.mod = load_exporter()

    def test_the_banner_host_is_in_the_forbidden_table(self):
        """The check itself: FORBIDDEN matches the bare host name."""
        matches = [why for pattern, why in self.mod.compile_all(self.mod.FORBIDDEN)
                   if pattern.search(self.BANNER)]
        self.assertTrue(matches, "FORBIDDEN does not catch %s" % self.BANNER)

    def test_verify_refuses_the_banner_host_and_rewrite_maps_it_away(self):
        """Both directions: verify() refuses it unrewritten, rewrite() then verify() is clean."""
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp) / "tree"
            dest.mkdir()
            (dest / "hosts.txt").write_text("host: %s.example.edu\n" % self.BANNER)
            self.assertTrue(self.mod.verify(dest),
                            "verify() passed a tree that still spells the estate host")
            counts, hits = self.mod.rewrite_and_verify(dest)
            self.assertEqual([], hits, "the host survived the rewrite: %s" % hits)
            self.assertTrue(counts, "rewrite() reported no change for the estate host")
            self.assertNotIn(self.BANNER, (dest / "hosts.txt").read_text())
            self.assertIn("estate-06", (dest / "hosts.txt").read_text())

    def test_a_reference_to_an_internal_deploy_document_is_forbidden(self):
        """A published file cannot cite the handoff or account documents either."""
        for citation in ("see " + "deploy/" + "AGENT-ACCOUNT.md",
                         "per " + "deploy/" + "HANDOFF-20261212-POLKIT.md"):
            hits = [why for pattern, why in self.mod.compile_all(self.mod.FORBIDDEN)
                    if pattern.search(citation)]
            self.assertTrue(hits, "a citation of %r is not forbidden" % citation)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class SitePublishGateTest(unittest.TestCase):
    """C3/FF-04: gh-pages publication runs the export's rewrite+verify gate over site/.

    `bin/publish-site.sh` copied `site/` straight onto gh-pages, so it was the one published surface
    that never met the exporter's mapping table or its forbidden token check: a banned identifier in
    `site/index.html` went public without the main export gate ever seeing it. The script now calls
    `bin/export-public.py --rewrite-verify` over the staged clone and refuses to commit or push when
    a forbidden token survives. These tests cover the exporter gate directly and drive the real
    script end to end against a bare repository on disk.
    """

    BAD_TOKEN = "gh" + "p_" + "A" * 20  # forbidden credential shape, not rewritten

    @classmethod
    def setUpClass(cls):
        """Load the exporter once."""
        cls.mod = load_exporter()

    def test_rewrite_verify_maps_a_site_page_and_skips_git_metadata(self):
        """A site page with an estate address is rewritten and clean; .git metadata is left alone."""
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp) / "work"
            (dest / ".git").mkdir(parents=True)
            (dest / "index.html").write_text(
                '<a href="http://%s:8188/">console</a>\n' % ESTATE)
            (dest / ".git" / "COMMIT_EDITMSG").write_text("commit %s\n" % ESTATE)
            counts, hits = self.mod.rewrite_and_verify(dest)
            self.assertEqual([], hits, "the rewritten site still failed verify: %s" % hits)
            self.assertTrue(counts)
            html_text = (dest / "index.html").read_text()
            self.assertNotIn(ESTATE, html_text)
            self.assertIn("10.20.0.226", html_text)
            self.assertIn(ESTATE, (dest / ".git" / "COMMIT_EDITMSG").read_text(),
                          ".git metadata must not be rewritten by the site gate")

    def test_rewrite_verify_refuses_a_forbidden_token_that_no_rule_maps(self):
        """Fail closed: a token with no mapping survives rewrite and verify returns it."""
        with tempfile.TemporaryDirectory() as tmp:
            dest = pathlib.Path(tmp) / "work"
            dest.mkdir()
            (dest / "index.html").write_text("<p>%s</p>\n" % self.BAD_TOKEN)
            counts, hits = self.mod.rewrite_and_verify(dest)
            self.assertEqual([], counts)
            self.assertTrue(hits, "verify() accepted a forbidden token in a site page")

    def test_the_cli_exits_nonzero_on_a_forbidden_site_and_zero_on_a_clean_one(self):
        """publish-site.sh reads the exporter's exit status, so the CLI itself has to answer both ways:
        exit 1 naming the forbidden token for a site page no rule maps, and exit 0 after rewriting a
        mapped address in place.
        """
        with tempfile.TemporaryDirectory() as tmp:
            bad = pathlib.Path(tmp) / "bad"
            bad.mkdir()
            (bad / "index.html").write_text("<p>%s</p>\n" % self.BAD_TOKEN)
            ran = subprocess.run(
                [sys.executable, os.path.join(ROOT, "bin", "export-public.py"),
                 "--rewrite-verify", str(bad)], capture_output=True, text=True)
            self.assertEqual(1, ran.returncode,
                             "--rewrite-verify accepted a forbidden site page: %s" % ran.stdout)
            good = pathlib.Path(tmp) / "good"
            good.mkdir()
            (good / "index.html").write_text(
                '<a href="http://%s:8188/">console</a>\n' % ESTATE)
            ran = subprocess.run(
                [sys.executable, os.path.join(ROOT, "bin", "export-public.py"),
                 "--rewrite-verify", str(good)], capture_output=True, text=True)
            self.assertEqual(0, ran.returncode, ran.stdout + ran.stderr)
            self.assertIn("clean:", ran.stdout)
            self.assertIn("10.20.0.226", (good / "index.html").read_text())

    def scratch_repo(self, root, site_text):
        """A scratch repo with the published script, the exporter, a token stub and a bare remote."""
        repo = os.path.join(root, "repo")
        for rel in ("bin/publish-site.sh", "bin/export-public.py", "bin/repo-python.sh"):
            target = os.path.join(repo, rel)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            shutil.copy(os.path.join(ROOT, rel), target)
        with open(os.path.join(repo, "bin", "github-token.py"), "w") as handle:
            handle.write("#!/usr/bin/env python3\nprint('dummy-token')\n")
        os.chmod(os.path.join(repo, "bin", "github-token.py"), 0o755)
        os.makedirs(os.path.join(repo, "site"), exist_ok=True)
        with open(os.path.join(repo, "site", "index.html"), "w") as handle:
            handle.write(site_text)
        with open(os.path.join(repo, "site", ".nojekyll"), "w"):
            pass
        remote = os.path.join(root, "remote.git")
        subprocess.run(["git", "init", "-q", "--bare", remote], check=True)
        seed = os.path.join(root, "seed")
        os.makedirs(seed, exist_ok=True)
        subprocess.run(["git", "-C", seed, "init", "-q", "-b", "gh-pages"], check=True)
        with open(os.path.join(seed, "README.md"), "w") as handle:
            handle.write("seed\n")
        subprocess.run(["git", "-C", seed, "add", "README.md"], check=True)
        subprocess.run(["git", "-C", seed, "-c", "user.name=t", "-c", "user.email=t@local",
                        "commit", "-q", "-m", "seed"], check=True)
        subprocess.run(["git", "-C", seed, "push", "-q", remote, "gh-pages"], check=True)
        return repo, remote

    def run_site_publish(self, repo, remote, work):
        """Run the real publish-site.sh against the bare remote, returning (rc, output)."""
        env = dict(os.environ)
        env.update({"FLEET_FILTER_REPO": repo, "FLEET_FILTER_PAGES_REMOTE": remote,
                    "FLEET_FILTER_PAGES_WORK": work, "PYTHON": sys.executable})
        done = subprocess.run(["bash", os.path.join(repo, "bin", "publish-site.sh")],
                              capture_output=True, text=True, env=env)
        return done.returncode, done.stdout + done.stderr

    def remote_file(self, remote, path):
        """Read a file from the gh-pages tip of the bare remote, or None when absent."""
        done = subprocess.run(["git", "--git-dir", remote, "show", "gh-pages:%s" % path],
                              capture_output=True, text=True)
        return done.stdout if done.returncode == 0 else None

    def test_publish_site_publishes_the_rewritten_site(self):
        """End to end: a site page is mapped by the export table before it reaches gh-pages."""
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote = self.scratch_repo(
                tmp, '<a href="http://%s:8188/">console</a>\n' % ESTATE)
            code, out = self.run_site_publish(repo, remote, os.path.join(tmp, "work"))
            self.assertEqual(0, code, out)
            published = self.remote_file(remote, "index.html")
            self.assertIsNotNone(published, out)
            self.assertNotIn(ESTATE, published)
            self.assertIn("10.20.0.226", published)

    def test_publish_site_refuses_a_forbidden_token_and_leaves_gh_pages_untouched(self):
        """Run the real publish-site.sh with a site page carrying a credential shape no rewrite maps;
        it must fail before the commit and gh-pages must still point at its previous revision.
        """
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote = self.scratch_repo(tmp, "<p>%s</p>\n" % self.BAD_TOKEN)
            before = subprocess.run(["git", "--git-dir", remote, "rev-parse", "gh-pages"],
                                    capture_output=True, text=True, check=True).stdout.strip()
            code, out = self.run_site_publish(repo, remote, os.path.join(tmp, "work"))
            self.assertNotEqual(0, code, "publish-site published a forbidden site token: %s" % out)
            self.assertIn("rewrite+verify", out)
            after = subprocess.run(["git", "--git-dir", remote, "rev-parse", "gh-pages"],
                                   capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(before, after, "gh-pages moved after a refused site publish")

    def test_publish_site_fails_closed_without_the_exporter(self):
        """Without the verifier the script refuses rather than publishing unchecked content."""
        with tempfile.TemporaryDirectory() as tmp:
            repo, remote = self.scratch_repo(tmp, "<p>clean</p>\n")
            os.unlink(os.path.join(repo, "bin", "export-public.py"))
            code, out = self.run_site_publish(repo, remote, os.path.join(tmp, "work"))
            self.assertNotEqual(0, code, out)
            self.assertIn("export-public.py", out)


@unittest.skipUnless(exporter_present(), "the exporter is not published; this test covers it only")
class SourceLiteralTest(unittest.TestCase):
    """This file's own source has to survive the export's rewrite (friction item 92).

    A review read the packet's `diff.patch` - the export's copy of this module - while the verification
    quoted the private blob, and the two did not agree about what one line of this file said. Settling it
    took a published-versus-private comparison, because the table in `bin/export-public.py` is applied to
    the *text* of a Python file and so rewrites the literals this module asserts on. Three lines here
    were affected, and all three read differently once published: a banned pattern naming the lab web
    host came back as that host's published name, duplicating the entry beside it, so the published test
    checked one pattern twice and stopped checking the other; a fixture key for a renamed vhost came back
    as its own rename target, so the published fixture no longer held a rename to check; and a cron-line
    fixture's checkout path came back as the `<repository>` placeholder, so the published copy tested a
    string the private one never mentions.

    The rule is the one already written over `ESTATE` above - assemble a mapped value, never spell it -
    and this is the check that stops a fourth instance. Requiring the bytes to come back unchanged is a
    stronger claim than requiring `verify()` to pass: verify() is content the moment the table has mapped
    the token away, whereas a rewritten fixture is the defect.

    Covering one file is the conservative call, not an oversight. Most of the Python files the export
    publishes change under the table because the rewritten value is the point - a lab harness published
    with the published address is correct rather than damaged - so asserting this of every published test
    module would push the whole suite into the assembly idiom to protect the one module whose literals
    are its own data. What would change the call: a second published test module that needs a mapped
    token as a fixture value - widen the covered set to every published `tests/unit/test_*.py` - or a
    decision to make `rewrite()` parse Python and rewrite only literals, the alternative
    `bin/export-public.py` rejects in the comment over its `REWRITES` table.
    """

    @classmethod
    def setUpClass(cls):
        """Load the exporter and read this module's source once, then publish it once."""
        cls.mod = load_exporter()
        cls.source = pathlib.Path(__file__).read_text()
        cls.published, cls.hits = cls.as_published(cls.mod, cls.source)

    @staticmethod
    def as_published(module, source):
        """`source` as the export publishes it, plus the rules it applied, without building a tree.

        `rewrite()` walks a destination directory, so a directory holding this one file is that walk with
        one file. A full export needs the Rust toolchain and about 68.0s to answer a question about
        one path (the pair `published_paths()` quotes: 68.0s at e9184741, 336.8s at 12c46063 before
        friction item 191), and the shape of the destination cannot matter here: `is_text()` reads the suffix, and
        this is a `.py`. The scratch goes under `tmp/`, a real disk, rather than the quota'd tmpfs
        `extract()` documents it ran out of.
        """
        scratch = os.path.join(ROOT, "tmp") if os.path.isdir(os.path.join(ROOT, "tmp")) else None
        with tempfile.TemporaryDirectory(prefix="ff-source-", dir=scratch) as tmp:
            target = os.path.join(tmp, "test_export_policy.py")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(source)
            hits = module.rewrite(pathlib.Path(tmp))
            with open(target, encoding="utf-8") as handle:
                return handle.read(), hits

    def test_the_export_applies_no_rule_to_this_file(self):
        """No rule of the table matches this file, so its published bytes are its source.

        The message names the rules that did match, because the whole point of the check is that a
        rewritten fixture is a defect in the source, not a property of the export.
        """
        self.assertEqual([], self.hits,
                         "the export rewrites this file, so its published copy is not this file: %s"
                         % (self.hits,))
        self.assertEqual(self.source, self.published,
                         "the published copy of this module differs from its source")


if __name__ == "__main__":
    unittest.main()
