#!/usr/bin/env python3
"""Tests for `bin/diff-index.py` - one way to spell a blob name, so a patch and `git diff` agree.

Why this suite exists
---------------------
Friction item 123: `tmp/review-130/diff.patch` heads every file with an 8-character abbreviation
(`index 3cefac4a..7e13bbc6`, the way GitHub's diff endpoint writes it) while the
`git diff df91ac62ae71..3d2558180a0b` that same packet tells a reviewer to run writes 7
(`index 3cefac4..7e13bbc`). The content was identical and every line disagreed.
`tests/unit/test_review_packet.py::DiffPatchProvenance` checks the packet that gets written, but it can
only do that by running the packet builder, which needs a pull request for everything except the diff -
friction item 46's shape, a suite that can report green by running the interesting part once. So the
rule is tested here directly: which lines the module rewrites, what it does with a name the repository
cannot resolve, and that a second run changes nothing.

What is pinned
--------------
* `expand_patch()` - GitHub's 8-character spelling of a *real* repository's diff becomes byte-for-byte
  the 40-character spelling `git diff --full-index` prints; the null sha is spelled out without being
  looked up; a name git cannot resolve leaves its line exactly as it was; hunk content is never rewritten;
  the mode suffix and the trailing newline survive;
* the command line - the status for each answer (0 everything spelled out, 1 something left as written,
  2 nothing done), the single line the packet header quotes, `--repo` defaulting to the
  `$FLEET_FILTER_CLONE` the packet builder uses, and the patch file left untouched when nothing was done.
"""

import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "diff-index.py")

SPEC = importlib.util.spec_from_file_location("diff_index", SCRIPT)
DIFF_INDEX = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DIFF_INDEX)


def scratch():
    """A throwaway directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def git(repo, *args):
    """Run git in `repo`, raising on failure; returns the CompletedProcess."""
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=True)


def git_output(repo, *args):
    """git's stdout in `repo`, stripped, or None when git fails (the way the packet asks the question)."""
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    return None if done.returncode != 0 else done.stdout.strip()


def make_repo(root, specs):
    """A fresh git repository holding {path: content} in one commit; returns {path: full blob sha}.

    The blobs are what the fixtures need rather than the commits: an `index` line names two blob objects,
    and asking git for `HEAD:<path>` is the only way to learn the 40 characters a 7-character abbreviation
    stands for without inventing one the repository has never held.
    """
    os.makedirs(root, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", root], capture_output=True, text=True, check=True)
    # The commit below needs an identity, and a fresh repo inherits none of the caller's local config:
    # on a host (or a CI runner) whose own git config names no user, a bare `git commit` there exits 128
    # and every case in this file errors, while the same file passes at home (friction-126). Every other
    # test here that creates a repository names one the same way (tests/unit/test_recut.py:30).
    git(root, "config", "user.name", "Drift Tester")
    git(root, "config", "user.email", "tester@example.invalid")
    for path, content in sorted(specs.items()):
        target = os.path.join(root, path)
        os.makedirs(os.path.dirname(target) or root, exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(content)
        git(root, "add", path)
    git(root, "commit", "-q", "-m", "the tree the patch is cut from")
    return {path: git_output(root, "rev-parse", "HEAD:%s" % path) for path in specs}


def write(path, text):
    """Write `text` to `path`, returning the path; the patch file the command-line cases run on."""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def read(path):
    """The whole text of `path`, read the way the script reads it (utf-8, no newline translation)."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def run(*args, **env_extra):
    """Run the script with `args`; return (exit status, stdout, stderr)."""
    done = subprocess.run(["python3", SCRIPT, *args], capture_output=True, text=True, timeout=120,
                          env=dict(os.environ, **env_extra))
    return done.returncode, done.stdout, done.stderr


class Fixture(unittest.TestCase):
    """Shared setup: one repository whose blobs the fixtures spell at several lengths."""

    def setUp(self):
        """A repository with two committed files, and the blob shas git itself gives them."""
        self.root = scratch()
        self.repo = os.path.join(self.root, "repo")
        self.blobs = make_repo(self.repo, {"bin/one.py": "print('one')\n", "bin/two.py": "print('two')\n"})

    def tearDown(self):
        """Leave no fixture behind, the way every other suite here does."""
        shutil.rmtree(self.root, ignore_errors=True)

    def patch(self, widths=(8, 8), paths=None):
        """A patch over the fixture's files with each object name cut to `widths` (GitHub writes 8, git 7).

        The body lines are placeholders - this module's rule is about header lines - except in the case
        that diffs the real thing, which uses git's own output instead of this builder.
        """
        before, after = widths
        lines = []
        for path in sorted(paths or self.blobs):
            body = "print(%s)" % os.path.splitext(os.path.basename(path))[0]
            lines += ["diff --git a/%s b/%s" % (path, path),
                      "index %s..%s 100644" % (self.blobs[path][:before], self.blobs[path][:after]),
                      "--- a/%s" % path, "+++ b/%s" % path, "@@ -1 +1 @@", "-%s" % body, "+%s" % body]
        return "\n".join(lines) + "\n"


class ExpandIndexLines(Fixture):
    """`expand_patch()` - the rule itself, with no pull request and no network (friction 46's rule)."""

    def expand(self, text):
        """Expand the patch text `text` against the fixture's repository; return (text, summary)."""
        return DIFF_INDEX.expand_patch(text, DIFF_INDEX.git_resolver(self.repo))

    def test_githubs_eight_character_diff_becomes_gits_forty_character_one(self):
        """The entry's defect in one assertion, replayed on a real repository instead of a fixture string.

        A repository with two versions of one file gives a real modified-file `index` line; the test writes
        that line the way GitHub's diff endpoint writes it (8 characters per name, which is what PR 130's
        packet carried) and asserts the result is byte-for-byte the `git diff --full-index` output the
        reviewer was comparing the packet against. This is the same check by hand that the entry asked for.
        """
        repo = os.path.join(self.root, "pair")
        before = make_repo(repo, {"bin/tool.py": "print('first')\n"})
        with open(os.path.join(repo, "bin/tool.py"), "w", encoding="utf-8") as handle:
            handle.write("print('second')\n")
        git(repo, "commit", "-aq", "-m", "the second version")
        after = git_output(repo, "rev-parse", "HEAD:bin/tool.py")
        full = git_output(repo, "diff", "--full-index", "HEAD~1", "HEAD") + "\n"
        self.assertIn("index %s..%s " % (before["bin/tool.py"], after), full,
                      "the fixture's own full-index diff does not name the blobs it should")
        github_spelled = full.replace("index %s..%s " % (before["bin/tool.py"], after),
                                      "index %s..%s " % (before["bin/tool.py"][:8], after[:8]))
        normalised, summary = DIFF_INDEX.expand_patch(github_spelled, DIFF_INDEX.git_resolver(repo))
        self.assertEqual(full, normalised,
                         "normalising GitHub's patch did not produce git's --full-index patch")
        self.assertEqual(0, summary["abbreviated"], "the fixture's own names were not all resolvable")

    def test_an_already_full_name_is_left_alone(self):
        """Idempotence at the unit level: 40 characters is already the answer, so nothing is rewritten."""
        text = self.patch((40, 40))
        normalised, summary = self.expand(text)
        self.assertEqual(text, normalised)
        self.assertEqual((4, 4, 0), (summary["total"], summary["full"], summary["abbreviated"]))

    def test_the_null_sha_is_spelled_out_instead_of_being_looked_up(self):
        """`index 00000000..f908bbb0`, the added-file shape, has a full form git never stores as an object.

        `git cat-file` answers `missing` for the null sha, so a resolver that only trusted git would leave
        every added file abbreviated; git itself writes forty zeros there, and so does this.
        """
        blob = self.blobs["bin/one.py"]
        normalised, summary = self.expand("diff --git a/bin/one.py b/bin/one.py\nindex 00000000..%s\n"
                                          % blob[:8])
        self.assertEqual("index %s..%s" % (DIFF_INDEX.NULL_SHA, blob), normalised.splitlines()[1])
        self.assertEqual(0, summary["abbreviated"])

    def test_a_name_the_repository_cannot_resolve_leaves_its_line_as_it_was(self):
        """The other half of the fix is not guessing: an unknown name stays, and the summary counts it.

        Refusing to build the packet would throw away the diff that *is* readable (friction item 33), and
        half-expanding a line (`index <40 chars>..<8 chars>`) would put the file in a shape git never
        prints, so a line is rewritten only when both of its names can be spelled.
        """
        text = "diff --git a/gone.py b/gone.py\nindex 00000000..deadbeef 100644\n+++ b/gone.py\n"
        normalised, summary = self.expand(text)
        self.assertEqual(text, normalised, "an unresolvable line was rewritten anyway")
        self.assertEqual(2, summary["abbreviated"])
        self.assertIn("2 left as written", summary["line"])

    def test_hunk_content_lines_are_never_rewritten(self):
        """A patch's content is not this module's business: only the `index` header lines are touched.

        A hunk line whose text happens to read `index abc..def` carries a ' ', '+' or '-' prefix, so it
        cannot match - and a normalisation step that edited content is a change to the diff itself, which
        is how a formatting fix turns into a correctness finding.
        """
        blob = self.blobs["bin/two.py"]
        text = ("diff --git a/bin/two.py b/bin/two.py\nindex %s..%s 100644\n--- a/bin/two.py\n"
                "+++ b/bin/two.py\n@@ -1 +1 @@\n-index 000000..111111\n+index %s\n"
                % (blob[:7], blob[:7], blob[:7]))
        normalised, _ = self.expand(text)
        self.assertEqual("index %s..%s 100644" % (blob, blob), normalised.splitlines()[1])
        self.assertEqual("-index 000000..111111", normalised.splitlines()[5])
        self.assertEqual("+index %s" % blob[:7], normalised.splitlines()[6])

    def test_the_mode_suffix_survives_and_the_trailing_newline_is_the_only_terminator(self):
        """`100644`, `100755`, and the absence of a mode are all preserved exactly (friction item 80)."""
        blob = self.blobs["bin/one.py"]
        normalised, _ = self.expand("diff --git a/bin/one.py b/bin/one.py\nindex %s..%s 100755\n"
                                    % (blob[:7], blob[:7]))
        self.assertEqual("index %s..%s 100755" % (blob, blob), normalised.splitlines()[1])
        self.assertTrue(normalised.endswith("\n"), "the patch lost its trailing newline")
        self.assertFalse(normalised.endswith("\n\n"), "the patch grew the trailing empty line friction 80 named")

    def test_a_patch_with_no_index_lines_is_reported_and_left_alone(self):
        """`assembled_diff` output has no index lines at all; the answer is "none", not a crash or a guess."""
        text = "# a patch to read, not to apply: the files endpoint omits the index and mode lines\n"
        normalised, summary = self.expand(text)
        self.assertEqual(text, normalised)
        self.assertEqual("no index lines in this patch", summary["line"])
        self.assertEqual(0, summary["total"])


class CommandLine(Fixture):
    """The command line: what it prints, what it writes, and the status a caller branches on."""

    def test_exit_0_spells_the_lines_and_reports_the_counts(self):
        """A fully normalisable patch exits 0 and prints the one line the packet header quotes."""
        patch = write(os.path.join(self.root, "diff.patch"), self.patch((7, 7)))
        status, out, err = run("--patch", patch, "--repo", self.repo)
        self.assertEqual(0, status, "a clean normalisation failed: %s" % err)
        self.assertEqual(self.patch((40, 40)), read(patch))
        self.assertEqual(1, len(out.strip().split("\n")), "the script printed more than the one line")
        self.assertIn("4/4 object names spelled in full (%s)" % self.repo, out)

    def test_running_it_twice_changes_nothing_the_second_time(self):
        """Idempotence on disk, not only in the function: reruns cannot drift the file under the header."""
        patch = write(os.path.join(self.root, "diff.patch"), self.patch((8, 8)))
        run("--patch", patch, "--repo", self.repo)
        first = read(patch)
        status, _, _ = run("--patch", patch, "--repo", self.repo)
        self.assertEqual(0, status)
        self.assertEqual(first, read(patch), "the second run rewrote the patch")
        self.assertEqual(self.patch((40, 40)), first)

    def test_exit_1_says_how_much_was_left_as_written(self):
        """The `1` answer: the patch was rewritten, and the line says what the repository could not do."""
        good = self.blobs["bin/one.py"]
        patch = write(os.path.join(self.root, "diff.patch"),
                      "diff --git a/bin/one.py b/bin/one.py\nindex %s..%s 100644\n"
                      "diff --git a/gone.py b/gone.py\nindex 00000000..deadbeef 100644\n"
                      % (good[:8], good[:8]))
        status, out, _ = run("--patch", patch, "--repo", self.repo)
        self.assertEqual(1, status, "a partial normalisation reported the wrong answer")
        self.assertIn("2/4 object names spelled in full, 2 left as written", out)

    def test_a_repo_argument_git_cannot_use_leaves_the_patch_alone(self):
        """"The clone is not a repository" is a reported condition, not a fatal one (friction item 33)."""
        not_a_repo = write(os.path.join(self.root, "not-a-repo"), "a file, not a directory\n")
        patch = write(os.path.join(self.root, "diff.patch"), self.patch((7, 8)))
        status, out, _ = run("--patch", patch, "--repo", not_a_repo)
        self.assertEqual(1, status)
        self.assertEqual(self.patch((7, 8)), read(patch), "the patch was rewritten by a failed lookup")
        self.assertIn("not a git repository", out)

    def test_a_patch_that_cannot_be_read_exits_2_without_touching_anything(self):
        """Exit 2 is "nothing was done", and it is an exit code rather than a traceback (friction 33)."""
        status, out, err = run("--patch", os.path.join(self.root, "absent.patch"), "--repo", self.repo)
        self.assertEqual(2, status)
        self.assertEqual("", out, "a run that did nothing printed a summary")
        self.assertIn("absent.patch", err)

    def test_repo_defaults_to_the_clone_the_environment_names(self):
        """`$FLEET_FILTER_CLONE` is the clone `bin/review-packet.sh` uses, and the default here too.

        Two answers to "where is the public clone" is how friction item 12 keeps recurring, so the module
        reads the same variable the script does; this checks that it does instead of trusting it.
        """
        patch = write(os.path.join(self.root, "diff.patch"), self.patch((7, 7)))
        status, out, _ = run("--patch", patch, FLEET_FILTER_CLONE=self.repo)
        self.assertEqual(0, status, "the $FLEET_FILTER_CLONE default did not resolve the blobs")
        self.assertIn("4/4 object names spelled in full (%s)" % self.repo, out)

    def test_the_help_text_names_the_defect_it_fixes(self):
        """The CLI documents itself as friction item 123's fix, so a reader can trace it back."""
        status, out, _ = run("--help")
        self.assertEqual(0, status)
        self.assertIn("friction item 123", out)


if __name__ == "__main__":
    unittest.main()
