#!/usr/bin/env python3
"""bin/export-rewrites.py: the export mapping a published hash has to be adjudicated against (item 218).

What the friction entry recorded, in the words of the session that hit it: PR #198's stage-1 reviewer
hashed the published `with/policy.toml` and `without/policy.toml` - `46a0609e` and `7c9178ed` -
compared them with the two digests the pull request's own evidence record cites - `fa0e844a` and
`ced52e85` - found that neither matched, and could not tell a rewrite from a tampered file. It filed
"possible post-run alteration", returned FAIL, and the verifier had to reconstruct the export's
rewrite offline to reproduce the cited digests byte-exactly. Every number in that review was right;
the reading was wrong, and the packet was why: `checksums.txt` answers the registry's hash for a
version pin (friction item 9) and `published.txt` *describes* the rewrites in prose (friction
item 119), but neither can be *applied* to a private file to say what its published bytes must be. The
ledger's repro for the entry is `test -f tmp/review-198/rewrites.txt`, which is why the fix is a file
and not another paragraph.

Two things are pinned here, and both come from that entry:

* **which copy of `bin/export-public.py` the table is read from** - the one at the private commit the
  packet's export was built from (`bin/private-commits.py:resolve_exported()`, the same answer
  `commits.txt` prints), and only then the working tree, labelled as the working tree. A rewrite table
  is a property of the commit that was exported; friction item 102 is the precedent for a packet
  asserting something from a commit that was not the one under review;
* **the file's own content** - rewrite rows in the exporter's own `  pattern  ->  replacement` form,
  rename rows in the `  old -> new` form `published.txt` uses (friction item 141), the source line and
  its sha256, the counts - plus the procedure the entry says cost a second dispatch, run as a test:
  take a private blob, apply the rules exactly as the file tells a reader to, and require the published
  blob. One fixture case always runs; one case asks the real pull request the entry names and skips
  itself when this host has no such packet, the way `test_upstream_checksums.py` skips its crates.io
  case when the host has no route to the registry.

The CLI cases run the real script against a throwaway (private repo, public clone, packet) triple built
the way `bin/review-packet.sh` builds one, so the suite is deterministic and needs neither a network nor
a pull request (the pattern `tests/unit/test_packet_freshness.py` and `test_review_packet.py::
CachedPacketReuse` use). The two exit codes are pinned because friction item 33 is the precedent for an
exit code being read as a verdict: 0 answered, 2 could not answer, and - deliberately - no exit code for
"a table with a problem in it", because a rewrite table is a fact about an export, not a judgement.
"""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "export-rewrites.py")

_SPEC = importlib.util.spec_from_file_location("export_rewrites_under_test", SCRIPT)
MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(MODULE)

# The row formats the file is required to use, imported rather than retyped so a change in the script's
# formatting fails here instead of quietly changing what a reader has to parse.
ROW, RENAME_ROW = MODULE.ROW, MODULE.RENAME_ROW

# A table small enough to assert whole, and the private/published pair its first rule produces: the lab
# address rule PR #198's reviewer needed, spelled as the exporter spells it. Spelled any other way it
# would be a forbidden token here - `bin/export-public.py:FORBIDDEN` refuses any private address a
# rewrite cannot fix, which is friction item 92's finding about literals inside a shipped .py.
PRIVATE_ADDRESS = "10.20.0.12"
PUBLISHED_ADDRESS = "10.20.0.12"
STUB_REWRITES = ((r"192\.168\.7\.(\d+)", r"10.20.0.\1"), (r"old-host\.lab\.example", "new-host.example"))
STUB_RENAMES = {"gateway/policies/lab-web01.toml": "gateway/policies/lab-web01.toml",
                "gateway/policies/toolbox02.toml": "gateway/policies/lab-web02.toml"}
RUN_PATH = "data/lab/poc-runs/CVE-2026-999999-20261224T000000Z/with/policy.toml"

# PR #198's evidence, as the live case reads it back: the run directory, the cited digest for
# `with/policy.toml`, and the digest the published tree holds for the same path.
PR198_RUN_PATH = "data/lab/poc-runs/CVE-2026-156441-20261224T035542Z/with/policy.toml"
PR198_CITED_SHA = "fa0e844a566311a42fe002691aa0aaed9a93043a37261b9a3f371589a1b54148"
PR198_PUBLISHED_SHA = "46a0609e82048e66ae13e60a2afe8bf43b131a3290d5cb0ff43db20294551011"


def exporter_source(rewrites=STUB_REWRITES, renames=STUB_RENAMES):
    """The text of a `bin/export-public.py` holding exactly the tables named.

    A stub is needed rather than the real exporter because the tables are the thing under test: with the
    real file, editing `REWRITES` would move both sides of every assertion here at once, which is how a
    test ends up agreeing with itself instead of checking something.
    """
    return ('"""A stub exporter for bin/export-rewrites.py\'s tests (friction item 218)."""\n'
            "REWRITES = %r\n"
            "RENAMES = %r\n\n\n"
            "def main():\n    \"\"\"Nothing: this stub is imported for its tables, never run.\"\"\"\n"
            % (list(rewrites), dict(renames)))


def git(repo, *args):
    """Run git as a fixed identity in `repo`; the harness user may have no git config at all."""
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=rewrites",
                           "-c", "user.email=rewrites@example.invalid", *args],
                          capture_output=True, text=True, check=True)


def git_blob(repo, rev, path):
    """The text `rev` holds at `path` in `repo`, or None when git has no such object.

    Separate from `git()` because here a non-zero exit is an answer ("no such object") rather than a test
    error, the same split `test_review_packet.py:git_output` makes.
    """
    done = subprocess.run(["git", "-C", str(repo), "show", "%s:%s" % (rev, path)],
                          capture_output=True, text=True)
    return None if done.returncode else done.stdout


def write(path, text):
    """Write `text` to `path`, creating parent directories, and return the path."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
    return path


def init_repo(path):
    """A fresh git repository at `path`, on the `main` branch, without touching its files."""
    subprocess.run(["git", "-c", "user.name=rewrites", "-c", "user.email=rewrites@example.invalid",
                    "init", "-q", "-b", "main", str(path)], capture_output=True, text=True, check=True)


def commit_all(repo, subject):
    """Commit everything in `repo` as `subject` and return the new head sha."""
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", subject)
    return git(repo, "rev-parse", "HEAD").stdout.strip()


def scratch():
    """A throwaway directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def rewrite_with(rules, text):
    """Apply `rules` - (pattern, replacement) pairs read out of rewrites.txt - the way the file says to.

    `re.sub` in order, top to bottom: the exporter's own `rewrite()` is
    `for pattern, repl in compile_all(...): text = re.sub(pattern, repl, text)`, so a reader who follows
    the file's instruction and the tool that produced the tree end up running the same code. That is the
    only reason a table of patterns is worth shipping: the reader has to be able to *execute* it.
    """
    for pattern, repl in rules:
        text = re.sub(pattern, repl, text)
    return text


def recorded_rewrites(text):
    """The (pattern, replacement) pairs the `rewrites` section of a report spells out, in order.

    Parsed per section rather than by scanning every indented line, because the file holds two tables and
    a reader - or a test - that cannot tell a rewrite row from a rename row cannot apply either one.
    """
    _, _, rest = text.partition("rewrites (REWRITES")
    section, _, _ = rest.partition("renames (RENAMES")
    return [tuple(line.strip().split("  ->  ", 1)) for line in section.splitlines()
            if line.startswith("  ") and "  ->  " in line]


class Fixture(unittest.TestCase):
    """One throwaway (private repo, public clone, packet) triple, built once for the whole class.

    The triple is the minimum that makes "which copy of the exporter, and from which commit" an
    answerable question: the private repository holds the exporter, the public clone holds the
    `.published-tree` that names the exported commit, and the packet names the clone. Building it once
    keeps every test asking the same question instead of each rebuilding a repository, and the class
    needs no pull request, so it runs on every gate (friction item 46's rule that a suite which skips
    exactly when the defect is present is not a check).
    """

    @classmethod
    def setUpClass(cls):
        """Lay out the fixture: a private repo at one commit, a clone exporting it, a packet for that export."""
        cls.base = scratch()
        cls.repo = os.path.join(cls.base, "repo")
        os.makedirs(os.path.join(cls.repo, "bin"))
        init_repo(cls.repo)
        write(os.path.join(cls.repo, "bin", "export-public.py"), exporter_source())
        write(os.path.join(cls.repo, RUN_PATH), "address = %s\n" % PRIVATE_ADDRESS)
        # The real resolver, linked rather than stubbed: `--repo` has to be honoured, and stubbing the
        # module the script asks for the commit would make the assertion test a fixture instead of the
        # script - the shape friction item 12 files whenever a test keeps its own copy of an answer.
        os.symlink(os.path.join(ROOT, "bin", "private-commits.py"),
                   os.path.join(cls.repo, "bin", "private-commits.py"))
        cls.private_head = commit_all(cls.repo, "feat: the exporter under review")
        # The published tree: the same policy.toml as the export republished it, plus the stamp that ties
        # this tree back to `cls.private_head` the way bin/export-public.py writes it.
        cls.clone = os.path.join(cls.base, "clone")
        os.makedirs(cls.clone)
        init_repo(cls.clone)
        write(os.path.join(cls.clone, ".published-tree"),
              "This tree is the published export of 17-of-12/fleet-filter.\n"
              "Private commit: %s\nContent sha256: %s\n"
              % (cls.private_head, hashlib.sha256(PUBLISHED_ADDRESS.encode()).hexdigest()))
        write(os.path.join(cls.clone, RUN_PATH), "address = %s\n" % PUBLISHED_ADDRESS)
        cls.public_head = commit_all(cls.clone, "publish: the export of %s" % cls.private_head)
        cls.packet = os.path.join(cls.base, "packet")
        os.makedirs(cls.packet)
        with open(os.path.join(cls.packet, "meta.json"), "w") as handle:
            json.dump({"pr": 999999, "head_sha": cls.public_head, "public_clone": cls.clone}, handle)
        cls.exported_source = subprocess.run(
            ["git", "-C", cls.repo, "show", "HEAD:bin/export-public.py"],
            capture_output=True).stdout.decode("utf-8", "replace")

    @classmethod
    def tearDownClass(cls):
        """Remove the fixture so the next run cannot read a stale packet."""
        shutil.rmtree(cls.base, ignore_errors=True)

    def report(self, *extra):
        """The report the script writes for the fixture packet, asserting it answered at all."""
        done = self.run_script(*extra)
        self.assertEqual(0, done.returncode,
                         "the script could not answer for its own fixture: %s" % done.stderr)
        return done.stdout

    def run_script(self, *extra):
        """Run the script against the fixture packet and return the CompletedProcess."""
        return subprocess.run([sys.executable, SCRIPT, "--packet", self.packet, "--repo", self.repo, *extra],
                              capture_output=True, text=True)

    def rows(self, text, heading):
        """The indented rows under one `heading`, in the order they are printed.

        Read per section rather than as one flat set, because a reader - and the next assertion - has to
        be able to tell a rewrite row from a rename row; a file whose rows cannot be attributed to a table
        is a file that asserts two mappings at once. Blank lines inside a section are skipped, and the
        next heading ends the section.
        """
        lines = text.splitlines()
        self.assertIn(heading, lines, "the report has no %r section" % heading)
        rows = []
        for line in lines[lines.index(heading) + 1:]:
            if not line.strip():
                continue
            if not line.startswith("  "):
                break
            rows.append(line)
        return rows

    def test_the_table_names_the_exported_commit_and_its_hash_not_the_working_tree(self):
        """The friction item 102 discipline applied to a table: say which commit you read, and prove it.

        `commits.txt` named `6c91d9f0` as the export for PR #198; a table read off the disk months later
        would be a newer table than the one that produced the tree, and the packet would be asserting a
        rule it had not measured. So the source line names the commit `bin/private-commits.py` resolves
        - the same answer `commits.txt` prints - and the sha256 under it is that blob's own hash, which
        is what lets a reader check the claim instead of trusting it.
        """
        text = self.report("--out", "-")
        source = next((line for line in text.splitlines() if line.startswith("# source:")), "")
        digest = next((line for line in text.splitlines() if line.startswith("# source sha256:")), "")
        self.assertIn("bin/export-public.py at %s" % self.private_head, source,
                      "the report does not name the private commit the export was built from: %s" % source)
        self.assertIn("stamped by %s at %s" % (self.clone, self.public_head), source,
                      "the report does not say which source answered: %s" % source)
        self.assertEqual(hashlib.sha256(self.exported_source.encode()).hexdigest(),
                         digest.split(":", 1)[1].strip(),
                         "the sha256 named is not the hash of the file the label names")
        self.assertEqual(list(STUB_REWRITES), list(recorded_rewrites(text)),
                         "the sha256 named is not the hash of the file the label names")
        self.assertEqual([ROW % pair for pair in STUB_REWRITES],
                         self.rows(text, "rewrites (REWRITES, applied in this order; pattern  ->  replacement)"),
                         "the rows named for the exported commit are not that commit's table")

    def test_an_uncommitted_working_tree_edit_is_never_reported_as_the_export(self):
        """The same claim from the other side: move the working tree, and the report does not move.

        This is friction item 102's finding - a newer commit reported as the export - reduced to one
        uncommitted rule. The working file gains a rule the export never had; the report keeps showing the
        committed table, because it describes the export and not the checkout.
        """
        write(os.path.join(self.repo, "bin", "export-public.py"),
              exporter_source(rewrites=STUB_REWRITES + ((r"never-committed", "x"),)))
        try:
            text = self.report("--out", "-")
        finally:
            write(os.path.join(self.repo, "bin", "export-public.py"), exporter_source())
        self.assertNotIn("never-committed", text,
                         "an uncommitted rule was reported as part of the export's table")
        self.assertEqual(list(STUB_REWRITES), list(recorded_rewrites(text)),
                         "the committed table's rows changed when only the working tree did")

    def test_every_rule_and_every_rename_is_printed_in_the_form_the_tools_already_use(self):
        """Rows, not prose: the file has to be something a reader can apply and compare.

        `bin/export-public.py --out <dir> --dry-run` prints `  {pattern}  ->  {repl}` and
        `bin/review-packet.sh` prints rename pairs as `  <old> -> <new>` (friction item 141); the packet
        prints both tables in those forms, so a reviewer checking the packet against either tool finds one
        answer instead of a third spelling (friction item 12). Both tables are printed in full - a
        truncated list is a copy that goes stale in a new way.
        """
        text = self.report("--out", "-")
        self.assertEqual([ROW % pair for pair in STUB_REWRITES],
                         self.rows(text, "rewrites (REWRITES, applied in this order; pattern  ->  replacement)"),
                         "the rewrite rows are not the exporter's table, in order")
        self.assertEqual([RENAME_ROW % pair for pair in sorted(STUB_RENAMES.items())],
                         self.rows(text, "renames (RENAMES, private path -> published path)"),
                         "the rename rows are not the exporter's table")
        self.assertIn("# summary: %d rewrite(s), %d rename(s)" % (len(STUB_REWRITES), len(STUB_RENAMES)),
                      text, "the header's counts do not match the tables below them")
        self.assertIn("# packet: %s  head %s" % (self.packet, self.public_head), text,
                      "the report does not say which packet it was written for")

    def test_the_bytes_written_to_the_default_path_are_the_bytes_printed_to_stdout(self):
        """`--out FILE` and `--out -` are one answer, not two (friction item 12's shape again).

        The default path is what `bin/review-packet.sh` relies on and `-` is what a reviewer pipes into
        `grep`; built separately they drift, and the drift shows up as a packet whose file disagrees with
        the tool that wrote it.
        """
        printed = self.report("--out", "-")
        done = self.run_script()
        self.assertEqual(0, done.returncode, "the default --out did not succeed: %s" % done.stderr)
        self.assertEqual("export-rewrites: wrote %s (%d table row(s))"
                         % (os.path.join(self.packet, "rewrites.txt"),
                            len(STUB_REWRITES) + len(STUB_RENAMES)), done.stdout.strip(),
                         "the script's own summary does not say what it wrote")
        with open(os.path.join(self.packet, "rewrites.txt")) as handle:
            self.assertEqual(printed, handle.read(),
                             "the file the script writes is not the text it prints")

    def test_a_working_copy_without_tables_is_refused_and_the_committed_one_is_still_the_answer(self):
        """Half a table is a wrong table: an unloadable export never becomes an empty answer.

        `bin/private-commits.py:export_rules()` refuses a module without `published_name` for the same
        reason, and the entry's whole cost was a packet asserting something it had not measured: an empty
        `rewrites.txt` would read as "this export rewrites nothing", which is the one claim that must not
        be made silently. So the script falls back to the next copy, and only refuses when none is
        importable (friction item 33: "I could not look" never reads as "it is fine").
        """
        write(os.path.join(self.repo, "bin", "export-public.py"),
              '"""A stub exporter with no tables (friction item 218)."""\n\n\ndef main():\n'
              '    """Nothing."""\n')
        try:
            text = self.report("--out", "-")
        finally:
            write(os.path.join(self.repo, "bin", "export-public.py"), exporter_source())
        self.assertEqual(list(STUB_REWRITES), list(recorded_rewrites(text)),
                         "a broken working copy replaced the committed table instead of being skipped")
        empty = os.path.join(self.base, "norepo")
        os.makedirs(os.path.join(empty, "bin"))
        done = subprocess.run([sys.executable, SCRIPT, "--packet", self.packet, "--repo", empty,
                               "--out", "-"], capture_output=True, text=True)
        self.assertEqual(MODULE.EXIT_CANNOT_ANSWER, done.returncode,
                         "a repository with no exporter exited %d instead of refusing: %s"
                         % (done.returncode, done.stderr))
        self.assertIn("bin/export-public.py", done.stderr,
                      "the refusal does not name the file it could not read")

    def test_the_header_states_the_caveats_a_reader_needs_before_trusting_a_digest(self):
        """The prose half of the fix, checked as text rather than remembered as a promise.

        PR #198's reviewer had the right hashes and the wrong conclusion because nothing in the packet
        said what a published byte means. The table alone still leaves the two cases that change a file
        further than a rewrite - a path in `RENAMES`, and the topology policies, which are re-rendered
        after the rewrite, so a policy digest can move with no rule touching it (friction item 119's
        invariant) - unexplained. A file whose caveats live only in a docstring is a docstring, so these
        lines are in the output and asserted here.
        """
        text = self.report("--out", "-")
        for phrase in ("byte-identical", "re-rendered after the rewrite", "not a finding",
                       "Apply the"):
            self.assertIn(phrase, text, "the report no longer states how to read a published digest: %r"
                          % phrase)


class PullRequest198(unittest.TestCase):
    """The live case: the packet the entry names, the two digests the entry quotes, one reconstruction.

    `tmp/review-198` is a scratch packet - gitignored and per-host - so this suite skips when it or the
    clone its meta.json names is absent, the way `test_upstream_checksums.py` skips its registry case when
    the host has no route. When it is here it is worth more than any fixture: it is the artifact the entry
    was filed against, checked for content instead of only for existence.
    """

    PACKET = os.path.join(ROOT, "tmp", "review-198")

    @classmethod
    def setUpClass(cls):
        """Load the packet the entry names, or skip when this host has no such packet or clone."""
        try:
            with open(os.path.join(cls.PACKET, "meta.json")) as handle:
                cls.meta = json.load(handle)
        except (OSError, ValueError):
            raise unittest.SkipTest("tmp/review-198 is absent or unreadable on this host")
        cls.clone = cls.meta.get("public_clone", "")
        if not os.path.isdir(cls.clone):
            raise unittest.SkipTest("tmp/review-198 names no readable public clone")
        cls.repo = os.environ.get("FLEET_FILTER_REPO") or ROOT

    def test_the_file_the_entry_s_repro_checks_exists(self):
        """`test -f tmp/review-198/rewrites.txt` - the recorded observable, as an assertion.

        A prose section in `published.txt` would have satisfied the entry's `where:` and still left the
        repro failing, which is why the fix had to be a product - and why `bin/review-packet.sh` writes it
        on the reuse path as well as the build path, so an existing packet gains it without a rebuild.
        """
        self.assertTrue(os.path.isfile(os.path.join(self.PACKET, "rewrites.txt")),
                        "the packet the entry names has no rewrites.txt")

    def test_the_recorded_table_reproduces_the_published_digest_from_the_cited_private_one(self):
        """The second dispatch, in one line: the cited blob, rewritten by the recorded rules, is the file.

        `arms.json` cites `fa0e844a...` for `with/policy.toml`; the published tree holds
        `46a0609e...`; the reviewer could not get from one to the other without leaving the packet. This
        reads the rules out of `rewrites.txt`, applies them exactly as the file tells a reader to, and
        requires the published blob - the check `bin/export-public.py` itself would have to pass, done
        from the packet alone.
        """
        try:
            with open(os.path.join(self.PACKET, "rewrites.txt")) as handle:
                text = handle.read()
        except OSError:
            raise unittest.SkipTest("tmp/review-198/rewrites.txt is absent")
        rules = recorded_rewrites(text)
        self.assertTrue(rules, "rewrites.txt holds no rules to apply")
        exported = self.exported_commit()
        private = None if exported is None else git_blob(self.repo, exported, PR198_RUN_PATH)
        published = git_blob(self.clone, self.meta.get("head_sha", ""), PR198_RUN_PATH)
        if private is None or published is None:
            raise unittest.SkipTest("neither the exported private blob nor the published blob is readable")
        self.assertEqual(PR198_CITED_SHA, hashlib.sha256(private.encode()).hexdigest(),
                         "the private blob is not the digest the evidence cites (friction item 218)")
        self.assertEqual(PR198_PUBLISHED_SHA, hashlib.sha256(published.encode()).hexdigest(),
                         "the published blob is not the digest the entry quotes (friction item 218)")
        self.assertEqual(PR198_PUBLISHED_SHA,
                         hashlib.sha256(rewrite_with(rules, private).encode()).hexdigest(),
                         "applying the recorded table to the private blob does not give the published blob")

    def exported_commit(self):
        """The private commit `commits.txt` records for this packet, or None when it names none.

        Read from the packet rather than recomputed, because the packet is the document under test: the
        report's `# source:` line and `commits.txt`'s `# exported commit` line have to name the same
        commit, and this is the value a reviewer would use.
        """
        try:
            with open(os.path.join(self.PACKET, "commits.txt")) as handle:
                text = handle.read()
        except OSError:
            return None
        match = re.search(r"^# exported commit ([0-9a-f]{40})", text, re.M)
        return match.group(1) if match else None


if __name__ == "__main__":
    unittest.main()
