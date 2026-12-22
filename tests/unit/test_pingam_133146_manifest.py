#!/usr/bin/env python3
"""Unit tests for the ledger-manifest half of `lab/pingam-133146/gen_store_entry.py` (friction-180).

Purpose
-------
friction-180. `--write-manifest` could read corrections from one place only: a `--corrections-file`
pointing at a JSON file the lane never writes. `bin/correction.py` records a correction by appending it
into `lab/exploits/CVE-2026-133146/manifest.json` - the same file this command rewrites - so:

  * the documented run (`--write-manifest --status blocked --session ... --verification-file ...`,
    `lab/apps/pingam.md:50`) exited 0 and wrote `"corrections": []` over a non-empty log;
  * naming the conventional path instead was worse - the command either loaded a whole manifest
    document into the `corrections` field (which `bin/ledger-lint.py:86` refuses: "corrections is not
    a list") or died with a `FileNotFoundError` traceback and exit 1 for a
    `<lane>/corrections.json` nobody wrote (the shape `lab/apps/micollab.md:428` shows for other
    lanes);
  * and because the write happened *after* the store write, a lane that regenerated the manifest lost
    the log silently and ended up hand-patching the entry - what PR-173's review finding C3 was about.

The fix is in the generator: `manifest_path()` resolves the entry's manifest from `EXPLOIT_DIR` at call
time, `read_corrections()` accepts a JSON list *or* a manifest document and refuses anything else with
a message instead of a traceback, and `merge_corrections()` writes the union of what is recorded and
what is supplied, renumbered - so a render can add a correction but cannot lose one. The sibling lanes
that never had this bug (`lab/php-150739/gen_store_entry.py:809`, `lab/php-151055/gen_store_entry.py:627`,
`lab/php-150630/gen_store_entry.py:473`) read the field back for the same reason; this lane has the flag
as well, so it now has to reconcile the two.

What this file pins
-------------------
* a `--write-manifest` run with no `--corrections-file` keeps every recorded correction (the silent
  drop), and still writes the rest of the render - the assertion that fails on the pre-fix generator
  with `[] != [1 record]` rather than with an AttributeError;
* the manifest passed as its own `--corrections-file` yields its corrections **list**, not the document
  object, and the write is idempotent;
* a supplied file merges with the recorded log, dedupes by content (not by `n`), renumbering keeps
  `bin/ledger-lint.py`'s numbering rule true, and the note naming what was carried is printed;
* a `--corrections-file` that does not exist, is unparsable, or is a JSON object with no `corrections`
  key exits 1 with a one-line message and no traceback, and writes nothing;
* the manifest written after a merge is still accepted by `bin/ledger-lint.py` with no
  corrections-shaped finding.

Exit status: 0 = every check passed, 1 = at least one failed. The generator needs PyYAML; on an
interpreter without it the cases skip and say so, the same answer
`tests/unit/test_gen_store_entry.py` gives with its exit 2.
"""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LANE = os.path.join(ROOT, "lab", "pingam-133146")
GEN = os.path.join(LANE, "gen_store_entry.py")
LEDGER_LINT = os.path.join(ROOT, "bin", "ledger-lint.py")

CORRECTION = {"n": 1, "at": "2026-12-21T00:00:00Z",
              "what": "the entry's affected range was 8.1.0-8.1.1, it is every range the queue lists",
              "why": "the queue carries eight ranges and the lane built one arm",
              "was": "8.1.0-8.1.1"}


def requires_yaml():
    """False only on an interpreter without PyYAML, where the generator cannot load at all."""
    return importlib.util.find_spec("yaml") is not None


def load(path, name):
    """Import one of the project's scripts by path - neither lab/pingam-133146 nor bin is a package."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextlib.contextmanager
def generator_with_manifest(corrections=None, manifest=True):
    """The generator with EXPLOIT_DIR pointed at a scratch dir holding `corrections`.

    `manifest_path()` reads EXPLOIT_DIR at call time (that is the fix), so redirecting it redirects the
    entry being written and leaves the repository's own manifest alone - the same trick
    `tests/unit/test_correction.py` uses with `--repo` and `tests/unit/test_gen_store_entry.py` with
    `FF_STORE`.
    """
    with tempfile.TemporaryDirectory() as workdir:
        module = load(GEN, "ff_pingam_gen_manifest_under_test")
        module.EXPLOIT_DIR = workdir
        if manifest:
            with open(os.path.join(workdir, "manifest.json"), "w", encoding="utf-8") as handle:
                json.dump({"schema": 1, "id": module.CVE, "status": "blocked",
                           "corrections": list(corrections or [])}, handle, indent=2, sort_keys=True)
                handle.write("\n")
        yield module, workdir


def run_write(module, *argv):
    """Run `main()` and return (stdout, stderr); the CLI body, less the argv parsing wrapper."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        module.main(["--write-manifest", *argv])
    return out.getvalue(), err.getvalue()


def written_manifest(workdir):
    """The manifest the run left behind, parsed."""
    return json.loads(read_text(os.path.join(workdir, "manifest.json")))


def read_text(path):
    """A file's whole text, closed properly (an unclosed handle is a ResourceWarning in the log)."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def write_corrections_file(workdir, document):
    """Write a `--corrections-file` document into `workdir` and return its path."""
    path = os.path.join(workdir, "supplied.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
    return path


@unittest.skipUnless(requires_yaml(), "PyYAML is required to import lab/pingam-133146/gen_store_entry.py")
class RegenerationKeepsRecordedCorrections(unittest.TestCase):
    """The command the runbook documents no longer answers "no corrections" about a logged entry."""

    def test_a_plain_write_manifest_keeps_the_log(self):
        """`--write-manifest` with no corrections flag: the recorded correction is still there.

        This is the assertion the pre-fix generator fails with `[] != [the recorded record]`: it wrote
        `"corrections": []` unless a `--corrections-file` was handed to it, and `bin/correction.py`
        never writes one - it writes into the file being overwritten.
        """
        with generator_with_manifest([CORRECTION]) as (module, workdir):
            stdout, _ = run_write(module, "--status", "blocked")
            manifest = written_manifest(workdir)
        self.assertIn("wrote %s/manifest.json (status blocked)" % workdir, stdout,
                      "the run must still report the file it wrote: %r" % stdout)
        self.assertEqual([CORRECTION], manifest["corrections"],
                         "the correction bin/correction.py recorded did not survive the regeneration")
        self.assertEqual("blocked", manifest["status"], "--write-manifest lost the status it was given")
        self.assertEqual(module.CVE, manifest["id"], "the manifest written is not this CVE's entry")

    def test_writing_twice_changes_nothing(self):
        """A second run of the same command is a no-op, which is what makes the merge safe to rerun."""
        with generator_with_manifest([CORRECTION]) as (module, workdir):
            run_write(module, "--status", "blocked")
            first = read_text(os.path.join(workdir, "manifest.json"))
            run_write(module, "--status", "blocked")
            second = read_text(os.path.join(workdir, "manifest.json"))
        self.assertEqual(first, second, "regenerating a manifest that was just written changed it")

    def test_the_entry_itself_still_is_the_render(self):
        """Keeping the log did not cost the rest of the entry: the fields come from the generator."""
        with generator_with_manifest([CORRECTION]) as (module, workdir):
            run_write(module, "--status", "blocked")
            manifest = written_manifest(workdir)
        self.assertEqual(module.TITLE, manifest["title"])
        self.assertEqual([module.CVE] + ["%s:%s" % (module.CVE, variant["name"])
                                         for variant in module.VARIANTS],
                         manifest["signatures"])
        self.assertTrue(manifest["victims"], "the render's victims disappeared with the corrections")


@unittest.skipUnless(requires_yaml(), "PyYAML is required to import lab/pingam-133146/gen_store_entry.py")
class CorrectionsFileShapes(unittest.TestCase):
    """`--corrections-file` accepts the two shapes callers actually reach for, and refuses the rest."""

    def test_a_manifest_passed_as_the_corrections_file_yields_its_list(self):
        """The conventional path fix: a manifest in, the corrections list out - not the document."""
        with tempfile.TemporaryDirectory() as workdir:
            module = load(GEN, "ff_gen_manifest_shapes")
            module.EXPLOIT_DIR = workdir
            document = {"schema": 1, "id": module.CVE, "status": "blocked",
                        "corrections": [CORRECTION]}
            with open(os.path.join(workdir, "manifest.json"), "w", encoding="utf-8") as handle:
                json.dump(document, handle, indent=2, sort_keys=True)
            # the pre-fix generator put the whole document object into the field it was reading;
            # read_corrections() takes the list out of it
            self.assertEqual([CORRECTION], module.read_corrections(
                os.path.join(workdir, "manifest.json")))
            stdout, stderr = run_write(module, "--status", "unverified",
                                       "--corrections-file", os.path.join(workdir, "manifest.json"))
            manifest = written_manifest(workdir)
        self.assertIsInstance(manifest["corrections"], list,
                              "`corrections` holds the whole document object, the pre-fix shape "
                              "bin/ledger-lint.py refuses")
        self.assertEqual([CORRECTION], manifest["corrections"])
        self.assertNotIn("kept", stderr, "the file named everything recorded, so nothing was carried: %r"
                         % stderr)
        self.assertIn("wrote", stdout)

    def test_a_bare_list_still_works_and_merges_with_the_recorded_log(self):
        """A list is added to the recorded log, renumbered, and the run says what it kept."""
        with generator_with_manifest([CORRECTION]) as (module, workdir):
            added = {"n": 9, "at": "2026-12-22T00:00:00Z", "what": "second", "why": "because"}
            supplied = write_corrections_file(workdir, [added])
            _, stderr = run_write(module, "--status", "blocked", "--corrections-file", supplied)
            manifest = written_manifest(workdir)
        self.assertEqual(2, len(manifest["corrections"]))
        self.assertEqual([1, 2], [item["n"] for item in manifest["corrections"]],
                         "`n` must be the position in the list, whatever the file numbered it")
        self.assertEqual(CORRECTION["what"], manifest["corrections"][0]["what"])
        self.assertEqual("second", manifest["corrections"][1]["what"])
        self.assertIn("kept 1 correction(s)", stderr,
                      "a merge that carries more than the file names has to say so: %r" % stderr)

    def test_a_file_that_names_the_recorded_log_again_adds_nothing(self):
        """Content dedupe: the same correction passed as a file is not written twice."""
        with generator_with_manifest([CORRECTION]) as (module, workdir):
            supplied = write_corrections_file(workdir, [dict(CORRECTION, n=4)])
            _, stderr = run_write(module, "--status", "blocked", "--corrections-file", supplied)
            manifest = written_manifest(workdir)
        self.assertEqual([1], [item["n"] for item in manifest["corrections"]])
        self.assertNotIn("kept 1 correction(s)", stderr,
                         "nothing was carried beyond the file, so nothing should be reported")

    def test_the_merged_manifest_still_passes_the_ledger_gate(self):
        """bin/ledger-lint.py is the gate that reads this field; the merged entry has to satisfy it."""
        lint = load(LEDGER_LINT, "ff_ledger_lint_manifest_test")
        with tempfile.TemporaryDirectory() as workdir:
            module = load(GEN, "ff_gen_manifest_lint")
            module.EXPLOIT_DIR = workdir
            with open(os.path.join(workdir, "manifest.json"), "w", encoding="utf-8") as handle:
                json.dump({"schema": 1, "id": module.CVE, "status": "unverified",
                           "corrections": [dict(CORRECTION, n=1)]}, handle)
            supplied = write_corrections_file(workdir, [dict(CORRECTION, n=7, what="second",
                                                             at="2026-12-22T00:00:00Z")])
            run_write(module, "--status", "unverified", "--corrections-file", supplied)
            manifest = written_manifest(workdir)
        findings = [message for _, message in lint.problems(module.CVE, manifest)
                    if "correction" in message.lower()]
        self.assertEqual([], findings, "the merged log is not a valid corrections list: %s" % findings)

    def test_unusable_corrections_files_are_refused_with_a_message(self):
        """Not a list, not JSON, an object with no `corrections`: one line naming the path, no traceback."""
        module = load(GEN, "ff_gen_manifest_refusals")
        cases = (
            (b'{"id": "CVE-2026-133146"}', "no `corrections` key"),
            (b'{"corrections": {"n": 1}}', "its `corrections` field is not a list"),
            (b'"just a string"', "neither a list"),
            (b'[{"what": "no date, no reason"}]', "is missing at, why"),
            (b'["a plain string"]', "correction 1 is not an object"),
            (b'not json at all', "not valid JSON"),
        )
        with tempfile.TemporaryDirectory() as workdir:
            for body, expected in cases:
                with self.subTest(body=body.decode()):
                    path = os.path.join(workdir, "corrections.json")
                    with open(path, "wb") as handle:
                        handle.write(body)
                    with self.assertRaises(SystemExit) as caught:
                        module.read_corrections(path)
                    self.assertIn(expected, str(caught.exception))

    def test_a_missing_corrections_file_exits_1_from_the_command_line(self):
        """The exact repro in the report: exit 1 and a message, not a Python traceback."""
        with tempfile.TemporaryDirectory() as workdir:
            missing = os.path.join(workdir, "lab", "pingam-133146", "corrections.json")
            run = subprocess.run([sys.executable, GEN, "--write-manifest", "--status", "unverified",
                                  "--corrections-file", missing],
                                 cwd=ROOT, capture_output=True, text=True, check=False)
        self.assertEqual(1, run.returncode, "stdout=%r stderr=%r" % (run.stdout, run.stderr))
        self.assertNotIn("Traceback", run.stderr, "a refusal must not be a traceback: %r" % run.stderr)
        self.assertIn("does not exist", run.stderr)
        self.assertFalse(os.path.exists(missing), "the test wrote the file it said was missing")


@unittest.skipUnless(requires_yaml(), "PyYAML is required to import lab/pingam-133146/gen_store_entry.py")
class MergeCorrectionsContract(unittest.TestCase):
    """`merge_corrections()` is append-only by construction (the scope call behind the fix)."""

    def setUp(self):
        """Load the generator once."""
        self.gen = load(GEN, "ff_gen_merge_corrections")

    def test_order_is_recorded_first_then_supplied_and_numbers_follow(self):
        """Recorded records keep their order and numbers; new ones are appended and numbered after."""
        first = {"n": 1, "at": "2026-01-01T00:00:00Z", "what": "one", "why": "y1"}
        second = {"n": 2, "at": "2026-01-02T00:00:00Z", "what": "two", "why": "y2"}
        third = {"n": 5, "at": "2026-01-03T00:00:00Z", "what": "three", "why": "y3"}
        merged = self.gen.merge_corrections([first], [second, third])
        self.assertEqual([1, 2, 3], [item["n"] for item in merged])
        self.assertEqual(["one", "two", "three"], [item["what"] for item in merged])

    def test_an_empty_log_and_an_empty_file_stay_empty(self):
        """The no-corrections case still writes the empty list rather than dropping the key."""
        self.assertEqual([], self.gen.merge_corrections([], []))

    def test_the_input_records_are_not_mutated(self):
        """Renumbering must not rewrite the caller's records - the manifest was already written from them."""
        original = {"n": 3, "at": "2026-01-01T00:00:00Z", "what": "one", "why": "y"}
        merged = self.gen.merge_corrections([original])
        self.assertEqual(3, original["n"], "merge_corrections() edited the record it was handed")
        self.assertEqual(1, merged[0]["n"])
        self.assertIsNot(original, merged[0])


if __name__ == "__main__":
    unittest.main()
