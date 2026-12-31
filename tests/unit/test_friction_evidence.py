"""A friction report carries the failure it describes, and a lane cannot bury the ledger in reports.

The measured failure: one review lane filed 29 reports in a single minute and 85% of everything rejected
named something the tree had already fixed. Both are unchecked reporting, so both are checked here - the
reproduction runs when the report is filed, and a lane that fires reports faster than it hits walls is
stopped at the third.

The third rule is friction-117: the reproduction also has to be able to *run* the file it names. An item
was accepted on the proof `<repository>/.venv/bin/python bin/check.sh --all` - a bash
script handed to CPython, which exits 1 with a SyntaxError while `./bin/check.sh --all` exits 0 - so the
ledger held a record whose evidence measured the interpreter instead of the subject, and the session
assigned to fix it spent a full gate run and git archaeology rediscovering the command. `CommandLines`
below tests the reader of a command line; `Evidence` tests what is refused and what is recorded.

The fourth rule is friction-209, the same defect one step later: the reproduction has to be able to *see*
the line it quotes. Item 200 was closed on the proof `grep -c "spec=+\\$ref:\\$destination"
bin/review-packet.sh` - 0 matches, exit 1 - while that script writes the line `spec="+$ref:$destination"`,
so the pattern omitted the quotes and the command exited 1 on the broken tree and on the fixed tree
alike: no fix could ever satisfy the record that demanded it, and the next session nearly "fixed" a
correct line by rewriting it into the unquoted form the grep wanted. `SearchProofs` below tests the
pattern reader; the three search tests in `Evidence` test what the ledger does with its answer.

The fifth rule is friction-228, and it is about the *other* half of a report: the file it describes. Item
227 was adjudicated on `tmp/review-204/structure.txt` and quoted "(11 functions, no header text)" from
it; the next pull request's packet overwrote that directory, so nothing could re-read the source two lanes
had decided from, and the fix shipped a number from the live tree that contradicted the number on record.
An entry has to carry its source, not only cite it - `Artifacts` below covers what gets captured, from
where, what happens when the file moves afterwards, and what a file too large for the ledger looks like.
"""

import importlib.util
import hashlib
import os
import re
import shutil
import shlex
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.path.join(ROOT, "bin", "friction.py")


def scratch():
    """A scratch directory under the repository, created if the fresh checkout has no tmp/ yet."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def load():
    """Import the ledger module, so the tests exercise the code the CLI runs."""
    spec = importlib.util.spec_from_file_location("friction", BIN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FRICTION = load()


def write(directory, name, text, mode=0o755):
    """Write one fixture file into `directory` and return its path."""
    path = os.path.join(directory, name)
    with open(path, "w") as handle:
        handle.write(text)
    os.chmod(path, mode)
    return path


def command(*words):
    """Join words into one shell command, so a path with spaces cannot break the fixture."""
    return " ".join(shlex.quote(word) for word in words)


class Evidence(unittest.TestCase):
    """What a report has to prove at the moment it is filed."""

    def setUp(self):
        """A scratch ledger per test, filed from inside the repository tree (Q4-02 confines
        `proof.cwd` to it, and the scratch directory is inside the tree)."""
        self.state = scratch()
        old = os.getcwd()
        os.chdir(self.state)
        self.addCleanup(os.chdir, old)

    def test_a_passing_reproduction_is_refused(self):
        """Nothing failed, so there is nothing to report - the report would cost a decision slot."""
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the linter says pass", "tool", "bin/x.py:1", state=self.state,
                         repro="true")
        self.assertIn("exited 0", str(caught.exception))

    def test_a_failing_reproduction_is_recorded_with_its_exit(self):
        """The evidence travels with the report, so a later reader does not have to trust the prose."""
        script = write(self.state, "fails.sh", "#!/usr/bin/env bash\nexit 3\n")
        item = FRICTION.add("worker", "the check cannot see its subject", "gate", "bin/x.py:1",
                            state=self.state, repro=command(shutil.which("sh") or "sh", script))
        self.assertEqual(item["proof"]["exit"], 3)
        self.assertIn("repro", item["proof"])
        self.assertTrue(item["head"])

    def test_a_shell_script_handed_to_python_is_refused(self):
        """friction-114's proof, refiled: the exit status came from CPython, not from the script.

        The accepted record read `<repository>/.venv/bin/python bin/check.sh --all`
        and so certified a Python SyntaxError as the reproduction of a defect about the test gate. The
        refusal names the file's own `#!` line as the reason and the command that would have worked.

        It refuses without running anything. It used to execute the command and quote what it printed,
        which is how a fixture whose second line was `import sys` handed the shell ImageMagick's screen
        capture: a 22 MB PostScript called `sys` appeared in the checkout and the command blocked on the
        display for the whole 120s timeout (2026-12-13).
        """
        script = write(self.state, "gate.sh", "#!/usr/bin/env bash\ntouch %s\nexit 3\n"
                       % shlex.quote(os.path.join(self.state, "ran")))
        repro = command(sys.executable, script, "--all")
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the gate is broken", "gate", "bin/x.py:1", state=self.state,
                         repro=repro)
        message = str(caught.exception)
        self.assertIn("cannot execute", message)
        self.assertIn("it declares bash", message)
        self.assertIn("run bash %s --all instead" % shlex.quote(script), message)
        self.assertFalse(os.path.exists(os.path.join(self.state, "ran")),
                         "a command the report cannot rely on must not be executed at all")
        self.assertEqual(FRICTION.read(FRICTION.ledger_path(self.state)), [],
                         "a refused report must not be written to the ledger")

    @unittest.skipUnless(shutil.which("sh"), "the host has no /bin/sh to run the script")
    def test_the_same_script_run_by_a_shell_is_recorded(self):
        """Same file, right interpreter: nothing about the script changed, and now the status means it."""
        script = write(self.state, "gate.sh", "#!/usr/bin/env bash\nexit 3\n")
        item = FRICTION.add("worker", "the gate is broken", "gate", "bin/x.py:1", state=self.state,
                            repro=command(shutil.which("sh"), script))
        self.assertEqual(item["proof"]["exit"], 3)

    @unittest.skipUnless(shutil.which("sh"), "the host has no /bin/sh to run the script")
    def test_a_python_file_handed_to_a_shell_is_refused(self):
        """The mirror image of the same defect: a shell asked to execute python source."""
        tool = write(self.state, "tool.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(4)\n")
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the tool is broken", "tool", "bin/x.py:1", state=self.state,
                         repro=command(shutil.which("sh"), tool))
        self.assertIn("it declares python3", str(caught.exception))

    def test_a_python_file_run_by_python_is_recorded(self):
        """The normal case, so the rule cannot be satisfied by refusing everything that runs."""
        tool = write(self.state, "tool.py", "#!/usr/bin/env python3\nimport sys\nsys.exit(4)\n")
        item = FRICTION.add("worker", "the tool is broken", "tool", "bin/x.py:1", state=self.state,
                            repro=command(sys.executable, tool))
        self.assertEqual(item["proof"]["exit"], 4)

    def test_a_file_that_declares_no_language_is_recorded(self):
        """No `#!`, no telling extension: with no evidence the tool declines to refuse one.

        Refusing a report the tool cannot read would turn the gate into a gate that invents defects, so
        an unknown file is filed on its exit status alone, exactly as it was before friction-117.
        """
        notes = write(self.state, "notes", "just text, no shebang\n")
        item = FRICTION.add("worker", "the file is broken", "tool", "bin/x.py:1", state=self.state,
                            repro=command(sys.executable, notes))
        self.assertNotIn("fault", item["proof"])
        self.assertIn("repro", item["proof"])

    def test_a_forced_report_records_the_refusal_instead_of_hiding_it(self):
        """FORCE files a weak report; the record then says so, instead of looking like a usable proof."""
        script = write(self.state, "gate.sh", "#!/usr/bin/env bash\nexit 3\n")
        os.environ["FLEET_FILTER_FRICTION_FORCE"] = "1"
        self.addCleanup(os.environ.pop, "FLEET_FILTER_FRICTION_FORCE", None)
        item = FRICTION.add("worker", "the gate is broken", "gate", "bin/x.py:1", state=self.state,
                            repro=command(sys.executable, script))
        self.assertIn("cannot execute", item["proof"]["fault"])
        self.assertEqual(item["proof"]["exit"], 1)

    def test_a_grep_pattern_without_the_code_quotes_is_refused(self):
        """friction-209's proof, refiled: the pattern was copied out of the file and lost its quoting.

        The line reads `spec="+$ref:$destination"` and the report greps for `spec=+$ref:$destination`, so
        the command prints 0 and exits 1 whatever that line says, before the fix and after it. Refusing it
        is what saves the next session the git archaeology this one paid.
        """
        script = write(self.state, "packet.sh", '#!/usr/bin/env bash\n    [ -n "$destination" ] && '
                       'spec="+$ref:$destination"\n')
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the refspec is not forced", "tool", "bin/packet.sh:2",
                         state=self.state, repro=command("grep", "-c", "spec=+$ref:$destination", script))
        message = str(caught.exception)
        self.assertIn("only matches it with the quotes removed", message)
        self.assertIn('line 2 reads `[ -n "$destination" ] && spec="+$ref:$destination"`', message)
        self.assertEqual(FRICTION.read(FRICTION.ledger_path(self.state)), [],
                         "a refused report must not be written to the ledger")

    def test_a_grep_for_a_string_the_file_never_had_is_recorded(self):
        """The `X is missing` report stays fileable: absence is the defect, so absence is not a fault.

        Only a pattern the file holds in a *different quoting* is refused. A pattern the file has no
        version of is the ordinary case, and refusing it would turn the ledger away from the reports it
        exists to collect.
        """
        script = write(self.state, "packet.sh", "#!/usr/bin/env bash\nexit 0\n")
        item = FRICTION.add("worker", "the script never exits 3", "tool", "bin/packet.sh:1",
                            state=self.state, repro=command("grep", "-c", "exit 3", script))
        self.assertEqual(item["proof"]["exit"], 1)
        self.assertNotIn("fault", item["proof"])

    def test_a_forced_misquoted_grep_records_the_refusal_instead_of_hiding_it(self):
        """FORCE files the misquoted report, and the record carries the line the file really holds."""
        script = write(self.state, "packet.sh", '#!/usr/bin/env bash\nspec="+$ref:$destination"\n')
        os.environ["FLEET_FILTER_FRICTION_FORCE"] = "1"
        self.addCleanup(os.environ.pop, "FLEET_FILTER_FRICTION_FORCE", None)
        item = FRICTION.add("worker", "the refspec is not forced", "tool", "bin/packet.sh:2",
                            state=self.state,
                            repro=command("grep", "-c", "spec=+$ref:$destination", script))
        self.assertIn("only matches it with the quotes removed", item["proof"]["fault"])
        self.assertEqual(item["proof"]["exit"], 1)


class Artifacts(unittest.TestCase):
    """The file a report was written from is part of the report (friction-228).

    Item 227 cited `tmp/review-204/structure.txt:9` and quoted "(11 functions, no header text)"; PR #205's
    packet overwrote that directory and the quoted number became unverifiable, which is how a fix written
    from the live tree came to contradict the record it was fixing. `Evidence` above judges whether a
    *command* proves a report; this class judges whether the *file* is still readable afterwards.
    """

    def setUp(self):
        """A scratch ledger per test, so the captured artifacts cannot leak between cases."""
        self.state = scratch()

    def test_the_file_a_report_names_is_captured_into_the_record(self):
        """The `where` half is a path, so the record stores what that path held at the moment of filing."""
        body = "die() {\n}\nnote() {\n}\n"
        structure = write(self.state, "structure.txt", body)
        item = FRICTION.add("review", "the section lists functions only", "doc",
                            "%s:1" % structure, "PR-204", self.state)
        self.assertEqual(item["artifact"]["text"], body)
        self.assertEqual(item["artifact"]["sha256"], hashlib.sha256(body.encode()).hexdigest())
        self.assertEqual((item["artifact"]["bytes"], item["artifact"]["lines"]), (len(body), 4))
        self.assertEqual(item["artifact"]["path"], os.path.abspath(structure))

    def test_the_captured_copy_still_answers_after_the_file_is_overwritten(self):
        """The defect itself: the packet is transient, and the record has to outlive it.

        The file is replaced with a different one and the item is then decided and closed - the two writes
        that rewrite the whole record through `revise` - and the answer to "how many rows did that section
        show" is still the two rows the report was filed on, not whatever the tree holds now.
        """
        body = "die() {\n}\nnote() {\n}\n"
        structure = write(self.state, "structure.txt", body)
        item = FRICTION.add("review", "the section lists functions only", "doc",
                            "%s:1" % structure, "PR-204", self.state)
        write(self.state, "structure.txt", "# the packet for the next pull request\n")
        FRICTION.decide(item["id"], "accept", "names a verifiable failure", self.state)
        FRICTION.action(item["id"], "done", "abc1234", self.state)
        stored = FRICTION.fold(FRICTION.read(FRICTION.ledger_path(self.state)))[item["id"]]
        self.assertEqual(stored["artifact"]["text"], body, "the close lost the evidence the report had")
        self.assertEqual(stored["artifact"]["lines"], 4)
        rows = len(re.findall(r"(?m)^[A-Za-z_][A-Za-z0-9_]*\(\) \{$", stored["artifact"]["text"]))
        self.assertEqual(rows, 2, "the count the entry quoted has to be recountable from the record")
        self.assertNotIn("next pull request", stored["artifact"]["text"])

    def test_an_explicit_artifact_beats_the_path_the_report_names(self):
        """`--artifact` is stated on purpose, so it wins over the path half of `--where`."""
        named = write(self.state, "named.txt", "the file --where names\n")
        cited = write(self.state, "cited.txt", "the file --artifact cites\n")
        item = FRICTION.add("review", "a report with two candidates", "doc", "%s:1" % named,
                            "", self.state, artifact=cited)
        self.assertEqual(item["artifact"]["text"], "the file --artifact cites\n")

    def test_an_artifact_that_cannot_be_read_is_refused_rather_than_silently_skipped(self):
        """An --artifact nobody can open is a report that cannot show its source, so it is not filed.

        Silence here is the friction-228 failure mode in miniature: item 227 named a file and stored no
        copy of it. A path given on purpose and found unreadable is a transcription error, and the tool
        says so instead of writing a record that looks evidenced.
        """
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("review", "a report citing a file that is not there", "doc",
                         os.path.join(self.state, "absent.txt:1"), "", self.state,
                         artifact=os.path.join(self.state, "absent.txt"))
        self.assertIn("absent.txt", str(caught.exception))
        self.assertEqual(FRICTION.read(FRICTION.ledger_path(self.state)), [],
                         "a refused report must not be written to the ledger")

    def test_a_where_that_names_no_file_still_files_and_captures_nothing(self):
        """Most `--where` values name a unit or a command, not a file; those are filed with no artifact.

        `bin/x.py:1` and `cve-dispatch scheduled run` are both valid locations and only one of them can be
        a file, so absence may cost the capture and must not cost the report - the same rule
        `invocation_fault` applies to a file it cannot read.
        """
        item = FRICTION.add("worker", "the scheduled lane never ran", "gate", "bin/no-such-unit.sh:1",
                            "CVE-1", self.state)
        self.assertEqual(item["artifact"], {})
        self.assertEqual(FRICTION.status(item["id"], FRICTION.read(FRICTION.ledger_path(self.state))),
                         "undecided")

    def test_a_where_named_file_that_cannot_be_read_files_an_empty_artifact_not_a_null(self):
        """A `--where` capture that yields None stores `{}` - the shape the record documents.

        `artifact_snapshot` returns None only for a path `artifact_source` accepted and `open` refused -
        EACCES, or the file deleted between the two calls, which is the race this capture exists for. An
        explicit `--artifact` is refused outright for it; a `--where`-derived path has no such refusal, so
        the record was filed with `"artifact": null` while `add` promised it "still files with an empty
        artifact" (PR #206, finding 1). The snapshot is patched rather than the file chmod 000, because
        root reads a 000 file and the test would otherwise pass or fail on whoever ran it.
        """
        existing = write(self.state, "gone.txt", "die() {\n}\n")
        original = FRICTION.artifact_snapshot
        self.addCleanup(setattr, FRICTION, "artifact_snapshot", original)
        FRICTION.artifact_snapshot = lambda path: None
        item = FRICTION.add("review", "the cited file moved while it was being read", "doc",
                            "%s:1" % existing, "PR-206", self.state)
        self.assertEqual(item["artifact"], {}, "an empty artifact is a dict; null is not")
        self.assertEqual(FRICTION.status(item["id"], FRICTION.read(FRICTION.ledger_path(self.state))),
                         "undecided")

    def test_a_file_bigger_than_the_cap_keeps_a_prefix_and_says_what_it_hashed(self):
        """A capture is bounded, and the record says how much it kept instead of implying it kept it all.

        The fold rewrites the whole record on every decision and every action, so an uncapped capture puts
        the size of the cited file into every later revision of it. Past the cap the record keeps the first
        `ARTIFACT_MAX_BYTES` and its `captured` field admits that, with `sha256` the digest of exactly the
        bytes held rather than a digest of a file the record only partly shows.
        """
        body = "".join("line %d\n" % n for n in range(4000))
        path = write(self.state, "big.txt", body)
        cap = 1000
        original = FRICTION.ARTIFACT_MAX_BYTES
        self.addCleanup(setattr, FRICTION, "ARTIFACT_MAX_BYTES", original)
        FRICTION.ARTIFACT_MAX_BYTES = cap
        self.assertEqual(FRICTION.artifact_snapshot(path), {
            "path": path, "sha256": hashlib.sha256(body.encode()[:cap]).hexdigest(), "bytes": len(body),
            "captured": cap, "lines": body.count("\n", 0, cap), "text": body[:cap]})


class SearchProofs(unittest.TestCase):
    """`pattern_fault` on its own, apart from the ledger that consults it (friction-209).

    The rule is only worth anything if it refuses the right reports and leaves the rest alone, so every
    verdict is asserted here: the recorded pattern on the recorded line, the same pattern behind each way
    a caller spells `grep`'s flags, the programs that are not searches at all, and the two answers that
    must stay silent - a pattern that matches, and a pattern the file never had.
    """

    def setUp(self):
        """A scratch directory of fixture files per test."""
        self.directory = scratch()

    def file(self, name, text):
        """One fixture file; returns its path."""
        return write(self.directory, name, text)

    def test_the_recorded_pattern_is_faulted_on_the_recorded_line(self):
        """Item 200's command against a file holding both the old line and the fixed one.

        The refusal names the fixed line, which is the whole point: the report was filed on a tree that
        already carried the fix, and only a check that reads the file could have said so in one line
        instead of a `git show b47f1dbf^`.
        """
        script = self.file("review-packet.sh", '#!/usr/bin/env bash\n    spec="$ref:$destination"\n'
                           '    spec="+$ref:$destination"\n')
        fault = FRICTION.pattern_fault(command("grep", "-c", "spec=+$ref:$destination", script))
        self.assertIsNotNone(fault)
        self.assertIn('line 3 reads `spec="+$ref:$destination"`', fault)
        self.assertIn("only matches it with the quotes removed", fault)

    def test_the_same_pattern_is_recognised_behind_every_flag_spelling(self):
        """`-c`, `-e PATTERN`, `-ePATTERN`, `--regexp=`, `-m 5` and `--include=` all leave one pattern.

        The flags are where a reader goes wrong: `grep -m 5 pat file` read naively makes the pattern
        `5`. Each spelling here has to reach the same verdict, because a report refused for a flag the
        shell never passes is a report the lane stops filing.
        """
        script = self.file("packet.sh", '#!/usr/bin/env bash\nspec="+$ref:$destination"\n')
        for words in (("grep", "-c", "spec=+$ref:$destination", script),
                      ("grep", "-e", "spec=+$ref:$destination", script),
                      ("grep", "-espec=+$ref:$destination", script),
                      ("grep", "--regexp=spec=+$ref:$destination", script),
                      ("grep", "-m", "5", "spec=+$ref:$destination", script),
                      ("grep", "-rn", "--include=*.sh", "spec=+$ref:$destination", script),
                      ("rg", "-c", "spec=+$ref:$destination", script),
                      ("/usr/bin/grep", "-c", "spec=+$ref:$destination", script)):
            with self.subTest(command=" ".join(words)):
                fault = FRICTION.pattern_fault(" ".join(shlex.quote(word) for word in words))
                self.assertIsNotNone(fault)
                self.assertIn('line 2 reads `spec="+$ref:$destination"`', fault)

    def test_a_pattern_the_file_holds_is_not_a_fault(self):
        """A pattern that matches outright is the exit-0 rule's business, not this one's."""
        script = self.file("packet.sh", '#!/usr/bin/env bash\nspec="+$ref:$destination"\n')
        self.assertIsNone(FRICTION.pattern_fault(
            command("grep", "-c", 'spec="+$ref:$destination"', script)))

    def test_a_pattern_the_file_never_had_is_not_a_fault(self):
        """`X is missing` is the normal report, and a missing string proves nothing about quoting."""
        script = self.file("packet.sh", "#!/usr/bin/env bash\nexit 0\n")
        self.assertIsNone(FRICTION.pattern_fault(command("grep", "-c", "exit 3", script)))

    def test_only_search_programmes_are_judged(self):
        """A program that does not search cannot be judged by a pattern it does not take.

        `git grep` is refused a verdict rather than guessed at: its first word is a subcommand, so the
        operand here is `grep` and the pattern is behind it - and a check that invents a pattern refuses
        reports that had nothing wrong with them.
        """
        script = self.file("packet.sh", '#!/usr/bin/env bash\nspec="+$ref:$destination"\n')
        for line in (command("cat", script), command("awk", "NR==1", script),
                     "git grep -c spec=+$ref:$destination -- %s" % shlex.quote(script)):
            with self.subTest(command=line):
                self.assertIsNone(FRICTION.pattern_fault(line))

    def test_a_search_of_a_directory_or_an_absent_file_is_not_judged(self):
        """No readable file, no opinion - the same rule `invocation_fault` follows for a missing path."""
        self.file("packet.sh", '#!/usr/bin/env bash\nspec="+$ref:$destination"\n')
        self.assertIsNone(FRICTION.pattern_fault(command("grep", "-c", "spec=+$ref:$destination",
                                                         self.directory)))
        self.assertIsNone(FRICTION.pattern_fault(command("grep", "-c", "spec=+$ref:$destination",
                                                         os.path.join(self.directory, "absent.sh"))))
        self.assertIsNone(FRICTION.pattern_fault(command("grep", "-c", "", os.path.join(
            self.directory, "packet.sh"))))

    def test_a_search_in_the_second_command_of_a_line_is_still_judged(self):
        """A repro is a shell line: the grep worth reading is often not the first command in it."""
        script = self.file("packet.sh", '#!/usr/bin/env bash\nspec="+$ref:$destination"\n')
        line = "head -1 %s && %s" % (shlex.quote(script),
                                     command("grep", "-c", "spec=+$ref:$destination", script))
        self.assertIn("only matches it with the quotes removed", FRICTION.pattern_fault(line))


class StoredProofs(unittest.TestCase):
    """Q4-02: the stored --repro runs as argv with no shell, from inside the repository tree.

    The reproduction used to be stored as a shell line and re-run with `shell=True` twice - at filing
    and at the gate's re-execution - so a pipe, a redirect or a `$(...)` in a proof ran with the
    gate's privileges on a timer, and a `proof.cwd` outside the tree moved it anywhere on the host.
    These cases pin the rule the execution now follows: one command, no shell, inside the tree. Every
    refused shape here is written so that the shell would have done something visible (created a
    marker, created a file), which is what proves the refusal happened before execution and not
    merely that a status was reported.
    """

    def setUp(self):
        """A scratch ledger per test, and a cwd inside the repository tree to file from."""
        self.state = scratch()
        self.cwd = os.path.join(ROOT, "tmp")
        os.makedirs(self.cwd, exist_ok=True)
        old = os.getcwd()
        os.chdir(self.cwd)
        self.addCleanup(os.chdir, old)

    def refused(self, repro):
        """File one report with this repro and return the refusal message."""
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the command fails on this host", "tool", "bin/x.sh:1",
                         state=self.state, repro=repro)
        return str(caught.exception)

    def test_a_pipe_is_refused_and_nothing_runs(self):
        """The pipe is the shell program inside the proof; under `shell=True` it would have run."""
        marker = os.path.join(self.cwd, "pipe-ran")
        message = self.refused("true | touch %s" % shlex.quote(marker))
        self.assertIn("without a shell", message)
        self.assertFalse(os.path.exists(marker), "the pipe ran under a shell that no longer exists")
        self.assertEqual(FRICTION.read(FRICTION.ledger_path(self.state)), [],
                         "a refused report must not be written to the ledger")

    def test_a_chain_is_refused(self):
        """`cmd1; cmd2` and `cmd1 && cmd2` are two commands; the proof is one command."""
        marker = os.path.join(self.cwd, "chain-ran")
        for line in ("true; touch %s" % shlex.quote(marker),
                     "false && touch %s" % shlex.quote(marker)):
            with self.subTest(repro=line):
                self.assertIn("without a shell", self.refused(line))
        self.assertFalse(os.path.exists(marker))

    def test_a_redirect_is_refused_and_no_file_is_created(self):
        """A shell opens the redirect target even when the command fails; the argv runner never does."""
        target = os.path.join(self.cwd, "redirect-out.txt")
        message = self.refused("false > %s" % shlex.quote(target))
        self.assertIn("without a shell", message)
        self.assertFalse(os.path.exists(target), "the shell created the redirect target")

    def test_a_substitution_or_expansion_is_refused_and_nothing_runs(self):
        """`$(...)`, backticks and `$VAR` run again at re-execution time; none of them is in the proof."""
        marker = os.path.join(self.cwd, "subst-ran")
        for line in ("true $(touch %s)" % shlex.quote(marker),
                     "true `touch %s`" % shlex.quote(marker),
                     "true $HOME/%s" % shlex.quote(marker)):
            with self.subTest(repro=line):
                self.assertIn("without a shell", self.refused(line))
        self.assertFalse(os.path.exists(marker))

    def test_a_shell_command_string_is_refused(self):
        """`sh -c '...'` puts a shell back inside the proof: the string would be interpreted again.

        This is the shape the old `invocations` reader named as a legitimate repro (`bash -c 'set -euo
        pipefail; exit 7'`); it is now refused, because the rule removes the shell from the execution
        path and a `-c` string is the shell's own program, not an argument.
        """
        marker = os.path.join(self.cwd, "dash-c-ran")
        message = self.refused("sh -c 'touch %s'" % shlex.quote(marker))
        self.assertIn("without a shell", message)
        self.assertFalse(os.path.exists(marker))

    def test_unbalanced_quoting_is_refused(self):
        """A line the tokeniser cannot read is not a command this tool runs."""
        self.assertIn("without a shell", self.refused("python 'unclosed"))

    def test_a_control_character_inside_quotes_is_text_and_passes(self):
        """`grep -c 'a|b' file` is one command whose pattern holds a pipe, and it is filed."""
        script = write(self.state, "pattern-holder.sh", "#!/usr/bin/env bash\nhello\n")
        item = FRICTION.add("worker", "the pattern never matches", "tool", "bin/pattern-holder.sh:1",
                            state=self.state,
                            repro=command("grep", "-c", "a|b", script))
        self.assertEqual(item["proof"]["exit"], 1)
        self.assertNotIn("fault", item["proof"])

    def test_a_leading_assignment_is_the_environment_not_an_argument(self):
        """`FOO=bar cmd` runs cmd with FOO set, the way the shell passed it; without a shell the
        assignment is not a program, so the adder lifts it out instead of failing with 127."""
        code = "import os, sys; sys.exit(3 if os.environ.get('FOO') == 'bar' else 5)"
        item = FRICTION.add("worker", "the env did not reach the tool", "tool", "bin/x.sh:1",
                            state=self.state,
                            repro="FOO=bar %s -c %s" % (shlex.quote(sys.executable),
                                                        shlex.quote(code)))
        self.assertEqual(item["proof"]["exit"], 3)

    def test_a_normal_single_command_is_accepted(self):
        """The rule must not be satisfiable by refusing everything: a plain failing command files."""
        script = write(self.state, "plain-fails.sh", "#!/usr/bin/env bash\nexit 3\n")
        item = FRICTION.add("worker", "the script fails on this host", "tool", "bin/x.sh:1",
                            state=self.state, repro=command(shutil.which("sh") or "sh", script))
        self.assertEqual(item["proof"]["exit"], 3)

    def test_a_missing_program_is_recorded_with_the_status_the_shell_would_have_given(self):
        """127 for a tool the host does not have is the obstacle a lane reports, not a crash here."""
        item = FRICTION.add("worker", "the tool is not installed", "host", "bin/x.sh:1",
                            state=self.state, repro="no-such-tool-ff-test --flag")
        self.assertEqual(item["proof"]["exit"], 127)

    def test_a_report_filed_outside_the_tree_is_refused(self):
        """`proof.cwd` is where the gate re-runs the proof, so it has to be a directory inside the
        repository tree; a report filed from outside is refused rather than stored with a cwd the
        gate would have to run in."""
        outside = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, outside, True)
        self.assertFalse(FRICTION.inside_repo(outside),
                         "the test's outside directory is inside the repository tree")
        old = os.getcwd()
        os.chdir(outside)
        try:
            message = self.refused("false")
        finally:
            os.chdir(old)
        self.assertIn("outside the repository tree", message)
        self.assertEqual(FRICTION.read(FRICTION.ledger_path(self.state)), [])


class CommandSafety(unittest.TestCase):
    """The Q4-02 readers on their own: `repro_argv` and `inside_repo`, apart from the ledger."""

    def test_repro_argv_reads_one_command_with_its_environment(self):
        """The happy path: words, quoted arguments, and leading assignments lifted into env."""
        parsed = FRICTION.repro_argv("FOO=bar %s -c 'import sys'" % shlex.quote(sys.executable))
        self.assertEqual(parsed[1], {"FOO": "bar"})
        self.assertEqual(parsed[0][0], sys.executable)
        self.assertEqual(parsed[0][-1], "import sys")

    def test_repro_argv_refuses_every_shell_shape(self):
        """One verdict per shape the rule removes: chains, pipes, redirects, groups, `-c` strings."""
        for line in ("a | b", "a; b", "a && b", "a > b", "a 2> b", "a < b", "(a)", "a $(b)",
                     "a `b`", "sh -c 'a'", "/bin/bash -c a", "a'unclosed", "", "   ", "FOO=bar"):
            with self.subTest(repro=line):
                self.assertIsNone(FRICTION.repro_argv(line))

    def test_repro_argv_keeps_a_shell_script_argument(self):
        """`bash path/to/script.sh` runs a file, not a string: it is one command and it passes."""
        parsed = FRICTION.repro_argv("bash bin/check.sh --all")
        self.assertEqual(parsed[0], ["bash", "bin/check.sh", "--all"])

    def test_inside_repo_resolves_both_sides(self):
        """realpath on both sides, the root itself inside, the parent and `/etc` outside.

        The root asked about is the one the module itself uses (`FRICTION.REPO`), not the one derived
        from `__file__`: a dispatched lane runs in a worktree under the repo while the environment sets
        `FLEET_FILTER_REPO` to the checkout, so the file-derived root and the module's root differ and
        the old spelling tested the environment instead of the function (the worktree-vs-checkout family
        of friction-255).
        """
        root = os.path.realpath(FRICTION.REPO)
        self.assertTrue(FRICTION.inside_repo(root))
        self.assertTrue(FRICTION.inside_repo(os.path.join(root, "bin", "friction.py")))
        self.assertFalse(FRICTION.inside_repo(os.path.join(root, "..")))
        self.assertFalse(FRICTION.inside_repo("/etc"))
        self.assertFalse(FRICTION.inside_repo(os.path.join(root, "..", "..", "etc")))


class Bursts(unittest.TestCase):
    """The cap that stops a lane filing its way through a session."""

    def setUp(self):
        """A scratch ledger and a lane name unique to this test."""
        self.state = scratch()
        self.lane = "burst-%d" % int(time.time() * 1000)

    def test_the_fourth_report_in_the_window_is_refused(self):
        """Three per two hours: a session that reports more is describing what it read."""
        for n in range(FRICTION.BURST_LIMIT):
            FRICTION.add(self.lane, "obstacle %d" % n, "tool", "bin/x.py:1", state=self.state)
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add(self.lane, "obstacle 4", "tool", "bin/x.py:1", state=self.state)
        self.assertIn("in the last two hours", str(caught.exception))

    def test_another_lane_is_not_affected(self):
        """The cap is per lane: a blocked worker must not silence the reviewer."""
        for n in range(FRICTION.BURST_LIMIT):
            FRICTION.add(self.lane, "obstacle %d" % n, "tool", "bin/x.py:1", state=self.state)
        item = FRICTION.add(self.lane + "-other", "a different wall", "gate", "bin/y.py:1",
                            state=self.state)
        self.assertEqual(item["lane"], self.lane + "-other")


class CommandLines(unittest.TestCase):
    """The reader behind the rule, because a --repro is a shell line and not an argv list.

    Reports in this ledger are compound - `d=$X; git archive HEAD | tar -x -C $d;
    /usr/bin/python3 $d/tests/test_x.py` is friction-116's - and the command that names the file worth
    checking is usually the last one, so the reader is tested directly on the lines lanes actually write.
    `Evidence` above tests what the ledger does with the answer. (Q4-02 changed what happens to such a
    line at execution: `StoredProofs` below pins the refusal; the readers here still read the line, so a
    refusal can say what was wrong with it.)
    """

    def test_every_command_of_a_compound_repro_is_read(self):
        """An assignment, a git call, a pipe and a python call: four commands, three programs found."""
        line = "d=$X; git archive HEAD | tar -x -C $d; /usr/bin/python3 $d/tests/test_x.py"
        self.assertEqual(
            FRICTION.invocations(line),
            [("git", "archive", ["HEAD"]), ("tar", "$d", []), ("/usr/bin/python3", "$d/tests/test_x.py", [])])

    def test_a_module_or_a_command_string_is_not_read_as_a_file(self):
        """`python -m pytest` names a module and `bash -c "..."` names a string; neither is a file."""
        self.assertEqual(FRICTION.invocations("/usr/bin/python3 -m pytest tests/unit"),
                         [("/usr/bin/python3", None, [])])
        self.assertEqual(FRICTION.invocations("bash -c 'set -euo pipefail; exit 7'"), [("bash", None, [])])

    def test_a_line_that_cannot_be_tokenised_is_not_judged(self):
        """Unbalanced quoting costs a report a check, never a refusal, so the reader says nothing."""
        self.assertEqual(FRICTION.invocations("python 'unclosed"), [])

    def test_only_interpreters_are_given_a_language(self):
        """A program that does not run source code cannot be matched against a file's language."""
        for program, language in (("/usr/bin/python3.11", "python"), (".venv/bin/python", "python"),
                                  ("python3", "python"), ("/bin/bash", "shell"), ("sh", "shell"),
                                  ("pytest", None), ("make", None), ("cargo", None), ("less", None)):
            with self.subTest(program=program):
                self.assertEqual(FRICTION.program_language(program), language)

    def test_the_shells_own_quoting_is_unwrapped_before_a_word_is_used(self):
        r"""shlex keeps the backslash bash drops inside double quotes; the reader has to disagree with it.

        The recorded repro was written `"spec=+\$ref:\$destination"`. Judge the file against the
        tokeniser's spelling instead of the shell's and the pattern reads `spec=+\$ref:\$destination` - a
        string no file holds in any quoting - so the check goes silent on exactly the report it exists to
        catch. (Raw docstring: `\$` is not a Python escape, it is the two characters the test is about.)
        """
        for quoted, plain in ((r"spec=+\$ref:\$destination", "spec=+$ref:$destination"),
                              (r'a\"b', 'a"b'), (r"a\`b", "a`b"), (r"a\\b", r"a\\b"), ("plain", "plain")):
            with self.subTest(quoted=quoted):
                self.assertEqual(FRICTION.shell_value(quoted), plain)
        self.assertEqual(FRICTION.shell_value("a\\\\b"), "a\\\\b",
                         "a lone backslash pair stays: single quotes keep it and double quotes drop it, "
                         "and the tokeniser cannot tell the two apart")

    def test_a_file_speaks_through_its_shebang_before_its_extension(self):
        """The `#!` line is the file's own answer, so it wins over the name the file was given."""
        directory = scratch()
        self.assertEqual(FRICTION.file_identity(write(directory, "plain.sh", "#!/bin/sh\nexit 0\n")),
                         ("shell", "/bin/sh"))
        self.assertEqual(
            FRICTION.file_identity(write(directory, "renamed.sh", "#!/usr/bin/env python3\nexit 0\n")),
            ("python", "python3"), "`#!/usr/bin/env X` runs X, so X is the interpreter, not /usr/bin/env")
        self.assertEqual(FRICTION.file_identity(write(directory, "noext", "nothing here\n", 0o644)),
                         (None, None))


if __name__ == "__main__":
    unittest.main()
