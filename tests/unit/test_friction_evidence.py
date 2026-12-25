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
        """A scratch ledger per test."""
        self.state = scratch()

    def test_a_passing_reproduction_is_refused(self):
        """Nothing failed, so there is nothing to report - the report would cost a decision slot."""
        with self.assertRaises(SystemExit) as caught:
            FRICTION.add("worker", "the linter says pass", "tool", "bin/x.py:1", state=self.state,
                         repro="true")
        self.assertIn("exited 0", str(caught.exception))

    def test_a_failing_reproduction_is_recorded_with_its_exit(self):
        """The evidence travels with the report, so a later reader does not have to trust the prose."""
        item = FRICTION.add("worker", "the check cannot see its subject", "gate", "bin/x.py:1",
                            state=self.state, repro="exit 3")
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
    `Evidence` above tests what the ledger does with the answer.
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
