#!/usr/bin/env python3
"""Tests for `bin/packet-tests.py` - which tests a change must run, and what running them printed.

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
  `bin/prs-needing-review.py`); two changed paths that share a basename share their tests; a
  changed path that is itself a test file is a test for its own change, which is what friction
  item 196 caught this file missing (PR #182's own test went unrun because no module contains its own
  name); and a name the test only *builds* at runtime (`"%s.json" % arm`, `f"{arm}.json"`) is found
  too, which is what friction item 199 caught (PR #184 changed `app/arms/vuln.json` and
  `app/arms/patched.json`, `tests/unit/test_pingam_133146_routes.py:57` opens both through
  `"%s.json" % arm`, and the packet - and the documented grep - answered both as untested);
* `read_paths()` / `paths_from()` - both shapes the packet holds (files.json as the API's list, files.txt
  as the formatted list) give the same paths, and the answer matches the documented
  `grep -rl --include='test_*.py'` command run for real, so the file cannot drift from the command it
  replaces;
* `render()` - every changed path gets a section, a path with no test says so in words instead of going
  missing, the header states the rule and fills the command's blanks, and the summary counts are the
  sections' own counts;
* the results friction item 140 asked for - `observed()` reads the summary line a run printed (`Ran 10
  tests / OK` from unittest, `10 passed, 18 subtests passed` from pytest, coloured or not, and the last
  line of a file that printed neither), and `measure()` puts one on every row and names the commit and
  the interpreter they were measured at in the header. A measurement is reused from
  `<repo>/var/cache/packet-tests.json` while the commit and the file's own bytes match, and a run that
  was itself started by a run (`FLEET_FILTER_PACKET_TESTS`) never starts a second run inside the first -
  together those two rules are why asking the same packet twice gives the same bytes, which is the
  property `tests/unit/test_review_packet.py:2394` depends on;
* that an `ok` which ran nothing is not tallied as an `ok` that ran (friction item 206: PR #188's
  `tests.txt` read `# results: 11 ok, 0 failed, 0 unmeasured` above a row reading
  `tests/unit/test_export_policy.py  Ran 59 tests / OK (skipped=59)`, so a release was certifiable from
  suites that executed nothing) - `executed_tests()` reads the number out of the recorded line and
  `result_counts()` splits `ok` into `# results: N ok (executed), M ok (all skipped), ...`, with a table
  over every shape a result arrives in and a build whose fixture really skips its own tests;
* the report names the object it is a report on (friction item 146) - `subject_of()` reads the packet's
  own `meta.json` (`head_sha`, not the twelve-character `head`) or the `--subject-head` flag, and
  `# coverage:` answers `yes`, `no` or `unknown` to "do these results measure the change under review",
  with the private commit the published tree names as its source asked of `bin/private-commits.py` and
  never restated here - so the five green rows PR #150 reported cannot be read as a verdict on a tree
  that does not contain the change;
* that a red row says what failed (friction item 214: `tmp/review-196/tests.txt` carried
  `tests/unit/test_lane_registry.py  Ran 15 tests / FAILED (failures=1, skipped=5)` and the cache held
  nothing but that line, so the stage 1 reviewer, the stage 2 verifier and the primary each re-ran the
  file to read an `AssertionError` the run had already printed) - `observed` now records the failing
  test's own line beside the counts (`<summary> <- FAILED path::node - message` for pytest,
  `<summary> <- FAIL: node (class): AssertionError: ...` for `python <file>`), `split_result` keeps the
  two halves separable so `executed_tests` still counts from the summary, and the three cases in
  `AFailedRowSaysWhatFailed` run fixtures that really fail rather than paste strings;
* the environment a measured run is started with (friction item 220: the packet built for published head
  `bbc9ef95` reported `tests/unit/test_lane_registry.py` as failed - `agent_file:<repository>/docs`
  versus `agent_file:<repository>/docs` - because the run inherited the caller's
  `FLEET_FILTER_REPO`, so the published test read the *private* `config/lanes.json` through it, while the
  same file run with `env -u FLEET_FILTER_REPO` passes) - `child_environment` now names the checkout a
  child is run in, and `TheEnvironmentAChildRunGets` runs a fixture that reads the variable back;
* the command line - every invocation the module documents is actually run: `--packet` (the
  `<packet>/tests.txt` default), `--packet ... --out -`, and `--paths-file ... --tests-dir ... --out ...`,
  plus the `--paths-file` form with no `--out` to derive one from; the three exit codes (0 every code
  path tested, 1 a code path with none, 2 no answer - a missing list, an empty list, a missing tests
  tree, and no list named at all), including the scope call that a document with no test is listed but
  does not set the status;
* a changed Rust path is answered by its crate's `cargo test` suite (friction item 204: PR #187 changed
  `gateway/src/classify.rs`, whose tests live in that file, and the packet recorded no Rust suite at all)-
  the manifest walk, the arguments cargo is given, the recorded `cargo test: N passed, M failed` line, the
  cache keyed on the crate's bytes and commit, and the two honest failures (a busy target lock, a missing
  cargo binary) that are `unmeasured` rather than a pass;
* that `bin/review-packet.sh` actually runs this script for the packet it documents (friction item 12: a
  documented behaviour and an unimplemented one are two different things);
* that the file is executable in the first place (friction item 256: it was committed mode 644, so
  `bin/packet-tests.py` - the invocation `skills/exploit-signature-pipeline.md` names as the lookup -
  answered `Permission denied`/126, while every consumer that prefixes an interpreter kept working and no
  gate ever noticed) - `TheScriptIsExecutableAsDocumented` runs the documented form with no interpreter in
  front of it and checks the exec bit of every script under `bin/`, plus that this checkout is one whose
  git would record the bit (`core.filemode`).
"""

import fcntl
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "packet-tests.py")

SPEC = importlib.util.spec_from_file_location("packet_tests", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

# The marker `bin/packet-tests.py` leaves in the environment of every test it runs (friction item 140)
# is taken out for the whole suite. `os.environ` is process-global and one command can run this file two
# ways - straight from `bin/check.sh`, or from a packet build whose lookup named this script - and the
# second way would otherwise turn every measurement here into `(not run: inside a test run)`. A case that
# wants to answer as a nested run passes `env=` instead of inheriting the answer.
os.environ.pop(MODULE.RUNNER_ENV, None)


def scratch():
    """A throwaway directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def git_repo(root, files):
    """A real git repository holding `files` in one commit; returns its full head sha.

    `fake_checkout` is a plain directory, which is enough until a question needs git's own answer (here,
    "what commit is this checkout at?"). The shape is `tests/unit/test_diff_index.py:60`'s: `git init`
    with a branch name, and a user identity set before the commit, because a fresh repo inherits none of
    the caller's config and a bare `git commit` on a host with no `user.name` exits 128 (friction-126).
    """
    os.makedirs(root, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", root], capture_output=True, text=True, check=True)
    for setting, value in (("user.name", "Packet Tester"), ("user.email", "tester@example.invalid")):
        subprocess.run(["git", "-C", root, "config", setting, value], capture_output=True, text=True,
                       check=True)
    return add_commits(root, files)


def add_commits(root, files):
    """Commit `files` ({path: content}) onto the repository `root`; return the new head sha."""
    for path, content in sorted(files.items()):
        write(os.path.join(root, path), content)
        subprocess.run(["git", "-C", root, "add", path], capture_output=True, text=True, check=True)
    subprocess.run(["git", "-C", root, "commit", "-q", "-m", "the tree"], capture_output=True,
                   text=True, check=True)
    return MODULE.head_of(root)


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


def published_clone(root, exported, files=None):
    """A git repository at `<root>/public-clone` holding a published tree; returns its path.

    The tree is `.published-tree` naming `exported` - the private commit `bin/export-public.py` archived
    (`bin/private-commits.py:82` matches that line) - beside whatever else the case wants published
    (`files`). That stamp is the only record this host holds of what a published head was built from
    (friction items 102 and 146), and `bin/packet-tests.py` reads it through that script.
    """
    clone = os.path.join(root, "public-clone")
    git_repo(clone, dict(files or {}, **{".published-tree": "Private commit: %s\n" % exported}))
    return clone


def run(*args, env=None):
    """Run the script with `args` on this interpreter; return (exit status, stdout, stderr).

    `env=` is passed through so a case can run the script the way a test run would - with
    `FLEET_FILTER_PACKET_TESTS` set - without touching this process's own environment.
    """
    done = subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True, env=env)
    return done.returncode, done.stdout, done.stderr


def runnable(marker, tests=2, body="pass", skipped=0):
    """A unittest module the module under test can actually run: `tests` tests with `body`, `marker` inside.

    `fake_checkout` fixtures are bare assignments, which `observed` records as `(no output; exit 0)` - the
    honest answer for a file that runs nothing, and useless for asserting what a *passing* or *failing*
    run prints. This writes a file that really has tests in it, so the recorded line is real.

    `skipped` decorates that many of the methods with `@unittest.skip`, which is how a fixture reproduces
    the shape friction item 206 was filed over - a file whose run prints `Ran 59 tests / OK (skipped=59)`
    because everything in it is guarded by something the tree does not have.
    """
    methods = []
    for number in range(1, tests + 1):
        if number <= skipped:
            methods.append('    @unittest.skip("excluded from the export")')
        methods.append("    def test_%d(self):\n        %s" % (number, body))
    return ('"""%s"""\nimport unittest\n\n\nclass Fixture(unittest.TestCase):\n%s\n\n\n'
            'if __name__ == "__main__":\n    unittest.main()\n' % (marker, "\n".join(methods)))


def read(path):
    """The content of a file, for assertions about what was written."""
    with open(path) as handle:
        return handle.read()


def bin_scripts():
    """Every file under bin/ that declares itself runnable, as relative paths, from the worktree.

    A shebang is the claim "run me directly", so a shebang is what the exec bit has to answer to:
    `bin/.gitkeep` makes no such claim and is not this rule's business, and a symlink carries its target's
    mode rather than its own (`bin/check-doc-links.py:48` excludes the same shapes for the same reason).
    The worktree is asked, not the index - `bin/check.sh` runs before `git add` in the release loop's own
    command, so a mode fix that is written but not yet staged still reads 100644 from the index, and a
    check that read the index would refuse the very change it exists to accept.
    """
    found = []
    for directory, _, names in os.walk(os.path.join(ROOT, "bin")):
        for name in names:
            path = os.path.join(directory, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                first = open(path, "rb").readline()
            except OSError:
                continue
            if first.startswith(b"#!"):
                found.append(os.path.relpath(path, ROOT))
    return sorted(found)


def git_records_file_modes():
    """False only when this checkout says a file's mode is not part of the repository.

    The disk answer is only worth something if git ships it. `core.filemode=false` - the setting for
    filesystems that cannot keep the bit - makes git store 100644 whatever the disk says, so a chmod would
    fix this host and not the repository. Unset means git's own default (true where modes are real), and a
    tree with no `.git` at all is an export, where the shipped bytes are the whole answer.
    """
    if not os.path.exists(os.path.join(ROOT, ".git")):
        return True
    configured = subprocess.run(["git", "-C", ROOT, "config", "--get", "core.filemode"],
                                capture_output=True, text=True)
    if configured.returncode != 0:
        return True
    return configured.stdout.strip().lower() != "false"


def stub_cargo(directory, out="test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; "
                            "0 filtered out; finished in 0.01s", code=0, log=""):
    """An executable cargo stand-in for `--cargo`; returns its path (friction item 204).

    `cargo_for` names `--cargo` as the seam that measures a crate suite without a toolchain, so a case can
    assert what the module ran and what it recorded from cargo's own output shape without compiling 65
    crates. `out` is the line the stand-in prints to stdout, `code` its exit status, and `log` - when
    given - the file every invocation appends `<cwd> <arguments>` to, so a case can count the runs.
    """
    path = os.path.join(directory, "cargo-stub")
    lines = ["#!/bin/sh"]
    if log:
        lines.append("echo \"$PWD $*\" >> '%s'" % log)
    lines.append("echo '%s'" % out)
    lines.append("exit %d" % code)
    write(path, "\n".join(lines) + "\n")
    os.chmod(path, 0o755)
    return path


def pytest_runner():
    """The `pytest` a case can run a fixture with, or None when this checkout has none.

    `--python <repo>/.venv/bin/pytest` is a supported measurement (friction item 140) and pytest is pinned
    in requirements-dev.txt, so a case about what a pytest run records can run the real thing instead of a
    pasted string. The caller skips where it is absent, the way
    `test_an_existing_packet_is_rewritten_with_the_split_tally` skips a packet this host does not hold - a
    missing optional tool is not a red suite.
    """
    import shutil
    for candidate in (os.path.join(ROOT, ".venv", "bin", "pytest"), os.environ.get("PYTEST"),
                      shutil.which("pytest")):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def header(text, prefix):
    """The header lines of tests.txt starting with `prefix`, so one line can be asserted on its own."""
    return [line for line in text.splitlines() if line.startswith(prefix)]


def sections(text):
    """tests.txt as {changed path: [test paths]}, the way the file spells them (`== path`, then rows).

    A row is `  <test path>  <what its run printed>  [<which tree it was measured in>]`; this takes the
    path half, so the assertions about which files a change obliges stay separate from the assertions
    about what running them printed (`results_of`) and from the assertions about which tree they came
    from (`trees_of`). The separator is the two spaces `render` writes rather than a whitespace split, so
    a path containing a space stays one field.
    """
    found, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            found.setdefault(current, [])
        elif current is not None and line.startswith("  ") and not line.startswith("  ("):
            found[current].append(line.strip().partition("  ")[0])
    return found


def results_of(text):
    """tests.txt as {test path: result line} - friction item 140's half of every row.

    Before friction item 140 there was nothing here to parse: a row was a file name and the file said no
    more about it. One entry per listed test file is the point, so a missing entry is a failing test
    here rather than a line somebody has to notice by eye.

    Since friction item 175 a row carries a third column, the tree the run came from; this returns the
    middle column alone, so every assertion written against `result` still compares what the runner
    printed and nothing else (`trees_of` is the other half).
    """
    results, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
        elif current is not None and line.startswith("  ") and not line.startswith("  ("):
            test, _, rest = line.strip().partition("  ")
            results[test] = rest.partition("  ")[0]
    return results


def trees_of(text):
    """tests.txt as {test path: the tree named on its row} - friction item 175's half of every row.

    `Ran 10 tests / OK` measured the published file and `Ran 12 tests / OK` measured the private one, and
    the packet used to print whichever one it happened to run without saying which (friction item 175). A
    row with no bracket - the older two-column shape - maps to the empty string, so a test can assert
    "this row names its tree" instead of eyeballing the file.
    """
    trees, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
        elif current is not None and line.startswith("  ") and not line.startswith("  ("):
            test, _, rest = line.strip().partition("  ")
            _, _, bracket = rest.partition("  ")
            trees[test] = bracket[1:-1] if bracket.startswith("[") and bracket.endswith("]") else bracket
    return trees


class TheLookupIsByNameNotByPath(unittest.TestCase):
    """friction-35's mistake, asserted directly: a test names a file, not a path.

    Three rules are pinned here, because `lookup()` is one function: a test is found by the changed
    path's basename (friction item 35), a changed path that is itself a test file is also its own
    test (friction item 196, the half the first rule cannot answer - a module never contains its own
    name, so PR #182's test went unrun by the packet), and a name the test assembles from its own
    strings is also its name (friction item 199, the other half the first rule cannot answer -
    `"%s.json" % arm` never spells `vuln.json`, so the file the test opens read as untested).
    """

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

    def test_a_changed_test_file_is_a_test_for_its_own_change(self):
        """friction item 196, in the shape it was filed: PR #182's own test was missing from its row.

        The packet for PR #182 (`tmp/review-182/tests.txt:19`) answered the changed path
        `tests/unit/test_container_php_constants.py` with `tests/unit/test_container_php_r_code_args.py`
        and nothing else. A contents lookup cannot find that file: no module contains its own name, so
        the only copy of the string lives in the *other* file that references it - and the test the pull
        request changed, the one `bin/check.sh` would run, was never run by the packet.
        """
        root, _ = fake_checkout(scratch(),
                                {"unit/test_container_php_constants.py": "X = 1\n",
                                 "unit/test_container_php_r_code_args.py":
                                     'X = "test_container_php_constants.py"\n'},
                                ["tests/unit/test_container_php_constants.py"])
        rows = dict(MODULE.lookup(["tests/unit/test_container_php_constants.py"],
                                  MODULE.test_files(os.path.join(root, "tests"), root)))
        self.assertEqual(["tests/unit/test_container_php_constants.py",
                          "tests/unit/test_container_php_r_code_args.py"],
                         rows["tests/unit/test_container_php_constants.py"],
                         "the file a pull request changed is not in the list it runs for that change")

    def test_a_test_shaped_path_the_trees_do_not_hold_is_not_claimed(self):
        """The conservative half of the call: only a file the search set holds can be its own test.

        Claiming `tests/unit/test_absent.py` for a change would print a row the packet cannot run, which
        is friction item 33's other wrong answer - "I could not look" is not "there is nothing here" and
        neither is "here is a file that does not exist". It stays an untested code path and says so.
        """
        root, packet = fake_checkout(scratch(), {"unit/test_here.py": 'X = "one.py"\n'},
                                     ["tests/unit/test_absent.py"])
        rows = dict(MODULE.lookup(["tests/unit/test_absent.py"],
                                  MODULE.test_files(os.path.join(root, "tests"), root)))
        self.assertEqual([], rows["tests/unit/test_absent.py"],
                         "a test-shaped path nobody holds was invented as an answer")
        status, stdout, _ = run("--packet", packet, "--repo", root, "--out", "-")
        self.assertEqual(1, status, "a code path with no test must still set the status")
        self.assertIn("== tests/unit/test_absent.py\n  (no test file names it)", stdout)

    def test_a_name_the_test_builds_at_runtime_is_still_found(self):
        """friction item 199, in the shape it was filed: PR #184's two `app/arms/*.json` paths.

        `tests/unit/test_pingam_133146_routes.py:57` builds both names with
        `"%s.json" % arm for arm in ("vuln", "patched")`, so `vuln.json` is never written anywhere in the
        file: `grep -rl -- "vuln.json" tests` - the command this header documents - exits 1, and the
        PR #184 packet printed `(no test file names it)` for a file the test really opens. "Names the
        file" and "opens the file" are one question only while the name is one literal, so the fixture
        is that expression in a module of its own, plus a name it cannot build.
        """
        root, packet = fake_checkout(
            scratch(),
            {"unit/test_lane_routes.py":
                 '"""Routes."""\nimport os\nLANE = "lab/pingam-133146"\n'
                 'ARMS = [os.path.join(LANE, "app", "arms", "%s.json" % arm)\n'
                 '        for arm in ("vuln", "patched")]\n'},
            ["lab/pingam-133146/app/arms/vuln.json", "lab/pingam-133146/app/arms/patched.json",
             "lab/pingam-133146/app/arms/absent.json"])
        rows = dict(MODULE.lookup(MODULE.paths_from(packet)[0],
                                  MODULE.test_files(os.path.join(root, "tests"), root)))
        for arm in ("vuln", "patched"):
            self.assertEqual(["tests/unit/test_lane_routes.py"],
                             rows["lab/pingam-133146/app/arms/%s.json" % arm],
                             "a test that builds %s.json at runtime was not found for that path" % arm)
        self.assertEqual([], rows["lab/pingam-133146/app/arms/absent.json"],
                         "a name the file cannot build from its own strings was claimed anyway")

    def test_an_f_string_or_format_name_is_found_too(self):
        """The same defect in two more spellings: `f"{ARM}.json"` and `"{0}.json".format(ARM)`.

        A contents search misses all three for the same reason - the finished name only exists at runtime
        - so the fix reads the file's strings rather than its bytes (`source_strings`). The boundary is
        stated there and pinned here: an f-string and a positional format field are filled with any
        string the same file holds, a *named* field (`"{name}.json".format(name=x)`) is not, because
        which value `name` holds is dataflow and no string surgery answers it - so `vuln.py`, whose only
        appearance is the bare value `ARM = "vuln"` with no template around it, stays unclaimed.
        """
        root, _ = fake_checkout(
            scratch(),
            {"unit/test_lane.py":
                 '"""Lane."""\nARM = "vuln"\nOPEN = f"{ARM}.json"\nFORMATTED = "{0}.json".format(ARM)\n'},
            ["lab/x/vuln.json", "lab/y/vuln.py", "lab/z/{name}.json"])
        rows = dict(MODULE.lookup(MODULE.paths_from(os.path.join(root, "packet"))[0],
                                  MODULE.test_files(os.path.join(root, "tests"), root)))
        self.assertEqual(["tests/unit/test_lane.py"], rows["lab/x/vuln.json"],
                         "an f-string name the module cannot see was left unclaimed")
        self.assertEqual([], rows["lab/y/vuln.py"],
                         "a value with no template around it claimed a .py path it never mentions")
        self.assertEqual([], rows["lab/z/{name}.json"],
                         "a named format field was filled with a guess at what the name holds")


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
        self.text, self.counts, self.results = MODULE.build(self.packet, self.root)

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


    def test_the_results_tally_is_the_rows_the_file_actually_carries(self):
        """friction item 140: the tally is counted from the rows, so a result cannot go missing quietly."""
        rendered = [line for line in self.text.splitlines() if line.startswith("# results:")]
        self.assertEqual(1, len(rendered), "tests.txt states its results tally more than once")
        self.assertEqual({"ok": 0, "ok_executed": 0, "ok_all_skipped": 0, "failed": 0,
                          "unmeasured": 2},
                         MODULE.result_counts(self.results))
        self.assertEqual({name: entry["result"] for name, entry in self.results.items()},
                         results_of(self.text), "a listed test file has no result on its row")


class TheReportNamesTheObjectItMeasures(unittest.TestCase):
    """friction item 146: five passing tests, measured at a commit that is not the change under review.

    PR #150 published `ruff==0.17.7` at head 96d5ed18... while the private checkout its `tests.txt`
    measured - and printed as `# head: 59acba6e...` - still said `ruff==0.17.6`. Every one of those five
    `Ran n tests / OK` rows was true of a tree without the change, and nothing in the file said so: the
    header named the commit it had measured and never the pull request it was written for. Two lines
    close that, and both are pinned here - `# subject:`, taken from the packet's own `meta.json` (or from
    `--subject-head`), and the `# coverage:` verdict beside it (`yes`, `no`, `unknown`), whose reason
    names the private commit the published tree calls its own source.

    The fixture is two real git repositories because the question needs two real commits: the private
    checkout the tests were run at, and the published tree whose `.published-tree` names it (friction
    item 102's record). `tests.txt` never used to read that record; it reads it through
    `bin/private-commits.py`, the way `commits.txt` does.
    """

    def setUp(self):
        """PR #150's shape: a checkout, the published clone exported from it, and the packet between them."""
        self.root = scratch()
        self.checkout = os.path.join(self.root, "checkout")
        self.head = git_repo(self.checkout, {"requirements-dev.txt": "PyYAML==6.0.4\nruff==0.17.6\n",
                                             "tests/unit/test_export_policy.py":
                                                 runnable("requirements-dev.txt", tests=2)})
        self.packet = os.path.join(self.checkout, "packet")
        write(os.path.join(self.packet, "files.json"),
              json.dumps([{"filename": "requirements-dev.txt"}]))
        self.clone = published_clone(self.root, self.head, {"requirements-dev.txt": "ruff==0.17.7\n"})
        self.published = MODULE.head_of(self.clone)

    def meta(self, **overrides):
        """Write the packet's `meta.json` the way `bin/review-packet.sh` writes it, and return it."""
        summary = dict({"number": 150, "head": self.published[:12], "head_sha": self.published,
                        "private_head": self.head, "public_clone": self.clone}, **overrides)
        write(os.path.join(self.packet, "meta.json"), json.dumps(summary))
        return summary

    def report(self, extra=(), env=None):
        """Run the script on this fixture and hand back its tests.txt, refusing a run that could not answer."""
        status, stdout, stderr = run("--packet", self.packet, "--repo", self.checkout, "--out", "-",
                                     *extra, env=env)
        self.assertEqual(status, 0, "the lookup could not answer: %s" % stderr.strip())
        return stdout

    def test_the_subject_line_is_the_head_the_packet_records(self):
        """The printed subject and the packet's own `head_sha` have to be one value (friction item 12).

        `meta.json` carries the sha twice - the twelve-character `head` for display and the whole
        `head_sha` (friction item 41) - and the twelve-character form is the one a human copies, so the
        line has to print the long one and agree with the file it was read from.
        """
        summary = self.meta()
        line = header(self.report(), "# subject:")
        self.assertEqual(1, len(line), "tests.txt states a subject more than once: %s" % line)
        self.assertEqual(summary["head_sha"], line[0].split()[2],
                         "the subject line is not the sha the packet records")
        self.assertIn("pull request #150", line[0])
        self.assertIn("meta.json", line[0])

    def test_results_at_the_commit_the_tree_was_exported_from_cover_the_change(self):
        """`yes`: the tests ran at the commit the published tree names as its own source."""
        self.meta()
        line = header(self.report(), "# coverage:")
        self.assertEqual(1, len(line), "tests.txt states a coverage verdict more than once")
        self.assertTrue(line[0].startswith("# coverage: yes (friction item 146)"), line[0])

    def test_results_from_another_commit_say_they_do_not_cover_the_change(self):
        """The PR #150 shape, in miniature: the checkout moved, the published tree still names the old commit.

        Before the fix the file printed `# head: <the new sha>` and five green rows and left the reader to
        discover the two were unrelated; now the row of prose that follows it says the tree under review
        is the export of the *older* commit, and so these results are not measurements of the change.
        """
        self.meta()
        moved = add_commits(self.checkout, {"requirements-dev.txt": "PyYAML==6.0.4\nruff==0.17.7\n"})
        line = header(self.report(), "# coverage:")[0]
        self.assertTrue(line.startswith("# coverage: no (friction item 146)"), line)
        self.assertIn(self.head, line, "the verdict does not name the commit the tree was exported from")
        self.assertNotIn(moved, line, "the verdict names the commit under review as the export's source")

    def test_a_packet_that_names_no_head_says_it_cannot_tell(self):
        """friction item 33 again: an absent subject is printed as `unknown`, not left out.

        `--paths-file` callers have no packet to read, so the answer is "no published head is named" - a
        different answer from "these results cover the change", and the file has to keep them apart.
        """
        environment = dict(os.environ)
        environment.pop("FLEET_FILTER_CLONE", None)
        text = self.report(env=environment)
        self.assertIn("# subject: unknown (no meta.json and no --subject-head)", text)
        self.assertIn("# coverage: unknown (friction item 146)", text)

    def test_subject_head_names_the_object_when_meta_json_cannot(self):
        """`--subject-head` plus `$FLEET_FILTER_CLONE` answers for a caller holding a path list only.

        The flag wins over the file and the variable is the same fallback `bin/private-commits.py` uses,
        so a `--paths-file` run gets a real verdict instead of the unknown one above.
        """
        environment = dict(os.environ, FLEET_FILTER_CLONE=self.clone)
        text = self.report(extra=("--subject-head", self.published), env=environment)
        self.assertIn("# subject: %s (read from --subject-head)" % self.published, text)
        self.assertIn("# coverage: yes (friction item 146)", text)

    def test_an_unreadable_published_tree_is_answered_as_unknown_not_assumed(self):
        """A head the clone cannot read has no stamp, and "no stamp" is not "nothing changed".

        The alternative is what friction item 102 called guessing: PR 122's packet named a commit made 51
        minutes after the pull request was cut because nothing distinguished "this is the export" from "I
        could not read the export".
        """
        self.meta(head_sha="0" * 40, public_clone=os.path.join(scratch(), "not-a-clone"))
        line = header(self.report(), "# coverage:")[0]
        self.assertTrue(line.startswith("# coverage: unknown (friction item 146)"), line)
        self.assertIn("0" * 40, line)

    def test_one_sha_alone_does_not_prove_the_two_trees_are_one_commit(self):
        """`same_commit` compares shas the way git abbreviates them, and refuses an empty one."""
        self.assertTrue(MODULE.same_commit(self.head, self.head[:12]))
        self.assertFalse(MODULE.same_commit(self.head, "0" * 40))
        self.assertFalse(MODULE.same_commit("", self.head))

    def test_a_call_without_a_subject_keeps_the_header_it_had(self):
        """`render(..., subject=None)` - the call the rest of this suite makes - prints neither new line.

        The lines come from `build()` always passing a subject, so a caller that renders without one gets
        the old header instead of a half answer it has no way to justify.
        """
        text, _counts = MODULE.render([], [], self.checkout, os.path.join(self.checkout, "tests"),
                                      "files.json", {}, self.head, sys.executable,
                                      MODULE.DEFAULT_TIMEOUT)
        self.assertEqual(["# head: %s" % self.head], header(text, "# head:"))
        self.assertEqual([], header(text, "# subject:"))
        self.assertEqual([], header(text, "# coverage:"))
        self.assertEqual([], header(text, "# measured:"),
                         "a render that names no trees must not claim one (friction item 175)")

    def test_the_measured_line_names_the_tree_the_numbers_came_from(self):
        """friction item 175: `# head:` says which commit, `# measured:` says which directory.

        This fixture's clone publishes no `tests/` at all, so the only tree there is to measure is the
        checkout - and the line has to say so, in the same header that already names the subject, instead
        of leaving a reader to work out from `# head:` that the numbers cannot be the pull request's.
        """
        self.meta()
        text = self.report()
        self.assertEqual(["# head: %s" % self.head,
                          "# subject: %s (pull request #150, read from %s)"
                          % (self.published, os.path.join(self.packet, "meta.json"))],
                         header(text, "# head:") + header(text, "# subject:"))
        self.assertEqual(["# measured: private %s at %s (%d test file(s), cache %s)"
                          % (self.head[:12], self.checkout, 1,
                             os.path.join(self.checkout, "var", "cache", "packet-tests.json"))],
                         header(text, "# measured:"),
                         "the header must name the tree the numbers came from, next to the one it names "
                         "the commit for (friction item 175)")


class ThePublishedTreeIsTheOneMeasured(unittest.TestCase):
    """friction item 175: the evidence was measured on the private HEAD the PR does not contain.

    `tmp/review-163/tests.txt:8` printed `# head: 8e34b4f6f357...` for a packet whose subject is
    `5e49e2632453...`, and every one of its 38 `Ran n tests / OK` rows was measured in the private
    checkout - `tests/unit/test_publish_public_gate.py` has twelve methods there and ten as published, so
    the twelve was true of a file the pull request does not contain and a stage 2 pass had to re-measure
    the published copy to know which version a finding applied to. The fix is three rules about where a
    measurement may come from and one rule about what it says about itself, and each is pinned here:
    the subject's own tree when this host has one (`--repo` at that head, the clone's working tree, or a
    cached worktree of it), the private checkout for whatever the export does not carry, and a label on
    every row naming the tree its number came from.
    """

    def setUp(self):
        """A private checkout and a published clone, where the shared test file has two different sizes.

        The two trees have to disagree about something measurable, or the fixture cannot tell a published
        measurement from a private one: `tests/unit/test_a.py` holds two tests in the published tree and
        five in the private one, so the number on the row *is* the proof of which file ran. The private
        tree also holds `tests/unit/test_private_only.py`, which the export excludes - the other half of
        the fixture, because dropping the private tree outright would lose the tests only it has.
        """
        self.root = scratch()
        self.checkout = os.path.join(self.root, "checkout")
        self.private_head = git_repo(self.checkout, {"bin/one.py": "ONE = 1\n",
                                                     "tests/unit/test_a.py": runnable("one.py", tests=5),
                                                     "tests/unit/test_private_only.py":
                                                         runnable("one.py", tests=1)})
        self.packet = os.path.join(self.checkout, "packet")
        write(os.path.join(self.packet, "files.json"), json.dumps([{"filename": "bin/one.py"}]))
        self.clone = os.path.join(self.root, "public-clone")
        self.published_head = git_repo(self.clone, {"bin/one.py": "ONE = 1\n",
                                                    "tests/unit/test_a.py": runnable("one.py", tests=2),
                                                    ".published-tree":
                                                        "Private commit: %s\n" % self.private_head})
        write(os.path.join(self.packet, "meta.json"),
              json.dumps({"number": 163, "head": self.published_head[:12],
                          "head_sha": self.published_head, "private_head": self.private_head,
                          "public_clone": self.clone}))

    def ask(self, repo, packet, extra=()):
        """Run the script for `packet`/`repo`, refuse a run that could not answer, and return its tests.txt."""
        status, stdout, stderr = run("--packet", packet, "--repo", repo, "--out", "-", *extra)
        self.assertEqual(status, 0, "the lookup could not answer: %s" % stderr.strip())
        return stdout

    def report(self, extra=()):
        """Ask for the fixture packet, built over the fixture checkout."""
        return self.ask(self.checkout, self.packet, extra)

    def test_the_published_copy_is_the_one_that_runs_and_says_so(self):
        """The defect, as one assertion: the row must carry the published file's number, not the private one's.

        `tests.txt` used to answer `Ran 5 tests / OK` here - the private file - for a pull request whose
        file runs two; it now answers the published number and prints the tree it came from beside it, so
        a stage 2 pass never has to re-measure the published file to know which version a finding
        described.
        """
        text = self.report()
        self.assertEqual("Ran 2 tests / OK", results_of(text)["tests/unit/test_a.py"],
                         "the private copy's result was reported for the pull request's own file")
        self.assertEqual("published %s" % self.published_head[:12],
                         trees_of(text)["tests/unit/test_a.py"])

    def test_the_checkout_itself_is_the_subject_tree_when_it_is_checked_out_at_that_head(self):
        """Rule 1: a checkout already at the subject head is measured as itself, not copied beside itself.

        The script already answers from `--repo`; making a worktree of the same commit next to it would be
        friction item 12's second answer to a question git answers in one command - and would cost a
        `git worktree add` to say so.
        """
        root = scratch()
        head = git_repo(root, {"bin/one.py": "ONE = 1\n", "tests/unit/test_a.py": runnable("one.py",
                                                                                             tests=4)})
        packet = os.path.join(root, "packet")
        write(os.path.join(packet, "files.json"), json.dumps([{"filename": "bin/one.py"}]))
        write(os.path.join(packet, "meta.json"),
              json.dumps({"number": 163, "head": head[:12], "head_sha": head, "private_head": head,
                          "public_clone": self.clone}))
        self.assertEqual(os.path.abspath(root),
                         MODULE.subject_tree(root, MODULE.subject_of(packet)),
                         "a checkout at the subject head is that tree; a copy of it is a second answer")
        text = self.ask(root, packet)
        self.assertEqual(["# measured: published %s at %s (1 test file(s), cache %s)"
                          % (head[:12], os.path.abspath(root),
                             os.path.join(root, "var", "cache", "packet-tests.json"))],
                         header(text, "# measured:"))

    def test_a_head_the_clone_holds_but_nobody_checked_out_is_made_once_and_reused(self):
        """Rule 3: a cached worktree of the published head, built once and reused while it still matches.

        `git worktree add` and not `git archive | tar`: the tests are run *from* the tree under review and
        several of them ask git about their own checkout (`bin/commit-lint.py`, `bin/recut-pr.sh`), so an
        extraction inside another checkout answers about the enclosing repository - the class of bug
        `bin/review-packet.sh:166` documents for the lane worktrees and `bin/check.sh:141` refuses to
        guess at. The reuse is checked by mtime: a rebuilt tree would have a new one.
        """
        root = scratch()
        checkout = os.path.join(root, "checkout")
        private = git_repo(checkout, {"bin/one.py": "ONE = 1\n",
                                      "tests/unit/test_a.py": runnable("one.py", tests=5)})
        clone = os.path.join(root, "public-clone")
        published = git_repo(clone, {"bin/one.py": "ONE = 1\n",
                                     "tests/unit/test_a.py": runnable("one.py", tests=2),
                                     ".published-tree": "Private commit: %s\n" % private})
        add_commits(clone, {"docs/next.md": "later\n"})  # the clone moves on; its tree is not the subject
        write(os.path.join(checkout, "packet", "files.json"), json.dumps([{"filename": "one.py"}]))
        write(os.path.join(checkout, "packet", "meta.json"),
              json.dumps({"number": 163, "head": published[:12], "head_sha": published,
                          "private_head": private, "public_clone": clone}))
        cached = os.path.join(checkout, "var", "cache", "published-tree", published)
        self.assertEqual(cached, MODULE.subject_tree(checkout, {"head": published,
                                                                "public_clone": clone}))
        created = os.path.getmtime(cached)
        self.assertEqual(cached, MODULE.subject_tree(checkout, {"head": published,
                                                               "public_clone": clone}))
        self.assertEqual(created, os.path.getmtime(cached), "the cached tree was rebuilt, not reused")
        text = self.ask(checkout, os.path.join(checkout, "packet"))
        self.assertEqual("Ran 2 tests / OK", results_of(text)["tests/unit/test_a.py"])
        self.assertEqual("published %s" % published[:12], trees_of(text)["tests/unit/test_a.py"])

    def test_a_relative_repo_still_names_the_absolute_tree(self):
        """`--repo .` and `--repo /abs/path` are one checkout; only one spelling found the cached tree.

        The first version joined the `repo` string as given, so `git -C <clone> worktree add ./var/...`
        put the worktree inside the clone - git resolves a relative path against its own `-C` directory -
        and the tree it had just built was not where the script then looked for it, so the measurement
        fell back to the private checkout in silence. `bin/review-packet.sh` passes `--repo "$REPO"` and
        a person standing in the checkout types `.`: the path is made absolute before anything is joined
        onto it, which is what the live run at `--repo .` proved was missing.
        """
        root = scratch()
        checkout = os.path.join(root, "checkout")
        private = git_repo(checkout, {"bin/one.py": "ONE = 1\n"})
        clone = os.path.join(root, "public-clone")
        subject = git_repo(clone, {"bin/one.py": "ONE = 1\n",
                                   ".published-tree": "Private commit: %s\n" % private})
        add_commits(clone, {"docs/next.md": "later\n"})           # the clone's tree is no longer the head
        here = os.getcwd()
        os.chdir(checkout)
        try:
            found = MODULE.subject_tree(".", {"head": subject, "public_clone": clone})
        finally:
            os.chdir(here)
        self.assertEqual(os.path.join(checkout, "var", "cache", "published-tree", subject), found,
                         "a relative --repo built the published tree somewhere it did not then look")

    def test_the_cache_holds_a_bounded_number_of_published_trees(self):
        """The worktree cache has a size limit, and the call is written down rather than discovered.

        Every cached tree is 16 MiB and a registration in the shared clone's `.git`, so an unbounded cache
        is litter; `PUBLISHED_TREE_KEEP` is the documented limit and the newest tree is the one kept.
        """
        root = scratch()
        checkout = os.path.join(root, "checkout")
        git_repo(checkout, {"bin/one.py": "ONE = 1\n"})
        clone = os.path.join(root, "public-clone")
        git_repo(clone, {"bin/one.py": "ONE = 1\n"})
        heads = [add_commits(clone, {"docs/page-%d.md" % n: "page %d\n" % n})
                 for n in range(MODULE.PUBLISHED_TREE_KEEP + 2)]
        for head in heads[:-1]:                       # every head but the one the clone is checked out at
            self.assertTrue(MODULE.subject_tree(checkout, {"head": head, "public_clone": clone}), head)
        cached = os.listdir(os.path.join(checkout, "var", "cache", "published-tree"))
        self.assertEqual(MODULE.PUBLISHED_TREE_KEEP, len(cached),
                         "the published-tree cache grew past the documented keep")
        self.assertIn(heads[-2], cached, "the newest cached tree is not the one that survived")

    def test_the_export_excludes_test_files_and_the_union_says_which_ones(self):
        """The private tree is not dropped: the export omits test files, and every row says where it came from.

        Measuring only the published tree would have answered `no test file names it` for paths whose
        tests exist only in the private checkout - the friction item 33 mistake again - so the lookup
        searches both and the rows keep the two apart.
        """
        text = self.report()
        self.assertEqual(["tests/unit/test_a.py", "tests/unit/test_private_only.py"],
                         sections(text)["bin/one.py"],
                         "a test only the private checkout carries went missing with the private tree")
        self.assertEqual("Ran 1 test / OK", results_of(text)["tests/unit/test_private_only.py"])
        self.assertEqual({"published %s" % self.published_head[:12],
                          "private %s" % self.private_head[:12]}, set(trees_of(text).values()))
        self.assertEqual(["# measured: published %s at %s (1 test file(s), cache %s)"
                          % (self.published_head[:12], self.clone,
                             os.path.join(self.clone, "var", "cache", "packet-tests.json")),
                          "# measured: private %s at %s (2 test file(s), cache %s)"
                          % (self.private_head[:12], self.checkout,
                             os.path.join(self.checkout, "var", "cache", "packet-tests.json"))],
                         header(text, "# measured:"))

    def test_an_explicit_tests_dir_is_the_only_tree_measured(self):
        """`--tests-dir` means only that directory, which is what the flag has always documented.

        The union is the default, not an obligation: a caller that names a tests tree out loud knows which
        files it wants measured, and silently measuring a second tree would make `--tests-dir` mean
        something other than what it says.
        """
        text = self.report(("--tests-dir", os.path.join(self.checkout, "tests")))
        self.assertEqual("Ran 5 tests / OK", results_of(text)["tests/unit/test_a.py"],
                         "an explicit tests dir was measured alongside one the caller did not name")
        self.assertEqual(["# measured: private %s at %s (2 test file(s), cache %s)"
                          % (self.private_head[:12], self.checkout,
                             os.path.join(self.checkout, "var", "cache", "packet-tests.json"))],
                         header(text, "# measured:"))

    def test_the_header_names_every_tree_the_lookup_searched(self):
        """The header paired one tree's directory with every tree's file count and one other tree's cache.

        The PR #183 review found `# test files searched: 130 test_*.py file(s) under
        .../tmp/public-clone/tests` printed two rows under a `# measured:` line that says that tree
        holds 119 - the union's count under a single directory's name - and a `# run:` line naming the
        private cache above rows every one of which is cached in the clone, so the command the header
        advertises cannot reproduce a `[private ...]` row and the cache it names holds none of the
        numbers it reports. The header now says how many trees the count spans and prints one lookup
        command per measured tree.
        """
        lines = self.report().splitlines()
        self.assertIn("# test files searched: 2 test_*.py file(s) across 2 tree(s)", lines,
                      "one directory's name was printed over the union's file count")
        for directory in (os.path.join(self.clone, "tests"), os.path.join(self.checkout, "tests")):
            self.assertIn("#   " + MODULE.LOOKUP_COMMAND.format(name="<name>", tests_dir=directory),
                          lines, "a measured tree had no command that reproduces its own rows")
        run_lines = [line for line in lines if line.startswith("# run:")]
        self.assertEqual(1, len(run_lines), "the header printed more than one run line")
        self.assertIn("the cache(s) named by the # measured:", run_lines[0],
                      "the run line named a cache holding none of the reported results")
        self.assertIn("# coverage: yes (friction item 146): the subject's own published tree (%s) was "
                      "measured directly" % self.published_head, "\n".join(lines))



class TheResultsAreRecorded(unittest.TestCase):
    """friction item 140: the file named test files and never said what running them printed.

    `tmp/review-141/commits.txt:38` reports `tests/unit/test_topologies.py` at "8 passed / 9 subtests"
    while the same tree runs "10 passed / 18 subtests"; with no result in the packet to measure against,
    the reviewer spent the cycle on that arithmetic instead of on the diff. Every rule here is a piece of
    the answer it now gives: the line a run printed, the commit and interpreter it was printed at, the
    reuse that keeps one answer per file per commit, and the silence that stops a run started by a run
    from starting another run.
    """

    def test_the_line_a_run_prints_is_the_result_that_gets_recorded(self):
        """`observed()` in one table: every shape a test file's answer arrives in.

        The two `<-` rows are friction item 214's half - the failing test and its assertion, which a
        summary line alone leaves out - and `test_a_failing_run_names_the_test_that_failed` below is the
        same contract checked against runs this suite really makes.
        """
        cases = [
            ("Ran 3 tests in 0.05s\n\nOK\n", 0, "ok", "Ran 3 tests / OK"),
            (".....\nRan 1 test in 0.00s\n\nFAILED (failures=1)\n", 1, "failed",
             "Ran 1 test / FAILED (failures=1)"),
            ("Ran 2 tests in 0.01s\n", 1, "failed", "Ran 2 tests / exit 1"),
            ("\n10 passed, 18 subtests passed in 0.99s\n", 0, "ok", "10 passed, 18 subtests passed"),
            ("========== 1 failed, 4 passed in 0.05s ==========\n", 1, "failed",
             "1 failed, 4 passed"),
            # the two shapes that carry the reason: pytest's per-test line, and unittest's header joined
            # to the exception under it
            ("========== 1 failed, 4 passed in 0.05s ==========\n"
             "FAILED tests/unit/test_a.py::Fixture::test_1 - AssertionError: assert 1 == 2\n", 1,
             "failed", "1 failed, 4 passed <- FAILED tests/unit/test_a.py::Fixture::test_1"
                       " - AssertionError: assert 1 == 2"),
            ("F\nFAIL: test_1 (__main__.Fixture.test_1)\n----\nTraceback (most recent call last):\n"
             "    self.fail()\nAssertionError: Failing test fails\n----\nRan 1 test in 0.00s\n\n"
             "FAILED (failures=1)\n", 1, "failed",
             "Ran 1 test / FAILED (failures=1) <- FAIL: test_1 (__main__.Fixture.test_1)"
             ": AssertionError: Failing test fails"),
            ("\x1b[32m10 passed\x1b[0m in 0.99s\n", 0, "ok", "10 passed"),
            ("prune-scratch: /tmp/prune-scratch-fixture-9x/projects refused\n"
             "test_prune_scratch.py: 257 passed, 0 failed\n", 0, "ok", "257 passed, 0 failed"),
            ("test_actions.py: 37 passed, 1 failed\n", 1, "failed", "37 passed, 1 failed"),
            ("", 0, "unmeasured", "(no output; exit 0)"),
            ("Traceback (most recent call last):\nSyntaxError: invalid syntax\n", 1, "failed",
             "(no result line; exit 1) SyntaxError: invalid syntax"),
        ]
        for output, code, status, result in cases:
            self.assertEqual({"status": status, "result": result}, MODULE.observed(output, code),
                             "wrong reading of a run that printed %r and exited %d" % (output, code))

    def test_a_passing_file_is_recorded_on_the_row_that_names_it(self):
        """The row is `file  result  [tree]`, and the result is that file's own run, not a guess about it.

        Two columns are friction item 140's and the third is friction item 175's; a caller that measures
        one tree still has to name it, so the tree is asserted here rather than only where the two trees
        differ.
        """
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": runnable("one.py", tests=3)},
                                     ["bin/one.py"])
        text, _counts, results = MODULE.build(packet, root)
        self.assertEqual({"status": "ok", "result": "Ran 3 tests / OK",
                          "tree": "private %s" % MODULE.head_of(root)[:12]},
                         results["tests/unit/test_a.py"])
        self.assertEqual("Ran 3 tests / OK", results_of(text)["tests/unit/test_a.py"])
        self.assertEqual("private %s" % MODULE.head_of(root)[:12],
                         trees_of(text)["tests/unit/test_a.py"])

    def test_a_changed_test_file_is_measured_and_reported_like_any_other_test(self):
        """friction item 196's consequence, measured: the PR's own test now runs and reports.

        Listing the file is half of it; the packet used to leave PR #182's test unrun *and* unreported,
        so nothing about that file could be checked from the packet. This builds a pull request whose
        only changed path is a test file and requires the row to carry the line that file's own run
        printed - the same claim `tmp/review-182/tests.txt` could not make.
        """
        root, packet = fake_checkout(scratch(), {"unit/test_self_contained.py": runnable("itself",
                                                                                           tests=4)},
                                     ["tests/unit/test_self_contained.py"])
        status, stdout, _stderr = run("--packet", packet, "--repo", root, "--out", "-")
        self.assertEqual(0, status, "a change whose only path is a test file is a tested change")
        self.assertEqual(["tests/unit/test_self_contained.py"],
                         sections(stdout)["tests/unit/test_self_contained.py"])
        self.assertEqual("Ran 4 tests / OK", results_of(stdout)["tests/unit/test_self_contained.py"],
                         "the changed test file was listed but not run")
        self.assertIn("# summary: 1 test file(s) to run, 0 of 1 code path(s) with no test naming them",
                      stdout)

    def test_the_interpreter_is_named_in_full_because_the_run_changes_directory(self):
        """`run_one` sets `cwd` to the tree the tests came from, so a relative interpreter stops existing.

        `--repo .` used to produce the runner `./.venv/bin/python`, which is fine while the run happens in
        the caller's directory and wrong as soon as it happens in the published tree - every published
        file then answered `(cannot run ./.venv/bin/python: No such file or directory)` (friction item
        175). A path is resolved before it is used; a bare name stays a PATH lookup, and `--python` still
        wins over both.
        """
        root = scratch()
        os.makedirs(os.path.join(root, ".venv", "bin"))
        os.symlink(sys.executable, os.path.join(root, ".venv", "bin", "python"))
        here = os.getcwd()
        os.chdir(root)
        try:
            self.assertEqual(os.path.join(root, ".venv", "bin", "python"), MODULE.runner_for("."),
                             "a relative --repo named an interpreter the run could not reach")
            self.assertEqual("python3", MODULE.runner_for(root, "python3"),
                             "a bare interpreter name is a PATH lookup, not a path to resolve")
            self.assertEqual(os.path.join(root, "venvs", "python"), MODULE.runner_for(root, "venvs/python"))
        finally:
            os.chdir(here)

    def test_a_failing_file_is_recorded_without_changing_the_exit_status(self):
        """The call this fix makes: report red, and leave the deciding to `bin/check.sh` (see `module`)."""
        root, packet = fake_checkout(scratch(),
                                     {"unit/test_a.py": runnable("one.py", tests=1, body="self.fail()")},
                                     ["bin/one.py"])
        status, stdout, _stderr = run("--packet", packet, "--repo", root, "--out", "-")
        self.assertEqual(0, status, "a red test is not what this tool's status has ever reported")
        self.assertIn("tests/unit/test_a.py  Ran 1 test / FAILED (failures=1)", stdout)

    def test_a_file_that_runs_nothing_is_recorded_as_unmeasured_not_ok(self):
        """friction item 46's shape: a file that runs nothing must not read as a pass."""
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": 'X = "one.py"\n'}, ["bin/one.py"])
        text, _counts, results = MODULE.build(packet, root)
        self.assertEqual("unmeasured", results["tests/unit/test_a.py"]["status"])
        self.assertIn("# results: 0 ok (executed), 0 ok (all skipped), 0 failed, 1 unmeasured", text)

    def test_the_run_is_reused_for_the_commit_it_was_measured_at_instead_of_running_again(self):
        """The cost rule: one run per file per commit, however many packets ask for it.

        The cache is doctored after the first build, because the only proof that an answer came from the
        record and not from a second run is a result no run could have printed.
        """
        content = runnable("one.py", tests=2)
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": content}, ["bin/one.py"])
        self.assertEqual("Ran 2 tests / OK",
                         results_of(MODULE.build(packet, root)[0])["tests/unit/test_a.py"])
        with open(MODULE.cache_path(root)) as handle:
            document = json.load(handle)
        self.assertEqual(hashlib.sha256(content.encode("utf-8")).hexdigest(),
                         document["results"]["tests/unit/test_a.py"]["sha256"],
                         "the cache is not keyed on the file's own bytes")
        document["results"]["tests/unit/test_a.py"]["result"] = "Ran 99 tests / OK (measured earlier)"
        with open(MODULE.cache_path(root), "w") as handle:
            json.dump(document, handle)
        self.assertIn("Ran 99 tests / OK (measured earlier)",
                      results_of(MODULE.build(packet, root)[0])["tests/unit/test_a.py"],
                      "the second answer was re-measured instead of reused")

    def test_a_run_this_suite_started_does_not_start_another_run(self):
        """The recursion guard, which is also why a packet's file and a fresh ask are the same bytes."""
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": runnable("one.py", tests=1)},
                                     ["bin/one.py"])
        measured = run("--packet", packet, "--repo", root, "--out", "-")[1]
        nested = run("--packet", packet, "--repo", root, "--out", "-",
                     env=dict(os.environ, **{MODULE.RUNNER_ENV: "1"}))[1]
        self.assertEqual(measured, nested, "asking as a nested run answers differently than asking fresh")
        self.assertEqual("Ran 1 test / OK", results_of(nested)["tests/unit/test_a.py"],
                         "a nested run re-ran the test instead of reusing its result")

    def test_a_nested_run_with_nothing_to_reuse_says_so_instead_of_running(self):
        """`(not run: inside a test run)` stops the recursion without inventing a result."""
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": runnable("one.py", tests=4)},
                                     ["bin/one.py"])
        status, stdout, _stderr = run("--packet", packet, "--repo", root, "--out", "-",
                                      env=dict(os.environ, **{MODULE.RUNNER_ENV: "1"}))
        self.assertEqual(0, status)
        self.assertEqual("(not run: inside a test run)", results_of(stdout)["tests/unit/test_a.py"])
        self.assertIn("# results: 0 ok (executed), 0 ok (all skipped), 0 failed, 1 unmeasured", stdout)
        self.assertFalse(os.path.isfile(MODULE.cache_path(root)),
                         "a run that did not measure wrote a measurement down")

    def test_a_run_that_outlives_the_timeout_is_recorded_as_failing(self):
        """A hang is an answer: the row says it timed out and the run costs `--timeout`, not forever."""
        path = write(os.path.join(scratch(), "test_hangs.py"),
                     runnable("hangs", tests=1, body='__import__("time").sleep(30)'))
        self.assertEqual({"status": "failed", "result": "(timed out after 1s)"},
                         MODULE.run_one(sys.executable, path, timeout=1))

    def test_a_repository_git_cannot_read_says_unknown_and_still_answers(self):
        """The header names the commit or admits it cannot, and without one nothing is cached (item 33)."""
        missing = os.path.join(scratch(), "not-a-checkout")
        self.assertEqual("", MODULE.head_of(missing))
        text, _counts = MODULE.render([], [], missing, os.path.join(missing, "tests"),
                                      "paths.txt", {}, "", sys.executable, MODULE.DEFAULT_TIMEOUT)
        self.assertIn("# head: unknown (git could not read %s)" % missing, text)
        self.assertIn("results not cached (no commit to key a measurement on)", text)
        self.assertIn("# results: 0 ok (executed), 0 ok (all skipped), 0 failed, 0 unmeasured", text)


class TheEnvironmentAChildRunGets(unittest.TestCase):
    """friction item 220: a measured run answered for the checkout in $FLEET_FILTER_REPO, not its own.

    `bin/review-packet.sh` asks `bin/packet-tests.py` for the published head's results, and both places
    that module starts a child handed it `dict(os.environ)` unchanged. Every script in `bin/` answers
    "which checkout am I in" from `$FLEET_FILTER_REPO` before it looks at its own file, and the dispatcher
    exports that name for the *private* checkout - so the published `tests/unit/test_lane_registry.py`
    imported the published `bin/lane-registry.py`, which loaded the private `config/lanes.json`, and the
    packet's row read `agent_file:<repository>/docs` versus `agent_file:<repository>/docs`:
    one failed test in a tree that has none, green in the worktree gate and the export gate and green run
    with `env -u FLEET_FILTER_REPO`. `child_environment` is the fix, and each case here covers one of the
    two runners that used to inherit, plus the function both now go through.
    """

    def test_a_python_test_run_from_a_tree_names_that_tree_as_the_checkout(self):
        """The reported failure, reproduced by running a fixture that reads the variable back.

        The fixture fails unless `$FLEET_FILTER_REPO` names the checkout it lives in, so its row can only
        read `Ran 1 test / OK` if the run was given the tree under review instead of the caller's answer -
        the one thing `tmp/review-196`'s neighbour for `bbc9ef95` could not say.
        """
        caller = os.path.realpath(scratch())        # the checkout the caller's environment names
        fixture = ('"""repo.py"""\nimport os\nimport pathlib\nimport unittest\n\n\n'
                   'class Fixture(unittest.TestCase):\n'
                   '    def test_one(self):\n'
                   '        self.assertEqual(str(pathlib.Path(__file__).resolve().parents[2]),\n'
                   '                         os.environ.get("FLEET_FILTER_REPO"))\n\n\n'
                   'if __name__ == "__main__":\n    unittest.main()\n')
        root, packet = fake_checkout(os.path.realpath(scratch()), {"unit/test_repo.py": fixture},
                                     ["bin/repo.py"])
        self.assertNotEqual(root, caller, "the fixture and the caller's checkout have to be two trees")
        status, stdout, stderr = run("--packet", packet, "--repo", root, "--out", "-",
                                     env=dict(os.environ, FLEET_FILTER_REPO=caller))
        self.assertEqual(0, status, stderr)
        self.assertEqual("Ran 1 test / OK", results_of(stdout)["tests/unit/test_repo.py"],
                         "the run answered for the caller's checkout instead of the one it was run from")

    def test_a_crate_run_is_given_the_same_environment_as_a_python_run(self):
        """`run_cargo` goes through the same helper, so a Rust suite cannot be the exception.

        The stub cargo records the three variables that call used to build by hand - the checkout, the run
        marker and `CARGO_TARGET_DIR` - and prints the summary line `observed_cargo` reads, so this pins
        the whole environment and not only the half friction item 220 is about.
        """
        root = os.path.realpath(scratch())
        target, log = os.path.join(root, "target"), os.path.join(root, "child-env.log")
        stub = os.path.join(root, "cargo-stub")
        write(stub, "#!/bin/sh\necho \"$FLEET_FILTER_REPO $FLEET_FILTER_PACKET_TESTS "
                    "$CARGO_TARGET_DIR\" > '%s'\n"
                    "echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; "
                    "finished in 0.01s'\n" % log)
        os.chmod(stub, 0o755)
        result = MODULE.run_cargo(stub, os.path.join(root, "gateway", "Cargo.toml"), root, target)
        self.assertEqual("ok", result["status"], read(log))
        self.assertEqual("%s 1 %s" % (root, target), read(log).strip(),
                         "cargo ran without the checkout it was run from in its environment")

    def test_child_environment_marks_the_run_and_keeps_the_caller_s_other_values(self):
        """Two entries are set; everything else the caller has is passed through, and no `cwd` invents none.

        `FLEET_FILTER_TMP` stands in for every other variable a test may read (`PATH`, `HOME`,
        `FLEET_FILTER_STATE`): copying the environment is what `bin/check.sh` does for its suites, and a
        runner that rebuilt it from scratch would change which scratch directory a test writes into. With
        no directory to name, the caller's value is left as it is rather than replaced by a guess.
        """
        with mock.patch.dict(os.environ, {"FLEET_FILTER_REPO": "/the/callers/checkout",
                                         "FLEET_FILTER_TMP": "/the/callers/tmp"}):
            with_tree = MODULE.child_environment("/the/tree")
            self.assertEqual("/the/tree", with_tree[MODULE.REPO_ENV])
            self.assertEqual("1", with_tree[MODULE.RUNNER_ENV], "the recursion guard stopped being set")
            self.assertEqual("/the/callers/tmp", with_tree["FLEET_FILTER_TMP"],
                             "the caller's other variables stopped reaching the test")
            self.assertEqual("/the/callers/checkout", MODULE.child_environment("")[MODULE.REPO_ENV],
                             "a run with no directory invented a checkout instead of leaving the caller's")
            self.assertEqual("/elsewhere",
                             MODULE.child_environment("", CARGO_TARGET_DIR="/elsewhere")["CARGO_TARGET_DIR"],
                             "the extra entries a caller passes stopped reaching the child")


class AFailedRowSaysWhatFailed(unittest.TestCase):
    """friction item 214: a row that says `FAILED` and nothing else cost three reviewers a re-run each.

    `tmp/review-196/tests.txt` reported `tests/unit/test_lane_registry.py  Ran 15 tests / FAILED
    (failures=1, skipped=5)` and the cache held nothing more than that line (`result`, `sha256`, `status`),
    so the stage 1 reviewer, the stage 2 verifier and the primary each ran the file and read the same
    `AssertionError` - the exporter rewrites the `config/lanes.json` paths to `<repository>` placeholders
    while the published test compares them against runtime-derived absolute paths. The count was the
    packet's whole answer, and the answer to "which test, and with what" was only in the output that got
    thrown away.

    The rule pinned here is that a run which did not pass also carries the line naming the failing test and
    its assertion - pytest's own `FAILED path::node - message` line, or unittest's `FAIL: node (class)`
    header joined to the exception under it - in the same `result` field, so `executed_tests` still reads
    its counts from the summary half and a measurement cached before the fix needs no migration
    (`split_result`). A passing row gains nothing, so every row friction item 140 started writing is
    byte-for-byte what `tests/unit/test_review_packet.py` compares a rebuilt packet against.
    """

    def test_a_failing_python_run_records_the_assertion_it_printed(self):
        """The review-196 shape rebuilt: two tests, one failing, and the row quotes the failure."""
        content = ('"""lanes.py"""\nimport unittest\n\n\nclass Fixture(unittest.TestCase):\n'
                   '    def test_one(self):\n        pass\n\n'
                   '    def test_two(self):\n        self.assertEqual(1, 2)\n\n\n'
                   'if __name__ == "__main__":\n    unittest.main()\n')
        entry = MODULE.run_one(sys.executable, write(os.path.join(scratch(), "test_lanes_like.py"),
                                                     content))
        self.assertEqual("failed", entry["status"], "the failing run stopped being reported at all")
        summary, detail = MODULE.split_result(entry["result"])
        self.assertEqual("Ran 2 tests / FAILED (failures=1)", summary,
                         "the summary half stopped being the runner's own line (friction item 140)")
        self.assertIn("FAIL: test_two", detail,
                      "the row counts the failure without naming the test that produced it")
        self.assertIn("AssertionError: 1 != 2", detail,
                      "the row names the test but not what it asserted")
        self.assertEqual(2, MODULE.executed_tests(entry),
                         "the detail half moved the counts the tally is built from")

    def test_the_packet_row_carries_the_reason_as_well_as_the_counts(self):
        """The same fix where the reviewers read it: the row in `tests.txt`, still three columns.

        `results_of` is the suite's own parser for a row, so asking it proves the detail did not break the
        two-space column separator that friction items 140 and 175 built the row out of.
        """
        root, packet = fake_checkout(scratch(), {"unit/test_a.py": runnable("one.py", tests=1,
                                                                             body="self.fail()")},
                                     ["bin/one.py"])
        status, stdout, _stderr = run("--packet", packet, "--repo", root, "--out", "-")
        self.assertEqual(0, status)
        row = results_of(stdout)["tests/unit/test_a.py"]
        self.assertTrue(row.startswith("Ran 1 test / FAILED (failures=1)"),
                        "the row stopped quoting the summary the old contract guarantees: %r" % row)
        self.assertIn("<- FAIL: test_1", row, "the row says it failed and not what failed")
        self.assertIn("# results: 0 ok (executed), 0 ok (all skipped), 1 failed, 0 unmeasured", stdout)

    def test_a_failing_pytest_run_records_the_failed_line_it_printed(self):
        """The item's own words, run through the runner it names: `--python <repo>/.venv/bin/pytest`.

        `observed` used to keep `1 failed, 1 passed` from a pytest run and drop the
        `FAILED test_x.py::Fixture::test_two - AssertionError: 1 != 2` line printed above it, which is the
        one line pytest exists to print for a reader who was not watching the run.
        """
        runner = pytest_runner()
        if not runner:
            self.skipTest("no pytest on this host (requirements-dev.txt pins it into .venv)")
        root = scratch()
        path = write(os.path.join(root, "test_lanes_like.py"),
                     ('import unittest\n\n\nclass Fixture(unittest.TestCase):\n'
                      '    def test_one(self):\n        pass\n\n'
                      '    def test_two(self):\n        self.assertEqual(1, 2)\n'))
        entry = MODULE.run_one(runner, path, cwd=root)
        self.assertEqual("failed", entry["status"], "pytest stopped reporting a failing run as failed")
        summary, detail = MODULE.split_result(entry["result"])
        self.assertEqual("1 failed, 1 passed", summary,
                         "the counts half stopped matching what pytest printed")
        self.assertTrue(detail.startswith("FAILED "),
                        "a pytest failure line is not what was recorded: %r" % detail)
        self.assertIn("::Fixture::test_two", detail, "the recorded line does not name the failing test")
        self.assertIn("AssertionError: 1 != 2", detail, "the recorded line does not quote the assertion")


class AnOkThatRanNothingIsNotTalliedAsAnOkThatRan(unittest.TestCase):
    """friction item 206: `# results: 11 ok` for a PR whose test file printed `OK (skipped=59)`.

    `tmp/review-188/tests.txt:18` read `# results: 11 ok, 0 failed, 0 unmeasured`; the row at `:21` read
    `tests/unit/test_export_policy.py  Ran 59 tests / OK (skipped=59)`. Fifty-nine tests, none of them
    executed - the exporter is excluded from the export, so every test in that file is guarded by
    `exporter_present()` and skips in the published tree - and the friction-35 lookup still certified the
    release from it. The tally and the row were both true; only the tally was readable, and it said the
    wrong thing. `executed_tests()` answers the question from the recorded line (no new field, so a
    measurement cached before the fix reads the same way as one after it) and `result_counts()` splits the
    two kinds of OK apart.

    Two calls are pinned here as deliberately as the split is: an `ok` whose line carries no counts counts
    as *not* executed (the defect is a report more confident than its runs, so the cheap direction is to
    refuse an unreadable line), and the exit status does not change - a suite that skips everything is
    not a suite that failed, and `bin/check.sh` is the gate. `test_a_fully_skipped_suite_still_exits_0`
    is that second call written down.
    """

    def test_every_shape_a_result_is_recorded_in_says_how_many_tests_it_ran(self):
        """One table over the three shapes `observed`/`observed_cargo` write, plus the shapes that ran nothing."""
        cases = [
            ("Ran 59 tests / OK (skipped=59)", 0),        # the row PR #188 published
            ("Ran 59 tests / OK", 59),                    # no parentheses: nothing skipped
            ("Ran 12 tests / OK (skipped=3)", 9),         # a partial skip still executed nine tests
            ("Ran 1 test / FAILED (failures=1)", 1),
            ("Ran 1 test / exit 1", 1),
            ("10 passed, 18 subtests passed", 28),        # pytest keeps subtests as their own count
            ("5 skipped", 0),                             # pytest, everything skipped
            ("1 skipped, 4 passed", 4),
            ("1 failed, 4 passed", 5),
            ("1 failed, 4 passed <- FAILED tests/unit/test_a.py::Fixture::test_1"
             " - assert 1 == 2", 5),                      # friction 214: counts before the `<-`
            ("Ran 1 test / FAILED (failures=1) <- FAIL: test_1 (x.Foo): AssertionError: assert 1 == 2",
             1),
            ("257 passed, 0 failed", 257),                # the 24 self-running test files
            ("cargo test: 97 passed, 0 failed", 97),      # observed_cargo's shape
            ("cargo test: 0 passed, 0 failed", 0),
            ("(no output; exit 0)", None),                # ran nothing, and cannot claim to have
            ("(not run: inside a test run)", None),
            ("(no result line; exit 1) SyntaxError: invalid syntax", None),
            ("(timed out after 300s)", None),
        ]
        for result, expected in cases:
            self.assertEqual(expected, MODULE.executed_tests({"status": "ok", "result": result}),
                             "wrong reading of a recorded result %r" % result)

    def test_the_tally_splits_ok_into_the_ones_that_ran_and_the_ones_that_did_not(self):
        """`ok` keeps its old total and gains the two halves the report used to blur together."""
        results = {
            "tests/unit/test_a.py": {"status": "ok", "result": "Ran 59 tests / OK (skipped=59)"},
            "tests/unit/test_b.py": {"status": "ok", "result": "Ran 3 tests / OK"},
            "tests/unit/test_c.py": {"status": "failed", "result": "Ran 1 test / FAILED (failures=1)"},
            "tests/unit/test_d.py": {"status": "unmeasured", "result": "(no output; exit 0)"},
        }
        counts = MODULE.result_counts(results)
        self.assertEqual({"ok": 2, "ok_executed": 1, "ok_all_skipped": 1, "failed": 1,
                          "unmeasured": 1}, counts)
        self.assertEqual(len(results), counts["ok"] + counts["failed"] + counts["unmeasured"],
                         "the tally stopped accounting for every entry it was given")
        self.assertEqual(counts["ok"], counts["ok_executed"] + counts["ok_all_skipped"],
                         "the two halves do not add up to the `ok` the file has always reported")

    def test_a_fully_skipped_suite_is_reported_and_still_exits_0(self):
        """PR #188's pair, rebuilt: the row says `OK (skipped=59)` and the tally no longer calls it a pass.

        The fixture really has fifty-nine tests and really skips every one of them, so the row and the
        tally come from one run rather than from two hand-written strings. The exit status is asserted in
        the same place because that is the other half of the call: an all-skipped suite is not a red
        suite, and this tool's status has always answered "does a test exist", not "did it run".
        """
        root, packet = fake_checkout(scratch(),
                                     {"unit/test_export_policy.py":
                                          runnable("export policy", tests=59, skipped=59)},
                                     ["tests/unit/test_export_policy.py"])
        status, stdout, _stderr = run("--packet", packet, "--repo", root, "--out", "-")
        self.assertEqual(0, status, "an all-skipped suite is not this tool's failure to report")
        self.assertEqual("Ran 59 tests / OK (skipped=59)",
                         results_of(stdout)["tests/unit/test_export_policy.py"],
                         "the row stopped quoting the runner's own line")
        self.assertIn("# results: 0 ok (executed), 1 ok (all skipped), 0 failed, 0 unmeasured", stdout)
        self.assertNotIn("# results: 1 ok, 0 failed, 0 unmeasured", stdout,
                         "the old tally shape is back, and it is the one that certified nothing")

    def test_a_partially_skipped_suite_counts_as_executed(self):
        """One skip out of three still ran two tests, so it belongs on the `ok (executed)` side."""
        root, packet = fake_checkout(scratch(),
                                     {"unit/test_mixed.py": runnable("mixed.py", tests=3, skipped=1)},
                                     ["bin/mixed.py"])
        status, stdout, _stderr = run("--packet", packet, "--repo", root, "--out", "-")
        self.assertEqual(0, status)
        self.assertEqual("Ran 3 tests / OK (skipped=1)", results_of(stdout)["tests/unit/test_mixed.py"])
        self.assertIn("# results: 1 ok (executed), 0 ok (all skipped), 0 failed, 0 unmeasured", stdout)

    def test_an_existing_packet_is_rewritten_with_the_split_tally(self):
        """The live PR #188 packet answers without re-running anything, and its numbers come from its rows.

        Every other case here builds a fixture; this one asks about the packet friction item 206 names,
        so the answer cannot be an artefact of a fixture the fix invented. `tmp/` is gitignored, so the
        packet is a host-local artefact and the case skips where it is absent; the assertion is the
        header line the fix writes over the old one, plus the old line still sitting in the file that was
        never rewritten (`--out -`, so the report is printed, not written).
        """
        packet = os.path.join(ROOT, "tmp", "review-188")
        if not os.path.isfile(os.path.join(packet, "files.json")):
            self.skipTest("no review-188 packet on this host")
        with open(os.path.join(packet, "tests.txt")) as handle:
            published = handle.read()
        self.assertIn("# results: 11 ok, 0 failed, 0 unmeasured", published,
                      "tmp/review-188/tests.txt is not the file friction item 206 was filed against")
        text, _counts, results = MODULE.build(packet, ROOT)
        measured = MODULE.result_counts(results)
        self.assertIn("# results: %d ok (executed), %d ok (all skipped), %d failed, %d unmeasured"
                      % (measured["ok_executed"], measured["ok_all_skipped"], measured["failed"],
                         measured["unmeasured"]), text)
        self.assertGreaterEqual(measured["ok_all_skipped"], 1,
                                "the published tree has a suite that skips everything, and the tally "
                                "says nothing skipped")
        self.assertLess(measured["ok_executed"], measured["ok"],
                        "every ok now claims it ran, which is the claim item 206 says cannot be true")


class ARustPathIsAnsweredByItsCrateSuite(unittest.TestCase):
    """friction item 204: PR #187 changed gateway/src/classify.rs and tests.txt ran no Rust suite.

    The file's tests are the `#[cfg(test)] mod tests` inside it, so no `test_*.py` can name the suite -
    the unit-test binary is built by cargo out of the crate the file is in. The packet used to answer the
    path with the one Python file that happened to contain the string `classify.rs`
    (`tmp/review-187/tests.txt`), while the commit body claimed `cargo test leaves zero fixture entries
    behind`; the reviewer had to compile and run cargo by hand to check it. Each case here pins one piece
    of the answer: which crate a path is in, what the report prints, that cargo is actually run with the
    arguments the gate uses, that the result is cached per crate bytes and commit, and the two ways it can
    honestly fail to run (no lock, no binary) without being read as a pass.
    """

    def setUp(self):
        """A checkout with one Rust path under a crate, one test, and a cargo stand-in."""
        self.root, self.packet = fake_checkout(
            scratch(), {"unit/test_render_stamp.py": 'X = "classify.rs"\n'},
            ["gateway/src/classify.rs"])
        write(os.path.join(self.root, "gateway", "Cargo.toml"), '[package]\nname = "gw"\n')
        write(os.path.join(self.root, "gateway", "src", "classify.rs"), "// changed\n")
        self.target = os.path.join(self.root, "target")

    def test_the_nearest_manifest_above_a_path_is_the_crate(self):
        """Cargo's own rule, walked: `gateway/src/x.rs` is in `gateway`, `other/x.rs` in the root crate."""
        write(os.path.join(self.root, "Cargo.toml"), '[package]\nname = "workspace-root"\n')
        self.assertEqual("gateway", MODULE.crate_of("gateway/src/deep/x.rs", self.root))
        self.assertEqual(".", MODULE.crate_of("other/x.rs", self.root))
        self.assertEqual(".", MODULE.crate_of("Cargo.toml", self.root))
        self.assertEqual("", MODULE.crate_of("loose/x.rs", os.path.join(self.root, "gateway", "..",
                                                                         "nothing-here")))

    def test_a_rust_only_change_is_tested_by_its_crate_suite(self):
        """The friction-204 shape: the row names `gateway/Cargo.toml (cargo test)` and exits 0.

        The Python test that merely contains the string is still listed beside it - friction item 35's
        rule is not replaced - but with no Python test naming the path at all, the crate suite is what
        makes a Rust code path a tested one instead of `no test file names it` and exit 1.
        """
        root, packet = fake_checkout(scratch(), {"unit/test_other.py": 'X = "other.py"\n'},
                                     ["gateway/src/classify.rs"])
        write(os.path.join(root, "gateway", "Cargo.toml"), '[package]\nname = "gw"\n')
        write(os.path.join(root, "gateway", "src", "classify.rs"), "// changed\n")
        stub = stub_cargo(root)
        status, stdout, stderr = run("--packet", packet, "--repo", root, "--out", "-",
                                     "--cargo", stub, "--cargo-target", os.path.join(root, "target"))
        self.assertEqual(0, status, "a Rust path with a crate suite read as untested: %s" % stderr)
        self.assertEqual(["gateway/Cargo.toml (cargo test)"],
                         sections(stdout)["gateway/src/classify.rs"])
        self.assertEqual("cargo test: 5 passed, 0 failed",
                         results_of(stdout)["gateway/Cargo.toml (cargo test)"])
        self.assertEqual("private %s" % MODULE.head_of(root)[:12],
                         trees_of(stdout)["gateway/Cargo.toml (cargo test)"])
        self.assertIn("# summary: 1 test file(s) to run, 0 of 1 code path(s) with no test naming them",
                      stdout)

    def test_the_crate_suite_is_listed_beside_a_python_test_that_names_the_file(self):
        """PR #187's two-file case: the naming test stays and the crate suite joins it, sorted."""
        stub = stub_cargo(self.root)
        status, stdout, _stderr = run("--packet", self.packet, "--repo", self.root, "--out", "-",
                                      "--cargo", stub, "--cargo-target", self.target)
        self.assertEqual(0, status)
        self.assertEqual(["gateway/Cargo.toml (cargo test)", "tests/unit/test_render_stamp.py"],
                         sections(stdout)["gateway/src/classify.rs"])

    def test_cargo_is_run_with_the_gate_s_arguments_and_target_directory(self):
        """The command and the cache path the report names are the ones cargo was actually given."""
        log = os.path.join(self.root, "cargo.log")
        stub = stub_cargo(self.root, log=log)
        status, stdout, _stderr = run("--packet", self.packet, "--repo", self.root, "--out", "-",
                                      "--cargo", stub, "--cargo-target", self.target)
        self.assertEqual(0, status)
        self.assertEqual(["%s test --manifest-path %s"
                          % (self.root, os.path.join(self.root, "gateway", "Cargo.toml"))],
                         read(log).splitlines(),
                         "cargo was not run on the crate the changed path belongs to, from the tree root")
        self.assertIn("# cargo: %s test, target %s, 900s per crate, results cached in %s"
                      % (stub, self.target, MODULE.cargo_cache_path(self.root)), stdout,
                      "the header does not say which cargo measured the crate suite")

    def test_the_crate_measurement_is_cached_per_crate_bytes_and_reused(self):
        """One `cargo test` per crate per commit; a file added to the crate is a new digest."""
        log = os.path.join(self.root, "cargo.log")
        stub = stub_cargo(self.root, log=log)
        args = ("--packet", self.packet, "--repo", self.root, "--out", "-",
                "--cargo", stub, "--cargo-target", self.target)
        first = results_of(run(*args)[1])["gateway/Cargo.toml (cargo test)"]
        self.assertEqual("cargo test: 5 passed, 0 failed", first)
        self.assertEqual(1, len(read(log).splitlines()), "the first build did not run cargo once")
        document = json.loads(read(MODULE.cargo_cache_path(self.root)))
        document["results"]["gateway/Cargo.toml (cargo test)"]["result"] = \
            "cargo test: 99 passed, 0 failed (measured earlier)"
        with open(MODULE.cargo_cache_path(self.root), "w") as handle:
            json.dump(document, handle)
        again = results_of(run(*args)[1])["gateway/Cargo.toml (cargo test)"]
        self.assertEqual("cargo test: 99 passed, 0 failed (measured earlier)", again,
                         "the second answer was re-measured instead of reused")
        self.assertEqual(1, len(read(log).splitlines()), "the cached build ran cargo again")
        write(os.path.join(self.root, "gateway", "src", "extra.rs"), "// another file\n")
        fresh = results_of(run(*args)[1])["gateway/Cargo.toml (cargo test)"]
        self.assertEqual("cargo test: 5 passed, 0 failed", fresh,
                         "a changed crate kept its neighbour's cached measurement")
        self.assertEqual(2, len(read(log).splitlines()), "the changed crate was not re-measured")

    def test_observed_cargo_reads_cargo_s_own_summary_lines(self):
        """`observed_cargo` in one table: ok, a summed second binary, FAILED, a compile error, nothing."""
        ok = "test result: ok. 97 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.11s"
        failed = "test result: FAILED. 96 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; " \
                 "finished in 1.12s"
        cases = [
            (ok + "\n", 0, "ok", "cargo test: 97 passed, 0 failed"),
            (ok + "\n   Doc-tests gw\n"
             "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; "
             "finished in 0.00s\n", 0, "ok", "cargo test: 97 passed, 0 failed"),
            (failed + "\n", 101, "failed", "cargo test: 96 passed, 1 failed"),
            ("error[E0425]: cannot find value `x` in this scope\n", 101, "failed",
             "(no result line; exit 101) error[E0425]: cannot find value `x` in this scope"),
            ("", 0, "unmeasured", "(no output; exit 0)"),
            # Cargo's own output has `test result: ok.` with a period after `ok`; the alternative
            # `test result: FAILED.` also carries one, so both spellings have to be read.
            ("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n", 0, "ok",
             "cargo test: 1 passed, 0 failed"),
        ]
        for output, code, status, result in cases:
            self.assertEqual({"status": status, "result": result}, MODULE.observed_cargo(output, code),
                             "wrong reading of cargo output %r and exit %d" % (output, code))

    def test_a_red_crate_suite_is_recorded_without_changing_the_exit_status(self):
        """The same call friction item 140 made for Python: the row says failed, the status stays 0."""
        stub = stub_cargo(self.root, out="test result: FAILED. 4 passed; 1 failed; 0 ignored; "
                                         "0 measured; 0 filtered out; finished in 0.02s", code=101)
        status, stdout, _stderr = run("--packet", self.packet, "--repo", self.root, "--out", "-",
                                      "--cargo", stub, "--cargo-target", self.target)
        self.assertEqual(0, status, "a red suite is not what this tool's status has ever reported")
        self.assertEqual("cargo test: 4 passed, 1 failed",
                         results_of(stdout)["gateway/Cargo.toml (cargo test)"])
        self.assertIn("# results: 0 ok (executed), 0 ok (all skipped), 1 failed, 1 unmeasured", stdout)

    def test_a_crate_suite_is_not_run_while_another_run_holds_the_lock(self):
        """A busy target lock is named as unmeasured, and cargo is not started without it."""
        log = os.path.join(self.root, "cargo.log")
        stub = stub_cargo(self.root, log=log)
        os.makedirs(self.target, exist_ok=True)
        holder = open(os.path.join(self.target, MODULE.CARGO_LOCK), "a+")
        fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            status, stdout, _stderr = run("--packet", self.packet, "--repo", self.root, "--out", "-",
                                          "--cargo", stub, "--cargo-target", self.target)
        finally:
            holder.close()
        self.assertEqual(0, status)
        self.assertIn("(cargo lock unavailable: another cargo run holds %s)"
                      % os.path.join(self.target, MODULE.CARGO_LOCK), results_of(stdout)
                      ["gateway/Cargo.toml (cargo test)"])
        self.assertIn("# results: 0 ok (executed), 0 ok (all skipped), 0 failed, 2 unmeasured", stdout)
        self.assertFalse(os.path.exists(log), "cargo was started unlocked while another run held the lock")
        status, stdout, _stderr = run("--packet", self.packet, "--repo", self.root, "--out", "-",
                                      "--cargo", stub, "--cargo-target", self.target)
        self.assertEqual("cargo test: 5 passed, 0 failed",
                         results_of(stdout)["gateway/Cargo.toml (cargo test)"],
                         "the suite did not run once the lock was free")

    def test_a_missing_cargo_is_named_rather_than_read_as_passed(self):
        """No binary and no lock are both friction item 33's \"I could not look\", not a verdict."""
        self.assertEqual({"status": "unmeasured", "result": "(no cargo to run: set --cargo or CARGO)"},
                         MODULE.run_cargo("", os.path.join(self.root, "gateway", "Cargo.toml"),
                                          self.root, self.target))
        missing = os.path.join(self.root, "no-such-cargo")
        status, stdout, _stderr = run("--packet", self.packet, "--repo", self.root, "--out", "-",
                                      "--cargo", missing, "--cargo-target", self.target)
        self.assertEqual(0, status)
        self.assertIn("cannot run %s" % missing,
                      results_of(stdout)["gateway/Cargo.toml (cargo test)"])
        self.assertIn("# results: 0 ok (executed), 0 ok (all skipped), 0 failed, 2 unmeasured", stdout)

    def test_a_rust_path_with_no_manifest_stays_untested(self):
        """The conservative edge: a `.rs` file no Cargo.toml covers is not claimed by a suite."""
        root, packet = fake_checkout(scratch(), {"unit/test_other.py": 'X = "other.py"\n'},
                                     ["tools/standalone.rs"])
        write(os.path.join(root, "tools", "standalone.rs"), "// no crate\n")
        log = os.path.join(root, "cargo.log")
        stub = stub_cargo(root, log=log)
        status, stdout, _stderr = run("--packet", packet, "--repo", root, "--out", "-",
                                      "--cargo", stub, "--cargo-target", os.path.join(root, "target"))
        self.assertEqual(1, status, "a .rs path with no crate suite must still set the status")
        self.assertIn("== tools/standalone.rs\n  (no test file names it)", stdout)
        self.assertIn("1 of 1 code path(s) with no test naming them", stdout)
        self.assertFalse(os.path.exists(log), "cargo ran for a path no manifest covers")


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
        self.assertIn('"$REPO/bin/packet-tests.py" --packet "$dir" --repo "$REPO"', collapsed,
                      "bin/review-packet.sh documents tests.txt without running bin/packet-tests.py")
        self.assertIn('--out "$dir/tests.txt"', collapsed,
                      "bin/packet-tests.py is run without writing its answer to $dir/tests.txt")


class TheScriptIsExecutableAsDocumented(unittest.TestCase):
    """The documented invocation has to be the one that runs (friction item 256).

    The file was committed mode 644 with a shebang, and every consumer hides that: `bin/review-packet.sh
    :359`, `bin/check.sh`, `bin/liveness.py:74` and this suite's own `run()` all prefix an interpreter, so
    the tool answered `Permission denied`/exit 126 only for the reader who followed the documentation and
    typed `bin/packet-tests.py` - who then, per the report, fell back to `bin/review-packet.sh` or a raw
    grep and rebuilt the answer by hand. A gate that always runs `python bin/x.py` cannot see a missing
    exec bit, so this class runs the documented form with no interpreter in front of it, checks the exec bit
    of every script under bin/ beside it (14 of bin/'s .py files were 644), and checks that the checkout is
    one whose git would record that bit at all.
    """

    def test_the_documented_invocation_runs(self):
        """`bin/packet-tests.py --help`, the way the skill documents it, with no interpreter prefix."""
        try:
            done = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True)
        except OSError as error:  # a 644 file answers a kernel with EACCES; bash calls the same thing 126
            self.fail("bin/packet-tests.py is not runnable as documented: %s: %s"
                      % (type(error).__name__, error))
        self.assertEqual(0, done.returncode,
                         "bin/packet-tests.py --help exited %d: %s"
                         % (done.returncode, (done.stderr or done.stdout).strip()[:200]))
        self.assertIn("usage: packet-tests.py", done.stdout,
                      "bin/packet-tests.py ran but answered no usage line to prove it was the CLI")

    def test_the_script_is_marked_executable(self):
        """The bit a kernel checks before it will run the shebang, not just a readable file."""
        self.assertTrue(os.stat(SCRIPT).st_mode & stat.S_IXUSR,
                        "bin/packet-tests.py has a shebang but no owner exec bit")
        self.assertTrue(os.access(SCRIPT, os.X_OK), "bin/packet-tests.py is not executable for this user")

    def test_the_exec_bit_is_the_one_the_repository_records(self):
        """A mode the repository refuses to store fixes one host and ships nothing (friction item 256)."""
        self.assertTrue(git_records_file_modes(),
                        "core.filemode is false in this checkout, so git stores 100644 whatever the disk "
                        "says and the exec bit cannot be committed - the defect comes back on the next "
                        "checkout no matter how often it is chmodded")

    def test_every_script_under_bin_is_executable(self):
        """The class, not only the file that reported it: 14 of bin/'s .py files were 644."""
        scripts = bin_scripts()
        self.assertGreaterEqual(len(scripts), 2,
                                "bin/ holds no scripts to check, so this assertion proves nothing")
        self.assertIn("bin/packet-tests.py", scripts,
                      "bin/packet-tests.py is not in the set this rule checks, so the check is not the one"
                      " friction item 256 was filed over")
        for relative in scripts:
            with self.subTest(script=relative):
                self.assertTrue(os.access(os.path.join(ROOT, relative), os.X_OK),
                                "%s ships a shebang but no exec bit" % relative)


if __name__ == "__main__":
    unittest.main()
