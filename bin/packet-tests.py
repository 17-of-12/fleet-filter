#!/usr/bin/env python3
"""Every test file that names a changed path, and what running each of them printed (friction 35/125/140).

Why this is a script and not a line of prose (friction item 125)
----------------------------------------------------------------
The review budget tells a session to run "every test file that names a file the diff changes" and
then documents the command that answers it:

    grep -rl --include='test_*.py' -- "prs-needing-review.py" "$REPO/tests"

That is prose in two worker prompts, so every session re-derives it by hand - and the session that
filed friction item 125 was a *reviewer told to stay inside the packet*, which is exactly the
reviewer who has no reason to run anything. PR #132 names three paths, six test files name those
paths, the packet answered none of them, and the stage 1 reviewer ran two of the six. The one file
that fails on this host was among the four it did not run. Friction-35 is the same cost already
paid once: a fix changed `get()`'s exit code, its own new test passed, and `tests/unit/test_pr_queue.py` -
the file that pins that contract - went red in CI. `tests/unit/test_review_budget.py` pins the
prose and even executes the command it documents, but a pinned prompt is still a prompt: the packet
itself had nowhere to put the answer, so the answer stayed wherever the last session left it.

So the lookup moves out of the prose and into the packet, the way `bin/diff-index.py` (friction
item 123), `bin/upstream-checksums.py` (friction item 9) and `bin/private-commits.py` (friction
item 34) each moved a rule a reviewer used to re-run by hand. `bin/review-packet.sh` now runs this
and writes `tests.txt`; a reviewer that never leaves the packet still gets the list, and the
reviewer that does leave it gets the same answer the documented grep gives.

The rule, stated here because every caller depends on it being one rule
------------------------------------------------------------------------
  * a changed path that is **itself** a test file in the searched trees is its own test, whether or not
    any file quotes its name (friction item 196: PR #182 changed `tests/unit/test_container_php_constants.py`
    and the packet answered that path with `tests/unit/test_container_php_r_code_args.py` alone - the
    rule below reads file contents, and a module never contains its own name, so the test a pull request
    changed was the test the packet left unrun); this is the difference between "not only the test the
    change added", which is friction-35's rule, and "not the test the change added", which is what a
    contents-only lookup answers;
  * a test belongs to a change when the test's **contents** contain the changed path's **file
    name**: a test holds the string `prs-needing-review.py`, never `bin/prs-needing-review.py`, so
    searching for the path matches nothing and the caller reads that as "untested" (the mistake
    `tests/unit/test_review_budget.py` names as the reason the pattern is pinned there);
  * a test also belongs to a change when it can **build** that name out of strings it holds -
    `"%s.json" % arm` with `("vuln", "patched")` in the same file - because a contents search, and the
    documented grep, only ever see a name written in one piece (friction item 199: PR #184 changed
    `lab/pingam-133146/app/arms/vuln.json` and `app/arms/patched.json`, and
    `tests/unit/test_pingam_133146_routes.py:57` opens both through `"%s.json" % arm`, so the packet
    answered both with `no test file names it` while the test that reads them was sitting in the tree
    it searched - `"vuln.json" in content` is true only when somebody typed the whole name);
  * the search set is every file named `test_*.py` under the tests tree - the same set
    `--include='test_*.py'` selects - and the tests tree is `--tests-dir`, defaulting to
    `<repo>/tests`;
  * a changed path that is Rust source is tested by its **crate**, which no `test_*.py` can ever name
    (friction item 204: PR #187 changed `gateway/src/classify.rs`, whose tests are the
    `#[cfg(test)] mod tests` inside that file, and `tmp/review-187/tests.txt` answered that path with
    `tests/unit/test_render_stamp.py` - a Python file that happens to contain the string `classify.rs` -
    and nothing from the suite the change belonged to. The commit body claimed `cargo test leaves zero
    fixture entries behind`, the packet could not show it, and stage 1 had to compile and run cargo itself
    to check a two-file drift diff). `cargo_suites` answers `gateway/Cargo.toml (cargo test)` for that
    path, `run_cargo` runs it the way `bin/check.sh` runs it, and `.rs` joined the extensions that set the
    exit status;
  * a path with no test naming it is printed as `no test file names it` rather than omitted, which
    is friction item 33's rule that "I could not look" and "there is nothing here" are different
    answers from "it is fine", and it is what the review prompt asks for ("say so in the notes
    instead of treating the new test as proof");
  * the trees asked are the pull request's own tree first and the private checkout second (`--repo`,
    default `$FLEET_FILTER_REPO`, then this script's own repository - the same resolution
    `bin/review-packet.sh:96` uses). The bullet used to read "the repository asked is the private
    checkout ... the private tree is the one worth answering from", and friction item 175 is what that
    cost: `tmp/review-163/tests.txt:8` measured the private head `8e34b4f6f357` and reported
    `tests/unit/test_publish_public_gate.py` at `Ran 12 tests / OK` - twelve methods in the private
    file - while the file the pull request published at `5e49e2632453` has ten, so every one of the 38
    rows described a tree the pull request does not contain and a stage 2 pass had to re-measure the
    published file to know which version a finding applied to. The published tree is measured as well
    now (`subject_tree`: the checkout named, the clone's working tree, or a cached worktree of the
    published head), the private tree answers only for the test files the export does not carry, and
    every row prints the tree its number came from. Dropping the private tree outright would have traded
    one wrong answer for `no test file names it` on five code paths that do have a test - eight test
    files exist only in the private checkout of that packet - which friction item 33 calls a different
    answer than "it is fine";
  * the report names the object it reports on, not only the commit it measured: `# head:` is the commit
    the tests ran at, `# subject:` is the published head the packet was built for (`meta.json`'s
    `head_sha`, or `--subject-head`), and `# coverage:` answers yes, no or unknown to the question those
    two lines raise together - do the results above measure the change under review (friction item 146).
    PR #150's `tests.txt` reported five files, all `Ran n tests / OK`, at `# head: 59acba6e...`, a
    private tree whose `requirements-dev.txt` still said `ruff==0.17.6`, for a pull request whose whole
    content was `ruff==0.17.7` at published head `96d5ed18...`. Every one of those five results was true
    of a tree that does not contain the change, and nothing in the file could tell its reader that; the
    measurement stays on the private tree (see the bullet above and `Scope`), but it is now labelled with
    what it is. Which private commit a published tree was built from is asked of `bin/private-commits.py`
    - the script that already answers it for `commits.txt` (friction item 102) - and never restated here,
    because a second copy of an answer is how friction item 12 shipped two values that disagreed. With no
    `meta.json` and no `--subject-head` the answer is `unknown`, printed rather than left out (friction
    item 33).

Scope, and what would widen it
------------------------------
Only paths a test can exist for set the exit status: `.py`, `.sh`, `.bash` and - since friction item
204 - `.rs`. A pull request that changes `docs/EXPLOIT-CORPUS.md` or a rendered policy almost never has a
test naming it, and counting that as the finding would put a warning on every documentation change until reviewers stop
reading them - the same way a check that always warns is a check nobody runs. A `.md`, `.toml`,
`.json` or data path is still listed, with its tests when it has any, and its absence from the
counted set is visible in the file itself. What would change the call: a documented rule that every
shipped document or rendered config has a test naming it - which `bin/export-public.py` comes close
to for `docs/*.md` through `bin/check-doc-links.py`, and would be settled by counting how many
non-code paths in recent pull requests actually had one, not by guessing here. `.rs` is in the set because
its test is the crate's own `cargo test` (`cargo_suites`), not a file the lookup can find by name, and a
Rust path with no `Cargo.toml` above it in any measured tree stays an untested code path rather than a
suite this host cannot run.

The results the file used to leave out (friction item 140)
----------------------------------------------------------
The first version answered "which tests does this change oblige you to run" and never said what running
them printed, so nothing a commit body claimed about its own tests could be checked from the packet.
PR 141's `commits.txt:38` reports `tests/unit/test_topologies.py` at "8 passed / 9 subtests" while the
same tree runs "10 passed / 18 subtests", and the reviewer spent a cycle on the arithmetic instead of
the diff. Both numbers were right - the first was measured at 8928d24, the commit the export was cut
from, the second at a70c685, which added two tests - and only the missing record made them read as a
contradiction. So every listed test file now carries the line its run printed, next to the commit the
run was made at:

    == .published-tree
      tests/unit/test_export_policy.py  Ran 47 tests / OK  <- at head 3555cb3..., .venv/bin/python

Four rules come with that, each because the alternative was worse:

  * the run is `bin/check.sh`'s own invocation - `<repo>/.venv/bin/python <file>`, falling back to this
    script's interpreter when the checkout has no venv - because a packet measured with a runner the
    gate does not use prints numbers nobody agrees with (friction item 118's rule that a number names
    the tool that produced it). `--python` overrides it, and `observed()` reads a pytest summary line
    as well as a unittest one, so `--python <repo>/.venv/bin/pytest` is a supported measurement;
  * the recorded line is the runner's summary with the wall clock taken out (`Ran 10 tests / OK`, not
    `Ran 10 tests in 0.984s / OK`): a duration differs on every run, and
    `tests/unit/test_review_packet.py:2394` re-runs this lookup on a packet it built and compares the
    whole file, so a duration would make every answer disagree with the file it is checked against;
  * a file is run once per commit. The measurement is kept in `<repo>/var/cache/packet-tests.json`
    (`var/` is gitignored, `.gitignore:23`) and reused while the commit and the file's own bytes match,
    because the alternative is not one run per packet but one per packet times every caller: a gate run
    builds six packets through `tests/unit/test_review_packet.py`, PR 141's own set measures 96s
    (`tests/unit/test_export_policy.py` alone is 80s of it), and the seven minutes `bin/check.sh
    --python` takes would become seventeen with nothing new being checked;
  * a run marks its children with `FLEET_FILTER_PACKET_TESTS=1` and a lookup that finds the mark set
    does not start a second run inside the first. Without the mark, `bin/packet-tests.py` runs
    `tests/unit/test_review_packet.py`, which runs `bin/review-packet.sh`, which runs
    `bin/packet-tests.py`, without end; with it the nested answer is the parent's measurement, so the
    file a test compares against and the answer it asks for cannot disagree.

The exit status still answers the question it always answered - does a test exist for every code path -
and says nothing about what the tests printed, because `bin/check.sh` is the gate that decides whether a
red test may ship and this file is the packet's record of what was measured. `exit_status` says why.

The OK that ran nothing (friction item 206)
-------------------------------------------
`ok` used to mean "this file's run ended without a failure", which is a different claim from "this file
ran its tests". PR #188's `tests.txt:18` read `# results: 11 ok, 0 failed, 0 unmeasured` while the row
at `tests.txt:21` read `tests/unit/test_export_policy.py  Ran 59 tests / OK (skipped=59)` - fifty-nine
tests, none of them executed, because the exporter is excluded from the export and every test in that
file is guarded by `exporter_present()`. The friction-35 lookup therefore certified a release from suites
that executed nothing, and nothing in the file said so: the tally and the row were both true and only the
tally was readable. So the tally now separates the two kinds of OK, and the number comes from the line
the run already printed (`executed_tests`), which means no new cache field and no migration - a
measurement recorded before this fix reads the same way as one recorded after:

    # results: 10 ok (executed), 1 ok (all skipped), 0 failed, 0 unmeasured

Two calls come with that, both the conservative direction:

  * an `ok` whose recorded line carries no counts is counted as **not** executed. The defect this one
    fixes is counting more certainty than a run produced, so refusing an unreadable line is the cheap
    failure and accepting it is the one that shipped item 206;
  * the exit status is unchanged (`exit_status` still asks only whether a test exists). A suite that
    skips everything is not a suite that failed, and `bin/check.sh` is the gate that decides what ships.
    What would change the call: a `--strict` mode that treats an all-skipped suite as a gate failure -
    this fix reports, and `tests.txt` is the record rather than the gate, for the reason `exit_status`
    already gives for not failing on a red test.

The FAILED with no reason (friction item 214)
---------------------------------------------
A red row used to carry the count and nothing else. `tmp/review-196/tests.txt` reported
`tests/unit/test_lane_registry.py  Ran 15 tests / FAILED (failures=1, skipped=5)` and the cache stores
`result`, `sha256` and `status`, so the assertion the run printed went back in the bin with the rest of
the output; the stage 1 reviewer, the stage 2 verifier and the primary each ran the file and read the same
`AssertionError` - `bin/export-public.py` rewrites the `config/lanes.json` paths to `<repository>` while
the published test compares them against runtime-derived absolute paths. That is the same class of cost
friction item 140 was filed over, one field later: the packet had measured the run and could not say what
the measurement said.

So a run that did not pass records the line naming the failure next to the counts, in the same field.
These are the two rows `tests/unit/test_packet_tests.py::AFailedRowSaysWhatFailed` really produces for
one fixture - the first from `python <file>`, the runner `bin/check.sh` uses, the second from the
`--python <repo>/.venv/bin/pytest` measurement this module also supports:

    Ran 2 tests / FAILED (failures=1) <- FAIL: test_two (__main__.Fixture.test_two): AssertionError: 1 != 2
    1 failed, 1 passed <- FAILED test_lanes_like.py::Fixture::test_two - AssertionError: 1 != 2

The review-196 row gains the half it was missing - `Ran 15 tests / FAILED (failures=1, skipped=5)` plus
the `FAIL:` line that names the test and the `AssertionError` the exporter's `<repository>` rewrite
produced - instead of leaving the reader to run the file to find out what the run already said.

Three calls come with that, each the conservative direction:

  * the detail goes in `result`, after a ` <- ` separator, rather than in a new field - `result` is the one
    string `measure` stores per file and `row_for` prints, and a second field is friction item 12's
    defect: two copies of an answer with nothing to say which one a row was quoting. `split_result` keeps
    the halves separable, so `executed_tests` still counts from the summary and a measurement cached
    before this fix reads as one written after it (the same no-migration argument friction item 206 gives);
  * only the first failure is quoted, the rest counted (`(and 4 more)`) and the whole thing capped at
    `DETAIL_LIMIT`, because the counts already say how many failed and a whole traceback in a one-line
    column is what `QUOTED_OUTPUT` refuses for a file that printed no summary at all;
  * a passing run gains nothing, so every green row friction item 140 started writing is byte for byte
    what `tests/unit/test_review_packet.py` compares a rebuilt packet against.

The call this deliberately does not make: `observed_cargo` still records `cargo test: N passed, M failed`
without naming the failing Rust test, because friction item 204 defined that record on purpose and nobody
has recompiled a crate to learn what the packet already said. What would change it: a red crate row that
cost a reader a `cargo test` run the way this one cost three readers a `python` run - the cost friction
item 204 recorded for not running cargo at all.

The environment a test is run in (friction item 220)
----------------------------------------------------
A measurement is only worth what the tree it ran in is worth, and the environment used to say so
secretly. `run_one` and `run_cargo` handed their child `dict(os.environ)`, so the child inherited the
caller's `FLEET_FILTER_REPO` - and every script in `bin/` answers "which checkout am I in" with
`os.environ.get("FLEET_FILTER_REPO") or <this file's parent>`. For the packet's own use that is the
wrong tree twice over: `bin/review-packet.sh` is run by a dispatcher that exports
`FLEET_FILTER_REPO=<repository>`, and the tests it asks for are the published head's,
in a worktree of that head. Friction item 220's report is that packet: `tests/unit/test_lane_registry.py`
at published head `bbc9ef95` failed with `agent_file:<repository>/docs` versus
`agent_file:<repository>/docs`, because the published test imported the published
`bin/lane-registry.py`, which read the *private* `config/lanes.json` out of the environment - while the
same test run with `env -u FLEET_FILTER_REPO` passes, and the worktree and export gates were green. The
packet said `1 failed` where the tree under review has none, which is the same shape as friction
item 170 (`FLEET_FILTER_CLONE` existed but the caller never set it) and friction item 169 (the gate
linted the checkout named by the environment instead of the one it was asked about).

So the child's environment is built in one place, `child_environment(cwd)`, and it sets two things
instead of inheriting them: `RUNNER_ENV` (the recursion guard above) and `REPO_ENV` set to the checkout
the file being run lives in. Setting it rather than unsetting it is the conservative half - an unset
variable and a variable naming this directory produce the same answer for every script with a `__file__`
fallback, and the variable alone is what a script with no fallback has to go on (`bin/dispatch.py:879
lane_environment` sets it for the same reason). `bin/check.sh` is unaffected: it runs its suites from the
checkout it just resolved, which is the value the variable already had.

Usage
-----
    bin/packet-tests.py --packet tmp/review-132                  # writes tmp/review-132/tests.txt
    bin/packet-tests.py --packet tmp/review-132 --out -           # the same report on stdout
    bin/packet-tests.py --paths-file paths.txt --out tests.txt    # a path list, no packet
    bin/packet-tests.py --packet tmp/review-132 --repo /repo --tests-dir /repo/tests
    bin/packet-tests.py --packet tmp/review-132 --python /repo/.venv/bin/pytest --timeout 60
                                                      # run them with something else, on another ceiling
    bin/packet-tests.py --packet tmp/review-132 --cargo "$(command -v cargo)" \
        --cargo-target "$HOME/.cache/fleet-filter-gateway/target"
                                                      # how to run a Rust path's suite (friction item 204):
                                                      # the defaults are cargo on PATH or $CARGO, and the
                                                      # target directory bin/check.sh builds in
    bin/packet-tests.py --paths-file paths.txt --out tests.txt \
        --subject-head 96d5ed18d91c32783fb7fdf00472d371e5538e89
                                                      # name the published head there is no meta.json for

`--packet` reads the pull request's path list out of the packet's own `files.json` (or `files.txt`,
the same two shapes `bin/private-commits.py:255` accepts); `--paths-file` names that list directly,
for a caller holding one without a packet. One of the two is required, and `--out` is required when
there is no packet to derive a destination from. `--subject-head` names the published commit the
results are about, for a `--paths-file` caller whose `meta.json` lives elsewhere; otherwise the
subject comes from `<packet>/meta.json`, and with neither the report says it cannot tell instead of
saying nothing (friction item 146).

Exit status is the answer, so a caller reports it instead of guessing it:

    0  the lookup answered, and every code path the pull request changes has a test naming it
    1  the lookup answered, and at least one code path (.py/.sh/.bash) has no test naming it
    2  the lookup could not answer: no path list (or an empty one), an unreadable list, no tests
       tree, or no way to write the report (friction item 33 - an unanswered question is not a pass)
"""

import argparse
import ast
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time

# The file name a test is recognised by. `bin/check.sh` runs `tests/unit/test_*.py` and
# `tests/security/test_*.py`, and the documented lookup is `--include='test_*.py'`; a test named
# anything else is invisible to the gate too, so being invisible here is consistent, not a gap.
TEST_FILE = re.compile(r"^test_.*\.py$")

# The path extensions a test can exist *for*. A path outside this set is listed but never makes the
# exit status, for the reason given in the docstring's scope section. `.rs` joined it with friction item
# 204: a Rust file's tests are its crate's `cargo test`, which `cargo_suites` can name and `measure_cargo`
# can run, so a Rust path is no longer an extension nothing can answer for.
CODE_SUFFIXES = (".py", ".sh", ".bash", ".rs")

EXIT_OK, EXIT_UNTESTED, EXIT_CANNOT_ANSWER = 0, 1, 2

# The command a reviewer can run to reproduce one line of this file, spelled the way
# tests/unit/test_review_budget.py spells it. `--repo`/`--tests-dir` fill the two blanks.
LOOKUP_COMMAND = 'grep -rl --include=\'test_*.py\' -- "{name}" "{tests_dir}"'

# The marker a run leaves in its children's environment, and the reason it exists: a lookup that is
# itself running inside a test run must not start a second run (see the docstring's fourth rule), and
# `bin/packet-tests.py` -> `tests/unit/test_review_packet.py` -> `bin/review-packet.sh` ->
# `bin/packet-tests.py` is otherwise a recursion with no bottom.
RUNNER_ENV = "FLEET_FILTER_PACKET_TESTS"

# The variable that answers "which checkout is this run standing in", read by every script in bin/ in the
# same shape (`os.environ.get("FLEET_FILTER_REPO") or <this file's parent>` - bin/lane-registry.py:47,
# bin/coherence.py:82, bin/dispatch.py:124, and bin/check.sh:62 for the gate). Friction item 220 is what
# it costs when a test is run with the *caller's* answer instead of the answer for the tree the test came
# out of; `child_environment` below is the fix and the docstring section names the failure it came from.
REPO_ENV = "FLEET_FILTER_REPO"

# What one test file is allowed to take, in seconds. `bin/check.sh` gives every step TIMEOUT=900; a
# packet build is not a gate, and the slowest suite in this tree measures 80s
# (`tests/unit/test_export_policy.py`, timed), so 300 is above every real suite here and still ends a
# hung one inside five minutes instead of fifteen.
DEFAULT_TIMEOUT = 300

# A Rust path's suite is its crate's `cargo test` (friction item 204), so the toolchain has to be named
# the way `bin/check.sh` names it instead of being re-derived here - the rule that makes
# `bin/private-commits.py` the only place "which private commit is this tree" is answered (friction
# item 12: a second copy of an answer is the defect, and the two copies disagreeing is the finding).
#
# `Cargo.toml` is how cargo itself decides which package a source file is in, so `crate_of` walks up from
# the changed path the same way rather than guessing a crate from a directory layout.
CARGO_MANIFEST = "Cargo.toml"
# One crate suite's ceiling: `bin/check.sh`'s own `TIMEOUT` default for the rust step, not
# `DEFAULT_TIMEOUT`. 300s is what a Python module gets; a cold compile of the gateway crate measures 16s
# on this host with a warm target directory and several minutes without one.
CARGO_TIMEOUT = 900
# The lock `bin/check.sh:cargo_lock` takes before it runs cargo, by name, so a packet build and a gate run
# queue on one file instead of racing inside one target directory - the race whose failures that script
# records as "intermittent test failures that looked like flaky code. They were ours."
CARGO_LOCK = ".check.lock"
# Where the crate suites' measurements live, beside the Python results. A second document because
# `measure` keys its own on the Python interpreter (`document["runner"]`) and invalidates everything in it
# when that changes - one file for both runners would have each write throw away the other's cache.
CARGO_CACHE_RELATIVE = ("var", "cache", "packet-tests-cargo.json")
# Where a crate is built when nothing says otherwise: `bin/check.sh`'s default, spelled in one place.
CARGO_TARGET_DEFAULT = (".cache", "fleet-filter-gateway", "target")
# `test result: ok. 97 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.11s`, one
# line per test binary. The seconds are not captured, for the reason `observed` drops them from a unittest
# line: they differ on every run and the report has to be reproducible.
CARGO_RESULT = re.compile(r"^test result:\s*(?P<verdict>ok|FAILED)\.?\s+(?P<passed>\d+)\s+passed;"
                          r"\s+(?P<failed>\d+)\s+failed")

# Where a repository's measured results are kept, under the gitignored `var/` (`"var/"`,
# `.gitignore:23`). One document per checkout, keyed on the commit it was measured at.
CACHE_RELATIVE = ("var", "cache", "packet-tests.json")

# Where a checkout keeps the published tree it measures (friction item 175): one directory per commit
# under the same gitignored `var/`, so a published head is checked out once per commit instead of once
# per packet - and never inside the tree it is measuring.
PUBLISHED_TREE_DIR = ("var", "cache", "published-tree")

# How many cached published trees to keep. One is enough for a caller that reviews one pull request at
# a time and costs a fresh `git worktree add` (~9s, measured on this host) on every switch between two;
# three covers a session that looks at a pull request, its recut and the next one, and the directory
# still cannot grow without bound. What would change the call: a runner that reviews ten pull requests
# in one pass wants the number raised, not the cache removed.
PUBLISHED_TREE_KEEP = 3

# The script that answers "which private commit is this published tree" (friction item 102). It is
# loaded rather than paraphrased for the reason `bin/friction.py:54` gives for `bin/journal.py`: an
# installed copy lives in /usr/local/sbin, where the sibling has to be resolved from the repository,
# and a second copy of an answer is friction item 12's defect - a printed value and a computed value
# that disagree.
PRIVATE_COMMITS_SCRIPT = "private-commits.py"

# How much of a run's output is quoted when it printed no result line at all - enough to tell
# `SyntaxError: invalid syntax` from `ImportError: No module named yaml`, not the whole log.
QUOTED_OUTPUT = 160

# The two shapes a test file's own answer arrives in, and the only two this file claims to read.
# `Ran 10 tests in 0.984s` plus the verdict under it is what `python <file>` prints; the seconds are
# split out because they change on every run and the report has to be reproducible.
UNITTEST_RAN = re.compile(r"^(Ran \d+ tests?)(?: in ([0-9.]+)s)?[ \t]*$")
UNITTEST_VERDICT = re.compile(r"^(OK(?: \([^)]*\))?|FAILED \([^)]*\))[ \t]*$")
# `10 passed, 18 subtests passed in 0.99s`, with or without the `====` bars pytest prints around it
# (`-q` leaves the bars off). pytest is pinned in requirements-dev.txt and the CI venv is built from
# that file alone, so a pytest-shaped answer is a real answer here, not an exotic one.
PYTEST_SUMMARY = re.compile(r"^(?:=+\s*)?(?P<counts>[0-9]+ [a-z][a-z ]*?(?:, [0-9]+ [a-z][a-z ]*?)*)"
                            r"\s+in\s+[0-9]+(?:\.[0-9]+)?[smh](?:\s*=+)?\s*$")
# The 24 test files that carry their own runner end with `test_x.py: N passed, M failed` and print it
# to stdout. Without this pattern they read as "no result line" and the row quoted the *last* line of
# stdout and stderr - which for test_prune_scratch was its own warning about a random
# /tmp/prune-scratch-fixture-XXXX directory, so tests.txt differed between any two runs of the same
# packet and test_review_packet failed on the comparison (2026-12-17). A result line is a result line,
# whatever runner printed it.
HARNESS_SUMMARY = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+\.py): (?P<passed>[0-9]+) passed, "
                             r"(?P<failed>[0-9]+) failed[ \t]*$")
# pytest colours the summary; the escape sequences are stripped before anything is matched.
ANSI = re.compile(r"\x1b\[[0-9;]*m")
# Which words in a pytest summary mean the run was not clean.
PYTEST_FAILED = re.compile(r"\b(?:failed|error|errors)\b")

# friction item 214: the half of a failing run's answer that used to be thrown away. `result` said
# `Ran 15 tests / FAILED (failures=1, skipped=5)` and stopped, because that line is all the cache holds
# (`result`, `sha256`, `status`), so `tmp/review-196/tests.txt` reported a red file with no assertion and
# the stage 1 reviewer, the stage 2 verifier and the primary each ran `tests/unit/test_lane_registry.py`
# to read the `AssertionError` the run had already printed. The separator joins that detail to the
# summary inside the same field rather than beside it: `result` is the one string `measure` stores per
# file and `row_for` prints, and a second field is friction item 12's defect - two copies of an answer,
# free to disagree.
DETAIL_SEPARATOR = " <- "
# How much of the detail is kept, for the same reason `QUOTED_OUTPUT` caps a quoted line: enough to read
# the assertion, not the traceback.
DETAIL_LIMIT = 200
# `FAILED tests/unit/test_x.py::Fixture::test_two - AssertionError: assert 'a' == 'b'` - the line pytest
# prints once per test that did not pass, in its `short test summary info` section and in `-q` output. One
# line names the test and quotes the exception, so it is the pair being recovered, used whole.
PYTEST_FAILURE = re.compile(r"^(?P<verdict>FAILED|ERROR)\s+(?P<node>\S+)(?:\s+-\s+(?P<message>.+))?$")
# The same fact from `python <file>`: unittest's header above each traceback, `FAIL: test_two
# (__main__.Fixture)`, or `ERROR: ...` for a test that raised instead of failing. The whole rest of the
# line is the node, because Python 3.14 puts the method inside the parentheses too
# (`FAIL: test_1 (__main__.Fixture.test_1)`) and a subTest appends `[case=...]` after them.
UNITTEST_FAILURE = re.compile(r"^(?P<verdict>FAIL|ERROR): (?P<node>.+)$")
# The line that ends a unittest traceback block - `AssertionError: ...`, `ModuleNotFoundError: ...` - and
# the `E   AssertionError: ...` line pytest prints inside a failure block; both spell the same fact, and
# the header alone never says what was asserted.
EXCEPTION_LINE = re.compile(r"^(?:E\s+)?(?P<kind>[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception))"
                            r"(?::\s*(?P<message>.*))?$")
# A rule line - the `------` under a unittest failure header, the `======` around a pytest section - which
# carries no text and is never the line being looked for.
RULE_LINE = re.compile(r"^[-=~]{5,}$")
# How many lines after a `FAIL:` header the exception line is looked for. A traceback is the `Traceback
# (...)` line, its frames and the exception under them; twenty covers a deep frame stack without walking
# into the next test's block.
TRACEBACK_WINDOW = 20

# The counts inside a recorded result line, and the question friction item 206 asks about them: how many
# of the tests a run reported actually ran? `Ran 59 tests / OK (skipped=59)` is an OK that executed
# nothing, and `Ran 59 tests` and `skipped=59` are the two numbers that tell it apart from a run that
# ran fifty-nine tests - both numbers are already in the recorded line, so asking the line costs nothing
# and needs no new field in the cache (a measurement stored before this fix answers the same way).
RAN_TOTAL = re.compile(r"^Ran (\d+) tests?\b")
SKIPPED_TOTAL = re.compile(r"\bskipped=(\d+)")
# `cargo test: 97 passed, 0 failed` - the shape `observed_cargo` records, unwrapped to its counts so the
# same counting rule below applies to a Rust suite as to a Python one.
CARGO_SUMMARY = re.compile(r"^cargo test: (?P<counts>\d+ passed, \d+ failed)")
# `10 passed, 18 subtests passed` / `5 skipped` / `257 passed, 0 failed` - a run summary that is nothing
# but counts, which is what `observed` keeps from pytest and from the 24 self-running test files.
COUNT_LIST = re.compile(r"^(?P<counts>\d+ [a-z][a-z ]*(?:, \d+ [a-z][a-z ]*)*)$")
COUNT_PAIRS = re.compile(r"(\d+) ([a-z][a-z ]*)")
# The counts a summary reports without having executed anything: skipped tests were collected and
# deselected tests were excluded. Everything else (passed, failed, errored, subtests passed) ran.
NOT_EXECUTED = ("skipped", "deselected")


def repo_default():
    """The checkout to search, the way every sibling script resolves it: $FLEET_FILTER_REPO, then ours."""
    return os.environ.get(REPO_ENV) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def child_environment(cwd, **extra):
    """The environment every child this module starts runs with: the run marker, and the tree's own repo.

    Two entries, both set rather than inherited, because a child's answer to "which checkout am I in" has
    to come from the directory it was put in and not from whoever started it (friction item 220). The
    process environment is still copied - a test that reads `PATH`, `HOME`, `FLEET_FILTER_TMP` or
    `FLEET_FILTER_STATE` gets what the caller has, exactly as `bin/check.sh` hands its suites.

    * `RUNNER_ENV` is the recursion guard the docstring's fourth rule and
      `tests/unit/test_packet_tests.py::test_a_run_this_suite_started_does_not_start_another_run` pin;
    * `REPO_ENV` is set to `cwd`, the checkout the test file being run lives in. Inheriting it is the
      defect: `bin/review-packet.sh` runs the public head's tests from a worktree of that head while the
      dispatcher's `FLEET_FILTER_REPO` still names the private checkout, so the published
      `tests/unit/test_lane_registry.py` imported the published `bin/lane-registry.py`, which read the
      *private* `config/lanes.json`, and the row reported
      `agent_file:<repository>/docs` versus `agent_file:<repository>/docs` - a
      failure of a tree the packet was not measuring, in a packet whose tree had no failing test. An
      unset variable gives the same answer as the `__file__` fallback every script falls back to, so
      clearing would fix the reported case; setting it is the half that also fixes the scripts with no
      fallback (`bin/dispatch.py:879 lane_environment` sets the variable rather than defaulting it for
      the same reason, and `bin/commit-lint.py:104` ranks the checkout above the environment). What would
      change the call: a test suite that expects to inherit an environment pointing somewhere else on
      purpose - nothing in this tree does, and `--repo` already says which tree is being measured.

    `cwd` empty means there is no tree to name (`run_one` called without a directory), and the caller's
    value is left alone rather than replaced with something invented.
    """
    environment = dict(os.environ)
    environment[RUNNER_ENV] = "1"
    if cwd:
        environment[REPO_ENV] = os.path.abspath(cwd)
    environment.update(extra)
    return environment


def read_paths(spec):
    """The changed paths to look up, from `files.json` or `files.txt`, whichever `spec` holds.

    Both shapes are accepted because the packet holds both and the caller should not have to know
    which: a JSON list of the API's file objects (or plain strings) when the file starts with `[`,
    otherwise one path per line, which is how `files.txt` spells a path - as the last field of
    `<+n> <-n>  <path>`. Same rule as `bin/private-commits.py:255`, same reason: a second copy of the
    reader is how friction item 12 shipped a printed value and a computed value that disagreed.
    """
    with open(spec) as handle:
        text = handle.read()
    if text.lstrip().startswith("["):
        entries = json.loads(text)
        return [entry["filename"] if isinstance(entry, dict) else str(entry) for entry in entries]
    return [line.split()[-1] for line in text.splitlines()
            if line.strip() and not line.startswith("#")]


def paths_from(packet):
    """The path list inside a packet directory, preferring files.json and falling back to files.txt.

    `files.json` is the API's own list; `files.txt` is the same list formatted for a human. Preferring
    the JSON one means a path containing a space is read correctly, and falling back means a packet
    built before that file existed still answers.
    """
    for name in ("files.json", "files.txt"):
        candidate = os.path.join(packet, name)
        if os.path.isfile(candidate):
            return read_paths(candidate), candidate
    raise IOError("no files.json or files.txt in %s" % packet)


def relative_root(repo, tests_dir):
    """What to call a test file: the repo when the tests tree is inside it, the tree's parent otherwise.

    `tests/unit/test_pr_queue.py` is the name `bin/check.sh`, the documented grep (run from the repo,
    as `tests/unit/test_review_budget.py:41` runs it) and a reviewer all use, and a report that printed
    `/tmp/x/tests/unit/test_foo.py` could not be compared with any of them. A `--tests-dir` outside
    `--repo` still keeps the `tests/...` shape by taking the tree's own parent as the root.
    """
    repo_root = os.path.abspath(repo)
    tree = os.path.abspath(tests_dir)
    if tree.startswith(repo_root + os.sep):
        return repo_root
    return os.path.dirname(tree)


def test_files(tests_dir, repo=""):
    """Every `test_*.py` under `tests_dir`, as (relative path, content) pairs, sorted.

    The whole tree is read once and then searched for every changed path, which is what makes the file
    answer for all the paths in a pull request with one read instead of one grep per path. Content is
    read with `errors="replace"` for the reason `bin/review-packet.sh`'s `blob()` gives: a file that is
    not valid UTF-8 must not abort the answer, and a test's bytes are only ever searched, never parsed.
    """
    root = relative_root(repo, tests_dir)
    found = []
    for directory, subdirectories, file_names in os.walk(tests_dir):
        subdirectories[:] = [d for d in subdirectories if d not in ("__pycache__", ".git")]
        for file_name in file_names:
            if not TEST_FILE.match(file_name):
                continue
            path = os.path.join(directory, file_name)
            try:
                with open(path, errors="replace") as handle:
                    content = handle.read()
            except OSError:
                continue
            found.append((os.path.relpath(path, root), content))
    return sorted(found)


def git(clone, *args):
    """Run git inside `clone`; the `CompletedProcess`, or None when git itself cannot start.

    The one shape three of these calls need, and the one answer they all give to "git is not here": a
    directory that is not a repository and a missing git binary both mean "no answer", and none of the
    callers may raise - friction item 33 wants a weaker answer rather than a missing report, which is
    also why `head_of` answers "" instead of throwing.
    """
    try:
        return subprocess.run(["git", "-C", clone] + list(args), capture_output=True, text=True)
    except OSError:
        return None


def worktree_for(clone, head, destination):
    """Make `destination` a detached worktree of `head` taken from `clone`; True when it is one.

    `git worktree add` rather than `git archive | tar` because the tests are run *from* the directory
    the report is about and several of them ask git about their own tree: a plain extraction sitting
    inside another checkout answers with the enclosing repository - the class of bug
    `bin/review-packet.sh:166` documents for the lane worktrees and `bin/check.sh:141` refuses to guess
    at - so the measurement would describe a repository that is not the one under review. `--detach`
    because nothing of ours moves a branch on someone else's clone; `--force` because the directory is
    ours and may hold the wreckage of an earlier attempt.
    """
    done = git(clone, "worktree", "add", "--force", "--detach", destination, head)
    return bool(done) and done.returncode == 0 and head_of(destination) == head


def remove_tree(clone, path):
    """Delete one cached published tree: through the clone that registered it, or with `rmtree`.

    `git worktree remove` is the clean path - it leaves nothing behind in the clone's own `.git` - and it
    fails on a directory that clone does not own (one made by an older layout, one handed to
    `--subject-tree`). There the directory is deleted outright and `git worktree prune` forgets the
    registration, which is the difference between a cache and litter.
    """
    done = git(clone, "worktree", "remove", "--force", path)
    if done is not None and done.returncode == 0:
        return                                        # git deleted it and forgot the registration
    if os.path.isdir(path):                           # a directory git would not remove: delete, prune
        shutil.rmtree(path, ignore_errors=True)
        git(clone, "worktree", "prune")


def prune_published_trees(repo, clone, keep=PUBLISHED_TREE_KEEP):
    """Forget the cached published trees a checkout no longer needs, keeping the `keep` newest ones.

    The newest is the one just created or reused, so the limit costs one re-`git worktree add` (~9s,
    measured) for a caller that cycles through more pull requests than `keep` - the price of not leaving
    an ever-growing row of 16 MiB worktrees under a checkout nobody cleans. The call is written up on
    `PUBLISHED_TREE_KEEP` itself.
    """
    base = os.path.join(repo, *PUBLISHED_TREE_DIR)
    try:
        cached = sorted((os.path.join(base, name) for name in os.listdir(base)),
                        key=lambda path: os.path.getmtime(path), reverse=True)
    except OSError:
        return
    for path in cached[keep:]:
        remove_tree(clone, path)


def subject_tree(repo, subject):
    """The directory that *is* the published tree the packet reviews, or "" when this host has none.

    Friction item 175's half of the answer - the other half is the row that prints this name. The three
    sources, and why they are tried in this order:

      * `--repo` itself when it is checked out at the subject head: a reviewer who fetches the pull
        request has the real thing in hand, and copying it beside itself would be friction item 12's
        second answer to a question git already answers;
      * the clone `meta.json` names when *its* working tree is that head - `published.txt`'s
        `git -C <clone> show <head>:path`, turned into a directory, at no cost and with no new state;
      * otherwise a cached worktree of the head taken out of that clone, at
        `<repo>/var/cache/published-tree/<head>`, created once per commit and reused while git there
        still reads back as that commit.

    Everything else - a packet with no `meta.json`, a clone that cannot read the head, a worktree that
    could not be made - answers "" and the caller keeps measuring the private checkout, which is exactly
    what this script did before the fix and what `# coverage:` then calls `no` (friction item 146).
    """
    head = (subject or {}).get("head", "")
    if not head:
        return ""
    repo = os.path.abspath(repo)
    if same_commit(head_of(repo), head):
        return repo
    clone = (subject or {}).get("public_clone", "")
    if not clone or not os.path.isdir(clone):
        return ""
    if same_commit(head_of(clone), head):
        return os.path.abspath(clone)
    # A commit name, not a path. `head` comes from `meta.json` or `--subject-head` and becomes a
    # directory name below, so a value that is not a hex sha (`/tmp/x`, `../elsewhere`) would be joined
    # out of the cache and then deleted by `remove_tree`, which falls through to `shutil.rmtree` on any
    # directory git will not remove - a recursive delete whose argument nobody validated. Anything not
    # sha-shaped answers "this host has no published tree" instead of naming a directory it cannot own.
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", head):
        return ""
    # Absolute, always: `git -C <clone> worktree add ./var/...` resolves a relative destination against
    # the *clone*, not the caller, so `--repo .` (how `bin/review-packet.sh` and a person in the checkout
    # both spell it) would have built the tree somewhere else and then not find it - the silent fallback
    # this whole fix exists to remove.
    cached = os.path.join(repo, *PUBLISHED_TREE_DIR, head)
    if os.path.isdir(cached):
        if head_of(cached) == head:
            return cached
        remove_tree(clone, cached)                       # a leftover that is not this commit
    if not worktree_for(clone, head, cached):
        return ""
    prune_published_trees(repo, clone)
    return cached


def tree_label(tree):
    """What one measured tree is called on a row: `published 5e49e2632453`, `private 8e34b4f6f357`.

    Twelve characters is the width `published.txt` and `meta.json` use for a displayed head
    (friction item 41 wants the whole sha wherever a sha *is* the answer, and `# measured:` prints the
    full one); the short form is what fits on a row whose job is to point, not to be copied. A tree with
    a kind and no commit - a plain directory, not a checkout - is labelled with its kind alone, which is
    still a truer answer than a row that names no tree at all.
    """
    return " ".join(part for part in (tree.get("kind", ""), (tree.get("head") or "")[:12]) if part)


def measured_trees(repo, subject, tests_dir=""):
    """The trees whose tests answer the lookup, best first, as [{kind, root, head, tests, files}].

    One tree when the caller names a `--tests-dir` (the documented invocation, and the answer that
    `tests/unit/test_packet_tests.py` pins: asking that directory means asking only it). Otherwise the
    subject's tree - if this host can provide one - and then the private checkout, which is *not*
    dropped: the export excludes test files (friction item 12's list), so answering from the published
    tree alone would print `no test file names it` for paths whose tests exist privately - a new wrong
    answer bought with the old one. For a test file present in both, the earlier tree wins, because the
    earlier tree is the one under review.
    """
    def tree(kind, root, head, tests):
        """One entry: the tree's name, its commit, and every `test_*.py` under it, read once."""
        return {"kind": kind, "root": root, "head": head, "tests": tests,
                "files": test_files(tests, root)}

    if tests_dir:
        if not os.path.isdir(tests_dir):
            raise IOError("no tests tree at %s" % tests_dir)
        root = relative_root(repo, tests_dir)
        kind = "private" if os.path.abspath(root) == os.path.abspath(repo) else "tests-dir"
        return [tree(kind, root, head_of(root), tests_dir)]
    trees = []
    subject_root = subject_tree(repo, subject)
    subject_tests = os.path.join(subject_root, "tests") if subject_root else ""
    if subject_tests and os.path.isdir(subject_tests):
        trees.append(tree("published", subject_root, subject["head"], subject_tests))
    private_tests = os.path.join(repo, "tests")
    if os.path.isdir(private_tests):
        private_root = relative_root(repo, private_tests)
        if not any(existing["root"] == private_root for existing in trees):
            trees.append(tree("private", private_root, head_of(repo), private_tests))
    if not trees:
        raise IOError("no tests tree at %s" % private_tests)
    return trees


def merge_files(trees):
    """([(<test file>, <content>)] over every tree, sorted), {<test file>: the tree it came from}.

    The first tree to hold a path owns it, which is how a row gets to name the tree it measured: the same
    relative path in two trees is two versions of one file, and friction item 175 is the report saying
    which one it used instead of leaving a reviewer to guess and go re-measure.
    """
    files, origins = {}, {}
    for entry in trees:
        for relative, content in entry["files"]:
            if relative not in files:
                files[relative], origins[relative] = content, entry
    return sorted(files.items()), origins


# The longest string a file may use as the *value* side of `built_names`. A file name is short and
# written on one line; a docstring is neither, and letting a docstring fill every template in the file
# doubles the name set without naming one more file. 120 is `ruff.toml`'s own `line-length`, so the
# project already has a number for "longer than a line of source is not a name" - reusing it here keeps
# the answer in one place rather than inventing a second ceiling to disagree with the first.
MAX_NAME_VALUE = 120


def source_strings(content):
    """Every string a Python file spells out, including the ones it only ever finishes at runtime.

    `ast`, not a regex: the parser reads a docstring, an escaped quote inside a string, and an f-string's
    separate literal parts as strings, and a pattern gets each of those wrong - and a wrong pattern here
    invents file names, which is the one thing a lookup may not do. Three shapes matter:

      * a plain literal (`"routes.json"`), which is what a contents search already finds;
      * an f-string, recorded as the template its parts spell (`f"{arm}.json"` -> `"{}.json"`), because
        the parts are in the source and the finished name is not; and
      * a `"...".format(...)` call, recorded as the format string in front of the call - its arguments
        are themselves literals the walk collects anyway.

    Source that will not parse has no strings, which costs this function and not the lookup: `lookup`
    still searches the raw text, so a file with a syntax error answers with the names written in it
    rather than disappearing from the answer (friction item 33 wants a weaker answer, never a missing
    one).
    """
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return []
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                found.append(node.value)
        elif isinstance(node, ast.JoinedStr):
            found.append("".join("{}" if isinstance(part, ast.FormattedValue)
                                 else str(getattr(part, "value", "")) for part in node.values))
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
              and isinstance(node.func.value.value, str)):
            found.append(node.func.value.value)
    return found


def fills(template, value):
    """What `template` becomes when `value` is put into it, by each way Python knows; () when neither can.

    `"%d" % "text"` is a `TypeError` and `"{a}.json".format("text")` an `IndexError` - both mean "these
    two strings do not make one name", not "something is broken", so any failure answers with nothing
    (friction item 33 again, one failure away from a report that dies instead of hedging).
    """
    produced = []
    if "%" in template:
        try:
            produced.append(template % value)
        except Exception:
            pass
    if "{" in template:
        try:
            produced.append(template.format(value))
        except Exception:
            pass
    return tuple(produced)


def built_names(content):
    """Every file name one test file can produce: the names it writes out, and the ones it can build.

    friction item 199's half of `lookup`. The rule used to be `name in content`, which finds a name only
    when somebody typed it in one piece: `tests/unit/test_pingam_133146_routes.py:57` opens
    `app/arms/vuln.json` and `app/arms/patched.json` through
    `"%s.json" % arm for arm in ("vuln", "patched")`, so PR #184's packet printed `(no test file names
    it)` on both paths while the test that reads them was in the tree it searched - and the documented
    `grep -rl -- "vuln.json"` exits 1 for the same reason. "Names the file" and "opens the file" are one
    question only while the name is a literal.

    The answer is `source_strings(content)`, closed over the two ways Python finishes a string
    (`fills`), with every other string in the same file as the value - `"%s.json"` with `"vuln"` gives
    `"vuln.json"` - all compared as `os.path.basename`, so friction item 35's by-name-never-by-path rule
    is unchanged and only the set of names a file can hold got bigger.

    Two calls on the honesty of it:

      * it cannot invent a name the file does not contain the pieces of, so a test that merely mentions
        `foo.py` in prose is claimed here exactly as much as it was before - over-matching two paths
        that share a basename is friction item 35's own accepted cost, and the fix to that is a
        directory-aware lookup, not a narrower name set; and
      * it stops at names the file can spell out of its own literals. A test that learns a file name by
        reading it out of another file (`json.load(open(manifest))["file"]`) is still invisible to both
        this function and the grep; that is the next step, not this one. For the same reason a *named*
        format field is left unfilled (`"{name}.json".format(name=x)`): which string `name` holds is
        dataflow, and guessing it from a pattern is how a lookup starts inventing files;

    Measured on this checkout: 133 test files, 131k names, 0.46s, and `lookup` calls it once per file
    per build rather than once per path - the same shape as `test_files`, which also reads the tree once.
    """
    strings = source_strings(content)
    values = [value for value in strings if "\n" not in value and len(value) <= MAX_NAME_VALUE]
    names = {os.path.basename(string) for string in strings} - {""}
    for template in strings:
        if "{" in template and "\n" in template:              # a docstring is never a format string
            continue
        for value in values:
            for filled in fills(template, value):
                if "\n" not in filled:
                    names.add(os.path.basename(filled))
    return names


def lookup(paths, files):
    """[(changed path, [test paths to run for it]), ...] - the whole friction-35 rule in one function.

    Three ways a test belongs to a changed path, and each one is here because its absence was reported:

      * the changed path is itself a test file the searched trees hold (friction item 196: PR #182
        changed `tests/unit/test_container_php_constants.py`; the packet answered that path with
        `tests/unit/test_container_php_r_code_args.py` alone, so the one test the pull request had
        changed was the one test the packet never ran - a module does not contain its own file name,
        so a lookup that only reads contents cannot find it, and `bin/check.sh` runs the file anyway);
      * the test's contents contain the changed path's *basename*, never its directory
        (friction item 35: `tests/unit/test_pr_queue.py` holds `prs-needing-review.py`, and holds it in
        a form that also matches `controller/prs-needing-review.py`, which is the documented behaviour
        of the grep this replaces - two changed paths sharing a basename share their tests, and the
        file shows both); and
      * the test can *build* that basename from strings it holds - `"%s.json" % arm` with `"vuln"` in
        the same file - which neither the contents search nor the grep can see (`built_names`, friction
        item 199, PR #184's `app/arms/vuln.json` and `app/arms/patched.json`).

    The first rule only ever adds a file the search set actually contains, because the alternative
    answer to "this path is a test file that is not here" is friction item 33's other mistake -
    promising to run something this host does not have - and a path that is not in `files` stays with
    the other two. What would change the call: a test file named outside `test_*.py`
    (`check_pr_queue.py`), which `bin/check.sh` and `--include='test_*.py'` both ignore and so is not
    in `files` either - the right answer, since nothing would run it.
    """
    known = {os.path.normpath(relative) for relative, _ in files}
    built = {relative: built_names(content) for relative, content in files}    # once per file, not per path
    rows = []
    for path in paths:
        name = os.path.basename(path.rstrip("/"))
        found = {relative for relative, content in files
                 if name and (name in content or name in built[relative])}
        if os.path.normpath(path) in known:                   # a test file tests its own change
            found.add(os.path.normpath(path))
        rows.append((path, sorted(found)))
    return rows


def counts_of(rows):
    """{'paths': n, 'code_paths': n, 'code_without_test': n, 'test_files': distinct test count}.

    `code_paths` and `code_without_test` are the pair that decides the exit status, and both are
    printed even when the second is zero, so "3 of 3 code paths have a test" and "0 of 0" stay
    distinguishable in the file rather than inferred from the absence of a line.
    """
    tests = {test for _, found in rows for test in found}
    code = [(path, found) for path, found in rows if path.endswith(CODE_SUFFIXES)]
    return {"paths": len(rows), "code_paths": len(code),
            "code_without_test": sum(1 for _, found in code if not found),
            "test_files": len(tests)}


def result_for(results, test):
    """The recorded outcome for one test file, or an explicit `(no result recorded)` over a KeyError.

    A missing entry used to be impossible - every row was a file name with nothing to say - and now it is
    the one way this report could go quietly short again, so it is answered in words instead of raising.
    """
    return results.get(test) or {"status": "unmeasured", "result": "(no result recorded)", "tree": ""}


def executed_tests(entry):
    """How many tests a recorded result actually executed, or None when the record cannot say.

    friction item 206: PR #188's packet counted `tests/unit/test_export_policy.py` as `ok` on the
    strength of `Ran 59 tests / OK (skipped=59)` - every test in that file skips in the published tree,
    because the exporter itself is excluded from the export - so the summary at `tmp/review-188/tests.txt:18`
    certified a release from eleven suites while one of them had executed nothing. The answer is read out
    of the recorded line rather than stored beside it, because that line *is* the runner's own summary
    (friction item 140) and every cache entry - including the ones written before this fix - already has
    it, so there is no second value to disagree with and nothing to migrate.

    The three shapes `observed` and `observed_cargo` write, and what each one says ran:

      * `Ran 59 tests / OK (skipped=59)` - the `Ran` count minus the `skipped` count (a verdict with no
        parentheses skipped nothing, so the whole count ran);
      * `cargo test: 97 passed, 0 failed` - passed plus failed; and
      * `10 passed, 18 subtests passed` / `5 skipped` - every count except `skipped` and `deselected`,
        which are tests collected but not executed.

    Anything else - `(no output; exit 0)`, `(not run: inside a test run)`, `(no result line; exit 1)
    ...` - is a record that ran nothing and answers None, which `result_counts` puts on the
    not-executed side: the defect being fixed is counting more certainty than a run produced.
    """
    result = split_result((entry or {}).get("result", ""))[0]
    ran = RAN_TOTAL.match(result)
    if ran:
        skipped = SKIPPED_TOTAL.search(result)
        return max(int(ran.group(1)) - int(skipped.group(1) if skipped else 0), 0)
    for pattern in (CARGO_SUMMARY, COUNT_LIST):
        match = pattern.match(result)
        if match:
            return sum(int(number) for number, label in COUNT_PAIRS.findall(match.group("counts"))
                       if not label.startswith(NOT_EXECUTED))
    return None


def result_counts(results):
    """{'ok', 'ok_executed', 'ok_all_skipped', 'failed', 'unmeasured'} - the tally behind `# results:`.

    Every test the lookup named has exactly one entry in `results`, so `ok + failed + unmeasured` still
    adds up to `counts_of(rows)["test_files"]`; `tests/unit/test_packet_tests.py` pins that sum, because
    the day a listed file has no entry is the day the report is quietly shorter than the lookup (friction
    item 46's "green by running nothing" shape).

    `ok` keeps the meaning it always had - every run that ended without a failure - and friction item
    206 adds the split inside it: `ok_executed` is the ones that ran a test and `ok_all_skipped` is the
    ones whose every test skipped (`Ran 59 tests / OK (skipped=59)`, `executed_tests`). An `ok` that
    cannot say how many tests it ran counts as not executed, because the failure mode being fixed here
    is a report that is more confident than the run it summarises.
    """
    counts = {"ok": 0, "ok_executed": 0, "ok_all_skipped": 0, "failed": 0, "unmeasured": 0}
    for entry in results.values():
        status = entry.get("status", "unmeasured")
        counts[status] = counts.get(status, 0) + 1
        if status == "ok":
            counts["ok_executed" if executed_tests(entry) else "ok_all_skipped"] += 1
    return counts


def runner_for(repo, override=""):
    """The interpreter every listed test file is run with, as an absolute path when it is a path.

    `bin/check.sh:63` sets `VENV="${VENV:-${REPO_ROOT}/.venv}"` and runs every suite through it (rule
    15), so the packet's numbers come from the interpreter the gate's numbers come from - a second
    interpreter is a second measurement nobody agrees with (friction item 118). A worktree's `.venv` is
    a symlink to the shared venv and `os.path.isfile` follows it, so a lane's checkout resolves to the
    same interpreter as the main one without this file knowing about worktrees. With no venv to use - a
    fresh clone, a fixture - the script's own interpreter answers, and `--python` overrides both.

    Absolute, because `run_one` runs the file with `cwd` set to the tree the tests came from: since
    friction item 175 that tree is often the published one, and a `./.venv/bin/python` named from
    somewhere else stops existing as soon as the process moves - the live run at `--repo .` answered
    every published file `(cannot run ./.venv/bin/python: No such file or directory)`. A bare name
    (`python3`) is left alone, because that is a PATH lookup, not a path.
    """
    if override:
        return override if os.sep not in override else os.path.abspath(override)
    venv_python = os.path.join(repo, ".venv", "bin", "python")
    if os.path.isfile(venv_python) and os.access(venv_python, os.X_OK):
        return os.path.abspath(venv_python)
    return sys.executable


def cargo_for(override=""):
    """The cargo a crate suite is run with: `--cargo`, then `$CARGO`, then PATH (empty when there is none).

    The same three-step shape `runner_for` uses for the interpreter, with one difference that is the whole
    point of it: a Python interpreter always exists (this script is running inside one), so `runner_for`
    can fall back to `sys.executable`, and cargo cannot. `bin/check.sh` counts a missing cargo as a failed
    step and `bin/test-gateway.sh` runs it in a container because the fleet has no host with a matching
    toolchain; neither answer is one this report may invent a number from, so with no cargo the row is
    `(no cargo to run: set --cargo or CARGO)` - friction item 33's "I could not look", not a pass and not
    a red run. The `--cargo`/`$CARGO` seam is also how a test measures a crate suite without a toolchain:
    it points at a script that prints cargo's own output.
    """
    for candidate in (override, os.environ.get("CARGO", "")):
        if candidate:
            return candidate if os.sep not in candidate else os.path.abspath(candidate)
    return shutil.which("cargo") or ""


def cargo_target_dir(override=""):
    """Where a crate suite is built: `--cargo-target`, then `$CARGO_TARGET_DIR`, then check.sh's default.

    `bin/check.sh:66` spells it `CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${HOME}/.cache/fleet-filter-
    gateway/target}"`, and this restates that order rather than asking cargo, because the choice decides
    which build the measured tests came from: check.sh's own comment calls a per-checkout directory "roughly
    1 GB per worktree, a cache path CI no longer shares", and building somewhere else than the gate measures
    a different artifact than the gate measures (friction item 118). It is also where `CARGO_LOCK` lives.
    """
    target = (override or os.environ.get("CARGO_TARGET_DIR", "")
              or os.path.join(os.path.expanduser("~"), *CARGO_TARGET_DEFAULT))
    return os.path.abspath(target)


# Every lock this process has taken, as {lock path: open descriptor}. `flock` releases on close, so the
# descriptor has to outlive the call, and a second descriptor on the same file would report our own lock as
# somebody else holding it.
_CARGO_LOCKS = {}


def cargo_lock(target_dir):
    """Take `bin/check.sh`'s lock on `target_dir`; the lock path when it is ours, "" when it is not.

    `cargo_lock` in that script exists because two cargo runs sharing a target directory produced failures
    "that looked like flaky code. They were ours.", and a packet build joins the same file rather than
    inventing a private lock. It is taken without waiting, and that is the one difference from the gate:
    check.sh waits `LOCK_WAIT` (900s) because a gate that cannot run is a failed release, while a packet
    with one unmeasured row still answers everything else - and waiting would turn a 16s measurement into a
    fifteen-minute wait every time a release happens to be compiling. Waiting is also a deadlock here, not
    just a delay: check.sh holds this lock from its rust phase until it exits, and its Python phase runs
    `tests/unit/test_review_packet.py`, which builds packets through this script. Friction item 194 already
    priced a blocked measurement: name the reason, do not fake a verdict.
    """
    path = os.path.join(target_dir, CARGO_LOCK)
    if path in _CARGO_LOCKS:
        return path
    try:
        os.makedirs(target_dir, exist_ok=True)
        descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    except OSError:
        return ""
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        return ""
    _CARGO_LOCKS[path] = descriptor
    return path


def head_of(repo):
    """The full commit `repo` is checked out at, or "" when git cannot say.

    Asked of `repo`, so git's own resolution rules apply: a checkout answers with its own commit, a
    `git worktree` answers with the branch it has checked out, and a plain directory inside a checkout
    answers with the enclosing one (which is why a fixture under `tmp/` reports a head instead of
    nothing). An empty answer is not an error here - the lookup still has an answer to write - but it
    does cost the cache, because a measurement with no commit to key it to is a measurement that can be
    stale forever (`measure`), and friction item 140 exists precisely because a number without its
    commit can be contradicted and confirmed in the same breath: PR 141's `commits.txt:38` reports
    `tests/unit/test_topologies.py` at "8 passed / 9 subtests" while the same tree now runs
    "10 passed / 18 subtests", and both are true of different commits.
    """
    try:
        done = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True)
    except OSError:
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def sibling_script(repo, name=PRIVATE_COMMITS_SCRIPT):
    """The copy of a sibling script to ask, preferring `repo`'s own bin/ over this file's directory.

    `bin/friction.py:54` resolves `bin/journal.py` from the repository rather than from `__file__`, for
    the reason given there: installed copies live in /usr/local/sbin, where a sibling import fails. The
    same reasoning applies to a `--repo` naming another checkout - the answer belongs to the repository
    the report is about - and this file's own directory is the fallback for a checkout that ships no bin/.
    """
    for candidate in (os.path.join(repo, "bin", name),
                      os.path.join(os.path.dirname(os.path.abspath(__file__)), name)):
        if os.path.isfile(candidate):
            return candidate
    return ""


_LOADED = {}


def load_script(path):
    """Import the module at `path` once per process; None when there is nothing to import.

    An import that cannot happen is answered with, not raised through: a report that already has an
    answer to give (friction item 33) should not die because a sibling script is missing, and the caller
    turns the None into `unknown`.
    """
    if path not in _LOADED:
        module = None
        if path:
            try:
                spec = importlib.util.spec_from_file_location(
                    "fleet_" + re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(os.path.basename(path))[0]),
                    path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
            except Exception:  # any failure to import is "no answer", never a crash of the report
                module = None
        _LOADED[path] = module
    return _LOADED[path]


def published_export(repo, public_clone, published_head=""):
    """The private commit a published tree was built from, asked of `bin/private-commits.py`.

    Read out of the published tree's own `.published-tree` stamp, which is the only record this host
    holds of what an export was cut from (friction item 102, PR 122's packet naming a commit made 51
    minutes after the pull request was cut). Asking the script keeps one answer to the question - the
    friction item 12 rule - and answers "" when the clone, the commit or the stamp is missing.
    """
    module = load_script(sibling_script(repo))
    if module is None:
        return ""
    try:
        return module.published_stamp(public_clone, published_head)
    except OSError:
        return ""


def subject_of(packet, override=""):
    """The object the packet is a review of, read out of the packet itself (friction item 146).

    `bin/review-packet.sh` writes `meta.json` with the full published `head_sha`, the pull request
    number, the private head the packet was cut from and the clone holding the published tree - the four
    values `published.txt` and `commits.txt` already read out of it. `tests.txt` read none of them: it
    printed the commit it had measured and stopped there. `head_sha` wins over the twelve-character
    `head` display value (friction item 41), and `--subject-head` wins over both because a caller that
    says a commit out loud may know something the file does not.

    Returns the empty-headed shape when the caller names neither a packet with a meta.json nor a
    `--subject-head`: there is no object to report on, and `subject_lines` says so rather than leaving
    the question unasked (friction item 33).
    """
    override = (override or "").strip()
    meta, meta_path = {}, ""
    if packet:
        candidate = os.path.join(packet, "meta.json")
        if os.path.isfile(candidate):
            try:
                with open(candidate) as handle:
                    loaded = json.load(handle)
            except (OSError, ValueError):
                loaded = None
            if isinstance(loaded, dict):
                meta, meta_path = loaded, candidate
    subject = {"head": override or str(meta.get("head_sha") or meta.get("head") or ""),
               "pull": str(meta.get("number") or ""),
               "private_head": str(meta.get("private_head") or ""),
               # the clone the published head lives in; the same $FLEET_FILTER_CLONE
               # bin/private-commits.py falls back to, so a --paths-file caller with no meta.json still
               # gets a real answer instead of a shrug.
               "public_clone": str(meta.get("public_clone") or os.environ.get("FLEET_FILTER_CLONE", "")),
               # where the head came from: the flag wins over the file, so the file is only named when
               # the flag did not answer.
               "source": "--subject-head" if override else meta_path}
    return subject


def same_commit(one, other):
    """True when two spellings name one commit, allowing an abbreviation on either side."""
    one, other = (one or "").lower(), (other or "").lower()
    return bool(one) and bool(other) and (one == other or one.startswith(other) or other.startswith(one))


def coverage_of(subject, measured, repo, trees=None):
    """('yes' | 'no' | 'unknown', one sentence saying why) - do these results cover the change (146)?

    A published head and a private head never share a sha - an export is `git archive` re-committed, not
    the commit it archived - so the two trees are compared through the export's own stamp instead of by
    string equality. Three answers, and the rule for each:

      * `yes` - the tree under review is the export of the very commit these tests ran at, so the code
        that ran is the code being reviewed;
      * `no` - it is the export of a different commit: the results describe a tree that is not the one
        under review. This is the reading PR #150's five `Ran n tests / OK` rows could not give, all of
        them measured at a private commit without the `ruff==0.17.7` the pull request was about;
      * `unknown` - no published head is named, or the named tree names no private commit. Both are
        "I could not tell", printed as such rather than left out (friction item 33).

    `trees` (friction item 175, PR #183's review) is the list `measured_trees` returned; a `published`
    entry there whose head is the subject was measured as the change itself, which answers `yes` before
    the stamp comparison is reached. `trees=None` is every older call and keeps the three rules above.
    """
    if not subject or not subject.get("head"):
        return "unknown", "no published head is named, so the results cannot be placed on a change"
    # Friction item 175's case, added by the review of PR #183: when one of the measured trees *is* the
    # subject's published tree, the results contain the change under review no matter what the export
    # stamp of the private checkout says - and the old answer here was `no` printed beside six rows all
    # labelled `[published 9e218ca9d1dd]`, which contradicted itself.
    if any(entry.get("kind") == "published" and same_commit(entry.get("head", ""), subject["head"])
           for entry in (trees or [])):
        return "yes", ("the subject's own published tree (%s) was measured directly, so these results "
                       "measure the change under review" % subject["head"])
    exported = published_export(repo, subject.get("public_clone", ""), subject["head"])
    if not exported:
        return "unknown", "the published tree %s names no private commit (%s)" \
                          % (subject["head"], subject.get("public_clone") or "no clone")
    if same_commit(exported, measured):
        return "yes", "the tree under review is the export of the commit above, so these results are " \
                      "measurements of the change under review"
    return "no", "the tree under review is the export of %s, not the commit above; these results do " \
                 "not measure the change under review" % exported


def cache_path(repo):
    """Where `repo`'s measured results live: `<repo>/var/cache/packet-tests.json` (gitignored)."""
    return os.path.join(repo, *CACHE_RELATIVE)


def utc_now():
    """The current UTC moment as `%Y-%m-%dT%H:%M:%SZ`, the stamp every other artefact here writes."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def read_cache(path):
    """The cache document at `path`, or `{}` - which covers absent, unreadable and corrupt alike.

    A cache is not the product, the report is, so nothing about the cache may stop an answer: an absent
    file is every fresh checkout, an unreadable one is a permissions problem elsewhere in the tree, and
    a half-written one used to be possible before writes went through `os.replace`. All three are a
    reason to measure again, not a reason to exit 2 (friction item 33 asks that "I could not look" be
    distinguishable from "it is fine", and here it is only "I could not reuse").
    """
    try:
        with open(path) as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return {}
    return document if isinstance(document, dict) else {}


def write_cache(path, document):
    """Write `document` through a temporary file and report whether it landed; never raise.

    `os.replace` is what makes a reader see either the old document or the new one, and the returned
    boolean exists because a caller that could not write still has a report to give: losing the cache
    costs the next run its time, and reporting that is cheaper than dying over it.
    """
    temporary = path + ".tmp"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(temporary, "w") as handle:
            json.dump(document, handle, indent=1, sort_keys=True)
            handle.write("\n")
        os.replace(temporary, path)
    except OSError:
        return False
    return True


def split_result(result):
    """The (summary, detail) pair one recorded `result` is made of (friction item 214).

    A passing run's record is the summary alone (`Ran 3 tests / OK`), so it answers `(summary, "")` and a
    measurement written before friction item 214 reads exactly like one written after it - which is the
    same no-migration property friction item 206 gives for `executed_tests`. A failing run's record is
    `Ran 1 test / FAILED (failures=1) <- FAIL: test_1 (...)`, and the counts belong to the half before
    the separator.
    """
    summary, _, detail = (result or "").partition(DETAIL_SEPARATOR)
    return summary, detail


def exception_after(lines, index):
    """The exception line of the traceback block whose header is `lines[index]`, or "" when it has none.

    `FAIL: test_1 (module.Class)` names the test and nothing else; the assertion is the line at the end of
    the block under it. The scan stops at the next failure header or the `Ran` line so the first block's
    missing exception is answered `""` rather than borrowed from the second block, and rule lines
    (`------`, `======`) are skipped because they carry no text.
    """
    for following in lines[index + 1:index + 1 + TRACEBACK_WINDOW]:
        if UNITTEST_FAILURE.match(following) or UNITTEST_RAN.match(following):
            break
        if RULE_LINE.match(following):
            continue
        if EXCEPTION_LINE.match(following):
            return following
    return ""


def unittest_failures(lines):
    """Every `FAIL: test_1 (module.Class)` header in `lines`, each joined to its exception line.

    The header names the test and nothing else, and the `AssertionError: ...` under it says what was
    asserted without naming the test, so the two are one answer. Python 3.14 puts the method in the
    parentheses too (`FAIL: test_1 (__main__.Fixture.test_1)`) and a subTest appends `[case=...]`, which
    is why the whole header is kept rather than the two fields it looks like.
    """
    parts = []
    for index, line in enumerate(lines):
        if not UNITTEST_FAILURE.match(line):
            continue
        detail = " ".join(line.split())
        exception = exception_after(lines, index)
        parts.append("%s: %s" % (detail, " ".join(exception.split())) if exception else detail)
    return parts


def join_failures(parts):
    """The first failure, plus `(and N more)` for the rest, capped - or "" when the run named none.

    One failure is quoted in full and the others counted, because the summary already says how many failed
    and a whole traceback in a one-line column is what `QUOTED_OUTPUT` refuses to quote for a file that
    printed no summary at all. Whitespace is collapsed so the two spaces `row_for` writes between its
    columns stay the row's only separators.
    """
    if not parts:
        return ""
    detail = parts[0] if len(parts) == 1 else "%s (and %d more)" % (parts[0], len(parts) - 1)
    return detail if len(detail) <= DETAIL_LIMIT else "%s..." % detail[:DETAIL_LIMIT - 3]


def failure_detail(lines, shape):
    """What a failing run said about the test that failed, in that runner's own words (friction 214).

    The summary line answers how many; this answers which one and with what - the half
    `tmp/review-196/tests.txt` was filed over, where a row reading `Ran 15 tests / FAILED (failures=1,
    skipped=5)` cost the stage 1 reviewer, the stage 2 verifier and the primary one re-run each to read an
    `AssertionError` the run had already printed.

    `shape` is the kind of summary the run printed - `pytest`, `unittest` or `harness` - and the detail is
    taken from that same runner's words. Asking the shape instead of scanning for every spelling is what
    stops `FAILED (failures=1)` - a unittest *verdict* - being read as a pytest failure line, the two
    spellings that mean different things:

      * `pytest` - the `FAILED tests/unit/test_x.py::test_y - assert 1 == 2` lines it prints once per test
        that did not pass, used whole, falling back to unittest's headers because a pytest run over
        `unittest.TestCase` files prints both;
      * `unittest` and `harness` - the `FAIL: test_y (module.Class)` headers (the 24 self-running test
        files write their own summaries but report failures in unittest's shape).

    A run whose output matched no summary at all is not asked: `observed` already quotes its last line.
    """
    if shape == "pytest":
        return join_failures([line for line in lines if PYTEST_FAILURE.match(line)]
                             or unittest_failures(lines))
    return join_failures(unittest_failures(lines))


def with_detail(summary, detail):
    """`<summary>`, or `<summary> <- <detail>` when the run has a failure to name (friction item 214).

    One string, because `measure` stores one string per file and `row_for` prints it; the alternative - a
    `detail` key beside `result` - is friction item 12's shape, a second value that can disagree with the
    first and nothing to say which one the row was quoting.
    """
    return "%s%s%s" % (summary, DETAIL_SEPARATOR, detail) if detail else summary


def observed(output, code):
    """{'status', 'result'} - what a run of one test file produced, in that run's own words.

    `result` is the summary line the runner printed and `status` is the one word the report tallies:

      * `Ran 10 tests / OK` - the unittest form, `bin/check.sh`'s own invocation, with the seconds
        removed (`ok`); with no verdict under it the exit code stands in, so `Ran 10 tests / exit 1`
        cannot be read as a pass;
      * `10 passed, 18 subtests passed` - the pytest form, again without its elapsed time, and `failed`
        whenever the counts mention a failure or an error even if the run still exited 0;
      * anything else that ran - `(no result line; exit 1) SyntaxError: invalid syntax` - quotes the
        last line of output instead of inventing a summary, because a file that produced no answer has
        to say that rather than look green (friction items 33 and 46).

    A run that did not pass also carries the line that says which test failed and what it asserted
    (`failure_detail`, friction item 214), so `Ran 1 test / FAILED (failures=1)` is recorded as
    `Ran 1 test / FAILED (failures=1) <- FAIL: test_1 (module.Class): AssertionError: ...`. A passing
    run gains nothing: there was no failure to name, so its recorded line is byte for byte what friction
    item 140 started recording and what `tests/unit/test_review_packet.py` compares a packet against.

    An empty output with exit 0 is `unmeasured`, not `ok`: a test file that runs nothing has not
    measured anything, whatever it exits with.
    """
    text = ANSI.sub("", output or "")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for index, line in enumerate(lines):
        ran = UNITTEST_RAN.match(line)
        if not ran:
            continue
        following = lines[index + 1:index + 2]
        verdict = UNITTEST_VERDICT.match(following[0]).group(1) if following \
            and UNITTEST_VERDICT.match(following[0]) else ""
        verdict = verdict or "exit %d" % code
        status = "ok" if verdict.startswith("OK") else "failed"
        return {"status": status,
                "result": with_detail("%s / %s" % (ran.group(1), verdict),
                                      failure_detail(lines, "unittest") if status == "failed" else "")}
    for line in lines:
        summary = PYTEST_SUMMARY.match(line)
        if summary:
            counts, failed = summary.group("counts"), bool(PYTEST_FAILED.search(summary.group("counts")))
            return {"status": "failed" if failed else "ok",
                    "result": with_detail(counts,
                                          failure_detail(lines, "pytest") if failed else "")}
        harness = HARNESS_SUMMARY.match(line)
        if harness:
            failed = int(harness.group("failed"))
            return {"status": "failed" if failed else "ok",
                    "result": with_detail("%s passed, %s failed" % (harness.group("passed"),
                                                                    harness.group("failed")),
                                          failure_detail(lines, "harness") if failed else "")}
    if not lines:
        return {"status": "unmeasured" if code == 0 else "failed", "result": "(no output; exit %d)" % code}
    return {"status": "unmeasured" if code == 0 else "failed",
            "result": "(no result line; exit %d) %s" % (code, lines[-1][:QUOTED_OUTPUT])}


def crate_of(relative, root):
    """The crate directory holding `relative` inside `root`, or "" when no manifest is above it.

    Cargo's own rule: a source file belongs to the package whose `Cargo.toml` is the first one walking up
    from the file's directory. Walking up rather than guessing a layout is what keeps this answer tied to
    the thing that decides it - `cargo` itself - and gives "." for a manifest at the root of the tree.
    """
    directory = os.path.dirname(os.path.normpath(relative))
    if directory == ".":
        directory = ""
    while True:
        if os.path.isfile(os.path.join(root, directory or ".", CARGO_MANIFEST)):
            return directory or "."
        if not directory:
            return ""
        parent = os.path.dirname(directory)
        directory = "" if parent == "." else parent


def cargo_suites(paths, trees):
    """[{path, label, crate, manifest, tree}] - the crate suites a change's Rust paths oblige.

    friction item 204: `gateway/src/classify.rs` carries its tests in the `#[cfg(test)] mod tests` inside
    the file, so no `test_*.py` can name that suite and no grep could have suggested it - the unit-test
    binary is built by cargo out of the crate the file is in. `crate_of` answers which crate, the first
    tree holding that manifest is the one the row is measured in (the same trust order `merge_files`
    uses, so a published change is measured on the published tree), and the label is the manifest and the
    command that ran, spelled so the row cannot be mistaken for a Python file. A `.rs` path with no
    manifest above it in any measured tree is not claimed: that stays `no test file names it`, which is
    the conservative answer rather than inventing a suite this host cannot run.
    """
    suites, seen = [], set()
    for path in paths:
        if not path.endswith(".rs"):
            continue
        for entry in trees:
            crate = crate_of(path, entry["root"])
            if not crate:
                continue
            manifest = CARGO_MANIFEST if crate == "." else os.path.join(crate, CARGO_MANIFEST)
            label = "%s (cargo test)" % manifest.replace(os.sep, "/")
            key = (label, entry["root"])
            if key not in seen:
                seen.add(key)
                suites.append({"path": path, "label": label, "crate": crate,
                               "manifest": manifest, "tree": entry})
            break
    return suites


def crate_digest(crate_dir):
    """sha256 over every file of a crate except its `target/` and `.git`, sorted; the cache key.

    The same rule `measure` applies to a Python test file - the file's own bytes decide whether a cached
    result still describes it - widened to the whole crate, because a Rust change is inside the crate and
    any of its files can change what `cargo test` compiles. Excluded directories are the ones cargo itself
    writes: including `target/` would make the digest change after the run it is meant to key.
    """
    digest = hashlib.sha256()
    for directory, subdirectories, file_names in os.walk(crate_dir):
        subdirectories[:] = sorted(d for d in subdirectories if d not in ("target", ".git"))
        for file_name in sorted(file_names):
            path = os.path.join(directory, file_name)
            digest.update(os.path.relpath(path, crate_dir).encode("utf-8", "replace"))
            try:
                with open(path, "rb") as handle:
                    for chunk in iter(lambda: handle.read(1 << 16), b""):
                        digest.update(chunk)
            except OSError:
                digest.update(b"<unreadable>")
    return digest.hexdigest()


def observed_cargo(output, code):
    """{'status', 'result'} for a `cargo test` run: `cargo test: 97 passed, 0 failed`.

    Cargo prints one `test result:` line per test binary it ran (the unit-test binary and the doctests at
    least), so the counts are summed over every line and the run is `failed` when any line says FAILED,
    any failure count is non-zero, or the process exited non-zero. A run with no `test result:` line - a
    compile error - quotes its last line rather than inventing a result (friction items 33 and 46), and an
    empty output with exit 0 is `unmeasured`: a cargo that ran nothing has measured nothing.
    """
    text = ANSI.sub("", output or "")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    passed = failed = 0
    seen, bad = False, code != 0
    for line in lines:
        match = CARGO_RESULT.match(line)
        if not match:
            continue
        seen = True
        passed += int(match.group("passed"))
        failed += int(match.group("failed"))
        if match.group("verdict") != "ok" or int(match.group("failed")):
            bad = True
    if seen:
        return {"status": "failed" if bad else "ok",
                "result": "cargo test: %d passed, %d failed" % (passed, failed)}
    if not lines:
        return {"status": "unmeasured" if code == 0 else "failed", "result": "(no output; exit %d)" % code}
    return {"status": "unmeasured" if code == 0 else "failed",
            "result": "(no result line; exit %d) %s" % (code, lines[-1][:QUOTED_OUTPUT])}


def run_cargo(cargo, manifest, cwd, target_dir, timeout=CARGO_TIMEOUT):
    """Run `cargo test` for one manifest under the shared lock and return `observed_cargo(...)`.

    The command is `bin/check.sh`'s `cargo test` step with the manifest named instead of the working
    directory changed, and `CARGO_TARGET_DIR` pointed at the shared gate target directory - so the packet
    measures what the gate measures against the cache the gate compiled. The child's environment comes from
    `child_environment(cwd, ...)`, which is where the run marker and the tree's own `FLEET_FILTER_REPO`
    (friction item 220) are set, and a missing cargo, a busy lock, a timeout and an unrunnable command are
    each answered in words instead of raised: the report is written either way.
    """
    if not cargo:
        return {"status": "unmeasured", "result": "(no cargo to run: set --cargo or CARGO)"}
    if not cargo_lock(target_dir):
        return {"status": "unmeasured",
                "result": "(cargo lock unavailable: another cargo run holds %s)"
                          % os.path.join(target_dir, CARGO_LOCK)}
    environment = child_environment(cwd, CARGO_TARGET_DIR=target_dir)
    try:
        done = subprocess.run([cargo, "test", "--manifest-path", manifest], capture_output=True,
                              text=True, timeout=timeout, env=environment, cwd=cwd)
    except subprocess.TimeoutExpired:
        return {"status": "failed", "result": "(timed out after %ds)" % timeout}
    except OSError as error:
        return {"status": "unmeasured", "result": "(cannot run %s: %s)" % (cargo, error)}
    return observed_cargo("%s\n%s" % (done.stdout or "", done.stderr or ""), done.returncode)


def cargo_cache_path(repo):
    """Where a checkout's measured crate suites live: `<repo>/var/cache/packet-tests-cargo.json`."""
    return os.path.join(repo, *CARGO_CACHE_RELATIVE)


def measure_cargo(suite, tree, repo, cargo, target_dir, timeout=CARGO_TIMEOUT):
    """{'status', 'result', 'tree'} for one crate suite - one `cargo test` per crate per commit.

    The three cases of `measure`, in the same order and for the same reasons: a cached result whose crate
    digest and commit match is reused (a gate run builds six packets and `cargo test` is 16s warm and
    minutes cold); a lookup that is itself inside a test run does not start a second run; otherwise cargo
    runs and its answer is recorded. `repo` is the tree's root and `tree` names the commit the cache entry
    is keyed on, exactly as `measure` keys its document on the head it ran at.
    """
    label, head = suite["label"], tree.get("head", "")
    digest = crate_digest(os.path.join(tree["root"], suite["crate"]))
    document = read_cache(cargo_cache_path(repo)) if head else {}
    reusable = document.get("results", {}) if (document.get("head") == head
                                               and document.get("runner") == cargo) else {}
    reusable = reusable if isinstance(reusable, dict) else {}
    entry = reusable.get(label) or {}
    if entry.get("sha256") == digest and entry.get("result"):
        return {"status": entry.get("status", "unmeasured"), "result": entry["result"],
                "tree": tree_label(tree)}
    if os.environ.get(RUNNER_ENV):
        return {"status": "unmeasured", "result": "(not run: inside a test run)",
                "tree": tree_label(tree)}
    result = run_cargo(cargo, os.path.join(tree["root"], suite["manifest"]), tree["root"],
                       target_dir, timeout)
    result["tree"] = tree_label(tree)
    stored = dict(reusable)
    if result.get("status") in ("ok", "failed"):
        stored[label] = {"status": result["status"], "result": result["result"], "sha256": digest}
    if head and stored:
        write_cache(cargo_cache_path(repo), {"head": head, "runner": cargo, "measured_at": utc_now(),
                                             "results": dict(sorted(stored.items()))})
    return result


def run_one(runner, path, timeout=DEFAULT_TIMEOUT, cwd=""):
    """Run one test file with `runner` and return `observed(...)`; a run that cannot happen is a result.

    The child's environment comes from `child_environment(cwd)` - the `RUNNER_ENV` mark that stops a test
    which builds a packet from starting a second run inside this one, and the `FLEET_FILTER_REPO` that names
    the checkout the file lives in rather than the one the caller's environment points at (friction
    item 220) - and it runs with `cwd` set to that same directory, the same directory `bin/check.sh` runs
    every suite from, so the packet's measurement and the gate's are the same command, not a similar one.
    A timeout and an unrunnable interpreter both answer in words instead of raising: the report is written
    either way.
    """
    try:
        done = subprocess.run([runner, path], capture_output=True, text=True, timeout=timeout,
                              env=child_environment(cwd), cwd=cwd or None)
    except subprocess.TimeoutExpired:
        return {"status": "failed", "result": "(timed out after %ds)" % timeout}
    except OSError as error:
        return {"status": "unmeasured", "result": "(cannot run %s: %s)" % (runner, error)}
    return observed("%s\n%s" % (done.stdout or "", done.stderr or ""), done.returncode)


def measure(tests, files, repo, tests_dir, runner, timeout=DEFAULT_TIMEOUT, head=None, tree=None):
    """{test path: {'status', 'result'}} for every test the lookup named - one run per file per commit.

    Three cases, in this order, and the order is the whole policy (the docstring's third and fourth
    rules spell out why each one is drawn this way):

      1. the cache holds a result for the same file bytes, the same runner and the same commit -> reuse
         it, so six packets built from one commit cost one run of the suite, not six;
      2. this process was itself started by a run (`RUNNER_ENV` is set) and there is nothing to reuse ->
         answer `(not run: inside a test run)` rather than start a second run inside the first;
      3. otherwise run it with `runner` and record what it printed.

    Everything measured in this call is written back as one document keyed on the commit, so the next
    caller in the same second gets the same answer whether or not it can run. Only real measurements are
    stored (`ok` or `failed`): an answer like `(not run: inside a test run)` or `(no output; exit 0)` is
    the absence of a measurement, and caching it would hand it back to a later run that could have
    measured - the report would freeze at whatever the first caller managed to do. Entries the cache
    already held for this commit are carried along, so a packet that names different files than the last
    one adds to the record instead of replacing it.

    Every entry also carries `tree` - the `tree_label(...)` of the tree these files were read and run in
    (friction item 175) - because the same relative path exists in more than one tree and a number has to
    say which file produced it. The label is deliberately not part of `result`: `result` is the runner's
    own line verbatim, which is what friction item 140 asks for and what
    `tests/unit/test_packet_tests.py::TheResultsAreRecorded` compares against.
    """
    root = relative_root(repo, tests_dir)
    contents = dict(files)
    head = head_of(repo) if head is None else head
    label = tree_label(tree or {"root": root})
    document = read_cache(cache_path(repo)) if head else {}
    reusable = document.get("results", {}) if (document.get("head") == head
                                               and document.get("runner") == runner) else {}
    reusable = reusable if isinstance(reusable, dict) else {}
    results, digests, to_run = {}, {}, []
    for test in tests:
        digest = hashlib.sha256(contents[test].encode("utf-8", "replace")).hexdigest()
        digests[test] = digest
        entry = reusable.get(test) or {}
        if entry.get("sha256") == digest and entry.get("result"):
            results[test] = {"status": entry.get("status", "unmeasured"), "result": entry["result"]}
        elif os.environ.get(RUNNER_ENV):
            results[test] = {"status": "unmeasured", "result": "(not run: inside a test run)"}
        else:
            to_run.append(test)
    for test in to_run:
        results[test] = run_one(runner, os.path.join(root, test), timeout, root)
    for entry in results.values():
        entry.setdefault("tree", label)
    stored = dict(reusable)
    for test, entry in results.items():
        if entry.get("status") in ("ok", "failed"):
            stored[test] = {"status": entry["status"], "result": entry["result"],
                            "sha256": digests[test]}
    if head and stored:
        write_cache(cache_path(repo), {"head": head, "runner": runner, "measured_at": utc_now(),
                                       "results": dict(sorted(stored.items()))})
    return results


def subject_lines(subject):
    """The `# subject:` and `# coverage:` header lines - the report naming what it is a report on.

    Two lines, both taken from the dict `build()` assembles out of `subject_of` and `coverage_of`. A
    report without them says "5 tests OK" and leaves the reader to work out which tree those tests ran
    in - the half of friction item 146 this fix closes. `render(..., subject=None)` prints neither, so
    the call `tests/unit/test_packet_tests.py` still makes without a subject keeps its old bytes.
    """
    if subject is None:
        return []
    head = subject.get("head", "")
    notes = [note for note in (("pull request #%s" % subject["pull"]) if subject.get("pull") else "",
                               ("read from %s" % subject["source"]) if subject.get("source") else "")
             if note]
    if not head and not notes:
        notes.append("no meta.json and no --subject-head")
    subject_line = "# subject: %s%s" % (head or "unknown",
                                        " (%s)" % ", ".join(notes) if notes else "")
    word = subject.get("coverage", "unknown")
    why = subject.get("why") or "nothing here can say whether these results are the change under review"
    return [subject_line, "# coverage: %s (friction item 146): %s" % (word, why)]


def measured_lines(trees):
    """The `# measured:` header lines - one per tree the numbers were taken from (friction item 175).

    `# repo:`, `# head:` and `# subject:` name commits; they never told a reader which *directory* the
    runs happened in, which is the thing `tmp/review-163/tests.txt` got wrong and the thing a reviewer of
    a published tree needs in order to check it (`ls` it, run the file there). One line per tree, in the
    order the report trusts them, each naming the tree, its root, how many test files it contributed and
    where its measurements are cached. Nothing is printed when the caller renders without trees.
    """
    if not trees:
        return []
    return ["# measured: %s at %s (%d test file(s), cache %s)"
            % (tree_label(entry), entry["root"], len(entry["files"]), cache_path(entry["root"]))
            for entry in trees]


def provenance_lines(repo, head, runner, timeout, subject=None, trees=None):
    """The header lines that say what was measured, what it was measured *for*, and where.

    Friction item 140's other half. A result with no commit is a number anybody can contradict - PR
    141's reviewer read "8 passed / 9 subtests", measured it at the current head, got "10 passed / 18
    subtests", and spent the pass on the arithmetic - so the commit is printed even when git cannot
    name it, spelled `unknown`, because the reason for the number belongs beside it (friction item 33).

    Friction item 146 is the same defect one step on: PR #150's `tests.txt:6` printed `# head:
    59acba6e...` - the private checkout, `requirements-dev.txt` and all - for a pull request published
    at `96d5ed18...`, and a reader had nothing in the file to compare it against. The commit line is
    now followed by the subject line and the coverage verdict (`subject_lines`) before the runner line,
    so the two commits a packet can name are both in front of the reader who has to decide whether the
    results mean anything. `subject=None` is the older call and prints neither extra line; `trees=None`
    is the same older call and prints no `# measured:` line, so a caller that cannot say which trees it
    measured does not claim a tree it did not.
    """
    measured = measured_lines(trees)
    # The cache line used to name one cache - the `repo` checkout's - whatever trees the numbers came
    # from, so PR #183's report named `<repository>/var/cache/packet-tests.json`
    # above rows every one of which is cached in the published clone (friction item 175). With trees the
    # caches are the ones the `# measured:` lines above name; without them, name the one file.
    caches = "the cache(s) named by the # measured: line(s) above" if trees else cache_path(repo)
    if head:
        return (["# head: %s" % head]
                + subject_lines(subject)
                + measured
                + ["# run: %s, %ds per file, results cached in %s" % (runner, timeout, caches)])
    return (["# head: unknown (git could not read %s)" % repo]
            + subject_lines(subject)
            + measured
            + ["# run: %s, %ds per file, results not cached (no commit to key a measurement on)"
               % (runner, timeout)])


def row_for(test, entry):
    """One body row: `  <test file>  <what its run printed>  [<the tree that run came from>]`.

    The first two columns are friction item 140's shape - and the two spaces between them are the
    separator `tests/unit/test_packet_tests.py` splits on, so a test can assert the file list and the
    results separately. The third column is friction item 175's: the packet measured the private head and
    was read as a verdict on a published one, so a number now travels with the tree it was measured in -
    `Ran 10 tests / OK  [published 5e49e2632453]` for a file read from the pull request's own tree,
    `Ran 12 tests / OK  [private 8e34b4f6f357]` for one the export does not carry. An entry with no tree
    to name - the older `render(...)` call, a caller that passed no trees - prints the two columns it
    always had rather than inventing a label.
    """
    result, label = entry.get("result", ""), entry.get("tree", "")
    return "  %s  %s" % (test, "%s  [%s]" % (result, label) if label else result)


def render(rows, files, repo, tests_dir, source, results, head="", runner="", timeout=DEFAULT_TIMEOUT,
           subject=None, trees=None, cargo_note=""):
    """tests.txt as (text, counts): the rule at the top, then one section per changed path.

    The header repeats the command the prose used to ask a session to run, with the blanks filled in,
    so the file can be checked by running it - the standard `tests/unit/test_review_budget.py` holds
    itself to ("a wrong pattern exits 1 and says nothing"), now applied to the product instead of the
    prompt - and it names the commit and the interpreter the results were measured at, and the pull
    request they are supposed to be about (`provenance_lines`, friction items 140 and 146), before it
    states either set of numbers.

    Every row is `  <test file>  <what its run printed>  <which tree it was run from>` - `row_for`, and
    the third column is the one friction item 175 added - and a reviewer comparing a commit body's claim
    with the packet has to read both from the same line.

    The header also states the friction item 199 rule (`built_names`), for the reason the 196 line above
    it exists: a rule the file does not state is a rule nobody can check, and stating only the grep now
    under-describes the answer - the module reports names the command above cannot find. The friction
    item 204 rule is stated the same way, and `cargo_note` - printed only when a Rust path actually
    obliged a crate suite - names the cargo command, the target directory and the cache its number came
    from, because a number that cannot say which tool and which build produced it (friction item 118) is
    the second kind of answer this file exists to stop printing.
    """
    counts = counts_of(rows)
    measured = result_counts(results)
    # One grep per tree the lookup actually searched, and a count that says how many trees it is. The
    # single line used to pair `tests_dir` - one directory - with `len(files)`, the union over every
    # tree, so this packet printed "130 test_*.py file(s) under .../public-clone/tests" for a tree
    # holding 119 (its own `# measured:` lines say 119 and 130 two rows apart), and the grep could not
    # reproduce a row measured in the other tree (friction item 175, PR #183's review).
    searched_dirs = [entry["tests"] for entry in trees] if trees else [tests_dir]
    lines = [
        "# tests to run for the paths this pull request changes (friction item 125)",
        "# the rule (friction item 35): every test file that names a changed path, not the one the",
        "# change added - a fix inherits the tests of every file it touches, not only its own",
        "# a changed path that is itself a test file is its own test too (friction item 196: PR #182",
        "# changed tests/unit/test_container_php_constants.py and no file names it, so it went unrun)",
        "# the lookup is by file *name*, never by path: a test holds \"prs-needing-review.py\", not",
        "# \"bin/prs-needing-review.py\", so one path's answer is:",
    ]
    lines.extend("#   " + LOOKUP_COMMAND.format(name="<name>", tests_dir=one) for one in searched_dirs)
    lines.extend([
        "# a name a test only ever builds at runtime counts too (friction item 199: PR #184's",
        "# tests/unit/test_pingam_133146_routes.py opens app/arms/vuln.json as \"%s.json\" % arm, which",
        "# no grep can find, so the module reads the file's own strings and fills its templates)",
        "# a changed Rust path is tested by its crate's cargo test (friction item 204: PR #187 changed",
        "# gateway/src/classify.rs, whose tests live in that file, so no test_*.py can name its suite)",
    ])
    lines.append("# repo: %s" % repo)
    if cargo_note:
        lines.append(cargo_note)
    lines.extend(provenance_lines(repo, head, runner, timeout, subject, trees))
    lines.extend([
        "# paths looked up: %d (from %s)" % (counts["paths"], source),
        ("# test files searched: %d test_*.py file(s) across %d tree(s)"
         % (len(files), len(trees))) if trees else
        ("# test files searched: %d test_*.py file(s) under %s" % (len(files), tests_dir)),
        "# summary: %d test file(s) to run, %d of %d code path(s) with no test naming them"
        % (counts["test_files"], counts["code_without_test"], counts["code_paths"]),
        # One `ok` used to cover both kinds (friction item 206: `Ran 59 tests / OK (skipped=59)` counted
        # beside suites that ran), so the two numbers are printed even when one of them is zero.
        "# results: %d ok (executed), %d ok (all skipped), %d failed, %d unmeasured "
        "(friction item 140: what running them printed)"
        % (measured["ok_executed"], measured["ok_all_skipped"], measured["failed"],
           measured["unmeasured"]),
        "#",
    ])
    for path, found in rows:
        lines.append("== %s" % path)
        for test in found:
            lines.append(row_for(test, result_for(results, test)))
        if not found:
            lines.append("  (no test file names it)")
    return "\n".join(lines) + "\n", counts


def build(packet, repo, paths_file="", tests_dir="", python="", timeout=DEFAULT_TIMEOUT,
          subject_head="", cargo="", cargo_target=""):
    """(text, counts, results) for one packet - or one `--paths-file` - answered from the trees it reviews.

    Raises OSError for every case where there is no answer to write: a missing path list, one that names
    no paths, no tests tree at all, an unreadable list. The caller turns those into exit 2, which is the
    difference between "nothing names this file" and "I could not look" (friction item 33). Since
    friction item 175 the lookup is answered from the *pull request's* tree when this host has one and
    from the private checkout for whatever the export does not carry (`measured_trees`), not from the
    private checkout always - so "the tree the answer came from" is a fact the report carries per row
    rather than one a reviewer has to re-measure to discover.

    Everything the lookup names is then measured, once per tree (`measure`), which is the part friction
    item 140 asked for: the report used to name the files and stop, so a commit body's "8 passed / 9
    subtests" could be contradicted and confirmed from the same packet in the same breath.

    The report is then labelled with the object it is about (`subject_of`, `coverage_of` - friction item
    146) and with the trees it measured (`measured_lines` - friction item 175), because measured at a
    commit, measured *for* a pull request, and measured *in* a directory are three different facts and
    `tests.txt` used to print only the first one.

    A changed Rust path is answered with its crate's `cargo test` suite (`cargo_suites` - friction item
    204), measured through `measure_cargo`: it is listed on that path's row beside whatever `test_*.py`
    happens to contain the file's name, and because `.rs` is in `CODE_SUFFIXES` it can also satisfy the
    exit status. `cargo` and `cargo_target` are the `--cargo`/`--cargo-target` overrides; both default to
    what `bin/check.sh` uses.
    """
    if paths_file:
        paths, source = read_paths(paths_file), paths_file
    else:
        paths, source = paths_from(packet)
    if not paths:
        raise IOError("the path list %s names no paths" % source)
    subject = subject_of(packet, subject_head)
    trees = measured_trees(repo, subject, tests_dir)
    files, origins = merge_files(trees)
    if not files:
        raise IOError("no test_*.py files under %s" % trees[0]["tests"])
    rows = lookup(paths, files)
    suites = cargo_suites(paths, trees)
    suite_labels = {suite["label"] for suite in suites}
    for index, (path, found) in enumerate(rows):
        labels = sorted({suite["label"] for suite in suites if suite["path"] == path})
        if labels:
            rows[index] = (path, sorted(set(found) | set(labels)))
    runner = runner_for(repo, python)                      # the venv, whichever tree the tests live in
    head = head_of(repo)                                   # the label `# head:` has always printed
    wanted = sorted({entry for _, found in rows for entry in found if entry not in suite_labels})
    results = {}
    for entry in trees:
        subset = [test for test in wanted if origins.get(test) is entry]
        if subset:
            results.update(measure(subset, files, entry["root"], entry["tests"], runner, timeout,
                                   entry["head"], entry))
    cargo_runner, target = cargo_for(cargo), cargo_target_dir(cargo_target)
    for suite in suites:
        results[suite["label"]] = measure_cargo(suite, suite["tree"], suite["tree"]["root"],
                                                 cargo_runner, target, CARGO_TIMEOUT)
    cargo_note = ""
    if suites:
        caches = []
        for suite in suites:
            path = cargo_cache_path(suite["tree"]["root"])
            if path not in caches:
                caches.append(path)
        cargo_note = ("# cargo: %s test, target %s, %ds per crate, results cached in %s"
                      % (cargo_runner or "no cargo on PATH", target, CARGO_TIMEOUT, ", ".join(caches)))
    subject["coverage"], subject["why"] = coverage_of(subject, head, repo, trees)
    text, counts = render(rows, files, repo, trees[0]["tests"], source, results, head, runner, timeout,
                          subject, trees, cargo_note)
    return text, counts, results


def build_parser():
    """The command line: a packet (or a path list), a repo, a tests tree, a destination, a runner."""
    parser = argparse.ArgumentParser(
        description="Every test file that names a path a pull request changes, and what running them "
                    "printed (friction items 125 and 140)")
    parser.add_argument("--packet", default="", help="the review packet directory to read paths from")
    parser.add_argument("--paths-file", default="",
                        help="a path list to use instead of a packet's (files.json or files.txt shape)")
    parser.add_argument("--repo", default=repo_default(),
                        help="the checkout to ask (its .venv runs the tests, its var/cache holds the "
                             "measurements, and a published tree it needs is cached under there - "
                             "friction item 175)")
    parser.add_argument("--tests-dir", default="",
                        help="search only this tests tree, instead of the pull request's own tree plus "
                             "this checkout's (the default, friction item 175)")
    parser.add_argument("--subject-head", default="",
                        help="the published commit these results are about (friction item 146); default "
                             "<packet>/meta.json's head_sha, then its head")
    parser.add_argument("--out", default="",
                        help="file to write (default <packet>/tests.txt; - is stdout)")
    parser.add_argument("--python", default="",
                        help="the interpreter to run the listed tests with (default <repo>/.venv/bin/python,"
                             " then this script's own - the interpreter bin/check.sh uses)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="seconds one test file may take before it is recorded as timed out")
    parser.add_argument("--cargo", default="",
                        help="the cargo a Rust path's crate suite is run with (default $CARGO, then PATH)")
    parser.add_argument("--cargo-target", default="",
                        help="the CARGO_TARGET_DIR a crate suite is built in (default $CARGO_TARGET_DIR, "
                             "then bin/check.sh's shared target directory - its lock lives there too)")
    return parser


def exit_status(counts):
    """0 when every code path has a test, 1 when one of them does not - and nothing about the results.

    Only `.py`, `.sh`, `.bash` and `.rs` paths count here; the docstring's scope section says why, and
    `tests.txt` states the same numbers for every path, counted and uncounted, so nothing is hidden. A
    `.rs` path counts because its crate's `cargo test` (`cargo_suites` - friction item 204) is a suite the
    packet can list and run, and a Rust path no manifest covers stays counted as untested.

    Friction item 140 added results to the file and deliberately not to this function. The status has
    meant one question since friction item 125 - does a test exist - and `bin/check.sh` is the gate that
    decides whether a red test may ship; a packet product that also fails on a red test would be a
    second, weaker copy of that gate with its own exit codes to learn. Change it if the loop starts
    treating `tests.txt` as a gate rather than as a record, and do it by naming the new meaning (a
    fourth code, or `--strict`) rather than by quietly widening 1.
    """
    return EXIT_OK if counts["code_without_test"] == 0 else EXIT_UNTESTED


def main(argv=None):
    """CLI: answer the lookup, run what it names, write both answers, and exit 0/1/2."""
    args = build_parser().parse_args(argv)
    if not args.packet and not args.paths_file:
        sys.stderr.write("packet-tests: needs --packet DIR or --paths-file FILE\n")
        return EXIT_CANNOT_ANSWER
    if not args.out and not args.packet:
        sys.stderr.write("packet-tests: --out is required when there is no --packet to derive it from\n")
        return EXIT_CANNOT_ANSWER
    try:
        text, counts, results = build(args.packet, args.repo, args.paths_file, args.tests_dir,
                                      args.python, args.timeout, args.subject_head,
                                      args.cargo, args.cargo_target)
    except (OSError, ValueError) as error:
        sys.stderr.write("packet-tests: cannot answer: %s\n" % error)
        return EXIT_CANNOT_ANSWER
    if args.out == "-":
        sys.stdout.write(text)
    else:
        destination = args.out or os.path.join(args.packet, "tests.txt")
        try:
            with open(destination, "w") as handle:
                handle.write(text)
        except OSError as error:
            sys.stderr.write("packet-tests: cannot write %s: %s\n" % (destination, error))
            return EXIT_CANNOT_ANSWER
        measured = result_counts(results)
        # The same split the file's own `# results:` line makes (friction item 206), so a caller that
        # reads the exit line instead of the file cannot read an all-skipped suite as a passing one.
        print("packet-tests: wrote %s (%d path(s), %d test file(s), %d code path(s) with no test, "
              "%d test file(s) ok (%d executed, %d all skipped), %d failed, %d unmeasured)"
              % (destination, counts["paths"], counts["test_files"], counts["code_without_test"],
                 measured["ok"], measured["ok_executed"], measured["ok_all_skipped"],
                 measured["failed"], measured["unmeasured"]))
    return exit_status(counts)


if __name__ == "__main__":
    sys.exit(main())
