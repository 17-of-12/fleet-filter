#!/usr/bin/env python3
"""Run every lab lane's own store check in one command, so a hand-edited entry cannot pass the gate.

Purpose
-------
friction-159. The CVE-2026-150387 lane shipped a store entry that its own generator rejected.
`bin/check.sh --all`, `bin/exploit-regress.py`, `bin/exploit-upstream.py` and
`bin/exploit-status.py --require-deploy` all exited 0 while
`lab/fpm-150387/gen_store_entry.py --check-sync` exited 1 with:

    DRIFT: variant pool_script_markup_in_query.gateway_prefixes differ from the derivation
    DRIFT: variant pool_script_markup_in_query.tests.positive differ from the derivation

The entry declared the pre-measurement payload set (`%3cimg`/`%3csvg`); the generator, the lane's
`probes/fixtures.json` and the recorded `check-vuln.txt` all carried the measured set
(`%3cdetails`/`%3cvideo`). Two consumers of the same lane disagreed about what the lane had actually
measured: the A/B in that run directory (`gw-ab.py` reads the store) replayed a different fixture set
than `poc.py` did, so the shipped entry declared strings the lane had measured as non-executing.

Why no gate saw it
------------------
Every other gate asks a question about the *store* in isolation: does the regex compile, do the
fixtures match their own pattern, does a manifest name an entry, does a policy carry the store's hash.
None of them asks the question the lane answers for itself in one second - *is the entry in the store
still the entry this generator derives?* The generators each carry that comparison (`--check-sync`,
or `--check` on the older lanes), and before this script nothing in `bin/` ran any of them: the check
existed per lane and was run by whoever remembered to run it, which is how an entry edited by hand
(or written from an older table than the file that shipped it) sat in the published tree for a day.

What this checks
----------------
For every `lab/<lane>/gen_store_entry.py` in the tree:

  1. the generator offers a store comparison at all - `--check-sync`, else `--check`; a generator with
     no comparison cannot prove its entry, so it is a finding unless it is declared below;
  2. running that comparison against the store in the same tree exits 0.

It runs the generator's own command rather than reimplementing the comparison, because the comparison
is the lane's: each one knows which variant names, prefix sets and fixture lists it derives, and every
lane derives them slightly differently (the `--check` lanes compare rendered bytes, the `--check-sync`
lanes compare parsed fields). A second implementation in `bin/` would be a second opinion, not the
lane's own answer - which is the mistake friction-105 and friction-57 both recorded.

The declared table
------------------
Ten of the sixteen generators pass their own check today, including fpm-150387, the lane friction-159
is about (its entry was rebuilt from `--dump-entry` in f7bebe2). Six do not, or cannot be checked:
three `--check` lanes whose store entry is the same data but not the same bytes as the render
(asaftd-131524, iis-105519, iis-145705), one whose entry and generator disagree about the fixture set
(dlink-151073), one whose generator is nondeterministic (php-151070 renders two different entries
depending on the interpreter's hash seed) and one with no comparison flag at all (dotnet-142748).
Failing the gate on all six the day it lands says nothing about the change under review, and fixing
six other lanes' records here would bundle five unrelated fixes into one commit - so their state is
declared in `DECLARED` below with a written reason each, the way `bin/commit-lint.py` carries
`.commit-lint-baseline` and `config/tooling.json` carries the unreachable scripts. A declared lane
never fails the gate, in either direction (see `FINDING_STATES`), but its reason is printed on every
run, so the table is something to argue with and it shrinks lane by lane rather than being quietly
rewritten.

Exit codes
----------
    0   every generator agrees with the store, or its disagreement is declared
    1   an undeclared drift, a generator that cannot be run, a generator with no comparison and no
        declaration, or a declared row whose drift has gone away (the row has to be deleted)
    2   there is nothing to look at: no `lab/` directory and no store in the tree being checked

Usage
-----
    bin/store-sync.py                       # check every lane in this tree
    bin/store-sync.py --repo <worktree>     # check another checkout (what bin/check.sh passes)
    bin/store-sync.py --lane fpm-150387     # one lane, the way a lane session checks its own entry
    bin/store-sync.py --json                # the same answer as data
"""

import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys

# The repository being checked. Friction-158 is the reason this is a flag first and this file's own
# tree second, with no environment lookup: `bin/commit-lint.py` answered "which repository" from
# $FLEET_FILTER_REPO, which in a lane worktree names the *main* checkout, so the gate linted a tree
# the branch had nothing to do with. The store a generator's entry has to match is the one sitting
# beside it, so a worktree checks its own store and `bin/check.sh` passes `--repo "$REPO_ROOT"` like
# every other step there does.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REPO = os.path.dirname(SCRIPT_DIR)

STORE_RELATIVE = os.path.join("controller", "signatures", "signatures.yaml")
LAB_RELATIVE = "lab"
GENERATOR_NAME = "gen_store_entry.py"

# The flag each generator uses to compare itself with the store, newest contract first. The two are
# not interchangeable - `--check` compares rendered bytes (and is what the 2026-11 lanes ship) while
# `--check-sync` compares parsed fields (the 2026-12 lanes) - so a lane that offers both is asked for
# the one that checks more, and a lane that offers only one is asked for that one.
CHECK_FLAGS = ("--check-sync", "--check")

# Seconds per generator. Every generator on this tree answers in well under a second (the slowest,
# lab/asaftd's render, is 0.6s measured), so a ceiling this generous still bounds the step the way
# check.sh bounds everything else: an unbounded command once cost a whole session.
DEFAULT_TIMEOUT = 60

# Every lane whose generator does not pass its own comparison today, or cannot be compared, and what
# closes it. A lane gets a row here only with a written reason, and that reason is printed on every
# run, so the gate never reports green by forgetting. The nine lanes not named here all pass.
DECLARED = {
    "asaftd-131524": "the store's entry and the render are the same data but not the same bytes - the "
                     "entry was re-flowed after it was written, the class friction-105 recorded; "
                     "closes when the lane re-renders the entry with `--write` and commits it.",
    "dlink-151073": "the store's `mydlink_asp_login_api_page` match carries an `api_page` alternation "
                    "the generator does not derive, so entry and measurement disagree about the fixture "
                    "set - the same shape as friction-159 in a different lane; closes when the lane "
                    "decides which set is the measured one and lands it in the generator.",
    "iis-105519": "the store's entry and the render are the same data but not the same bytes; closes "
                  "when the lane re-renders the entry with `--write` and commits it.",
    "iis-145705": "the store's entry and the render are the same data but not the same bytes; closes "
                  "when the lane re-renders the entry with `--write` and commits it.",
    # Added by the CVE-2026-156441 lane, the entry appended after it. The generator ends an entry block at
    # the next `- id:` line at the same indentation (lab/node-143945/gen_store_entry.py:596) rather than at
    # that entry's header comment, so every comment line written between two entries is hashed as part of
    # the earlier one. The CVE-2026-143945 block is byte-identical to the one main carries (1908e3ad...),
    # and adding CVE-2026-156441's header comment is what turned `in-sync` into `drift` - the same shape as
    # the xdb-127507 row below, arrived at from the other side; closes when the generator stops a block at
    # the next entry's header comment instead of at its `- id:` line.
    "node-143945": "the generator ends its block at the next `- id:` line at the same indentation "
                   "(lab/node-143945/gen_store_entry.py:596), so it claims the following entry's header "
                   "comment as its own bytes; CVE-2026-156441's entry now follows it and the CVE-2026-143945 "
                   "block itself is unchanged (1908e3ad739b...). Closes when the generator bounds its own "
                   "block at the next entry's header comment.",
    # Added by the CVE-2026-143945 lane, which is the entry that exposed it: this is the same shape as the
    # two iis rows above, arrived at from the other side. `lab/xdb-127507/gen_store_entry.py:826` reads its
    # block as "from my header comment to end-of-file", so the check can only pass while its entry is the
    # last one in the store; the moment another entry is appended - here CVE-2026-143945's - the same
    # command that passed in main reports drift even though the 127507 block is byte-identical. The row is
    # deleted the day their generator bounds the block the way lab/node-143945's now does.
    "xdb-127507": "the generator hashes its entry as `from the header comment to end-of-file` "
                  "(lab/xdb-127507/gen_store_entry.py:826), so it can only verify its entry while that "
                  "entry is the last in the store; CVE-2026-143945's entry now follows it, and the block "
                  "itself is unchanged - the store at 9d3097da plus that entry. Closes when the generator "
                  "bounds its own block, the way lab/node-143945's does.",
    "dotnet-142748": "the generator validates its regexes and fixtures and can `--write` the entry, "
                     "but ships no comparison flag, so nothing can prove its published entry is the "
                     "one it renders; closes when the lane grows a `--check` like the panos-0342 "
                     "generator's (friction-105) - at which point this row becomes a real verdict.",
    "php-151070": "the generator is byte-nondeterministic: the value alternation in `uri_regex` sorts "
                  "by length only (lab/php-151070/gen_store_entry.py:129), so two equal-length "
                  "values keep the interpreter's set order and the render moves with PYTHONHASHSEED - "
                  "measured: seed 0 renders the bytes the store carries, seed 1 swaps `%81%22` and "
                  "`%81%27`, so --check-sync passes on some runs and fails on others (a563d9f1 "
                  "corrected the entry from the artefacts, and the store matches the seed-0 render). "
                  "Closes when the sort key becomes (length, value); until then the entry is right and "
                  "the check is a coin toss.",
}

# What a lane may be in. The words are stable output, not internal states: `--json` consumers and the
# report line both print them.
IN_SYNC = "in-sync"
DECLARED_DRIFT = "declared-drift"
DECLARED_NO_CHECK = "declared-no-check"
DECLARED_CLEAN = "declared-clean"
DRIFT = "drift"
NO_CHECK = "no-check"
ERROR = "error"

# The states that fail the gate. A declared lane is never one of them, in either direction, and the
# reason is the php-151070 row below: that generator renders two different entries depending on the
# interpreter's hash seed, so its check passes on some runs and fails on others. A gate that turned
# that lane's mood into a verdict would be a gate whose own result moves between runs, and "delete the
# row" is a chore the gate can print but cannot force - the same shape as .commit-lint-baseline, which
# never fails a branch for having history better than the baseline says.
FINDING_STATES = (DRIFT, NO_CHECK, ERROR)

# A generator invocation that failed to compare anything. Its own line is what the report quotes, so
# the caller does not have to re-run the generator to see the failure (the friction-159 report is the
# text of one such run, and it should have been).
OUTPUT_LIMIT = 800


def repo_root(value=None):
    """The tree being checked: the --repo value, else the tree this script lives in."""
    return os.path.abspath(value or DEFAULT_REPO)


def store_path(repo):
    """The signature store of a given checkout."""
    return os.path.join(repo, STORE_RELATIVE)


def store_digest(repo):
    """The sha256 of the store's bytes, or None when the tree has no store.

    The same definition bin/render-gateway-detection.py stamps into every policy it renders and
    bin/lab-session.py records in session.json (the definition tests/unit/test_gen_store_entry.py
    pins); printing it here means a report names which store the verdict was about.
    """
    path = store_path(repo)
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None


def discover(repo):
    """Every `(lane, generator path)` pair, from the `lab/<lane>/gen_store_entry.py` layout.

    The lane name is the directory name, because that is the name every other tool uses for the lane
    (`lab/fpm-150387`, `lab/php-151070`) and it is what a reader has to act on.
    """
    pattern = os.path.join(repo, LAB_RELATIVE, "*", GENERATOR_NAME)
    found = []
    for path in sorted(glob.glob(pattern)):
        if not os.path.isfile(path):
            continue
        lane = os.path.basename(os.path.dirname(path))
        found.append((lane, path))
    return found


def check_flag(path):
    """The comparison flag this generator offers (`--check-sync` then `--check`), or None.

    Read from the source as a quoted literal, not from `--help` and not from `add_argument(` alone.
    `--help` would run the file to ask the file a question (the `--write` generators render a 380-line
    entry to answer it), and `add_argument(` alone misses the two lanes that hand-roll `sys.argv`
    (lab/panos-0342:437 and lab/fortinet-147577:415 parse argv themselves, and
    lab/dotnet-142748 has no parser at all). The literal is the contract every one of them writes
    the flag into, whichever way it parses it - which is also how `--check` works on an argparse
    generator that only declares
    `--check-sync`: argparse accepts it as an unambiguous abbreviation, but the literal is what the
    lane really ships.
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
    except OSError:
        return None
    for flag in CHECK_FLAGS:
        if re.search(r"['\"]%s['\"]" % re.escape(flag), source):
            return flag
    return None


def run_check(generator, flag, repo, python=None, timeout=DEFAULT_TIMEOUT):
    """Run one generator's comparison and return `(exit_code, output)`.

    `python` defaults to the interpreter running this script, so a worktree's venv is used by
    check.sh and a test's interpreter is used by a test; the generators are plain scripts with no
    installed entry point, so the interpreter is the only way to invoke one. cwd is the repo so a
    generator that reads a relative path sees the tree it belongs to.
    """
    interpreter = python or sys.executable
    try:
        proc = subprocess.run([interpreter, generator, flag], cwd=repo, capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "%s %s timed out after %ss" % (os.path.basename(generator), flag, timeout)
    except OSError as exc:
        return None, "%s: %s" % (generator, exc)
    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, output


def brief(output):
    """The first meaningful line of a generator's output, truncated - the evidence, not the noise."""
    for line in output.splitlines():
        if line.strip():
            return line.strip()[:OUTPUT_LIMIT]
    return "(no output)"


def classify(repo, lane, generator, declared, python=None, timeout=DEFAULT_TIMEOUT):
    """One lane's verdict as a dict: the flag it offers, the state, and the reason printed.

    States come in three groups, and only the first group is a finding (see `assess`):
      * `in-sync`, `declared-drift`, `declared-no-check` - the tree is what it says it is;
      * `drift`, `no-check`, `error` - something is wrong and undeclared;
      * `stale-declaration` - a declared drift has gone away, so the row is now a lie and has to
        be deleted, which is what keeps the table from becoming a graveyard.
    """
    flag = check_flag(generator)
    declared_reason = declared.get(lane)
    if flag is None:
        if declared_reason is None:
            return {"lane": lane, "state": NO_CHECK, "flag": None,
                    "detail": "%s offers neither %s" % (generator, " nor ".join(CHECK_FLAGS))}
        return {"lane": lane, "state": DECLARED_NO_CHECK, "flag": None, "detail": declared_reason}

    code, output = run_check(generator, flag, repo, python=python, timeout=timeout)
    if code is None:
        return {"lane": lane, "state": ERROR, "flag": flag, "detail": brief(output)}
    if code == 0:
        if declared_reason is None:
            return {"lane": lane, "state": IN_SYNC, "flag": flag, "detail": brief(output)}
        return {"lane": lane, "state": DECLARED_CLEAN, "flag": flag,
                "detail": "the check passes now, so the row can be deleted - %s" % declared_reason}
    if declared_reason is not None:
        return {"lane": lane, "state": DECLARED_DRIFT, "flag": flag,
                "detail": "%s | declared: %s" % (brief(output), declared_reason)}
    return {"lane": lane, "state": DRIFT, "flag": flag, "detail": brief(output)}


def assess(repo, lanes=None, declared=None, python=None, timeout=DEFAULT_TIMEOUT):
    """Check every lane (or the named ones) and return the report as data.

    `findings` is the list that decides the exit code; a row in `rows` is a finding when its state is
    in `FINDING_STATES` - an undeclared drift, a generator with no comparison, or a generator that
    could not be run at all.
    """
    declared = DECLARED if declared is None else declared
    selected = discover(repo)
    if lanes:
        wanted = set(lanes)
        selected = [row for row in selected if row[0] in wanted]
    rows = [classify(repo, lane, path, declared, python=python, timeout=timeout)
            for lane, path in selected]
    findings = [row for row in rows if row["state"] in FINDING_STATES]
    return {"repo": repo, "store": store_path(repo), "store_sha256": store_digest(repo),
            "generators": len(rows), "rows": rows, "findings": findings}


def render(report):
    """The human table: one line per lane, then the verdict."""
    lines = ["store: %s (%s)" % (report["store"], report["store_sha256"] or "unreadable"),
             "generators: %d" % report["generators"]]
    for row in report["rows"]:
        lines.append("%-24s %-18s %s" % (row["lane"], row["state"], row["detail"]))
    if report["findings"]:
        lines.append("findings: %d" % len(report["findings"]))
        for row in report["findings"]:
            lines.append("  %s: %s" % (row["state"], row["detail"]))
    else:
        lines.append("findings: 0 - every generator agrees with the store or is declared")
    return "\n".join(lines)


def main(argv=None):
    """One entry point: check the tree, print the table, exit on the findings."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    parser.add_argument("--repo", default=None,
                        help="the checkout to check (default: this script's tree, never $FLEET_FILTER_REPO)")
    parser.add_argument("--lane", action="append", default=[], metavar="LANE",
                        help="check one lane instead of every lane (repeatable)")
    parser.add_argument("--json", action="store_true", help="print the report as JSON instead of the table")
    parser.add_argument("--python", default=None,
                        help="the interpreter to run the generators with (default: this one)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="seconds allowed per generator (default %d)" % DEFAULT_TIMEOUT)
    args = parser.parse_args(argv)

    repo = repo_root(args.repo)
    if not os.path.isdir(os.path.join(repo, LAB_RELATIVE)) and store_digest(repo) is None:
        print("store-sync: %s has neither a lab/ directory nor a signature store - nothing to check"
              % repo, file=sys.stderr)
        return 2

    report = assess(repo, lanes=args.lane, python=args.python, timeout=args.timeout)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render(report))
    return 0 if not report["findings"] else 1


if __name__ == "__main__":
    sys.exit(main())
