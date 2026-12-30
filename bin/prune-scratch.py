#!/usr/bin/env python3
"""Report, and optionally apply, retention for the repository's scratch directory (`tmp/`).

Purpose
-------
`tmp/` is where everything here puts a temporary: `bin/review-packet.sh` builds a packet in
`tmp/review-N`, `bin/publish-if-drift.sh:59` exports through `mktemp -d "$REPO/tmp/export.XXXXXX"`, and
every test suite that needs a writable directory uses `$FLEET_FILTER_TMP` or `<repo>/tmp` because `/tmp`
on this host is a quota-limited tmpfs (`bin/check.sh:252`, `bin/publish-policies.py:53`). Nothing has
ever swept the result. Friction-131 is what that costs: a session measured 11,214 unreaped entries in
the shared checkout's `tmp/`, so listing it overflowed the 50 KB tool-output limit and the one entry the
review needed - `tmp/review-139` - arrived buried at the end, and the same directory had to be read
twice. Friction-64 is the same defect narrowed to one product (`review-packet.sh` reused a stale
packet; its own test says why that is wrong: "a stale one reads as a packet for whatever pull request
is next"). This file is the whole directory. It is also the answer to the same shape one layer over:
`bin/prune-build-host.py` owns container-image retention, `bin/webtree-quarantine.py` owns stale
worktrees, and nothing owned `tmp/`.

The rule: remove what this project created, and nothing else
------------------------------------------------------------
Borrowed from `bin/prune-build-host.py`'s `OWNED_REPOS`: a reaper may only remove what it can name, and
"unrecognised" is an answer, not an omission. Here that is one table of the name prefixes this
repository's code writes (`SCRATCH_PREFIXES`, one writer cited per row, and
`tests/unit/test_prune_scratch.py` re-derives the set from the sources so a new writer cannot leave
scratch the reaper cannot name) plus two further categories, each with its own age floor:

  scratch   48 hours  mktemp/tempfile output: `tmp003wrkc9`, `check-lock-00hc0ys9`
                      (tests/unit/test_check_selectors.py:329), `ff-export-4n4c76jv`
                      (tests/unit/test_export_policy.py), `worktree-lifecycle-0hkjb4x4`
                      (tests/unit/test_worktree_lifecycle.py:63). `mktemp -d` produces a
                      6-character `[A-Za-z0-9]` tail and Python's `tempfile` produces an
                      8-character `[A-Za-z0-9_]` tail, and those two widths are the rule - a name that
                      does not end in one of them was typed by hand and is not this tool's to delete.
                      The floor itself is documented at `SCRATCH_MIN_AGE_DAYS`, with the alternatives it
                      was chosen over.
  record    30 days   what a run produced and left behind: a `review-139` packet, a `check-all-91.log`,
                      a `token-pr120.txt`, a `.gh-token-126` from before `bin/token-file.sh` became the
                      one resolver, a `release8.diff`. A month rather than the scratch floor because a
                      packet is not always rebuildable - friction-60: a pull request over 300 files
                      fails its diff fetch outright, so on that pull request the packet on disk *is* the
                      only copy of the diff. `bin/review-packet.sh` owns packets (friction-64's reuse rule); this
                      tool only stops them fossilising.
  protected never     `$FLEET_FILTER_CLONE` (`tmp/public-clone`), `tmp/worktrees`, `tmp/lanes`,
                      `tmp/run`, `tmp/worker-logs`, `tmp/gh-pages`, `__pycache__`, `.venv` - the
                      directories other tools keep open. `PROTECTED`, one citation each, checked before
                      every pattern so a future pattern cannot catch one by accident.
  unknown   never     everything else: reported by count with examples, never removed. If this file
                      cannot attribute a name to a writer, a session decides, not a sweep.

Why age, and not "is anybody using it"
-------------------------------------
`bin/dispatch.py` prunes its own state (`prune_passes`) while holding the checkout lease, so it knows no
lane is running. A timer running this script holds no lease, so mtime is the only honest signal that a
scratch entry is finished with; every category carries a floor and nothing younger is touched. That is
what makes scheduling `--apply` safe.

Dry run is the default and `--apply` is required to remove anything, matching
`bin/prune-build-host.py` and `bin/webtree-quarantine.py`, so a manual start - or a timer firing before
anybody read the plan - changes nothing.

Ownership: what `--apply` does with an entry that is not its to remove
----------------------------------------------------------------------
`tmp/` is shared, and not everything in it belongs to the user the timer runs as. Friction-133 is twelve
entries - `tmp/tmpjbinouwg` and eleven siblings, `drwx------ root` directories a suite left behind when it
was run as root on 2026-12-06, sitting in a `tmp/` owned by `operator`. `shutil.rmtree` cannot open a
`0700` root-owned directory as `operator`, so each of the twelve failed with `[Errno 13] Permission
denied`, and the first version of this tool filed them as removal failures: 5,512 removals, twelve errors,
exit 1, forever, from `systemd/fleet-filter-scratch-prune.service`, which runs as `User=operator`. A
failure that can never stop happening is the noise that makes the next session stop reading the timer's
output, so the two cases are now separate:

  * `EACCES`/`EPERM` on an entry whose uid is not the caller's -> `unremovable`: reported with the errno
    and the owner's uid, and the run still exits 0. The entry is named so a session can decide to chown or
    remove it with sudo; the reaper does not decide that on their behalf, and running the whole timer as
    root - the other way out - would delete with more privilege than a `tmp/` sweep needs, against the
    `fleet-filter-friction.service` (`User=operator`) precedent.
  * every other failure (a busy mount, a read-only filesystem, an entry that vanished mid-sweep), and any
    permission error on an entry the caller *does* own -> `errors`, exit 1: the tool broke, the tool says so.

Modes that stop `rmtree` but not the filesystem
----------------------------------------------
The second bullet assumed a permission error on one's own entry could only mean the tool broke, and the
2026-12-26 run proved otherwise: `tmp/tmp05y89eq0` and nine siblings came off as
`[Errno 13] Permission denied: '.../clone/tmp/tmp03o6g4vg'`, a *nested* directory owned by
`operator` at mode `0200` - written but never listable - which `shutil.rmtree` cannot walk into even
though POSIX deletes a directory with the *parent's* write and execute bits and never consults the
directory's own. `remove_tree` is the answer: on `EACCES` it chmods the path (the one syscall that
succeeds exactly when the caller owns it, so a foreign entry still raises and still lands in
`unremovable`) and looks again, instead of reporting a removal it never actually tried. Ten entries the
caller owned and could have deleted are now removed rather than filed as failures, and the run keeps its 0.

Output budget
-------------
The complaint this tool answers is a listing too big to read, so the report refuses to recreate one:
every category prints a count plus at most `--max-examples` names (4 by default). `--max-examples 0`
prints counts alone; `--json` gives the full list to a caller that wants names.

Usage
-----
    bin/prune-scratch.py                                  # report what would go ($REPO/tmp)
    bin/prune-scratch.py --apply                          # remove it
    bin/prune-scratch.py --dir tmp/public-clone --force   # any other directory, explicitly
    bin/prune-scratch.py --min-age-days 3                 # override the scratch floor
    bin/prune-scratch.py --json                           # machine-readable plan

Exit codes: 0 the plan was produced (with `--apply`: and nothing the caller was responsible for failed),
1 a removal failed on an entry the invoking user owns, 2 the directory could not be looked at (missing,
or not a scratch directory without `--force`) - the same "could not look is not a pass" rule as
`friction-33`. An entry owned by somebody else is reported in `unremovable` and does not make the run
fail (friction-133, above).

Stdlib-only and Python 3.6+ so it runs on any host's interpreter, matching the other bin/ tools.
"""

import argparse
import errno
import json
import os
import re
import sys
import time

DEFAULT_MAX_EXAMPLES = 4
# 48 hours, and the reasoning is the whole conservative call (friction-131's policy half):
#   * nothing live can be holding it - the longest session this loop runs is four hours
#     (FLEET_FILTER_DISPATCH_TIMEOUT=14400, bin/dispatch.py), so 48 h is twelve times the longest
#     possible holder, and a scratch entry younger than that is the one class this tool could break;
#   * it is short enough to fix the reported symptom. Measured on the shared checkout the day the item
#     was filed: 2,916 scratch entries were 0 days old and 2,422 were 1 day old, so a week's floor
#     would have left 9,700 of the 11,448 entries in place and `ls tmp` would still have overflowed the
#     output limit that the item is about. Two days leaves roughly a day's worth of leaks standing.
#   * chosen over the 24 h floor bin/prune-build-host.py uses for images because the stages of one work
#     item here read each other's files for longer than a day (stage 1's packet is read by stage 3), and
#     a sweep that is wrong at 24 h is wrong about more than one that is wrong at 48 h.
# What would change the call: per-test cleanup in the suites that leak the scratch in the first place
# (then 24 h is enough), or any session ceiling above two days (then this floor has to grow with it).
SCRATCH_MIN_AGE_DAYS = 2
RECORD_MIN_AGE_DAYS = 30

# (prefix, writer) for every name this repository's code can create in a scratch directory. The prefix
# is written exactly as the producer writes it, including its separator, because the shape of the
# separator is what distinguishes `mktemp "export.XXXXXX"` from a hand-named `export-pr8`.
# tests/unit/test_prune_scratch.py reads the sources and fails if a prefix appears in the code that is
# not declared here, which is the half that stops this table rotting.
SCRATCH_PREFIXES = (
    # The anonymous form: `mktemp`/`mktemp -d` and `tempfile.mkdtemp()` called with no template -
    # bin/review-packet.sh:274, bin/policy-fetch.sh:67, tests/unit/test_packet_tests.py:59. It is the
    # bulk of the 11,214 entries friction-131 counted (10,058 of them).
    ("tmp", "bin/review-packet.sh:274, bin/policy-fetch.sh:67, tests/unit/test_packet_tests.py:59"),
    ("export", 'bin/publish-if-drift.sh:59, bin/publish-public.sh:160 (`mktemp -d ".../export.XXXXXX")'),
    ("rehearse", "bin/rehearse-failures.sh:32"),
    ("fleet-filter-apache-build", "bin/build-container-apache.sh:55"),
    (".webtree-report", "bin/webtree-scan-host.sh:113"),
    ("check-lock", "tests/unit/test_check_selectors.py:329"),
    ("check-lint", "tests/unit/test_check_selectors.py"),
    ("check-selectors", "tests/unit/test_check_selectors.py"),
    ("check-venv-guidance", "tests/unit/test_check_venv_guidance.py"),
    ("worktree-lifecycle", "tests/unit/test_worktree_lifecycle.py:63"),
    ("at-ingest", "tests/unit/test_ingest.py:116"),
    ("at-spool", "tests/unit/test_spool.py"),
    ("cert-deploy-test", "tests/unit/test_gateway_cert_deploy.py"),
    ("coherence-fixture", "tests/unit/test_coherence.py"),
    ("commit-lint-scratch", "tests/unit/test_commit_lint.py"),
    ("commit-lint-counts", "tests/unit/test_commit_lint.py"),
    ("commit-lint-depth1", "tests/unit/test_commit_lint.py"),
    ("commit-lint-empty", "tests/unit/test_commit_lint.py"),
    ("commit-lint-merge", "tests/unit/test_commit_lint.py"),
    ("commit-lint-report", "tests/unit/test_commit_lint.py"),
    ("commit-lint-rules", "tests/unit/test_commit_lint.py"),
    ("ff-doc-links", "tests/unit/test_check_doc_links.py:88"),
    ("ff-export", "tests/unit/test_export_policy.py"),
    ("ff-source", "tests/unit/test_export_policy.py"),
    ("ff-manifest", "tests/unit/test_export_policy.py"),
    ("ff-istext", "tests/unit/test_export_policy.py"),
    ("ff-stamp", "tests/unit/test_export_policy.py"),
    ("ff-store-comments", "tests/unit/test_exploit_upstream.py"),
    ("publish-policies", "tests/unit/test_publish_policies.py"),
    ("webtree-scan-host", "tests/unit/test_webtree_scan_host.py"),
    # friction-205's provenance cases stage a moved store, a rendered tree and a tampered artefact in
    # TemporaryDirectory prefixes of their own; the friction-213 gate (test_prune_scratch.py re-derives
    # every prefix the sources write and fails on one the reaper cannot name) is what they were missing.
    ("ff-f205-store", "tests/unit/test_pingam_133146_routes.py:273"),
    ("ff-f205-stage", "tests/unit/test_pingam_133146_routes.py:310"),
    ("ff-f205-tamper", "tests/unit/test_pingam_133146_routes.py:365"),
    ("fleet-filter-preflight", "tests/unit/test_pi_preflight.py"),
    ("gh-token", "bin/gh-token, tests/unit/test_gh_token_broker.py"),
    ("gw-ab-test", "tests/unit/test_gw_ab.py"),
    ("gw-ab-silent", "tests/unit/test_gw_ab.py"),
    ("gw-ab-sha", "tests/unit/test_gw_ab.py"),
    ("journal-equivalence", "tests/unit/test_journal_equivalence.py"),
    ("goals-test", "tests/unit/test_goals.py"),
    ("unstick-test", "tests/unit/test_unstick.py"),
    ("ops-watch-gateway-test", "tests/unit/test_ops_watch_gateway.py"),
    ("ops-watch-binary", "tests/unit/test_ops_watch_gateway.py"),
    ("ops-watch-binary-records", "tests/unit/test_ops_watch_gateway.py"),
    ("ops-watch-flat", "tests/unit/test_ops_watch_gateway.py"),
    ("pt-app-test-junk", "tests/unit/test_app.py"),
    ("pt-render-gw", "tests/unit/test_render_gateway_detection.py"),
    ("pt-gw-test", "gateway/src/classify.rs:666 (`pt-gw-test-<n>-<n>-<n>.map`)"),
    ("pt-sync-cache", "tests/unit/test_sync.py"),
    ("pt-sync-cont", "tests/unit/test_sync.py"),
    ("pt-sync-quarantine", "tests/unit/test_sync.py"),
    ("pt-sync-state", "tests/unit/test_sync.py"),
    ("pt-sync-webtree", "tests/unit/test_sync.py"),
    ("test-modules", "tests/unit/test_test_modules_import.py"),
    ("store-sync", "tests/unit/test_store_sync.py"),
    # Two names left by hand-run investigations (tmp/driftrepro.L9J2OY, tmp/friction101.NBzqP4). They
    # are listed rather than left `unknown` because `mktemp -d --suffix` is exactly what produced them:
    # an investigation that ran the tooling by hand, which is the class friction-131 is about.
    ("prune-scratch-fixture", "tests/unit/test_prune_scratch.py"),
    ("driftrepro", "a hand-run of the drift repro (seen in tmp/ as `driftrepro.L9J2OY`)"),
    ("friction101", "the friction-101 investigation's scratch (`friction101.NBzqP4`)"),
)

# A packet directory - `review-139`, `review-19b` - written by `bin/review-packet.sh --out tmp/review-N`.
# Matched before the scratch patterns so a packet is never aged out on the 48-hour rule: see the
# friction-60 caveat in the docstring.
PACKET_DIR = re.compile(r"^review-[0-9]+[a-z]?$")

# Extensions of the things runs capture into `tmp/` (gate logs, fetched pull-request bodies, rendered
# diffs, commit-message drafts, A/B maps). A file with an extension nobody here writes (a stashed
# `wp-db.sql`) is `unknown` and stays.
CAPTURE_SUFFIXES = (".log", ".err", ".out", ".diff", ".msg", ".map", ".txt", ".json", ".md")

# Token files from before `bin/token-file.sh` became the one resolver ("the answer is
# $FLEET_FILTER_STATE/installation-token"). `bin/github-token.py:38` records the old behaviour -
# "minted a throwaway tmp/.gh-token-N file" - and nothing reads the copies left here, so they are
# records at 30 days rather than `unknown` forever.
LEGACY_TOKEN = re.compile(r"^(?:\.?\w*[-.])?token[._-][A-Za-z0-9_.\-]+$")

# Directories that are never scratch, whatever their age, each with the tool that keeps it open. Checked
# before every pattern: the cost of a pattern that accidentally matches one of these is a lost 100 MB
# clone or a lane's worktree, and a name list is cheaper to keep correct than a regex that has to be.
PROTECTED = (
    # $FLEET_FILTER_CLONE: the persistent clone of the public repository - bin/publish-if-drift.sh
    # publishes from it and bin/review-packet.sh reads published blobs out of it (friction-4).
    "public-clone",
    # The clone bin/recut-pr.py works in.
    "recut-clone",
    # git worktrees that lanes hold leases on: tmp/worktrees/<CVE>, tmp/lanes/<lane>.
    "worktrees",
    "lanes",
    # Locks and per-run files: tmp/run/pr-review.lock (bin/pr-review-worker.sh:36).
    "run",
    # The log directory the workers write into (bin/pr-review-worker.sh:190, bin/friction-worker.sh).
    "worker-logs",
    # GitHub Pages output and its staging copy: re-deployed, not rebuilt.
    "gh-pages",
    "pages-work",
    # The Python bytecode cache, the shared venv symlink (.gitignore:3-4), any repository inside.
    "__pycache__",
    ".venv",
    ".git",
)

# The two widths `mktemp` (6, [A-Za-z0-9]) and Python's `tempfile` (8, [A-Za-z0-9_]) put after a
# template, and the optional extension `tempfile.NamedTemporaryFile(delete=False, suffix=...)` adds.
TAILS = r"(?:[A-Za-z0-9]{6}|[A-Za-z0-9_]{8})(?:\.[A-Za-z0-9]{1,5})?"


def scratch_stem(prefix):
    """Normalise a written prefix to the stem the tool stores: `check-lock-` -> `check-lock`.

    The producers spell the same scratch two ways - `mktemp "x.XXXXXX"` and `tempfile.mkdtemp(prefix="x-")`
    - so the separator is not part of the identity. The test that re-derives the table from the sources
    uses this function too, which is what keeps the two definitions from drifting apart.
    """
    return re.sub(r"[-.]+$", "", prefix)


def scratch_pattern(prefix):
    """Compile the regex for one declared prefix: the prefix, its separator, and an mktemp tail.

    The prefix is stored exactly as the producer writes it, so the trailing separator (`check-lock-`,
    `ops-watch-flat.`) is folded out with `scratch_stem` and re-accepted as either `-` or `.`: `tmp` is
    written with no separator at all (`tmp003wrkc9`). The tail is what has to be there, which is the
    difference between `export.vlwbrv83` (scratch) and `export-pr8` (typed by hand).
    """
    return re.compile(r"^%s[.-]?%s$" % (re.escape(scratch_stem(prefix)), TAILS))


SCRATCH_REGEXES = tuple((prefix, scratch_pattern(prefix)) for prefix, _ in SCRATCH_PREFIXES)


def writers():
    """{prefix: writer} - the table, for callers and tests that want the attribution."""
    return dict(SCRATCH_PREFIXES)


def classify(name, is_dir):
    """(category, reason) for one entry name in a scratch directory.

    Order is the safety order: `protected` beats every pattern, a packet beats the scratch rule it would
    otherwise match (`review-check-20261212`), and an unmatched name is `unknown`, which nothing removes.
    """
    if name in PROTECTED:
        return "protected", "named working area (PROTECTED)"
    if is_dir and PACKET_DIR.match(name):
        return "record", "review packet written by bin/review-packet.sh (friction-64)"
    if not name.startswith("review-"):
        # Anything named `review-*` is packet or a capture of one; the scratch patterns could otherwise
        # match `review-check-20261212` and delete a review artefact three weeks early.
        for prefix, pattern in SCRATCH_REGEXES:
            if pattern.match(name):
                return "scratch", "mktemp/tempfile from %s" % writers()[prefix]
    if not is_dir:
        if LEGACY_TOKEN.match(name):
            return "record", "token file from before bin/token-file.sh was the only resolver"
        if name.lower().endswith(CAPTURE_SUFFIXES):
            return "record", "captured output file (%s)" % os.path.splitext(name)[1]
    return "unknown", "no writer this tool can name"


DEFAULT_FLOORS = {"scratch": SCRATCH_MIN_AGE_DAYS, "record": RECORD_MIN_AGE_DAYS,
                  "protected": None, "unknown": None}


def min_age_days(category, overrides=None):
    """The age an entry in `category` must reach before it may be removed; None means never.

    One function answers it, so a category and its floor cannot be changed in one place and read in
    another - the shape friction-12 and friction-45 both recorded (a value reported in one place and
    computed in a second one). `overrides` is `--min-age-days`, applied to `scratch` only.
    """
    floors = dict(DEFAULT_FLOORS)
    floors.update({key: value for key, value in (overrides or {}).items() if value is not None})
    return floors.get(category)


def age_for(category, overrides=None):
    """Age floor for one category, rendered for the report ('never' where nothing is removable).

    `build_plan` stamps the same value into `plan["floors_days"]` that it applies to each entry, so the
    report cannot advertise a floor the decision did not use.
    """
    floor = min_age_days(category, overrides)
    return "never" if floor is None else floor


def age_days(path, now):
    """How old one entry is, from its mtime; a symlink is judged on the link, never its target."""
    try:
        return max(now - os.lstat(path).st_mtime, 0.0) / 86400.0
    except OSError:
        # Removed between the listing and the stat: an entry that is already gone, not a failure to
        # report, and a sweep that dies on a racing unlink would never finish.
        return None


def repo_root():
    """The checkout whose scratch is being judged ($FLEET_FILTER_REPO, else this script's parent)."""
    return os.environ.get("FLEET_FILTER_REPO") \
        or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resolve_scratch(directory, env=None):
    """Answer which directory to prune: `--dir`, else `$FLEET_FILTER_TMP`, else `<repo>/tmp`.

    The precedence the suites use (tests/unit/test_check_selectors.py:67 `scratch_root()`), so a test
    that points its scratch elsewhere gets that directory swept rather than the shared one.
    """
    environment = os.environ if env is None else env
    if directory:
        return os.path.abspath(directory)
    if environment.get("FLEET_FILTER_TMP"):
        return os.path.abspath(environment["FLEET_FILTER_TMP"])
    return os.path.join(repo_root(), "tmp")


def looks_like_scratch(path, env=None):
    """True when `path` is a scratch directory by name, which is what licenses `--apply` without --force.

    The guard against `--apply --dir ~/projects`: this tool removes by name pattern, so one wrong
    `--dir` would turn a scratch sweep into a sweep of somebody's home directory. A directory named
    `tmp`, or named by `$FLEET_FILTER_TMP`, is what a caller means.
    """
    environment = os.environ if env is None else env
    if os.path.basename(os.path.normpath(path)) == "tmp":
        return True
    named = environment.get("FLEET_FILTER_TMP")
    return bool(named) and os.path.abspath(path) == os.path.abspath(named)


def build_plan(path, now=None, overrides=None):
    """Walk `path` one level deep and return the plan: removable names per category, plus the rest.

    One level only. What is *inside* a scratch entry belongs to whoever made it, and walking into
    `public-clone` or a worktree to sweep files there would make this tool a recursive delete wearing a
    name it did not ask for.
    """
    now = time.time() if now is None else now
    overrides = {} if overrides is None else dict(overrides)
    plan = {
        "path": path,
        "now": int(now),
        # Stamped into the plan so the report and the decision were made from the same numbers.
        "floors_days": dict((category, age_for(category, overrides))
                            for category in ("scratch", "record", "protected", "unknown")),
        "removable": {},
        "young": {},
        "protected": [],
        "unknown": [],
        # The denominator and the one lossy step, stamped into the plan so "every entry is accounted
        # for" is checkable against the plan itself rather than against a second `os.listdir` of a
        # directory other processes are writing (the live-tmp/ smoke test compared its count with a
        # re-listing and went red with `11237 classified, 11238 listed` when another session created a
        # scratch entry between the two). listed = buckets + young + vanished, always - an entry
        # `age_days` stat'd after it was already removed is counted as vanished rather than dropped on
        # the floor.
        "listed": 0,
        "vanished": 0,
    }
    try:
        names = sorted(os.listdir(path))
    except OSError as problem:
        raise SystemExit("prune-scratch: cannot read %s: %s" % (path, problem))
    plan["listed"] = len(names)
    for name in names:
        entry = os.path.join(path, name)
        category, _reason = classify(name, os.path.isdir(entry) and not os.path.islink(entry))
        if category == "protected":
            plan["protected"].append(name)
            continue
        if category == "unknown":
            plan["unknown"].append(name)
            continue
        age = age_days(entry, now)
        if age is None:
            plan["vanished"] += 1
            continue
        if age < age_for(category, overrides):
            plan["young"][category] = plan["young"].get(category, 0) + 1
            continue
        plan["removable"].setdefault(category, []).append({"name": name, "age_days": int(age)})
    return plan


# The errnos that mean "this entry is not yours to remove" rather than "the removal broke". EACCES is the
# one friction-131's leftovers produce (a `0700` directory cannot be read by a caller who is not its
# owner, so `remove_tree` cannot list it and its repair chmod refuses to re-mode it either); EPERM is the
# same verdict from a sticky parent or a filesystem that declines the unlink. Every other errno - EBUSY on
# a mount, EROFS, an entry that vanished between the plan and the attempt - stays a real failure, because
# ownership cannot be the reason for it.
UNREMOVABLE_ERRNOS = (errno.EACCES, errno.EPERM)


def entry_owner(path):
    """The uid that owns one entry, or None when the entry cannot be stat'd at all.

    Asked only after a removal has failed, so the answer describes the entry that refused: another user's
    uid is what separates "not yours to remove" from "this tool failed at its own work" (friction-133),
    and None means the entry went away between the plan and the attempt.
    """
    try:
        return os.lstat(path).st_uid
    except OSError:
        return None


# The mode `remove_tree` gives a directory it is allowed to delete but cannot read. Owner-only is the
# widest mode that cannot leak: the entry is being removed, so nothing can still depend on its bits.
REPAIR_DIR_MODE = 0o700


def remove_entry(path):
    """Remove one entry: unlink a symlink, `remove_tree` a directory, otherwise `os.remove` a file.

    The three kinds come apart here instead of inline in `apply_plan` so that the failure path has one
    place to be driven from - a test cannot create an entry owned by another user without being root, so
    this function is what it replaces to say "this one refused".
    """
    if os.path.islink(path):
        os.unlink(path)
    elif os.path.isdir(path):
        remove_tree(path)
    else:
        os.remove(path)


def remove_tree(path):
    """Remove a directory and its contents, repairing a mode that only blocks the listing.

    `shutil.rmtree` opened every directory it walked, so a directory its owner cannot *read* (`0200`, or
    the `000` one `test_an_entry_another_user_owns_is_unremovable_and_the_run_still_exits_0` uses for
    the other side of friction-133) raised `[Errno 13]` although nothing on the filesystem refused the
    unlink - removal needs the parent's write and execute bits, not the directory's own. This walks it
    instead: list the children (chmod first when the listing is what refuses), remove each through
    `remove_entry`, then `os.rmdir` the now-empty directory.

    The chmod is the whole fix, and it is bounded by ownership rather than by a rule: chmod is the one
    call that succeeds only for the owner (or root), so a directory belonging to somebody else raises
    `EPERM` there and the listing refusal is re-raised - the entry still lands in `apply_plan`'s
    `unremovable` bucket with the errno the filesystem actually gave, and the repair never deletes, or
    re-modes, an entry that is not the caller's.
    """
    try:
        children = sorted(os.listdir(path))
    except PermissionError as refused:
        try:
            os.chmod(path, REPAIR_DIR_MODE)
        except OSError:
            raise refused               # report the refusal we met, not the repair's errno
        children = sorted(os.listdir(path))
    for name in children:
        remove_entry(os.path.join(path, name))
    os.rmdir(path)


def apply_plan(plan, uid=None):
    """Remove every entry the plan names; return (removed, errors, unremovable).

    One entry that will not come off must not stop the other ten thousand, and must not be quietly
    forgotten either (friction-33) - the same rule `bin/prune-build-host.py` gives. Friction-133 split
    the failures into two buckets, because a single list made "this entry belongs to somebody else" and
    "I could not remove something of mine" indistinguishable, and the second one is the only one the tool
    can be blamed for:

      removed      the entry came off, whatever its owner (a root-owned *file* in a writable directory is
                   removable, and this tool removes it rather than leaving it to be filed as unreachable);
      unremovable  a permission error (`UNREMOVABLE_ERRNOS`) on an entry the caller does not own - the
                   twelve `drwx------ root` directories from a suite that ran as root, for instance -
                   reported with the errno and the owner's uid, and not a failure;
      errors       any other failure, or a permission error on an entry the caller does own: exit 1.

    `uid` is the invoking user, default `os.getuid()`, and it is a parameter because the verdict depends
    on who is asking: the same root-owned entry is unremovable for the timer's `User=operator` and
    removable for root. The owner is read after the failure, so an entry only lands in `unremovable` if
    the removal actually refused, never because a rule assumed it would.
    """
    caller = os.getuid() if uid is None else uid
    removed, errors, unremovable = 0, [], []
    for category in sorted(plan["removable"]):
        for item in plan["removable"][category]:
            entry = os.path.join(plan["path"], item["name"])
            try:
                remove_entry(entry)
                removed += 1
            except OSError as problem:
                line = "%s (%s): %s" % (entry, category, problem)
                owner = entry_owner(entry) if problem.errno in UNREMOVABLE_ERRNOS else None
                if owner is not None and owner != caller:
                    unremovable.append("%s; owner uid %d, not %d" % (line, owner, caller))
                else:
                    errors.append(line)
    return removed, errors, unremovable


def render(plan, max_examples=DEFAULT_MAX_EXAMPLES):
    """The report: one line per category, counts first, at most `max_examples` names each.

    Bounded on purpose (see "Output budget" in the module docstring): a report that reproduces the wall
    of text it exists to fix has fixed nothing. `--json` is the version with every name in it.
    """
    counts = dict((category, len(items)) for category, items in plan["removable"].items())
    listed = sum(counts.values()) + sum(plan["young"].values()) \
        + len(plan["protected"]) + len(plan["unknown"])
    lines = ["prune-scratch: %s (%d entries)" % (plan["path"], listed)]
    if not counts:
        lines.append("  nothing removable: every entry is protected, too young, or unattributable")
    for category in sorted(counts):
        lines.append("  %-9s %6d removable (floor %sd)"
                     % (category, counts[category], plan["floors_days"].get(category, "?")))
        if max_examples:
            for item in plan["removable"][category][:max_examples]:
                lines.append("              %-32s %dd old" % (item["name"], item["age_days"]))
    for category in sorted(plan["young"]):
        lines.append("  %-9s %6d too young (floor %sd)"
                     % (category, plan["young"][category], plan["floors_days"].get(category, "?")))
    if plan["protected"]:
        lines.append("  %-9s %6d protected: %s"
                     % ("protected", len(plan["protected"]), ", ".join(sorted(plan["protected"]))))
    if plan["unknown"] and max_examples:
        shown = ", ".join(sorted(plan["unknown"])[:max_examples])
        more = ", ..." if len(plan["unknown"]) > max_examples else ""
        lines.append("  %-9s %6d unattributable, never removed: %s%s"
                     % ("unknown", len(plan["unknown"]), shown, more))
    elif plan["unknown"]:
        lines.append("  %-9s %6d unattributable, never removed" % ("unknown", len(plan["unknown"])))
    return "\n".join(lines)


def main(argv=None):
    """Entry point: resolve the directory, build the plan, print it, and remove when told to."""
    parser = argparse.ArgumentParser(
        prog="prune-scratch.py",
        description="Retention for the repository's tmp/ scratch directory (dry run by default).")
    parser.add_argument("--dir", default=None,
                        help="scratch directory (default: $FLEET_FILTER_TMP or $FLEET_FILTER_REPO/tmp)")
    parser.add_argument("--apply", action="store_true",
                        help="remove the entries; without this nothing is deleted")
    parser.add_argument("--force", action="store_true",
                        help="allow --apply on a directory not named tmp/ or $FLEET_FILTER_TMP")
    parser.add_argument("--min-age-days", type=int, default=None,
                        help="override the %d-day floor for tool scratch" % SCRATCH_MIN_AGE_DAYS)
    parser.add_argument("--max-examples", type=int, default=DEFAULT_MAX_EXAMPLES,
                        help="example names per category in the report (0 = counts only)")
    parser.add_argument("--json", action="store_true", help="print the plan as JSON")
    parser.add_argument("--now", type=float, default=None,
                        help="clock override for tests (seconds since the epoch)")
    args = parser.parse_args(argv)

    path = resolve_scratch(args.dir)
    if not os.path.isdir(path):
        sys.stderr.write("prune-scratch: %s is not a directory\n" % path)
        return 2
    if args.apply and not args.force and not looks_like_scratch(path):
        sys.stderr.write("prune-scratch: %s is not named tmp/ or $FLEET_FILTER_TMP; pass --force to "
                         "remove there anyway\n" % path)
        return 2

    plan = build_plan(path, now=args.now,
                      overrides=None if args.min_age_days is None else {"scratch": args.min_age_days})
    if args.json:
        sys.stdout.write(json.dumps(plan, indent=1, sort_keys=True) + "\n")
    else:
        sys.stdout.write(render(plan, args.max_examples) + "\n")

    if not args.apply:
        return 0
    removed, errors, unremovable = apply_plan(plan)
    for error in errors:
        sys.stderr.write("prune-scratch: %s\n" % error)
    # Both lists go to stderr so `--json` stdout stays one parseable document (friction-133: the
    # entries this run could not remove are reported, not swallowed, and no longer cost the run its 0).
    for entry in unremovable:
        sys.stderr.write("prune-scratch: unremovable: %s\n" % entry)
    if not args.json:
        summary = "prune-scratch: removed %d entries" % removed
        if unremovable:
            summary += ", %d unremovable" % len(unremovable)
        if errors:
            summary += ", %d failed" % len(errors)
        sys.stdout.write(summary + "\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
