#!/usr/bin/env python3
"""Tests for bin/prune-scratch.py (retention for the repository's tmp/ scratch directory).

Friction-131 is why this file exists: `tmp/` in the shared checkout held 11,214 unreaped entries, so the
one listing a review needed arrived buried at the end of a directory read that overflowed the tool-output
limit, and nothing under `bin/` reaped any of it. A test that only checked "the tool prints a plan" would
not have caught that - the defect was that no code owned those names. So the first test here is the gate
that was missing: every scratch name the repository's own code can create has to be declared by the
reaper, which is what turns "the tool doesn't know that one" from an omission into a failure.

The rest covers the ways a reaper is wrong in the other direction: removing something younger than its
floor, something protected, something hand-named, or something a dry run was supposed to leave alone. The
fixtures are built in a tempdir, so the suite cannot delete the checkout's scratch by accident; the one
test that looks at the real `tmp/` only reads it.

Friction-133 added the ownership half. Twelve entries in the real `tmp/` are `drwx------` and owned by
root, so the `User=operator` timer can never remove them, and the first version filed that as a removal
failure - every future run exiting 1. Four tests now pin which failure belongs in which bucket:
`unremovable` (reported, exit 0) for an entry another user owns, `errors` (exit 1) for one the caller
owns and cannot repair, `errors` again for a non-permission errno on a foreign entry, and `removed` for
the entry the caller owns at a mode that only hides its contents (the `0200` directory that cost the
2026-12-26 run its exit 0 - see `remove_tree`).

Run directly (`python3 tests/unit/test_prune_scratch.py`) the way bin/check.sh runs suites.
"""

import contextlib
import errno
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(REPO_ROOT, "bin", "prune-scratch.py")

sys.path.insert(0, os.path.dirname(SCRIPT))
_spec = importlib.util.spec_from_file_location("prune_scratch", SCRIPT)
ps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ps)

PASS = 0
FAIL = 0
NOW = 1797206400          # 2026-12-14T00:00:00Z, the day friction-131 was filed
DAY = 86400


def check(condition, message, detail=""):
    """Record one assertion result."""
    global PASS, FAIL
    if condition:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL %s %s" % (message, detail))


def read(path):
    """Read one source file as text, tolerating an encoding the suites do not police."""
    with open(path, "r", errors="replace") as handle:
        return handle.read()


def scratch_names_in_sources():
    """Every scratch name the repository's code can create, derived from the sources themselves.

    Three production styles, each read the way the code writes it:

      * `tempfile.mkdtemp(prefix="check-lock-")` and `NamedTemporaryFile(prefix=...)` in `tests/**/*.py`
        and `bin/*.py` - the prefix literal is exact, so it is taken verbatim. `bin/prune-scratch.py`
        itself is skipped: its docstrings quote prefixes as examples, and a tool that inferred writers
        from its own prose would be its own evidence.
      * `mktemp "${REPO}/tmp/export.XXXXXX"` in `bin/*.sh`, but only where the template names a scratch
        directory (`${REPO}/tmp`, `${SCRATCH}`, `${TMPDIR...}`, `${FLEET_FILTER_TMP}`). A template like
        `mktemp "${destination}.new.XXXXXX"` in bin/gateway-cert-deploy.sh:146 writes next to the file
        being replaced, not into scratch, so it is not a scratch prefix.
      * `mktemp` / `mkdtemp()` with no template at all, which produces the anonymous `tmpXXXXXXXX` form -
        10,058 of the 11,214 entries friction-131 counted, written by bin/review-packet.sh:274 among
        others. `test_declaration_covers_the_anonymous_mktemp_form` covers that one.

    Trailing separators are folded away with the tool's own `scratch_stem`, so `-` and `.` spellings of
    one prefix cannot disagree about which entry is declared.
    """
    names = set()
    prefix_re = re.compile(r'''prefix=(?:r?)"([A-Za-z0-9_.\-]+)"''')
    collect = []
    for root, dirs, files in os.walk(os.path.join(REPO_ROOT, "tests")):
        dirs[:] = [d for d in dirs if d not in ("tmp", ".venv", "__pycache__")]
        collect.extend(os.path.join(root, f) for f in files if f.endswith(".py"))
    collect.extend(os.path.join(REPO_ROOT, "bin", f)
                   for f in sorted(os.listdir(os.path.join(REPO_ROOT, "bin")))
                   if f.endswith(".py") and os.path.join(REPO_ROOT, "bin", f) != SCRIPT)
    for path in collect:
        for match in prefix_re.finditer(read(path)):
            names.add(ps.scratch_stem(match.group(1)))

    scratch_dirs = ("${REPO}/tmp", "$REPO/tmp", "${FLEET_FILTER_TMP}", "$FLEET_FILTER_TMP",
                    "${SCRATCH}", "$SCRATCH", "${TMPDIR", "$TMPDIR")
    template_re = re.compile(r"([A-Za-z0-9_.\-]+)\.[Xx]{4,8}")
    for name in sorted(os.listdir(os.path.join(REPO_ROOT, "bin"))):
        if not name.endswith(".sh"):
            continue
        for line in read(os.path.join(REPO_ROOT, "bin", name)).splitlines():
            if "mktemp" not in line or not any(token in line for token in scratch_dirs):
                continue
            for match in template_re.finditer(line):
                names.add(ps.scratch_stem(match.group(1).rsplit("/", 1)[-1]))
    names.discard("")
    return names


def test_declaration_covers_the_sources():
    """The missing gate: the reaper must be able to name every scratch name the code can produce.

    This is the test that would have caught friction-131. Before it, `tmp/` filled with names no script
    under `bin/` could account for, and the only reason was that nothing had to account for them.
    """
    declared = set(ps.writers())
    found = scratch_names_in_sources()
    missing = sorted(found - declared)
    check(not missing, "every scratch prefix the sources write is declared by the tool",
          "undeclared: %s" % ", ".join(missing))
    check(len(found) > 20, "the derivation looks at the suites, not an empty set",
          "%d prefixes derived" % len(found))


def test_declaration_covers_the_anonymous_mktemp_form():
    """`mktemp` with no template writes `tmpXXXXXXXX`; that form must be declared and be scratch.

    It is 10,058 of the 11,214 entries friction-131 counted (bin/review-packet.sh:274 is one writer of
    it), and it is the one shape that carries no prefix to look up, so it is declared by name.
    """
    check("tmp" in ps.writers(), "the anonymous mktemp form is declared", str(sorted(ps.writers())[:4]))
    for name in ("tmp003wrkc9", "tmp00efkpoz", "tmp00kzmh43"):
        # Sampled from the checkout on 2026-12-14, the day friction-131 was filed. Asserting they still
        # exist would contradict the tool under test: an --apply deletes every one of them the next
        # morning, and a test that goes red because the fix worked is the friction-35 class of bug. Pin
        # the shape the tool declares and the category it returns, not the entry's continued existence.
        check(ps.scratch_pattern("tmp").match(name) is not None,
              "%s matches the shape bin/review-packet.sh:274 writes" % name)
        check(ps.classify(name, True)[0] == "scratch", "%s is scratch" % name,
              str(ps.classify(name, True)))
    check(ps.classify("tmp-not-random", True)[0] == "unknown",
          "a hand-named tmp-something without a random tail is not scratch",
          str(ps.classify("tmp-not-random", True)))


def test_every_declared_prefix_matches_what_that_producer_writes():
    """For each declared prefix, the name that producer actually writes classifies as scratch.

    The names are taken from the real `tmp/` wherever an entry there still matches the declared pattern,
    and otherwise constructed as `stem + "-" + an 8-character tempfile tail`, which is the shape
    `tempfile.mkdtemp` produces. Without this, a table row with a broken pattern would pass the
    "declared" test and still never be removed.

    Only a matching real name proves a pattern; a hand-named entry in `tmp/` proves nothing about it.
    The tool classifies hand-named entries unknown on purpose - the `export-pr8` row in
    test_classifies_the_real_tmp_by_category pins that - so an intruder like an unstick session's
    hand-named `export.unstick-<stamp>` export directory must not fail the sweep: the directory was
    written by no producer, and the longest-name preference let one turn the gate red while the pattern
    it was testing was fine.
    """
    real = set(os.listdir(os.path.join(REPO_ROOT, "tmp"))) if os.path.isdir(
        os.path.join(REPO_ROOT, "tmp")) else set()
    checked = 0
    for prefix in sorted(ps.writers()):
        stem = ps.scratch_stem(prefix)
        if stem in ps.PROTECTED:
            continue
        candidates = [n for n in real if ps.scratch_stem(n.split(".")[0]) == stem]
        built = "%s-abcdef12" % stem
        # Prefer the longest real name that matches: a real entry proves the pattern, a constructed one
        # only proves the regex agrees with itself. A real name that does not match is not producer
        # output at all - it is a hand-named entry, unknown by contract - so it is set aside instead of
        # standing in for the producer. When nothing real matches, the constructed name is checked:
        # a broken pattern fails on it exactly as before.
        matching = [n for n in candidates if ps.scratch_pattern(prefix).match(n)]
        name = sorted(matching, key=len)[-1] if matching else built
        category, reason = ps.classify(name, os.path.isdir(os.path.join(REPO_ROOT, "tmp", name))
                                       if name in real else True)
        check(category in ("scratch", "record"), "%s -> %s is attributed" % (prefix, name),
              "%s (%s)" % (category, reason))
        checked += 1
    check(checked >= 40, "the sweep covered the table, not a handful of rows", str(checked))


def test_declared_writers_are_real_files():
    """Every citation in the table that names a path must be a path in this checkout.

    A row that attributes a name to `tests/unit/test_sync.py` while that file does not exist is how an
    ownership table becomes fiction - the friction-12/friction-45 class (a value reported in one place and
    computed in another) applied to a *claim* that has no source.
    """
    # Where the export leaves out a cited file (bin/github-token.py's broker test is not published),
    # the citation cannot resolve. The table is written for the checkout it describes; the absence in
    # the published tree is the exporter's decision, not a fiction in the row.
    private_checkout = is_private_checkout()
    for prefix, writer in sorted(ps.writers().items()):
        check(bool(writer.strip()), "%s states a writer" % prefix)
        for match in re.finditer(r"([\w./-]+\.(?:py|sh|rs))", writer):
            if not private_checkout:
                continue
            check(os.path.exists(os.path.join(REPO_ROOT, match.group(1))),
                  "%s cites an existing file" % prefix, match.group(1))


def is_linked_worktree():
    """Whether this tree is a linked worktree rather than the primary checkout (friction 150).

    A lane's worktree is a checkout of the same tree but gets its own `tmp/`, which holds only what the
    gate runs inside it write (the `check-lock-*` entries), so the rows taken from the shared checkout
    are not there and every honesty check fails for a reason no lane can fix - CVE-2026-131524's
    worktree reported 13 failures while the identical file passed 257/0 in the primary checkout. The
    primary checkout has `.git` as a directory; a linked worktree has it as a file pointing at the
    primary's git dir, which is what distinguishes the two without a path convention.
    """
    return os.path.isfile(os.path.join(REPO_ROOT, ".git"))


def is_private_checkout():
    """Whether this tree is the private checkout rather than the published export.

    `bin/github-token.py` is excluded from the export (bin/export-public.py EXCLUDED) and is the one
    file that is never in the published tree but is always here. A `.venv` is not the marker: CI
    builds one at the repository root before it runs the gate.
    """
    return os.path.exists(os.path.join(REPO_ROOT, "bin", "github-token.py"))


def test_classifies_the_real_tmp_by_category():
    """Real names from the shared checkout, and the category each one belongs to.

    The rows include the two names that exist only to be refused - a hand-named `export-pr8` (not scratch:
    no mktemp tail) and `gate-4397424.zip` (an extension nothing here writes) - and the protected working
    areas, so a pattern that quietly starts matching one of them fails here instead of in production.
    """
    cases = [
        # Real entries in tmp/, taken from the checkout this suite runs in.
        ("tmp003wrkc9", True, "scratch"),
        ("check-lock-00hc0ys9", True, "scratch"),
        ("worktree-lifecycle-0hkjb4x4", True, "scratch"),
        ("ff-export-4n4c76jv", True, "scratch"),
        ("at-ingest-22curitd", True, "scratch"),
        ("pt-render-gw-37it6_1u", True, "scratch"),
        ("driftrepro.L9J2OY", True, "scratch"),
        ("export-pr8", True, "unknown"),
        ("gate56", True, "unknown"),
        ("triage-smoke", True, "unknown"),
        ("review-100", True, "record"),
        ("gate.log", False, "record"),
        ("gate-verify-20b.log", False, "record"),
        ("commit-100-fix.msg", False, "record"),
        ("token-105.txt", False, "record"),
        (".gh-token-126", False, "record"),
        ("gh-token-122", False, "record"),
        ("gate-4397424.zip", False, "unknown"),
        ("wp-db.sql", False, "unknown"),
        ("pr3", False, "unknown"),
        ("public-clone", True, "protected"),
        ("recut-clone", True, "protected"),
        ("worktrees", True, "protected"),
        ("lanes", True, "protected"),
        ("run", True, "protected"),
        ("worker-logs", True, "protected"),
        ("gh-pages", True, "protected"),
        ("__pycache__", True, "protected"),
    ]
    # The honesty check below is about this checkout's tmp/, which is why it is skipped where that
    # directory is not the one the rows were taken from. The published tree carries no tmp/; CI
    # creates one while running earlier tests, so `isdir` alone read the export's throwaway
    # directories as a checkout that had lost its protected entries (PR #140's gate, 2026-12-15).
    private_checkout = is_private_checkout()
    # A linked worktree's tmp/ is its own, not the one the rows were taken from (friction 150), so the
    # honesty check is skipped there for the same reason it is skipped in the published export.
    present = set(os.listdir(os.path.join(REPO_ROOT, "tmp"))) if (
        private_checkout and not is_linked_worktree()
        and os.path.isdir(os.path.join(REPO_ROOT, "tmp"))) else None
    for name, is_dir, expected in cases:
        category, reason = ps.classify(name, is_dir)
        check(category == expected, "classify(%s) is %s" % (name, expected),
              "got %s (%s)" % (category, reason))
        if present is not None and expected in ("protected", "unknown"):
            # Protected and unattributable names are never removed, so the row has to still be true.
            # A `scratch` or `record` row is something this tool deletes, so it may legitimately be gone
            # the morning after an --apply: the classification is the contract, the entry is not.
            check(name in present, "%s is still a real entry (test row is honest)" % name)
    category, reason = ps.classify("check-lock-00hc0ys9", True)
    check("test_check_selectors.py" in reason, "a scratch row names the file that wrote it", reason)


def fixture(spec, name="tmp"):
    """Build a scratch directory from {name: age_days} and return its path.

    Anything whose extension the tool recognises (plus `.zip`, which it does not) becomes a file; anything
    else becomes a directory, which is what `mkdtemp` leaves behind.
    """
    root = os.path.join(tempfile.mkdtemp(prefix="prune-scratch-fixture-"), name)
    os.mkdir(root)
    for entry, age in sorted(spec.items()):
        path = os.path.join(root, entry.rstrip("/"))
        if os.path.splitext(entry)[1] in ps.CAPTURE_SUFFIXES + (".zip",):
            with open(path, "w") as handle:
                handle.write("x")
        else:
            os.makedirs(path)
        os.utime(path, (NOW - age * DAY, NOW - age * DAY))
    return root


def run(*argv):
    """Invoke the tool with a fixed clock and return (exit_code, stdout)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = ps.main(list(argv) + ["--now", str(NOW)])
    return code, out.getvalue()


def run_both(*argv):
    """Invoke the tool the way `run` does and hand back stdout *and* stderr.

    The friction-133 buckets - failures and unremovable entries - are reported on stderr so that `--json`
    stdout stays one parseable document, so the contract can only be judged by a caller that reads both.
    """
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = ps.main(list(argv) + ["--now", str(NOW)])
    return code, out.getvalue(), err.getvalue()


def refuse_remode(basename):
    """An `os.chmod` that answers `EPERM` for `basename`, the way a path owned by somebody else does.

    `remove_tree` repairs a directory it cannot read by chmod-ing it, and chmod is the one call whose
    success proves ownership - so a fixture that has to say "this entry is not yours" without being root
    (the two friction-133 tests, which the tool used to fail on `os.listdir` alone) now has to refuse the
    repair as well as the listing. Every other path goes to the real `os.chmod`.
    """
    real = ps.os.chmod

    def chmod(path, *args, **kwargs):
        """Refuse one named path; delegate everything else."""
        if os.path.basename(path) == basename:
            raise PermissionError(errno.EPERM, "Operation not permitted", path)
        return real(path, *args, **kwargs)

    return chmod


def test_age_floors_separate_young_from_old():
    """Per-category floors, and the plan that states exactly the numbers it applied.

    Fixture contents are real shapes: an old and a young `tmpXXXXXXXX`, an old and a young `check-lock-*`,
    an old packet and a young one, an old capture and a young one, and a `public-clone` old enough to be
    tempting.
    """
    spec = {
        "tmp003wrkc9": 1,                       # scratch, inside the 2-day floor
        "tmp99zxq2lp": 10,                      # scratch, past it
        "check-lock-00hc0ys9": 30,              # scratch, past it
        "check-lock-0dqu0lyu": 1,               # scratch, inside it
        "review-139": 45,                       # record (packet), past the 30-day floor
        "review-141": 5,                        # record (packet), inside it
        "gate.log": 60,                         # capture, past it
        "check-all-91.log": 2,                  # capture, inside it
        "gate-4397424.zip": 900,                # unknown, never removable at any age
        "public-clone/": 900,                   # protected, never removable at any age
    }
    root = fixture(spec)
    try:
        plan = ps.build_plan(root, now=NOW)
        removable = dict((cat, [i["name"] for i in items]) for cat, items in plan["removable"].items())
        check(removable.get("scratch") == ["check-lock-00hc0ys9", "tmp99zxq2lp"],
              "only scratch past the 2-day floor is removable", str(removable.get("scratch")))
        check(removable.get("record") == ["gate.log", "review-139"],
              "captures and packets use the 30-day floor, not the scratch one",
              str(removable.get("record")))
        check(plan["young"] == {"scratch": 2, "record": 2},
              "the young entries are counted, not removed", str(plan["young"]))
        check(plan["protected"] == ["public-clone"], "a 900-day public-clone is still protected",
              str(plan["protected"]))
        check(plan["unknown"] == ["gate-4397424.zip"], "an unattributable file is listed, never removed",
              str(plan["unknown"]))
        check(plan["floors_days"] == {"scratch": 2, "record": 30, "protected": "never",
                                      "unknown": "never"},
              "the plan states the floors it applied", str(plan["floors_days"]))
        accounted = (sum(len(v) for v in plan["removable"].values()) + sum(plan["young"].values())
                     + len(plan["protected"]) + len(plan["unknown"]) + plan["vanished"])
        check(plan["listed"] == len(spec), "the plan counts every name it listed",
              "%d listed, %d in the fixture" % (plan["listed"], len(spec)))
        check(accounted == plan["listed"], "every listed name lands in exactly one bucket",
              "%d accounted, %d listed" % (accounted, plan["listed"]))
    finally:
        shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def test_dry_run_is_the_default_and_apply_removes_exactly_the_plan():
    """The two modes, judged by what is left on disk.

    A dry run must not touch a single entry (the timer fires whether or not anyone read the plan), and
    `--apply` must remove exactly the names the plan named - not one more (the protected and unknown
    guard), and not one fewer.
    """
    spec = {"tmp99zxq2lp": 10, "check-lock-00hc0ys9": 30, "tmp003wrkc9": 1, "review-139": 45,
            "gate.log": 60, "gate-4397424.zip": 900, "public-clone/": 900}
    root = fixture(spec)
    every = sorted(name.rstrip("/") for name in spec)
    try:
        code, out = run("--dir", root)
        check(code == 0, "a dry run exits 0", out)
        check(sorted(os.listdir(root)) == every, "a dry run leaves every entry in place", out)
        check("prune-scratch: removed" not in out, "a dry run does not report a removal count", out)

        code, out = run("--dir", root, "--apply")
        left = sorted(os.listdir(root))
        check(code == 0, "--apply exits 0 when nothing failed", out)
        check("removed 4 entries" in out, "--apply reports how much it removed", out)
        check(left == ["gate-4397424.zip", "public-clone", "tmp003wrkc9"],
              "--apply removed only the entries past their floors", str(left))
        # Dry run twice more: the second plan is empty, which is what makes the timer idempotent.
        code, out = run("--dir", root, "--apply")
        check(code == 0 and "removed 0 entries" in out, "a second --apply removes nothing new", out)
    finally:
        shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def test_apply_refuses_a_directory_that_is_not_a_scratch_directory():
    """`--apply` off by one path level would otherwise sweep somebody's home directory.

    The tool removes by name pattern, so `--dir ~/projects --apply` would match the `tmp*` entries sitting
    in a home directory. Only a directory named `tmp`, or named by `$FLEET_FILTER_TMP`, may be pruned
    without `--force`; a refusal removes nothing and says why, and `--force` is the operator overriding it.
    """
    parent = tempfile.mkdtemp(prefix="prune-scratch-fixture-")
    home = os.path.join(parent, "projects")
    scratch = os.path.join(home, "tmp")
    os.makedirs(scratch)
    os.mkdir(os.path.join(scratch, "tmp99zxq2lp"))
    os.utime(os.path.join(scratch, "tmp99zxq2lp"), (NOW - 10 * DAY, NOW - 10 * DAY))
    os.utime(scratch, (NOW - 10 * DAY, NOW - 10 * DAY))
    try:
        code, out = run("--dir", home, "--apply")
        check(code == 2, "--apply on a directory not named tmp/ exits 2", str(code))
        check(os.path.isdir(scratch), "the refusal removed nothing")

        code, out = run("--dir", scratch, "--apply")
        check(code == 0, "--apply on the directory named tmp/ is accepted", out)
        check(not os.path.exists(os.path.join(scratch, "tmp99zxq2lp")), "and it removes there", out)

        # A directory named by $FLEET_FILTER_TMP needs no --force either: that variable is the contract
        # the suites use for "where my scratch lives" (tests/unit/test_check_selectors.py:67).
        assigned = os.path.join(parent, "assigned-scratch")
        os.makedirs(assigned)
        os.mkdir(os.path.join(assigned, "tmp88vv11ww"))
        os.utime(os.path.join(assigned, "tmp88vv11ww"), (NOW - 10 * DAY, NOW - 10 * DAY))
        saved = os.environ.get("FLEET_FILTER_TMP")
        os.environ["FLEET_FILTER_TMP"] = assigned
        try:
            check(ps.resolve_scratch(None) == os.path.abspath(assigned),
                  "$FLEET_FILTER_TMP is the scratch directory when set", ps.resolve_scratch(None))
            check(ps.resolve_scratch(scratch) == os.path.abspath(scratch),
                  "--dir wins over $FLEET_FILTER_TMP", ps.resolve_scratch(scratch))
            code, out = run("--apply")
            check(code == 0 and not os.path.exists(os.path.join(assigned, "tmp88vv11ww")),
                  "$FLEET_FILTER_TMP needs no --force", out)
        finally:
            if saved is None:
                os.environ.pop("FLEET_FILTER_TMP", None)
            else:
                os.environ["FLEET_FILTER_TMP"] = saved
    finally:
        shutil.rmtree(parent, ignore_errors=True)


def test_missing_directory_is_not_a_silent_zero():
    """Friction-33's rule, applied here: a directory it cannot look at is an error, not an empty plan."""
    missing = os.path.join(tempfile.gettempdir(), "prune-scratch-no-such-dir")
    shutil.rmtree(missing, ignore_errors=True)
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        code = ps.main(["--dir", missing])
    check(code == 2, "a missing directory exits 2", str(code))
    check("not a directory" in err.getvalue(), "and says why", err.getvalue())


def test_report_stays_small_enough_to_read():
    """The complaint was a listing too big for the output limit; the report must not recreate one.

    300 old scratch directories render as a handful of lines, `--max-examples 0` prints counts alone, and
    `--json` - the form a caller that wants every name asks for - still carries all 300.
    """
    spec = dict(("tmp%06d" % i, 10) for i in range(300))
    spec["public-clone/"] = 900
    spec["gate.log"] = 60
    root = fixture(spec)
    try:
        code, out = run("--dir", root)
        check(code == 0, "the report exits 0", out)
        check(len(out.splitlines()) <= 12, "300 removable entries render as a few lines, not 300",
              "%d lines" % len(out.splitlines()))
        check("300 removable" in out, "the count replaces the listing", out)
        check(out.count("tmp0") <= 4, "at most --max-examples names are shown per category", out)
        code, out = run("--dir", root, "--max-examples", "0")
        check("tmp0" not in out, "--max-examples 0 prints counts without names", out)
        code, out = run("--dir", root, "--json")
        plan = json.loads(out)
        check(len(plan["removable"]["scratch"]) == 300, "--json still carries every name",
              str(len(plan["removable"]["scratch"])))
    finally:
        shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def test_min_age_days_override_reaches_the_decision():
    """`--min-age-days` changes the scratch floor and nothing else.

    Provenance over plausibility (friction-12: a value reported in one place and computed in another): the
    flag has to reach the plan it advertises. A floor of 0 days makes fresh scratch removable while a
    5-day packet stays behind under the 30-day record floor.
    """
    spec = {"tmp003wrkc9": 1, "review-141": 5, "check-all-91.log": 5}
    root = fixture(spec)
    try:
        code, out = run("--dir", root)
        check("tmp003wrkc9" not in out.split("protected")[0].split("removable")[-1]
              or "scratch" not in out, "at the default floor, fresh scratch is not removable", out)
        code, out = run("--dir", root, "--min-age-days", "0")
        check("tmp003wrkc9" in out, "--min-age-days 0 makes fresh scratch removable", out)
        check("review-141" not in out, "the record floor still holds the 5-day packet", out)
        plan = json.loads(json.dumps(ps.build_plan(root, now=NOW, overrides={"scratch": 0})))
        check(plan["floors_days"]["scratch"] == 0, "the override is stamped into the plan",
              str(plan["floors_days"]))
        check(plan["floors_days"]["record"] == 30, "the record floor is untouched by it",
              str(plan["floors_days"]))
    finally:
        shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def test_the_real_checkout_directory_is_fully_accounted_for():
    """Read-only smoke test against the tmp/ this suite lives next to.

    The reported bug was the real directory, so one test asks the real question: can the tool look at it
    without raising, and does it account for every entry in it? The walk is one level deep, so the 100 MB
    `public-clone` costs this test nothing but a name.

    The accounting is judged against the plan's own denominator (`listed`, with `vanished` for an entry
    that was removed between the listing and its stat) rather than against a second `os.listdir`. The
    re-listing version went red on 2026-12-22 with `11237 classified, 11238 listed` when another
    session wrote one scratch entry into the shared tmp/ between the two calls: a test that reads a
    directory other processes own cannot compare two snapshots of it.
    """
    real = os.path.join(REPO_ROOT, "tmp")
    if not os.path.isdir(real):
        return
    plan = ps.build_plan(real, now=time.time())
    counted = sum(len(v) for v in plan["removable"].values()) + sum(plan["young"].values()) \
        + len(plan["protected"]) + len(plan["unknown"])
    check(counted + plan["vanished"] == plan["listed"],
          "every entry the plan listed in the real tmp/ is accounted for",
          "%d classified + %d vanished, %d listed"
          % (counted, plan["vanished"], plan["listed"]))


def test_an_entry_removed_between_listing_and_stat_is_counted_not_dropped():
    """A vanished entry lands in the plan's `vanished` counter rather than disappearing from the sum.

    `build_plan` lists the directory and then stats each name; a scratch entry another process removes in
    between used to hit `continue` and vanish from every count, which is exactly the gap the denominator
    now closes. Simulated by making `age_days` answer None (what it returns when the stat fails) for one
    of two fixture entries; the plan must still account for both names it listed.
    """
    root = fixture({"tmp003wrkc9": 10, "tmp99zxq2lp": 10})
    real_age = ps.age_days

    def racy(entry, now):
        """`age_days` as the tool sees it when one entry goes away mid-walk."""
        if os.path.basename(entry) == "tmp99zxq2lp":
            return None
        return real_age(entry, now)

    try:
        ps.age_days = racy
        plan = ps.build_plan(root, now=NOW)
        counted = sum(len(v) for v in plan["removable"].values()) + sum(plan["young"].values()) \
            + len(plan["protected"]) + len(plan["unknown"])
        check(plan["listed"] == 2, "both names are in the denominator", str(plan["listed"]))
        check(plan["vanished"] == 1, "the stat-failed entry is counted as vanished",
              str(plan["vanished"]))
        check(counted + plan["vanished"] == plan["listed"],
              "the vanished entry is still accounted for",
              "%d classified + %d vanished, %d listed"
              % (counted, plan["vanished"], plan["listed"]))
    finally:
        ps.age_days = real_age
        shutil.rmtree(os.path.dirname(root), ignore_errors=True)


def test_remove_handles_symlinks_directories_and_files():
    """Every entry kind the sweep can meet comes off the right way, and a failure is reported.

    The repository leaves directories (`mkdtemp`), files (`gate.log`) and symlinks (`tmp/.venv`, a stale
    token link) in scratch; a symlink is unlinked rather than followed into a tree, and an entry that
    cannot be removed is reported rather than swallowed (friction-33) while the sweep continues.
    """
    parent = tempfile.mkdtemp(prefix="prune-scratch-fixture-")
    root = os.path.join(parent, "tmp")
    os.mkdir(root)
    os.mkdir(os.path.join(root, "tmp99zxq2lp"))
    with open(os.path.join(root, "gate.log"), "w") as handle:
        handle.write("x")
    os.symlink("gone", os.path.join(root, "tmpaa11bb22"))            # dangling
    os.symlink("tmp99zxq2lp", os.path.join(root, "tmpcc33dd44"))     # link to a directory
    for name in ("tmp99zxq2lp", "gate.log", "tmpaa11bb22", "tmpcc33dd44"):
        os.utime(os.path.join(root, name), (NOW - 40 * DAY, NOW - 40 * DAY), follow_symlinks=False)
    target = os.path.join(root, "tmpcc33dd44")
    try:
        plan = ps.build_plan(root, now=NOW)
        removed, errors, unremovable = ps.apply_plan(plan)
        check(removed == 4, "files, directories and symlinks are all removable", str(removed))
        check(errors == [], "nothing errored here", str(errors))
        check(unremovable == [], "nothing was filed as somebody else's here", str(unremovable))
        check(not os.path.lexists(target), "the symlink is unlinked, not followed",
              str(os.listdir(root)))
        check(os.path.lexists(os.path.join(root, "tmp99zxq2lp")) is False,
              "the directory it pointed at is gone too", str(os.listdir(root)))
    finally:
        shutil.rmtree(parent, ignore_errors=True)


def test_a_removable_entry_that_will_not_come_off_is_reported():
    """One stuck entry must not stop the sweep, and must not be quietly forgotten (friction-33)."""
    parent = tempfile.mkdtemp(prefix="prune-scratch-fixture-")
    root = os.path.join(parent, "tmp")
    os.mkdir(root)
    os.mkdir(os.path.join(root, "tmp99zxq2lp"))
    os.utime(os.path.join(root, "tmp99zxq2lp"), (NOW - 40 * DAY, NOW - 40 * DAY))
    removed_names = []
    original = ps.os.remove

    def fake_remove(path):
        """Refuse every file removal so apply_plan has to report a failure."""
        removed_names.append(path)
        raise OSError("simulated: busy")

    with open(os.path.join(root, "gate.log"), "w") as handle:
        handle.write("x")
    os.utime(os.path.join(root, "gate.log"), (NOW - 40 * DAY, NOW - 40 * DAY))
    ps.os.remove = fake_remove
    try:
        plan = ps.build_plan(root, now=NOW)
        removed, errors, unremovable = ps.apply_plan(plan)
    finally:
        ps.os.remove = original
    check(removed == 1, "the removable directory still came off despite the failing file", str(removed))
    check(len(errors) == 1 and "gate.log" in errors[0] and "simulated" in errors[0],
          "the failure is reported with the entry and the reason", str(errors))
    check(removed_names, "the failing path is the one it tried to remove", str(removed_names))
    check(unremovable == [], "a failure on an entry the caller owns is not filed as unremovable (133)",
          str(unremovable))


def test_an_entry_another_user_owns_is_unremovable_and_the_run_still_exits_0():
    """Friction-133: EACCES on an entry owned by somebody else is reported, and does not fail the run.

    The twelve `drwx------ root` entries a root-run suite left in `tmp/` on 2026-12-06
    (`tmpjbinouwg` among them) can never be removed by the `User=operator` that
    `fleet-filter-scratch-prune.service` runs as, so the first version exited 1 on 5,512 good removals
    and would exit 1 on every run after. The fixture takes the errno from the filesystem - a directory at
    mode `000` cannot be read by a caller without the read bit, so `remove_tree`'s listing raises the same
    `[Errno 13] Permission denied` the twelve root-owned entries raise - and the ownership from
    `entry_owner`, the function the tool asks, reporting every entry as root's the way the real `tmp/`
    does for those twelve. The entry that does
    come off is counted removed all the same: a name is only labelled unremovable once the removal has
    actually refused it, never because a rule assumed it might.

    `refuse_remode` is now part of the fixture too. `remove_tree` repairs a directory it cannot read by
    chmod-ing it, and that repair succeeds here because the fixture's entry really is the caller's - so the
    test has to refuse the chmod the way a root-owned path does, or it is testing a removal that works
    rather than the one friction-133 is about (see
    `test_an_unreadable_directory_the_caller_owns_is_removed_rather_than_reported` for the one that works).
    """
    parent = tempfile.mkdtemp(prefix="prune-scratch-fixture-")
    root = os.path.join(parent, "tmp")
    os.mkdir(root)
    for name in ("tmpjbinouwg", "tmp99zxq2lp"):
        os.mkdir(os.path.join(root, name))
        os.utime(os.path.join(root, name), (NOW - 40 * DAY, NOW - 40 * DAY))
    os.chmod(os.path.join(root, "tmpjbinouwg"), 0o000)          # unreadable: the listing refuses
    original, original_chmod = ps.entry_owner, ps.os.chmod

    def fake_owner(path):
        """Report every entry in this fixture as owned by root, as the real tmp/ does for the twelve."""
        return 0

    ps.entry_owner = fake_owner
    ps.os.chmod = refuse_remode("tmpjbinouwg")                  # and so does the chmod it cannot do
    try:
        code, out, err = run_both("--dir", root, "--apply")
    finally:
        ps.os.chmod = original_chmod
        ps.entry_owner = original
        os.chmod(os.path.join(root, "tmpjbinouwg"), 0o755)      # so the teardown can remove it
    check(code == 0, "--apply exits 0 when the only refusal belongs to another user", "%s %s" % (code, err))
    check("removed 1 entries" in out, "the entry it owns was still removed", out)
    check("1 unremovable" in out, "and the summary says one entry was unremovable", out)
    check("unremovable" in err and "tmpjbinouwg" in err and "[Errno 13]" in err
          and "uid 0" in err, "the line names the entry, the errno and the owner", err)
    check(os.path.isdir(os.path.join(root, "tmpjbinouwg")),
          "an entry it cannot remove is left in place, not reported and forgotten", out)
    check(not os.path.exists(os.path.join(root, "tmp99zxq2lp")),
          "the other root-labelled entry came off, so only refusals are labelled", out)


def test_a_permission_error_on_an_entry_the_caller_owns_is_still_exit_1():
    """The other half of friction-133: a refusal the tool cannot repair is its own problem, and exits 1.

    The fixture is the same directory at mode `000`, but the entry is the caller's, so the refusal is this
    tool's own problem rather than an entry that belongs to another user. `remove_tree` can repair a mode
    the caller owns - which is now covered by
    `test_an_unreadable_directory_the_caller_owns_is_removed_rather_than_reported` - so this test keeps the
    half that matters here by refusing the repair the way an unremovable path does (`refuse_remode`):
    the run reports the entry and the errno it met, files it as a failure rather than somebody else's
    entry, and exits 1.
    """
    parent = tempfile.mkdtemp(prefix="prune-scratch-fixture-")
    root = os.path.join(parent, "tmp")
    os.mkdir(root)
    os.mkdir(os.path.join(root, "tmpjbinouwg"))
    os.utime(os.path.join(root, "tmpjbinouwg"), (NOW - 40 * DAY, NOW - 40 * DAY))
    os.chmod(os.path.join(root, "tmpjbinouwg"), 0o000)
    original_chmod = ps.os.chmod
    ps.os.chmod = refuse_remode("tmpjbinouwg")
    try:
        code, out, err = run_both("--dir", root, "--apply")
        check(code == 1, "a failed removal of the caller's own entry exits 1", "%s %s" % (code, err))
        check("unremovable" not in err, "it is not filed as somebody else's entry", err)
        check("tmpjbinouwg" in err and "[Errno 13]" in err,
              "the failure names the entry and the errno", err)
        check("1 failed" in out, "the summary counts the failure", out)
    finally:
        ps.os.chmod = original_chmod
        os.chmod(os.path.join(root, "tmpjbinouwg"), 0o755)
        shutil.rmtree(parent, ignore_errors=True)


def test_an_unreadable_directory_the_caller_owns_is_removed_rather_than_reported():
    """The 2026-12-26 run: `tmp05y89eq0/clone/tmp/tmp03o6g4vg` is `0200`, and cost the timer its exit 0.

    Ten entries that week were directories the tool could not walk even though the caller owned them: a
    directory that is written but never listable (what a test leaves when it chmods its own temporary) has
    no read bit, so `shutil.rmtree` cannot open it to find out whether it is empty, and it raised `[Errno
    13]` on the nested path instead of removing it. POSIX removes a directory with the *parent's* write
    and execute bits and never consults the directory's own, so the entry was removable all along and the
    error belonged to `rmtree` - `remove_tree` chmods the path it cannot list, walks it, and removes it.
    The fixture is the real shape, a `tmpXXXXXXXX` holding a `clone/` holding a `0200` directory holding a
    file, and the assertion is that the whole tree is gone and the run still exits 0.
    """
    parent = tempfile.mkdtemp(prefix="prune-scratch-fixture-")
    root = os.path.join(parent, "tmp")
    os.mkdir(root)
    deep = os.path.join(root, "tmp05y89eq0", "clone", "tmp", "tmp03o6g4vg")
    os.makedirs(deep)
    with open(os.path.join(deep, "payload"), "w") as handle:
        handle.write("x")
    os.chmod(deep, 0o200)                                       # written, never listable
    os.utime(os.path.join(root, "tmp05y89eq0"), (NOW - 40 * DAY, NOW - 40 * DAY))
    try:
        code, out, err = run_both("--dir", root, "--apply")
        check(code == 0, "an entry whose own mode hides its contents still comes off", "%s %s" % (code, err))
        check("removed 1 entries" in out and "failed" not in out,
              "it is counted removed, not as a failure", "%s %s" % (out, err))
        check(not os.path.exists(deep), "the unreadable directory came off too, not only its parent",
              str(os.listdir(root)))
    finally:
        if os.path.isdir(deep):
            os.chmod(deep, 0o700)                               # 0200 also blocks the teardown's walk
        shutil.rmtree(parent, ignore_errors=True)


def test_only_a_permission_error_is_attributed_to_ownership():
    """EBUSY on an entry owned by another user is still a failure: ownership explains EACCES, not any errno.

    The plan is written out instead of built, because the verdict on one entry is what is under test and
    the filesystem has nothing to say once `remove_entry` and `entry_owner` have answered.
    """
    plan = {"path": os.path.join(tempfile.gettempdir(), "prune-scratch-not-a-directory"),
            "removable": {"scratch": [{"name": "tmpjbinouwg", "age_days": 40}]}}
    original_remove, original_owner = ps.remove_entry, ps.entry_owner

    def busy_remove(path):
        """Refuse the entry the way a stuck mount does, with an errno ownership cannot account for."""
        raise OSError(errno.EBUSY, "Device or resource busy")

    def root_owner(path):
        """Say the entry belongs to root, so only the errno can decide the bucket."""
        return 0

    ps.remove_entry, ps.entry_owner = busy_remove, root_owner
    try:
        removed, errors, unremovable = ps.apply_plan(plan)
    finally:
        ps.remove_entry, ps.entry_owner = original_remove, original_owner
    check(removed == 0 and len(errors) == 1 and unremovable == [],
          "a non-permission errno on a foreign entry is a failure, not an unremovable",
          "removed=%s errors=%s unremovable=%s" % (removed, errors, unremovable))
    check("tmpjbinouwg" in errors[0] and "[Errno 16]" in errors[0],
          "the error line names the entry and the errno", str(errors))


def main():
    """Run every test function in this module and report the totals."""
    for name in sorted(globals()):
        if name.startswith("test_"):
            globals()[name]()
    print("test_prune_scratch.py: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
