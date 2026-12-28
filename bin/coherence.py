#!/usr/bin/env python3
"""The four connections the design council asked to be checked, in one command.

PURPOSE
-------
A five-model review concluded the tree has accreted rooms that do not connect: state written and
never read, lanes with more than one thing able to schedule them, facts with a second writer, and
scripts in bin/ nothing reaches. This module turns the review's five-minute test into one command,
so the question is asked by a gate instead of by memory:

  1. every record kind written under $FLEET_FILTER_STATE has an operational reader - a unit,
     bin/dispatch.py, or a script - not just tests or docs;
  2. every lane has exactly one scheduling surface: config/lanes.json is the registry, the six
     per-lane systemd timers are generated and disabled, and the dispatcher is the scheduler;
  3. every known fact has one writer: a single owning module, and no second writer;
  4. every script in bin/ is reachable from a unit ExecStart, the dispatch registry, or another
     reachable script; the unreachable ones are either in the tooling manifest
     (config/tooling.json) with the document that tells a human when to run them, or moved to
     archive/.

How the model is kept honest
----------------------------
The record kinds, the known facts and their owners are declared below, next to the checks that
enforce them - the same arrangement bin/loop-units.py makes for the unit lists and
config/lanes.json makes for the lanes. A declaration is only as good as its freshness, so every
check verifies the model against the tree rather than trusting it:

  * a declared writer or reader must exist and must reference the record's path token in its code
    (comments and docstrings do not count - a mention in prose is not a participant);
  * a fact's participants are every operational file whose code touches the fact's path token, and
    every participant must carry a declared role. A file that touches a fact and carries no role is
    reported as a possible second writer and fails the check: the check cannot tell a new reader
    from a new writer, so it refuses to guess;
  * a manifest entry must name a script that exists in bin/, and a manifest entry for a script that
    has since become reachable is stale and reported.

What counts as a reader
-----------------------
Operational means code that runs: a systemd unit's ExecStart, bin/dispatch.py, or a script in the
tree. Tests and docs are not readers - a record whose only consumer is a test or a paragraph is
exactly the disconnected room this check exists to find. One deliberate exception is declared below
as an OUTPUT: the daily digest page is written under the state root and read by a person in the
daily review (docs/operations/RELEASE-LOOP.md), never by a script. It is reported with its document
instead of being forced to name a script reader it does not have.

Reachability roots
------------------
  * every systemd unit's ExecStart, resolved to a repository script through the install maps
    (bin/install-runtime.sh's SCRIPTS, config/lanes.json's install pairs), a basename match, or a
    "installed from bin/<script>" comment in the unit file;
  * every script config/lanes.json names (chain steps, install keys, session scripts);
  * every script the CI workflows run (bin/check.sh is the gate CI runs, .github/workflows/checks.yml).

Edges are references in code, not mentions in prose: for Python, string constants outside docstrings;
for shell, non-comment lines. A script named only in another script's docstring is not reachable
through it.

Exit codes
----------
    0   no hard failure
    1   a hard failure: a record kind with a writer and no reader, two writers for one fact, a lane
        with more than one scheduling surface, or a bin/ script that is neither reachable nor in the
        manifest
    2   the check could not run: a model or tree inconsistency that is not one of the four above
        (a declared file missing where the check needs it to judge, an unreadable registry, a
        manifest entry whose document is gone)

Usage
-----
    bin/coherence.py report           # the human table
    bin/coherence.py report --json    # the same model as JSON
    bin/coherence.py check            # exit 1 only on the hard failures; wired into bin/check.sh
"""

import argparse
import ast
import json
import os
import re
import subprocess
import sys

REPO_ENV = "FLEET_FILTER_REPO"
MANIFEST_RELATIVE = os.path.join("config", "tooling.json")
# bin/export-public.py writes this into the tree it publishes; its presence distinguishes "the export
# pruned an internal document" from "the private tree lost one".
PUBLISH_MARKER = ".published-tree"

# The directories whose files are code that runs: a unit's ExecStart, the dispatcher, another
# script. A reader of a state record has to live in one of them - a test or a document is about the
# record, not a reader of it.
OPERATIONAL_PREFIXES = ("bin/", "web/", "detector/", "controller/", "scanner/", "tarpit/")
LANES_RELATIVE = os.path.join("config", "lanes.json")

# Participant scan scope: code that runs. config/ and systemd/ name the paths (environment
# variables, EnvironmentFile) but do not touch the records, so wiring is not participation.
PARTICIPANT_DIRS = ("bin", "web")


def repo_root():
    """The checkout whose tree is checked: $FLEET_FILTER_REPO, else this script's parent tree."""
    return os.environ.get(REPO_ENV) or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_text(path):
    """A file's text, or None when it cannot be read; callers treat None as "cannot verify"."""
    try:
        with open(path, errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def load_json(path):
    """A JSON file's contents, or raise a named ValueError so a broken input never passes quietly."""
    text = read_text(path)
    if text is None:
        raise ValueError("cannot read %s" % path)
    try:
        return json.loads(text)
    except ValueError as problem:
        raise ValueError("%s is not valid JSON: %s" % (path, problem))


# ---------------------------------------------------------------------------------------------
# The declared model: record kinds, known facts, and the digest page's documented human reader.
#
# tokens are literal substrings of the code that names the record; a participant is an operational
# file whose stripped code contains one of them. writers and readers are repository paths. roles
# declare every other participant and what it does with the record, so an undeclared toucher fails
# the check instead of passing as "probably a reader".
# ---------------------------------------------------------------------------------------------

RECORDS = (
    {
        "name": "lease table (checkout lease, lane leases)",
        "tokens": ['"leases"', "/leases"],
        "writers": ("bin/leases.py",),
        "readers": ("bin/leases.py",),
        "roles": {"bin/dispatch.py": "drives the table through bin/leases.py, never the files: it "
                                     "acquires, renews and releases the checkout and lane leases, and "
                                     "the names it uses are re-exported from the leaf",
                  "bin/lane-preconditions.py": "reads the table through bin/leases.py to answer "
                                               "no-competing-lease; it loaded the dispatcher to do it "
                                               "until 2026-12-14",
                  "bin/install-runtime.sh": "provisioner: creates the state directories",
                  "bin/journal.py": "records the reclaim stream in journal.jsonl; the "
                                    "leases/reclaimed.log path in its LEGACY table is that stream's "
                                    "old file, and it never creates, renews or releases a lease",
                  "bin/goals.py": "reads the table through bin/leases.py (read_lease/lease_state) to "
                                  "know when a goal is suppressed by a live pass or session; it never "
                                  "creates, renews or releases a lease"},
        "fact": {"owner": "bin/leases.py", "appenders": {},
                 "claim": "the checkout lease and every lane lease are leases.py's alone"},
    },
    {
        "name": "worktree lock",
        "tokens": ("worktree.lock",),
        "writers": ("bin/worktree-lock.sh",),
        "readers": ("bin/worktree-lock.sh",),
        "roles": {"bin/unstick.py": "names worktree.lock.holder only as an evidence path a repair "
                                    "session may read; commits go through bin/worktree-lock.sh and it "
                                    "never takes or writes the lock"},
        "fact": None,
    },
    {
        "name": "dispatch journal (outcomes.jsonl)",
        "tokens": ("outcomes.jsonl",),
        "writers": ("bin/dispatch.py", "bin/journal.py"),
        "readers": ("bin/digest.py", "bin/journal.py"),
        "roles": {"bin/journal.py":
                  "the one append/read chokepoint for the four event streams; rows keep the "
                  "domain schema, so dispatch.py still defines the dispatch row",
                  "bin/push-private.sh":
                  "the writer cutover moved it: the push outcome is appended through "
                  "bin/journal.py in dispatch.py's row shape, and the script no longer "
                  "opens the old file"},
        "fact": {"owner": "bin/dispatch.py",
                 "appenders": {"bin/journal.py":
                               "writes and reads every stream through one envelope and one lock"},
                 "claim": "one schema, one owner: dispatch.py"},
    },
    {
        "name": "dispatch pass evidence (run snapshots, item-worked)",
        "tokens": ("item-worked", "FLEET_FILTER_DISPATCH_WORKED"),
        "writers": ("bin/dispatch.py", "bin/cve-worker-drain.sh"),
        "readers": ("bin/dispatch.py",),
        "roles": {},
        "fact": None,
    },
    {
        "name": "lifecycle records",
        "tokens": ("lifecycle",),
        "writers": ("bin/loop-state.py",),
        "readers": ("bin/dispatch.py", "bin/cve-worker-drain.sh", "bin/ops-watch.py"),
        "roles": {"bin/revert-release.sh": "writes through bin/loop-state.py's CLI, never the file",
                  "bin/release-cve.sh": "moves a record through bin/loop-state.py's CLI, never the JSON "
                                       "(`record <CVE> --to reviewing --force`, the fix for "
                                       "CVE-2026-128988's PR #161 where the transition failed silently)",
                  "bin/reconcile-published.py":
                      "moves a record through bin/loop-state.py's transition(), never the JSON",
                  "bin/publish-if-drift.sh":
                      "runs bin/reconcile-published.py as a chain step; writes nothing itself",
                  "bin/prune-scratch.py":
                      "deletes stale scratch files whose names match a pattern list, including the "
                      "worktree-lifecycle-* copies tests leave behind; never reads or writes a record",
                  "bin/close-published-releases.py":
                      "reads one CVE's record to tell a published release from a leftover pull, then "
                      "closes the pull through the GitHub API; it never writes the JSON "
                      "(bin/loop-state.py owns it) - the fix for the nine leftover release pulls of "
                      "2026-12-17..21",
                  "bin/prs-needing-review.py":
                      "reads a pull's CVE record to skip a leftover whose state already reads "
                      "published, and writes only its own pid file in the state directory",
                  "bin/goals.py":
                      "reads the lifecycle records to answer whether queued work moved and whether "
                      "any record is parked; never writes a record"},
        "fact": {"owner": "bin/loop-state.py", "appenders": {},
                 "claim": "loop-state.py is the only module allowed to move a record"},
    },
    {
        "name": "candidate decisions ledger",
        "tokens": ("candidate-decisions",),
        "writers": ("bin/cve-dispatch.py", "bin/candidate-review.sh", "bin/loop-state.py",
                    "bin/journal.py", "bin/cve-backlog.py"),
        "readers": ("bin/loop-state.py", "bin/candidate-intake.sh", "bin/journal.py"),
        "roles": {"bin/journal.py":
                  "the append/read chokepoint; verdict shape stays loop-state.py's"},
        "fact": None,
    },
    {
        "name": "installation token path",
        "tokens": ("installation-token",),
        "writers": (),
        "readers": ("bin/token-file.sh",),
        "roles": {"bin/prune-scratch.py":
                      "names the path only in its list of stale token leftovers from before "
                      "bin/token-file.sh became the resolver; it never resolves or writes a token"},
        "fact": {"owner": "bin/token-file.sh", "appenders": {}, "owner_writes": False,
                 "claim": "one resolver decides where the token lives; nobody hard-codes the path"},
        "resolver_users": ("bin/publish-if-drift.sh", "bin/push-private.sh", "bin/release-cve.sh"),
    },
    {
        "name": "review claims",
        "tokens": ("review-claims",),
        "writers": ("bin/prs-needing-review.py",),
        "readers": ("bin/prs-needing-review.py",),
        "roles": {"bin/pr-review-worker.sh": "releaser: removes its own claim at session end (rm -f)"},
        "fact": {"owner": "bin/prs-needing-review.py", "appenders": {},
                 "claim": "only the selector creates or writes a claim; the worker only releases"},
    },
    {
        "name": "friction ledger (friction.jsonl)",
        "tokens": ("friction.jsonl",),
        "writers": ("bin/friction.py", "bin/friction-review.sh", "bin/journal.py"),
        "readers": ("bin/digest.py", "bin/friction-gate.py", "bin/friction-report.py",
                    "bin/goals.py", "bin/journal.py"),
        "roles": {"bin/journal.py":
                  "the append/read chokepoint; friction.py keeps the record shape and the fold",
                  "bin/goals.py":
                  "reads the folded ledger through bin/friction.py's read()/fold() to classify a "
                  "parked blocked/ item as done, deferred-in-window or stale; never writes"},
        "fact": {"owner": "bin/friction.py",
                 "appenders": {"bin/friction-review.sh":
                               "files the review session's decisions; the lane lease serialises it",
                               "bin/journal.py":
                               "appends and reads the stream through one envelope and one lock"},
                 "claim": "friction.py owns the record shape and the ledger lock"},
    },
    {
        "name": "friction queue",
        "tokens": ("friction-queue",),
        "writers": ("bin/friction-dispatch.py",),
        "readers": ("bin/friction-worker.sh", "bin/digest.py", "bin/friction-dispatch.py"),
        "roles": {"bin/goals.py": "reads blocked/ mtimes to answer whether a friction item has been "
                                  "parked longer than a day; never writes the queue"},
        "fact": None,
    },
    {
        "name": "friction expiry marker",
        "tokens": ("friction-last-expiry",),
        "writers": ("bin/friction-gate.py",),
        "readers": ("bin/digest.py",),
        "roles": {},
        "fact": None,
    },
    {
        "name": "work queue",
        "tokens": ("workqueue",),
        "writers": ("bin/cve-dispatch.py", "bin/candidate-review.sh"),
        "readers": ("bin/cve-worker-drain.sh", "bin/dispatch.py", "bin/ops-watch.py",
                    "bin/digest.py", "bin/loop-state.py", "bin/queue-item.py"),
        "roles": {"bin/cve-backlog.py": "reference: names the queue path",
                  "bin/cve-daily.sh": "reference: names the queue path",
                  "bin/publish-if-drift.sh": "reference: names the queue path",
                  "bin/close-published-releases.py":
                      "requeues a stale release's CVE through bin/queue-item.py (never writing the "
                      "JSON itself) and reads the queue path for FLEET_FILTER_QUEUE",
                  "bin/goals.py": "reads the queue items and blocked/ to answer whether work moved "
                                  "and nothing is parked; never adds, claims or removes an item"},
        "fact": None,
    },
    {
        "name": "triage run directories",
        "tokens": ("/triage", '"triage"'),
        "writers": ("bin/cve-daily.sh",),
        "readers": ("bin/candidate-intake.sh", "bin/digest.py", "bin/cve-dispatch.py"),
        "roles": {"bin/cve-triage.py": "writes the files inside a run directory; the directory "
                                        "itself arrives as --out-dir, named by the lane entry"},
        "fact": None,
    },
    {
        "name": "deferred intake ledger",
        "tokens": ("deferred.jsonl",),
        "writers": ("bin/cve-backlog.py",),
        "readers": ("bin/cve-backlog.py", "bin/cve-daily.sh"),
        "roles": {"bin/cve-dispatch.py": "reference: names the ledger"},
        "fact": None,
    },
    {
        "name": "blocked lane records",
        "tokens": ('os.path.join(state, "blocked"', 'os.path.join(STATE, "blocked"', "}/blocked"),
        "writers": ("bin/lane-preconditions.py",),
        "readers": ("bin/lane-preconditions.py",),
        "roles": {"bin/install-runtime.sh": "provisioner: creates the state directories"},
        "fact": None,
    },
    {
        "name": "webtree report",
        "tokens": ("webtree-report", "webtree_report"),
        "writers": ("bin/webtree-scan-host.sh",),
        "readers": ("web/sync.py",),
        "roles": {"bin/prune-scratch.py":
                      "matches the .webtree-report scratch filename when reaping; never reads or "
                      "writes a report"},
        "fact": None,
    },
    {
        "name": "quarantine journal and holds",
        "tokens": ("quarantine.json", "quarantine_journal"),
        "writers": ("bin/webtree-quarantine.py",),
        "readers": ("bin/webtree-quarantine.py", "web/sync.py"),
        "roles": {},
        "fact": None,
    },
    {
        "name": "triage feed cache",
        "tokens": ("FLEET_FILTER_CACHE",),
        "writers": ("bin/cve-triage.py",),
        "readers": ("bin/cve-triage.py",),
        "roles": {},
        "fact": None,
    },
)

# Terminal artifacts under the state root: written, read by a person, consumed by no script. They
# are reported with the document that says when a person reads them, and are not held to the
# operational-reader rule, because the rule exists to find rooms nothing connects to and a daily
# page a person reads is connected.
OUTPUTS = (
    {"name": "daily digest page",
     "writer": "bin/digest.py",
     "document": "docs/operations/RELEASE-LOOP.md",
     "when": "read by a person in the daily review; no script consumes it"},
)

# ---------------------------------------------------------------------------------------------
# Text stripping: code references only, never prose.
#
# Both the reachability edges and the participant scan look at code, not at mentions: a docstring
# or a comment naming a script or a record path does not make that script reachable and does not
# make that file a participant of the record.
# ---------------------------------------------------------------------------------------------

def strip_python_docstrings(source):
    """Python source with every docstring blanked, so a mention in prose is not a reference.

    Docstring nodes are located through the AST (a string expression that is the first statement of
    a module, function or class) and their lines are replaced by blank lines of the same length, so
    line numbers and the rest of the code survive untouched. A file that does not parse is an error
    the caller must see: guessing at its references is how a check passes for the wrong reason.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError as problem:
        raise ValueError("cannot parse the file to strip its docstrings: %s" % problem)
    lines = source.splitlines(keepends=True)
    ranges = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if not node.body:
            continue
        first = node.body[0]
        if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)):
            ranges.append((first.lineno, first.end_lineno))
    for start, end in ranges:
        for index in range(start - 1, end):
            if index < len(lines):
                lines[index] = "\n"
    return "".join(lines)


def strip_shell_comments(source):
    """Shell source without comment lines and trailing comments.

    A comment line is one whose first non-whitespace character is ``#``. A trailing comment is a
    `` #`` on a line whose quotes are balanced before it - the approximation is deliberate: the
    shapes that matter here are the usage headers (whole-line comments) and ``VAR=x # see bin/y``,
    and a hash inside a quoted string on such a line is rare enough that the check fails closed
    (a missed edge shows up as a false orphan a human classifies, never as a silent pass).
    """
    kept = []
    for line in source.splitlines():
        if line.lstrip().startswith("#"):
            continue
        hash_at = line.find(" #")
        if hash_at != -1 and line.count('"', 0, hash_at) % 2 == 0 \
                and line.count("'", 0, hash_at) % 2 == 0:
            line = line[:hash_at]
        kept.append(line)
    return "\n".join(kept)


def strip_source(relpath, source):
    """The code part of one file: docstrings and comments removed, everything else intact."""
    if relpath.endswith(".py"):
        return strip_python_docstrings(source)
    return strip_shell_comments(source)


def participant_files(root):
    """Every operational code file the participant scan covers: bin/ and web/'s Python."""
    found = []
    for directory in PARTICIPANT_DIRS:
        base = os.path.join(root, directory)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            path = os.path.join(base, name)
            if not os.path.isfile(path):
                continue
            if directory == "web" and not name.endswith(".py"):
                continue
            found.append(os.path.join(directory, name))
    return found


def stripped_code(root, relpath):
    """One file's code text for scanning, or None when it cannot be read or parsed."""
    source = read_text(os.path.join(root, relpath))
    if source is None:
        return None
    try:
        return strip_source(relpath, source)
    except ValueError:
        return None


def bin_scripts(root):
    """Every script in bin/, as repository-relative paths, sorted. Dotfiles are not scripts."""
    base = os.path.join(root, "bin")
    if not os.path.isdir(base):
        return []
    return sorted("bin/" + name for name in os.listdir(base)
                  if os.path.isfile(os.path.join(base, name)) and not name.startswith("."))


# ---------------------------------------------------------------------------------------------
# Reachability: roots (units, registry, CI) and edges (references in code).
# ---------------------------------------------------------------------------------------------

SCRIPT_TOKEN = re.compile(r"bin/([A-Za-z0-9._-]+)")
INSTALLED_TOKEN = re.compile(r"/usr/local/(?:s?bin)/([A-Za-z0-9._-]+)")
INSTALLED_FROM = re.compile(r"installed from bin/([A-Za-z0-9._-]+)")
DIRECT_SCRIPT = re.compile(r"\b(bin|web|detector|controller|scanner|tarpit)/([A-Za-z0-9._-]+\.[A-Za-z0-9]+)")


def lane_document(root):
    """config/lanes.json read and validated through bin/lane-registry.py, from this root."""
    sys.path.insert(0, os.path.join(root, "bin"))
    try:
        import importlib.util
        path = os.path.join(root, "bin", "lane-registry.py")
        spec = importlib.util.spec_from_file_location("coherence_lane_registry", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module.load(os.path.join(root, LANES_RELATIVE)), module


def installer_pairs(root):
    """The installer's resolved script pairs, asked of the installer itself.

    friction-240 renamed the hand-written array to `HAND_SCRIPTS` and `SCRIPTS` became a mapfile over
    `unique_pairs`; a regex reading the bash source lost the map and reported bin/github-audit.py and
    bin/prune-scratch.py as orphans (friction-244). The name of a bash variable is not the contract;
    the pairs the installer resolves are. bin/install-runtime.sh --list-pairs prints those pairs as
    `source<TAB>installed`, using the one unique_pairs implementation, and this check consumes that
    answer instead of parsing the script's source. A failed listing is a named error, never an empty
    map - an unreadable answer must not turn every hand-installed script into an orphan.
    """
    script = os.path.join(root, "bin", "install-runtime.sh")
    if not os.path.isfile(script):
        # A minimal tree (a fixture, or an export that ships no installer) has no installer pairs to
        # contribute; the registry and basename layers of install_map still answer for the scripts it
        # does ship. A tree that does ship the installer must get a readable answer from it.
        return {}
    env = dict(os.environ)
    env["FLEET_FILTER_REPO"] = root
    env["PYTHON"] = sys.executable
    try:
        done = subprocess.run(["bash", script, "--list-pairs"], capture_output=True, text=True,
                              timeout=60, env=env)
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise ValueError("cannot list installer pairs: %s" % problem)
    if done.returncode != 0:
        tail = (done.stderr or done.stdout).strip().splitlines()
        raise ValueError("cannot list installer pairs: exit %d%s"
                         % (done.returncode, (": " + tail[-1]) if tail else ""))
    pairs = {}
    for number, line in enumerate(done.stdout.splitlines(), 1):
        if not line.strip():
            continue
        if "\t" not in line:
            raise ValueError("cannot list installer pairs: line %d is not source<TAB>installed: %r"
                             % (number, line))
        source, installed = [part.strip() for part in line.split("\t", 1)]
        if not source or not installed:
            raise ValueError("cannot list installer pairs: line %d is empty on one side: %r"
                             % (number, line))
        pairs[installed] = source if source.startswith("bin/") else "bin/" + source
    if not pairs:
        raise ValueError("cannot list installer pairs: the installer named no script pair")
    return pairs


def install_map(root, document):
    """installed name -> repository script, from both install lists the tree ships.

    bin/install-runtime.sh's script arrays cover the control-node runtime and config/lanes.json's
    install pairs cover the lanes; a name in neither is also matched by basename, because a unit
    that starts /usr/local/bin/ensure-testnet-addrs.sh means bin/ensure-testnet-addrs.sh and the
    tree says so without a table.

    The installer's half is asked of the installer through installer_pairs() - the pair list is not
    re-parsed from bash source; see that helper for the rename that broke the regex (friction-244).
    """
    mapping = {}
    mapping.update(installer_pairs(root))
    for script, installed in sorted(load_install_pairs(document).items()):
        mapping[installed] = script
    for script in bin_scripts(root):
        mapping.setdefault(os.path.basename(script), script)
    return mapping


def load_install_pairs(document):
    """The registry's install pairs as {repository script: installed name}, from the document."""
    pairs = {}
    for lane in document.values():
        for script, installed in lane.get("install", {}).items():
            pairs.setdefault(script, installed)
    return pairs


def unit_scripts(root, mapping):
    """Every script the units run, and the installed names that resolve to none of them.

    A unit is believed through its ExecStart lines and its own comments: a ``bin/<script>`` path in
    an ExecStart, an installed name resolved through the install maps or by basename, and an
    ``installed from bin/<script>`` comment, which is how the host units that ship their unit file
    from this repository name their source (fleet-filter-webtree-audit.service already does it).
    """
    roots = set()
    unresolved = []
    unit_dir = os.path.join(root, "systemd")
    names = sorted(os.listdir(unit_dir)) if os.path.isdir(unit_dir) else []
    for name in names:
        if not name.endswith(".service"):
            continue
        text = read_text(os.path.join(unit_dir, name))
        if text is None:
            unresolved.append("%s: cannot read" % name)
            continue
        for match in INSTALLED_FROM.finditer(text):
            script = "bin/" + match.group(1)
            if script in bin_scripts(root):
                roots.add(script)
        for line in text.splitlines():
            if not line.startswith("ExecStart="):
                continue
            for match in SCRIPT_TOKEN.finditer(line):
                script = "bin/" + match.group(1)
                if script in bin_scripts(root):
                    roots.add(script)
            for match in DIRECT_SCRIPT.finditer(line):
                script = "%s/%s" % (match.group(1), match.group(2))
                if os.path.isfile(os.path.join(root, script)):
                    roots.add(script)
            for match in INSTALLED_TOKEN.finditer(line):
                installed = match.group(1)
                script = mapping.get(installed)
                if script and script in bin_scripts(root):
                    roots.add(script)
                elif installed not in mapping:
                    unresolved.append("%s: %s" % (name, installed))
    return roots, unresolved


def registry_scripts(root, document):
    """Every script the dispatch registry names: chain steps, install keys, session scripts."""
    roots = set()
    for lane in document.values():
        for step in lane.get("chain", ()):
            script = step.split()[0]
            if script.startswith("bin/"):
                roots.add(script)
        for script in lane.get("install", {}):
            roots.add(script)
        for session in lane.get("sessions", ()):
            roots.add(session.get("script", ""))
    return {script for script in roots if script}


def ci_scripts(root):
    """Every script the CI workflows run: .github/workflows/ names bin/check.sh, the gate."""
    roots = set()
    workflow_dir = os.path.join(root, ".github", "workflows")
    names = sorted(os.listdir(workflow_dir)) if os.path.isdir(workflow_dir) else []
    for name in names:
        text = read_text(os.path.join(workflow_dir, name)) or ""
        for match in SCRIPT_TOKEN.finditer(text):
            roots.add("bin/" + match.group(1))
    return roots


def code_references(root, scripts, relpath):
    """The scripts one script references in its code: path tokens and bare script names.

    Python is read through its AST so docstrings never contribute; the bare-name rule exists for
    the os.path.join(REPO, "bin", "<name>") and spec_from_file_location shapes, where the constant
    carrying the name does not carry the "bin/" prefix. Shell is read without its comments.
    """
    code = stripped_code(root, relpath)
    if code is None:
        return set()
    referenced = set()
    for match in SCRIPT_TOKEN.finditer(code):
        candidate = "bin/" + match.group(1)
        if candidate in scripts and candidate != relpath:
            referenced.add(candidate)
    if relpath.endswith(".py"):
        try:
            tree = ast.parse(read_text(os.path.join(root, relpath)))
        except (SyntaxError, OSError):
            tree = None
        if tree is not None:
            names = {os.path.basename(script) for script in scripts}
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if node.value in names and "bin/" + node.value != relpath:
                        referenced.add("bin/" + node.value)
    else:
        for script in scripts:
            if script != relpath and os.path.basename(script) in code:
                # A bare name in shell code counts only when the script is named as its own word:
                # at the start of a line, after whitespace or a quote, or as a path fragment such as
                # bin/foo.sh. A name merely embedded inside a longer token (my-cve-worker.sh) never
                # matches; a plain "cve-worker.sh" on its own does.
                if re.search(r"(bin/|^|[\s\"'/])%s([\s\"']|$)" % re.escape(os.path.basename(script)),
                             code, re.M):
                    referenced.add(script)
    return referenced


def reachability(root):
    """(reachable, unreachable, unresolved, edges): what runs, what nothing runs, and why.

    Roots are what units, the dispatch registry, and CI actually run - including scripts outside
    bin/ (web/sync.py is a console unit's ExecStart and it runs bin/container-inventory.py).
    Traversal passes through non-bin scripts too; only bin/ scripts get a reachable/unreachable
    verdict, because the council's rule is about bin/. Docstrings and comments are stripped first:
    a script named only in a comment is not run by the script that names it.
    """
    document, _registry_module = lane_document(root)
    mapping = install_map(root, document)
    scripts = set(bin_scripts(root))
    unit_roots, unresolved = unit_scripts(root, mapping)
    roots = set(unit_roots) | set(registry_scripts(root, document)) | set(ci_scripts(root))
    edges = {}
    pending = sorted(roots)
    seen = set()
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        if current == "bin/coherence.py":
            # The checker declares scripts in its model tables; a declaration is not an invocation.
            # Without this, the check would make every script it names reachable through itself.
            edges[current] = []
            continue
        referenced = code_references(root, scripts, current)
        edges[current] = sorted(referenced)
        for target in referenced:
            if target not in seen:
                pending.append(target)
    reachable = sorted(script for script in seen if script in scripts)
    unreachable = sorted(scripts - seen)
    return {"reachable": reachable, "unreachable": unreachable, "unresolved": sorted(unresolved),
            "edges": edges, "roots": sorted(roots)}


# ---------------------------------------------------------------------------------------------
# Check 2: every lane has exactly one scheduling surface.
# ---------------------------------------------------------------------------------------------

def lane_surfaces(root, document, registry_module):
    """Per lane, the surfaces that can schedule it, and every way that count is wrong.

    A dispatcher-driven lane is scheduled by the dispatcher and by nothing else: its own timer is
    generated from the registry, installed, and disabled by bin/install-runtime.sh, and its service
    exists only so a person can start the lane by hand - it is not a second scheduler. A second
    surface is any other unit whose ExecStart (or installed-from comment) runs one of the lane's
    scripts - that unit is a scheduler racing the dispatcher for the same work, which is the
    arrangement bin/dispatch.py exists to replace. Unit drift (a shipped unit that is not what the
    registry generates) is reported too: a surface whose bytes disagree with the registry is a
    surface nobody can reason about.
    """
    findings = []
    lanes_report = []
    unit_dir = os.path.join(root, "systemd")
    mapping = install_map(root, document)
    unit_sources = {}
    names = sorted(os.listdir(unit_dir)) if os.path.isdir(unit_dir) else []
    for name in names:
        if not name.endswith(".service"):
            continue
        text = read_text(os.path.join(unit_dir, name)) or ""
        runs = set()
        for match in INSTALLED_FROM.finditer(text):
            runs.add("bin/" + match.group(1))
        for line in text.splitlines():
            if not line.startswith("ExecStart="):
                continue
            for match in SCRIPT_TOKEN.finditer(line):
                runs.add("bin/" + match.group(1))
            for match in INSTALLED_TOKEN.finditer(line):
                script = mapping.get(match.group(1))
                if script:
                    runs.add(script)
        unit_sources[name] = runs
    for name, lane in document.items():
        surfaces = []
        if lane.get("dispatcher_driven"):
            surfaces.append("dispatcher (fleet-filter-dispatch.service)")
        else:
            surfaces.append("own timer (%s)" % lane["unit"]["timer"])
        chain = set()
        for step in lane.get("chain", ()):
            chain.add(step.split()[0])
        for script in lane.get("install", {}):
            chain.add(script)
        for unit_name, runs in sorted(unit_sources.items()):
            if unit_name == lane["unit"]["service"]:
                continue
            overlap = runs & chain
            if overlap:
                surfaces.append("%s runs %s" % (unit_name, ", ".join(sorted(overlap))))
        if len(surfaces) > 1:
            findings.append("lane %s has %d scheduling surfaces: %s"
                            % (name, len(surfaces), "; ".join(surfaces)))
        lanes_report.append({"lane": name, "surfaces": surfaces,
                             "dispatcher_driven": bool(lane.get("dispatcher_driven"))})
    # Byte equality between the registry's rendering and systemd/ is a private-tree invariant. The
    # export rewrites deployment identifiers on purpose (login account becomes service account), so a
    # published tree can never match the renderer byte for byte - comparing there fails the public gate
    # for a change that is correct, and the schedule itself is still checkable by eye.
    if PUBLISH_MARKER in os.listdir(root):
        lanes_report.append({"units": "not compared: published tree (identifiers are rewritten)"})
    else:
        problems = registry_module.check(document=document,
                                         systemd_directory=os.path.join(root, "systemd"))
        for problem in problems:
            findings.append("scheduling surface drift: %s" % problem)
    return lanes_report, findings


# ---------------------------------------------------------------------------------------------
# Checks 1 and 3: record kinds and their readers; facts and their writers.
# ---------------------------------------------------------------------------------------------

def participants(root, tokens):
    """Operational files whose code contains any of the tokens: the record's touching surface.

    bin/coherence.py is excluded by design: it declares the model, so every token appears in its
    text, and a declaration is not participation in the record it describes.
    """
    found = []
    for relpath in participant_files(root):
        if relpath == "bin/coherence.py":
            continue
        code = stripped_code(root, relpath)
        if code is None:
            continue
        if any(token in code for token in tokens):
            found.append(relpath)
    return sorted(found)


def records_check(root, records):
    """Check 1 (and the model-freshness half of check 3): every declared row against the tree.

    Returns (problems, model_errors, report_rows). A problem is a hard failure of check 1: a kind
    with a writer and no reader that exists and references the record. A model error is a declared
    file that cannot be found at all - the check cannot judge that kind, and says so instead of
    passing it (exit 2 territory, kept separate so the report can name it).
    """
    problems = []
    model_errors = []
    rows = []
    for record in records:
        name = record["name"]
        tokens = record["tokens"]
        touching = participants(root, tokens)
        declared = set(record["writers"]) | set(record["readers"]) | set(record.get("roles", {}))
        for relpath in touching:
            if relpath not in declared:
                problems.append("record kind %r: %s touches the record in code but carries no "
                                "declared role - a possible second writer" % (name, relpath))
        writers = [path for path in record["writers"]]
        readers = [path for path in record["readers"]]
        for relpath in writers + readers:
            if not os.path.isfile(os.path.join(root, relpath)):
                model_errors.append("record kind %r: declared %s does not exist" % (name, relpath))
                continue
            code = stripped_code(root, relpath) or ""
            if not any(token in code for token in tokens):
                model_errors.append("record kind %r: declared %s does not reference the record"
                                    % (name, relpath))
        # The council's rule is an *operational* reader - a unit's script, the dispatcher, another
        # script - not a test that imports the writer and not a document that names it. A reader
        # under tests/ or docs/ is prose about the record, not a reader of it.
        for relpath in readers:
            if not relpath.startswith(OPERATIONAL_PREFIXES):
                problems.append("record kind %r: reader %s is not an operational file - tests and "
                                "docs are not readers" % (name, relpath))
        if writers and not readers:
            problems.append("record kind %r has writers and no reader" % name)
        rows.append({"kind": name, "writers": writers, "readers": readers,
                     "touching": touching, "fact": record.get("fact")})
    return problems, model_errors, rows


def facts_check(root, records):
    """Check 3: the known facts, one owner each, no undeclared second writer.

    The enforcement has three edges, and together they are what "one writer" means in a tree that
    appends from more than one place:

      * the fact declares exactly one owner, and the owner's code writes the record;
      * every operational file whose code touches the fact's path must carry a declared role -
        owner, declared appender (with the reason written down), reader, or a named other role. A
        toucher with no role fails: the check will not guess whether it reads or writes;
      * a fact whose owner is not among the writers fails: ownership without the write path is a
        claim about a file nobody checked.
    """
    findings = []
    rows = []
    for record in records:
        fact = record.get("fact")
        if not fact:
            continue
        name = record["name"]
        owner = fact["owner"]
        appenders = fact.get("appenders", {})
        if fact.get("owner_writes", True) and owner not in record["writers"]:
            findings.append("fact %r: owner %s is not among the declared writers" % (name, owner))
        # One writer, plus appenders written down with their reason: a writer that is neither the
        # owner nor a declared appender is a second writer the fact never admitted.
        for writer in record["writers"]:
            if writer != owner and writer not in appenders:
                findings.append("fact %r: writer %s is neither the owner %s nor a declared "
                                "appender - a second writer" % (name, writer, owner))
        if not os.path.isfile(os.path.join(root, owner)):
            findings.append("fact %r: owner %s does not exist" % (name, owner))
        touching = participants(root, record["tokens"])
        allowed = set(record["writers"]) | set(record["readers"]) | set(record.get("roles", {}))
        allowed |= set(appenders)
        for relpath in touching:
            if relpath not in allowed:
                findings.append("fact %r: %s touches the record but is not a declared writer, "
                                "appender, reader or role-holder - a possible second writer"
                                % (name, relpath))
        for relpath, reason in sorted(appenders.items()):
            if relpath in record["writers"] and reason:
                continue
            findings.append("fact %r: declared appender %s is not a declared writer" % (name, relpath))
        resolver_users = record.get("resolver_users", ())
        for relpath in resolver_users:
            code = stripped_code(root, relpath)
            if code is None or "token-file.sh" not in code:
                findings.append("fact %r: %s does not resolve the path through the owner"
                                % (name, relpath))
        rows.append({"fact": name, "owner": owner, "claim": fact.get("claim", ""),
                     "writers": list(record["writers"]), "appenders": dict(appenders),
                     "readers": list(record["readers"]), "touching": touching})
    return findings, rows


def outputs_check(root, outputs):
    """The terminal artifacts: each must still have its writer and its documented human reader."""
    rows = []
    for output in outputs:
        document = output["document"]
        if not os.path.isfile(os.path.join(root, document)):
            rows.append({"name": output["name"], "writer": output["writer"],
                         "document": document, "problem": "the document is gone"})
            continue
        rows.append({"name": output["name"], "writer": output["writer"], "document": document,
                     "when": output.get("when", "")})
    return rows


# ---------------------------------------------------------------------------------------------
# The tooling manifest: the unreachable scripts a document tells a human when to run.
# ---------------------------------------------------------------------------------------------

def load_manifest(root):
    """config/tooling.json, validated enough to be believed; a broken manifest is an error, not a pass."""
    path = os.path.join(root, MANIFEST_RELATIVE)
    document = load_json(path)
    if not isinstance(document, dict) or not isinstance(document.get("tools"), list):
        raise ValueError("%s must be an object with a tools array" % MANIFEST_RELATIVE)
    seen = set()
    for entry in document["tools"]:
        script = entry.get("script", "")
        if not script.startswith("bin/"):
            raise ValueError("manifest: script %r must be a bin/ path" % script)
        if script in seen:
            raise ValueError("manifest: %s is listed twice" % script)
        seen.add(script)
        for field in ("document", "when"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError("manifest: %s needs a non-empty %s" % (script, field))
        document_path = os.path.join(root, entry["document"])
        if not os.path.isfile(document_path):
            # A published tree prunes internal design docs. Refusing the whole check would make the
            # public gate red for a manifest that is correct in the private tree; silently dropping the
            # entry would hide a genuinely dead document privately. So: error in a full tree, report in
            # a partial one, and say which.
            if PUBLISH_MARKER in os.listdir(root):
                entry["_unpublished_document"] = True
                continue
            raise ValueError("manifest: %s names a document that does not exist: %s"
                             % (script, entry["document"]))
    return document


# ---------------------------------------------------------------------------------------------
# Orchestration: collect the whole model, render it, and decide the exit status.
# ---------------------------------------------------------------------------------------------

def collect(root, records=None, outputs=None):
    """Every finding of the four checks against one root, as the model the report and JSON render.

    The record tables can be overridden so a test can prove each hard failure is caught by a shape
    of its own; the defaults are the declared model above. A registry or manifest that cannot be
    read raises a named error - the check fails closed rather than reporting a tree it could not
    see. Facts ride on the record rows: a record whose row carries a "fact" is a known fact.
    """
    records = RECORDS if records is None else records
    outputs = OUTPUTS if outputs is None else outputs
    document, registry_module = lane_document(root)
    manifest = load_manifest(root)
    reach = reachability(root)
    manifest_scripts = {entry["script"]: entry for entry in manifest["tools"]}
    unreachable_unmanifested = []
    for script in reach["unreachable"]:
        if script not in manifest_scripts:
            unreachable_unmanifested.append(script)
    stale_manifest = sorted(script for script in manifest_scripts if script not in reach["unreachable"])
    lanes_report, lane_findings = lane_surfaces(root, document, registry_module)
    record_problems, record_model_errors, record_rows = records_check(root, records)
    fact_findings, fact_rows = facts_check(root, records)
    output_rows = outputs_check(root, outputs)
    hard = []
    hard.extend(record_problems)
    hard.extend(lane_findings)
    hard.extend(fact_findings)
    hard.extend("bin/ script neither reachable nor in the tooling manifest: %s" % script
                for script in unreachable_unmanifested)
    model_errors = list(record_model_errors)
    return {
        "root": root,
        "records": record_rows,
        "facts": fact_rows,
        "outputs": output_rows,
        "lanes": lanes_report,
        "reachability": reach,
        "manifest": manifest_scripts,
        "stale_manifest": stale_manifest,
        "hard_failures": hard,
        "model_errors": model_errors,
    }


def render_report(model):
    """The human table: one block per check, the findings first, the model after."""
    lines = []
    lines.append("coherence report (%s)" % model["root"])
    lines.append("")
    if model["hard_failures"]:
        lines.append("HARD FAILURES (%d)" % len(model["hard_failures"]))
        for finding in model["hard_failures"]:
            lines.append("  - %s" % finding)
        lines.append("")
    if model["model_errors"]:
        lines.append("MODEL ERRORS - the check could not judge these (%d)" % len(model["model_errors"]))
        for error in model["model_errors"]:
            lines.append("  - %s" % error)
        lines.append("")
    lines.append("[1] state records under $FLEET_FILTER_STATE")
    lines.append("    %-46s %-8s %s" % ("kind", "fact", "writers -> readers"))
    for row in model["records"]:
        fact = "single writer" if row["fact"] else "-"
        lines.append("    %-46s %-8s %s -> %s" % (row["kind"][:46], fact,
                                                  ", ".join(row["writers"]) or "-",
                                                  ", ".join(row["readers"]) or "-"))
    lines.append("    outputs (read by a person, not a script):")
    for row in model["outputs"]:
        problem = row.get("problem", "")
        lines.append("      %-24s %s <- %s%s" % (row["name"], row["document"], row["writer"],
                                                 " [%s]" % problem if problem else ""))
    lines.append("")
    lines.append("[2] lanes and scheduling surfaces")
    for row in model["lanes"]:
        lines.append("    %-16s %s" % (row["lane"], "; ".join(row["surfaces"])))
    lines.append("")
    lines.append("[3] known facts")
    for row in model["facts"]:
        appenders = ", ".join("%s (%s)" % (path, why) for path, why in sorted(row["appenders"].items()))
        lines.append("    %-28s owner %s" % (row["fact"], row["owner"]))
        lines.append("      claim: %s" % row["claim"])
        if appenders:
            lines.append("      declared appenders: %s" % appenders)
    lines.append("")
    lines.append("[4] reachability")
    reach = model["reachability"]
    lines.append("    bin/ scripts: %d; reachable: %d; unreachable: %d"
                 % (len(reach["reachable"]) + len(reach["unreachable"]),
                    len(reach["reachable"]), len(reach["unreachable"])))
    for script in reach["unreachable"]:
        entry = model["manifest"].get(script)
        if entry:
            lines.append("      %-38s (b) %s" % (script, entry["document"]))
            lines.append("        when: %s" % entry["when"])
        else:
            lines.append("      %-38s ORPHAN - not reachable, not in the manifest" % script)
    if reach["unresolved"]:
        lines.append("    unit commands that resolve to no repository script:")
        for item in reach["unresolved"]:
            lines.append("      %s" % item)
    if model["stale_manifest"]:
        lines.append("    manifest entries that are now reachable (stale):")
        for script in model["stale_manifest"]:
            lines.append("      %s" % script)
    lines.append("")
    return "\n".join(lines)


def check(root):
    """Run the four checks and return (status, lines): 0 clean, 1 a hard failure, 2 could not run."""
    try:
        model = collect(root)
    except (ValueError, OSError) as problem:
        return 2, ["coherence: cannot run: %s" % problem]
    lines = []
    for finding in model["hard_failures"]:
        lines.append("hard: %s" % finding)
    for error in model["model_errors"]:
        lines.append("error: %s" % error)
    if model["hard_failures"]:
        return 1, lines
    if model["model_errors"]:
        return 2, lines
    return 0, lines or ["coherence: every room connects"]


def main(argv=None):
    """CLI entry point: report (with --json) or check."""
    parser = argparse.ArgumentParser(
        description="The coherence check: records have readers, lanes have one scheduler, "
                    "facts have one writer, scripts are reachable")
    parser.add_argument("command", choices=("report", "check"))
    parser.add_argument("--json", action="store_true", help="report: emit the model as JSON")
    parser.add_argument("--root", default=None,
                        help="the checkout to check (default: $FLEET_FILTER_REPO or this tree)")
    args = parser.parse_args(argv)
    root = args.root or repo_root()
    if args.command == "check":
        status, lines = check(root)
        for line in lines:
            print(line)
        return status
    try:
        model = collect(root)
    except (ValueError, OSError) as problem:
        sys.stderr.write("coherence: cannot run: %s\n" % problem)
        return 2
    if args.json:
        printable = {key: value for key, value in model.items() if key != "reachability"}
        printable["reachability"] = {key: value for key, value in model["reachability"].items()
                                     if key != "edges"}
        print(json.dumps(printable, indent=2, sort_keys=True))
        return 0
    print(render_report(model))
    return 0


if __name__ == "__main__":
    sys.exit(main())
