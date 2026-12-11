#!/usr/bin/env python3
"""Record a correction to a ledger entry, in the entry, rather than only in the commit that made it.

Why this exists
---------------
Technical Report 001 keeps a numbered corrections log beside the report, so a reader can see what changed
after publication and why. This project's equivalent is the exploit ledger: a verdict or an evidence
claim gets corrected by review, and today the only trace is a commit message - `what PR #67's review
found` - which a reader of the ledger never sees and which cannot be checked.

A correction is appended to the entry's own manifest, numbered, with what changed and why. It does not
rewrite history: the old claim stays in the record's history and the correction says what replaced it.

Which ledger gets edited
------------------------
`--repo` names the checkout, and a worktree is the case that needs it (friction-103). The dispatch
environment sets `FLEET_FILTER_REPO` to the main checkout even when the session is working in
`tmp/worktrees/<CVE>`, so a run from the worktree addressed main's entry and refused the worktree's own
- the workaround on record was `FLEET_FILTER_REPO=$PWD bin/correction.py ...`, an environment override
standing in for a flag the tool never had (lab/apps/apim.md:212). Resolution order is `--repo`, then
`$FLEET_FILTER_REPO`, then the checkout this script lives in: the environment still outranks the
fallback because bin/install-runtime.sh copies this file to /usr/local/sbin, where the `__file__`
fallback alone would look in /usr/local/lab and find every entry missing. A flag beats an override
because the target ends up written in the command line the commit quotes, not in somebody's shell.

Exit codes: 0 recorded; 1 refused (unknown entry, blank fields); 2 the manifest could not be read.
"""

import argparse
import json
import os
import sys
import time


def repo_root(repo=None):
    """The checkout whose ledger this run edits: --repo, then $FLEET_FILTER_REPO, then this file's parent.

    Each rung exists for a different caller, and the order is the decision (friction-103):

    * `--repo` first, because a caller that names a checkout said so in the command line that gets
      recorded in the commit - an override in somebody's environment says nothing to the next reader,
      and a session working in `tmp/worktrees/<CVE>` cannot reach the worktree's entries without one.
    * `$FLEET_FILTER_REPO` next: bin/install-runtime.sh copies this file to /usr/local/sbin, where
      resolving the ledger relative to __file__ looks in /usr/local/lab and every entry appears
      missing, so the installed copy and the systemd unit need the environment to say otherwise.
    * this script's own checkout last, which is what makes a scratch checkout or a worktree copy of
      the repo work with nothing set.

    Resolved per call, not once at import, so a test - or a shell - that changes the environment after
    importing still gets what the environment says now.
    """
    return os.path.abspath(repo or os.environ.get("FLEET_FILTER_REPO")
                           or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def ledger_dir(repo=None):
    """The exploits ledger inside `repo` - the directory every entry's manifest lives under."""
    return os.path.join(repo_root(repo), "lab", "exploits")


# The checkout this run edits, resolved by repo_root() above: bin/install-runtime.sh copies this to
# /usr/local/sbin and the systemd unit sets FLEET_FILTER_REPO, which is why the environment has to
# outrank this file's own location. The constants are that rule's answer with no arguments, kept
# because callers and tests read the module values rather than the command line.
REPO = repo_root()
LEDGER = os.path.join(REPO, "lab", "exploits")


def manifest_path(cve, ledger=None):
    """Where one entry's manifest lives."""
    return os.path.join(ledger or LEDGER, cve, "manifest.json")


def load(cve, ledger=None):
    """Read one manifest; an unknown entry is an error rather than a new file."""
    path = manifest_path(cve, ledger)
    try:
        with open(path) as handle:
            return path, json.load(handle)
    except FileNotFoundError:
        raise SystemExit("correction: no ledger entry %s (%s)" % (cve, path))
    except ValueError as problem:
        raise SystemExit("correction: %s is not valid JSON: %s" % (path, problem))


def add(cve, what, why, was="", ledger=None):
    """Append one numbered correction and return it."""
    if not what.strip() or not why.strip():
        raise SystemExit("correction: --what and --why are required; a correction without a reason "
                         "is indistinguishable from a silent edit")
    path, manifest = load(cve, ledger)
    corrections = manifest.setdefault("corrections", [])
    if not isinstance(corrections, list):
        raise SystemExit("correction: %s has a non-list corrections field" % path)
    record = {
        "n": len(corrections) + 1,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "what": what.strip(),
        "why": why.strip(),
    }
    if was.strip():
        record["was"] = was.strip()
    corrections.append(record)
    # Write through a temporary file in the same directory: a half-written manifest is a ledger
    # entry the gate cannot read, and the gate reads every entry.
    temporary = path + ".new"
    with open(temporary, "w") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)
    return record


def main(argv=None):
    """Command line: add a correction, or list an entry's corrections."""
    parser = argparse.ArgumentParser(description="Record a correction to a ledger entry.")
    parser.add_argument("cve")
    parser.add_argument("--what", default="", help="what the record said, and what it says now")
    parser.add_argument("--why", default="", help="the evidence that forced the change")
    parser.add_argument("--was", default="", help="the superseded value, quoted")
    parser.add_argument("--list", action="store_true", help="print the entry's corrections")
    parser.add_argument("--repo", default=None,
                        help="the checkout whose ledger to edit (default: $FLEET_FILTER_REPO, else the "
                             "checkout this script lives in - in a worktree, pass the worktree)")
    args = parser.parse_args(argv)

    ledger = ledger_dir(args.repo)

    if args.list:
        _, manifest = load(args.cve, ledger)
        corrections = manifest.get("corrections") or []
        if not corrections:
            print("%s: no corrections recorded" % args.cve)
            return 0
        for item in corrections:
            print("%-3d %s  %s\n    because %s" % (item.get("n", 0), item.get("at", ""),
                                                   item.get("what", ""), item.get("why", "")))
        return 0

    record = add(args.cve, args.what, args.why, args.was, ledger)
    print("%s: correction %d recorded" % (args.cve, record["n"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
