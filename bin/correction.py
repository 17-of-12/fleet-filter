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

Exit codes: 0 recorded; 1 refused (unknown entry, blank fields); 2 the manifest could not be read.
"""

import argparse
import json
import os
import sys
import time

# The repository, by environment first: bin/install-runtime.sh copies this to /usr/local/sbin, where
# resolving the ledger relative to __file__ looks in /usr/local/lab and every entry appears missing.
REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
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
    args = parser.parse_args(argv)

    if args.list:
        _, manifest = load(args.cve)
        corrections = manifest.get("corrections") or []
        if not corrections:
            print("%s: no corrections recorded" % args.cve)
            return 0
        for item in corrections:
            print("%-3d %s  %s\n    because %s" % (item.get("n", 0), item.get("at", ""),
                                                   item.get("what", ""), item.get("why", "")))
        return 0

    record = add(args.cve, args.what, args.why, args.was)
    print("%s: correction %d recorded" % (args.cve, record["n"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
