#!/usr/bin/env python3
"""The friction ledger as evidence: what is pending, and which obstacles keep coming back.

Why this exists
---------------
The lane first shipped with a person deciding which reports become work, and then the deciding did not
happen: 38 reports accumulated while one person was elsewhere. The decision belongs to a bounded session
(bin/friction-review.sh), and that session needs two views of the ledger to decide well - what is pending,
and what recurs. An obstacle reported five times in a fortnight outranks a one-off, and neither number was
available anywhere.

Recurrence is counted on a normalised key: the kind of obstacle and the path it names - word grouping
was tried first and abandoned, see `key()`. That is deliberately crude. It is a ranking aid, not a
taxonomy, and the review session reads the reports themselves.
"""

import argparse
import datetime
import importlib.util
import json
import os
import sys
from collections import defaultdict

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")


def ledger():
    """bin/friction.py, so the fold is the same one every other reader uses."""
    path = os.path.join(REPO, "bin", "friction.py")
    spec = importlib.util.spec_from_file_location("friction_ledger", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def key(item):
    """Where the pain is: the kind of obstacle and the path it names.

    Word-based grouping was tried first and reported nothing recurring, because two people describing the
    same wall use different words. The path is what a fix will touch, and that is the useful grouping.
    """
    where = (item.get("where") or "").split(":")[0].strip() or "(no path)"
    return (item.get("kind", "?"), where)


def pending(state=None, limit=200):
    """Items with no decision yet, oldest first, each carrying its recurrence count."""
    module = ledger()
    records = module.read(os.path.join(state or STATE, "friction.jsonl"))
    folded = module.fold(records)
    undecided = [folded[i] for i in sorted(folded) if "decision" not in folded[i]]
    counts = defaultdict(int)
    for item in folded.values():
        counts[key(item)] += 1
    for item in undecided:
        item["seen"] = counts[key(item)]
    return undecided[:limit]


def recurring(state=None, days=14):
    """Groups seen more than once within the window, newest-first, with their ids."""
    module = ledger()
    records = module.read(os.path.join(state or STATE, "friction.jsonl"))
    folded = module.fold(records)
    cutoff = (datetime.datetime.now(datetime.timezone.utc)
              - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    groups = defaultdict(list)
    for item in folded.values():
        if (item.get("at") or "")[:10] >= cutoff:
            groups[key(item)].append(item)
    rows = []
    for group in groups.values():
        if len(group) < 2:
            continue
        first = group[0]
        rows.append((len(group), first.get("kind", "?"), (first.get("where") or "").split(":")[0],
                     sorted(i["id"] for i in group), first.get("what", "")[:100]))
    rows.sort(reverse=True)
    return rows


def rate(state=None, days=14):
    """Reports per day, and the share that turned out to be already fixed.

    A channel that pays out for filing fills up: the ratio of reports to real, still-open defects is what
    says whether filing has become a habit. A rising `already-fixed` share means sessions are reporting
    what the tree already does, which is the checkbox failure the report warned about.
    """
    module = ledger()
    records = module.read(os.path.join(state or STATE, "friction.jsonl"))
    folded = module.fold(records)
    cutoff = (datetime.datetime.now(datetime.timezone.utc)
              - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    per_day = defaultdict(int)
    fixed = total = 0
    for item in folded.values():
        day = (item.get("at") or "")[:10]
        if day >= cutoff:
            per_day[day] += 1
        if item.get("decision") == "reject":
            total += 1
            if item.get("reason") == "already-fixed":
                fixed += 1
    return per_day, fixed, total


def main(argv=None):
    """CLI: --pending (JSON or text) or --recurring."""
    parser = argparse.ArgumentParser(description="Friction as evidence: pending and recurring")
    parser.add_argument("--pending", action="store_true")
    parser.add_argument("--recurring", action="store_true")
    parser.add_argument("--rate", action="store_true", help="reports per day and the already-fixed share")
    parser.add_argument("--days", type=int, default=14)
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--state", default=None)
    args = parser.parse_args(argv)

    if args.pending:
        items = pending(args.state, args.limit)
        if args.json:
            print(json.dumps(items, indent=1, sort_keys=True))
        else:
            for item in items:
                print("%-4d seen %-2d %-6s %s" % (item["id"], item.get("seen", 1),
                                                  item.get("kind", "?"), item.get("what", "")[:88]))
        return 0

    if args.rate:
        per_day, fixed, total = rate(args.state, args.days)
        for day in sorted(per_day):
            print("%s  %d report(s)" % (day, per_day[day]))
        share = (100.0 * fixed / total) if total else 0.0
        print("friction-report: %d rejected, %d already fixed (%.0f%% of rejections)"
              % (total, fixed, share))
        return 0

    if args.recurring:
        rows = recurring(args.state, args.days)
        if args.json:
            print(json.dumps(rows, indent=1))
        else:
            for count, kind, where, ids, what in rows:
                print("%-3d %-6s %-28s ids=%s  %s" % (count, kind, where[:28],
                                                      ",".join(str(i) for i in ids), what))
            if not rows:
                print("friction-report: nothing recurring in the last %d day(s)" % args.days)
        return 0

    parser.error("choose --pending, --recurring or --rate")
    return 2


if __name__ == "__main__":
    sys.exit(main())
