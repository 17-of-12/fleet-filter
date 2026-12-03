#!/usr/bin/env python3
"""Count agent sessions per day, and refuse the next one when the day's budget is spent.

Nothing owned this. The worker timer fires every 30 minutes (up to 48 two-hour sessions a day) and the
review timer every 10 minutes; the only ceilings were per item (three attempts) and per pull request (a
30-minute backoff). A feed day with thirty actionable CVEs is ninety sessions before anything parks, and
nobody would have chosen that number deliberately.

The counter is a file per day, so it survives restarts and needs no daemon:

    bin/budget.py --check worker     # exit 1 when the day is spent
    bin/budget.py --spend worker     # record one session, print remaining

Exit 0 means "go"; 1 means "budget spent". The digest reports the count so exhaustion is visible in the
same place as everything else.
"""

import argparse
import datetime
import json
import os
import sys

STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")
CEILING = int(os.environ.get("FLEET_FILTER_SESSION_BUDGET", "12"))


def path(kind, day=None):
    """The counter file for one lane and one UTC day."""
    day = day or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    return os.path.join(STATE, "budget", "%s-%s.json" % (day, kind))


def read(kind, day=None):
    """Sessions spent today in this lane."""
    try:
        with open(path(kind, day)) as handle:
            return int(json.load(handle).get("spent", 0))
    except (OSError, ValueError):
        return 0


def spend(kind, day=None, ceiling=None):
    """Record one session and return (spent, ceiling)."""
    ceiling = CEILING if ceiling is None else ceiling
    spent = read(kind, day) + 1
    target = path(kind, day)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    temporary = target + ".tmp"
    with open(temporary, "w") as handle:
        json.dump({"spent": spent, "ceiling": ceiling,
                   "at": datetime.datetime.now(datetime.timezone.utc).isoformat()}, handle)
    os.replace(temporary, target)
    return spent, ceiling


def main(argv=None):
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="Daily agent-session budget")
    parser.add_argument("--kind", default="worker",
                        help="worker, review or candidate - the three lanes that spend sessions")
    parser.add_argument("--check", action="store_true", help="exit 1 when the day is spent")
    parser.add_argument("--spend", action="store_true", help="record one session")
    parser.add_argument("--ceiling", type=int, default=None)
    args = parser.parse_args(argv)

    ceiling = CEILING if args.ceiling is None else args.ceiling
    if args.spend:
        spent, ceiling = spend(args.kind, ceiling=ceiling)
        print("%s: %d/%d sessions today" % (args.kind, spent, ceiling))
        return 0 if spent <= ceiling else 1

    spent = read(args.kind)
    if args.check:
        if spent >= ceiling:
            print("%s: budget spent (%d/%d today); not starting another session" % (
                args.kind, spent, ceiling), file=sys.stderr)
            return 1
        return 0
    print("%s: %d/%d sessions today" % (args.kind, spent, ceiling))
    return 0


if __name__ == "__main__":
    sys.exit(main())
