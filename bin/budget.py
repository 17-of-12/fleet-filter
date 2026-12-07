#!/usr/bin/env python3
"""Count agent sessions per day, and refuse the next one when the day's budget is spent.

Nothing owned this. The worker timer fires every 30 minutes (up to 48 two-hour sessions a day) and the
review timer every 10 minutes; the only ceilings were per item (three attempts) and per pull request (a
30-minute backoff). A feed day with thirty actionable CVEs is ninety sessions before anything parks, and
nobody would have chosen that number deliberately.

The counter is a file per day, so it survives restarts and needs no daemon:

    bin/budget.py --check worker     # exit 1 when the day is spent, 2 when the counter cannot be read
    bin/budget.py --spend worker     # record one session, print remaining

Exit 0 means "go"; 1 means "budget spent"; 2 means "I could not read the counter". The three answers
exist because the third one used to be the first: every read error was swallowed into a spend of zero,
so a counter that could not be read reported "the day is free" and started a session against a budget
nobody had measured. A missing file is not that case - a lane that has not run today has no file - and it
still reads as zero. The digest reports the count so exhaustion is visible in the same place as
everything else.
"""

import argparse
import datetime
import json
import os
import sys

STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")
CEILING = int(os.environ.get("FLEET_FILTER_SESSION_BUDGET", "12"))
# The exit codes, named so a reader of this file never has to guess which number is which. 2 is the
# contract's CANNOT LOOK (bin/lane-preconditions.py), and this script is the only thing that can raise it
# for the budget predicate.
EXIT_AVAILABLE = 0
EXIT_SPENT = 1
EXIT_UNREADABLE = 2


class Unreadable(Exception):
    """The counter is there but answers nothing: a different fact from "nothing spent today"."""


def path(kind, day=None):
    """The counter file for one lane and one UTC day."""
    day = day or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    return os.path.join(STATE, "budget", "%s-%s.json" % (day, kind))


def read(kind, day=None):
    """Sessions spent today in this lane, or raise Unreadable when the counter cannot be read.

    A counter file that is not there is zero, because a lane that has not run today has written none.
    A file that is there and cannot be parsed, or holds no integer `spent`, is not zero: it is the
    answer "unknown", and returning it as zero is how a corrupt or half-written counter bought a full
    day of sessions.
    """
    target = path(kind, day)
    try:
        with open(target) as handle:
            record = json.load(handle)
    except FileNotFoundError:
        return 0
    except (OSError, ValueError) as problem:
        raise Unreadable("%s: %s" % (target, problem))
    spent = record.get("spent", 0) if isinstance(record, dict) else None
    if isinstance(spent, bool) or not isinstance(spent, int):
        raise Unreadable("%s: no integer 'spent' field" % target)
    return spent


def spend(kind, day=None, ceiling=None):
    """Record one session and return (spent, ceiling), or raise Unreadable.

    The read is inside the write on purpose: spending over a counter that could not be read would
    replace the day's total with 1 and hand the lane a fresh budget.
    """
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
        try:
            spent, ceiling = spend(args.kind, ceiling=ceiling)
        except Unreadable as problem:
            print("budget: cannot read the counter: %s" % problem, file=sys.stderr)
            return EXIT_UNREADABLE
        print("%s: %d/%d sessions today" % (args.kind, spent, ceiling))
        return EXIT_AVAILABLE if spent <= ceiling else EXIT_SPENT

    try:
        spent = read(args.kind)
    except Unreadable as problem:
        print("budget: cannot read the counter: %s" % problem, file=sys.stderr)
        return EXIT_UNREADABLE
    if args.check:
        if spent >= ceiling:
            print("%s: budget spent (%d/%d today); not starting another session" % (
                args.kind, spent, ceiling), file=sys.stderr)
            return EXIT_SPENT
        return EXIT_AVAILABLE
    print("%s: %d/%d sessions today" % (args.kind, spent, ceiling))
    return EXIT_AVAILABLE


if __name__ == "__main__":
    sys.exit(main())
