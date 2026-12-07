#!/usr/bin/env python3
"""Turn decided friction items into work items, so the loop can fix its own environment.

Why this exists
---------------
The friction channel records what the environment did wrong and the digest surfaces it. The first
version of this lane waited for a person to accept each report, and that gate is why 38 reports
accumulated: a person is not available at machine speed. The decision stage is a bounded session
(bin/friction-review.sh) and this lane queues whatever it accepted.

Every other kind of work here has a lane - intake, a budgeted session, attempts, a release, a review -
and the loop's own defects had none.

This is the intake half: a decided item with no recorded work becomes one file in the friction queue,
carrying the report verbatim and a definition of done the worker can be held to. It does not decide and
it does not fix.

Exit codes: 0 ran (queued or nothing to queue); 1 the ledger or queue could not be read.
"""

import argparse
import importlib.util
import json
import os
import sys

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")
QUEUE = os.environ.get("FLEET_FILTER_FRICTION_QUEUE", os.path.join(STATE, "friction-queue"))

DONE = ("The named defect is gone from the tree and the gate is green: "
        "bin/check.sh --all exits 0. Commit the change with a body naming this friction item by id, "
        "and record it: bin/friction.py action <id> --what done --commit <sha>.")


def friction():
    """bin/friction.py, imported rather than shelled out to, so the fold is the same one."""
    path = os.path.join(REPO, "bin", "friction.py")
    spec = importlib.util.spec_from_file_location("friction_ledger", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def work_item(item):
    """The queue file for one item: the report verbatim, plus what done means."""
    return {
        "id": "friction-%d" % item["id"],
        "friction_id": item["id"],
        "kind": item.get("kind", "tool"),
        "what": item.get("what", ""),
        "where": item.get("where", ""),
        "lane": item.get("lane", ""),
        "reported_at": item.get("at", ""),
        "definition_of_done": DONE,
    }


def blocked_ids(queue):
    """Ids the gate moved to blocked/ - queued by nobody, and never re-queued by this lane."""
    directory = os.path.join(queue, "blocked")
    try:
        names = os.listdir(directory)
    except OSError:
        return set()
    return {name[len("friction-"):-len(".json")] for name in names if name.endswith(".json")}


def dispatch(queue=None, state=None):
    """Write a queue file for every accepted item with no recorded work; return what was written."""
    queue = queue or QUEUE
    ledger = friction()
    os.makedirs(queue, exist_ok=True)
    written = []
    blocked = blocked_ids(queue)
    # Repeated pain first, then the oldest report. Id order is arrival order, which puts a report filed
    # once yesterday ahead of the same wall seven sessions have hit - the wrong order for a queue that
    # spends a session per item.
    for item in priority(ledger, ledger.actionable()):
        if str(item["id"]) in blocked:
            continue
        path = os.path.join(queue, "friction-%d.json" % item["id"])
        if os.path.exists(path) or os.path.exists(path + ".done"):
            # Already queued or already finished: the ledger says so, and re-queueing would spend a
            # second session on a decision that has been acted on.
            continue
        with open(path, "w") as handle:
            json.dump(work_item(item), handle, indent=2, sort_keys=True)
            handle.write("\n")
        written.append(item["id"])
    return written


def priority(ledger, items):
    """Sort work by how often its path was reported, then by age.

    Repetition is the evidence this project can measure, so it is also the order of work; the id breaks
    ties so the queue is deterministic.
    """
    counts = {}
    for item in ledger.everything():  # noqa: E501 - every report, so a repeat sighting counts even once decided
        where = (item.get("where") or "").split(":")[0].strip()
        if where:
            counts[where] = counts.get(where, 0) + 1
    return sorted(items, key=lambda i: (-counts.get((i.get("where") or "").split(":")[0].strip(), 0),
                                        i.get("at", ""), i["id"]))


def main(argv=None):
    """CLI entry point: queue accepted friction, or report what is queued."""
    parser = argparse.ArgumentParser(description="Turn accepted friction into work items")
    parser.add_argument("--queue", default=QUEUE)
    parser.add_argument("--list", action="store_true", help="print the queue and exit")
    args = parser.parse_args(argv)

    if args.list:
        if not os.path.isdir(args.queue):
            print("friction-dispatch: no queue at %s" % args.queue)
            return 0
        items = sorted(f for f in os.listdir(args.queue) if f.endswith(".json"))
        for name in items:
            with open(os.path.join(args.queue, name)) as handle:
                item = json.load(handle)
            print("%-14s %-6s %s" % (item.get("id", name), item.get("kind", "?"),
                                     item.get("what", "")[:90]))
        if not items:
            print("friction-dispatch: nothing queued")
        return 0

    written = dispatch(args.queue)
    if written:
        print("friction-dispatch: queued %d item(s): %s"
              % (len(written), ", ".join("friction-%d" % i for i in written)))
    else:
        print("friction-dispatch: nothing new to queue")
    return 0


if __name__ == "__main__":
    sys.exit(main())
