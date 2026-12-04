#!/usr/bin/env python3
"""Turn accepted friction items into work items, so the loop can fix its own environment.

Why this exists
---------------
The friction channel records what the environment did wrong, the digest surfaces it, and a person
adjudicates it. That is where the workflow stopped: an accepted item became a paragraph in a page and
then somebody's afternoon. Every other kind of work in this repository has a lane - intake, a budgeted
session, attempts, a release, a review - and the loop's own defects had none.

This is the intake half: an accepted item with no recorded work becomes one file in the friction queue,
carrying the report verbatim and a definition of done the worker can be held to. It does not decide that
the item is worth fixing - the decision is already in the ledger - and it does not fix anything.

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


def dispatch(queue=None, state=None):
    """Write a queue file for every accepted item with no recorded work; return what was written."""
    queue = queue or QUEUE
    ledger = friction()
    os.makedirs(queue, exist_ok=True)
    written = []
    for item in ledger.actionable():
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
