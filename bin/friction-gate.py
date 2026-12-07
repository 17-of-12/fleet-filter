#!/usr/bin/env python3
"""Refuse friction reports that are not evidence, before a session spends time deciding them.

Why this exists
---------------
A channel that pays out for filing decays into a checkbox. This project already measured that: Technical
Report 001 found a required end-of-report friction section produced reports in 45% of short dispatches and
then produced a filler-shaped corpus, zero of them in the long session where the friction was real. Left
open, every run files something, and "friction" becomes a section that must be filled rather than a defect
that was hit.

So a report has to carry evidence before it becomes a decision:

  recurrence   the same path or the same class reported on two or more separate occasions
  verifiable   it names a command that exits 0 having done nothing, a check that cannot see what it
               claims, or a document that contradicts the code - claims this gate can argue with
  blocking     it stopped a release or a session outright (kind `gate`, or it names a failed command)

A preference is not evidence. Neither is a report that names no path, command or observable behaviour:
the loop cannot act on it and a decision session cannot check it. Those are rejected deterministically,
with the reason, so the ledger records the judgement rather than the queue growing.

Exit codes: 0 ran; 2 the ledger could not be read.
"""

import argparse
import importlib.util
import json
import os
import re
import sys
from collections import Counter

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")

RECURRENCE_MIN = int(os.environ.get("FLEET_FILTER_FRICTION_RECURRENCE", "2"))

# Language that describes a preference rather than a defect. A report containing these is rejected unless
# it also names a path and a verifiable failure - the conjunction matters: "I would prefer the error to
# say X" is a preference; "the error says X but the command does Y" is a defect.
PREFERENCE = re.compile(
    r"\b(would be nicer|would be better|should probably|consider|prefer|style|wording|naming|"
    r"cosmetic|nit|minor(?:ly)?|perhaps|maybe|might be nice|could be clearer)\b", re.I)

# The defect classes a person can check from the report alone.
VERIFIABLE = re.compile(
    r"(exits? 0|exit code 0|silently|does nothing|does not do anything|no output|empty output|"
    r"contradicts|stale|mismatch|never runs|cannot see|cannot run|fails? to|"
    r"no User-Agent|403|404|timeout|dead|unreachable)", re.I)

# A path that looks like it points at something in this repository.
PATH = re.compile(r"\b(?:bin|tests|docs|systemd|skills|config|gateway|controller|tarpit|web|lab)/[\w./-]+")


def ledger():
    """bin/friction.py, so the fold and the ledger path are the same ones."""
    spec = importlib.util.spec_from_file_location("friction_ledger",
                                                  os.path.join(REPO, "bin", "friction.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recurrence(module, records):
    """Reports per path, so "seen twice" is measured rather than felt."""
    counts = Counter()
    for item in records:
        where = (item.get("where") or "").split(":")[0].strip()
        if where:
            counts[where] += 1
    return counts


def verdict(item, counts):
    """(decision, reason, why) for one item: accept, reject, or defer until there is evidence."""
    where = (item.get("where") or "").strip()
    path = where.split(":")[0].strip()
    what = item.get("what") or ""
    kind = item.get("kind") or "tool"

    if not path and not PATH.search(what) and not VERIFIABLE.search(what):
        return ("reject", "unactionable",
                "names no path, command or observable behaviour; nothing to verify or change")
    if PREFERENCE.search(what) and not VERIFIABLE.search(what):
        return ("reject", "preference",
                "describes a preference; the loop acts on defects it can demonstrate")
    if kind == "gate" or VERIFIABLE.search(what):
        # A report that names a check which cannot see its subject is checkable on its own: a session can
        # run the command and watch it do nothing.
        return ("accept", "", "names a verifiable failure, which a session can reproduce")
    seen = counts.get(path, 0) if path else 0
    if seen >= RECURRENCE_MIN:
        return ("accept", "", "reported %d times on %s; repetition is the evidence" % (seen, path))
    return ("defer", "low-evidence",
            "seen once (%d) and not independently verifiable; waiting for a second sighting" % seen)


def audit_queue(module, queue, counts, apply):
    """Re-check items that were accepted before the gate existed, and retire the ones without evidence.

    The gate only looked at undecided items, so everything accepted during the first day - including
    reported preferences and one-offs - was already queued. An accepted item is not evidence either.
    """
    retired = []
    if not os.path.isdir(queue):
        return retired
    for name in sorted(os.listdir(queue)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(queue, name)
        try:
            with open(path) as handle:
                work = json.load(handle)
        except (OSError, ValueError):
            continue
        item_id = work.get("friction_id")
        if not item_id or module.status(item_id) in ("done", "gave-up", "attempt"):
            continue
        decision, reason, why = verdict(work, counts)
        if decision == "accept":
            continue
        retired.append((item_id, decision, reason, why))
        if apply:
            blocked = os.path.join(queue, "blocked")
            os.makedirs(blocked, exist_ok=True)
            target = os.path.join(blocked, name)
            # The reason belongs beside the blocked item, not at the queue root: the root copy was
            # invisible to the digest and outlived the item it described.
            with open(os.path.join(blocked, name[:-5] + ".reason"), "w") as handle:
                handle.write("%s: %s\n" % (reason, why))
            os.replace(path, target)
            # A deferral is a decision too. Without a ledger row the item stayed `accept` with no action,
            # so the next pass's dispatch step queued it again - the same id in the root and in blocked/.
            module.decide(item_id, "reject" if decision == "reject" else "defer", why, STATE)
    return retired


def main(argv=None):
    """Gate the pending items, filing deterministic decisions and printing the rest."""
    parser = argparse.ArgumentParser(description="Refuse friction reports that are not evidence")
    parser.add_argument("--apply", action="store_true", help="file the deterministic decisions")
    parser.add_argument("--audit-queue", default=None,
                        help="re-check a friction queue and retire items without evidence")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    module = ledger()
    path = os.path.join(STATE, "friction.jsonl")
    records = module.read(path)
    folded = module.fold(records)
    counts = recurrence(module, folded.values())
    if args.audit_queue:
        retired = audit_queue(module, args.audit_queue, counts, args.apply)
        for item_id, decision, reason, why in retired:
            print("%-4d %-7s %-12s %s" % (item_id, decision, reason, (why or "")[:80]))
        print("friction-gate: %d queued item(s) without evidence%s"
              % (len(retired), "" if args.apply else " (dry run)"))
        return 0
    rows = []
    for item_id in sorted(folded):
        item = folded[item_id]
        if "decision" in item:
            continue
        decision, reason, why = verdict(item, counts)
        rows.append({"id": item_id, "kind": item.get("kind"), "where": item.get("where"),
                     "decision": decision, "reason": reason, "why": why,
                     "seen": counts.get((item.get("where") or "").split(":")[0], 0)})
        if args.apply and decision in ("accept", "reject"):
            module.decide(item_id, decision, why, STATE)
            if not args.json:
                print("%-4d %-7s %s" % (item_id, decision, why))
    if args.json:
        print(json.dumps(rows, indent=1))
    elif not args.apply:
        for row in rows:
            print("%-4d %-7d %-7s %s" % (row["id"], row["seen"], row["decision"],
                                         (row["why"] or "")[:90]))
    summary = Counter(row["decision"] for row in rows)
    print("friction-gate: %d pending, %d accept, %d reject, %d defer"
          % (len(rows), summary["accept"], summary["reject"], summary["defer"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
