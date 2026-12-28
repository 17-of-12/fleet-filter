#!/usr/bin/env python3
"""The state of record for one CVE, and the only module allowed to move it.

Every incident this loop produced was the same mistake wearing a different hat: a component inferred
what was true from a trace of what had happened. An exit code stood in for "finished", an mtime for
"up to date", a missing ledger row for "nobody objected", a dirty worktree for "content", a deleted
counter file for "first attempt". Each inference was private, so two components could disagree and
neither was wrong by its own rules.

This module owns the answer. One record per CVE, one closed set of states, one legal-transition table,
and an append-only history so a later reader can see how it got here. Measurements still come from the
world - the worktree, the git remote, the pull request's checks - because the world is the ground truth
and no record can replace it. What changes is that the measurement is compared against the record by one
code path, and an illegal move is refused rather than performed.

States:

  candidate   known, not yet decided
  decided     a review or the funnel accepted it; equivalent to "queued for work"
  working     a session has been spawned at least once
  released    the work merged to private main with nothing left ahead
  reviewing   a release pull request is open
  published   the work is on the public tree: a release pull request merged, or a drift publish
              carried it. The second route is not a lesser one - the hourly drift publish copies the
              whole private tree, so most content reaches public that way, and the record is about the
              fact (is it out?) rather than about which door it used. `bin/reconcile-published.py`
              moves a record on that evidence when the tree already has the ledger manifest.
  parked      the loop gave up; only a session that re-opens the record unsticks it
  rejected    a review decided it is not work for this project

`retracted` is not a state but a decision type: a rejection that no longer holds. The decisions ledger
is append-only, so retraction is a new record rather than an edit, and `fold()` is the single function
both intake paths use to read it - they had two folds that disagreed, one taking the last record and one
taking any reject ever.

Usage:
    bin/loop-state.py show CVE-2026-126714
    bin/loop-state.py record CVE-2026-126714 working --because "session spawned"
    bin/loop-state.py observe CVE-2026-126714        # print the observation, change nothing
    bin/loop-state.py reconcile --queue /var/lib/fleet-filter/workqueue
"""

import argparse
import datetime
import importlib.util
import json
import os
import subprocess
import sys

STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")
REPO = os.environ.get("FLEET_FILTER_REPO", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
RECORDS = os.path.join(STATE, "lifecycle")
# The writers (cve-dispatch.py, candidate-review.sh) take the ledger from FLEET_FILTER_DECISIONS and
# fall back to $STATE/candidate-decisions.jsonl; this reader ignored the variable and always used the
# fallback, so a host that sets it - which the rehearsal does, and any deployment that keeps the ledger
# elsewhere - had the drain fold a different ledger than the one the review wrote, and every queued CVE
# read as `missing`. Identical to the old value when the variable is unset.
DECISIONS = os.environ.get("FLEET_FILTER_DECISIONS", os.path.join(STATE, "candidate-decisions.jsonl"))

# The decisions stream of the one journal (bin/journal.py). Resolved lazily, not at import: this file
# must import cleanly under whatever FLEET_FILTER_REPO the dispatcher's callers point it at - the unit
# tests set it to a scratch checkout that carries only the lane scripts under test, and
# lifecycle_records patches the globals after import. The repository the caller names wins (the
# production rule cve-dispatch follows, where the installed copy's own directory has no sibling);
# this file's own directory is the fallback, which is where the tests' scratch repo finds nothing.
_journal = None


def _journal_module():
    """The journal module (bin/journal.py), loaded once and cached on this module."""
    global _journal
    if _journal is None:
        candidates = [os.path.join(REPO, "bin", "journal.py"),
                      os.path.join(os.path.dirname(os.path.abspath(__file__)), "journal.py")]
        path = next((candidate for candidate in candidates if os.path.exists(candidate)),
                    candidates[0])
        spec = importlib.util.spec_from_file_location("fleet_filter_journal", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules["fleet_filter_journal"] = module
        spec.loader.exec_module(module)
        _journal = module
    return _journal

STATES = ("candidate", "decided", "working", "released", "reviewing", "published", "parked", "rejected")

# Illegal moves are mostly about skipping the world. You cannot go from "decided" to "published"
# without working and releasing, and you cannot leave "parked" without a session that re-opens the
# record - the loop retrying itself out of a park is how a permanently unworkable CVE burns sessions
# for a whole triage window.
LEGAL = {
    "candidate": {"decided", "rejected", "parked"},
    "decided": {"working", "parked", "rejected"},
    # `decided` is reachable from `working` on purpose: a session that unsticks a parked item, or fixes
    # a worktree a session left broken, is putting it back in the queue, and refusing that would mean
    # the only way to retry is to forge a record by hand.
    "working": {"working", "released", "parked", "rejected", "decided"},
    "released": {"reviewing", "published", "working"},
    "reviewing": {"published", "released", "working", "parked"},
    "published": {"reviewing", "released"},
    "parked": {"decided", "working"},
    "rejected": {"candidate", "decided"},
}


def now():
    """The current UTC time, in the format the records carry."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def path(cve):
    """The record file for one CVE."""
    return os.path.join(RECORDS, cve + ".json")


def load(cve):
    """The record for one CVE, or a fresh one in the candidate state."""
    try:
        with open(path(cve)) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {"cve": cve, "state": "candidate", "state_at": None, "owner": None,
                "attempts": 0, "history": [], "measurements": {}}


def save(record):
    """Write the record atomically, so a reader never sees half a state."""
    os.makedirs(RECORDS, exist_ok=True)
    target = path(record["cve"])
    temporary = target + ".tmp"
    with open(temporary, "w") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, target)


def ledger_status(cve, repo=None):
    """The verdict recorded in the exploit ledger for one CVE, or None when there is no entry.

    The ledger is the evidence of record for "has this been released", so the reconciler reads it rather
    than inferring from a queue file that any lane could have written.
    """
    repo = repo or REPO
    manifest = os.path.join(repo, "lab", "exploits", cve, "manifest.json")
    try:
        with open(manifest) as handle:
            return json.load(handle).get("status")
    except (OSError, ValueError):
        return None


def legal(current, target):
    """Whether a move is allowed. `working` is deliberately self-transitions: sessions repeat."""
    if current == target:
        return target in LEGAL.get(current, set()) or current == "working"
    return target in LEGAL.get(current, set())


def transition(cve, target, because, owner="loop", force=False):
    """Move a record and return (record, moved). Refuses an illegal move unless forced."""
    if target not in STATES:
        raise SystemExit("loop-state: %r is not a state" % target)
    record = load(cve)
    if (record["state"] == "parked" and target in ("decided", "working") and not force
            and owner in ("loop", "drain")):
        # Parking means "the loop stopped here": it parked the item for a reason the loop cannot
        # resolve, and re-entering it would spend another session on the same wall. A session
        # re-queues with --force, which is recorded like any other transition.
        # Both automated owners are refused here. --owner defaults to "loop", so a guard naming only
        # "drain" let every unqualified call walk a parked CVE back onto the queue without --force.
        # A named owner - a session, or a decision lane that read the record and the environment - may
        # reopen a park it did not resolve, and its owner and reason are recorded.
        raise SystemExit("loop-state: refusing %s -> %s for %s (%s); %s may not reopen a park"
                         % (record["state"], target, cve, because,
                            "the drain" if owner == "drain" else "the loop"))
    if not legal(record["state"], target) and not force:
        raise SystemExit("loop-state: refusing %s -> %s for %s (%s)" % (
            record["state"], target, cve, because))
    record["history"].append({"from": record["state"], "to": target, "at": now(),
                              "because": because, "owner": owner})
    record["state"] = target
    record["state_at"] = now()
    record["owner"] = owner
    if target == "working":
        # Attempts belong to the record, not to a file beside the queue entry: parking used to delete
        # that file, so a re-queued CVE started again from one and burned a fresh ceiling forever.
        record["attempts"] = int(record.get("attempts", 0)) + 1
    save(record)
    return record, True


def observe(cve, repo=None):
    """Measure the world and say what the record should be, without changing it.

    The measurements are the ones the seams already had: is the worktree there, does the checklist
    pass, has the branch anything ahead of main, is a release pull request open. What is new is that
    they are answered in one place and returned as a dict, so a caller cannot quietly use one of them
    as a proxy for another.
    """
    repo = repo or REPO
    # A CVE that has been released belongs to the review lane until that review is answered. Reconciling
    # it back to "decided" because the item is still in the queue is how CVE-2026-120705 and
    # CVE-2026-129243 were released seven times in one day, each release paying for a full review.
    state = load(cve).get("state")
    if state in ("released", "reviewing", "published"):
        return {"worktree": os.path.isdir(os.path.join(repo, "tmp", "worktrees", cve)),
                "checklist": None, "ahead": None, "suggested": None, "state": state,
                "note": "owned by the review lane; the queue entry is stale"}
    worktree = os.path.join(repo, "tmp", "worktrees", cve)
    result = {"worktree": os.path.isdir(worktree), "checklist": False, "ahead": None, "suggested": None}
    if not result["worktree"]:
        # A queued item has no worktree: the worker creates it when the session starts. Reporting that as
        # "parked" parked every candidate the moment it was accepted, which a rehearsal caught before a
        # timer did. Absence of a worktree is only a verdict once the attempt ceiling has been reached.
        try:
            attempts = int(load(cve).get("attempts") or 0)
            ceiling = int(os.environ.get("FLEET_FILTER_MAX_ATTEMPTS", "3"))
        except (TypeError, ValueError):
            # The ceiling is a default and the count starts at zero; neither is allowed to raise
            # out of observe(), which every caller reaches before it can report anything.
            attempts, ceiling = 0, 3
        result["attempts"] = attempts
        result["suggested"] = "parked" if attempts >= ceiling else None
        return result

    python = os.path.join(worktree, ".venv", "bin", "python")
    python = python if os.path.exists(python) else sys.executable
    checklist = subprocess.run([python, os.path.join(worktree, "bin", "exploit-status.py"), cve,
                                "--require-deploy"], capture_output=True, text=True, cwd=worktree)
    result["checklist"] = checklist.returncode == 0

    ahead = subprocess.run(["git", "-C", worktree, "rev-list", "--count", "origin/main..cve/" + cve],
                           capture_output=True, text=True)
    if ahead.returncode == 0 and ahead.stdout.strip().isdigit():
        result["ahead"] = int(ahead.stdout.strip())

    if result["ahead"] == 0 and result["checklist"]:
        result["suggested"] = "released"
    elif result["checklist"]:
        result["suggested"] = "working"
    return result


def retract(cve, because, owner="loop", decisions_path=None):
    """Record that an earlier decision no longer holds, and return to the candidate state.

    The ledger is append-only, so this appends rather than edits: the history of what was believed is
    the point. The state moves back to `candidate` so the next intake run considers it again - a
    rejection that cannot be undone is a decision nobody will revisit.
    """
    record = load(cve)
    if record["state"] == "rejected":
        transition(cve, "candidate", "retracted: " + because, owner=owner)
    entry = {"id": cve, "decision": "retracted", "reason": "", "why": because, "at": now(),
             "by": owner}
    target = decisions_path or DECISIONS
    # Appended through the journal's candidate stream, like every other decision: `target` is that
    # stream's old file (read while it exists, never written), and STATE is where the journal lives.
    # The row is a new record rather than an edit, which is what makes a retraction revisitable.
    _journal_module().append("candidate", entry, state=STATE, old_path=target)
    return entry


def import_legacy(queue_dir=None):
    """Seed records from the files the loop used before records existed.

    The old state was three filesystem conventions: `<item>.done`, `<item>.attempts`, and the
    `blocked/` directory. They are read once, into records, so the history of an item is not lost when
    the conventions are removed.
    """
    queue_dir = queue_dir or os.path.join(STATE, "workqueue")
    imported = 0
    if not os.path.isdir(queue_dir):
        return imported
    for name in os.listdir(queue_dir):
        if name.endswith(".json.done"):
            cve = name[:-len(".json.done")]
            record = load(cve)
            if record["state"] in ("candidate", "decided"):
                # Forced: the migration is importing history that happened, not performing a move the
                # transition table was written to police.
                transition(cve, "released", "imported from %s" % name, owner="migration", force=True)
                imported += 1
            continue
        if name.endswith(".attempts"):
            cve = name[:-len(".attempts")]
            try:
                count = int(open(os.path.join(queue_dir, name)).read().strip())
            except (OSError, ValueError):
                continue
            record = load(cve)
            if count > int(record.get("attempts", 0)):
                record["attempts"] = count
                save(record)
                imported += 1
    blocked = os.path.join(queue_dir, "blocked")
    if os.path.isdir(blocked):
        for name in os.listdir(blocked):
            if name.endswith(".json"):
                cve = name[:-len(".json")]
                record = load(cve)
                if record["state"] != "parked":
                    transition(cve, "parked", "imported from blocked/%s" % name, owner="migration",
                               force=True)
                    imported += 1
    return imported


def fold(decisions_path=None):
    """The decisions ledger folded to one verdict per CVE, with retraction honoured.

    Both intake paths need this answer and they computed it differently: the dispatcher took the last
    record, the intake took any accept-or-reject ever. Appending a retraction changed one reader's
    behaviour and not the other's. One fold, used by both, is the only way a retraction means anything.

    The rows are the journal's dual read of the candidate stream (bin/journal.py): the ledger while it
    exists, the backfilled rows once it is renamed, and the live rows either way - so a ledger that is
    mid-migration folds the same as one that is not, and a torn line costs itself, as before. A source
    nobody can read folds to what was read, as before; both callers treat an empty fold as `missing`.
    """
    decisions_path = decisions_path or DECISIONS
    verdicts = {}
    try:
        records = _journal_module().rows("candidate", state=STATE, old_path=decisions_path)
    except OSError:
        return verdicts
    for record in records:
        if not record.get("id"):
            continue
        if record.get("decision") == "retracted":
            verdicts.pop(record["id"], None)
            continue
        verdicts[record["id"]] = record
    return verdicts


def candidate_rows(decisions_path=None):
    """The decision ledger's rows in write order, unfolded.

    fold() answers "what was the last decision"; the intake's missing-cap count needs the whole
    streak of unanswered reviews, and this is its read of the same dual-read source, so the two
    cannot disagree. A source nobody can read answers as empty, the way fold() does: a failed read
    re-offers the candidates, it does not block them.
    """
    decisions_path = decisions_path or DECISIONS
    try:
        return _journal_module().rows("candidate", state=STATE, old_path=decisions_path)
    except OSError:
        return []


# Every state the worker has left behind. What a live `<CVE>.json` can otherwise mean - `candidate`,
# `decided`, `working` - is work the queue still holds; anything else is finished work whose entry was
# never retired. `bin/dispatch.py` calls the same set `SKIP_STATES`.
FINISHED_STATES = ("released", "reviewing", "published", "parked", "rejected")


def queue_hygiene(directory):
    """Retire every queue file its own record has left behind; yield (cve, what was done).

    Three file shapes, one defect: a file that still says "queued" for a CVE the record says is not
    queued. The one that used to survive is a live `.json` with no `.json.done` beside it. Retiring it
    lived only inside `bin/cve-worker-drain.sh`, which retires an item it is handed - but
    `bin/dispatch.py` never hands it one, it answers "the record says published: the work is done and
    merged" and skips the CVE (`SKIP_STATES`), so nothing on any cadence could ever retire the file:
    CVE-2026-155980's item sat twelve hours past the merge of PR #209 while goal `queue-moving` counted
    idle hours on finished work (2026-12-27). The skip the dispatcher reports for that record - "the
    record says published: the work is done and merged" (`SKIP_STATES`) - names no repair, and the only
    skip message in `bin/dispatch.py` that does name one, "repair it with bin/loop-state.py reconcile or
    requeue the item", answers a `working` record with no readable item - a shape this function does not
    retire, because `working` is not in `FINISHED_STATES`. No caller is handed the file, so the
    retirement belongs here and not only in the one script that happens to be run.

    A `.json` that does have a `.json.done` beside it is the same defect wearing the duplicate hat -
    CVE-2026-128988 carried both after the drift guard requeued a published CVE, and a live `.json`
    beside `.json.done` is the shape that lets a requeue re-run finished work. Whichever of the two
    shapes is being retired, a `.attempts` counter lying beside that `.json` is folded into the record
    first when its count is ahead of the recorded one - the same carry `import_legacy()` does - so a
    three-session CVE never reads as a first attempt after its item goes. The carry belongs to the
    branch that retires a `.json`; the code that runs it is `if os.path.exists(counter)` below.

    An `.attempts` counter with no `.json` and a record that is not `working` is an orphan
    (CVE-2026-150185's, after its session's queue entry was retired). It is only removed: there is no
    live item to carry it into, and this function does not mint a record to hold a stray count -
    `import_legacy()` is the one-shot carry for the records that already exist, this is the sweep.
    """
    for name in sorted(os.listdir(directory)):
        if name.endswith(".json"):
            cve = name[:-5]
            record = load(cve)
            if record.get("state") not in FINISHED_STATES:
                continue
            duplicate = os.path.exists(os.path.join(directory, cve + ".json.done"))
            os.replace(os.path.join(directory, name),
                       os.path.join(directory, cve + ".json.done"))
            what = ("retired the duplicate queue item beside .json.done" if duplicate else
                    "retired the queue item; its record says %s" % record.get("state"))
            counter = os.path.join(directory, cve + ".attempts")
            if os.path.exists(counter):
                try:
                    count = int(open(counter).read().strip())
                    recorded = int(record.get("attempts") or 0)
                except (OSError, TypeError, ValueError):
                    # The same read `observe()` refuses to let raise (see the guard there): a record
                    # whose attempts field is not a number costs the carry, never the whole pass.
                    count = recorded = None
                if count is not None and recorded is not None and count > recorded:
                    record["attempts"] = count
                    save(record)
                os.remove(counter)
                what += " and its attempt counter"
            yield cve, what
        elif name.endswith(".attempts"):
            cve = name[:-len(".attempts")]
            if os.path.exists(os.path.join(directory, cve + ".json")):
                continue
            if load(cve).get("state") != "working":
                os.remove(os.path.join(directory, name))
                yield cve, "removed an orphan attempt counter"


def main(argv=None):
    """CLI entry point."""
    parser = argparse.ArgumentParser(description="The state of record for one CVE")
    parser.add_argument("command", choices=("show", "record", "observe", "fold", "reconcile",
                                            "retract", "import-legacy"))
    parser.add_argument("--cve", dest="fold_cve", default=None,
                        help="fold: print one CVE's verdict, or 'missing'")
    parser.add_argument("cve", nargs="?")
    parser.add_argument("--to", dest="target", help="the state to move to")
    parser.add_argument("--because", default="", help="why - recorded in the history")
    parser.add_argument("--owner", default="loop")
    parser.add_argument("--repo", default=REPO)
    parser.add_argument("--queue", default=os.path.join(STATE, "workqueue"))
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "show":
        print(json.dumps(load(args.cve), indent=2))
        return 0
    if args.command == "retract":
        entry = retract(args.cve, args.because or "no reason given", args.owner)
        print(json.dumps(entry))
        return 0
    if args.command == "import-legacy":
        print("loop-state: imported %d record(s)" % import_legacy(args.queue))
        return 0
    if args.command == "fold":
        verdicts = fold()
        if getattr(args, "fold_cve", None):
            # One answer, for the caller that is about to spend a session: `missing` says no path decided
            # this yet, which is different from a rejection and must not be printed as an empty line.
            record = verdicts.get(args.fold_cve)
            # A ledger row with an id and no decision field folds to a dict whose get() is None, and
            # printing "None" matched neither `reject` nor `missing` in the drain's case statement, so
            # the malformed row silently bought a session. An empty verdict word is a missing verdict.
            print((record.get("decision") or "missing") if isinstance(record, dict) else "missing")
            return 0
        print(json.dumps(verdicts, indent=2))
        return 0
    if args.command == "observe":
        print(json.dumps(observe(args.cve, args.repo), indent=2))
        return 0
    if args.command == "record":
        if args.target not in STATES:
            print("loop-state: --to is required", file=sys.stderr)
            return 2
        record, _ = transition(args.cve, args.target, args.because, args.owner, args.force)
        print("%s: %s (%d attempt(s))" % (record["cve"], record["state"], record["attempts"]))
        return 0

    # reconcile: every queue entry gets its record brought up to date with the world. This is the
    # middle ground the architect argued for - the timers stay reconcilers, but they reconcile against
    # one record instead of each interpreting its own trace.
    if not os.path.isdir(args.queue):
        print("loop-state: no queue at %s" % args.queue)
        return 0
    for cve, action in queue_hygiene(args.queue):
        print("%-18s %s" % (cve, action))
    changed = 0
    refused = 0
    for name in sorted(os.listdir(args.queue)):
        # A `.json.done` entry is finished work, and a record left in `working` beside it is a record
        # nobody closed. Skipping those entries is why CVE-2026-87887 sat at `working` for three days
        # while its release had merged and its queue entry was retired - the dispatcher read the record
        # and ordered a session to finish work that was already finished.
        if not (name.endswith(".json") or name.endswith(".json.done")):
            continue
        cve = name[: -len(".json.done")] if name.endswith(".json.done") else name[:-5]
        record = load(cve)
        observation = observe(cve, args.repo)
        suggested = observation["suggested"]
        if not suggested and name.endswith(".json.done") and record["state"] == "working":
            # Finished work whose record was never closed: the ledger is the evidence of record, and an
            # entry that reached blocked or neutralized has been merged. Without this, the state machine
            # only ever sees the queue side and the record drifts.
            suggested = "published" if ledger_status(cve) in ("blocked", "neutralized") else "decided"
        if not suggested or record["state"] == suggested:
            continue
        if not legal(record["state"], suggested):
            # The evidence-backed suggestion can name a move the table does not allow: a `working`
            # record beside a finished queue entry, with a ledger verdict of blocked or neutralized,
            # suggests `published` - and `working` has no edge to it. This guard used to skip that
            # silently, so a record stuck in exactly the shape the branch above was written for read
            # the same as one with nothing to do. Saying the refusal out loud is the fix; the move
            # itself is not forced, because the ledger is evidence that the work finished, not that a
            # pull request merged, and `published` claims the merge.
            print("%-18s %s -> %s refused: not a legal transition; the record needs the merge that "
                  "owns it" % (cve, record["state"], suggested))
            refused += 1
            continue
        transition(cve, suggested, "reconciled: %s" % json.dumps(
            {k: v for k, v in observation.items() if k != "suggested"}), owner="reconcile")
        print("%-18s %s -> %s" % (cve, record["state"], suggested))
        changed += 1
    print("loop-state: %d record(s) moved, %d refused" % (changed, refused))
    return 0


if __name__ == "__main__":
    sys.exit(main())
