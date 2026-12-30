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
import datetime
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.environ.get("FLEET_FILTER_STATE", "/var/lib/fleet-filter")
# An accepted item can be fixed later by a commit that names a different item. Nothing re-read the
# claim, so ten items describing the verdict-pin seam sat open for four days after `f27006e` closed the
# defect they named. The reported command is re-run and an item whose failure no longer reproduces is
# closed; the budget keeps a dispatcher pass from spending a minute per item on a long queue.
REPRO_TIMEOUT = 60
REPRO_PER_PASS = 3
# A worker-parked item whose ledger action is `gave-up` is re-judged on its own proof in the audit:
# the session ceiling was spent, the evidence may have moved, and the defer ageing would reach the
# item only after PARK_DAYS of sitting. It gets a budget of its own (the root queue's allowance is for
# the root queue) and at most one requeue: after that a still-failing item is retired terminal, and
# a fresh report with fresh evidence is the way back in.
GAVEUP_REPRO_PER_PASS = 8
GAVEUP_REQUEUE_MAX = 1

RECURRENCE_MIN = int(os.environ.get("FLEET_FILTER_FRICTION_RECURRENCE", "2"))
# How long a parked item may wait for its second sighting before the ledger rejects it. The park
# rule is "seen once, waiting for a second sighting"; silence is not evidence either, and an item
# parked on the 14th of last month is not waiting anymore - it is dead work.
PARK_DAYS = int(os.environ.get("FLEET_FILTER_FRICTION_PARK_DAYS", "14"))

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


_ledger_module = None


def ledger_module():
    """bin/friction.py, loaded once, for the shared --repro parser and tree restriction (Q4-02).

    The stored proof is executed by this gate and by the adder, so both ask the same reader
    (`repro_argv`) and the same tree restriction (`inside_repo`) instead of each carrying its own
    idea of what a command line may be.
    """
    global _ledger_module
    if _ledger_module is None:
        _ledger_module = ledger()
    return _ledger_module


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


def _stamp(text):
    """Seconds for an ISO timestamp, or None when the record cannot be read back."""
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        return datetime.datetime.fromisoformat(text.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def group_key(item):
    """The (kind, path) the loop groups reports by, the same rule the report lane uses.

    Word-based grouping was tried first and reported nothing recurring - two people describing the same
    wall use different words. The path is what a fix touches, so a "second sighting" of an item and a
    report of the same wall are the same object.
    """
    where = (item.get("where") or "").split(":")[0].strip() or "(no path)"
    return (item.get("kind") or "?", where)


def park_time(record, path, reason_path):
    """When the item was parked: the ledger's defer decision, else the files' mtime.

    The ledger is the park's own record - the gate wrote it in the same pass that moved the file. The
    reason file is written in that same pass, so its mtime is the closest thing to the park moment;
    the work file's mtime is the last resort, written earlier by the intake lane.
    """
    at = _stamp(record.get("decided_at"))
    if at is not None:
        return at
    for candidate in (reason_path, path):
        try:
            return os.path.getmtime(candidate)
        except OSError:
            continue
    return None


def second_sighting(folded, parked, parked_at):
    """A new report with the same (kind, path) as the parked item, filed after it was parked.

    A sighting means a report with its own id - a new obstacle record, not a repeat of the same one.
    Records are already folded (last record per id wins), so this returns the latest word for each
    new report, which is what the park is waiting on.
    """
    if parked_at is None:
        return None
    key = group_key(parked)
    for item in folded.values():
        if item.get("id") == parked.get("id"):
            continue
        if group_key(item) != key:
            continue
        at = _stamp(item.get("at"))
        if at is not None and at > parked_at:
            return item
    return None


def repro_still_fails(repro, timeout=None, cwd=None):
    """None when the command cannot be judged, False when it now exits 0, True when it still fails.

    The command is the evidence the report was accepted on, so it is the evidence that closes it, and it
    is re-run in the directory the report recorded as `proof.cwd` - a relative path in that command means
    the file that was there when the report was filed, not whatever the repository root holds today.

    Two restrictions came with Q4-02, and both answer "cannot judge", which leaves the item alone:
    the command runs as argv with no shell - a stored line that is not one safe command (a pipe,
    a chain, a redirect, a substitution, `sh -c`) is not run in any form - and only in a directory
    inside the repository tree, resolved with `realpath`, so a `proof.cwd` that points outside it is
    not a directory this gate runs anything in. A timeout, a vanished directory or a missing program
    is "cannot judge" for the same reason as before: an item is not closed because this gate could
    not run its proof.
    """
    if not repro or not repro.strip():
        return None
    module = ledger_module()
    parsed = module.repro_argv(repro)
    if parsed is None:
        return None
    directory = cwd or REPO
    if not module.inside_repo(directory):
        return None
    try:
        done = subprocess.run(parsed[0], capture_output=True, text=True,
                              timeout=timeout or REPRO_TIMEOUT, cwd=directory,
                              env=dict(os.environ, **parsed[1]))
    except (subprocess.TimeoutExpired, OSError):
        return None
    return done.returncode != 0


def audit_queue(module, queue, counts, apply, now=None):
    """Re-check the queue: retire the unevidenced, re-queue the re-sighted, expire the silent.

    The gate only looked at undecided items, so everything accepted during the first day - including
    reported preferences and one-offs - was already queued. An accepted item is not evidence either.

    Parked items (blocked/ + a ledger decision of "defer") used to be dead work: nothing ever re-read
    blocked/, so the rule that parked them never fired again. They now get three outcomes in this same
    path: a sighting that arrived after the park re-queues the item (and the defer record stays in the
    ledger, with the second sighting as the evidence that un-parks it); a park with no second sighting
    after PARK_DAYS days is rejected as low-evidence and its files are moved to a terminal place beside
    their reasons; anything else is left alone.

    A worker-parked item whose ledger action is `gave-up` gets a disposition of its own, before the
    defer skip: the worker's session ceiling was spent, not the evidence judged, so the item is
    re-judged on its recorded proof on the gave-up budget - the failure no longer reproduces and it
    is done, it still reproduces and it has not spent its one requeue and it goes back to the queue
    root with a fresh attempt count, or it is retired terminal (`.json.gave-up` beside its reason,
    rejected in the ledger). Nothing is deleted: the terminal place is where the item is read from.
    """
    now = now if now is not None else time.time()
    retired = []
    repro_budget = REPRO_PER_PASS
    gaveup_budget = GAVEUP_REPRO_PER_PASS
    if not os.path.isdir(queue):
        return retired
    # The evidence lives in the ledger, not in the queue file: the queue entry is the work item, the
    # ledger row is the report with its proof. Read once, here, and reuse for the park ageing below.
    folded = module.fold(module.read(os.path.join(STATE, "friction.jsonl")))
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
        if not item_id:
            continue
        if module.status(item_id) == "done":
            retired.append({"id": item_id, "action": "closed", "reason": "",
                            "why": "queue file for an item already done in the ledger"})
            if apply:
                os.replace(path, path + ".done")
                root_reason = os.path.join(queue, name[:-5] + ".reason")
                if os.path.exists(root_reason):
                    os.replace(root_reason, root_reason + ".done")
            continue
        if module.status(item_id) in ("gave-up", "attempt"):
            continue
        if repro_budget > 0:
            reported = folded.get(item_id) or {}
            proof = reported.get("proof") or {}
            still = repro_still_fails(proof.get("repro"), cwd=proof.get("cwd"))
            if still is not None:
                repro_budget -= 1
            if still is False:
                retired.append({"id": item_id, "action": "done", "reason": "",
                                "why": "the reported failure no longer reproduces at HEAD"})
                if apply:
                    head = subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"],
                                          capture_output=True, text=True).stdout.strip()
                    module.action(item_id, "done", commit=head, state=STATE)
                continue
        decision, reason, why = verdict(work, counts)
        if decision == "accept":
            continue
        retired.append({"id": item_id, "action": "parked", "reason": reason, "why": why})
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
    expired = []
    blocked_dir = os.path.join(queue, "blocked")
    try:
        names = sorted(os.listdir(blocked_dir))
    except OSError:
        names = []
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(blocked_dir, name)
        reason_path = os.path.join(blocked_dir, name[:-5] + ".reason")
        try:
            with open(path) as handle:
                work = json.load(handle)
        except (OSError, ValueError):
            continue
        item_id = work.get("friction_id")
        record = folded.get(item_id)
        if not item_id or not record:
            continue
        # A worker-parked item with a `gave-up` action is the worker's "I could not run it": the
        # session ceiling was spent and the evidence was never re-read. The defer ageing below would
        # reach it only after PARK_DAYS, so it is re-judged here on its own proof, on a budget of its
        # own so a deep park cannot spend the root queue's repro allowance for this pass.
        if record.get("action") == "done":
            retired.append({"id": item_id, "action": "closed", "reason": "",
                            "why": "stale park: the ledger already says done (actioned %s); "
                                   "the park file is retired beside its reason"
                                   % (record.get("actioned_at") or "?")})
            if apply:
                with open(reason_path, "a") as handle:
                    handle.write("audit: ledger action done; park file retired\n")
                os.replace(path, path + ".done")
                if os.path.exists(reason_path):
                    os.replace(reason_path, reason_path + ".done")
            continue
        if record.get("action") == "gave-up":
            proof = record.get("proof") or {}
            if gaveup_budget > 0:
                gaveup_budget -= 1
                still = repro_still_fails(proof.get("repro"), cwd=proof.get("cwd"))
            else:
                still = "deferred"
            if still is False:
                retired.append({"id": item_id, "action": "done", "reason": "",
                                "why": "gave-up park: the reported failure no longer reproduces at HEAD"})
                if apply:
                    module.action(item_id, "done", state=STATE)
                    os.replace(path, path + ".done")
                    if os.path.exists(reason_path):
                        os.replace(reason_path, reason_path + ".done")
                continue
            if still is True and int(record.get("requeues") or 0) < GAVEUP_REQUEUE_MAX:
                retired.append({"id": item_id, "action": "requeued", "reason": "",
                                "why": "gave-up park: the reported failure still reproduces; "
                                       "one requeue, the attempt count starts again"})
                if apply:
                    os.replace(path, os.path.join(queue, name))
                    with open(os.path.join(queue, "friction-%s.attempts" % item_id), "w") as handle:
                        handle.write("0\n")
                    if os.path.exists(reason_path):
                        os.replace(reason_path, reason_path + ".requeued")
                    module.reopen_item(item_id,
                                       "gave-up park re-queued: the reported failure still "
                                       "reproduces at HEAD; the attempt count starts again", STATE)
                continue
            if still is True or still is None:
                why = ("gave-up park: "
                       + ("the reported failure still reproduces and the one requeue is spent; "
                          if still is True else
                          "the reported failure could not be re-judged; ")
                       + "retired terminal; a new report with fresh evidence re-opens this path")
                retired.append({"id": item_id, "action": "retired", "reason": "", "why": why})
                if apply:
                    os.replace(path, path + ".gave-up")
                    with open(reason_path, "a") as handle:
                        handle.write("audit: %s\n" % why)
                    module.decide(item_id, "reject",
                                  "retired terminal: gave up after the attempt ceiling; "
                                  + ("the reproduction still fails at HEAD; " if still is True else
                                     "the reproduction could not be re-judged; ")
                                  + "a new report with fresh evidence re-opens this path", STATE)
                continue
            # The pass's gave-up budget is spent: the item stays parked, and the next pass gets a
            # fresh budget. No row: leaving an item alone is not an outcome the digest should count.
            continue
        # A park whose ledger says accept was written by a gate that never recorded its defer, so the
        # ageing below could never see it: `park_time` reads the defer, found none, and left the file
        # there for ever (friction-8, and ten others). Restore the missing half rather than re-queueing
        # them: a park means the evidence was one sighting, and the ledger's accept does not change
        # that. An old park is expired now, on the age the file itself records.
        # An action narrows that: `gave-up`/`attempt`/`done` beside an accept is the worker's word on
        # the item (the attempt ceiling in bin/friction-worker.sh parks the file and records `gave-up`
        # on top of the gate's accept, and revise() folds the two into one row). The line below this
        # branch already says a worker-parked item is somebody else's call; the check was missing from
        # the branch itself, so a worked item was re-decided to defer, and aged out as low-evidence,
        # because a different tool ran out of attempts on it (found reviewing #134).
        if record.get("decision") == "accept" and not record.get("action"):
            age_days = (now - os.path.getmtime(path)) / 86400.0
            if age_days > PARK_DAYS:
                expired.append(item_id)
                retired.append({"id": item_id, "action": "expired",
                                "reason": "low-evidence: parked %d day(s), no second sighting"
                                          % int(age_days),
                                "why": "parked without a defer record; the file's age settles it"})
                if apply:
                    os.replace(path, path + ".rejected")
                    # Same as the expire path below: the note travels with the item it describes.
                    if os.path.exists(reason_path):
                        os.replace(reason_path, reason_path + ".rejected")
                    module.decide(item_id, "reject", "parked %d day(s) with no second sighting"
                                  % int(age_days), STATE)
            else:
                retired.append({"id": item_id, "action": "deferred",
                                "reason": "low-evidence",
                                "why": "parked without a defer record; recording it so the park ages"})
                if apply:
                    module.decide(item_id, "defer", "parked without a defer record; restored", STATE)
            continue
        # Only the gate's own parks are re-examined. A worker-parked item or a human's decision is
        # already somebody else's call, and a defer written long ago is not the same thing as a park.
        if record.get("decision") != "defer":
            continue
        parked_at = park_time(record, path, reason_path)
        sighting = second_sighting(folded, record, parked_at)
        if sighting is not None:
            path_part = (record.get("where") or "").split(":")[0].strip() or "(no path)"
            why = "second sighting of %s (report #%s, %s); the park is waiting for exactly this" % (
                path_part, sighting.get("id"), sighting.get("at") or "?")
            retired.append({"id": item_id, "action": "requeued", "reason": "", "why": why})
            if apply:
                os.replace(path, os.path.join(queue, name))
                # The old park note is not evidence anymore; keep it beside the re-queued item only as
                # a non-active record, so the digest does not list a re-queued item as parked.
                if os.path.exists(reason_path):
                    os.replace(reason_path, reason_path + ".requeued")
                # The defer record stays in the ledger; the second sighting is the evidence that
                # re-opens the item, and the fold is last-record-wins, so the accept is the new word.
                module.decide(item_id, "accept", why, STATE)
            continue
        if parked_at is None:
            # A park with no readable time is not aged into rejection - it is simply left alone.
            continue
        age_days = (now - parked_at) / 86400.0
        if age_days > PARK_DAYS:
            reason = "low-evidence: no second sighting in %d days" % PARK_DAYS
            expired.append(item_id)
            retired.append({"id": item_id, "action": "expired", "reason": reason,
                            "why": "parked %d day(s) with no second sighting" % int(age_days)})
            if apply:
                os.replace(path, path + ".rejected")
                if os.path.exists(reason_path):
                    os.replace(reason_path, reason_path + ".rejected")
                module.decide(item_id, "reject", reason, STATE)
    # The digest reports the outcome of the last run, so each --apply run rewrites this marker with the
    # count it expired - a fresh page should not carry last week's expiry.
    if apply:
        marker_path = os.path.join(STATE, "friction-last-expiry.json")
        with open(marker_path, "w") as handle:
            json.dump({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "count": len(expired), "ids": expired,
                       "retired": sum(1 for row in retired if row["action"] == "retired")},
                      handle, sort_keys=True)
            handle.write("\n")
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
        for row in retired:
            print("%-4d %-9s %s" % (row["id"], row["action"], (row.get("why") or "")[:90]))
        parked = sum(1 for row in retired if row["action"] == "parked")
        requeued = sum(1 for row in retired if row["action"] == "requeued")
        expired = sum(1 for row in retired if row["action"] == "expired")
        resolved = sum(1 for row in retired if row["action"] == "done")
        deferred = sum(1 for row in retired if row["action"] == "deferred")
        closed = sum(1 for row in retired if row["action"] == "closed")
        print("friction-gate: %d parked, %d re-queued, %d expired, %d no longer reproduce, "
              "%d defer restored, %d stale park(s) closed%s" % (
                  parked, requeued, expired, resolved, deferred, closed,
                  "" if args.apply else " (dry run)"))
        retired_terminal = sum(1 for row in retired if row["action"] == "retired")
        if retired_terminal:
            print("friction-gate: %d gave-up park(s) retired terminal" % retired_terminal)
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
