#!/usr/bin/env python3
"""One append-only journal for the loop's four event histories, and the rule that replaces them.

PURPOSE (operating rule 14)
---------------------------
Four histories grew up beside each other, each with its own writer and its own reader, and every one of
them answered a question the unattended dispatcher has to answer before it can decide anything:

    dispatch   $STATE/dispatch/outcomes.jsonl       what ran, how long, how it ended
    friction   $STATE/friction.jsonl                what the environment got wrong, and the decision on it
    candidate  $STATE/candidate-decisions.jsonl     which CVE candidate a review accepted or rejected
    reclaim    $STATE/leases/reclaimed.log          a lease changed hands, and why

"That" answer is "what ran last": the dispatcher's cadence (`bin/dispatch.py` last_run/due) reads the
dispatch stream to decide whether a scheduled lane is due, and a lane whose last row it cannot find is
run again - or, worse, is believed never to have run. Four files means four chances for the row that
answers it to be somewhere the reader is not looking, and a migration that moves a writer but not a
reader, or a reader but not a writer, is silent: the survivors simply look quiet.

This module is the one place a row is appended to and the one place rows are read from. Rows keep their
exact payload - `rec` is today's row, object and all - so every existing parser is handed the object it
already knows and no reader is rewritten. What is new is the envelope:

    {"v": 1, "stream": "dispatch|friction|candidate|reclaim", "at": "<ISO 8601 UTC>",
     "src": "live|backfill", "rec": {...}}

All five keys are required. The discriminator is `stream`, not any `kind` field inside the payload:
`rec` belongs to the stream's own schema, and a dispatch row already carries its own `kind`
(schedule/review). `at` is when the envelope was written (the journal's own clock), while `rec`'s own
`at` stays what it always was - the instant the record describes.

Dual read
---------
Per stream, and only per stream:

    old file exists  ->  rows() = the old file's rows          + the journal's src=="live" rows
    old file absent  ->  rows() = the journal's src=="backfill" rows + the journal's src=="live" rows

The first branch is why a migration can be partial: while `dispatch/outcomes.jsonl` is still there it is
the history, and anything the journal gained from it (a `backfill` row) would be a duplicate of it -
double-counting in the digest's 24h totals, and a second copy for a fold that is last-record-wins. The
second branch is why the old file's history is not lost when the file is renamed: the `backfill` rows are
that history, taken before the rename.

Both branches put the old history *before* the live rows, so the concatenation stays in write order and
a last-record-wins fold still folds the same way it always did. (`src=="live"` rows written after the
rename are newer than every backfilled row; a fold that read the backfill last would let an undecided
row overwrite the decision that was written after it. That is the whole reason the order is stated here
rather than left to file order: `backfill` is normally run *after* the first live row has landed.)

Payload
-------
`rec` is the payload of the row, byte-equivalent at the payload level: `append` re-encodes the object
with one canonical encoder (`json.dumps(..., sort_keys=True)`), and `verify` hashes that same encoding.
Key order in the old file was never part of the payload - every reader parses the line into an object -
so the canonical form is what makes "the same row" checkable (`verify`) instead of a text diff.
Re-encoding a parsed object is lossless for everything these writers produce (objects, arrays, strings,
integers, booleans, nulls), which is what `tests/unit/test_journal_equivalence.py` demonstrates against
rows copied from the live state directory.

Appending
---------
`append(stream, rec)` takes an exclusive `flock` on `$STATE/journal.jsonl.lock`, writes the line with a
single `O_APPEND` `os.write`, `fsync`s, and returns. The single write is what makes a reader that does
not lock safe: a line is either wholly there or not there at all, and a process killed between two
appends leaves whole lines, never a spliced one. The `fsync` is what makes the closing row of a pass
durable *before* `bin/dispatch.py` PassGuard.finish releases the lease - the order that function exists
to keep (record, then release) was a write without a flush before, so a stop could lose the row while
the worktree had already been handed on.

A torn last line can still exist: a process killed inside its single `write(2)` leaves a prefix of the
line, without its newline. The next writer - under the lock - ends that prefix with the newline it never
got, so the torn line costs exactly itself and the row written after it is whole; without the ending the
following `O_APPEND` write would splice its line onto the prefix, and the torn line would have cost the
next row too. Readers skip a line that does not parse and cost only that line, exactly as every reader
of these four files already did. A torn line's payload is lost - it never had a complete one - and it is
never repaired or truncated here: its bytes stay, the added newline ends the line rather than rewriting
it, and this file is append-only.

Locking order: the journal lock is taken *inside* whichever lock a caller already holds (the friction
ledger lock, the lease table lock). Nothing in this module takes any other lock, so the order is
one-way and cannot deadlock. The lock is re-entrant per thread for the reason `bin/dispatch.py`
table_lock is: a SIGTERM handler runs on the thread it interrupts, and a handler that writes a closing
row must not block on a lock that same thread holds.

Unreadable is not empty
-----------------------
An absent journal (and absent old file) is an empty stream. A journal that exists and cannot be read
raises `OSError` rather than returning no rows, because "nothing ran" and "nobody can tell" are opposite
answers and the digest prints a BLIND line for the second one.

Migration, and the only condition for removing an old file
---------------------------------------------------------
The rollout is per stream, one stream per deploy, in the order reclaim, candidate, friction, dispatch:
switch the writers, then run `backfill` and `verify` for that stream against the state directory. Neither
of those two renames or deletes anything. The old file may be renamed *to `<name>.migrated`* (never
unlinked - it is the evidence for `verify`) once all four of these hold, and not before:

  1. the cutover has been frozen for 7 days: no writer has touched the old file for a week, so a
     mismatch is a defect and not a race in progress;
  2. `verify(old_path, stream)` passes - the payload-hash multiset of the backfilled rows equals the old
     file's, so the journal holds the history;
  3. a replay of that stream's rows through the shipped readers (`rows()` in the both-files state and in
     the renamed state) is identical, which is what tests/unit/test_journal_equivalence.py pins;
  4. no direct reader remains: every consumer reads the stream through `rows()`, not by opening the old
     path. "Direct reader" includes the shell writers that append by hand.

`backfill` and `verify` resolve `<old_path>.migrated` when `<old_path>` is gone, so the frozen copy can
still be re-proved after the rename; `rows()` deliberately does not, because a `.migrated` file is not
the old file the dual-read rule talks about.

`migrate` is the one command that performs the rename, and it performs exactly the mechanical half of
that list: it refuses when there is no old file to migrate, it backfills, it re-proves payload-hash
multiset equality (`verify`), it refuses to rename when the proof fails, and only then renames the old
file to `<name>.migrated`. It never unlinks. Running it twice is safe - the second run sees the frozen
copy and says `already-migrated` - and `--dry-run` says what it would do without writing a byte or
moving a file. Conditions 1 (a frozen cutover), 3 (a replay through the readers) and 4 (no direct
reader) are judgements about the tree that this module cannot make: `migrate` proves that the journal
holds the history, not that the history has stopped growing.

Usage
-----
    bin/journal.py rows STREAM                    # the rows a reader gets, one JSON object per line
    bin/journal.py append STREAM                  # append one JSON object read from stdin
    bin/journal.py backfill STREAM [--old PATH]   # copy STREAM's old file in, tagged src="backfill"
    bin/journal.py verify STREAM [--old PATH]     # prove payload-hash multiset equality
    bin/journal.py migrate --stream STREAM|all [--dry-run]
                                                  # backfill, verify, then rename to <name>.migrated
    bin/journal.py state [--json]                 # which legacy files still exist, and the counts

Every command takes `--state DIR` (default `$FLEET_FILTER_STATE`).

Deliberately not here
---------------------
No fold, no filtering, no interpretation: `rows()` hands the payloads back unchanged and the parsers
that already exist stay the parsers. No lease, no queue, no scheduling - those live in
`bin/dispatch.py`. Nothing here rewrites, truncates or compacts the journal.
"""

import argparse
import collections
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import sys
import threading

STATE_ENV = "FLEET_FILTER_STATE"
DECISIONS_ENV = "FLEET_FILTER_DECISIONS"
DEFAULT_STATE = "/var/lib/fleet-filter"
VERSION = 1
JOURNAL_NAME = "journal.jsonl"
LIVE = "live"
BACKFILL = "backfill"
STREAMS = ("dispatch", "friction", "candidate", "reclaim")
# The order `migrate --stream all` walks the four streams in: the rollout order stated in the module
# docstring, which is the order the writers were cut over in. It is not STREAMS' order on purpose -
# `all` is an operator's single command, and it has to run the streams in the sequence the plan names.
MIGRATE_ORDER = ("reclaim", "candidate", "friction", "dispatch")

# Where each stream's history lived before the journal, as path parts under the state directory. The
# depth matters: a legacy path also names the state directory it belongs to (see _state_for), and
# `dispatch/outcomes.jsonl` is one level deeper than `friction.jsonl`.
LEGACY = {
    "dispatch": ("dispatch", "outcomes.jsonl"),
    "friction": ("friction.jsonl",),
    "candidate": ("candidate-decisions.jsonl",),
    "reclaim": ("leases", "reclaimed.log"),
}

# Re-entrancy depth per (thread, lock file): a signal handler on the thread that already holds the lock
# must not wait for the lock that same thread holds, or the handler never records the row it exists for.
_HELD_LOCKS = {}


def state_dir(state=None):
    """The state directory: the argument, then $FLEET_FILTER_STATE, then the documented default."""
    return state or os.environ.get(STATE_ENV) or DEFAULT_STATE


def journal_path(state=None):
    """The one journal file: every stream is a `stream` value in it, not a file beside it."""
    return os.path.join(state_dir(state), JOURNAL_NAME)


def lock_path(state=None):
    """The journal's lock file, beside it and never the journal itself (a lock on the data file would be
    released by any reader that opened and closed it)."""
    return journal_path(state) + ".lock"


def legacy_path(stream, state=None):
    """Where one stream's history lived before the journal.

    `$FLEET_FILTER_DECISIONS` moves the candidate ledger, so the dual read has to look where the writers
    looked; moving one of the two is exactly the defect this module exists to end. The journal itself
    never moves with it: the state directory owns the journal, and a ledger kept elsewhere is still read
    as that stream's old file.
    """
    if stream == "candidate":
        override = os.environ.get(DECISIONS_ENV)
        if override:
            return override
    return os.path.join(state_dir(state), *LEGACY[stream])


def stamp(moment=None):
    """An ISO 8601 UTC stamp for the envelope, in the offset form every other record here uses."""
    return (moment or datetime.datetime.now(datetime.timezone.utc)).isoformat(timespec="seconds")


def encode(rec):
    """One record's canonical payload bytes: sorted keys and the default separators.

    The encoder is the payload's identity, not a formatting preference: `verify` compares hashes of this
    output, and two writers that spelled the same object in a different key order are the same row.
    """
    return json.dumps(rec, sort_keys=True).encode()


def payload_hash(rec):
    """The payload's hash, as `verify` compares backfilled rows against the old file's rows."""
    return hashlib.sha256(encode(rec)).hexdigest()


@contextlib.contextmanager
def _lock(state=None):
    """The journal's exclusive lock, re-entrant per thread.

    `flock` on a file beside the journal rather than on the journal: readers do not lock at all, and
    closing a descriptor on the data file would drop a lock another writer is relying on. Re-entrant per
    thread for the reason given at _HELD_LOCKS: a signal handler interrupting an append on the same
    thread must be able to write its own row instead of deadlocking.
    """
    target = lock_path(state)
    os.makedirs(os.path.dirname(target) or ".", exist_ok=True)
    key = (threading.current_thread().ident, target)
    if _HELD_LOCKS.get(key):
        _HELD_LOCKS[key] += 1
        try:
            yield
        finally:
            _HELD_LOCKS[key] -= 1
        return
    handle = os.open(target, os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        _HELD_LOCKS[key] = 1
        try:
            yield
        finally:
            _HELD_LOCKS[key] = 0
            fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        os.close(handle)


def _fsync_dir(directory):
    """Flush the directory entry, so a journal created by this call survives the machine going away."""
    handle = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(handle)
    finally:
        os.close(handle)


def _state_for(stream, old_path=None, state=None):
    """The state directory a call is about: the argument, else the old path's own position, else $STATE.

    A caller that named an old file has already said which state tree it is talking about, and this is
    what keeps a test (or a host that keeps its ledger elsewhere) from reading the production journal: the
    path given decides, and the environment only decides when no path was given. Both answers agree in a
    normal install, where the old file is a direct child of the state directory (or of its dispatch/ and
    leases/ subdirectories, which is why LEGACY also records the depth).
    """
    if state:
        return state
    if old_path:
        directory = os.path.dirname(os.path.abspath(old_path))
        for _ in range(len(LEGACY[stream]) - 1):
            directory = os.path.dirname(directory)
        return directory
    return state_dir()


def _terminate_torn_tail(handle):
    """End a torn final line with the newline it never got, if the file ends mid-line.

    Called under the lock, before the line is written: a writer killed inside its single `write(2)`
    left a prefix without its newline, and an `O_APPEND` writer that followed would splice its whole
    line onto that prefix - one bad line that swallows the next row, so the torn line would have cost
    two. Ending the prefix here makes it cost exactly itself. The torn bytes are left in place (this
    file is append-only) and the reader skips the line the way it skips any line that does not parse.
    """
    size = os.lseek(handle, 0, os.SEEK_END)
    if size < 1:
        return  # an empty file has no torn tail
    if os.lseek(handle, size - 1, os.SEEK_SET) != size - 1:
        return
    if os.read(handle, 1) == b"\n":
        return
    os.write(handle, b"\n")
    os.fsync(handle)


def _write(stream, rec, src, state=None):
    """Append one envelope and fsync it; the only place this module writes anything.

    One `os.write` on descriptor opened `O_APPEND`: the offset is chosen by the kernel at the moment of
    the write, so two writers that both hold the lock cannot interleave, and a reader that does not lock
    sees a whole line or nothing. `fsync` before return is what lets a caller treat "the row exists" as
    true after it releases a lease. A torn final line is ended with its missing newline first, under
    the same lock, so it costs itself and nothing after it.
    """
    envelope = {"v": VERSION, "stream": stream, "at": stamp(), "src": src, "rec": rec}
    line = encode(envelope) + b"\n"
    directory = state_dir(state)
    os.makedirs(directory, exist_ok=True)
    with _lock(state):
        target = journal_path(state)
        created = not os.path.exists(target)
        # RDWR, not O_WRONLY: _terminate_torn_tail reads the file's last byte to decide whether it
        # ends mid-line, and a read on a write-only descriptor is EBADF. O_APPEND still puts every
        # write at the end.
        handle = os.open(target, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            _terminate_torn_tail(handle)
            os.write(handle, line)
            os.fsync(handle)
        finally:
            os.close(handle)
        if created:
            _fsync_dir(directory)
    return envelope


def append(stream, rec, state=None, old_path=None):
    """Append one live row to a stream and return the envelope written.

    `rec` is the stream's own row, unchanged: this function does not add, rename or reorder a field. The
    envelope's `at` is this instant, which is the journal's clock and not the row's. `old_path` is only
    used to locate the state directory when the caller keeps its stream somewhere else (see
    `_state_for`); the row always goes to the journal.
    """
    if stream not in STREAMS:
        raise ValueError("journal: %r is not a stream; use one of %s" % (stream, ", ".join(STREAMS)))
    if not isinstance(rec, dict):
        raise TypeError("journal: a %s row must be a JSON object, not %s"
                        % (stream, type(rec).__name__))
    return _write(stream, rec, LIVE, _state_for(stream, old_path, state))


def _envelopes(state=None):
    """Every readable envelope in the journal, in file order.

    A line that does not parse, or does not hold an envelope, costs itself and nothing else: this file is
    appended by writers that can be killed mid-line, and one torn line must never blind a reader. A row
    without `src` is read as `live` - a hand-written row is a row somebody wrote now, and dropping it
    would lose data to a missing default.

    An absent journal is an empty one. An unreadable journal raises, because the caller has to be able to
    tell "nothing ran" from "nobody can tell" (see the module docstring).
    """
    try:
        with open(journal_path(state)) as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        return []
    envelopes = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        if row.get("v") != VERSION:
            continue
        if row.get("stream") not in STREAMS:
            continue
        if not isinstance(row.get("rec"), dict):
            continue
        row["src"] = row.get("src") or LIVE
        envelopes.append(row)
    return envelopes


def _legacy_rows(old_path):
    """The old file's rows and whether the file exists; a torn line costs that line.

    `(rows, present)`: `present` distinguishes an empty old file (its history is genuinely empty, so the
    journal's backfill rows are duplicates) from an absent one (the backfill rows are the history).
    """
    try:
        with open(old_path) as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        return [], False
    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows, True


def _evidence(old_path):
    """The old file, or its frozen `.migrated` copy when the old path is gone.

    The rename is the last step of a migration and it never unlinks the file: the frozen copy stays the
    evidence `backfill` and `verify` compare against, so a stream can still be re-proved after the old
    name stops existing. `rows()` does not use this - the dual-read rule is about the old *name*.
    """
    rows, present = _legacy_rows(old_path)
    if present:
        return old_path, rows, True
    rows, present = _legacy_rows(old_path + ".migrated")
    if present:
        return old_path + ".migrated", rows, True
    return old_path, [], False


def rows(stream, old_path=None, state=None):
    """One stream's rows, oldest history first, under the dual-read rule.

    The rule is stated in the module docstring and implemented here once: the old file while it exists
    plus the live rows; otherwise the backfilled rows plus the live rows. Nothing is folded, filtered or
    reordered beyond that - the stream's own parsers do that, and they are handed exactly the payloads
    they were handed before.
    """
    if stream not in STREAMS:
        raise ValueError("journal: %r is not a stream; use one of %s" % (stream, ", ".join(STREAMS)))
    state = _state_for(stream, old_path, state)
    old_path = old_path or legacy_path(stream, state)
    envelopes = _envelopes(state)
    live = [row["rec"] for row in envelopes if row["stream"] == stream and row["src"] == LIVE]
    backfilled = [row["rec"] for row in envelopes
                  if row["stream"] == stream and row["src"] == BACKFILL]
    legacy, present = _legacy_rows(old_path)
    if present:
        return legacy + live
    return backfilled + live


def _backfilled(stream, state):
    """The journal's `src=="backfill"` payloads for one stream, in file order."""
    return [row["rec"] for row in _envelopes(state)
            if row["stream"] == stream and row["src"] == BACKFILL]


def backfill(old_path, stream, state=None):
    """Copy one old file's parseable rows into the journal, tagged `src="backfill"`; return how many.

    Resumable and idempotent by payload hash: a run compares the old file's payload multiset against the
    rows already backfilled and appends only the missing multiplicity, so a backfill killed halfway is
    finished by running it again and a backfill run twice adds nothing. A torn old line is skipped - it
    has no payload to copy, and every reader skipped it before the migration too.

    Run it after the writers are switched (the old file is frozen by then) and before the rename. It
    reads `<old_path>.migrated` when the old name is gone, so it is also correct to run on a stream that
    was renamed early.
    """
    if stream not in STREAMS:
        raise ValueError("journal: %r is not a stream; use one of %s" % (stream, ", ".join(STREAMS)))
    _source, legacy, present = _evidence(old_path)
    if not present:
        return 0
    state = _state_for(stream, old_path, state)
    wanted = collections.Counter(payload_hash(row) for row in legacy)
    have = collections.Counter(payload_hash(row) for row in _backfilled(stream, state))
    added = 0
    for row in legacy:
        digest = payload_hash(row)
        if have[digest] >= wanted[digest]:
            continue
        have[digest] += 1
        _write(stream, row, BACKFILL, state)
        added += 1
    return added


def verify(old_path, stream, state=None):
    """Prove the journal holds the old file's rows: payload-hash multiset equality.

    A multiset, not a set, because these files legitimately repeat a payload (friction writes a record
    and later a fuller version of it; the dispatch stream writes two rows per item). A set would call a
    half-copied file whole.

    Returns a dict: `ok`, the file the evidence came from, the two counts, and the hashes `missing` from
    the journal and `extra` in it. `ok` is exactly "no hash is missing and none is extra".
    """
    if stream not in STREAMS:
        raise ValueError("journal: %r is not a stream; use one of %s" % (stream, ", ".join(STREAMS)))
    source, legacy, present = _evidence(old_path)
    state = _state_for(stream, old_path, state)
    wanted = collections.Counter(payload_hash(row) for row in legacy)
    have = collections.Counter(payload_hash(row) for row in _backfilled(stream, state))
    missing = wanted - have
    extra = have - wanted
    return {"ok": not missing and not extra,
            "stream": stream,
            "old": source if present else None,
            "legacy": sum(wanted.values()),
            "backfilled": sum(have.values()),
            "missing": sorted(missing.elements()),
            "extra": sorted(extra.elements())}


def migrate(stream, state=None, old_path=None, dry_run=False):
    """Backfill one stream, verify it, and rename the old file to `<name>.migrated`; never unlink.

    The mechanical half of the four conditions in the module docstring, in the order that makes a
    failure cheap: refuse when there is nothing to migrate, copy the history in, prove the payload-hash
    multiset is equal, and only then rename. A failed proof leaves the old file exactly where it was,
    because the rename is the one step that cannot be undone by re-running the command, and the frozen
    copy it leaves behind is the evidence a later `verify` compares against.

    Idempotent by the frozen copy's existence: a second run finds `<old>.migrated` and reports
    `already-migrated` instead of backfilling again or renaming over the evidence. `dry_run` returns
    the same report with the predicted count and moves nothing.

    Returns a report dict: `stream`, `old`, `frozen`, `status` (migrated, dry-run, already-migrated,
    refused, verify-failed), `legacy`, `added`, `backfilled`, and the sentence `detail` for the operator.
    """
    if stream not in STREAMS:
        raise ValueError("journal: %r is not a stream; use one of %s" % (stream, ", ".join(STREAMS)))
    state = _state_for(stream, old_path, state)
    old_path = old_path or legacy_path(stream, state)
    frozen = old_path + ".migrated"
    report = {"stream": stream, "old": old_path, "frozen": frozen, "status": None,
              "legacy": 0, "added": 0, "backfilled": 0, "detail": ""}
    if not os.path.exists(old_path):
        if os.path.exists(frozen):
            report.update(status="already-migrated",
                          backfilled=len(_backfilled(stream, state)),
                          detail="%s is the frozen history; nothing to do" % frozen)
            return report
        report.update(status="refused", detail="no old file at %s, so there is nothing to migrate"
                                                 % old_path)
        return report
    if os.path.exists(frozen):
        # The frozen copy is the evidence `verify` compares against. Renaming over it would destroy
        # the only remaining proof of what the history was, so this is a refusal and not a retry.
        report.update(status="refused",
                      detail="%s already exists; refusing to overwrite the frozen copy" % frozen)
        return report
    legacy, _present = _legacy_rows(old_path)
    report["legacy"] = len(legacy)
    if dry_run:
        wanted = collections.Counter(payload_hash(row) for row in legacy)
        have = collections.Counter(payload_hash(row) for row in _backfilled(stream, state))
        report.update(status="dry-run", added=sum((wanted - have).values()),
                      backfilled=sum(have.values()),
                      detail="would backfill %d row(s) from %s and rename it to %s"
                             % (sum((wanted - have).values()), old_path, frozen))
        return report
    # One critical section: a live row landing between the proof and the rename would still be fine
    # (it is not part of the proof), but a reader must never see the old file half-renamed, and the
    # lock is what the rest of this module already serialises on.
    with _lock(state):
        report["added"] = backfill(old_path, stream, state)
        result = verify(old_path, stream, state)
        report["backfilled"] = result["backfilled"]
        if not result["ok"]:
            report.update(status="verify-failed",
                          detail="%d payload hash(es) missing from the journal and %d extra in it; "
                                 "%s was left in place"
                                 % (len(result["missing"]), len(result["extra"]), old_path))
            return report
        os.rename(old_path, frozen)
        try:
            _fsync_dir(os.path.dirname(os.path.abspath(frozen)))
        except OSError:
            # The rename has happened; failing the command now would report a completed migration as
            # a failure, which is worse than the directory entry surviving a crash on its own.
            pass
        report.update(status="migrated",
                      detail="backfilled %d row(s) from %s and renamed it to %s"
                             % (report["added"], old_path, frozen))
        return report


def migration_state(state=None):
    """Which streams still have their old file, and what the journal holds for each.

    The answer an operator needs between deploys: a stream may be old-only, both, or journal-only, and a
    partially migrated state directory is legal at every point.
    """
    report = {}
    for stream in STREAMS:
        path = legacy_path(stream, state)
        frozen = path + ".migrated"
        envelopes = [row for row in _envelopes(state) if row["stream"] == stream]
        report[stream] = {
            "old": path if os.path.exists(path) else None,
            "migrated": frozen if os.path.exists(frozen) else None,
            "live": sum(1 for row in envelopes if row["src"] == LIVE),
            "backfilled": sum(1 for row in envelopes if row["src"] == BACKFILL),
        }
    return report


def main(argv=None):
    """Command line: read a stream, append one row, backfill, verify, report the migration state."""
    parser = argparse.ArgumentParser(description="The loop's one append-only event journal")
    parser.add_argument("--state", default=None, help="state directory (default: $FLEET_FILTER_STATE)")
    sub = parser.add_subparsers(dest="command", required=True)

    reader = sub.add_parser("rows", help="the rows a reader gets for one stream")
    reader.add_argument("stream", choices=STREAMS)

    adder = sub.add_parser("append", help="append one JSON object read from stdin")
    adder.add_argument("stream", choices=STREAMS)

    filler = sub.add_parser("backfill", help="copy a stream's old file into the journal")
    filler.add_argument("stream", choices=STREAMS)
    filler.add_argument("--old", default=None, help="the old file (default: the stream's legacy path)")

    checker = sub.add_parser("verify", help="prove the backfilled rows are the old file's rows")
    checker.add_argument("stream", choices=STREAMS)
    checker.add_argument("--old", default=None, help="the old file (default: the stream's legacy path)")

    reporter = sub.add_parser("state", help="which old files still exist, and the journal's counts")
    reporter.add_argument("--json", action="store_true", help="print the report as one JSON object")

    migrator = sub.add_parser("migrate", help="backfill, verify and rename one stream's old file")
    migrator.add_argument("--stream", required=True, choices=STREAMS + ("all",),
                          help="one stream, or all four in the order the rollout names")
    # SUPPRESS, not a default: the parent parser already owns --state, and a plain default here would
    # overwrite the value a caller passed before the subcommand with None.
    migrator.add_argument("--state", default=argparse.SUPPRESS,
                          help="state directory (default: $FLEET_FILTER_STATE)")
    migrator.add_argument("--dry-run", action="store_true",
                          help="report what would be backfilled and renamed, and change nothing")

    args = parser.parse_args(argv)
    if args.command == "migrate":
        streams = MIGRATE_ORDER if args.stream == "all" else (args.stream,)
        status = 0
        for stream in streams:
            report = migrate(stream, state=args.state, dry_run=args.dry_run)
            print("journal: %s %s: %s" % (report["stream"], report["status"], report["detail"]))
            if report["status"] in ("refused", "verify-failed"):
                # `--stream all` stops here: a state directory with one unprovable stream is not a
                # state directory the remaining streams should be migrated in.
                status = 1
                break
        return status
    if args.command == "state":
        state = migration_state(args.state)
        if args.json:
            print(json.dumps(state, indent=2, sort_keys=True))
            return 0
        for stream in STREAMS:
            row = state[stream]
            print("%-9s old=%s migrated=%s live=%d backfilled=%d"
                  % (stream, row["old"] or "-", row["migrated"] or "-", row["live"],
                     row["backfilled"]))
        return 0
    if args.command == "rows":
        for row in rows(args.stream, state=args.state):
            print(json.dumps(row, sort_keys=True))
        return 0
    if args.command == "append":
        body = sys.stdin.read().strip()
        if not body:
            parser.error("append needs one JSON object on stdin")
        try:
            rec = json.loads(body)
        except ValueError as problem:
            parser.error("stdin is not JSON: %s" % problem)
        append(args.stream, rec, state=args.state)
        return 0
    old_path = args.old or legacy_path(args.stream, args.state)
    if args.command == "backfill":
        print("journal: backfilled %d %s row(s) from %s"
              % (backfill(old_path, args.stream, state=args.state), args.stream, old_path))
        return 0
    result = verify(old_path, args.stream, state=args.state)
    print("journal: %s %s: %s (%d legacy row(s), %d backfilled row(s)%s%s)"
          % (args.stream, "verified" if result["ok"] else "MISMATCH", old_path,
             result["legacy"], result["backfilled"],
             ", %d missing" % len(result["missing"]) if result["missing"] else "",
             ", %d extra" % len(result["extra"]) if result["extra"] else ""))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
