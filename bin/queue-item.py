#!/usr/bin/env python3
"""The one definition of a work-queue item: its schema, its builder, and its atomic write.

PURPOSE (operating rule 14)
---------------------------
Four scripts put a file into the CVE work queue, and one script reads it and builds a two-hour agent
session out of it:

* `bin/cve-dispatch.py` - source `dispatch` - what the estate funnel selected;
* `bin/cve-backlog.py` - source `backlog` - a deferred CVE that has become actionable;
* `bin/candidate-review.sh` - source `candidate-review` - an accepted web-surface candidate;
* `bin/publish-if-drift.sh` - source `drift` - a CVE returned to the queue after a stale release;
* the reader is `bin/cve-worker.sh`, which reads `cve` and `definition_of_done`.

Every one of those four used to spell the item itself. Drift spelled five fields
(`id, cve, reason, source, queued_at`), backlog spelled a different set with no `definition_of_done`
at all, and the worker read `item['definition_of_done']` with an unguarded `python3 -c` inside a
command substitution. The KeyError went to stderr, the prompt lost that paragraph, and the script
exited 0: one of the day's sessions spent, one of the item's three attempts spent, nothing done. That
is the defect class this file removes - not by guarding the read, but by making it impossible for a
producer to write an item the worker cannot use.

What a work item is
-------------------
`FIELDS` is the complete key set every item carries, and `REQUIRED` is the subset a worker cannot run
without. A producer calls `build_item()`, which fills every optional field with a documented default,
and `write_item()`, which refuses to write an item it would itself refuse to read. `validate_item()` is
the single gate: the worker calls it before it creates a worktree or spends a session, the drain calls
it before it spends a budget unit, and the tests call it against every producer's output.

Import or duplicate?
--------------------
Moved rather than duplicated: `work_item()` was lifted out of `bin/cve-dispatch.py`, whose shape (the
task list and the definition-of-done sentence) is what the worker was written against, and dispatch's
body now calls `build_item()` here. The other three producers load this file by path with
`importlib.util.spec_from_file_location`, because `bin/` is not a package and every file name in it
carries a hyphen - the same idiom as `cve-dispatch.decisions()` and `friction-dispatch.friction()`.

What this file deliberately does not do
--------------------------------------
It does not decide whether a CVE is worth queueing (that is the funnel and the review), it does not
choose which item to work on (that is `bin/cve-worker-drain.sh`), and it does not touch the decision
ledger. It owns exactly one thing: the shape of the handoff.

Exit codes: 0 wrote a usable item, or every item named for validation is usable; 1 an item is
unusable (the reason is printed and nothing is written); 2 the command line itself is wrong.
"""

import argparse
import datetime
import json
import os
import re
import sys
import tempfile

# The schema version. Bumped only when a field changes meaning, because the worker and the drain both
# read items written by an older producer on the same host.
SCHEMA = 1

# What a CVE id is (Q4-04): `CVE-`, a four-digit year, a dash, and at least four more digits - the
# shape every feed and every reference uses. The id is not only a label: the worker builds its
# worktree path (`tmp/worktrees/<cve>`) and its branch (`cve/<cve>`) from it, so a malformed id is a
# path or a traversal waiting to happen, and the producer that wrote it cannot be trusted with the
# rest of the item either. Validated once, here, because every producer builds through `build_item`
# and every consumer reads through `validate_item` - the same gate the filename check uses. Read
# with `fullmatch`, not `match`: `$` would let a trailing newline through, and "CVE-2026-123456\n"
# is not the id the file, the worktree and the branch are named after.
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")

# Every key an item built here carries. A caller may add keys (the backlog adds `revived`), but these
# are present on every item, so a consumer can read one without a `.get()` for each.
FIELDS = (
    "schema",             # int: which shape this file is
    "cve",                # str: the CVE id (Q4-04: CVE-YYYY-NNNNN, `CVE_ID`), and the name of the file
    "source",             # str: which producer queued it (see SOURCES)
    "reason",             # str: why it is queued, in the producer's own words
    "queued_at",          # str: UTC timestamp, ISO 8601 with a trailing Z
    "product",            # str or None: the affected product, as the feed spells it
    "kev",                # bool: KEV-listed means exploitation is observed, not hypothesised
    "epss",               # float or None: the feed's exploitation probability, for triage order
    "matched_via",        # str or None: how the selector matched the estate (cpe, keyword, review)
    "description",        # str: the advisory summary, so the item stands alone
    "reference_code",     # list of str: links to a PoC or exploit write-up
    "task",               # list of str: the standing steps a session follows
    "definition_of_done", # str: the sentence the worker puts in its prompt and is held to
    "source_run",         # str or None: the triage run directory this came from, for a later re-read
    "decision",           # str or None: the review's own word, where a review queued it
)

# The fields whose absence makes an item unusable rather than thin: the worker builds its prompt from
# `definition_of_done` and puts its worktree at `tmp/worktrees/<cve>`, and `schema` is what says the
# other two are in the shape this file describes. Everything else has a documented default.
REQUIRED = ("schema", "cve", "definition_of_done")

# The producers. A source outside this tuple is a typo, not a new lane: dispatch and the review read
# the queue by filename, and a fifth spelling of "where did this come from" is how provenance rots.
SOURCES = ("dispatch", "backlog", "candidate-review", "drift")

# What a session is asked to do with any of these. Lifted verbatim from bin/cve-dispatch.py, which is
# what the worker's prompt and the skill were written against.
TASK = (
    "confirm the affected version is in range before building anything",
    "read the reference code, extract the request shape",
    "stand up a victim and record: exploit works without the control",
    "add a signature entry with positive and negative fixtures",
    "prove it again through the gateway, then run bin/check.sh --all",
    "contribute it back: bin/exploit-upstream.py <CVE>",
)

# The definition of done, in one sentence, and the same sentence every producer used to copy by hand.
# A producer that knows better passes its own; nothing else may spell this one.
DEFAULT_DONE = (
    "the exploit is demonstrated working without the control and failing through it, the "
    "evidence is a session an export can ship, and the ledger entry says which"
)


def now():
    """The queue timestamp: UTC, second resolution, ISO 8601 with the Z the other records use.

    `datetime.datetime.now()` would be local time with no offset, and the queue is sorted by these
    stamps by eye and by `ls -t`; a host on local time reorders the queue twice a year.
    """
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_item(cve, source, reason="", definition_of_done=None, product=None, kev=False, epss=None,
               matched_via=None, description="", reference_code=None, source_run=None,
               decision=None, queued_at=None, extra=None):
    """Return the complete work item for one CVE, with every field the worker may read.

    This is the only place an item is assembled. Optional fields default to the least claim that is
    true - `kev` to false, `product`/`epss`/`matched_via` to None - because a default that asserts
    something (a false KEV flag set to true, a `matched_via` invented from the producer's name) is a
    claim nothing checked, and this project has shipped two of those already. `extra` carries the rare
    producer-specific key (the backlog's `revived`) without adding a field every item must have.

    Raises ValueError when the arguments cannot produce a usable item, so a producer fails at the
    moment it tries to queue nonsense rather than two hours later inside a session.
    """
    if source not in SOURCES:
        raise ValueError("unknown source %r; one of %s" % (source, ", ".join(SOURCES)))
    item = {
        "schema": SCHEMA,
        "cve": cve,
        "source": source,
        "reason": reason or "",
        "queued_at": queued_at or now(),
        "product": product,
        "kev": bool(kev),
        "epss": epss,
        "matched_via": matched_via,
        "description": description or "",
        "reference_code": list(reference_code or []),
        "task": list(TASK),
        "definition_of_done": definition_of_done or DEFAULT_DONE,
        "source_run": source_run,
        "decision": decision,
    }
    if extra:
        item.update(extra)
    problems = validate_item(item)
    if problems:
        raise ValueError("refusing to build an unusable item: %s" % "; ".join(problems))
    return item


def validate_item(item, path=None):
    """Return the reasons a worker cannot use this item; an empty list means it can.

    The one gate, called by the builder, the writer, the validator CLI and every consumer. Checks only
    what makes an item unusable - present, non-empty, the right type, and named the same as its file -
    because a validator that also has opinions about `product` would refuse items it has no business
    refusing. `path` is optional so an in-memory item can be checked; when it is given, a file named
    `CVE-x.json` must contain that CVE, or the drain (which reads the id from the filename) and the
    worker (which reads it from the file) would work different CVEs from the same item.
    """
    if not isinstance(item, dict):
        return ["the item is not a JSON object"]
    problems = []
    for field in ("cve", "definition_of_done"):
        value = item.get(field)
        if not isinstance(value, str) or not value.strip():
            problems.append("%s is missing or empty (the worker builds its prompt from it)" % field)
    cve = item.get("cve")
    if isinstance(cve, str) and cve and not CVE_ID.fullmatch(cve):
        # Q4-04: the id names the item's file, its worktree and its branch, so anything that is not
        # `CVE-YYYY-NNNNN` is refused here rather than interpolated into a path downstream.
        problems.append("cve %r is not a CVE id (expected CVE-YYYY-NNNNN, four digits or more)"
                        % cve)
    if "schema" not in item:
        problems.append("schema is missing (which shape is this item?)")
    elif item.get("schema") != SCHEMA:
        problems.append("schema is %r, not %d" % (item.get("schema"), SCHEMA))
    if path and isinstance(item.get("cve"), str):
        stem = os.path.basename(path)
        if stem.endswith(".json"):
            stem = stem[:-len(".json")]
        if stem.startswith("CVE-") and stem != item["cve"]:
            problems.append("the file is named %s but the item says cve %s"
                            % (stem, item["cve"]))
    return problems


def check_path(path):
    """Return the reasons the item file at `path` cannot be used, unreadable file included.

    A missing, unreadable or truncated file is a finding, not an exception: every caller here is a
    gate or a worker that has to say why it stopped, in words, rather than print a traceback.
    """
    try:
        with open(path) as handle:
            item = json.load(handle)
    except (OSError, ValueError) as problem:
        return ["%s could not be read: %s" % (path, problem)]
    return validate_item(item, path)


def load_item(path):
    """Read one item file, refusing to return one a worker could not use.

    Returns `(item, problems)`; `item` is None when `problems` is non-empty. One function so a caller
    cannot read the file and forget the check - which is exactly how the worker printed a truncated
    prompt and exited 0.
    """
    problems = check_path(path)
    if problems:
        return None, problems
    with open(path) as handle:
        return json.load(handle), []


def write_item(path, item):
    """Write one item atomically, and only if every consumer would accept it.

    Temp file in the destination directory, then `os.replace`: a drain may be listing the queue while
    this runs, and truncate-then-write exposes a half file, which the drain reports as a missing field
    and parks. `fsync` before the rename because the queue outlives the process that wrote it and a
    power cut between the two would otherwise leave a zero-length item in place of a good one.
    """
    problems = validate_item(item, path)
    if problems:
        raise ValueError("%s would be refused by the worker: %s" % (path, "; ".join(problems)))
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=directory, suffix=".tmp",
                                             prefix=os.path.basename(path) + ".")
    try:
        with os.fdopen(descriptor, "w") as handle:
            json.dump(item, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def report(problems, path):
    """Print the findings for one item and return the exit status the caller should use.

    One line per problem and one line saying what was refused, because the failure mode this replaces
    was a traceback on stderr and a status of 0 - the reader had to know where to look.
    """
    if not problems:
        print("queue-item: %s is usable" % path)
        return 0
    for problem in problems:
        sys.stderr.write("queue-item: %s: %s\n" % (path, problem))
    sys.stderr.write("queue-item: refusing %s - %d problem(s); rebuild it with bin/queue-item.py\n"
                     % (path, len(problems)))
    return 1


def build_parser():
    """The command line, split out so a test can parse an argv without running the tool.

    Three modes in one command because three callers need one definition: a producer builds and
    writes, a gate validates a file, and a shell consumer (bin/cve-worker.sh) reads one validated
    field without parsing JSON itself - which is where the unguarded read came from.
    """
    parser = argparse.ArgumentParser(
        description="Build, validate and read work-queue items (the one definition of the schema)",
        epilog="exit: 0 usable, 1 an item is unusable, 2 the arguments are wrong")
    parser.add_argument("--cve", help="the CVE id to queue (build mode)")
    parser.add_argument("--source", help="which producer is queueing it: %s" % ", ".join(SOURCES))
    parser.add_argument("--reason", default="", help="why it is queued, in one line")
    parser.add_argument("--product", default=None, help="the affected product, as the feed spells it")
    parser.add_argument("--kev", action="store_true", help="the CVE is KEV-listed")
    parser.add_argument("--epss", type=float, default=None, help="the feed's EPSS probability")
    parser.add_argument("--matched-via", default=None, help="how the selector matched the estate")
    parser.add_argument("--description", default="", help="the advisory summary")
    parser.add_argument("--definition-of-done", default=None,
                        help="override the standard definition of done")
    parser.add_argument("--reference-code", action="append", default=[], metavar="URL",
                        help="a link to reference code (repeatable)")
    parser.add_argument("--source-run", default=None, help="the triage run directory it came from")
    parser.add_argument("--decision", default=None, help="the review's own word, where a review queued it")
    parser.add_argument("--queued-at", default=None,
                        help="keep the original queue stamp when rewriting an existing item")
    parser.add_argument("--queue-dir", default=os.environ.get("FLEET_FILTER_QUEUE",
                                                             "/var/lib/fleet-filter/workqueue"),
                        help="where the item is written (default $FLEET_FILTER_QUEUE)")
    parser.add_argument("--out", default=None, help="write to this path instead of <queue-dir>/<cve>.json")
    parser.add_argument("--dry-run", action="store_true", help="print the item, write nothing")
    parser.add_argument("--validate", nargs="?", const="", default=None, metavar="PATH",
                        help="validate an item file and exit; bare --validate uses --item")
    parser.add_argument("--item", default=None, help="an item file to read with --validate or --field")
    parser.add_argument("--field", default=None, help="print one validated field, for a shell caller")
    parser.add_argument("--schema", action="store_true", help="print the field table and the sources")
    return parser


def main(argv=None):
    """Run one of the three modes and return the exit status the docstring promises.

    Every mode prints what it did on success - the path written, "is usable", the requested field - so
    a caller that shells out can tell an effect from an empty exit 0.
    """
    args = build_parser().parse_args(argv)

    if args.schema:
        for field in FIELDS:
            print("%-18s %s" % (field, "required" if field in REQUIRED else "optional"))
        print("\nsources: %s" % ", ".join(SOURCES))
        return 0

    if args.validate is not None:
        target = args.validate or args.item
        if not target:
            sys.stderr.write("queue-item: --validate needs a path, or --item to name one\n")
            return 2
        return report(check_path(target), target)

    if args.field:
        if not args.item:
            sys.stderr.write("queue-item: --field needs --item to name the file it reads\n")
            return 2
        item, problems = load_item(args.item)
        if problems:
            return report(problems, args.item)
        if args.field not in item:
            sys.stderr.write("queue-item: %s has no %r field\n" % (args.item, args.field))
            return 1
        value = item[args.field]
        print(value if isinstance(value, str) else json.dumps(value))
        return 0

    if not args.cve or not args.source:
        sys.stderr.write("queue-item: --cve and --source are required to build an item "
                         "(or use --validate, --field or --schema)\n")
        return 2
    try:
        item = build_item(args.cve, args.source, reason=args.reason,
                          definition_of_done=args.definition_of_done, product=args.product,
                          kev=args.kev, epss=args.epss, matched_via=args.matched_via,
                          description=args.description, reference_code=args.reference_code,
                          source_run=args.source_run, decision=args.decision,
                          queued_at=args.queued_at)
    except ValueError as problem:
        sys.stderr.write("queue-item: %s\n" % problem)
        return 2
    target = args.out or os.path.join(args.queue_dir, args.cve + ".json")
    if args.dry_run:
        print(json.dumps(item, indent=2, sort_keys=True))
        return 0
    try:
        write_item(target, item)
    except (OSError, ValueError) as problem:
        sys.stderr.write("queue-item: could not write %s: %s\n" % (target, problem))
        return 1
    print(target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
