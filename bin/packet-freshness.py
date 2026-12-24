#!/usr/bin/env python3
"""Does an existing review packet still describe its pull request? (friction item 41)

Why this is a script and not a line of the packet builder
---------------------------------------------------------
A review packet is a snapshot taken once, and nothing in it said *when*. PR 80's packet was built
against head `a40125c3` (3 paths); the drift timer republished the branch minutes later, so by the
time the review finished the pull request was `a854f963` (13 paths, a new title). The packet still
said `a40125c3`, which read as a correct packet for a pull request that no longer existed, and the
only way to find out was to query GitHub by hand - after the verdict had been earned on a commit the
pull request had been replaced by. `bin/publish-review.py --head` can pin a verdict to the commit a
review read, but the packet stored the head truncated to 12 characters, so the value a reviewer
needed was not in the packet either.

Three things came out of that, and they have to agree with each other:

  * the fields a packet records about its own age - `generated_at`, `head_sha` (the full head commit,
    which is what `bin/publish-review.py --head` needs) and `pr_updated_at` - are computed here by
    `stamp()`, so the packet, this script and the tests beside it share one implementation instead of
    three copies of the same dict (the pattern `bin/private-commits.py` set for friction item 34);
  * the answer to "is this packet still current" - `assess()` and this command line - takes a packet
    directory and a pull request payload and can be asked offline (`--pull`), so a test can run it
    without a pull request or a token and cannot report green by asserting nothing;
  * `bin/review-packet.sh --check --pr N --out tmp/review-N` asks the question without rebuilding the
    packet, because a rebuild costs a diff fetch and a pull request over 300 files cannot even answer
    that one (friction item 60).

The second half: the base (friction item 148)
--------------------------------------------
The answer above only ever compared a packet to its pull request *head*, so PR 151 answered `fresh`
while the thing that decides its future had already changed: its meta.json reported
`mergeable_state: "behind"` and a base of `e628941a0d8e` two commits after main moved (a3eb2b8, then
7f065ae) and before the packet was generated, and the reviewer had to measure that in
`tmp/public-clone` by hand while this script said `fresh`. A packet that matches its head but sits on a
base that is no longer the branch tip is not mergeable - `bin/recut-pr.py` exists to re-cut it - and
"merge or re-cut" is the question a caller actually asks. So `assess()` now answers both halves and
names the fix for each: a moved **head** is rebuilt, a moved **base** or an unmergeable
`mergeable_state` is re-cut with `bin/recut-pr.py`.

Where the current base comes from, in order: `--main` (the caller's own measurement, which is what the
friction report did by hand), then `GET /git/refs/heads/<base.ref>` - the same ref `bin/recut-pr.py`
asks when it decides a base is current, asked with the one mint the pull request already cost - then the
payload's own `base.sha`. `base.sha` is last rather than first because it demonstrably lags: PR 151's
payload still named `e628941a0d8e` after main had moved, which is why the ref is asked by name and not
assumed from the payload.

The call this costs, and the call it does not: `--pull` still answers offline with no token and one
read. A live check mints once and asks two endpoints with that token. The local clone of the public
repository is deliberately *not* consulted - its `HEAD` is wherever the publisher left it (`published.txt`
prints it, and it was neither main nor the PR head in the report), its path varies between a worktree and
the shared checkout (friction item 150), and `--main` is the seam for a caller who measured it.

The measured tip becomes a field (friction item 181)
----------------------------------------------------
Friction item 148 moved the base answer off the payload and onto `GET /git/refs/heads/<base>`, and
friction item 166 gave that answer its own status - but the *value* stayed in the prose. PR #166's
meta.json named `base 52f52a5feaf5` and `head d31fe262543b`; the same run answered `main is now
12f72cbad621`, and `12f72cbad621` was in no field of the file the run had just read, so a reviewer
confined to the packet could not check the one claim that made the packet stale or tell private main
(`9c4de188afcb`) from public main. Stage 2 re-derived it from the clone, which sat at `6404dc5fb223` -
neither value - and reported 555/556 files where the real count was 556/556, 15 differing paths where
the real number was 16, and a main blob of `affee072` that is `0aec90a8`. A measured value that exists
only inside a sentence is friction item 129's defect on a new field: prose cannot be diffed against a
dict, so the number a check computes and the number a record carries go on being different things.

So the tip the base half answers with is now read in one place - `base_tip()` - and named in both places
that have to agree: this module's answer carries it as `base_tip` in both output shapes, and
`bin/review-packet.sh` writes the value it measured into `meta.json` next to `base`. A packet's own
`base_tip` is the *last* source in `base_tip()`'s precedence - the caller's `--main` and the live
payload's `base.sha` both describe the pull request better than its packet does - but it is now a source,
so a packet that records two different base values says so instead of leaving the reader to fetch a third.

What would change the call: `--check` still writes nothing, so a pre-181 packet only gains the field when
it is next built - which for a pull request past 300 files means a re-cut and not a rebuild (friction
item 60) - and nothing here back-fills old packets, because a value written by a repair is not a value
the build measured.

The third status: the base on its own (friction item 166)
---------------------------------------------------------
Both halves used to answer with one status - any reason from either half was `stale`/exit 1 - and
friction item 148 had recorded that as a deliberate cost: "the alternative, a fourth status with its own
exit code, changes the contract every caller reads ... Widen it to a separate status when a caller needs
to branch on rebuild-vs-recut in code." Friction item 166 is that caller. PR #161 was published at base
`55ef8a05b9ca` and left open with no verdict while main moved to `56fb1267a42d`, so it reports
`mergeable_state: "dirty"` and its only fix is `bin/recut-pr.py`; every session since has read
`--check ... STALE` and been told to rebuild a packet whose content the recut has not touched yet - a
diff fetch, which fails outright past 300 files (friction item 60) - and the item's other complaint, that
the drift was found by the next session instead of the one that caused it, is the same defect seen from
the other side: nothing the publishing session could run distinguished "this pull request is finished"
from "this pull request is waiting to be re-cut".

So the status set is widened exactly the way the comment said it would be:

  * `stale` / 1 - the packet's own half moved (head, stamp, title, counts): rebuild it. A packet stale in
    both halves is answered `stale` and prints the base reason too, because a rebuild is needed either way
    and every existing caller already reads 1 as rebuild - the conservative direction;
  * `stale_base` / 3 - the head matches and only the base moved, or `mergeable_state` says `behind`/
    `dirty`: the packet still describes the pull request, so rebuilding it refreshes nothing, and the
    action is `bin/recut-pr.py`. The number is not new in this repository - `bin/publish-review.py:466`
    already answers 3 for "the base the PR was cut from is not `main`; the worker re-cuts on this"
    (`STALE_BASE_EXIT`), which `bin/pr-review-worker.sh:281` reads as exactly that. Two scripts, one
    meaning for 3, because a caller that learns to branch on the packet's answer should not have to learn
    a second meaning for the same code at the next script;
  * `fresh` / 0 and `unknown` / 2 are unchanged, so a caller that only understands 0/1/2 keeps the answer
    it had for every case except the one being fixed.

What would change the call: a caller that treats 3 as "rebuild anyway" can keep reading 1 - the reason
line names `bin/recut-pr.py` in both cases - and if GitHub's `mergeable_state` grows another value
meaning "cannot merge as-is", it joins `MERGEABLE_STALE` rather than becoming a fifth status.

A merged pull request answers `merged` (friction item 207)
----------------------------------------------------------
Three statuses covered every pull request until one of them finished. PR #189 merged, and `--check` on its
packet answered `stale_base` - "base moved: ... the pull request needs bin/recut-pr.py" - which sent a
session to re-cut a pull request that had already merged. That is the defect friction item 130 fixed in
`bin/publish-review.py`: a merged pull request keeps the base it was cut from while `main` moves to its
merge commit, so the base comparison cannot tell "this merge happened" from "this branch needs a re-cut"
and answers both with "recut". `bin/publish-review.py:1641` now asks whether the pull request merged
before it asks whether the base moved, and answers `#109 is already merged (<sha>)` with exit 0; this
module is the same defect one command earlier, and it gets the same answer.

So `merged` is a status, and the two halves stop being asked about a pull request that has merged:

  * `merged` / 0 - the pull request has merged, so nothing is rebuilt and nothing is re-cut. The shared 0
    is the conservative half of the call: it is what `bin/publish-review.py` already answers with
    ("0 ... when the pull request had already merged"), so the two scripts that report on one pull
    request give one code for one fact instead of two tables to learn (friction item 166's rule about a
    shared 3,
    applied the other way), and `bin/lane-preconditions.py:86` already maps two verdicts onto 0 for the
    same reason. What would change the call: a caller that has to tell "reuse this packet" from "the work
    is done" *in code* rather than by reading the status word - it should get its own code, and the
    precedent to copy is the number `bin/publish-review.py` uses, not a new one.
  * a merged pull request reports no base reason. `base moved` and `mergeable_state: behind|dirty` are
    what a merge leaves behind - the base tip becomes the merge commit while the pull request's own
    `base.sha` stays where it was - so printing them would repeat the exact sentence the report was filed
    over. The head half is still asked, because a packet that does not match the merged head is a real
    difference and not an artefact of the merge.
  * a pull request that is closed *without* merging is not `merged`. It still needs a verdict or an
    explanation, so it keeps answering `stale`/`stale_base` as it always did; widening this status to
    "closed" would need its own word and a reason naming `bin/close-published-releases.py`.

Usage
-----
    bin/packet-freshness.py --packet tmp/review-80                    # ask GitHub
    bin/packet-freshness.py --packet tmp/review-80 --pr 80            # same, naming the pull request
    bin/packet-freshness.py --packet tmp/review-80 --pull pr.json     # the answer from a saved payload
    bin/packet-freshness.py --packet tmp/review-80 --main <sha>       # the base tip you measured yourself
    bin/packet-freshness.py --packet tmp/review-80 --json             # machine-readable

The pull request number defaults to the one the packet itself names, so `--pr` is only needed when a
caller wants that pairing checked rather than assumed.

Exit status is the answer, so a gate can branch on it:

    0  two answers share it: `fresh`, the packet still describes the pull request *and* that pull request
       still sits on its base; and `merged`, the pull request has already merged (friction item 207), so
       there is nothing to rebuild and nothing to re-cut - the code `bin/publish-review.py` also uses to
       answer "already merged"
    1  the packet's own half moved - head, stamp, title or counts - so the packet has to be rebuilt; every
       difference found is printed, not just the first, and a base that moved with it is named as well
    2  the question could not be answered: no packet, an unreadable packet, or GitHub gave no answer
    3  the packet still describes its head but the pull request has moved off its base (`behind` or
       `dirty`): the pull request needs `bin/recut-pr.py`, not a rebuilt packet (friction item 166)
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
OWNER = "17-of-12"
REPO = "fleet-filter"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The one timestamp format the project writes: UTC, whole seconds, `Z`. Everything that compares two
# instants here parses this format rather than trusting a string compare across formats.
STAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# `git rev-parse --short` produces 7-10 characters here and the packet's own `head` field is 12; a
# hex string shorter than this is not a commit reference, so it never counts as a match.
MIN_ABBREVIATION = 7
SHA_RE = re.compile(r"^[0-9a-f]+$", re.IGNORECASE)

# The answer, as an exit code. `unknown` is separate from `stale` on purpose: "the packet is wrong" and
# "I could not tell" lead to different actions, and a check that conflates them teaches callers to
# ignore it (friction item 33 is a script whose failure read as a result).
#
# `stale` and `stale_base` are separate for the same reason one step further on (friction item 166):
# "rebuild the packet" and "re-cut the pull request" are different actions, and one code for both is why
# every session after PR #161 rebuilt a packet that could not be fixed by rebuilding it. 3 is the number
# `bin/publish-review.py:466` (`STALE_BASE_EXIT`) already means by it, so the two scripts that answer
# "the base moved" agree on the code a worker branches on.
#
# `merged` shares 0 with `fresh` for the same reason one step further on (friction item 207):
# `bin/publish-review.py` answers a merged pull request with 0 - `bin/publish-review.py:459`, "0 ... when
# the pull request had already merged" - and a caller that asks the same question of the same pull request
# two commands earlier should not get a code that means "failed" there and "done" here. `bin/lane-
# preconditions.py:86` is the same shape (`{READY: 0, NOTHING: 0, BLOCKED: 3}`), so a status set with two
# statuses on one code is already this repository's answer for "nothing to do".
EXIT_CODES = {"fresh": 0, "merged": 0, "stale": 1, "stale_base": 3, "unknown": 2}

# `mergeable_state` values that mean the head can no longer be merged onto the base branch as the packet
# recorded it, and what each one means - the base half of the answer (friction item 148). Only these two:
# `blocked` is a missing approval, `unstable` is a failing required check, `draft` is an unpublished pull
# request, `has_hooks` is a pending hook and `unknown` means GitHub has not computed it yet. Every one of
# those describes a pull request whose tree is exactly what the packet recorded, so calling them stale
# would turn a review problem into a fake staleness verdict - `tests/unit/test_packet_freshness.py`
# pins one case per state so a future edit cannot quietly widen the set.
MERGEABLE_STALE = {"behind": "the base branch has moved past the commit this pull request is based on",
                   "dirty": "the pull request conflicts with its base branch"}


def now_iso():
    """The current instant, formatted the one way this project stamps time."""
    return datetime.datetime.now(datetime.timezone.utc).strftime(STAMP_FORMAT)


def instant(value):
    """One of this project's `...Z` stamps as a datetime, or None when it is not parseable.

    A field that holds something else (`null`, a date without a time, a local time with an offset)
    answers "unknown" rather than comparing two different formats as strings.
    """
    try:
        return datetime.datetime.strptime(value, STAMP_FORMAT).replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None


def timestamp(value):
    """A GitHub timestamp field as a string, or "" when the field is missing or is not a timestamp.

    `null` is what GitHub sends for a timestamp that has not happened (`merged_at` on an open pull
    request), and `""` is what this project writes for a value it could not read (friction item 181's
    `base_tip`). A number or an object is neither, so it reads as missing rather than as a value.
    """
    return value.strip() if isinstance(value, str) else ""


def sha_field(node):
    """The sha inside a GitHub field, whether that field is a string or the `{sha: ...}` object.

    `head` is an object in the API payload and a string in the packet summary, and a reader that only
    understands one shape reports the other as empty - which is how a full packet reads as a missing one.
    """
    if isinstance(node, dict):
        return (node.get("sha") or "").strip()
    if isinstance(node, str):
        return node.strip()
    return ""


def base_ref(pull):
    """The branch the pull request targets, or None when the payload spells `base` as a bare sha.

    A packet never names its base branch, only its base sha - the gap friction item 129 recorded ("the
    packet records the base's sha and never a ref, so it cannot show that the base is main") - so the ref
    comes from the live payload, and asking it is what lets the answer say `main is now 7f065ae` instead
    of assuming a branch name.
    """
    if not isinstance(pull, dict) or not isinstance(pull.get("base"), dict):
        return None
    return (pull["base"].get("ref") or "").strip() or None


def is_sha(value):
    """Whether a string can name a commit: at least MIN_ABBREVIATION hex characters."""
    return bool(value) and len(value) >= MIN_ABBREVIATION and bool(SHA_RE.match(value))


def same_sha(left, right):
    """True when two strings name the same commit, accepting an abbreviation on either side.

    The packet writes `head` as 12 characters and `head_sha` as 40, and GitHub answers 40. A comparison
    that only accepts identical strings would call every pre-fix packet stale, which is a worse bug than
    the one being fixed; anything shorter than MIN_ABBREVIATION is refused as not-a-sha instead of being
    called a match.
    """
    left, right = (left or "").strip().lower(), (right or "").strip().lower()
    if not is_sha(left) or not is_sha(right):
        return False
    shorter, longer = sorted([left, right], key=len)
    return longer.startswith(shorter)


def stamp(pull, generated_at=None):
    """The freshness fields a packet records about the pull request it was built from.

    `bin/review-packet.sh` merges this into its summary meta.json, so what the tests assert on is what a
    packet gets: `generated_at` (when the packet was taken), `head_sha` (the whole head commit - the
    value `bin/publish-review.py --head` needs, where the pre-fix packet gave 12 characters) and
    `pr_updated_at` (GitHub's own timestamp for the pull request, so a later check can see the record
    moved without re-deriving which field changed).

    `generated_at` is a parameter because the shell that writes the packet may want to stamp the build
    once and pass it down; left empty, it is the current instant.
    """
    pull = pull if isinstance(pull, dict) else {}
    return {
        "generated_at": generated_at or now_iso(),
        "head_sha": sha_field(pull.get("head")),
        "pr_updated_at": pull.get("updated_at"),
        # The merge (friction item 207): `bin/review-packet.sh --check` could tell a *drifted* pull
        # request from a fresh one and nothing else, so a packet whose pull request had merged was sent to
        # `bin/recut-pr.py` - the same cost `bin/publish-review.py:1641` records for `--merge-only`, which
        # now answers "already merged". A packet that records the timestamp can answer the same question
        # offline, from the file, the way it answers the base question with `mergeable_state`; "" is an
        # open pull request, not an unknown one.
        "merged_at": timestamp(pull.get("merged_at")),
    }


def recorded(meta):
    """What a packet recorded, in one shape, whichever meta.json is on disk.

    Two shapes exist. `bin/review-packet.sh`'s summary is the normal one (number, title, 12-character
    `head`, `head_sha`, `generated_at`, `pr_updated_at`, counts), and the raw API payload is what the
    shell writes *before* the summary replaces it, so an interrupted build leaves that on disk and a
    pre-friction-41 packet still in `tmp/` has the same fields under different names. Both have to
    answer, or a half-built packet reads as a missing one.
    """
    meta = meta if isinstance(meta, dict) else {}
    return {
        "number": meta.get("number"),
        "title": meta.get("title"),
        "head_sha": (meta.get("head_sha") or "").strip() or sha_field(meta.get("head")),
        # The base half (friction item 148): the summary writes `base` as 12 characters and the raw
        # payload as a `{sha, ref}` object, which is the same two-shape problem `head` has, so it is read
        # the same way. A packet has never recorded a full `base_sha`, and it has never recorded a base
        # *ref* - that one stays None here and is read off the live payload by `base_ref()`.
        "base_sha": (meta.get("base_sha") or "").strip() or sha_field(meta.get("base")),
        # The base *tip* (friction item 181): the current value of the base branch as measured by
        # `fetch_base_tip()`, written beside `base` by `bin/review-packet.sh` and absent from every
        # pre-181 packet, which reads as "" rather than as a moved base. `base_sha` above is the base the
        # pull request was cut from and lags (friction item 148 recorded GitHub naming `e628941a0d8e`
        # for two commits after main moved); this is the branch itself, so the two together are the
        # "built on X, now Y" pair the reason line prints - in fields, not only in prose.
        "base_tip": (meta.get("base_tip") or "").strip(),
        "base_ref": None,
        "mergeable_state": meta.get("mergeable_state"),
        # The merge (friction item 207), read the same way `mergeable_state` is read: the summary writes
        # `merged_at` as a string (or "" for an open pull request) and the raw payload shape carries the
        # `merged` boolean, so both are read and neither is assumed from the other.
        "merged": meta.get("merged") if isinstance(meta.get("merged"), bool) else bool(
            timestamp(meta.get("merged_at"))),
        "merged_at": timestamp(meta.get("merged_at")),
        "generated_at": meta.get("generated_at"),
        "pr_updated_at": meta.get("pr_updated_at") or meta.get("updated_at"),
        "changed_files": meta.get("changed_files"),
        "commits": meta.get("commits"),
    }


def from_pull(pull):
    """A live pull request payload in the same shape `recorded()` gives a packet, so the two compare field by field."""
    pull = pull if isinstance(pull, dict) else {}
    return {
        "number": pull.get("number"),
        "title": pull.get("title"),
        "head_sha": sha_field(pull.get("head")),
        "base_sha": sha_field(pull.get("base")),
        "base_ref": base_ref(pull),
        "mergeable_state": pull.get("mergeable_state"),
        # The merge pair (friction item 207). `merge_commit_sha` is the commit the pull request became on
        # its base branch; the reason line names it and the answer carries it, because a measured value
        # that lives only in a sentence is friction item 181's defect on a new field.
        "merged": pull.get("merged"),
        "merged_at": timestamp(pull.get("merged_at")),
        "merge_commit_sha": sha_field(pull.get("merge_commit_sha")),
        "generated_at": None,
        "pr_updated_at": pull.get("updated_at"),
        "changed_files": pull.get("changed_files"),
        "commits": pull.get("commits"),
    }


def read_meta(source):
    """The packet's meta.json, given either the directory or the parsed mapping.

    The command line names a directory (the one `bin/review-packet.sh` wrote) and the tests pass the
    directory too, so a reader that only accepts a mapping answered every real packet as unknown - which
    is the same wrong answer the file exists to stop, one layer down.
    """
    if isinstance(source, dict):
        return source
    path = os.path.join(str(source), "meta.json") if source else ""
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def base_tip(packet, live, main=None):
    """The base branch tip an answer is measured against - in one place (friction item 181).

    Three candidates exist and they disagree in documented ways, so the order lives here instead of being
    written out at each use site - which used to be two (`base_reasons()` computed the tip and `assess()`
    printed a sentence about it while the packet itself carried neither). Friction item 181 is the report
    that the prose and the record were two different things; a function is what keeps them one:

      * `main` - the caller's own measurement, which is what `--main` means and what `main()` fills in
        from `fetch_base_tip()` for a live check (friction item 148: the ref endpoint answers, because
        the payload's `base.sha` was shown to lag the branch by two commits on PR 151);
      * `live["base_sha"]` - the payload's own base, the answer for `--pull` with no `--main`;
      * `packet["base_tip"]` - what the packet itself recorded, the only value left when a saved payload
        carries no base at all.

    A candidate shorter than `MIN_ABBREVIATION` is skipped rather than returned: something that cannot
    name a commit cannot be a tip, and returning it would turn "I cannot tell" into "the base moved"
    (friction item 33's rule for every reader in this project). With no candidate at all the answer is
    "", which adds no reason and leaves the head half's answer standing on its own.
    """
    for value in ((main or "").strip(), (live or {}).get("base_sha") or "",
                  (packet or {}).get("base_tip") or ""):
        if is_sha(value):
            return value
    return ""


def merged_state(packet, live):
    """Whether the pull request has merged, and when - the live answer first, the packet's as the fallback.

    `base_reasons()`' precedence rule (friction item 148), applied to the merge: the live payload is the
    current fact and the packet is a snapshot of it, so a payload that says anything - a `merged` boolean
    or a `merged_at` timestamp, which GitHub always sets together - answers on its own, and the packet's
    own `merged_at` answers only for a saved payload that carries neither field. A packet that recorded a
    merge is never contradicted by a payload that forgot the field, because a merge cannot be undone by
    closing the pull request; a payload that answers `merged: false` for a pull request the packet says
    merged is reported as open, which is the direction that keeps on asking rather than the one that stops.

    Returns `(merged, merged_at)`; `merged_at` is "" when nobody recorded one, and a pull request with a
    timestamp and no boolean still counts as merged (friction item 12: read both spellings).
    """
    packet, live = packet or {}, live or {}
    live_says = live.get("merged") is not None or timestamp(live.get("merged_at")) != ""
    source = live if live_says else packet
    merged_at = timestamp(source.get("merged_at"))
    return bool(source.get("merged") or merged_at), merged_at


def merge_reason(packet, live):
    """The reason string for a pull request that has merged, or None when it has not.

    Friction item 207's answer, in the shape every other answer in this module has: a string that names
    the fact and rules out both actions the other statuses would send a caller to do. Without it,
    `bin/review-packet.sh --check` on a merged pull request printed "the pull request needs
    bin/recut-pr.py" - the sentence friction item 130 recorded for `bin/publish-review.py --merge-only`,
    where the fix was to ask this same question first and print `#109 is already merged (<sha>)`.
    """
    merged, merged_at = merged_state(packet, live)
    if not merged:
        return None
    commit = (live.get("merge_commit_sha") or "") if isinstance(live, dict) else ""
    return ("pull request #%s has merged%s%s: its content is in the base branch, so neither a rebuilt "
            "packet nor bin/recut-pr.py can change what happened"
            % (live.get("number") if isinstance(live, dict) else None,
               " at %s" % merged_at if merged_at else "",
               " (%s)" % short(commit) if is_sha(commit) else ""))


def base_reasons(packet, live, main=None):
    """Every way the pull request's base has moved out from under the packet, and what to do about it.

    The head half answers "does this packet still describe the pull request"; this answers the question a
    caller asks next - "can that pull request still be merged" - and its absence was friction item 148:
    PR 151's packet matched its head exactly and stayed silent about a base two commits behind main, so
    the answer was `fresh` while the only real action was `bin/recut-pr.py`, and a reviewer measured it in
    `tmp/public-clone` to find out. Two checks, because the two sources fail differently:

      * the sha the packet recorded against the sha the base branch is at now (`--main`, the ref endpoint,
        or the payload's `base.sha`, in that order) - so a base that moved is named with its new value;
      * `mergeable_state`, GitHub's own verdict - because a payload can keep naming the old base sha while
        already reporting `behind`, which is exactly the contradictory pair the report quoted
        (`mergeable_state: "behind"` next to `"behind": 0`), and because the packet records that field too
        and can answer from it when a saved payload leaves it out.

    A base that moved is answered with a re-cut and not a rebuild: rebuilding the packet rewrites the same
    base, so the reason says which fix it means.

    A pull request that has merged has no base to be stale about and says so through `merge_reason()`
    instead (friction item 207). Every finding this function can make about a merged pull request -
    `base moved`, or a `mergeable_state` of `behind` or `dirty` - is what the merge itself leaves behind:
    the base branch's tip becomes the merge commit while the pull request's own `base.sha` stays where it
    was, and GitHub keeps reporting the pre-merge relationship for a while afterwards. Printing them is
    the exact sentence a session then acts on, which is why `bin/publish-review.py:1641` asks the merge
    question before this one; the head half stays reported because a packet that does not match the merged
    head is a real difference and not an artefact.
    """
    if merged_state(packet, live)[0]:
        return []
    reasons = []
    tip = base_tip(packet, live, main)
    if is_sha(tip) and is_sha(packet["base_sha"]) and not same_sha(packet["base_sha"], tip):
        reasons.append("base moved: the packet was built on %s, %s is now %s; the pull request needs "
                       "bin/recut-pr.py, not a rebuilt packet"
                       % (short(packet["base_sha"]), live.get("base_ref") or "its base branch",
                          short(tip)))
    state = (live.get("mergeable_state") if live.get("mergeable_state") is not None else
             packet.get("mergeable_state")) or ""
    state = state.strip().lower() if isinstance(state, str) else state
    if state in MERGEABLE_STALE:
        reasons.append("mergeable_state %s: %s; the pull request cannot be merged as the packet recorded "
                       "it (bin/recut-pr.py re-cuts it on current main)" % (state, MERGEABLE_STALE[state]))
    return reasons


def head_reasons(packet, live):
    """Every way the packet has fallen off the pull request's *head*, and nothing but that.

    The half friction item 41 was written for, extracted from `assess()` so the two halves can be told
    apart by name instead of by reading the body - which is what friction item 166 needed: with one list
    for both halves, `bin/review-packet.sh` could not tell a packet to rebuild from a pull request to
    re-cut without parsing the reason text.

    The head commit decides whether the packet still describes the pull request. The title, the file count
    and the commit count are reported alongside it because a republish moves all three at once - the
    friction item quoted `a40125c3`/3 paths against `a854f963`/13 paths *and* a new title - and a reviewer
    told only "stale" cannot tell a republish from a title edit. A packet that records no `generated_at`
    is stale on its own: a packet whose age cannot be established is exactly the defect this file was
    written for, and the answer tells the reader to rebuild it rather than guessing.
    """
    reasons = []
    if not same_sha(packet["head_sha"], live["head_sha"]):
        reasons.append("head moved: the packet holds %s, pull request #%s is now at %s"
                       % (short(packet["head_sha"]), live["number"], short(live["head_sha"])))
    elif not packet["generated_at"]:
        reasons.append("the packet records no generated_at, so its age cannot be established "
                       "(rebuild it; the head itself still matches)")
    if packet["title"] and live["title"] and packet["title"] != live["title"]:
        reasons.append("title changed: %r is now %r" % (packet["title"], live["title"]))
    for field, label in (("changed_files", "changed files"), ("commits", "commits")):
        if packet[field] is not None and live[field] is not None and packet[field] != live[field]:
            reasons.append("%s: the packet says %s, the pull request now says %s"
                           % (label, packet[field], live[field]))
    return reasons


def late_update_reason(packet, live):
    """A reason string when GitHub says the pull request moved after the build and nothing recorded did.

    Asked only when both halves are otherwise silent - labels merged, a review posted, a milestone set:
    movements the packet does not record. An `updated_at` that predates the stamp is the packet's own
    fetch, not a change, and that is the fresh case.
    """
    stamped, moved = instant(packet["generated_at"]), instant(live["pr_updated_at"])
    if stamped and moved and moved > stamped:
        return ("pull request #%s changed at %s, after the packet was built at %s; "
                "no field the packet records moved"
                % (live["number"], live["pr_updated_at"], packet["generated_at"]))
    return None


def assess(packet_meta, live_pull, main=None):
    """Compare what a packet recorded with what the pull request says now, and say every way they differ.

    Two halves, three answers; `main` supplies the base half's answer (see `base_reasons`).

    `head_reasons` (friction item 41) answers "does this packet still describe the pull request" and
    `base_reasons` (friction item 148) answers "can that pull request still be merged onto its branch".
    Friction item 166 is why they no longer share one status: a caller that has to choose between
    rebuilding and re-cutting was given one word for both, and rebuilt.

      * both halves silent and no late `updated_at` -> `fresh`; the base tip, the head and the stamp agree;
      * the head half has anything to say -> `stale`, and every reason from both halves is printed. The
        status is the head half's word because the head half is the one that forces a rebuild - a pull
        request that needs re-cutting too will change its head when it is re-cut, so rebuilding now is the
        answer every caller already gave (see the module docstring for the call and what would change it);
      * only the base half has anything to say -> `stale_base`: the packet still describes the pull request
        it was built from, so rebuilding it refreshes nothing, and `bin/recut-pr.py` is the fix.

    Every reason names the fix it means - rebuild the packet, or re-cut the pull request with
    `bin/recut-pr.py` - and `EXIT_CODES` turns the status into the code a gate branches on.

    The answer also names the base tip it measured, as `base_tip` (friction item 181): the value
    `base_reasons()` compared, in the JSON as well as inside the reason sentence, so a caller reading the
    machine-readable half gets the same number the prose printed.
    """
    packet, live = recorded(read_meta(packet_meta)), from_pull(live_pull)
    unknown = {"status": "unknown", "packet": packet, "live": live,
               "base_tip": base_tip(packet, live, main)}

    if not is_sha(live["head_sha"]):
        return dict(unknown, reasons=["the pull request answer carries no head commit sha"])
    if packet["number"] is not None and live["number"] is not None \
            and packet["number"] != live["number"]:
        return dict(unknown, reasons=["the packet describes pull request %s and the answer is for %s"
                                      % (packet["number"], live["number"])])
    if not is_sha(packet["head_sha"]):
        return dict(unknown, reasons=["the packet records no head commit sha (rebuild it)"])

    head, base = head_reasons(packet, live), base_reasons(packet, live, main)
    merged = merge_reason(packet, live)
    if merged:
        status, reasons = "merged", [merged] + head
    elif head:
        status, reasons = "stale", head + base
    elif base:
        status, reasons = "stale_base", list(base)
    else:
        late = late_update_reason(packet, live)
        status, reasons = ("stale", [late]) if late else ("fresh", [])
    return dict(unknown, status=status, reasons=reasons)


def short(value):
    """A sha the way the packet displays one: the first 12 characters, or the value if it is shorter."""
    return (value or "")[:12]


def render(assessment):
    """An assessment as the text a caller prints: the verdict on the first line, then one line per reason."""
    number = assessment["live"].get("number")
    if number is None:
        number = assessment["packet"].get("number")
    lines = ["pull request %s: %s" % ("?" if number is None else number,
                                      assessment["status"].upper())]
    lines.extend("  " + reason for reason in assessment.get("reasons") or [])
    return "\n".join(lines)


def load_packet(path):
    """The packet's meta.json as a dict, from a packet directory or a meta.json path; (None, why) if not.

    Answering "which pull request is this packet for" needs the file, and a packet that cannot be read
    is an "unknown" (exit 2) rather than a traceback, so `review-packet.sh --check` can be run against
    any path without a caller having to check the path first.
    """
    target = path
    if os.path.isdir(target):
        target = os.path.join(target, "meta.json")
    if not os.path.isfile(target):
        return None, "no packet at %s" % target
    try:
        with open(target) as handle:
            data = json.load(handle)
    except (ValueError, OSError) as error:
        return None, "%s is not readable: %s" % (target, error)
    if not isinstance(data, dict):
        return None, "%s is not a packet record" % target
    return data, None


def load_pull(path):
    """A pull request payload read from a file - the offline answer to the live question."""
    try:
        with open(path) as handle:
            data = json.load(handle)
    except (ValueError, OSError) as error:
        return None, "%s is not a pull request payload: %s" % (path, error)
    if not isinstance(data, dict):
        return None, "%s is not a pull request payload" % path
    return data, None


def mint(token=None, repo_root=REPO_ROOT):
    """One GitHub token, as (value, why_not): `token` when a caller already has one, else the mint.

    Every read this script makes asks through here, which is how one check still costs one mint now that
    friction item 148 gave it a second endpoint: `main()` mints once and hands the value to both reads.
    The mint is `bin/github-token.py` in `repo_root`, the same one `bin/review-packet.sh` uses, and a
    refused mint is an answer ("could not tell", exit 2) rather than a traceback - the rule friction
    item 33 recorded for every reader in this project: a failed look must not read as a result.
    """
    try:
        value = (token or subprocess.run([os.path.join(repo_root, "bin", "github-token.py")],
                                         capture_output=True, text=True, timeout=90).stdout).strip()
    except (OSError, subprocess.SubprocessError) as error:
        return None, "could not mint a GitHub token: %s" % error
    if not value:
        return None, "bin/github-token.py produced no token"
    return value, None


def fetch(path, token=None, repo_root=REPO_ROOT):
    """One GET against the API as parsed JSON, or (the answer, why it could not be had); never raises."""
    token_value, error = mint(token, repo_root)
    if token_value is None:
        return None, error
    request = urllib.request.Request(
        "%s%s" % (API, path),
        headers={"Authorization": "Bearer " + token_value,
                 "Accept": "application/vnd.github+json", "User-Agent": "packet-freshness"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response), None
    except urllib.error.HTTPError as error:
        return None, "GitHub answered %s for %s" % (error.code, path)
    except (ValueError, OSError) as error:
        return None, "%s could not be read: %s" % (path, error)


def fetch_pull(number, token=None, repo_root=REPO_ROOT):
    """The live pull request payload, or (None, why it could not be had).

    The signature is unchanged for the callers that pass `--token` and `--repo` through
    (`bin/review-packet.sh --check`); the read itself lives in `fetch()`, so the pull request and the base
    ref are read the same way and with the same token.
    """
    return fetch("/repos/%s/%s/pulls/%s" % (OWNER, REPO, number), token, repo_root)


def fetch_base_tip(pull, token=None, repo_root=REPO_ROOT):
    """Where the pull request's base branch actually is now, as (sha, why_not).

    `bin/recut-pr.py:96-105` decides whether a pull request needs re-cutting by comparing the payload's
    `base.sha` with `GET /git/refs/heads/main`, and that endpoint - not the payload field - is the
    project's existing answer for "where is this branch". Asking it is what catches PR 151's case, where
    the payload went on naming `e628941a0d8e` for two commits after main moved (friction item 148). The
    branch is named from the payload's own `base.ref` so a pull request opened against a base other than
    `main` is not measured against the wrong branch; the `main` fallback is what `bin/recut-pr.py`
    hard-codes.

    Two callers ask, and since friction item 181 they get the value from this one call: `main()` feeds the
    answer into `base_tip()` so the check's output names it in a field and not only in a sentence, and
    `bin/review-packet.sh` writes it into the packet as `base_tip` next to the `base` it was measured from.
    Before that the number was printed and thrown away, which is why PR #166's reviewer went and measured
    it again - in a clone that held neither the old nor the new value.
    """
    ref = base_ref(pull) or "main"
    data, error = fetch("/repos/%s/%s/git/refs/heads/%s"
                        % (OWNER, REPO, urllib.parse.quote(ref, safe="")), token, repo_root)
    if data is None:
        return None, error
    # The ref endpoint answers one ref as an object and a prefixed query as a list; both hold the sha as
    # `object.sha`, so read the first entry of either shape rather than assuming one.
    body = data if isinstance(data, dict) else (data[0] if isinstance(data, list) and data else {})
    sha = (body.get("object") or {}).get("sha") if isinstance(body, dict) else None
    if not sha:
        return None, "GitHub answered no sha for %s" % ref
    return sha, None


def main(argv=None):
    """CLI entry point: read a packet, obtain the pull request, print the answer, exit with its code."""
    parser = argparse.ArgumentParser(
        description="Report whether a review packet still describes its pull request, and whether that "
                    "pull request still matches its base (friction items 41 and 148)")
    parser.add_argument("--packet", required=True,
                        help="the packet directory to check, or its meta.json")
    parser.add_argument("--pr", help="the pull request the packet is for; defaults to the number in it")
    parser.add_argument("--pull", help="a saved pull request payload to answer from instead of the API")
    # The base half (friction item 148): where the pull request's base branch is now. Given, it is used as
    # the answer - the value a reviewer used to have to measure in tmp/public-clone by hand. Omitted with
    # --pull, the payload's own `base.sha` answers; omitted with a live check, the ref endpoint answers.
    parser.add_argument("--main", metavar="SHA",
                        help="the current tip of the pull request's base branch; defaults to the API's "
                             "answer for that ref, or to the --pull payload's own base.sha")
    parser.add_argument("--token", help="a GitHub token to ask with; defaults to bin/github-token.py")
    parser.add_argument("--repo", default=REPO_ROOT,
                        help="the checkout that holds bin/github-token.py")
    parser.add_argument("--json", action="store_true", help="print the whole assessment as JSON")
    args = parser.parse_args(argv)

    packet, error = load_packet(args.packet)
    if packet is None:
        sys.stderr.write("packet-freshness: %s\n" % error)
        return EXIT_CODES["unknown"]

    number = args.pr if args.pr is not None else packet.get("number")
    main_sha = (args.main or "").strip()
    if args.pull:
        live, error = load_pull(args.pull)
    elif number is None:
        sys.stderr.write("packet-freshness: %s names no pull request and none was given\n"
                         % args.packet)
        return EXIT_CODES["unknown"]
    else:
        # One mint for both reads (friction item 148): the pull request, then - unless the caller named
        # `--main` - the tip of the base branch that pull request targets.
        token_value, error = mint(args.token, args.repo)
        if token_value is None:
            sys.stderr.write("packet-freshness: %s\n" % error)
            return EXIT_CODES["unknown"]
        live, error = fetch_pull(number, token_value, args.repo)
        if live is not None and not main_sha:
            # A base ref that cannot be read is not a failed check: the payload's own `base.sha` answers
            # for it inside assess(), and a second error line would only bury the pull request's answer.
            main_sha = fetch_base_tip(live, token_value, args.repo)[0] or ""
    if live is None:
        sys.stderr.write("packet-freshness: %s\n" % error)
        return EXIT_CODES["unknown"]

    assessment = assess(packet, live, main_sha or None)
    print(json.dumps(assessment, indent=2, sort_keys=True) if args.json else render(assessment))
    return EXIT_CODES[assessment["status"]]


if __name__ == "__main__":
    sys.exit(main())
