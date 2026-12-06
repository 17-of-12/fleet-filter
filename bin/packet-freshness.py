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

Usage
-----
    bin/packet-freshness.py --packet tmp/review-80                    # ask GitHub
    bin/packet-freshness.py --packet tmp/review-80 --pr 80            # same, naming the pull request
    bin/packet-freshness.py --packet tmp/review-80 --pull pr.json     # the answer from a saved payload
    bin/packet-freshness.py --packet tmp/review-80 --json             # machine-readable

The pull request number defaults to the one the packet itself names, so `--pr` is only needed when a
caller wants that pairing checked rather than assumed.

Exit status is the answer, so a gate can branch on it:

    0  the packet still describes the pull request
    1  it does not - every difference found is printed, not just the first
    2  the question could not be answered: no packet, an unreadable packet, or GitHub gave no answer
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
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
EXIT_CODES = {"fresh": 0, "stale": 1, "unknown": 2}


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


def assess(packet_meta, live_pull):
    """Compare what a packet recorded with what the pull request says now, and say every way they differ.

    The head commit decides. The title, the file count and the commit count are reported alongside it
    because a republish moves all three at once - the friction item quoted `a40125c3`/3 paths against
    `a854f963`/13 paths *and* a new title - and a reviewer told only "stale" cannot tell a republish
    from a title edit. A packet that records no `generated_at` is stale on its own: a packet whose age
    cannot be established is exactly the defect this file was written for, and the answer tells the
    reader to rebuild it rather than guessing.
    """
    packet, live = recorded(read_meta(packet_meta)), from_pull(live_pull)
    unknown = {"status": "unknown", "packet": packet, "live": live}

    if not is_sha(live["head_sha"]):
        return dict(unknown, reasons=["the pull request answer carries no head commit sha"])
    if packet["number"] is not None and live["number"] is not None \
            and packet["number"] != live["number"]:
        return dict(unknown, reasons=["the packet describes pull request %s and the answer is for %s"
                                      % (packet["number"], live["number"])])
    if not is_sha(packet["head_sha"]):
        return dict(unknown, reasons=["the packet records no head commit sha (rebuild it)"])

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
    if not reasons:
        stamped, moved = instant(packet["generated_at"]), instant(live["pr_updated_at"])
        if stamped and moved and moved > stamped:
            reasons.append("pull request #%s changed at %s, after the packet was built at %s; "
                           "no field the packet records moved"
                           % (live["number"], live["pr_updated_at"], packet["generated_at"]))
    return dict(unknown, status="stale" if reasons else "fresh", reasons=reasons)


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


def fetch_pull(number, token=None, repo_root=REPO_ROOT):
    """The live pull request payload, or (None, why it could not be had); a failed read never raises.

    The token comes from `--token` when given and otherwise from `bin/github-token.py` in `repo_root`,
    which is the mint `bin/review-packet.sh` uses too, so the check costs one mint and one call. An
    unreachable API or a refused mint answers as "could not tell" (exit 2) instead of a traceback - the
    rule friction item 33 recorded for every reader in this project: a failed look must not read as a
    result.
    """
    try:
        token_value = (token or subprocess.run([os.path.join(repo_root, "bin", "github-token.py")],
                                               capture_output=True, text=True, timeout=90).stdout).strip()
    except (OSError, subprocess.SubprocessError) as error:
        return None, "could not mint a GitHub token: %s" % error
    if not token_value:
        return None, "bin/github-token.py produced no token"
    request = urllib.request.Request(
        "%s/repos/%s/%s/pulls/%s" % (API, OWNER, REPO, number),
        headers={"Authorization": "Bearer " + token_value,
                 "Accept": "application/vnd.github+json", "User-Agent": "packet-freshness"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response), None
    except urllib.error.HTTPError as error:
        return None, "GitHub answered %s for pull request %s" % (error.code, number)
    except (ValueError, OSError) as error:
        return None, "pull request %s could not be read: %s" % (number, error)


def main(argv=None):
    """CLI entry point: read a packet, obtain the pull request, print the answer, exit with its code."""
    parser = argparse.ArgumentParser(
        description="Report whether a review packet still describes its pull request (friction item 41)")
    parser.add_argument("--packet", required=True,
                        help="the packet directory to check, or its meta.json")
    parser.add_argument("--pr", help="the pull request the packet is for; defaults to the number in it")
    parser.add_argument("--pull", help="a saved pull request payload to answer from instead of the API")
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
    if args.pull:
        live, error = load_pull(args.pull)
    elif number is None:
        sys.stderr.write("packet-freshness: %s names no pull request and none was given\n"
                         % args.packet)
        return EXIT_CODES["unknown"]
    else:
        live, error = fetch_pull(number, args.token, args.repo)
    if live is None:
        sys.stderr.write("packet-freshness: %s\n" % error)
        return EXIT_CODES["unknown"]

    assessment = assess(packet, live)
    print(json.dumps(assessment, indent=2, sort_keys=True) if args.json else render(assessment))
    return EXIT_CODES[assessment["status"]]


if __name__ == "__main__":
    sys.exit(main())
