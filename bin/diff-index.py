#!/usr/bin/env python3
"""Spell every object name in a patch's `index` lines in full, the way `git diff --full-index` does.

Why this is a script and not two lines of the packet builder
------------------------------------------------------------
`tmp/review-130/diff.patch` heads `.published-tree` with `index 3cefac4a..7e13bbc6`; the `git diff
df91ac62ae71..3d2558180a0b` that same packet tells a reviewer to run answers `index
3cefac4..7e13bbc`. Same two blobs, two spellings, because the packet's bytes come from GitHub's diff
endpoint - which abbreviates object names to 8 characters - while git on this host abbreviates to 7
(friction item 123). A reviewer who compared the packet's patch with git's, which is exactly what
`published.txt` invites them to do, got a mismatch on every single file line and had to re-read the
file to discover the content was identical. That is friction item 80's complaint in a new place: the
packet exists so a reviewer never spends calls proving the packet's own work, and this cost one.

No abbreviation width is portable. Git picks the width from how many objects a repository holds, so
GitHub renders 8 here, this host renders 7, and a bigger repository renders 9; picking any one of them
and truncating the others invents names in a repository that needs longer ones. The one spelling that
is identical in every repository is the whole 40-character object name, which is what git's own
`--full-index` prints. So this file expands names to 40, and `bin/review-packet.sh` runs it over the
diff before it writes `diff.patch`: the header over the patch names both the command that produced the
bytes and this rewrite, so the file stays reproducible the way friction item 80 made it (the bytes are
now `publish-review.py --show-diff` *through* this script, and the header says so instead of letting a
reviewer find out by hashing).

Resolving `3cefac4a` to its 40 characters needs a repository that holds the object, and the packet
already names the one that does: the persistent public clone at `$FLEET_FILTER_CLONE` (friction item
4), which the build refreshes with the pull request's own head (friction item 101). A name git cannot
resolve is left exactly as written and counted in the summary, because refusing to build a packet over
one unreadable blob would throw away the diff that *is* readable - friction item 33's rule that "I
could not look" and "it is wrong" are different answers from "it is fine".

Usage
-----
    bin/diff-index.py --patch tmp/review-130/diff.patch                  # rewrite in place
    bin/diff-index.py --patch tmp/review-130/diff.patch --repo tmp/public-clone

`--repo` defaults to `$FLEET_FILTER_CLONE`, then to `<this checkout>/tmp/public-clone` - the same
clone `bin/publish-if-drift.sh` publishes from and `bin/review-packet.sh` documents.

Exit status is the answer, so the caller reports it instead of guessing it:

    0  every object name in the patch is 40 characters now (or the patch has no index lines)
    1  the patch was rewritten, and names git could not resolve were left as they were written
    2  nothing was done: the patch could not be read or written, or git could not be asked
"""

import argparse
import os
import re
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The length of a full object name, and the pattern one is written in. Git's `index` line carries two of
# them; anything shorter than this is an abbreviation that only means something in one repository.
FULL_LENGTH = 40
FULL_NAME = re.compile(r"^[0-9a-f]{40}$")

# The line git puts under every `diff --git` header. Anchored on `index ` so a hunk *content* line
# whose text happens to read `index abc..def` - which git prefixes with ' ', '+' or '-' - is never
# rewritten: only the header line is this file's business, and rewriting content is how a "normalise"
# step becomes a change to the diff itself.
INDEX_LINE = re.compile(r"^index ([0-9a-f]{7,40})\.\.([0-9a-f]{7,40})(.*)$")

# The object name git uses for "no blob": the added side of a new file, the deleted side of a removed
# one, and nothing else. It is not an object in any repository - `git cat-file` answers `missing` for it
# - so it is spelled out here rather than looked up, exactly as `--full-index` prints it.
NULL_SHA = "0" * FULL_LENGTH


def full_name(name, resolved):
    """The 40-character form of one object name, or "" when nothing here can supply it.

    Three cases and one answer each: a name that is already 40 characters is returned as written (so
    running this script twice changes nothing), the null sha becomes the null sha in full, and any other
    abbreviation is answered from `resolved` - the names git recognised - or not at all.
    """
    if len(name) == FULL_LENGTH:
        return name
    if set(name) == {"0"}:
        return NULL_SHA
    return resolved.get(name, "")


def expand_patch(text, resolve):
    """(patch text with every resolvable index name in full, summary) using `resolve` for the lookups.

    `resolve(names)` is called once per patch with the sorted set of abbreviations that need a lookup -
    see `git_resolver` for why one question per patch and not one per line.

    A line is rewritten only when *both* of its names can be spelled in full, and stays byte-for-byte as
    it was otherwise. Half-expanding one line (`index <40 chars>..<8 chars>`) would put the file in a
    shape git never prints and `git apply` would have to guess about, and it would make the summary
    claim a name is normalised in a line that is not.

    The summary describes the file: `{"total", "full", "abbreviated", "source", "line"}`, where `total`
    counts the object names on index lines, `full` counts the ones now spelled in 40 characters,
    `abbreviated` counts the rest, and `line` is the one-sentence statement the packet header quotes.
    """
    lines = text.split("\n")
    needed = sorted({name for line in lines for match in [INDEX_LINE.match(line)] if match
                     for name in match.groups()[:2] if len(name) < FULL_LENGTH and set(name) != {"0"}})
    resolved, source = resolve(needed)
    out, full, total = [], 0, 0
    for line in lines:
        match = INDEX_LINE.match(line)
        if match is None:
            out.append(line)
            continue
        before, after, rest = match.groups()
        spelled = (full_name(before, resolved), full_name(after, resolved))
        total += 2
        if all(spelled):
            out.append("index %s..%s%s" % (spelled[0], spelled[1], rest))
            full += 2
        else:
            out.append(line)
    abbreviated = total - full
    if not total:
        summary = {"total": 0, "full": 0, "abbreviated": 0, "source": source,
                   "line": "no index lines in this patch"}
    else:
        summary = {"total": total, "full": full, "abbreviated": abbreviated, "source": source,
                   "line": "%d/%d object names spelled in full%s%s"
                           % (full, total,
                              "" if not abbreviated else ", %d left as written" % abbreviated,
                              "" if not source else " (%s)" % source)}
    return "\n".join(out), summary


def git_resolver(repo):
    """A resolver that asks `git cat-file --batch-check` in `repo` for every name at once.

    One call per patch rather than one per name: an 18-file diff carries 36 names and a 300-file diff
    carries 600, and batch mode is git's own way of answering a list. The call also *is* the repository
    probe - this script does not add a second rule for "is this a repository" next to the one
    `bin/review-packet.sh` already has, which is the friction item 12 pattern of a value the script
    printed and the value the code computed being different things.

    Returns `({}, "not a git repository: <repo>")` when git itself fails, so a missing or unreadable
    clone is a reported condition instead of an aborted build; the caller then leaves every abbreviation
    as the generator wrote it and says so.
    """
    def resolve(names):
        """Resolve every abbreviated name in one call, or name the repository that would not answer."""
        try:
            done = subprocess.run(["git", "-C", repo, "cat-file", "--batch-check"],
                                  input="\n".join(names), capture_output=True, text=True)
        except OSError as problem:
            return {}, "git unavailable: %s" % problem
        if done.returncode != 0:
            first = (done.stderr or "").strip().splitlines()
            return {}, "not a git repository: %s (%s)" % (
                repo, first[0] if first else "git exited %d" % done.returncode)
        answers = done.stdout.splitlines()
        if len(answers) != len(names):
            # One line per name is the contract that lets an answer be matched to the abbreviation it
            # resolved (the answer is the full name, so the abbreviation is not echoed back).
            return {}, "not a git repository: %s (git answered %d lines for %d names)" % (
                repo, len(answers), len(names))
        resolved = {}
        for name, answer in zip(names, answers):
            fields = answer.split()
            if fields and FULL_NAME.match(fields[0]):
                resolved[name] = fields[0]     # `deadbeef missing` has the name itself in field 0
        return resolved, repo
    return resolve


def read_patch(path):
    """(the patch's text, "") or ("", why it could not be read).

    `UnicodeDecodeError` is caught beside `OSError` on purpose: a decode failure is not an OSError, and
    catching only the latter is how `bin/publish-review.py`'s `blob()` let one binary path abort a whole
    build (PR 91, finding 1). Here it costs the normalisation and nothing else - the caller keeps the
    bytes it fetched.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read(), ""
    except (OSError, UnicodeDecodeError) as problem:
        return "", str(problem)


def write_patch(path, text):
    """Write `text` over the patch at `path`; "" when it wrote, the failure when it did not."""
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
    except OSError as problem:
        return str(problem)
    return ""


def build_parser():
    """The CLI parser, built in its own function so the help text can be asserted, not just read."""
    parser = argparse.ArgumentParser(
        prog="diff-index.py",
        description="spell every object name in a patch's index lines in full (friction item 123)")
    parser.add_argument("--patch", required=True,
                        help="the patch file to rewrite in place (a packet's diff.patch, or any patch)")
    parser.add_argument("--repo",
                        default=os.environ.get("FLEET_FILTER_CLONE")
                        or os.path.join(REPO_ROOT, "tmp", "public-clone"),
                        help="the repository to resolve object names in (default: $FLEET_FILTER_CLONE, "
                             "then <this checkout>/tmp/public-clone - the public clone "
                             "bin/review-packet.sh and bin/publish-if-drift.sh both use)")
    return parser


def main(argv=None):
    """Rewrite one patch's index lines in place and print the one-line summary the header quotes."""
    args = build_parser().parse_args(argv)
    text, error = read_patch(args.patch)
    if error:
        sys.stderr.write("diff-index: %s\n" % error)
        return 2
    new_text, summary = expand_patch(text, git_resolver(args.repo))
    if new_text != text:
        error = write_patch(args.patch, new_text)
        if error:
            sys.stderr.write("diff-index: %s\n" % error)
            return 2
    print(summary["line"])
    return 0 if summary["abbreviated"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
