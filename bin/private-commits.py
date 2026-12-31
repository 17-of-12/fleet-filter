#!/usr/bin/env python3
"""Every private commit a published export was built from - not just the one at HEAD.

Why this is a script and not a line of the packet builder: `bin/review-packet.sh` answered the question
"which private commit is behind this release" with `git log -1 HEAD`, and a reviewer could not work
around it. An export is `git archive HEAD`, so the content of a release is authored by every private
commit that came since the last publication, and PR 79 published eight paths while its packet named one
commit - a one-test fix, 4ba3536 - so seven of the eight paths had no commit to read (friction item 34).
`git log origin/main..HEAD`, the other answer the same script used, is empty whenever the release path
has already merged the branch into main, which is most of the time. Listing everything the two together
know is what this script now does, in one place, so the packet, the test beside it, and a person asking
by hand all get the same answer.

The rule, stated here because every caller depends on it being one rule:

  * the exported commit is named as a sha, never as the word HEAD: `--head` when the caller names one,
    otherwise the commit the export stamps as its own source (`--public-clone`/`--published-head`, read
    out of `.published-tree`), otherwise the checkout's HEAD;
  * every commit the checkout has that `origin/main` lacks is named - the range review-packet.sh used
    to print by itself, kept because a branch commit that was excluded from the export (a ledger, a
    handoff) still explains why the tree moved;
  * for every path the caller names - normally the pull request's `files.json` - every commit that owns
    a line of the exported copy of that path is named (`git blame` at the exported commit), beside the
    newest commit that touched it (`git log -1`). That is the half that accounts for content which
    landed before HEAD, and it replaces the newest commit alone (friction item 127): PR #134 shipped
    the `.venv` block 8f21da3 added to bin/cve-worker.sh while naming only 39091fa, the newest commit
    for that path, so a hunk the reviewer was asked to judge had no message describing it. One commit
    per path was friction item 34's one-commit-per-export moved one level down - a path's content is
    written by many commits and exactly one of them is the newest, the least informative one to name;
  * a path with no commit in this checkout's history is reported as such instead of going quiet, which
    is how a published file that was renamed, or never tracked here, looks to a reviewer;
  * a commit whose changed paths the export does not publish is marked under its line, because a named
    commit whose files are nowhere in the pull request otherwise reads as a change that went missing.

Which commit was exported used to be guessed rather than read (friction item 102). PR 122's packet was
built at 16:57:55Z for a pull request pushed at 16:04:21Z, and it printed `the exported commit (HEAD)`
above a line for 10bed8b9 - a commit made 51 minutes after the pull request was cut - while the published
tree's own stamp names 29d09d2a, the HEAD at export time. The reviewer spent its pass on the
contradiction and the verifier had to `git cat-file` the private repository to settle it, which is the
cost `structure.txt` and `published.txt` exist to remove (friction items 31, 48). The answer is now read
from the export instead of assumed: `bin/export-public.py:698` writes `Private commit: <sha>` into every
tree it publishes, and `bin/review-packet.sh` fetches that very commit into the clone it reads, so
`--public-clone`/`--published-head` resolve the exported commit exactly. `--head` still wins when a
caller names a commit out loud, and an explicit `--head` that disagrees with the stamp says so on stderr
rather than choosing silently.

What remains unverifiable from here is anything the stamp does not cover: an export published before the
marker existed, a tree published by something other than `bin/export-public.py`, and - for `--head` in
the hand of a caller - paths whose private history was rewritten after the export. The conservative
choice in those cases is the same one as before: name every commit that could account for a published
path rather than guess which ones to drop, and report which source answered.

The new bullet needs its source named, because "excluded" is a fact about the export and not an
opinion: it is read from `bin/export-public.py`'s own `published_name()` (or from `--export-public`),
never restated here. PR 80's `commits.txt` named 57b93b2, which changed `bin/publish-review.py` and
`tests/unit/test_publish_review_base.py`, both excluded from the export, and said nothing about it, so a
reviewer could only conclude the change had been lost on the way out (friction item 40). With no exporter
to ask, the annotation makes no claim about paths it cannot classify.
"""

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys

# One commit, one record. \x1f separates the fields and \x1e closes the record, so a commit body full of
# newlines cannot be mistaken for the next commit - splitting on newlines alone would break on the first
# multi-line message, and the message bodies in this repository are never one line.
RECORD = "%H\x1f%h\x1f%an\x1f%ct\x1f%s\x1f%b\x1e"
SHA = re.compile(r"^[0-9a-f]{40}$")

# The stamp `bin/export-public.py` writes into every tree it publishes (its own MARKER,
# bin/export-public.py:121; `bin/coherence.py:86` keeps the same name for the same file). The line under
# it is the only record this host holds of which private commit an export was cut from -
# `mark_published()` (bin/export-public.py:698) writes `Private commit: <sha>`, or `(unknown)` when git
# could not say - so it is matched, not restated: anything else here would be a second answer to the
# question, which is friction item 12's defect.
MARKER = ".published-tree"
STAMPED_COMMIT = re.compile(r"^Private commit:\s*([0-9a-f]{7,40})\s*$", re.MULTILINE)


def warn(message):
    """Report one problem on stderr, with this script's prefix; stdout stays the annotation itself."""
    print("private-commits: %s" % message, file=sys.stderr)


def git(repo, *args):
    """Run git in `repo` and return stdout, or None when the command fails."""
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                          errors="replace")
    return None if done.returncode != 0 else done.stdout


def records(text):
    """Every RECORD-shaped commit in a git output blob, in the order git printed them."""
    found = []
    for chunk in text.split("\x1e"):
        sha, separator, rest = chunk.lstrip("\n").partition("\x1f")
        if not separator or not SHA.match(sha):
            continue
        fields = rest.split("\x1f", 4)
        if len(fields) < 5:
            continue
        short, author, epoch, subject, body = fields
        found.append({"sha": sha, "short": short, "author": author, "epoch": epoch,
                      "subject": subject.splitlines()[0] if subject else "", "body": body})
    return found


def commits(repo, *args):
    """The commits `git log <args>` reaches, newest first, in one git call ([] when it says nothing)."""
    output = git(repo, "log", "--format=" + RECORD, *args)
    return records(output) if output is not None else []


def newest_commit(repo, *args):
    """The single newest commit `git log -1 <args>` names, or None when the history has none.

    The revision has to be part of `args`: `git log -1 -- path` asks HEAD's history, so asking about a
    path as of `--head` means naming that head in the call, not relying on the checkout's default.

    Two callers remain: `resolve_exported()` asks it about a commit (where "newest" is the answer it
    wants), and `path_commits()` asks it about a path beside the blame answer. Using it alone for a path
    is what friction item 127 objects to; `path_commits()` says why.
    """
    found = commits(repo, "-1", *args)
    return found[0] if found else None


def blamed_shas(repo, revision, path):
    """Every commit that owns at least one line of `path` as `revision` holds it, as full shas.

    `git blame --porcelain` prints one header per line of the file, starting with the sha of the commit
    that wrote that line - the boundary commit carries a `^` prefix, which is stripped because the sha
    regex would otherwise miss it - and it spells a commit in full only the first time it appears, so
    the shas are collected here and handed to `git log` rather than read out of the blame output, which
    has no commit body to give. A line whose first field is not a 40-character hex sha is a header
    field (`author`, `summary`, `filename`) or a content line (tab-indented) and is never mistaken for
    one. Returns [] when git cannot blame the path at all.
    """
    output = git(repo, "blame", "--porcelain", revision, "--", path)
    if output is None:
        return []
    found, seen = [], set()
    for line in output.splitlines():
        sha = line.split(" ", 1)[0].lstrip("^")
        if sha in seen or not SHA.match(sha):
            continue
        seen.add(sha)
        found.append(sha)
    return found


def path_commits(repo, revision, path):
    """Every commit the exported copy of `path` is attributable to, newest first ([] when nothing knows).

    A path has two answers and the annotation needs both (friction item 127). `git log -1 <revision> --
    path` names the commit that most recently changed the file; `git blame <revision> -- path` names
    every commit whose lines are still in it. PR #134's `commits.txt` named 39091fa for
    bin/cve-worker.sh and lost the `.venv` block 8f21da3 had written there, because "newest" was the
    whole rule - the newest commit a path has is not the work the path is, and it is the least
    informative one of the several to name.

    Blame alone would swing the defect the other way in the two shapes only `git log` answers: a commit
    that deleted lines and a commit that only changed the mode own no lines to be attributed to, so
    replacing the old rule outright would hide exactly the commits the old rule existed to name. The
    answer is the union of the two, deduped and ordered newest-first - and for the common shape, a path
    whose newest commit wrote its content, the two calls agree and the union is one commit. The cost is
    size, and it is measurable: PR #134's private section goes from 11 commits and 18 KB to 154 commits
    and 218 KB. The alternative that keeps it small, capping the list per path, is the "guess which ones
    to drop" the module docstring refuses, so a cap waits for a report that finds the size a problem.
    """
    found = {}
    shas = blamed_shas(repo, revision, path)
    if shas:
        blamed = commits(repo, "--no-walk", *shas)
        if len(blamed) != len(shas):
            warn("blame named %d commit(s) for %s at %s and git resolved %d"
                 % (len(shas), path, revision, len(blamed)))
        for commit in blamed:
            found[commit["sha"]] = commit
    newest = newest_commit(repo, revision, "--", path)
    if newest is not None:
        found.setdefault(newest["sha"], newest)
    if not found:
        return []
    return sorted(found.values(), key=lambda c: (int(c["epoch"]) if c["epoch"].isdigit() else 0),
                  reverse=True)


def published_stamp(clone, rev=""):
    """The private commit a published tree stamps itself as, or '' when nothing can answer.

    `bin/export-public.py` archives a commit and writes its sha into `.published-tree` in the same
    breath (bin/export-public.py:698), so the published side answers "which commit was exported" without
    any guessing about the private checkout - the question friction item 102 found PR 122's packet
    getting wrong. `clone` is a repository holding published objects (`$FLEET_FILTER_CLONE` for the
    packet, which `bin/review-packet.sh` now fetches the pull request's head into) and `rev` is the
    published commit to read it from, defaulting to that clone's own head.

    An empty answer means there is no stamp to read. The ways to get one - no clone, a commit the clone
    does not hold, a marker spelling the sha `(unknown)`, an export published before the marker existed -
    are reported by `resolve_exported()` instead of passed off as the answer.
    """
    if not clone:
        return ""
    text = git(clone, "show", "%s:%s" % (rev or "HEAD", MARKER))
    if text is None:
        return ""
    match = STAMPED_COMMIT.search(text)
    return match.group(1) if match else ""


def resolve_exported(repo, head, public_clone="", published_head=""):
    """(the commit to call exported, the words that say how it was chosen) - the docstring's first bullet.

    Three sources, in this order, because the caller's word, the export's own record and the checkout's
    current state are three different facts, and the packet printed the third as if it were the second
    (friction item 102: PR 122's packet named 10bed8b9, committed 51 minutes after the pull request was
    pushed, while the published tree names 29d09d2a, the HEAD at export time):

      * `head`, when a caller names a commit. The stamp never overrides a value said out loud - the
        caller may know something the stamp does not - but a disagreement is reported rather than chosen
        silently, because a packet that contradicts itself is the cost being removed here;
      * otherwise the export's stamp, read from `public_clone` at `published_head`;
      * otherwise the checkout's HEAD, what this script always answered, now named as an assumption.
    """
    stamp = published_stamp(public_clone, published_head)
    if head:
        named = newest_commit(repo, head)
        if named is None:
            raise SystemExit("private-commits: %s is not a commit in %s" % (head, repo))
        if stamp and stamp != named["sha"]:
            warn("--head %s is not the commit %s at %s stamps as exported (%s); naming %s because it "
                 "was asked for" % (named["sha"], public_clone, published_head or "HEAD", stamp,
                                    named["sha"]))
        return named, "named with --head"
    if stamp:
        named = newest_commit(repo, stamp)
        if named is not None:
            return named, "stamped by %s at %s" % (public_clone, published_head or "HEAD")
        warn("%s at %s stamps %s, which %s does not have; falling back to HEAD"
             % (public_clone, published_head or "HEAD", stamp, repo))
    elif public_clone:
        warn("no %s at %s%s names a commit; falling back to HEAD"
             % (MARKER, public_clone, " at %s" % published_head if published_head else ""))
    named = newest_commit(repo, "HEAD")
    if named is None:
        raise SystemExit("private-commits: HEAD is not a commit in %s" % repo)
    return named, "the checkout's HEAD"


def read_paths(spec):
    """The paths to account for: the packet's files.json, or a plain list (its files.txt works too).

    Both shapes are accepted because the packet holds both and the caller should not have to know which:
    a JSON list of the API's file objects (or plain strings) when the file starts with `[`, otherwise one
    path per line, which is how files.txt spells a path - as the last field of `<+n> <-n>  <path>`.
    """
    with open(spec) as handle:
        text = handle.read()
    if text.lstrip().startswith("["):
        entries = json.loads(text)
        return [entry["filename"] if isinstance(entry, dict) else str(entry) for entry in entries]
    return [line.split()[-1] for line in text.splitlines()
            if line.strip() and not line.startswith("#")]


def unmerged(repo, exported):
    """Every commit this checkout has that origin/main lacks; [] when there is nothing to list.

    This is the range review-packet.sh used to print on its own. The release path merges a branch into
    main before cutting the export, so most of the time origin/main == HEAD and the range is empty - the
    case that used to collapse the answer to HEAD alone (friction item 34).
    """
    origin_main = git(repo, "rev-parse", "--verify", "--quiet", "origin/main")
    if not origin_main or not origin_main.strip() or origin_main.strip() == exported["sha"]:
        return []
    return commits(repo, "%s..%s" % (origin_main.strip(), exported["sha"]))


def export_rules(path):
    """The exporter module at `path`, or None when there is no exporter to ask about exclusions.

    `bin/export-public.py` is the only thing that knows what a publication contains, and importing it is
    how the answer stays one answer - the same way that script imports `bin/render-topology.py` instead
    of copying it. Its CLI sits behind `if __name__ == "__main__"`, so importing reads tables rather
    than running an export. The exporter is not itself published, so the public tree has no path to
    load and the caller gets None: no rules, no claims.
    """
    if not os.path.isfile(path):
        return None
    try:
        spec = importlib.util.spec_from_file_location("ff_export_public", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except Exception as problem:  # an unloadable exporter must not cost the whole annotation
        warn("%s is not importable (%s); annotating without exclusion notes" % (path, problem))
        return None
    return module if hasattr(module, "published_name") else None


def paths_touched(repo, sha):
    """Every path the commit touched, from git; [] when git cannot say (a merge, or no object here).

    A merge prints no paths without `-m`, and that is answered with silence rather than a guess: a commit
    whose paths cannot be listed gets no exclusion note instead of claiming none of it was published.
    """
    output = git(repo, "show", "--pretty=format:", "--name-only", "--no-ext-diff", "--find-renames", sha)
    if output is None:
        return []
    return [os.path.normpath(line) for line in output.splitlines() if line.strip()]


def publication_note(repo, commit, rules):
    """The line under a commit naming the paths it changed that the export does not publish, or ''.

    Saying "excluded" needs the exporter's own answer (friction item 40), so three cases produce no line
    at all rather than a guess: no rules loaded, no paths listed, and every path actually published.
    """
    if rules is None:
        return ""
    touched = paths_touched(repo, commit["sha"])
    if not touched:
        return ""
    hidden = sorted(path for path in touched if rules.published_name(path) is None)
    if not hidden:
        return ""
    return "#   excluded from the export by bin/export-public.py (%d of %d paths): %s" % (
        len(hidden), len(touched), ", ".join(hidden))


def collect(repo, exported, paths):
    """(commits to name, paths with no history here) for the commit `resolve_exported()` picked.

    Every question is asked of that commit rather than of the checkout's default, which is what lets the
    answer describe an export that is not the newest commit (friction item 102): asking about a path as
    of the exported sha stops attributing a published path to a commit made after the export. A path's
    answer is `path_commits()` - every commit owning a line of the exported copy - since friction item
    127 showed that naming only the newest one leaves the rest of the path's shipped content without a
    message; the exported commit and `origin/main..exported` are still named first, so a path nobody
    changed is accounted for even when the path lookup has nothing to say.
    """
    named = {exported["sha"]: exported}
    for commit in unmerged(repo, exported):
        named.setdefault(commit["sha"], commit)
    missing = []
    for path in paths:
        owners = path_commits(repo, exported["sha"], path)
        if not owners:
            missing.append(path)
        for owner in owners:
            named.setdefault(owner["sha"], owner)
    ordered = sorted(named.values(), key=lambda c: (int(c["epoch"]) if c["epoch"].isdigit() else 0),
                     reverse=True)
    return ordered, missing


def render(repo, exported, source, commits_named, missing, rules=None):
    """The commits.txt section: a header that states the rule and names the sha, then each commit.

    The header used to print the word HEAD where it meant a commit, so a reader could not tell which
    commit the annotation was describing without opening git - the shape of friction item 102, whose
    `commits.txt` read `the exported commit (HEAD)` above a sha the pull request had never contained.
    The sha and the source that produced it are both on their own line now, and a commit whose changed
    paths the export drops carries `publication_note()`'s line under it, before its body, so the note
    cannot be read as a commit line, nor attached to the commit below it by accident.
    """
    lines = ["# private commits this export was built from, in %s" % repo,
             "# exported commit %s (%s)" % (exported["sha"], source),
             "# rule (bin/private-commits.py): the exported commit, every commit ahead of origin/main,",
             "# and every commit that owns a line of the exported copy of each path of the export - so",
             "# every line in files.txt the private tree tracks is attributable to a commit, not only the",
             "# newest one for its path (friction item 127); a path the export generates itself (a",
             "# PUBLICATION.md beside a rewritten manifest) has none and is named by the footer instead.",
             "# PR 79 named one commit for eight paths; PR #134 named one commit per path and still lost",
             "# the .venv block bin/cve-worker.sh ships.",
             "# a commit whose paths the export does not publish says so on the line beneath it.", ""]
    for commit in commits_named:
        lines.append("%s %s: %s" % (commit["short"], commit["author"], commit["subject"]))
        note = publication_note(repo, commit, rules)
        if note:
            lines.append(note)
        body = commit["body"].strip()
        if body:
            lines.extend("  " + line if line else "" for line in body.splitlines())
    if missing:
        lines.append("")
        lines.append("# no private commit for: %s" % ", ".join(missing))
    return "\n".join(lines) + "\n"


def main(argv=None):
    """Print the private commits behind an export, for the review packet to append."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=os.environ.get("FLEET_FILTER_REPO")
                        or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        help="the private checkout to read (default: $FLEET_FILTER_REPO, else this script's repo)")
    parser.add_argument("--head", default="",
                        help="the commit that was exported; with no value the commit is read from the"
                             " export's own stamp (see --public-clone) and, failing that, the checkout's"
                             " HEAD - the value this script used to print as the bare word HEAD")
    parser.add_argument("--public-clone", default=os.environ.get("FLEET_FILTER_CLONE", ""),
                        help="a repository holding the published tree, whose .published-tree names the"
                             " private commit it was cut from (the packet passes $FLEET_FILTER_CLONE, the"
                             " same clone bin/publish-if-drift.sh publishes from); empty means no stamp")
    parser.add_argument("--published-head", default="",
                        help="the published commit to read the stamp from - the pull request's head_sha;"
                             " default: the --public-clone's own HEAD")
    parser.add_argument("--paths-file", required=True,
                        help="the exported paths to account for: files.json or files.txt from a packet")
    parser.add_argument("--export-public", default="",
                        help="the exporter to ask what it publishes"
                             " (default: <repo>/bin/export-public.py; absent means no claims)")
    args = parser.parse_args(argv)
    if git(args.repo, "rev-parse", "--git-dir") is None:
        raise SystemExit("private-commits: %s is not a git repository" % args.repo)
    rules = export_rules(args.export_public or os.path.join(args.repo, "bin", "export-public.py"))
    exported, source = resolve_exported(args.repo, args.head, args.public_clone, args.published_head)
    named, missing = collect(args.repo, exported, read_paths(args.paths_file))
    print(render(args.repo, exported, source, named, missing, rules), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
