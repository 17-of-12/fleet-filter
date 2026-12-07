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

  * the exported commit (`--head`, HEAD by default) is always named - it is the tree that was archived;
  * every commit the checkout has that `origin/main` lacks is named - the range review-packet.sh used
    to print by itself, kept because a branch commit that was excluded from the export (a ledger, a
    handoff) still explains why the tree moved;
  * for every path the caller names - normally the pull request's `files.json` - the newest commit that
    touched that path is named. That is the half that accounts for paths which landed before HEAD;
  * a path with no commit in this checkout's history is reported as such instead of going quiet, which
    is how a published file that was renamed, or never tracked here, looks to a reviewer;
  * a commit whose changed paths the export does not publish is marked under its line, because a named
    commit whose files are nowhere in the pull request otherwise reads as a change that went missing.

What it cannot know is which commit *was* exported: `bin/export-public.py` records no source sha (its
only stamp is the signature store's date), so a path that moved again after the export is attributed to
its current newest commit - the same limitation `structure.txt` has, and the reason a `source_sha`
recorded by the exporter would replace the second and third bullets with an exact range. Until then the
conservative choice is to name every commit that could account for a published path rather than guess
which ones to drop.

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


def git(repo, *args):
    """Run git in `repo` and return stdout, or None when the command fails."""
    done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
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
    """
    found = commits(repo, "-1", *args)
    return found[0] if found else None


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
        print("private-commits: %s is not importable (%s); annotating without exclusion notes"
              % (path, problem), file=sys.stderr)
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


def collect(repo, head, paths):
    """(commits to name, paths with no history here), per the rule in the module docstring."""
    exported = newest_commit(repo, head)
    if exported is None:
        raise SystemExit("private-commits: %s is not a commit in %s" % (head, repo))
    named = {exported["sha"]: exported}
    for commit in unmerged(repo, exported):
        named.setdefault(commit["sha"], commit)
    missing = []
    for path in paths:
        commit = newest_commit(repo, head, "--", path)
        if commit is None:
            missing.append(path)
        else:
            named.setdefault(commit["sha"], commit)
    ordered = sorted(named.values(), key=lambda c: (int(c["epoch"]) if c["epoch"].isdigit() else 0),
                     reverse=True)
    return ordered, missing


def render(repo, head, commits_named, missing, rules=None):
    """The commits.txt section: a header that states the rule, then each commit, newest first.

    A commit whose changed paths the export drops carries the note `publication_note()` builds on the
    line under it, before its body, so the note cannot be read as a commit line, nor attached to the
    commit below it by accident.
    """
    lines = ["# private commits this export was built from, in %s" % repo,
             "# rule (bin/private-commits.py): the exported commit (%s), every commit ahead of" % head,
             "# origin/main, and the newest commit that touched each path of the export - so every path",
             "# in files.txt that the private tree tracks is attributable to a commit; a path the",
             "# export generates itself (a PUBLICATION.md beside a rewritten manifest) has none and is",
             "# named by the footer instead. PR 79 named one commit for eight paths.",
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
    parser.add_argument("--head", default="HEAD", help="the commit that was exported (default: HEAD)")
    parser.add_argument("--paths-file", required=True,
                        help="the exported paths to account for: files.json or files.txt from a packet")
    parser.add_argument("--export-public", default="",
                        help="the exporter to ask what it publishes"
                             " (default: <repo>/bin/export-public.py; absent means no claims)")
    args = parser.parse_args(argv)
    if git(args.repo, "rev-parse", "--git-dir") is None:
        raise SystemExit("private-commits: %s is not a git repository" % args.repo)
    rules = export_rules(args.export_public or os.path.join(args.repo, "bin", "export-public.py"))
    named, missing = collect(args.repo, args.head, read_paths(args.paths_file))
    print(render(args.repo, args.head, named, missing, rules), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
