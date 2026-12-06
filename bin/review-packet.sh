#!/usr/bin/env bash
# review-packet.sh - assemble everything a reviewer needs, content and git record, in one directory.
#
# Why: `--show-diff` gives the content of a change and nothing else. A commit message can describe
# files it does not touch, unrelated edits can ride along, and a branch can be based on yesterday's
# main - none of that is visible in a patch. A reviewer that only sees the diff can pass all three.
#
# Produces, under --out:
#   diff.patch      the content, as before
#   commits.txt     the pull request's commits with their bodies, plus every private commit that
#                   accounts for the exported paths - what the merge actually brings in (the rule
#                   and its limits live in bin/private-commits.py)
#   commits.json    the same commits as data: sha, author, message
#   files.txt       per-file change counts, every page of them
#   files.json      the same file list as data, straight from the API
#   meta.json       base/head SHAs, the head branch, ahead/behind counts, file count, mergeability,
#                   plus the packet's own age (friction item 41): `generated_at` when it was taken,
#                   `head_sha` the whole head commit, and `pr_updated_at` when the pull request last moved
#   structure.txt   top-level definitions with line numbers for every changed file, so a finding
#                   about where a definition sits is settled from the packet (friction item 2)
#   published.txt   the head sha and the head branch, the local clone of the published tree and the
#                   commands that read or hash a file exactly as published - the branch is the value
#                   stage 3 republishes with --branch
#
# Usage: review-packet.sh --pr 12 --out tmp/review-12
#        review-packet.sh --pr 12 --out tmp/review-12 --check
#                   ask only whether the packet in --out still matches pull request 12 (friction item
#                   41) and change nothing, instead of rebuilding a packet to find out

set -euo pipefail

REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
# The persistent clone of the *public* repository, resolved exactly the way bin/publish-if-drift.sh:16
# resolves it and the way docs/operations/RELEASE-LOOP.md:241 documents it. The packet needs the path
# because it is the only place on this host where a published commit object exists locally (friction
# item 4); the resolution has to be the same expression the publisher uses, or the packet points at a
# clone nobody keeps up to date.
CLONE=${FLEET_FILTER_CLONE:-$REPO/tmp/public-clone}
PR=""
OUT=""
CHECK=0

die() { echo "review-packet: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --pr) PR=${2:?--pr needs a number}; shift 2 ;;
        --out) OUT=${2:?--out needs a directory}; shift 2 ;;
        --check) CHECK=1; shift ;;
        # The whole comment block, from the title line to the blank line that closes it: a fixed line
        # range (`3,16p`) silently truncated the help the moment the header grew, which is how the
        # header still advertised four files after the packet had grown to eight.
        --help|-h) sed -n '2,/^[[:space:]]*$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
# --check answers one question about a packet that already exists and writes nothing. It is answered by
# bin/packet-freshness.py - the same code that stamps the packet when it is built and the same code the
# tests run - so the flag, the file and the tests cannot disagree. Doing it here rather than by
# rebuilding matters: a build starts with a diff fetch, which fails outright on a pull request over 300
# files (friction item 60), so without this flag the freshness question costs a rebuild to ask.
if [ "$CHECK" = "1" ]; then
    [ -n "$OUT" ] || die "--check needs --out, the packet to answer about"
    command=(python3 "$REPO/bin/packet-freshness.py" --repo "$REPO" --packet "$OUT")
    [ -n "$PR" ] && command+=(--pr "$PR")      # omit it and the packet's own `number` is used
    exec "${command[@]}"
fi

[ -n "$PR" ] || die "--pr is required"
[ -n "$OUT" ] || die "--out is required"
mkdir -p "$OUT"

python3 "$REPO/bin/publish-review.py" --pr "$PR" --show-diff > "$OUT/diff.patch" ||
    die "could not fetch the diff"
[ -s "$OUT/diff.patch" ] || die "the diff is empty"

TOKEN=$("$REPO/bin/github-token.py") || die "could not mint a GitHub token"
# The token reaches curl through a config file descriptor rather than argv: `ps` is readable by every
# process this account runs, including the agent sessions and the lab.
api() { printf 'header = "Authorization: Bearer %s"\nheader = "Accept: application/vnd.github+json"\n' \
        "${TOKEN}" | curl -sS --config - \
        "https://api.github.com/repos/17-of-12/fleet-filter/$1"; }

api "pulls/${PR}" > "$OUT/meta.json"

TOKEN="$TOKEN" PUBLIC_CLONE="$CLONE" python3 - "$OUT" "$REPO" <<'PY'
"""Write files.txt, commits.txt and the summary meta.json for one pull request.

Two defects this replaces, both of which quietly gutted the git record:

* `files?per_page=100` was a single call, and the API caps a page at 100 entries. PR 13 reports 105
  changed files and the packet listed 100, so the file a reviewer is looking for can be the one that
  is missing from the list they were handed. Every page is fetched now; files.json is the full list.
* commits.txt came from `git log origin/main..HEAD` in the private repository - and
  `bin/release-cve.sh` merges the branch into main *before* the release branch is cut, so that range
  is empty by the time a packet exists. PR 12 and PR 13 both shipped a 0-byte commits.txt, and "does
  each commit message match what it touches" cannot be answered from an empty file. The commits the
  pull request itself contains are the record of what a merge brings in, so they come from the API;
  the private commits behind the export are appended by the shell below through
  bin/private-commits.py, which names them from this very file list instead of naming HEAD and
  leaving seven of eight paths unexplained (friction item 34).
"""
import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

out, repo, token = Path(sys.argv[1]), Path(sys.argv[2]), os.environ["TOKEN"]
public_clone = os.environ.get("PUBLIC_CLONE", "")
meta = json.loads((out / "meta.json").read_text())


def load_bin_module(filename):
    """Import a sibling script from bin/, which is not a package and whose file names carry hyphens.

    Imported rather than repeated: the age fields below are computed by bin/packet-freshness.py, the
    same module `review-packet.sh --check` runs and the same module the tests run. A second copy of the
    expression in this heredoc is how friction item 12 and friction item 45 both shipped - a value the
    script printed and the value the code computed were different things.
    """
    path = os.path.join(repo, "bin", filename)
    key = "fleet_filter_" + filename.replace(".py", "").replace("-", "_")
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    spec.loader.exec_module(module)
    return module


freshness = load_bin_module("packet-freshness.py")


def get(path):
    """One API call, parsed."""
    request = urllib.request.Request(
        "https://api.github.com" + path,
        headers={"Authorization": "Bearer " + token,
                 "Accept": "application/vnd.github+json", "User-Agent": "review-packet"})
    return json.load(urllib.request.urlopen(request, timeout=30))


def get_all(path, per_page=100):
    """Every page of a collection endpoint; one call returns at most per_page entries."""
    found, page = [], 1
    while True:
        sep = "&" if "?" in path else "?"
        chunk = get("%s%sper_page=%d&page=%d" % (path, sep, per_page, page))
        found.extend(chunk)
        if len(chunk) < per_page:
            return found
        page += 1


files = get_all("/repos/17-of-12/fleet-filter/pulls/%d/files" % meta["number"])
commits = get_all("/repos/17-of-12/fleet-filter/pulls/%d/commits" % meta["number"])

(out / "files.json").write_text(json.dumps(files, indent=1) + "\n")
(out / "files.txt").write_text("\n".join(
    "%6d %6d  %s" % (f["additions"], f["deletions"], f["filename"]) for f in files) + "\n")
(out / "commits.json").write_text(json.dumps(
    [{"sha": c["sha"], "author": c["commit"]["author"]["name"],
      "message": c["commit"]["message"]} for c in commits], indent=1) + "\n")

lines = ["# commits in 17-of-12/fleet-filter#%d - what the merge brings in" % meta["number"]]
for commit in commits:
    subject = commit["commit"]["message"].splitlines()[0]
    lines.append("%s %s: %s" % (commit["sha"][:8], commit["commit"]["author"]["name"], subject))
    body = "\n".join(commit["commit"]["message"].splitlines()[1:]).strip()
    if body:
        lines.extend("  " + line if line else "" for line in body.splitlines())
(out / "commits.txt").write_text("\n".join(lines) + "\n")

# A diff shows hunks; a finding about where a definition sits needs the file's shape. A review filed
# exactly that as friction: it could see a class in a hunk, not that the class came after the
# `if __name__ == "__main__"` guard. The outline is cheap and settles the question from the packet.
def outline(path):
    """Top-level definitions with line numbers, or the headings of a document."""
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return ["(not present in the private checkout)"]
    if path.suffix == ".py":
        try:
            tree = ast.parse(text)
        except SyntaxError as problem:
            return ["(does not parse: %s)" % problem]
        rows = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                rows.append("%5d  %s %s" % (node.lineno, type(node).__name__.replace("Def", ""),
                                            node.name))
            elif isinstance(node, ast.If):
                test = ast.get_source_segment(text, node.test) or ""
                rows.append("%5d  if %s:" % (node.lineno, test))
        return rows or ["(no top-level definitions)"]
    if path.suffix in (".sh", ".bash"):
        rows = ["%5d  %s" % (number, line.strip())
                for number, line in enumerate(text.splitlines(), 1)
                if re.match(r"^[A-Za-z_][\w-]*\s*\(\)\s*\{", line)]
        return rows or ["(no functions)"]
    if path.suffix == ".md":
        rows = ["%5d  %s" % (number, line)
                for number, line in enumerate(text.splitlines(), 1)
                if line.startswith("#")]
        return rows or ["(no headings)"]
    if path.suffix in (".toml", ".yaml", ".yml", ".json"):
        # A dependency bump is a table edit, so "where does this key sit" is answered by the keys - but
        # a key is spelled per format (`k = v` in TOML, `k: v` in YAML, `"k": v` in JSON), so the
        # pattern follows the suffix instead of assuming "=", which found no key in a YAML or JSON file
        # and, on `image: nginx=latest`, reported the bogus key "image: nginx".
        if path.suffix == ".toml":
            key_re = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*=")
        elif path.suffix in (".yaml", ".yml"):
            key_re = re.compile(r"^\s*(?:-\s+)?([A-Za-z0-9_.\-]+)\s*:")
        else:
            key_re = re.compile(r'^\s*"([^"]+)"\s*:')
        rows = ["%5d  %s" % (number, key_re.match(line).group(1))
                for number, line in enumerate(text.splitlines(), 1) if key_re.match(line)]
        return rows or ["(no keys)"]
    return ["(no outline for this file type)"]


outline_lines = ["# outline of every changed file, as it stands in the private checkout",
                 "# a diff shows hunks; this answers \"where does this definition sit\"", ""]
for entry in files:
    name = entry["filename"]
    outline_lines.append("== %s" % name)
    outline_lines.extend(outline(repo / name) if (repo / name).exists() else ["(not in this checkout)"])
    outline_lines.append("")
(out / "structure.txt").write_text("\n".join(outline_lines) + "\n")

# The pull request's head commit does not exist in the private checkout - a release branch is exported,
# not merged - so a reviewer that wants to hash a file "as published" has to fetch it. Say so, with the
# command, instead of leaving the reviewer to discover it (friction item 4).
#
# The *branch name* belongs in this file too, and its absence was a second defect (friction item 28):
# the export is pushed to a `release/...` branch that exists only on the public remote, so the private
# checkout - whose `origin` lists nothing but `refs/heads/main` - cannot name it, and stage 3 needs
# exactly that string for `bin/publish-public.sh --branch` / `bin/publish-open-pr.py --branch`. A
# session reviewing PR 77 had to query the API to learn the head branch was `release/drift-20261204`;
# the packet carried the sha and not the branch, so the git record was only half usable.
head = meta["head"]["sha"]
head_ref = (meta["head"].get("ref") or "").strip()
public_url = "https://github.com/17-of-12/fleet-filter.git"


def git_probe(cwd, *args):
    """Run git somewhere and return (ok, first line). No repo, no git, no object: one answer.

    The packet's question is always "can I read this here, yes or no", so every failure of the probe is
    reported as "no" rather than raised: a packet that stops because a scratch clone is missing is worse
    than one that says the clone is missing.
    """
    try:
        done = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True)
    except OSError:
        return False, ""
    lines = done.stdout.strip().splitlines()
    return done.returncode == 0, (lines[0] if lines else "")


# The third way to read a published file, and the one friction item 4 actually asked for: the public
# tree is cloned on this host at $FLEET_FILTER_CLONE, so hashing a file "as published" needs no token
# and no network. The first version of this file named the fetch and the raw URL only, which left the
# reviewer who reported it still hunting for `tmp/public-clone`; and the answer is *probed*, not
# asserted - "the clone is older than this head" is a fact about this checkout, and a packet that
# guesses there gets the same wrong answer the guessed branch name got in friction item 28.
clone_ok, clone_head = git_probe(public_clone, "rev-parse", "HEAD")
head_in_clone, head_type = git_probe(public_clone, "cat-file", "-t", head)
if not clone_ok:
    clone_note = "absent - no repository at this path; create it with: git clone --quiet %s %s" % (
        public_url, public_clone)
elif head_in_clone:
    clone_note = "head %s is here (object type: %s); the clone's own head is %s" % (
        head[:12], head_type, clone_head[:12] if clone_head else "?")
else:
    clone_note = ("this head is NOT in the clone (clone head %s): the clone predates this head, refresh "
                  "it with: git -C %s fetch --quiet %s %s"
                  % (clone_head[:12] if clone_head else "?", public_clone, public_url,
                     head_ref or head))

published = [
    "# reading this pull request as published",
    "",
    "head commit: %s" % head,
    "head branch: %s" % head_ref,
    "base commit: %s" % meta["base"]["sha"],
    "",
    "The head commit is not in the private checkout: the export is built from a tree and pushed to the",
    "release branch, so `git cat-file` fails for it here. `origin` is the private bare repository and",
    "carries no refs/pull/*, so the fetch names the public remote explicitly. To read a file as published:",
    "",
    "  git -C %s fetch --quiet %s pull/%d/head" % (repo, public_url, meta["number"]),
    "  git -C %s show FETCH_HEAD:path/to/file" % repo,
    "",
    "or, without a fetch:",
    "",
    "  curl -sS https://raw.githubusercontent.com/17-of-12/fleet-filter/%s/path/to/file" % head,
    "",
    "or, without the network at all - the persistent clone of the public repository, the same one",
    "bin/publish-public.sh publishes from ($FLEET_FILTER_CLONE):",
    "",
    "public clone: %s" % public_clone,
    "state: %s" % clone_note,
    "",
    "  git -C %s show %s:path/to/file" % (public_clone, head),
    "  git -C %s show %s:path/to/file | sha256sum" % (public_clone, head),
    "",
    "The head branch above is also what stage 3 republishes: bin/publish-public.sh and",
    "bin/publish-open-pr.py both take it as --branch, and meta.json carries the same value as",
    "\"head_ref\" so a script can read it without parsing this file.",
    "",
]
(out / "published.txt").write_text("\n".join(published) + "\n")

summary = {
    "number": meta["number"],
    "title": meta.get("title"),
    "base": meta["base"]["sha"][:12],
    "head": meta["head"]["sha"][:12],
    # The packet's own age, from bin/packet-freshness.py (friction item 41): `generated_at` is when the
    # packet was taken, `head_sha` is the whole head commit - the value `bin/publish-review.py --head`
    # needs to pin a verdict to the commit a review read, where `head` above is only 12 characters - and
    # `pr_updated_at` is GitHub's timestamp for the pull request, so `--check` can tell that the record
    # moved without re-deriving which field changed. A review that finishes after the drift timer
    # republishes the branch used to have no way to notice; PR 80's packet said `a40125c3` (3 paths)
    # while the pull request had become `a854f963` (13 paths), and the packet read as current.
    **freshness.stamp(meta),
    # published.txt names the branch for a human; a caller (stage 3, `--branch`) reads it from here.
    "head_ref": head_ref,
    # Same rule for the local copy of the published tree (friction item 4): the path and whether this
    # head is an object in it, so a caller hashes instead of guessing whether a fetch is needed.
    "public_clone": public_clone,
    "public_clone_has_head": bool(head_in_clone),
    "commits": meta.get("commits"),
    "changed_files": meta.get("changed_files"),
    "files_listed": len(files),
    "mergeable_state": meta.get("mergeable_state"),
    "body": (meta.get("body") or "")[:2000],
}
(out / "meta.json").write_text(json.dumps(summary, indent=2) + "\n")
PY

# The private commits the export was built from, appended below the pull request's own commits.
#
# The rule lived here as two git invocations - `origin/main..HEAD` while the branch was ahead of main,
# `HEAD` alone once the release script merged the branch - and `HEAD` alone is not the answer: an export
# is `git archive HEAD`, so its content was authored by every commit since the last publication. PR 79
# published eight paths and named one commit (4ba3536, a one-test fix), so seven of the eight had no
# commit a reviewer could read (friction item 34). bin/private-commits.py is the single place that rule
# is stated, and it works off the files.json written above; the failure is printed instead of swallowed,
# because a silent annotation is how friction item 32's dead guard shipped.
if ! python3 "${REPO}/bin/private-commits.py" --repo "$REPO" --paths-file "$OUT/files.json" \
        >>"$OUT/commits.txt"; then
    echo "review-packet: could not annotate commits.txt with the private commits" >&2
fi

echo "review-packet: $OUT (diff $(wc -l <"$OUT/diff.patch") lines, $(wc -l <"$OUT/files.txt") files, $(wc -l <"$OUT/commits.txt") commit line(s))"
