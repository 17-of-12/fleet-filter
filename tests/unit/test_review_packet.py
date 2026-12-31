#!/usr/bin/env python3
"""The packet is the reviewer's whole view of the repository, so it must answer the questions a review asks.

Two friction items from the first unattended review named gaps in it: a diff cannot say where a
definition sits, and the pull request's head commit does not exist in the private checkout, so "hash the
file as published" was undiscoverable from the packet. Both are checked here against a real packet built
for a real pull request - the packet's shape is the contract, not its prose.

A third gap, from friction item 28: the packet carried the head sha but not the head branch, so stage 3
had to ask the API for the branch name it passes to `--branch` - `PacketShape` now checks the branch in
published.txt against the pull request the packet was built for.

A fourth gap in the same file, found by reading the file instead of running it: the header comment - which
is what `--help` prints - still advertised the four files the packet used to write, while the script had
grown to eight. A reviewer who ran `--help` was told, in as many words, that no outline existed. The
`ScriptDocumented` suite checks the documentation against the writes the script performs, and needs no
pull request to do it, so that half of the suite never skips.

A fifth gap, from friction item 31: the same packet was described by the skill as four files while the
script wrote eight, and nothing compared the skill to the script, so the fix to the header left the
skill saying four. `SkillDocumented` reads the packet block out of
`skills/exploit-signature-pipeline.md` and compares it with the same set of writes, using the one entry
rule the script header is parsed with. Both suites need no pull request, so neither can report green by
running nothing.

A sixth gap, from friction item 34: `commits.txt` named one private commit for the eight-path export of
PR 79 - a one-test fix, 4ba3536 - so seven of the eight changed paths had no commit a reviewer could
read, because the builder named HEAD and an export is the whole tree, not its last commit. The
`PrivateCommitRecord` suite runs the extractor the script now calls (`bin/private-commits.py`) against a
throwaway repository with three known commits, so it needs no pull request either; `PacketShape` then
checks the same property on the live packet: every changed path with any private history has to appear in
the annotation.

A seventh gap, from friction item 4: the head commit of a pull request is not an object in the private
checkout (`git cat-file -t f57485de7a94` fails), so hashing a file *as published* needs the persistent
clone of the public repository at `$FLEET_FILTER_CLONE` (`tmp/public-clone`) - and the packet named the
fetch and the raw URL but never that clone, so the reviewer still had to find it. `PublicClonePath`
pins the path the script advertises against the one `bin/publish-if-drift.sh` publishes from, with no
pull request needed; `PacketShape` then checks the live `published.txt` against the clone on disk.

An eighth gap, from friction item 41: PR 80's packet recorded the head as twelve characters and nothing
about its own age, so when the drift timer republished the branch mid-review the packet still read as
current and the verdict was posted on a commit the pull request had replaced. `bin/packet-freshness.py`
now computes `generated_at`, `head_sha` and `pr_updated_at` and `bin/review-packet.sh` merges them into
`meta.json`; `test_packet_freshness.py` pins that module, and `PacketShape` now checks the fields on the
packet the script actually wrote, because a script that calls a function and a script that writes the
field are two different things (friction 12, friction 45).

A ninth gap, from friction item 48: PR 81's packet was cut from the private tree while the pull request
carried the export's copies of those same paths - 14 of its 18 differed - and the private HEAD moved to
fa42f2d mid-review, so every placement question still needed a hand-run `git show <head>:<path>` and the
packet could not even name the tree it had described. `structure.txt` now outlines the *published* blob
wherever the clone can read it, labels every section with the content it used, and `meta.json` carries
`private_head` and `structure_sources`; `PacketShape` re-derives both from git so a label that lies fails
as loudly as a missing section.

A tenth gap, from friction item 64: the skill told a session to reuse `tmp/review-N` whenever it existed,
which is the opposite of what this file's own `PacketShape.tearDownClass` does ("a stale one reads as a
packet for whatever pull request is next"). PR 83 was reviewed from a cached packet headed `4f11164dfd23`
with 285 files after the pull request had been recut to `044b588` with 1, and stage 3 had to build a
second packet to find the real diff. `bin/review-packet.sh` now decides reuse instead of leaving it to
prose - it asks `bin/packet-freshness.py` about `--out` before it writes anything, reuses what answers
FRESH and rebuilds what answers STALE or UNKNOWN - and `CachedPacketReuse` runs the real script against a
throwaway repository root, so it needs no pull request either.

An eleventh gap, from friction item 101: PR 121's packet was rebuilt while the persistent public clone
still sat at the pull request's *base* (`0fbe9447`), so `structure.txt` fell back to the private checkout
(`056a22ea`), whose `gateway/Cargo.toml` still carried the pre-bump pins while the reviewed head
(`b7b4e77f`) published `=1.13.0/=0.4.21/=0.23.48` - the packet printed a raw URL that serves the published
content and then could not state it, and stage 2 had to fetch the head itself before it could measure
anything. The same entry noted that a `--out` directory which did not exist beforehand printed no decision
line at all, only the closing summary. `bin/review-packet.sh` now fetches the pull request's head into
that clone before it builds (`--no-fetch` opts out, and a failed fetch never aborts a build), and it
announces every answer to the reuse question, including "does not exist yet, building it".
`PublicCloneRefresh` runs the real script against a throwaway root whose clone sits behind the head, and
`CachedPacketReuse` pins the announcement.

A twelfth gap, from friction item 80: `diff.patch` could not be reproduced by anything. PR 101's packet is
63 lines where `git -C tmp/public-clone diff 5e9570487cad 64fe2369860e` is 62 - `bin/publish-review.py`
printed the response with `print`, which appends a newline the endpoint never sent - and its header for
the second file reads `@@ -108,6 +108,31 @@ def test_an_empty_range_reports_nothing_to_check(self)` where
git reads `@@ -108,6 +108,31 @@ class TheRange(unittest.TestCase):`, because the patch is GitHub's rendering
and git derives that heading from its own pattern. The content, the per-file counts (10/1, 25/0) and the
35+/1- stat all matched, so the pull request was fine and the reviewer and the verifier each spent their
first calls proving it - friction item 31's shape from the other side: the packet exists so a reviewer
never crawls the tree, and its patch was not provably the diff it names. `bin/review-packet.sh` now writes
a four-line header over the patch that names the exact command which produced it and hashes the bytes
below it, and `bin/publish-review.py` emits exactly the bytes it fetched instead of those bytes plus a
newline. `DiffPatchProvenance` pins the header and the hash; `tests/unit/test_publish_review_diff.py`
pins the bytes.

A thirteenth gap, from friction item 119: `published.txt` documented three ways to read a file "exactly
as published" and never said that `bin/export-public.py` rewrites file bodies on the way out, so the
published copy of a path matches its private copy only when the file's bytes hit no rule in `REWRITES`.
PR 129's reviewer hashed the published `tests/unit/test_export_policy.py` (`1264f6a2d6ad`), could not
match it to the private blob at HEAD (`c01f7c74a0ec`) or to the exported commit `a437256`
(`5c1ff9ae0510`), and spent a measurement proving the two trees held the same change - a check the
packet could have answered in one line, and the same class of cost as friction item 92's rewritten
literals and friction item 102's moved HEAD. `bin/review-packet.sh` now states the rule in
`published.txt`, the invariant the exporter states over `REWRITES` and `docs/PUBLISHING.md` state for
reviewers; `PublishedHashRule` pins the wording against the list the file is written from, so it runs
on every gate without a pull request, and `PacketShape` checks the live file.

A fourteenth gap, from friction item 123: `diff.patch` spelled every blob in GitHub's 8 characters
(`index 3cefac4a..7e13bbc6`) while the `git diff df91ac62ae71..3d2558180a0b` the same packet recommends
spells the same two blobs in 7 (`index 3cefac4..7e13bbc`) - the width git abbreviates to is a function of
the repository, so the two were never going to agree, and a reviewer comparing them got a false mismatch
on every file line. `bin/review-packet.sh` now runs the fetched patch through `bin/diff-index.py`, which
expands every name the public clone can resolve to the 40 characters `git diff --full-index` prints and
leaves the rest as written; `DiffPatchProvenance` checks the packet's half (the header line that quotes
the answer, and a build over a clone that holds the blobs), and `tests/unit/test_diff_index.py` pins the
module's rule itself.

A fifteenth gap, from friction item 125: the packet had no test lookup, so the friction item 35 rule -
run every test file that names a changed path, looked up by file name and not by path - lived only as
prose in two worker prompts, was re-derived by hand every session, and was skipped by the reviewer it
was written for: a stage 1 reviewer correctly confined to the packet ran two of the six test files that
cover PR #132, and the one that fails on this host was one of the four it did not. `bin/review-packet.sh`
now runs `bin/packet-tests.py` and writes `tests.txt`; the rule itself is pinned in
`tests/unit/test_packet_tests.py`, and `PacketShape` checks the live file against the module so a build
that writes some other path list's answer fails as loudly as one that writes nothing.

A sixteenth gap, from friction item 127: `commits.txt` could not name the commit that introduced the
`.venv` block in `bin/cve-worker.sh`. PR #134 shipped that hunk; the path's newest commit was 39091fa,
and 8f21da3 - the commit that wrote the block - was already in `origin/main`, so nothing in the rule
could reach it. A path was answered with one commit when its content is written by several:
`PathOwnerRecord` builds a repository where one file is written by three commits, and where a later
commit that only deleted lines owns none of the file, and asserts the annotation names every one of
them - the blame answer for the content that shipped, and the `git log` answer for the deletion.

A seventeenth gap, from friction item 129: the header described `meta.json` as "base/head SHAs, the head
branch, ahead/behind counts, file count, mergeability" while the writer built seventeen keys and two of
the advertised ones were not among them - there was no `ahead` and no `behind`. PR 137's reviewer could
not tell from the packet whether the head sat on current main (`mergeable_state` names a state and never
a reason), filed it CANNOT VERIFY, and settled it with git - `head^` equal to the recorded base, which is
what `behind == 0` says. The entry also described its fields in prose, which is why the class of defect
survived: nothing could compare "ahead/behind counts" with a key. `MetaJsonFields` now compares the
header's field list with the keys the `summary` dict holds, in both directions, and needs no pull
request; the writer gained the two numbers - from GitHub's compare endpoint, with `compare_error` when
that call cannot be read - and `PacketShape` checks the live packet's numbers against the same answer.

An eighteenth gap, from friction item 218: a packet confined to itself could not adjudicate a sha cited
by published evidence. PR #198's stage 1 hashed the published `with/policy.toml` (`46a0609e`) and
`without/policy.toml` (`7c9178ed`), could not match either to the digests the pull request's own
evidence cites (`fa0e844a`, `ced52e85`), filed "possible post-run alteration" and returned FAIL; the
verifier had to reconstruct the export's rewrite offline to reproduce the cited digests byte-exactly.
`checksums.txt` answers the same question for version pins (friction item 9) and `published.txt`
describes the rewrites in prose (friction item 119), but a description cannot be applied to a private
file to prove what its published bytes must be - so the packet gained an eleventh product,
`rewrites.txt`, written by `bin/export-rewrites.py` from the exporter at the commit the packet's export
was built from. `tests/unit/test_export_rewrites.py` pins that generator (including the reconstruction
the entry spent a dispatch on); this suite pins the builder's half - the product list, the header entry,
the command the builder calls, and the file in a packet the script built.

A nineteenth gap, from friction item 227: a .sh section was its function list and nothing else. PR #204
changed four header lines of `bin/publish-public.sh` and added a test that reads that header through
`bash bin/publish-public.sh --help`; the packet answered with `die() {`, `note() {` and fourteen other
function rows, so stage 1 and stage 2 both ran `git show <head>:bin/publish-public.sh` and then the
script - the crawling friction items 2 and 31 say the packet replaces, paid for a file the packet
already held. `python_rows_text` has checked the .py half since friction item 48; the shell half had no
check, which is why the section's row count passed for a change that touched no function - eleven in
friction item 227's record, sixteen in the file as published, and no surviving packet to settle which
that section showed (friction item 228). `shell_rows_text` and
`ShellScriptOutline` now hold the shell half to the same rule, by calling the script's own `outline()`
(`heredoc_function`) rather than trusting a second copy of the rule, and `PacketShape` compares the live
`.sh` sections the way it already compares the `.py` ones.
"""

import ast
import datetime
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPT = os.path.join(ROOT, "bin", "review-packet.sh")
PUBLISH_IF_DRIFT = os.path.join(ROOT, "bin", "publish-if-drift.sh")
PRIVATE_COMMITS = os.path.join(ROOT, "bin", "private-commits.py")
# The module that stamps a packet with its own age (friction item 41). Imported rather than re-derived:
# the same reason `bin/review-packet.sh` imports it instead of writing the fields out again.
PACKET_FRESHNESS = os.path.join(ROOT, "bin", "packet-freshness.py")
_SPEC = importlib.util.spec_from_file_location("packet_freshness_for_packet_shape", PACKET_FRESHNESS)
FRESHNESS = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(FRESHNESS)
# The exporter, asked as the source of "is this path published?". It is itself excluded from the
# export, so a public checkout has none and the suites that need it skip rather than invent one.
EXPORT_PUBLIC = os.path.join(ROOT, "bin", "export-public.py")
SKILL = os.path.join(ROOT, "skills", "exploit-signature-pipeline.md")

# The repository whose files the packet describes. bin/review-packet.sh:25 takes $FLEET_FILTER_REPO when
# it is set and only falls back to its own directory, so a gate run inside a CVE worktree while the
# environment names the main checkout builds its packet from the main checkout - and this suite then
# compared those outlines against the worktree's copies and failed for any file the worktree had changed
# (measured on CVE-2026-139934's worktree, 2026-12-06: one red suite, nothing wrong with the tree it ran
# in). The assertion has to read the same repository the packet was built from, which is this expression.
PACKET_REPO = os.environ.get("FLEET_FILTER_REPO") or ROOT


def main_checkout(checkout):
    """The primary checkout `checkout` was linked from, or '' when it is not a linked worktree.

    `git worktree list --porcelain` names the main checkout first from any worktree, and it walks *up*
    from a directory to the repository that owns it - so the `.git` check runs first, exactly as
    bin/review-packet.sh's `main_checkout` does it. Without that check a plain directory inside a
    checkout (a `stub_repo_root` fixture, for instance) answers with the enclosing repository.
    """
    if not os.path.exists(os.path.join(checkout, ".git")):
        return ""
    done = subprocess.run(["git", "-C", checkout, "worktree", "list", "--porcelain"],
                          capture_output=True, text=True)
    if done.returncode != 0:
        return ""
    for line in done.stdout.splitlines():
        if line.startswith("worktree "):
            return line[len("worktree "):].strip()
    return ""


def public_clone_for(repo=None):
    """The public clone `bin/review-packet.sh` resolves for the checkout `repo` (default PACKET_REPO).

    One copy of the rule for every assertion that has to *state* the clone instead of reading it back out
    of the packet it is checking, which is the friction item 4 contract `PublicClonePath` pins by parsing
    the script. It used to be the inline expression `$FLEET_FILTER_CLONE or <repo>/tmp/public-clone`, and
    that inline copy is half of friction item 170: `tmp/` is gitignored, so a linked worktree has no
    `tmp/` of its own and the expression named a path that never exists. The rule now follows
    bin/review-packet.sh - the caller's `$FLEET_FILTER_CLONE` first, then the checkout's own
    `tmp/public-clone`, then the main checkout's when the checkout is a linked worktree - because an
    expectation copied from a stale rule fails in a worktree for the same reason the script did.
    """
    repo = repo or PACKET_REPO
    if os.environ.get("FLEET_FILTER_CLONE"):
        return os.environ["FLEET_FILTER_CLONE"]
    clone = os.path.join(repo, "tmp", "public-clone")
    main = main_checkout(repo)
    if main and main != repo and not os.path.exists(os.path.join(clone, ".git")) \
            and os.path.exists(os.path.join(main, "tmp", "public-clone", ".git")):
        return os.path.join(main, "tmp", "public-clone")
    return clone


# The extensions `outline()` in the script knows how to summarise. Anything else may legitimately say
# "(no outline for this file type)"; one of these saying it means a type the script is supposed to read
# went quiet, which is how a YAML and JSON packet came back with no keys at all.
SUPPORTED = (".py", ".sh", ".bash", ".md", ".toml", ".yaml", ".yml", ".json")


def scratch():
    """A throwaway directory on the repository's disk; /tmp here is a quota-limited tmpfs."""
    base = os.environ.get("FLEET_FILTER_TMP") or os.path.join(ROOT, "tmp")
    os.makedirs(base, exist_ok=True)
    return tempfile.mkdtemp(dir=base)


def git(repo, *args):
    """Run git as a fixed identity in `repo`; the harness user may have no git config at all."""
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=packet",
                           "-c", "user.email=packet@example.invalid", *args],
                          capture_output=True, text=True, check=True)


def git_output(repo, *args):
    """git's stdout for `args` in `repo`, or None when git refuses - no git, no repo, no such object.

    `git()` above raises on a non-zero exit, which is right for a repository the test just built and
    wrong for asking a repository it is only checking up on.

    `errors="replace"` mirrors the script's `blob()`: a non-UTF-8 blob (a vendor tarball, an image)
    would otherwise raise UnicodeDecodeError here and error the suite instead of returning the bytes
    the label points at (PR 91, finding 1).
    """
    try:
        done = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                              errors="replace")
    except OSError:
        return None
    return None if done.returncode != 0 else done.stdout


def git_head(repo):
    """The full sha `git rev-parse HEAD` answers in `repo`, or '' when there is nothing to resolve."""
    output = git_output(repo, "rev-parse", "HEAD")
    return "" if output is None else output.strip()


def git_content(repo, revision, name):
    """The exact content `revision` holds for `name` in `repo`; None when git has no such blob."""
    return git_output(repo, "show", "%s:%s" % (revision, name))


def git_head_blob(repo, revision, name):
    """The 40-character blob sha `revision` holds for `name`, stripped; None when git has no such blob.

    `git_output` returns stdout exactly (the script's `blob()` does too), so an `index` line built from it
    needs the newline taken off - the same reason `git_head` strips its answer.
    """
    output = git_output(repo, "rev-parse", "%s:%s" % (revision, name))
    return None if output is None else output.strip()


def commit_file(repo, path, subject, body=""):
    """Write one file, commit it, and return (full sha, short sha) of the commit that produced it."""
    target = os.path.join(repo, path)
    os.makedirs(os.path.dirname(target) or repo, exist_ok=True)
    with open(target, "w") as handle:
        handle.write("%s\n" % subject)
    git(repo, "add", path)
    git(repo, *["commit", "-q", "-m", subject] + (["-m", body] if body else []))
    full = git(repo, "rev-parse", "HEAD").stdout.strip()
    return full, git(repo, "rev-parse", "--short", "HEAD").stdout.strip()


def commit_paths(repo, paths, subject, body=""):
    """Write several files and put them in one commit; returns (full, short) the way `commit_file` does.

    `commit_file` commits one path, which is what `PrivateCommitRecord` wants. The shape
    `ExcludedPathsMarked` needs is a single commit that changes a published path and an excluded one
    together, because that is where a careless implementation names both files or neither.
    """
    for path, content in sorted(paths.items()):
        target = os.path.join(repo, path)
        os.makedirs(os.path.dirname(target) or repo, exist_ok=True)
        with open(target, "w") as handle:
            handle.write("%s\n" % content)
        git(repo, "add", path)
    git(repo, *["commit", "-q", "-m", subject] + (["-m", body] if body else []))
    full = git(repo, "rev-parse", "HEAD").stdout.strip()
    return full, git(repo, "rev-parse", "--short", "HEAD").stdout.strip()


# The line bin/review-packet.sh's annotation starts with, and the shape of one commit line inside it.
# The body lines an annotation prints are indented by two spaces, so anchoring on the sha cannot read a
# body line as a commit.
PRIVATE_MARKER = "# private commits this export was built from"
COMMIT_LINE = re.compile(r"^([0-9a-f]{4,40}) ([^:]+): (.*)$")


def private_section(text):
    """The annotation lines of a commits.txt, or [] when the file has no private-commit section."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith(PRIVATE_MARKER)), None)
    return [] if start is None else lines[start:]


def private_shas(text):
    """Every sha the annotation names, as short shas exactly as `git rev-parse --short` spells them."""
    return {match.group(1) for line in private_section(text) for match in [COMMIT_LINE.match(line)] if match}


# The note `bin/private-commits.py` prints under a commit whose paths the export does not publish.
EXCLUSION_NOTE = re.compile(r"^#\s+excluded from the export by (\S+) \((\d+) of (\d+) paths\): (.*)$")

# The line `bin/export-public.py:698` writes into `.published-tree`: which private commit was exported.
# Spelled out here as the other formats in this file are (COMMIT_LINE, EXCLUSION_NOTE) - a test that
# asked the script for its own answer could not notice the answer being the wrong commit.
STAMPED_PRIVATE = re.compile(r"^Private commit:\s*([0-9a-f]{40})\s*$", re.MULTILINE)


def exclusion_note(text, short):
    """The exclusion note attached to one commit line, or '' when that commit has none.

    The note is the line directly beneath the commit it describes, so anchoring on the sha - the same
    anchor `private_shas` uses - reports the note belonging to that commit rather than any note in the
    file, and a note printed for the wrong commit fails instead of passing on luck.
    """
    lines = private_section(text)
    for index, line in enumerate(lines):
        if line.startswith(short + " ") and index + 1 < len(lines):
            match = EXCLUSION_NOTE.match(lines[index + 1])
            if match:
                return lines[index + 1].strip()
    return ""


def private_commits_run(argv):
    """Run bin/private-commits.py with `argv` and return (stdout, stderr); a non-zero exit is a failure.

    The pair is returned because half of what the annotator has to say - a stamp it could not read, a
    `--head` that contradicts the export - is on stderr, and the other half is the annotation itself.
    """
    done = subprocess.run([sys.executable, PRIVATE_COMMITS] + list(argv), capture_output=True, text=True)
    if done.returncode != 0:
        raise AssertionError("bin/private-commits.py exited %d: %s"
                             % (done.returncode, done.stderr.strip()[:300]))
    return done.stdout, done.stderr


def private_commits(repo, paths_file, head="HEAD", export_public=None, public_clone=None,
                    published_head=None):
    """Run bin/private-commits.py and return its stdout; a non-zero exit is a failure, not a skip.

    `export_public` names the exporter the annotation asks about exclusions. Left out, the script looks
    beside itself - `<repo>/bin/export-public.py` - which a throwaway repository does not have.
    `head=None` omits `--head` so the annotator resolves the exported commit itself (friction item 102);
    `public_clone`/`published_head` name the published tree it reads that answer from.
    """
    argv = ["--repo", repo, "--paths-file", paths_file]
    if head is not None:
        argv += ["--head", head]
    if export_public:
        argv += ["--export-public", export_public]
    if public_clone is not None:
        argv += ["--public-clone", public_clone]
    if published_head is not None:
        argv += ["--published-head", published_head]
    return private_commits_run(argv)[0]


def make_repo(root, specs):
    """A fresh git repository with one commit per {path: (subject, body)}; returns {path: (full, short)}.

    The fixtures are one commit per file on purpose: it makes "which commit produced this path" a single
    answerable question, which is exactly the question the packet got wrong for PR 79.
    """
    os.makedirs(root, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", root], capture_output=True, text=True, check=True)
    return {path: commit_file(root, path, subject, body) for path, (subject, body) in specs.items()}


def mint_token():
    """A GitHub token from bin/github-token.py, or None when this host cannot mint one."""
    try:
        return subprocess.run([os.path.join(ROOT, "bin", "github-token.py")], capture_output=True,
                              text=True, check=True).stdout.strip() or None
    except (OSError, subprocess.CalledProcessError):
        return None


def github_get(token, path):
    """One GitHub API call, parsed, or None when the call cannot be answered.

    A missing answer is not a failure of the code under test - the packet builder is not GitHub - so the
    caller decides whether to skip.
    """
    request = urllib.request.Request("https://api.github.com" + path,
                                     headers={"Authorization": "Bearer " + token,
                                              "Accept": "application/vnd.github+json"})
    try:
        return json.load(urllib.request.urlopen(request, timeout=20))
    except Exception:
        return None


def newest_pr():
    """The newest pull request a packet can be built for: open first, then any state, else None.

    A packet can only be built for a real pull request, so the suite skips rather than inventing one - a
    fabricated packet would prove nothing about the code that builds packets. Asking only for an *open*
    pull request made the suite skip on every day that had nothing open, which is most days once the
    releases get merged; a merged pull request is as real to build a packet for, so the query falls back
    to state=all. The fallback is what lets the assertions below actually run instead of reporting green.
    """
    token = mint_token()
    if not token:
        return None
    for state in ("open", "all"):
        pulls = github_get(token, "/repos/17-of-12/fleet-filter/pulls?state=%s&per_page=1"
                           "&sort=created&direction=desc" % state)
        if pulls:
            return pulls[0]["number"]
    return None


def script_text():
    """The text of bin/review-packet.sh itself."""
    with open(SCRIPT) as handle:
        return handle.read()


def folded_shell(text=None):
    """bin/review-packet.sh as bash is told to run it: comment lines dropped, continuations folded.

    Assertions that read the prose can pass on a sentence mentioning a flag nobody passes - friction item
    31's shape, a documented behaviour and a different implementation - so a claim about *how* the script
    calls something has to read the command. Folding `\\` continuations into one line keeps a command that
    spans two source lines assertable as one string; comments are dropped so a comment naming a flag
    cannot satisfy a test that means to check the call.
    """
    raw = (script_text() if text is None else text).splitlines()
    folded, index = [], 0
    while index < len(raw):
        line = raw[index].strip()
        index += 1
        if not line or line.startswith("#"):
            continue
        while line.endswith("\\") and index < len(raw):
            line = line[:-1].rstrip() + " " + raw[index].strip()
            index += 1
        folded.append(line)
    return "\n".join(folded)


def header_of(text):
    """The script's own documentation: the comment block from its title line to the blank line after it.

    `--help` prints exactly this block, so it is a published interface rather than a comment.
    """
    block = []
    for index, line in enumerate(text.splitlines()):
        if index == 0 and line.startswith("#!"):
            continue  # the shebang is not documentation
        if not line.startswith("#"):
            break  # the blank line that closes the block ends it
        block.append(line)
    return "\n".join(block)


# An entry line of the "Produces" list: a name in its own column followed by two or more spaces, so the
# prose that wraps under an entry - `#                 was built from - ...` - is not read as a file.
DOC_ENTRY = re.compile(r"^#\s+([A-Za-z0-9_.\-]+)\s{2,}")


def entry_names(lines):
    """The entry names in a run of `# name  description` lines - one rule, used for every document.

    One extractor for the script header and the skill means the two cannot be read by different rules,
    which is how the skill's four-file list stayed invisible while the header was being pinned.
    """
    return {match.group(1) for line in lines for match in [DOC_ENTRY.match(line)] if match}


def documented_products(text):
    """The file names the header advertises under "Produces, under --out:"."""
    lines = header_of(text).splitlines()
    if "# Produces, under --out:" not in lines:
        return set()
    start = lines.index("# Produces, under --out:")
    return entry_names(lines[start + 1:])


# Every way the script names a file it puts into --out: the shell's `"$OUT/x"` and the python's
# `(out / "x")`. Both are collected because the packet is half shell and half python and either half can
# gain a file on its own.
WRITE_PATTERNS = (re.compile(r'\$\{?OUT\}?/([A-Za-z0-9_.\-]+)'), re.compile(r'\(\s*out\s*/\s*"([^"]+)"\s*\)'))

# The list the script keeps for itself (friction item 185): `PRODUCTS=(diff.patch ... )`, wrapped over
# two lines, so the pattern takes everything up to the closing parenthesis.
PRODUCTS_DECL = re.compile(r"^PRODUCTS=\(([^)]*)\)", re.M)


def declared_products(text=None):
    """The script's own answer to "what does --out hold" - the names in its `PRODUCTS` array.

    Before the array existed, the only place a test could learn the product set was the header comment -
    the text `--help` prints, which `SkillDocumented` compares against the skill - so PR #169's packet
    could hold nine of the ten products and pass every test in this file: a document checked against a
    document says nothing about the directory (friction item 35's shape again). A script that states its
    products in code can be held to them by a test, which is what `ScriptDocumented` now does in both
    directions, and the header and the write sites stay checked too so the three cannot drift one at a
    time (friction item 129 did the same job for `meta.json`'s fields).
    """
    match = PRODUCTS_DECL.search(script_text() if text is None else text)
    return set() if match is None else set(match.group(1).split())


def written_products(text):
    """Every file name the script writes into --out: what it declares, plus what its write sites name."""
    return declared_products(text) | write_site_products(text)


def write_site_products(text):
    """The purely textual answer: every file name the write patterns find anywhere in the script."""
    found = set()
    for pattern in WRITE_PATTERNS:
        found.update(pattern.findall(text))
    return found


# The two places `meta.json`'s fields are stated (friction item 129): the header entry that advertises
# them, and the `summary` dict the python block writes. Both are read out of the script itself, so the
# comparison runs on every gate whether or not a pull request exists.
META_ENTRY = "meta.json"

# A field named the way the entry now names every field: in backticks. Prose ("ahead/behind counts") is
# not a field name - it is the shape that let the header promise a key for a month without having one.
FIELD_REF = re.compile(r"`([a-z][a-z0-9_]*)`")

# The one spread the summary is allowed to contain, in the form `bin/review-packet.sh` writes it:
# `**freshness.stamp(meta)`, resolved through the module the script imports rather than a copy of names.
SUMMARY_SPREAD = re.compile(r"^(\w+)\.stamp\((\w+)\)$")


def header_entry(name, text=None):
    """The header lines documenting one `--out` product: its entry line plus the prose wrapped under it.

    `documented_products` returns entry *names*; this returns an entry's *text*, because the fields
    advertised for meta.json can only be checked once one entry can be read apart from its neighbours. A
    line belongs to the entry above it until the next entry line (DOC_ENTRY) - the same boundary
    `documented_products` and `SkillDocumented` read these blocks with, so an entry cannot be widened or
    narrowed to make a field list pass.
    """
    lines = header_of(script_text() if text is None else text).splitlines()
    collected, keep = [], False
    for line in lines:
        match = DOC_ENTRY.match(line)
        if match:
            if keep and match.group(1) != name:
                break
            keep = keep or match.group(1) == name
        if keep:
            collected.append(line)
    return "\n".join(collected)


def documented_meta_fields(text=None):
    """Every field the header advertises for meta.json, as the writer writes it: `head`, `ahead`, ..."""
    return set(FIELD_REF.findall(header_entry(META_ENTRY, text)))


def summary_literal(text=None):
    """The `summary = {...}` the python heredoc writes to meta.json, as (heredoc source, ast.Dict).

    One parse behind every question a caller can ask about that dict - which keys exist
    (`written_meta_keys`) and what a key is set to (`written_meta_field`) - so the two cannot read two
    different objects. Raises rather than returning nothing: a summary that cannot be read is a broken
    contract, not a green run (friction item 12).
    """
    source = script_text() if text is None else text
    match = PY_HEREDOC.search(source)
    if match is None:
        raise AssertionError("bin/review-packet.sh has no python heredoc, so nothing writes meta.json")
    heredoc = match.group(1)
    assign = next((node for node in ast.parse(heredoc).body
                   if isinstance(node, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "summary" for t in node.targets)), None)
    if assign is None:
        raise AssertionError("the packet's python block no longer assigns a `summary`")
    if not isinstance(assign.value, ast.Dict):
        raise AssertionError("`summary` is no longer a dict literal, so its keys cannot be read")
    return heredoc, assign.value


def written_meta_field(name, text=None):
    """The source `summary` gives one key, exactly as the script writes it (friction item 147).

    `written_meta_keys` answers which keys exist; it cannot notice a value changed under a key that is
    still there, and that is the exact shape of friction item 147 - `body` was advertised and written, as
    `(meta.get("body") or "")[:2000]`. The same rule as `published_block()`: read the value that gets
    written, not a value that happens to exist next to it.
    """
    heredoc, summary = summary_literal(text)
    for key, value in zip(summary.keys, summary.values):
        if isinstance(key, ast.Constant) and key.value == name:
            return ast.get_source_segment(heredoc, value) or ""
    raise AssertionError("meta.json's summary does not write %r" % name)


def written_meta_keys(text=None):
    """Every key the script's `summary` dict - the object written to meta.json - carries.

    Parsed the way `published_block()` parses the list published.txt is written from (friction item 12:
    a value a script builds and a value it writes are two different things, so the test reads the object
    being written). A `**module.stamp(x)` spread is resolved by asking that module, so the three
    friction-41 fields are checked against `bin/packet-freshness.py`, which is where they come from.
    Anything the test cannot resolve raises rather than being skipped quietly, so a refactor that moves
    the summary reports itself instead of reading as an empty field set.
    """
    heredoc, summary = summary_literal(text)
    keys = set()
    for key, value in zip(summary.keys, summary.values):
        if key is None:  # a `**spread`
            spread = SUMMARY_SPREAD.match(ast.get_source_segment(heredoc, value) or "")
            if spread is None or spread.group(1) != "freshness":
                raise AssertionError("summary spreads something this test cannot resolve: %s"
                                     % ast.get_source_segment(heredoc, value))
            keys.update(FRESHNESS.stamp({}))
        elif isinstance(key, ast.Constant) and isinstance(key.value, str):
            keys.add(key.value)
        else:
            raise AssertionError("a summary key is not a plain string: %s"
                                 % ast.get_source_segment(heredoc, key))
    return keys


def fenced_blocks(text):
    """Every fenced code block in a markdown document, as (fence_line, inner_lines) pairs."""
    blocks, fence, inner = [], None, None
    for line in text.splitlines():
        if line.startswith("```"):
            if inner is None:
                fence, inner = line, []
            else:
                blocks.append((fence, inner))
                fence, inner = None, None
            continue
        if inner is not None:
            inner.append(line)
    return blocks


def documented_in_skill(text=None):
    """The packet files the skill lists in the fenced block that runs bin/review-packet.sh.

    Friction item 31: the Release review section documented four files for an eight-file packet, so a
    session that followed the skill went looking in the tree for the four it never heard of. Only the
    block that invokes the script is read, so a `#` comment in an unrelated example cannot count.
    """
    if text is None:
        with open(SKILL) as handle:
            text = handle.read()
    names = set()
    for fence, inner in fenced_blocks(text):
        if "review-packet.sh" not in "\n".join([fence] + inner):
            continue
        names |= entry_names(inner)
    return names


def published_row(text, key):
    """The value of a `key: value` row in published.txt, or '' when the file has no such row.

    One reader for every row the suite checks (`head commit`, `head branch`, `public clone`), so a row
    that moves or is dropped fails one assertion per row instead of one per test written by hand.
    """
    for line in text.splitlines():
        if line.startswith(key + ":"):
            return line.split(":", 1)[1].strip()
    return ""


# The python heredoc in bin/review-packet.sh - the half that writes files.json, structure.txt and
# published.txt. Parsed rather than grepped, because prose anywhere in the script can mention a rule
# (friction item 31's shape: a documented behaviour and a different implementation), so a claim about
# what published.txt *says* has to read the list the file is written from.
PY_HEREDOC = re.compile("python3 - [^\\n]*<<'PY'\\n(.*?)\\nPY$", re.M | re.S)

# What friction item 119 says published.txt owes a reviewer before they compare anything: the exporter's
# name, the fact that it rewrites bodies, the reach that rewrite has into a .py file's string literals,
# the consequence (a mismatch proves nothing), the document that states the invariant, and the private
# commit a published file is actually comparable to. One entry per assertion, so a rewording that drops
# a phrase names the phrase it dropped instead of failing on the whole paragraph.
#
# The document is pinned as `the private repository's PUBLISHING.md`, not as `docs/PUBLISHING.md`
# (friction item 121): the export does not ship that checklist, and a shipped file that names a
# `docs/*.md` the export lacks is a dead reference in the published tree - the failure
# tests/unit/test_export_policy.py's ExportedTreeChecksItsOwnLinksTest caught. Naming it without the
# private path is what keeps the sentence true in both trees.
REWRITE_RULE_PHRASES = (
    "bin/export-public.py",
    "every file body on the way out",
    "string literals",
    "expected output of a rewrite, not a finding",
    "the private repository's PUBLISHING.md",
    "exported commit",
)

# The same debt, one table later (friction item 141). The review of PR 142 took a path out of a commit
# message, looked for it in the published tree, found nothing, and spent a full stage-2 pass on a file
# the export publishes under a different name: `gateway/policies/lab-web01.toml` is published as
# `gateway/policies/lab-web01.toml`. The file above explained every difference as a *rewrite*, so a
# renamed path could only be read as a missing one. Pinned the same way - one entry per assertion, each
# inside a single line of the file - so the wording can change but the six things the entry asks for
# cannot go missing: the rule itself, the item it came from, the table's name, that the rows are the
# exporter's rather than a copy, what a reader should conclude, and what to do before filing a finding.
RENAME_RULE_PHRASES = (
    "A path is renamed as well as rewritten",
    "(friction item 141)",
    "bin/export-public.py keeps a second table, RENAMES",
    "read out of the exporter rather than",
    "absent from the public tree under the name a commit uses",
    "file a missing file as a finding",
)


def exported_renames(path=None):
    """The `RENAMES` table `bin/export-public.py` holds, or None when this tree has no exporter.

    Loaded rather than re-typed, so the expectation and the packet's rows come from the same place a
    reviewer reads the mapping from - otherwise the test only proves the test and the script agree,
    which is the shape friction item 12 filed. Same seam `bin/private-commits.py:export_rules()` and
    the packet's own `load_bin_module("export-public.py")` use; `PACKET_REPO` is the repository
    `bin/review-packet.sh` resolves its siblings from, so the two cannot drift apart.
    """
    path = path or os.path.join(PACKET_REPO, "bin", "export-public.py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location("export_public_renames_for_packet_shape", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return dict(getattr(module, "RENAMES", {}))


def published_block(script=None):
    """The lines `bin/review-packet.sh` writes into published.txt, read out of the script's own source.

    Every string literal of the `published` list the heredoc assigns, joined the way the script joins
    them - the literals on the left of a `"..." % value` count too, which is how the rows carrying a sha
    are written. Fails with the shape that moved when the script stops building the file this way, so a
    refactor says so instead of reporting an empty match.
    """
    text = script_text() if script is None else script
    match = PY_HEREDOC.search(text)
    if match is None:
        raise AssertionError("bin/review-packet.sh has no python heredoc, so nothing writes published.txt")
    heredoc = match.group(1)
    assignment = next((node for node in ast.parse(heredoc).body
                       if isinstance(node, ast.Assign)
                       and any(isinstance(t, ast.Name) and t.id == "published" for t in node.targets)),
                      None)
    if assignment is None:
        raise AssertionError("the packet's python block no longer assigns a `published` list")
    lines = [literal.value for literal in ast.walk(assignment.value)
             if isinstance(literal, ast.Constant) and isinstance(literal.value, str)]
    if not lines:
        raise AssertionError("the `published` list holds no string literals, so published.txt is empty")
    return "\n".join(lines)


def outline_sections(text):
    """structure.txt as {path: [rows]} - the sections the packet's own layout defines by `== path`."""
    sections, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            sections[current] = []
        elif current is not None and line.strip() and not line.startswith("#"):
            sections[current].append(line.rstrip())
    return sections


# The line bin/review-packet.sh writes under every `== path` section, naming the content it outlined
# (friction item 48). It is a comment, so `outline_sections` skips it and a section's rows stay its rows.
CONTENT_LINE = re.compile(r"^#\s+content: (.*)$")

# The summary line structure.txt opens with, which the script writes from the same dict it writes the
# labels from. Parsed as well (PR 91, finding 2): the docstring below promises the header's counts
# agree with the labels, and until now the header was compared against nothing.
HEADER_COUNTS = re.compile(r"^# (\d+) section\(s\) from the published head, (\d+) from the private "
                           r"checkout, (\d+) from neither$")


def header_counts(text):
    """The counts structure.txt states in its own header, in the shape `section_sources` produces."""
    for line in text.splitlines():
        match = HEADER_COUNTS.match(line)
        if match:
            return {"published": int(match.group(1)), "private_checkout": int(match.group(2)),
                    "unavailable": int(match.group(3))}
    return None


def content_label(label):
    """Split a `#   content:` label into (kind, sha) for the two labels that name a commit.

    The labels are prose, not `<kind> <sha>`: `private checkout <sha>` names a commit, and
    `absent from the published head and from the private checkout` names none. Splitting on the first
    space read the former as kind="private" with sha="checkout <sha>" (so it never matched) and the
    latter as kind="absent" (which is right by luck). Both call sites now agree on one parser.
    """
    if label.startswith("private checkout "):
        return "private", label.rsplit(" ", 1)[-1].strip()
    if label.startswith("published "):
        return "published", label.rsplit(" ", 1)[-1].strip()
    return (label.split(" ", 1)[0] if label else ""), ""


def section_sources(text):
    """structure.txt as {path: content label} - what each section was cut from, as the packet says it was.

    The label is the answer to friction item 48: PR 81's packet outlined the private tree for a pull
    request carrying the export's copies, and nothing in the file let a reader notice. Every section has
    to carry one, and the suites below check each against git instead of trusting the word.
    """
    found, current = {}, None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            found.setdefault(current, "")
        elif current is not None and not found[current]:
            match = CONTENT_LINE.match(line)
            if match:
                found[current] = match.group(1).strip()
    return found


def python_rows(path):
    """The (line, definition) pairs a .py file really contains at top level, read from the file."""
    with open(path, errors="replace") as handle:
        return python_rows_text(handle.read())


def python_rows_text(text):
    """The same rows for .py content held in a string - a git blob is a file too (friction item 48).

    This is the answer the packet promised to give - "where does this definition sit" - recomputed from
    the content instead of trusted from the packet's prose. The content has to be a parameter now that
    structure.txt is cut from the published blob and not only from a path in the checkout.
    """
    rows = []
    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            kind = type(node).__name__.replace("Def", "")
            rows.append((node.lineno, "%s %s" % (kind, node.name)))
        elif isinstance(node, ast.If):
            rows.append((node.lineno, "if %s:" % (ast.get_source_segment(text, node.test) or "")))
    return rows


def heredoc_function(name):
    """One `def` from the python heredoc inside bin/review-packet.sh, compiled so a test can call it.

    Re-implementing a rule here proves the test and the script agree, which is the shape friction item 12
    refuses; `python_rows_text` is that second copy, and it can only ever be as right as the test author.
    So the shell branch is checked against the function the build itself calls: the heredoc is parsed, its
    imports and top-level `def`s are compiled on their own (the code that writes the packet never runs),
    and the function is returned. `outline()` gaining a helper, a module-level constant or a rename is
    visible here as a missing name instead of as a silently untested branch.
    """
    match = PY_HEREDOC.search(script_text())
    if match is None:
        raise AssertionError("bin/review-packet.sh has no python heredoc, so there is no outline() to call")
    body = [node for node in ast.parse(match.group(1)).body
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef))]
    namespace = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), SCRIPT, "exec"), namespace)
    if name not in namespace:
        raise AssertionError("bin/review-packet.sh's python block defines no %s(); it defines: %s"
                             % (name, ", ".join(sorted(k for k in namespace if callable(k)))))
    return namespace[name]


SECTION_ROW = re.compile(r"\s*(\d+)\s+(.*)")


def parse_section_rows(rendered):
    """The (line, text) pairs a rendered structure.txt section carries; its sentinel rows carry none.

    One parser shared by `shell_rows_text` and `PacketShape`, so the two cannot read the same rendered
    section two ways: `(no functions)` and `(no top-level definitions)` match no row, which is what an
    empty section has to compare equal to.
    """
    return sorted({(int(match.group(1)), match.group(2).strip())
                   for row in rendered
                   for match in [SECTION_ROW.match(row)] if match})


def shell_rows_text(text, name="bin/shell.sh"):
    """The (line, text) pairs a .sh file's section has to carry: its header block, then its functions.

    The shell answer to `python_rows_text` (friction item 227), and the fix PR #205's stage 2 asked for.
    The first version restated the rule here with `line.strip()` where the script's own
    `shell_header_lines` uses `line.rstrip()`, so the two copies agreed only on the header lines the
    suite asserted - no asserted case, and neither `bin/review-packet.sh` nor `bin/publish-public.sh`,
    has an indented comment - and the `.strip()` both sides apply hid the difference from the live
    comparison. That is the second copy friction item 12 refuses, shipped by a release whose docstring
    said the shell half was held "by calling the script's own `outline()`". So this asks the script
    instead of restating it: the rows are whatever `heredoc_function("outline")` renders for `text`, and
    the only rule left in this file is how to read a rendered row (`SECTION_ROW`).
    """
    return parse_section_rows(heredoc_function("outline")(name, text))


class ScriptDocumented(unittest.TestCase):
    """The script's documentation, its --help, and its writes have to agree without a pull request."""

    def test_every_file_the_script_writes_is_documented(self):
        """A file added to the packet without telling the header is what hid structure.txt for two days."""
        text = script_text()
        missing = sorted(written_products(text) - documented_products(text))
        self.assertEqual([], missing, "written by the script but not in the header: %s" % ", ".join(missing))

    def test_the_header_advertisies_no_file_the_script_does_not_write(self):
        """The other direction: a stale entry is a promise a reviewer follows up on and finds nothing."""
        text = script_text()
        stale = sorted(documented_products(text) - written_products(text))
        self.assertEqual([], stale, "in the header but never written: %s" % ", ".join(stale))

    def test_the_products_the_script_declares_are_the_products_it_documents(self):
        """friction item 185: ten names in the header, ten in the skill - and the built packet had nine.

        The two tests above compare documents (and, since this change, the script's own `PRODUCTS` array)
        with each other; this one pins the array itself, because a product added to the header and not to
        the array - or dropped from the array while the header keeps promising it - is the same defect in
        the one place the script now consults to answer what it wrote.
        """
        text = script_text()
        declared, documented = declared_products(text), documented_products(text)
        self.assertEqual(11, len(declared),
                         "the script declares %d products: %s" % (len(declared), ", ".join(sorted(declared))))
        self.assertEqual([], sorted(declared - documented),
                         "declared by the script but not in the header: %s" % ", ".join(sorted(declared - documented)))
        self.assertEqual([], sorted(documented - declared),
                         "in the header but not declared: %s" % ", ".join(sorted(documented - declared)))

    def test_help_prints_the_whole_header(self):
        """--help printed a fixed line range, so the header grew past it and the usage line disappeared."""
        help_text = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True).stdout
        self.assertIn("review-packet.sh - assemble everything a reviewer needs", help_text)
        self.assertIn("Usage: review-packet.sh --pr", help_text)
        for name in sorted(documented_products(script_text())):
            self.assertIn(name, help_text, "--help does not mention %s" % name)


class SkillDocumented(unittest.TestCase):
    """The skill is the other published copy of the packet's contents (friction item 31).

    A session reads the skill before it reads the script, and for two releases the skill's Release
    review section listed four of the eight files the packet contains: the reviewer went and crawled
    the tree for `commits.json`, `files.json`, `structure.txt` and `published.txt`, which is exactly
    the exploration the review budget complains about. `ScriptDocumented` pins the script's own header;
    this class pins the skill against the same set of writes, and like it, needs no pull request.
    """

    def test_skill_lists_every_file_the_script_writes(self):
        """Every product of the script has to appear in the skill's packet block."""
        missing = sorted(written_products(script_text()) - documented_in_skill())
        self.assertEqual([], missing, "the script writes these and the skill never names them: %s"
                         % ", ".join(missing))

    def test_skill_advertises_no_file_the_script_does_not_write(self):
        """A name in the skill that the script stopped writing sends a reviewer to a missing file."""
        stale = sorted(documented_in_skill() - written_products(script_text()))
        self.assertEqual([], stale, "the skill names these and nothing writes them: %s"
                         % ", ".join(stale))

    def test_the_skill_block_is_parsed_as_a_packet_listing(self):
        """Guard the reader itself: an empty extraction would make the two checks above pass on nothing."""
        with open(SKILL) as handle:
            text = handle.read()
        self.assertTrue(fenced_blocks(text), "the skill has no fenced code blocks to read")
        self.assertIn("bin/review-packet.sh --pr N --out tmp/review-N", text,
                      "the skill no longer shows the command, so there is nothing to compare")
        self.assertTrue(documented_in_skill(text), "the packet block names no files at all")


class ShellScriptOutline(unittest.TestCase):
    """A .sh section is its header *and* its functions, checked by calling the script's own outline().

    friction item 227: PR #204's change to `bin/publish-public.sh` was four header lines and its test read
    them with `bash bin/publish-public.sh --help`, while `structure.txt` answered with function rows only
    - so both review stages opened the file with git anyway, the crawling friction items 2 and 31 say the
    packet exists to remove. The .py half of the outline has had a check since friction item 48; this is
    the shell half, and it is the check that would have failed before the fix.
    """

    SOURCE = ("#!/usr/bin/env bash\n"
              "# demo.sh - one script, two helpers.\n"
              "#\n"
              "# Files it runs\n"
              "# -------------\n"
              "#   bin/helper.sh   the other half.\n"
              "\n"
              "set -euo pipefail\n"
              "\n"
              "helper() {  # takes nothing\n"
              "  echo hi\n"
              "}\n"
              "\n"
              "main() {\n"
              "  helper\n"
              "}\n")
    ROWS = ["    1  #!/usr/bin/env bash",
            "    2  # demo.sh - one script, two helpers.",
            "    3  #",
            "    4  # Files it runs",
            "    5  # -------------",
            "    6  #   bin/helper.sh   the other half.",
            "   10  helper() {  # takes nothing",
            "   14  main() {"]

    def outline_of(self, content, name="bin/demo.sh"):
        """The rows `bin/review-packet.sh`'s own outline() gives for `content` as `name`."""
        return heredoc_function("outline")(name, content)

    def test_the_rows_of_a_shell_section_are_its_header_and_its_functions(self):
        """The whole section, line for line: six header rows, then the two functions.

        Before friction item 227 this content produced two rows (`helper() {` and `main() {`); the header -
        the half `bin/publish-public.sh --help` prints, and the half PR #204 changed - was invisible.
        """
        self.assertEqual(self.ROWS, self.outline_of(self.SOURCE))

    def test_a_shell_section_still_names_every_function(self):
        """The fix adds the header; it does not spend the functions the section used to carry alone."""
        rows = self.outline_of(self.SOURCE)
        for row in ("   10  helper() {  # takes nothing", "   14  main() {"):
            self.assertIn(row, rows, "the .sh section lost a function definition: %s" % row)

    def test_a_header_only_change_shows_up_in_the_outline(self):
        """The PR #204 case: one header word changes, no function does, and the section changes too.

        A section built from functions alone is byte-identical before and after a header edit, which is how
        a whole release can be reviewed from a packet that never mentions what the release changed.
        """
        edited = self.SOURCE.replace("# Files it runs", "# Files it runs, and what a copy has to carry")
        before, after = self.outline_of(self.SOURCE), self.outline_of(edited)
        self.assertNotEqual(before, after, "outline() cannot tell two versions of a script apart")
        self.assertIn("    4  # Files it runs, and what a copy has to carry", after)
        self.assertNotIn("    4  # Files it runs", after)

    def test_a_script_with_no_header_still_reports_its_code(self):
        """A script that documents nothing still gets its shebang and its functions, never a bare stub."""
        self.assertEqual(["    1  #!/usr/bin/env bash"], self.outline_of("#!/usr/bin/env bash\necho hi\n"))
        self.assertEqual(["    1  #!/bin/sh", "    2  # doc", "   11  run() {"],
                         self.outline_of("#!/bin/sh\n# doc\n\n\n\n\n\n\n\n\nrun() {\n}\n"))
        self.assertEqual(["(no functions)"], self.outline_of("echo hi\n"),
                         "a shell file with neither header nor function now says nothing at all")

    def test_the_documented_shape_of_a_shell_section_is_the_shape_the_code_writes(self):
        """Read the `structure.txt` entry the script documents and require it to describe a .sh section.

        `header_entry()` cuts one product's entry out of `bin/review-packet.sh`'s header with the same
        boundary `documented_products` uses, so the entry cannot be widened to satisfy the assertion. Two
        strings are the contract (friction item 31: the script's header and this file are one document):
        the word `header`, which is what the `.sh` branch of `outline()` emits since friction item 227,
        and that entry's number. Drop either and the header stops describing the section the code writes -
        the drift that let a .sh section answer a header change with eleven `foo() {` rows.
        """
        header = header_entry("structure.txt", script_text())
        self.assertIn("header", header, "structure.txt's header entry no longer says a .sh section "
                                       "carries the script's header (friction item 227)")
        self.assertIn("friction item 227", header,
                      "structure.txt's header entry no longer names the entry that asked for it")


class MetaJsonFields(unittest.TestCase):
    """What `meta.json` advertises and what it contains, in both directions (friction item 129).

    The review of PR 137 read `--help`, found "ahead/behind counts" in the meta.json entry, looked in the
    packet, and found neither key - so it could not tell whether the head sat on current main, filed the
    question CANNOT VERIFY, and measured it with git (`head^` equal to the recorded base). The header had
    described the fields in prose, which is the reason this went unfixed for as long as it did: prose is
    not comparable with a dict, so `ScriptDocumented` could diff the *file* names and miss everything
    inside one file. The entry now lists every key in backticks and this class diffs that list against
    the `summary` dict the script writes - both directions, so a key written silently and a key promised
    falsely both fail. Like `ScriptDocumented` it needs no pull request, so it runs on every gate.
    """

    def test_the_field_list_is_read_at_all(self):
        """Guard the reader: an empty extraction would turn both checks below into a pass on nothing."""
        self.assertTrue(documented_meta_fields(), "the header's meta.json entry names no field at all")
        self.assertTrue(written_meta_keys(), "the script's summary dict has no keys, so meta.json is empty")

    def test_every_field_the_header_advertises_the_writer_writes(self):
        """The defect in one assertion: `ahead` and `behind` were advertised and never written."""
        missing = sorted(documented_meta_fields() - written_meta_keys())
        self.assertEqual([], missing, "advertised for meta.json but not written: %s" % ", ".join(missing))

    def test_every_field_the_writer_writes_the_header_advertises(self):
        """The other direction: a key a reviewer never hears about is a key nobody thinks to ask for."""
        undocumented = sorted(written_meta_keys() - documented_meta_fields())
        self.assertEqual([], undocumented,
                         "written into meta.json but not in the header: %s" % ", ".join(undocumented))

    def test_the_two_fields_the_report_named_exist(self):
        """The complaint itself, pinned on its own: `ahead` and `behind`, the pair PR 137's reviewer wanted.

        The set comparisons above say two documents disagree; this says the numbers a reviewer came to
        the packet for are in it. It is checked separately because the pre-fix entry named them in prose
        ("ahead/behind counts"), and prose is only in the extracted set once an entry is written the way
        the fix writes it - so without this test the fix would have shipped with a suite that goes green
        against the very script that caused the report.
        """
        for field in ("ahead", "behind"):
            self.assertIn(field, written_meta_keys(),
                          "friction item 129: meta.json advertises %s and the writer emits neither" % field)
        self.assertIn("compare_error", written_meta_keys(),
                      "ahead and behind can be null when GitHub cannot be asked, and nothing would say why")

    def test_merged_at_is_the_merge_timestamp_the_pull_request_reports(self):
        """friction item 207 named this field: the packet carried `mergeable_state` and no `merged_at`.

        The set comparisons above catch a key the two documents disagree about, which is exactly how this
        one was caught - the header promised a field list and the writer had no merge date to put in it.
        This pins the *value*, the way `test_body_is_the_whole_pull_request_body_not_a_prefix_of_it` and
        `test_base_tip_is_the_number_the_builder_measured_not_a_second_copy_of_base` do: `merged_at` has to
        come from the payload's own `merged_at` through `bin/packet-freshness.py.stamp()`, the same route
        `pr_updated_at` takes, because a `merged_at` written from `updated_at` or from `generated_at`
        would satisfy the header and still not answer "did this pull request merge".
        """
        self.assertIn("merged_at", written_meta_keys(),
                      "friction item 207: meta.json is advertised with a merge field and the writer has none")
        self.assertEqual("2026-12-23T09:00:48Z",
                         FRESHNESS.stamp({"number": 189, "merged_at": "2026-12-23T09:00:48Z",
                                          "updated_at": "2026-12-23T09:00:50Z"})["merged_at"],
                         "meta.json's `merged_at` is not the pull request's own merge timestamp")
        self.assertIn("friction item 207", header_entry(META_ENTRY),
                      "the header names the field without naming the defect it answers")

    def test_body_is_the_whole_pull_request_body_not_a_prefix_of_it(self):
        """friction item 147: the writer kept `(meta.get("body") or "")[:2000]` and never said so.

        PR 150's body reached its packet as the first 2000 characters, ending mid-word at "Report mis".
        The header listed `body` with no cap and no test pinned the number, so a reviewer could not tell
        a truncated body from a short one. The set comparisons above cannot catch that shape - the key
        existed and was documented, only its value was cut - so this reads the value the dict literal
        holds, the same way `test_the_advertised_summary_is_the_object_written_to_meta_json` does.

        The call recorded here: drop the cap rather than document it. A documented cap still leaves the
        reader counting characters to learn whether the text in front of them was cut, and the honest
        version of that is a second key (`body_truncated`) - a wider interface than the report asks for,
        for a field GitHub already bounds at 65536 characters. What would change the call: something that
        reads meta.json and finds 64 KiB expensive. Then bring the cap back *with* the flag, in the header
        and here, not as a bare slice again.
        """
        self.assertEqual('meta.get("body") or ""', written_meta_field("body").strip(),
                         "friction item 147: meta.json's `body` is not the whole body - any slice, at any "
                         "length, makes a short body and a truncated one read the same")
        self.assertIn("in full", header_entry(META_ENTRY),
                      "the header no longer states that body is the whole body, which is the half of "
                      "friction item 147 a reader could not check")

    def test_base_tip_is_the_number_the_builder_measured_not_a_second_copy_of_base(self):
        """friction item 181: the check printed "main is now 12f72cbad621" and the packet kept no field for it.

        `bin/packet-freshness.py` computes the base tip and `render()` puts it inside one sentence - "the
        packet was built on 52f52a5feaf5, main is now 12f72cbad621" - and PR #166's meta.json carried
        `base`, `head` and nothing else, so the only claim that made the packet stale could not be checked
        from the packet: stage 2 measured main out of a clone parked at `6404dc5fb223`, which is neither
        the base nor the tip, and reported 555/556 changed files where the pull request has 556. The set
        comparisons above catch a key the two documents disagree about; this pins the *value*, the way
        `test_body_is_the_whole_pull_request_body_not_a_prefix_of_it` does, because a `base_tip` written as
        `meta["base"]["sha"]` or as `head_sha` would satisfy the header and still not be the tip.

        The call recorded here: the builder asks `fetch_base_tip()` itself - the same call `--check`
        answers with - rather than letting the shell hand it a number, and writes the empty string when the
        API cannot be asked rather than a guess. What would change the call: a build that ran the freshness
        check first could pass that answer down instead of asking twice, which is a wider interface than
        the report asks for and is recorded in the `Refresh:` paragraph instead.
        """
        self.assertIn("base_tip", written_meta_keys(),
                      "friction item 181: the verdict names a base tip that meta.json has no field for")
        self.assertEqual("base_tip", written_meta_field("base_tip").strip(),
                         "meta.json's `base_tip` is not the value the builder measured")
        self.assertIn('base_tip = freshness.fetch_base_tip(meta, token)[0] or ""', folded_shell(),
                      "the builder no longer measures the tip through bin/packet-freshness.py, so the "
                      "packet's field and the check's answer can be two different numbers - friction "
                      "item 12's rule: read the value that gets used, not one that happens to be nearby")

    def test_the_advertised_summary_is_the_object_written_to_meta_json(self):
        """friction item 12 again: read the dict that is written, not a dict that happens to exist."""
        text = script_text()
        self.assertIn('(out / "meta.json").write_text(json.dumps(summary, indent=2) + "\\n")', text,
                      "meta.json is not written from the `summary` the suite reads its fields from")

    def test_help_prints_every_field_a_caller_could_grep_for(self):
        """`--help` is the published interface, so the fields it promises have to be in what it prints.

        The report quoted the help text, not the file, so this checks the answer the reviewer actually
        read: the entry the previous test parsed out of the script has to appear, backticks and all, in
        the output of `--help` - which is the same block, printed by the `sed` the `--help` branch runs.
        """
        help_text = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True).stdout
        for field in sorted(documented_meta_fields()):
            self.assertIn("`%s`" % field, help_text,
                          "--help advertises meta.json without the field %s" % field)


# How a shell script spells the public-clone location: `${FLEET_FILTER_CLONE:-<default>}`.
CLONE_DECL = re.compile(r"FLEET_FILTER_CLONE:-([^}\"'\s]+)")


def declared_clone(script_path):
    """The default clone path a shell script resolves from $FLEET_FILTER_CLONE, or '' if it does not."""
    with open(script_path) as handle:
        match = CLONE_DECL.search(handle.read())
    return match.group(1) if match else ""


class PublicClonePath(unittest.TestCase):
    """The clone `published.txt` names has to be the clone the publisher keeps (friction item 4).

    Three scripts publish the public tree and each resolves it its own way: `bin/publish-if-drift.sh:16`
    uses `${FLEET_FILTER_CLONE:-$REPO/tmp/public-clone}`, `bin/release-cve.sh:41` hardcodes
    `${REPO}/tmp/public-clone`, and `docs/operations/RELEASE-LOOP.md:241` documents the variable. A
    packet that names a *fourth* path - or none, which is what it did - sends a reviewer to a directory
    nobody keeps current. This needs no pull request, so it runs on every gate.
    """

    def test_the_packet_resolves_the_clone_the_way_the_publisher_does(self):
        """Same variable, same default, or the packet points at a clone nobody writes to."""
        in_packet = declared_clone(SCRIPT)
        self.assertTrue(in_packet,
                        "bin/review-packet.sh resolves no public clone, so published.txt cannot name one")
        self.assertEqual(declared_clone(PUBLISH_IF_DRIFT), in_packet,
                         "review-packet.sh and publish-if-drift.sh resolve $FLEET_FILTER_CLONE differently")

    def test_the_packet_hands_the_clone_to_the_code_that_writes_published_txt(self):
        """The shell resolves it; the python that writes published.txt has to receive it."""
        with open(SCRIPT) as handle:
            text = handle.read()
        self.assertIn("PUBLIC_CLONE=\"$CLONE\"", text,
                      "the python block is not given $CLONE, so published.txt cannot print the path")
        self.assertIn('os.environ.get("PUBLIC_CLONE", "")', text,
                      "published.txt reads a clone path from somewhere other than the shell's $CLONE")


def worktree_fixture(pr_number):
    """A throwaway private checkout holding the real script, its `tmp/public-clone`, and a linked worktree.

    Returns `(root, worktree, clone, head)`; `head` is the public commit `refs/pull/<pr>/head` points at.

    The script has to be *tracked* for `git worktree add` to hand the new checkout a copy of it -
    `stub_repo_root` links it, and git stores a symlink as a symlink, so the worktree's
    `bin/review-packet.sh` resolves to the same script the primary checkout runs (the same way
    tests/unit/test_check_venv_guidance.py copies the real check.sh into its fixtures rather than
    grepping it). The clone sits at `<root>/tmp/public-clone`, which is where a real clone lives
    (.gitignore:16 ignores `tmp/`, so a worktree never has one of its own), and the worktree at
    `<root>/tmp/worktrees/CVE-2099-0001`, the layout bin/cve-worker.sh produces.
    """
    root = stub_repo_root(scratch())
    os.symlink(SCRIPT, os.path.join(root, "bin", "review-packet.sh"))
    subprocess.run(["git", "init", "-q", "-b", "main", root], capture_output=True, text=True, check=True)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "chore: seed a checkout that holds the packet builder")
    public = os.path.join(root, "public")
    head = make_repo(public, {"gateway/Cargo.toml": ('foo = "1.13.0"', "published: the bumped pins")})
    head = head["gateway/Cargo.toml"][0]
    git(public, "update-ref", "refs/pull/%d/head" % pr_number, head)
    clone = os.path.join(root, "tmp", "public-clone")
    subprocess.run(["git", "clone", "--quiet", public, clone], capture_output=True, text=True, check=True)
    worktree = os.path.join(root, "tmp", "worktrees", "CVE-2099-0001")
    git(root, "worktree", "add", "-q", "--detach", worktree)
    return root, worktree, clone, head


class CloneInAWorktreeCheckout(unittest.TestCase):
    """friction item 170: `$REPO/tmp/public-clone` is not the clone when `$REPO` is a linked worktree.

    `PublicClonePath` pins the expression; this class runs the script. That difference is the whole
    point, because the pinned expression is what carried the defect: `${FLEET_FILTER_CLONE:-
    $REPO/tmp/public-clone}` is right for a normal checkout and wrong for a linked one, since `tmp/` is
    gitignored (.gitignore:16) and so exists only in the main checkout - every path under it, the
    persistent public clone included. A lane running in `tmp/worktrees/CVE-x`, which is what friction
    item 169 forces on any gate that means to report on the branch instead of main, therefore resolved
    the clone to `<worktree>/tmp/public-clone`: a path that has never existed on this host. The build
    fell back to the private checkout and
    `tests/unit/test_review_packet.py::PacketShape::test_commits_txt_accounts_for_every_changed_path`
    failed with "the published head 59e04a47caf2 names no private commit" - the clone the packet named
    could not read the head it described - while every test in this file that reads the script instead
    of running it stayed green.

    Four cases, so the fix cannot be an overreach: the worktree with `$FLEET_FILTER_REPO` naming it
    (friction item 169's shape), the worktree with the variable unset and the script asking its own
    directory, the plain checkout (the answer must not move), and an explicit `$FLEET_FILTER_CLONE`
    pointing at a directory that is not a repository (a caller that spoke is not overruled).
    """

    PR_NUMBER = 170                        # the pull request this fixture publishes

    def setUp(self):
        """One throwaway checkout, its clone, and a worktree; removed afterwards."""
        import shutil
        self.root, self.worktree, self.clone, self.head = worktree_fixture(self.PR_NUMBER)
        self.addCleanup(shutil.rmtree, self.root, True)

    def run_from(self, script, out, **env_extra):
        """Run `script` for the fixture's pull request; return (status, stdout, stderr).

        `$FLEET_FILTER_REPO` is dropped unless the caller sets it, so the default is what the script
        derives from the file it is standing in, and `$FLEET_FILTER_CLONE` is dropped unless the caller
        sets it, so the default under test is reached rather than inherited from the gate's environment.
        """
        env = {key: value for key, value in os.environ.items()
               if key not in ("FLEET_FILTER_REPO", "FLEET_FILTER_CLONE")}
        env.update(env_extra)
        done = subprocess.run(["bash", script, "--pr", str(self.PR_NUMBER), "--out", out],
                              capture_output=True, text=True, timeout=120, env=env)
        return done.returncode, done.stdout, done.stderr

    def test_a_worktree_run_names_the_main_checkout_clone(self):
        """The defect in one assertion, for both ways a worktree becomes $REPO.

        `bin/review-packet.sh` reports the clone it refreshed on stdout before anything else, so the
        path it prints is the path it resolved - and the builder is the only reader that matters here,
        because structure.txt, published.txt and meta.json are all written from `$CLONE`.
        """
        for label, repo in (("FLEET_FILTER_REPO names the worktree", self.worktree), ("unset", None)):
            with self.subTest(repo=label):
                script = os.path.join(self.worktree, "bin", "review-packet.sh")
                status, out, err = self.run_from(script, os.path.join(self.root, "tmp", "wt-packet"),
                                                  **({"FLEET_FILTER_REPO": repo} if repo else {}))
                self.assertNotEqual(0, status,
                                    "a build whose token is the fixture stub authenticated anyway: %s%s"
                                    % (out.strip()[:200], err.strip()[:200]))
                self.assertIn("review-packet: refreshed %s: %s" % (self.clone, self.head), out,
                              "a build run in the worktree resolved a clone other than the repository's "
                              "own: %s%s" % (out.strip()[:400], err.strip()[:400]))
                self.assertNotIn(self.worktree, out,
                                 "the run still looked for a clone inside the worktree: %r" % out[:400])

    def test_the_plain_checkout_answer_did_not_move(self):
        """The fix may only correct a worktree; the primary checkout resolved the right path already.

        Without this case the fix could be "always use the main checkout", which would silently
        republish a second clone on any host that keeps a per-checkout export clone and would still
        leave `PublicClonePath`'s pinned expression untested at runtime.
        """
        status, out, err = self.run_from(os.path.join(self.root, "bin", "review-packet.sh"),
                                         os.path.join(self.root, "tmp", "main-packet"))
        self.assertNotEqual(0, status,
                            "a build whose token is the fixture stub authenticated anyway")
        self.assertIn("review-packet: refreshed %s: %s" % (self.clone, self.head), out,
                      "the primary checkout no longer resolves its own clone: %s%s"
                      % (out.strip()[:400], err.strip()[:400]))

    def test_a_clone_the_caller_named_is_never_overruled(self):
        """An explicit $FLEET_FILTER_CLONE is the caller speaking, even from a worktree and even when
        the named path is not a repository - the script reports that one and keeps the fallback answer
        rather than swapping in the main checkout's clone (the same precedence bin/commit-lint.py:104
        gives `--repo` over the tree it stands in).
        """
        named = os.path.join(self.root, "tmp", "worktrees", "CVE-2099-0001", "tmp", "public-clone")
        status, out, err = self.run_from(os.path.join(self.worktree, "bin", "review-packet.sh"),
                                         os.path.join(self.root, "tmp", "named-packet"),
                                         FLEET_FILTER_CLONE=named)
        self.assertIn("no git repository at %s" % named, err,
                      "an explicit $FLEET_FILTER_CLONE was replaced instead of reported: %s%s"
                      % (out.strip()[:400], err.strip()[:400]))
        self.assertNotEqual(0, status,
                            "a build whose token is the fixture stub authenticated anyway")


class PublishedHashRule(unittest.TestCase):
    """published.txt has to say what a hash of a published file means (friction item 119).

    The entry is a review of PR 129 that hashed the published copy of
    `tests/unit/test_export_policy.py`, got `1264f6a2d6ad`, and could not match it to the private blob
    at HEAD (`c01f7c74a0ec`) or to the exported commit `a437256` (`5c1ff9ae0510`). All three numbers
    were right and the reading was wrong: `bin/export-public.py` rewrites every body through `REWRITES`,
    so a published file is byte-identical to its private source only when its bytes match no rule - and
    the private HEAD had moved past the commit the export was cut from. The packet printed the three
    commands to run and not one word about what they return, which is the trap stage 2 exists for, paid
    for in a measurement of a file the packet already held.

    The fix is a sentence in the generated file, so the test is that sentence: it reads the list the
    script writes published.txt from (see `published_block`) rather than a comment that could say
    anything. Like `ScriptDocumented`, `SkillDocumented` and `PublicClonePath` it needs no pull request,
    so it runs on every gate instead of skipping in the cases where the defect survives (friction
    item 46); `PacketShape` checks the same phrases on a packet the script actually built.
    """

    def test_every_part_of_the_rule_is_in_the_file(self):
        """Each phrase on its own, because "mentions the export" is satisfied by a stray filename."""
        block = published_block()
        for phrase in REWRITE_RULE_PHRASES:
            self.assertIn(phrase, block,
                          "published.txt does not state the rule a published hash follows: %r" % phrase)

    def test_the_rule_is_the_one_handed_to_published_txt(self):
        """The friction-12 shape: a value the script builds and a value it writes are two things.

        `ScriptDocumented` compares documented names with written names; this pins that the list read
        above is the one handed to `published.txt`, so the rule cannot live in a second variable the
        writer never uses, and the file the rule lives in is still the file with the read commands.
        """
        text = script_text()
        self.assertIn('(out / "published.txt").write_text("\\n".join(published) + "\\n")', text,
                      "published.txt is not written from the `published` list the suite reads")
        self.assertIn("  git -C", published_block(),
                      "the file no longer carries the read commands the rule is attached to")

    def test_the_header_advertises_the_rule_it_writes(self):
        """`--help` prints the header, so the header has to promise what the file now delivers.

        The same rule friction item 31 filed - a documented description and a different file - applied
        to the new section: the file gained a rule and the header still described published.txt as the
        commands alone.
        """
        help_text = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True).stdout
        lines = help_text.splitlines()
        entry = next((index for index, line in enumerate(lines)
                      if line.strip().startswith("published.txt")), None)
        self.assertIsNotNone(entry, "--help no longer documents published.txt")
        block = "\n".join(lines[entry:entry + 6])
        self.assertTrue("rewrit" in block and "friction item 119" in block,
                        "the header describes published.txt without the rule it now writes: %r" % block)


class PublishedRenameRule(unittest.TestCase):
    """published.txt has to say paths get renamed too, and print the exporter's table (item 141).

    The entry is a review of PR 142. It took `gateway/policies/lab-web01.toml` out of a commit message,
    looked for that path in the published tree, found nothing, and filed a SUSPECTED finding that cost a
    full stage-2 pass - the export publishes the file as `gateway/policies/lab-web01.toml`, and
    published.txt had accounted for every private-vs-published difference as a body *rewrite* plus a
    policy re-render. With the rename table unmentioned, "the file is missing" was the only reading
    available to someone holding the packet, which is the same class of cost friction item 119 filed:
    a measurement the packet could have answered for free.

    The fix is prose plus rows in the generated file, so the test is that prose and those rows. It reads
    them out of the `published` list the script writes from (`published_block`, friction item 31's rule
    that a comment can say anything while the value the script writes is evidence) and checks the rows
    against the exporter's table through the same import the script uses, so neither the wording nor the
    mapping can quietly be a second copy - and, like `PublishedHashRule`, it needs no pull request, so it
    runs on every gate instead of skipping exactly when the defect survives (friction item 46).
    """

    def test_every_part_of_the_rename_rule_is_in_the_file(self):
        """Each phrase on its own, because "mentions the export" is satisfied by a stray filename."""
        block = published_block()
        for phrase in RENAME_RULE_PHRASES:
            self.assertIn(phrase, block,
                          "published.txt does not state the rule a published path follows: %r" % phrase)

    def test_the_rows_are_the_exporters_table_and_not_a_second_copy(self):
        """The rows come from `bin/export-public.py`, which is the only way this list stays true.

        Naming the table without its rows sends the reader to the exporter to ask the question this file
        exists to answer; typing the rows here makes a second copy, which is friction item 12's shape -
        the copy is what a reader trusts and the first thing to go stale. So the script is required to
        import the exporter (`load_bin_module`, the seam it already uses for `bin/packet-freshness.py`),
        bind the result to `renames`, and splice formatted pairs into the list published.txt is written
        from. What those pairs actually are is checked on a built packet in `PacketShape`, where the
        value and the table can be compared directly.
        """
        text = script_text()
        self.assertIn('load_bin_module("export-public.py")', text,
                      "the packet no longer asks bin/export-public.py what it renames, so the table it "
                      "prints is a copy written here (friction item 12)")
        self.assertIn("renames = rename_table()", text,
                      "published.txt's rename rows are no longer built from the exporter's table")
        block = published_block()
        self.assertIn("  %s -> %s", block,
                      "the rename rows are not `private path -> published path` pairs, so a reader "
                      "cannot look a path up")
        self.assertIn("  (none: no bin/export-public.py beside this script, so nothing is claimed about "
                      "renames)", block,
                      "with no exporter to read, the file claims a mapping instead of saying it has none")
        self.assertIn("  (none: bin/export-public.py is beside this script but yields no renames to "
                      "claim)", block,
                      "an exporter that is present but answers nothing now has its own line; without it "
                      "the file still asserts an absence it never checked (friction item 141)")

    def test_the_header_advertises_the_rename_rule(self):
        """`--help` prints the header, so the header has to promise the rename rule as well.

        The rule friction item 31 filed and `PublishedHashRule.test_the_header_advertises_the_rule_it_writes`
        applies to the rewrite half: a file that gains content the header does not mention is a document
        and a tool that disagree, and the reader follows the document.
        """
        entry = header_entry("published.txt")
        self.assertTrue(entry, "--help no longer documents published.txt")
        self.assertIn("friction item 119", entry,
                      "the header lost the rewrite rule while gaining the rename rule")
        self.assertTrue("renam" in entry and "friction item 141" in entry,
                        "the header describes published.txt without its rename table: %r" % entry)


class ExportedRewriteTable(unittest.TestCase):
    """The packet has to hold the export mapping as a product, not only as prose (friction item 218).

    PR #198's stage 1 hashed the published `with/policy.toml` (`46a0609e`) and `without/policy.toml`
    (`7c9178ed`), could not match either to the digests the pull request's own evidence cites
    (`fa0e844a`, `ced52e85`), filed "possible post-run alteration" and returned FAIL; the verifier then
    rebuilt the export's rewrite offline and reproduced the cited digests byte-exactly. `checksums.txt`
    (friction item 9) answers that question for version pins, and `published.txt` describes the rewrites
    (friction item 119) and prints the renames (friction item 141) - but a description cannot be applied
    to a private file to prove what its published bytes must be, so a reviewer holding the packet still
    had to go and run the exporter. The fix is an eleventh product, `rewrites.txt`.

    `tests/unit/test_export_rewrites.py` pins the generator that writes it, including the reconstruction
    the entry spent a second dispatch on. This class pins the builder's half, which no other suite
    covers: that `bin/review-packet.sh` fills the product it now declares by calling that script instead
    of pasting a table into the shell (friction item 12), that the header entry for the new file says
    where the table comes from, and that `published.txt` points at the file whose rules it describes.
    """

    def test_the_product_the_entry_named_is_filled_by_the_script_that_owns_the_answer(self):
        """The friction-12 shape for a shell product: a declared name plus the command that fills it.

        `ScriptDocumented` proves the name is declared and documented; a name in an array is still not a
        write - the shape friction item 45 filed when a script called a function whose result it never
        wrote. So the exact invocation is pinned, and with it the fact that the answer comes from
        `bin/export-rewrites.py` rather than from a list of patterns copied into the packet builder.
        """
        self.assertIn('python3 "$REPO/bin/export-rewrites.py" --packet "$dir" --repo "$REPO" \\\n'
                      '                      --out "$dir/rewrites.txt" 2>&1) || status=$?', script_text(),
                      "the packet no longer fills rewrites.txt by calling bin/export-rewrites.py - the "
                      "table it holds is a copy again (friction items 12 and 218)")
        self.assertIn("rewrites.txt", declared_products(),
                      "rewrites.txt is written but not declared, so a build cannot notice it is missing "
                      "(friction item 185)")

    def test_the_header_entry_says_which_commit_the_table_was_read_from(self):
        """The new entry has to name its source, the way every other product entry now does.

        Friction item 102's lesson applied to a table: the same packet that printed `the exported commit
        (HEAD)` was a packet whose numbers could not be traced to a source. `rewrites.txt` is derived from
        a repository, so the entry says so - the exporter, at the private commit the export was built from -
        and a reader can then tell "the rules moved" apart from "the packet was rebuilt from a newer tree".
        """
        entry = header_entry("rewrites.txt")
        self.assertTrue(entry, "--help does not document rewrites.txt")
        for phrase in ("bin/export-public.py", "REWRITES", "RENAMES", "friction item 218",
                       "bin/export-rewrites.py"):
            self.assertIn(phrase, entry,
                          "the rewrites.txt entry does not say where its table comes from: %r" % phrase)
        self.assertIn("private commit this packet's export was built from", entry,
                      "the entry claims a table without naming the commit it was read at: %r" % entry)

    def test_published_txt_points_at_the_file_whose_rules_it_describes(self):
        """Two documents, one answer: the prose names the table instead of competing with it.

        `published.txt` and `rewrites.txt` both state the rewrite rule - one in prose, one as rows - and
        the entry's own complaint was that the prose could not be applied. So `published.txt` now names the
        file rather than restating it, and this pins the pointer in the list the file is written from
        (`published_block`, friction item 31's rule that a comment can say anything while the value the
        script writes is evidence).
        """
        self.assertIn("The table itself is in `rewrites.txt` beside this file", published_block(),
                      "published.txt no longer points at the table it describes")
        self.assertIn("friction item 218", published_block(),
                      "the pointer lost the item it came from, so the next reader cannot ask why it exists")


class PrivateCommitRecord(unittest.TestCase):
    """bin/private-commits.py, the annotation `commits.txt` appends (friction item 34).

    The builder used to answer "which private commit is behind this release" with `git log -1 HEAD`, and
    PR 79 proved the answer wrong: one commit - a one-test fix - stood behind an eight-path export, so
    seven paths had no commit to read. That question cannot be asked of a throwaway packet, so this suite
    builds a throwaway *repository* with three known commits and asks the extractor about it: like
    `ScriptDocumented` and `SkillDocumented`, it needs no pull request, and it fails against the code it
    replaces instead of reporting green by running nothing.
    """

    # One commit per file, so every path has exactly one correct answer.
    SPECS = {"bin/alpha.py": ("feat: add the module", "The module body."),
             "bin/beta.sh": ("fix: repair the script", ""),
             "README.md": ("docs: add the readme", "")}

    @classmethod
    def setUpClass(cls):
        """Two throwaway repositories: a plain one, and one whose origin/main sits two commits behind."""
        cls.tmp = scratch()
        cls.repo = os.path.join(cls.tmp, "repo")
        cls.commits = make_repo(cls.repo, cls.SPECS)
        cls.behind = os.path.join(cls.tmp, "behind-origin")
        cls.behind_commits = make_repo(cls.behind, cls.SPECS)
        git(cls.behind, "update-ref", "refs/remotes/origin/main", cls.behind_commits["bin/alpha.py"][0])

    @classmethod
    def tearDownClass(cls):
        """Remove the throwaway repositories."""
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def paths_file(self, name, text):
        """Write a paths file into the scratch directory and return its path."""
        path = os.path.join(self.tmp, name)
        with open(path, "w") as handle:
            handle.write(text)
        return path

    def test_a_path_head_did_not_touch_still_gets_its_commit(self):
        """The defect in one assertion: HEAD alone was named, and the commit that changed the file was not.

        Asking about `bin/beta.sh` in a checkout whose HEAD is the readme commit used to name the readme
        commit alone - the tree that was archived, but not the change a reviewer is being asked to judge.
        It now names both: HEAD because it is the exported tree, and the commit that produced the path.
        """
        out = private_commits(self.repo, self.paths_file("one.txt", "bin/beta.sh\n"))
        self.assertEqual({self.commits["README.md"][1], self.commits["bin/beta.sh"][1]},
                         private_shas(out), "the annotation does not name the commit that changed bin/beta.sh")

    def test_files_json_and_a_plain_path_list_are_both_understood(self):
        """The packet holds files.json and files.txt; the annotation must read either, without a network."""
        entries = [{"filename": path, "additions": 1, "deletions": 0} for path in sorted(self.SPECS)
                   if path != "README.md"]
        as_json = self.paths_file("files.json", json.dumps(entries))
        self.assertEqual({self.commits["bin/alpha.py"][1], self.commits["bin/beta.sh"][1],
                          self.commits["README.md"][1]},
                         private_shas(private_commits(self.repo, as_json)),
                         "files.json in the packet's own shape does not resolve to those two commits plus HEAD")

    def test_the_author_the_subject_and_the_body_are_reproduced(self):
        """An annotation that names a sha without its message sends the reviewer back to git anyway."""
        full, short = self.commits["bin/alpha.py"]
        out = private_commits(self.repo, self.paths_file("one.txt", "bin/alpha.py\n"))
        self.assertIn("%s packet: feat: add the module" % short, out,
                      "the commit line is not the sha, author and subject git would print")
        self.assertIn("  The module body.", out, "the commit body is missing or not indented")
        self.assertEqual(full[:len(short)], short, "the fixture's short sha is not a prefix of its full sha")

    def test_a_path_with_no_history_here_is_said_not_hidden(self):
        """A published file with no private history (generated, renamed, excluded) has to be named as such."""
        out = private_commits(self.repo, self.paths_file("two.txt", "bin/alpha.py\nghost.txt\n"))
        self.assertIn("# no private commit for: ghost.txt", out,
                      "a path the checkout cannot account for went quiet instead of being reported")

    def test_every_commit_ahead_of_origin_main_is_named_too(self):
        """The range review-packet.sh printed by itself is kept: a branch commit excluded from the export
        still explains why the tree moved, so it stays in the annotation beside the path owners. `A..B`
        names what B has beyond A, so origin/main itself is not in the range - it is the base.
        """
        out = private_commits(self.behind, self.paths_file("one.txt", "README.md\n"),
                              head=self.behind_commits["README.md"][0])
        self.assertEqual({self.behind_commits["bin/beta.sh"][1], self.behind_commits["README.md"][1]},
                         private_shas(out), "origin/main..HEAD is no longer part of the annotation")

    def test_non_utf8_git_output_does_not_abort_the_annotation(self):
        """A binary blob in the exported paths must not crash the annotator on decode."""
        repo = os.path.join(self.tmp, "binary")
        os.makedirs(repo)
        subprocess.run(["git", "init", "-q", "-b", "main", repo], capture_output=True, text=True,
                       check=True)
        subprocess.run(["git", "-C", repo, "-c", "user.name=packet",
                        "-c", "user.email=packet@example.invalid", "add", "-A"], check=True)
        with open(os.path.join(repo, "blob.bin"), "wb") as handle:
            handle.write(b"header\xac\x00body\n")
        subprocess.run(["git", "-C", repo, "-c", "user.name=packet",
                        "-c", "user.email=packet@example.invalid", "add", "blob.bin"], check=True)
        subprocess.run(["git", "-C", repo, "-c", "user.name=packet",
                        "-c", "user.email=packet@example.invalid", "commit", "-q", "-m",
                        "test: add a binary blob"], check=True)
        out = private_commits(repo, self.paths_file("binary.txt", "blob.bin\n"))
        self.assertIn("test: add a binary blob", out)

    def test_head_is_read_as_head_not_as_the_checkout_default(self):
        """`git log -1 -- path` asks HEAD's history, so --head has to reach every query, not just the first.

        Asking about a past export is the case the extractor exists for: named `--head` two commits back,
        it must not answer with a commit that came after the export it is describing.
        """
        out = private_commits(self.repo, self.paths_file("one.txt", "bin/beta.sh\n"),
                              head=self.commits["bin/beta.sh"][0])
        self.assertEqual({self.commits["bin/beta.sh"][1]}, private_shas(out),
                         "--head was ignored while resolving paths, so the answer came from HEAD's history")


class PathOwnerRecord(unittest.TestCase):
    """A path is written by several commits; naming only its newest one loses their messages (127).

    PR #134 shipped the `.venv` block 8f21da3 added to `bin/cve-worker.sh` while `commits.txt` named
    only 39091fa, the newest commit for that path, because `git log -1 <head> -- path` was the whole
    per-path rule and 8f21da3 was already in `origin/main`, where the `origin/main..HEAD` half of the
    rule cannot reach it. The reviewer had the hunk and no message to read it against.

    The fixture is that shape in miniature: `bin/tool.sh` written by three commits (header, venv block,
    reworded header), and `bin/quiet.sh` whose newest commit only deleted a line, so it owns no line of
    the file blame would name. One test asks for a path whose content came from three commits, one asks
    for a path whose newest commit is a deletion, and one asks for the whole export at once. Each fails
    against the `git log -1` rule it replaces: the first two each name commits the old answer left out,
    in opposite directions, so the suite pins the union rather than either half of it.
    """

    # tool.sh is written by three commits so the file has three owners and one newest; quiet.sh is
    # written by two, and the second deletes a line, so it is a newest commit that owns no lines.
    TOOL_FIRST = "#!/bin/sh\n# the header, written by the first commit\n"
    TOOL_SECOND = "#!/bin/sh\n# the header, written by the first commit\n" \
                   "# the venv block, written by the second commit\nln -s /srv/repo/.venv .venv\n"
    TOOL_THIRD = "#!/bin/sh\n# the header, rewritten by the third commit\n" \
                 "# the venv block, written by the second commit\nln -s /srv/repo/.venv .venv\n"

    @classmethod
    def setUpClass(cls):
        """Five commits over two paths, the same content committed twice where a commit changes one file."""
        cls.tmp = scratch()
        cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(os.path.join(cls.repo, "bin"))
        git(cls.repo, "init", "-q", "-b", "main")
        cls.first = commit_paths(cls.repo, {"bin/tool.sh": cls.TOOL_FIRST,
                                           "bin/quiet.sh": "one\ntwo\nthree\n"},
                                "feat(tool): add the two scripts", "Both files, first content.")
        cls.second = commit_paths(cls.repo, {"bin/tool.sh": cls.TOOL_SECOND,
                                            "bin/quiet.sh": "one\ntwo\nthree\n"},
                                 "fix(tool): link the venv into a new worktree",
                                 "The block PR #134 shipped without a message naming it.")
        cls.third = commit_paths(cls.repo, {"bin/tool.sh": cls.TOOL_THIRD,
                                           "bin/quiet.sh": "one\ntwo\nthree\n"},
                                "fix(tool): reword the header",
                                "The newest commit for bin/tool.sh, and the only one the old rule named.")
        cls.fourth = commit_paths(cls.repo, {"bin/tool.sh": cls.TOOL_THIRD,
                                            "bin/quiet.sh": "one\ntwo\n"},
                                 "fix(quiet): drop a line", "A deletion: this commit owns no line.")
        cls.fifth = commit_paths(cls.repo, {"bin/tool.sh": cls.TOOL_THIRD,
                                           "bin/quiet.sh": "one\ntwo\n", "README.md": "the readme\n"},
                                "docs: add the readme", "The export every case below is cut from.")

    @classmethod
    def tearDownClass(cls):
        """Remove the throwaway repository."""
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def paths_file(self, name, text):
        """Write a paths file into the scratch directory and return its path."""
        path = os.path.join(self.tmp, name)
        with open(path, "w") as handle:
            handle.write(text)
        return path

    def test_a_path_written_by_several_commits_names_every_one_of_them(self):
        """The defect in one assertion: the newest commit was named and the hunk's author was not.

        Asking about `bin/tool.sh` as of the commit that last changed it used to answer with that commit
        alone, so the header line and the `.venv` block shipped with no message describing the commits
        that wrote them. The answer is now all three: blame names the two older owners, `git log -1`
        still names this one, and every one of them appears with its own subject.
        """
        out = private_commits(self.repo, self.paths_file("tool.txt", "bin/tool.sh\n"),
                              head=self.third[0])
        self.assertEqual({self.first[1], self.second[1], self.third[1]}, private_shas(out),
                         "bin/tool.sh's content came from three commits and the annotation named %s"
                         % ", ".join(sorted(private_shas(out))))
        self.assertIn("fix(tool): link the venv into a new worktree", out,
                      "the commit that wrote the venv block has no line a reviewer can read")
        self.assertEqual("", self.exclusion_free(out), "the annotation is not the plain commit list")

    @staticmethod
    def exclusion_free(text):
        """'' for a plain commit list; the only other line shape the annotator writes, reported if present.

        The fixture has no `bin/export-public.py` beside it, so it must not gain an exclusion note; a
        note is also not a commit line, so `private_shas` would not have noticed one appearing here.
        """
        return "\n".join(line for line in text.splitlines()
                         if line.startswith("#   excluded from the export"))

    def test_a_commit_that_only_deleted_lines_is_still_named(self):
        """Blame alone would swing the defect the other way; a deletion owns no lines to be attributed.

        `bin/quiet.sh`'s newest commit deleted a line and so owns none of the file, while the lines that
        remain belong to the commit that wrote them. Naming only the newest (the old rule) missed the
        writer; naming only the line owners (blame) would miss the deleter. The annotation is the union,
        so asking about quiet.sh as of the readme commit names the readme, the deletion and the writer.
        """
        out = private_commits(self.repo, self.paths_file("quiet.txt", "bin/quiet.sh\n"),
                              head=self.fifth[0])
        self.assertEqual({self.first[1], self.fourth[1], self.fifth[1]}, private_shas(out),
                         "quiet.sh's newest commit owns no line, and its lines belong to another "
                         "commit; the answer was %s" % ", ".join(sorted(private_shas(out))))

    def test_every_path_of_an_export_is_answered_and_nothing_is_reported_missing(self):
        """All three paths at once, the way the packet asks: every path resolves, none is a ghost.

        The per-path rules are exercised separately above; this is the call `bin/review-packet.sh`
        actually makes - one paths file, the whole export - and it pins that widening one path's answer
        did not lose another's: the footer that reports paths with no private history stays empty.
        """
        out = private_commits(self.repo, self.paths_file(
            "all.txt", "bin/tool.sh\nbin/quiet.sh\nREADME.md\n"), head=self.fifth[0])
        self.assertEqual({self.first[1], self.second[1], self.third[1], self.fourth[1], self.fifth[1]},
                         private_shas(out), "the whole export did not resolve to its five commits")
        self.assertNotIn("# no private commit for:", out,
                         "a path the checkout can account for was reported as having no history")


class ExportStampRecord(unittest.TestCase):
    """The packet must name the commit the export was cut from, not whatever HEAD happens to be (friction 102).

    The entry in full: PR 122's `commits.txt` headed itself `the exported commit (HEAD)` above a line for
    10bed8b9 - committed 16:55:50Z, 51 minutes after the pull request was pushed at 16:04:21Z - while the
    published tree's own stamp names 29d09d2a, the HEAD at export time. The reviewer spent its pass on the
    contradiction and the verifier had to `git cat-file` the private repository to settle it. The script
    supported `--head`; the caller never passed the pull request's own export stamp, so the annotation
    described the checkout and the packet contradicted itself. Friction item 101 made `structure.txt` read
    the *content* as published; this is the same fix on the git record.

    The fixture is that pull request in miniature: a private tree with a commit that was exported and a
    commit made after it, and a published clone whose `.published-tree` names the first. Every case runs
    the real script, and each one fails against the code it replaces (checked by running this class
    against the pre-fix `bin/private-commits.py`), so it cannot report green by testing a fixture.
    """

    @classmethod
    def setUpClass(cls):
        """Three private commits, an export cut from the middle one, and a clone that says so."""
        cls.tmp = scratch()
        cls.repo = os.path.join(cls.tmp, "private")
        cls.commits = make_repo(cls.repo, {"bin/alpha.py": ("feat: the module the export shipped",
                                                            "The module body."),
                                           "bin/beta.sh": ("fix: the change this pull request is", ""),
                                           "gamma.md": ("docs: a note written after the export was cut",
                                                        "")})
        # The export was cut from bin/beta.sh's commit and gamma.md came afterwards, so the live HEAD is
        # not the exported tree - the exact situation PR 122's packet printed as if it were.
        cls.exported = cls.commits["bin/beta.sh"][0]
        cls.head = cls.commits["gamma.md"][0]
        cls.paths = os.path.join(cls.tmp, "files.txt")
        with open(cls.paths, "w") as handle:
            handle.write("bin/alpha.py\nbin/beta.sh\ngamma.md\n")
        cls.clone, cls.stamp_head = cls.clone_stamping("public-clone", cls.exported)

    @classmethod
    def clone_stamping(cls, name, sha):
        """A throwaway published tree whose `.published-tree` names `sha`; returns (path, its head sha).

        `bin/export-public.py:698` writes this file in the same breath as the archive, so naming an
        unknown sha (or `(unknown)`) reproduces the two ways a stamp can fail to answer.
        """
        path = os.path.join(cls.tmp, name)
        os.makedirs(path, exist_ok=True)
        subprocess.run(["git", "init", "-q", "-b", "main", path], capture_output=True, text=True,
                       check=True)
        marker = ("This tree is the published export of 17-of-12/fleet-filter.\n"
                  "Private commit: %s\n"
                  "Files that are internal to the deployment are not present here; see"
                  " docs/PUBLISHING.md.\n" % sha)
        head, _ = commit_paths(path, {".published-tree": marker}, "published: the export")
        return path, head

    @classmethod
    def tearDownClass(cls):
        """Remove the throwaway repositories."""
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_the_export_stamp_answers_what_head_only_guessed(self):
        """The defect in one assertion: HEAD was named as the export, and the exported commit was not.

        Asking about the three paths the pull request carries has to answer with the two commits that were
        exported. Pre-fix the answer was `gamma.md`'s commit plus `bin/alpha.py`'s - the current HEAD
        stands in for the export - so the commit the pull request actually ships is the one missing.
        """
        out = private_commits(self.repo, self.paths, head=None, public_clone=self.clone,
                              published_head=self.stamp_head)
        self.assertEqual({self.commits["bin/alpha.py"][1], self.commits["bin/beta.sh"][1]},
                         private_shas(out),
                         "the annotation did not name the commit the export was actually built from")

    def test_the_header_names_a_sha_and_says_which_source_answered(self):
        """`the exported commit (HEAD)` hid the answer; the sha and the source that produced it replace it.

        The header printed the word HEAD where it meant a commit, so a reader could not tell which commit
        the annotation described without going to git - the cost friction item 31 counts every time the
        packet makes a reviewer ask. The resolution is now stated: the sha, and whether it came from
        `--head`, from the export's stamp, or from the checkout.
        """
        out = private_commits(self.repo, self.paths, head=None, public_clone=self.clone,
                              published_head=self.stamp_head)
        self.assertIn("# exported commit %s (stamped by %s at %s)" % (self.exported, self.clone,
                                                                     self.stamp_head), out,
                      "the header does not name the stamped commit and where it was read from: %r"
                      % out.splitlines()[:3])
        self.assertNotIn("(HEAD)", out, "the header still prints the word HEAD where it means a commit")

    def test_an_explicit_head_still_wins_and_the_disagreement_is_reported(self):
        """`--head` is the caller's word, so the stamp never overrides it - it reports instead.

        PR 122 cost a reviewer and a verifier a turn each deciding which of two shas the packet meant. A
        caller that names a commit out loud may know something the stamp does not, so the value stands and
        the contradiction moves to stderr instead of being settled by hand.
        """
        out, err = private_commits_run(["--repo", self.repo, "--paths-file", self.paths,
                                        "--head", self.head, "--public-clone", self.clone,
                                        "--published-head", self.stamp_head])
        self.assertIn("# exported commit %s (named with --head)" % self.head, out,
                      "an explicit --head stopped being the answer: %r" % out.splitlines()[:3])
        self.assertIn(self.exported, err,
                      "the stamp that disagrees is not named, so the packet still leaves two shas "
                      "unexplained: %r" % err.strip()[:300])
        self.assertIn("not the commit", err, "the disagreement is not reported as one: %r" % err[:300])

    def test_a_stamp_the_checkout_cannot_resolve_is_reported_and_head_is_used(self):
        """A stamp naming a commit this checkout lacks is a reported fallback, not a silent one.

        The export can be published from a tree this checkout no longer holds (a rebased branch, another
        fork). Aborting would cost the packet its whole git record, so the annotator says which sha it
        could not use and falls back to the answer it always gave.
        """
        clone, head = self.clone_stamping("unresolvable", "0" * 40)
        out, err = private_commits_run(["--repo", self.repo, "--paths-file", self.paths,
                                        "--public-clone", clone, "--published-head", head])
        self.assertIn("%s at %s stamps %s, which %s does not have"
                      % (clone, head, "0" * 40, self.repo), err,
                      "the unusable stamp went unreported: %r" % err.strip()[:300])
        self.assertIn("# exported commit %s (the checkout's HEAD)" % self.head, out,
                      "the fallback is not named as a fallback: %r" % out.splitlines()[:3])

    def test_a_marker_that_names_no_commit_is_reported_and_head_is_used(self):
        """`Private commit: (unknown)` - what the exporter writes when git could not answer - is a no."""
        clone, head = self.clone_stamping("unknown-stamp", "(unknown)")
        out, err = private_commits_run(["--repo", self.repo, "--paths-file", self.paths,
                                        "--public-clone", clone, "--published-head", head])
        self.assertIn("no .published-tree at %s at %s names a commit; falling back to HEAD"
                      % (clone, head), err, "the unreadable stamp went unreported: %r" % err.strip()[:300])
        self.assertIn("# exported commit %s (the checkout's HEAD)" % self.head, out)

    def test_the_packet_hands_the_export_record_to_the_annotator(self):
        """The caller is the other half of the entry: the flags belong on the command, not in a comment.

        `bin/private-commits.py` has supported `--head` since friction item 34 and the builder never used
        it, which is why an assertion on the folded command line is the test - a comment describing the
        flag, or a helper that supports it, would both still let the packet name the wrong commit.
        """
        folded = folded_shell()
        self.assertIn('if ! python3 "$REPO/bin/private-commits.py" --repo "$REPO"'
                      ' --paths-file "$OUT/files.json" --public-clone "$CLONE"'
                      ' --published-head "$published_head" >>"$OUT/commits.txt"; then', folded,
                      "the script does not pass the export record to the annotator: %r"
                      % [line for line in folded.splitlines() if "private-commits.py" in line])
        self.assertIn('published_head=$(python3 -c \'import json,sys;'
                      ' print(json.load(open(sys.argv[1]))["head_sha"])\' "$OUT/meta.json"'
                      ' 2>/dev/null) || :', folded,
                      "the published head handed over is not read from the packet's own meta.json stamp")


class ExcludedPathsMarked(unittest.TestCase):
    """A named commit whose paths the export does not publish has to say so (friction item 40).

    PR 80's `commits.txt` named private commit 57b93b2 - `bin/publish-review.py` and its tests, every one
    of them excluded from the export by `bin/export-public.py` - and said nothing about it, so the only
    reading available to a reviewer was that the change had been dropped on the way out. The annotation now
    asks the exporter's own `published_name()` and prints what it answers, rather than restating an
    exclusion list here (the same reason `tests/unit/test_export_policy.py` pins that predicate: a second
    copy of the list is the defect friction item 12 recorded).

    Like the suites around it, this one needs no pull request. It builds a throwaway repository, points the
    script at this checkout's exporter with `--export-public`, and so cannot report green by running
    nothing - the failure mode friction item 46 was about.
    """

    @classmethod
    def setUpClass(cls):
        """Two commits: one that mixes a published, an excluded and a kept path, and one all published."""
        if not os.path.isfile(EXPORT_PUBLIC):
            raise unittest.SkipTest("bin/export-public.py is not in this tree, so nothing here can say "
                                    "what the export publishes")
        cls.tmp = scratch()
        cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(os.path.join(cls.repo, "bin"))
        subprocess.run(["git", "init", "-q", "-b", "main", cls.repo], capture_output=True, text=True,
                       check=True)
        # `bin/check.sh` is published, `bin/publish-review.py` is excluded, and `data/lab/sessions/x.json`
        # sits under the excluded `data` root but is kept by KEPT - the case a prefix match gets wrong.
        cls.mixed = commit_paths(cls.repo, {"bin/check.sh": "published", "bin/publish-review.py": "excluded",
                                            "data/lab/sessions/x.json": "kept"},
                                 "feat: one published path, one excluded, one kept", "The mixed body.")
        cls.clean = commit_paths(cls.repo, {"bin/review-packet.sh": "published"},
                                 "feat: a path the export publishes")
        cls.paths = os.path.join(cls.tmp, "files.txt")
        with open(cls.paths, "w") as handle:
            handle.write("bin/check.sh\nbin/publish-review.py\ndata/lab/sessions/x.json\n"
                         "bin/review-packet.sh\n")
        cls.out = private_commits(cls.repo, cls.paths, export_public=EXPORT_PUBLIC)

    @classmethod
    def tearDownClass(cls):
        """Remove the throwaway repository."""
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_the_excluded_path_is_named_and_the_published_ones_are_not(self):
        """The defect in one assertion: the annotation named the commit but not the reason its files are
        nowhere in the pull request, which reads as a lost change."""
        note = exclusion_note(self.out, self.mixed[1])
        self.assertTrue(note, "the commit that changed bin/publish-review.py carries no exclusion note")
        self.assertIn("bin/publish-review.py", note, "the excluded path is not named in its own note")
        self.assertIn("(1 of 3 paths)", note,
                      "the note does not say how many of the commit's paths were excluded")
        self.assertNotIn("bin/check.sh", note, "a published path is reported as excluded")
        self.assertNotIn("data/lab/sessions", note,
                         "a path KEPT inside the excluded `data` root is reported as excluded")
        self.assertIn("bin/export-public.py", note,
                      "the note does not name where the claim comes from, so it reads as an opinion")
        self.assertIsNone(COMMIT_LINE.match(note),
                          "a note shaped like a commit line would be counted as another sha")

    def test_a_commit_the_export_publishes_in_full_carries_no_note(self):
        """Marking everything would tell a reviewer nothing; only a commit with hidden paths gets a note."""
        self.assertEqual("", exclusion_note(self.out, self.clean[1]),
                         "a commit whose paths are all published was given an exclusion note")

    def test_the_header_announces_the_marker_it_writes(self):
        """The rule belongs on the same lines a reader reads before the commits, as the other rules are."""
        self.assertIn("# a commit whose paths the export does not publish says so on the line beneath it.",
                      self.out)

    def test_no_export_rules_means_no_claim(self):
        """With nothing to ask, the annotation stays silent about exclusions but keeps naming commits.

        The fallback matters in the public tree, where `bin/export-public.py` is not published: guessing
        there would put a wrong "excluded" next to a commit whose files are perfectly readable.
        """
        without = private_commits(self.repo, self.paths)
        self.assertNotIn("excluded from the export", without,
                         "the annotation made an exclusion claim with no exporter to ask")
        self.assertEqual({self.mixed[1], self.clean[1]}, private_shas(without),
                         "asking about exclusions changed which commits get named")


# The bin/ modules a throwaway root has to *contain* for the script to run as itself: `--check` runs
# `packet-freshness.py`, the builder calls `private-commits.py` and `diff-index.py`, published.txt's
# rename rows come from `export-public.py` (friction item 141), and the reuse path fills products with
# `packet-tests.py` and `upstream-checksums.py` (friction item 185) - a fixture whose root lacks them can
# only ever report a product missing, which is the defect rather than a reason to skip checking it.
# Linked rather than copied, so the test runs the same code a review runs and cannot pass by testing a
# fixture that only exists in the test.
LINKED_MODULES = ("packet-freshness.py", "private-commits.py", "diff-index.py", "export-public.py",
                  "packet-tests.py", "upstream-checksums.py", "export-rewrites.py")


def stub_repo_root(root, diff_body="stub diff\n"):
    """A throwaway $FLEET_FILTER_REPO whose bin/ lets the real script run without a pull request.

    `bin/review-packet.sh:35` resolves everything - the freshness module, the annotator, the diff, the
    token - from `$FLEET_FILTER_REPO` before it falls back to its own directory, so that variable is the
    seam: link the modules the script imports, stub the two calls that would otherwise reach GitHub
    (`bin/publish-review.py --show-diff` and `bin/github-token.py`), and the script under test can be run
    as itself on a fixture instead of on whatever pull request happens to be open.
    """
    os.makedirs(os.path.join(root, "bin"), exist_ok=True)
    for module in LINKED_MODULES:
        os.symlink(os.path.join(ROOT, "bin", module), os.path.join(root, "bin", module))
    with open(os.path.join(root, "bin", "publish-review.py"), "w") as handle:
        handle.write("#!/usr/bin/env python3\n# Stub for bin/publish-review.py: writes the fixture diff.\n"
                     "import sys\nsys.stdout.write(%r)\n" % diff_body)
    with open(os.path.join(root, "bin", "github-token.py"), "w") as handle:
        handle.write("#!/usr/bin/env python3\n# Stub for bin/github-token.py: a token that is not one.\n"
                     "print('faketoken')\n")
    for stub in ("publish-review.py", "github-token.py"):
        os.chmod(os.path.join(root, "bin", stub), 0o755)
    # A tests/ tree, because `bin/packet-tests.py` - which the reuse path now runs (friction item 185) -
    # answers from `$repo/tests` and exits 2 with nothing written when there is none. One stub file naming
    # `bin/thing.py` is enough to make the answer real for the packets the fixtures here describe, and it
    # costs a reuse run a tenth of a second to measure.
    os.makedirs(os.path.join(root, "tests", "unit"), exist_ok=True)
    with open(os.path.join(root, "tests", "unit", "test_stub.py"), "w") as handle:
        handle.write("# Stub test file for bin/thing.py (friction item 185).\n"
                     "import unittest\n\n\nclass Stub(unittest.TestCase):\n"
                     "    def test_stub(self):\n        self.assertTrue(True)\n")
    return root


def write_packet(packet_dir, meta, extra=None):
    """Create a packet directory holding `meta` as its meta.json plus any `extra` files; return it.

    `extra` exists because a packet is more than its stamp: the reuse rule refuses a directory whose
    diff.patch is missing, and a fixture that only ever writes meta.json cannot tell "reused" from
    "rebuilt into a directory that happens to hold the stamp".
    """
    os.makedirs(packet_dir, exist_ok=True)
    with open(os.path.join(packet_dir, "meta.json"), "w") as handle:
        json.dump(meta, handle, indent=2)
    for name, text in sorted((extra or {}).items()):
        with open(os.path.join(packet_dir, name), "w") as handle:
            handle.write(text)
    return packet_dir


def write_pull(path, pull):
    """Write a saved pull request payload for `--pull`, and return its path."""
    with open(path, "w") as handle:
        json.dump(pull, handle, indent=2)
    return path


# The rest of a packet's products, for a fixture that has to be a whole packet rather than the two files
# the reuse rule used to look at (friction item 185). The names come from the script's own declaration, so
# a fixture cannot be complete by the test's definition and incomplete by the script's.
def packet_products(paths=("bin/thing.py",), omit=()):
    """Every documented product except meta.json, as the content a fixture would have written."""
    content = {
        "diff.patch": "the diff this packet was built from\n",
        "commits.txt": "stub commits\n",
        "commits.json": "[]\n",
        "files.txt": "".join("M %s\n" % name for name in paths),
        "files.json": json.dumps([{"filename": name, "status": "modified",
                                    "additions": 1, "deletions": 0} for name in paths], indent=2) + "\n",
        "structure.txt": "stub structure\n",
        "published.txt": "stub published\n",
        "checksums.txt": "stub checksums\n",
        "tests.txt": "stub tests\n",
    }
    return {name: text for name, text in sorted(content.items()) if name not in set(omit)}


# The line in a packet's diff.patch that carries the hash of the patch under it (friction item 80). The
# lines above it are prose the reviewer reads; this one is the machine-readable half, and it is what lets
# a test - or a reviewer - check the file against the command it names without re-running that command.
DIFF_SHA_LINE = re.compile(r"^# sha256 of everything below this line: ([0-9a-f]{64})$")

# The line `bin/review-packet.sh` writes over the patch to state what it did to the object names
# (friction item 123), and the counts it claims. Pinned as a shape so rewording the line fails a test
# instead of quietly dropping the claim - the same rule that makes `diff.patch` state its own hash.
INDEX_CLAIM = re.compile(r"^# index lines: (?:(?P<full>\d+)/(?P<total>\d+) object names spelled in full"
                         r"(?:, (?P<left>\d+) left as written)?|no index lines in this patch)"
                         r"(?: \((?P<where>.*)\))? \(friction item 123\)$")


def packet_diff(path):
    """A packet's diff.patch as (header, body, recorded_sha); ('', text, '') if it has no header.

    friction item 80 put a provenance header over the patch, so a test that wants the *content* has to ask
    for the body: comparing the whole file against a generator's output would compare a header plus those
    bytes, which is how the packet's diff drifted from the diff it claimed. The split is the hash line and
    not a line count, so the header can be reworded without breaking the contract, and the body's bytes are
    kept exactly - trailing newline included, because one newline too many is the defect.
    """
    with open(path) as handle:
        lines = handle.read().split("\n")
    for index, line in enumerate(lines):
        match = DIFF_SHA_LINE.match(line)
        if match:
            return "\n".join(lines[:index]), "\n".join(lines[index + 1:]), match.group(1)
    return "", "\n".join(lines), ""


def run_script(root, *args, **env_extra):
    """Run `root/bin/review-packet.sh` with $FLEET_FILTER_REPO=root; return (status, stdout, stderr).

    `FLEET_FILTER_REPO` is the seam the script has for the checkout (see `stub_repo_root`) and
    `FLEET_FILTER_CLONE` is the one it has for the public clone (`bin/review-packet.sh:57`), so both are
    settable here rather than rebuilt per case - the same reason the script itself builds one `question`
    array instead of two.
    """
    done = subprocess.run(["bash", os.path.join(root, "bin", "review-packet.sh"), *args],
                          capture_output=True, text=True, timeout=120,
                          env=dict(os.environ, FLEET_FILTER_REPO=root, **env_extra))
    return done.returncode, done.stdout, done.stderr


class CachedPacketReuse(unittest.TestCase):
    """What the script does with a packet that is already sitting in --out (friction item 64).

    The skill's rule was "reuse tmp/review-N if it exists"; this file's own `PacketShape.tearDownClass`
    deletes a scratch packet for the opposite reason, because "a stale one reads as a packet for whatever
    pull request is next". Both cannot be right, and the cost of the wrong one is measured: PR 83's stage
    1 reviewed head `4f11164dfd23` (285 files) after the pull request had been recut to `044b588` (1
    file), and stage 3 built a second packet to find the diff it was supposed to review.

    `bin/review-packet.sh` now makes that call itself, in the one command every caller already runs: the
    packet in `--out` is asked (through `bin/packet-freshness.py`, the module `--check` runs) whether it
    still describes `--pr`, and a packet that cannot answer FRESH is rebuilt. The conservative half is
    that "unknown" rebuilds too - a packet with no stamp, or one written for another pull request, is not
    the packet this build is for, and rebuilding is what the script did before any reuse rule existed.
    The one exception is `STALE_BASE` (friction item 166): the stamp describes the head and only the base
    moved, so the packet and its diff are exactly what `bin/recut-pr.py` will move onto current main, and
    rebuilding them refreshes nothing - the class reasserts that the build reuses it and the `--check` for
    the same pair still exits 3. The second exception is `MERGED` (friction item 207): a pull request that
    has merged is neither rebuilt nor re-cut, and the class pins the line the build prints for it and the 0
    that `--check` answers with.

    Every case runs the real script inside a throwaway repository root (see `stub_repo_root`), so none of
    them needs a pull request and none can report green by running nothing (friction item 46).
    """

    # The pair the friction entry names: the head the cached packet holds, and the head the pull request
    # was recut to. Both full length, because `bin/packet-freshness.py` refuses anything under seven
    # characters as not-a-sha (tests/unit/test_packet_freshness.py::ShaComparison).
    CACHED_HEAD = "4f11164" + "0" * 33
    LIVE_HEAD = "044b588" + "0" * 33

    @classmethod
    def setUpClass(cls):
        """One throwaway repository root, shared by the cases: the script and its modules are linked in."""
        cls.root = stub_repo_root(scratch())
        cls.script = os.path.join(cls.root, "bin", "review-packet.sh")
        os.symlink(SCRIPT, cls.script)

    @classmethod
    def tearDownClass(cls):
        """Remove the throwaway root, following the rule this suite applies to its own packets."""
        import shutil
        shutil.rmtree(cls.root, ignore_errors=True)

    def build(self, pr, packet_dir, pull_path=None, check=False):
        """Run the real script against the throwaway root and return (exit status, stdout, stderr).

        `--pull` is how the freshness question gets answered without the network, and `check=True` runs
        the `--check` path, which writes nothing and whose exit status *is* the answer.
        """
        command = ["bash", self.script, "--pr", str(pr), "--out", packet_dir]
        if check:
            command.append("--check")
        if pull_path:
            command += ["--pull", pull_path]
        env = dict(os.environ, FLEET_FILTER_REPO=self.root)
        done = subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)
        return done.returncode, done.stdout, done.stderr

    def read(self, packet_dir, name):
        """One file from a packet directory."""
        with open(os.path.join(packet_dir, name)) as handle:
            return handle.read()

    def read_diff(self, packet_dir):
        """The patch in `packet_dir`/diff.patch, provenance header removed (see `packet_diff`).

        A rebuilt packet carries the header friction item 80 added, so the fixture's diff lives below it;
        the header itself is `DiffPatchProvenance`'s subject, not this suite's.
        """
        return packet_diff(os.path.join(packet_dir, "diff.patch"))[1]

    def live_pull(self, number=83):
        """The pull request payload GitHub answers for the recut PR 83, in the shape `--pull` takes."""
        return {"number": number,
                "title": "Publish drift: 1 path(s) behind the private tree",
                "head": {"ref": "release/drift-20261204", "sha": self.LIVE_HEAD},
                "base": {"sha": "a243b3fa74b4" + "1" * 28},
                "updated_at": "2026-12-06T18:00:00Z", "changed_files": 1, "commits": 1}

    def merged_pull(self):
        """PR #189 as GitHub answers `GET /pulls/189` - closed and merged (friction item 207).

        The real payload again: merged at 2026-12-23T09:00:48Z as `8c82f1f4c7e3...`, base
        `d05e2f0a5264`, head `d7120ef947e6`. Its `mergeable_state` is `unknown`, so the only reason the
        check had for answering was the base - which is the point of the entry, and the reason the fixture
        cannot just be `live_pull()` with `merged` bolted on.
        """
        return {"number": 189,
                "title": "Publish drift: 7 path(s) behind the private tree",
                "state": "closed",
                "head": {"ref": "release/drift-20261223", "sha": "d7120ef947e6df5d4ac0fdeaaaf53b47df5ac124"},
                "base": {"ref": "main", "sha": "d05e2f0a52648519f451cf99374344f5857ffd60"},
                "updated_at": "2026-12-23T09:00:50Z", "changed_files": 150, "commits": 2,
                "mergeable_state": "unknown", "merged": True,
                "merged_at": "2026-12-23T09:00:48Z",
                "merge_commit_sha": "8c82f1f4c7e3567b5a639cc6d5d787b2495adac7"}

    def packet_meta(self, pull, head=None, changed_files=None, base=None):
        """The summary meta.json `bin/review-packet.sh` would have written for `pull`, or for an older head.

        Built with `bin/packet-freshness.py.stamp()` rather than written by hand, the same way
        `test_packet_freshness.py` builds one: a fixture that drifts from what the builder writes would
        test a shape no packet has. `head_sha` follows `head`, because that is what `stamp()` does and
        what `recorded()` reads first - a fixture that set the twelve-character field alone would be a
        packet the script never writes. `base` overrides the recorded base for the cases where the base
        branch moved and the head did not (friction item 166).
        """
        recorded_head = (head or pull["head"]["sha"])[:40]
        meta = dict(FRESHNESS.stamp(pull, "2026-12-06T18:30:00Z"))
        meta.update({"number": pull["number"], "title": pull["title"],
                     "base": (base or pull["base"]["sha"])[:12], "head": recorded_head[:12],
                     "head_sha": recorded_head})
        if changed_files is not None:
            meta["changed_files"] = changed_files
        return meta

    def test_the_published_help_states_the_reuse_rule(self):
        """The rule has to be in the header `--help` prints, not only in the code that implements it.

        friction item 31 and friction item 2 were both documents the running tool contradicted, and the
        fix both times was to publish the rule from the script itself. The reuse rule is the same kind of
        promise: a reviewer who runs `--help` has to be told their cached packet may be the wrong one.
        """
        help_text = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True).stdout
        self.assertIn("Reuse:", help_text,
                      "the header documents the products and the usage but not when a packet may be reused")
        self.assertIn("friction item 64", help_text,
                      "the reuse rule does not name the defect it guards, so it reads as a preference")
        self.assertIn("--pull", help_text,
                      "the offline answer the tests run on is not documented in the usage block")

    def test_a_packet_that_still_matches_is_reused_and_nothing_is_rebuilt(self):
        """The half of the rule that saves work, asserted by the absence of a rebuild.

        The stub root's `bin/publish-review.py` writes a fixture diff on every build, so "nothing was
        rebuilt" is checkable: the run exits 0, says it is reusing, and both files that were on disk -
        the stamp *and* the diff - are byte for byte what this fixture wrote. The diff is what proves the
        build did not run: a rebuild would have replaced it with the stub's own text.
        """
        pull = self.live_pull()
        pull_path = write_pull(os.path.join(self.root, "pull-83.json"), pull)
        packet = write_packet(os.path.join(self.root, "tmp", "review-83"), self.packet_meta(pull),
                              extra={"diff.patch": "the diff this packet was built from\n"})
        before = self.read(packet, "meta.json")
        status, out, err = self.build(83, packet, pull_path)
        self.assertEqual(0, status, "reusing a current packet failed: %s" % err[-300:])
        self.assertIn("reusing", out.lower(),
                      "a current packet was accepted without saying so: %r" % out.strip())
        self.assertEqual("the diff this packet was built from\n", self.read(packet, "diff.patch"),
                         "the build ran anyway; a current packet has to be reused, not rebuilt")
        self.assertEqual(before, self.read(packet, "meta.json"),
                         "meta.json changed even though the packet was reported as reused")

    def test_a_fresh_packet_without_a_diff_is_rebuilt_not_reused(self):
        """FRESH describes the stamp, not the packet: a stamped directory with no diff.patch is not reviewable.

        meta.json is the last product a build writes, so a run killed after the stamp leaves exactly this
        shape - the right pull request, the right head, nothing to review - and `--check` still answers
        FRESH on it. The same lesson friction item 35 recorded for a fix that ran only its own new test:
        a check passes for the wrong reason when it reads one file and vouches for seven.
        """
        pull = self.live_pull()
        pull_path = write_pull(os.path.join(self.root, "bare-83.json"), pull)
        packet = write_packet(os.path.join(self.root, "tmp", "review-83-bare"),
                              self.packet_meta(pull))          # stamped, and nothing else
        status, out, err = self.build(83, packet, pull_path)
        self.assertNotIn("reusing", out.lower(),
                         "a packet with no diff was reused anyway: %r" % out.strip())
        self.assertIn("diff.patch is missing or empty", err,
                      "the rebuild did not name the product it is missing: %r" % err.strip()[:400])
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertEqual("stub diff\n", self.read_diff(packet),
                         "it said rebuilding and then did not build: the diff is not the fixture's")

    def test_a_packet_behind_the_head_is_rebuilt_and_every_difference_is_named(self):
        """The defect in one assertion: PR 83's cached packet was reviewed instead of being rebuilt.

        The script has to name the commit it is replacing and the one it is building for - the reasons
        `--check` gives - and then start the build, which is visible here as the stub diff appearing. That
        build cannot finish in a throwaway root (its API call gets `Bad credentials` from the stub token,
        which is the honest answer for a token that is not one), so this case asserts the decision and the
        artifact it produced; the green-exit half of a real build is `PacketShape`'s job.
        """
        pull = self.live_pull()
        pull_path = write_pull(os.path.join(self.root, "live-83.json"), pull)
        packet = write_packet(os.path.join(self.root, "tmp", "review-83-stale"),
                              self.packet_meta(pull, head=self.CACHED_HEAD, changed_files=285))
        status, _, err = self.build(83, packet, pull_path)
        self.assertIn("rebuilding", err.lower(),
                      "a superseded packet was not reported as rebuilding: %r" % err.strip()[:400])
        self.assertIn("head moved: the packet holds 4f1116400000, pull request #83 is now at 044b58800000",
                      err, "the rebuild does not name the way it differs: %r" % err.strip()[:400])
        self.assertEqual("stub diff\n", self.read_diff(packet),
                         "it said rebuilding and then did not build: the diff is not the fixture's")
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")

    def test_a_packet_whose_base_moved_is_reused_and_named_as_needing_recut_pr(self):
        """friction item 166, PR #161: published at base `55ef8a05b9ca`, main now `56fb1267a42d`, no verdict.

        `--check` answers `STALE_BASE`/3 for that packet - its head is unchanged and only its base moved -
        and until this change a build treated 1 and 3 identically: rebuild, which fetches a diff the recut
        has not changed and which cannot even be fetched past 300 files (friction item 60). The two
        halves of the caller's contract are asserted together here, because they are one argv in the
        script: the build reuses the packet and says the fix is `bin/recut-pr.py`, and `--check` on the
        same pair still exits 3 for a script that branches on it.
        """
        pull = dict(self.live_pull(), mergeable_state="dirty")     # exactly what GitHub reports for #161
        pull_path = write_pull(os.path.join(self.root, "dirty-83.json"), pull)
        packet = write_packet(os.path.join(self.root, "tmp", "review-83-base-moved"),
                              self.packet_meta(pull, base="55ef8a05b9ca" + "2" * 28),
                              extra={"diff.patch": "the diff this packet was built from\n"})
        before = self.read(packet, "meta.json")
        status, out, err = self.build(83, packet, pull_path)
        self.assertEqual(0, status, "a build refused to reuse a packet whose content is intact: %r"
                         % (out + err)[:500])
        self.assertIn("recut-pr.py", out + err,
                      "the reuse did not name the fix the answer names: %r" % (out + err)[:500])
        # The whole line, not a substring: the first version of this branch passed a substring assert
        # while printing `... intact; the '\n'fix is bin/recut-pr.py ...`, because the shell had split the
        # format string into a format and an argument.
        self.assertEqual("review-packet: pull request 83: STALE_BASE - %s is reused, the fix is "
                         "bin/recut-pr.py and not a rebuild" % packet,
                         (out + err).strip().splitlines()[0],
                         "the reuse line the script prints is not what the test read: %r" % out[:400])
        self.assertEqual("the diff this packet was built from\n", self.read(packet, "diff.patch"),
                         "the build ran anyway; a base-only staleness has to be reused, not rebuilt")
        self.assertEqual(before, self.read(packet, "meta.json"),
                         "meta.json changed even though the packet was reported as reused")
        check_status, check_out, _ = self.build(83, packet, pull_path, check=True)
        self.assertEqual(3, check_status, check_out.strip())
        self.assertIn("STALE_BASE", check_out)
        self.assertIn("bin/recut-pr.py", check_out)

    def test_a_merged_pull_request_is_left_alone_and_not_sent_to_recut_pr(self):
        """friction item 207: PR #189 merged and `--check` answered "base moved ... bin/recut-pr.py".

        A merged pull request keeps the base it was cut from while main moves to its own merge commit, so
        the base half answers "moved" for every pull request that finishes - which is what the skill rule
        then acts on, sending the session to `bin/recut-pr.py` for a pull request that is already in main.
        `bin/publish-review.py` was fixed for that in friction item 130 by asking the merge question first
        and printing "already merged" with exit 0; this is the same pair of answers, one command earlier,
        and both halves are asserted together the way the 166 case above does it: the build leaves the
        packet alone and says the pull request merged instead of reusing it as merely current, and
        `--check` on the same pair exits 0 with MERGED and without naming `bin/recut-pr.py`.

        The packet records `base 55ef8a05b9ca` while the payload names `d05e2f0a5264`: with `--pull` there
        is no ref query, so the moved base is put in the only place the offline seam can see it - the same
        trick `test_a_packet_whose_base_moved_is_reused_and_named_as_needing_recut_pr` uses - and the
        answer is checked to stop reporting it once the merge explains it.
        """
        pull = self.merged_pull()
        pull_path = write_pull(os.path.join(self.root, "merged-189.json"), pull)
        packet = write_packet(os.path.join(self.root, "tmp", "review-189"),
                              self.packet_meta(pull, base="55ef8a05b9ca" + "2" * 28),
                              extra={"diff.patch": "the diff this packet was built from\n"})
        before = self.read(packet, "meta.json")
        self.assertIn("merged_at", json.loads(before),
                      "friction item 207: the packet the script writes still has no merge field")
        self.assertEqual(pull["merged_at"], json.loads(before)["merged_at"],
                         "the packet's merged_at is not the pull request's merge timestamp")

        status, out, err = self.build(189, packet, pull_path)
        self.assertEqual(0, status, "a merged pull request cost the build something: %r" % (out + err)[:500])
        self.assertEqual("review-packet: pull request 189: MERGED - %s is left as it is, the pull request "
                         "has merged and there is nothing to rebuild or re-cut" % packet,
                         (out + err).strip().splitlines()[0],
                         "the build did not say what it did with a merged pull request: %r" % out[:400])
        self.assertNotIn("is current, reusing", out,
                         "a merged pull request was reported as merely current: %r" % out[:400])
        self.assertEqual("the diff this packet was built from\n", self.read_diff(packet),
                         "it rebuilt a packet that a rebuild cannot change")
        self.assertEqual(before, self.read(packet, "meta.json"),
                         "meta.json changed even though the pull request had merged and nothing was built")

        check_status, check_out, _ = self.build(189, packet, pull_path, check=True)
        self.assertEqual(0, check_status, check_out.strip())
        self.assertEqual("pull request 189: MERGED", check_out.splitlines()[0], check_out)
        self.assertIn("merged at 2026-12-23T09:00:48Z", check_out)
        self.assertNotIn("STALE_BASE", check_out,
                         "--check still calls a merged pull request a drifted one: %r" % check_out)
        self.assertNotIn("the pull request needs bin/recut-pr.py", check_out,
                         "--check still sends a merged pull request to be re-cut: %r" % check_out)

    def test_a_packet_for_another_pull_request_is_not_answered_for_this_one(self):
        """"A stale one reads as a packet for whatever pull request is next" - the pairing half.

        tmp/ is full of `review-<n>` directories from past releases, so the packet in `tmp/review-83` is
        not necessarily pull request 83's. `bin/packet-freshness.py` answers UNKNOWN when the packet and
        the pull request name different numbers, and UNKNOWN rebuilds: reading another pull request's
        packet as this one's, or writing over it unnoticed, both go through this branch.
        """
        pull = self.live_pull()
        pull_path = write_pull(os.path.join(self.root, "live-84.json"), self.live_pull(number=84))
        packet = write_packet(os.path.join(self.root, "tmp", "review-83-mismatch"),
                              self.packet_meta(pull))           # the packet on disk is pull request 83's
        status, _, err = self.build(84, packet, pull_path)        # the build is for pull request 84
        self.assertIn("rebuilding", err.lower(),
                      "a packet for another pull request was reused: %r" % err.strip()[:400])
        self.assertIn("the packet describes pull request 83 and the answer is for 84", err,
                      "the refusal to answer for the wrong pull request is missing: %r" % err.strip()[:400])
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")

    def test_a_packet_that_cannot_be_judged_is_rebuilt_not_reused(self):
        """Unknown is not fresh, and the script has to say so instead of trusting the file.

        A packet with no head commit - the shape every pre-friction-41 packet in tmp/ still has, and the
        shape an interrupted build leaves behind - cannot prove it describes anything. Rebuilding is what
        the script did before any reuse rule existed, so the fallback costs nothing and guesses nothing.
        """
        pull = self.live_pull()
        pull_path = write_pull(os.path.join(self.root, "judgeable.json"), pull)
        packet = write_packet(os.path.join(self.root, "tmp", "review-83-unjudged"),
                              {"number": 83, "title": "no head here"})
        status, _, err = self.build(83, packet, pull_path)
        self.assertIn("rebuilding", err.lower(),
                      "an unanswerable packet was reused: %r" % err.strip()[:400])
        self.assertIn("rebuild it", err,
                      "the answer does not tell the caller why: %r" % err.strip()[:400])
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")

    def test_a_directory_that_does_not_exist_yet_announces_the_build(self):
        """friction item 101's second half: the third answer used to print nothing but the summary.

        A fresh `--out` is the most common case there is, and it was the one the script said nothing
        about - "reusing" and "rebuilding" both existed and neither applied, so the only evidence of what
        had happened was the closing line and a stamp the caller had to open. The build path now states
        its answer before it builds, and this asserts the wording is the *third* answer rather than the
        reuse line borrowed for a different case.
        """
        pull = self.live_pull(85)
        pull_path = write_pull(os.path.join(self.root, "fresh-85.json"), pull)
        target = os.path.join(self.root, "tmp", "review-85")
        status, out, err = self.build(85, target, pull_path)
        self.assertIn("review-85 does not exist yet, building it", out,
                      "a first build printed no decision at all: %r" % (out + err).strip()[:300])
        self.assertNotIn("reusing", out.lower(), "a directory that is not there was reported as reused")
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertEqual("stub diff\n", self.read_diff(target),
                         "it announced a build and then did not build: the diff is not the fixture's")

    def test_check_still_answers_from_a_saved_payload(self):
        """The `--pull` passthrough cannot break the flag it borrows: --check still prints and exits the answer.

        `--check` is what friction item 41 shipped and what `bin/pr-review-worker.sh` tells a session to
        run, and its contract is stdout plus an exit code. The build path now shares that one call, so the
        two answers a reviewer depends on are asserted here from fixtures too.
        """
        pull = self.live_pull()
        pull_path = write_pull(os.path.join(self.root, "check-83.json"), pull)
        fresh = write_packet(os.path.join(self.root, "tmp", "review-83-check"), self.packet_meta(pull))
        status, out, _ = self.build(83, fresh, pull_path, check=True)
        self.assertEqual((0, "pull request 83: FRESH"), (status, out.strip()),
                         "--check --pull changed what a current packet answers")
        stale = write_packet(os.path.join(self.root, "tmp", "review-83-check-stale"),
                             self.packet_meta(pull, head=self.CACHED_HEAD))
        status, out, _ = self.build(83, stale, pull_path, check=True)
        self.assertEqual(1, status, "--check calls a stale packet fresh: %r" % out.strip())
        self.assertIn("STALE", out)


class PublicCloneRefresh(unittest.TestCase):
    """A build fetches the pull request's own head into the public clone before it writes (friction 101).

    The entry is small enough to hold whole: PR 121's packet was built while `tmp/public-clone` still sat
    at `0fbe9447` - that pull request's *base* - so not one section of `structure.txt` could be cut from
    the published head. Both sections came out labelled `private checkout 056a22ea`, the pre-bump pins
    presented as the tree under review, while the raw URL printed two lines earlier in the same packet
    serves `=1.13.0/=0.4.21/=0.23.48`. Stage 2 had to fetch the head before it could measure anything,
    which is exactly the crawling the packet exists to remove.

    The fix is the fetch `published.txt` already tells a human to run, run by the script instead of by
    whoever reads it: the builder asks `origin` for `refs/pull/<pr>/head` before it writes anything
    (`--no-fetch` opts out), and a fetch that fails never aborts a build, because a `structure.txt`
    labelled `private checkout <sha>` still answers the packet's other questions while an aborting build
    answers none. The fetch is by ref, so it adds objects and `FETCH_HEAD` and moves no branch - the
    second half of that is asserted here, because a packet build that moved the publisher's clone would
    be a new way to break a release.

    Friction item 181 widened that refresh to the base branch too. `bin/packet-freshness.py` measures the
    current tip of the base ref and puts it in its staleness verdict, and PR #166's packet recorded
    `base 52f52a5feaf5` without the `main is now 12f72cbad621` it had just measured, so a reviewer holding
    the packet could not tell private main from public main and spent the next round re-deriving it from a
    clone at `6404dc5fb223` - neither value. The builder now writes that tip into `meta.json` as
    `base_tip` (pinned in `MetaJsonFields`) and refreshes `refs/remotes/origin/<base>` in the same step,
    so the value a packet reports and the clone a reviewer checks come from one fetch. The two cases that
    end in `_the_base_branch_...` below pin that, each of them also pinning the clone's own HEAD staying
    where the publisher left it.

    Every case builds its own throwaway root, because the thing under test is a mutation of the clone: a
    single shared fixture would let the first fetch answer every later case, which is friction item 46's
    shape - a suite that reports green by running the interesting part once.
    """

    PR_NUMBER = 121                       # the pull request the friction entry names
    PRIVATE_PIN = 'foo = "1.12.0"'        # what the private checkout and the clone both still hold
    PUBLISHED_PIN = 'foo = "1.13.0"'      # what the head under review publishes

    def setUp(self):
        """Three trees, exactly the three the packet has to keep apart.

        The private checkout (pre-bump, with its own history, so it *is* a fallback worth naming), the
        public repository (pre-bump on `main`, the bumped head on `refs/pull/121/head`, the ref the
        packet reads), and the persistent clone - a clone of the public repository taken before that head
        existed, so it holds the base and not the head. That last asymmetry is the defect.
        """
        self.root = stub_repo_root(scratch())
        os.symlink(SCRIPT, os.path.join(self.root, "bin", "review-packet.sh"))
        make_repo(self.root, {"gateway/Cargo.toml": (self.PRIVATE_PIN, "the pins the private tree has")})
        self.public = os.path.join(self.root, "public")
        self.public_tree = make_repo(self.public, {"gateway/Cargo.toml": (self.PRIVATE_PIN,
                                                                          "published: the pre-bump tree")})
        self.clone = os.path.join(self.root, "tmp", "public-clone")
        subprocess.run(["git", "clone", "--quiet", self.public, self.clone],
                       capture_output=True, text=True, check=True)
        # the head is published *after* the clone was taken, so the clone cannot resolve it yet
        self.head, _ = commit_paths(self.public, {"gateway/Cargo.toml": self.PUBLISHED_PIN},
                                    "published: the bumped pins")
        git(self.public, "update-ref", "refs/pull/%d/head" % self.PR_NUMBER, self.head)
        self.base = self.public_tree["gateway/Cargo.toml"][0]
        self.assertNotEqual(self.base, self.head)
        self.assertIsNone(git_content(self.clone, self.head, "gateway/Cargo.toml"),
                          "the fixture's clone already holds the head; the case would prove nothing")
        self.pull = {"number": self.PR_NUMBER, "title": "Publish drift: the bumped pins",
                     "head": {"ref": "release/recut-113", "sha": self.head},
                     "base": {"sha": self.base}, "updated_at": "2026-12-10T08:00:00Z",
                     "changed_files": 1, "commits": 1}
        self.pull_path = write_pull(os.path.join(self.root, "pull-121.json"), self.pull)

    def tearDown(self):
        """Leave no fixture behind, following the rule this file applies to its own packets."""
        import shutil
        shutil.rmtree(self.root, ignore_errors=True)

    def build(self, out_name, *flags, clone=None):
        """Build the fixture's packet into `tmp/<out_name>`; return (status, stdout, stderr).

        `clone` overrides `$FLEET_FILTER_CLONE` for the cases that need the clone itself to be something
        else - a plain directory, a repository whose `origin` has gone away.
        """
        return run_script(self.root, "--pr", str(self.PR_NUMBER),
                          "--out", os.path.join(self.root, "tmp", out_name),
                          "--pull", self.pull_path, *flags,
                          **({"FLEET_FILTER_CLONE": clone} if clone else {}))

    def clone_ref(self, ref):
        """The full sha one ref of the clone resolves to, or '' when the clone has no such ref."""
        return (git_output(self.clone, "rev-parse", ref) or "").strip()

    def read(self, out_name, name):
        """One file from a packet directory in this fixture's root."""
        with open(os.path.join(self.root, "tmp", out_name, name)) as handle:
            return handle.read()

    def read_diff(self, out_name):
        """The patch in `tmp/<out_name>`/diff.patch, provenance header removed (friction item 80)."""
        return packet_diff(os.path.join(self.root, "tmp", out_name, "diff.patch"))[1]

    def test_a_build_fetches_the_head_it_is_describing_into_the_clone(self):
        """The defect in one assertion: a packet that names a head the clone cannot read.

        After the run, `git cat-file -t <head>` answers `commit` in the clone and the object's content is
        the published pin, not the private one - which is what `structure.txt` is cut from now. The build
        itself cannot finish in a throwaway root (the stub token gets `Bad credentials` from the API, the
        honest answer for a token that is not one), so this asserts the fetch and the artifact the shell
        produced; the green-exit half of a real build is `PacketShape`'s job.
        """
        clone_head_before = git_head(self.clone)
        status, out, err = self.build("review-121")
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertEqual("commit",
                         (git_output(self.clone, "cat-file", "-t", self.head) or "").strip(),
                         "the packet describes %s but the clone cannot read it: %s%s"
                         % (self.head[:12], out.strip()[:200], err.strip()[:200]))
        self.assertEqual(self.PUBLISHED_PIN + "\n",
                         git_content(self.clone, self.head, "gateway/Cargo.toml"),
                         "the object fetched is not the content the head publishes")
        self.assertEqual(clone_head_before, git_head(self.clone),
                         "the fetch moved the clone's own branch; a packet build must not republish")
        self.assertIn(self.head, out, "the build did not say which commit it fetched: %r" % out.strip())
        self.assertIn("refreshed", out.lower(), "the fetch happened without being reported: %r" % out)
        self.assertEqual("stub diff\n", self.read_diff("review-121"),
                         "it fetched and then did not build: the diff is not the fixture's")

    def test_a_build_also_refreshes_the_base_branch_whose_tip_it_records(self):
        """friction item 181: the packet now reports a measured base tip, so the clone has to know it too.

        PR #166's check answered "main is now 12f72cbad621" and its meta.json recorded no such field, so
        stage 2 measured main out of `tmp/public-clone`, found `6404dc5fb223` - neither the base
        `52f52a5feaf5` nor the tip - and reported the wrong head-vs-main counts from it. That half of the
        defect is a clone whose `refs/remotes/origin/main` was never refreshed: the builder fetches only
        `refs/pull/<pr>/head`, which adds objects and `FETCH_HEAD` and leaves every branch alone, so the
        clone's view of `main` ages for as long as nobody publishes from it.

        The call recorded here: refresh the base ref in the same step, as its own `git fetch` with an
        explicit destination (`+refs/heads/<base>:refs/remotes/origin/<base>`), not as a second refspec on
        the head's fetch. Two reasons, both measured on this host with git 2.53.0 - a multi-refspec fetch
        aborts *entirely* if any named ref is missing on the remote (`couldn't find remote ref`, the other
        refs left where they were), which would lose the head fetch friction item 101 exists to guarantee
        whenever a pull request's base branch has been deleted; and it leaves several lines in FETCH_HEAD,
        which would make the sha the head fetch reports ambiguous. What would change the call: a git that
        fetched refspecs independently, at which point one command is the simpler reading.
        """
        self.assertEqual(self.base, self.clone_ref("refs/remotes/origin/main"),
                         "the fixture's clone does not start on the pull request's base; the case proves "
                         "nothing about the fetch")
        head_before = git_head(self.clone)
        status, out, err = self.build("review-121")
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertEqual(self.head, self.clone_ref("refs/remotes/origin/main"),
                         "the build refreshed the head and left the branch the packet describes behind: %s%s"
                         % (out.strip()[:240], err.strip()[:240]))
        self.assertEqual(head_before, git_head(self.clone),
                         "refreshing the base moved the clone's own HEAD; a packet build must not republish")
        self.assertIn("refs/remotes/origin/main", out,
                      "the base fetch happened without saying which ref it moved: %r" % out.strip()[:300])

    def test_a_force_pushed_base_is_still_written_into_the_clone(self):
        """friction item 200: the refspec has to carry a `+`, or the refresh only works on fast-forwards.

        The case above fetches a base the clone is *behind*, which git fast-forwards whether or not the
        refspec asks for a force-update, so the whole class stayed green on `spec="$ref:$destination"`
        while the documented `+refs/heads/<base>:refs/remotes/origin/<base>` was only in the header and in
        this file's prose - the shape friction item 35 names: a fix whose own new test passes and the
        contract stays unpinned. The symptom friction item 181 was filed over returns the moment the base
        branch moves to a commit the clone cannot fast-forward to, which is the ordinary way a base moves
        here (`bin/recut-pr.py` force-pushes): git refuses the fetch, the script reports the failure and
        returns 0 as it must, and `refs/remotes/origin/main` keeps the old sha - which is then the base tip
        the packet reports and the reviewer checks.

        The fixture force-moves `refs/heads/main` in the public repository to a commit with no relation to
        what the clone holds, so the fetch is a non-fast-forward by construction rather than by the
        fixture's word, and the assertion is the sha the clone ends up holding plus the line the fetch
        prints. What would change the call: nothing - a force-push is the one move a branch ref has to
        survive, and `+` is the only way to ask git for it.
        """
        head_before = git_head(self.clone)
        self.assertEqual(self.base, self.clone_ref("refs/remotes/origin/main"),
                         "the fixture's clone does not start on the pull request's base; the case proves "
                         "nothing about the fetch")
        # An orphan commit, then `main` moved onto it: the new tip is not a descendant of `self.base`, so
        # the only refspec that can move refs/remotes/origin/main onto it is a forced one.
        git(self.public, "checkout", "-q", "--orphan", "rewritten")
        git(self.public, "commit", "-q", "-m", "published: main recut, no history with the clone")
        forced = git(self.public, "rev-parse", "HEAD").stdout.strip()
        git(self.public, "branch", "-f", "main", forced)
        git(self.public, "checkout", "-q", "main")
        self.assertIsNone(git_output(self.public, "merge-base", "--is-ancestor", self.base, forced),
                          "the fixture's new main descends from the sha the clone holds, so the fetch would "
                          "fast-forward and the case would prove nothing about the `+`")

        status, out, err = self.build("review-121-force")
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertNotIn("could not fetch refs/heads/main", err,
                         "the base fetch was refused, which is what a missing `+` does to a "
                         "non-fast-forward: %r" % (out + err).strip()[:400])
        self.assertEqual(forced, self.clone_ref("refs/remotes/origin/main"),
                         "the clone still holds the old origin/main after the base was force-pushed: %s%s"
                         % (out.strip()[:240], err.strip()[:240]))
        self.assertIn("is now an object there (refs/remotes/origin/main)", out,
                      "the base fetch happened without saying which ref it moved: %r" % out.strip()[:300])
        self.assertEqual(head_before, git_head(self.clone),
                         "refreshing the base moved the clone's own HEAD; a packet build must not republish")

    def test_a_pull_request_on_another_base_refreshes_that_branch_instead(self):
        """The ref comes from the pull request, not from the word `main` typed into the script.

        `bin/packet-freshness.py`'s `base_ref()` is the one implementation of "the ref a pull request
        targets" (friction item 148 settled it, including the `base` that is a bare sha and the one that is
        an object), so the shell reads the `--pull` payload through that function instead of re-typing the
        rule. A fixture whose payload names `release/next` proves the read rather than the default: the
        clone gains `refs/remotes/origin/release/next` and its `origin/main` stays exactly where it was.
        """
        git(self.public, "branch", "release/next", self.head)  # the branch the payload names as its base
        alt = write_pull(os.path.join(self.root, "pull-121-next.json"),
                         dict(self.pull, base={"ref": "release/next", "sha": self.head}))
        head_before = git_head(self.clone)
        status, out, err = run_script(self.root, "--pr", str(self.PR_NUMBER),
                                      "--out", os.path.join(self.root, "tmp", "review-121-next"),
                                      "--pull", alt, FLEET_FILTER_CLONE=self.clone)
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertEqual(self.head, self.clone_ref("refs/remotes/origin/release/next"),
                         "the payload's base ref was not fetched; the script used a hardcoded main: %s%s"
                         % (out.strip()[:240], err.strip()[:240]))
        self.assertEqual(self.base, self.clone_ref("refs/remotes/origin/main"),
                         "the script refreshed `main` anyway, which is the second copy of the base-ref "
                         "rule friction item 148 was filed over")
        self.assertEqual(head_before, git_head(self.clone),
                         "the fetch moved the clone's own HEAD; a packet build must not republish")

    def test_no_fetch_builds_without_touching_the_clone(self):
        """`--no-fetch` is the documented opt-out, so it has to be observable, not just accepted.

        The flag exists for a run that must not touch the clone the publisher keeps; a flag that still
        fetched would be the second half of friction item 12 - one documented behaviour, another
        implementation.
        """
        status, out, _ = self.build("review-121", "--no-fetch")
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertIsNone(git_output(self.clone, "cat-file", "-t", self.head),
                          "--no-fetch fetched the head into the clone anyway")
        self.assertNotIn("refreshed", out.lower(), "--no-fetch reported a refresh it did not do")
        self.assertEqual("stub diff\n", self.read_diff("review-121"),
                         "opting out of the fetch stopped the build instead of only the fetch")

    def test_a_clone_that_is_not_a_repository_is_reported_and_the_build_continues(self):
        """A path that is not a clone must not be mistaken for one, and must not stop a build.

        `git rev-parse --git-dir` walks *up* to the enclosing repository, so any subdirectory of a
        checkout answers "yes, a repository" - the reason the script tests for `.git` instead. The
        private checkout's own probe has the same shape, so a fixture that is a plain directory inside a
        repository is the case that tells the two apart.
        """
        plain = os.path.join(self.root, "not-a-clone")
        os.makedirs(plain)
        status, out, err = self.build("review-121", clone=plain)
        self.assertIn("no git repository at %s" % plain, err,
                      "a plain directory passed itself off as a clone: %r" % (out + err).strip()[:300])
        self.assertEqual("stub diff\n", self.read_diff("review-121"),
                         "a clone that cannot be fetched aborted a build that needs nothing from it")

    def test_a_failed_fetch_is_reported_and_does_not_abort_the_build(self):
        """The conservative half of the call: fetch is an improvement, not a new dependency.

        A clone whose `origin` has gone away used to be invisible; now it is one line naming the ref and
        the path, and the packet still gets built - structure.txt falling back to the labelled private
        content. Making the fetch fatal would mean a network outage costs the reviewer the diff, the
        commits and the record as well as the outline.
        """
        broken = os.path.join(self.root, "tmp", "broken-clone")
        subprocess.run(["git", "clone", "--quiet", self.public, broken],
                       capture_output=True, text=True, check=True)
        git(broken, "remote", "set-url", "origin", os.path.join(self.root, "no-such-repo"))
        status, out, err = self.build("review-121", clone=broken)
        self.assertIn("could not fetch refs/pull/%d/head from origin into %s" % (self.PR_NUMBER, broken),
                      err, "the failed fetch was not reported the way it failed: %r" % err.strip()[:400])
        self.assertIn("may fall back to the private checkout", err,
                      "the report does not say what the packet loses: %r" % err.strip()[:400])
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertEqual("stub diff\n", self.read_diff("review-121"),
                         "a failed fetch stopped the build instead of only the fetch")

    def test_a_reused_packet_fetches_nothing(self):
        """The refresh belongs to a build: a reused packet writes nothing, so it must fetch nothing.

        Friction item 101 accepted the cost of a fetch *per build*; paying it on a reuse would make the
        reuse rule slower without making the packet better, and would surprise every caller that runs
        `--check`-equivalent paths through the script. The cached packet here is a real stamp written by
        `bin/packet-freshness.py`, so the reuse is the script's own answer and not a fixture's word.
        """
        meta = dict(FRESHNESS.stamp(self.pull, "2026-12-10T08:30:00Z"))
        meta.update({"number": self.pull["number"], "title": self.pull["title"],
                     "base": self.base[:12], "head": self.head[:12], "head_sha": self.head})
        write_packet(os.path.join(self.root, "tmp", "review-121-cached"), meta,
                     extra={"diff.patch": "the diff this packet was built from\n"})
        status, out, err = self.build("review-121-cached")
        self.assertEqual(0, status, "reusing a current packet failed: %s" % err.strip()[:300])
        self.assertIn("reusing it without a rebuild", out, "the cached packet was not reused: %r" % out)
        self.assertNotIn("refreshed", out.lower(), "a reused packet fetched the clone it does not need")
        self.assertIsNone(git_output(self.clone, "cat-file", "-t", self.head),
                          "the reuse path fetched after all")
        self.assertEqual("the diff this packet was built from\n", self.read("review-121-cached",
                                                                            "diff.patch"),
                         "the reused packet was rewritten")


class DiffPatchProvenance(unittest.TestCase):
    """diff.patch has to name the command that produced it and hold exactly those bytes (friction 80).

    The entry is a review spent on its own first file. `tmp/review-101/diff.patch` is 63 lines where
    `git -C tmp/public-clone diff 5e9570487cad 64fe2369860e` is 62 - `bin/publish-review.py` printed the
    endpoint's body with `print`, which appends a newline the response never contained - and its second
    hunk header reads `@@ -108,6 +108,31 @@ def test_an_empty_range_reports_nothing_to_check(self)` where
    git reads `@@ -108,6 +108,31 @@ class TheRange(unittest.TestCase):`, because the packet's patch is
    GitHub's rendering and git derives that heading from its own pattern. The content, the per-file counts
    (10/1, 25/0) and the 35+/1- diffstat all agreed, so the pull request was fine and the reviewer and the
    verifier each spent their first calls proving it - the packet exists so a reviewer never crawls the
    tree, and this packet could not be pinned to the diff it names without crawling.

    The fix is two halves and this suite owns the packet's: `bin/review-packet.sh` writes a header over the
    patch naming the command it ran and hashing the bytes below it, so the claim is checkable without
    re-running anything, and the file can no longer hold a byte the command did not print. The other half -
    the generator emitting exactly what it fetched, instead of those bytes plus a newline - is pinned in
    `tests/unit/test_publish_review_diff.py`.

    Like `CachedPacketReuse`, every case runs the real script in a throwaway root, so it needs no pull
    request and cannot report green by running nothing (friction item 46).

    The header gained a fourth line from friction item 123 - how the patch's object names were spelled - and
    two cases here own that line: one recomputes its counts from the patch, one builds over a clone that
    holds the blobs so the patch carries the 40-character names `git diff --full-index` would print. The
    normalisation rule itself, which needs no packet at all, is pinned in `tests/unit/test_diff_index.py`.
    """

    PR = 101                                  # the pull request the entry names
    BODY = ("diff --git a/bin/commit-lint.py b/bin/commit-lint.py\n"
            "index 908b7d4..752f146 100755\n"
            "--- a/bin/commit-lint.py\n"
            "+++ b/bin/commit-lint.py\n"
            "@@ -72,11 +72,20 @@ def log(range_spec):\n"
            " \n"
            "+        raise SystemExit(2)\n")   # the shape PR 101's patch had: header, index, hunks

    def setUp(self):
        """No root yet: `build` makes one per case so no case can read another case's diff.patch."""
        self.root = None

    def tearDown(self):
        """Leave no fixture behind, following the rule this file applies to its own packets."""
        import shutil
        if self.root:
            shutil.rmtree(self.root, ignore_errors=True)

    def build(self, diff_body=BODY, pr=PR):
        """Build a packet whose generator prints `diff_body`; return (status, path to diff.patch).

        The root is built here rather than in `setUp` because the generator's output is what varies between
        cases, and it is baked into the root's `bin/publish-review.py` stub (see `stub_repo_root`). This
        root has no public clone, which is one of the two answers the index line can give.
        """
        self.root = stub_repo_root(scratch(), diff_body)
        os.symlink(SCRIPT, os.path.join(self.root, "bin", "review-packet.sh"))
        out = os.path.join(self.root, "tmp", "review-%d" % pr)
        status, _, _ = run_script(self.root, "--pr", str(pr), "--out", out)
        return status, os.path.join(out, "diff.patch")

    def build_over_clone(self, pr=PR):
        """Build a packet whose clone holds the blobs the generator names; return (status, path, full pair).

        `build` cannot answer friction item 123's question, because its root has no public clone for
        `bin/diff-index.py` to read - so this root gets a real repository with two versions of
        `bin/commit-lint.py`, and the generator prints GitHub's 8-character spelling of that pair. The
        returned `full pair` is the `index <40>..<40> <mode>` line `git diff --full-index` writes for the
        same two blobs, which is what the patch is supposed to agree with.
        """
        self.root = scratch()
        clone = os.path.join(self.root, "tmp", "public-clone")
        make_repo(clone, {"bin/commit-lint.py": ("the first version", "")})
        before = git_head_blob(clone, "HEAD", "bin/commit-lint.py")
        with open(os.path.join(clone, "bin/commit-lint.py"), "w", encoding="utf-8") as handle:
            handle.write("the second version\n")
        git(clone, "commit", "-aq", "-m", "the second version")
        after = git_head_blob(clone, "HEAD", "bin/commit-lint.py")
        full_pair = "index %s..%s 100644" % (before, after)
        stub_body = ("diff --git a/bin/commit-lint.py b/bin/commit-lint.py\n"
                     "index %s..%s 100644\n"
                     "--- a/bin/commit-lint.py\n"
                     "+++ b/bin/commit-lint.py\n"
                     "@@ -1 +1 @@\n"
                     "-the first version\n"
                     "+the second version\n" % (before[:8], after[:8]))
        stub_repo_root(self.root, stub_body)
        os.symlink(SCRIPT, os.path.join(self.root, "bin", "review-packet.sh"))
        out = os.path.join(self.root, "tmp", "review-%d" % pr)
        status, _, _ = run_script(self.root, "--pr", str(pr), "--out", out)
        return status, os.path.join(out, "diff.patch"), full_pair

    def test_the_header_names_the_command_the_script_ran(self):
        """The entry's fix in one line: `# generated by:` is the command, spelled the way the script spells it."""
        status, path = self.build()
        header, body, _ = packet_diff(path)
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertEqual(["# review-packet: the diff of pull request %d" % self.PR,
                          "# generated by: python3 %s/bin/publish-review.py --pr %d --show-diff"
                          % (self.root, self.PR)],
                         header.split("\n")[:2],
                         "the patch does not name the command that produced it: %r" % header[:200])
        self.assertIn("friction item 80", header,
                      "the header does not name the defect it exists to answer")
        self.assertEqual(self.BODY, body,
                         "the bytes under the header are not what the named command printed")

    def test_the_recorded_hash_covers_the_patch_and_nothing_else(self):
        """The half a reviewer cannot get from prose: the file proves its own bytes (the 63-vs-62 half).

        A header that only names a command still leaves the question of whether this file is what that
        command printed - the exact thing the entry's reviewer checked by hand. The header therefore hashes
        everything below the hash line, and this recomputes it: an extra trailing newline, a truncated
        write, or an edit after the build all fail here without anyone opening git.
        """
        _, path = self.build()
        header, body, recorded = packet_diff(path)
        self.assertEqual(hashlib.sha256(body.encode("utf-8")).hexdigest(), recorded,
                         "diff.patch: the hash in the header is not the hash of the patch below it")
        self.assertEqual(len(header.split("\n")), 4,
                         "the header is not the four documented lines above the hash line: %r" % header)

    def test_the_index_line_claims_the_counts_the_patch_actually_holds(self):
        """The line friction item 123 added is checked against the patch instead of being trusted.

        A header that says the names were normalised, over a patch whose names were not, is the same class
        of failure as a hash that lies - and this root has no public clone, so nothing *could* be resolved.
        The counts the line prints are recomputed from the body's own index lines, which is what a reviewer
        without the clone has to do by hand.
        """
        _, path = self.build()                              # the generator's 7-character pair, unresolvable
        header, body, _ = packet_diff(path)
        claims = [line for line in header.split("\n") if line.startswith("# index lines: ")]
        self.assertEqual(1, len(claims), "the header has no index line to check: %r" % header)
        claim = INDEX_CLAIM.match(claims[0])
        self.assertIsNotNone(claim, "the index line is not the documented shape: %r" % claims[0])
        names = re.findall(r"^index ([0-9a-f]{4,40})\.\.([0-9a-f]{4,40})", body, re.MULTILINE)
        self.assertTrue(names, "the header counted names in a body that has none")
        self.assertEqual(len(names) * 2, int(claim.group("total")),
                         "the header counts names the patch does not have: %r" % claims[0])
        self.assertEqual(sum(1 for pair in names for name in pair if len(name) == 40), int(claim.group("full")),
                         "the header says more names are spelled in full than the patch spells in full")
        self.assertEqual(len(names) * 2 - sum(1 for pair in names for name in pair if len(name) == 40),
                         int(claim.group("left") or 0), "the header's 'left as written' count is wrong")

    def test_a_packet_built_over_a_clone_spells_the_blobs_the_way_git_does(self):
        """The entry's defect, fixed and measured in the same place: the packet and git agree on the pair.

        The generator prints GitHub's 8-character spelling of two blobs the clone holds; the diff.patch that
        comes out carries the 40-character names, so the comparison the entry says cost a reviewer their
        first calls has one answer in the file itself.
        """
        status, path, full_pair = self.build_over_clone()
        header, body, recorded = packet_diff(path)
        self.assertNotEqual(0, status, "a build that cannot reach the API exited green")
        self.assertIn(full_pair, body,
                      "the patch still carries the abbreviated pair: %r" % body.split("\n")[1])
        self.assertIn("2/2 object names spelled in full", header,
                      "the header did not report the normalisation it performed")
        self.assertEqual(hashlib.sha256(body.encode("utf-8")).hexdigest(), recorded,
                         "the header's hash no longer covers the bytes it claims to")
        self.assertTrue(body.endswith("\n"), "the patch does not end with a newline at all")
        self.assertFalse(body.endswith("\n\n"),
                         "the patch carries the trailing empty line `print` used to add")

    def test_a_packet_is_built_with_the_documented_header_and_no_other_shape(self):
        """The published description and the written file are one contract (friction item 31's rule).

        `ScriptDocumented` compares names; this compares the shape of the file the header describes, so a
        rewrite that drops the hash line - or moves it below the patch, where it can no longer be checked -
        fails instead of leaving the documentation describing a packet nobody writes.
        """
        published = subprocess.run([SCRIPT, "--help"], capture_output=True, text=True).stdout
        self.assertIn("sha256 of everything below this line", published,
                      "the header advertises diff.patch but not the hash a reviewer checks it with")
        _, path = self.build()
        with open(path) as handle:
            first = handle.read().split("\n")[0]
        self.assertEqual("# review-packet: the diff of pull request %d" % self.PR, first,
                         "the file's first line is not the one the header documents: %r" % first)


class ExportedOnlyPaths(unittest.TestCase):
    """Friction-253: a published-only path must be marked as having no private source."""

    def test_the_packet_marks_paths_absent_from_private_head(self):
        """published.txt and structure.txt both say the exporter wrote or renamed the path."""
        text = script_text()
        self.assertIn("#   exported-only: no file at private HEAD", text)
        block = published_block()
        self.assertIn("have no private source", block)


class PacketShape(unittest.TestCase):
    """What a packet must contain for a review to be answerable."""

    @classmethod
    def setUpClass(cls):
        """Build one packet for the newest pull request, or skip."""
        cls.tmp = scratch()
        cls.number = newest_pr()
        if not cls.number:
            raise unittest.SkipTest("no pull request to build a packet for")
        built = subprocess.run([SCRIPT, "--pr", str(cls.number), "--out", cls.tmp],
                               capture_output=True, text=True)
        if built.returncode != 0:
            raise unittest.SkipTest("packet build failed: %s" % built.stderr[-300:])

    @classmethod
    def tearDownClass(cls):
        """Leave no packet behind: a stale one reads as a packet for whatever pull request is next."""
        import shutil
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def read(self, name):
        """One file from the packet."""
        with open(os.path.join(self.tmp, name)) as handle:
            return handle.read()

    def changed_files(self):
        """The paths the packet lists in files.txt."""
        return [line.split()[-1] for line in self.read("files.txt").splitlines() if line.strip()]

    def content_of(self, name):
        """The content structure.txt says `name` was outlined from, read back from the place it names.

        `published <sha>` is a blob in the clone published.txt names; `private checkout <sha>` is a file
        in the checkout the packet was built from. Reading the bytes back is the only way the label is a
        claim that can be wrong, which is what friction item 48 asks for: PR 81's packet described the
        private tree and passed itself off as the pull request.
        """
        label = section_sources(self.read("structure.txt")).get(name, "")
        # The label's last token is the sha and everything before it is the kind: splitting on the
        # first space read "private checkout <sha>" as kind="private", sha="checkout <sha>", so the
        # private branch could never match and the assertion passed only while that section was absent.
        kind, sha = content_label(label)
        if kind == "published" and sha:
            return git_content(published_row(self.read("published.txt"), "public clone"), sha, name)
        if kind == "private" and sha:
            path = os.path.join(PACKET_REPO, name)
            if not os.path.isfile(path):
                return None
            with open(path, errors="replace") as handle:
                return handle.read()
        return None

    def exported_private_commit(self):
        """The private commit this packet's export was cut from, as the published tree itself states it.

        The packet's frame of reference moved (friction item 102): `commits.txt` describes the commit the
        export was built from, which stops being the private HEAD the moment anything is committed after
        the export was published. Read the way `content_of` reads any published blob - meta.json's head,
        that head's `.published-tree`, git for the answer - so the expectation stays independent of the
        annotation it is checking. Before the fix this test compared HEAD with HEAD and could only ever
        agree with itself; now an annotator that names the wrong commit fails here.
        """
        meta = json.loads(self.read("meta.json"))
        clone = published_row(self.read("published.txt"), "public clone")
        marker = git_content(clone, meta["head_sha"], ".published-tree") or ""
        stamped = STAMPED_PRIVATE.search(marker)
        self.assertIsNotNone(stamped,
                             "the published head %s names no private commit: %r"
                             % (meta["head_sha"][:12], marker[:200]))
        return stamped.group(1)

    def test_the_packet_says_where_definitions_sit(self):
        """A hunk shows a class; only the outline says it came after the __main__ guard."""
        text = self.read("structure.txt")
        self.assertIn("outline of every changed file", text)
        files = self.changed_files()
        self.assertTrue(files, "the packet lists no files")
        self.assertIn("== %s" % files[0], text, "the outline does not cover the first changed file")

    def test_the_packet_names_the_private_tree_it_read(self):
        """friction item 48's other half: the packet never said which private tree it described.

        PR 81's packet was built while the private HEAD was dbfb97d, the pull request's head was an
        export of an older tree, and the private HEAD moved to fa42f2d before that review ended - so the
        packet described a tree it could not name and nothing in it could be checked against its source.
        `meta.json` now carries `private_head`, so the claim is checkable from the packet alone.
        """
        meta = json.loads(self.read("meta.json"))
        self.assertEqual(git_head(PACKET_REPO), meta.get("private_head"),
                         "meta.json private_head is not the head of the checkout the packet was built in")

    def test_every_section_names_the_content_it_was_cut_from(self):
        """friction item 48: an outline cut from the wrong tree is the defect, not the workaround.

        The PR 81 packet outlined the private checkout for a pull request carrying the export's copies -
        14 of its 18 paths differed - so every placement question still needed a hand-run
        `git show <head>:<path>`, which is the exact cost the packet exists to remove. Every section now
        carries a `#   content:` line, and this checks each one against git rather than trusting it: a
        `published` label has to name the pull request's own head and resolve in the clone published.txt
        names, a `private checkout` label has to name the commit `meta.json` records and have that file.
        The header's counts have to agree with the labels written, so the summary cannot flatter the file.
        """
        structure = self.read("structure.txt")
        published = self.read("published.txt")
        meta = json.loads(self.read("meta.json"))
        sources = section_sources(structure)
        self.assertEqual(sorted(self.changed_files()), sorted(sources),
                         "structure.txt labels a different set of paths than files.txt lists")
        clone, head = published_row(published, "public clone"), published_row(published, "head commit")
        counts = {"published": 0, "private_checkout": 0, "unavailable": 0}
        for name, label in sorted(sources.items()):
            kind, sha = content_label(label)
            if kind == "published":
                counts["published"] += 1
                self.assertEqual(head[:12], sha,
                                 "%s is labelled published %s, not the head %s" % (name, sha, head[:12]))
                self.assertIsNotNone(git_content(clone, sha, name),
                                     "%s is labelled published %s, which the clone cannot read" %
                                     (name, sha))
            elif kind == "private":
                counts["private_checkout"] += 1
                self.assertEqual((meta.get("private_head") or "")[:12], sha,
                                 "%s is labelled private checkout %s, meta.json says %s"
                                 % (name, sha, meta.get("private_head")))
                self.assertTrue(os.path.isfile(os.path.join(PACKET_REPO, name)),
                                 "%s is labelled %s but no such file is in that checkout" % (name, label))
            else:
                counts["unavailable"] += 1
                self.assertIn(kind, ("unreadable", "absent"),
                              "%s has a content label nothing in the packet could produce: %r"
                              % (name, label))
        self.assertEqual(meta.get("structure_sources"), counts,
                         "meta.json structure_sources does not match what structure.txt labels")
        self.assertEqual(header_counts(structure), counts,
                         "structure.txt states %s in its header but its sections give %s"
                         % (header_counts(structure), counts))

    def test_a_python_section_is_the_file_not_a_promise(self):
        """Check the rows against the content the packet claims, because the header alone passed on luck.

        The finding this file exists to keep fixed was a class placed after the `if __name__ ==
        "__main__":` guard: readable only if the section carries the real top-level definitions with the
        real line numbers, so that is what is compared here, for every changed .py file the packet can
        read. Since friction item 48 that content is the published blob wherever the clone has it, so the
        expectation is read back from the place each section's own `#   content:` line names - reading it
        from the checkout instead is the assumption that used to be wrong.

        A pull request that changes no .py file has nothing to compare, so it skips - the same way this
        class skips when there is no pull request or the packet cannot be built - instead of failing for
        a reason that has nothing to do with the change under review (friction 63: PR 83 ships only
        bin/publish-if-drift.sh, so the guard failed every shell-only release).
        """
        sections = outline_sections(self.read("structure.txt"))
        checked = 0
        for name in self.changed_files():
            if not name.endswith(".py"):
                continue
            content = self.content_of(name)
            if content is None:
                continue
            rows = [(int(match.group(1)), match.group(2).strip())
                    for match in (re.match(r"\s*(\d+)\s+(.*)", row) for row in sections.get(name, []))
                    if match]
            self.assertEqual(python_rows_text(content), rows, "structure.txt does not match %s" % name)
            checked += 1
        if not any(candidate.endswith(".py") for candidate in self.changed_files()):
            raise unittest.SkipTest(
                "the pull request changes no .py file, so there is no python outline to check")
        self.assertGreater(checked, 0,
                           "no changed .py file's content could be read from the places structure.txt "
                           "names, so nothing was checked")

    def test_a_shell_section_is_the_file_not_a_promise(self):
        """friction item 227: the .sh half of the check the .py half has had since friction item 48.

        PR #204 changed four header lines of `bin/publish-public.sh` and its section answered with the
        script's function rows and no header text, so stage 1 and stage 2 read the file with git and with
        `--help` - which is what this compares, instead of trusting the section's own shape. A section that
        lost its header rows fails here even though the `#   content:` label is still correct.
        """
        sections = outline_sections(self.read("structure.txt"))
        checked = 0
        for name in self.changed_files():
            if os.path.splitext(name)[1] not in (".sh", ".bash"):
                continue
            content = self.content_of(name)
            if content is None:
                continue
            self.assertEqual(shell_rows_text(content, name), parse_section_rows(sections.get(name, [])),
                             "structure.txt does not match %s" % name)
            checked += 1
        if not any(candidate.endswith((".sh", ".bash")) for candidate in self.changed_files()):
            raise unittest.SkipTest(
                "the pull request changes no shell file, so there is no shell outline to check")
        self.assertGreater(checked, 0,
                           "no changed .sh file's content could be read from the places structure.txt "
                           "names, so nothing was checked")

    def test_no_file_type_the_outline_can_read_says_it_has_none(self):
        """.py, .sh, .md, .toml, .yaml and .json all have an outline branch; none may answer "no outline".

        A packet once answered "(no keys)" for every YAML and JSON file because the key pattern only
        understood the TOML spelling; the file existed, looked plausible, and said nothing.
        """
        for name, rows in sorted(outline_sections(self.read("structure.txt")).items()):
            if os.path.splitext(name)[1] in SUPPORTED:
                self.assertNotEqual(["(no outline for this file type)"], rows,
                                    "%s is a type outline() reads, but its section is a stub" % name)

    def test_the_packet_says_how_to_read_the_head_as_published(self):
        """The head commit is absent from the private checkout; the packet must say so and how to fetch."""
        text = self.read("published.txt")
        self.assertIn("head commit:", text)
        self.assertIn("pull/%d/head" % self.number, text)
        self.assertIn("raw.githubusercontent.com", text)
        for phrase in REWRITE_RULE_PHRASES:
            self.assertIn(phrase, text,
                          "the live published.txt does not state the rule it is documented to state: %r"
                          % phrase)
        for phrase in RENAME_RULE_PHRASES:
            self.assertIn(phrase, text,
                          "the live published.txt does not state the rename rule it is now documented to "
                          "state: %r" % phrase)

    def test_published_txt_prints_the_renames_the_exporter_holds(self):
        """The rows in the built file are the exporter's table, checked on the packet itself (item 141).

        `PublishedRenameRule` proves the script reads the table; this proves the file it wrote carries
        those same pairs, so a packet built from a tree that renames four paths cannot print two, or
        print a pair the table no longer holds. The review that cost the entry spent its pass on exactly
        one of these pairs, so the pair is the thing worth pinning - not a reworded sentence about it.
        """
        table = exported_renames()
        if table is None:
            raise unittest.SkipTest("bin/export-public.py is not in this tree, so the packet has no "
                                    "rename table to print")
        published = self.read("published.txt")
        expected = {"  %s -> %s" % (old, new) for old, new in table.items()}
        for row in sorted(expected):
            self.assertIn(row, published,
                          "published.txt does not print a rename the exporter holds: %s" % row.strip())
        printed = {line for line in published.splitlines() if line.startswith("  ") and " -> " in line}
        self.assertEqual(expected, printed,
                         "published.txt prints rename rows the exporter's table does not hold (friction "
                         "item 141): %s" % sorted(printed - expected))

    def test_the_packet_holds_the_rewrite_table_the_exporter_of_this_packet_holds(self):
        """The live half of friction item 218: the packet's rewrites.txt is this packet's own answer.

        `tests/unit/test_export_rewrites.py` pins what the generator answers and `ExportedRewriteTable`
        pins that the builder calls it; neither proves the packet a review actually reads contains that
        answer, which is the distinction friction item 45 was filed over (a script that calls a function
        and a script that writes the field are two different things). Checked on the packet built here
        rather than on `tmp/review-198`, because the built packet exists on every gate and the scratch one
        only on the host that has it.
        """
        with open(os.path.join(self.tmp, "rewrites.txt")) as handle:
            written = handle.read()
        done = subprocess.run([sys.executable, os.path.join(PACKET_REPO, "bin", "export-rewrites.py"),
                               "--packet", self.tmp, "--repo", PACKET_REPO, "--out", "-"],
                              capture_output=True, text=True)
        self.assertEqual(0, done.returncode,
                         "bin/export-rewrites.py cannot answer for a packet the script just built: %s"
                         % done.stderr.strip()[:300])
        self.assertEqual(written, done.stdout,
                         "the packet's rewrites.txt is not what bin/export-rewrites.py answers for it now")
        self.assertIn("# summary:", written,
                      "the packet's rewrites.txt has no header, so it cannot be traced to a source")

    def test_published_names_the_branch_stage_three_republishes(self):
        """published.txt has to carry the head branch, not only the head sha (friction item 28).

        Stage 3 republishes the same branch with `bin/publish-public.sh --branch` /
        `bin/publish-open-pr.py --branch`, and that branch lives only on the public remote - the
        private `origin` lists nothing but `refs/heads/main` - so the packet is the only place a
        reviewer can read it. The review of PR 77 recorded having to mint the name from the API
        because the packet gave the sha and not the branch.

        The value is checked against the pull request the packet was built for, so a packet that
        invents a branch fails as loudly as one that omits it; `meta.json` is checked too, because a
        caller reads the branch from there rather than parsing prose.
        """
        published = self.read("published.txt")
        row = next((line for line in published.splitlines() if line.startswith("head branch:")), "")
        branch = row.split(":", 1)[1].strip() if row else ""
        self.assertTrue(branch, "published.txt carries no head branch value: %r" % row)
        self.assertEqual(json.loads(self.read("meta.json")).get("head_ref"), branch,
                         "meta.json head_ref is not the branch published.txt names")
        token = mint_token()
        pull = github_get(token, "/repos/17-of-12/fleet-filter/pulls/%d" % self.number) if token else None
        if pull and pull.get("head", {}).get("ref"):
            self.assertEqual(pull["head"]["ref"], branch,
                             "the packet's branch is not pull request %d's head branch" % self.number)
        elif not pull:
            self.skipTest("the API did not answer for pull request %d" % self.number)

    def test_published_names_the_local_clone_and_tells_the_truth_about_it(self):
        """friction item 4 on live data: hashing a file as published has to be one command, not a search.

        `PublicClonePath` pins the path the script resolves; this pins what the packet *says* about it.
        The packet now probes the clone instead of assuming it, so the claim is re-derived here with the
        same git question - a packet that reports a head as present when the clone cannot resolve it is
        the same class of bug as the invented branch name in friction item 28.
        """
        published = self.read("published.txt")
        clone = published_row(published, "public clone")
        self.assertEqual(public_clone_for(), clone,
                         "published.txt names a clone other than the one the packet's own repo resolves")
        self.assertEqual(json.loads(self.read("meta.json")).get("public_clone"), clone,
                         "meta.json public_clone is not the path published.txt gives a human")
        head = published_row(published, "head commit")
        self.assertEqual(json.loads(self.read("meta.json"))["head"], head[:12],
                         "published.txt and meta.json name different head commits")
        self.assertIn("  git -C %s show %s:path/to/file" % (clone, head), published,
                      "published.txt gives no way to read a file from the clone it names")
        self.assertIn("  git -C %s show %s:path/to/file | sha256sum" % (clone, head), published,
                      "the line a reviewer hashes with is missing; only `show` is there")
        if os.path.exists(os.path.join(clone, ".git")):
            probe = subprocess.run(["git", "-C", clone, "cat-file", "-t", head],
                                   capture_output=True, text=True)
            has_head = probe.returncode == 0
            self.assertEqual(json.loads(self.read("meta.json")).get("public_clone_has_head"), has_head,
                             "meta.json and git disagree about whether the clone holds the head")
            self.assertIn("is here" if has_head else "is NOT in the clone",
                          published_row(published, "state"),
                          "published.txt does not describe the clone the way git answers")

    def test_the_packet_still_carries_the_four_it_always_did(self):
        """The new files sit beside the old ones; a packet missing the diff is worse than one missing more."""
        for name in ("diff.patch", "commits.txt", "files.txt", "meta.json"):
            self.assertTrue(os.path.getsize(os.path.join(self.tmp, name)) > 0, name)

    def test_the_packet_carries_the_pull_request_body_in_full(self):
        """friction item 147 on live data: meta.json's body is the body GitHub holds, byte for byte.

        The report was a packet, not a script - `tmp/review-150/meta.json` held 2000 characters of a
        longer body and ended at "Report mis". `MetaJsonFields` pins what the writer writes; this pins
        what a build actually wrote, by asking the same source the build asked. A body edited between the
        build and this call is the same exposure `test_published_names_the_branch_stage_three_republishes`
        already accepts for the head branch.
        """
        token = mint_token()
        pull = github_get(token, "/repos/17-of-12/fleet-filter/pulls/%d" % self.number) if token else None
        if not isinstance(pull, dict) or pull.get("number") != self.number:
            self.skipTest("the API did not answer for pull request %d" % self.number)
        self.assertEqual(pull.get("body") or "", json.loads(self.read("meta.json")).get("body"),
                         "meta.json's body is not pull request %d's body: a cap of any length turns a "
                         "long body into one that ends mid-word (friction item 147)" % self.number)

    def test_the_packet_carries_the_test_lookup_for_its_own_paths(self):
        """friction item 125 on the live packet: tests.txt is there, and it is this packet's answer.

        `tests/unit/test_packet_tests.py` pins the module and pins that `bin/review-packet.sh` calls it;
        this pins the artefact, because the way this regresses is a build that calls the module and writes
        what some other path list said - friction item 12's shape again, a value a script computes and the
        value it writes being two different things. Asking the module about the same packet and comparing
        the whole file is the only assertion that cannot be satisfied by a stub.
        """
        text = self.read("tests.txt")
        asked = subprocess.run([sys.executable, os.path.join(PACKET_REPO, "bin", "packet-tests.py"),
                                "--packet", self.tmp, "--repo", PACKET_REPO, "--out", "-"],
                               capture_output=True, text=True)
        # 0 is "every code path has a test", 1 is "one of them does not"; both are answers worth the file.
        self.assertIn(asked.returncode, (0, 1),
                      "the lookup could not answer for this packet: %s" % asked.stderr.strip()[:300])

        def without_head(body):
            """Drop the `# head:` line - HEAD is a label, not the answer this comparison is about.

            The packet's tests.txt is measured in setUpClass and this call re-asks the module minutes
            later; a commit landing in between (or during the twenty-minute measurement the newest
            pull request's file list costs) changes that line and nothing else. The failure on
            2026-12-20 (e4365dba and 2b407489 landed while the packet was being built) was two texts
            identical except for the head sha.
            """
            return "\n".join(line for line in body.splitlines() if not line.startswith("# head: "))

        self.assertEqual(without_head(asked.stdout), without_head(text),
                         "tests.txt is not what bin/packet-tests.py answers for this packet's files.json")
        for path in self.changed_files():
            self.assertIn("\n== %s\n" % path, "\n" + text,
                          "tests.txt has no section for a path the packet lists: %s" % path)

    def test_the_packet_dates_itself_and_names_the_whole_head(self):
        """friction item 41 on the packet the script wrote, not only the function that stamps it.

        PR 80's packet held `head` as twelve characters and no timestamp, so a review that finished after
        the drift timer republished the branch could not tell that the pull request had moved, and the
        verdict was earned on a commit the pull request had replaced. `test_packet_freshness.py` pins
        `stamp()`; this pins the builder, because the way the defect comes back is a `review-packet.sh`
        that stops merging those fields, or repeats the twelve-character display value where the whole
        commit belongs - the value `bin/publish-review.py --head` has to be given to pin a verdict.
        """
        meta = json.loads(self.read("meta.json"))
        self.assertTrue(FRESHNESS.is_sha(meta.get("head_sha")),
                        "meta.json carries no full head commit: %r" % (meta.get("head_sha"),))
        self.assertEqual(meta["head_sha"][:12], meta["head"],
                         "head and head_sha name two different commits")
        stamped = FRESHNESS.instant(meta.get("generated_at"))
        self.assertIsNotNone(stamped, "generated_at is not a `...Z` instant: %r"
                             % (meta.get("generated_at"),))
        self.assertLess(datetime.datetime.now(datetime.timezone.utc) - stamped,
                        datetime.timedelta(minutes=30),
                        "generated_at does not describe this build: %s" % meta["generated_at"])
        self.assertIsNotNone(FRESHNESS.instant(meta.get("pr_updated_at")),
                             "pr_updated_at is missing or unparseable: %r" % (meta.get("pr_updated_at"),))

    def test_the_packet_says_where_the_head_sits_relative_to_its_base(self):
        """friction item 129 on live data: the two numbers the header promised, checked against GitHub.

        `MetaJsonFields` proves the script writes `ahead` and `behind`; this proves the values, because
        the way they regress is a writer that emits two nulls. The packet's own answer is compared with
        the same compare call the builder makes, the way `test_published_names_the_branch_stage_three_
        republishes` compares the branch with the pull request. A packet that could not reach the endpoint
        says so in `compare_error`, and this test fails on that message rather than letting a null pair
        pass for an answer (friction item 33) as long as the endpoint answers here.
        """
        meta = json.loads(self.read("meta.json"))
        token = mint_token()
        pull = github_get(token, "/repos/17-of-12/fleet-filter/pulls/%d" % self.number) if token else None
        base = (pull or {}).get("base", {}).get("sha") or ""
        if not base:
            self.skipTest("the API gave no base sha for pull request %d" % self.number)
        self.assertEqual(base[:12], meta["base"],
                         "meta.json base is not pull request %d's base" % self.number)
        comparison = github_get(token, "/repos/17-of-12/fleet-filter/compare/%s...%s"
                                % (base, meta["head_sha"])) or {}
        if comparison.get("ahead_by") is None or comparison.get("behind_by") is None:
            self.skipTest("the compare endpoint answered nothing for %s...%s"
                          % (base[:12], meta["head_sha"][:12]))
        self.assertIsNone(meta.get("compare_error"),
                          "the packet could not answer its own fields: %s" % meta.get("compare_error"))
        self.assertEqual(comparison["ahead_by"], meta.get("ahead"),
                         "meta.json ahead is not GitHub's ahead_by for this base/head pair")
        self.assertEqual(comparison["behind_by"], meta.get("behind"),
                         "meta.json behind is not GitHub's behind_by for this base/head pair")

    def test_commits_txt_accounts_for_every_changed_path(self):
        """friction item 34 on live data: one private commit cannot account for an eight-path export.

        The live mirror of `PrivateCommitRecord`. Every path the pull request changed, and that the
        *exported* tree has any history for, must be named by the annotation - not only the head commit.
        Paths with no private history at all (the exporter generates some, like the `PUBLICATION.md`
        notes) are skipped here because the annotation reports them in its own line instead.

        The history is asked of the commit the export was cut from (friction item 102), not of the
        checkout's HEAD: when HEAD has moved on since the export was published, HEAD's answer describes
        commits the pull request cannot contain, and the packet that named them was the complaint. The
        first run after this fix is the proof the two were different - PR 122 merged, the private tree
        gained a commit, and the old probe asked for a sha the export never had.
        """
        text = self.read("commits.txt")
        self.assertTrue(private_section(text), "commits.txt carries no private-commit section at all")
        named = private_shas(text)
        exported = self.exported_private_commit()
        self.assertIn("# exported commit %s " % exported, text,
                      "the annotation describes a different commit than the export stamps: %s"
                      % exported)
        unaccounted = []
        for path in self.changed_files():
            probe = subprocess.run(["git", "-C", PACKET_REPO, "log", "-1", "--format=%h", exported,
                                    "--", path], capture_output=True, text=True)
            sha = probe.stdout.strip()
            if probe.returncode == 0 and sha and sha not in named:
                unaccounted.append(path)
        self.assertEqual([], unaccounted,
                         "changed paths with no commit in commits.txt: %s" % ", ".join(unaccounted))


if __name__ == "__main__":
    unittest.main()
