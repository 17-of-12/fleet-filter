#!/usr/bin/env python3
"""Carry a machine-checked dependency bump merged on public main into the private tree.

Why: dependabot PRs are merged by the machine check on the public repository, and the private tree
never sees the change. The next `publish-public.sh` export rsyncs the private export over the public
clone, so it would silently revert the bump - and `--verify-stamp` refuses the publish instead,
because the public tree no longer matches the stamp it carries. That is what happened with PR #178
(merged 2026-12-21T15:44Z): every drift publish and CVE release failed the stamp check until the
bump was replayed into private by hand (42f1c4b6).

So the merge path ingests first: the pull request's diff is applied to the private checkout and
committed under the worktree lock, and only then merged on public. Idempotent (a diff already in
the tree answers 0 through `git apply --reverse --check`); a diff that no longer applies answers 1
and the merge is refused rather than merged on public where private cannot carry it.

The diff is applied to the private tree and committed, so its origin decides whether it may be
applied at all (FF-S2, mirroring bin/prs-needing-review.py classify()): the head repository must be
this one and the author dependabot or the release App - the two properties a fork cannot forge,
where a title is a label anyone can type. And only dependency manifests may be applied: every path
a diff names is checked against the manifests .github/dependabot.yml configures, and anything
else - a script, a hook, a path that escapes the repository - is refused before it reaches
`git apply`. The `--patch-file` hook exists for tests and cannot carry provenance (there is no API
read to check it against); the manifest check applies to every path a diff arrives by.

Usage: ingest-public-bump.py --pr 178 [--patch-file F] [--title T]
Exit: 0 ingested or nothing to do, 1 could not (refused, conflict, git failure), 2 could not look.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import urllib.request

REPO = "17-of-12/fleet-filter"
API = "https://api.github.com/repos/" + REPO
BIN = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(BIN)

# The two authors whose diffs this script may apply, spelled as bin/prs-needing-review.py spells
# them: dependabot's own PRs, and the release App's re-cut of one (#178's branch is release/recut-146).
DEPENDABOT = "dependabot[bot]"
RELEASE_BOT = "pragma-17of12[bot]"

# The dependency manifests dependabot is configured to bump (.github/dependabot.yml: cargo in
# /gateway, pip in /), and nothing else. A diff that touches anything else is not a dependency bump
# however it is titled. The pip-ecosystem shapes this repo does not carry today (a pyproject, a
# Poetry or uv lock, a Pipfile) are listed because dependabot produces them if they ever appear;
# a diff naming anything outside this list is refused rather than applied.
MANIFESTS = (
    re.compile(r"^gateway/Cargo\.(toml|lock)$"),
    re.compile(r"^requirements[^/]*\.txt$"),
    re.compile(r"^pyproject\.toml$"),
    re.compile(r"^(poetry\.lock|uv\.lock|Pipfile(\.lock)?)$"),
)


def repo_bin(name):
    """The checkout's bin/ script, or the sibling of this copy when there is no checkout."""
    candidate = os.path.join(REPO_ROOT, "bin", name)
    return candidate if os.path.exists(candidate) else os.path.join(BIN, name)


def token():
    """A fresh installation token, or None when the minter is absent or refused."""
    minter = repo_bin("github-token.py")
    if not os.path.exists(minter):
        return None
    out = subprocess.run([sys.executable, minter], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 and out.stdout.strip() else None


def should_ingest(title):
    """True for a dependency-bump pull request: dependabot's own or a re-cut copy of one.

    The title decides the kind of pull request, never whether it is trusted - that is
    provenance()'s job, and a `chore(deps):` prefix is a label anyone can type. Both authors that
    may carry a bump arrive with the same title: dependabot's own PRs, and the release App's re-cut
    of one.
    """
    return (title or "").strip().lower().startswith("chore(deps)")


def provenance(pull):
    """(True, "") when the pull request carries an identity this ingest may apply, (False, why).

    Mirrors bin/prs-needing-review.py classify(): the head repository is this one and the author is
    dependabot or the release App - the two properties a fork cannot forge. The title is a label
    anyone can type, so it is never what admits a diff: this script applies a diff to the private
    tree and commits it, and a public repository accepts pull requests from anyone. Dependabot's own
    PRs arrive on `dependabot/*` branches; a re-cut of one is opened by the release App on
    `release/*` (#178's branch is release/recut-146).
    """
    head = (pull.get("head") or {}).get("repo") or {}
    author = (pull.get("user") or {}).get("login")
    branch = (pull.get("head") or {}).get("ref") or ""
    if head.get("full_name") != REPO:
        return False, "head is %s, not %s (fork or external branch)" % (
            head.get("full_name") or "an unknown repository", REPO)
    if author == DEPENDABOT:
        if not branch.startswith("dependabot/"):
            return False, "dependabot PR without a dependabot branch"
        return True, ""
    if author == RELEASE_BOT:
        if not branch.startswith("release/"):
            return False, "release App PR outside a release/* branch"
        return True, ""
    return False, "author is %s, not dependabot or the release App" % author


def side_path(marker):
    """The path a `---`/`+++` marker names, with git's a/ b/ prefix removed."""
    if marker == "/dev/null":
        return "/dev/null"
    for prefix in ("a/", "b/"):
        if marker.startswith(prefix):
            return marker[len(prefix):]
    return marker


def patch_files(patch_text):
    """One record per file a unified diff touches: its `diff --git` paths and its `---`/`+++` sides.

    Git keeps the file's own name on both sides of the `diff --git` header even when the file is
    created or deleted; those are marked only by the `--- /dev/null` and `+++ /dev/null` lines that
    follow, so a deletion is visible only by reading them.
    """
    files = []
    current = None
    for line in patch_text.splitlines():
        header = re.match(r"^diff --git a/(.*) b/(.*)$", line)
        if header:
            current = {"old": header.group(1), "new": header.group(2), "from": "", "to": ""}
            files.append(current)
            continue
        if current is None:
            continue
        if line.startswith("--- "):
            current["from"] = line[4:].strip()
        elif line.startswith("+++ "):
            current["to"] = line[4:].strip()
    return files


def manifests_only(patch_text):
    """(True, "") when every path the diff touches is a dependency manifest, (False, why) when not.

    The title admits the kind of pull request; this admits the diff. A patch is only as narrow as
    its headers, so every file the diff names is checked - on both its `diff --git` sides and its
    `---`/`+++` sides: nothing outside the manifests, nothing that escapes the repository (`..`, an
    absolute path), nothing that deletes a manifest - a dependency bump does not delete one. Git
    itself refuses `..` at apply time, but a refusal with a reason before the patch reaches
    `git apply` is worth more than a refusal after.
    """
    files = patch_files(patch_text)
    if not files:
        return False, "the diff names no files"
    for entry in files:
        if side_path(entry["to"]) == "/dev/null":
            return False, ("the diff deletes %s; a dependency bump does not delete a manifest"
                           % entry["old"])
        for side in (entry["old"], entry["new"], side_path(entry["from"]), side_path(entry["to"])):
            if side in ("", "/dev/null"):
                continue
            if side.startswith("/") or ".." in side.split("/"):
                return False, "path %r escapes the repository" % side
            if not any(pattern.match(side) for pattern in MANIFESTS):
                return False, "path %r is not a dependency manifest" % side
    return True, ""


def pull_payload(number, value):
    """The pull request's API payload: title, state, author, head repository and branch."""
    request = urllib.request.Request(
        API + "/pulls/%d" % number,
        headers={"Authorization": "Bearer " + value, "Accept": "application/vnd.github+json",
                 "User-Agent": "ingest-public-bump"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def pull_patch(number, value):
    """The pull request's unified diff, as GitHub renders it for the diff media type."""
    request = urllib.request.Request(
        API + "/pulls/%d" % number,
        headers={"Authorization": "Bearer " + value, "Accept": "application/vnd.github.v3.diff",
                 "User-Agent": "ingest-public-bump"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8", "replace")


def applied_state(repo, patch_text):
    """'applied', 'applies' or 'conflict': ask git, in that order."""
    for mode, word in (("--reverse", "applied"), ("", "applies")):
        args = ["git", "-C", repo, "apply"] + ([mode] if mode else []) + ["--check", "-"]
        done = subprocess.run(args, input=patch_text, capture_output=True, text=True, timeout=60)
        if done.returncode == 0:
            return word
    return "conflict"


def apply_under_lock(repo, patch_text, number, timeout=120):
    """Apply and commit the patch with bin/worktree-lock.sh held; return (code, output)."""
    # Scratch beside the repository, never in /tmp: the control node's /tmp is a tmpfs on a
    # per-user quota (bin/publish-policies.py:55 is the same shape, and
    # tests/unit/test_scratch_is_local.py refuses the default directory in any bin/ script).
    scratch = os.environ.get("FLEET_FILTER_TMP") or os.path.join(repo, "tmp")
    os.makedirs(scratch, exist_ok=True)
    handle = tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False, dir=scratch)
    try:
        handle.write(patch_text)
        handle.close()
        message = "chore(deps): ingest public bump #%d" % number
        script = "cd %s && git apply --index %s && git commit -q -m %s" % (
            shlex.quote(repo), shlex.quote(handle.name), shlex.quote(message))
        done = subprocess.run(
            ["bash", os.path.join(repo, "bin", "worktree-lock.sh"), "ingest public bump #%d" % number,
             "--", "bash", "-c", script],
            capture_output=True, text=True, timeout=timeout)
        return done.returncode, (done.stderr or done.stdout).strip()[-300:]
    finally:
        os.unlink(handle.name)


def main(argv=None):
    """Ingest one pull request's patch into the private checkout; print what happened."""
    parser = argparse.ArgumentParser(description="Carry a dependabot bump into the private tree")
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--patch-file", default="", help="read the diff from this file (tests)")
    parser.add_argument("--title", default="", help="assume this title (tests, with --patch-file)")
    args = parser.parse_args(argv)

    repo = REPO_ROOT
    if args.patch_file:
        title = args.title
        with open(args.patch_file) as handle:
            patch_text = handle.read()
    else:
        value = token()
        if value is None:
            print("ingest-public-bump: cannot mint a token", file=sys.stderr)
            return 2
        try:
            payload = pull_payload(args.pr, value)
            title = payload.get("title") or ""
            ok, why = provenance(payload)
            if not ok:
                # Refused before the diff is even fetched: an identity this script may not apply
                # is not a bump to look at, and fetching it would hand its contents to the tree.
                print("ingest-public-bump: #%d refused: %s" % (args.pr, why), file=sys.stderr)
                return 1
            patch_text = pull_patch(args.pr, value)
        except Exception as problem:
            print("ingest-public-bump: cannot read #%d: %s" % (args.pr, problem), file=sys.stderr)
            return 2
    if not should_ingest(title):
        return 0
    if not patch_text.strip():
        print("ingest-public-bump: #%d has an empty diff; nothing to ingest" % args.pr)
        return 0
    ok, why = manifests_only(patch_text)
    if not ok:
        print("ingest-public-bump: #%d refused: %s" % (args.pr, why), file=sys.stderr)
        return 1
    state = applied_state(repo, patch_text)
    if state == "applied":
        print("ingest-public-bump: #%d is already in the private tree" % args.pr)
        return 0
    if state == "conflict":
        print("ingest-public-bump: #%d does not apply to the private tree; not merging it on public "
              "where private cannot carry it" % args.pr, file=sys.stderr)
        return 1
    code, output = apply_under_lock(repo, patch_text, args.pr)
    if code != 0:
        print("ingest-public-bump: could not commit #%d (exit %d): %s" % (args.pr, code, output),
              file=sys.stderr)
        return 1
    print("ingest-public-bump: ingested #%d into the private tree" % args.pr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
