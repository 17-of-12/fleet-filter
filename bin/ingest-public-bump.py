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

Usage: ingest-public-bump.py --pr 178 [--patch-file F] [--title T]
Exit: 0 ingested or nothing to do, 1 could not (conflict, git failure), 2 could not look.
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
import urllib.request

REPO = "17-of-12/fleet-filter"
API = "https://api.github.com/repos/" + REPO
BIN = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(BIN)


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

    The title, not the author: a re-cut of a dependabot PR is opened by the release App (#178's
    branch is release/recut-146), and dependabot's own PRs share the same `chore(deps):` prefix.
    """
    return (title or "").strip().lower().startswith("chore(deps)")


def pull_details(number, value):
    """(title, state) of the pull request, or raises."""
    request = urllib.request.Request(
        API + "/pulls/%d" % number,
        headers={"Authorization": "Bearer " + value, "Accept": "application/vnd.github+json",
                 "User-Agent": "ingest-public-bump"})
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.load(response)
    return payload.get("title") or "", payload.get("state") or ""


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
            title, _state = pull_details(args.pr, value)
            if not should_ingest(title):
                return 0
            patch_text = pull_patch(args.pr, value)
        except Exception as problem:
            print("ingest-public-bump: cannot read #%d: %s" % (args.pr, problem), file=sys.stderr)
            return 2
    if not should_ingest(title):
        return 0
    if not patch_text.strip():
        print("ingest-public-bump: #%d has an empty diff; nothing to ingest" % args.pr)
        return 0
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
