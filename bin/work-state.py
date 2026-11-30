#!/usr/bin/env python3
"""Say whether a CVE worktree still has work to release, and whether the queue should hold it.

Two questions get confused by one exit code. A worker session can merge its work through the review
loop and still exit non-zero - it hit the session ceiling while tidying the evidence. The drain read
that status as "not finished", left the item queued, and the next session resumed a worktree whose
work was already published: six sessions and nine pull requests for one Drupal CVE, five of them
moving one or two files, each paying for a full three-role review.

The state here is asked of the worktree and the remote, not of the session:

  merged      the checklist passes and nothing is ahead of origin/main. Release and retire.
  ahead       the checklist passes and there are commits to release.
  incomplete  the checklist does not pass. Do not release; keep working.

Exit codes: 0 merged, 10 ahead, 11 incomplete, 2 the worktree is missing or unreadable.

Usage:
    bin/work-state.py --cve CVE-2026-132165 [--worktree PATH] [--repo PATH]
"""

import argparse
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MERGED, AHEAD, INCOMPLETE = "merged", "ahead", "incomplete"
EXIT = {MERGED: 0, AHEAD: 10, INCOMPLETE: 11}


def state(checklist_ok, ahead):
    """Map the two measurements to one answer.

    Kept as a function because the interesting part is the ordering: a passing checklist with commits
    ahead is *not* finished, and a failing checklist with nothing ahead must not be retired just
    because the tree happens to match the remote.
    """
    if not checklist_ok:
        return INCOMPLETE
    return MERGED if ahead == 0 else AHEAD


def fetch_origin(worktree):
    """Best effort: refresh the worktree's view of origin before asking what is ahead.

    A branch merged moments ago still counts as ahead until origin/main is refreshed, which is
    exactly the case this module exists to distinguish from real work. No remote and no network
    keep the old ref and the old answer: a stale answer beats no answer, and callers already treat
    an unreadable worktree as "do not retire".
    """
    subprocess.run(["git", "-C", worktree, "fetch", "-q", "origin"],
                   capture_output=True, text=True, check=False)


def ahead_count(worktree, cve):
    """How many commits the CVE branch has that origin/main does not."""
    branch = "cve/%s" % cve
    out = subprocess.run(["git", "-C", worktree, "rev-list", "--count", "origin/main.." + branch],
                         capture_output=True, text=True)
    if out.returncode != 0:
        return None
    try:
        return int(out.stdout.strip())
    except ValueError:
        return None


def checklist_passes(worktree, cve):
    """Whether bin/exploit-status.py --require-deploy passes in that worktree."""
    python = os.path.join(worktree, ".venv", "bin", "python")
    if not os.path.exists(python):
        python = sys.executable
    out = subprocess.run([python, os.path.join(worktree, "bin", "exploit-status.py"), cve,
                          "--require-deploy"], capture_output=True, text=True, cwd=worktree)
    return out.returncode == 0


def main(argv=None):
    """CLI entry point: report the state and exit with the code that describes it.

    Since bin/loop-state.py exists, this is a view: it answers the same question from one place. It is
    kept because the drain and the tests call it by name, and because a caller that only wants the git
    measurement should not have to load the record layer.
    """
    parser = argparse.ArgumentParser(description="Is this CVE worktree finished, or does it need a release?")
    parser.add_argument("--cve", required=True)
    parser.add_argument("--worktree")
    parser.add_argument("--repo", default=os.environ.get("FLEET_FILTER_REPO", REPO))
    args = parser.parse_args(argv)

    worktree = args.worktree or os.path.join(args.repo, "tmp", "worktrees", args.cve)
    if not os.path.isdir(worktree):
        print("missing")
        return 2

    fetch_origin(worktree)
    ahead = ahead_count(worktree, args.cve)
    if ahead is None:
        print("unreadable")
        return 2

    answer = state(checklist_passes(worktree, args.cve), ahead)
    print("%s (ahead=%d)" % (answer, ahead))
    return EXIT[answer]


if __name__ == "__main__":
    sys.exit(main())
