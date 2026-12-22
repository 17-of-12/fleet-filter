#!/usr/bin/env python3
"""Re-cut a pull request whose base went stale, from its own commits.

Strict required checks compare the commit being merged, so once main moves, a pull request cannot be
merged: the rebase merge produces a commit neither check ran on. The escape is to rebase the branch onto
current main and open it again - which is mechanical, and which used to be a thing a person did by hand.

This does it from the pull request's own commits (`pull/N/head`), so it works the same for a release
branch and for a dependabot bump: nothing is reconstructed from the private tree, and the content that
was reviewed is the content that moves.

Replaying the commits is the default, not the only form (friction-165). A branch whose commits main
already carries - a superseded drift branch, or a release branch that is a stack of whole-tree export
snapshots - cannot be replayed: two sides edited the same line and `git rebase` stops with exit 1 even
though the branch's content is obvious. The tool now falls back to a single commit over main, and
`--squash` asks for that form directly. See `rebase_onto` for what each form does and which ones are a
person's decision.

Usage: recut-pr.py --pr 23 [--dry-run] [--squash]
Exit: 0 re-cut, 1 could not (conflict, missing branch), 2 nothing to do (base already current).
"""

import argparse
import json
import os
import subprocess
import base64
import sys

REPO = "https://github.com/17-of-12/fleet-filter.git"
OWNER_REPO = "17-of-12/fleet-filter"


def run(args, cwd=None, check=True, env=None):
    """Run a command, returning stdout; raise with its stderr when it fails and check is set.

    `env` is passed through unchanged when given and left as None otherwise, which subprocess
    treats as "inherit". It exists because auth_push carries the App token in the environment:
    the parameter was omitted here once and every stale-base re-cut died with a TypeError before
    touching git, which the mocked push test could not see (a `**kwargs` fake accepts anything).
    """
    done = subprocess.run(args, cwd=cwd, capture_output=True, text=True, env=env)
    if check and done.returncode != 0:
        raise RuntimeError("%s failed: %s" % (" ".join(args), done.stderr.strip()[:400]))
    return done.stdout.strip()


def api(path, method="GET", body=None):
    """One GitHub API call with the App token."""
    import urllib.request
    token = run([os.path.join(os.path.dirname(os.path.abspath(__file__)), "github-token.py")])
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        "https://api.github.com/repos/%s%s" % (OWNER_REPO, path), method=method, data=data,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "User-Agent": "recut-pr", "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read()
        return json.loads(raw) if raw else None


def auth_push(clone, branch):
    """Push a branch, authenticating with the App token as a one-shot config value.

    The clone is anonymous - the repository is public - so a bare `git push` reached the server with no
    credentials and died with "Invalid username or token". The token goes in the environment rather
    than in argv or in the clone's config: argv is world-readable in `ps` on a host that runs agent
    sessions and a victim lab as children of the same account (the reason bin/publish-site.sh uses
    GIT_CONFIG_COUNT instead of `-c`, and review-packet.sh passes curl a file descriptor), and the
    config file would leave the token on disk in tmp/recut-clone.
    """
    token = run([os.path.join(os.path.dirname(os.path.abspath(__file__)), "github-token.py")])
    basic = base64.b64encode(("x-access-token:" + token).encode()).decode()
    run(["git", "push", "--quiet", "origin", branch], cwd=clone,
        env=dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.extraheader",
                 GIT_CONFIG_VALUE_0="Authorization: basic " + basic))


# The three forms a re-cut takes, reported back to the caller so a log says which one happened.
REBASED = "rebased onto main"
MERGED = "one commit of main and the branch, merged"
SQUASHED = "one commit of the branch's tree over main"


def tree_merge(clone, base_sha, head_sha):
    """Merge two commits' trees the way git would; return the merged tree oid, or None if it conflicts.

    `git merge-tree --write-tree` runs git's own merge (the ort algorithm) without a working tree: it
    writes the result into the object database and prints the tree oid, and exits non-zero when the
    content conflicts. That answer is what separates the two failures a re-cut can hit - main already
    carrying the branch's changes, which merges, and main disagreeing with the branch about a line,
    which does not. Only the second needs a person, and only the second may discard a side.

    A git without `--write-tree` (before 2.38) exits 129 with a usage error, which reads as a conflict
    here and lands the caller on the same answer as any other unresolvable merge.
    """
    done = subprocess.run(["git", "merge-tree", "--write-tree", base_sha, head_sha],
                          cwd=clone, capture_output=True, text=True)
    if done.returncode != 0 or not done.stdout.strip():
        return None
    return done.stdout.splitlines()[0].strip()


def tree_cost(clone, base_sha, head_sha):
    """Count what swapping `base_sha`'s tree for `head_sha`'s costs: (added, modified, deleted, renamed).

    Friction-184. When the rebase conflicts *and* the two trees conflict, the tool refuses and asks for
    `--squash`, but it printed no number to weigh, so the session on #168 had to run the diff itself
    (`0 deletions, 117 additions, 16 modifications` against main) before it could tell that taking the
    branch's tree cost nothing - and only then land the release. A refusal that asks a person to decide
    has to carry what that person decides on, so the refusal now reports the measurement instead of
    leaving it to be re-derived.

    A rename (`R100\told\tnew`) is counted apart from the three: it is neither an add nor a change of
    the path the caller is choosing between, and reading `R100` as a status letter would silently drop
    every renamed path from the count. A type change (`T`, a file replaced by a symlink, a mode-only
    edit git reports this way) is counted with the modifications: the path did change, and dropping a
    status the tuple has no bucket for is the same defect as reading `R100` as one letter - a number
    that reads confidently and is not the measurement.

    Rename detection is pinned with `-c diff.renames=true` rather than inherited from the clone: a
    repository configured `diff.renames=false` reports the same `git mv` as `A new.txt` *and*
    `D old.txt`, so the reported cost would depend on the operator's git config instead of on the trees.
    """
    counts = {"A": 0, "M": 0, "D": 0, "R": 0, "T": 0}
    for line in run(["git", "-c", "diff.renames=true", "diff", "--name-status", base_sha, head_sha],
                    cwd=clone).splitlines():
        fields = line.split("\t")
        if fields and fields[0][:1] in counts:
            counts[fields[0][:1]] += 1
    return counts["A"], counts["M"] + counts["T"], counts["D"], counts["R"]


def refusal(git_error, cost):
    """Compose the refusal of a conflicting re-cut, so the CLI cannot print the answer without the cost.

    Verified on #185: the first version appended the counts *after* git's rebase stderr, and `main()`
    prints `message[:500]`. On the shape the report described, git's stderr alone is 474 characters, so
    the numbers began at character 721 - computed, formatted, returned, and never shown. The measurement
    leads and the git error follows, which is also the order a person reads it in: what the squash costs,
    why the tool will not choose it, then the raw git output behind it.
    """
    added, modified, deleted, renamed = cost
    return ("measured against main that is %d added, %d modified, %d deleted, %d renamed path(s)\n"
            "main and the branch disagree about content, so no form of re-cut is mechanical: re-run "
            "with --squash to re-cut the branch's tree as one commit over main, which is the call that "
            "the branch's copy of every path wins.\n%s"
            % (added, modified, deleted, renamed, git_error))


def commit_over_main(clone, tree, main_sha, head_sha, branch, subject):
    """Point `branch` at one commit of `tree`; return the sha. Parents are main and head_sha.

    Two parents rather than one is deliberate. A single parent - what a person did by hand on #160
    (`git commit-tree <branch^{tree}> -p main`) - throws away the link to the commit that was reviewed;
    two parents keep the replaced pull request's head an ancestor of its replacement, which is the
    guarantee friction-41 asked for and friction-184 found missing when a re-cut orphaned de1b4f61.
    """
    sha = run(["git", "commit-tree", tree, "-p", main_sha, "-p", head_sha, "-m", subject], cwd=clone)
    if not sha:
        raise RuntimeError("git commit-tree in %s printed no object id" % clone)
    run(["git", "checkout", "--quiet", "-B", branch, sha], cwd=clone)
    return sha


def rebase_onto(clone, head_sha, branch, main_sha=None, squash=False):
    """Move the branch to head_sha and get it onto current main; return (ok, what_happened).

    Split out so it can be tested against a throwaway repository: this is the part that decides whether
    a re-cut keeps the content, and a conflict here must stop rather than drop a change. On success the
    second half names the form used; on failure it is the reason, and nothing is pushed.

    Three forms, tried in this order. Replaying commits that main already carries is the one thing a
    re-cut must not insist on (friction-165, and again in friction-171 and friction-184):

    * rebase (default, tried first) - replay the branch's commits onto origin/main. Linear history,
      and what a normal branch (a dependabot bump, a one-commit fix) needs.
    * merge (tried when the rebase conflicts) - one commit whose tree is git's three-way merge of main
      and the branch. Nothing is dropped and nobody is needed: this is where a superseded drift branch
      or a stack of whole-tree snapshots lands, because the branch and main hold the same content in
      different commits.
    * squash (`--squash`, and the only form a real content conflict can take) - one commit of the
      branch's own tree over main. That is a decision, not a mechanical step: it says the branch's copy
      of every path wins over main's, so the tool refuses to make it silently and asks for the flag,
      and the refusal carries the numbers the decision needs (`tree_cost`, friction-184) rather than
      making the caller measure the cost of its own answer.
    """
    run(["git", "checkout", "--quiet", "-B", branch, head_sha], cwd=clone)
    if main_sha is None:
        main_sha = run(["git", "rev-parse", "origin/main"], cwd=clone)
    if not squash:
        done = subprocess.run(["git", "rebase", "origin/main"], cwd=clone, capture_output=True,
                              text=True)
        if done.returncode == 0:
            return True, REBASED
        run(["git", "rebase", "--abort"], cwd=clone, check=False)
        merged = tree_merge(clone, main_sha, head_sha)
        if merged:
            commit_over_main(clone, merged, main_sha, head_sha, branch,
                             "Re-cut onto main: the branch could not be rebased, so its content was "
                             "merged with main's in one commit.")
            return True, MERGED
        return False, refusal(done.stderr.strip() or done.stdout.strip(),
                              tree_cost(clone, main_sha, head_sha))
    tree = run(["git", "rev-parse", "%s^{tree}" % head_sha], cwd=clone)
    commit_over_main(clone, tree, main_sha, head_sha, branch,
                     "Re-cut %s onto main as one commit of its tree." % branch)
    return True, SQUASHED


def main(argv=None):
    """CLI entry point: rebase the pull request onto main, push, replace it."""
    parser = argparse.ArgumentParser(description="Re-cut a pull request on current main")
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--clone", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                        "..", "tmp", "recut-clone"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--squash", action="store_true",
                        help="skip the rebase and cut one commit of the branch's tree over main: the "
                             "form for a branch whose commits main already carries, and the only form a "
                             "real content conflict can take (the branch's copy of every path wins)")
    args = parser.parse_args(argv)

    pull = api("/pulls/%d" % args.pr)
    base = (pull.get("base") or {}).get("sha")
    # The pull request's own head, taken from the API and used by name below. `git checkout FETCH_HEAD`
    # after `git fetch origin main pull/N/head` resolves to *main*: FETCH_HEAD records the fetched refs
    # in order and the first is main, so the re-cut branch was created at main and the pull request's
    # content was left behind - and pushing it as the head of a new pull request would have failed with
    # "no commits between main and release/recut-N".
    head_sha = (pull.get("head") or {}).get("sha")
    main_sha = (api("/git/refs/heads/main").get("object") or {}).get("sha")
    if base == main_sha:
        print("recut: base is current; nothing to do")
        return 2

    title = pull.get("title") or "release"
    clone = os.path.abspath(args.clone)
    if not os.path.isdir(os.path.join(clone, ".git")):
        run(["git", "clone", "--quiet", REPO, clone])
    run(["git", "fetch", "--quiet", "origin", "main", "pull/%d/head" % args.pr], cwd=clone)
    branch = "release/recut-%d" % args.pr

    if args.dry_run:
        print("recut: would %s and push %s" % (
            "re-cut pull/%d/head as one commit of its tree over main" % args.pr if args.squash else
            "rebase pull/%d/head onto main, or one merged commit if the rebase conflicts" % args.pr,
            branch))
        return 0

    ok, message = rebase_onto(clone, head_sha, branch, main_sha=main_sha, squash=args.squash)
    if not ok:
        # Printed whole. The 500-character cut here is what made the first version of the measured
        # refusal inert (see `refusal`): the message is the deliverable, and it is short.
        print("recut: the branch conflicts with main; a person has to resolve it:\n" + message)
        return 1
    auth_push(clone, branch)

    new = api("/pulls", "POST", {"title": title, "head": branch, "base": "main",
                                 "body": (pull.get("body") or "")
                                 + "\n\nRe-cut from #%d on current main (%s): strict required checks "
                                   "compare the commit being merged." % (args.pr, message)})
    api("/issues/%d/comments" % args.pr, "POST",
        {"body": "Superseded by #%d, re-cut on current main. The base had moved, so a merge would have "
                 "landed a commit neither check ran on." % new["number"]})
    api("/pulls/%d" % args.pr, "PATCH", {"state": "closed"})
    print("recut: #%d closed, #%d open on %s (%s)" % (args.pr, new["number"], branch, message))
    return 0


if __name__ == "__main__":
    sys.exit(main())
