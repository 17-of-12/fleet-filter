#!/usr/bin/env bash
# release-cve.sh - take a finished CVE worktree to a merged release without a human in the path.
#
# What it does, in order:
#   1. takes the shared worktree lock (friction-262: it used to come last, so a checkout held by
#      another writer paid for the whole gate before it learned to defer)
#   2. requires the worktree's checklist to be complete (`exploit-status --require-deploy`)
#   3. runs the gate in the worktree - nothing leaves without it
#   4. merges the cve/<CVE> branch into main (fast-forward only, so the branch must be current)
#   5. publishes through a pull request, then spawns the reviewer agent and merges on PASS
#
# What it refuses:
#   - a branch that is not based on current main (rebase first: the release must be reviewable)
#   - an incomplete checklist, a failing gate, a dirty worktree, or a checkout another writer holds
#
# The public repository is a derived export, so "deploy" here means: the fix is in the tree everyone
# else fetches. Policy distribution to hosts is their own pull, on their own timer.
#
# Usage:
#   release-cve.sh --cve CVE-2026-115560
#   release-cve.sh --cve CVE-2026-115560 --no-merge
#   release-cve.sh --cve CVE-2026-115560 --pr-only   # already merged; open the pull request only
#
# Exit status: 0 released and merged, or 0 with nothing to release, 1 refused or failed, 2 review
# failed, 75 the gate could not run (something else holds a lock it needs) - deferred, not refused.

set -euo pipefail

REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}

# The venv of a checkout - the repository by default, or pass the path of one - otherwise the
# interpreter on PATH. The published tree has no .venv, and a relative path is also wrong for any
# caller whose cwd is not the repository. The work below happens in a worktree, so its callers pass
# $WORKTREE rather than the repository's own venv.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"


CVE=""
OPEN_ONLY=0
# --pr-only: the work is already on private main (a session merged and died before opening the pull
# request - CVE-2026-150728 and CVE-2026-146888) and only the publish step is missing. Skips the
# worktree, the checklist, the gate and the merge; runs the publish through a pull request.
PR_ONLY=0
WORKTREE=""
CLONE="${REPO}/tmp/public-clone"
# The token file has one resolver (bin/token-file.sh): this script's default used to be the
# legacy home path while publish-if-drift.sh answered with the state root, and the gap was
# bridged by a newest-wins guess that failed in the field. The resolver is the answer, and it
# exports it, so the children this script spawns read the file it reads.
. "${REPO}/bin/token-file.sh"
TOKEN_FILE="$FLEET_FILTER_TOKEN_FILE"

# The private checkout is written by three timers (the merge and export below, the review fix loop
# in pr-review-worker.sh, the drift export in publish-if-drift.sh). Sourced rather than wrapped,
# so the locked commands can be functions of this script and their exits behave exactly as they
# do unwrapped.
. "${REPO}/bin/worktree-lock.sh"

die() { echo "release-cve: $*" >&2; exit 1; }
note() { echo "release-cve: $*" >&2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --cve) CVE=${2:?--cve needs an id}; shift 2 ;;
        --worktree) WORKTREE=${2:?--worktree needs a path}; shift 2 ;;
        --open-only) OPEN_ONLY=1; shift ;;
        --pr-only) PR_ONLY=1; shift ;;
        --help|-h) sed -n '3,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

[ -n "$CVE" ] || die "--cve is required"
WORKTREE=${WORKTREE:-${REPO}/tmp/worktrees/${CVE}}
if [ "$PR_ONLY" -eq 0 ]; then
    [ -d "$WORKTREE" ] || die "no worktree for ${CVE} at ${WORKTREE}"
fi

# The rust half of the gate needs the toolchain ADR-0001 pins. On this host it is a rustup install in
# ~/.cargo/bin, which a login shell puts on PATH and a systemd-started worker session does not, so the
# gate printed `rust: cargo not on PATH` and the release died on a green tree. Add it when it exists;
# say nothing when it does not, because check.sh already reports a missing toolchain as a failure.
if [ -d "$HOME/.cargo/bin" ] && ! command -v cargo >/dev/null 2>&1; then
    PATH="$HOME/.cargo/bin:$PATH"
    export PATH
fi

# An installation token lives one hour, and publish-public.sh mints one on demand for exactly that
# reason - but this script always handed it a file, so the token written by the session that opened
# the first PR was reused five hours later and the branch push died with
# `fatal: could not read Username for 'https://github.com'`: git's fallback when the token in
# http.extraheader is refused. Refresh a token that is past its lifetime, and fail here rather than
# at the push. A personal access token (ghp_/github_pat_) has no lifetime, so it is left alone.
# A MISSING file mints too, not only a stale one. The check used to require the file to exist
# before it would refresh it, so a token file removed by a credential rotation sent the release on
# to the push with a path that did not exist, and the failure surfaced as `could not read Username`
# several steps later. The token is regenerable in one call; treat absence as staleness.
TOKEN_MAX_AGE=${FLEET_FILTER_TOKEN_MAX_AGE:-3300}
# The file that is checked is the one that holds the token now (token_file_use): during the
# resolver's legacy window that is the old path, while a mint still writes the new path - the
# file the publisher reads afterwards.
NEED_TOKEN=0
TOKEN_SOURCE=$(token_file_use)
if [ ! -s "$TOKEN_SOURCE" ]; then
    NEED_TOKEN=1
elif head -c 4 "$TOKEN_SOURCE" | grep -q '^ghs_' &&
        [ $(( $(date +%s) - $(stat -c %Y "$TOKEN_SOURCE") )) -gt "$TOKEN_MAX_AGE" ]; then
    NEED_TOKEN=1
fi
if [ "$NEED_TOKEN" = 1 ]; then
    note "${TOKEN_FILE} is absent or older than ${TOKEN_MAX_AGE}s; minting a fresh installation token"
    # Q4-03/FF-L1: the token must never land in a file the group or others can read, even for the
    # moment it takes to mint. The redirect creates the file before github-token.py writes anything,
    # so umask 077 applies inside a subshell - the tightened umask cannot leak into the rest of the
    # script - and a mint that fails partway removes its residue instead of leaving a partial token
    # file (readable under whatever umask the session happened to carry) behind the die.
    ( umask 077; "${REPO}/bin/github-token.py" >"${TOKEN_FILE}.new" ) \
        || { rm -f "${TOKEN_FILE}.new"; die "could not mint a GitHub token"; }
    # chmod, not only umask: a `.new` left behind by an older version of this script could exist
    # with 644, and a redirect truncates a file without changing its mode.
    if chmod 600 "${TOKEN_FILE}.new"; then
        mv "${TOKEN_FILE}.new" "$TOKEN_FILE"
    else
        rm -f "${TOKEN_FILE}.new"
        die "could not secure the freshly minted token"
    fi
fi
# Whatever the mint left behind, the file that now holds the token is what the publisher is
# handed: the new path once it holds a token, the legacy one only until something mints.
TOKEN_FILE=$(token_file_use)

# Nothing ahead of main means the work is already published. The `merge --ff-only` below is a no-op in
# that case, so without this guard the script opens a pull request carrying no change and the review
# loop spends an hour reviewing the empty set - which it did, repeatedly, on CVE-2026-132165.
# The count is only as good as the ref it is measured against: a branch merged minutes ago still
# reads as ahead until the worktree's origin/main is refreshed, and that is the case this guard
# exists to catch. Refresh it here (the merge below refetches $REPO anyway) and fail open when the
# remote is unreachable, keeping the previous ref rather than refusing the release.
if [ "$PR_ONLY" -eq 0 ]; then
git -C "$WORKTREE" fetch -q origin 2>/dev/null || true
AHEAD=$(git -C "$WORKTREE" rev-list --count "origin/main..cve/${CVE}" 2>/dev/null || echo "")
if [ -n "$AHEAD" ] && [ "$AHEAD" -eq 0 ]; then
    note "${CVE}: nothing to release (cve/${CVE} has no commits ahead of origin/main)"
    exit 0
fi

# friction-262: the lock came last. The gate ran unlocked and only the merge asked for the checkout,
# so a release spent twenty-five minutes measuring a tree and then found the checkout held - by
# bin/publish-if-drift.sh, which holds that same lock across its own gate and export, another
# twenty-five minutes of the hour - deferred with exit 75, and every retry paid the full gate again
# before it could even ask. The lock now comes first and the checklist, the gate and the merge run
# inside one locked section, which is what publish-if-drift.sh does for its gate and export for the
# stated reason: "the gate judges a tree and the export ships it, so a commit landing in between
# would publish a tree the gate never saw". A busy checkout now costs one second, and no other writer
# can move main between the release measuring a tree and merging it.
#
# The scope call, written down because holding costs something: a release now occupies the shared
# checkout lock for as long as its gate takes, so a publish-if-drift or pr-review tick that lands in
# that window skips its turn - a busy lock refuses rather than queues. That is the behaviour and not
# a side effect: publish-if-drift already refuses to export while a release pull request is open, so
# publishing was going to wait for the release anyway, and the release is the rarest of the three
# writers this lock has. What would change the call: releases far more often than one per CVE, or a
# new writer that needs the checkout mid-gate for something other than moving main. The cheaper
# alternative - probe the lock before the gate, then take it at the merge as before - was rejected
# because it only moves the loss: a peer that takes the lock during the gate still costs the release
# the merge it just paid for, and a probe that passes is a promise the next second does not keep.
#
# Everything under the lock is a function of this script rather than an inline block, because
# worktree_lock's sourced mode runs its command in the calling shell: an `exit` inside that command
# exits the script, exactly as it does unwrapped (see bin/worktree-lock.sh).
checklist_gate_and_merge() {
    note "checklist: ${CVE}"
    "$(repo_python "$WORKTREE")" "$WORKTREE/bin/exploit-status.py" "$CVE" --require-deploy || \
        die "the checklist is incomplete; a release is not the step that fixes that"

    note "gate in the worktree"
    # The gate answers with three statuses, not two (friction-194), and this is the caller that got
    # hurt: 75 means a step could not run because another actor holds a lock - the cargo lock is one
    # per `CARGO_TARGET_DIR`, and every worktree on this host shares the default one - so the tree
    # was never measured. Dying there let a different lane's build refuse this branch (the release of
    # 17:36 died with every other step PASS, 35 minutes after the same commit's own gate had passed),
    # so the release defers with the same code and fires again on the next tick. 1 still means the
    # gate read the tree and did not like it.
    local gate_status=0
    ( cd "$WORKTREE" && VENV="$WORKTREE/.venv" PYTHONS="${PYTHONS:-$(repo_python "$WORKTREE")}" \
        TIMEOUT=900 bin/check.sh --all ) || gate_status=$?
    if [ "$gate_status" -eq 75 ]; then
        note "gate could not run (exit 75): the tree is unmeasured, so nothing merges and nothing is refused"
        note "this release defers and runs again on the next tick"
        # Returned, not exited: the caller exits with it once the lock is released, so a deferral
        # does not leave the holder sidecar naming a release that has already finished.
        return 75
    fi
    [ "$gate_status" -eq 0 ] || die "the gate failed in the worktree (exit ${gate_status})"

    [ -z "$(git -C "$WORKTREE" status --porcelain)" ] || die "the worktree has uncommitted changes"
    git -C "$WORKTREE" rev-parse --verify --quiet "cve/${CVE}" >/dev/null \
        || die "expected branch cve/${CVE}"

    note "merging cve/${CVE} into main (fast-forward only)"
    merge_cve_into_main
}

# The merge itself, called from the locked section above rather than passed to the lock itself.
merge_cve_into_main() {
    # Explicit failure clauses inside the locked function: the lock call runs the function in a
    # context where set -e is ignored, so a bare `git fetch` would fall through to the merge on a
    # stale origin instead of aborting.
    # The merge lands on main, not on whatever branch the primary checkout is on: a lane runs beside
    # it and the primary's HEAD is the lane's branch, and an unguarded merge there moved the commit
    # onto the lane branch while the push below still sent main - an unrelated main, or a misleading
    # failure. An uncommitted checkout refuses the switch, and that is the truth: the release must
    # not land on top of a half-finished lane.
    # Quote git rather than restating it: the failure a lane host actually hits is
    # "fatal: 'main' is already used by worktree at ...", which the fixed message described as
    # "not on main or is dirty" and sent the operator looking at the wrong checkout.
    # Switching branches with uncommitted tracked work would carry it across (or fail): refuse, naming
    # the paths, only for that case. On main the normal merge stays as it was - a friction session
    # editing the shared checkout for up to two hours must not fail every release - and git's own
    # refusals (not a fast-forward, or local changes would be overwritten) are quoted verbatim, because
    # "not a fast-forward; rebase the branch" sent the operator to the wrong repair for a dirty tree.
    local current changed
    current=$(git -C "$REPO" symbolic-ref --quiet --short HEAD 2>/dev/null || echo "")
    if [ "$current" != "main" ]; then
        changed=$(git -C "$REPO" status --porcelain --untracked-files=no 2>/dev/null | head -5)
        [ -z "$changed" ] || die "the checkout is on '${current}' with uncommitted work; not switching branches under it: ${changed}"
    fi
    if ! reason=$(git -C "$REPO" checkout -q main 2>&1); then
        die "could not checkout main: ${reason}"
    fi
    git -C "$REPO" fetch -q origin || die "could not fetch origin"
    if ! reason=$(git -C "$REPO" merge --ff-only "cve/${CVE}" 2>&1); then
        die "merge refused: ${reason}"
    fi
    git -C "$REPO" push -q origin main || die "could not push main"
}

# The locked section's status is the script's: 75 means the checkout was busy (worktree-lock's own
# answer, and a release that skips its turn fires again on the next tick) or the gate could not
# measure the tree; a die inside the function has already exited the script with 1.
worktree_lock "release-cve ${CVE}: gate and merge" -- checklist_gate_and_merge || exit $?
fi

note "publishing through a pull request"
# One branch per CVE, reused: a second release of the same CVE updates that pull request rather than
# adding another. The name is derived, not dated, for exactly that reason.
RELEASE_BRANCH="release/$(echo "$CVE" | tr 'A-Z' 'a-z')"
# The message states what the release carries. A subject naming only the CVE tells a reader of the
# public repository nothing about the seventy files of tooling that arrive with it.
RELEASE_MESSAGE="signatures: ${CVE}

${CVE} signature, ledger verdict and the evidence the verdict cites."
# The export reads the private tree and writes the clone: without the lock it reads the tree in
# whatever state a merge above, or the review fix loop, is leaving it in - a file mid-write, or a
# half-merged tree, exported as a release. publish-public.sh already holds the clone lock; this is
# the half that covers the private checkout.
BRANCH=$(worktree_lock "release-cve ${CVE}: publish" -- \
    bin/publish-public.sh --worktree "$CLONE" --token-file "$TOKEN_FILE" --pr --branch "$RELEASE_BRANCH" \
    --message "$RELEASE_MESSAGE" 2>&1 | tee /dev/stderr |
    sed -n -e 's/^publish-public: release branch: \([^ ]*\).*/\1/p' \
           -e 's/^publish-public: pushed branch \([^ ]*\).*/\1/p' \
           -e 's/.*branch \([^;]*\);.*/\1/p' | tail -1)
[ -n "$BRANCH" ] || die "the publisher did not report a branch"

PR=$(bin/publish-open-pr.py --branch "$BRANCH" --title "signatures: ${CVE}" \
    --body "Automated release for ${CVE}; checklist and gate passed in the worktree.") || die "could not open the PR"
# The transition could fail silently before: CVE-2026-128988's PR #161 opened at 19:45:48Z, the record
# stayed in `working`, and when the session hit its ceiling the queue entry was retired so the
# dispatcher skipped the record as unreadable. Say so when it fails instead of swallowing it.
if ! RECORD_ERR=$("$(repo_python)" bin/loop-state.py record "$CVE" --to reviewing --force \
        --because "release pull request #${PR} open" --owner release 2>&1 >/dev/null); then
    note "warning: the lifecycle record did not move to reviewing: ${RECORD_ERR}"
fi
note "pull request #${PR} (an existing one for this CVE is reused, not duplicated)"
note "pull request #${PR}"

# The review is a fleet-filter-reviewer subagent, dispatched by the session that called this script: a shell
# process cannot spawn a subagent, and re-implementing one with `pi --print` would silently be a
# different reviewer with a different prompt. So the contract is: this script opens the PR and prints
# the number; the session reviews it, posts the verdict with bin/publish-review.py, and merges.
note "PR=${PR}"
cat <<CONTRACT
The pull request is open. The session that dispatched this work now:

  1. bin/review-packet.sh --pr ${PR} --out tmp/review-${PR}
     -> diff.patch (the content), commits.txt (what the commits claim), files.txt (scope),
        meta.json (base/head, ahead/behind, mergeability)
  2. spawn a subagent of the read-only review class (fleet-filter-reviewer) over that directory, and tell it
     to review ADVERSARIALLY - assume the change is wrong and try to prove it - on BOTH:
       content:  the counterexample, the request that slips past the new rule, the test that passes
                 for the wrong reason, the doc sentence the code does not support
     Priority order - spend the review where it pays:
       1. correctness and security of the content (the defect that ships)
       2. the git record: message vs what it touches, unrelated changes, branch currency
       3. style and naming, only where it obscures meaning - formatting is CI's job, not the
          reviewer's, and a reviewer that re-litigates rustfmt has no budget left for the defect
       git:      does every commit message match what that commit touches; does the PR carry changes
                 unrelated to its stated purpose; is the branch based on current main; is a file
                 changed that the description never mentions
  3. VERIFY the reviewer's claims yourself before anything goes out: open every file it names, confirm
     every line it cites, and check the commit claims against git. Neither agent's word is evidence.
  4. bin/publish-review.py --pr ${PR} --verdict <pass|fail> --notes "reviewer (adversarial, content+git):
     <the reviewer's verdict> | verifier: <which findings you confirmed and which you refuted, with
     the measurement> | verified by primary: <what you opened, what you found>"
  5. on pass, once the gate check reports: bin/publish-review.py --pr ${PR} --merge-only
CONTRACT
[ "$OPEN_ONLY" -eq 1 ] || note "waiting for the session to review; nothing else to do here"
exit 0
