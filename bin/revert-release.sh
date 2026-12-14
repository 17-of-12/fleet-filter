#!/bin/bash
# Undo a release that review refused.
#
# The ordering is deliberate and it has a cost: release-cve.sh merges the CVE branch into private main
# *before* the public pull request is reviewed, because the export is cut from private HEAD. If review
# then fails, private main carries a change that did not pass - and every later release builds on it.
#
# The exposure is bounded (the drift publisher refuses to export while a release pull request is open),
# but "bounded" is not "undone". This reverts the merge, records why in the CVE's lifecycle record, and
# leaves the branch and the worktree alone so the work can be fixed and released again.
#
# Usage: bin/revert-release.sh --cve CVE-2026-123456 --because "review found the marker matches benign traffic"
set -u -o pipefail

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
CVE=""; BECAUSE=""; DRY_RUN=0

# The repository venv when it exists, otherwise the interpreter on PATH. The published tree has no
# .venv, so a hardcoded path makes these scripts unrehearsable outside this host - CI proved it.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"

die() { echo "revert-release: $*" >&2; exit 1; }
note() { echo "revert-release: $*" >&2; }

for arg in "$@"; do :; done
while [ $# -gt 0 ]; do
    case "$1" in
        --cve) CVE=${2:?--cve needs an id}; shift 2 ;;
        --because) BECAUSE=${2:?--because needs a reason}; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --help|-h) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[ -n "$CVE" ] || die "--cve is required"
[ -n "$BECAUSE" ] || die "--because is required: a revert with no reason is indistinguishable from a mistake"

cd "$REPO" || die "no repository at $REPO"
git fetch -q origin || die "could not fetch"

# Prefer the fast-forward merge release-cve.sh performs: that commit is the branch tip itself.
TIP=$(git rev-parse "origin/main" 2>/dev/null) || die "cannot read origin/main"
SUBJECT=$(git log -1 --format=%s "$TIP")
if ! echo "$SUBJECT" | grep -q "$CVE"; then
    note "tip of main is: $SUBJECT"
    die "the tip of origin/main does not name ${CVE}; refusing to guess which commit to revert"
fi

[ "$DRY_RUN" -eq 1 ] && { note "would revert ${TIP} (${SUBJECT})"; exit 0; }

git reset --quiet --hard "$TIP" || die "could not move to origin/main"
git revert --no-edit "$TIP" >/dev/null 2>&1 || die "the revert conflicted - resolve it by hand, the work must not be lost"
git commit -q --amend -m "Revert ${CVE}: review refused it

${BECAUSE}

The release merged into private main before its public review by design, so a failed review leaves the
change on main. This reverts it here; the branch cve/${CVE} and its worktree are untouched, so the work
can be corrected and released again." || die "could not write the revert commit"
git push -q origin HEAD:main || die "could not push the revert"

.venv/bin/python bin/loop-state.py record "$CVE" --to working \
    --because "release reverted: ${BECAUSE}" --owner revert 2>/dev/null || true
note "reverted ${CVE} on main; branch cve/${CVE} kept"
