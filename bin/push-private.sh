#!/bin/bash
# push-private.sh - publish this checkout's main to the private remote, or say why it cannot.
#
# The review lane merges on GitHub and commits its fixes here; nothing used to push those commits to
# the private remote, so private origin/main lagged its own working main after every review. On
# 2026-12-07 public main held the merge and origin/main did not, which is the state in which "are we
# checked in?" cannot be answered from one glance.
#
# Called by the review worker when it closes a review, and by the dispatcher at the end of every pass -
# the pass is what retries it, because a failed push on a lane that then has nothing to do would never
# be retried.
#
# Exit codes: 0 up to date or pushed; 1 could not push; 2 could not look.
set -uo pipefail
REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
STATE=${FLEET_FILTER_STATE:-/var/lib/fleet-filter}
TOKEN_FILE=${FLEET_FILTER_TOKEN_FILE:-${STATE}/installation-token}

note() { printf 'push-private: %s\n' "$*" >&2; }

git -C "$REPO" fetch -q origin || { note "could not reach the private remote"; exit 2; }
# The contract is main -> origin/main, so only main may be published under that name. The first version
# pushed HEAD:main, which retitled the private main to whatever the checkout happened to sit on (a
# detached or parked HEAD, a lane's own branch); refusing costs nothing and keeps one answer.
BRANCH=$(git -C "$REPO" symbolic-ref --short -q HEAD) \
    || { note "HEAD is detached; refusing to guess which branch belongs on origin/main"; exit 2; }
[ "$BRANCH" = main ] || { note "HEAD is on ${BRANCH}, not main; refusing to publish it as origin/main"; exit 2; }
AHEAD=$(git -C "$REPO" rev-list --count origin/main..main 2>/dev/null) || { note "could not count"; exit 2; }
if [ "${AHEAD:-0}" -eq 0 ]; then
    note "private origin/main is at main"
    exit 0
fi
if [ ! -s "$TOKEN_FILE" ]; then
    note "${AHEAD} commit(s) ahead and no token at ${TOKEN_FILE}"
    exit 1
fi
# The token goes to git through the environment, never into argv: a command line is world-readable in ps.
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.extraheader
export GIT_CONFIG_VALUE_0="Authorization: Bearer $(cat "$TOKEN_FILE")"
if git -C "$REPO" -c credential.helper= push -q origin main:main; then
    note "pushed ${AHEAD} commit(s) to origin/main"
    exit 0
fi
note "the push failed; ${AHEAD} commit(s) are still unpublished"
exit 1
