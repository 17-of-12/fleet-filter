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
# Two lanes mint tokens and they disagreed about where: release-cve.sh writes
# ~/.config/fleet-filter/installation-token, publish-if-drift.sh writes $STATE/installation-token. The
# push read only the state copy, so on a quiet drift day it had no token and reported the private remote
# behind. Take whichever is newest; an explicit FLEET_FILTER_TOKEN_FILE still wins.
TOKEN_FILE=${FLEET_FILTER_TOKEN_FILE:-}
if [ -z "$TOKEN_FILE" ]; then
    newest=""
    for candidate in "${STATE}/installation-token" "${HOME:-}/.config/fleet-filter/installation-token"; do
        [ -s "$candidate" ] || continue
        if [ -z "$newest" ] || [ "$candidate" -nt "$newest" ]; then
            newest=$candidate
        fi
    done
    TOKEN_FILE=${newest:-${STATE}/installation-token}
fi

note() { printf 'push-private: %s\n' "$*" >&2; }

# The dispatcher's journal is the only place a lane's result outlives its own output, and a push that
# only printed was invisible there: #95's review read the commit promise ("a failed push is now an
# outcomes row instead of a printed line") against the shipped file and found only the line. The row is
# written here now; the line stays because tests/unit/test_private_push.py pins it.
OUTCOMES="${STATE}/dispatch/outcomes.jsonl"
# One row shape for the whole journal: dispatch.py owns the schema ({at, lane, kind, outcome, exit,
# detail}) and the digest reads `outcome`. This writer used to invent a second shape ({ts, status,
# repo}), so its rows were counted in the 24h total and in no per-lane outcome - two writers, one file,
# two truths. Keys and meanings now come from dispatch.record_outcome(), which stays the definition.
record_outcome() {  # $1 exit code, $2 what happened
    local at outcome
    at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    case "$1" in
        0) outcome=pushed ;;
        *) outcome=unpublished ;;
    esac
    mkdir -p "${STATE}/dispatch" 2>/dev/null || return 0
    printf '{"at": "%s", "detail": "%s", "exit": %s, "kind": "schedule", "lane": "push-private", "outcome": "%s"}\n' \
        "$at" "$2" "$1" "$outcome" >>"$OUTCOMES" 2>/dev/null || true
}
finish() {  # every exit goes through here, so no outcome is reported without being journalled
    record_outcome "$1" "$2"
    note "$2"
    exit "$1"
}

git -C "$REPO" fetch -q origin || finish 2 "could not reach the private remote"
# The contract is main -> origin/main, so only main may be published under that name. The first version
# pushed HEAD:main, which retitled the private main to whatever the checkout happened to sit on (a
# detached or parked HEAD, a lane's own branch); refusing costs nothing and keeps one answer.
BRANCH=$(git -C "$REPO" symbolic-ref --short -q HEAD) \
    || finish 2 "HEAD is detached; refusing to guess which branch belongs on origin/main"
[ "$BRANCH" = main ] || finish 2 "HEAD is on ${BRANCH}, not main; refusing to publish it as origin/main"
AHEAD=$(git -C "$REPO" rev-list --count origin/main..main 2>/dev/null) || finish 2 "could not count"
if [ "${AHEAD:-0}" -eq 0 ]; then
    finish 0 "private origin/main is at main"
fi
if [ ! -s "$TOKEN_FILE" ]; then
    finish 1 "${AHEAD} commit(s) ahead and no token at ${TOKEN_FILE}"
fi
# The token goes to git through the environment, never into argv: a command line is world-readable in ps.
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.extraheader
export GIT_CONFIG_VALUE_0="Authorization: Bearer $(cat "$TOKEN_FILE")"
if git -C "$REPO" -c credential.helper= push -q origin main:main; then
    finish 0 "pushed ${AHEAD} commit(s) to origin/main"
fi
finish 1 "the push failed; ${AHEAD} commit(s) are still unpublished"
