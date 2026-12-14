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
#
# The journal row's `outcome` is a word this script chooses, and it is not the exit code: exit 0 covers
# two different facts, "the push happened" and "there was nothing to push", and reading `pushed` off
# the status made 17 of the last 20 rows claim a push that never ran. The three words are `pushed`,
# `up-to-date` and `unpublished`; the digest counts (lane, outcome) pairs, so a quiet day reads as a
# quiet day instead of as twenty pushes.
set -uo pipefail
REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
STATE=${FLEET_FILTER_STATE:-/var/lib/fleet-filter}
# The token file has one resolver (bin/token-file.sh). This script used to guess "newest of the
# two wins" over the paths its writers disagreed about, and the guess is what failed in the
# field: a quiet drift day left no token where the push looked. The resolver is the answer; its
# legacy window still reads the old path, and the resolver is the only place that may.
. "${REPO}/bin/token-file.sh"
TOKEN_FILE=$(token_file_use)

note() { printf 'push-private: %s\n' "$*" >&2; }

# The repository venv when it exists, otherwise the interpreter on PATH: the same resolver every other
# shell writer here carries, because an installed copy runs from /usr/local/sbin and the published
# tree has no .venv at all (publish-if-drift.sh tells why a script needs its own copy).
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"

# The dispatcher's journal is the only place a lane's result outlives its own output, and a push that
# only printed was invisible there: #95's review read the commit promise ("a failed push is now an
# outcomes row instead of a printed line") against the shipped file and found only the line. The row is
# written here now; the line stays because tests/unit/test_private_push.py pins it.
#
# Step 3 of the journal migration: the row is built by python - json.dumps is the escaper the old
# printf lacked, so a detail containing a quote or a backslash produces a parseable row instead of a
# torn one - and appended through bin/journal.py, which fsyncs the line before it returns. The old
# printf interpolated the detail into dispatch/outcomes.jsonl raw; that file is no longer written.
# Best effort, as before: the push result is its exit code and its line, and a journal that cannot be
# written must not change either - but the drop is said, because a silent one is how #95's row went
# invisible in the first place.
#
# The outcome word is passed in, not derived from the status: only the call site knows whether a push
# happened or there was nothing to push, and a mapping from the exit code cannot know.
record_outcome() {  # $1 exit code, $2 outcome word, $3 what happened
    local at
    at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if ! "$(repo_python)" - "$at" "$1" "$2" "$3" "${REPO}/bin/journal.py" "$STATE" <<'PY' 2>/dev/null
import importlib.util
import sys

at, code, outcome, detail, journal_py, state = sys.argv[1:7]
spec = importlib.util.spec_from_file_location("journal_for_push_private", journal_py)
journal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journal)
journal.append("dispatch", {"at": at, "detail": detail, "exit": int(code), "kind": "schedule",
                            "lane": "push-private", "outcome": outcome}, state=state)
PY
    then
        note "the outcome row could not be written to the journal at ${STATE}"
    fi
}
finish() {  # $1 exit code, $2 outcome word, $3 the line to say
    record_outcome "$1" "$2" "$3"
    note "$3"
    exit "$1"
}

git -C "$REPO" fetch -q origin || finish 2 unpublished "could not reach the private remote"
# The contract is main -> origin/main, so only main may be published under that name. The first version
# pushed HEAD:main, which retitled the private main to whatever the checkout happened to sit on (a
# detached or parked HEAD, a lane's own branch); refusing costs nothing and keeps one answer.
BRANCH=$(git -C "$REPO" symbolic-ref --short -q HEAD) \
    || finish 2 unpublished "HEAD is detached; refusing to guess which branch belongs on origin/main"
[ "$BRANCH" = main ] || finish 2 unpublished "HEAD is on ${BRANCH}, not main; refusing to publish it as origin/main"
AHEAD=$(git -C "$REPO" rev-list --count origin/main..main 2>/dev/null) || finish 2 unpublished "could not count"
if [ "${AHEAD:-0}" -eq 0 ]; then
    # Nothing was sent. This is the path the dispatcher takes on every quiet tick - the majority of
    # them - and it used to journal `pushed`, so the record claimed a publish twenty times over.
    finish 0 up-to-date "private origin/main is at main"
fi
if [ ! -s "$TOKEN_FILE" ]; then
    finish 1 unpublished "${AHEAD} commit(s) ahead and no token at ${TOKEN_FILE}"
fi
# The token goes to git through the environment, never into argv: a command line is world-readable in ps.
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=http.extraheader
export GIT_CONFIG_VALUE_0="Authorization: Bearer $(cat "$TOKEN_FILE")"
if git -C "$REPO" -c credential.helper= push -q origin main:main; then
    finish 0 pushed "pushed ${AHEAD} commit(s) to origin/main"
fi
finish 1 unpublished "the push failed; ${AHEAD} commit(s) are still unpublished"
