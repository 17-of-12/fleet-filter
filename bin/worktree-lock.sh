#!/usr/bin/env bash
# worktree-lock.sh - one lock for the private checkout, which has three writers and no owner.
#
# The three writers:
#   * bin/release-cve.sh merges cve/* into main
#   * the fix loop in bin/pr-review-worker.sh commits the session's fixes on main
#   * bin/publish-if-drift.sh gates and exports the tree
#
# Each arrives on its own timer and finds the checkout in whatever state the other two left it.
# That is how an agent session's edit silently replaced the primary's edit to the same file twice:
# the second writer had no way to know the first was mid-write. The public clone already had a lock
# (publish-public.sh holds publish-public.lock, because it is the only place that touches the
# clone); the private checkout was the side that did not.
#
# The lock refuses rather than queues. These callers are timers: a writer that waits an hour for
# the lock would then publish a tree the holder has already replaced, so a busy lock is a skipped
# run, not a queued one - the skipped run fires again on the next tick. The exit status is 75
# (EX_TEMPFAIL), a code the callers do not use for any other failure, so "the worktree was busy"
# is distinguishable from "the work failed".
#
# Usage, two modes:
#
#   bin/worktree-lock.sh <name> -- <command...>
#       Wrapper: the command runs in a child shell and its exit status is returned.
#
#   source bin/worktree-lock.sh
#   worktree_lock <name> -- <command...>
#       Sourced: the lock is held in the calling shell and the command runs there, so the command
#       can be a function of the caller and an `exit` inside it exits the caller, exactly as it
#       does unwrapped. Use this mode to wrap a block of the script.
#
# <name> is what the caller is about to do, because the refusal line names the holder:
# "the worktree is locked by release-cve CVE-...: merge to main".
#
# The lock is $FLEET_FILTER_STATE/worktree.lock (default /var/lib/fleet-filter/worktree.lock).
# A sidecar, $FLEET_FILTER_STATE/worktree.lock.holder, carries the holder's name so a refused
# caller can say who is holding; it is best-effort - a holder killed with SIGKILL leaves it
# behind, and the next successful acquire overwrites it.
#
# The fd is 8: fd 9 is what the per-script locks of the scripts that source this file use, and
# publish-public.sh's own fd 8 lives in its own process, so neither collides.
#
# Exit: the command's exit status; 75 when the lock is busy; 1 when the lock file cannot be
# opened (a writer that cannot take the lock is a writer that does not take it).

WTL_LOCK_FILE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/worktree.lock"
WTL_HOLDER_FILE="${WTL_LOCK_FILE}.holder"

_wtl_acquire() {
    # $1: the name to publish as the holder
    mkdir -p "$(dirname "$WTL_LOCK_FILE")" 2>/dev/null || true
    # The 2>/dev/null goes on the compound command, not on exec: an exec with no command leaves
    # its redirections in effect for the rest of the shell, so 2>/dev/null there would silence
    # every later message, the refusal line included.
    if ! { exec 8>"$WTL_LOCK_FILE"; } 2>/dev/null; then
        echo "worktree-lock: $1: cannot open ${WTL_LOCK_FILE}; a writer that cannot take the lock does not take it" >&2
        return 1
    fi
    if ! flock -n 8; then
        local holder
        holder=$(head -n 1 "$WTL_HOLDER_FILE" 2>/dev/null) || holder=""
        if [ -n "$holder" ]; then
            echo "worktree-lock: $1: refusing - the worktree is locked by ${holder}; a queued writer is worse than a skipped one" >&2
        else
            echo "worktree-lock: $1: refusing - the worktree is locked, holder unreadable; a queued writer is worse than a skipped one" >&2
        fi
        return 75
    fi
    printf '%s\n' "$1" > "$WTL_HOLDER_FILE" 2>/dev/null || true
}

# Sourced mode: hold the lock in this shell, run the command here, release, return its status.
worktree_lock() {
    if [ $# -lt 3 ] || [ "$2" != "--" ]; then
        echo "usage: worktree_lock <name> -- <command...>" >&2
        return 64
    fi
    local name rc=0
    name=$1
    shift 2
    _wtl_acquire "$name" || return "$?"
    "$@" || rc=$?
    { exec 8>&-; } 2>/dev/null || true
    rm -f "$WTL_HOLDER_FILE" 2>/dev/null || true
    return "$rc"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    # Wrapper mode. No set -e: the command's own exit status is the contract, including failures.
    if [ $# -lt 3 ] || [ "$2" != "--" ]; then
        echo "usage: bin/worktree-lock.sh <name> -- <command...>" >&2
        exit 64
    fi
    _wtl_acquire "$1"
    rc=$?
    [ "$rc" -eq 0 ] || exit "$rc"
    shift 2
    "$@"
    rc=$?
    # Release the same way sourced mode does. Leaving the sidecar behind made the next refusal
    # blame a holder that had already finished.
    rm -f "$WTL_HOLDER_FILE" 2>/dev/null || true
    exit "$rc"
fi
