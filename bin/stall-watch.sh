#!/usr/bin/env bash
# stall-watch.sh - stop a lane session that has gone silent, measuring the age of its newest signal.
#
# Why this is one script
# ----------------------
# Three lanes grew three watchdogs. They disagreed: the review one globbed transcripts on
# `*fleet-filter*`, so any concurrent lane's session kept a stalled review looking alive; the CVE one
# matched the worktree basename anywhere in the path (`*$(basename "$WORKTREE")*`), so CVE-2026-129 was
# kept alive by CVE-2026-1294; the
# friction lane had none at all while its header claimed lane parity. A watchdog is a few lines of
# arithmetic with one non-obvious rule, and duplicating it is how the rule drifts.
#
# The rule
# --------
# Silence is `now - newest(signal)`, never "is there a file touched in the last N minutes". A
# `-newermt "-30 minutes"` window stays non-empty for a full thirty minutes after the last write, so a
# counter built on it cannot start until minute thirty and stops the session at sixty.
#
# The signals, weakest first: the lane's own log, the newest commit in the worktree, the newest file in
# the worktree, the newest pi transcript for *this* worktree, and the newest subagent transcript whose
# own `cwd` is *this* worktree. The first transcript matters because a session can legitimately spend
# twenty minutes building before its first commit, and pi appends to the transcript while it generates.
# It is found by cwd, not by name: pi writes one directory per working directory, named by encoding the
# absolute path, so a sibling lane cannot be mistaken for this one.
#
# The subagent transcript matters for the same reason and was missing: a session that dispatches a
# reviewer writes nothing while the reviewer works, because pi keeps subagent sessions in
# sessions/subagents/, not in the cwd-keyed directory. Measured 2026-12-10 on CVE-2026-0342 - the
# parent's last transcript entry was 21:58:19.728Z, its reviewer started 0.16s later, ran 30 minutes,
# and the watchdog stopped the session 1 second after the reviewer's last byte. That kill was the
# second of its kind, and it threw away the review both times.
#
# Heartbeats go to "$log.watchdog", never to "$log": appending to the log moves the very mtime this
# measures, which made a silent session look alive for ever. The same trap applies one level up: when the
# log lives inside --worktree, as it does in both shared-checkout lanes ($REPO/tmp/worker-logs), the
# heartbeat is also a worktree file, so the worktree scan skips the log's own directory. The scan skips
# the worktree's tmp/ the same way and for the same reason, one notch up: tmp/ is scratch - clones,
# scratch checkouts, logs - that other sessions write to constantly, so counting it keeps every
# concurrent session's noise alive in this one's silence, and on a large NFS tree the unbounded scan of
# it is what held a dead session alive for minutes (friction-219, 2026-12-24). The scan is bounded for
# the same reason: a watchdog that spends minutes walking a tree is not measuring silence, it is
# producing it.
#
# Usage
#   stall-watch.sh --pid 1234 --log FILE --worktree DIR [--session-cwd DIR]
#                  [--minutes 30] [--interval 60] [--stall-seconds N] [--label NAME]
#
# Exit status: 0 when the watched pid ended on its own; 1 when the session was stopped for stalling,
# with "$log.stalled" written so the caller can tell a stall from a session that failed by itself.

set -uo pipefail

PID=""
LOG=""
WORKTREE=""
SESSION_CWD=""
MINUTES=30
INTERVAL=60
STALL_SECONDS=""
LABEL="session"

while [ $# -gt 0 ]; do
    case "$1" in
        --pid) PID=${2:?--pid needs a number}; shift 2 ;;
        --log) LOG=${2:?--log needs a path}; shift 2 ;;
        --worktree) WORKTREE=${2:?--worktree needs a path}; shift 2 ;;
        --session-cwd) SESSION_CWD=${2:?--session-cwd needs a path}; shift 2 ;;
        --minutes) MINUTES=${2:?--minutes needs a number}; shift 2 ;;
        --interval) INTERVAL=${2:?--interval needs seconds}; shift 2 ;;
        --stall-seconds) STALL_SECONDS=${2:?--stall-seconds needs seconds}; shift 2 ;;
        --label) LABEL=${2:?--label needs a name}; shift 2 ;;
        *) printf 'stall-watch: unknown argument %s\n' "$1" >&2; exit 2 ;;
    esac
done

[ -n "$PID" ] && [ -n "$LOG" ] && [ -n "$WORKTREE" ] || {
    printf 'stall-watch: --pid, --log and --worktree are required\n' >&2
    exit 2
}
: "${SESSION_CWD:=$WORKTREE}"
[ -n "$STALL_SECONDS" ] || STALL_SECONDS=$(( MINUTES * 60 ))
# The log's own directory, and every sibling log beside it, is never counted as this worktree's work:
# "$log.watchdog" is written there, so counting it would pin silence at one interval forever.
LOG_DIR_GLOB="$(dirname "$LOG")/*"
# pi names a session directory by the working directory with its slashes turned into dashes and the
# result wrapped in double dashes: /home/u/p -> --home-u-p--. Encoding the path is exact; globbing the
# path was the bug that let a sibling lane's transcript count as this session's heartbeat. An empty
# pi home is not "/": with neither PI_HOME nor HOME the transcript signal is absent, not /.pi.
PI_HOME_RESOLVED="${PI_HOME:-${HOME:-}}"
if [ -n "$PI_HOME_RESOLVED" ]; then
    SESSION_DIR="$PI_HOME_RESOLVED/.pi/agent/sessions/--$(printf '%s' "$SESSION_CWD" | sed 's#^/##; s#/#-#g')--"
else
    SESSION_DIR=""
fi

newest_signal() {
    # The largest mtime among the signals that exist. Zero means no signal has ever been seen, which is
    # neither "just born" nor a stall: there is nothing to measure yet, so the caller waits.
    local newest=0 value
    value=$(stat -c %Y "$LOG" 2>/dev/null || echo 0)
    [ "$value" -gt "$newest" ] 2>/dev/null && newest=$value
    value=$(git -C "$WORKTREE" log -1 --format=%ct 2>/dev/null || true)
    [ -n "$value" ] && [ "$value" -gt "$newest" ] 2>/dev/null && newest=$value
    # Bounded, and blind to tmp/: if the bound trips the scan reports what it found so far (a lower
    # bound on the true newest, which is all this signal is good for), and tmp/ writes never count as
    # this session's work - scratch is where the other lanes live.
    value=$(timeout 20 find "$WORKTREE" -type f -not -path '*/.git/*' -not -path '*/.venv/*' \
        -not -path "${WORKTREE%/}/tmp/*" -not -path "$LOG_DIR_GLOB" -printf '%T@\n' 2>/dev/null | cut -d. -f1 | sort -rn | head -1) || true
    [ -n "$value" ] && [ "$value" -gt "$newest" ] 2>/dev/null && newest=$value
    [ -n "$SESSION_DIR" ] || { printf '%s' "$newest"; return; }
    value=$(find "$SESSION_DIR" -maxdepth 1 -name '*.jsonl' -type f \
        -printf '%T@\n' 2>/dev/null | cut -d. -f1 | sort -rn | head -1)
    [ -n "$value" ] && [ "$value" -gt "$newest" ] 2>/dev/null && newest=$value
    # Subagents: same rule, different directory. Attribution is the transcript's own `cwd` field, so a
    # sibling lane's reviewer cannot keep a stalled session alive - the failure the cwd-keyed lookup
    # above already fixed for parent sessions. Mtime first, contents second: the directory held 2,821
    # transcripts (2.4 GB) on 2026-12-10, and reading every first line on NFS once a minute is not a
    # watchdog tick. Only a file newer than the newest signal so far can move the answer.
    if [ "$newest" -gt 0 ] 2>/dev/null; then
        value=$(find "$PI_HOME_RESOLVED/.pi/agent/sessions/subagents" -maxdepth 1 \
            -name '*.jsonl' -type f -newermt "@$newest" -printf '%T@ %p\n' 2>/dev/null |
            sort -rn | while read -r ts path; do
                # The cwd is read as a value, not matched as a substring: pi writes compact JSON, a
                # fixture may not, and a path is exact either way.
                head -c 600 "$path" 2>/dev/null |
                    sed -n 's/.*"cwd"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' |
                    grep -qxF "$SESSION_CWD" || continue
                printf '%s\n' "${ts%%.*}"
                break
            done)
        [ -n "$value" ] && [ "$value" -gt "$newest" ] 2>/dev/null && newest=$value
    fi
    printf '%s' "$newest"
}

while kill -0 "$PID" 2>/dev/null; do
    sleep "$INTERVAL"
    kill -0 "$PID" 2>/dev/null || break
    newest=$(newest_signal)
    [ "$newest" -gt 0 ] 2>/dev/null || continue
    silent=$(( $(date +%s) - newest ))
    [ "$silent" -ge 0 ] || silent=0
    printf '[heartbeat %s] silent_for=%ss stall_after=%ss\n' \
        "$(date -u +%H:%M:%SZ)" "$silent" "$STALL_SECONDS" >>"${LOG}.watchdog"
    if [ "$silent" -ge "$STALL_SECONDS" ]; then
        printf '%s: no log, commit, file or transcript movement for %ss; stopping the session\n' \
            "$LABEL" "$silent" >&2
        # Claim before acting. The worker's `wait` returns the moment the session dies and it then
        # reads this file to tell a stall from a session that failed by itself; writing it after the
        # kill loses that race. On 2026-12-11 three sessions were recorded as "failed with status
        # 143" for kills this watchdog had just made - the reason was on disk, a moment too late.
        printf 'stalled\n' >"${LOG}.stalled"
        pkill -TERM -P "$PID" 2>/dev/null || true
        kill -TERM "$PID" 2>/dev/null || true
        exit 1
    fi
done
exit 0
