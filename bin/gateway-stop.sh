#!/usr/bin/env bash
# gateway-stop.sh - stop a listener without ever matching an argv pattern.
#
# Why this exists
# ---------------
# `pkill -f <pattern>` matches the invoking shell's own command line, so the command that means "stop
# the lab listener" kills the session that issued it. Three fleet-filter CVE sessions were lost to
# that on 2026-12-11, after the trap had already been written down twice in lab notes. The harness now
# refuses pkill outright (~/.pi/agent/extensions/ban-pkill.ts); this is the sanctioned alternative, so
# the refusal has somewhere to point.
#
# It stops a process by the two identities that cannot collide with the caller: a systemd unit's
# MainPID, a listening port's owner, or an explicit PID. It never takes a pattern, so there is nothing
# for it to match itself against.
#
# Usage
#   bin/gateway-stop.sh                       # the lab listener unit, fleet-filter-gateway
#   bin/gateway-stop.sh --unit NAME           # any transient or real unit
#   bin/gateway-stop.sh --port 8806           # whoever is listening on that port
#   bin/gateway-stop.sh --pid 12345           # one process, named explicitly
#   bin/gateway-stop.sh --timeout 10          # seconds to wait after SIGTERM before SIGKILL
#   bin/gateway-stop.sh --dry-run             # say what would be stopped
#
# Exit status: 0 stopped or nothing to stop, 1 a process survived SIGKILL, 2 bad usage.

set -uo pipefail

UNIT="fleet-filter-gateway"
PORT=""
PID=""
TIMEOUT=10
DRY_RUN=0

note() { printf 'gateway-stop: %s\n' "$*" >&2; }
die() { note "$*"; exit 2; }

while [ $# -gt 0 ]; do
    case "$1" in
        --unit) UNIT=${2:?--unit needs a name}; shift 2 ;;
        --port) PORT=${2:?--port needs a number}; shift 2 ;;
        --pid) PID=${2:?--pid needs a number}; shift 2 ;;
        --timeout) TIMEOUT=${2:?--timeout needs seconds}; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --help|-h) sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

# The pid a unit is running, or empty. `systemctl show` reads state, never matches a command line.
unit_pid() {
    local unit=$1 pid
    command -v systemctl >/dev/null 2>&1 || return 0
    pid=$(systemctl show -p MainPID --value "$unit" 2>/dev/null) || return 0
    case "$pid" in ''|0|*[!0-9]*) return 0 ;; esac
    printf '%s' "$pid"
}

# The pid(s) listening on a TCP port. `ss -ltnp` prints `users:(("name",pid=NNN,fd=9))`.
port_pids() {
    local port=$1
    command -v ss >/dev/null 2>&1 || return 0
    ss -ltnp 2>/dev/null | awk -v want=":${port}$" '$4 ~ want { print }' |
        grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u
}

# Whether a pid is running, as opposed to merely existing.
#
# `kill -0` succeeds for a zombie, so a stop that waited on it waited until its own timeout on every
# process whose parent had not reaped it yet - which is every child a test spawns - and then reported
# "survived SIGKILL" about a process that had died on SIGTERM. The state in /proc/<pid>/stat is the
# distinction: Z is dead and waiting to be reaped, and reaping is the parent's job, not ours.
alive() {
    local pid=$1 state
    [ -r "/proc/${pid}/stat" ] || return 1
    state=$(sed -n 's/^[0-9]* ([^)]*) \([A-Z]\).*/\1/p' "/proc/${pid}/stat" 2>/dev/null)
    [ -n "$state" ] && [ "$state" != "Z" ]
}

# TERM, wait, then KILL: a process that flushes state (the gateway writes its spool) deserves the
# chance, and a process that ignores TERM still has to go.
stop_pid() {
    local pid=$1 waited=0
    alive "$pid" || { note "pid ${pid} is already gone"; return 0; }
    if [ "$DRY_RUN" -eq 1 ]; then
        note "would stop pid ${pid} ($(tr '\0' ' ' <"/proc/${pid}/cmdline" 2>/dev/null | cut -c1-100))"
        return 0
    fi
    note "stopping pid ${pid} ($(tr '\0' ' ' <"/proc/${pid}/cmdline" 2>/dev/null | cut -c1-100))"
    kill -TERM "$pid" 2>/dev/null || true
    while alive "$pid"; do
        [ "$waited" -lt "$((TIMEOUT * 10))" ] || break
        sleep 0.1
        waited=$((waited + 1))
    done
    if alive "$pid"; then
        note "pid ${pid} ignored SIGTERM after ${TIMEOUT}s; sending SIGKILL"
        kill -KILL "$pid" 2>/dev/null || true
        sleep 0.2
        alive "$pid" && { note "pid ${pid} survived SIGKILL"; return 1; }
    fi
    note "pid ${pid} stopped"
    return 0
}

targets=()
if [ -n "$PID" ]; then
    targets=("$PID")
elif [ -n "$PORT" ]; then
    mapfile -t targets < <(port_pids "$PORT")
    [ "${#targets[@]}" -gt 0 ] || { note "nothing is listening on port ${PORT}"; exit 0; }
else
    pid=$(unit_pid "$UNIT")
    if [ -z "$pid" ]; then
        note "unit ${UNIT} is not running"
        exit 0
    fi
    targets=("$pid")
fi

status=0
for pid in "${targets[@]}"; do
    stop_pid "$pid" || status=1
done
exit "$status"
