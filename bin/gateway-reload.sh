#!/usr/bin/env bash
# gateway-reload.sh - reload the gateway's policy and prove it happened.
#
# Why a script and not "systemctl reload": a reload that is sent is not a reload that took effect. The
# gateway logs what it did with the new policy - accepted, unchanged, or rejected with the old one kept
# - and that line is the only evidence. This sends the signal and waits for the line, so an agent or a
# deployment step can rely on the result rather than on a zero exit status.
#
# Usage:
#   gateway-reload.sh                      # systemd unit, journal evidence
#   gateway-reload.sh --pid FILE --log FILE  # a gateway started by hand, or by a root-owned unit
#   gateway-reload.sh --timeout 15
#
# Exit status: 0 when the reload was confirmed, 1 when it was rejected or the confirmation never
# appeared, 2 when the signal could not be sent.

set -euo pipefail

UNIT="fleet-filter-gateway"
PIDFILE=""
LOGFILE=""
TIMEOUT=15

# The command this script uses to signal a process the caller does not own. `sudo -n`, the same rule
# the --unit branch below has followed since bb7811fb: -n fails with an error an agent can report
# instead of opening a polkit dialog in a desktop session nobody is watching. It is a variable so a
# test can see which form ran, and so an account whose sudoers rule names its commands can point it
# at the wrapper it is allowed to use.
SUDO="${SUDO:-sudo -n}"

die() { echo "gateway-reload: $*" >&2; exit 1; }
note() { echo "gateway-reload: $*" >&2; }

# process_uid PID - the uid allowed to signal PID, or nothing when there is no such process.
#
# /proc/<pid>/status is world-readable and its first Uid field is the real uid the kernel matches a
# `kill` against. The inode owner is not the same answer: `stat -c %u /proc/self` reports 0 for a
# shell running as uid 1000 (measured 2026-12-20), so the status line is read instead of `stat`.
process_uid() {
    sed -n 's/^Uid:[[:space:]]\([0-9]*\).*/\1/p' "/proc/${1}/status" 2>/dev/null || true
}

# signal_pid PID - send SIGHUP to one process with whatever privilege its owner requires, and say
# which command was used.
#
# friction-162. This used to be a bare `kill -HUP "$(cat "$PIDFILE")"`. `kill` is a permission check
# rather than a polkit action, so a non-root caller may signal a process only when it owns it, and
# every recent lane leaves the gateway running as a root-owned transient systemd-run unit whose pid
# is copied out of `systemctl show -p MainPID --value` (lab/apps/apim.md:236-237) - so the
# documented --pid/--log form died with `kill: (3213641) - Operation not permitted` while the --unit
# form beside it had used sudo -n since bb7811fb. The workaround was to run the whole script as root
# (`sudo -n bash bin/gateway-reload.sh --pid ... --log ...`); the fix is to escalate the signal, not
# the script, so the call that has always worked - a gateway owned by the caller - still needs no
# sudoers rule at all.
signal_pid() {
    local pid=$1 owner="" command=
    owner=$(process_uid "$pid")
    if [ -z "$owner" ] || [ "$owner" = "${EUID}" ]; then
        command="kill"                     # ours, or already gone: the builtin answers for both
    else
        command="$SUDO kill"               # someone else's: a root unit's, from a non-root shell
    fi
    if ! $command -HUP "$pid"; then
        die "could not signal the process in $PIDFILE (${command} -HUP $pid)"
    fi
    note "sent SIGHUP to ${pid} (owner ${owner:-absent}) with ${command}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --unit) UNIT=${2:?--unit needs a value}; shift 2 ;;
        --pid) PIDFILE=${2:?--pid needs a file}; shift 2 ;;
        --log) LOGFILE=${2:?--log needs a file}; shift 2 ;;
        --timeout) TIMEOUT=${2:?--timeout needs seconds}; shift 2 ;;
        --help|-h) sed -n '3,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

since=$(date '+%Y-%m-%d %H:%M:%S')
if [ -n "$PIDFILE" ]; then
    signal_pid "$(cat "$PIDFILE")"   # prints its own "sent SIGHUP to <pid>" line
else
    # sudo -n, never bare systemctl: as a non-root caller the bare form is a polkit action
    # (org.freedesktop.systemd1.manage-units) and raises an authorisation dialog in the
    # logged-in desktop session. -n fails instead of prompting, so an agent or a service
    # gets an error it can report rather than a dialog nobody is there to answer.
    sudo -n systemctl kill --signal=HUP "$UNIT" \
        || die "could not signal $UNIT (sudo -n failed; check the sudoers rule for this user)"
    note "sent SIGHUP to unit ${UNIT}"
fi
# The three lines the gateway can print, taken from the binary rather than from this script's help
# text (`gateway/src/main.rs`: `println!("policy reload ok: ...")`, `println!("policy reload:
# unchanged (...)")`, `eprintln!("policy reload rejected: ...")`). The note-shaped one is the only one
# with the colon before the word, and the pattern this script used to carry - `policy reload
# (ok|: unchanged|rejected)` - needed a space that the binary does not print, so an unchanged reload
# was invisible and a healthy gateway timed the script out. Measured 2026-11-25 on a lab listener:
# the log had `policy reload: unchanged (policy version=deploy-115560-8806 ...)` and the script said
# "no reload confirmation within 15s".
RELOAD_LINE='policy reload (ok|rejected)|policy reload: (unchanged|accepted)'

evidence() {
    if [ -n "$LOGFILE" ]; then
        [ -f "$LOGFILE" ] && tail -50 "$LOGFILE" | grep -E "$RELOAD_LINE" | tail -1
    else
        journalctl -u "$UNIT" --since "$since" --no-pager -o cat 2>/dev/null |
            grep -E "$RELOAD_LINE" | tail -1
    fi
}

for _ in $(seq 1 "$TIMEOUT"); do
    line=$(evidence || true)
    case "$line" in
        *"rejected"*) die "the gateway refused the policy and kept the old one: ${line}" ;;
        *"reload ok"*|*"unchanged"*) note "confirmed: ${line}"; exit 0 ;;
    esac
    sleep 1
done

die "no reload confirmation within ${TIMEOUT}s; check the journal for this unit"
