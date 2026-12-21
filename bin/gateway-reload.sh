#!/usr/bin/env bash
# gateway-reload.sh - reload the gateway's policy and prove it happened.
#
# Why a script and not "systemctl reload": a reload that is sent is not a reload that took effect. The
# gateway logs what it did with the new policy - accepted, unchanged, or rejected with the old one kept
# - and that line is the only evidence. This sends the signal and waits for the line, so an agent or a
# deployment step can rely on the result rather than on a zero exit status.
#
# Usage:
#   gateway-reload.sh                          # the systemd unit's gateway
#   gateway-reload.sh --pid FILE               # a gateway started by hand: its own stdout is the log
#   gateway-reload.sh --pid FILE --log FILE    # ... or name the log when stdout is not a file
#   gateway-reload.sh --timeout 15
#
# Where the evidence is read from, in this order (friction-168 rewrote this; it used to be "the
# journal, whenever --log was not given"):
#   1. --log FILE, when given - the caller named it, so that file is the answer and nothing else is;
#   2. the file the signalled process's own stdout and stderr descriptors point at;
#   3. the file the unit's StandardOutput/StandardError configuration names - which includes the
#      transient `systemd-run --property=StandardOutput=append:/path` unit every recent deploy leaves
#      behind: its output goes to a file and never to the journal, so the journal could not have
#      confirmed that reload no matter how long the script waited;
#   4. journalctl for the unit - the one case left, a gateway whose stdout really is the journal.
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

# SYSTEMCTL and JOURNALCTL - the two read-only commands the script consults for evidence, and for the
# same reason $SUDO is a variable: a test has to be able to point them at a stub and prove which answer
# the script acted on (the shape bin/gateway-stop.sh:56 established for MainPID). Neither carries a
# sudo prefix here because neither needs one - `systemctl show` reads unit state and `journalctl`
# reads the journal, and bin/check-privilege.sh polices only the mutating verbs.
#
# friction-168: with the two commands hardcoded, the only evidence path a test could reach was the one
# with an explicit --log, and the branch that broke - the journal - was the branch nothing ran.
SYSTEMCTL="${SYSTEMCTL:-systemctl}"
JOURNALCTL="${JOURNALCTL:-journalctl}"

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
# form beside it had used sudo -n since bb7811fb. The fix escalates the signal, not the script, so
# the call that has always worked - a gateway owned by the caller - still needs no sudoers rule at all.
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

# unit_property PROPERTY - one property of $UNIT as a single line, or nothing when it cannot be had.
#
# `systemctl show` reads state, so unlike the mutating verbs it needs no polkit answer and no sudo -
# the same reading bin/gateway-stop.sh:56-58 already does for MainPID. An unknown unit answers with the
# manager's defaults or nothing at all, which the callers below treat as "no file to read".
unit_property() {
    local out=""
    [ -n "$SYSTEMCTL" ] || return 0
    command -v "$SYSTEMCTL" >/dev/null 2>&1 || return 0
    out=$("$SYSTEMCTL" show -p "$1" --value "$UNIT" 2>/dev/null) || true
    printf '%s' "${out%%$'\n'*}" | tr -d '\r'
}

# target_pid - the process this reload is about: the one --pid names, else the unit's MainPID.
#
# Read before the signal is sent, for the reason friction-162 recorded twice now: a pid lookup has to
# happen while the process is there to be asked. A gateway that exits on reload - which some do - takes
# its descriptors with it, and then the only record of where its output went is gone too.
target_pid() {
    if [ -n "$PIDFILE" ]; then
        cat "$PIDFILE" 2>/dev/null | tr -d '[:space:]' || true
    else
        unit_property MainPID
    fi
}

# fd_target PID FD - the file descriptor FD of PID points at, or nothing when it points at no file.
#
# readlink on /proc/<pid>/fd/N is the kernel's own answer to "where does this process write", which is
# worth more than an inference from a config file. Two permissions cases and two non-files:
#   * a process the caller owns reads its own descriptors without sudo, so the plain read comes first
#     and $SUDO is only asked when it fails - friction-162's split in signal_pid, applied to a read;
#   * `socket:[123]` (stdout to journald) and `pipe:[...]` are not paths and are rejected, so a
#     gateway that logs to the journal is not "confirmed" by an unrelated file;
#   * /dev/null is not a regular file (`[ -f /dev/null ]` is false, measured), so StandardOutput=null
#     does not confirm either.
fd_target() {
    local pid=$1 fd=$2 path=""
    case "$pid" in ''|0|*[!0-9]*) return 0 ;; esac
    path=$(readlink "/proc/${pid}/fd/${fd}" 2>/dev/null) || path=""
    if [ -z "$path" ]; then
        path=$($SUDO readlink "/proc/${pid}/fd/${fd}" 2>/dev/null) || true
    fi
    case "$path" in /*) ;; *) return 0 ;; esac
    [ -f "$path" ] && printf '%s\n' "$path"
    return 0
}

# unit_log_destinations - every file $UNIT's own configuration sends stdout or stderr to.
#
# Three spellings of "this unit's output is a file" exist across the systemd versions this fleet runs,
# all measured on 2026-12-21 while reproducing friction-168:
#   * older systemd answers `StandardOutput=append:/path` (and `file:/path`) to
#     `systemctl show -p StandardOutput --value`, which is what the deploy form at
#     bin/cve-worker-drain.sh:123 (`--property=StandardOutput/StandardError=append:$PWD/var/deploy/...`)
#     produces; the path is everything after the colon;
#   * systemd 259 answers a bare `append` and keeps the path only in the unit fragment, so
#     FragmentPath is read and its Standard(Output|Error)= lines are parsed instead - which is what a
#     transient unit on this host reports;
#   * `journal`, `tty`, `null`, `socket` and `inherit` name no file at all, and the journal branch
#     handles the first of them.
unit_log_destinations() {
    local prop value frag line
    for prop in StandardOutput StandardError; do
        value=$(unit_property "$prop")
        case "$value" in
            ''|journal|tty|null|socket|inherit|auto|none|exec) continue ;;
            append:*|file:*)
                printf '%s\n' "${value#*:}"
                ;;
            append|file)
                frag=$(unit_property FragmentPath)
                [ -n "$frag" ] && [ -r "$frag" ] || continue
                while IFS= read -r line; do
                    [ -n "${line//[[:space:]]/}" ] || continue
                    value="${line#*=}"
                    case "$value" in
                        append:*|file:*) printf '%s\n' "${value#*:}" ;;
                    esac
                done <<<"$(grep -E '^[[:space:]]*Standard(Output|Error)[[:space:]]*=' "$frag" 2>/dev/null || true)"
                ;;
        esac
    done
}

# log_files - every place the gateway's reply can be, one path per line, most trusted first.
#
# The order is the trust order, and it is why friction-168's --pid/--log form kept working while the
# bare form did not: a log the caller named beats any inference, and the process's own descriptor beats
# the unit's configuration, because a hand-started gateway has no unit to ask. Everything is filtered
# to files that exist and can be read - except the named --log, which the old code also accepted before
# it appeared, so a gateway that creates its log on reload still gets found.
log_files() {
    local candidates="" line
    if [ -n "$LOGFILE" ]; then
        printf '%s\n' "$LOGFILE"
        return 0
    fi
    candidates="$(
        fd_target "$TARGET_PID" 1 || true
        fd_target "$TARGET_PID" 2 || true
        unit_log_destinations || true
    )"
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [ -f "$line" ] && [ -r "$line" ] && printf '%s\n' "$line"
    done <<<"$candidates"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --unit) UNIT=${2:?--unit needs a value}; shift 2 ;;
        --pid) PIDFILE=${2:?--pid needs a file}; shift 2 ;;
        --log) LOGFILE=${2:?--log needs a file}; shift 2 ;;
        --timeout) TIMEOUT=${2:?--timeout needs seconds}; shift 2 ;;
        --help|-h) sed -n '3,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

since=$(date '+%Y-%m-%d %H:%M:%S')
TARGET_PID=$(target_pid)      # both of these are read before the signal - see target_pid's note
LOG_FILES=$(log_files)
if [ -n "$PIDFILE" ]; then
    signal_pid "$TARGET_PID"   # prints its own "sent SIGHUP to <pid>" line
else
    # sudo -n, never bare systemctl: as a non-root caller the bare form is a polkit action
    # (org.freedesktop.systemd1.manage-units) and raises an authorisation dialog in the
    # logged-in desktop session. -n fails instead of prompting, so an agent or a service
    # gets an error it can report rather than a dialog nobody is there to answer.
    sudo -n "$SYSTEMCTL" kill --signal=HUP "$UNIT" \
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

# evidence - the gateway's own answer, from the sources resolved above.
#
# Every resolved file is grepped, not just the first, because the gateway answers on stdout for
# `ok`/`unchanged` and on stderr for `rejected`, and the two streams are not always redirected
# together: reading only one can turn a refused policy into a timeout. The last match across all of
# them wins, so a `rejected` line on either stream still fails the run.
#
# With no file to read - a gateway whose stdout is the journal - journalctl since the signal answers,
# which is the behaviour every previous version of this script had and the only one left. Note that
# systemd's own `Sent signal SIGHUP to main process N` line is not in RELOAD_LINE: a signal that was
# delivered is not a policy that was accepted, and this script exists to tell those apart.
evidence() {
    local out="" path
    if [ -n "$LOG_FILES" ]; then
        while IFS= read -r path; do
            [ -n "$path" ] || continue
            out+="$(tail -50 "$path" 2>/dev/null | grep -E "$RELOAD_LINE" || true)"$'\n'
        done <<<"$LOG_FILES"
        printf '%s\n' "$out" | grep -E "$RELOAD_LINE" | tail -1
    else
        "$JOURNALCTL" -u "$UNIT" --since "$since" --no-pager -o cat 2>/dev/null |
            grep -E "$RELOAD_LINE" | tail -1
    fi
}

# where_we_looked - the sources named in the failure message, so a timeout says what was searched
# instead of sending the reader to a journal that was never the gateway's output (friction-168).
where_we_looked() {
    if [ -n "$LOG_FILES" ]; then
        printf '%s' "$(printf '%s\n' "$LOG_FILES" | tr '\n' ' ')"
    else
        printf 'the journal of %s' "$UNIT"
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

die "no reload confirmation within ${TIMEOUT}s; looked in: $(where_we_looked)"
