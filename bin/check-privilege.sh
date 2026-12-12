#!/usr/bin/env bash
# check-privilege.sh - no mutating systemctl without sudo -n.
#
# A bare `systemctl kill|stop|start|restart|reload|enable|disable|daemon-reload` is polkit action
# org.freedesktop.systemd1.manage-units for a non-root caller, and pkcheck on this host answers
# auth_admin_keep: it always asks, and it asks the logged-in desktop session rather than the service.
# On 2026-12-12 07:38:21 that put an authorisation dialog on Shawn's screen for a service nobody was
# sitting in front of. `sudo -n` fails closed instead of prompting, and this check keeps it so.
#
# Four things the pattern gets right on purpose, each of which a narrower form missed in testing:
#   1. an optional `([^[:space:]]*/)?` path prefix -- `/usr/bin/systemctl restart x` is the same
#      defect as `systemctl restart x`;
#   2. a separator class `["',[:space:]]+` instead of a space -- a Python script writes
#      `["/usr/bin/systemctl", "restart", "x"]`, and a pattern expecting a space misses it;
#   3. a leading `[^[:alnum:]_.-]` class instead of a list of shell operators, so a quote, bracket or
#      comma before the word counts while `mysystemctl` does not;
#   4. a quote-agnostic `sudo -n` window, because the compliant form is written
#      `["sudo", "-n", "systemctl", ...]` as often as `sudo -n systemctl ...`.
#
# `bin/fleet-filter-unit` is skipped by name: that file IS the privileged wrapper granted in
# /etc/sudoers.d/50-fleet-filter-agent, it already runs as root when called, and wrapping it in
# sudo -n again would be circular. Comment lines are skipped as a matter of course.
#
# Usage: check-privilege.sh [ROOT]   (ROOT defaults to the bin/ directory beside this script)
# Exit:  0 clean, 1 findings, 2 usage.
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")" && pwd)}
[ -d "$root" ] || { echo "check-privilege: no such directory: $root" >&2; exit 2; }

# The pattern is double-quoted so its class can carry a literal single quote.
pattern="(^|[^[:alnum:]_.-])([^[:space:]]*/)?systemctl[\"',[:space:]]+(kill|stop|start|restart|reload|enable|disable|mask|unmask|daemon-reload)"

hits=$(
    grep -rnE "$pattern" "$root" 2>/dev/null \
        | grep -vP 'sudo.{0,20}-n.{0,20}systemctl' \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
        | grep -vE '(^|/)bin/fleet-filter-unit:' \
        | grep -vE '(^|/)check-privilege\.sh:' \
        || true
)

if [ -n "$hits" ]; then
    echo "a mutating systemctl without sudo -n becomes a polkit dialog:"
    printf '%s\n' "$hits"
    echo "use: sudo -n systemctl ... (a bare call asks the desktop session, which cannot answer)"
    exit 1
fi
echo "no mutating systemctl outside sudo -n"
