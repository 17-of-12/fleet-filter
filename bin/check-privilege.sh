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
#      `["sudo", "-n", "systemctl", ...]` as often as `sudo -n systemctl ...`;
#   5. a per-occurrence suppression rather than a per-line one. A line-wide `grep -v` drops the whole
#      line as soon as one compliant call appears on it, so
#      `sudo -n systemctl daemon-reload && systemctl restart fleet-filter-gw` passed the check while
#      its second call is the defect this file exists to catch. The compliant call is blanked out of
#      the line and the line is matched again, so every call on it is judged on its own; the reported
#      text stays the original line.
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

# What a compliant call looks like, in either spelling (note 4). It is used to blank the compliant
# call out of the line rather than to drop the line (note 5).
compliant='sudo.{0,20}-n.{0,20}systemctl'

# The greps exit 1 when they simply have nothing to report, which is the clean answer and not an
# error; only the filter failing to run is. `set +o pipefail` applies to this subshell only, so the
# pipeline's status is the filter's own -- a filter that dies cannot print nothing and pass.
hits=$(
    set +o pipefail
    grep -rnE "$pattern" "$root" 2>/dev/null \
        | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' \
        | grep -vE '(^|/)bin/fleet-filter-unit:' \
        | grep -vE '(^|/)check-privilege\.sh:' \
        | priv_compliant="$compliant" priv_pattern="$pattern" perl -ne '
            chomp;
            my ($file, $line, $content) = split /:/, $_, 3;
            next unless defined $content;
            my ($compliant, $pattern) = @ENV{qw(priv_compliant priv_pattern)};
            (my $rest = $content) =~ s/$compliant/SUDO_N_SYSTEMCTL/g;
            print "$_\n" if $rest =~ /$pattern/;' \
        || { echo "check-privilege: the filter could not run" >&2; exit 2; }
)

if [ -n "$hits" ]; then
    echo "a mutating systemctl without sudo -n becomes a polkit dialog:"
    printf '%s\n' "$hits"
    echo "use: sudo -n systemctl ... (a bare call asks the desktop session, which cannot answer)"
    exit 1
fi
echo "no mutating systemctl outside sudo -n"
