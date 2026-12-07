#!/usr/bin/env bash
# install-runtime.sh - install the unattended scripts and units, and prove they match the repository.
#
# The failure this replaces: a bug is fixed in the repo, the installed copy at /usr/local/sbin keeps
# the old behaviour, and the timer runs the old code every thirty minutes. It looks like the fix did
# not work. Every script installed here is compared against the repository afterwards, and a
# difference is an installation failure, not a warning.
# LANE_CACHE  the lane user's cache directory (default: the installing user's ~/.cache/fleet-filter).
#             Created here because a root-owned one fails the triage lane with PermissionError.

set -euo pipefail

REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
SBIN=${SBIN:-/usr/local/sbin}
UNITDIR=${UNITDIR:-/etc/systemd/system}
DRY_RUN=0
LANE_USER=${FLEET_FILTER_USER:-operator}

die() { echo "install-runtime: $*" >&2; exit 1; }
note() { echo "install-runtime: $*"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --help|-h) sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

# script in bin/ -> installed name
SCRIPTS=(
    "cve-worker-drain.sh:fleet-filter-cve-worker-drain"
    "cve-worker.sh:fleet-filter-cve-worker"
    "cve-daily.sh:fleet-filter-cve-daily"
    "cve-dispatch.py:fleet-filter-cve-dispatch"
    # cve-dispatch.py imports this from its own directory; installing one without the
    # other produced a script that cannot start, which the byte-compare cannot see.
    "cve-backlog.py:fleet-filter-cve-backlog"
    "publish-policies.py:fleet-filter-publish-policies"
    "pr-review-worker.sh:fleet-filter-pr-review"
    "prs-needing-review.py:fleet-filter-prs-needing-review"
    "github-audit.py:fleet-filter-github-audit"
    "ops-watch.py:fleet-filter-ops-watch"
    "web-candidates.py:fleet-filter-web-candidates"
    "candidate-review.sh:fleet-filter-candidate-review"
    "publish-site.sh:fleet-filter-publish-site"
    "publish-if-drift.sh:fleet-filter-publish-drift"
    "candidate-intake.sh:fleet-filter-candidate-intake"
    "digest.py:fleet-filter-digest"
    # Imported by the digest and the watch, so it has to exist beside them.
    "loop-units.py:fleet-filter-loop-units"
    "loop-state.py:fleet-filter-loop-state"
    "friction.py:fleet-filter-friction"
    "friction-dispatch.py:fleet-filter-friction-dispatch"
    "friction-worker.sh:fleet-filter-friction-worker"
    "friction-review.sh:fleet-filter-friction-review"
    "friction-report.py:fleet-filter-friction-report"
    "commit-lint.py:fleet-filter-commit-lint"
    "friction-gate.py:fleet-filter-friction-gate"
    "dispatch.py:fleet-filter-dispatch"
    "lane-preconditions.py:fleet-filter-preconditions"
    "push-private.sh:fleet-filter-push-private"
    "liveness.py:fleet-filter-liveness"
    "correction.py:fleet-filter-correction"
    "render-site-ticker.py:fleet-filter-render-site-ticker"
    "revert-release.sh:fleet-filter-revert-release"
)
UNITS=(
    fleet-filter-cve-triage.service
    fleet-filter-cve-triage.timer
    fleet-filter-cve-worker.service
    fleet-filter-cve-worker.timer
    fleet-filter-policy-publish.service
    fleet-filter-policy-publish.timer
    fleet-filter-pr-review.service
    fleet-filter-pr-review.timer
    fleet-filter-github-audit.service
    fleet-filter-github-audit.timer
    fleet-filter-candidate-intake.service
    fleet-filter-candidate-intake.timer
    fleet-filter-publish-drift.service
    fleet-filter-publish-drift.timer
    fleet-filter-digest.service
    fleet-filter-digest.timer
    fleet-filter-ops-watch.service
    fleet-filter-ops-watch.timer
    fleet-filter-friction.service
    fleet-filter-friction.timer
    # The dispatcher owns the item-driven and cadence lanes now; the per-lane timers above stay
    # installed so a lane can still be started by hand, and stay scheduled only where the dispatcher
    # does not drive them.
    fleet-filter-dispatch.service
    fleet-filter-dispatch.timer
)

# State directories the lanes write. Created here, owned by the lane user, because a directory that a
# previous root-run created is not writable by the unit that now runs as operator - the first live
# dispatch hit exactly that on leases/.lock.
STATE_DIRS=(
    "${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/leases"
    "${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/dispatch"
    "${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/blocked"
)

ensure_state_dirs() {
    # Make every state directory the dispatcher needs, with the owner the units run as. The cache is in
    # here because the triage lane writes it: a root-owned cache from an earlier install fails the lane
    # with PermissionError, which is how the first pass after the guards landed reported cve-triage exit 1.
    local directory
    for directory in "${STATE_DIRS[@]}" "${LANE_CACHE:-${HOME:-/home/operator}/.cache/fleet-filter}"; do
        if [ "$DRY_RUN" -eq 1 ]; then
            note "would create $directory owned by ${LANE_USER}:${LANE_USER}"
        else
            sudo install -d -o "$LANE_USER" -g "$LANE_USER" -m 0755 "$directory" \
                || die "could not create ${directory}"
        fi
    done
}

# Timers the dispatcher owns. They stay installed (a lane can still be started by hand) but must not be
# enabled: two schedulers driving one checkout is the arrangement the dispatcher exists to replace, and a
# reinstall was enough to turn all six back on after they had been stopped.
DISPATCH_DRIVEN=(
    fleet-filter-cve-worker.timer
    fleet-filter-pr-review.timer
    fleet-filter-publish-drift.timer
    fleet-filter-candidate-intake.timer
    fleet-filter-cve-triage.timer
    fleet-filter-friction.timer
)

retire_dispatch_driven() {
    # Stop and disable the timers the dispatcher now drives, idempotently, on every install.
    local timer
    for timer in "${DISPATCH_DRIVEN[@]}"; do
        [ -f "/etc/systemd/system/${timer}" ] || continue
        if [ "$DRY_RUN" -eq 1 ]; then
            note "would disable ${timer} (the dispatcher drives it)"
            continue
        fi
        if [ "$(systemctl is-enabled "$timer" 2>/dev/null || true)" != "disabled" ] \
                || [ "$(systemctl is-active "$timer" 2>/dev/null || true)" = "active" ]; then
            sudo systemctl disable --now "$timer" >/dev/null 2>&1 || true
            note "disabled ${timer}: the dispatcher drives that lane"
        fi
    done
}

install_one() {
    local source=$1 target=$2 mode=$3
    [ -f "$source" ] || die "missing source: $source"
    if [ "$DRY_RUN" -eq 1 ]; then
        note "would install $source -> $target ($mode)"
        return 0
    fi
    sudo install -m "$mode" "$source" "$target" || die "could not install ${target}"
    if ! cmp -s "$source" "$target"; then
        die "${target} does not match ${source} after install"
    fi
    note "installed ${target}"
}

for pair in "${SCRIPTS[@]}"; do
    install_one "${REPO}/bin/${pair%%:*}" "${SBIN}/${pair##*:}" 0755
done

for unit in "${UNITS[@]}"; do
    [ -f "${REPO}/systemd/${unit}" ] || continue
    install_one "${REPO}/systemd/${unit}" "${UNITDIR}/${unit}" 0644
done

if [ "$DRY_RUN" -eq 1 ]; then
    note "dry run: nothing installed, nothing to verify"
    exit 0
fi

sudo systemctl daemon-reload || die "daemon-reload failed"
ensure_state_dirs
retire_dispatch_driven
note "units reloaded"

# The check that makes this worth running: what is installed is what was tested.
for pair in "${SCRIPTS[@]}"; do
    installed="${SBIN}/${pair##*:}"
    repo_copy="${REPO}/bin/${pair%%:*}"
    [ -f "$installed" ] || die "${installed} is missing"
    cmp -s "$repo_copy" "$installed" || die "${installed} differs from ${repo_copy}"
done
note "installed scripts match the repository"
