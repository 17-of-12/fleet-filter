#!/usr/bin/env bash
# install-runtime.sh - install the unattended scripts and units, and prove they match the repository.
#
# The failure this replaces: a bug is fixed in the repo, the installed copy at /usr/local/sbin keeps
# the old behaviour, and the timer runs the old code every thirty minutes. It looks like the fix did
# not work. Every script installed here is compared against the repository afterwards, and a
# difference is an installation failure, not a warning.
# LANE_CACHE  the lane user's cache directory (default: the installing user's ~/.cache/fleet-filter).
#             Created here because a root-owned one fails the triage lane with PermissionError.
# --check     compare the installed files with the repository and exit 1 if any differs, installing
#             nothing. The dispatcher calls this at the end of every pass so a committed fix reaches
#             the timers instead of sitting in bin/ behind a stale /usr/local/sbin copy. The
#             comparison is against the committed tree: on a git checkout each installed file is
#             compared with its HEAD blob, so a dirty working tree is pending work - reported, and
#             never a reason to install (FF-02/A2).
# --list-pairs  print the resolved script pairs as `source<TAB>installed`, one per line, and exit 0.
#             This is the installer's contract for other tools (bin/coherence.py): it is the only
#             place the hand lists and the registry are merged, so a checker reading the resolver's
#             answer cannot drift from the installer when an array is renamed (friction-240/244).
#             Read-only: skips the registry check, installs nothing, runs no sudo.
# Clean tree: a real install (no --check/--dry-run/--list-pairs) refuses a dirty working tree or an
#             unreadable HEAD and installs only from a clean committed HEAD (FF-02/A2); the
#             dispatcher verifies the same two facts before it invokes this script with sudo.
# Publisher:  the policy publisher's inputs - the renderer module, the detection module and the
#             signature store it loads by path, and the hosts table - install root-owned under
#             $PUBLISH_ROOT and $PUBLISH_HOSTS, so fleet-filter-policy-publish.service never reads
#             the agent-writable checkout (M5/A1).

set -euo pipefail

REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
SBIN=${SBIN:-/usr/local/sbin}
UNITDIR=${UNITDIR:-/etc/systemd/system}
# The policy publisher's root-owned inputs (M5/A1): the renderer layout under $PUBLISH_ROOT and the
# pinned hosts table. Both are overridable so a test or a differently-rooted host can redirect them.
PUBLISH_ROOT=${FLEET_FILTER_PUBLISH_ROOT:-/usr/local/lib/fleet-filter}
PUBLISH_HOSTS=${FLEET_FILTER_PUBLISH_HOSTS:-/etc/fleet-filter/hosts.yaml}
DRY_RUN=0
CHECK=0
LIST_PAIRS=0
CHECK_FAILED=0
LANE_USER=${FLEET_FILTER_USER:-operator}

die() { echo "install-runtime: $*" >&2; exit 1; }
note() { echo "install-runtime: $*"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --check) CHECK=1; shift ;;
        --list-pairs) LIST_PAIRS=1; shift ;;
        --help|-h) sed -n '3,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

# git_head - succeed when $REPO is a git checkout with a readable HEAD.
git_head() { git -C "$REPO" rev-parse --verify -q HEAD >/dev/null 2>&1; }

# require_committed_tree - refuse a real install from anything but a clean committed HEAD (FF-02/A2).
#
# This installer is what the dispatcher invokes with sudo on a working tree an agent session may
# have edited; copying those edits into $SBIN makes the agent's working tree the deployment, which
# is how a half-finished edit becomes what the timers run. A dirty tracked tree, or a tree whose
# HEAD cannot be read, is refused before anything is copied - the edits wait for their commit like
# any other work. Untracked files do not block: they are not the committed tree either way.
require_committed_tree() {
    if ! git_head; then
        die "refusing to install: ${REPO} is not a git checkout with a readable HEAD"
    fi
    local dirty
    dirty=$(git -C "$REPO" status --porcelain --untracked-files=no)
    if [ -n "$dirty" ]; then
        die "refusing to install from a dirty working tree: $(printf '%s\n' "$dirty" | grep -c .) tracked file(s) carry uncommitted edits; commit or stash them first"
    fi
}

# committed_bytes SOURCE - print the path whose bytes are the committed tree's version of SOURCE.
#
# In --check mode on a git checkout that is the HEAD blob, written to a scratch file the caller
# removes; anywhere else it is the working-tree file itself. A --check comparison has to be against
# what is committed, because a dirty working tree is pending work and not a reason to install
# (FF-02/A2): comparing the installed copies with a half-edited working tree is how an uncommitted
# edit used to read as a stale installation and a false runtime-installed violation.
committed_bytes() {
    local source=$1 rel blob
    if [ "$CHECK" -eq 1 ] && git_head; then
        rel=${source#"$REPO"/}
        blob=$(mktemp) || die "cannot create scratch file for the committed comparison"
        if git -C "$REPO" show "HEAD:$rel" >"$blob" 2>/dev/null; then
            printf '%s\n' "$blob"
            return 0
        fi
        rm -f "$blob"
    fi
    printf '%s\n' "$source"
}

# A real install copies the working tree with sudo: it happens only from a clean committed HEAD
# (FF-02/A2). --check compares against the committed tree instead, --dry-run installs nothing, and
# --list-pairs is a read-only query, so none of them pass through this gate.
if [ "$CHECK" -eq 0 ] && [ "$LIST_PAIRS" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
    require_committed_tree
fi

# PUBLISH_FILES - the policy publisher's inputs, installed root-owned under $PUBLISH_ROOT (M5/A1).
# bin/render-topology.py loads its two siblings by path - bin/render-gateway-detection.py beside
# itself and controller/signatures/signatures.yaml two levels up - so the installed layout mirrors
# the repository's under $PUBLISH_ROOT and the module resolves them without a checkout. The hosts
# table is a pinned input of its own (installed to $PUBLISH_HOSTS below): it names which hosts
# receive a policy, and keeping it root-owned keeps the input to a signed artifact out of the
# agent-writable tree.
PUBLISH_FILES=(
    "bin/render-topology.py:bin/render-topology.py"
    "bin/render-gateway-detection.py:bin/render-gateway-detection.py"
    "controller/signatures/signatures.yaml:controller/signatures/signatures.yaml"
)

# script in bin/ -> installed name (the scripts no lane names; registry pairs merge in below)
HAND_SCRIPTS=(
    # cve-dispatch.py imports this from its own directory; installing one without the
    # other produced a script that cannot start, which the byte-compare cannot see.
    "cve-backlog.py:fleet-filter-cve-backlog"
    "cve-dispatch.py:fleet-filter-cve-dispatch"
    "publish-policies.py:fleet-filter-publish-policies"
    "prs-needing-review.py:fleet-filter-prs-needing-review"
    "github-audit.py:fleet-filter-github-audit"
    "ops-watch.py:fleet-filter-ops-watch"
    "web-candidates.py:fleet-filter-web-candidates"
    "candidate-review.sh:fleet-filter-candidate-review"
    # The service account's only privileged verb; granted in /etc/sudoers.d/50-fleet-filter-agent.
    "fleet-filter-unit:fleet-filter-unit"
    "publish-site.sh:fleet-filter-publish-site"
    "digest.py:fleet-filter-digest"
    # Imported by the digest and the watch, so it has to exist beside them.
    "loop-units.py:fleet-filter-loop-units"
    # Read by the dispatcher, the monitors and the installer itself; a lane added to config/lanes.json
    # reaches every consumer without editing any of them.
    "lane-registry.py:fleet-filter-lane-registry"
    "loop-state.py:fleet-filter-loop-state"
    "friction.py:fleet-filter-friction"
    "friction-report.py:fleet-filter-friction-report"
    "commit-lint.py:fleet-filter-commit-lint"
    "dispatch.py:fleet-filter-dispatch"
    "lane-preconditions.py:fleet-filter-preconditions"
    "push-private.sh:fleet-filter-push-private"
    "liveness.py:fleet-filter-liveness"
    "correction.py:fleet-filter-correction"
    "render-site-ticker.py:fleet-filter-render-site-ticker"
    "revert-release.sh:fleet-filter-revert-release"
    # The reaper for tmp/ (friction-131). Installed so the timer and an operator run the same code the
    # repository ships - the whole point of this list is that a fix in bin/ is the fix the timer runs.
    "prune-scratch.py:fleet-filter-prune-scratch"
)
# HAND_UNITS - the infrastructure units this script installs by hand; lane units come from the registry.
HAND_UNITS=(
    fleet-filter-policy-publish.service
    fleet-filter-policy-publish.timer
    fleet-filter-github-audit.service
    fleet-filter-github-audit.timer
    fleet-filter-digest.service
    fleet-filter-digest.timer
    # The dispatcher owns the item-driven and cadence lanes now; the per-lane timers stay installed so
    # a lane can still be started by hand, and stay scheduled only where the dispatcher does not drive
    # them. The lane units themselves are appended from the registry below.
    fleet-filter-dispatch.service
    fleet-filter-dispatch.timer
    fleet-filter-worker-dispatch.service
    fleet-filter-worker-dispatch.timer
    fleet-filter-unstick-dispatch.service
    fleet-filter-unstick-dispatch.timer
    # tmp/ retention (friction-131): every other unit writes there, this one empties it.
    fleet-filter-scratch-prune.service
    fleet-filter-scratch-prune.timer
)

# script_path PAIR_SOURCE - the repository path for a script pair's left-hand side.
#
# The hand-written entries name a file in bin/ (`dispatch.py`), while the registry's install pairs key
# on the repository-relative path it also uses for chain steps (`bin/dispatch.py`). One helper accepts
# both rather than teaching two lists two spellings - and `unique_pairs` below has to resolve a pair the
# same way the install loop does, or the two would disagree about which file a destination comes from.
# It sits above the lists because everything under it calls it.
script_path() {
    case "$1" in
        bin/*) printf '%s' "${REPO}/$1" ;;
        *) printf '%s' "${REPO}/bin/$1" ;;
    esac
}

# unique_pairs LABEL PAIRS... - the pairs to install, printed one line per installed file, in order.
#
# `--check` prints "N installed file(s) differ from the repository", and that N is the evidence the
# dispatcher and the goals reader quote, so a destination listed twice is a wrong measurement rather
# than a cosmetic one: the hand-written script list above and the registry's install map both named
# `fleet-filter-loop-state`, so one stale installed file was reported as "2 installed file(s) differ"
# (friction-240, the exact evidence the 2026-12-28T01:49Z runtime-installed violation carried).
# Merging the two lists on the installed name keeps exactly one comparison per destination while still
# installing every file either list names.
#
# Two pairs that name one destination with two different sources are refused rather than resolved:
# which file wins decides what the timer runs, and an installer that guesses cannot be reviewed.
# Identical destinations - the only kind this tree has, and the friction-240 case - collapse silently.
# A bare name (a unit file, the same name in the repository and in $UNITDIR) is its own destination, so
# one rule covers both lists and the unit count is honest for the same reason.
unique_pairs() {
    local label=$1; shift
    local -A source_of=()
    local item key source previous
    for item in "$@"; do
        [ -n "$item" ] || continue
        if [[ $item == *:* ]]; then        # "source:installed" - a script pair
            key=${item##*:}
            source=$(script_path "${item%%:*}")
        else                               # a unit file name: one file, one destination
            key=$item
            source=$item
        fi
        previous=${source_of[$key]-}
        if [ -n "$previous" ]; then
            [ "$previous" = "$source" ] \
                || die "${label}: ${key} is claimed by ${previous} and ${source}"
            continue
        fi
        source_of[$key]=$source
        printf '%s\n' "$item"
    done
}

# The lane scripts, lane units and retired timers are the registry's answer, never a second list here.
# `check` runs first so a registry that disagrees with systemd/ stops the install before anything is
# copied, and the mapfiles are read from the same validated document.
registry() { "${PYTHON:-python3}" "${REPO}/bin/lane-registry.py" "$@"; }
# --list-pairs is a read-only query used by bin/coherence.py; a partial or published tree may not have
# the systemd units the registry check compares, so that check is skipped in this mode while the
# registry's script/unit answers are still required (empty or failed answers exit 2, never a silent
# empty map).
if [ "$LIST_PAIRS" -eq 0 ]; then
    registry check || die "config/lanes.json and systemd/ disagree; run lane-registry.py emit-units"
fi
mapfile -t LANE_SCRIPTS < <(registry scripts)
mapfile -t LANE_UNITS < <(registry units)
mapfile -t DISPATCH_DRIVEN < <(registry dispatch-driven)
if [ "${#LANE_SCRIPTS[@]}" -eq 0 ] || [ "${#LANE_UNITS[@]}" -eq 0 ] \
        || [ "${#DISPATCH_DRIVEN[@]}" -eq 0 ]; then
    if [ "$LIST_PAIRS" -eq 1 ]; then
        echo "install-runtime: the registry could not answer --list-pairs" >&2
        exit 2
    fi
    die "the registry names no lane scripts"
fi
# Why not `mapfile -t SCRIPTS < <(unique_pairs ...)`: a process substitution's exit status is
# invisible to mapfile, so a conflicting destination made unique_pairs die inside the subshell while
# the script continued with the truncated list and exit 0 - measured verbatim in the stage-2
# reproduction of this form (friction-244). The status has to be observed, so the answer goes to a
# file first and only a successful run is read back.
SCRIPTS_FILE=$(mktemp) || die "cannot create scratch file for SCRIPTS"
unique_pairs "SCRIPTS" "${HAND_SCRIPTS[@]}" "${LANE_SCRIPTS[@]}" >"$SCRIPTS_FILE" \
    || { rm -f "$SCRIPTS_FILE"; exit 1; }
mapfile -t SCRIPTS <"$SCRIPTS_FILE"
rm -f "$SCRIPTS_FILE"

UNITS_FILE=$(mktemp) || die "cannot create scratch file for UNITS"
unique_pairs "UNITS" "${HAND_UNITS[@]}" "${LANE_UNITS[@]}" >"$UNITS_FILE" \
    || { rm -f "$UNITS_FILE"; exit 1; }
mapfile -t UNITS <"$UNITS_FILE"
rm -f "$UNITS_FILE"

if [ "$LIST_PAIRS" -eq 1 ]; then
    for pair in "${SCRIPTS[@]}"; do
        source="$(script_path "${pair%%:*}")"
        printf '%s\t%s\n' "${source#${REPO}/}" "${pair##*:}"
    done
    exit 0
fi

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
# reinstall was enough to turn all six back on after they had been stopped. Filled from the registry, so
# a lane that stops being dispatcher-driven stops being retired in the same commit.
DISPATCH_DRIVEN=()
mapfile -t DISPATCH_DRIVEN < <(registry dispatch-driven)

retire_dispatch_driven() {
    # Timers retired with their probe (2026-12-23): the goals reader replaced ops-watch and stuck-watch.
# They stay installed on hosts that had them until removed here, so one install converges any host.
for unit in fleet-filter-ops-watch.timer fleet-filter-ops-watch.service \
            fleet-filter-stuck-watch.timer fleet-filter-stuck-watch.service; do
    if sudo -n systemctl disable --now "$unit" >/dev/null 2>&1; then
        note "retired ${unit} (the goals reader replaced that probe)"
    fi
    if [ -f "${UNITDIR}/${unit}" ]; then
        sudo -n rm -f "${UNITDIR}/${unit}" || note "could not remove ${UNITDIR}/${unit}"
    fi
done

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
            if sudo -n systemctl disable --now "$timer" >/dev/null 2>&1; then
                note "disabled ${timer}: the dispatcher drives that lane"
            else
                note "could not disable ${timer}: sudo -n failed (no passwordless rule, or sudo refuses it)"
            fi
        fi
    done
}

install_one() {
    local source=$1 target=$2 mode=$3 label=${4:-}
    [ -f "$source" ] || die "missing source: $source"
    if [ "$CHECK" -eq 1 ]; then
        # The comparison is against the committed tree (FF-02/A2), not the working tree: see
        # committed_bytes. `reference` is the scratch blob file in that case and the source itself
        # otherwise, and only the scratch file is removed here.
        local reference
        reference=$(committed_bytes "$source")
        if ! cmp -s "$reference" "$target" 2>/dev/null; then
            note "differs: ${target}"
            CHECK_FAILED=$((CHECK_FAILED + 1))
        fi
        [ "$reference" = "$source" ] || rm -f "$reference"
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        note "${label}would install $source -> $target ($mode)"
        return 0
    fi
    # Publisher inputs live in directories that may not exist on a fresh control node: install -m
    # will not create a parent, and a failed install-created tree would look like a unit bug. Create
    # it root-owned first, only in the real-install branch (dry-run and --check install nothing).
    sudo install -d -m 0755 "$(dirname "$target")" || die "could not create $(dirname "$target")"
    sudo install -m "$mode" "$source" "$target" || die "could not install ${target}"
    if ! cmp -s "$source" "$target"; then
        die "${target} does not match ${source} after install"
    fi
    note "${label}installed ${target}"
}

for pair in "${SCRIPTS[@]}"; do
    install_one "$(script_path "${pair%%:*}")" "${SBIN}/${pair##*:}" 0755
done

# The policy publisher's inputs (M5/A1), root-owned and announced under their own label so they are
# not mistaken for $SBIN script pairs by --check readers or the dry-run pair counters.
for pair in "${PUBLISH_FILES[@]}"; do
    install_one "${REPO}/${pair%%:*}" "${PUBLISH_ROOT}/${pair##*:}" 0644 "policy-publisher input: "
done
install_one "${REPO}/config/hosts.yaml" "$PUBLISH_HOSTS" 0644 "policy-publisher input: "


for unit in "${UNITS[@]}"; do
    [ -f "${REPO}/systemd/${unit}" ] || continue
    install_one "${REPO}/systemd/${unit}" "${UNITDIR}/${unit}" 0644
done

if [ "$CHECK" -eq 1 ]; then
    # A dirty working tree is pending work, not a difference (FF-02/A2): the comparison above was
    # against the committed tree, so what remains is uncommitted edits the next commit will carry.
    # They are reported so the dispatcher's "pending" answer has a visible reason, and exit stays
    # 0 when nothing differs from HEAD.
    if git_head; then
        dirty=$(git -C "$REPO" status --porcelain --untracked-files=no)
        if [ -n "$dirty" ]; then
            note "$(printf '%s\n' "$dirty" | grep -c .) tracked file(s) carry uncommitted edits: pending commit, not a reason to install"
        fi
    fi
    if [ "$CHECK_FAILED" -gt 0 ]; then
        note "${CHECK_FAILED} installed file(s) differ from the repository"
        exit 1
    fi
    note "installed files match the repository"
    exit 0
fi

if [ "$DRY_RUN" -eq 1 ]; then
    note "dry run: nothing installed, nothing to verify"
    exit 0
fi

sudo -n systemctl daemon-reload || die "daemon-reload failed"
ensure_state_dirs
retire_dispatch_driven
note "units reloaded"

# The check that makes this worth running: what is installed is what was tested. The tree is clean
# at this point (require_committed_tree ran before anything was copied), so the working-tree bytes
# are the committed bytes.
for pair in "${SCRIPTS[@]}"; do
    installed="${SBIN}/${pair##*:}"
    repo_copy="$(script_path "${pair%%:*}")"
    [ -f "$installed" ] || die "${installed} is missing"
    cmp -s "$repo_copy" "$installed" || die "${installed} differs from ${repo_copy}"
done
for pair in "${PUBLISH_FILES[@]}"; do
    installed="${PUBLISH_ROOT}/${pair##*:}"
    repo_copy="${REPO}/${pair%%:*}"
    [ -f "$installed" ] || die "${installed} is missing"
    cmp -s "$repo_copy" "$installed" || die "${installed} differs from ${repo_copy}"
done
cmp -s "${REPO}/config/hosts.yaml" "$PUBLISH_HOSTS" || die "${PUBLISH_HOSTS} differs from ${REPO}/config/hosts.yaml"
note "installed scripts match the repository"
