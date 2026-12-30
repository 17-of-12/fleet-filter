#!/usr/bin/env bash
# webtree-scan-host.sh - run the Stage 4 scanner on this host and publish the report the console reads.
#
# Purpose
# -------
# The fleet console never runs an audit; it reads the report the host produced (`web/sync.py` ->
# `webtree_audits` / `webtree_files`). This script is the host-side half of Bundle Z: the one command
# a systemd timer runs to keep `/var/lib/fleet-filter/webtree-report.json` current.
#
# Design notes
# ------------
# * The scanner is the project image, not a host package (packaging direction 2026-01-16: no vendor
#   yara, no source trees on web hosts). The image is resolved rather than hardcoded because the two
#   hosts name it differently: build01 builds it as `localhost/fleet-filter-scanner:<ver>-<sha>` in the
#   agent's rootless store, while lab-web01 pulls `build01.lab:5000/fleet-filter/scanner:...`
#   into root's store. Resolution order is therefore: explicit $IMAGE, then any local tag whose repo
#   ends in `fleet-filter/scanner` or `fleet-filter-scanner`, newest first.
# * The runtime is resolved the same way (`podman` as the login user, then `sudo -n podman`, then
#   `docker`), and the runtime that actually *has* the image wins. Picking a runtime first and then
#   failing to find the image is the failure this host has hit repeatedly.
# * The report is written to a temporary file and moved into place, so a reader (the sync) never sees
#   a half-written report, and a failed audit leaves the previous report intact.
# * The audit's exit code is meaningful: 0 clean, 10 review, 11 quarantine. Only other codes are
#   failures. Treating "11" as an error would make the scanner unable to report a webshell.
# * Least privilege (M3 hardening, 2026-12-30): the run drops every capability, mounts the root
#   filesystem read-only with a tmpfs /tmp, sets no-new-privileges, and runs as a non-root user.
#   The container user is the image's own 985:985 on a rootful runtime (`sudo podman`/`sudo docker`
#   in $RUNTIMES), for which $OUT_DIR on the host must be writable by uid 985; on rootless podman
#   the run keeps the invoking user's id (`--userns=keep-id --user $(id -u):$(id -g)`) because the
#   image uid has no mapping in the user namespace. SCAN_UID/SCAN_GID override the rootful pair.
#   The report file is created by the container, not pre-created here: a non-root container user
#   cannot write a file the host made 0600.
# * Image selection is digest-pinned when a record exists (M3): a record file holding a
#   `repo@sha256:...` reference - $SCANNER_DIGEST_RECORD, else /etc/fleet-filter/scanner-image.digest,
#   else <repo>/dist/fleet-filter-scanner.digest (written by the build/publish flow) - makes the
#   recorded reference mandatory: a runtime that does not hold it is a failure, not a reason to
#   fall back to a tag. With no record anywhere the script still selects by tag but says so on
#   stderr, so an unpinned scan is visible rather than silent.
#
# Usage
# -----
#   bin/webtree-scan-host.sh                       # audit /var/www/html, publish to /var/lib/fleet-filter
#   DOCROOT=/srv/www bin/webtree-scan-host.sh      # audit a different tree
#   IMAGE=build01.lab:5000/fleet-filter/scanner:0.1.0-faa9808 bin/webtree-scan-host.sh
#   OUT_DIR=/tmp/demo bin/webtree-scan-host.sh     # write the report somewhere else (test runs)
#
# Environment: DOCROOT, OUT_DIR, IMAGE, RUNTIME, RUNTIMES, ALLOWLIST_HOST (as before), plus
#   SCAN_UID/SCAN_GID          the uid/gid the container runs as on a rootful runtime (default 985)
#   SCANNER_DIGEST_RECORD      path to a file holding the recorded `repo@sha256:...` reference;
#                              unset means the default locations below (see design notes)

set -euo pipefail

DOCROOT="${DOCROOT:-/var/www/html}"
OUT_DIR="${OUT_DIR:-/var/lib/fleet-filter}"
IMAGE="${IMAGE:-}"
RUNTIME="${RUNTIME:-}"
SCAN_UID="${SCAN_UID:-985}"
SCAN_GID="${SCAN_GID:-985}"
SCANNER_DIGEST_RECORD="${SCANNER_DIGEST_RECORD:-}"
# Z5 suppression set. A host file wins over the one baked into the image, so an app-specific
# allowlist can be deployed without rebuilding the scanner; the image default (Composer
# `vendor/`, `node_modules/`, ...) applies whenever the host has not declared its own.
ALLOWLIST_HOST="${ALLOWLIST_HOST:-/etc/fleet-filter/webtree-allowlist}"
ALLOWLIST_IMAGE="/opt/fleet-filter/allowlist/default.allowlist"

# REPO_ROOT is only used for the in-repo digest-record candidate below; on a host where this script
# is installed at /usr/local/sbin it resolves to /usr/local, where no record exists, which is the
# intended "no record" answer.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

die() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

# RUNTIMES lists the container runtimes to consider, in order. A host can hold two podman image
# stores (root's and the login user's rootless store) and only one of them usually holds our image, so
# picking a runtime before looking for the image is the mistake this host has made twice: the audit
# works when the owner runs it as agent and fails as root, or the reverse.
RUNTIMES="${RUNTIMES:-podman,sudo -n podman,docker,sudo -n docker}"

# discover_tag prints the newest scanner image reference visible to $1, preferring a registry-qualified
# name over a `localhost/` tag because the former records where the image came from. `sed -n 1p` is used
# instead of `head -1`: under `set -o pipefail` a `head` that exits early can kill its producer with
# SIGPIPE (exit 141), which is what broke the scanner build once already.
discover_tag() {
    local rt="$1" rows registry local_tag
    # `{{.CreatedAt}}` is a fixed-width UTC timestamp, so sorting the rows sorts by build time.
    # `{{.Created}}` is the relative form ("5 hours ago") and `{{.Repository}}:{{.Tag}}` alone is
    # worse still: tag names are git shas, which have no chronological order, so the previous
    # name-sorted logic kept running a 5-hour-old image after a newer build was published.
    rows="$($rt images --format '{{.CreatedAt}}\t{{.Repository}}:{{.Tag}}' 2>/dev/null \
            | awk -F'\t' '$2 ~ /fleet-filter[\/_-]scanner:/ && $2 !~ /<none>/' | sort -r)" || true
    [ -n "$rows" ] || return 1
    # Prefer a registry-qualified reference over a `localhost/` tag for the same build: the former
    # records where the image came from. `awk ... exit` instead of `head -1`, which has killed a
    # build here before with SIGPIPE under `set -o pipefail`.
    registry="$(printf '%s\n' "$rows" | awk -F'\t' '$2 ~ /^[A-Za-z0-9.-]+:[0-9]+\// {print $2; exit}')"
    [ -n "$registry" ] && { printf '%s\n' "$registry"; return 0; }
    printf '%s\n' "$(printf '%s\n' "$rows" | awk -F'\t' '$2 !~ /:latest$/ {print $2; exit}')"
}

# find_image prints "<runtime><TAB><image>" for the first runtime that can run and holds the image.
# With no image requested it takes the newest scanner tag any runtime can see.
find_image() {
    local wanted="${1:-}" list rt tag
    IFS=',' read -r -a list <<< "$RUNTIMES"
    for rt in "${list[@]}"; do
        [ -n "$rt" ] || continue
        $rt --version >/dev/null 2>&1 || continue
        if [ -n "$wanted" ]; then
            if $rt image exists "$wanted" >/dev/null 2>&1; then
                printf '%s\t%s\n' "$rt" "$wanted"
                return 0
            fi
        else
            tag="$(discover_tag "$rt")" || true
            if [ -n "$tag" ]; then
                printf '%s\t%s\n' "$rt" "$tag"
                return 0
            fi
        fi
    done
    return 1
}

# find_ref prints "<runtime><TAB><image>" for the first runtime whose store holds exactly $1 (a
# digest reference, typically). Used when a recorded digest pins the image: only an exact hold
# counts, so a store that merely has a tag cannot satisfy the record.
find_ref() {
    local ref="$1" list rt
    IFS=',' read -r -a list <<< "$RUNTIMES"
    for rt in "${list[@]}"; do
        [ -n "$rt" ] || continue
        $rt --version >/dev/null 2>&1 || continue
        if $rt image exists "$ref" >/dev/null 2>&1; then
            printf '%s\t%s\n' "$rt" "$ref"
            return 0
        fi
    done
    return 1
}

# digest_record prints the recorded scanner image reference (`repo@sha256:...`) or nothing.
# Search order: $SCANNER_DIGEST_RECORD when set (a set-but-missing file is a failure, not a
# fallback - the caller asked for a record), then the host record, then the in-repo record.
# Exit status: 0 a reference was printed, 1 no record anywhere, 2 a record exists but is malformed.
# The malformed case must not `die` from inside here: a `die` in a command substitution only
# kills the subshell, and the caller's `|| record=""` would turn it into "no record" - exactly
# the fail-open this record exists to prevent.
digest_record() {
    local candidates cand line
    if [ -n "$SCANNER_DIGEST_RECORD" ]; then
        candidates="$SCANNER_DIGEST_RECORD"
    else
        candidates="/etc/fleet-filter/scanner-image.digest $REPO_ROOT/dist/fleet-filter-scanner.digest"
    fi
    for cand in $candidates; do
        [ -f "$cand" ] || continue
        line="$(awk '!/^[[:space:]]*(#|$)/ {print; exit}' "$cand")"
        [ -n "$line" ] || continue
        case "$line" in
            *@sha256:*) printf '%s\n' "$line"; return 0 ;;
            *) printf 'error: digest record %s does not hold a repo@sha256:... reference: %s\n' "$cand" "$line" >&2
               return 2 ;;
        esac
    done
    return 1
}

main() {
    [ -d "$DOCROOT" ] || die "docroot $DOCROOT does not exist"
    local runtime image tmp found rc=0 record="" rec_rc=0
    if [ -n "$SCANNER_DIGEST_RECORD" ] && [ ! -f "$SCANNER_DIGEST_RECORD" ]; then
        die "SCANNER_DIGEST_RECORD points at a missing file: $SCANNER_DIGEST_RECORD"
    fi
    record="$(digest_record)" || rec_rc=$?
    case "$rec_rc" in
        0) ;;
        1) record="" ;;
        *) die "the scanner image digest record is malformed; refusing to select an image by tag" ;;
    esac
    if [ -n "$record" ]; then
        # A recorded reference is mandatory (M3): an explicit IMAGE that disagrees with the record
        # is refused, and no runtime store that holds the record means failure rather than a
        # fallback to the newest tag.
        if [ -n "$IMAGE" ] && [ "$IMAGE" != "$record" ]; then
            die "IMAGE=$IMAGE does not match the recorded scanner image $record; refusing an image the record does not name"
        fi
        found="$(find_ref "$record")" || die "the recorded scanner image $record is present in no runtime store ($RUNTIMES); refusing to fall back to a tag - pull the digest or update the record"
        runtime="${found%%$'\t'*}"
        image="${found#*$'\t'}"
    elif [ -n "$RUNTIME" ] && [ -n "$IMAGE" ]; then
        runtime="$RUNTIME"
        image="$IMAGE"
    else
        printf "warning: no recorded scanner image digest (looked at \${SCANNER_DIGEST_RECORD:-<unset>}, /etc/fleet-filter/scanner-image.digest, %s); selecting by tag - this scan is not digest-pinned\n" \
            "$REPO_ROOT/dist/fleet-filter-scanner.digest" >&2
        found="$(find_image "$IMAGE")" || die "no runtime holding a scanner image ($RUNTIMES)"
        runtime="${found%%$'\t'*}"
        image="${found#*$'\t'}"
    fi
    mkdir -p "$OUT_DIR"
    # The report file is created by the container, not by this script: a non-root container user
    # cannot write into a file the host pre-created 0600 (the old mktemp pattern). Uniqueness comes
    # from the pid plus $RANDOM; the systemd timer serializes audits, so a collision would need two
    # concurrent manual runs in the same OUT_DIR, and a failed run's leftover is removed below.
    tmp="$OUT_DIR/.webtree-report.$$.${RANDOM}"
    # The allowlist has to be readable *inside* the container, so a host-only file is bind-mounted
    # at its own path rather than passed as a path the container cannot see. An image built before
    # Z5 simply has no such file, and webtree-audit.py treats a missing allowlist as empty.
    set --
    if [ -f "$ALLOWLIST_HOST" ]; then
        set -- "$@" -v "$ALLOWLIST_HOST:$ALLOWLIST_HOST:ro"
        allowlist="$ALLOWLIST_HOST"
    else
        allowlist="$ALLOWLIST_IMAGE"
    fi
    # Least-privilege run configuration (M3 hardening, 2026-12-30):
    #   --cap-drop=ALL                the audit reads files and writes a report; no capability is needed
    #   --read-only --tmpfs /tmp      read-only root filesystem; /tmp is the scratch the analyzer's
    #                                 subprocesses may want, and tmpfs keeps it out of any layer.
    #                                 Compatible with the analyzer: its only writes are --json and
    #                                 --state paths, both inside $OUT_DIR, and Python writes no
    #                                 bytecode for a directly-run script.
    #   --security-opt=no-new-privileges  no setuid escalation inside the container; both podman and
    #                                 docker accept this spelling, and a runtime old enough not to
    #                                 fails the run loudly here rather than silently skipping it.
    #   --user                        the non-root identity; see the uid mapping notes in the header.
    user_args=()
    runtime_first="${runtime%% *}"
    if [ "$runtime_first" = sudo ] || [ "$runtime_first" = docker ] || [ "$(id -u)" -eq 0 ]; then
        # Rootful runtime (sudo podman/docker, or podman as root): the container runs as the image's
        # own non-root user (985:985 by default), so $OUT_DIR on the host must be writable by that
        # uid. `--userns=keep-id` is deliberately not used here: it is a podman keyword docker
        # rejects, and as root it would map uid 0 anyway.
        user_args=(--user "$SCAN_UID:$SCAN_GID")
    else
        # Rootless podman: image uid 985 has no mapping in the user namespace, so keep the
        # invoking user's id (still non-root, and it owns $OUT_DIR) via keep-id.
        user_args=(--userns=keep-id --user "$(id -u):$(id -g)")
    fi
    # shellcheck disable=SC2086  # $runtime is intentionally a word list ("sudo -n podman")
    $runtime run --rm --network=none \
        --cap-drop=ALL \
        --read-only \
        --tmpfs /tmp \
        --security-opt=no-new-privileges \
        "${user_args[@]}" \
        -v "$DOCROOT:$DOCROOT:ro" \
        -v "$OUT_DIR:$OUT_DIR" \
        "$@" \
        "$image" "$DOCROOT" \
        --allowlist "$allowlist" \
        --state "$OUT_DIR/webtree-audit.state.json" \
        --json "$tmp" --quiet || rc=$?
    case "$rc" in
        0 | 10 | 11) ;;
        *) rm -f "$tmp"
           die "audit failed with exit $rc (report left untouched; if the container user cannot write $OUT_DIR, fix its ownership or set SCAN_UID/SCAN_GID)" ;;
    esac
    # The container user created the report; chmod only when we own it (a rootful run leaves it to
    # the container uid, whose umask already gives 0644), and require it to be readable either way.
    chmod 0644 "$tmp" 2>/dev/null || true
    [ -s "$tmp" ] || { rm -f "$tmp"; die "audit produced no report at $tmp"; }
    mv -f "$tmp" "$OUT_DIR/webtree-report.json"
    printf 'published %s (audit exit %s, runtime %s, image %s)\n' \
        "$OUT_DIR/webtree-report.json" "$rc" "$runtime" "$image"
}

main "$@"
