#!/usr/bin/env bash
# Stand up (or rebuild) the CVE-2026-144980 victim pair and record what was built.
#
# Copied in shape from lab/node-143945/provision.sh, which exists to prevent specific past failures
# rather than to be idiomatic shell:
#
#   * every container fact (image, container name, port, host, ip) comes from arms.tsv, which
#     gen_store_entry.py renders - so the manifest, the store entry and the running containers
#     cannot name three different victims (friction-159);
#   * the generator's checks run BEFORE any build, so a tree that drifted fails in a second instead
#     of 40 s into a remote podman build;
#   * the build output goes to provision.log whether the build passed or failed
#     (`out=$(...) || status=$?` - the pattern that caught a `set -e` swallowing the one log that
#     mattered in an earlier lane);
#   * `--vuln-only` / `--patched-only` / `--build-only` exist so one arm can be rebuilt without
#     silently recreating the other container.
#
# What differs from the node lane: Movable Type publishes no images, so both arms are built from
# this lane's Containerfile on python:3.12-alpine, and the Containerfile's own RUN line is the
# evidence that the built image answers the arm's routes (see the comment there). The podman storage
# on ff-apache02 is root's, so every podman call goes through `sudo -n` - plain `podman ps` as
# operator there lists nothing, which reads as "the container vanished" (lab/apps/node.md).
#
# Usage:
#   ./provision.sh                                # ssh to ff-apache02, podman (the default)
#   SSH= RUNTIME=podman ./provision.sh            # build with a local runtime
#   ./provision.sh --build-only                   # build the images, leave containers alone
#   ./provision.sh --vuln-only | --patched-only   # one arm
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PYTHON=${PYTHON:-}
if [ -z "$PYTHON" ]; then
    for candidate in <repository>/.venv/bin/python python3; do
        if command -v "$candidate" >/dev/null 2>&1; then PYTHON=$candidate; break; fi
    done
fi
[ -n "$PYTHON" ] || { echo "provision.sh: no python interpreter (set PYTHON=)" >&2; exit 1; }

SSH=${SSH-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-$HOME/.ssh/fleet_dispatch_key}
RUNTIME=${RUNTIME:-podman}
STAGE=${STAGE:-$HERE/tmp}
LOG=${LOG:-$HERE/provision.log}
SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10 -o LogLevel=ERROR)

BUILD_ONLY=0
ARMS_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --build-only) BUILD_ONLY=1 ;;
        --vuln-only) ARMS_ARGS+=(vuln) ;;
        --patched-only) ARMS_ARGS+=(patched) ;;
        -h|--help) sed -n '1,26p' "$0"; exit 0 ;;
        *) echo "provision.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# 1. Ask the generator whether the tree is what it claims to be, then read the arms.
# ---------------------------------------------------------------------------
# --check-payload asks app/mtdataapi.py itself whether its answers match app/arms/*.json, which is
# the same test the Containerfile runs at build time; running it here means a stale app/ is caught
# before an image is built on a remote host, and `--execute` inside it proves the vhost answers every
# declared route over a socket (a route that 404s only in the app and not in the table is exactly how
# a synthetic victim ends up "fixed" for the wrong reason).
"$PYTHON" "$HERE/gen_store_entry.py" --check-payload
"$PYTHON" "$HERE/gen_store_entry.py" --check
"$PYTHON" "$HERE/gen_store_entry.py" --check-app

declare -A IMAGE CONTAINER PORT HOST IP BASE VERSION
if [ ${#ARMS_ARGS[@]} -eq 0 ]; then
    while IFS=$'\t' read -r role product version image container port host ip base server note; do
        [ "$role" = role ] && continue
        ARMS_ARGS+=("$role")
    done < <(grep -v '^#' "$HERE/arms.tsv")
fi
while IFS=$'\t' read -r role product version image container port host ip base server note; do
    [ "$role" = role ] && continue
    case " ${ARMS_ARGS[*]} " in *" $role "*) ;; *) continue ;; esac
    IMAGE[$role]=$image; CONTAINER[$role]=$container; PORT[$role]=$port
    HOST[$role]=$host; IP[$role]=$ip; BASE[$role]=$base; VERSION[$role]=$version
done < <(grep -v '^#' "$HERE/arms.tsv")
[ ${#ARMS_ARGS[@]} -gt 0 ] || { echo "provision.sh: no arms in $HERE/arms.tsv" >&2; exit 1; }

# ---------------------------------------------------------------------------
# 2. Stage, build, run - through ssh+podman, or with a local runtime.
# ---------------------------------------------------------------------------
mkdir -p "$STAGE"
rm -rf "$STAGE/app" "$STAGE/Containerfile"
cp -a "$HERE/Containerfile" "$STAGE/Containerfile"
cp -a "$HERE/app" "$STAGE/app"
# __pycache__ from a local --execute run is not part of the victim; shipping it makes the image
# contents differ from the tree the generator hashed, and podman's layer cache hides that until a
# later rebuild picks up a stale .pyc.
rm -rf "$STAGE/app/__pycache__"

if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-mt-144980-stage
    for arm in "${ARMS_ARGS[@]}"; do
        if [ "${HOST[$arm]}" != "ff-apache02" ]; then
            echo "provision.sh: SSH= builds on ff-apache02 but arms.tsv puts $arm on ${HOST[$arm]}" >&2
            echo "provision.sh: set SSH= (with RUNTIME=) or teach this script per-arm hosts" >&2
            exit 1
        fi
    done
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    # tar over ssh (the xdb/node reason: a directory stage, and a /tmp path a previous root run owns,
    # so any copy needs a sudo-side mkdir anyway).
    tar -C "$STAGE" -cf - . | ssh "${SSH_OPTS[@]}" "$SSH" \
        "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    build() { # <arm>
        local arm=$1 out status=0
        echo "building ${IMAGE[$arm]} on $SSH (podman)"
        out=$(ssh "${SSH_OPTS[@]}" "$SSH" \
            "sudo -n podman build --build-arg BASE_IMAGE=${BASE[$arm]} --build-arg ARM=${arm} \
               -t ${IMAGE[$arm]} $REMOTE_STAGE" 2>&1) || status=$?
        {
            echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) $SSH sudo -n podman build --build-arg BASE_IMAGE=${BASE[$arm]} --build-arg ARM=${arm} -t ${IMAGE[$arm]} $REMOTE_STAGE"
            [ "$status" -eq 0 ] || echo "## exit status $status"
            echo "$out"
        } >> "$LOG"
        echo "$out" | tail -8
        return "$status"
    }
    run() { # <arm>
        local arm=$1
        ssh "${SSH_OPTS[@]}" "$SSH" \
            "sudo -n podman rm -f ${CONTAINER[$arm]} >/dev/null 2>&1 || true; \
             sudo -n podman run -d --restart=no --name ${CONTAINER[$arm]} \
               -p ${PORT[$arm]}:8080 ${IMAGE[$arm]} >/dev/null"
    }
    wait_for() { # <arm>
        local arm=$1
        for _ in $(seq 1 60); do
            if ssh "${SSH_OPTS[@]}" "$SSH" "(ss -ltn || true) | grep -q ':${PORT[$arm]} '"; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${PORT[$arm]}" >&2
        ssh "${SSH_OPTS[@]}" "$SSH" "sudo -n podman logs --tail 20 ${CONTAINER[$arm]} 2>&1 | tail -25" >&2
        return 1
    }
else
    build() { # <arm>
        local arm=$1 out status=0
        echo "building ${IMAGE[$arm]} with $RUNTIME"
        out=$("$RUNTIME" build --build-arg "BASE_IMAGE=${BASE[$arm]}" --build-arg "ARM=${arm}" \
                -f "$STAGE/Containerfile" -t "${IMAGE[$arm]}" "$STAGE" 2>&1) || status=$?
        {
            echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) $RUNTIME build -f $STAGE/Containerfile -t ${IMAGE[$arm]} $STAGE"
            [ "$status" -eq 0 ] || echo "## exit status $status"
            echo "$out"
        } >> "$LOG"
        echo "$out" | tail -8
        return "$status"
    }
    run() {
        local arm=$1
        "$RUNTIME" rm -f "${CONTAINER[$arm]}" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --restart=no --name "${CONTAINER[$arm]}" -p "${PORT[$arm]}:8080" \
            "${IMAGE[$arm]}" >/dev/null
    }
    wait_for() {
        local arm=$1
        for _ in $(seq 1 60); do
            if (ss -ltn || true) | grep -q ":${PORT[$arm]} "; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${PORT[$arm]}" >&2
        "$RUNTIME" logs --tail 20 "${CONTAINER[$arm]}" >&2 2>&1 || true
        return 1
    }
fi

echo "provisioning ${ARMS_ARGS[*]} (log: $LOG)"
for arm in "${ARMS_ARGS[@]}"; do
    build "$arm"
done
if [ "$BUILD_ONLY" -eq 1 ]; then
    echo "provision.sh: --build-only, containers not touched"
    exit 0
fi
for arm in "${ARMS_ARGS[@]}"; do
    run "$arm"
    wait_for "$arm"
    echo "  ${arm}: ${CONTAINER[$arm]} up on ${IP[$arm]}:${PORT[$arm]} (${IMAGE[$arm]})"
done

# The container ids, appended to the same log the build went to. The manifest cites these; reading
# them from the containers rather than typing them is the difference between a cited digest and an
# asserted one (the class of correction bin/correction.py exists for).
{
    echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) container state"
    for arm in "${ARMS_ARGS[@]}"; do
        if [ -n "$SSH" ]; then
            state=$(ssh "${SSH_OPTS[@]}" "$SSH" \
                "sudo -n podman inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' ${CONTAINER[$arm]}" 2>&1)
        else
            state=$("$RUNTIME" inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' "${CONTAINER[$arm]}" 2>&1)
        fi
        echo "$arm  ${CONTAINER[$arm]}  $state"
    done
} >> "$LOG"

echo "provision.sh: done; what the containers answer as their own version:"
for arm in "${ARMS_ARGS[@]}"; do
    # Ask the address arms.tsv records, not 127.0.0.1: the containers are published on
    # ff-apache02, and a local curl there answers "unavailable" for a victim that is perfectly up -
    # the shape of false negative that ends up in a manifest as an unexplained blank.
    target="${IP[$arm]}:${PORT[$arm]}"
    v=$(curl -s -o /dev/null -D - --max-time 8 "http://$target/mt/mt.cgi" 2>/dev/null \
        | grep -i '^X-MT-Version:' | tr -d '\r' | awk '{print $2}') || v=""
    echo "  ${arm}: X-MT-Version ${v:-unavailable}  (arms.tsv says ${VERSION[$arm]})"
done
