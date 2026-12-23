#!/usr/bin/env bash
# Stand up (or rebuild) the CVE-2026-143945 victim pair and record what was built.
#
# The pattern is lab/xdb-127507/provision.sh, and it is copied rather than improvised because that
# script exists to prevent specific past failures:
#
#   * every container fact (image, container name, port, host, ip) is read from arms.tsv, which
#     gen_store_entry.py renders, so the manifest, the store entry and the running container cannot
#     name three different things; `--check`, `--check-app` and `--check-payload` run before any
#     build, so a tree that drifted fails in a second instead of 40 s into a remote build;
#   * the build log is written whether the build passed or failed (`out=$(...) || status=$?`, the
#     pattern that caught the xdb lane's `set -e` swallowing the one log that mattered);
#   * `--vuln-only` / `--patched-only` / `--build-only` exist so an arm can be rebuilt without
#     silently recreating the other container.
#
# Usage:
#   ./provision.sh                                   # ssh to ff-apache02, podman (the default)
#   SSH= RUNTIME=docker ./provision.sh               # build with a local runtime
#   ./provision.sh --build-only                      # build the images, do not (re)create containers
#   ./provision.sh --vuln-only | --patched-only      # one arm
#
# The images are the official Node.js builds the advisory names (docker.io/library/node:26.15.0
# and :26.15.1), so this script's build step is short - COPY plus the two assertions in the
# Containerfile - and the long part (pulling ~1.3 GB per base image) is a one-time cost per host.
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

BUILD_ONLY=0
ARMS_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --build-only) BUILD_ONLY=1 ;;
        --vuln-only) ARMS_ARGS+=(vuln) ;;
        --patched-only) ARMS_ARGS+=(patched) ;;
        -h|--help) sed -n '1,30p' "$0"; exit 0 ;;
        *) echo "provision.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# 1. Read the arms. arms.tsv is generated; if the tree and the generator disagree, stop here.
# ---------------------------------------------------------------------------
"$PYTHON" "$HERE/gen_store_entry.py" --check-payload
"$PYTHON" "$HERE/gen_store_entry.py" --check
"$PYTHON" "$HERE/gen_store_entry.py" --check-app

declare -A IMAGE CONTAINER PORT HOST IP BASE VERSION
if [ ${#ARMS_ARGS[@]} -eq 0 ]; then
    while IFS=$'\t' read -r role product version image container port host ip base server note; do
        [ "$role" = role ] && continue
        ARMS_ARGS+=("$role")
        IMAGE[$role]=$image; CONTAINER[$role]=$container; PORT[$role]=$port
        HOST[$role]=$host; IP[$role]=$ip; BASE[$role]=$base; VERSION[$role]=$version
    done < "$HERE/arms.tsv"
else
    while IFS=$'\t' read -r role product version image container port host ip base server note; do
        [ "$role" = role ] && continue
        case " ${ARMS_ARGS[*]} " in *" $role "*) ;; *) continue ;; esac
        IMAGE[$role]=$image; CONTAINER[$role]=$container; PORT[$role]=$port
        HOST[$role]=$host; IP[$role]=$ip; BASE[$role]=$base; VERSION[$role]=$version
    done < "$HERE/arms.tsv"
fi
[ ${#ARMS_ARGS[@]} -gt 0 ] || { echo "provision.sh: no arms in $HERE/arms.tsv" >&2; exit 1; }

# The Containerfile asserts the reference probe's answer per arm; the expected word follows from the
# role (upstream: `result: VULNERABLE` on 26.15.0, `result: clean` on 26.15.1), so it is derived
# here rather than added to arms.tsv as a second place for the same fact to be wrong.
probe_expect() { case "$1" in vuln) echo VULNERABLE ;; patched) echo clean ;;
                       *) echo "provision.sh: role $1" >&2; return 1 ;; esac; }

# ---------------------------------------------------------------------------
# 2. Stage, build, and run - through ssh+podman, or with a local runtime.
# ---------------------------------------------------------------------------
mkdir -p "$STAGE"
rm -rf "$STAGE/app" "$STAGE/Containerfile"
cp -a "$HERE/Containerfile" "$STAGE/Containerfile"
cp -a "$HERE/app" "$STAGE/app"

if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-node-143945-stage
    for arm in "${ARMS_ARGS[@]}"; do
        if [ "${HOST[$arm]}" != "ff-apache02" ]; then
            echo "provision.sh: SSH= builds on ff-apache02 but arms.tsv puts $arm on ${HOST[$arm]}" >&2
            echo "provision.sh: set SSH= (with RUNTIME=) or teach this script per-arm hosts" >&2
            exit 1
        fi
    done
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    # tar over ssh, the same reason lab/xdb-127507 gives: a directory stage, and a /tmp path a
    # previous root run owns, so `scp -r` needs a sudo-side mkdir anyway.
    tar -C "$STAGE" -cf - . | ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
        "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    build() { # <arm>
        local arm=$1 out status=0
        echo "building ${IMAGE[$arm]} on $SSH (podman)"
        out=$(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman build \
               --build-arg BASE_IMAGE=${BASE[$arm]} \
               --build-arg EXPECTED_NODE_VERSION=v${VERSION[$arm]} \
               --build-arg ARM=${arm} \
               --build-arg EXPECTED_PROBE_RESULT=$(probe_expect "$arm") \
               -t ${IMAGE[$arm]} $REMOTE_STAGE" 2>&1) || status=$?
        {
            echo "## $SSH sudo -n podman build --build-arg BASE_IMAGE=${BASE[$arm]} -t ${IMAGE[$arm]} $REMOTE_STAGE"
            [ "$status" -eq 0 ] || echo "## exit status $status"
            echo "$out"
        } >> "$LOG"
        echo "$out" | tail -6
        return "$status"
    }
    run() { # <arm>
        local arm=$1
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman rm -f ${CONTAINER[$arm]} >/dev/null 2>&1 || true; \
             sudo -n podman run -d --restart=no --name ${CONTAINER[$arm]} \
               -p ${PORT[$arm]}:8080 ${IMAGE[$arm]} >/dev/null"
    }
    wait_for() { # <arm>
        local arm=$1
        for _ in $(seq 1 60); do
            if ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                   "(ss -ltn || true) | grep -q ':${PORT[$arm]} '"; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${PORT[$arm]}" >&2
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman logs --tail 20 ${CONTAINER[$arm]} 2>&1 | tail -25" >&2
        return 1
    }
else
    build() { # <arm>
        local arm=$1 out status=0
        echo "building ${IMAGE[$arm]} with $RUNTIME"
        out=$("$RUNTIME" build \
                --build-arg "BASE_IMAGE=${BASE[$arm]}" \
                --build-arg "EXPECTED_NODE_VERSION=v${VERSION[$arm]}" \
                --build-arg "ARM=${arm}" \
                --build-arg "EXPECTED_PROBE_RESULT=$(probe_expect "$arm")" \
                -f "$STAGE/Containerfile" -t "${IMAGE[$arm]}" "$STAGE" 2>&1) || status=$?
        {
            echo "## $RUNTIME build -f $STAGE/Containerfile -t ${IMAGE[$arm]} $STAGE"
            [ "$status" -eq 0 ] || echo "## exit status $status"
            echo "$out"
        } >> "$LOG"
        echo "$out" | tail -6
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

# The image ids of the containers just created, appended to the same log the build went to. The
# manifest cites these; reading them from the containers rather than typing them is the difference
# between a cited digest and an asserted one.
{
    echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) container state"
    for arm in "${ARMS_ARGS[@]}"; do
        if [ -n "$SSH" ]; then
            state=$(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                "sudo -n podman inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' ${CONTAINER[$arm]}" 2>&1)
        else
            state=$("$RUNTIME" inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' "${CONTAINER[$arm]}" 2>&1)
        fi
        echo "$arm  ${CONTAINER[$arm]}  $state"
    done
} >> "$LOG"

echo "provision.sh: done; node versions the containers report:"
for arm in "${ARMS_ARGS[@]}"; do
    if [ -n "$SSH" ]; then
        v=$(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                "sudo -n podman exec ${CONTAINER[$arm]} node --version" 2>&1) || v="unavailable"
    else
        v=$("$RUNTIME" exec "${CONTAINER[$arm]}" node --version 2>&1) || v="unavailable"
    fi
    echo "  ${arm}: $v  (arms.tsv says v${VERSION[$arm]})"
done
