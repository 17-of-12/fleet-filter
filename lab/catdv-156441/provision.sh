#!/usr/bin/env bash
# Stand up (or rebuild) the CVE-2026-156441 victim pair on ff-apache02 and record what was built.
#
# Shape copied from lab/node-143945/provision.sh (and behind it lab/xdb-127507), because that script
# exists to prevent specific recorded failures rather than to be idiomatic:
#
#   * every container fact (image, container name, port, host, ip) comes from arms.tsv - one table
#     that gen_store_entry.py also renders into lab/manifest.json, so the running container and the
#     ledger cannot disagree (the lab/apim-139934 class of fault);
#   * the build log is written whether the build passed or failed (`out=$(...) || status=$x`, the
#     pattern that caught the xdb lane swallowing the one log that mattered with `set -e`);
#   * `--vuln-only` / `--patched-only` / `--build-only` exist so one arm can be rebuilt without
#     silently recreating the other container;
#   * the image itself asserts the arm's version and its own exploit verdict (see Containerfile), so
#     provision.log carries the evidence and not only the image id.
#
# Usage:
#   ./provision.sh                                # ssh to ff-apache02, podman (the default)
#   SSH= RUNTIME=docker ./provision.sh            # build with a local runtime
#   ./provision.sh --build-only                   # images only, containers untouched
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
REMOTE_STAGE=${REMOTE_STAGE:-/tmp/ff-catdv-156441-stage}

BUILD_ONLY=0
ARMS_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --build-only) BUILD_ONLY=1 ;;
        --vuln-only) ARMS_ARGS+=(vuln) ;;
        --patched-only) ARMS_ARGS+=(patched) ;;
        -h|--help) sed -n '1,25p' "$0"; exit 0 ;;
        *) echo "provision.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# 1. The table. The generated files are checked before any build so that a tree whose app/ no
#    longer matches build-vhost.py fails in a second instead of in a remote image build.
# ---------------------------------------------------------------------------
"$PYTHON" "$HERE/build-vhost.py" --check

declare -A IMAGE CONTAINER PORT HOST IP VERSION
if [ ${#ARMS_ARGS[@]} -eq 0 ]; then
    while IFS=$'\t' read -r role product version image container port host ip base server note; do
        [ "$role" = role ] && continue
        ARMS_ARGS+=("$role")
        IMAGE[$role]=$image; CONTAINER[$role]=$container; PORT[$role]=$port
        HOST[$role]=$host; IP[$role]=$ip; VERSION[$role]=$version
    done < "$HERE/arms.tsv"
else
    while IFS=$'\t' read -r role product version image container port host ip base server note; do
        [ "$role" = role ] && continue
        case " ${ARMS_ARGS[*]} " in *" $role "*) ;; *) continue ;; esac
        IMAGE[$role]=$image; CONTAINER[$role]=$container; PORT[$role]=$port
        HOST[$role]=$host; IP[$role]=$ip; VERSION[$role]=$version
    done < "$HERE/arms.tsv"
fi
[ ${#ARMS_ARGS[@]} -gt 0 ] || { echo "provision.sh: no arms in $HERE/arms.tsv" >&2; exit 1; }

# The Containerfile asserts the arm's own `--execute` verdict; it follows from the role, so it is
# derived here rather than written down twice (once in a tsv, once in the image).
probe_expect() { case "$1" in vuln) echo EXPLOITED ;; patched) echo NOT-VULNERABLE ;;
                       *) echo "provision.sh: role $1" >&2; return 1 ;; esac; }

# ---------------------------------------------------------------------------
# 2. Stage, build, run.
# ---------------------------------------------------------------------------
mkdir -p "$STAGE"
rm -rf "$STAGE/app" "$STAGE/Containerfile"
cp -a "$HERE/Containerfile" "$STAGE/Containerfile"
cp -a "$HERE/app" "$STAGE/app"

if [ -n "$SSH" ]; then
    for arm in "${ARMS_ARGS[@]}"; do
        [ "${HOST[$arm]}" = "ff-apache02" ] || {
            echo "provision.sh: SSH= builds on ff-apache02 but arms.tsv puts $arm on ${HOST[$arm]}" >&2
            exit 1; }
    done
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    tar -C "$STAGE" -cf - . | ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
        "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    build() { # <arm>
        local arm=$1 out status=0
        echo "building ${IMAGE[$arm]} on $SSH (podman)"
        out=$(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman build \
               --build-arg ARM=${arm} \
               --build-arg EXPECTED_VERSION=${VERSION[$arm]} \
               --build-arg EXPECTED_PROBE_RESULT=$(probe_expect "$arm") \
               -t ${IMAGE[$arm]} $REMOTE_STAGE" 2>&1) || status=$?
        {
            echo "## $SSH sudo -n podman build --build-arg ARM=${arm} \
--build-arg EXPECTED_VERSION=${VERSION[$arm]} -t ${IMAGE[$arm]} $REMOTE_STAGE"
            [ "$status" -eq 0 ] || echo "## exit status $status"
            echo "$out"
        } >> "$LOG"
        echo "$out" | tail -6
        return "$status"
    }
    run() { # <arm>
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
                --build-arg "ARM=${arm}" \
                --build-arg "EXPECTED_VERSION=${VERSION[$arm]}" \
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

echo "provision.sh: done; the arms' own probe output, read back out of the running containers:"
for arm in "${ARMS_ARGS[@]}"; do
    if [ -n "$SSH" ]; then
        probe=$(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                    "sudo -n podman exec ${CONTAINER[$arm]} cat /app/build-probe.txt" 2>&1) || probe="unavailable"
    else
        probe=$("$RUNTIME" exec "${CONTAINER[$arm]}" cat /app/build-probe.txt 2>&1) || probe="unavailable"
    fi
    echo "  ${arm}: $(echo "$probe" | head -1)"
done
