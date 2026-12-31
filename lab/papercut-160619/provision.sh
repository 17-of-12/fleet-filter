#!/usr/bin/env bash
# Stand up (or rebuild) the CVE-2026-160619 PaperCut MF victim pair on ff-apache02 and record it.
#
# Shape copied from lab/vnu-161211/provision.sh (and behind it lab/catdv-156441, lab/node-143945,
# lab/xdb-127507 and lab/activemq-149118), because those scripts exist to prevent recorded failures
# rather than to be idiomatic:
#
#   * every container fact (image, container name, port, host, ip, version) comes from arms.tsv -
#     the same table gen_store_entry.py renders the store entry from, so a running container and the
#     ledger cannot disagree (the lab/apim-139934 class of fault);
#   * the generated files are checked before anything is built, so a tree whose routes.txt or
#     payloads/ drifted from the entry fails in one second instead of inside a remote image build
#     (lab/apps/pingam.md);
#   * every command's output *and its exit status* go to provision.log whether it passed or failed -
#     the `out=$(...) || status=$?` pattern, because `set -e` alone lost the one log that mattered in
#     the xdb lane, and a build that "exited 0 having done nothing" is the failure this repo sees most
#     (friction-255 class);
#   * the image asserts its own arm at build time (Containerfile: --expected-sha on the jar and
#     --self-test for the arm), so provision.log carries the evidence, not only an image id;
#   * --vuln-only / --patched-only / --build-only exist so one arm can be rebuilt without silently
#     recreating the other container.
#
# Two ssh shapes appear below and they are not interchangeable (lab/mt-139968/provision.sh
# friction-157): the ssh on the right-hand side of a pipe must NOT carry -n, because -n redirects
# /dev/null into stdin and the piped tar would be thrown away; every other ssh DOES carry -n, because
# an ssh without -n inside a `while read` loop swallows the rest of the loop's input.
#
# Usage:
#   ./provision.sh                                # ssh to ff-apache02, podman (the default)
#   SSH= RUNTIME=podman ./provision.sh            # build with a local runtime instead
#   ./provision.sh --build-only                   # images only, containers untouched
#   ./provision.sh --vuln-only | --patched-only   # one arm
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
PYTHON=${PYTHON:-}
if [ -z "$PYTHON" ]; then
    for candidate in <repository>/.venv/bin/python "$HERE/../.venv/bin/python" python3; do
        if command -v "$candidate" >/dev/null 2>&1; then PYTHON=$candidate; break; fi
    done
fi
[ -n "$PYTHON" ] || { echo "provision.sh: no python interpreter (set PYTHON=)" >&2; exit 1; }

SSH=${SSH-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-$HOME/.ssh/fleet_dispatch_key}
RUNTIME=${RUNTIME:-podman}
STAGE=${STAGE:-$HERE/tmp}
LOG=${LOG:-$HERE/provision.log}
REMOTE_STAGE=${REMOTE_STAGE:-/tmp/ff-CVE-2026-160619-stage}
CONTAINER_PORT=9193                 # the vendor's device RPC port; arms.tsv maps it to 8198/8200

BUILD_ONLY=0
ARMS_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --build-only) BUILD_ONLY=1 ;;
        --vuln-only) ARMS_ARGS+=(vuln) ;;
        --patched-only) ARMS_ARGS+=(patched) ;;
        -h|--help) sed -n '1,36p' "$0"; exit 0 ;;
        *) echo "provision.sh: unknown argument $1" >&2; exit 2 ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# 1. the gate before the build: the store entry, routes.txt, arms.tsv and the probe list must all be
#    what gen_store_entry.py renders. `--check-sync` is the same check bin/store-sync.py runs in CI.
#    The Java image cannot run the generator, so this is also the only place the app's route table is
#    verified against the entry before it is baked into an image.
# ---------------------------------------------------------------------------
for flag in --check-sync --check-routes --check-arms --check-probes --check-render; do
    if ! out=$("$PYTHON" "$HERE/gen_store_entry.py" "$flag" 2>&1); then
        echo "provision.sh: gen_store_entry.py $flag failed" >&2
        echo "$out" >&2
        exit 1
    fi
done
echo "provision.sh: gen_store_entry.py checks passed"

declare -A IMAGE CONTAINER PORT HOST IP VERSION BASE
if [ ${#ARMS_ARGS[@]} -eq 0 ]; then
    ARMS_ARGS=(vuln patched)
fi
while IFS=$'\t' read -r role product version image container port host ip base_image server note; do
    case " ${ARMS_ARGS[*]} " in *" $role "*) ;; *) continue ;; esac
    IMAGE[$role]=$image; CONTAINER[$role]=$container; PORT[$role]=$port
    HOST[$role]=$host; IP[$role]=$ip; VERSION[$role]=$version; BASE[$role]=$base_image
done < <(tail -n +2 "$HERE/arms.tsv")
[ ${#IMAGE[@]} -eq ${#ARMS_ARGS[@]} ] || {
    echo "provision.sh: arms.tsv is missing a row for ${ARMS_ARGS[*]}" >&2; exit 1; }

# ---------------------------------------------------------------------------
# 2. stage, build, run.
# ---------------------------------------------------------------------------
mkdir -p "$STAGE"
rm -rf "$STAGE/app" "$STAGE/lib" "$STAGE/payloads" "$STAGE/Containerfile" "$STAGE/routes.txt"
# `cp -a src dst/src` does not create `dst`; vnu's provision.sh copies `app/` wholesale, this lane
# stages two source roots, so the parents are made explicit.
mkdir -p "$STAGE/app" "$STAGE/lib"
cp -a "$HERE/Containerfile" "$STAGE/Containerfile"
cp -a "$HERE/app/src" "$STAGE/app/src"
cp -a "$HERE/lib/src" "$STAGE/lib/src"
cp -a "$HERE/payloads" "$STAGE/payloads"
cp -a "$HERE/routes.txt" "$STAGE/routes.txt"
rm -rf "$STAGE/app/classes" "$STAGE/lib/classes" "$STAGE/tools"   # host build output never enters the image

{
    echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) provision"
    echo "repo_head=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "branch=$(git -C "$REPO" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
    echo "store_sha256=$(sha256sum "$REPO/controller/signatures/signatures.yaml" | cut -d' ' -f1)"
    echo "Containerfile_sha256=$(sha256sum "$HERE/Containerfile" | cut -d' ' -f1)"
    echo "arms_tsv_sha256=$(sha256sum "$HERE/arms.tsv" | cut -d' ' -f1)"
    echo "routes_txt_sha256=$(sha256sum "$HERE/routes.txt" | cut -d' ' -f1)"
    for role in "${ARMS_ARGS[@]}"; do
        echo "$role ${CONTAINER[$role]} ${IMAGE[$role]} ${IP[$role]}:${PORT[$role]} \
payload_sha256=$(sha256sum "$HERE/payloads/legacy-session.bin" | cut -d' ' -f1)"
    done
} >> "$LOG"

if [ -n "$SSH" ]; then
    for arm in "${ARMS_ARGS[@]}"; do
        [ "${HOST[$arm]}" = "ff-apache02" ] || {
            echo "provision.sh: SSH= builds on ff-apache02 but arms.tsv puts $arm on ${HOST[$arm]}" >&2
            exit 1; }
    done
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    # the pipe form: no -n here (see the header); sudo because the fleet containers are rootful and a
    # plain login cannot write the stage directory (lab/apps/iis.md friction-112).
    tar -C "$STAGE" -cf - . | ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH" \
        "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    build() { # <arm>
        local arm=$1 out status=0
        echo "building ${IMAGE[$arm]} on $SSH (podman)"
        out=$(ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman build \
               --build-arg BASE_IMAGE=${BASE[$arm]} \
               --build-arg ARM=${arm} \
               --build-arg EXPECTED_VERSION=${VERSION[$arm]} \
               --build-arg VICTIM=${CONTAINER[$arm]} \
               -t ${IMAGE[$arm]} $REMOTE_STAGE" 2>&1) || status=$?
        {
            echo "## $SSH sudo -n podman build --build-arg BASE_IMAGE=${BASE[$arm]} \
--build-arg ARM=${arm} --build-arg EXPECTED_VERSION=${VERSION[$arm]} \
--build-arg VICTIM=${CONTAINER[$arm]} -t ${IMAGE[$arm]} $REMOTE_STAGE"
            echo "## exit $status"
            echo "$out"
        } >> "$LOG"
        echo "$out" | tail -8
        [ "$status" -eq 0 ] || { echo "provision.sh: build of ${IMAGE[$arm]} failed" >&2; exit "$status"; }
    }
    run() { # <arm>
        ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman rm -f ${CONTAINER[$arm]} >/dev/null 2>&1 || true; \
             sudo -n podman run -d --restart=no --name ${CONTAINER[$arm]} \
               -p ${PORT[$arm]}:${CONTAINER_PORT} ${IMAGE[$arm]} >/dev/null"
    }
    wait_for() { # <arm>
        local arm=$1
        for _ in $(seq 1 60); do
            if ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                   "(ss -ltn || true) | grep -q ':${PORT[$arm]} '" 2>/dev/null; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${PORT[$arm]}" >&2
        ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman logs --tail 20 ${CONTAINER[$arm]} 2>&1 | tail -25" >&2
        return 1
    }
    probe_from_image() { # <arm> the build's own --self-test transcript, read back out of the container
        ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman exec ${CONTAINER[$arm]} cat /opt/app/build-probe.txt" 2>&1
    }
else
    build() { # <arm>
        local arm=$1 out status=0
        echo "building ${IMAGE[$arm]} with $RUNTIME"
        out=$("$RUNTIME" build \
                --build-arg "BASE_IMAGE=${BASE[$arm]}" \
                --build-arg "ARM=${arm}" \
                --build-arg "EXPECTED_VERSION=${VERSION[$arm]}" \
                --build-arg "VICTIM=${CONTAINER[$arm]}" \
                --network host -f "$STAGE/Containerfile" -t "${IMAGE[$arm]}" "$STAGE" 2>&1) || status=$?
        {
            echo "## $RUNTIME build -f $STAGE/Containerfile -t ${IMAGE[$arm]} $STAGE"
            echo "## exit $status"
            echo "$out"
        } >> "$LOG"
        echo "$out" | tail -8
        [ "$status" -eq 0 ] || { echo "provision.sh: build of ${IMAGE[$arm]} failed" >&2; exit "$status"; }
    }
    run() {
        local arm=$1
        "$RUNTIME" rm -f "${CONTAINER[$arm]}" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --restart=no --name "${CONTAINER[$arm]}" \
            -p "${PORT[$arm]}:${CONTAINER_PORT}" "${IMAGE[$arm]}" >/dev/null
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
    probe_from_image() { "$RUNTIME" exec "$1" cat /opt/app/build-probe.txt 2>&1; }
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
            state=$(ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                "sudo -n podman inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' ${CONTAINER[$arm]}" 2>&1)
            built=$(ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                "sudo -n podman images --format '{{.Repository}}:{{.Tag}} {{.ID}}' \
                 | grep \"^${IMAGE[$arm]} \" || echo 'image id unavailable'" 2>&1)
        else
            state=$("$RUNTIME" inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' "${CONTAINER[$arm]}" 2>&1)
            built=$("$RUNTIME" images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep "^${IMAGE[$arm]} " || echo 'image id unavailable')
        fi
        echo "$arm  $built  state=$state"
    done
    echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) the image's own --self-test transcript (per arm)"
    for arm in "${ARMS_ARGS[@]}"; do
        echo "--- $arm"
        probe_from_image "$arm" | tee -a "$LOG" >/dev/null || echo "unavailable"
    done
} >> "$LOG"

echo "provision.sh: done; the build transcript and both arms' build-probe.txt are in $LOG"
