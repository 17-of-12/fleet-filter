#!/usr/bin/env bash
# Stand up (or rebuild) the CVE-2026-128801 ICP DAS U-7526M victim pair on ff-apache02 and record
# what was built. Shape copied from lab/halopsa-160777/provision.sh (and behind it
# lab/vnu-161211, lab/trendnet-155980, lab/mt-139968), because those scripts exist to prevent
# specific recorded failures rather than to be idiomatic:
#
#   * every container fact (image, container name, port, host, ip) comes from arms.tsv - the one
#     table gen_store_entry.py also renders into lab/manifest.json and into the store entry's arms
#     block, so the running container and the ledger cannot disagree (the lab/apim-139934 class of
#     fault);
#   * the generated files are checked before anything is built, so a tree whose app/ drifted from
#     its arm files fails in one second instead of inside a remote image build (lab/apps/pingam.md);
#   * every command's output and its exit status go to provision.log whether it passed or failed -
#     `out=$(...) || status=$x`, the pattern that caught the xdb lane swallowing the one log that
#     mattered with `set -e`, and the reason a failing poll or an empty hash header is never silent
#     (lab/apps/vnu.md);
#   * `--vuln-only` / `--patched-only` / `--build-only` exist so one arm can be rebuilt without
#     silently recreating the other container;
#   * the image itself asserts the arm's version, installs and exercises the command stub, and
#     re-measures the exploit answer (see Containerfile), so provision.log carries the evidence and
#     not only an image id.
#
# Two ssh shapes appear below and they are not interchangeable (lab/mt-139968/provision.sh's
# friction-157): the `ssh` on the right-hand side of a pipe must NOT carry -n, because -n is what
# redirects /dev/null into stdin and the piped tar would be thrown away; every other ssh DOES carry
# -n, because an ssh without -n inside a `while read` loop swallows the rest of the loop's input.
#
# ff-apache02 runs the fleet containers rootful, so every podman call is `sudo -n podman`
# (lab/apps/icp-das.md: a plain rootless podman on this host reports the fleet containers missing).
#
# Usage:
#   ./provision.sh                                # ssh to ff-apache02, podman (the default)
#   SSH= RUNTIME=docker ./provision.sh            # build with a local runtime
#   ./provision.sh --build-only                   # images only, containers untouched
#   ./provision.sh --vuln-only | --patched-only   # one arm
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)          # the worktree root; the lane lives at lab/icpdas-128801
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
REMOTE_STAGE=${REMOTE_STAGE:-/tmp/ff-icpdas-128801-stage}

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
# 1. The gate before the build: the store entry, the app's routes.json and arms files, the
#    arms.tsv and the session probe list must all be what gen_store_entry.py renders.
#    `--check-sync` is the same check bin/store-sync.py runs in CI; running it here means a stale
#    app/ is never baked into an image that a session then measures (lab/apps/vnu.md, and the
#    reason mt-139968's provision.sh starts the same way).
# ---------------------------------------------------------------------------
for flag in --check-sync --check-app --check-arms --check-probes --check-render; do
    "$PYTHON" "$HERE/gen_store_entry.py" "$flag" >/dev/null || {
        echo "provision.sh: gen_store_entry.py $flag failed" >&2
        "$PYTHON" "$HERE/gen_store_entry.py" "$flag" >&2 || true
        exit 1
    }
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
# 2. Stage, build, run.
# ---------------------------------------------------------------------------
mkdir -p "$STAGE"
rm -rf "$STAGE/app" "$STAGE/Containerfile"
cp -a "$HERE/Containerfile" "$STAGE/Containerfile"
cp -a "$HERE/app" "$STAGE/app"
rm -rf "$STAGE/app/__pycache__"          # a host .pyc must never enter the image build context

{
    echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) provision"
    echo "repo_head=$(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "branch=$(git -C "$REPO" rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
    echo "store_sha256=$(sha256sum "$REPO/controller/signatures/signatures.yaml" 2>/dev/null | cut -d' ' -f1)"
    echo "Containerfile_sha256=$(sha256sum "$HERE/Containerfile" | cut -d' ' -f1)"
    echo "arms_tsv_sha256=$(sha256sum "$HERE/arms.tsv" | cut -d' ' -f1)"
    for role in "${ARMS_ARGS[@]}"; do
        echo "$role ${CONTAINER[$role]} ${IMAGE[$role]} ${IP[$role]}:${PORT[$role]} \
arm_sha256=$(sha256sum "$HERE/app/arms/$role.json" | cut -d' ' -f1)"
    done
} >> "$LOG"

if [ -n "$SSH" ]; then
    for arm in "${ARMS_ARGS[@]}"; do
        [ "${HOST[$arm]}" = "ff-apache02" ] || {
            echo "provision.sh: SSH= builds on ff-apache02 but arms.tsv puts $arm on ${HOST[$arm]}" >&2
            exit 1; }
    done
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    # the pipe form: no -n here (see the header), and the remote tar runs through sudo because the
    # fleet containers are rootful and a plain login cannot write the stage directory
    # (lab/apps/iis.md friction-112).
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
        return "$status"
    }
    run() { # <arm>
        ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman rm -f ${CONTAINER[$arm]} >/dev/null 2>&1 || true; \
             sudo -n podman run -d --restart=no --name ${CONTAINER[$arm]} \
               -p ${PORT[$arm]}:8080 ${IMAGE[$arm]} >/dev/null"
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
    probe_from_image() { # <arm>  the build's own transcript, read back out of the container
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
    probe_from_image() {
        "$RUNTIME" exec "$1" cat /opt/app/build-probe.txt 2>&1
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
            state=$(ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                "sudo -n podman inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' ${CONTAINER[$arm]}" 2>&1)
        else
            state=$("$RUNTIME" inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' "${CONTAINER[$arm]}" 2>&1)
        fi
        echo "$arm  ${CONTAINER[$arm]}  $state"
    done
    echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) the image's own build transcript"
    for arm in "${ARMS_ARGS[@]}"; do
        echo "--- $arm"
        probe_from_image "$arm" | head -20 | tee -a "$LOG" >/dev/null || echo "unavailable"
    done
} >> "$LOG"

echo "provision.sh: done; the arms' build transcripts are in $LOG"
