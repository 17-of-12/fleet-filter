#!/usr/bin/env bash
# Build and start both CVE-2026-155980 victims, then print the answers that are the claim.
#
#   ff-trendnet-155980-vuln     :8190  ezmesh_connect.lua as shipped in TEW-921DAP 2.18B03:
#                                       `dpp_info=A1B2C3D4E5;echo pwned` builds
#                                       `wifi_dpp --uri A1B2C3D4E5;echo pwned`, so the injected command
#                                       executes and its output comes back in the answer
#   ff-trendnet-155980-patched  :8191  the same build with the value shell-quoted before it is
#                                       interpolated (the remediation the CVE record states - "remove or
#                                       sanitize dpp_info" - since TRENDnet ships no fixed firmware and
#                                       the model is end-of-support): the same request answers the same
#                                       JSON and executes nothing extra
#
# One Containerfile and one build arg, so the twins differ by the one field in their arm spec that the
# CVE is about (lab/apps/php.md: the control arm is required evidence, not an optional extra). The
# program - routes, static pages, both answer tables - comes from
# controller/signatures/signatures.yaml through build-vhost.py and is never copied by hand, and
# `build-vhost.py --check` runs here so a stale committed app/ fails the provision instead of silently
# producing an A/B that measured a different site (lab/dlink-151073's provision.sh, same gate).
#
# Usage:
#   ./provision.sh                      # regenerate, build both arms, run both containers
#   ./provision.sh --build-only         # build the images, do not (re)start the containers
#   SSH=operator@10.20.0.226 ./provision.sh   # the default: build and run with podman there
#   SSH= RUNTIME=docker ./provision.sh  # build and run on the machine you are on
#
# The default host is ff-apache02 (10.20.0.226), the victim host lab/manifest.json allocates ports
# from; 8190/8191 are this CVE's pair (8188/8189 are CVE-2026-156441... see lab/manifest.json, which
# records the allocation and is the only place to read which port belongs to which CVE).
set -euo pipefail
cd "$(dirname "$0")"

VULN_PORT=${VULN_PORT:-8190}
PATCHED_PORT=${PATCHED_PORT:-8191}
# One variable is the source of the image tag, because a generic default that disagrees with the
# firmware revision in lab/manifest.json and the ledger was PR #140's review finding on
# lab/dlink-151073. The patched arm's firmware is `2.18B03-patched` (a mitigation twin: TRENDnet
# published no fix), and the tag follows the spec rather than the other way round.
FIRMWARE=${FIRMWARE:-2.18B03}
IMAGE_TAG=${IMAGE_TAG:-$FIRMWARE}
SSH=${SSH-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
STAGE=${STAGE:-$PWD/tmp}
BUILD_ONLY=${1:-}
[ -n "${PYTHON:-}" ] || PYTHON=python3
if [ -x <repository>/.venv/bin/python ]; then
    PYTHON=<repository>/.venv/bin/python   # has PyYAML; bare python3 may not
fi

# The requests printed at the end are read back from the arm spec rather than repeated here, so nothing
# can be probed here that the ledger does not declare (142748's friction-97 precedent).
EXPLOIT=$("$PYTHON" - <<'PY'
import json, os
spec = json.load(open(os.path.join(os.getcwd(), "app", "arms", "vuln.json")))
row = [r for r in spec["routes"]
       if r["method"] == "GET" and r["group"] == "positive" and r.get("command")][0]
print(row["request"])
PY
)

# ---------------------------------------------------------------------------
# 1. Regenerate the victim from the store, then stage the build context.
# ---------------------------------------------------------------------------
"$PYTHON" "$PWD/build-vhost.py"                    # -> app/routes.json, app/arms/{vuln,patched}.json
"$PYTHON" "$PWD/build-vhost.py" --check            # and prove the tree matches the store
mkdir -p "$STAGE"
cp "$PWD/Containerfile" "$STAGE/Containerfile"
rm -rf "$STAGE/app"                                # `rm -rf` on a missing path exits 0
cp -r "$PWD/app" "$STAGE/app"                      # the image's whole /app, generated files included

# ---------------------------------------------------------------------------
# 2/3. Build both arms and run both containers, through ssh+podman or locally with $RUNTIME.
# ---------------------------------------------------------------------------
if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-trendnet-155980-stage
    SSH_CMD=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH")
    build() { # <arm>
        echo "building localhost/ff-trendnet-155980:${IMAGE_TAG}-$1 on $SSH (podman)"
        "${SSH_CMD[@]}" "sudo -n podman build --build-arg ARM=$1 \
            -t localhost/ff-trendnet-155980:${IMAGE_TAG}-$1 $REMOTE_STAGE" | tail -3
    }
    run() { # <arm> <port>
        echo "starting ff-trendnet-155980-$1 on ${SSH}:${2}"
        "${SSH_CMD[@]}" "sudo -n podman rm -f ff-trendnet-155980-$1 >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ff-trendnet-155980-$1 -p ${2}:8080 \
            localhost/ff-trendnet-155980:${IMAGE_TAG}-$1 >/dev/null"
    }
    remote() { "${SSH_CMD[@]}" "$1"; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            if remote "(ss -ltn || true) | grep -q ':${port} '" 2>/dev/null; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${port}" >&2
        remote "sudo -n podman logs --tail 20 ff-trendnet-155980-vuln 2>&1 | tail -25" >&2 || true
        return 1
    }
    stage() {
        echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
        tar -C "$STAGE" -cf - . | "${SSH_CMD[@]}" \
            "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    }
    digest() { # <arm>
        remote "sudo -n podman inspect --format '{{index .RepoDigests 0}}' \
              localhost/ff-trendnet-155980:${IMAGE_TAG}-${1} 2>/dev/null || true"
    }
else
    RUNTIME=${RUNTIME:-docker}
    build() {
        echo "building localhost/ff-trendnet-155980:${IMAGE_TAG}-$1 with $RUNTIME"
        "$RUNTIME" build --network host --build-arg "ARM=$1" \
            -t "localhost/ff-trendnet-155980:${IMAGE_TAG}-$1" -f "$STAGE/Containerfile" "$STAGE"
    }
    run() {
        "$RUNTIME" rm -f "ff-trendnet-155980-$1" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --name "ff-trendnet-155980-$1" -p "${2}:8080" \
            "localhost/ff-trendnet-155980:${IMAGE_TAG}-$1" >/dev/null
    }
    remote() { eval "$1"; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        "$RUNTIME" logs --tail 20 "ff-trendnet-155980-$1" >&2 || true
        return 1
    }
    stage() { :; }
    digest() { :; }
fi

CURL="curl -s --path-as-is --max-time 10"
probe() { # <port> <path> -> "<status> <bytes>"
    local port=$1 path=$2
    remote "$CURL -o /dev/null -w '%{http_code} %{size_download}B' 'http://127.0.0.1:${port}${path}'"
}
fetch() { # <port> <path> -> first 300 bytes of the body
    local port=$1 path=$2
    remote "$CURL 'http://127.0.0.1:${port}${path}'" | head -c 300
}

stage
LOG="$PWD/provision.log"
{
    echo "# provision.log - CVE-2026-155980 victims, generated by lab/trendnet-155980/provision.sh"
    echo "# generated  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# repo       $(git -C "$PWD" rev-parse HEAD)"
    echo "# store      sha256 $("$PYTHON" -c "import sys;sys.path.insert(0,'$PWD');import gen_store_entry as g;print(g.store_sha256())")"
    echo "# image tag  ${IMAGE_TAG}   host ${SSH:-local}   ports ${VULN_PORT}/${PATCHED_PORT}"
    echo
    echo "# generated artefacts (build-vhost.py --check passed above, so these are the store's)"
    for arm in vuln patched; do
        echo "#   app/arms/$arm.json   sha256 $(sha256sum "$PWD/app/arms/$arm.json" | cut -d' ' -f1)"
    done
    echo "#   app/routes.json      sha256 $(sha256sum "$PWD/app/routes.json" | cut -d' ' -f1)"
    echo "#   app/ezmesh.py        sha256 $(sha256sum "$PWD/app/ezmesh.py" | cut -d' ' -f1)"
    echo "#   app/wifi_dpp         sha256 $(sha256sum "$PWD/app/wifi_dpp" | cut -d' ' -f1)"
    echo
} > "$LOG"

for arm in vuln patched; do
    build "$arm" | tee -a "$LOG"
done
[ "$BUILD_ONLY" = "--build-only" ] && exit 0

for arm in vuln patched; do
    [ "$arm" = patched ] && port=$PATCHED_PORT || port=$VULN_PORT
    run "$arm" "$port"
    wait_for "$port"
done

# ---------------------------------------------------------------------------
# 4. The answers, printed so provisioning and the recorded evidence agree. The exploit request on both
#    arms (executed command vs quoted argument), a plain GET / on both arms (the benign control: an
#    ordinary request still gets the ordinary page, so the rule cannot be credited with breaking it),
#    and each container's own build-time `--execute` transcript plus its real `id` - the last one is
#    where the declared stdout of the `dpp_info=A1B2C3D4E5;id` row is reconciled with the bytes the
#    image actually prints, which is what lets the ledger quote a real uid line instead of an assumed
#    one (the row is skipped by --execute because its bytes belong to the base image, not to the code).
# ---------------------------------------------------------------------------
echo
{
    printf 'vuln    exploit request  %s   %s\n' "$(probe "$VULN_PORT" "$EXPLOIT")" "$EXPLOIT"
    printf '        body: %s\n' "$(fetch "$VULN_PORT" "$EXPLOIT")"
    printf 'patched same request     %s   %s\n' "$(probe "$PATCHED_PORT" "$EXPLOIT")" "$EXPLOIT"
    printf '        body: %s\n' "$(fetch "$PATCHED_PORT" "$EXPLOIT")"
    printf 'vuln    GET /            %s   (benign control)\n' "$(probe "$VULN_PORT" "/")"
    printf 'patched GET /            %s   (benign control)\n' "$(probe "$PATCHED_PORT" "/")"
    for arm in vuln patched; do
        [ -n "$SSH" ] && printf 'digest %s %s\n' "$arm" "$(digest "$arm")"
    done
    for arm in vuln patched; do
        echo "--- build-execute-$arm.log (the image's own --execute run, baked in at build time)"
        remote "sudo -n podman exec ff-trendnet-155980-$arm cat /app/build-execute.txt" 2>/dev/null \
            || echo "(container $arm exposes no /app/build-execute.txt)"
        echo "id on $arm container: $(remote "sudo -n podman exec ff-trendnet-155980-$arm id" 2>/dev/null || echo unknown)"
    done
} | tee -a "$LOG"
echo "wrote $LOG"
