#!/usr/bin/env bash
# Build and start both CVE-2026-131524 victims, then print the answers that are the claim.
#
#   ff-asaftd-131524-vuln     :8138  ASA 9.24.1 - a value longer than the 64-byte internal buffer is
#                                          copied anyway, so the answer is the 500 crash document with
#                                          `X-Asa-Crash: heap-block-corrupt` and the crashinfo record
#                                          for the corrupted adjacent block
#   ff-asaftd-131524-patched  :8139  ASA 9.24.1.26, the release the advisory names as fixing the
#                                          9.24 train - the same request is refused with 414 before the
#                                          copy, the same pages are served otherwise, no crash header
#
# One Containerfile and one build arg, so the twins differ by the one field in the arm spec the CVE is
# about (lab/apps/php.md: the control arm is required evidence, not an optional extra). The program -
# routes, page set, both answer tables - comes from controller/signatures/signatures.yaml through
# build-vhost.py and is never copied by hand, and `build-vhost.py --check` runs here so a stale
# committed app/ fails the provision instead of silently producing an A/B that measured a different
# site (lab/dlink-151073's provision.sh, same gate).
#
# Usage:
#   ./provision.sh                      # regenerate, build both arms, run both containers
#   ./provision.sh --build-only         # build the images, do not (re)start the containers
#   SSH=operator@10.20.0.226 ./provision.sh   # the default: build and run with podman there
#   SSH= RUNTIME=podman ./provision.sh  # build and run on the machine you are on
#
# The default host is ff-apache02 (10.20.0.226), the victim host lab/manifest.json allocates ports
# from; 8138/8139 are this CVE's pair (8136/8137 are CVE-2026-151073, 8132/8133 CVE-2026-0342 - see
# lab/manifest.json, the only place that records which port belongs to which CVE).
set -euo pipefail
cd "$(dirname "$0")"

[ -n "${PYTHON:-}" ] || PYTHON=python3
if [ -x <repository>/.venv/bin/python ]; then
    PYTHON=<repository>/.venv/bin/python   # has PyYAML; bare python3 may not
fi

# Ports and per-arm image tags come from the generator's tables, not from this file: lab/dlink-151073's
# PR #140 review is the reason (its provision.sh tagged images `1.0.0` while the ledger declared
# `1.01ALB12`, so the built artefacts did not name what the record said they were).
eval "$("$PYTHON" - <<'PY'
import os, sys
sys.path.insert(0, os.getcwd())
import gen_store_entry as g
print("VULN_PORT=%d" % g.PORTS["vuln"])
print("PATCHED_PORT=%d" % g.PORTS["patched"])
print("VULN_VERSION=%s" % g.VERSIONS["vuln"])
print("PATCHED_VERSION=%s" % g.VERSIONS["patched"])
PY
)"
VULN_IMAGE=${VULN_IMAGE:-localhost/ff-asaftd-131524:${VULN_VERSION}-vuln}
PATCHED_IMAGE=${PATCHED_IMAGE:-localhost/ff-asaftd-131524:${PATCHED_VERSION}-patched}
SSH=${SSH-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
STAGE=${STAGE:-$PWD/tmp}
BUILD_ONLY=${1:-}

# The exploit request printed at the end is read back from the arm spec rather than repeated here, so
# nothing can be probed here that the ledger does not declare (142748's friction-97 precedent).
EXPLOIT=$("$PYTHON" - <<'PY'
import json, os
spec = json.load(open(os.path.join(os.getcwd(), "app", "arms", "vuln.json")))
row = [r for r in spec["routes"] if r["method"] == "GET" and r["group"] == "positive"][0]
print(row["request"])
PY
)

# ---------------------------------------------------------------------------
# 1. Regenerate the victim from the store, then stage the build context.
# ---------------------------------------------------------------------------
# `--all` is required here (this build-vhost has no default action, unlike dlink's): without it the
# script exits 1 on argparse and nothing is built - recorded in lab/apps/cisco-asa.md.
"$PYTHON" "$PWD/build-vhost.py" --all               # -> app/routes.json, app/arms/{vuln,patched}.json
"$PYTHON" "$PWD/build-vhost.py" --check            # and prove the tree matches the store
mkdir -p "$STAGE"
cp "$PWD/Containerfile" "$STAGE/Containerfile"
rm -rf "$STAGE/app"                                # `rm -rf` on a missing path exits 0
cp -r "$PWD/app" "$STAGE/app"                      # the image's whole /app, generated files included

# ---------------------------------------------------------------------------
# 2/3. Build both arms and run both containers, through ssh+podman or locally with $RUNTIME.
# ---------------------------------------------------------------------------
if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-asaftd-131524-stage
    SSH_CMD=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH")
    build() { # <arm>
        local image
        image=$([ "$1" = vuln ] && echo "$VULN_IMAGE" || echo "$PATCHED_IMAGE")
        echo "building $image on $SSH (podman)"
        "${SSH_CMD[@]}" "sudo -n podman build --build-arg ARM=$1 \
            -t $image $REMOTE_STAGE" | tail -3
    }
    run() { # <arm> <port>
        local image
        image=$([ "$1" = vuln ] && echo "$VULN_IMAGE" || echo "$PATCHED_IMAGE")
        echo "starting ff-asaftd-131524-$1 on ${SSH}:${2}"
        "${SSH_CMD[@]}" "sudo -n podman rm -f ff-asaftd-131524-$1 >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ff-asaftd-131524-$1 -p ${2}:8080 $image >/dev/null"
    }
    remote() { "${SSH_CMD[@]}" "$1"; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            if remote "(ss -ltn || true) | grep -q ':${port} '" 2>/dev/null; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${port}" >&2
        remote "sudo -n podman logs --tail 20 ff-asaftd-131524-vuln 2>&1 | tail -25" >&2 || true
        return 1
    }
    stage() {
        echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
        tar -C "$STAGE" -cf - . | "${SSH_CMD[@]}" \
            "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    }
    digest() { # <arm>
        local image
        image=$([ "$1" = vuln ] && echo "$VULN_IMAGE" || echo "$PATCHED_IMAGE")
        remote "sudo -n podman inspect --format '{{index .RepoDigests 0}}' $image 2>/dev/null || true"
    }
else
    RUNTIME=${RUNTIME:-podman}
    build() {
        local image
        image=$([ "$1" = vuln ] && echo "$VULN_IMAGE" || echo "$PATCHED_IMAGE")
        echo "building $image with $RUNTIME"
        "$RUNTIME" build --network host --build-arg "ARM=$1" -t "$image" -f "$STAGE/Containerfile" "$STAGE"
    }
    run() {
        local image
        image=$([ "$1" = vuln ] && echo "$VULN_IMAGE" || echo "$PATCHED_IMAGE")
        "$RUNTIME" rm -f "ff-asaftd-131524-$1" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --name "ff-asaftd-131524-$1" -p "${2}:8080" "$image" >/dev/null
    }
    remote() { eval "$1"; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        "$RUNTIME" logs --tail 20 "ff-asaftd-131524-$1" >&2 || true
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
    echo "# provision.log - CVE-2026-131524 victims, generated by lab/asaftd-131524/provision.sh"
    echo "# generated  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# repo       $(git -C "$PWD" rev-parse HEAD)"
    echo "# store      sha256 $("$PYTHON" -c "import sys;sys.path.insert(0,'$PWD');import gen_store_entry as g;print(g.store_sha256())")"
    echo "# images     vuln=$VULN_IMAGE patched=$PATCHED_IMAGE   host ${SSH:-local}   ports ${VULN_PORT}/${PATCHED_PORT}"
    echo
    echo "# generated artefacts (build-vhost.py --check passed above, so these are the store's)"
    for arm in vuln patched; do
        echo "#   app/arms/$arm.json sha256 $(sha256sum "$PWD/app/arms/$arm.json" | cut -d' ' -f1)"
    done
    echo "#   app/routes.json      sha256 $(sha256sum "$PWD/app/routes.json" | cut -d' ' -f1)"
    echo "#   app/asavpn.py        sha256 $(sha256sum "$PWD/app/asavpn.py" | cut -d' ' -f1)"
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
# 4. The answers, printed so provisioning and the recorded evidence agree: the exploit request on both
#    arms (crash document vs length-check refusal), and a plain GET / on both arms (the benign control:
#    an ordinary request still gets the ordinary redirect, so the rule cannot be credited with
#    breaking it).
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
} | tee -a "$LOG"
echo "wrote $LOG"
