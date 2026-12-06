#!/usr/bin/env bash
# Build and start both CVE-2026-139934 victims, then print what is listening.
#
#   ff-apim-139934          :8120  arm "vuln"    - answers every path the entry declares without
#                                                 asking who sent it (the pre-fix state)
#   ff-apim-139934-patched  :8121  arm "patched" - the same route set, every location first requires
#                                                 an `Authorization:` header and answers 401 without
#
# Both images come from one Containerfile with one build arg, so the pair differs by the front door's
# authentication and nothing else (lab/apps/php.md: the control arm is required evidence, not an
# optional extra). The route set in both images is generated from the signature store by
# build-vhost.py, never copied by hand.
#
# Usage:
#   ./provision.sh                      # regenerate, build both arms, run both containers
#   ./provision.sh --build-only         # build the images, do not (re)start the containers
#   SSH=operator@10.20.0.226 ./provision.sh   # build and run on a remote host with podman
#   RUNTIME=docker ./provision.sh       # build and run with docker on this host (default when no
#                                       # SSH= is given and docker is present)
#
# The default host is ff-apache02 (10.20.0.226), the victim host lab/manifest.json allocates ports
# from; provisioning there is what makes the two rows this branch adds to that manifest true. Set
# SSH= (the fleet key, `sudo -n podman`) or leave it empty to build on the machine you are on.
set -euo pipefail
cd "$(dirname "$0")"

VULN_PORT=${VULN_PORT:-8120}
PATCHED_PORT=${PATCHED_PORT:-8121}
IMAGE_TAG=${IMAGE_TAG:-1.0.0}
SSH=${SSH:-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
STAGE=${STAGE:-$PWD/tmp}
BUILD_ONLY=${1:-}

# ---------------------------------------------------------------------------
# 1. Regenerate the arm configs from the store, then stage the build context.
# ---------------------------------------------------------------------------
${PYTHON:-python3} "$PWD/build-vhost.py"                       # -> tmp/conf.d/{vuln,patched}.conf
${PYTHON:-python3} "$PWD/build-vhost.py" --check               # and prove the tree matches the store
mkdir -p "$STAGE"
cp -a "$PWD/Containerfile" "$STAGE/Containerfile"

# ---------------------------------------------------------------------------
# 2/3. Build both arms and run both containers, either through ssh+podman or locally.
# ---------------------------------------------------------------------------
if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-apim-139934-stage
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    # tar over ssh rather than scp: the stage is a directory and `scp -r` to a root-owned path needs
    # a sudo-side mkdir anyway (the same shape lab/xo-133469/provision.sh implies for that host).
    tar -C "$STAGE" -cf - . | ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
        "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    build() { # <arm>
        local arm=$1
        echo "building localhost/ff-apim-139934:${IMAGE_TAG}-${arm} on $SSH (podman)"
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman build --build-arg ARM=${arm} \
               -t localhost/ff-apim-139934:${IMAGE_TAG}-${arm} $REMOTE_STAGE" \
            | tail -3
    }
    run() { # <arm> <port>
        local arm=$1 port=$2 name="ff-apim-139934-${arm}"
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman rm -f $name >/dev/null 2>&1 || true; \
             sudo -n podman run -d --name $name -p ${port}:80 \
               localhost/ff-apim-139934:${IMAGE_TAG}-${arm} >/dev/null"
    }
    # Extra curl args are re-quoted with `printf %q` before going through ssh: `-H 'Authorization:
    # Bearer x'` arrives as two words otherwise and curl answers 000 for a malformed header.
    probe() { # <port> <path> [extra curl args] -> "<status> <bytes>"
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "curl -s -o /dev/null -w '%{http_code} %{size_download}B' --max-time 10 ${args} \
             http://127.0.0.1:${port}${path}"
    }
    fetch() { # <port> <path> [extra curl args] -> the response body, first 200 bytes
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "curl -s --max-time 10 ${args} http://127.0.0.1:${port}${path}" | head -c 200
    }
    wait_for() { # <port>
        local port=$1
        for _ in $(seq 1 60); do
            if ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
                   "(ss -ltn || true) | grep -q ':${port} '"; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${port}" >&2
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman logs --tail 20 ff-apim-139934-* 2>&1 | tail -25" >&2
        return 1
    }
else
    RUNTIME=${RUNTIME:-docker}
    build() { # <arm>
        local arm=$1
        echo "building localhost/ff-apim-139934:${IMAGE_TAG}-${arm} with $RUNTIME"
        "$RUNTIME" build --network host --build-arg "ARM=${arm}" \
            -t "localhost/ff-apim-139934:${IMAGE_TAG}-${arm}" -f "$STAGE/Containerfile" "$STAGE"
    }
    run() { # <arm> <port>
        local arm=$1 port=$2
        "$RUNTIME" rm -f "ff-apim-139934-${arm}" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --name "ff-apim-139934-${arm}" -p "${port}:80" \
            "localhost/ff-apim-139934:${IMAGE_TAG}-${arm}" >/dev/null
    }
    probe() { # <port> <path> [extra curl args] -> "<status> <bytes>"
        local port=$1 path=$2; shift 2
        curl -s -o /dev/null -w '%{http_code} %{size_download}B' --max-time 10 "$@" \
            "http://127.0.0.1:${port}${path}"
    }
    fetch() { # <port> <path> [extra curl args] -> the response body, first 200 bytes
        local port=$1 path=$2; shift 2
        curl -s --max-time 10 "$@" "http://127.0.0.1:${port}${path}" | head -c 200
    }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        "$RUNTIME" logs --tail 20 "ff-apim-139934-vuln" >&2 || true
        return 1
    }
fi

for arm in vuln patched; do
    build "$arm"
done
[ "$BUILD_ONLY" = "--build-only" ] && exit 0

for arm in vuln patched; do
    [ "$arm" = patched ] && port=$PATCHED_PORT || port=$VULN_PORT
    run "$arm" "$port"
    wait_for "$port"
done

# ---------------------------------------------------------------------------
# 4. The three answers that are the whole claim, printed here so provisioning and evidence agree.
# ---------------------------------------------------------------------------
SECRET_PATH="/subscriptions/a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d/resourceGroups/rg-fleet-prod/providers/Microsoft.ApiManagement/service/ff-lab-apim/subscriptions/5f4a3b2c-1d0e-4b9a-8c7d-6e5f4a3b2c1d/listSecrets"
echo
echo "vuln    GET   listSecrets, no credentials   -> $(probe "$VULN_PORT" "$SECRET_PATH")"
echo "          body: $(fetch "$VULN_PORT" "$SECRET_PATH")"
echo "vuln    POST  listSecrets (the guide's az rest method) -> $(probe "$VULN_PORT" "$SECRET_PATH" -X POST)"
echo "patched GET   listSecrets, no credentials   -> $(probe "$PATCHED_PORT" "$SECRET_PATH")"
echo "          body: $(fetch "$PATCHED_PORT" "$SECRET_PATH")"
echo "patched GET   listSecrets -H 'Authorization: Bearer ff-lab-arm-token' -> $(probe "$PATCHED_PORT" "$SECRET_PATH" -H 'Authorization: Bearer ff-lab-arm-token')"
echo "vuln    GET /index.html (a negative fixture: not this entry's surface) -> $(probe "$VULN_PORT" "/index.html")"
