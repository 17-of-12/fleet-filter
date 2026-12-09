#!/usr/bin/env bash
# Build and start both CVE-2026-130196 victims, then print the answers the evidence is made of.
#
#   ff-spse-130196          :8122  arm "vuln"    - SharePoint Server SE build 16.0.20326.20278
#                                                  (KB5002945, the last build NVD's range includes):
#                                                  a token-bearing POST to /_trust/default.aspx returns
#                                                  200 and a session cookie minted from that token
#   ff-spse-130196-patched  :8123  arm "patched" - build 16.0.20326.20440 (KB5002953, the fixing
#                                                  build): the same POST returns 400 with
#                                                  SecurityTokenException IDX10720, the
#                                                  NotSupportedCookieTransform refusal, and every other
#                                                  path answers identically
#
# Both images come from one Containerfile with two build args (the arm and the build it advertises),
# so the pair differs by the vulnerability and nothing else - lab/apps/php.md's rule that the control
# arm is required evidence, not an optional extra. The route set in both images is generated from the
# signature store by build-vhost.py, never copied by hand.
#
# Usage:
#   ./provision.sh                      # regenerate, build both arms, run both containers, probe
#   ./provision.sh --build-only         # build the images, do not (re)start the containers
#   SSH=operator@10.20.0.226 ./provision.sh   # build and run on a remote host with podman (default)
#   SSH= RUNTIME=docker ./provision.sh  # build and run on this machine with docker
#   VULN_PORT=8122 PATCHED_PORT=8123    # the ports lab/manifest.json allocates to this pair
#
# The default host is ff-apache02 (10.20.0.226), the victim host lab/manifest.json allocates ports
# from; provisioning there is what makes the two rows this branch adds to that manifest true. Set SSH=
# (the fleet key, `sudo -n podman`) or leave it empty to build on the machine you are on.
set -euo pipefail
cd "$(dirname "$0")"

VULN_PORT=${VULN_PORT:-8122}
PATCHED_PORT=${PATCHED_PORT:-8123}
IMAGE_TAG=${IMAGE_TAG:-1.0.0}
SSH=${SSH:-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
STAGE=${STAGE:-$PWD/tmp}
BUILD_ONLY=${1:-}
PYTHON=${PYTHON:-python3}

# The two builds NVD's range names, and the request the CVE is about. `wctx` is the WS-Federation
# context the store's fixtures carry; a GET of this URL is the sign-in page every anonymous visitor
# of a claims-authenticated web application loads, a POST is the shape that carries the token.
SIGNIN="/_trust/default.aspx?wa=wsignin1.0&wctx=rmg0qDAkAAADAAAAAQ%3D%3D"
SIGNIN_BAK="/_trust/default.aspx.bak?wa=wsignin1.0&wctx=rmg0qDAkAAADAAAAAQ%3D%3D"

# ---------------------------------------------------------------------------
# 1. Regenerate the arm configs from the store, then stage the build context.
# ---------------------------------------------------------------------------
"${PYTHON}" "$PWD/build-vhost.py"                  # -> tmp/conf.d/{vuln,patched}.conf
"${PYTHON}" "$PWD/build-vhost.py" --check          # and prove the tree matches the store
mkdir -p "$STAGE"
cp -a "$PWD/Containerfile" "$STAGE/Containerfile"

build_arg_for() { # <arm> -> the --build-arg pair that makes the image advertise its own build number
    case "$1" in
        vuln)    echo "SHAREPOINT_BUILD=16.0.20326.20278" ;;
        patched) echo "SHAREPOINT_BUILD=16.0.20326.20440" ;;
    esac
}

# ---------------------------------------------------------------------------
# 2/3. Build both arms and run both containers, either through ssh+podman or locally.
# ---------------------------------------------------------------------------
if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-spse-130196-stage
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    # tar over ssh rather than scp: the stage is a directory and `scp -r` to a root-owned path needs a
    # sudo-side mkdir anyway (the shape lab/apim-139934/provision.sh established for this host).
    tar -C "$STAGE" -cf - . | ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
        "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    build() { # <arm>
        local arm=$1
        echo "building localhost/ff-spse-130196:${IMAGE_TAG}-${arm} on $SSH (podman)"
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman build --build-arg ARM=${arm} --build-arg $(build_arg_for "${arm}") \
               -t localhost/ff-spse-130196:${IMAGE_TAG}-${arm} $REMOTE_STAGE" \
            | tail -3
    }
    run() { # <arm> <port>
        local arm=$1 port=$2 name="ff-spse-130196-${arm}"
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "sudo -n podman rm -f $name >/dev/null 2>&1 || true; \
             sudo -n podman run -d --name $name -p ${port}:80 \
               localhost/ff-spse-130196:${IMAGE_TAG}-${arm} >/dev/null"
    }
    # Extra curl args are re-quoted with `printf %q` before going through ssh: `-X POST` arrives as two
    # words otherwise and curl answers 000 for a malformed invocation (lab/apim-139934/provision.sh).
    raw() { # <port> <path> [extra curl args] -> the full response, headers then first 160 body bytes
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "curl -s -i --max-time 10 ${args} http://127.0.0.1:${port}'${path}'" | head -c 400
    }
    body() { # <port> <path> [extra curl args] -> the response body (headers dropped)
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "curl -s -o - --max-time 10 ${args} http://127.0.0.1:${port}'${path}'"
    }
    probe() { # <port> <path> [extra curl args] -> "<status> <bytes>"
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no "$SSH" \
            "curl -s -o /dev/null -w '%{http_code} %{size_download}B' --max-time 10 ${args} \
             http://127.0.0.1:${port}'${path}'"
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
            "sudo -n podman logs --tail 20 ff-spse-130196-* 2>&1 | tail -25" >&2
        return 1
    }
else
    RUNTIME=${RUNTIME:-docker}
    build() { # <arm>
        local arm=$1
        echo "building localhost/ff-spse-130196:${IMAGE_TAG}-${arm} with $RUNTIME"
        "$RUNTIME" build --network host --build-arg "ARM=${arm}" \
            --build-arg "$(build_arg_for "${arm}")" \
            -t "localhost/ff-spse-130196:${IMAGE_TAG}-${arm}" -f "$STAGE/Containerfile" "$STAGE"
    }
    run() { # <arm> <port>
        local arm=$1 port=$2
        "$RUNTIME" rm -f "ff-spse-130196-${arm}" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --name "ff-spse-130196-${arm}" -p "${port}:80" \
            "localhost/ff-spse-130196:${IMAGE_TAG}-${arm}" >/dev/null
    }
    raw() {
        local port=$1 path=$2; shift 2
        curl -s -i --max-time 10 "$@" "http://127.0.0.1:${port}${path}" | head -c 400
    }
    probe() {
        local port=$1 path=$2; shift 2
        curl -s -o /dev/null -w '%{http_code} %{size_download}B' --max-time 10 "$@" \
            "http://127.0.0.1:${port}${path}"
    }
    body() { # <port> <path> [extra curl args] -> the response body (headers dropped)
        local port=$1 path=$2; shift 2
        curl -s -o - --max-time 10 "$@" "http://127.0.0.1:${port}${path}"
    }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        "$RUNTIME" logs --tail 20 "ff-spse-130196-vuln" >&2 || true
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
# 4. The answers that are the whole claim, printed here so provisioning and evidence agree.
#    Everything the store does not claim has to still answer (the .bak and the site pages), because a
#    victim that only answers its own routes is what makes a signature look lucky, not proven.
# ---------------------------------------------------------------------------
echo
echo "vuln    GET   ${SIGNIN}                  -> $(probe "$VULN_PORT" "$SIGNIN")"
echo "vuln    POST  ${SIGNIN}  <- the exploit  -> $(probe "$VULN_PORT" "$SIGNIN" -X POST)"
echo "            $(raw "$VULN_PORT" "$SIGNIN" -X POST | tr -d '\r' | grep -i '^set-cookie' | head -1 || echo 'no Set-Cookie header')"
echo "patched GET   ${SIGNIN}                  -> $(probe "$PATCHED_PORT" "$SIGNIN")"
echo "patched POST  ${SIGNIN}  <- the control  -> $(probe "$PATCHED_PORT" "$SIGNIN" -X POST)"
echo "            $(body "$PATCHED_PORT" "$SIGNIN" -X POST | grep -i 'IDX10720' | head -1 \
       || echo 'no IDX10720 in the response body')"
echo "vuln    GET   ${SIGNIN_BAK}              -> $(probe "$VULN_PORT" "$SIGNIN_BAK")"
echo "vuln    GET   /default.aspx              -> $(probe "$VULN_PORT" "/default.aspx")"
echo "vuln    GET   /sites/fleet/_api/site     -> $(probe "$VULN_PORT" "/sites/fleet/_api/site")"
echo "vuln    GET   /_trust/logout.aspx?wa=wsignout1.0  -> $(probe "$VULN_PORT" "/_trust/logout.aspx?wa=wsignout1.0")"
