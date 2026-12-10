#!/usr/bin/env bash
# Build and start both CVE-2026-142748 victims, then print the answers that are the claim.
#
#   ff-dotnet-142748-vuln     :8124  .NET Framework 4.8.4161.0 (Windows Server 2022 in-box): an
#                                       exploit path answers 200 with `NEMESIIS-RCE:<its host>` and
#                                       the `X-NemesIIS: <nonce>` header the injected code sets
#   ff-dotnet-142748-patched  :8125  the same route set at 4.8.4813.0 (the fixed build): the same
#                                       path answers 400 with .NET's 11-byte `Bad Request`
#
# One Containerfile and one build arg, so the twins differ by the answer and the advertised build
# and nothing else (lab/apps/php.md: the control arm is required evidence, not an optional extra).
# Both route sets come from controller/signatures/signatures.yaml through build-vhost.py, never
# copied by hand, and `build-vhost.py --check` runs here so a stale committed vhost fails the
# provision instead of silently producing an A/B that measured a different site.
#
# Usage:
#   ./provision.sh                      # regenerate, build both arms, run both containers
#   ./provision.sh --build-only         # build the images, do not (re)start the containers
#   SSH=operator@10.20.0.226 ./provision.sh   # the default: build and run with podman there
#   SSH= RUNTIME=docker ./provision.sh  # build and run on the machine you are on
#
# The default host is ff-apache02 (10.20.0.226), the victim host lab/manifest.json allocates
# ports from; 8124/8125 are this CVE's pair (8120/8121 are CVE-2026-139934, 8122/8123 are
# CVE-2026-130196). Provisioning there is what makes the two rows this branch adds true.
set -euo pipefail
cd "$(dirname "$0")"

VULN_PORT=${VULN_PORT:-8124}
PATCHED_PORT=${PATCHED_PORT:-8125}
IMAGE_TAG=${IMAGE_TAG:-1.0.0}
SSH=${SSH-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
STAGE=${STAGE:-$PWD/tmp}
BUILD_ONLY=${1:-}
[ -n "${PYTHON:-}" ] || PYTHON=python3
if [ -x <repository>/.venv/bin/python ]; then
    PYTHON=<repository>/.venv/bin/python   # has PyYAML; bare python3 may not
fi

# The request targets printed at the end come from the store rather than a copy kept here:
# `build-vhost.py --print-exploit` answers with the reference PoC's own request target, and the
# quoted-name path below is the entry's other positive fixture. Same strings as the tests, so what
# is probed here and what the A/B replays are one list.
EXPLOIT=${EXPLOIT_OVERRIDE:-$("$PYTHON" "$PWD/build-vhost.py" --print-exploit)}
QUOTED_PATH='/defaultpages/(S(a1b2c3d4))/a%22b.aspx'
# ---------------------------------------------------------------------------
# 1. Regenerate the arm configs from the store, then stage the build context.
# ---------------------------------------------------------------------------
"$PYTHON" "$PWD/build-vhost.py"                    # -> tmp/conf.d/{vuln,patched}.conf
"$PYTHON" "$PWD/build-vhost.py" --check            # and prove the tree matches the store
mkdir -p "$STAGE"
[ -f "$STAGE/Containerfile" ] || cp "$PWD/Containerfile" "$STAGE/Containerfile"

# ---------------------------------------------------------------------------
# 2/3. Build both arms and run both containers, through ssh+podman or locally with $RUNTIME.
# ---------------------------------------------------------------------------
if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-dotnet-142748-stage
    SSH_CMD=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH")
    build() { # <arm>
        echo "building localhost/ff-dotnet-142748:${IMAGE_TAG}-$1 on $SSH (podman)"
        "${SSH_CMD[@]}" "sudo -n podman build --build-arg ARM=$1 \
            -t localhost/ff-dotnet-142748:${IMAGE_TAG}-$1 $REMOTE_STAGE" | tail -3
    }
    run() { # <arm> <port>
        echo "starting ff-dotnet-142748-$1 on ${SSH}:${2}"
        "${SSH_CMD[@]}" "sudo -n podman rm -f ff-dotnet-142748-$1 >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ff-dotnet-142748-$1 -p ${2}:80 \
            localhost/ff-dotnet-142748:${IMAGE_TAG}-$1 >/dev/null"
    }
    remote() { # <command run on the host, stdout only>
        "${SSH_CMD[@]}" "$1"
    }
    wait_for() { # <port>
        local port=$1
        for _ in $(seq 1 60); do
            if remote "(ss -ltn || true) | grep -q ':${port} '" 2>/dev/null; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${port}" >&2
        remote "sudo -n podman logs --tail 20 ff-dotnet-142748-vuln 2>&1 | tail -25" >&2 || true
        return 1
    }
    stage() { # put the build context on the host
        echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
        tar -C "$STAGE" -cf - . | "${SSH_CMD[@]}" \
            "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    }
else
    RUNTIME=${RUNTIME:-docker}
    build() {
        echo "building localhost/ff-dotnet-142748:${IMAGE_TAG}-$1 with $RUNTIME"
        "$RUNTIME" build --network host --build-arg "ARM=$1" \
            -t "localhost/ff-dotnet-142748:${IMAGE_TAG}-$1" -f "$STAGE/Containerfile" "$STAGE"
    }
    run() {
        "$RUNTIME" rm -f "ff-dotnet-142748-$1" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --name "ff-dotnet-142748-$1" -p "${2}:80" \
            "localhost/ff-dotnet-142748:${IMAGE_TAG}-$1" >/dev/null
    }
    remote() { eval "$1"; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        "$RUNTIME" logs --tail 20 "ff-dotnet-142748-$1" >&2 || true
        return 1
    }
    stage() { :; }
fi

# Request targets carry quotes, backslashes, parentheses and `%`-escapes, so every URL is quoted for
# the shell that runs it: a path holding an apostrophe is double-quoted (with its backslashes
# escaped) and one without is single-quoted. Interpolated raw, `/(X(A))/'` splits into two curl
# arguments and the answer is 000, not 200.
shurl() { # <path> -> a shell-quoted http URL on $1
    local port=$1 path=$2
    if [[ $path == *\'* ]]; then
        printf '"http://127.0.0.1:%s%s"' "$port" "${path//\\/\\\\}"
    else
        printf "'http://127.0.0.1:%s%s'" "$port" "$path"
    fi
}
# `--path-as-is` on every request: curl removes `.` and `..` segments from a URL before sending it
# (unless asked not to), and the exploit path is built out of exactly those segments, so without the
# flag the request line curl sends is not the request line the store declares and the victim answers
# its landing page instead of the marker. The first probe run did exactly that.
CURL="curl -s --path-as-is --max-time 10"
probe() { # <port> <path> -> "<status> <bytes>"
    remote "$CURL -o /dev/null -w '%{http_code} %{size_download}B' $(shurl "$@")"
}
headers() { # <port> <path> -> response headers, one line
    remote "$CURL -D - -o /dev/null $(shurl "$@")" | tr -d '\r' \
        | awk '/^HTTP|^X-NemesIIS|^X-AspNet-Version|^Server/ {printf "%s ", $0}'
}
fetch() { # <port> <path> -> first 200 bytes of the body
    remote "$CURL $(shurl "$@")" | head -c 200
}

stage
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
# 4. The answers, printed so provisioning and the recorded evidence agree: exploit path on both
#    arms (the counterfactual), a quoted-name path on both arms (the second shape), and `/` on the
#    vulnerable arm (the benign control: a normal request still gets the normal site).
# ---------------------------------------------------------------------------
echo
printf 'vuln    exploit path   %s\n' "$(probe "$VULN_PORT" "$EXPLOIT")"
printf '        %s\n' "$(headers "$VULN_PORT" "$EXPLOIT")"
printf '        body: %s\n' "$(fetch "$VULN_PORT" "$EXPLOIT")"
printf 'patched same path      %s\n' "$(probe "$PATCHED_PORT" "$EXPLOIT")"
printf '        body: %s\n' "$(fetch "$PATCHED_PORT" "$EXPLOIT")"
printf 'vuln    quoted path    %s\n' "$(probe "$VULN_PORT" "$QUOTED_PATH")"
printf '        body: %s\n' "$(fetch "$VULN_PORT" "$QUOTED_PATH")"
printf 'patched quoted path    %s\n' "$(probe "$PATCHED_PORT" "$QUOTED_PATH")"
printf 'vuln    GET /          %s   (benign control)\n' "$(probe "$VULN_PORT" "/")"
printf 'patched GET /          %s   (benign control)\n' "$(probe "$PATCHED_PORT" "/")"
