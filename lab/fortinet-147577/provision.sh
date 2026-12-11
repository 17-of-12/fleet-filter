#!/usr/bin/env bash
# Build and start both CVE-2026-147577 victims, then print the answers the evidence is made of.
#
#   ff-forti-147577-vuln     :8132  arm "vuln"    - FortiManager/FortiAnalyzer 7.6.8, the release
#                                                   FG-IR-26-290 lists as affected: a request to
#                                                   /jsonrpc that presents no credentials is answered
#                                                   with the documented logged-in response.
#   ff-forti-147577-patched  :8133  arm "patched" - 7.6.9, the first fixed release of the 7.6
#                                                   branch: the same request answers 401 with the
#                                                   `{"code":-20,"message":"Authentication failed"}`
#                                                   envelope, and every other path answers
#                                                   identically to the vulnerable arm.
#
# Both images come from one Containerfile with two build args (the arm and the version it
# advertises), so the pair differs by the vulnerability and nothing else - lab/apps/php.md's rule
# that the control arm is required evidence, not an optional extra. The route set in both images is
# generated from the signature store by build-vhost.py, never copied by hand.
#
# Usage:
#   ./provision.sh                                  # regenerate, build both arms, run both, probe
#   ./provision.sh --build-only                     # build the images, do not (re)start containers
#   SSH=operator@10.20.0.226 ./provision.sh       # remote podman host (default)
#   SSH= RUNTIME=docker ./provision.sh              # build and run here with docker
#   VULN_PORT=8132 PATCHED_PORT=8133                # the ports lab/manifest.json allocates
#
# PORT ALLOCATION (the rule lab/f5-145717/provision.sh learned the hard way: check the live host,
# not only lab/manifest.json, because merged manifests lag running containers on this box):
# `sudo -n podman ps --format '{{.Names}} {{.Ports}}'` on ff-apache02 ends at 8131 (8130/8131 are
# the iis-145705 pair, 8128/8129 panos-0342, 8126/8127 f5-145717, 8124/8125 dotnet-142748), so
# 8132/8133 is the next free pair and is what lab/manifest.json now records for this lane.
set -euo pipefail
cd "$(dirname "$0")"

VULN_PORT=${VULN_PORT:-8132}
PATCHED_PORT=${PATCHED_PORT:-8133}
IMAGE_TAG=${IMAGE_TAG:-1.0.0}
SSH=${SSH:-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
STAGE=${STAGE:-$PWD/tmp}
LOG=${LOG:-$PWD/provision.log}
PYTHON=${PYTHON:-python3}
BUILD_ONLY=""
for arg in "$@"; do
    case "$arg" in
        --build-only) BUILD_ONLY=yes ;;
        *) echo "provision.sh: unknown argument $arg" >&2; exit 2 ;;
    esac
done

# ---------------------------------------------------------------------------
# 1. Regenerate the arm configs from the store, then stage the build context.
#    `--check` is the step that catches a conf.d/ that drifted from
#    controller/signatures/signatures.yaml (lab/f5-145717 does the same before it builds).
# ---------------------------------------------------------------------------
"${PYTHON}" "$PWD/build-vhost.py" --check
mkdir -p "$STAGE"
cp -a "$PWD/Containerfile" "$STAGE/Containerfile"
cp -a "$PWD/conf.d" "$STAGE/conf.d"

build_arg_for() { # <arm> -> the --build-arg pair that makes the image advertise its own version
    case "$1" in
        vuln)    echo "FMG_VERSION=7.6.8" ;;
        patched) echo "FMG_VERSION=7.6.9" ;;
        *)       return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# 2/3. Build both arms and run both containers, either through ssh+podman or locally.
# ---------------------------------------------------------------------------
if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-forti-147577-stage
    sshcmd() { ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH" "$@"; }
    echo "staging $STAGE -> $SSH:$REMOTE_STAGE"
    # tar over ssh rather than scp: the stage is a directory and the remote path is root-owned, so
    # the sudo-side mkdir is needed anyway (the shape lab/apim-139934/provision.sh set for this host
    # and that lab/f5-145717 and lab/iis-145705 both copied).
    tar -C "$STAGE" -cf - . | sshcmd "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
    build() { # <arm>
        local arm=$1
        echo "building localhost/ff-forti-147577:${IMAGE_TAG}-${arm} on $SSH (podman)"
        # `| tail -3` and not the full podman log: the build prints every layer line, and the log the
        # evidence directory keeps should end with the image id (lab/f5-145717 does the same).
        sshcmd "sudo -n podman build --build-arg ARM=${arm} --build-arg $(build_arg_for "${arm}") \
              -t localhost/ff-forti-147577:${IMAGE_TAG}-${arm} $REMOTE_STAGE" | tail -3
    }
    run() { # <arm> <port>
        local arm=$1 port=$2 name="ff-forti-147577-${arm}"
        # The nginx in the image listens on 8080 (build-vhost.py's `listen 8080;`), which is the
        # mapping convention every lane on this host uses (`-p <hostport>:8080`).
        sshcmd "sudo -n podman rm -f $name >/dev/null 2>&1 || true; \
                sudo -n podman run -d --name $name -p ${port}:8080 \
                  localhost/ff-forti-147577:${IMAGE_TAG}-${arm} >/dev/null"
    }
    # Extra curl args are re-quoted with `printf %q` before going through ssh: `-X POST` arrives as two
    # words otherwise and curl answers 000 for a malformed invocation (lab/apim-139934/provision.sh).
    raw() { # <port> <path> [extra curl args] -> the full response, headers then body
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        sshcmd "curl -s -i --max-time 10 ${args} http://127.0.0.1:${port}'${path}'" | head -c 500
    }
    body() { # <port> <path> [extra curl args] -> the response body (headers dropped)
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        sshcmd "curl -s -o - --max-time 10 ${args} http://127.0.0.1:${port}'${path}'"
    }
    probe() { # <port> <path> [extra curl args] -> "<status> <bytes>"
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        sshcmd "curl -s -o /dev/null -w '%{http_code} %{size_download}B' --max-time 10 ${args} \
                http://127.0.0.1:${port}'${path}'"
    }
    digest() { # <port> <path> [extra curl args] -> sha256 of the response body, for the parity check
        local port=$1 path=$2 args="" a
        shift 2
        for a in "$@"; do args="$args $(printf '%q' "$a")"; done
        sshcmd "curl -s -o - --max-time 10 ${args} http://127.0.0.1:${port}'${path}' | sha256sum | cut -c1-16"
    }
    wait_for() { # <port>
        local port=$1
        for _ in $(seq 1 60); do
            if sshcmd "(ss -ltn || true) | grep -q ':${port} '"; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${port}" >&2
        sshcmd "sudo -n podman logs --tail 20 ff-forti-147577-vuln 2>&1 | tail -25" >&2
        return 1
    }
else
    RUNTIME=${RUNTIME:-docker}
    build() { # <arm>
        local arm=$1
        echo "building localhost/ff-forti-147577:${IMAGE_TAG}-${arm} with $RUNTIME"
        "$RUNTIME" build --network host --build-arg "ARM=${arm}" \
            --build-arg "$(build_arg_for "${arm}")" \
            -t "localhost/ff-forti-147577:${IMAGE_TAG}-${arm}" -f "$STAGE/Containerfile" "$STAGE"
    }
    run() { # <arm> <port>
        local arm=$1 port=$2
        "$RUNTIME" rm -f "ff-forti-147577-${arm}" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --name "ff-forti-147577-${arm}" -p "${port}:8080" \
            "localhost/ff-forti-147577:${IMAGE_TAG}-${arm}" >/dev/null
    }
    raw()   { local p=$1 t=$2; shift 2; curl -s -i --max-time 10 "$@" "http://127.0.0.1:${p}${t}" | head -c 500; }
    body()  { local p=$1 t=$2; shift 2; curl -s -o - --max-time 10 "$@" "http://127.0.0.1:${p}${t}"; }
    probe() { local p=$1 t=$2; shift 2; curl -s -o /dev/null -w '%{http_code} %{size_download}B' \
                       --max-time 10 "$@" "http://127.0.0.1:${p}${t}"; }
    digest(){ local p=$1 t=$2; shift 2; curl -s -o - --max-time 10 "$@" "http://127.0.0.1:${p}${t}" \
                       | sha256sum | cut -c1-16; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        "$RUNTIME" logs --tail 20 "ff-forti-147577-vuln" >&2 || true
        return 1
    }
fi

main() {
    for arm in vuln patched; do
        build "$arm"
    done
    if [ "$BUILD_ONLY" = "yes" ]; then
        return 0
    fi
    for arm in vuln patched; do
        local port=$VULN_PORT
        [ "$arm" = patched ] && port=$PATCHED_PORT
        run "$arm" "$port"
        wait_for "$port"
    done

    # -----------------------------------------------------------------------
    # 4. The answers that are the whole claim, printed here so provisioning and evidence agree:
    #    the exploit request on both arms (different), and then every path the entry does NOT claim
    #    on both arms (identical) - because a victim that only answers its own routes is what makes a
    #    signature look lucky rather than proven, and "the arms differ only where the CVE is" is the
    #    claim lab/exploits/CVE-2026-147577/manifest.json makes about the pair.
    # -----------------------------------------------------------------------
    echo
    echo "=== the request this CVE is exploited with: POST /jsonrpc with no Cookie header"
    echo "vuln    POST /jsonrpc    -> $(probe "$VULN_PORT" /jsonrpc -X POST)"
    raw     "$VULN_PORT" /jsonrpc -X POST
    echo "patched POST /jsonrpc    -> $(probe "$PATCHED_PORT" /jsonrpc -X POST)"
    raw     "$PATCHED_PORT" /jsonrpc -X POST
    echo
    echo "=== the other spellings the signature matches (same answer, same reason)"
    for path in /JSONRPC /JsonRpc /jsonrpc/ /jsonrpc.bak; do
        echo "vuln    POST $(printf '%-14s' "$path") -> $(probe "$VULN_PORT" "$path" -X POST)" \
             "| patched -> $(probe "$PATCHED_PORT" "$path" -X POST)"
    done
    echo
    echo "=== paths the signature rejects, byte-identical between the arms (the parity claim)"
    for path in /p/forticloud_jsonrpc_login/ /json-rpc /json /api/v2/monitor/system/status / /login; do
        v=$(digest "$VULN_PORT" "$path"); p=$(digest "$PATCHED_PORT" "$path")
        if [ "$v" = "$p" ]; then verdict="identical"; else verdict="DIFFERENT"; fi
        echo "  $path  vuln=$(probe "$VULN_PORT" "$path") patched=$(probe "$PATCHED_PORT" "$path")" \
             "sha256(16) vuln=$v patched=$p -> $verdict"
    done
}

main | tee "$LOG"
