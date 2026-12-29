#!/usr/bin/env bash
# Build and start both CVE-2026-139968 victims, then print the answers that are the claim.
#
#   ff-mt-139968-vuln     :8192  Movable Type 9.3.2's Listing Framework surface (mt.cgi + mt-data-api.cgi)
#   ff-mt-139968-patched :8193  the same surface with 9.3.3's `validate_item` handler installed
#
# One Containerfile and one build arg, so the twins differ by the one field the CVE is about: whether
# the `__legacy` list filter validates its item. Everything else - routes, static pages, both answer
# tables - comes from lab/mt-139968/app/mtlisting.py through gen_store_entry.py and is never copied by
# hand, and the generator's checks run here before any build, so a stale committed app/ fails the
# provision instead of producing an image the store does not describe (friction-159's class: a lane
# that ships a store entry its own generator rejects).
#
# Usage:
#   ./provision.sh                      # check, build both arms, run both containers, log everything
#   ./provision.sh --build-only         # build the images, do not (re)start the containers
#   ./provision.sh --vuln-only          # one arm only (also --patched-only)
#   SSH=operator@10.20.0.226 ./provision.sh   # the default: build and run with podman there
#   SSH= RUNTIME=docker ./provision.sh  # build and run on the machine you are on
#
# Every fact about the containers - image, container name, port, host, ip - is read from arms.tsv, the
# lane's single table (friction-159: lanes have shipped a manifest, a store entry and a running
# container that disagreed about a port, and the one that is wrong is whichever nobody re-read).
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD

SSH=${SSH-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
RUNTIME=${RUNTIME:-podman}
STAGE=${STAGE:-$HERE/tmp}
REMOTE_STAGE=/tmp/ff-mt-139968-stage
LOG="$HERE/provision.log"
[ -n "${PYTHON:-}" ] || PYTHON=python3
if [ -x <repository>/.venv/bin/python ]; then
    PYTHON=<repository>/.venv/bin/python   # has PyYAML; bare python3 may not
fi

# ---------------------------------------------------------------------------
# arms.tsv -> the arrays every later step reads (role, image, container, port, host, ip, base_image).
# ---------------------------------------------------------------------------
ARMS=()
declare -A IMAGE=() CONTAINER=() PORT=() HOST=() IP=() BASE=()
while IFS=$'\t' read -r role product version image container port host ip base _rest; do
    [ "$role" = role ] && continue
    [ -z "${container:-}" ] && continue
    ARMS+=("$role")
    IMAGE[$role]=$image
    CONTAINER[$role]=$container
    PORT[$role]=$port
    HOST[$role]=$host
    IP[$role]=$ip
    BASE[$role]=$base
done < arms.tsv
[ "${1:-}" = "--vuln-only" ] && ARMS=(vuln)
[ "${1:-}" = "--patched-only" ] && ARMS=(patched)
BUILD_ONLY=""
[ "${1:-}" = "--build-only" ] && BUILD_ONLY=1
[ "${1:-}" = "--vuln-only" ] || [ "${1:-}" = "--patched-only" ] || [ "${1:-}" = "--build-only" ] \
    || [ -z "${1:-}" ] || { echo "unknown flag: $1 (use --build-only, --vuln-only, --patched-only)" >&2; exit 2; }

if [ -n "$SSH" ]; then
    for arm in "${ARMS[@]}"; do
        [ "${HOST[$arm]}" = "ff-apache02" ] || {
            echo "arms.tsv says $arm lives on ${HOST[$arm]} but SSH is $SSH; pass SSH= to build here" >&2
            exit 1
        }
    done
fi

# ---------------------------------------------------------------------------
# 1. Every generator check, before anything is built. A build that succeeds on an app/ the store
#    disagrees with is the expensive failure: the image exists, its self-test passes, and the ledger
#    still describes a different victim.
# ---------------------------------------------------------------------------
"$PYTHON" gen_store_entry.py --check-sync
"$PYTHON" gen_store_entry.py --check-app
"$PYTHON" gen_store_entry.py --check-payload
"$PYTHON" gen_store_entry.py --check-probes
"$PYTHON" gen_store_entry.py --check-arms
"$PYTHON" gen_store_entry.py --check-render >/dev/null

# ---------------------------------------------------------------------------
# 2. Stage the build context (Containerfile + app/, never the lane's tooling) and build.
# ---------------------------------------------------------------------------
rm -rf "$STAGE"
mkdir -p "$STAGE/app/arms"                       # no __pycache__: a stale .pyc changes image bytes
cp Containerfile "$STAGE/Containerfile"
cp app/mtlisting.py app/routes.json "$STAGE/app/"
cp app/arms/vuln.json app/arms/patched.json "$STAGE/app/arms/"

# `run_logged <label> <command...>` runs a command through ssh (or locally when SSH is empty), and
# appends the command, its output and its exit status to provision.log. Appending the exit status is
# the part that matters: a pipeline that swallows output still cannot hide a non-zero status here.
run_logged() {
    local command=$1 out status
    if [ -n "$SSH" ]; then
        # `-n` (stdin from /dev/null) is not cosmetic: an ssh inside a `while read; do ... done < file`
        # loop swallows the rest of the file, which is how the answer loop below printed one row and
        # stopped.
        out=$(ssh -n -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH" "$command" 2>&1)
    else
        out=$(eval "$command" 2>&1)
    fi
    status=$?
    {
        echo "## $(date -u +%Y-%m-%dT%H:%M:%SZ) $command"
        [ -n "$out" ] && printf '%s\n' "$out"
        echo "## exit $status"
    } >> "$LOG"
    printf '%s\n' "$out"
    return $status
}

{
    echo "# provision.log - CVE-2026-139968 victims, generated by lab/mt-139968/provision.sh"
    echo "# generated  $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# repo       $(git -C "$HERE" rev-parse HEAD)"
    echo "# branch     $(git -C "$HERE" rev-parse --abbrev-ref HEAD)"
    echo "# store      sha256 $("$PYTHON" -c "import sys;sys.path.insert(0,'$HERE');import gen_store_entry as g;print(g.sha256(g.STORE))")"
    echo "# app        sha256 $(sha256sum app/mtlisting.py | cut -d' ' -f1)"
    echo "# Containerfile sha256 $(sha256sum Containerfile | cut -d' ' -f1)"
    echo "# arms.tsv   sha256 $(sha256sum arms.tsv | cut -d' ' -f1)"
    echo "# host       ${SSH:-local}   runtime ${RUNTIME}   stage ${STAGE}${SSH:+ -> $REMOTE_STAGE}"
    for arm in "${ARMS[@]}"; do
        echo "#   $arm  ${CONTAINER[$arm]}  ${IMAGE[$arm]}  ${IP[$arm]}:${PORT[$arm]}  base ${BASE[$arm]}"
        echo "#   $arm  app/arms/$arm.json sha256 $(sha256sum "app/arms/$arm.json" | cut -d' ' -f1)"
    done
    echo
} > "$LOG"

if [ -n "$SSH" ]; then
    tar -C "$STAGE" -cf - . | ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH" \
        "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE && sudo -n tar -C $REMOTE_STAGE -xf -"
fi

build_one() { # <arm> - the exact command app/arms/<arm>.json["build"] quotes, which is why it is
# spelled out per arm instead of assembled from fragments: an arm file that describes a build that did
# not run is the drift bin/store-sync.py exists to catch.
    local arm=$1 command
    if [ -n "$SSH" ]; then
        command="sudo -n podman build --build-arg BASE_IMAGE=${BASE[$arm]} --build-arg ARM=${arm} -t ${IMAGE[$arm]} $REMOTE_STAGE"
    else
        command="$RUNTIME build --network host --build-arg BASE_IMAGE=${BASE[$arm]} --build-arg ARM=${arm} -t ${IMAGE[$arm]} -f $STAGE/Containerfile $STAGE"
    fi
    run_logged "$command"
}

start_one() { # <arm>
    local arm=$1 command
    if [ -n "$SSH" ]; then
        command="sudo -n podman rm -f ${CONTAINER[$arm]} >/dev/null 2>&1 || true; sudo -n podman run -d --name ${CONTAINER[$arm]} -p ${PORT[$arm]}:8080 ${IMAGE[$arm]} >/dev/null"
    else
        command="$RUNTIME rm -f ${CONTAINER[$arm]} >/dev/null 2>&1 || true; $RUNTIME run -d --name ${CONTAINER[$arm]} -p ${PORT[$arm]}:8080 ${IMAGE[$arm]} >/dev/null"
    fi
    run_logged "$command"
}

wait_for() { # <arm>
    local port=${PORT[$1]}
    for _ in $(seq 1 60); do
        if [ -n "$SSH" ]; then
            ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH" \
                "(ss -ltn || true) | grep -q ':${port} '" 2>/dev/null && return 0
        else
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
        fi
        sleep 0.5
    done
    echo "nothing listening on port ${port}" >&2
    return 1
}

for arm in "${ARMS[@]}"; do
    echo "building ${IMAGE[$arm]} ..."
    build_one "$arm" || { echo "build of $arm failed (see $LOG)" >&2; exit 1; }
done
[ -n "$BUILD_ONLY" ] && { echo "wrote $LOG (build-only)"; exit 0; }

for arm in "${ARMS[@]}"; do
    echo "starting ${CONTAINER[$arm]} on ${IP[$arm]}:${PORT[$arm]} ..."
    start_one "$arm"
    wait_for "$arm"
done

# ---------------------------------------------------------------------------
# 4. The answers, printed so provisioning and the recorded evidence agree. The requests are read
#    back from app/routes.json (the file the container runs), so nothing here can be probed that the
#    ledger does not declare (friction-97's rule); one request per declared kind is asked of both
#    arms, and each container's build-time `--execute` transcript is quoted so the id output the
#    ledger cites is the image's own perl output rather than the dev host's (lab/apps/movable-type.md
#    notes that `id` on the build host prints a different uid entirely).
# ---------------------------------------------------------------------------
"$PYTHON" - <<'PY' > "$STAGE/probe-list"
import json, os
routes = json.load(open(os.path.join(os.getcwd(), "app", "routes.json")))["routes"]
by_kind = {}
for row in routes:  # one request per declared (kind, method), preferring the GET spelling
    by_kind.setdefault((row["kind"], row["method"]), row)
for (kind, method), row in sorted(by_kind.items(), key=lambda item: (item[0][0], item[0][1] != "GET")):
    print("%s\t%s\t%s\t%s" % (kind, method, row["request"],
                                row.get("body", row.get("request_body", ""))))
PY

{
    echo
    echo "# answers from the running containers (one request per declared kind, both arms)"
    while IFS=$'\t' read -r kind method request body; do
        [ -z "${request:-}" ] && continue
        # The body is part of the declared request (the POST spellings carry `__method=GET&items=...`),
        # so omitting it would ask a different question than the store declares (friction-179). The
        # The body is part of the declared request (the POST spellings carry `__method=GET&items=...`).
        # It is single-quoted because the whole command string is re-parsed by the remote shell over
        # ssh: an unquoted `items=a&b` there means "run `items=a` in the background, then `b`", and curl
        # then reports "no URL specified" (friction-179's family: a body a harness never sent).
        data=""
        [ "$method" = "POST" ] && data="--data-binary '$body'"
        for arm in "${ARMS[@]}"; do
            printf '%-20s %-8s %s  %s %s\n' "$kind" "$arm" \
                "$(run_logged "curl -s --path-as-is -o /dev/null -w '%{http_code} %{size_download}B' -X $method $data 'http://127.0.0.1:${PORT[$arm]}${request}'" 2>/dev/null || true)" \
                "$method" "$request"
        done
    done < "$STAGE/probe-list"
} >> "$LOG" 2>&1 || true

{
    echo
    echo "# container identity (the manifest cites these)"
    for arm in "${ARMS[@]}"; do
        if [ -n "$SSH" ]; then
            printf '%-8s %s\n' "$arm" "$(run_logged "sudo -n podman inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' ${CONTAINER[$arm]}" 2>/dev/null || true)"
        else
            printf '%-8s %s\n' "$arm" "$(run_logged "$RUNTIME inspect -f '{{.State.Status}} {{.Image}} {{.Id}}' ${CONTAINER[$arm]}" 2>/dev/null || true)"
        fi
        echo "#   $arm build self-test transcript is at /opt/app/build-selftest.txt in the image"
        run_logged "sudo -n podman exec ${CONTAINER[$arm]} cat /opt/app/build-selftest.txt" >/dev/null 2>&1 || true
    done
} >> "$LOG" 2>&1 || true

echo "wrote $LOG"
