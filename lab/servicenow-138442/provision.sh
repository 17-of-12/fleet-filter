#!/usr/bin/env bash
# provision.sh - build and start both CVE-2026-138442 victims, then prove they answer.
#
# Everything about the two containers - image tag, container name, port, host, base image - is read by
# column name from arms.tsv, the same table build-vhost.py and gen_store_entry.py read. That is the
# fix for the class of bug where a port lives in three files and one of them is wrong: the ledger's
# victim record, the built image and the running container then disagree, and nothing fails.
# build-vhost.py additionally refuses when arms.tsv and snowserver.ARMS disagree at all, so the table
# cannot drift silently (the iis-145705 loop-variable bug gave both victims the same source_sha256).
#
# Order matters and is enforced here: gen_store_entry.py --check-sync and build-vhost.py --check run
# BEFORE anything is built, so a lane whose generator disagrees with the store fails in two seconds
# instead of after two image builds (friction-159's shape, caught early on purpose).
#
# provision.log is not a nicety. gen_store_entry.py's built_images() parses it for the
# "Successfully tagged <tag>" line and the 64-hex image id under it, and the ledger's victims[] entries
# quote those digests, so a build that is not logged is a build the manifest cannot cite. Every
# command's full output is appended here under a `## <command>` line.
#
#     ./provision.sh                     # ssh to ff-apache02, build both arms, start both containers
#     ./provision.sh --build-only        # build the images, leave the containers alone
#     RUNTIME=docker ./provision.sh      # build with a local docker/podman instead of over ssh
#
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
PYTHON=${PYTHON:-}
if [ -z "$PYTHON" ]; then
    if [ -x "$HERE/../../.venv/bin/python" ]; then PYTHON="$HERE/../../.venv/bin/python"
    else PYTHON=python3; fi
fi

# `ff-apache02` does not resolve on this host (no /etc/hosts entry, no DNS - lab/apps/pingam.md records
# it), so the address is the default and the dispatch key is named explicitly.
SSH_TARGET=${SSH_TARGET:-operator@10.20.0.226}
SSH_OPTS=${SSH_OPTS:-"-o BatchMode=yes -i ${HOME}/.ssh/fleet_dispatch_key"}
RUNTIME=${RUNTIME:-podman}
STAGE=${STAGE:-/tmp/ff-servicenow-138442-stage}
LOG=$HERE/provision.log

arm_field() {
    # arm_field <role> <column> -> the value of that column in that arm's row of arms.tsv.
    # The first line of arms.tsv is the commented column list; it is the header, not a guess.
    awk -v role="$1" -v col="$2" '
        BEGIN { FS = "\t" }
        /^#/ { line = $0; sub(/^#[[:space:]]*/, "", line); n = split(line, h, FS)
               for (i = 1; i <= n; i++) idx[h[i]] = i; next }
        NF >= 2 && $1 == role && (col in idx) { print $(idx[col]); exit }
    ' "$HERE/arms.tsv"
}

run_on_host() {
    # One command's output, appended to provision.log under the line that names it.
    local label=$1; shift
    {
        echo "## $label"
        "$@" 2>&1
    } >> "$LOG"
}

build_arm() {
    local arm=$1 image container port ip
    image=$(arm_field "$arm" image)
    container=$(arm_field "$arm" container)
    port=$(arm_field "$arm" port)
    ip=$(arm_field "$arm" ip)

    if [ "$RUNTIME" = "podman" ] && [ -n "$SSH_TARGET" ]; then
        [ "$ip" = "10.20.0.226" ] || {
            echo "provision.sh: arms.tsv puts $arm on ip $ip, but the default SSH path only knows" \
                 "ff-apache02 (10.20.0.226). Run it by hand on the right host or set SSH_TARGET." >&2
            exit 1
        }
        run_on_host "ssh $SSH_OPTS $SSH_TARGET mkdir $STAGE" \
            ssh $SSH_OPTS "$SSH_TARGET" "rm -rf $STAGE && mkdir -p $STAGE"
        tar --exclude='__pycache__' -C "$HERE" -cf - Containerfile app \
            | ssh $SSH_OPTS "$SSH_TARGET" "tar -x -C $STAGE"
        run_on_host "ssh $SSH_TARGET sudo -n podman build --build-arg ARM=$arm -t $image $STAGE" \
            ssh $SSH_OPTS "$SSH_TARGET" "sudo -n podman build --build-arg ARM=$arm -t $image $STAGE"
        run_on_host "ssh $SSH_TARGET sudo -n podman rm -f $container" \
            ssh $SSH_OPTS "$SSH_TARGET" "sudo -n podman rm -f $container >/dev/null 2>&1 || true"
        run_on_host "ssh $SSH_TARGET sudo -n podman run -d -p $port:8080 --name $container $image" \
            ssh $SSH_OPTS "$SSH_TARGET" "sudo -n podman run -d -p $port:8080 --name $container $image"
        for _ in $(seq 1 60); do
            ssh $SSH_OPTS "$SSH_TARGET" "(ss -ltn || true) | grep -q :$port" && break
            sleep 0.5
        done
        ssh $SSH_OPTS "$SSH_TARGET" "(ss -ltn || true) | grep -q :$port" \
            || { echo "provision.sh: $container never listened on $port" >&2; exit 1; }
    else
        # Local runtime (docker or podman on this host): the same Containerfile, the same arguments.
        run_on_host "$RUNTIME build --build-arg ARM=$arm -t $image $HERE" \
            "$RUNTIME" build --build-arg ARM="$arm" -t "$image" "$HERE"
        run_on_host "$RUNTIME rm -f $container" "$RUNTIME" rm -f "$container" 2>/dev/null || true
        run_on_host "$RUNTIME run -d -p $port:8080 --name $container $image" \
            "$RUNTIME" run -d -p "$port:8080" --name "$container" "$image"
    fi
    echo "built $arm: $image"
}

main() {
    local build_only=${1:-}
    [ -f "$LOG" ] || echo "# provision.log - CVE-2026-138442 victims, generated by" \
        " lab/servicenow-138442/provision.sh" > "$LOG"

    echo "== generator agrees with the store"
    (cd "$HERE" && "$PYTHON" gen_store_entry.py --check-sync)
    echo "== route tables are current"
    (cd "$HERE" && "$PYTHON" build-vhost.py >/dev/null && "$PYTHON" build-vhost.py --check)

    for arm in vuln patched; do
        echo "== building $arm"
        build_arm "$arm"
        [ "$build_only" = "--build-only" ] && continue
    done
    [ "$build_only" = "--build-only" ] && return 0

    # The claim the runbook asks for: what each arm answers, in the words the store quotes. Printing it
    # here is what makes "the container was up but answered the wrong thing" impossible to miss.
    for arm in vuln patched; do
        local url ip port
        ip=$(arm_field "$arm" ip); port=$(arm_field "$arm" port)
        url="http://$ip:$port"
        echo "== $arm $url"
        (cd "$HERE" && "$PYTHON" poc.py exploit --target "$url" --arm "$arm" | head -3)
    done
}

main "$@"
