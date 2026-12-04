#!/usr/bin/env bash
# Build and start both CVE-2026-87887 victims on this host, then print what is listening.
#
#   ff-acronis-87887          :8132  arm "vuln"    - the plugin as shipped, no authentication,
#                                                   identity read from the process user (the CVE)
#   ff-acronis-87887-patched  :8133  arm "patched" - byte-identical image content, the caller is
#                                                   authenticated and REMOTE_USER names them
#
# Both images come from the same Containerfile with one build arg (ARM), because the control arm of
# a victim pair is required evidence and not an optional extra (lab/apps/php.md).
#
# Usage:
#   ./provision.sh                  # fetch the deb if needed, build both arms, run both containers
#   ./provision.sh --build-only     # build the images, do not (re)start containers
#   RUNTIME=podman ./provision.sh   # on a host whose container runtime is podman
set -euo pipefail
cd "$(dirname "$0")"

VULN_PORT=${VULN_PORT:-8132}
PATCHED_PORT=${PATCHED_PORT:-8133}
IMAGE_TAG=${IMAGE_TAG:-1.9.3.1031}
RUNTIME=${RUNTIME:-docker}
STAGE=${STAGE:-$PWD/tmp}
BUILD_ONLY=${1:-}

"$PWD/fetch-vendor.sh" "$STAGE"

for arm in vuln patched; do
    echo "building ff-acronis-87887:${IMAGE_TAG}-${arm}"
    # `--network host`: on hosts whose docker needs the proxy for pulls, a build that only COPYs
    # files still resolves the FROM image through it (geoserver runbook, same reason).
    "$RUNTIME" build --network host \
        --build-arg "ARM=${arm}" \
        -t "localhost/ff-acronis-87887:${IMAGE_TAG}-${arm}" \
        -f "$STAGE/Containerfile" "$STAGE"
done

[ "$BUILD_ONLY" = "--build-only" ] && exit 0

start() { # <arm> <port>
    local arm=$1 port=$2 name="ff-acronis-87887-$1"
    if [ "$arm" = vuln ]; then name=ff-acronis-87887; fi
    "$RUNTIME" rm -f "$name" >/dev/null 2>&1 || true
    "$RUNTIME" run -d --name "$name" -p "${port}:80" \
        "localhost/ff-acronis-87887:${IMAGE_TAG}-${arm}" >/dev/null
    # Apache inside the image answers as soon as it forks; poll rather than sleep so a failed
    # entrypoint (the srv stub refusing to start) shows up as this timeout and not as a mystery.
    for _ in $(seq 1 60); do
        if curl -fsS -o /dev/null "http://127.0.0.1:${port}/cgi/acronisbackup/index.php" \
           || curl -s -o /dev/null "http://127.0.0.1:${port}/cgi/acronisbackup/index.php"; then
            break
        fi
        sleep 0.5
    done
    printf '%-24s :%s  %s\n' "$name" "$port" \
        "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/cgi/acronisbackup/index.php")"
}

start vuln "$VULN_PORT"
start patched "$PATCHED_PORT"

echo
echo "vuln    GET /cgi/acronisbackup/index.php  -> $(curl -s -o /dev/null -w '%{http_code} %{size_download}B' "http://127.0.0.1:${VULN_PORT}/cgi/acronisbackup/index.php")"
echo "patched GET /cgi/acronisbackup/index.php  -> $(curl -s -o /dev/null -w '%{http_code} %{size_download}B' "http://127.0.0.1:${PATCHED_PORT}/cgi/acronisbackup/index.php")"
echo "patched GET /cgi/acronisbackup/index.php -u alice:ff-lab-secret -> $(curl -s -u alice:ff-lab-secret -o /dev/null -w '%{http_code} %{size_download}B' "http://127.0.0.1:${PATCHED_PORT}/cgi/acronisbackup/index.php")"
