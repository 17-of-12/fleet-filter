#!/usr/bin/env bash
# CVE-2026-128988 - build and start the victim pair on ff-apache02, exactly as run on 2026-12-17.
#
# The lane layout is the fleet's: one vulnerable container and one patched container per CVE, on
# consecutive published ports, both built from the Containerfile next to this script with one build
# arg changed (ff-php-129496/-patched are 8101/8103, ff-dlink-151073 8136/8137, ff-asaftd-131524
# 8138/8139; this lane takes 8140/8141, the next free pair, measured with `podman ps -a` on
# 2026-12-17). The port list lives in gen_store_entry.py's PORTS so the manifest, the probes, the
# store entry and this script all read one number.
#
# Why the work happens on ff-apache02 and not in a local container: the fleet's PHP runs there
# (ff-php), the gateway's backends are addresses on that host, and lab/lab-inventory.py reports the
# pair the same way for every PHP lane. The command below is `ssh` + `podman` because that is what
# the other PHP lanes use (lab/php-129496/provision.sh pattern).
#
#   ./deploy.sh                      # sync the lane directory, build both tags, (re)start both
#   ./deploy.sh --build-only
#   ./deploy.sh --start-only
set -euo pipefail

HOST="${FF_PHP_HOST:-10.20.0.226}"                       # ff-apache02; the address, not the name
SSH="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REMOTE="${REMOTE_DIR:-/tmp/lane-128988}"
VULN_IMAGE=localhost/ff-php-128988-vuln:8.4.26
PATCHED_IMAGE=localhost/ff-php-128988-patched:8.4.29

build() {
  echo "[deploy] syncing ${HERE} -> ${HOST}:${REMOTE}"
  ssh -o StrictHostKeyChecking=no "${HOST}" "mkdir -p ${REMOTE}"
  tar -C "${HERE}" -cf - . | ssh -o StrictHostKeyChecking=no "${HOST}" "tar -C ${REMOTE} -xf -"

  echo "[deploy] building ${VULN_IMAGE} (php:8.4.26-apache + zh_CN.GBK locale + src/)"
  ${SSH} "sudo -n podman build -t ${VULN_IMAGE} ${REMOTE} 2>&1 | tail -3"
  echo "[deploy] building ${PATCHED_IMAGE} (php:8.4.29-apache, same file, one arg changed)"
  ${SSH} "sudo -n podman build --build-arg PHP_VERSION=8.4.29 -t ${PATCHED_IMAGE} ${REMOTE} 2>&1 | tail -3"
}

start() {
  # `podman run -d -p` needs a moment before the port answers; the loop is the wall lab/apps/php.md
  # records as "podman restart timing" (a curl issued immediately after a start hits connection
  # refused and looks like a dead victim).
  # `|` and not `:` as the field separator: the image references are qualified
  # (`localhost/ff-php-128988-vuln:8.4.26`), so a `:` split loses the tag and podman then asks a
  # registry for `:latest` and fails with "connection refused" - the failure lab/apps/php.md calls
  # the short-name wall (it bit here as a *quoted* name first).
  for spec in "ff-php-128988-vuln|${VULN_IMAGE}|8140" "ff-php-128988-patched|${PATCHED_IMAGE}|8141"; do
    name="${spec%%|*}"; rest="${spec#*|}"; image="${rest%%|*}"; port="${rest##*|}"
    echo "[deploy] ${name} <- ${image} on :${port}"
    ${SSH} "sudo -n podman rm -f ${name} >/dev/null 2>&1 || true; sudo -n podman run -d --name ${name} -p ${port}:80 ${image} >/dev/null"
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      ${SSH} "curl -fsS -o /dev/null http://127.0.0.1:${port}/index.php" && break
      sleep 1
    done
    ${SSH} "curl -fsS http://127.0.0.1:${port}/index.php" | head -6 | sed "s/^/[${name}] /"
  done
}

case "${1:-all}" in
  --build-only) build ;;
  --start-only) start ;;
  all) build && start ;;
  *) echo "usage: deploy.sh [--build-only|--start-only]" >&2; exit 2 ;;
esac
