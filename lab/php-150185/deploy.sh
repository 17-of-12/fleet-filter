#!/usr/bin/env bash
#
# CVE-2026-150185 - build and start the three victim arms on ff-apache02, exactly as run on
# 2026-12-17.
#
#   ./deploy.sh                      # sync the lane, build the three tags, (re)start all three
#   ./deploy.sh --build-only
#   ./deploy.sh --start-only
#   ARMS=vuln,nts ./deploy.sh        # only these arms (an A/B sometimes needs one rebuilt)
#
# Three arms where the fleet's template has two, and the reason is the advisory's own sentence:
# "Non-thread-safe builds with glibc are not affected". A vulnerable/fixed pair cannot tell a ZTS
# bug from a version bug, and this CVE's whole claim is about thread safety - so the lane also runs
# 8.4.26 *without* threads, which is the image the fleet actually ships
# (docker.io/library/php:8.4.26-apache). `gen_store_entry.py`'s ARMS is the single source for image
# references, container names and ports; this script and poc.py both read it through
# `--dump-arms`, so a port change cannot leave the manifest, the store and the runner disagreeing
# (lab/php-128988 keeps the same property with a PORTS dict; here it is one table with one reader).
#
# Ports 8142/8143/8144: 8140/8141 were taken by lab/php-128988 on 2026-12-17 and the host publishes
# one port per container, so the lane takes the next free trio (measured with `podman ps -a`, the
# same way the sibling lane chose its pair).
#
# Why the work happens on ff-apache02 and not locally: the fleet's PHP runs there, the gateway's
# backends are addresses on that host, and lab/lab-inventory.py lists every PHP lane that way
# (lab/php-129496/provision.sh is the pattern this script copies).
set -euo pipefail

HOST="${FF_PHP_HOST:-10.20.0.226}"                       # ff-apache02, by address (lab/apps/php.md:
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"   # the name does not resolve here)
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"  # the same ssh, unprefixed, for pipes
# `-n` on the loop's ssh is not decoration: without it ssh reads the loop's own stdin and eats the
# rest of the here-string, so the first iteration runs and the loop ends with exit 0 - one container
# started out of three, and nothing in the output says so. That is the failure mode this project's
# ledger calls a command that "exits 0 having done nothing"; the sibling's lab/php-128988/deploy.sh
# avoids it by looping over a `for spec in ...` list (a list, not stdin) and this lane, using
# `while read`, has to say `-n`.
# The half this file used to leave unstated, and the half lab/fpm-150387 lost a build on once it was
# copied out of here (friction-157): the same `-n` cannot be reused wherever ssh is *given* input, and
# `-n` means "read stdin from /dev/null", so `tar -cf - . | ssh -n host 'tar -xf -'` hands the archive
# to /dev/null and the remote tar answers "This does not look like a tar archive" having extracted
# nothing. Both forms are named from here on - `${SSH}` for commands, `${SSHPIPE}` for pipes - which
# is what tests/unit/test_lab_deploy.py now pins for every lane, so the rule is not re-derived next
# time this script is copied.
HERE="$(cd "$(dirname "$0")" && pwd)"
REMOTE="${REMOTE_DIR:-/tmp/lane-150185}"
ARMS="${ARMS:-all}"

# role \t upstream image \t built image \t container \t port   (from the store entry's own source)
ARM_TABLE="$(cd "${HERE}" && ./gen_store_entry.py --dump-arms)"

build() {
  echo "[deploy] syncing ${HERE} -> ${HOST}:${REMOTE}"
  ${SSH} "mkdir -p ${REMOTE}"
  # `tar | tar` and not scp: the lane is a directory of small files including the probe tables, and
  # the sibling lane hit a wall copying a *quoted* path (`lab/php-128988/deploy.sh` records it as the
  # short-name/ quoting wall). One pipe, no globbing, no quoting to get wrong.
  tar -C "${HERE}" -cf - . | ${SSHPIPE} "rm -rf ${REMOTE} && mkdir -p ${REMOTE} && tar -xf - -C ${REMOTE}"

  while IFS=$'\t' read -r role upstream local _container _port; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    echo "[deploy] building ${local} (FROM ${upstream}, one build arg changed)"
    ${SSH} "sudo -n podman build --build-arg PHP_FLAVOR=${upstream#docker.io/library/php:} \
              -t ${local} ${REMOTE} 2>&1 | tail -2"
  done <<< "${ARM_TABLE}"
}

start() {
  while IFS=$'\t' read -r role _upstream local container port; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    echo "[deploy] ${container} <- ${local} on :${port}"
    # `podman rm -f` first: the lane is rebuilt in place during a session and a name conflict exits
    # 125 with "port is already allocated", which reads like a broken script and is not.
    ${SSH} "sudo -n podman rm -f ${container} >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ${container} -p ${port}:80 ${local} >/dev/null"
    # The wait loop is the wall lab/apps/php.md calls "podman restart timing": a curl issued
    # immediately after a start gets connection refused and looks like a dead victim. The PHP images
    # need longer than an Apache image - `php -S` binds only after the interpreter boots - so this
    # waits 15 tries and then prints the container's own log instead of hanging silently.
    ready=""
    for _ in $(seq 1 15); do
      if ${SSH} "curl -fsS -o /dev/null --max-time 5 http://127.0.0.1:${port}/index.php"; then
        ready=yes; break
      fi
      sleep 1
    done
    if [ -z "${ready}" ]; then
      echo "[deploy] ${container} did not answer on :${port}; last log lines:" >&2
      ${SSH} "sudo -n podman logs --tail 15 ${container} 2>&1" >&2 || true
      exit 1
    fi
    # The attestation the manifest quotes, printed from the container that answered rather than from
    # a document: version, SAPI and thread safety in three headers.
    ${SSH} "curl -fsS --max-time 5 http://127.0.0.1:${port}/index.php" \
      | grep -E '^(HTTP/|X-Lab-(PHP|Zts|Locale|App))|zts:|locale_applied:|X-Powered-By' \
      | head -6 | sed "s/^/[${container}] /" || true
  done <<< "${ARM_TABLE}"
}

case "${1:-all}" in
  --build-only) build ;;
  --start-only) start ;;
  all) build && start ;;
  *) echo "usage: deploy.sh [--build-only|--start-only]   (ARMS=vuln,nts to restrict the arms)" >&2
     exit 2 ;;
esac
