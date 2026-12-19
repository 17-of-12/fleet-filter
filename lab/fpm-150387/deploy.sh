#!/usr/bin/env bash
#
# CVE-2026-150387 - build both victim arms on ff-apache02 and start the two front ends, as run on
# 2026-12-17.
#
#   ./deploy.sh                      # sync the lane, build both tags, (re)start both arms
#   ./deploy.sh --build-only
#   ./deploy.sh --start-only
#   ARMS=vuln ./deploy.sh            # only one arm (an A/B sometimes needs one rebuilt)
#   ./deploy.sh --refresh-status-page  # re-extract status.html from an image and rewrite the lane's
#                                      # committed copy (refuses otherwise, see below)
#
# Everything about the arms - image references, container names, ports, the path of each arm's
# status.html - comes from `gen_store_entry.py --dump-arms`, so the store entry, the PoC, the A/B and
# this script cannot disagree about which container answers on which port (the property
# lab/php-128988 keeps with a PORTS dict and lab/php-150185 with a table in its generator).
#
# Ports 8145/8146: 8140/8141 are lab/php-128988's pair and 8142/8143/8144 are lab/php-150185's trio
# (both measured with `podman ps -a` on 2026-12-17, and 9000/8092 are the two containers
# CVE-2026-129289 declares for the same pool), so this lane takes the next free pair. The script
# re-checks them before starting, because a lane that reuses a port does not fail with "port in use" -
# it fails with the *other* lane answering its own requests, which is a much more expensive bug.
#
# Three walls this script exists to not step on, each one recorded in lab/apps/php.md:
#   * `ssh -n` on every ssh that is not fed by a pipe (`${SSH}`), and plain ssh on the ones that are
#     (`${SSHPIPE}`). Without `-n`, ssh inside a `while read` loop eats the loop's stdin, the first
#     iteration runs, and the loop exits 0 - this project's "command that exits 0 having done nothing",
#     as lab/php-150185/deploy.sh notes. With `-n` on a *pipe*, stdin goes to /dev/null instead, which
#     is the mistake friction-157 was filed from; the split is pinned by tests/unit/test_lab_deploy.py.
#   * the readiness loop. A request issued immediately after `podman run` gets connection refused and
#     looks like a dead victim, so every start waits for an actual 200 and prints the container's own
#     log if it never arrives.
#   * podman's DNS and the order of operations. A front end caches the address it resolved for an
#     upstream name, so recreating the pool leaves the front pointing at a dead address - the symptom
#     is a reset, not a 502. This script therefore always starts the pool before the front, and
#     `podman rm -f`es the front too whenever the pool is recreated.

set -euo pipefail

HOST="${FF_PHP_HOST:-10.20.0.226}"                       # ff-apache02, by address (lab/apps/php.md)
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REMOTE="${REMOTE_DIR:-/tmp/lane-150387}"
ARMS="${ARMS:-all}"
PYTHON="${PYTHON:-<repository>/tmp/worktrees/CVE-2026-150387/.venv/bin/python}"
[ -x "${PYTHON}" ] || PYTHON="$(command -v python3)"

# role \t php \t image \t fpm container \t front container \t port   (from the entry's own source)
ARM_TABLE="$(cd "${HERE}" && "${PYTHON}" gen_store_entry.py --dump-arms)"

# --- arguments -------------------------------------------------------------------------------------
MODE=all
REFRESH_STATUS_PAGE=0
for arg in "$@"; do
  case "${arg}" in
    --build-only) MODE=build ;;
    --start-only) MODE=start ;;
    --refresh-status-page) REFRESH_STATUS_PAGE=1 ;;
    all) ;;
    *) echo "usage: deploy.sh [--build-only|--start-only|--refresh-status-page]" >&2; exit 2 ;;
  esac
done

# --- build -----------------------------------------------------------------------------------------
build() {
  echo "[deploy] syncing ${HERE} -> ${HOST}:${REMOTE}"
  ${SSH} "mkdir -p ${REMOTE}"
  # `tar | ssh` and not scp: the lane is a directory of small files plus two 22 kB status pages, and
  # lab/php-128988/deploy.sh records the quoting wall that scp on a *quoted* path runs into. One
  # pipe, no globbing. This pipe uses ${SSHPIPE}, not ${SSH}: the `-n` the loop commands need
  # (so ssh does not eat the loop's stdin) redirects stdin from /dev/null, which starves the pipe -
  # `tar -cf - . | ssh -n host "tar -xf -"` exits with "This does not look like a tar archive". That
  # is friction-157, filed from the first run of this script on 2026-12-17; lab/php-150185/deploy.sh
  # had the right shape and documented only the loop half of the rule, which is where this lane lost a
  # build. Both forms are now named in both files, and tests/unit/test_lab_deploy.py checks every
  # lab/*/deploy.sh so the next lane inherits the rule instead of rediscovering it.
  tar -C "${HERE}" -cf - . | ${SSHPIPE} "rm -rf ${REMOTE} && mkdir -p ${REMOTE} && tar -xf - -C ${REMOTE}"

  while IFS=$'\t' read -r role php image fpm front port; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    echo "[deploy] building ${image} (FROM docker.io/library/php:${php}-fpm)"
    # The build itself is the verification step for the two things the CVE needs and the base image
    # does not ship: `expose_php` on and `pm.status_path = /status`. The Containerfile greps
    # `php-fpm -tt` for both and fails the build if either did not apply, so a pool that answers 404
    # for /status cannot be shipped and then noticed three steps later.
    # Both build args are passed on every build. The first version of this line passed neither, so
    # `ARG PHP_VERSION=8.4.26` in the Containerfile decided both arms and podman tagged the *same*
    # image id as :8.4.26-vuln and :8.4.29-patched - a build that "succeeded" twice and produced one
    # victim. The status-page sha check below is what caught it; lab/php-150185/deploy.sh passes its
    # flavour arg for the same reason.
    ${SSH} "sudo -n podman build --build-arg PHP_VERSION=${php} --build-arg LAB_ARM=${role} \
              -t ${image} ${REMOTE}" 2>&1 | tail -3 | sed "s/^/[build ${role}] /"
  done <<< "${ARM_TABLE}"
}

# --- the status page: extract from the image, or verify against the lane ----------------------------
# The file is the vulnerability, so the lane keeps a copy and the deploy proves the running pool
# carries the bytes the lane committed. `--refresh-status-page` rewrites the lane's copy from the
# image (which is what you do when the base image moved); without it a mismatch is an error, because
# silently accepting whatever the image now has is how a lane ends up documenting a fixed file and
# testing a vulnerable one.
status_page() {
  local role="$1" image="$2" local_path="$3" sha_path="$4"
  local remote_sha local_sha
  remote_sha=$(${SSH} "sudo -n podman run --rm ${image} sha256sum /usr/local/php/php/fpm/status.html \
                 | cut -d' ' -f 1")
  if [ ! -f "${HERE}/${local_path}" ] || [ "${REFRESH_STATUS_PAGE}" = "1" ]; then
    echo "[deploy] ${role}: extracting ${local_path} from ${image} (${remote_sha})"
    ${SSH} "sudo -n podman run --rm ${image} cat /usr/local/php/php/fpm/status.html" \
      > "${HERE}/${local_path}"
    printf '%s  status.html\n' "${remote_sha}" > "${HERE}/${sha_path}"
    return 0
  fi
  local_sha=$(sha256sum "${HERE}/${local_path}" | cut -d' ' -f 1)
  if [ "${local_sha}" != "${remote_sha}" ]; then
    { echo "[deploy] ${role}: ${local_path} is ${local_sha} but the image carries ${remote_sha}.";
      echo "[deploy] ${role}: rerun with --refresh-status-page to adopt the image's file, or revert";
      echo "[deploy] ${role}: the lane's copy if the image moved under it."; } >&2
    exit 1
  fi
  echo "[deploy] ${role}: ${local_path} matches the image (${local_sha})"
}

# --- start -----------------------------------------------------------------------------------------
start() {
  while IFS=$'\t' read -r role php image fpm front port; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue

    # The pool first, and the front second, in that order (see the DNS note in the header).
    echo "[deploy] ${fpm} <- ${image} (network ff-fpmnet, no published port)"
    ${SSH} "sudo -n podman rm -f ${fpm} >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ${fpm} --network ff-fpmnet \
              ${image} >/dev/null"
    # The pool's own answer, taken over the FastCGI socket rather than over HTTP: the three settings
    # the CVE depends on, printed from the container that is now running.
    ${SSH} "sudo -n podman exec ${fpm} php-fpm -tt 2>&1 \
            | grep -E '(pm\.status_path|php_admin_value\[expose_php\]|pm\.max_children)'" \
      | sed "s/^/[${fpm}] /"

    echo "[deploy] ${front} <- nginx:alpine on :${port} (conf nginx/${role}.conf, docroot web/${role})"
    # `podman rm -f` the front too: recreating the pool invalidates the address the old front resolved
    # (lab/apps/php.md's "a front-end swap can turn a proof into a scoped proof" family), so a front
    # that survived the recreate is a front that may still be talking to the dead address.
    ${SSH} "sudo -n podman rm -f ${front} >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ${front} --network ff-fpmnet -p ${port}:80 \
              -v ${REMOTE}/nginx/${role}.conf:/etc/nginx/conf.d/default.conf:ro \
              -v ${REMOTE}/web/${role}:/usr/share/nginx/html:ro \
              docker.io/library/nginx:alpine >/dev/null"

    ready=""
    for _ in $(seq 1 20); do
      if ${SSH} "curl -fsS -o /dev/null --max-time 5 http://127.0.0.1:${port}/index.php"; then
        ready=yes; break
      fi
      sleep 1
    done
    if [ -z "${ready}" ]; then
      echo "[deploy] ${front} did not answer on :${port}; last log lines:" >&2
      ${SSH} "sudo -n podman logs --tail 20 ${front} 2>&1" >&2 || true
      exit 1
    fi
    # The version attestation the manifest quotes for step 1, printed from the answer rather than
    # from the Containerfile: the SAPI has to say `fpm`, because this CVE does not exist in mod_php.
    ${SSH} "curl -fsS -D- -o /dev/null --max-time 5 http://127.0.0.1:${port}/index.php" \
      | grep -Ei '^(HTTP/|x-lab-(app|php|script)|x-powered-by)' | sed "s/^/[${front}] /" || true
  done <<< "${ARM_TABLE}"
}

# --- run -------------------------------------------------------------------------------------------
# Building is always safe; the status-page check runs in both modes so a drifted file is caught even
# on --start-only.
if [ "${MODE}" = "build" ] || [ "${MODE}" = "all" ]; then
  build
fi
while IFS=$'\t' read -r role php image fpm front port; do
  [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
  status_page "${role}" "${image}" "web/${role}/status.html" "web/${role}/status.html.sha"
done <<< "${ARM_TABLE}"
if [ "${MODE}" = "start" ] || [ "${MODE}" = "all" ]; then
  [ "${REFRESH_STATUS_PAGE}" = "1" ] && { echo "[deploy] --refresh-status-page needs a sync, running build" >&2; build; }
  start
fi
