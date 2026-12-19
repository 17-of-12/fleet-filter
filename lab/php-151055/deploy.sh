#!/usr/bin/env bash
#
# CVE-2026-151055 - build and start the victim arms on ff-apache02 and print what each answers,
# which is the artefact lab/exploits/CVE-2026-151055/manifest.json quotes.
#
#   ./deploy.sh                  # sync the lane, build every arm in arms.tsv, (re)start, print
#   ./deploy.sh --build-only
#   ./deploy.sh --start-only
#   ARMS=vuln ./deploy.sh        # one arm (an A/B sometimes needs one rebuilt)
#
# arms.tsv is the only place a port exists (lab/fpm-150387's correction 1: two copies of a table,
# one of them older): deploy.sh, gen_store_entry.py, poc.py and gw-ab.py all read it.
#
# `|` separates the fields, not `:` - lab/apps/php.md: "deploy.sh that splits a container spec on
# `:` cannot parse a qualified image name."
#
# Everything else fussy in here is a wall this project already paid for, and each comment names it:
#   * `ssh -n`      - without -n, ssh consumes the rest of the loop's stdin and the loop runs one
#                     iteration with exit 0 (lab/php-150185/deploy.sh:31). Every ssh here that is
#                     not feeding a pipe carries -n.
#   * `tar -c | ssh tar -x` - not scp (lab/php-128988's quoting wall). Note the *pipe* needs the
#                     plain ssh: `ssh -n` redirects stdin from /dev/null (measured on 2026-12-18).
#   * `podman rm -f` - rebuilding in place otherwise exits 125 with "port is already allocated".
#   * readiness      - "any HTTP status line came back", not "curl exited 0": a vulnerable arm
#                     answers the PoC rows with a body it never finishes (lab/php-150630's curl
#                     (18) wall); the readiness probe uses /index.php, which never crashes.
#   * printing       - the answer and the image come from podman/curl, not from this script's
#                     summary (lab/apps/php.md: "quote the artefact, not the summary").
#   * build time     - `docker-php-ext-install soap` compiles ext/soap from the image's php-src
#                     (the official image has no SOAP); the build logs to /tmp/soap-build.log
#                     inside the image and the Containerfile tails it on failure. Expect minutes.
set -euo pipefail

HOST="${FF_PHP_HOST:-10.20.0.226}"                       # ff-apache02, by address (the name does not resolve here)
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REMOTE="${REMOTE_DIR:-/tmp/lane-151055}"
ARMS="${ARMS:-all}"

# Drop the commented header, keep the column-name row out by name (lab/php-150185's loop that ran
# N times and did nothing N-1 times), then keep the rows.
ARM_TABLE="$(grep -v '^#' "${HERE}/arms.tsv" | tail -n +2)"

build() {
  echo "[deploy] syncing ${HERE} -> ${HOST}:${REMOTE}"
  tar -C "${HERE}" -cf - . | ${SSHPIPE} "rm -rf ${REMOTE} && mkdir -p ${REMOTE} && tar -xf - -C ${REMOTE}"

  while IFS='|' read -r role version upstream local container port _note; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    echo "[deploy] building ${local} (FROM ${upstream})"
    # The build's OWN exit status, not the tail's: `ssh "podman build ... | tail -5"` takes the
    # remote shell's pipeline status, which is `tail`'s, so a failed podman build exits 0 and the
    # loop sails past the dead arm (measured 2026-12-18: both arms' builds printed `+ exit 1` and
    # the script went on). The remote side captures rc and re-raises it after showing the log.
    ${SSH} "sudo -n sh -c 'podman build --build-arg PHP_VERSION=${version} -t ${local} ${REMOTE} > /tmp/podman-build-${role}.log 2>&1; rc=\$?; tail -8 /tmp/podman-build-${role}.log; exit \$rc'"
    # The built image's own size, because a build whose output was `tail -5`'d away still exits 0
    # and the next reader has nothing to sanity-check (lab/apps/php.md: "quote the artefact").
    ${SSH} "sudo -n podman images --format '{{.Repository}}:{{.Tag}} {{.Size}}' ${local}" | sed 's/^/[build] /'
  done <<< "${ARM_TABLE}"
}

start() {
  while IFS='|' read -r role _version _upstream local container port _note; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    echo "[deploy] ${container} <- ${local} on :${port}"
    ${SSH} "sudo -n podman rm -f ${container} >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ${container} -p ${port}:80 ${local} >/dev/null"
    answer=""
    ready=""
    for _ in $(seq 1 25); do
      answer=$(${SSH} "curl -sS -D - -o /dev/null -m 8 -w '\n[curl %{http_code} bytes=%{size_download} time=%{time_total}s]\n' \
                        http://127.0.0.1:${port}/index.php 2>&1" || true)
      printf '%s' "${answer}" | grep -qE '^HTTP/[0-9.]+ [0-9]{3}' && { ready=yes; break; }
      sleep 1
    done
    if [ -z "${ready}" ]; then
      echo "[deploy] ${container} never answered on :${port}; last log lines:" >&2
      ${SSH} "sudo -n podman logs --tail 20 ${container} 2>&1" >&2 || true
      exit 1
    fi
    ${SSH} "sudo -n podman inspect -f '{{.Config.Image}}' ${container}" | sed "s/^/[${container}] /" || true
    printf '%s\n' "${answer}" | sed "s/^/[${container}] /" | head -16
    # The app's own log line for that request: the file the manifest quotes exists and is writable,
    # proven before poc.py runs rather than discovered as a missing artefact after it.
    ${SSH} "sudo -n podman exec ${container} tail -1 /var/log/lab/app.jsonl" | sed "s/^/[${container}] /" || true
  done <<< "${ARM_TABLE}"
}

case "${1:-all}" in
  --build-only) build ;;
  --start-only) start ;;
  all) build && start ;;
  *) echo "usage: deploy.sh [--build-only|--start-only]   (ARMS=vuln to restrict the arms)" >&2
     exit 2 ;;
esac
