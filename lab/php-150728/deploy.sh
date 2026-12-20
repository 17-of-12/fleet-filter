#!/usr/bin/env bash
#
# CVE-2026-150728 - build and start the victim arms on ff-apache02 and print what each one answers,
# which is the artefact lab/exploits/CVE-2026-150728/manifest.json quotes.
#
#   ./deploy.sh                  # sync the lane, build every arm in arms.tsv, (re)start, print
#   ./deploy.sh --build-only
#   ./deploy.sh --start-only
#   ARMS=vuln ./deploy.sh        # one arm (an A/B sometimes needs one rebuilt)
#
# The rows come from arms.tsv and from nowhere else: lab/php-150728/gen_store_entry.py renders the
# store entry and the manifest's victim list from the same file, so a port cannot be started without
# being declared (lab/fpm-150387's correction: two copies of a table, one of them older).
#
# Everything fussy in here is a wall this project already paid for; the comments name which:
#   * `ssh -n`            - without -n, ssh consumes the rest of the loop's stdin and the loop runs
#                           one iteration with exit 0 (lab/php-150185/deploy.sh:31, "a command that
#                           exits 0 having done nothing"). Every ssh here that is not fed by a pipe
#                           is `${SSH}`.
#   * `tar | tar`         - not scp: one pipe, no globbing, no quoting to get wrong
#                           (lab/php-128988/deploy.sh records the quoting wall). The pipe's ssh is
#                           `${SSHPIPE}`, the same command without the `-n`: `-n` is "read stdin from
#                           /dev/null", so piping a tarball through `${SSH}` ships nothing
#                           (friction-157, lab/fpm-150387/deploy.sh:73).
#   * `podman rm -f`      - rebuilding in place otherwise exits 125 with "port is already allocated",
#                           which reads like a broken script and is not.
#   * the readiness loop  - "any HTTP status line came back" rather than "curl exited 0"; Apache in
#                           this image needs longer than the CLI does, and lab/apps/php.md's
#                           "podman restart timing" wall is exactly this (lab/php-150630's variant:
#                           its vulnerable arm dies mid-response, so even a 200-sized check lies).
#   * printing the answer - the response is shown from the container that answered, and the image name
#                           is read back out of podman (lab/apps/php.md: "quote the artefact, not the
#                           summary").
set -euo pipefail

HOST="${FF_PHP_HOST:-10.20.0.226}"                       # ff-apache02, by address (the name does not resolve here)
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REMOTE="${REMOTE_DIR:-/tmp/lane-150728}"
ARMS="${ARMS:-all}"

# `grep -v '^#'` then `tail -n +2`: the file opens with a commented header block, and reading the
# comments as rows is the class of bug lab/php-150185 records (the loop runs N times and N-2 of the
# iterations do nothing visible). Dropping the first *uncommented* line by name is what lab/php-150630
# settled on, and this is the same table shape so the same rule applies.
ARM_TABLE="$(grep -v '^#' "${HERE}/arms.tsv" | tail -n +2)"

build() {
  echo "[deploy] syncing ${HERE} -> ${HOST}:${REMOTE}"
  ${SSH} "mkdir -p ${REMOTE}"
  tar -C "${HERE}" -cf - . | ${SSHPIPE} \
    "rm -rf ${REMOTE} && mkdir -p ${REMOTE} && tar -xf - -C ${REMOTE}"

  while IFS=$'\t' read -r role version upstream local _container _port lab_ini; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    # Two build args and nothing else: the version the FROM line resolves to, and which of the two
    # lab inis is copied. Two rows of arms.tsv differ by the ini alone, and that is the point.
    echo "[deploy] building ${local} (FROM ${upstream}, ini ${lab_ini})"
    ${SSH} "sudo -n podman build --build-arg PHP_VERSION=${version} --build-arg LAB_INI=${lab_ini} \
              -t ${local} ${REMOTE} 2>&1 | tail -4"
  done <<< "${ARM_TABLE}"
}

start() {
  while IFS=$'\t' read -r role _version _upstream local container port _lab_ini; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    echo "[deploy] ${container} <- ${local} on :${port}"
    ${SSH} "sudo -n podman rm -f ${container} >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ${container} -p ${port}:80 ${local} >/dev/null"
    answer=""
    ready=""
    for _ in $(seq 1 20); do
      answer=$(${SSH} "curl -sS -D - -o /dev/null -m 8 -w '\n[curl %{http_code} bytes=%{size_download}]\n' \
                        http://127.0.0.1:${port}/index.php 2>&1" || true)
      printf '%s' "${answer}" | grep -qE '^HTTP/[0-9.]+ [0-9]{3}' && { ready=yes; break; }
      sleep 1
    done
    if [ -z "${ready}" ]; then
      echo "[deploy] ${container} never answered on :${port}; last log lines:" >&2
      ${SSH} "sudo -n podman logs --tail 20 ${container} 2>&1" >&2 || true
      exit 1
    fi
    # The attestation, from the container that answered: the image podman is actually running, the
    # PHP version the SAPI reports (the X-Lab-Php header, which the Containerfile also pins against the
    # build arg), and the headers of the readiness request.
    ${SSH} "sudo -n podman inspect -f '{{.Config.Image}}' ${container}" | sed "s/^/[${container}] /" || true
    printf '%s\n' "${answer}" | sed "s/^/[${container}] /" | head -12
  done <<< "${ARM_TABLE}"
}

case "${1:-all}" in
  --build-only) build ;;
  --start-only) start ;;
  all) build && start ;;
  *) echo "usage: deploy.sh [--build-only|--start-only]   (ARMS=vuln to restrict the arms)" >&2
     exit 2 ;;
esac
