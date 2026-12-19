#!/usr/bin/env bash
#
# CVE-2026-150630 - build and start the victim arms on ff-apache02 and print what each one answers,
# which is the artefact the manifest quotes.
#
#   ./deploy.sh                 # sync the lane, build every arm in arms.tsv, (re)start them, print
#                               # each one's answer
#   ./deploy.sh --build-only
#   ./deploy.sh --start-only
#   ARMS=vuln ./deploy.sh       # one arm (an A/B sometimes needs one rebuilt)
#
# The rows come from arms.tsv, not from a list written here, because lab/php-150630/gen_store_entry.py
# generates the store entry from the same rows (the two lanes' existing answers to "two copies of the
# port table disagree" - see the comment in arms.tsv).
#
# Everything in this script that looks fussy is a wall this project already paid for:
#   * `ssh -n`           - without -n, ssh eats the rest of the loop's stdin and the loop runs one
#                          iteration with exit 0 (lab/php-150185/deploy.sh:31, "a command that exits 0
#                          having done nothing"). Every ssh here that is not fed by a pipe is `${SSH}`.
#   * `tar | tar`        - not scp: one pipe, no globbing, no quoting to get wrong
#                          (lab/php-128988/deploy.sh records the quoting wall). The pipe's ssh is
#                          `${SSHPIPE}`, the same command without the `-n`: `-n` is "read stdin from
#                          /dev/null", so piping a tarball through `${SSH}` ships nothing
#                          (friction-157, lab/fpm-150387/deploy.sh:73).
#   * `podman rm -f`     - rebuilding in place otherwise exits 125 with "port is already allocated",
#                          which reads like a broken script and is not.
#   * the readiness loop  - a curl issued immediately after a start gets connection refused and looks
#                          like a dead victim (lab/apps/php.md "podman restart timing"); Apache needs
#                          longer to answer than `php -S` does, so this waits and then prints the
#                          container's own log instead of hanging.
#   * printing the answer - the container's response is shown from the container that answered, not
#                          from a document (lab/apps/php.md: "quote the artefact, not the summary").
set -euo pipefail

HOST="${FF_PHP_HOST:-10.20.0.226}"                     # ff-apache02, by address (lab/apps/php.md:
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"   # "the name does not resolve here")
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REMOTE="${REMOTE_DIR:-/tmp/lane-150630}"
ARMS="${ARMS:-all}"

# role \t version \t upstream \t local \t container \t port \t lab_ini   (the file both this script
# and the generator read; the header line is dropped)
# `grep -v '^#'` and not `awk NR>1`: arms.tsv opens with a commented header block, and reading the
# comments as rows is the same class of bug as the one lab/php-150185 records for ssh stdin - the loop
# runs N times and N-2 of them do nothing visible.
ARM_TABLE="$(grep -v '^#' "${HERE}/arms.tsv" | tail -n +2)"

build() {
  echo "[deploy] syncing ${HERE} -> ${HOST}:${REMOTE}"
  ${SSH} "mkdir -p ${REMOTE}"
  tar -C "${HERE}" -cf - . | ${SSHPIPE} \
    "rm -rf ${REMOTE} && mkdir -p ${REMOTE} && tar -xf - -C ${REMOTE}"

  while IFS=$'\t' read -r role version upstream local _container _port lab_ini; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    # Two build args and nothing else: the version (which upstream tag the FROM line resolves to) and
    # the ini file. Two rows of arms.tsv differ by the ini alone, which is the point of the table.
    echo "[deploy] building ${local} (FROM ${upstream}, ini ${lab_ini})"
    ${SSH} "sudo -n podman build --build-arg PHP_VERSION=${version} --build-arg LAB_INI=${lab_ini} \
              -t ${local} ${REMOTE} 2>&1 | tail -3"
  done <<< "${ARM_TABLE}"
}

start() {
  while IFS=$'\t' read -r role _version _upstream local container port _lab_ini; do
    [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
    echo "[deploy] ${container} <- ${local} on :${port}"
    ${SSH} "sudo -n podman rm -f ${container} >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ${container} -p ${port}:80 ${local} >/dev/null"
    # Readiness is "any HTTP status line came back", not "curl exited 0", and the difference is this
    # CVE. The vulnerable arm answers a request by dying in the engine: curl prints `200 0` and exits
    # 18 (`transfer closed with outstanding read data remaining`) because the worker is killed
    # mid-response. A `-f`/exit-status check waits 20 seconds and then declares a victim that *is*
    # answering to be dead - the same family of wall as lab/apps/php.md's "podman restart timing", and
    # the reason 129496's evidence is a pid change rather than a body. `|| true` keeps `set -e` from
    # ending the loop on that arm, and `2>&1` captures curl's own error line, which on this lane is
    # part of the measurement.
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
    # The attestation: the image read back out of podman, then the response headers and curl's own
    # verdict, both from the container that answered (lab/apps/php.md: "quote the artefact, not the
    # summary").
    ${SSH} "sudo -n podman inspect -f '{{.Config.Image}}' ${container}" \
      | sed "s/^/[${container}] /" || true
    printf '%s\n' "${answer}" | sed "s/^/[${container}] /" | head -9
  done <<< "${ARM_TABLE}"
}

case "${1:-all}" in
  --build-only) build ;;
  --start-only) start ;;
  all) build && start ;;
  *) echo "usage: deploy.sh [--build-only|--start-only]   (ARMS=vuln to restrict the arms)" >&2
     exit 2 ;;
esac
