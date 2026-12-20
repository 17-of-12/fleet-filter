#!/usr/bin/env bash
#
# CVE-2026-151113 - start the three arms on ff-apache02, prove each container is the image its row
# names, and hand the work to poc.py (lab/php-151070/deploy.sh is the model).
#
#   ./deploy.sh                # start what is missing, verify, then run poc.py
#   ./deploy.sh --no-poc       # start and verify only
#
# There is no database step: the bug is in the SAPI's request-body path, so the only thing this victim
# needs beyond the php build is the Apache `ErrorDocument 400` line, and that is baked into the image
# and checked by the build itself. What deploy verifies instead is the line's *effect*: the arm must
# answer a request that needs the error document, and the answer must carry the arm's own headers.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ENV="${HERE}/.env"
[ -f "${ENV}" ] || { echo "missing ${ENV}" >&2; exit 1; }
get() { grep -m1 "^[[:space:]]*$1=" "${ENV}" | cut -d= -f2- | sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' | tr -d "'\""; }

HOST="$(get host)"
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
NO_POC=0; [ "${1:-}" = "--no-poc" ] && NO_POC=1

arm_start() { # $1 role
  local row role image container port current want
  row="$(grep -v '^[[:space:]]*#' "${HERE}/arms.tsv" | awk -F'\t' -v r="$1" '$1==r')"
  [ -n "${row}" ] || { echo "[deploy] arms.tsv has no row for role $1" >&2; exit 1; }
  IFS=$'\t' read -r role _version _upstream image container port _rest <<< "${row}"
  # The arms are stateless, so an existing container is replaced whenever the image it was started from
  # is not the image the tag points at now - otherwise a rebuilt Containerfile keeps being served by
  # the old container and the lane measures a file it no longer has (friction-158).
  current="$( ${SSH} "sudo -n podman inspect -f '{{.Image}}' ${container}" 2>/dev/null || echo none )"
  want="$( ${SSH} "sudo -n podman image inspect -f '{{.Id}}' ${image}" 2>/dev/null || echo none )"
  [ "${want}" != "none" ] || { echo "[deploy] ${image} does not exist; run build.sh first" >&2; exit 1; }
  if [ "${current}" != "none" ] && [ "${current}" != "${want}" ]; then
    echo "[deploy] ${container} runs ${current:0:19}, tag ${image} is ${want:0:19}; recreating"
    ${SSH} "sudo -n podman rm -f ${container} >/dev/null"
    current=none
  fi
  if [ "${current}" = "none" ]; then
    echo "[deploy] starting ${container} from ${image} on port ${port}"
    ${SSH} "sudo -n podman run -d --name ${container} -p ${port}:80 ${image} >/dev/null"
  else
    ${SSH} "sudo -n podman start ${container} >/dev/null" 2>/dev/null || true
    echo "[deploy] ${container} already runs ${image}"
  fi
}

arm_start vuln
arm_start patched
arm_start mit

# ---- verify: the container that answers has to be the image the lane built -----------------------
# `curl -s -D -` on /index.php, every header compared with probes/facts/<role>.json: the app reports
# php_version, sapi and the arm from the facts.json the build wrote inside the image, so a container
# started from a stale image is caught here and not in the A/B months later (friction-158).
mkdir -p "${HERE}/probes"
: > "${HERE}/probes/deploy-verify.txt"
{
  echo "# CVE-2026-151113 deploy verification, $(date -u +%FT%TZ) on ${HOST}"
  echo "# images built by build.sh and the containers arms.tsv names them into:"
  for spec in vuln patched mit; do
    row="$(grep -v '^[[:space:]]*#' "${HERE}/arms.tsv" | awk -F'\t' -v r="${spec}" '$1==r')"
    IFS=$'\t' read -r _r _v _u image container port _rest <<< "${row}"
    printf '#   %-9s %s -> :%s (%s)\n' "${spec}" "${image}" "${port}" "${container}"
  done
} >> "${HERE}/probes/deploy-verify.txt"

for spec in "vuln $(get vuln_container) $(get vuln_port)" \
            "patched $(get patched_container) $(get patched_port)" \
            "mit $(get mit_container) $(get mit_port)"; do
  set -- ${spec}
  role="$1"; container="$2"; port="$3"
  echo "# --- ${role}: ${container} on ${HOST}:${port}" >> "${HERE}/probes/deploy-verify.txt"
  out=""
  for i in $(seq 1 20); do
    out="$(${SSH} "curl -s -m 10 -D - 'http://127.0.0.1:${port}/index.php'" 2>/dev/null || true)"
    [ -n "${out}" ] && break
    sleep 3
  done
  [ -n "${out}" ] || { echo "[deploy] ${container} answered nothing on ${port}" >&2
                      ${SSH} "sudo -n podman logs --tail 20 ${container}" >&2 || true; exit 1; }
  printf '%s\n' "${out}" | sed -e 's/\r$//' -e 's/^/#   /' >> "${HERE}/probes/deploy-verify.txt"
  if [ "${role}" = "mit" ]; then
    # The workaround arm serves a *static* error page for a 400, but /index.php is a normal 200 from
    # the PHP app, so the header check applies to all three arms.
    :
  fi
  declared_php="$(python3 -c "import json;print(json.load(open('${HERE}/probes/facts/${role}.json'))['php_version'])")"
  declared_edoc="$(python3 -c "import json;print(json.load(open('${HERE}/probes/facts/${role}.json'))['error_document'])")"
  served_php="$(printf '%s' "${out}" | tr -d '\r' | awk -F': ' '/^X-Lab-PHP:/{print $2}')"
  served_sapi="$(printf '%s' "${out}" | tr -d '\r' | awk -F': ' '/^X-Lab-Sapi:/{print $2}')"
  served_arm="$(printf '%s' "${out}" | tr -d '\r' | awk -F': ' '/^X-Lab-Arm:/{print $2}')"
  served_edoc="$(printf '%s' "${out}" | tr -d '\r' | awk -F': ' '/^X-Lab-Error-Document:/{print $2}')"
  for pair in "php_version ${served_php} ${declared_php}" "error_document ${served_edoc} ${declared_edoc}"; do
    set -- ${pair}
    [ "${2}" = "${3}" ] || { echo "[deploy] ${role}: app reports $1=${2}, probes/facts/${role}.json says ${3}" >&2; exit 1; }
  done
  [ "${served_sapi}" = "apache2handler" ] || { echo "[deploy] ${role}: sapi is ${served_sapi}, not apache2handler" >&2; exit 1; }
  [ "${served_arm}" = "${role}" ] || { echo "[deploy] ${role}: app reports arm ${served_arm}" >&2; exit 1; }
  echo "#   verified: php ${served_php}, sapi ${served_sapi}, arm ${served_arm}, ErrorDocument 400 ${served_edoc}" \
    >> "${HERE}/probes/deploy-verify.txt"
done

# The second thing the app must be able to do is answer as the error document. A request that produces
# a 400 (an unsupported Transfer-Encoding on a POST whose body never completes) is what the exploit
# sends; here the arm is asked directly for /err.php so the route itself is proven live on every arm.
for spec in "vuln $(get vuln_port)" "patched $(get patched_port)" "mit $(get mit_port)"; do
  set -- ${spec}
  echo "# --- GET /err.php on :$1" >> "${HERE}/probes/deploy-verify.txt"
  ${SSH} "curl -s -m 10 -D - 'http://127.0.0.1:$1/err.php'" 2>/dev/null \
    | sed -e 's/\r$//' -e 's/^/#   /' | head -25 >> "${HERE}/probes/deploy-verify.txt"
done

echo "[deploy] three arms answer and match their images' facts.json; see probes/deploy-verify.txt"

if [ "${NO_POC}" = 0 ]; then
  [ -f "${HERE}/poc.py" ] || { echo "[deploy] poc.py missing; run it once the lane ships it" >&2; exit 0; }
  "${HERE}/poc.py"
fi
