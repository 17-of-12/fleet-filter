#!/usr/bin/env bash
#
# CVE-2026-151070 - start the database and the two php arms on ff-apache02, prove each container is the
# image it claims to be, and hand the work to poc.py.
#
#   ./deploy.sh                # start what is missing, verify, then run poc.py
#   ./deploy.sh --no-poc       # start and verify only
#
# Why the database is in this script at all: the bug is mysqlnd's escaping *of a gb18030 connection*,
# and mysqli_real_escape_string()/PDO::quote() only exist once there is a live connection to escape
# for. The reference states the server requirement in its README ("MySQL 8.4, MariaDB 10.10+ only for
# gb18030") and its login.php dies with `Cannot set charset 'gb18030'` on a server that does not offer
# the charset - so the deploy step queries the server for the charset and records the answer instead of
# trusting that an image named mysql:8.4 has it (lab/apps/php.md: record the preconditions the advisory
# assumes and the image does not ship).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ENV="${HERE}/.env"
[ -f "${ENV}" ] || { echo "missing ${ENV}" >&2; exit 1; }
get() { grep -m1 "^[[:space:]]*$1=" "${ENV}" | cut -d= -f2- | sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' | tr -d "'\""; }

HOST="$(get host)"
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
NET="$(get db_network)"
DB_IMAGE="$(get db_image)"
DB_CONTAINER="$(get db_container)"
DB_ROOT="$(get db_root_password)"
DB_NAME="$(get db_name)"
DB_ALIAS="$(get db_host_alias)"
V_CONTAINER="$(get vuln_container)"; V_PORT="$(get vuln_port)"
P_CONTAINER="$(get patched_container)"; P_PORT="$(get patched_port)"
SYNCED_REF="/tmp/lane-151070/ref/0xVyper-CVE-2026-151070-PoC/poc"
NO_POC=0; [ "${1:-}" = "--no-poc" ] && NO_POC=1

# ---- 1. the network and the database --------------------------------------------------------------
# Every podman call on this host is rootful (sudo -n podman), the network included: a network created
# in the user's own namespace is not visible to a rootful container, and the run dies with
# "unable to find network with name or ID ff-151070: network not found" - measured here, and the reason
# lab/php-150728/deploy.sh routes every podman command through sudo as well.
${SSH} "sudo -n podman network exists ${NET} 2>/dev/null || sudo -n podman network create ${NET} >/dev/null"

# `podman exists` is not a command on this host's podman (friction-174: it exits 125 with
# "unrecognized command `podman exists`", so a `if ! podman exists X` guard always takes the create
# branch and then dies with "the container name X is already in use"). Ask for the name in the
# container list instead, which is what every other lane here does.
if ! ${SSH} "sudo -n podman ps -a --format '{{.Names}}' | grep -qx ${DB_CONTAINER}"; then
  echo "[deploy] starting ${DB_CONTAINER} (${DB_IMAGE}); the init sql is the reference's own schema.sql"
  # -n is on the ssh above, and the run below needs no stdin either; the sql is mounted read-only from
  # the synced lane so the schema the reference measured is the schema the victim's db gets (friction:
  # a lane that writes its own schema silently diverges from the PoC it is supposed to reproduce).
  ${SSH} "sudo -n podman run -d --name ${DB_CONTAINER} \
      --network ${NET}:alias=${DB_ALIAS} \
      -e MYSQL_ROOT_PASSWORD=${DB_ROOT} -e MYSQL_DATABASE=${DB_NAME} \
      -v ${SYNCED_REF}/schema.sql:/docker-entrypoint-initdb.d/schema.sql:ro \
      ${DB_IMAGE} >/dev/null"
fi

echo "[deploy] waiting for mysqld to answer on ${DB_CONTAINER}"
for i in $(seq 1 60); do
  ${SSH} "sudo -n podman exec ${DB_CONTAINER} mysqladmin ping -uroot -p${DB_ROOT} --silent" >/dev/null 2>&1 && break
  [ "${i}" = 60 ] && { echo "[deploy] mysqld never answered" >&2; ${SSH} "sudo -n podman logs --tail 20 ${DB_CONTAINER}" >&2; exit 1; }
  sleep 3
done

# ---- 2. the two php arms, published on the ports arms.tsv gives them -------------------------------
# The image tag per role is read from arms.tsv, never from a literal, so the container that answers and
# the table that describes it cannot drift apart (lab/php-151070/build.sh:55 comment, friction-331).
arm_start() { # $1 role, $2 container, $3 port
  local row role image current
  row="$(grep -v '^[[:space:]]*#' "${HERE}/arms.tsv" | awk -F'\t' -v r="$1" '$1==r')"
  role="$(printf '%s' "${row}" | cut -f1)"; image="$(printf '%s' "${row}" | cut -f4)"
  [ -n "${image}" ] || { echo "[deploy] arms.tsv has no row for role $1" >&2; exit 1; }
  # The php arms are stateless, so an existing container is replaced whenever the image it was started
  # from is not the image the tag points at now - otherwise a rebuilt Containerfile or a fixed src/
  # would keep being served by the old container and the lane would measure a file it no longer has
  # (measured here: the first containers were started before the src/ fix, and only `podman rm -f`
  # made the running app match the repo). The database is NOT restarted this way: its data is the
  # reference's schema.sql and restarting a mysql container costs a minute of init for nothing.
  current="$( ${SSH} "sudo -n podman inspect -f '{{.Image}}' $2" 2>/dev/null || echo none )"
  want="$( ${SSH} "sudo -n podman image inspect -f '{{.Id}}' ${image}" 2>/dev/null || echo none )"
  if [ "${current}" != "none" ] && [ "${current}" != "${want}" ]; then
    echo "[deploy] $2 runs image ${current:0:19}, tag ${image} is ${want:0:19}; recreating"
    ${SSH} "sudo -n podman rm -f $2 >/dev/null"
    current=none
  fi
  if [ "${current}" = "none" ]; then
    echo "[deploy] starting $2 from ${image} on port $3"
    ${SSH} "sudo -n podman run -d --name $2 --network ${NET} -p $3:80 \
        -e DB_HOST=${DB_ALIAS} -e DB_PORT=3306 -e DB_USER=root -e DB_PASS=${DB_ROOT} -e DB_NAME=${DB_NAME} \
        -e LAB_CHARSET=gb18030 ${image} >/dev/null"
  else
    ${SSH} "sudo -n podman start $2 >/dev/null" 2>/dev/null || true
    echo "[deploy] $2 already runs ${image}"
  fi
}
arm_start vuln "${V_CONTAINER}" "${V_PORT}"
arm_start patched "${P_CONTAINER}" "${P_PORT}"

# ---- 3. verify: the container that answers has to be the image the lane built ---------------------
# Not `curl -sI` plus grep for a version string: the app's own X-Lab-* headers are the record, and the
# app reads them from the facts.json the build wrote inside the image, so a mismatch between the running
# container and probes/facts/<role>.json is visible here (friction-158).
mkdir -p "${HERE}/probes"
: > "${HERE}/probes/deploy-verify.txt"
{
  echo "# CVE-2026-151070 deploy verification, $(date -u +%FT%TZ) on ${HOST}"
  echo "# gb18030 offered by the server (the precondition the reference's login.php dies on without it):"
  ${SSH} "sudo -n podman exec ${DB_CONTAINER} mysql -uroot -p${DB_ROOT} -N -B -e \
      \"SELECT CONCAT(character_set_name,'/',collation_name) FROM information_schema.collations \
        WHERE character_set_name='gb18030' LIMIT 3\" 2>/dev/null" | sed 's/^/#   /'
  echo "# tables the reference's schema.sql created:"
  ${SSH} "sudo -n podman exec ${DB_CONTAINER} mysql -uroot -p${DB_ROOT} -N -B -e \
      \"SHOW TABLES\" ${DB_NAME} 2>/dev/null" | sed 's/^/#   /'
} > "${HERE}/probes/deploy-verify.txt"

for spec in "vuln ${V_CONTAINER} ${V_PORT}" "patched ${P_CONTAINER} ${P_PORT}"; do
  set -- ${spec}
  role="$1"; container="$2"; port="$3"
  echo "# --- ${role}: ${container} on ${HOST}:${port}" >> "${HERE}/probes/deploy-verify.txt"
  for i in $(seq 1 20); do
    out="$(${SSH} "curl -s -D - -o /dev/null 'http://127.0.0.1:${port}/index.php?username=probe&password=probe'" 2>/dev/null)"
    [ -n "${out}" ] && break
    sleep 3
  done
  [ -n "${out}" ] || { echo "[deploy] ${container} answered nothing on ${port}" >&2; exit 1; }
  printf '%s\n' "${out}" | sed -e 's/\r$//' -e 's/^/#   /' >> "${HERE}/probes/deploy-verify.txt"
  declared="$(python3 -c "import json;print(json.load(open('${HERE}/probes/facts/${role}.json'))['php_version'])")"
  # X-Lab-PHP is the SAPI's PHP version at request time; the container's apache2handler must be built
  # from the same php the build recorded, and `X-Lab-Sapi` has to be apache2handler and not cli.
  served="$(printf '%s' "${out}" | tr -d '\r' | awk -F': ' '/^X-Lab-PHP:/{print $2}')"
  served_sapi="$(printf '%s' "${out}" | tr -d '\r' | awk -F': ' '/^X-Lab-Sapi:/{print $2}')"
  if [ "${served}" != "${declared}" ] || [ "${served_sapi}" != "apache2handler" ]; then
    echo "[deploy] ${role}: container serves php ${served} sapi ${served_sapi}, probes/facts/${role}.json says ${declared}" >&2
    exit 1
  fi
  echo "#   verified: php ${served} / sapi ${served_sapi} matches probes/facts/${role}.json" \
    >> "${HERE}/probes/deploy-verify.txt"
done
echo "[deploy] both arms answer and match their images' facts.json; see probes/deploy-verify.txt"

# ---- 4. the measurements ---------------------------------------------------------------------------
if [ "${NO_POC}" = 0 ]; then
  [ -f "${HERE}/poc.py" ] || { echo "[deploy] poc.py missing; run it once the lane ships it" >&2; exit 0; }
  "${HERE}/poc.py"
fi
