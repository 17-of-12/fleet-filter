#!/usr/bin/env bash
#
# CVE-2026-151070 - render arms.tsv into per-arm build args, build every arm through the one
# Containerfile, and copy the resulting facts back out of the image.
#
#   ./build.sh                     # build every arm in arms.tsv
#   ARMS=vuln ./build.sh           # one arm (an A/B often needs one rebuilt)
#   ./build.sh --from-image TAG    # reuse an image the host already has; re-check and re-collect
#
# The row is passed to the build as a JSON file (`build-args/<arm>.json`), not as a bag of
# --build-arg strings. Two reasons, both paid for elsewhere:
#
#   * friction-331 (lab/php-151055/deploy.sh): "build.sh passed one arg and the Containerfile read five
#     defaults". A file cannot be half-passed, and the Containerfile can refuse a row that disagrees
#     with the binary it is building (friction-153).
#   * lab/php-128988/deploy.sh records the quoting wall for values with spaces and apostrophes (the
#     image source note here has both); lab/php-150728/deploy.sh solves it by passing only two args and
#     `safe()`-stripping quotes. Passing JSON removes the question.
#
# The sync is `tar | ssh` rather than scp (one pipe, no globbing), and the ssh that receives the pipe
# must not carry -n - "-n" means "read stdin from /dev/null", so the tarball never arrives and the
# command still exits 0 (friction-157, lab/fpm-150387/deploy.sh:73). The other ssh calls do carry -n,
# because without it ssh consumes the rest of the loop's stdin and the loop runs once with exit 0
# (lab/php-150185/deploy.sh:31 - "a command that exits 0 having done nothing").
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ENV="${HERE}/.env"
[ -f "${ENV}" ] || { echo "missing ${ENV}" >&2; exit 1; }

# KEY=VALUE, read field by field rather than `source`d: the values carry slashes, spaces and
# apostrophes and every one of them ends up inside a remote command line (lab/php-128988's wall).
get() { grep -m1 "^[[:space:]]*$1=" "${ENV}" | cut -d= -f2- | sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' | tr -d "'\""; }

HOST="$(get host)"
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
REMOTE="${REMOTE_DIR:-/tmp/lane-151070}"
ARMS="${ARMS:-all}"
ARG1="${1:-}"

if [ "${ARG1}" = "--from-image" ]; then
  # Reuse an image the host already has. This exists so that "the arm was built an hour ago" never
  # becomes a reason to hand-write an attestation: the file is always read out of the image.
  image="${2:?usage: build.sh --from-image <local image tag>}"
  row="$(awk -F'\t' -v i="${image}" '$4==i' "${HERE}/arms.tsv")"
  [ -n "${row}" ] || { echo "[build] ${image} is not a row of arms.tsv" >&2; exit 1; }
  role="$(printf '%s' "${row}" | cut -f1)"
  IFS=$'\t' read -r role version _upstream _local _container _port _major _sapi _zts _note <<< "${row}"
  [ -n "${version}" ] || { echo "[build] malformed row for ${image}" >&2; exit 1; }
  mkdir -p "${HERE}/probes/facts"
  facts="$(${SSH} "sudo -n podman run --rm --pull=never --entrypoint cat ${image} /var/www/html/facts.json")"
  [ -n "${facts}" ] || { echo "[build] ${image} has no /var/www/html/facts.json (not built by this Containerfile)" >&2; exit 1; }
  printf '%s\n' "${facts}" > "${HERE}/probes/facts/${role}.json"
  # The image's own answer must still agree with arms.tsv, or the row moved after the build (or the
  # image came from an older Containerfile whose gates were weaker).
  python3 - "${HERE}/probes/facts/${role}.json" "${HERE}/build-args/${role}.json" <<'PY'
import json, sys
facts_path, args_path = sys.argv[1], sys.argv[2]
facts = json.load(open(facts_path))
declared = json.load(open(args_path))
bad = [k for k in ("php_version", "php_major_minor", "sapi", "zts", "arm")
       if str(facts.get(k)) != str(declared.get(k))]
if bad:
    sys.exit(f"image facts disagree with arms.tsv on: {bad}\n  image: {json.dumps(facts)[:400]}\n  row:   {json.dumps(declared)[:400]}")
print(f"[build] {facts['local_image']}: facts.json agrees with arms.tsv")
PY
  exit 0
fi
[ -z "${ARG1}" ] || { echo "usage: build.sh [--from-image <image tag>]" >&2; exit 2; }

# ---- render the rows into build-args/*.json (arms.tsv is the only source of the table) ----------
echo "[build] rendering build-args/*.json from arms.tsv"
python3 - "${HERE}/arms.tsv" "${HERE}/build-args" <<'PY'
import json, os, sys
tsv, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
cols = None
written = []
for line in open(tsv):
    line = line.rstrip("\n")
    if not line.strip():
        continue
    if line.lstrip().startswith("#"):
        continue
    fields = line.split("\t")
    if cols is None:                     # the uncommented header row: consumed by name, not by count
        cols = fields
        continue
    row = dict(zip(cols, fields))
    if len(row) != len(cols) or any(v == "" for v in row.values()):
        sys.exit(f"row has empty or extra fields ({len(fields)} for {len(cols)} columns): {line[:120]}")
    # The keys the Containerfile cross-checks against the php binary, plus everything the manifest
    # needs to know about the arm. The `build_sapi` entry exists because `php -r 'echo PHP_SAPI'`
    # inside a build answers `cli` whatever the image variant is; the row's own `sapi` is the SAPI that
    # serves requests, and the app reports the live value at request time.
    payload = {
        "arm": row["role"],
        "version": row["version"],
        "php_version": row.get("php_version", row["version"]),
        "php_major_minor": row["php_major_minor"],
        "sapi": row["sapi"],
        "build_sapi": "cli",
        # mysqlnd's version is reported by `php -i`; for the official image it equals php_version, and
        # the Containerfile refuses the build if the binary disagrees (this is the field the GHSA's
        # affected range is written against, so it is stated rather than inferred at read time).
        "client_api": row.get("client_api", "mysqlnd " + row.get("php_version", row["version"])),
        "zts": row["zts"],
        "base_image": row["upstream_image"].rsplit(":", 1)[0],
        "upstream_image": row["upstream_image"],
        "local_image": row["local_tag"],
        "container": row["container"],
        "port": row["port"],
        "image_source_note": row["image_source_note"],
        "lane": "lab/php-151070",
        "cve": "CVE-2026-151070",
    }
    path = os.path.join(out, f"{row['role']}.json")
    open(path, "w").write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    written.append(path)
if not written:
    sys.exit(f"no data rows in {tsv}")
print("\n".join(f"  wrote {p}" for p in written))
PY

# ---- sync the lane and build -----------------------------------------------------------------------
echo "[build] syncing ${HERE} -> ${HOST}:${REMOTE}"
${SSH} "mkdir -p ${REMOTE}"
tar -C "${HERE}" -cf - . | ${SSHPIPE} "rm -rf ${REMOTE} && mkdir -p ${REMOTE} && tar -xf - -C ${REMOTE}"

built=0
while IFS=$'\t' read -r role version upstream local container port major sapi zts note; do
  [ "${ARMS}" = "all" ] || [ "${ARMS}" = "${role}" ] || continue
  [ -s "${HERE}/build-args/${role}.json" ] || { echo "[build] build-args/${role}.json missing" >&2; exit 1; }
  echo "[build] ${local} (FROM ${upstream}; ${sapi}; zts ${zts})"
  # Three build args, each a single token: which row this is, and the two halves of the base image the
  # FROM line resolves to. The rest of the row arrives as the JSON file the Containerfile reads.
  ${SSH} "sudo -n podman build \
      --build-arg BASE_IMAGE=$(printf '%s' "${upstream%%:*}") \
      --build-arg PHP_VERSION=$(printf '%s' "${version}") \
      --build-arg LAB_ARM=$(printf '%s' "${role}") \
      -t ${local} ${REMOTE} 2>&1 | tail -8"
  built=$((built + 1))
  # The provenance record is copied OUT of the built image rather than written from the table, so
  # probes/facts/<role>.json is what the image itself says about itself (friction-158) - and the
  # Containerfile has already refused to build an image whose binary disagrees with the row.
  mkdir -p "${HERE}/probes/facts"
  ${SSH} "sudo -n podman run --rm --pull=never --entrypoint cat ${local} /var/www/html/facts.json" \
    > "${HERE}/probes/facts/${role}.json" || { echo "[build] ${local}: no facts.json" >&2; exit 1; }
  echo "[build] ${local} facts (read out of the image):"
  sed 's/^/    /' "${HERE}/probes/facts/${role}.json"
done <<< "$(grep -v '^[[:space:]]*#' "${HERE}/arms.tsv" | tail -n +2)"

echo "[build] ${built} arm(s) built"
[ "${built}" -gt 0 ] || { echo "[build] nothing matched ARMS=${ARMS}" >&2; exit 1; }
