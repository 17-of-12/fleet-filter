#!/usr/bin/env bash
#
# CVE-2026-151113 - render arms.tsv into per-arm build args, build every arm through the one
# Containerfile, and copy the resulting facts back out of the image (lab/php-151070/build.sh is the
# model; read its header comment for why the row is passed as build-args/<arm>.json rather than as a
# bag of --build-arg strings - friction-331: "build.sh passed one arg and the Containerfile read five
# defaults").
#
#   ./build.sh                     # build every arm in arms.tsv
#   ARMS=vuln ./build.sh           # one arm (an A/B often needs one rebuilt)
#   ARMS=vuln,mit ./build.sh       # two of them
#   ./build.sh --from-image TAG    # reuse an image the host already has; re-check and re-collect
#
# The sync is `tar | ssh` and the ssh that receives the pipe must not carry -n ("-n" = read stdin from
# /dev/null, so the tarball never arrives and the command still exits 0 - friction-157). The other ssh
# calls do carry -n, because without it ssh consumes the rest of the loop's stdin.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ENV="${HERE}/.env"
[ -f "${ENV}" ] || { echo "missing ${ENV}" >&2; exit 1; }

get() { grep -m1 "^[[:space:]]*$1=" "${ENV}" | cut -d= -f2- | sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' | tr -d "'\""; }

HOST="$(get host)"
SSH="ssh -n -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
SSHPIPE="ssh -o StrictHostKeyChecking=no -o ConnectTimeout=10 ${HOST}"
REMOTE="${REMOTE_DIR:-/tmp/lane-151113}"
ARMS="${ARMS:-all}"
ARG1="${1:-}"

if [ "${ARG1}" = "--from-image" ]; then
  # Reuse an image the host already has; the facts file is still read out of the image, never
  # reconstructed from the table (friction-158: "a captured fact is a fact about the build that
  # captured it, not about the name written next to it").
  image="${2:?usage: build.sh --from-image <local image tag>}"
  row="$(awk -F'\t' -v i="${image}" '$4==i' "${HERE}/arms.tsv")"
  [ -n "${row}" ] || { echo "[build] ${image} is not a row of arms.tsv" >&2; exit 1; }
  IFS=$'\t' read -r role version _upstream _local _container _port _major _sapi _zts _note _edoc <<< "${row}"
  [ -n "${version}" ] || { echo "[build] malformed row for ${image}" >&2; exit 1; }
  mkdir -p "${HERE}/probes/facts"
  facts="$(${SSH} "sudo -n podman run --rm --pull=never --entrypoint cat ${image} /var/www/html/facts.json")"
  [ -n "${facts}" ] || { echo "[build] ${image} has no /var/www/html/facts.json (not built by this Containerfile)" >&2; exit 1; }
  printf '%s\n' "${facts}" > "${HERE}/probes/facts/${role}.json"
  python3 - "${HERE}/probes/facts/${role}.json" "${HERE}/build-args/${role}.json" <<'PY'
import json, sys
facts_path, args_path = sys.argv[1], sys.argv[2]
facts = json.load(open(facts_path))
declared = json.load(open(args_path))
bad = [k for k in ("php_version", "php_major_minor", "sapi", "build_sapi", "arm", "error_document",
                   "local_image", "upstream_image")
       if str(facts.get(k)) != str(declared.get(k))]
if bad:
    sys.exit(f"image facts disagree with arms.tsv on: {bad}\n  image: {json.dumps(facts)[:500]}\n  row:   {json.dumps(declared)[:500]}")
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
cols, written = None, []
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
    if len(row) != len(cols):
        sys.exit(f"row has {len(fields)} fields for {len(cols)} columns: {line[:120]}")
    if any(v == "" for k, v in row.items() if k != "error_document"):
        sys.exit(f"row has an empty field: {line[:120]}")
    payload = {
        "arm": row["role"],
        "version": row["version"],
        "php_version": row["version"],
        "php_major_minor": row["php_major_minor"],
        "sapi": row["sapi"],
        # `build_sapi` exists because `php -r 'echo PHP_SAPI'` inside a build answers `cli` whatever
        # the image variant is (lab/php-151070: the first build of that file died on
        # `test cli = apache2handler`). The row's `sapi` is the SAPI that serves requests; the live
        # value is what the app reports at request time.
        "build_sapi": "cli",
        "zts": row["zts"],
        "base_image": row["upstream_image"].rsplit(":", 1)[0],
        "upstream_image": row["upstream_image"],
        "local_image": row["local_tag"],
        "container": row["container"],
        "port": row["port"],
        # The half of this CVE that is not the php version: Apache's `ErrorDocument 400` value, which
        # the Containerfile greps out of the conf file it installs and compares with this field.
        "error_document": row["error_document"],
        "image_source_note": row["image_source_note"],
        "lane": "lab/php-151113",
        "cve": "CVE-2026-151113",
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
while IFS=$'\t' read -r role version upstream local container port major sapi zts note edoc; do
  # `all` or a comma-separated list (`ARMS=vuln`, `ARMS=vuln,mit`). Exact match per role, because a
  # bare substring test would make ARMS=vuln match nothing and ARMS=v match nothing either.
  if [ "${ARMS}" != "all" ]; then
    case ",${ARMS}," in
      *",${role},") ;;
      *) continue ;;
    esac
  fi
  [ -s "${HERE}/build-args/${role}.json" ] || { echo "[build] build-args/${role}.json missing" >&2; exit 1; }
  echo "[build] ${local} (FROM ${upstream}; ${sapi}; zts ${zts}; ErrorDocument 400 ${edoc})"
  # Three build args, each a single token: which row this is and the two halves of the base image the
  # FROM line resolves to. Everything else arrives as the JSON file the Containerfile reads.
  # The build's own exit status is what the script checks, not tail's (friction-155).
  ${SSH} "sudo -n sh -c 'podman build \
      --build-arg BASE_IMAGE=${upstream%%:*} \
      --build-arg PHP_VERSION=${version} \
      --build-arg LAB_ARM=${role} \
      -t ${local} ${REMOTE} > /tmp/podman-build-${role}.log 2>&1; \
      rc=\$?; tail -8 /tmp/podman-build-${role}.log; exit \$rc'"
  built=$((built + 1))
  mkdir -p "${HERE}/probes/facts"
  ${SSH} "sudo -n podman run --rm --pull=never --entrypoint cat ${local} /var/www/html/facts.json" \
    > "${HERE}/probes/facts/${role}.json" || { echo "[build] ${local}: no facts.json" >&2; exit 1; }
  echo "[build] ${local} facts (read out of the image):"
  sed 's/^/    /' "${HERE}/probes/facts/${role}.json"
done <<< "$(grep -v '^[[:space:]]*#' "${HERE}/arms.tsv" | tail -n +2)"

echo "[build] ${built} arm(s) built"
[ "${built}" -gt 0 ] || { echo "[build] nothing matched ARMS=${ARMS}" >&2; exit 1; }
