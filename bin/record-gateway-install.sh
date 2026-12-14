#!/bin/bash
# Record where the installed gateway binary came from.
#
# bin/build-gateway.sh produces a reproducible EL8 artifact and records its source fingerprint. A native
# `cargo build` on this host is faster and is what a monitoring box actually runs, but it produces no
# record - and a monitor that cannot tell "built from this source" from "built from something" has to
# either trust an mtime (a proxy) or refuse everything (noise).
#
# So the install records what it installed: the source fingerprint, the binary hash, and that this was a
# native build rather than the reproducible artifact. That is a weaker claim than the podman build's,
# stated rather than implied - `kind: native` in the record.
set -euo pipefail

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

# The repository venv when it exists, otherwise the interpreter on PATH. The published tree has no
# .venv, and a relative path is also wrong for any caller whose cwd is not the repository.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"


BINARY="${1:-/usr/local/bin/fleet-filter-gateway}"
OUT="${REPO}/data/artifacts"

[ -x "$BINARY" ] || { echo "record-gateway-install: no binary at $BINARY" >&2; exit 1; }
mkdir -p "$OUT"

FINGERPRINT=$("$(repo_python)" "$REPO/bin/gateway-source-fingerprint.py" "$REPO/gateway")
HASH=$(sha256sum "$BINARY" | cut -d' ' -f1)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
NAME="fleet-filter-gateway-native-$(echo "$FINGERPRINT" | cut -c1-12)-${STAMP}"
TARGET="$OUT/${NAME}.json"
# Write beside the target, then rename: json.dump straight into the final name leaves a window in
# which a concurrent export or watch reads a half-written record. A rename inside the same
# directory is atomic. The write is deliberately not wrapped in bin/worktree-lock.sh - a nested
# call from a process already holding the lock is refused (75), which would turn a normal install
# into a failure.
TMP="${TARGET}.tmp.$$"

"$(repo_python)" - "$TMP" "$FINGERPRINT" "$HASH" "$BINARY" <<'PY'
import json, sys, datetime, socket
target, fingerprint, binary_hash, binary = sys.argv[1:5]
json.dump({
    "artifact": "fleet-filter-gateway",
    "kind": "native",
    "source_sha256": fingerprint,
    "binary_sha256": binary_hash,
    "binary_path": binary,
    "host": socket.gethostname(),
    "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    "note": "native cargo build installed by hand; not the reproducible EL8 artifact from build-gateway.sh",
}, open(target, "w"), indent=2)
open(target, "a").write("\n")
PY

mv -f "$TMP" "$TARGET"
echo "record-gateway-install: ${TARGET} (source $(echo "$FINGERPRINT" | cut -c1-12), binary $(echo "$HASH" | cut -c1-12))"
