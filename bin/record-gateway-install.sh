#!/bin/bash
# Record where the installed gateway binary came from.
#
# bin/build-gateway.sh produces a reproducible EL8 artifact and records its source fingerprint. A native
# `cargo build` on this host is faster and is what a monitoring box actually runs, but it produces no
# record - and a monitor that cannot tell "built from this source" from "built from something" has to
# either trust an mtime (a proxy) or refuse everything (noise).
#
# So the install records what it installed: the source fingerprint, the binary hash, and what the
# binary was built from. When the installed file's hash equals a reproducible EL8 artifact record's
# sha256, the install record says so (`kind: artifact`, naming the artifact); anything else is a
# native build and says that (`kind: native`), because a weaker claim is stated rather than implied.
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

# Write beside the target, then rename: json.dump straight into the final name leaves a window in
# which a concurrent export or watch reads a half-written record. A rename inside the same
# directory is atomic. The write is deliberately not wrapped in bin/worktree-lock.sh - a nested
# call from a process already holding the lock is refused (75), which would turn a normal install
# into a failure.
TARGET=$("$(repo_python)" - "$OUT" "$FINGERPRINT" "$HASH" "$BINARY" "$STAMP" <<'PY'
import datetime, glob, json, os, socket, sys

out, fingerprint, binary_hash, binary, stamp = sys.argv[1:6]
artifact = ""
for path in sorted(glob.glob(os.path.join(out, "fleet-filter-gateway-*.json"))):
    try:
        with open(path) as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        continue
    if isinstance(record, dict) and record.get("sha256") == binary_hash:
        artifact = os.path.basename(path)
        break
if artifact:
    kind = "artifact"
    note = ("installed the reproducible EL8 artifact %s built by bin/build-gateway.sh; its sha256 "
            "equals this binary's hash" % artifact)
    prefix = "install"
else:
    kind = "native"
    note = "native cargo build installed by hand; not the reproducible EL8 artifact from build-gateway.sh"
    prefix = "native"
name = "fleet-filter-gateway-%s-%s-%s.json" % (prefix, fingerprint[:12], stamp)
target = os.path.join(out, name)
tmp = target + ".tmp.%d" % os.getpid()
with open(tmp, "w") as handle:
    json.dump({
        "artifact": "fleet-filter-gateway",
        "kind": kind,
        "source_sha256": fingerprint,
        "binary_sha256": binary_hash,
        "binary_path": binary,
        "host": socket.gethostname(),
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "note": note,
    }, handle, indent=2)
    handle.write("\n")
os.replace(tmp, target)
print(target)
PY
)

echo "record-gateway-install: ${TARGET} (source $(echo "$FINGERPRINT" | cut -c1-12), binary $(echo "$HASH" | cut -c1-12))"
