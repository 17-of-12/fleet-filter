#!/bin/bash
# install-hooks.sh - install the commit-msg hook that refuses a subject the gate would refuse.
#
# The gate runs bin/commit-lint.py after the commit exists, so an over-long subject costs a push, a
# three-minute gate and an amend - and it blocks publishing until someone fixes it. The same check at
# commit time costs a second. Hooks are per-clone and cannot be committed, so this installs it and
# CONTRIBUTING.md says to run it once.
set -euo pipefail
REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
[ -d "${REPO}/.git" ] || { echo "install-hooks: ${REPO} is not a git checkout" >&2; exit 1; }
mkdir -p "${REPO}/.git/hooks"
cat > "${REPO}/.git/hooks/commit-msg" <<'HOOK'
#!/bin/bash
# Installed by bin/install-hooks.sh. The gate runs the same check; this runs it before the commit exists.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
PY=${REPO}/.venv/bin/python
[ -x "$PY" ] || PY=python3
exec "$PY" "${REPO}/bin/commit-lint.py" --message-file "$1"
HOOK
chmod +x "${REPO}/.git/hooks/commit-msg"
echo "install-hooks: commit-msg installed in ${REPO}/.git/hooks"
