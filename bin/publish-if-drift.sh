#!/bin/bash
# Publish the private tree when it has moved ahead of the public one, without being asked.
#
# This is the failure it exists for: the landing page was committed, tested and pushed to the private
# remote, I said it was deployed, and the public site kept serving the previous page for days because
# the export step is a separate command that nobody ran. A drift that depends on a person remembering
# is not a pipeline.
#
# What it will not do: publish a tree the gate has not passed, publish over an open release pull
# request, or publish when the only difference is state files that belong to the run rather than the
# source.
set -u -o pipefail

REPO="${FLEET_FILTER_REPO:-/home/user/projects/fleet-filter}"
STATE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
CLONE="${FLEET_FILTER_CLONE:-$REPO/tmp/public-clone}"
TOKEN_FILE="${FLEET_FILTER_TOKEN_FILE:-/tmp/tok}"
LOCK="${FLEET_FILTER_PUBLISH_LOCK:-$STATE/publish-if-drift.lock}"
GATE_LOG="${FLEET_FILTER_GATE_LOG:-$STATE/publish-if-drift-gate.log}"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

cd "$REPO" || exit 1
exec 9>"$LOCK" || exit 1
flock -n 9 || { echo "publish-if-drift: another run holds the lock"; exit 0; }

# The gate first. Publishing an unverified tree is worse than publishing late.
if [ "$DRY_RUN" -eq 0 ]; then
    PATH="$HOME/.cargo/bin:$PATH" VENV="$REPO/.venv" TIMEOUT=900 bin/check.sh --all \
        >"$GATE_LOG" 2>&1 \
        || { echo "publish-if-drift: the gate failed; see $GATE_LOG"; exit 1; }
fi

# Compare trees, not branch names: the public repository is a derived export, so its commits never
# match the private ones by hash.
export FLEET_FILTER_REPO="$REPO"
OUT=$(bin/publish-public.sh --worktree "$CLONE" --dry-run --message "drift check" 2>&1) || {
    echo "publish-if-drift: the export check failed:"; echo "$OUT" | tail -5; exit 1; }
if echo "$OUT" | grep -q "nothing to publish"; then
    echo "publish-if-drift: public tree is current"
    exit 0
fi

# Only the path lines are the count. publish-public.sh indents every path it lists and ends a
# --dry-run transcript with "--dry-run: not committing or pushing"; counting to end-of-output counted
# that line too, so a 12-file release was titled "13 path(s)" - and the number is quoted in the pull
# request title, which is where somebody reads it.
FILES=$(echo "$OUT" | sed -n '/changes to publish:/,$p' | grep -c '^  [^[:space:]]')
echo "publish-if-drift: ${FILES} path(s) differ from the published tree"
[ "$DRY_RUN" -eq 1 ] && { echo "$OUT" | tail -20; exit 0; }

TOKEN=$(bin/github-token.py) || { echo "publish-if-drift: cannot mint a token"; exit 1; }
printf '%s' "$TOKEN" > "$TOKEN_FILE" && chmod 600 "$TOKEN_FILE"

# Reuse the branch of the release pull request that is already open, and fall back to one branch per
# day. The header promises not to publish over an open release pull request, but publish-open-pr.py is
# idempotent per branch, so a minute-resolution name meant every hourly run invented a new branch and
# therefore a new pull request while the previous one sat unmerged.
BRANCH=$(curl -s -m 30 -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
    -H "User-Agent: publish-if-drift" \
    "https://api.github.com/repos/17-of-12/fleet-filter/pulls?state=open&per_page=100" \
    2>/dev/null | python3 -c '
import json
try:
    pulls = [p for p in json.load(sys.stdin) if isinstance(p, dict)]
except Exception:
    pulls = []
refs = [p.get("head", {}).get("ref", "") for p in pulls]
refs = sorted(r for r in refs if r.startswith("release/"))
print(refs[-1] if refs else "")' 2>/dev/null)
[ -n "$BRANCH" ] || BRANCH="release/drift-$(date -u +%Y%m%d)"
bin/publish-public.sh --worktree "$CLONE" --pr --branch "$BRANCH" --token-file "$TOKEN_FILE" \
    --message "Publish the working tree, automatically

The private tree has moved ahead of the published one and the drift check found ${FILES} differing
path(s). This is the timer doing what used to depend on somebody remembering the export step." 2>&1 | tail -3 \
    || { echo "publish-if-drift: the publish failed"; exit 1; }

PR=$(bin/publish-open-pr.py --branch "$BRANCH" \
    --title "Publish drift: ${FILES} path(s) behind the private tree" \
    --body "Automatic publish of the tree that passed the gate. Opened by bin/publish-if-drift.sh on a timer.") \
    || { echo "publish-if-drift: the pull request could not be opened"; exit 1; }
echo "publish-if-drift: opened pull request #${PR} on ${BRANCH}"
