#!/bin/bash
# Copy site/ onto the gh-pages branch that GitHub Pages serves.
#
# Pages is on the branch builder, not Actions: the account requires every action to be pinned to a
# full commit sha, and actions/upload-pages-artifact calls actions/upload-artifact by tag internally,
# so the official Pages workflow cannot run here. A branch needs no actions at all.
#
# The branch holds a mirror of site/ at its root. Do not edit it by hand - every change belongs in
# site/, or the next publish silently reverts it.
set -u -o pipefail

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BRANCH="${FLEET_FILTER_PAGES_BRANCH:-gh-pages}"
WORK="${FLEET_FILTER_PAGES_WORK:-$REPO/tmp/pages-work}"

cd "$REPO" || exit 1
[ -d site ] || { echo "publish-site: no site/ directory" >&2; exit 1; }

# The landing page carries a coverage ticker rendered from the ledger. Rendering it here means a new
# entry reaches the page in the same publish that carries it, rather than waiting for someone to
# remember to re-render.
if [ -x "$REPO/bin/render-site-ticker.py" ]; then
    "${PYTHON:-$( [ -x "$REPO/.venv/bin/python" ] && printf '%s' "$REPO/.venv/bin/python" || printf python3 )}" \
        "$REPO/bin/render-site-ticker.py" || { echo "publish-site: the ticker could not be rendered" >&2; exit 1; }
fi

rm -rf "$WORK"
git clone -q --branch "$BRANCH" --depth 1 "https://github.com/17-of-12/fleet-filter.git" "$WORK" 2>/dev/null \
  || { git clone -q "https://github.com/17-of-12/fleet-filter.git" "$WORK" && git -C "$WORK" checkout -q --orphan "$BRANCH"; }

# Replace the tree rather than copying over it, so a page removed from site/ disappears from the
# published site instead of lingering.
find "$WORK" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
cp -r site/. "$WORK"/
touch "$WORK/.nojekyll"

if [ -z "$(git -C "$WORK" status --porcelain)" ]; then
  echo "publish-site: gh-pages already matches site/"
  exit 0
fi

git -C "$WORK" add -A
git -C "$WORK" -c user.name=publish -c user.email=publish@local commit -q -m "Publish site/ from $(
  git -C "$REPO" rev-parse --short HEAD)"
TOKEN=$("$REPO/bin/github-token.py") || exit 1
# The token goes in a header, not in the URL: a URL is visible in `ps`, in git's error output, and in
# anything that logs the command line.
git -C "$WORK" -c http.extraheader="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)" \
    push -q origin "$BRANCH" 2>&1 | tail -2
echo "publish-site: pushed $BRANCH"
