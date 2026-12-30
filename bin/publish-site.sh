#!/bin/bash
# Copy site/ onto the gh-pages branch that GitHub Pages serves.
#
# Pages is on the branch builder, not Actions: the account requires every action to be pinned to a
# full commit sha, and actions/upload-pages-artifact calls actions/upload-artifact by tag internally,
# so the official Pages workflow cannot run here. A branch needs no actions at all.
#
# The branch holds a mirror of site/ at its root. Do not edit it by hand - every change belongs in
# site/, or the next publish silently reverts it.
set -euo pipefail

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The repository venv when it exists, otherwise the interpreter on PATH: the installed copies run from
# /usr/local/sbin and the published tree has no .venv at all.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"


BRANCH="${FLEET_FILTER_PAGES_BRANCH:-gh-pages}"
WORK="${FLEET_FILTER_PAGES_WORK:-$REPO/tmp/pages-work}"
REMOTE="${FLEET_FILTER_PAGES_REMOTE:-https://github.com/17-of-12/fleet-filter.git}"

cd "$REPO" || exit 1
[ -d site ] || { echo "publish-site: no site/ directory" >&2; exit 1; }

# The landing page carries a coverage ticker rendered from the ledger. Rendering it here means a new
# entry reaches the page in the same publish that carries it, rather than waiting for someone to
# remember to re-render.
if [ -x "$REPO/bin/render-site-ticker.py" ]; then
    "${PYTHON:-$(repo_python)}" \
        "$REPO/bin/render-site-ticker.py" || { echo "publish-site: the ticker could not be rendered" >&2; exit 1; }
fi

rm -rf "$WORK"
git clone -q --branch "$BRANCH" --depth 1 "$REMOTE" "$WORK" 2>/dev/null \
  || { git clone -q "$REMOTE" "$WORK" && git -C "$WORK" checkout -q --orphan "$BRANCH"; }

# Replace the tree rather than copying over it, so a page removed from site/ disappears from the
# published site instead of lingering.
find "$WORK" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
cp -r site/. "$WORK"/
touch "$WORK/.nojekyll"

# C3 (FF-04): gh-pages is a published surface outside bin/export-public.py's main export, so without
# this it was the one publish path that never met the export's rewrite table or its forbidden token
# check. Run the exporter's own rewrite+verify over the staged tree before anything is committed or
# pushed - a rewritten token is published in its mapped form, and a surviving forbidden token aborts
# the publish (fail closed: the verifier is required, not optional).
EXPORTER="$REPO/bin/export-public.py"
[ -f "$EXPORTER" ] || EXPORTER="$SCRIPT_DIR/export-public.py"
if [ ! -f "$EXPORTER" ]; then
    echo "publish-site: bin/export-public.py is required to rewrite+verify site/; refusing to publish" >&2
    exit 1
fi
"${PYTHON:-$(repo_python)}" "$EXPORTER" --rewrite-verify "$WORK" \
    || { echo "publish-site: site/ failed the export rewrite+verify gate; refusing to publish" >&2; exit 1; }

if [ -z "$(git -C "$WORK" status --porcelain)" ]; then
  echo "publish-site: gh-pages already matches site/"
  exit 0
fi

git -C "$WORK" add -A
git -C "$WORK" -c user.name=publish -c user.email=publish@local commit -q -m "Publish site/ from $(
  git -C "$REPO" rev-parse --short HEAD)"
TOKEN=$("$REPO/bin/github-token.py") || exit 1
# The token goes in the environment, not the URL and not `-c` on the command line: both of those are
# world-readable in `ps`, and this host runs agent sessions and a victim lab as children of the same
# account. GIT_CONFIG_COUNT is git's supported way to pass a config value without argv.
if ! GIT_CONFIG_COUNT=1 \
     GIT_CONFIG_KEY_0=http.extraheader \
     GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$TOKEN" | base64 -w0)" \
     git -C "$WORK" push -q origin "$BRANCH"; then
    echo "publish-site: the push to $BRANCH failed" >&2
    exit 1
fi
echo "publish-site: pushed $BRANCH"
