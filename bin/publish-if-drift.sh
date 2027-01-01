#!/bin/bash
# Publish the private tree when it has moved ahead of the public one, without being asked.
#
# This is the failure it exists for: the landing page was committed, tested and pushed to the private
# remote, I said it was deployed, and the public site kept serving the previous page for days because
# the export step is a separate command that nobody ran. A drift that depends on a person remembering
# is not a pipeline.
#
# What it will not do: publish a tree the gate has not passed, publish over an open release pull
# request, publish an export that holds fewer paths than bin/export-public.py says the tree publishes
# (friction-68), or publish when the only difference is state files that belong to the run rather
# than the source.
set -u -o pipefail

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
STATE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
CLONE="${FLEET_FILTER_CLONE:-$REPO/tmp/public-clone}"
# The token file has one resolver (bin/token-file.sh). This script's default and
# release-cve.sh's used to be two different answers to one question, and the write below always
# goes to the resolver's path, never back to the legacy one.
. "${REPO}/bin/token-file.sh"
TOKEN_FILE="$FLEET_FILTER_TOKEN_FILE"
LOCK="${FLEET_FILTER_PUBLISH_LOCK:-$STATE/publish-if-drift.lock}"
GATE_LOG="${FLEET_FILTER_GATE_LOG:-$STATE/publish-if-drift-gate.log}"
# The private checkout is written by three timers; this script is one of them. Sourced, so the
# locked section can be a function of this script and its exits behave exactly as they do unwrapped.
. "${REPO}/bin/worktree-lock.sh"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

# The repository venv when it exists, otherwise the interpreter on PATH: the published tree has no
# .venv at all. Every script that shells out to python carries its own copy (pr-review-worker.sh:18,
# release-cve.sh:31); this one was missing it, so the two `$(repo_python)` calls added for the
# stale-release guard died with "command not found" behind `2>/dev/null || true` and the guard never
# ran - the run exited 0 having measured nothing.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"

# One export per run, and it is built here.
#
# Friction-54. PR #82 was titled "Publish drift: 2 path(s) behind the private tree" while the tree it
# carried held five paths (c7ba41f's bin/pi-preflight.sh, tests/unit/test_pi_preflight.py and
# docs/operations/PI-DEPENDENCY.md were in the private tree and not in the published base).
# Friction-59 is the same defect on PR #83: titled "51 path(s)", published 285 files. The run asked
# publish-public.sh for a --dry-run export, read a number off *that* transcript, and then let the
# publish build a *second* export and ship whatever it contained. Nothing tied the number to the
# artefact, so the first thing a reviewer reads was a measurement of a tree the pull request did not
# carry, and it could only be found by counting the diff by hand.
# So the export is built once, measured, and handed to the publish through publish-public.sh's own
# --export-dir seam - the same argument both calls, which is the only way the count can be a statement
# about the thing being published rather than about a directory that was briefly there. It also halves
# the work: the run used to export the tree twice per tick.
build_export() {
    local dir
    mkdir -p "${REPO}/tmp" 2>/dev/null || return 1
    dir=$(mktemp -d "${REPO}/tmp/export.XXXXXX") || return 1
    if ! "$(repo_python)" "${REPO}/bin/export-public.py" --out "$dir" --force >/dev/null 2>&1 \
            || [ ! -f "$dir/README.md" ]; then
        rm -rf "$dir"
        return 1
    fi
    printf '%s' "$dir"
}

cd "$REPO" || exit 1
exec 9>"$LOCK" || exit 1
flock -n 9 || { echo "publish-if-drift: another run holds the lock"; exit 0; }

# The records describe the public tree, and this lane is one of the two ways work reaches it (a release
# pull request is the other). Eleven records sat at `released` on 2026-12-12 while public main already
# carried their ledger manifests, because nothing compared the two. Reconcile before the comparison, so
# the question this script asks - "is the tree behind?" - is asked about records that describe the tree.
# A dry run reports; only a live run writes. Best effort either way: a mint failure or an API outage
# must not stop a publish, so the status is reported and the run continues. bin/ops-watch.py escalates
# a record whose claim the tree contradicts.
if [ "$DRY_RUN" -eq 0 ]; then
    if ! "$(repo_python)" "${REPO}/bin/reconcile-published.py" --apply; then
        echo "publish-if-drift: could not reconcile the lifecycle records against the public tree" >&2
    fi
else
    if ! "$(repo_python)" "${REPO}/bin/reconcile-published.py"; then
        echo "publish-if-drift: could not reconcile the lifecycle records against the public tree" >&2
    fi
fi

# A release pull request whose CVE the record already reads published is a leftover of an export an
# earlier merge carried: its base has moved, so publish-review exits 3 on it and recut-pr refuses a
# branch main already carries, while bin/prs-needing-review.py kept selecting it - #169 spent an hour
# on that loop on 2026-12-21 - and the guard below deferred to the oldest of eight that had piled up
# since 2026-12-17. Close them before the guard looks at what is open. Nothing is recorded and nothing
# is requeued: the record already says the work is out. After the reconcile above, so a pull request
# whose work is on public main but whose record had not caught up (#176 on 2026-12-21) is seen too.
if [ "$DRY_RUN" -eq 0 ]; then
    "$(repo_python)" "${REPO}/bin/close-published-releases.py" --close-published-only \
        || echo "publish-if-drift: could not close the already-published release pull requests" >&2
else
    "$(repo_python)" "${REPO}/bin/close-published-releases.py" --dry-run --close-published-only \
        || echo "publish-if-drift: could not list the already-published release pull requests" >&2
fi

# The worktree lock, across the whole gate-and-export section and nothing outside it: the gate
# judges a tree and the export ships it, so a commit landing in between would publish a tree the
# gate never saw, and an export reading a file while a writer is mid-commit would ship half of it.
# That is the shared-checkout failure this lock exists for: an agent session's edit replaced the
# primary's edit to the same file twice before any writer could know the other was mid-write. The
# PR opening below is an API call and does not touch the checkout, so it stays outside the lock,
# and the hold is at most one gate run plus the export. A busy lock exits 75: a drift run that
# skips its turn fires again in an hour.
PUBLISH_LOG="${FLEET_FILTER_PUBLISH_LOG:-$STATE/publish-public.log}"
# One read of the open pull request list, used by both the stale-drift close (nothing-to-publish
# branch) and the release guard. Fail closed at the callers: an API error is never an empty list.
open_pulls_json() {
    local token=$1
    curl -sS -m 30 -H "Authorization: Bearer $token" -H "Accept: application/vnd.github+json" \
        -H "User-Agent: publish-if-drift" \
        "https://api.github.com/repos/17-of-12/fleet-filter/pulls?state=open&per_page=100"
}

gate_and_export() {
# HEAD is what gets exported, so a dirty working tree means the gate would judge a different tree than
# the one it publishes: uncommitted fixes make it green while HEAD is broken, and an uncommitted
# experiment blocks publishing that HEAD does not need. release-cve.sh already refuses a dirty worktree;
# this is the same rule.
#
# Untracked files are reported and ignored, because `git archive HEAD` cannot carry one: no commit will
# take it, so it cannot make the gate green for a broken HEAD. Refusing on them took publication down
# for eight hours on 2026-12-13 - a 22 MB ImageMagick `sys` at the root, written by something outside
# the project, failed every drift pass with `?? sys` from 05:13 while ten commits waited.
PORCELAIN=$(git status --porcelain)
STRAY=$(printf '%s\n' "$PORCELAIN" | { grep -E '^\?\?' || true; })
DIRTY=$(printf '%s\n' "$PORCELAIN" | { grep -vE '^\?\?' || true; })
if [ -n "$STRAY" ]; then
    echo "publish-if-drift: ignoring untracked file(s), which no commit will carry:"
    printf '%s\n' "$STRAY" | head -5
fi
if [ -n "$DIRTY" ]; then
    echo "publish-if-drift: the working tree is dirty; commit or stash before publishing"
    printf '%s\n' "$DIRTY" | head -5
    exit 1
fi

# The gate first. Publishing an unverified tree is worse than publishing late.
#
# A failing gate leaves a copy behind and names its failing steps. The log is one file and every
# attempt overwrites it, so the failure of 2026-12-21 21:11Z and of 2026-12-22 09:30Z both left
# nothing to read: by the time anyone looked, the retry had written a passing run over the evidence.
# The journal row carries the step names now, which is what the probe and the friction report show.
if [ "$DRY_RUN" -eq 0 ]; then
    # The gate's three answers, read as three (friction-194 gave bin/check.sh 0 passed, 1 failed,
    # 75 could not run; this call used `if !` over it and turned 75 - a cargo lock another lane held
    # - into "the gate failed"). 2026-12-23 16:57Z recorded the drift lane as failed with
    # `the gate failed (rust: cargo lock)` while the tree was fine, and that tick's publish never
    # happened. 75 defers: nothing is exported, the log still names the step that could not run, and
    # the next tick retries (friction-208).
    GATE_RC=0
    PATH="$HOME/.cargo/bin:$PATH" VENV="$REPO/.venv" TIMEOUT=900 bin/check.sh --all \
        >"$GATE_LOG" 2>&1 || GATE_RC=$?
    # The failing steps, read whether the gate passed or not: a failing run names them in the
    # message below, and a measured answer (0 or 1) is handed to the goals episode cache so the next
    # gate-green check reuses it instead of re-running check.sh --all on the same tree.
    FAILED=$(grep 'FAIL$' "$GATE_LOG" \
        | sed -E 's/[[:space:]]+/ /g; s/ FAIL$//' | head -3 | paste -sd';' -)
    if [ "$GATE_RC" -le 1 ]; then
        "$(repo_python)" "$REPO/bin/goals.py" --state "$STATE" record-gate \
            --exit "$GATE_RC" --tail "${FAILED:-check.sh --all passed}" || true
    fi
    if [ "$GATE_RC" -ne 0 ]; then
        FAILED_GATE_LOG="${GATE_LOG%.log}.failed.log"
        cp -f "$GATE_LOG" "$FAILED_GATE_LOG" 2>/dev/null || true
        if [ "$GATE_RC" -eq 75 ]; then
            echo "publish-if-drift: the gate could not run (${FAILED:-no unmeasured step named}); not measured, the next tick retries; see $FAILED_GATE_LOG"
            exit 75
        fi
        echo "publish-if-drift: the gate failed (${FAILED:-no failing step named}); see $FAILED_GATE_LOG"
        exit 1
    fi
fi

# Compare trees, not branch names: the public repository is a derived export, so its commits never
# match the private ones by hash.
export FLEET_FILTER_REPO="$REPO"
EXPORT_DIR=$(build_export) || {
    echo "publish-if-drift: the exporter produced no tree to measure; refusing to publish or title a tree it cannot see"
    exit 1;
}
# The export is the run's own scratch, under the tree that is gitignored; it goes when the run ends,
# including the early exits below, so a refused publish leaves no directory behind to be mistaken for
# the next one.
trap 'rm -rf "${EXPORT_DIR:-}"' EXIT

# Friction-68. One export is built per run and its path count ends up in the pull request title, but
# the only thing ever checked about that directory was that README.md exists - and an export can hold
# seven of the eleven paths a tree publishes and still have a README. PR #88's head (4533a05f) was
# reviewed on the strength of `tmp/review-88/files.txt`, seven paths, while `bin/publish-public.sh`
# listed eleven for the same tree; a review can be unanimous about a release that did not ship what the
# tree had. So the export is now measured against the exporter's own list - `bin/export-public.py
# --check`, asked of the one tool that decides what is published, not a second copy of the publish rule
# written in bash, which is the pattern friction-12 blames - and a short export is refused instead of
# shipped. Fails closed: refusing costs one timer tick, a silent narrow publish costs a review cycle
# and a release.
if ! COVERAGE=$("$(repo_python)" "${REPO}/bin/export-public.py" --check "$EXPORT_DIR" 2>&1); then
    echo "publish-if-drift: the export holds fewer paths than bin/export-public.py publishes for $(git rev-parse --short HEAD); refusing to publish" >&2
    printf '%s\n' "$COVERAGE" | sed -n '1,10p' >&2
    exit 1
fi

OUT=$(bin/publish-public.sh --worktree "$CLONE" --export-dir "$EXPORT_DIR" --dry-run \
    --message "drift check" 2>&1) || {
    echo "publish-if-drift: the export check failed:"; echo "$OUT" | tail -5; exit 1; }
if echo "$OUT" | grep -q "nothing to publish"; then
    echo "publish-if-drift: public tree is current"
    # Minted here, not at the top of the file: the block below is the first thing that needs the API, and
    # reading $TOKEN before this line killed only the command substitution - so the lane reported "ran"
    # while every stale drift pull request stayed open.
    # A published checkout has no bin/github-token.py (the exporter drops it) and closing stale pull
    # requests is the only work left in this branch. The base code exited 0 here, so a checkout that
    # cannot mint says so and stops, rather than turning "the public tree is current" into a failed pass.
    if [ -x "$REPO/bin/github-token.py" ]; then
        TOKEN=$(bin/github-token.py) || { echo "publish-if-drift: cannot mint a token"; exit 1; }
    else
        echo "publish-if-drift: no bin/github-token.py here; leaving open pull requests alone"
        exit 0
    fi
    # A drift pull request that is still open now describes content the published tree already has -
    # usually because a release merged into public main past it. Leaving it open is a merge bait that
    # would revert the release, and the review lane keeps selecting it. Close the ones we opened.
    if ! PULLS_JSON=$(open_pulls_json "$TOKEN"); then
        echo "publish-if-drift: could not list open pull requests; leaving stale drift pull requests for the next tick" >&2
        exit 0
    fi
    if ! STALE_DRIFT=$(printf '%s' "$PULLS_JSON" | python3 -c 'import json, sys
pulls = json.load(sys.stdin)
if not isinstance(pulls, list):
    raise SystemExit(1)
print(" ".join("%s|%s" % (p["number"], (p.get("head") or {}).get("ref", "")) for p in pulls
                if isinstance(p, dict) and (p.get("head") or {}).get("ref", "").startswith("release/drift-")))'); then
        echo "publish-if-drift: could not read the open pull request list; leaving stale drift pull requests for the next tick" >&2
        exit 0
    fi
    for stale in $STALE_DRIFT; do
        number=${stale%%|*}
        branch=${stale#*|}
        CLOSED=$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH -H "Authorization: Bearer $TOKEN" \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/17-of-12/fleet-filter/pulls/${number}" \
            -d '{"state":"closed"}' 2>/dev/null || true)
        [ "${CLOSED:0:1}" = "2" ] || continue
        curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/17-of-12/fleet-filter/issues/${number}/comments" \
            -d '{"body":"Closed automatically: the published tree already contains this content, so the pull request describes a revert rather than a publish."}' \
            >/dev/null 2>&1 || true
        # The branch is the export this pull request was opened from, and nothing reviews it again
        # once the pull request is closed: deleted, so the branch list stays the list of things
        # somebody is still working on. A release branch from a stale CVE pull request is kept on
        # purpose (the work to re-cut is on it); this one is not that.
        DELETED=$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $TOKEN" \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/17-of-12/fleet-filter/git/refs/heads/${branch}" 2>/dev/null || true)
        echo "publish-if-drift: closed stale drift pull request #${number} (branch ${branch}: ${DELETED})"
    done
    exit 0
fi

# Only the path lines are the count. publish-public.sh indents every path it lists and ends a
# --dry-run transcript with "--dry-run: not committing or pushing"; counting to end-of-output counted
# that line too, so a 12-file release was titled "13 path(s)" - and the number is quoted in the pull
# request title, which is where somebody reads it.
# Porcelain prints a two-character status after a two-space indent, so a modified file is
# `   M path`. A pattern anchored on `^  [^space]` matches only untracked files - a twelve-file
# drift was reported as "1 path(s)" in the pull request title.
FILES=$(echo "$OUT" | sed -n '/changes to publish:/,$p' | grep -cE '^  .. .+' || true)
# A number that could not be read used to become "0 path(s)" on the pull request title with the run
# still green: `grep -c` prints 0 and exits 1, and the assignment swallowed the status. Everything
# above this line exits on "nothing to publish", so reaching here with no path line means the
# transcript changed shape, not that the tree is empty - which is a refusal, not a zero.
case "$FILES" in
    ''|*[!0-9]*)
        echo "publish-if-drift: the export check answered no count at all; refusing to publish" >&2
        exit 1
        ;;
esac
if [ "$FILES" -eq 0 ]; then
    # The publish's other "this tree is already here" answer, and the one that stalled publication for a
    # day: the clone carries an export commit that was never pushed, because the run that made it was
    # stopped between its commit and its push (friction-238, and since 3a of publish-public.sh created the
    # release ref only after the gate, such a half-run left it on `main` where no `--pr` run inherits it).
    # That transcript says neither "nothing to publish" - the public tree does not have the commit - nor a
    # list of paths, because the paths are already committed and the rsync changed nothing, so the count
    # came out zero and every tick after this one refused the same sentence forever. The half that is
    # missing is the push, and the publish call below performs exactly that: it reuses the commit (238)
    # instead of cutting a second one. So take the count from the commit the clone holds - the same set of
    # paths `git status` listed for a tree that had only just moved - and carry on rather than refuse.
    UNPUSHED_SHA=$(printf '%s\n' "$OUT" \
        | sed -n 's/.*already carries this tree at \([0-9a-f]\{7,40\}\).*/\1/p' | head -1)
    CARRIED=""
    if [ -n "$UNPUSHED_SHA" ]; then
        CARRIED=$(git -C "$CLONE" show --name-only --format= "$UNPUSHED_SHA" 2>/dev/null | grep -c . || true)
    fi
    case "$CARRIED" in
        ''|*[!0-9]*) CARRIED=0 ;;
    esac
    if [ "$CARRIED" -eq 0 ]; then
        echo "publish-if-drift: the export listed no path and did not say 'nothing to publish'; refusing to publish" >&2
        exit 1
    fi
    echo "publish-if-drift: ${CLONE} already carries ${UNPUSHED_SHA}, committed and unpushed (238); publishing that commit"
    FILES="$CARRIED"
fi
echo "publish-if-drift: ${FILES} path(s) differ from the published tree"
[ "$DRY_RUN" -eq 1 ] && { echo "$OUT" | tail -20; exit 0; }

TOKEN=$(bin/github-token.py) || { echo "publish-if-drift: cannot mint a token"; exit 1; }
# umask first, then write: a token file created 0644 and chmod-ed afterwards is readable for that
# window, and /tmp is world-writable and predictable.
( umask 077 && printf '%s' "$TOKEN" > "$TOKEN_FILE" ) || { echo "publish-if-drift: cannot write $TOKEN_FILE"; exit 1; }

# Reuse the branch of the release pull request that is already open, and fall back to one branch per
# day. The header promises not to publish over an open release pull request, but publish-open-pr.py is
# idempotent per branch, so a minute-resolution name meant every hourly run invented a new branch and
# therefore a new pull request while the previous one sat unmerged.
# Reuse the branch of an open drift pull request, and nothing else. This block previously adopted the
# lexicographically last `release/*` branch of any open pull request - which is a CVE release branch
# whenever one is open - and would have force-pushed a site export onto reviewed commits. It also
# referenced `sys` without importing it, so the NameError fell into `except` and the lookup always
# returned nothing: the promise in this script's header was kept by a bug.
# A release pull request carries the same content this export would. Any release/ branch except a
# drift branch counts, not only the cve- and timestamp shapes: a generic release/security-* pull
# request was invisible to the old filter and the drift lane gated alongside it. Publishing the export separately
# while one is open means a signature the review has not passed yet reaches the public tree on a branch
# nobody is reviewing - the release path merges private main *before* the public review by design, so
# the drift path is the way an unreviewed change escapes. Wait for the release PR.
# Fails closed. The previous version swallowed an API error into an empty list, which turned "I could
# not see the open pull requests" into "there are none" and published past a review in progress. An
# unknown answer is not permission.
if ! OPEN_RELEASE_JSON=$(open_pulls_json "$TOKEN"); then
    echo "publish-if-drift: could not list open pull requests; refusing to publish blind" >&2
    exit 1
fi
OPEN_RELEASE=$(printf '%s' "$OPEN_RELEASE_JSON" | python3 -c '
import json, sys
pulls = json.load(sys.stdin)
if not isinstance(pulls, list):
    raise SystemExit(1)
refs = [p.get("head", {}).get("ref", "") for p in pulls if isinstance(p, dict)]
release = sorted(r for r in refs if r.startswith("release/") and not r.startswith("release/drift-"))
print(release[0] if release else "")') || {
    echo "publish-if-drift: the pull request list was not a list; refusing to publish blind" >&2
    exit 1
}
if [ -n "$OPEN_RELEASE" ]; then
    # The aging of a stale release pull request (close, record decided, requeue; never downgrade a
    # published record) moved to bin/close-published-releases.py, which runs on the reconcile lane and
    # right after the reconcile below: it owns the whole release-PR lifecycle and runs every 30 min,
    # not only in a drift pass the guard itself could block.
    echo "publish-if-drift: ${OPEN_RELEASE} is open; not publishing the same content past its review"
    exit 0
fi
BRANCH=$(printf '%s' "$OPEN_RELEASE_JSON" | python3 -c '
import json, sys
pulls = json.load(sys.stdin)
refs = [p.get("head", {}).get("ref", "") for p in pulls if isinstance(p, dict)]
drift = sorted(r for r in refs if r.startswith("release/drift-"))
print(drift[-1] if drift else "")') || BRANCH=""
[ -n "$BRANCH" ] || BRANCH="release/drift-$(date -u +%Y%m%d)"
# The same export that was measured above, so the pull request carries the tree the count describes.
# publish-public.sh's own three answers (friction-197): 0 published or nothing to do, 75 the gate
# inside it could not run, 1 anything else. The pipeline into tail collapsed 75 into 1, so a
# deferred release was journalled as a failed lane (friction-208).
PUBLISH_RC=0
PUBLISH_OUT=$(bin/publish-public.sh --worktree "$CLONE" --pr --branch "$BRANCH" --token-file "$TOKEN_FILE" \
    --export-dir "$EXPORT_DIR" \
    --message "Publish the working tree, automatically

The private tree has moved ahead of the published one and the drift check found ${FILES} differing
path(s). This is the timer doing what used to depend on somebody remembering the export step." 2>&1) || PUBLISH_RC=$?
if [ "$PUBLISH_RC" -eq 75 ]; then
    echo "publish-if-drift: the publish was not measured (exit 75); the next tick retries; see $PUBLISH_LOG"
    exit 75
elif [ "$PUBLISH_RC" -ne 0 ]; then
    echo "publish-if-drift: the publish failed; see $PUBLISH_LOG"
    printf '%s\n' "$PUBLISH_OUT" | tail -3
    exit 1
fi
}

worktree_lock "publish-if-drift: gate and export" -- gate_and_export || exit "$?"

PR=$(bin/publish-open-pr.py --branch "$BRANCH" \
    --title "Publish drift: ${FILES} path(s) behind the private tree" \
    --body "Automatic publish of the tree that passed the gate. Opened by bin/publish-if-drift.sh on a timer.") \
    || { echo "publish-if-drift: the pull request could not be opened"; exit 1; }
echo "publish-if-drift: opened pull request #${PR} on ${BRANCH}"

# The site is a separate artefact with a separate deploy, and it was the half of this failure that stayed
# broken: the tree got a drift timer, gh-pages got nothing, so site changes still waited for a person.
# publish-site.sh is a no-op when the mirror already matches.
if [ -x bin/publish-site.sh ]; then
    bin/publish-site.sh 2>&1 | tail -2 || echo "publish-if-drift: the site mirror failed (the tree is published)"
fi
