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

# The worktree lock, across the whole gate-and-export section and nothing outside it: the gate
# judges a tree and the export ships it, so a commit landing in between would publish a tree the
# gate never saw, and an export reading a file while a writer is mid-commit would ship half of it.
# That is the shared-checkout failure this lock exists for: an agent session's edit replaced the
# primary's edit to the same file twice before any writer could know the other was mid-write. The
# PR opening below is an API call and does not touch the checkout, so it stays outside the lock,
# and the hold is at most one gate run plus the export. A busy lock exits 75: a drift run that
# skips its turn fires again in an hour.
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
if [ "$DRY_RUN" -eq 0 ]; then
    PATH="$HOME/.cargo/bin:$PATH" VENV="$REPO/.venv" TIMEOUT=900 bin/check.sh --all \
        >"$GATE_LOG" 2>&1 \
        || { echo "publish-if-drift: the gate failed; see $GATE_LOG"; exit 1; }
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
    STALE_DRIFT=$(curl -sS -m 30 -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
        "https://api.github.com/repos/17-of-12/fleet-filter/pulls?state=open&per_page=100" 2>/dev/null \
        | python3 -c 'import json, sys
try:
    pulls = json.load(sys.stdin)
except Exception:
    pulls = []
print(" ".join("%s|%s" % (p["number"], (p.get("head") or {}).get("ref", "")) for p in pulls
                if isinstance(p, dict) and (p.get("head") or {}).get("ref", "").startswith("release/drift-")))' 2>/dev/null)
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
    echo "publish-if-drift: the export listed no path and did not say 'nothing to publish'; refusing to publish" >&2
    exit 1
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
# A release pull request carries the same content this export would. Publishing the export separately
# while one is open means a signature the review has not passed yet reaches the public tree on a branch
# nobody is reviewing - the release path merges private main *before* the public review by design, so
# the drift path is the way an unreviewed change escapes. Wait for the release PR.
# Fails closed. The previous version swallowed an API error into an empty list, which turned "I could
# not see the open pull requests" into "there are none" and published past a review in progress. An
# unknown answer is not permission.
if ! OPEN_RELEASE_JSON=$(curl -sS -m 30 -H "Authorization: Bearer $TOKEN" \
        -H "Accept: application/vnd.github+json" -H "User-Agent: publish-if-drift" \
        "https://api.github.com/repos/17-of-12/fleet-filter/pulls?state=open&per_page=100"); then
    echo "publish-if-drift: could not list open pull requests; refusing to publish blind" >&2
    exit 1
fi
OPEN_RELEASE=$(printf '%s' "$OPEN_RELEASE_JSON" | python3 -c '
import json, sys
pulls = json.load(sys.stdin)
if not isinstance(pulls, list):
    raise SystemExit(1)
refs = [p.get("head", {}).get("ref", "") for p in pulls if isinstance(p, dict)]
release = sorted(r for r in refs if r.startswith("release/cve-") or r.startswith("release/2026-"))
print(release[0] if release else "")') || {
    echo "publish-if-drift: the pull request list was not a list; refusing to publish blind" >&2
    exit 1
}
if [ -n "$OPEN_RELEASE" ]; then
    # A release PR that never goes green would otherwise block publishing for ever: the review lane does
    # not select a red PR, nothing ages it out, and this guard defers to every open release branch. So a
    # release branch older than the limit whose gate is not green is closed with the reason, and its CVE
    # is requeued when the branch or the title names one; when no CVE can be read, the pull request is
    # closed with a comment and no loop-state record is written - there is no key to park, and the work
    # stays on the branch, which is where a person will look.
    LIMIT_HOURS="${FLEET_FILTER_RELEASE_STALE_HOURS:-24}"
    # Keep the stderr. With `2>/dev/null || true` there was no way to tell "could not measure the age"
    # (no token, API unreachable, helper crash) from "that pull request is not open" (exit 1, no
    # output): both printed the same deferral line and the guard silently did nothing.
    AGE_ERR=$(mktemp) || { echo "publish-if-drift: cannot create a temporary file for the age probe" >&2; exit 1; }
    AGE=$("$(repo_python)" "${REPO}/bin/release-pr-age.py" --branch "$OPEN_RELEASE" 2>"$AGE_ERR" || true)
    [ -n "$AGE" ] || [ ! -s "$AGE_ERR" ] || \
        echo "publish-if-drift: could not measure the age of ${OPEN_RELEASE}: $(head -n 1 "$AGE_ERR")" >&2
    rm -f "$AGE_ERR"
    AGE_HOURS=${AGE%% *}
    STALE_PR=${AGE##* }
    if [ -n "$AGE_HOURS" ] && awk -v age="$AGE_HOURS" -v limit="$LIMIT_HOURS" 'BEGIN { exit (age >= limit) ? 0 : 1 }'; then
        # Age alone was the whole measurement, and the comment and the echo both claimed a gate that was
        # never read: a release pull request whose gate had gone green over the limit was closed and its
        # CVE requeued, which throws away the one outcome the loop wants - a merge nobody has to write.
        # So the gate is measured here, from the head commit's check runs, and it decides the close.
        # Absent counts as not green (nothing is reviewing it); a run still in progress does not, because
        # nothing has failed yet and the next tick will see the conclusion.
        #
        # The gate alone was still the wrong measurement. `agent-review` is the check that carries the
        # review's verdict, and a pull request whose gate is green and whose verdict is a FAIL is not a
        # merge candidate either - it is work that was refused. Measuring only the gate left it open
        # past the limit forever, unclosed, unpublished past and blocking every drift publish behind it:
        # the one state in which the guard has to act and the one it could not see. So both conclusions
        # are read, a failing verdict closes the same way a failing gate does, and the reason names the
        # check that decided it.
        #
        # Each check's newest run is the one that counts, and a run with no completion time is the newest
        # fact about it - the same rule bin/prs-needing-review.py applies, for the same reason: ranking by
        # `completed_at` alone puts a re-triggered run behind the verdict it replaces.
        STALE_SHA=$(curl -sS -m 30 -H "Authorization: Bearer $TOKEN" \
            -H "Accept: application/vnd.github+json" -H "User-Agent: publish-if-drift" \
            "https://api.github.com/repos/17-of-12/fleet-filter/pulls/${STALE_PR}" 2>/dev/null \
            | python3 -c 'import json, sys
try:
    print(json.load(sys.stdin).get("head", {}).get("sha", ""))
except Exception:
    print("")' 2>/dev/null || true)
        GATE_VERDICT=""
        if [ -n "$STALE_SHA" ]; then
            GATE_VERDICT=$(curl -sS -m 30 -H "Authorization: Bearer $TOKEN" \
                -H "Accept: application/vnd.github+json" -H "User-Agent: publish-if-drift" \
                "https://api.github.com/repos/17-of-12/fleet-filter/commits/${STALE_SHA}/check-runs?per_page=100" \
                2>/dev/null | python3 -c 'import json, sys
FAILING = ("failure", "timed_out", "cancelled", "action_required", "startup_failure")
try:
    runs = json.load(sys.stdin).get("check_runs", [])
except Exception:
    runs = None
if runs is None:
    print("")
else:
    def newest(selected):
        """The newest run of one check: a run with no completion time is the newest fact about it."""
        best = None
        for r in selected:
            key = (0 if r.get("completed_at") else 1, r.get("started_at") or "")
            if best is None or key > best[0]:
                best = (key, r)
        return best[1] if best else None
    def said(run):
        """What a run concluded, or its status while it has not concluded, or nothing at all."""
        return (run.get("conclusion") or run.get("status") or "unknown") if run else ""
    gate = newest([r for r in runs if r.get("name") == "gate"])
    verdict = newest([r for r in runs if r.get("name") == "agent-review"])
    gate_said, verdict_said = said(gate), said(verdict)
    if verdict_said in FAILING:
        print("close the agent-review verdict is %s while the gate reads %s"
              % (verdict_said, gate_said or "absent"))
    elif gate_said in FAILING:
        print("close measured the gate as not green - the gate reported %s" % gate_said)
    elif gate is None:
        print("close no gate check was reported for this commit")
    elif gate_said == "success":
        print("keep the gate passed, so this is a merge candidate and not a stale branch")
    else:
        print("keep the gate is %s, so nothing has failed yet" % gate_said)' 2>/dev/null || true)
        fi
        [ -n "$GATE_VERDICT" ] || GATE_VERDICT="keep the check runs of the head commit could not be read, so neither the gate nor the verdict was measured"
        case "$GATE_VERDICT" in
            close\ *)
                GATE_STATE=${GATE_VERDICT#close }
                ;;
            *)
                echo "publish-if-drift: ${OPEN_RELEASE} is open ${AGE_HOURS}h (limit ${LIMIT_HOURS}h) but ${GATE_VERDICT#keep }; not closing it and not publishing past it" >&2
                exit 0
                ;;
        esac
        echo "publish-if-drift: ${OPEN_RELEASE} has been open ${AGE_HOURS}h (limit ${LIMIT_HOURS}h) and ${GATE_STATE}; parking it" >&2
        # Close first, and believe the answer. Commenting before the close - with both calls `|| true`
        # - let a failed close leave the pull request open, so every later run re-posted the same
        # comment and re-recorded the same park, and the run carried on publishing over a review that
        # had not actually been closed.
        CLOSED=$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH -H "Authorization: Bearer $TOKEN" \
            -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/17-of-12/fleet-filter/pulls/${STALE_PR}" \
            -d '{"state":"closed"}' 2>/dev/null || true)
        if [ "${CLOSED:0:1}" != "2" ]; then
            echo "publish-if-drift: could not close #${STALE_PR} (HTTP ${CLOSED:-none}); not parking or publishing" >&2
            exit 0
        fi
        # The CVE id is in the title now, not in the branch name, so read it from the pull request.
        STALE_CVE=$(curl -sS -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/17-of-12/fleet-filter/pulls/${STALE_PR}" 2>/dev/null \
            | python3 -c 'import json, re, sys
try:
    text = json.load(sys.stdin).get("title", "")
except Exception:
    text = ""
found = re.search(r"CVE-\d{4}-\d+", text, re.I)
print(found.group(0).upper() if found else "")' 2>/dev/null || true)
        REQUEUE_MSG="the branch is kept and the CVE was returned to the work queue, so a fresh session re-cuts it from current main"
        [ -n "$STALE_CVE" ] || REQUEUE_MSG="the branch is kept; the CVE could not be read from the title, so nothing was requeued"
        curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
            "https://api.github.com/repos/17-of-12/fleet-filter/issues/${STALE_PR}/comments" \
            -d "{\"body\":\"Closed automatically: measured open ${AGE_HOURS}h, past the ${LIMIT_HOURS}h stale-release limit, and ${GATE_STATE}; ${REQUEUE_MSG}.\"}" >/dev/null || true
        # A release PR that is not mergeable is usually so because of a defect in the lane, not in the
        # CVE - the gate it ran, or the review it failed, judged a tree that has since been fixed.
        # Returning the work to the queue is the repair; parking it hands a person a queue entry the
        # loop can clear itself. The reason carries whichever measurement decided the close, because
        # "the gate was red" is a lie when the gate was green and the verdict was not.
        if [ -n "$STALE_CVE" ]; then
            "$(repo_python)" bin/loop-state.py record "$STALE_CVE" --to decided --force \
                --because "release pull request #${STALE_PR} closed after ${AGE_HOURS}h: ${GATE_STATE}; re-cut from current main" \
                --owner drift >/dev/null 2>&1 || true
            # The item is written by the one definition of a work item, bin/queue-item.py. This block used
            # to printf five fields of its own ({id, cve, reason, source, queued_at}), and the worker
            # builds its prompt from the item's definition-of-done sentence, which is not one of those five. The
            # KeyError landed inside a command substitution, so the session prompt printed truncated and
            # the worker exited 0: a requeued CVE cost a full session for nothing. A requeue that cannot
            # be written is said out loud rather than swallowed, and the drift run carries on - the
            # release pull request is already closed, and failing here would lose the publish.
            QUEUE_DIR=${FLEET_FILTER_QUEUE:-/var/lib/fleet-filter/workqueue}
            "$(repo_python)" "${REPO}/bin/queue-item.py" --cve "$STALE_CVE" --source drift \
                --reason "re-cut after stale release #${STALE_PR}" --queue-dir "$QUEUE_DIR" \
                || echo "publish-if-drift: could not queue ${STALE_CVE} for a re-cut; it needs a person" >&2
        fi
        for cve in $(printf '%s' "$OPEN_RELEASE" | sed -n 's#release/\(cve-[0-9]*-[0-9]*\)$#\1#p' | tr 'a-z' 'A-Z'); do
            # The title-read path above already recorded and queued this CVE when the branch named one.
            # This loop then recorded it a second time - a duplicate history entry that the `|| true`
            # on the next line kept quiet - so the same requeue was journalled twice per stale release.
            [ "$cve" = "$STALE_CVE" ] && continue
            "$(repo_python)" bin/loop-state.py record "$cve" --to decided --force \
                --because "release pull request #${STALE_PR} was open ${AGE_HOURS}h: ${GATE_STATE}" \
                --owner drift >/dev/null 2>&1 || true
        done
    else
        echo "publish-if-drift: ${OPEN_RELEASE} is open; not publishing the same content past its review"
        exit 0
    fi
fi

BRANCH=$(curl -s -m 30 -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
    -H "User-Agent: publish-if-drift" \
    "https://api.github.com/repos/17-of-12/fleet-filter/pulls?state=open&per_page=100" \
    2>/dev/null | python3 -c '
import json, sys
try:
    pulls = json.load(sys.stdin)
    # Same rule as the release lookup above: only dict entries, and inside the try.
    refs = [p.get("head", {}).get("ref", "") for p in pulls if isinstance(p, dict)]
except Exception:
    refs = []
drift = sorted(r for r in refs if r.startswith("release/drift-"))
print(drift[-1] if drift else "")' 2>/dev/null)
[ -n "$BRANCH" ] || BRANCH="release/drift-$(date -u +%Y%m%d)"
# The same export that was measured above, so the pull request carries the tree the count describes.
bin/publish-public.sh --worktree "$CLONE" --pr --branch "$BRANCH" --token-file "$TOKEN_FILE" \
    --export-dir "$EXPORT_DIR" \
    --message "Publish the working tree, automatically

The private tree has moved ahead of the published one and the drift check found ${FILES} differing
path(s). This is the timer doing what used to depend on somebody remembering the export step." 2>&1 | tail -3 \
    || { echo "publish-if-drift: the publish failed"; exit 1; }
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
