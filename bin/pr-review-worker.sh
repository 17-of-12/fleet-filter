#!/usr/bin/env bash
# pr-review-worker.sh - finish what a timed-out session left: review an open release PR and merge it.
#
# The gap this closes: the agent session opens the pull request, then must review, verify and merge it
# with whatever time it has left. It usually has none, so pull requests sat open until a person
# merged them (#12, #13 and #15 did). The review is the part that must not be rushed, so it gets its
# own session, on its own timer, with a budget of its own - and the queue is the pull requests
# themselves: the four modes the selector answers - review, merge, machine, and gate (friction-236:
# a release pull request with a red gate is work, and this lane is the only one that can repair it).
#
# Usage: pr-review-worker.sh [--dry-run] [--timeout SECONDS]

set -euo pipefail

REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}

# The repository venv when it exists, otherwise the interpreter on PATH: the installed copies run from
# /usr/local/sbin and the published tree has no .venv at all.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"


# Measured over 68 review sessions: median 30 minutes, p90 48, the longest 75. The ceiling is a backstop
# for a hang, not a budget for the work, and it is deliberately far above the tail so it never truncates a
# review that is slow but moving - three hours, with a stall watchdog below doing the real guarding.
TIMEOUT="${PR_REVIEW_TIMEOUT:-10800}"
# A session that stops producing output, commits or file changes for this long is stuck, however long the
# ceiling is. Any of the three signals counts as progress, because a reviewer can spend twenty minutes
# reading before it writes anything.
STALL_MINUTES="${PR_REVIEW_STALL_MINUTES:-30}"
DRY_RUN=0
# Beside the checkout, not in /var/lib: this runs as the pi owner, and state it did not create it
# cannot write (the worker lock had exactly this bug).
LOCK="${FLEET_FILTER_PR_LOCK:-${REPO}/tmp/run/pr-review.lock}"

die() { echo "pr-review-worker: $*" >&2; exit 1; }
note() { echo "pr-review-worker: $*" >&2; }

merge_or_recut() {
    # Merge a pass that is already posted. Exit 3 from publish-review is not a refusal: it means the
    # base moved, so the pull request is re-cut from its own commits instead of being retried while
    # main walks away. Every merge path goes through here, so the machine mode cannot lose that rule
    # by copying the call and forgetting the branch - which is exactly what it used to do.
    local pr=$1 rc=0
    # A dependency bump merges on public; the private tree must carry it first or the next export
    # reverts it and publish-public --verify-stamp refuses every publish (PR #178, 2026-12-21). The
    # script no-ops for anything that is not chore(deps), so agent-reviewed releases are untouched.
    if ! "$(repo_python)" "${REPO}/bin/ingest-public-bump.py" --pr "$pr"; then
        die "could not carry #${pr} into the private tree; not merging on public what private cannot carry"
    fi
    "${REPO}/bin/publish-review.py" --pr "$pr" --merge-only || rc=$?
    if [ "$rc" -eq 3 ]; then
        note "#${pr}: the base is stale; re-cutting from the pull request's own commits"
        "${REPO}/bin/recut-pr.py" --pr "$pr" || die "could not re-cut #${pr}"
        return 0
    fi
    [ "$rc" -eq 0 ] || die "merge refused for #${pr}"
    # The merge is the moment the claim becomes true in public, and `published` is recorded there - but
    # by the tool that merges, not by this wrapper. It used to be recorded here, which only covered the
    # merges this script performed: a session that followed the procedure (post the verdict, then
    # `bin/publish-review.py --pr N --merge-only`) merged inside the session and the record stayed at
    # `released` for ever. PR #126 merged at 2026-12-12T01:46:59Z and CVE-2026-105519 was still
    # `released` when it was read seven minutes later. See record_published() in bin/publish-review.py.
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --timeout) TIMEOUT=${2:?--timeout needs seconds}; shift 2 ;;
        --help|-h) sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

mkdir -p "$(dirname "$LOCK")" || die "cannot create $(dirname "$LOCK")"
exec 9>"$LOCK" || die "cannot open ${LOCK}"
flock -n 9 || { note "a review session is already running"; exit 0; }

# The preconditions, asked once and in one place: bin/lane-preconditions.py. Before this, "may I run?"
# was four private checks with four exit codes, and this script's answer to every one of them was a bare
# `die` that left nothing behind. A dirty tree - the block that wedged three lanes for 29 hours - was
# therefore indistinguishable from a token that could not be minted, and neither was countable after a
# restart. The checker writes the record itself, so a repeat increments one file's count.
#
# Only the three preconditions that hold for EVERY mode of this lane are asked here. The review budget
# and the agent runtime are mode-specific - a dependabot bump and a posted pass need neither - so those
# two stay where they are below, on the paths that actually spend them.
PRECONDITIONS="clean-tree,token-mintable,remote-reachable"
PRECONDITION_STATUS=0
# `|| PRECONDITION_STATUS=$?` is load-bearing under `set -e`: a bare call would kill the script before the
# case below could tell a block (3) from a measurement that did not happen (2).
"$(repo_python)" "${REPO}/bin/lane-preconditions.py" --lane pr-review \
    --check "${PRECONDITIONS}" || PRECONDITION_STATUS=$?
case "$PRECONDITION_STATUS" in
    0) ;;
    3) note "pr-review is blocked; the record path is printed above and the count survives restarts"
       exit 3 ;;
    2) note "cannot look: a precondition could not be measured, so this is not a verdict"
       exit 2 ;;
    *) die "the precondition check itself failed (exit ${PRECONDITION_STATUS})" ;;
esac

# The selector has three answers: a pull request, 'nothing eligible', and 'could not look'. The third
# is a credential or network failure and must fail the unit - reading it as an empty queue is how a
# day-long outage stays invisible. Re-applied after a concurrent commit dropped it.
# `|| QUEUE_STATUS=$?` is load-bearing under `set -e`: an assignment from a failing command aborts the
# script before the status is read, so "nothing eligible" (exit 1) killed the unit every ten minutes and
# the review lane stopped reviewing for a day. Measured 2026-12-05.
QUEUE_STATUS=0
SELECTED=$("$(repo_python)" "${REPO}/bin/prs-needing-review.py" --claim) || QUEUE_STATUS=$?
if [ "$QUEUE_STATUS" -eq 2 ]; then
    die "could not determine which pull request needs review (see above)"
elif [ "$QUEUE_STATUS" -ne 0 ]; then
    note "no pull request needs attention"; exit 0
fi
PR=${SELECTED%% *}
MODE=${SELECTED##* }

# The four modes come from classify() in bin/prs-needing-review.py. `machine` and `merge` are answered
# without an agent below, because neither needs a judgement: a pinned version bump is a rule, and a
# posted pass only needs its merge. `gate` - a release pull request whose gate came back red
# (friction-236, #209) - has no branch here on purpose: repairing a red gate is stage 3 of a session
# (fix in the private tree, republish the same branch, post the verdict on the commit the packet was
# built from), so it falls through to the session path with the same budget a `review` gets.

# Whatever happens below, this lane's claim on the pull request ends with the session. A claim left
# behind is only removed once it is 90 minutes old (pr-needing-review.py), so a killed worker would
# keep its pull request unselectable for an hour and a half; releasing it here is what keeps the
# window honest.
release_claim() {
    [ -n "${PR:-}" ] || return 0
    rm -f "${FLEET_FILTER_STATE:-/var/lib/fleet-filter}/review-claims/${PR}"
}
trap release_claim EXIT
note "pull request #${PR}: ${MODE}"

if [ "$DRY_RUN" -eq 1 ]; then
    if [ "$MODE" = "machine" ]; then
        note "--dry-run: would run the deterministic dependency check for #${PR}, not a session"
    else
        note "--dry-run: would dispatch a review session for #${PR}"
    fi
    exit 0
fi

if [ "$MODE" = "machine" ]; then
    # A dependency bump: the diff decides, not a session. The check answers 0 clean, 1 refused and 2
    # "could not run", and only the first two are verdicts: posting a FAIL because a token could not be
    # minted files an outage on this host as a review finding on somebody's pull request.
    STATUS=0
    "${REPO}/bin/dependabot-check.py" --pr "$PR" >"${REPO}/tmp/dependabot-${PR}.txt" 2>&1 || STATUS=$?
    WHY=$(cat "${REPO}/tmp/dependabot-${PR}.txt")
    case "$STATUS" in
        0)
            # The pass is posted with --no-merge and merged by the same path the `merge` mode uses. A
            # verdict that merges inline and is then merged again always ends its run on "merge
            # refused", because the second merge has nothing left to merge.
            # The *post* answers 3 on a stale base too - publish-review checks the base before it
            # writes the check run - and `|| die` there left a clean bump with no verdict and no
            # backoff: the queue re-selects it every tick and dies again, so the one case the machine
            # check exists for, a dependabot bump while main moves, never reached the merge.
            rc=0
            "${REPO}/bin/publish-review.py" --pr "$PR" --verdict pass --machine --no-merge \
                --notes "machine-checked: ${WHY}. Deterministic check, no agent review: dependency bumps are reviewed by the gate and a pin-only diff." \
                || rc=$?
            if [ "$rc" -eq 3 ]; then
                note "#${PR}: the base is stale, so no verdict could be posted; re-cutting"
                "${REPO}/bin/recut-pr.py" --pr "$PR" || die "could not re-cut #${PR}"
            elif [ "$rc" -ne 0 ]; then
                die "could not post the machine verdict for #${PR}"
            else
                merge_or_recut "$PR"
            fi
            ;;
        1)
            "${REPO}/bin/publish-review.py" --pr "$PR" --verdict fail --machine \
                --notes "machine-checked: refused - ${WHY}. This needs a review session, not a bump." \
                || die "could not post the refusal for #${PR}"
            ;;
        *)
            die "the dependency check could not run for #${PR} (exit ${STATUS}): $(head -n 1 "${REPO}/tmp/dependabot-${PR}.txt")"
            ;;
    esac
    exit 0
fi

if [ "$MODE" = "merge" ]; then
    # A pass was posted and the merge did not happen (the session died, or GitHub refused at that
    # moment). Finishing it needs no agent: the verdict exists, the gate is green.
    note "merging #${PR} on its posted pass"
    merge_or_recut "${PR}"
    exit 0
fi


# One shared-checkout session at a time: bin/friction-worker.sh and bin/unstick.py take the same flock
# while their sessions run, so a release review never edits the checkout underneath a repair session or
# vice versa. The lock is asked of here, on the agent path only - after the deterministic machine and
# merge branches, which write nothing the other sessions could race - and before the pi-preflight and
# the review budget, because a busy lock is a skip that must cost neither. The fd stays open through
# the session, the verdict check and the push: the claim this lane holds on the checkout lasts as long
# as its session's writes can land.
STATE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
mkdir -p "$STATE"
exec 8>"${STATE}/shared-session.lock"
flock -n 8 || { note "a shared-checkout session is already running; skipping"; exit 0; }

"${REPO}/bin/pi-preflight.sh" >/dev/null || die "the agent runtime is not ready"
PI_HOME=${PI_HOME:-$HOME}
PI_BIN=${PI_BIN:-$(command -v pi || echo "${PI_HOME}/.local/bin/pi")}
SKILL=${CVE_WORKER_SKILL:-${REPO}/skills/exploit-signature-pipeline.md}

LOG_DIR="${FLEET_FILTER_LOG_DIR:-${REPO}/tmp/worker-logs}"
mkdir -p "$LOG_DIR"
LOG="${LOG_DIR}/pr-${PR}-$(date -u +%Y%m%dT%H%M%SZ).log"

PROMPT=$(cat <<PROMPT_END
Finish the release of pull request #${PR} in 17-of-12/fleet-filter. Nobody else will do it: the
session that opened it ran out of time. There is no such thing as a pre-existing issue, and no human is
coming to bail this loop out - this is a machine defending against AI attackers at machine speed, and
what this review finds is yours to fix or refute. Work in ${REPO}. The skill section "Release review" is
the procedure; this is the budget that makes it fit.

BUDGET - the last session spent 56 minutes and 63 bash calls on a two-file diff. That was exploration,
not review. Hold to this:
  * verification is at most TEN tool calls. Past that you are exploring, not verifying - stop and act
    on what you measured.
  * read the files a finding names. Use bash only for a measurement read cannot make: a sha256 of the
    published file, and the test lookup in the next bullet. No git log, no git diff, no grep -r over
    the tree - commits.txt and files.txt in the packet already answer those.
  * do not run bin/check.sh --all; CI runs it. What you run instead is not one test file, it is every
    test file that names a file the diff changes - the contract belongs to whoever asserted it, not to
    whoever wrote the function. One lookup per path in files.txt, and search for the file name, never
    the path, because a test names "prs-needing-review.py" and not "bin/prs-needing-review.py":
        grep -rl --include='test_*.py' -- "prs-needing-review.py" "${REPO}/tests"
    Friction-35. The first fix of #79 changed get()'s exit-code contract, ran the new test file only,
    and CI found the file that pins that contract - tests/unit/test_pr_queue.py, 5 errors. One call
    named it before the push; the miss cost a second republish round and a red gate on the fix itself.
    A lookup that prints nothing for a source change means that file has no test: say so in the notes
    instead of treating the new test as proof.
  * a diff of three files or fewer with no source change is ONE pass. Do not give a version pin the
    procedure of a protocol change.

STAGE 0 - the packet, once.
  bin/review-packet.sh --pr ${PR} --out tmp/review-${PR}
  Run the command; do not go looking for a packet in tmp/. The script decides whether to rebuild: it
  reuses tmp/review-${PR} only when bin/packet-freshness.py can prove that packet still matches pull
  request ${PR}, and it prints "reusing" or "rebuilding" with the reasons. That replaces "reuse it if it
  exists", which cost two reviews - friction-41, a verdict posted on a commit the drift timer had
  replaced, and friction-64, a stage 1 that reviewed PR 83's old head while the pull request had been
  recut - because a packet cannot be trusted for its age just by existing.
  meta.json is what the author claims; commits.txt is what the commits claim; files.txt is scope;
  diff.patch is the content; structure.txt is where each definition sits; published.txt says how to
  read the head exactly as published (the head commit is not in the private checkout). These six are
  the whole repository view you need - a finding about placement is settled from structure.txt, not by
  crawling the tree.

STAGE 1 - reviewer subagent, adversarial, confined to the packet.
  Spawn fleet-filter-reviewer with the packet directory and: assume the change is wrong and try to prove it,
  from the packet only - do not crawl the tree. Content first, then the git record, then style only where
  it obscures meaning. End the dispatch with the two lines its reply is judged against, copied from
  "bin/review-reply.py --contract", which prints exactly:
    VERDICT: PASS|FAIL
    NOTES: <the findings, one line each, or 'none'>
  Friction-229: this ask used to be the four words "Ask for VERDICT plus NOTES", while the agent it
  spawns is told to end with one VERDICT: line and never told about NOTES - two shapes, no way to check
  either, and on PR 206 the reviewer answered with a body and no header, so the controller hand-wrote
  tmp/pr-206-stage1-notes.md as a stand-in for a verdict the reviewer never gave. Save the reply to
  tmp/review-${PR}-stage1.md exactly as it came back (a paraphrase is what hid the missing header) and
  run "bin/review-reply.py tmp/review-${PR}-stage1.md". Exit 1 is a failed dispatch, not something to
  reword: re-dispatch stage 1 once, and if that reply also fails, file the friction report and fail the
  pull request - never write the verdict yourself, because the review is worth what it costs only if a
  reader who did not write the code signed it.
  Exit 2 means the saved reply could not be read - a missing path or undecodable bytes - so re-save
  the reply and run the check again; that is a problem with the save, not a failed dispatch, and it
  must never on its own fail the pull request.

When the environment gets in your way - a command that exits 0 having done nothing, a document that
contradicts the code, a check that cannot run on this host - record it at that moment:

  bin/friction.py add --lane review --cve CVE --kind gate --what "..." --where "path:line" \
    --repro "<the command that fails>"

The adder runs --repro (as argv, with no shell - one command only: no pipes, chains, redirects or
`$(...)`, Q4-02) and refuses the report unless it fails, so a report carries its evidence. Report
the obstacle that cost you the most time, once, when it happens; the cap is three per two hours.

Do not save it for the end of the review. This loop runs unattended: a decision session rules on these
within two hours, an accepted item becomes a queued fix, and a budgeted session works it. An item nobody
records is the obstacle the next session pays for again.

STAGE 2 - verifier subagent, on the findings and nothing else.
  Spawn a SECOND subagent of the same read-only class (fleet-filter-reviewer) - a fresh dispatch, not
  the stage 1 instance, because the lane owns one read-only class and stage 2 asks for a second
  instance of it, not a second name (friction-203: the line named nothing, the session guessed
  general-purpose, and the harness answered "Unknown agent"). Give it the reviewer's findings
  verbatim. Per finding: CONFIRMED with file:line, or REFUTED with a measurement (sha256 of the file
  AS PUBLISHED on the head branch, a count in the evidence, a command's output). Nothing else. This is
  what stops a false finding costing a round - a reviewer here twice reported a hash mismatch by
  hashing the private tree.

STAGE 3 - act, on verified findings only.
  CONFIRMED: fix in ${REPO} on main, and commit the fix under the worktree lock - the checkout is
  shared with the release and drift timers, and an unwrapped commit is how one session's edit
  replaced another's on the same file. One locked command, the add and the commit inside it, and the
  subject comes from bin/commit-lint.py rather than from a draft git refuses: the same call
  bin/publish-public.sh makes for release commits (friction-49), and the reason every review-fix round
  used to cost two commits, the first one rejected (friction-115).
    bin/worktree-lock.sh "pr-review #${PR}: commit fixes" -- \
        bash -c 'cd ${REPO} && git add <the files you fixed> \
            && git commit -m "\$(printf "pr-review #${PR}: %s\n" "<what changed>" \
                 | bin/commit-lint.py --message-file - --compose)"'
  Exit 75 means a writer holds the lock: wait sixty seconds and retry once, and if it is refused
  again, do not commit without the lock - record the refusal in the notes and fail the pull request.
  Then re-publish the SAME branch - with the gate declined, and name why in the same breath
  (friction-239): the BUDGET above refuses to run bin/check.sh --all because CI runs it, and this
  script's export gate IS that command, run a second time on a tree CI is about to measure anyway -
  the run that filed 239 spent its whole 900s window inside step 3b and left its release commit to be
  pushed by hand. The gate stays on for the lanes whose job is the publish (bin/release-cve.sh,
  bin/publish-if-drift.sh); it is off here because this lane already answered "does it pass" with
  "CI runs it". The second flag is the same call's other half: 122 refuses to let a run that gates
  nothing move a head the record passed unless the caller names the override, and every republish of
  an open pull request moves such a head. Nothing merges unmeasured: a merge waits on CI's gate
  check, the same check the --merge-only below waits for, so the tree is still measured before it
  lands - by the run that costs this session nothing.
    bin/publish-public.sh --worktree tmp/public-clone --pr --branch <head branch> \
        --token-file <file with a fresh token from bin/github-token.py> --message "<what changed>" \
        --no-gate --allow-ungated-replace
    bin/publish-open-pr.py --branch <branch> --title "<same title>"      # reuses the open PR
  REFUTED: do not "fix" it; record the measurement in the notes.
  Then, with all three voices, pinning the verdict to the commit the review read - the packet's own
  head_sha, because the branch head may have moved while the review ran (friction-41):
    bin/publish-review.py --pr ${PR} --verdict <pass|fail> --head <head_sha from tmp/review-${PR}/meta.json> \
      --notes "reviewer (adversarial): ... |
      verifier: confirmed <list> / refuted <list> + measurement | verified by primary: what I opened"
    bin/publish-review.py --pr ${PR} --merge-only     # on pass, once the gate reports success
  If that exits 3 the base is stale: bin/recut-pr.py --pr ${PR}. Do not retry the merge.

Never open a second pull request for the same work. A FAIL naming file and line is a better outcome
than a merge nobody checked.
PROMPT_END
)

note "log: ${LOG}"
set +e
# The review lane has its own daily budget. Without one, a queue of release pull requests can spawn a
# ninety-minute session every ten minutes for as long as the queue lasts.
if ! "$(repo_python)" "$REPO/bin/budget.py" --kind review --check; then
    echo "pr-review-worker: review budget spent for today; exiting" >&2
    exit 0
fi
# A failed spend used to be swallowed by `|| true`, which ran the session unbudgeted: the same defect
# the friction lane already fixed, in the lane that reviews the most.
"$(repo_python)" "$REPO/bin/budget.py" --kind review --spend >/dev/null || {
    echo "pr-review-worker: the review budget could not be spent; refusing to run unbudgeted" >&2
    exit 1
}

# The session itself is not wrapped in the worktree lock: it runs up to ${TIMEOUT} seconds, and
# holding the lock across the whole review would refuse the release and drift timers for the entire
# session - the lock serializes writes to the checkout, not a three-hour review. The write this
# session makes to the checkout is the fix commit, and STAGE 3 above commits it through
# bin/worktree-lock.sh, which is where the lock belongs.
# The children get the lane's locks closed (8: the shared-session lock taken above, 9: this lane's)
# and, for the watchdog, its stdio redirected: an inherited lock fd keeps the lock held long after
# this worker exits, and an orphaned watchdog holding the shared lock and the dispatch pipe stalled
# every other lane on 2026-12-24 (friction-219).
( cd "$REPO" && stdbuf -oL -eL timeout "$TIMEOUT" "$PI_BIN" --print --approve --skill "$SKILL" \
    --append-system-prompt "$PROMPT" "Begin. Review it and finish the release, or fail it honestly." ) \
    >"$LOG" 2>&1 8>&- 9>&- &
SESSION_PID=$!
# One shared watchdog: it measures the age of the newest signal (log, commit, worktree file, pi
# transcript) and stops the session at STALL_MINUTES. Its transcript lookup is scoped to this checkout's
# session directory - the old glob `*fleet-filter*` was satisfied by any concurrent friction or CVE
# session, so a stalled review never registered as stalled.
PI_HOME="$PI_HOME" "$REPO/bin/stall-watch.sh" --pid "$SESSION_PID" --log "$LOG" --worktree "$REPO" \
    --minutes "$STALL_MINUTES" --label pr-review </dev/null >/dev/null 2>&1 8>&- 9>&- &
WATCHDOG_PID=$!
wait "$SESSION_PID"; STATUS=$?
kill "$WATCHDOG_PID" 2>/dev/null || true
set -e
if [ -f "$LOG.stalled" ]; then
    note "the review session stalled for ${STALL_MINUTES} minutes; pull request #${PR} is still open"
    rm -f "$LOG.stalled"
    exit 1
fi

if [ "$STATUS" -ne 0 ]; then
    note "review session exited ${STATUS}; pull request #${PR} may still be open"
    exit "$STATUS"
fi
#
# Whatever the session did, the pull request answers for it: a verdict that is not there is said out
# loud instead of reported as success. This block used to ask the queue, and the queue could not answer
# it. The selector was run WITHOUT
# --claim, so claim() looked at this worker's own claim file - written minutes ago above, and released
# by the EXIT trap only after this line - read it as another holder's, skipped the pull request as
# "claimed", and printed either nothing or a different pull request. "Not in the output" was then read
# as "it has a verdict", which made the alarm below unreachable: it fired for no session, including
# one that wrote nothing at all, and the selector's own exit 2 (could not look) was swallowed by
# `|| true` and read the same way.
#
# So the question is asked of the pull request instead: --verdict-of reads this pull request's own
# agent-review check run, the read classify() already makes, and answers in three codes. 1 (no
# verdict) and 2 (could not look) both fail the unit, because a session that exits 0 having written
# nothing is the outcome this lane exists to catch.
VERDICT_STATUS=0
VERDICT=$("$(repo_python)" "${REPO}/bin/prs-needing-review.py" --verdict-of "$PR") || VERDICT_STATUS=$?
case "$VERDICT_STATUS" in
    0) note "pull request #${PR} has an agent-review verdict: ${VERDICT}" ;;
    1) note "pull request #${PR}: the session exited 0 and posted no agent-review verdict; the release is not finished"
       exit 1 ;;
    *) note "cannot look: the verdict of #${PR} could not be read (exit ${VERDICT_STATUS}); this is not a success"
       exit 2 ;;
esac

# The verdict merges on GitHub; the commits the session made are in this checkout. Nothing used to push
# them to the private remote, so private origin/main lagged its own working main after every review -
# observed on 2026-12-07, when public main held the merge and origin/main did not. The push is its own
# script because the dispatcher retries it at the end of every pass: a failure here on a lane that then
# has nothing to do would never be retried.
# Say what actually happened: a pass merges on GitHub and a fail does not, and this line is reached on
# either verdict, so it names the verdict instead of claiming a merge that may never have happened.
"${REPO}/bin/push-private.sh" || note "pull request #${PR} has its verdict, but the private remote is behind"
