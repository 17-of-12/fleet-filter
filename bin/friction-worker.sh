#!/bin/bash
# friction-worker.sh - one session per accepted friction item, until the environment stops being wrong.
#
# The loop had lanes for CVEs, for pull requests and for candidates, and none for its own defects: an
# accepted friction item was a paragraph in the digest and then somebody's afternoon. This is the work
# half of that lane; bin/friction-dispatch.py is the intake half.
#
# Same discipline as the other lanes, deliberately: a lane lock, the day's session budget, an attempt
# ceiling per item, a prompt that names the destination and the prohibition, and a report back into the
# ledger through bin/friction.py action.
#
# Usage: friction-worker.sh [--dry-run] [--queue DIR] [--timeout SECONDS]
# Exit status: 0 nothing to do or the item is closed; 1 the session failed or the item was parked.
set -u -o pipefail -e

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
STATE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
QUEUE="${FLEET_FILTER_FRICTION_QUEUE:-$STATE/friction-queue}"
LOCK="${FLEET_FILTER_FRICTION_LOCK:-$REPO/tmp/run/friction.lock}"
# Measured over 22 sessions: median 14 minutes, longest 30. Two hours is generous on purpose - the
# ceiling is a backstop for a hang, not a budget - and the friction lane is a small fix lane where a
# truncated session simply wastes the attempt.
TIMEOUT="${FLEET_FILTER_FRICTION_TIMEOUT:-7200}"
MAX_ATTEMPTS="${FLEET_FILTER_FRICTION_ATTEMPTS:-2}"
DRY_RUN=0

# The repository venv when it exists, otherwise the interpreter on PATH.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --queue) QUEUE=${2:?--queue needs a directory}; shift 2 ;;
        --timeout) TIMEOUT=${2:?--timeout needs seconds}; shift 2 ;;
        --help|-h) sed -n '3,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "friction-worker: unknown argument: $1" >&2; exit 2 ;;
    esac
done

[ -d "$QUEUE" ] || { echo "friction-worker: no friction queue at $QUEUE" >&2; exit 0; }

mkdir -p "$(dirname "$LOCK")"
exec 9>"$LOCK"
flock -n 9 || { echo "friction-worker: a friction session is already running" >&2; exit 0; }

# The session works in the shared checkout, so it must not start on top of somebody else's in-flight
# work: the first real run found the tree holding another session's staged changes and could not commit
# its own fix. Refusing is the correct outcome, and it costs nothing but a tick.
# Another session's in-flight work is a modified tracked file, and that is what this refuses. An
# untracked file with no directory of its own (`?? sys`) is not in-flight work and no scoped commit
# will ever pick it up: a 22 MB ImageMagick PostScript with that name was written into this checkout by
# something outside the project three times on 2026-12-12, and it refused every friction pass for the
# evening. Those are reported and ignored; everything else still blocks.
PORCELAIN=$(git -C "$REPO" status --porcelain 2>/dev/null)
# `|| true` on both: `grep` exits 1 when it selects nothing, the line is an assignment under
# `set -e -o pipefail`, and a clean tree therefore killed the worker silently - exit 1 in zero seconds
# with no message at all, which the lane recorded as a failed session from 04:33 on 2026-12-13.
DIRTY=$(printf '%s\n' "$PORCELAIN" | { grep -vE '^\?\? [^/]+$' || true; } | head -5)
STRAY=$(printf '%s\n' "$PORCELAIN" | { grep -E '^\?\? [^/]+$' || true; } | head -5)
if [ -n "$STRAY" ]; then
    echo "friction-worker: ignoring untracked file(s) at the checkout root, which no commit will take:" >&2
    printf '  %s\n' "$STRAY" >&2
fi
if [ -n "$DIRTY" ]; then
    # Naming the paths is the difference between "a lane is blocked" and "this file is why".
    echo "friction-worker: the checkout has uncommitted work; not starting a session on top of it:" >&2
    printf '  %s\n' "$DIRTY" >&2
    exit 0
fi

# One shared-checkout session at a time: bin/unstick.py takes the same flock while its session runs, so a
# friction fix and a pipeline repair never edit the same checkout at once. Busy is a skip, not a failure.
# The lock is taken HERE, before the item is selected, its attempt incremented or the budget spent: the
# old point - at session launch - left an attempt recorded and a budget spent on every tick that then
# found a repair session already in the checkout, and the queue aged while no work happened.
mkdir -p "$STATE"
exec 8>"${STATE}/shared-session.lock"
flock -n 8 || { echo "friction-worker: a shared-checkout session is already running; skipping" >&2; exit 0; }

# The first item that still needs work, not the first file on disk: closing an item writes the ledger
# and leaves its queue file, so `ls | head -1` would hand the session an item that is already done.
# `actionable` is the ledger's own answer to "what is left".
# An actionable item is not always a queued one: the ledger predates the queue, so a few accepted
# items have no file. They are named and skipped rather than blocking the lane, because the item
# exists and somebody should see it - the dispatch pass files new ones.
# A ledger that would not answer is not a queue that is empty. The first version piped the query
# through `2>/dev/null`, so a missing script or a ledger error printed nothing, matched the empty
# message byte for byte, and exited 0 - a broken lane that reports success every tick.
ITEM=
if ! ACTIONABLE=$("$(repo_python)" "$REPO/bin/friction.py" actionable 2>&1); then
    echo "friction-worker: the ledger query failed; an unreadable ledger is not an empty queue" >&2
    printf '%s\n' "$ACTIONABLE" >&2
    exit 1
fi
for id in $(printf '%s\n' "$ACTIONABLE" | awk '{print $1}'); do
    if [ -f "$QUEUE/friction-${id}.json" ]; then ITEM="$QUEUE/friction-${id}.json"; break; fi
    echo "friction-worker: friction-${id} is actionable but has no queue file" >&2
done
[ -n "$ITEM" ] || { echo "friction-worker: friction queue is empty"; exit 0; }
ID=$(basename "$ITEM" .json)
FRICTION_ID=$(sed -n 's/.*"friction_id": *\([0-9]*\).*/\1/p' "$ITEM" | head -1)
[ -n "$FRICTION_ID" ] || { echo "friction-worker: $ITEM has no friction_id" >&2; exit 1; }
ATTEMPTS_FILE="${ITEM%.json}.attempts"
ATTEMPTS=$(( $(cat "$ATTEMPTS_FILE" 2>/dev/null || echo 0) + 1 ))

if [ "$DRY_RUN" = 1 ]; then
    echo "friction-worker: would work ${ID} (attempt ${ATTEMPTS} of ${MAX_ATTEMPTS})"
    exit 0
fi

if [ "$ATTEMPTS" -gt "$MAX_ATTEMPTS" ]; then
    mkdir -p "$QUEUE/blocked"
    printf '%s\n' "gave up after ${MAX_ATTEMPTS} attempt(s); the audit pass re-judges the parked item on its own proof" > "${ITEM%.json}.reason"
    mv "$ITEM" "$QUEUE/blocked/" 2>/dev/null || true
    "$(repo_python)" "$REPO/bin/friction.py" action "$FRICTION_ID" --what gave-up >/dev/null 2>&1 || true
    echo "friction-worker: ${ID} hit its attempt ceiling; moved to the blocked queue" >&2
    exit 1
fi

if ! "$(repo_python)" "$REPO/bin/budget.py" --kind friction --check; then
    echo "friction-worker: today's friction-session budget is spent" >&2
    exit 0
fi
# Record the attempt, then spend. The other order charged a session whose attempt write failed (twice on
# 2026-12-07, Permission denied), leaving the budget decremented with no trace that work was attempted.
printf '%s\n' "$ATTEMPTS" > "$ATTEMPTS_FILE" || { printf 'friction-worker: cannot record attempt in %s\n' "$ATTEMPTS_FILE" >&2; exit 1; }
"$(repo_python)" "$REPO/bin/budget.py" --kind friction --spend >/dev/null || {
    printf 'friction-worker: the budget could not be spent; the attempt is recorded but no session starts\n' >&2
    exit 1
}

# A friction item is its own shape, so parse it as JSON rather than with `sed -n 's/.*"what": *"\(.*\)".*/\1/p'`,
# which truncated at the first escaped quote and matched a nested object's key just as happily. It is not
# a work-queue item either: bin/queue-item.py refuses it for the fields the CVE schema requires, so this
# reads the file directly instead of pretending the two schemas are one.
read_field() {
    "$(repo_python)" -c 'import json, sys
try:
    print(json.load(open(sys.argv[1])).get(sys.argv[2]) or "")
except Exception:
    print("")' "$ITEM" "$1"
}
WHAT=$(read_field what)
WHERE=$(read_field where)
KIND=$(read_field kind)

PROMPT=$(cat <<PROMPT_END
Fix one defect in this project's own tooling. The report below was written by a session that hit the
defect while working, and a decision lane accepted it as real. That is the whole task.

You are running unattended, as part of an automated release loop. There is no human in this conversation
and nobody is waiting to be consulted: you are the operator for this task. Decide, act, and record what
you decided. A question left in a report is the same as no decision - the next tick starts another session
on the same item and the loop learns nothing. This project is a machine defending against AI attackers at
machine speed; a human cannot react at that speed and no human is coming to bail you out. There is no
such thing as a pre-existing issue: what you see is yours to fix, and finishing the task keeps the
defence running.

  item:     ${ID} (friction ledger entry ${FRICTION_ID})
  kind:     ${KIND}
  what:     ${WHAT}
  where:    ${WHERE}

Work in ${REPO}. The defect is in the tooling, not in the product: the fix belongs in the script, doc or
gate named above, and the test that would have caught it belongs beside it.

Rules:
- Do not weaken a gate or a test to make it pass, and do not edit an unrelated file to bundle a cleanup.
- When the right fix is a scope or policy call - what the project should defend, what a host is allowed
  to run, what an acceptable cost is - make the call you can defend, choose the conservative option, and
  say in the commit body which call you made and what would change it. Do not stop and wait: record the
  decision and, if a later report disagrees, it arrives as new evidence rather than as a blocked queue.
- Run the checks that matter for what you changed AND `bin/check.sh --all` before committing. The
  targeted set is every test file that names a file you changed, looked up by file name and not by
  path - a test holds the string prs-needing-review.py, not bin/prs-needing-review.py:
      grep -rl --include='test_*.py' -- "prs-needing-review.py" "${REPO}/tests"
  Friction-35 is why the targeted set exists (a fix changed get()'s exit code and the contract pin
  went red in CI); friction-240/244 are why the full gate is now mandatory as well (a renamed bash
  array broke a python parser that no filename grep could see, and the red commit reset the loop's
  clean stretch and cost an unstick session). `bin/check.sh --all` exits 0 passed, 1 the tree is
  wrong, 75 another lane holds the cargo lock - no verdict, so do not commit or change the tree for
  75; sleep 60 and retry (up to 15 times).
- Commit only after that gate passed, with the gate, the commit and the recorded answer in one
  worktree-locked section so no merge can land between them:
    bin/worktree-lock.sh "friction-${FRICTION_ID}: gate, commit, record" -- \
        bash -c 'cd ${REPO} && bin/check.sh --all && git add <the files you fixed> && git commit -F <message file> && python3 bin/goals.py record-gate --exit 0 --tail "check.sh --all passed"'
  Exit 75 means another writer holds the worktree lock: wait sixty seconds and retry. Write the
  message to a file and run `python3 bin/commit-lint.py --message-file <file>` before the locked
  section; a message the linter refuses must not be committed. The body names friction item
  ${FRICTION_ID}. Then run:
    bin/friction.py action ${FRICTION_ID} --what done --commit <sha>
  If work is needed but unfinished, run the same command with --what attempt instead.
- Do NOT file a friction item because it is the end of a session. File one only when the environment
  blocked you from something you were trying to do, and say which command or path it cost you. A
  preference ("would be nicer if") is refused by the gate, and a report that names nothing checkable is
  refused before a session ever sees it.
- Report at the end: what you changed, the commands you ran and their output, what you did not do and
  why, and anything the environment did that surprised you - a surprise is a new friction item, filed
  with bin/friction.py add --lane worker --kind <tool|doc|gate|host|prompt> --what '...' --where 'path:line'
  --repro '<the command that fails>'. The adder runs the command as argv with no shell and refuses the
  report if it exits 0, so what you file is a failure you saw, not one you inferred. --repro is one
  command only - no pipes, `&&`/`;` chains, redirects, `$(...)` or `sh -c '...'` (Q4-02: the stored
  proof is re-run by the gate without a shell) - and it runs from inside the repository checkout,
  which is where you file it from.
PROMPT_END
)

STALL_MINUTES="${FRICTION_STALL_MINUTES:-20}"
LOG="${FLEET_FILTER_LOG_DIR:-$REPO/tmp/worker-logs}/friction-${FRICTION_ID}-$(date -u +%Y%m%dT%H%M%SZ).log"
mkdir -p "$(dirname "$LOG")"
echo "friction-worker: ${ID} attempt ${ATTEMPTS}; log ${LOG}"

STATUS=0
# Resolve the session binary once, the way the CVE and review workers do: $PI_BIN, else `command -v pi`,
# else the $PI_HOME install path. The first version of this only did `command -v pi`, so on the host that
# motivated it - a systemd unit with a thin PATH and pi at ~/.local/bin/pi, where the sibling lanes do
# find pi - the friction lane still refused on every pass. The fallback is what makes it parity.
PI_HOME=${PI_HOME:-${HOME:-}}
PI_BIN=${PI_BIN:-$(command -v pi || echo "${PI_HOME}/.local/bin/pi")}
[ -x "$PI_BIN" ] || { printf 'friction-worker: no pi at %s; set PI_BIN or PI_HOME\n' "$PI_BIN" >&2; exit 1; }
# The friction lane was the one lane with no watchdog at all while its header claimed parity: a session
# that stopped producing output held the lane until the wall-clock ceiling. The shared watcher gives it
# the same rule as the other two, which is why the rule lives in one file.
# Both children get the lane's locks closed (8: the shared-session lock, 9: this lane's) and, for the
# watchdog, its stdio redirected: a pi session runs for hours and spawns its own children, and an
# inherited lock fd keeps the lock held long after this worker exits - the orphaned watchdog that held
# the shared lock and the dispatch pipe after its session died is what stalled every other lane on
# 2026-12-24 (friction-219).
( cd "$REPO" && stdbuf -oL -eL timeout "$TIMEOUT" "$PI_BIN" -p "$PROMPT" ) >>"$LOG" 2>&1 8>&- 9>&- &
SESSION_PID=$!
PI_HOME="$PI_HOME" "$REPO/bin/stall-watch.sh" --pid "$SESSION_PID" --log "$LOG" --worktree "$REPO" \
    --minutes "$STALL_MINUTES" --label friction-worker </dev/null >/dev/null 2>&1 8>&- 9>&- &
WATCHDOG_PID=$!
wait "$SESSION_PID" || STATUS=$?
kill "$WATCHDOG_PID" 2>/dev/null || true

# Name the stall (the killed session reads as exit 143) instead of letting it pass as a plain failure,
# but still let the ledger decide: a session that recorded its fix and then went quiet is done, not
# merely attempted.
if [ -f "${LOG}.stalled" ]; then
    echo "friction-worker: ${ID} session stalled for ${STALL_MINUTES} minutes; see ${LOG}" >&2
    rm -f "${LOG}.stalled"
fi

# The item is closed only on the ledger's word: an agent that says it fixed something has not recorded
# a fix, and the fold is what the next dispatch run reads.
OUTCOME=$("$(repo_python)" "$REPO/bin/friction.py" status "$FRICTION_ID" 2>/dev/null || echo unknown)
if [ "$OUTCOME" = "done" ]; then
    mv "$ITEM" "$ITEM.done"
    rm -f "$ATTEMPTS_FILE"
    echo "friction-worker: ${ID} closed"
    exit 0
fi

# `attempt` only when nothing was already recorded: the first version overwrote a `done` written by the
# session with an attempt, which reopened an item that had been fixed.
if [ "$OUTCOME" != "done" ] && [ "$OUTCOME" != "gave-up" ]; then
    "$(repo_python)" "$REPO/bin/friction.py" action "$FRICTION_ID" --what attempt >/dev/null 2>&1 || true
fi
echo "friction-worker: ${ID} is not closed (exit ${STATUS}); the next tick retries it" >&2
exit 1
