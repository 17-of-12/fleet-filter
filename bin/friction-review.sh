#!/bin/bash
# friction-review.sh - decide the pending friction reports, so a person is not the valve.
#
# The friction lane shipped with a person deciding which reports become work. That gate stopped progress
# for the same reason every human gate does here: it needs somebody to sit down, and the loop generates
# reports faster than a person reads them. This is the decision stage the CVE funnel already has: one
# bounded session reads every pending item, decides accept or reject with a reason from a closed set, and
# writes the decision into the ledger. bin/friction-dispatch.py then queues whatever was accepted.
#
# Recurrence is part of the input: an obstacle reported five times in a week outranks a one-off, and
# bin/friction-report.py supplies the counts.
#
# Usage: friction-review.sh [--dry-run] [--limit N] [--timeout SECONDS]
# Exit status: 0 nothing pending or decisions filed; 1 the session failed (124 when the session timed
# out, the code timeout(1) returns); 2 the ledger is unreadable.
set -u -o pipefail -e

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
STATE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
LEDGER="${FLEET_FILTER_FRICTION:-$STATE/friction.jsonl}"
LOCK="${FLEET_FILTER_FRICTION_LOCK:-$REPO/tmp/run/friction.lock}"
TIMEOUT="${FLEET_FILTER_FRICTION_REVIEW_TIMEOUT:-1800}"
LIMIT=40
DRY_RUN=0

# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --limit) LIMIT=${2:?--limit needs a number}; shift 2 ;;
        --timeout) TIMEOUT=${2:?--timeout needs seconds}; shift 2 ;;
        --help|-h) awk 'NR == 1 {next} /^#/ {sub(/^# ?/, ""); print; next} {exit}' "$0"; exit 0 ;;
        *) echo "friction-review: unknown argument: $1" >&2; exit 2 ;;
    esac
done

# Evidence first, judgement second. The gate refuses reports that name no path or command, and reports
# that describe a preference rather than a defect; those never reach a session. It also files the
# repeat-sighting accepts itself, which is the cheapest decision in the ledger.
"$(repo_python)" "$REPO/bin/friction-gate.py" --apply 2>&1 | tail -2 || true
PENDING=$("$(repo_python)" "$REPO/bin/friction-report.py" --pending --limit "$LIMIT" --json)
COUNT=$(printf '%s' "$PENDING" | "$(repo_python)" -c 'import json,sys; print(len(json.load(sys.stdin)))')
[ "$COUNT" -gt 0 ] || { echo "friction-review: no pending items"; exit 0; }

REPORT=$("$(repo_python)" "$REPO/bin/friction-report.py" --recurring --days 14 2>/dev/null || true)

PROMPT=$(cat <<PROMPT_END
Decide which of these friction reports this project should act on. Each was written by a session at the
moment the environment got in its way. Your job is the decision stage, not the fix: accept the ones that
describe a real defect in the project's own tooling, docs or gates, and reject the rest with a reason.

You are the authority here. This is an unattended loop with no human in it: there is no reviewer to defer
to and nobody to ask. A report you leave undecided is one the loop will not fix, so decide every one, and
let the reason carry the doubt instead of silence. This project is a machine defending against AI
attackers at machine speed - the operator cannot react at that speed, no human is coming to bail you
out, and there is no such thing as a pre-existing issue: what reaches you is yours to settle.

Every item below already passed a deterministic gate: it names a path, a command or an observable
failure, and it is not merely a preference. Your judgement is the second opinion, not the first filter.

What decides an accept:
- the report names a defect that costs time or can mislead: a command that exits 0 having done nothing, a
  document that contradicts the code, a gate that cannot see what it claims to check, a default that
  surprises every session that touches it.
- the recurrence count is evidence. An item seen several times is a defect even if each sighting looked
  small; an item seen once and already fixed is not.

What decides a reject, from this closed set (use the code exactly):
- already-fixed          the tree already does what the report asks; say which commit or file
- not-a-defect           the behaviour was correct and the report misread it
- duplicate              the same defect is reported under another item; name that id
- scope-call             the defect is real but fixing it changes what the project is for - its targets,
                         its promise, its cost. Accept it if the conservative fix is obvious; use this
                         reason only when two defensible fixes disagree about the project's direction.
- unactionable           the report is too vague to turn into a change; say what would make it actionable

Reply with ONE JSON object per line and nothing else, for every item:
  {"id": 12, "decision": "accept", "why": "one sentence naming the defect and what fixing it changes"}
  {"id": 13, "decision": "reject", "reason": "already-fixed", "why": "bin/x.py has done this since abc1234"}

Do not edit any file. Do not run the gate. You are deciding, and the queue is written from your answer.

PENDING ITEMS:
${PENDING}

RECURRING THEMES, last 14 days (count, kind, path, ids):
${REPORT}
PROMPT_END
)

if [ "$DRY_RUN" = 1 ]; then
    echo "$PROMPT"
    exit 0
fi

mkdir -p "$(dirname "$LOCK")"
exec 9>"$LOCK"
flock -n 9 || { echo "friction-review: a friction session is already running" >&2; exit 0; }

if ! "$(repo_python)" "$REPO/bin/budget.py" --kind friction-review --check; then
    echo "friction-review: today's friction-review budget is spent" >&2
    exit 0
fi
"$(repo_python)" "$REPO/bin/budget.py" --kind friction-review --spend >/dev/null || true

LOG="${FLEET_FILTER_LOG_DIR:-$REPO/tmp/worker-logs}/friction-review-$(date -u +%Y%m%dT%H%M%SZ).log"
mkdir -p "$(dirname "$LOG")"
echo "friction-review: deciding ${COUNT} item(s); log ${LOG}"

STATUS=0
# Same resolution the worker carries: a lane started with a thin PATH (a unit, the dispatcher) must fail
# with a sentence, not `timeout: No such file or directory` and exit 127.
PI_BIN=${PI_BIN:-$(command -v pi || echo "${PI_HOME:-$HOME}/.local/bin/pi")}
[ -x "$PI_BIN" ] || { printf 'friction-review: no pi at %s; set PI_BIN\n' "$PI_BIN" >&2; exit 1; }
timeout "$TIMEOUT" "$PI_BIN" -p "$PROMPT" 2>&1 | tee -a "$LOG" >/dev/null || STATUS=$?

# The decisions are whatever the ledger can parse. An item the session did not answer stays undecided,
# which is not an accept: the next run sees it again rather than a session spending a hour on it.
"$(repo_python)" - "$LOG" "$LEDGER" "$REPO" <<'PY'
import importlib.util, json, os, pathlib, sys, time

log, ledger, repo = sys.argv[1], sys.argv[2], sys.argv[3]
ALLOWED = {"already-fixed", "not-a-defect", "duplicate", "scope-call", "unactionable"}
raw = pathlib.Path(log).read_text(errors="replace")

# One writer per stream, and for this stream that writer is bin/friction.py: it owns the record shape,
# the last-record-wins fold and the ledger lock, and both writers of the stream - a session reporting an
# obstacle and this lane filing the ruling on one - go through it. Two hand-written appends is how the
# fold and the id allocation drifted apart before (friction-3: an unlocked read-modify-write erased a
# decision in 11 of 40 measured runs), so the appends move to the journal *through that module* rather
# than through a second copy of the same logic here. `ledger` is only the stream's old file name now.
spec = importlib.util.spec_from_file_location("friction_ledger",
                                              os.path.join(repo, "bin", "friction.py"))
friction = importlib.util.module_from_spec(spec)
spec.loader.exec_module(friction)

filed = 0
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
# The read and the appends are one critical section, the way friction.py's own revise() is: the fold
# decides what is already decided, so a report landing between the read and the write would be judged
# against a fold that never saw it.
with friction.lock(ledger):
    known = friction.fold(friction.read(ledger))
    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{") or '"decision"' not in line:
            continue
        try:
            verdict = json.loads(line)
        except ValueError:
            continue
        item_id = verdict.get("id")
        if item_id not in known or "decision" in known[item_id]:
            continue
        decision = verdict.get("decision")
        if decision == "accept":
            record = {"decision": "accept", "why": verdict.get("why", ""), "decided_by": "friction-review"}
        elif decision == "reject" and verdict.get("reason") in ALLOWED:
            record = {"decision": "reject", "reason": verdict["reason"],
                      "why": verdict.get("why", ""), "decided_by": "friction-review"}
        else:
            # A reject with an off-list reason is not a decision; leaving it undecided is honest.
            continue
        record.update({"id": item_id, "at": now})
        friction.write_record({**known[item_id], **record}, ledger)
        filed += 1

print("friction-review: %d decision(s) filed" % filed)
PY
exit "$STATUS"
