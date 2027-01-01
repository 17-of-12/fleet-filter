#!/bin/bash
# Turn the latest triage window into candidates, and hand only the new ones to a review session.
#
# The gap this closes: everything between "triage found four things with an exploitation signal" and
# "a worker session is queued" was two commands somebody ran by hand. That is the difference between a
# pipeline and a toolkit, and it is why nothing happened on days nobody typed them.
#
# Rules it follows:
#   - the decision ledger is the record of what has been reviewed, so a candidate that already has a
#     decision is never sent to another session;
#   - a candidate whose reviews have produced no decision three times in a row is blocked with a
#     recorded reason in that ledger: "missing" is not a decision, but re-offering it costs a fresh
#     review session on every hourly run;
#   - no candidates is a no-op, not an error, because most runs of this will find nothing.
set -u -o pipefail

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

# The repository venv when it exists, otherwise the interpreter on PATH. The published tree has no
# .venv, and a relative path is also wrong for any caller whose cwd is not the repository.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"


# Everything below defaults to $FLEET_FILTER_STATE, so that one variable moves the whole install -
# which is what "path-configurable, a config change rather than a port" in the runbook means - while
# each path stays overridable on its own.
STATE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
TRIAGE_DIR="${FLEET_FILTER_TRIAGE:-$STATE/triage}"
DECISIONS="${FLEET_FILTER_DECISIONS:-$STATE/candidate-decisions.jsonl}"
WORK="${FLEET_FILTER_INTAKE_WORK:-$STATE/intake}"
LOCK="${FLEET_FILTER_INTAKE_LOCK:-$STATE/candidate-intake.lock}"
DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

cd "$REPO" || exit 1
mkdir -p "$WORK"
exec 9>"$LOCK" || exit 1
flock -n 9 || { echo "candidate-intake: another run holds the lock"; exit 0; }

# The newest triage run that has raw inputs on disk: an older window is still a valid window, and a run
# that failed halfway leaves a directory without raw/.
LATEST=$(find "$TRIAGE_DIR" -mindepth 1 -maxdepth 2 -type d -name raw -printf '%h\n' 2>/dev/null | sort | tail -1)
[ -n "$LATEST" ] || { echo "candidate-intake: no triage run with raw inputs under $TRIAGE_DIR"; exit 0; }
NVD="$LATEST/raw/nvd.json"; KEV="$LATEST/raw/kev.json"; EPSS="$LATEST/raw/epss.csv.gz"
[ -f "$NVD" ] || { echo "candidate-intake: $NVD is missing; nothing to read"; exit 0; }

ARGS=(--nvd "$NVD" --json "$WORK/candidates.json" --generated "$(basename "$LATEST")")
[ -f "$KEV" ] && ARGS+=(--kev "$KEV")
[ -f "$EPSS" ] && ARGS+=(--epss "$EPSS")
"$(repo_python)" bin/web-candidates.py "${ARGS[@]}" >/dev/null || {
    echo "candidate-intake: web-candidates failed"; exit 1; }

# Global critical-CVE assessment supplies hot catalog candidate_http rows the estate-shaped
# web-candidates pass does not see. Merge them into the same candidate document so the existing
# journal fold, missing cap and candidate-review path remain the single decision point.
SELECT_INPUT="$WORK/candidates.json"
if [ -x "$REPO/bin/critical-assess.py" ] && [ -x "$REPO/bin/critical-candidates.py" ]; then
    ASSESS="$LATEST/critical-assess.json"
    if [ ! -f "$ASSESS" ]; then
        ASSESS="$WORK/critical-assess.json"
        "$(repo_python)" "$REPO/bin/critical-assess.py" --nvd "$NVD" --out "$ASSESS" \
            || { echo "candidate-intake: critical-assess failed; web candidates only" >&2; ASSESS=""; }
    fi
    if [ -n "$ASSESS" ]; then
        rm -f "$WORK/merged.json"
        CC_ARGS=(--assessment "$ASSESS" --nvd "$NVD" --web "$WORK/candidates.json"
                 --json "$WORK/merged.json" --generated "$(basename "$LATEST")")
        [ -f "$KEV" ] && CC_ARGS+=(--kev "$KEV")
        [ -f "$EPSS" ] && CC_ARGS+=(--epss "$EPSS")
        "$(repo_python)" "$REPO/bin/critical-candidates.py" "${CC_ARGS[@]}" \
            || echo "candidate-intake: catalog merge failed; web candidates only" >&2
        [ -f "$WORK/merged.json" ] && SELECT_INPUT="$WORK/merged.json"
    fi
fi

# Review only what has not been decided. The ledger is append-only and bin/loop-state.py fold() is the
# only read of it, so this selector and the dispatcher ask the same function and a retraction moves both
# their answers or neither. The revision before this one kept a second, inline fold here - a `try:`
# without an `except`, which did not parse - and the two folds disagreed about malformed rows.
"$(repo_python)" - "$SELECT_INPUT" "$DECISIONS" "$WORK/new.json" "${REPO}/bin/loop-state.py" "$DRY_RUN" "$STATE" <<'PY'
import datetime
import importlib.util
import json
import os
import sys

candidates, decisions, out, state_module, dry_run_arg, state = sys.argv[1:7]
# The shell's DRY_RUN is a 0/1 string, and a non-empty string is truthy: compare, do not cast.
dry_run = dry_run_arg == "1"
rows = (json.load(open(candidates)).get("queue") or [])
spec = importlib.util.spec_from_file_location("loop_state", state_module)
loop_state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(loop_state)
# The block row below is written through the journal's candidate stream, the same writer path every
# other decision uses - the ledger `decisions` names is that stream's old file, and the journal lives
# in `state`. Writing the old file here would put this lane's rows where the dual read stops looking
# the moment the file is renamed.
spec = importlib.util.spec_from_file_location("candidate_journal",
                                              os.path.join(os.path.dirname(state_module),
                                                           "journal.py"))
journal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journal)
# fold() gives one verdict per id, last record winning, with a "retracted" row removing the verdict it
# names. Only a real disposition counts as decided: a "missing" row means the review session never
# answered (usually a timeout) and treating that as permanent is how a candidate is silently dropped
# for the life of the project.
verdicts = loop_state.fold(decisions)
seen = {cve for cve, row in verdicts.items() if row.get("decision") in ("accept", "reject")}
# But re-offering an unanswered candidate on every hourly run is not free: each offering is a fresh
# review session, and a question that has gone unanswered three times in a row is one a session has
# to look at. The streak counts consecutive "missing" rows only - accept, reject and a retraction
# all end it - and once it is spent the candidate is blocked in the shared ledger with the reason,
# which is what keeps every later run, and the other intake path, from offering it.
streak = {}
for row in loop_state.candidate_rows(decisions):
    cve = row.get("id")
    if not cve:
        continue
    streak[cve] = streak.get(cve, 0) + 1 if row.get("decision") == "missing" else 0
MISSING_CAP = 3
blocked = []
for row in rows:
    cve = row.get("id")
    # A triage window lists a CVE once per NVD entry, so the same id can appear on two rows. The
    # ledger is append-only: without the `blocked` check the second occurrence appended a second,
    # byte-identical reject row and the run reported "2 blocked" for one candidate.
    if not cve or cve in seen or cve in blocked or streak.get(cve, 0) < MISSING_CAP:
        continue
    blocked.append(cve)
    if not dry_run:
        entry = {"id": cve, "decision": "reject", "reason": "review-never-answered",
                 "why": "blocked after %d consecutive reviews with no decision; a session has to "
                        "re-review it (bin/loop-state.py retract %s restores it)" % (streak[cve], cve),
                 "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 "by": "candidate-intake",
                 "product": row.get("product"), "kev": row.get("kev"), "epss": row.get("epss")}
        journal.append("candidate", entry, state=state, old_path=decisions)
new = [row for row in rows if row.get("id") not in seen and row.get("id") not in blocked]
json.dump({"queue": new}, open(out, "w"), indent=2)
print("candidate-intake: %d candidate(s), %d new, %d blocked at the missing cap"
      % (len(rows), len(new), len(blocked)))
PY

NEW=$("$(repo_python)" -c "import json;print(len(json.load(open('$WORK/new.json')).get('queue') or []))")
[ "$NEW" -eq 0 ] && exit 0
[ "$DRY_RUN" -eq 1 ] && { echo "candidate-intake: would review ${NEW} candidate(s)"; exit 0; }

echo "candidate-intake: handing ${NEW} candidate(s) to a review session"
FLEET_FILTER_REPO="$REPO" bash bin/candidate-review.sh "$WORK/new.json" 2>&1 | tail -5
