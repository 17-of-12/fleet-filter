#!/bin/bash
# Ask an agent whether a candidate is something this proxy can actually shield, and record the answer.
#
# The gap this fills: the triage funnel decides what has an exploitation signal, and the CVE worker
# assumes the answer is "yes, write a signature". Nothing in between says "this needs a
# pre-authenticated session", "this is a local privilege escalation wearing a network CVSS vector",
# or "there is no request shape because the bug is in a binary file format". Those judgements decide
# whether hours of exploit work should start at all, and they are exactly what a person used to do
# by reading the advisory.
#
# Two outcomes, both recorded:
#
#   accept   a request shape exists that this proxy can refuse. The item enters the work queue in
#            the same format bin/cve-dispatch.py writes, so the existing worker picks it up unchanged.
#   reject   not shieldable here, with a reason code. It does NOT go to blocked/ - blocked means the
#            loop tried and failed, and conflating "we chose not to" with "we could not" makes the
#            blocked directory lie.
#
# The reject reasons are a closed set on purpose, because "not a candidate" with no category is an
# opinion that cannot be reviewed later. The set is the line below and the parser honours it: a list
# in a comment is not an enforcement.
set -u -e -o pipefail

REPO="${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

# The repository venv when it exists, otherwise the interpreter on PATH. The published tree has no
# .venv, and a relative path is also wrong for any caller whose cwd is not the repository.
# One resolver for the repository venv: bin/repo-python.sh, sourced (2026-12-14).
# The repository first, then this script's own directory: a test that points $REPO at a scratch
# tree still gets the resolver, and an installed copy in /usr/local/sbin gets it from the repo.
[ -f "${REPO}/bin/repo-python.sh" ] && . "${REPO}/bin/repo-python.sh" \
    || . "$(dirname "${BASH_SOURCE[0]}")/repo-python.sh"


# The run-state root, resolved the way bin/candidate-intake.sh resolves it: one variable moves the
# whole install, and each path stays overridable on its own. Hardcoding /var/lib/fleet-filter here
# split this lane from its producer on any non-default state root: the intake folded a ledger the
# review never wrote, and a scratch run logged its four transcripts into the live state directory.
STATE="${FLEET_FILTER_STATE:-/var/lib/fleet-filter}"
QUEUE="${FLEET_FILTER_QUEUE:-$STATE/workqueue}"
DECISIONS="${FLEET_FILTER_DECISIONS:-$STATE/candidate-decisions.jsonl}"
LOG_DIR="${FLEET_FILTER_REVIEW_LOG:-$STATE/candidate-review}"
TIMEOUT="${CANDIDATE_REVIEW_TIMEOUT:-1800}"
REJECT_REASONS="needs-authentication local-only no-request-shape not-http already-covered"
# Where a session is allowed to look, declared as data rather than as prose. The list existed only inside
# a sentence, so a path that moved out from under it could not fail anything - it just sent the next
# session back to the recursive grep (friction-202, and the same "recorded reference nobody can act on"
# class as friction-209). The prompt interpolates these two names and tests/unit/test_candidate_review_prompt.py
# checks that it does, and that every path in them exists.
SEARCH_ROOTS=(bin lab controller docs tests)
SIGNATURES_FILE=controller/signatures/signatures.yaml
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
CANDIDATES="${1:-}"

usage() {
  cat <<'USAGE'
usage: candidate-review.sh <candidates.json> [--dry-run] [--replay <decisions.jsonl>]

  candidates.json  the queue from bin/cve-triage.py, or a list of {id, product, kev, epss}
  --replay FILE    use decisions already recorded instead of asking a session. This is how the chain
                   is tested, and how a decision is reapplied after a queue directory is lost - the
                   judgement was the expensive part and it is reproducible.

Decisions append to the journal's candidate stream ($FLEET_FILTER_STATE/journal.jsonl, through
bin/journal.py). $FLEET_FILTER_DECISIONS (default $FLEET_FILTER_STATE/candidate-decisions.jsonl) is the
stream's old file: still read while it exists, not written any more. Accepted items are written to
$FLEET_FILTER_QUEUE (default $FLEET_FILTER_STATE/workqueue), rejected ones never reach it. Every path
defaults under the state root $FLEET_FILTER_STATE, the same root bin/candidate-intake.sh reads from.
USAGE
}

DRY_RUN=0
REPLAY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --replay) REPLAY="${2:-}"; [ -f "$REPLAY" ] || { echo "candidate-review: no such decisions file: $REPLAY" >&2; exit 2; }; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) CANDIDATES="$1"; shift ;;
  esac
done
if [ -z "$CANDIDATES" ] || [ ! -f "$CANDIDATES" ]; then
  usage
  exit 2
fi

mkdir -p "$LOG_DIR" "$QUEUE"
LOG="$LOG_DIR/$STAMP.log"
cd "$REPO" || exit 1

# The candidate list is small by construction; the prompt carries it inline so the session does not
# spend its budget rediscovering what the funnel already computed.
BRIEF=$("$(repo_python)" - "$CANDIDATES" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
items = data.get("queue", data) if isinstance(data, dict) else data
for item in items:
    print("- %s | %s | KEV=%s EPSS=%s | %s" % (
        item.get("id") or item.get("cve"), item.get("product", "?"),
        item.get("kev"), item.get("epss"), (item.get("description") or "")[:160]))
PY
)

read -r -d '' PROMPT <<PROMPT_END || true
You are reviewing CVE candidates for fleet-filter before any exploit work starts. fleet-filter is a
front proxy: it refuses HTTP requests whose shape matches a known exploit, before the request reaches
the origin server. A candidate is only worth a worker session if there is an HTTP request that this
proxy can recognise and refuse.

This project is a machine defending against AI attackers at machine speed; the operator cannot react at
that speed and there is no human in this loop to bail you out. There is no such thing as a pre-existing
issue: a candidate you leave undecided is one nobody will revisit, so decide every one on the evidence
in front of you.

Candidates:

$BRIEF

For each one, decide accept or reject. Reject reasons are a closed set ($REJECT_REASONS):
  needs-authentication   the attacker must already be logged in; the proxy sees a legitimate session
  local-only             the bug is local or requires an existing foothold; not reachable by request
  no-request-shape       the exploit is in a file format, a background job, or a protocol this proxy
                         does not parse; there is nothing to match on
  not-http               the CVSS vector says network but the service is not HTTP/HTTPS
  already-covered        an existing signature in ${SIGNATURES_FILE} refuses it

Evidence rules: read the CVE description and, when a reference is available, the advisory. Do not
guess. If you cannot tell, the answer is accept - a worker session that concludes "not shieldable"
after looking at real exploit code costs an hour and produces a recorded reason; rejecting on a hunch
loses the candidate silently.

Search discipline: the checkout is large and most of it is recorded evidence, and tmp/ and data/ hold
most of that between them. Do not search there. The roots you may search are ${SEARCH_ROOTS[*]}.
Search form: rg -l CVE-2026-138442 ${SEARCH_ROOTS[*]}
The one file that answers already-covered is ${SIGNATURES_FILE} and nothing else - one file, about a
second. A bare recursive grep over the whole tree took 717s in the 2026-12-22 23:45Z session and cost
that session its 30-minute ceiling before it wrote a decision (friction-202): the review timed out and
four candidates were recorded missing, which is the cost of an unbounded search, not of a slow one.

Output, and nothing else, one JSON object per line:
{"id": "CVE-...", "decision": "accept|reject", "reason": "<reason code or empty>", "why": "<one sentence>"}
PROMPT_END

{
  echo "== candidate review $STAMP"
  echo "== candidates: $CANDIDATES"
} >> "$LOG"

if [ "$DRY_RUN" = 1 ]; then
  echo "$PROMPT"
  exit 0
fi

# This lane spawns real sessions - up to 24 a day at an hourly timer - and it was the only spender with
# no counter. Same check-and-spend as the worker and review lanes, so the day's ceiling covers it.
if [ -z "$REPLAY" ]; then
    if ! "$(repo_python)" "${REPO}/bin/budget.py" --kind candidate --check; then
        echo "candidate-review: today's candidate-session budget is spent; not starting a session" >&2
        exit 0
    fi
    "$(repo_python)" "${REPO}/bin/budget.py" --kind candidate --spend >/dev/null || true
fi

if [ -n "$REPLAY" ]; then
  cp "$REPLAY" "$LOG"
  echo "== replayed decisions from $REPLAY" >> "$LOG"
  STATUS=0
else
  STATUS=0
  timeout "$TIMEOUT" pi -p "$PROMPT" 2>&1 | tee -a "$LOG" >/dev/null || STATUS=$?
fi

# Parse the decisions out of the transcript and file each one. A line that does not parse is treated
# as a missing decision, not as an accept: silence must not start work.
"$(repo_python)" - "$LOG" "$QUEUE" "$DECISIONS" "$CANDIDATES" "$REJECT_REASONS" "$REPO" "$STATE" <<'PY'
import json, os, pathlib, sys, datetime, importlib.util
log, queue_dir, decisions_path, candidates_path, reasons_arg, repo, state = sys.argv[1:8]
# The one definition of a work item (bin/queue-item.py), loaded by path because bin/ is not a package.
# The dict literal that used to be here spelled a sixth shape of the same item, and a sixth shape is
# how the worker ended up reading a field one of the producers never wrote.
spec = importlib.util.spec_from_file_location("queue_item", os.path.join(repo, "bin", "queue-item.py"))
queue_item = importlib.util.module_from_spec(spec)
spec.loader.exec_module(queue_item)
# Every verdict goes into the journal's candidate stream through its one writer path, so this lane and
# bin/candidate-intake.sh cannot describe the same CVE differently. Two paths, not one: `state` is where
# the journal lives, `decisions_path` is where this stream's old file lived - the ledger may legitimately
# be moved elsewhere by FLEET_FILTER_DECISIONS, and the journal does not move with it.
spec = importlib.util.spec_from_file_location("candidate_journal", os.path.join(repo, "bin", "journal.py"))
journal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(journal)
REJECT_REASONS = set(reasons_arg.split())
raw = pathlib.Path(log).read_text()
items = {i.get("id"): i for i in (json.load(open(candidates_path)).get("queue", [])
                                  if isinstance(json.load(open(candidates_path)), dict)
                                  else json.load(open(candidates_path)))}
seen = {}
for line in raw.splitlines():
    line = line.strip()
    if not line.startswith("{") or '"decision"' not in line:
        continue
    try:
        record = json.loads(line)
    except ValueError:
        continue
    if record.get("id") not in items:
        continue
    if record.get("decision") == "accept":
        # An accept needs no reason code; it needs the worker session that follows.
        seen[record["id"]] = record
    elif (record.get("decision") == "reject"
          and (record.get("reason") or "") in REJECT_REASONS):
        # A reject with an off-list reason is not a decision: the closed set exists so the ledger can
        # be argued with later, and `"reason": ""` on a reject is exactly the opinion that cannot be.
        seen[record["id"]] = record

for cve_id, item in items.items():
    record = seen.get(cve_id) or {"id": cve_id, "decision": "missing",
                                  "reason": "", "why": "the review produced no decision"}
    entry = {**record, "at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
             "product": item.get("product"), "kev": item.get("kev"),
             "epss": item.get("epss")}
    journal.append("candidate", entry, state=state, old_path=decisions_path)
    if record["decision"] != "accept":
        print("  %-16s %-8s %s" % (cve_id, record["decision"], record.get("reason", "")))
        continue
    # A drain may be reading the item while it is written; write_item() puts the file in place with
    # one rename, so a reader sees the whole item or none of it.
    target = pathlib.Path(queue_dir) / (cve_id + ".json")
    if target.exists():
        # Another intake path got there first. Recording it keeps the ledger honest about what
        # decided this CVE, and not overwriting keeps that path's provenance intact.
        print("  %-16s already queued by another intake path; left alone" % cve_id)
        continue
    # The review's own word travels twice: `decision` is what the ledger and the review read back,
    # and `reason` is the same sentence in the field every item carries.
    why = "accepted by candidate review: " + (record.get("why") or "")
    document = queue_item.build_item(
        cve_id, "candidate-review",
        reason=why, decision=why,
        product=item.get("product"), kev=item.get("kev"), epss=item.get("epss"),
        matched_via=item.get("matched_via", "candidate-review"),
        description=item.get("description", ""),
        reference_code=item.get("poc") or [])
    queue_item.write_item(str(target), document)
    print("  %-16s accepted  %s" % (cve_id, record.get("why", "")))
PY

echo "== exit $STATUS at $(date -u +%Y%m%dT%H%M%SZ)" >> "$LOG"
exit "$STATUS"
