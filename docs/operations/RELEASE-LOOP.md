# The release loop

How a vulnerability becomes a merged signature with no human in the path, what each stage guarantees,
and how it fails when it fails.

This document describes what is implemented. Where something is not implemented, it says so in the
same voice — a runbook that describes an intention as a feature is worse than no runbook.

## The ceiling is not the guard

A wall-clock timeout cannot tell a build that takes forty minutes from a hang, so a short one truncates
real work and a long one holds the checkout lease. Measured over the first 125 sessions here:

| lane | median | p90 | maximum |
|---|---|---|---|
| review | 30 min | 48 min | 75 min |
| CVE worker | 89 min | 119 min | 119 min |
| friction | 14 min | 23 min | 30 min |

The CVE lane's p90 and its maximum are the same number, 119 minutes — one minute under its old
two-hour ceiling, which is the shape a cap leaves behind. The ceilings are now far above the tail
(four hours for the CVE lane, three for review, two for friction) and the thing that stops a stuck
session in those two lanes is a watchdog: thirty silent minutes across three signals — the session's
own log, a commit, or a changed file — stop it. A session that is slow but moving runs on. The friction
lane runs the same watcher (`bin/friction-worker.sh`, `--label friction-worker`) and keeps a two-hour
ceiling as its backstop, so a hang there costs thirty minutes; its longest measured session is 30
minutes, which is why the ceiling has never been reached.

A ceiling is not a cadence. Across the 39 friction sessions with a watchdog on record the median run
is 22 minutes and the p90 is 54; the two-hour figure is the timeout, not the work. The *cadence* - how
often the lane is eligible at all - was also two hours until 2026-12-12, which throttled a 13-item
queue to a day and a half of wall clock while each fix took twenty minutes. It is one hour now, and it
costs nothing when the queue is empty: the worker exits before starting a session.

## Shape

```
NVD / KEV / EPSS feed
        │
        ▼
   triage ──────────────► excluded.json  (every record, with the rule that removed it)
        │
        ▼
  candidates ───────────► web-candidates.py  (what speaks HTTP, including products we do not run)
        │
        ▼
   decision ────────────► candidate-decisions.jsonl  (accept / reject + reason, per candidate)
        │
        ▼
  work queue ───────────► /var/lib/fleet-filter/workqueue/*.json
        │
        ▼
  worker session ───────► victim built, exploit reproduced, signature written, evidence recorded
        │
        ▼
   release ─────────────► gate → merge to main → pull request → three-role review → merge
        │
        ▼
  published tree ───────► public repository → site
```

Eleven systemd timers exist for the loop: the ten in the table below (an earlier draft said six; the
`bin/digest.py` health check then tracked eight of them) and `fleet-filter-dispatch.timer`, the one that
now runs them. Six of the eleven are the per-lane timers the dispatcher owns and
`bin/install-runtime.sh` retires: five of those six are in the table - `cve-triage`, `candidate-intake`,
`cve-worker`, `pr-review`, `publish-drift` - and `fleet-filter-friction.timer` is retired without
carrying a row of its own. Nothing enables those six any more: `fleet-filter-dispatch.timer` runs their
lanes under one lease and one work order instead (see *One exit contract, and one lease table* below).
Each timer that remains is independent: a stage that fails leaves the state for the next run rather than
corrupting the pipeline.

| timer | cadence | does |
|---|---|---|
| `cve-triage` | 4 h | pulls the feeds, runs the funnel, records every exclusion |
| `candidate-intake` | 1 h at :17 | builds the candidate list, drops decided ones, hands new ones to a review session |
| `cve-worker` | 30 min | drains one work item per run through a session, releases on completion |
| `pr-review` | 10 min | reviews and merges release pull requests |
| `policy-publish` | 15 min | renders and signs per-host policy bundles |
| `publish-drift` | 1 h at :41 | publishes the tree when it has drifted ahead of the published one |
| `ops-watch` | 6 h | records timer, queue, PR and disk state; repairs only an inactive unit it manages |
| `digest` | daily 07:12 | one page: what needs a session, what changed, what is waiting, loop health |
| `github-audit` | weekly | eight repository security settings, read from the API fields that carry them |
| `scratch-prune` | daily 04:37 | reaps `tmp/`: the scratch every tool writes and none of them reaped - 48 h for tool scratch, 30 days for packets and captures (friction-131) |

## Two dispatchers, one janitor, one probe

Every lane used to run from one serial pass under one checkout lease. A cve-worker session can run for
four hours, so review, drift, intake, triage, friction and the record repair waited behind it - nine
release pull requests piled up from 2026-12-17 to 2026-12-21 while one worker session after another held
the lease. The lanes are now split by what they need:

- `fleet-filter-worker-dispatch.timer` (20 min) runs `dispatch.py run --lane cve-worker`. That lane
  takes only its own `lane:cve-worker` lease (its shared-checkout writes already go through
  `bin/worktree-lock.sh`), so a session never blocks the maintenance pass.
- `fleet-filter-dispatch.timer` (10 min) runs the maintenance lanes - `pr-review`, `publish-drift`,
  `candidate-intake`, `cve-triage`, `friction` and `reconcile` - under the checkout lease.
- The `reconcile` lane (30 min) is the one owner of lifecycle repair: `bin/reconcile-published.py
  --apply` (record to published when the manifest is on public main), `bin/close-published-releases.py`
  (close a release pull request whose CVE is already published; close a stale release pull request whose
  gate is not green or whose verdict failed and requeue its CVE; republish a `released` record with no
  pull request through `release-cve.sh --pr-only`), and `bin/loop-state.py reconcile` (queue hygiene:
  retire a live `.json` beside its `.json.done`, drop orphan `.attempts`).
- `bin/goals.py` answers "is anything wrong" as nine deterministic goal verdicts (see "Goals and the
  unstick loop" below); `bin/unstick.py`, the `unstick` lane, repairs a stalled goal with one bounded
  `pi -p` session and verifies it with the pinned predicate. The old probe and the clean-day
  certifier were deleted on 2026-12-23; `goals.py certify` replaces the certifier.

Two rules keep a certified stretch honest. A dependabot bump merged on public must be carried into the
private tree first - `bin/pr-review-worker.sh`'s merge path calls `bin/ingest-public-bump.py --pr N`,
which applies the diff under `bin/worktree-lock.sh` and refuses the merge when it no longer applies,
because a public-only commit makes `publish-public.sh --verify-stamp` refuse every later publish (PR
#178, 2026-12-21). And no manual edit or publish in the shared checkout while the clock runs: the goals
measure the loop's own leases and rows, so a hand-run session collides with a pass and resets the
stretch (the 18:43Z failures of 2026-12-21 were one).

## One work item

A queue file is what four producers write and one consumer reads, so it has exactly one
definition: `bin/queue-item.py`. It holds the schema (`FIELDS`, and the `REQUIRED` subset a worker
cannot run without), the builder every producer calls, and an atomic write that refuses to put an
item on disk the worker would refuse to read. The sources are `dispatch` (the estate funnel),
`backlog` (a deferred CVE that became actionable), `candidate-review` (an accepted candidate) and
`drift` (a CVE returned to the queue after a stale release); the consumer is
`bin/cve-worker.sh`.

This is not tidiness. Each producer used to spell the item itself, and the drift requeue wrote five
fields - none of them the definition of done the worker builds its prompt from. The worker read that
field with an unguarded `python3 -c` inside a command substitution, so the prompt printed without
that paragraph and the script exited 0: one of the day's sessions spent, nothing done. The worker and
the drain now validate the item first (`bin/cve-worker.sh --validate`) and refuse it non-zero with
the reasons; the drain parks it in `blocked/` with those reasons rather than retrying a file that
will never repair itself.

## Two intake paths, one ledger

There are two selectors, deliberately, and they answer different questions:

| selector | question | filter |
|---|---|---|
| `cve-dispatch.py` | what can be fired at **this estate**? | a declared product, a running version in range, unauthenticated, and reference code exists or the CVE is KEV-listed |
| `candidate-intake.sh` | what speaks HTTP in **this window**? | an exploitation signal, then an agent decides whether a request shape exists |

They can name the same CVE, so the decision ledger is the single record of what has been considered:
dispatch skips anything a review rejected and appends its own acceptance; the review leaves an existing
queue item alone rather than overwriting the provenance another path wrote. Without that shared record
one path would queue what the other refused, and the other would spend a session re-deciding it.

## Run state never lives in the tree

Four of the timers write while nobody watches, and one of them used to write a **tracked** file: the
deferred-CVE ledger. A single `last_checked` bump from the four-hourly triage pass made the checkout
dirty, and every lane that publishes or releases refuses a dirty tree — the drift and review lanes failed
for 29 hours on 2026-12-05. Committing the file from the pass did not fix it: it made a timer an
unguarded fourth writer to a checkout `bin/worktree-lock.sh` exists to protect.

The rule is now: **a run writes only under `$FLEET_FILTER_STATE`**, or under the scratch directory
`FLEET_FILTER_TMP` names. The deferred ledger is `$FLEET_FILTER_STATE/intake/deferred.jsonl`
(`FLEET_FILTER_DEFERRED` overrides it), and nothing on that path runs git. A checkout that still carries
the old in-tree copy seeds the state file once on the first run, after which that copy is read only;
a fresh clone simply starts with an empty ledger. `tests/unit/test_state_is_out_of_tree.py` holds the
invariant: it runs both intake write paths against a scratch state directory and requires
`git status --porcelain` — and `HEAD` — in the repository to be unchanged afterwards.

## One exit contract, and one lease table

Ten timers asked the same two questions - "may I write the shared checkout now?" and "is there
anything to do?" - with ten private sets of checks and four different exit codes. Five production
failures in three days came from that, and three lanes sat wedged for 29 hours because a dirty tree and
a selector that exits 1 under `set -e` were reported as the same thing.

Two small pieces replace the private half of it. Neither replaces a lane: every lane still decides what
its work is and still does it.

`bin/lane-preconditions.py` is a registry of named predicates, each returning one of three verdicts:
`READY` (run), `NOTHING(reason)` (nothing to do), `BLOCKED(reason_class, detail)` (cannot run). The
predicates are `clean-tree`, `token-mintable`, `remote-reachable`, `gate-green`, `no-competing-lease`,
`budget` and `runtime-ready`; `--list` prints them.

### The exit contract

Every lane, every precondition check and the dispatcher return the same four codes:

| code | meaning | what it looks like |
|---|---|---|
| 0 | the lane ran, or there was nothing to do | quiet. `NOTHING` is the normal state of a queue and leaves no record |
| 3 | blocked: a precondition refused the run | a durable record, `$FLEET_FILTER_STATE/blocked/<lane>.json` |
| 1 | the lane ran and its work failed | the only code that means the work is wrong |
| 2 | cannot look: the check itself could not be evaluated | a missing tool, a bad argument, a measurement that timed out |

Reading 2 as 1 files an outage on somebody's pull request; reading 2 as 0 ("nothing to do") is how a
day-long credential outage stays invisible. Both mistakes are in this project's history.

### The blocked record

`BLOCKED` writes `$FLEET_FILTER_STATE/blocked/<lane>.json`:

```json
{"lane": "pr-review", "precondition": "clean-tree", "reason_class": "dirty-tree",
 "detail": "4 path(s) differ from HEAD; first: M data/results/x.json",
 "first_seen": "...", "last_seen": "...", "count": 174}
```

One file per lane, updated in place, so "blocked for 29 hours, 174 consecutive ticks" is answerable from
the file rather than from a journal nobody reads. A repeat of the same `precondition` + `reason_class`
increments `count` and keeps `first_seen`; a different block starts a fresh count. A `NOTHING` verdict
never writes the file, and a `READY` verdict removes the record of a block it has just disproved - a
resolved block that keeps reporting itself is the same lie in the other direction.

```bash
bin/lane-preconditions.py --list
bin/lane-preconditions.py --lane pr-review --check clean-tree,budget,token-mintable
```

### The lease table

`bin/leases.py` holds the leases; `bin/dispatch.py` drives them and builds the work order. The table
is a leaf module so `bin/lane-preconditions.py` can read a lease - the `no-competing-lease` predicate -
without importing the dispatcher that imports it. A lease is one JSON file,
`$FLEET_FILTER_STATE/leases/<resource>.json`:

```json
{"holder": "dispatch:41219", "pid": 41219, "started_at": "...", "expires_at": "..."}
```

Resources are `checkout` (the shared git checkout: one writer at a time) and `lane:<name>` (the same
lane must not run twice, whatever started it). Acquire is `O_CREAT | O_EXCL`, so the file's existence
*is* the claim. A stale lease - the holder's pid is gone, or its expiry has passed - is reclaimed, and
the reclaim is appended to the journal's `reclaim` stream (`$FLEET_FILTER_STATE/journal.jsonl`,
through `bin/journal.py`; `leases/reclaimed.log` is that stream's old file and is read, not written)
with the reason, because a lease taken from a process that is still alive is the bug the table exists
to prevent and somebody has to be able to see that it happened. An unreadable lease file is not
reclaimed until it is a few seconds old: a holder killed between creating it and writing it leaves
exactly that file.

### The work order

The order is the operating rule, not a preference:

1. items whose lifecycle record says `working` - a session was spawned and something has to finish what
   it started;
2. review work if a pull request is eligible - a merge is the only step that turns finished work into
   published work;
3. the cadence lanes that are due - intake, triage, drift and friction are minutes each and they are
   the loop's senses; a queue of worker sessions must not starve them;
4. queue items oldest first - the CVE that has waited longest is the one whose window is closing.

The queue is last because a worker session runs for hours and one queued item spends a whole pass.
With the queue ahead of review and the cadence lanes, the ten CVEs of the 2026-12-17 PHP release day
held every other lane off for nineteen hours: five pull requests sat unreviewed, the public tree fell
thirty-three commits behind and intake, triage and friction never ran. A queued CVE now waits the
minutes a review or a cadence lane takes; nothing else waits for the hours a worker session takes.

The records and the queue are read through `bin/loop-state.py` and `bin/queue-item.py`, never by a
second implementation of their rules, and an item whose record says `parked`, `rejected`, `released`,
`reviewing` or `published` is skipped with that rule's own reason.

```bash
bin/dispatch.py order                 # what would run, in order, and why
bin/dispatch.py order --no-review     # the same, without asking the pull-request selector
bin/dispatch.py run                   # work the order: lease, run the lane script, release, record
bin/dispatch.py status                # leases, queue and blocks in one screen
bin/dispatch.py status --json         # the same, machine-parseable
```

`run` calls each lane's chain of existing lane scripts (`bin/cve-worker-drain.sh`, which spawns
`bin/cve-worker.sh` with the item the order chose; `bin/pr-review-worker.sh`; the friction lane's four
steps) and records each outcome in `$FLEET_FILTER_STATE/dispatch/outcomes.jsonl`. A lane that exits 3
does not stop the dispatcher from trying the next lane. Running two dispatchers at once is safe: the
second cannot take the `checkout` lease, takes no work at all, and exits 0 saying so.

Three properties of that execution are worth knowing, because each of them was a defect:

* **A lane's ceiling is derived from its declared budget, and `FLEET_FILTER_DISPATCH_TIMEOUT` can only
  raise it.** `bin/dispatch.py` declares each lane's own session ceilings (`SESSION_CEILINGS`, the
  numbers `bin/cve-worker.sh` and friends enforce) plus `POST_SESSION_ALLOWANCE` for the release and the
  900s gate that run after the session. The shipped unit used to set the dispatcher timeout *equal* to
  the CVE lane's session ceiling, so under the dispatcher that ceiling could never fire and the kill
  skipped the release, the attempt count and the parking decision.
* **The chain runs from a snapshot taken when the pass begins**, `$FLEET_FILTER_STATE/dispatch/run/<pass>/bin/`,
  with `FLEET_FILTER_REPO` still pointing at the checkout. `bash` reads a script by byte offset, so a
  commit landing under a running lane rewrites what it has not read yet; production lost a 1925s review
  to `syntax error near unexpected token 'then'` and recorded it as cannot-look. Every outcome row names
  its pass's snapshot.
* **A lane that times out is killed as a process group**, not as one process. Each lane starts in its
  own session, so the `pi` session, the `timeout(1)` wrapper and any build die with it instead of
  surviving as orphans holding the worktree.

The order also *chooses the item*: the drain is given `--item <CVE>`, and the outcome row records the CVE
the lane reports it actually worked (`cve`) next to the one the order named (`order_cve`). A drain that
retires an item without starting a session records no CVE worked.

## What each stage guarantees

**Triage is a funnel with reasons, not a filter.** Every CVE that enters is either queued or written to
`excluded.json` with the stage and rule that removed it:

| stage | removes |
|---|---|
| reachable | no CPE names a declared product, or the version is outside the vulnerable range |
| unauth | the CVSS vector needs local access, user interaction, or admin privilege |
| exploited | not in KEV, no indexed PoC, EPSS below the threshold |

`reachable` matches a declared product **by name** when the estate entry sets `any_version`. A version
list makes the deployed patch level the estate's opinion about every future CVE — a 2.4.71 bug is an
httpd bug, and the version a host runs next week is not the one it runs now.

**A candidate is a claim, and it gets a decision before it gets a session.** `bin/candidate-review.sh`
asks one bounded session whether there is an HTTP request this proxy could recognise and refuse. Five
closed reject reasons — `needs-authentication`, `local-only`, `no-request-shape`, `not-http`,
`already-covered`. Both outcomes are recorded with a timestamp and a sentence. A candidate the review
never answered is recorded as `missing`, never as accepted: **silence must not start work.**

**The worker owns the evidence.** Victim, exploit run without the control, the same run through it,
a verdict, and the evidence directory an export can ship. `bin/exploit-status.py` is the checklist as
code — eight rows, each printing the command that fixes it.

**The release is gated three ways** before a signature can be published:

1. `exploit-status --require-deploy` — the work is complete, including a confirmed deployment
2. `bin/check.sh --all` in the worktree — the tree passes its own gate
3. review — an adversarial reviewer, a verifier that must prove or refute each finding by measuring, and
   a primary that acts only on verified findings

A pass verdict is refused unless all three role labels are present in the notes. It cannot be proven
that a subagent ran; making the omission a deliberate falsehood is the available guarantee.

## One record per CVE

The loop's state of record is `bin/loop-state.py`: one JSON record per CVE under
`$FLEET_FILTER_STATE/lifecycle/`, a closed set of states, a legal-transition table, and an append-only
history. Everything else is a view of it.

That layer exists because every incident this project produced was the same mistake: a component
inferred what was true from a trace of what had happened. An exit code stood in for "finished", an mtime
for "up to date", a missing ledger row for "nobody objected", a deleted counter file for "first attempt".
Each inference was private, so two components could disagree and neither was wrong by its own rules — six
sessions and nine pull requests on one CVE, a policy publish red for a day, work re-queued after parking.

```
candidate ─┬─► decided ─┬─► working ─┬─► released ─┬─► reviewing ─┬─► published
           │            │            │             │              │
           │            │            ├─► parked ◄──┤              └─► released
           │            │            └─► rejected  │
           │            └─► rejected ──► candidate (retraction)
           └─► parked
```

| state | may move to |
|---|---|
| candidate | decided, rejected, parked |
| decided | working, parked, rejected |
| working | working (sessions repeat), released, parked, rejected |
| released | reviewing, published, working |
| reviewing | published, released, working, parked |
| published | reviewing, released |
| parked | decided, working — only a session that re-opens the record unsticks it |
| rejected | candidate, decided (a retraction) |

That table **is** `LEGAL` in `bin/loop-state.py`; it is written out as a table because a drawn diagram
can show an edge the code refuses — an earlier revision of this file drew `released → parked`, which
`LEGAL` does not allow, so a re-queued CVE that failed at its ceiling was parked while its record still
said `released`.

`working` self-transitions because sessions repeat; attempts are counted on the record, which is why
parking no longer resets them. `rejected` can be retracted: the decisions ledger is append-only, so a
retraction is a new record, and `fold()` is the **single** function both intake selectors use — they used
to keep two folds that disagreed, so appending a retraction changed one reader's mind and not the other's.

`bin/work-state.py` remains as a view for callers that only want the git measurement.

## States, and why they are separate

| state | meaning |
|---|---|
| queued | an accepted candidate waiting for a worker session — the record's word for it is `decided` |
| parked | the loop tried and could not finish; the record's `history` says why, and a reason file under `workqueue/blocked/` is written for an operator's eye. The **directory** is called `blocked/` for historical reasons; a **ledger verdict** of `blocked` is a different thing - it means the control was demonstrated working |
| merged | the checklist passes **and** nothing is ahead of `origin/main`: `bin/work-state.py` prints `merged (ahead=N)` and the drain retires the entry as `<item>.json.done`; the record's word for the same fact is `released` |
| unverified | a ledger verdict with recorded evidence that did not reproduce |
| uncovered | a known exploit this proxy does not stop, deliberately published |

`bin/work-state.py` answers "is this finished" from the worktree and the remote, never from a session's
exit status. A session that merges its work and then hits its ceiling exits non-zero; the earlier code
read that as unfinished, left the item queued, and released the same CVE again — six sessions and nine
pull requests for one Drupal entry, five of them moving one or two files.

`bin/ledger-lint.py` separates a **contradiction** (a `blocked` verdict with no recorded run — fails the
gate) from a **decision** (evidence under `unverified`, which is legitimate but must carry an
`unverified_because` sentence). The exclusion of `uncovered` entries from "success" is the point: a
ledger that only lists wins is selling.

## Failure modes and what happens next

| failure | what the loop does |
|---|---|
| feed pull fails | the triage unit fails; the previous window stays on disk and is reused |
| no candidates | no-op, logged, no session spent |
| worker session fails | item stays queued, retried up to three attempts, then parked with a reason |
| worker hits its ceiling | worktree is kept and the next session resumes it rather than starting over |
| gate fails in the worktree | release refuses; nothing is merged |
| stale base on merge | exit 3, routed to `bin/recut-pr.py`, which rebases the PR's own commits and closes the original |
| review finds defects | fix commits, republish, re-review — same PR where possible |
| public and private trees differ | `publish-drift` opens a release pull request |
| unit inactive | `ops-watch` starts it, if it manages that unit; everything else is reported |
| anything else | the digest lists it under **Needs a session**, and says so in one line |

## Reading the loop without babysitting it

- **Daily:** `/var/lib/fleet-filter/digest/YYYY-MM-DD.md`. Four sections, the first of which is the only
  one that usually needs action.
- **On demand:** `bin/ops-watch.py` for the measurements, `bin/ledger-lint.py` for verdict consistency,
  `bin/exploit-status.py <CVE>` for one entry.
- **What "healthy" looks like:** all timers active, zero parked, ledger lint at `0 contradiction(s)`,
  nothing queued to publish, and the digest's first section saying nothing failed. Open pull requests
  are normal - a release or a drift PR is open for the whole of its review - so the question is whether
  they are moving, not whether they exist.

## Running it somewhere else

Everything is path-configurable, which is what makes moving to another host a config change rather than
a port:

| variable | default |
|---|---|
| `FLEET_FILTER_REPO` | the checkout the scripts live in |
| `FLEET_FILTER_STATE` | `/var/lib/fleet-filter` — queue, triage windows, logs, digest |
| `FLEET_FILTER_QUEUE` | `$FLEET_FILTER_STATE/workqueue` |
| `FLEET_FILTER_TRIAGE` | `$FLEET_FILTER_STATE/triage` |
| `FLEET_FILTER_DECISIONS` | `$FLEET_FILTER_STATE/candidate-decisions.jsonl` |
| `FLEET_FILTER_DEFERRED` | `$FLEET_FILTER_STATE/intake/deferred.jsonl` — the deferred-CVE ledger; state, never a tracked path |
| `FLEET_FILTER_INTAKE_WORK` | `$FLEET_FILTER_STATE/intake` — the candidate lists handed to a session |
| `FLEET_FILTER_INTAKE_LOCK` | `$FLEET_FILTER_STATE/candidate-intake.lock` |
| `FLEET_FILTER_DIGEST` | `$FLEET_FILTER_STATE/digest` — where the daily page is written |
| `FLEET_FILTER_CLONE` | `$FLEET_FILTER_REPO/tmp/public-clone` — the persistent export clone; from a `git worktree` checkout, the main checkout's copy, because `tmp/` is ignored and a worktree has none of its own (friction-170) |
| `FLEET_FILTER_PUBLISH_LOCK` | `$FLEET_FILTER_STATE/publish-if-drift.lock` |
| `FLEET_FILTER_GATE_LOG` | `$FLEET_FILTER_STATE/publish-if-drift-gate.log` |
| `FLEET_FILTER_TOKEN_FILE` | where an installation token is written (mode 0600) |
| `FLEET_FILTER_REPO` in `bin/install-runtime.sh` | installs scripts to `/usr/local/sbin`, units to `/etc/systemd/system`, then verifies installed bytes match the repository |

Requirements on a new host: `git`, a Rust toolchain for the gateway, Python 3 with PyYAML and PyJWT,
`flock`, `systemd`, and a GitHub App installed on the repository with contents, pull-request, checks and
workflow permissions. The App key is the only durable credential; installation tokens are minted on
demand and live one hour.

`bin/install-runtime.sh` fails if an installed copy differs from the repository, because the timers
execute the installed copies — installed runtime equals committed code only while that check passes.
`--check` makes that comparison without installing, and it compares against the **committed tree**: on
a git checkout each installed file is compared with its HEAD blob, so a dirty working tree is pending
work — reported, and never a reason to install (FF-02/A2). A real install refuses a dirty working tree
or an unreadable HEAD before anything is copied, and `bin/dispatch.py` verifies the same two facts
before it invokes the installer with sudo — a half-edited checkout is never deployed. The dispatcher calls
it after every clean lane
a maintenance pass runs, and again at the end of a pass that ran none (friction-241: a pass that
installed only at its end left a 01:35 commit uninstalled while the rest of the pass ran, and every
other tick's install was refused by the held checkout lease; worker-only passes still install
nothing). The install runs only when an installed file differs from the committed tree, so a committed fix reaches the timers
in the pass that lands it instead of waiting for somebody to remember the install (2026-12-18: the
work-order fix was in `bin/dispatch.py` while the next pass ran the December 15 installed copy).

The policy publisher reads installed inputs, never the checkout (M5/A1): `bin/install-runtime.sh`
installs the renderer (`bin/render-topology.py`, with the detection module and signature store it loads
by path) root-owned under `/usr/local/lib/fleet-filter`, and the hosts table to
`/etc/fleet-filter/hosts.yaml`; `fleet-filter-policy-publish.service` names those paths with explicit
`--renderer`/`--hosts` and runs sandboxed — `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, and writable paths only under `/var/lib/fleet-filter/publish`. An edit in
the agent-writable checkout is not a path to the code that signs the policy.

It does **not** enable anything. On a fresh host, enable the timers explicitly - and note which are not
in the list: the six per-lane timers (`cve-worker`, `pr-review`, `publish-drift`, `candidate-intake`,
`cve-triage`, `friction`) are retired by `bin/install-runtime.sh`, because `fleet-filter-dispatch.timer`
drives those lanes itself and two schedulers over one checkout is the arrangement the lease table exists
to replace.

```bash
sudo systemctl enable --now fleet-filter-dispatch.timer fleet-filter-policy-publish.timer \
    fleet-filter-digest.timer fleet-filter-github-audit.timer fleet-filter-scratch-prune.timer \
    fleet-filter-unstick-dispatch.timer
```

Deployment order matters: the gateway binary that validates rendered policy must be built from the same
commit as the signature store, or the policy publish fails on a predicate the binary does not know. That
happened here for a day; `ops-watch` now compares the binary's mtime with the store's last commit.

## Limits worth stating

- A virtual patch needs a **detectable attack characteristic**. A race with no request shape is not
  patchable at the request layer, and the entry says so instead of shipping a rule that matches ordinary
  traffic.
- A merge made **only on the published tree is not propagated back**. The public repository is a derived
  export of the private one and publication compares the export against it path by path, so a pull
  request that merges only on the public side - every dependabot bump - is a difference the next publish
  reverts, and has: the 2026-12-02 rust-minor bump was undone by the 2026-12-03 publish and reopened by
  dependabot a week later, and the 2026-12-10 cycles needed the pins replayed by hand. Nothing reads
  merged public pull requests; until something does, treat each merged dependabot pull request as a
  step to replay privately (`gateway/Cargo.toml`, `gateway/Cargo.lock`, `requirements*.txt`) or the
  export will keep undoing it.
- The estate is **declared**, not discovered. Products nobody declared are invisible to the funnel;
  `web-candidates.py` covers that gap for exploitation-signalled CVEs but does not replace an inventory.
- Cross-host attacker classification is **not bundled**. Signed policy delivery and local quarantine
  are; distributing classifications needs your monitoring or orchestration layer.
- The agent is **not in the request path**. It proposes controls; deterministic code applies them.

## Goals and the unstick loop (2026-12-23)

The loop's self-monitoring is a small deterministic facts reader plus one bounded general-purpose
repair session, not a growing rulebook. The boundary: deterministic code owns measurement, safety
(leases, locks, budgets, attempt ceilings) and verification; a `pi -p` session owns diagnosis and
repair, and never decides whether it succeeded.

`bin/goals.py` evaluates nine goals and returns one of `satisfied`, `violated(evidence)`,
`suppressed(reason)` (a stated by-design exception: open release pull request, live session, spent
budget, busy lock) or `unknown(reason)` (could not look - never folded into yes or no):

    github-reachable  published-current  pr-verdicts  queue-moving  friction-moving
    runtime-installed  gateway-current  gate-green  private-pushed

Episodes live in `$FLEET_FILTER_STATE/goals/<goal>.json` (violation clock, attempts, next retry,
stuck_at) with append-only history beside them. `goals.py certify --hours 24` reads the aggregate
history (`checks.jsonl`) and replaces the old "no lane failure" proxy: all goals satisfied or
suppressed for a continuous stretch, samples no more than 20 minutes apart, no open stuck episode.

`bin/unstick.py` is the driver, declared as the `unstick` lane in `config/lanes.json`:

* a goal becomes eligible when violated for its grace period, attempts < 3 and the 30/60/120-minute
  backoff has expired; one session per pass (the lane's own lease plus the checkout lease, so a
  repair never shares the checkout with publish-drift or another pass), 6/day budget (kind
  `unstick`), 7200s ceiling and the shared stall watchdog;
* while the session runs the driver polls the process every 15 seconds and samples the goal verdicts
  into the episodes every 15 minutes - the certified window reads the episodes continuously, so a
  two-hour session is not a two-hour blind spot in them;
* before spawning it copies the predicate closure (`goals.py` and the measurement helpers it loads)
  into `$FLEET_FILTER_STATE/unstick/<goal>-<attempt>/pin/bin/` and re-runs THE PINNED COPY
  afterwards - the session's report is never proof, and a session that edits the live predicate
  while pinned fails is recorded as `predicate-changed` (a failed attempt);
* after three failed attempts the goal is recorded stuck and no further session is launched for it -
  until the world moves. A stuck episode is re-opened by the lane itself, at most once per goal per
  day, when its evidence line changed since the stick or the stick is a day old; the re-open is
  recorded on the episode (the `reopened` record is the rate limit) and the attempt count starts
  again. The friction queue gets the same idea on its own lane: a worker-parked item whose action is
  `gave-up` is no longer terminal - the queue gate re-judges the parked item on its recorded proof
  (done when the failure no longer reproduces, one re-queue when it still does, then retired
  terminal), so parking is a waiting state, not a destination. A person still re-opens by hand with
  `goals.py reopen --goal NAME --because TEXT`, which does the same reset with a human's reason;
  the manual and the automatic re-opens share the episode's `reopened` record, so they rate-limit
  each other honestly.
* the friction worker and the unstick driver share `$FLEET_FILTER_STATE/shared-session.lock` so two
  checkout-editing sessions never overlap; the unstick pass also takes the checkout lease, so the
  maintenance dispatcher defers while a repair session holds the shared checkout.
* own-lease exclusion: the driver holds `lane:unstick` and the checkout lease while it runs
  `goals.py check`, which used to suppress the very goals it was measuring (gate-green,
  private-pushed, published-current). Selection and post-session verification now pass
  `--ignore-own-lease` (telemetry only: it also disables a live gate run on a cache miss, so the
  check reads the recorded answer and prints unknown when none exists); heartbeat samples keep the
  full lease map. Verify with
  `python3 bin/goals.py check --goal gate-green --ignore-own-lease --json`.
* goal 9 measures before it excuses (friction-250): `private-pushed` runs its `git fetch` plus
  `rev-list --count origin/main..HEAD` no matter which leases are held, because that measurement is
  read-only, and consults the lease table only to explain a gap. The leases that can put a commit in
  this checkout are `checkout`, the one lane the dispatcher runs without one (`lane:cve-worker`) and
  `lane:unstick` for a direct repair session - the same tuple `published-current` names - so only
  those excuse a HEAD that is ahead, and the reason names which one. Answering suppressed for every
  held lease meant a busy host never judged the goal and the six-hour suppression ceiling turned a
  fully pushed checkout into a violation no session could clear; a fetch that cannot run is
  `unknown`, never an excuse for it.
  Verify with `python3 bin/goals.py check --goal private-pushed --json`.
* install window: `runtime-installed` suppresses an `install-runtime --check` difference while a
  checkout lease or `lane:unstick` is held, because the dispatcher installs at lane end under the
  committing pass's lease; failed units and inactive timers still violate immediately. A working tree
  with uncommitted edits, once the installed copies match the committed tree, is reported pending —
  suppressed with the count of tracked files awaiting their commit — not the false violation a
  working-tree comparison used to produce (FF-02/A2). The gate
  cache key hashes tracked files only (`git status --porcelain --untracked-files=no`), so tmp/
  scratch churn cannot discard a measured answer. Verify with
  `python3 bin/goals.py check --goal runtime-installed --json`.
* the friction worker runs `bin/check.sh --all` inside the worktree lock before every commit and
  records its measured result with `python3 bin/goals.py record-gate --exit 0 --tail "check.sh --all
  passed"` in the same locked section, so no merge lands between the gate and the answer; exit 75
  from the gate is contention (no verdict: wait and retry, never commit around it).
* `bin/coherence.py` asks `bash bin/install-runtime.sh --list-pairs` for the installed-name map
  instead of regex-parsing the installer's bash arrays (friction-240/244), and fails closed on a
  non-zero, empty or malformed answer. `bin/dispatch.py` derives `SKIP_STATES` from
  `loop-state.FINISHED_STATES`; `bin/publish-if-drift.sh` reads the open pull request list through
  one fail-closed helper (the guard refuses to publish blind, the stale-drift closer leaves the pull
  requests for the next tick) and names `publish-public.log` with the last lines on a failed publish.

* the public branch list is policed by `bin/close-published-releases.py` on the reconcile lane:
  after closing leftovers it deletes `release/` and `dependabot/` branches that no open pull request
  owns, whose `release/cve-*` record already reads `published` (or whose pull request history is
  entirely closed for drift/re-cut/dependabot branches). `main`, `gh-pages`, open pull request heads
  and a closed `release/cve-*` branch whose release has not landed yet, kept for its re-cut, are
  never touched.
  Verify with `bin/close-published-releases.py --dry-run`.

The lane has its own 15-minute dispatcher (`fleet-filter-unstick-dispatch.timer`). The digest's
first section and its "Running unattended" section read the goal episodes and history; the old probe, the clean-day certifier, and the ops-watch/stuck-watch timers were retired in the same
change.
