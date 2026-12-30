# The friction channel: what the environment did wrong, recorded where it happened

This loop asks agents to change a system they do not fully understand, unattended, for hours at a time.
When the environment is wrong - a command that exits 0 having done nothing, a document that contradicts
the code, a check that cannot run on the host - the session sees it and the loop does not. `bin/friction.py`
is the channel that carries those observations back, and the digest is the page that surfaces them.

## Why not a paragraph at the end of the report

A research report from this programme ([17-of-12/report-001](https://github.com/17-of-12/report-001))
measured two regimes. Across 73 short dispatched sessions, requiring a friction section at the end of the
report produced 34 sections, sixteen of which became changes on disk. In a single nine-hour unattended
session with the same instruction, it produced none - the reporting boundary is the end of the session,
and by then the context had been compacted 31 times.

This loop is the long regime: a worker holds one CVE for two hours, a review holds one pull request for
ninety minutes. The instruction therefore fires **at the obstacle**, not at the boundary:

```
bin/friction.py add --lane worker --kind tool --what "..." --where "path:line" \
  --repro "the command that fails" [--artifact "the file it describes"]
```

`kind` is one of `tool`, `doc`, `gate`, `host`, `prompt`. Both session prompts carry the instruction.

## What happens to a reported item

| step | command | who |
|---|---|---|
| record | `bin/friction.py add ... --repro "<failing command>"` | the session, at the moment it is blocked |

`--repro` is not decoration: the adder runs it, stores the exit status and the first two output lines,
and refuses the report if it exits 0. The first day of this channel produced 41 reports in one minute, of
which 85% described something the tree had already fixed - a session reporting what it read rather than
what stopped it. A report whose command now passes is not a defect, so it never enters the ledger.

The command runs **as argv, with no shell** (Q4-02). The stored proof is re-run by the gate on a timer,
so a proof line that is a shell program in its own right - a pipe, a `;`/`&&` chain, a redirect, a
`$(...)` substitution, an unquoted `$VAR`, a grouping, or `sh -c '...'` - is refused at filing and
answered "cannot judge" at re-execution; `FLEET_FILTER_FRICTION_FORCE` does not reach this rule, because
the shell is gone from the execution path. One command only: `bash path/to/script.sh`, never
`bash -c '...'`. A control character **inside quotes** is text, not syntax: `grep -c 'a|b' file` is one
command whose pattern holds a pipe, and it passes. Leading `NAME=value` words run as the command's
environment, the way the shell would have passed them.

It refuses a second thing, and for the same reason (friction-117): **a command that cannot execute the
file it names**. Item 114 was accepted on `--repro
<repository>/.venv/bin/python bin/check.sh --all` - a bash script handed to CPython,
which exits 1 with a `SyntaxError` while `./bin/check.sh --all` exits 0 - so the ledger held a record
whose evidence measured the interpreter instead of the subject, and the session later assigned to fix it
re-derived the command from scratch. A file's `#!` line says what language it is written in, and a file
without one is judged by its extension (`.py`, `.pyw` is python; `.sh`, `.bash`, `.zsh` is shell), so a
program asked to run a file written in a different language is refused. Where the `#!` line names the
interpreter the refusal also names the command that would have worked (`run bash <file> --all instead`);
an extension-only judgement names the language but has no command to offer, since the file never named
one. `FLEET_FILTER_FRICTION_FORCE` still files it, and the record then carries the reason as
`proof.fault` rather than looking like a usable proof.

The record also stores **where** the command ran, as `proof.cwd`, because "this failure no longer
reproduces" is a claim about a directory as much as a command: a relative path in the repro means the
file that was there, not whatever the repository root holds today. The gate re-runs the stored command in
that directory before it closes an item, and spends at most three re-runs a pass on a long queue.
Because the gate re-runs it unattended, the directory is restricted to the repository tree (Q4-02): a
report filed from outside the checkout is refused rather than stored with a `proof.cwd` the gate would
have to run in. At re-execution the recorded directory is resolved with `realpath` and refused if it
points outside the tree - a symlink or a `..` cannot smuggle the gate somewhere else - and "cannot
judge" there leaves the item alone, the way a timeout does.

And it stores the **file** the report was written from, as `artifact` (friction-228): `--artifact path`, or
when that is omitted, the path half of `--where`. Item 227 quoted "(11 functions, no header text)" from
`tmp/review-204/structure.txt`, the next pull request's packet overwrote that directory, and nothing could
re-read the source two lanes had adjudicated from - so the fix shipped a second number, from the live
tree, and the record and the tree disagreed forever. A `where` is a citation, and a citation stops being
checkable the moment its source moves; an `artifact` is the copy - its sha256, its size, its line count
and up to 64 KiB of its text (`FLEET_FILTER_FRICTION_ARTIFACT_MAX`). An `--artifact` given on purpose and
found unreadable is refused, the way a `--repro` that exits 0 is; a `--where` whose path is merely absent
- most of them name a unit or a command - still files, with an empty `artifact`.

What is deliberately **not** refused: a program that is not an interpreter (`pytest`, `make`, a script
run directly - its arguments are not its own source), a program it cannot see through (`sudo python3 x`,
`timeout 60 python3 x` - the name it reads is `sudo`, `timeout`, so the interpreter behind it is
unknown), and an exit 127 or 126, because a tool the host does not have or a script nobody made
executable is itself the obstacle a lane reports. Refusing those would hide the finding behind the
report. What **is** refused, on top of the shell-control rule above: a command line the tool cannot read
(unbalanced quoting), a line carrying shell control flow outside quotes (Q4-02 - the `(python3 x)`
grouping and the `2> err.log` redirect included, since both are shell syntax, not arguments), and a
report filed from a directory outside the repository tree, or re-run with a `proof.cwd` that resolves
outside it.
| read | `bin/friction.py list`, `bin/friction.py show N`, `bin/friction-report.py --recurring` | the digest, and the decision lane |
| decide | `bin/friction-review.sh` | a bounded agent session, once every two hours |
| queue | `bin/friction-dispatch.py` | the timer, from whatever was accepted |
| fix | `bin/friction-worker.sh` | one budgeted session per item, two attempts |
| close | `bin/friction.py action N --what done --commit SHA` | the session that made the change |

**No human in that path.** A first version had one - adjudicate by hand, then somebody's afternoon to
fix it - and the ledger grew to 38 items while the tree did not change. The design rule this project
already applied to CVEs applies here too: a bounded session decides, deterministic code queues, a budgeted
session fixes, and the ledger is the record of all three. A session can still decide (the `adjudicate`
subcommand stayed, and its decisions are honoured) but nothing waits for one.

A rejection is a record, not a deletion: the next session sees that the item was considered and why it
was refused. Decisions are last-record-wins per id, the same fold the candidate ledger uses, so a
session can revisit one without rewriting history.

## Where this sits among the four mechanisms

The report distinguishes four routes by which an environment improves. This loop has all four, unevenly:

| mechanism | what makes it fire | in this loop |
|---|---|---|
| explicit report | a session chooses to write it down | `bin/friction.py`, prompted per obstacle in both session prompts |
| repair in passing | a session fixes it and says nothing | happens; recorded only when the session also writes a friction line |
| instrumented | a monitor observes an outcome nobody reported | `bin/ops-watch.py`, `bin/digest.py`, `bin/ledger-lint.py`, the gate, `bin/rehearse-failures.sh` |
| independent verification | a check is allowed to disagree with the run | `bin/exploit-regress.py` A/B replay, the adversarial review, `bin/revert-release.sh` |

The report's own strongest finding was the fourth one: a verifier found a shipped bound that was false
for the deployed configuration, and nothing inside the run reported anything, because the code was doing
exactly what it had been told. The loop's equivalent is a signature that matches benign traffic - every
check green, the behaviour wrong - which is why a refusal has to be able to revert the release rather
than only comment on it (`bin/revert-release.sh`).

## The other two mechanisms, and where they live

The report's instrumented mechanism (E3) must not depend on a session choosing to look, and its
independent-verification mechanism (E4) must be allowed to disagree with the run. This project now
carries both as code rather than as intentions:

| mechanism | implementation | what it catches |
|---|---|---|
| instrumented detection | `bin/liveness.py` and `config/documented-commands.yaml` | a documented command that exits 0 having done nothing - the report's highest-rated defect class |
| independent verification | `bin/exploit-regress.py` A/B replay, the adversarial review, `bin/revert-release.sh` | a signature that is green everywhere and refuses benign traffic |
| corrections, numbered | `bin/correction.py`, enforced by `bin/ledger-lint.py` | a claim that changed without saying so |

`bin/liveness.py` runs every command the project tells a session or an operator to run and requires an
*effect*: output, a named string in that output, or a file. An empty list is an error, because a check
that iterates over nothing reports all-clear.

Corrections stay in the entry's own manifest, numbered, with the superseded value and the evidence that
forced the change. The lint accepts the shape the tool writes and refuses anything else, so the log is
readable by something other than a person reading commit messages.

## Limits worth stating

- **The ledger counts reports, not obstacles.** A session that fixes something in passing and records
  nothing leaves no trace, so the count is a floor. The report treats its own 1-in-1 record the same way.
- **The decision is a judgement, and it is recorded as one.** `bin/friction-review.sh` accepts or
  rejects from a closed set of reasons, and every decision names itself (`decided_by`) so a bad run can
  be found later. `needs-owner-decision` is the one reject that is really an escalation: the defect is
  real and the choice is the owner's.
- **A rejection is a judgement, not a finding.** If the same obstacle is reported three times and
  rejected three times, the rejections are the evidence that the prompt, not the environment, is wrong.


### Parked items: what the audit disposes and what the goal allows

`bin/friction-gate.py --audit-queue --apply` has four blocked-loop outcomes: a worker's `gave-up`
park is re-judged on its recorded proof (done / one requeue / terminal `.json.gave-up`); a park whose
ledger action is already `done` is a stale leftover and is renamed `.json.done` beside its reason
without re-running anything or writing a new ledger row; a gate low-evidence `defer` park waits for a
second sighting until `PARK_DAYS` (14 days) and is then expired to `.json.rejected` with a `reject`
row; mtime ageing reaches only a park whose ledger row is `accept` with no recorded `action`
(`bin/friction-gate.py:377`), and a blocked file with no ledger row at all is skipped, not aged
(`bin/friction-gate.py:298`).

`bin/goals.py check_friction_moving` measures that every parked item is in a shape some deterministic
code path will move: a worker `gave-up` park or unknown shape older than 24 hours is a violation; a
gate low-evidence `defer` park inside `PARK_DAYS` (plus two hours' audit grace) is a stated policy
wait, satisfied and named in the evidence with its age and expiry; past that, or a `defer` record
whose blocked file has vanished, is a violation.
