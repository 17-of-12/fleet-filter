# The agent runtime this project depends on

The unattended side of fleet-filter - fetching CVEs, writing signatures, reproducing exploits,
releasing - is not a set of cron jobs with if-statements. It is a coding agent that is given a skill,
a work item and a checklist, and left running. That agent runtime is a hard dependency, and this
document says exactly what is depended on so the dependency can be pinned, replaced, or audited.

## What is required

| Requirement | Value | Why it is required |
|---|---|---|
| `pi` coding agent | 1.5.0 or later on `PATH` | Every stage of the loop is a `pi` invocation |
| the `subagent` extension | `~/.pi/agent/extensions/subagent/index.ts` | The review stage dispatches a read-only reviewer; without it the release cannot be reviewed |
| a local model provider | configured in `~/.pi/agent/settings.json` | The loop must not depend on a remote API |
| the agent roster | `~/.pi/agent/agents/*.md`, every definition in it - the default `PI_AGENTS` is derived from the directory (friction-51); the reviewer this project dispatches is `fleet-filter-reviewer`, the project-scoped class on Qwen4 35B A3B (chosen over the shared `qwen-reviewer` on melchior because it decodes about twice as fast and the review has to finish inside the lane's stall window) | A definition whose `model:` pi refuses cannot be spawned, so the session loses its reviewer without anything else reporting it |
| the project skill | `skills/exploit-signature-pipeline.md` in this repository | Loaded into the agent's system prompt; the workflow itself |
| the `pkill` refusal | `~/.pi/agent/extensions/ban-pkill.ts` | `pkill -f <pattern>` matches the invoking shell's own command line and kills the session that ran it - three CVE sessions on 2026-12-11. Without this hook an agent can rediscover that trap at the cost of an hour of work; with it the command is refused before it runs and `bin/gateway-stop.sh` is named as the alternative |

`bin/pi-preflight.sh` checks each of the above, plus the completion checklist, and exits non-zero
naming the missing item. For the roster it goes further than an existence test: for each name in
`PI_AGENTS` it reads the definition's front matter and asks the installed `pi` whether the declared
`model:` resolves (`pi --model X --list-models`, which costs no tokens), because the extension
registers an agent under its `name` and passes `model` through verbatim - friction-20 was a roster entry
whose model no authenticated provider served, and the session reported a review it never ran. Reading
that answer has two traps, both from friction-51, where `architect` declared a model casper had renamed
and the check said nothing: pi exits 0 from `--model X --list-models` even when it refuses the reference,
so the status is never the answer, and an installed extension prints a line on stderr before pi answers,
so `Error:` is not the first line. The gate now reads both streams, reports the refusal line itself, and
its default roster is the definitions directory rather than a pair of names, so an entry cannot rot by
being left off a list. The same friction repointed `~/.pi/agent/agents/architect.md` at
`model: casper/Qwen3.6-35B-A3B-casper`; that file lives in the runtime home and is not tracked here, so
this document carries the value the way the commit that changed it said it would. Because the roster is
the directory's `*.md` files and each one has to carry `name`, `description` and `model`, the directory
may hold agent definitions and nothing else — a note or a template left in it fails the gate. An
`--list-models` call that answers with nothing at all now fails as well, rather than reporting a model on
no evidence, and a non-zero exit with no `Error:` line quotes pi's own answer instead of the banner in
front of it.
The worker runs it before dispatching, so a broken runtime fails as a broken
runtime rather than as an agent that quietly does nothing. It cannot prove the provider answers - only
that one is configured - which is why a session that reaches the model and fails is still the test that
matters.

## How the runtime is driven

Four flags matter, and each is load-bearing:

| Flag | Used for | What happens without it |
|---|---|---|
| `--skill PATH` | puts the workflow in the system prompt before the first turn | the agent spends its first turns exploring the tree, and decides for itself what to skip |
| `--print` | one-shot, non-interactive | the process waits for a human that is not there |
| `--system-prompt PATH` / `--append-system-prompt` | the reviewer's instructions | `pi` has no `--agent` flag headless, so the agent definition is read and passed explicitly |
| `--tools LIST` | restricts the reviewer to read-only tools | a reviewer that can write is not a reviewer |
| `--model NAME` | pins the model, overriding the default provider | the local-model policy is enforced by the invocation, not by a config file somewhere |

Exit status is the contract: `0` means the session finished, non-zero means it did not, and the work
item stays queued. Nothing parses the agent's prose for success.

## The subagent extension

The reviewer is a subagent: the working session spawns it, it reads the diff and the git record, and
it returns a verdict. The extension is not vendored into this repository - it belongs to the runtime
installation, and copying it would mean maintaining a fork of a moving target.

What this project depends on from it:

- the `subagent` tool, callable from a session with `{ agent, task }`
- agent definitions discovered under `~/.pi/agent/agents/*.md` with `name`, `description`, `tools`
  and `model` front matter
- the subagent's output returned as text to the calling session

If the extension's agent-definition format changes, `bin/review-packet.sh` and the release contract in
`bin/release-cve.sh` are what need updating.

## The review loop runs on its own timer

A session that opens a pull request has a wall-clock budget, and reviewing properly does not fit in
whatever is left of it. So the review is its own unit: `bin/pr-review-worker.sh` on a ten-minute
timer asks "is there an open release pull request with a green gate and no verdict", and if there is,
it dispatches a session that spawns an adversarial reviewer, verifies its claims, posts the verdict and
merges on PASS. The queue is the pull requests themselves, so a session that times out leaves work for
the next one instead of leaving it for a person.

## Why not a bespoke harness

Because the interesting part is not the process plumbing. Fetching a CVE, reading a PoC, writing a
signature and proving it does not block an exploit is judgement work, and the judgement has to be
somewhere. Putting it in a coding agent with a skill, a checklist and a read-only reviewer is what
makes the loop unattended. The cost is this dependency, stated here so it is a decision rather than a
discovery.

## Sharing skills

A skill is prose, so no gate reads it. If a skill is shared outside this deployment it must first pass
`bin/skill-lint.py`, which refuses estate identifiers, private addresses, internal host names,
personal paths, work-item references and unresolved questions. `bin/check.sh --all` runs it over
`skills/*.md`, so a shared skill carrying internal material fails the gate rather than being published.
