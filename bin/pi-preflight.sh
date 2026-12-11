#!/usr/bin/env bash
# pi-preflight.sh - refuse to dispatch an agent when the runtime it needs is not there.
#
# The failure this prevents is silent: `pi` missing, a skill file absent, an agent on the roster that
# cannot be spawned, or the subagent extension uninstalled does not stop the worker, it produces a
# session that cannot do the job and reports success in prose. Better to fail before the first token is
# spent.

set -euo pipefail

REPO=${FLEET_FILTER_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
MIN_VERSION="1.5.0"
MISSING=0

die() { echo "pi-preflight: $*" >&2; MISSING=1; }

PI_BIN=${PI_BIN:-$(command -v pi || echo "${HOME}/.local/bin/pi")}
[ -x "$PI_BIN" ] || die "pi is not executable (looked for ${PI_BIN}); set PI_BIN"
if [ -x "$PI_BIN" ]; then
    printf -v V '%s' "$("$PI_BIN" --version 2>/dev/null | head -1)"
    [ -n "$V" ] || die "pi --version printed nothing"
    # Numeric comparison by sort: the runtime is a dependency, not a suggestion.
    if [ "$(printf '%s\n%s\n' "$MIN_VERSION" "$V" | sort -V | head -1)" != "$MIN_VERSION" ]; then
        die "pi ${V} is older than the required ${MIN_VERSION}"
    fi
    echo "pi-preflight: pi ${V}"
fi

SETTINGS="${HOME}/.pi/agent/settings.json"
[ -r "$SETTINGS" ] ||
    die "no pi settings at ${SETTINGS}: the session would fall back to whatever default is compiled in"
grep -q '"defaultProvider"[[:space:]]*:[[:space:]]*"[^"]' "$SETTINGS" 2>/dev/null ||
    die "${SETTINGS} names no defaultProvider; the local-model policy is not in force"
echo "pi-preflight: provider configured in ${SETTINGS}"

[ -r "${HOME}/.pi/agent/extensions/subagent/index.ts" ] ||
    die "the subagent extension is not installed under ${HOME}/.pi (a release cannot be reviewed without it)"
echo "pi-preflight: subagent extension present"

# The other half of the same failure class: the extension being installed does not make the agents it
# exposes startable. A roster name whose definition is missing, or whose declared model pi will not
# accept, costs the session its second set of eyes and used to be discovered only by trying to spawn it
# (friction-20: `review` declared `deepseek-v4-flash`, an id no provider this host authenticates serves,
# so the subagent exited with an error).
#
# The roster is the definitions directory, not a list maintained beside it (friction-51). What the gate
# added for friction-20 checked was the two names this project dispatches - the review class, named by
# skills/exploit-signature-pipeline.md, bin/cve-worker.sh and bin/pr-review-worker.sh, and the `review`
# fallback beside it - and the entry reported by friction-51 lived in the gap that left: a definition in
# the directory no name in the list covered, so its dead model rotted quietly. Naming it would fix that
# one entry and keep the class, so the default is derived from PI_AGENTS_DIR instead, and a directory
# that is missing or empty is now a failure in its own right rather than a roster that checks nothing.
# Set PI_AGENTS to override the derivation on a host that spawns a subset; set PI_AGENTS_DIR for a home
# that keeps the definitions elsewhere. The figures are the ones the commit that made the change records
# (b4344a5): 18.9s to resolve the 41 definitions on this host, against 1.0s for the two names the old
# default listed, on a check that runs once before a dispatch costing minutes. The derivation takes every
# top-level `*.md` in that directory for an agent definition, and every one of them then has to carry
# `name`, `description` and `model` front matter, so the directory may hold agent definitions and nothing
# else - a README or a note left in it fails the gate (docs/operations/PI-DEPENDENCY.md).
PI_AGENTS_DIR=${PI_AGENTS_DIR:-${HOME}/.pi/agent/agents}
if [ -z "${PI_AGENTS:-}" ]; then
    if [ -d "$PI_AGENTS_DIR" ]; then
        # `|| true` because `set -e -o pipefail` and an empty directory: `ls *.md` with nothing to match
        # exits 2, and an unguarded assignment would end the run before the die() below can name the reason.
        PI_AGENTS=$(cd "$PI_AGENTS_DIR" && ls *.md 2>/dev/null | sed 's/\.md$//' | tr '\n' ' ' || true)
        [ -n "$PI_AGENTS" ] ||
            die "${PI_AGENTS_DIR} exists but holds no agent definitions: the extension has nothing to expose"
    else
        PI_AGENTS=""
        die "no agent definitions at ${PI_AGENTS_DIR}; set PI_AGENTS or PI_AGENTS_DIR"
    fi
fi


agent_field() {
    # Read one front-matter field out of an agent definition; the block between the first pair of `---`
    # lines is the only thing the subagent extension reads, so it is the only thing read here.
    local file=$1 field=$2
    awk -v field="$field" '
        NR == 1 && $0 != "---" { exit }               # no front matter at all
        NR > 1 && /^---[[:space:]]*$/ { exit }        # end of the front matter
        $0 ~ "^" field ":" { sub("^" field ":[[:space:]]*", ""); sub(/\r$/, ""); print; exit }
    ' "$file"
}

check_agent() {
    # One roster name in, either the model the subagent would start with or the reason it cannot start;
    # the reason goes to stdout so the caller can report it through die().
    local agent=$1 definition name description model resolved
    definition="${PI_AGENTS_DIR}/${agent}.md"
    [ -r "$definition" ] || { echo "no readable agent definition at ${definition}"; return 1; }

    # The extension registers an agent under its front-matter `name` and skips a file with no
    # `description` entirely, so a file whose fields disagree with its name names an agent nobody can
    # ask for, and the roster entry is gone without an error anywhere.
    name=$(agent_field "$definition" name)
    [ "$name" = "$agent" ] ||
        { echo "${definition} declares name '${name}', and the subagent tool looks agents up by that field"; return 1; }
    [ -n "$(agent_field "$definition" description)" ] ||
        { echo "${definition} declares no description, so the extension skips the file"; return 1; }

    model=$(agent_field "$definition" model)
    [ -n "$model" ] || { echo "${definition} declares no model, so pi has nothing to start it with"; return 1; }

    # Ask the runtime instead of reimplementing its resolver: `--model X --list-models` validates the
    # reference and prints the catalog without running a completion, so the answer costs no tokens. Two
    # properties of the real binary decide how the answer is read, and friction-51 is the reason both are
    # handled here.
    #
    #   * pi exits 0 from --list-models even when it refuses the reference (measured: `--model
    #     nosuch/foo` prints `Error: Model "nosuch/foo" not found.` on stderr and exits 0), so the exit
    #     status cannot be the answer and the message has to be read.
    #   * anything installed under ~/.pi/agent/extensions writes to stderr before pi answers - this
    #     host prints `[blackhole-patches] all rules already applied - nothing to write` on every
    #     invocation - so a refusal is never the first line of stderr.
    #
    # The first version matched `Error*` against the first line only, which is what let friction-20's fix
    # pass on the host it was written for and report `agent architect -> Step-3.7-Flash-casper` as a
    # resolved model: the banner was the first line, so the check read the banner and went quiet. Capture
    # both streams, take the refusal from anywhere in them, and report that line rather than the noise in
    # front of it; fall back to the exit status for a failure that names no reason.
    answer=""
    status=0
    answer=$("$PI_BIN" --model "$model" --list-models 2>&1) || status=$?
    # An answer that is empty with exit 0 proves as little as the banner did: the call ran and said
    # nothing, so it is a failure rather than a model reported as resolved on no evidence.
    [ -n "$answer" ] || { echo "model '${model}': pi answered nothing (exit ${status})"; return 1; }
    refusal=$(printf '%s\n' "$answer" | grep -m1 '^[[:space:]]*Error:') || true
    [ -z "$refusal" ] || { echo "model '${model}': ${refusal}"; return 1; }
    [ "$status" -eq 0 ] || {
        # `tail -1` and not `head -1`: the first line of the merged stream is the extension's banner,
        # and pi's own answer is the last thing written to it.
        reason=$(printf '%s\n' "$answer" | tail -1)
        echo "model '${model}': pi exited ${status} without naming a reason: ${reason}"
        return 1
    }
    printf '%s\n' "$model"
}

if [ -x "$PI_BIN" ]; then
    for agent in $PI_AGENTS; do
        if outcome=$(check_agent "$agent"); then
            echo "pi-preflight: agent ${agent} -> ${outcome}"
        else
            die "agent ${agent}: ${outcome}"
        fi
    done
fi

SKILL=${CVE_WORKER_SKILL:-${REPO}/skills/exploit-signature-pipeline.md}
[ -r "$SKILL" ] || die "the project skill is missing: ${SKILL}"
echo "pi-preflight: skill ${SKILL}"

[ -r "$REPO/bin/exploit-status.py" ] || die "the completion checklist is missing"
echo "pi-preflight: checklist present"

exit "$MISSING"
