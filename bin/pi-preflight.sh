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
# exposes startable. PI_AGENTS is the roster this project dispatches - `qwen-reviewer` is the reviewer
# named by skills/exploit-signature-pipeline.md, bin/cve-worker.sh and bin/pr-review-worker.sh, and
# `review` is the fallback named alongside it. A roster name whose definition is missing, or whose
# declared model pi will not accept, costs the session its second set of eyes and used to be discovered
# only by trying to spawn it (friction-20: `review` declared `deepseek-v4-flash`, an id no provider this
# host authenticates serves, so the subagent exited with an error). Set PI_AGENTS where a deployment
# spawns other agents; PI_AGENTS_DIR for a home that keeps the definitions somewhere else.
PI_AGENTS_DIR=${PI_AGENTS_DIR:-${HOME}/.pi/agent/agents}
PI_AGENTS=${PI_AGENTS:-qwen-reviewer review}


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

    # Ask the runtime instead of reimplementing its resolver. `--model X --list-models` validates the
    # reference and prints the catalog without running a completion, so the answer costs no tokens; a
    # reference pi refuses comes back on stderr as `Error: ... ambiguous across providers ...` or
    # `Error: ... not found`, which is exactly the two ways friction-20 and a stale id both present.
    resolved=$("$PI_BIN" --model "$model" --list-models 2>&1 >/dev/null) || true
    case "$resolved" in
        Error*) echo "model '${model}': $(printf '%s\n' "$resolved" | head -1)"; return 1 ;;
    esac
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
