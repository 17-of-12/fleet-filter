#!/usr/bin/env bash
# check.sh - the project's single static-feedback entry point (operating rule 15).
#
# Purpose
# -------
# Answer "does this project's code lint, compile, and pass its tests" with one command and in
# seconds, before anything is built or deployed. Rule 11 says tests must pass before deploy; this
# script is the command that makes that claim checkable rather than asserted. It produces no
# artifacts, and in its default read-only mode it cannot create a diff.
#
# Design notes
# ------------
# * Rust and Python are checked from one entry point because both ship from this repo and a change
#   in one routinely breaks what the other expects (the gateway and bin/render-signature-rules.py
#   consume the same controller/signatures.yaml).
# * Rust is checked natively against the toolchain ADR-0001 pins (rustc/cargo/rustfmt/clippy
#   1.92.0, installed from ol9_appstream on this host) with the target directory kept outside the
#   source tree, so repeated checks reuse compiled dependencies instead of rebuilding all 65 crates.
#   The container build stays the only artifact path: a native EL9 binary links glibc 2.34 and
#   cannot run on the EL8 fleet, so "it checks natively" and "it is shippable" are different claims.
# * Python is checked through .venv (rule 15), never the system interpreter, and additionally under
#   every interpreter listed in PYTHONS because the deployed controller runs on older system
#   Pythons on lab-web01 (3.6.8/3.9, measured). A `git worktree` checkout (tmp/worktrees/<CVE>,
#   tmp/lanes/<lane>) never owns a venv: it links the shared venv of the main checkout, which is what
#   .gitignore:3-4 records and what `venv_guidance` below prints (friction-27).
# * `--lint` is the lint surface on its own (friction-128): ruff for Python, `cargo fmt --check` and
#   `cargo clippy` for the gateway, plus the static privilege scan, and no test suite, no coherence
#   check and no ledger gate. It
#   exists because getting this answer used to cost a session. A stage-1 reviewer with a review packet
#   typed `ruff`, got "command not found", and filed a finding it could not check - "ruff is not
#   installed on this host", on a host whose ruff has always been `.venv/bin/ruff`. The invocation was
#   a string inside this script and nowhere a reviewer reads, so the gate now prints the exact binary
#   it linted with and `--lint` answers in seconds instead of running the whole Python lane.
# * Every step runs under `timeout` and prints exactly one status line; on failure the captured
#   output is echoed and the script exits. An unbounded command once consumed a whole session
#   (the measure-request-cost.sh incident), so nothing here is allowed to run without a ceiling.
#
# * The gate answers with three exit codes, not two (friction-194): 0 every selected step passed, 1 a
#   step failed - the tree is the problem - and 75 (EX_TEMPFAIL) a step could not run because
#   something else holds a lock the gate needs. 75 is the code `bin/worktree-lock.sh` already uses
#   for a busy lock, so "busy, retry" is one number across the project, and it is what keeps a
#   release from being refused because a different lane happened to be mid-build. See `fail_step`.
# * `--fix` is the only mutating mode (cargo fmt + ruff --fix). Keeping mutation opt-in means
#   running the checker is never the reason an unexpected diff appears in a review.
#
# Usage
# -----
#   bin/check.sh                 # rust + python, read-only
#   bin/check.sh --rust          # gateway only (fmt, clippy, tests) - no python or doc step runs
#   bin/check.sh --python        # ruff + every test suite under each interpreter
#   bin/check.sh --lint          # lint only: ruff, cargo fmt --check, clippy, check-privilege.sh;
#                                 # no test suite, no coherence check, no ledger gate
#   bin/check.sh --fix           # apply cargo fmt and ruff --fix first, then check
#   TIMEOUT=120 bin/check.sh     # per-step ceiling in seconds (default 900)
#   LOCK_WAIT=60 bin/check.sh    # seconds to wait for the cargo lock before failing (default 900)
#   Exit: 0 every selected step passed | 1 a step failed | 75 a step could not run (another actor
#         holds a lock the gate needs) - not measured, so retry instead of refusing the tree
#   PYTHONS="/usr/bin/python3.11" bin/check.sh  # override the interpreter matrix

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_DIR="${REPO_ROOT}/gateway"
VENV="${VENV:-${REPO_ROOT}/.venv}"
# RUFF - the ruff binary the Python lane lints with; empty means the venv's own, which is what
# `ruff_path` below resolves. Friction-128: that path used to exist only inside this script, so a
# session that did not know it concluded ruff was not installed. Making it a variable makes it both
# overridable and reportable.
RUFF="${RUFF:-}"
TIMEOUT="${TIMEOUT:-900}"
LOCK_WAIT="${LOCK_WAIT:-900}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${HOME}/.cache/fleet-filter-gateway/target}"
LOG_DIR="${TMPDIR:-/tmp}/fleet-filter-check.$$"

usage() {
    sed -n '/^# Usage$/,/^#   PYTHONS=/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

DO_RUST=0
DO_PYTHON=0
LINT_ONLY=0
FIX=0
while [ $# -gt 0 ]; do
    case "$1" in
        --rust) DO_RUST=1 ;;
        --python) DO_PYTHON=1 ;;
        --lint) LINT_ONLY=1 ;;
        --all) DO_RUST=1; DO_PYTHON=1 ;;
        --fix) FIX=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done
# Default with no selector is "everything", so CI and a human run the same set by default. `--lint`
# is a modifier on that selection, not a second selector: given alone it leaves the default (both
# lanes) and removes the suites from it, and with `--rust` or `--python` it narrows the selected lane
# to its lint steps instead of its tests (friction-128). PR 137 finding 1: the first version added a
# second block (`if [ "$LINT_ONLY" -eq 1 ]; then DO_RUST=1; DO_PYTHON=1; fi`) that forced both lanes
# whenever `--lint` was given, so `--python --lint` ran cargo and `--rust --lint` ran ruff - the
# opposite of the sentence above it, and no case ran the combination. One default block is all the
# flag needs to narrow a selection; LintOnly now runs the combinations.
if [ "$DO_RUST" -eq 0 ] && [ "$DO_PYTHON" -eq 0 ]; then
    DO_RUST=1
    DO_PYTHON=1
fi

mkdir -p "$LOG_DIR"
trap 'rm -rf "$LOG_DIR"' EXIT

# The two ways a step stops being green, counted separately, because a caller has to act on them
# differently: FAILURES is the tree, UNMEASURED is the gate. See fail_step and the result line.
FAILURES=0
UNMEASURED=0

# The exit codes, named so the result line and the callers quote the same thing. 75 is EX_TEMPFAIL,
# the code bin/worktree-lock.sh already uses host-wide for "someone else holds it, try later", so
# "a gate could not run" and "a lock is busy" answer with one number across this project.
# Friction-194: `bin/release-cve.sh` ran `bin/check.sh --all`, the gate spent LOCK_WAIT waiting on a
# cargo lock held by a *different* lane's build, printed `rust: cargo lock FAIL`, and the release
# died on a tree whose every other step had passed - and 35 minutes earlier the same commit's own
# gate had been green. Only 0 and 1 were available, so "I could not look" and "this code is broken"
# were the same answer, and a caller could not defer one and refuse the other.
EXIT_FAILED=1
EXIT_NOT_MEASURED=75

# run_step NAME CMD... - run one check under a timeout, print one status line, keep the output.
#
# The output is captured to a file rather than streamed: a passing step should cost one line of
# the report, and a failing step should show the evidence without the caller re-running it.
run_step() {
    local name="$1"
    shift
    local log="${LOG_DIR}/$(echo "$name" | tr ' /.' '___').log"
    printf '%-34s ' "$name"
    if timeout "$TIMEOUT" "$@" >"$log" 2>&1; then
        echo "PASS"
    else
        echo "FAIL"
        echo "--- output (${name}) ---"
        tail -n 60 "$log"
        echo "----------------------"
        FAILURES=$((FAILURES + 1))
    fi
}

# fail_step NAME REASON [KIND] - record a step that could not be run, and say whose problem it is.
#
# The report shape is the same as a failing run_step: one status line, then the evidence. It exists
# because a step that refuses to run has no command output to show, and silently skipping it - the
# old behaviour of the cargo lock - is how a gate reports green having checked nothing.
#
# KIND says which of the two failures this is, and it is the half friction-194 was missing:
#   code        (default) a tool the gate needs is missing - no venv, no ruff - so this checkout
#               cannot be graded until somebody fixes the checkout. Exit 1.
#   unmeasured  the step could not run because another actor holds a lock the gate refuses to
#               share. Nothing was learned about this tree, so the run is neither passed nor
#               refused: it exits 75 and the caller retries. A peer's build used to be able to
#               fail a green branch, which is the release the report describes.
# Only contention is classified as unmeasured: it is the one failure the gate can prove is not this
# tree's fault, because flock answered. A missing venv is also "not measured" in the abstract, but
# its tests (`tests/unit/test_check_venv_guidance.py`) and its callers have always read it as a
# failure of the checkout, and reclassifying that is its own decision, not part of this one.
fail_step() {
    local name="$1" reason="$2" kind="${3:-code}"
    printf '%-34s ' "$name"
    echo "FAIL"
    echo "--- output (${name}) ---"
    printf '%s\n' "$reason"
    echo "----------------------"
    if [ "$kind" = unmeasured ]; then
        UNMEASURED=$((UNMEASURED + 1))
    else
        FAILURES=$((FAILURES + 1))
    fi
}

# result_line - the one line every caller prints last, worded for whichever of the three answers it is.
result_line() {
    if [ "$FAILURES" -gt 0 ]; then
        printf '%s check(s) failed' "$FAILURES"
    elif [ "$UNMEASURED" -gt 0 ]; then
        printf 'not measured (%s step(s) could not run; exit %s, retry - the tree is neither passed nor refused)' \
            "$UNMEASURED" "$EXIT_NOT_MEASURED"
    else
        printf 'all checks passed'
    fi
}

# main_checkout ROOT - the primary checkout ROOT was linked from, or nothing when ROOT is not a
# worktree. `git worktree list --porcelain` names the main checkout first from any worktree of the
# repository, so one line answers "which repository owns this checkout?". `rev-parse --git-common-dir`
# answers with a `.git` path (and its --path-format option needs git >= 2.39), which needs surgery.
main_checkout() {
    local root="$1" listing=""
    listing="$(git -C "$root" worktree list --porcelain 2>/dev/null)" || return 0
    printf '%s\n' "$listing" | sed -n '1s/^worktree //p'
}

# venv_guidance ROOT VENV - the command that would give this checkout a venv, printed indented.
#
# Friction-27. This used to print one fixed line, `create it with: python3.12 -m venv $VENV`, which is
# wrong advice in two ways. (1) Every existing worktree - all ten under tmp/worktrees and the three
# under tmp/lanes - has a *symlink* to the shared venv of the main checkout, so an agent that followed
# the advice in a fresh worktree installed a second venv per CVE and a second copy of every pinned
# dev dependency. (2) The interpreter is not 3.12 and never was on this host (.venv/pyvenv.cfg: 3.14),
# for the reason already written into the interpreter matrix below: naming a version makes the gate
# unreadable on a host that does not ship it. So the advice now depends on what the checkout is: link
# the shared venv when this is a worktree of a repository that has one, create one only when there is
# nothing to borrow.
#
# It prints advice instead of running `ln -s`: the header promises read-only mode "cannot create a
# diff", and a gate that repairs the tree ends up with its own edits inside someone else's review.
venv_guidance() {
    local root="$1" venv="$2" main=""
    main="$(main_checkout "$root")" || true
    if [ -n "$main" ] && [ "$main" != "$root" ] && [ -x "$main/.venv/bin/python" ]; then
        printf '         %s is a worktree of %s - link the shared venv:\n' "$root" "$main"
        printf '           ln -s %s/.venv %s\n' "$main" "$venv"
    else
        printf '         create it with: python3 -m venv %s && %s/bin/pip install -r requirements-dev.txt\n' \
            "$venv" "$venv"
    fi
}

# cargo_lock - take the exclusive cargo lock for the rest of this script, or say why it could not.
#
# One cargo at a time per target directory. Several actors run this gate at once - a release, the
# drift publisher, an agent session - and two cargo invocations sharing a target directory produced
# intermittent test failures that looked like flaky code. They were ours.
#
# This used to be `exec 7>"$CARGO_TARGET_DIR/.check.lock" && flock -w 900 7 || echo "waiting"`: the
# directory might not exist yet, the redirect and the flock might both fail, and either way the gate
# carried on and ran cargo unlocked - failing open is worse than the race it was meant to stop,
# because it looks like the lock is held. The lock is now mandatory: the directory is created first,
# and a lock that cannot be taken is a FAILED step (fail_step) with no cargo run behind it - a
# failure of the *gate*, recorded as `unmeasured`, which is what makes the run exit 75 instead of
# refusing the tree (friction-194).
#
# The scope call, written down because the report questioned it. The lock is per target directory and
# the default target directory is one per user (`$HOME/.cache/fleet-filter-gateway/target`, the same
# path `.github/workflows/checks.yml` caches), so every checkout on a host queues behind one build.
# A per-checkout target directory would end the waits for a cold build and roughly 1 GB per worktree,
# a cache path CI no longer shares, and gate artifacts `bin/local-stack.sh` and `bin/lab-ab.py` no
# longer find next to the gateway binary - a host-capacity call, not a script defect, so the shared
# cache stays and the fix is in what the gate says when it waits. Revisit it if releases routinely
# spend their window inside LOCK_WAIT rather than in front of a verdict.
CARGO_LOCK_ERROR=""
cargo_lock() {
    local lock="${CARGO_TARGET_DIR}/.check.lock"
    CARGO_LOCK_ERROR=""
    if ! mkdir -p "$CARGO_TARGET_DIR"; then
        CARGO_LOCK_ERROR="cannot create the cargo target directory $CARGO_TARGET_DIR"
        return 1
    fi
    if ! exec 7>"$lock"; then
        CARGO_LOCK_ERROR="cannot open the cargo lock $lock"
        return 1
    fi
    if ! flock -w "$LOCK_WAIT" 7; then
        CARGO_LOCK_ERROR="another cargo run holds $lock; waited ${LOCK_WAIT}s and refused to share the target directory rather than race it (set LOCK_WAIT=0 to give up at once)"
        return 1
    fi
    return 0
}

# ruff_path - print the ruff executable this checkout lints with, or nothing when there is none.
#
# Friction-128. The only working invocation on this host has always been `$VENV/bin/ruff` - ruff is
# not on PATH and never was - and until now the only place that name was written down was the string
# this script passed to run_step. A session that typed `ruff` instead was right about PATH, wrong
# about the host, and it cost a verifier round to find that out. So the lookup is a function, the
# report prints whatever it resolved, and `--lint` runs this step on its own.
#
# The order is two deep, on purpose:
#   1. $RUFF          - an explicit override, the same shape as $VENV and $PYTHONS;
#   2. $VENV/bin/ruff - the pinned copy from requirements-dev.txt (rule 15).
# There is no silent PATH fallback. A ruff's verdict depends on which ruff it is, and a gate that
# quietly substitutes a system copy reports a verdict the pinned toolchain did not produce; the copy
# it used has to be on the report line, which is the difference between a measurement and a guess.
# When the venv has no ruff the venv is incomplete, and `ruff_missing_reason` says so in words while
# naming any PATH copy as the thing to point $RUFF at rather than using it unseen.
ruff_path() {
    if [ -n "$RUFF" ]; then
        [ -x "$RUFF" ] || return 1
        printf '%s' "$RUFF"
        return 0
    fi
    [ -x "${VENV}/bin/ruff" ] || return 1
    printf '%s' "${VENV}/bin/ruff"
}

# ruff_missing_reason - the evidence printed where a ruff version belongs when ruff_path found none.
ruff_missing_reason() {
    local on_path=""
    if [ -n "$RUFF" ]; then
        printf 'RUFF=%s is not an executable - unset RUFF to lint with %s/bin/ruff, or point it at a real one' \
            "$RUFF" "${VENV}"
        return 0
    fi
    on_path="$(command -v ruff 2>/dev/null)" || on_path=""
    if [ -n "$on_path" ]; then
        printf 'no ruff at %s/bin/ruff; a ruff is on PATH at %s and the gate will not use it unseen - fix the venv, or set RUFF=%s to lint with that copy' \
            "${VENV}" "$on_path" "$on_path"
        return 0
    fi
    printf 'no ruff at %s/bin/ruff and none on PATH; ruff is pinned in requirements-dev.txt, so the venv is incomplete - fix: %s/bin/pip install -r requirements-dev.txt, or set RUFF' \
        "${VENV}" "${VENV}"
}

# /tmp on this host is a tmpfs with a per-user quota; accumulated exports have exhausted it and the
# export step then fails with tar's "Disk quota exceeded", which reads like a broken exporter. The
# exporter now names the cause itself. Pointing TMPDIR at the repository wholesale is not the fix: the
# test suite cleans up temporary directories and unrelated tests fail with "Directory not empty".
echo "== Fleet-Filter check ($(hostnamectl --static 2>/dev/null || hostname)) =="

if [ "$DO_RUST" -eq 1 ]; then
    if command -v cargo >/dev/null 2>&1; then
        echo "rust:    $(rustc --version) / $(cargo --version)"
        export CARGO_TARGET_DIR
        cd "$GATEWAY_DIR"
        if cargo_lock; then
            if [ "$FIX" -eq 1 ]; then
                run_step "rust: cargo fmt (apply)" cargo fmt --all
            fi
            run_step "rust: cargo fmt --check" cargo fmt --all -- --check
            run_step "rust: cargo clippy" cargo clippy --all-targets -- -D warnings
            # `--lint` asks for lint and `cargo test` is not lint (friction-128): with a warm target
            # directory it is most of this gate's runtime, which is the reason the fast path exists.
            if [ "$LINT_ONLY" -eq 0 ]; then
                run_step "rust: cargo test" cargo test
            fi
        else
            # No lock, no cargo: a shared target directory is the failure this lock exists for, so
            # the rust steps are reported as failed rather than run unlocked - and failed *for the
            # gate*, not for the tree, which is why the step is `unmeasured` and not `code`
            # (friction-194: a lock another lane holds must defer the release, not refuse it).
            fail_step "rust: cargo lock" "$CARGO_LOCK_ERROR" unmeasured
        fi
    else
        echo "rust:    cargo not on PATH"
        FAILURES=$((FAILURES + 1))
    fi
fi

if [ "$DO_PYTHON" -eq 1 ]; then
    if [ -x "$VENV/bin/python" ]; then
        # The two lines that answer "which interpreter, which ruff" (friction-128). The ruff line used
        # to be a parenthetical built from a hardcoded `$VENV/bin/ruff`; it now names whatever
        # `ruff_path` resolved, which is the difference between a report a session can read and a path
        # it has to go and find in this script.
        echo "python:  $("$VENV/bin/python" --version) at $VENV"
        ruff_cmd="$(ruff_path)" || ruff_cmd=""
        if [ -n "$ruff_cmd" ]; then
            # PR 137 finding 3: piping through `head` lets a linter that answers on more than one line
            # die of SIGPIPE, and `set -o pipefail` turns that into a failed substitution, so a
            # working ruff was reported as `unknown`. Take the first line without a pipe; a ruff that
            # fails outright still resolves to `unknown` rather than to an empty version.
            ruff_raw="$("$ruff_cmd" --version 2>&1)" || ruff_raw=""
            ruff_version="${ruff_raw%%$'\n'*}"
            [ -n "$ruff_version" ] || ruff_version="unknown"
            echo "ruff:    ${ruff_version#ruff } at $ruff_cmd"
        else
            echo "ruff:    unresolved (the step below prints why)"
        fi
        cd "$REPO_ROOT"
        if [ -n "$ruff_cmd" ]; then
            if [ "$FIX" -eq 1 ]; then
                run_step "python: ruff --fix" "$ruff_cmd" check --fix .
            fi
            run_step "python: ruff check" "$ruff_cmd" check .
        else
            # ruff absent is a failure of the gate, not a skipped step: a lint gate that prints nothing
            # when it has no linter is how "I could not look" gets read as "it is fine" (friction-33).
            fail_step "python: ruff check" "$(ruff_missing_reason)"
        fi
        # `--lint` stops here: it asked for lint and has the verdict. Everything below is the rest of
        # the Python lane, not lint (friction-128).
        if [ "$LINT_ONLY" -eq 0 ]; then
            # The coherence check is the tree's own shape: every state record kind has an operational
            # reader, every known fact has one writer, every lane has one scheduling surface, and every
            # bin/ script is reachable from a unit, the dispatch registry, or another reachable script -
            # or declared in config/tooling.json with the document that says when a human runs it.
            run_step "coherence: the rooms connect" "$VENV/bin/python" \
                "$REPO_ROOT/bin/coherence.py" check
            # The interpreter matrix mirrors what actually executes this code in the field: the venv
            # interpreter plus any older system interpreter present. Tests that need a module the
            # interpreter lacks (for example PyYAML on a system Python) skip themselves and report it.
            # The second interpreter exists to catch constructs that pass on the venv's Python and fail
            # on an older system one. Naming a specific version made a fresh clone fail on any host that
            # does not happen to ship it, which is most of them; use whatever system Python is present,
            # and fall back to the venv alone when there is none.
            if [ -z "${PYTHONS:-}" ]; then
                PYTHONS="$VENV/bin/python"
                for candidate in /usr/bin/python3 /usr/bin/python3.13 /usr/bin/python3.12 \
                                 /usr/bin/python3.11 /usr/bin/python3.10 /usr/bin/python3.9; do
                    if [ -x "$candidate" ]; then
                        PYTHONS="$PYTHONS $candidate"
                        break
                    fi
                done
            fi
            for interpreter in $PYTHONS; do
                [ -x "$interpreter" ] || { echo "warning: PYTHONS entry $interpreter not executable" >&2; continue; }
                for suite in tests/unit/test_*.py tests/security/test_*.py; do
                    [ -f "$suite" ] || continue
                    run_step "python: $(basename "$suite") ($(basename "$interpreter"))" \
                        "$interpreter" "$suite"
                done
            done
        fi
    else
        echo "python:  no venv at $VENV"
        venv_guidance "$REPO_ROOT" "$VENV"
        FAILURES=$((FAILURES + 1))
    fi
fi

# The exploit ledger is a claim about the lab, so it is checked with the same gate as the code. It
# reads the tree only - no host, no container - which is what makes it safe to run on every change.
#
# Every step below is a Python or documentation check (a ledger claim, a relative doc link, a
# rehearsed failure path, a commit subject, a site ticker), so the whole block is gated on the
# Python selection. It used to sit outside every branch: `check.sh --rust` ran seven non-Rust gates,
# and a dead documentation link failed the Rust lane - a lane that is supposed to answer one question.
# `--lint` is gated out of it too: none of these gates is a lint gate (friction-128).
if [ "$DO_PYTHON" -eq 1 ] && [ "$LINT_ONLY" -eq 0 ] && [ -x "$REPO_ROOT/bin/exploit-regress.py" ] \
        && [ -n "${VENV:-}" ] && [ -x "$VENV/bin/python" ]; then
    # Deliberately not `lab-inventory.py`: that talks to the lab over SSH, and the gate has to pass
    # on a box with no lab reachable. The ledger check is offline by construction.
    run_step "ledger: exploit coverage claims" "$VENV/bin/python" "$REPO_ROOT/bin/exploit-regress.py"
    # Coverage says a verdict is supported. This says the *public* tree can show the support: the
    # signature is defined, the session is one an export ships, and the document names the exploit.
    # Without it, the install that found the bug keeps the only copy of the answer.
    # Documentation rots by link: a moved file leaves a small lie nobody clicks until they do.
    if [ -x "$REPO_ROOT/bin/check-doc-links.py" ]; then
        run_step "docs: relative links resolve" "$VENV/bin/python" "$REPO_ROOT/bin/check-doc-links.py"
    fi
    # Every lab generator's own comparison, run against the store it derives from. Friction-159: the
    # CVE-2026-150387 entry shipped `%3cimg`/`%3csvg` payloads the lane had measured as non-executing,
    # and every gate here stayed green because none of them ran a generator's `--check`/`--check-sync`;
    # the entry and its generator disagreed for a day. Lanes whose drift is already known are declared
    # in that tool with a written reason, the way commit-lint.py carries .commit-lint-baseline.
    if [ -x "$REPO_ROOT/bin/store-sync.py" ]; then
        run_step "lab: store entries match their generators" \
            "$VENV/bin/python" "$REPO_ROOT/bin/store-sync.py" --repo "$REPO_ROOT"
    fi
    if [ -x "$REPO_ROOT/bin/exploit-upstream.py" ]; then
        run_step "ledger: contributable upstream" "$VENV/bin/python" \
            "$REPO_ROOT/bin/exploit-upstream.py" --quiet
    fi
    # The failure paths, rehearsed against real scripts in a scratch repository: a stale base, a refused
    # release, an exhausted budget, a fresh queue item, a conflicting re-cut. Every incident came from a
    # path nobody had executed, so executing them is part of the gate rather than a thing to remember.
    # The report's highest-rated defect class is a command that exits 0 having done nothing. The gate
    # already runs the commands; this checks that they had an effect rather than a status.
    if [ -x "$REPO_ROOT/bin/liveness.py" ]; then
        run_step "docs: documented commands do something" "$VENV/bin/python" "$REPO_ROOT/bin/liveness.py"
    fi
    if [ -x "$REPO_ROOT/bin/rehearse-failures.sh" ]; then
        run_step "rehearsal: the failure paths" bash "$REPO_ROOT/bin/rehearse-failures.sh"
    fi
    # The commit convention, over the commits this branch adds. Existing history is not rewritten by a
    # new rule; a branch that adds a narrative subject is refused here.
    if [ -x "$REPO_ROOT/bin/commit-lint.py" ]; then
        # --repo names the tree being gated with the same $REPO_ROOT every other step here uses.
        # Without it the tool answered from $FLEET_FILTER_REPO, which in a lane worktree is the main
        # checkout, so this step linted somebody else's history and never the branch under review
        # (friction-158).
        run_step "git: commit subjects follow the convention" \
            "$VENV/bin/python" "$REPO_ROOT/bin/commit-lint.py" --repo "$REPO_ROOT"
    fi
    if [ -x "$REPO_ROOT/bin/render-site-ticker.py" ]; then
        run_step "site: the coverage ticker matches the ledger" \
            "$VENV/bin/python" "$REPO_ROOT/bin/render-site-ticker.py" --check
    fi
    if [ -x "$REPO_ROOT/bin/ledger-lint.py" ]; then
        # --strict, because the contract is that a decision carries a written reason; reporting a
        # missing one without failing it is how the field goes missing anyway.
        run_step "ledger: verdicts match evidence" "$VENV/bin/python" \
            "$REPO_ROOT/bin/ledger-lint.py" --strict
    fi
fi

# privilege: no mutating systemctl without sudo -n
#
# The rule and the reasons live in bin/check-privilege.sh, which is testable on its own:
#   bash bin/check-privilege.sh          # the tree
#   bash bin/check-privilege.sh DIR      # any directory, for a planted control
# The short version: a bare mutating systemctl is a polkit action (auth_admin_keep here), so it asks
# the logged-in desktop session rather than the service. 2026-12-12 07:38:21 was one.
if [ -d "$REPO_ROOT/bin" ]; then
    run_step "privilege: systemctl under sudo -n" bash "$REPO_ROOT/bin/check-privilege.sh"
fi

# The answer, in the order a caller should read it. A step that failed outranks a step that never
# ran: with both, there is a real verdict and it is red, so reporting 75 ("nothing was measured")
# would hide it behind a retry. Only when nothing failed does the run become "not measured".
echo "result:  $(result_line)"
[ "$FAILURES" -eq 0 ] || exit "$EXIT_FAILED"
[ "$UNMEASURED" -eq 0 ] || exit "$EXIT_NOT_MEASURED"
