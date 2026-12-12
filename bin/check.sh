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
# * Every step runs under `timeout` and prints exactly one status line; on failure the captured
#   output is echoed and the script exits. An unbounded command once consumed a whole session
#   (the measure-request-cost.sh incident), so nothing here is allowed to run without a ceiling.
# * `--fix` is the only mutating mode (cargo fmt + ruff --fix). Keeping mutation opt-in means
#   running the checker is never the reason an unexpected diff appears in a review.
#
# Usage
# -----
#   bin/check.sh                 # rust + python, read-only
#   bin/check.sh --rust          # gateway only (fmt, clippy, tests) - no python or doc step runs
#   bin/check.sh --python        # ruff + every test suite under each interpreter
#   bin/check.sh --fix           # apply cargo fmt and ruff --fix first, then check
#   TIMEOUT=120 bin/check.sh     # per-step ceiling in seconds (default 900)
#   LOCK_WAIT=60 bin/check.sh    # seconds to wait for the cargo lock before failing (default 900)
#   PYTHONS="/usr/bin/python3.11" bin/check.sh  # override the interpreter matrix

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_DIR="${REPO_ROOT}/gateway"
VENV="${VENV:-${REPO_ROOT}/.venv}"
TIMEOUT="${TIMEOUT:-900}"
LOCK_WAIT="${LOCK_WAIT:-900}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${HOME}/.cache/fleet-filter-gateway/target}"
LOG_DIR="${TMPDIR:-/tmp}/fleet-filter-check.$$"

usage() {
    sed -n '/^# Usage$/,/^#   PYTHONS=/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

DO_RUST=0
DO_PYTHON=0
FIX=0
while [ $# -gt 0 ]; do
    case "$1" in
        --rust) DO_RUST=1 ;;
        --python) DO_PYTHON=1 ;;
        --all) DO_RUST=1; DO_PYTHON=1 ;;
        --fix) FIX=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done
# Default with no selector is "everything", so CI and a human run the same set by default.
if [ "$DO_RUST" -eq 0 ] && [ "$DO_PYTHON" -eq 0 ]; then
    DO_RUST=1
    DO_PYTHON=1
fi

mkdir -p "$LOG_DIR"
trap 'rm -rf "$LOG_DIR"' EXIT

FAILURES=0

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

# fail_step NAME REASON - record a failure for a step that could not be run at all.
#
# The report shape is the same as a failing run_step: one status line, then the evidence. It exists
# because a step that refuses to run has no command output to show, and silently skipping it - the
# old behaviour of the cargo lock - is how a gate reports green having checked nothing.
fail_step() {
    local name="$1" reason="$2"
    printf '%-34s ' "$name"
    echo "FAIL"
    echo "--- output (${name}) ---"
    printf '%s\n' "$reason"
    echo "----------------------"
    FAILURES=$((FAILURES + 1))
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
# and a lock that cannot be taken is a FAILED step (fail_step) with no cargo run behind it.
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
            run_step "rust: cargo test" cargo test
        else
            # No lock, no cargo: a shared target directory is the failure this lock exists for, so
            # the rust steps are reported as failed rather than run unlocked.
            fail_step "rust: cargo lock" "$CARGO_LOCK_ERROR"
        fi
    else
        echo "rust:    cargo not on PATH"
        FAILURES=$((FAILURES + 1))
    fi
fi

if [ "$DO_PYTHON" -eq 1 ]; then
    if [ -x "$VENV/bin/python" ]; then
        echo "python:  $("$VENV/bin/python" --version) at $VENV (ruff $("$VENV/bin/ruff" --version | awk '{print $2}'))"
        cd "$REPO_ROOT"
        if [ "$FIX" -eq 1 ]; then
            run_step "python: ruff --fix" "$VENV/bin/ruff" check --fix .
        fi
        run_step "python: ruff check" "$VENV/bin/ruff" check .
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
if [ "$DO_PYTHON" -eq 1 ] && [ -x "$REPO_ROOT/bin/exploit-regress.py" ] \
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
        run_step "git: commit subjects follow the convention" \
            "$VENV/bin/python" "$REPO_ROOT/bin/commit-lint.py"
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

# privilege: no mutating systemctl without sudo
#
# A bare `systemctl kill|stop|start|restart|reload|enable|disable|daemon-reload` is a polkit action
# (org.freedesktop.systemd1.manage-units) when the caller is not root. Polkit asks the logged-in
# desktop session to authorise it, so a service or a timer that runs one raises an authorisation
# dialog in front of whoever is at the screen - and a service has nobody to answer it. Measured
# 2026-12-12 07:38:21: a polkit-agent-helper ran for 12 s in the user session during an
# install-runtime.sh run. Two accounts that run these units (agent, fleet-filter-gw) have no
# sudoers entry at all, which makes the bare form the only path they have.
#
# The rule is mechanical, so it is a check rather than a review note: every mutating systemctl in
# the shipped scripts carries `sudo -n`, and `-n` means "fail rather than prompt".
if [ -d "$REPO_ROOT/bin" ]; then
    bare_systemctl="$(
        grep -rnE '(^|[;&|(]|[[:space:]])systemctl[[:space:]]+(kill|stop|start|restart|reload|enable|disable|mask|unmask|daemon-reload)' \
            "$REPO_ROOT/bin" 2>/dev/null \
            | grep -vE 'sudo[[:space:]]+-n[[:space:]]+systemctl' \
            | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true
    )"
    printf '%-34s ' "privilege: systemctl under sudo -n"
    if [ -z "$bare_systemctl" ]; then
        echo "PASS"
    else
        echo "FAIL"
        echo "--- output (privilege: systemctl under sudo -n) ---"
        printf '%s\n' "$bare_systemctl"
        echo "use: sudo -n systemctl ... (a bare call becomes a polkit dialog)"
        echo "----------------------"
        FAILURES=$((FAILURES + 1))
    fi
fi

echo "result:  $([ "$FAILURES" -eq 0 ] && echo 'all checks passed' || echo "$FAILURES check(s) failed")"
[ "$FAILURES" -eq 0 ] || exit 1
