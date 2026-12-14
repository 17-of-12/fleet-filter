#!/bin/bash
# repo-python.sh - the interpreter a bin/*.sh script runs the repository's python with.
#
# One copy, sourced, because fifteen scripts carried their own and two had drifted: release-cve.sh
# needed an optional root (its work runs in a worktree, not the checkout) and rehearse-failures.sh a
# default for an unset $REPO. Sourced as `. "${REPO}/bin/repo-python.sh"` after $REPO is set; the
# argument, when given, is the root to look for a .venv in.
#
# The repository venv when it exists, otherwise the interpreter on PATH. The published tree has no
# .venv, and a relative path is also wrong for any caller whose cwd is not the repository.
repo_python() {
    local root="${1:-${REPO:-.}}"
    if [ -x "${root}/.venv/bin/python" ]; then printf '%s' "${root}/.venv/bin/python"; else printf 'python3'; fi
}
