#!/usr/bin/env bash
# token-file.sh - the one resolver for where the GitHub installation token file lives.
#
# Three timers used to answer that question three different ways: release-cve.sh wrote the token
# under ~/.config/fleet-filter, publish-if-drift.sh wrote it under the state root, and
# push-private.sh bridged the gap with a newest-wins guess. The guess is a workaround, not an
# answer, and it failed in the field: on a quiet drift day the private push found no token while
# a lane had minted one elsewhere. This file is the one authority now, and every lane asks it
# instead of deciding.
#
# The answer is a chain: $FLEET_FILTER_TOKEN_FILE when the caller names one, else
# $FLEET_FILTER_STATE/installation-token, else /var/lib/fleet-filter/installation-token. Sourced,
# the resolver sets and exports FLEET_FILTER_TOKEN_FILE, so every child process a lane spawns
# agrees with the lane; executed, it prints the path, so `bash bin/token-file.sh` answers the
# question in one line.
#
# Legacy, for one release: while the new path holds no token and the old
# ~/.config/fleet-filter/installation-token does, token_file_use() reads from the old one and the
# resolver says so on stderr. Nothing is ever written back to the legacy path: the next mint
# targets the new path, and that is what ends the window.
#
# The resolver creates nothing and mints nothing: it decides where, never what. It is safe to
# source under `set -euo pipefail` - every reference is default-guarded, and nothing here can
# fail outside a conditional.
#
# Usage:
#   . bin/token-file.sh          # from a lane: FLEET_FILTER_TOKEN_FILE is set and exported
#   bash bin/token-file.sh       # print the authoritative path

if [ -n "${FLEET_FILTER_TOKEN_FILE:-}" ]; then
    # The caller named the file. An explicit answer is authoritative as given, and no fallback
    # applies to it: a lane that points at a file gets that file, present or not.
    export FLEET_FILTER_TOKEN_FILE
    FLEET_FILTER_TOKEN_LEGACY=""
else
    if [ -n "${FLEET_FILTER_STATE:-}" ]; then
        FLEET_FILTER_TOKEN_FILE="${FLEET_FILTER_STATE}/installation-token"
    else
        FLEET_FILTER_TOKEN_FILE="/var/lib/fleet-filter/installation-token"
    fi
    # The legacy window: the new path holds no token yet, and the old one does. Reads fall back
    # to the old one, announced below. Never writes: a mint targets the new path, and that is
    # what ends the window.
    if [ ! -s "$FLEET_FILTER_TOKEN_FILE" ] && [ -n "${HOME:-}" ] &&
            [ -s "${HOME}/.config/fleet-filter/installation-token" ]; then
        FLEET_FILTER_TOKEN_LEGACY="${HOME}/.config/fleet-filter/installation-token"
        echo "token-file: using legacy token file ${FLEET_FILTER_TOKEN_LEGACY} (the new path ${FLEET_FILTER_TOKEN_FILE} holds no token; nothing is written back to it)" >&2
    else
        FLEET_FILTER_TOKEN_LEGACY=""
    fi
    export FLEET_FILTER_TOKEN_FILE
fi
export FLEET_FILTER_TOKEN_LEGACY

# token_file_use - the file to read the current token from.
#
# The authoritative path when it holds a token, the legacy one while the compatibility window is
# open, and otherwise the authoritative path again - so "no token" is reported against, and
# minted to, the new path, never against the legacy one.
token_file_use() {
    if [ -s "${FLEET_FILTER_TOKEN_FILE}" ]; then
        printf '%s' "${FLEET_FILTER_TOKEN_FILE}"
    elif [ -s "${FLEET_FILTER_TOKEN_LEGACY:-}" ]; then
        printf '%s' "${FLEET_FILTER_TOKEN_LEGACY}"
    else
        printf '%s' "${FLEET_FILTER_TOKEN_FILE}"
    fi
}

# Executed rather than sourced: the whole question is the path, so print it.
if [ "${BASH_SOURCE[0]:-$0}" = "$0" ]; then
    printf '%s\n' "${FLEET_FILTER_TOKEN_FILE}"
fi
