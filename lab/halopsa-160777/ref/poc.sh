#!/usr/bin/env bash
set -euo pipefail
SELF="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SELF"
export PYTHONUNBUFFERED=1
exec python3 "$SELF/reproduce.py" "$@"
