#!/usr/bin/env bash
set -euo pipefail
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
OUT="$HERE/bin/ObjrefSystemHelper.exe"
CHECK_ONLY=0

usage() {
  cat <<'EOF'
Usage: build.sh [--output PATH] [--check]

Compile src/ObjrefSystemHelper.cs as an x64 .NET Framework 4.x console assembly
with Mono's mcs. The default output is bin/ObjrefSystemHelper.exe.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output|-o)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      OUT="$2"
      shift 2
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

command -v mcs >/dev/null 2>&1 || {
  echo "ERROR: mcs is required (install Mono's C# compiler, e.g. package mono-mcs)" >&2
  exit 2
}
[[ -f "$HERE/src/ObjrefSystemHelper.cs" ]] || {
  echo "ERROR: source file missing: $HERE/src/ObjrefSystemHelper.cs" >&2
  exit 2
}

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  echo "mcs: $(mcs --version 2>&1 | head -n 1)"
  echo "source: $HERE/src/ObjrefSystemHelper.cs"
  exit 0
fi

mkdir -p "$(dirname -- "$OUT")"
TMP="${OUT}.tmp.$$"
trap 'python3 -c "import os,sys; os.unlink(sys.argv[1]) if os.path.exists(sys.argv[1]) else None" "$TMP"' EXIT
mcs -platform:x64 -unsafe -optimize+ -out:"$TMP" "$HERE/src/ObjrefSystemHelper.cs"
mv -f -- "$TMP" "$OUT"
chmod 0755 "$OUT"
trap - EXIT
echo "built: $OUT"
sha256sum "$OUT"
file "$OUT" 2>/dev/null || true
