#!/usr/bin/env bash
# clean.sh — remove build artifacts (and optionally out/ and vendored headers)
# Usage:
#   ./clean.sh                 # remove build dir (default: ./build)
#   BUILD_DIR=build_dbg ./clean.sh
#   ./clean.sh --out           # also removes ./out
#   ./clean.sh --deps          # also removes ./third_party/{toml++,nlohmann}
#   ./clean.sh --all           # build + out + deps
#   ./clean.sh --dry-run       # show what would be removed
#   FORCE=1 ./clean.sh --all   # skip confirmation prompt

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build}"
OUT_DIR="${OUT_DIR:-$ROOT/out}"
DEPS_DIR="$ROOT/third_party"
DEPS_TOMLPP="$DEPS_DIR/toml++"
DEPS_NLOHMANN="$DEPS_DIR/nlohmann"

DO_OUT=0
DO_DEPS=0
DRY=0

for a in "$@"; do
  case "$a" in
    --out) DO_OUT=1 ;;
    --deps) DO_DEPS=1 ;;
    --all) DO_OUT=1; DO_DEPS=1 ;;
    --dry-run) DRY=1 ;;
    -h|--help)
      sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "[warn] unknown arg: $a" >&2 ;;
  esac
done

TO_RM=()
[[ -d "$BUILD_DIR" ]] && TO_RM+=("$BUILD_DIR")
# common CMake crumbs in root (if someone configured in-tree)
[[ -f "$ROOT/CMakeCache.txt" ]] && TO_RM+=("$ROOT/CMakeCache.txt")
[[ -d "$ROOT/CMakeFiles" ]] && TO_RM+=("$ROOT/CMakeFiles")
[[ -f "$ROOT/cmake_install.cmake" ]] && TO_RM+=("$ROOT/cmake_install.cmake")
[[ -f "$ROOT/Makefile" ]] && TO_RM+=("$ROOT/Makefile")

if (( DO_OUT )); then
  [[ -d "$OUT_DIR" ]] && TO_RM+=("$OUT_DIR")
fi
if (( DO_DEPS )); then
  [[ -d "$DEPS_TOMLPP" ]] && TO_RM+=("$DEPS_TOMLPP")
  [[ -d "$DEPS_NLOHMANN" ]] && TO_RM+=("$DEPS_NLOHMANN")
fi

if (( ${#TO_RM[@]} == 0 )); then
  echo "[clean] nothing to remove."
  exit 0
fi

echo "[clean] will remove:"
for p in "${TO_RM[@]}"; do
  echo "  - $p"
done

if (( DRY )); then
  echo "[dry-run] nothing deleted."
  exit 0
fi

if [[ "${FORCE:-0}" != "1" ]]; then
  read -r -p "Proceed? [y/N] " ans
  [[ "$ans" == "y" || "$ans" == "Y" ]] || { echo "[clean] aborted."; exit 1; }
fi

for p in "${TO_RM[@]}"; do
  rm -rf -- "$p"
done

echo "[clean] done."
