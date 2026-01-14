#!/usr/bin/env bash
# build.sh — configure & build PERSim
# - Works out of the box on Ubuntu/Debian (and generally anywhere with CMake)
# - Vendors toml++ and (if missing) nlohmann/json.hpp into third_party/
# - Verifies wolfSSL headers exist
# - Generates ./build and produces ./build/persim
#
# Env overrides:
#   BUILD_DIR=build           # cmake build dir
#   BUILD_TYPE=Release        # Release|Debug|RelWithDebInfo|MinSizeRel
#   JOBS=<nproc>              # parallel build jobs
#   FETCH_DEPS=1              # set 0 to skip header vendoring
#
# Usage:
#   ./build.sh
#   BUILD_TYPE=Debug JOBS=8 ./build.sh
#   FETCH_DEPS=0 ./build.sh   # if you already have headers installed

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${BUILD_DIR:-$ROOT/build}"
BUILD_TYPE="${BUILD_TYPE:-Release}"
JOBS="${JOBS:-$(command -v nproc >/dev/null 2>&1 && nproc || sysctl -n hw.ncpu 2>/dev/null || echo 4)}"
FETCH_DEPS="${FETCH_DEPS:-1}"

third_party_dir="$ROOT/third_party"
tomlpp_dir="$third_party_dir/toml++"
json_single="$third_party_dir/nlohmann/json.hpp"

have() { command -v "$1" >/dev/null 2>&1; }

log() { printf "\033[1;34m[build]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[warn]\033[0m  %s\n" "$*" >&2; }
fail() { printf "\033[1;31m[fail]\033[0m  %s\n" "$*" >&2; exit 1; }

# ---------------- Dependencies: headers (vendor if needed) ----------------
if [[ "$FETCH_DEPS" == "1" ]]; then
  mkdir -p "$third_party_dir"

  # toml++ headers
  if [[ ! -f "$tomlpp_dir/toml.hpp" && ! -f "$tomlpp_dir/toml.h" ]]; then
    log "Fetching toml++ headers into third_party/toml++/ ..."
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    if have git; then
      git clone --depth=1 https://github.com/marzer/tomlplusplus.git "$tmp/tomlpp" >/dev/null 2>&1 || fail "git clone toml++ failed"
      mkdir -p "$tomlpp_dir"
      cp -R "$tmp/tomlpp/include/toml++/"* "$tomlpp_dir"/
    else
      fail "git not found; install git or vendor toml++/toml.hpp manually"
    fi
  else
    log "toml++ already present."
  fi

  # nlohmann/json single-header (prefer system if present)
  if [[ -f "/usr/include/nlohmann/json.hpp" ]]; then
    log "Found system nlohmann/json.hpp — vendoring not necessary."
  elif [[ ! -f "$json_single" ]]; then
    log "Fetching nlohmann/json single-header into third_party/nlohmann/ ..."
    mkdir -p "$(dirname "$json_single")"
    url="https://raw.githubusercontent.com/nlohmann/json/develop/single_include/nlohmann/json.hpp"
    if have curl; then
      curl -fsSL "$url" -o "$json_single" || warn "curl failed fetching json.hpp"
    elif have wget; then
      wget -qO "$json_single" "$url" || warn "wget failed fetching json.hpp"
    else
      warn "Neither curl nor wget found; skipping json.hpp download."
    fi
    if [[ ! -f "$json_single" && ! -f "/usr/include/nlohmann/json.hpp" ]]; then
      fail "nlohmann/json.hpp missing. Install 'nlohmann-json3-dev' or vendor it at third_party/nlohmann/json.hpp"
    fi
  else
    log "nlohmann/json.hpp already present in third_party."
  fi
else
  log "FETCH_DEPS=0 — skipping header vendoring."
fi

# ---------------- wolfSSL header sanity (compile-only precheck) ----------------
if ! (echo '#include <wolfssl/options.h>' | c++ -E - >/dev/null 2>&1); then
  fail "wolfSSL headers not found. Install libwolfssl-dev (e.g., 'sudo apt-get install libwolfssl-dev')."
fi

# ---------------- CMake configure & build ----------------
log "Configuring CMake: BUILD_DIR=$BUILD_DIR, BUILD_TYPE=$BUILD_TYPE"
cmake -S "$ROOT" -B "$BUILD_DIR" -DCMAKE_BUILD_TYPE="$BUILD_TYPE"

log "Building (JOBS=$JOBS)…"
cmake --build "$BUILD_DIR" -j "$JOBS"

# ---------------- Post-check ----------------
BIN="$BUILD_DIR/persim"
if [[ -x "$BIN" ]]; then
  log "✅ Build succeeded."
  echo "Binary: $BIN"
  "$BIN" --help || true
else
  warn "Expected binary not found at $BIN. Check your CMake targets."
  ls -l "$BUILD_DIR" || true
  exit 1
fi
