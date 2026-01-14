#!/usr/bin/env bash
# Quick build & run for PERSim
# - Auto-installs build deps on Ubuntu/Debian (sudo required)
# - Ensures CMake >= 3.16, libwolfssl-dev, git, curl/wget, etc.
# - Vendors toml++ and (if not on system) nlohmann/json.hpp
# - Creates sample_data, builds, runs overwrite/clone examples
#
# WARNING: overwrite mode WILL modify files under the sample tree.
#          clone mode writes to cloned-* copies. The /dev/null sink is
#          only a mirror for perf, not a substitute for real writes.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/build"
OUT="$ROOT/out"

export PERSIM_ROOT="$ROOT"

have() { command -v "$1" >/dev/null 2>&1; }
is_installed_pkg() { dpkg -s "$1" >/dev/null 2>&1; }

# ---------------- OS / SUDO ----------------
if [ -r /etc/os-release ]; then
  . /etc/os-release
else
  echo "Cannot detect OS (no /etc/os-release). Abort." >&2; exit 1
fi

if [[ "${ID:-}" != "ubuntu" && "${ID_LIKE:-}" != *debian* ]]; then
  echo "This installer is tailored for Ubuntu/Debian. Detected: ${ID:-unknown}" >&2
  echo "You can still build if deps are present, but auto-install is disabled." >&2
fi

if ! have sudo; then
  echo "sudo not found. Please install required packages manually or run as a user with sudo." >&2
  exit 1
fi

APT_UPDATED=0
apt_update_once() {
  if [[ $APT_UPDATED -eq 0 ]]; then
    echo "[apt] updating package lists…"
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -y
    APT_UPDATED=1
  fi
}

ensure_pkg() {
  local pkg="$1"
  if ! is_installed_pkg "$pkg"; then
    apt_update_once
    echo "[apt] installing $pkg…"
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg"
  fi
}

# ---------------- Ensure core build deps ----------------
if [[ "${ID:-}" = "ubuntu" || "${ID_LIKE:-}" = *debian* ]]; then
  ensure_pkg build-essential
  ensure_pkg pkg-config
  ensure_pkg git
  if ! have curl && ! have wget; then
    ensure_pkg curl || true
    if ! have curl; then ensure_pkg wget; fi
  fi
  ensure_pkg python3
  ensure_pkg libwolfssl-dev
  ensure_pkg nlohmann-json3-dev || true
  if ! have cmake; then
    ensure_pkg cmake
  fi
  if have cmake; then
    CVER=$(cmake --version | head -n1 | awk '{print $3}')
    if dpkg --compare-versions "$CVER" lt 3.16; then
      echo "[cmake] Detected $CVER < 3.16; attempting to install newer cmake…"
      if have snap; then
        echo "[cmake] Installing via snap (classic)…"
        sudo snap install cmake --classic || true
        if snap list cmake >/dev/null 2>&1; then
          export PATH="/snap/bin:$PATH"
        else
          echo "Could not install newer cmake; please update cmake manually." >&2
        fi
      else
        echo "Snap not available; please install a newer cmake manually." >&2
      fi
    fi
  fi
fi

# ---------------- Header availability checks ----------------
mkdir -p "$ROOT/third_party"

# 1) toml++ (vendor headers)
if [ ! -f "$ROOT/third_party/toml++/toml.hpp" ]; then
  echo "[fetch] toml++ headers…"
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  if have git; then
    git clone --depth=1 https://github.com/marzer/tomlplusplus.git "$tmp/tomlpp" >/dev/null 2>&1
    mkdir -p "$ROOT/third_party/toml++"
    cp -R "$tmp/tomlpp/include/toml++/"* "$ROOT/third_party/toml++/"
  else
    echo "git not found; please install git or vendor toml++/toml.hpp manually." >&2
    exit 1
  fi
fi

# 2) nlohmann/json — prefer system header, else vendor single-header
if [ -f "/usr/include/nlohmann/json.hpp" ]; then
  echo "[info] Found system nlohmann/json.hpp — vendoring not necessary."
elif [ ! -f "$ROOT/third_party/nlohmann/json.hpp" ]; then
  echo "[fetch] nlohmann/json single-header…"
  mkdir -p "$ROOT/third_party/nlohmann"
  URL="https://raw.githubusercontent.com/nlohmann/json/develop/single_include/nlohmann/json.hpp"
  if have curl; then
    curl -fsSL "$URL" -o "$ROOT/third_party/nlohmann/json.hpp" || true
  elif have wget; then
    wget -qO "$ROOT/third_party/nlohmann/json.hpp" "$URL" || true
  fi
  if [ ! -f "$ROOT/third_party/nlohmann/json.hpp" ]; then
    echo "[warn] Could not fetch json.hpp; trying to install distro package…"
    ensure_pkg nlohmann-json3-dev || true
    if [ ! -f "/usr/include/nlohmann/json.hpp" ]; then
      cat >&2 <<EOF
[error] nlohmann/json.hpp missing.
  Install with: sudo apt-get install nlohmann-json3-dev
  OR vendor single header at: third_party/nlohmann/json.hpp
EOF
      exit 1
    fi
  fi
fi

# ---------------- wolfSSL header sanity (compile-only check) ----------------
if ! (echo '#include <wolfssl/options.h>' | c++ -E - >/dev/null 2>&1); then
  echo "[error] wolfSSL headers still not found after installation." >&2
  echo "        Ensure libwolfssl-dev is installed and your compiler include paths are correct." >&2
  exit 1
fi

# ---------------- Sample data, key, build, run ----------------
bash "$ROOT/tools/make_sample_tree.sh"

mkdir -p "$OUT"
python3 "$ROOT/tools/gen_key32.py" "$OUT/key.bin"

# Configure & build
cmake -S "$ROOT" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD" -j

# Run examples
echo "[run] overwrite example…"
"$BUILD/persim" \
  --config "$ROOT/configs/example_overwrite.toml" \
  --manifest "$OUT/manifest_overwrite.json" \
  --audit "$OUT/audit_overwrite.ndjson" \
  --stats \
  --null-sink

echo "[run] clone example…"
"$BUILD/persim" \
  --config "$ROOT/configs/example_clone.toml" \
  --manifest "$OUT/manifest_clone.json" \
  --audit "$OUT/audit_clone.ndjson" \
  --stats \
  --null-sink

# NOTE: Direct/spray requires editing configs/example_direct_spray.toml with a real
#       unmounted device path. It remains commented for safety.
#       Use a script run_direct_spray_loop.sh

echo "Done."
echo "Manifests: $OUT/manifest_overwrite.json , $OUT/manifest_clone.json"
echo "Audits   : $OUT/audit_overwrite.ndjson , $OUT/audit_clone.ndjson"
