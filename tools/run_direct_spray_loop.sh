#!/usr/bin/env bash
# Automate a SAFE direct/spray run on a throwaway loop device.
# - Creates a sparse backing file -> loop device
# - Generates a spray config with correct range_end_block
# - Ensures enough source bytes exist (adds filler file if needed)
# - Runs ./build/persim (writes go to the loop device only)
# - Cleans up loop device and temp files on exit
#
# Tunables (env):
#   SIZE=1G            # loop device size
#   BURSTS=8           # number of bursts
#   BYTES=1048576      # bytes per burst (must be multiple of logical sector)
#   RANGE_START_BLOCK=2048
#   CIPHER=aes-cbc     # aes-cbc | aes-ctr | chacha20
#   BUILD=<path>       # default: $ROOT/build
#   BIN=<path>         # default: $BUILD/persim
#   OUT=<path>         # default: $ROOT/out

set -euo pipefail

ROOT="${PERSIM_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD="${BUILD:-$ROOT/build}"
BIN="${BIN:-$BUILD/persim}"
OUT="${OUT:-$ROOT/out}"

SIZE="${SIZE:-1G}"
BURSTS="${BURSTS:-8}"
BYTES="${BYTES:-1048576}"
RANGE_START_BLOCK="${RANGE_START_BLOCK:-2048}"
CIPHER="${CIPHER:-aes-cbc}"

# Use sudo only if not already root
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  SUDO="sudo"
else
  SUDO=""
fi

have() { command -v "$1" >/dev/null 2>&1; }

# Ensure sample_data exists (used as input bytes for spray)
if [[ ! -d "$ROOT/sample_data" ]]; then
  if [[ -x "$ROOT/tools/make_sample_tree.sh" ]]; then
    bash "$ROOT/tools/make_sample_tree.sh"
  else
    echo "[error] sample_data missing and tools/make_sample_tree.sh not found." >&2
    exit 1
  fi
fi

# Build if needed
if [[ ! -x "$BIN" ]]; then
  echo "[build] persim not found at $BIN — configuring and building…"
  cmake -S "$ROOT" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release
  cmake --build "$BUILD" -j
fi

mkdir -p "$OUT"

TMP="$(mktemp -d -t persim_spray.XXXXXX)"
BACKING="$TMP/loop.img"
CONF_GEN="$TMP/direct_spray.toml"
trap 'set +e; [[ -n "${LOOPDEV:-}" ]] && '"$SUDO"' losetup -d "$LOOPDEV" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

echo "[setup] creating $SIZE backing file at $BACKING"
truncate -s "$SIZE" "$BACKING"

echo "[setup] attaching loop device…"
LOOPDEV=$($SUDO losetup --show -f "$BACKING")
echo "[info ] loop device: $LOOPDEV"

# sanity: ensure not mounted
if findmnt -S "$LOOPDEV" >/dev/null 2>&1; then
  echo "[error] $LOOPDEV appears to be mounted; aborting." >&2
  exit 1
fi

# device geometry
SECTOR=$(cat "/sys/block/$(basename "$LOOPDEV")/queue/logical_block_size")
DEV_SIZE=$($SUDO blockdev --getsize64 "$LOOPDEV")
END_BLOCK=$(( DEV_SIZE / 512 ))   # 512-byte "block" used in PERSim spray logic
echo "[info ] size=${DEV_SIZE}B, logical_sector=${SECTOR}B, range_end_block=${END_BLOCK}"

# quick validations
if (( BYTES % SECTOR != 0 )); then
  echo "[error] BYTES=$BYTES must be a multiple of the logical sector size ($SECTOR)." >&2
  exit 1
fi
if (( RANGE_START_BLOCK >= END_BLOCK )); then
  echo "[error] RANGE_START_BLOCK ($RANGE_START_BLOCK) must be < END_BLOCK ($END_BLOCK)." >&2
  exit 1
fi

# Generate config
cat > "$CONF_GEN" <<EOF
schema  = "persim-config/v1"
attack  = "direct"
pattern = "spray"
cipher  = "$CIPHER"
chunk_size = 1048576

[direct]
input_dir = "${PERSIM_ROOT:-$ROOT}/sample_data"
device    = "$LOOPDEV"

[direct.spray]
bursts            = $BURSTS
bytes             = $BYTES
range_start_block = $RANGE_START_BLOCK
range_end_block   = $END_BLOCK

[traversal]
follow_symlinks   = false
max_depth         = -1
exclude_glob      = []
exclude_dir       = []
dedupe_hardlinks  = true
preserve_sparse   = false

[dataset]
hash_mode = "listing"
EOF

MANIFEST="$OUT/manifest_spray.json"
AUDIT="$OUT/audit_spray.ndjson"

# Ensure enough source bytes for spray (bursts * bytes)
SRC_DIR="${PERSIM_ROOT:-$ROOT}/sample_data"
required=$(( BURSTS * BYTES ))
# Sum sizes of regular files only (ignore dirs)
avail=$(find "$SRC_DIR" -type f -printf '%s\n' 2>/dev/null | awk '{s+=$1} END{print s+0}')
need=$(( required - avail ))
if (( need > 0 )); then
  mib=$(( (need + 1048575) / 1048576 ))  # round up to MiB
  echo "[fill] adding $mib MiB to $SRC_DIR/_spray_filler.bin"
  dd if=/dev/urandom of="$SRC_DIR/_spray_filler.bin" bs=1M count=$mib status=none
fi

echo "[run  ] executing spray -> $LOOPDEV"
$SUDO "$BIN" \
  --config "$CONF_GEN" \
  --manifest "$MANIFEST" \
  --audit "$AUDIT" \
  --stats

echo "[done ] Manifest: $MANIFEST"
echo "[done ] Audit   : $AUDIT"
echo "[clean] detaching loop device: $LOOPDEV"
# (trap will detach and clean temp directory)
