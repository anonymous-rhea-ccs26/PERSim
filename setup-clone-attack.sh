#!/usr/bin/env bash
# setup-clone-attack.sh — prepare a working dir for PERSim clone-mode runs
#
# Creates:
#   <WORKDIR>/
#     configs/clone.toml       # generated config (clone mode)
#     manifests/               # manifest JSONs land here
#     audits/                  # audit NDJSONs land here
#     logs/                    # run logs
#     clone_out/               # default output_root (can override)
#     key.bin                  # 32-byte key (unless --no-key)
#     run.sh                   # run wrapper (builds if needed, runs PERSim)
#
# Overrides (flags):
#   -w, --workdir DIR          Working directory (default: ./work/clone-YYYYmmdd-HHMMSS)
#   -i, --input-root DIR       Source dataset path (default: $PERSIM_ROOT/sample_data)
#   -o, --output-root DIR      Clone/encrypt output path (default: <WORKDIR>/clone_out)
#   -p, --pattern NAME         full|fast|skipstep|smart|animagus (default: smart)
#       --bytes N              Required by fast/skipstep/smart (default: 1048576)
#       --skip N               Required by skipstep (default: 1048576)
#       --frac P               Required by smart (percent, default: 25)
#       --animagus-frac P      Required by animagus (percent window, default: 50)
#       --cipher NAME          aes-ctr|aes-cbc|chacha20 (default: chacha20)
#       --chunk-size N         Chunk size bytes (default: 1048576)
#       --start-offset N       Skip first N bytes of each file when planning (e.g., 512KiB, 1MiB)
#       --skip-metadata        Restrict encryption to data sections (format-aware; default: off)
#       --no-key               Do not generate or reference key.bin in TOML
#
# Notes:
# - PERSim expands ${ENV_VARS} in paths, but this script writes absolute paths.
# - The generated run.sh writes manifest + audit into the working dir and tees logs.

set -euo pipefail

# ---------- repo root detection ----------
ROOT="${PERSIM_ROOT:-}"
if [[ -z "${ROOT}" ]]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --show-toplevel >/dev/null 2>&1; then
    ROOT="$(git rev-parse --show-toplevel)"
  else
    # assume script is at repo root
    ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi
fi

# ---------- defaults ----------
ts="$(date +%Y%m%d-%H%M%S)"
WORKDIR_DEFAULT="$ROOT/work/clone-$ts"
WORKDIR="$WORKDIR_DEFAULT"
INPUT_ROOT="$ROOT/sample_data"
OUTPUT_ROOT=""                        # set after WORKDIR decided
PATTERN="smart"
BYTES=1048576
SKIP=1048576
FRAC=25
ANIM_FRAC=50
CIPHER="chacha20"
CHUNK_SIZE=1048576
WITH_KEY=1
START_OFFSET=""
SKIP_METADATA=0

# ---------- arg parsing ----------
long_opts=workdir:,input-root:,output-root:,pattern:,bytes:,skip:,frac:,animagus-frac:,cipher:,chunk-size:,start-offset:,skip-metadata,no-key,help
short_opts=w:i:o:p:h

print_help() {
  sed -n '1,120p' "$0" | sed 's/^# \{0,1\}//'
}

# GNU getopt if available for long options
if command -v getopt >/dev/null 2>&1; then
  PARSED=$(getopt -o "$short_opts" -l "$long_opts" -- "$@" ) || { print_help; exit 1; }
  eval set -- "$PARSED"
fi

while true; do
  case "${1:-}" in
    -w|--workdir)        WORKDIR="$2"; shift 2 ;;
    -i|--input-root)     INPUT_ROOT="$2"; shift 2 ;;
    -o|--output-root)    OUTPUT_ROOT="$2"; shift 2 ;;
    -p|--pattern)        PATTERN="$2"; shift 2 ;;
       --bytes)          BYTES="$2"; shift 2 ;;
       --skip)           SKIP="$2"; shift 2 ;;
       --frac)           FRAC="$2"; shift 2 ;;
       --animagus-frac)  ANIM_FRAC="$2"; shift 2 ;;
       --cipher)         CIPHER="$2"; shift 2 ;;
       --chunk-size)     CHUNK_SIZE="$2"; shift 2 ;;
       --start-offset)   START_OFFSET="$2"; shift 2 ;;
       --skip-metadata)  SKIP_METADATA=1; shift 1 ;;       
       --no-key)         WITH_KEY=0; shift 1 ;;
    -h|--help)           print_help; exit 0 ;;
    --) shift; break ;;
    *)  break ;;
  esac
done

# Defaults that depend on WORKDIR
if [[ -z "${OUTPUT_ROOT}" ]]; then
  OUTPUT_ROOT="$WORKDIR/clone_out"
fi

# ---------- validations ----------
case "$PATTERN" in
  full|fast|skipstep|smart|animagus) : ;;
  *) echo "[error] unsupported --pattern: $PATTERN" >&2; exit 1 ;;
esac
case "$CIPHER" in
  aes-ctr|aes-cbc|chacha20) : ;;
  *) echo "[error] unsupported --cipher: $CIPHER" >&2; exit 1 ;;
esac
if [[ "$PATTERN" == "fast" || "$PATTERN" == "skipstep" || "$PATTERN" == "smart" || "$PATTERN" == "animagus" || -n "$START_OFFSET" || $SKIP_METADATA -eq 1 ]]; then    
  [[ "$BYTES" =~ ^[0-9]+$ ]] || { echo "[error] --bytes must be integer"; exit 1; }
fi
if [[ "$PATTERN" == "skipstep" ]]; then
  [[ "$SKIP" =~ ^[0-9]+$ ]] || { echo "[error] --skip must be integer"; exit 1; }
fi
if [[ "$PATTERN" == "smart" ]]; then
  [[ "$FRAC" =~ ^[0-9]+$ ]] || { echo "[error] --frac must be integer percent"; exit 1; }
fi
if [[ "$PATTERN" == "animagus" ]]; then
  [[ "$ANIM_FRAC" =~ ^[0-9]+$ ]] || { echo "[error] --animagus-frac must be integer percent"; exit 1; }
fi
# START_OFFSET validation: accept numbers, optional decimal, optional (KiB|MiB|GiB|TiB|k/m/g/t with optional 'b')
if [[ -n "$START_OFFSET" ]]; then
  if ! [[ "$START_OFFSET" =~ ^([0-9]+(\.[0-9]+)?)([KkMmGgTt]([iI]?[bB])?|[bB])?$ ]]; then
    echo "[error] --start-offset must look like 512KiB, 1MiB, 500k, 0.5MiB, or plain bytes (e.g., 65536)" >&2
    exit 1
  fi
fi

# ---------- scaffold ----------
mkdir -p "$WORKDIR"/{configs,manifests,audits,logs}
mkdir -p "$OUTPUT_ROOT"

# Key (optional but useful for reproducible decrypt/verify)
KEY_PATH="$WORKDIR/key.bin"
if (( WITH_KEY )); then
  if [[ ! -f "$KEY_PATH" ]]; then
    head -c 32 /dev/urandom > "$KEY_PATH"
  fi
fi

# ---------- generate TOML ----------
CFG="$WORKDIR/configs/clone.toml"
{
  echo 'schema      = "persim-config/v1"'
  echo 'attack      = "clone"'
  echo "pattern     = \"$PATTERN\""
  echo "cipher      = \"$CIPHER\""
  echo "input_root  = \"${INPUT_ROOT}\""
  echo "output_root = \"${OUTPUT_ROOT}\""
  echo "chunk_size  = ${CHUNK_SIZE}"
  echo
  echo "[key]"
  if (( WITH_KEY )); then
    echo "key_file = \"${KEY_PATH}\""
  else
    echo "# key_file = \"${KEY_PATH}\"  # (not used; random key per run)"
  fi
  echo

  # Emit [params] if pattern needs it OR start_offset was provided
  if [[ "$PATTERN" == "fast" || "$PATTERN" == "skipstep" || "$PATTERN" == "smart" || "$PATTERN" == "animagus" || -n "$START_OFFSET" ]]; then
    echo "[params]"
    if [[ "$PATTERN" == "fast" || "$PATTERN" == "skipstep" || "$PATTERN" == "smart" ]]; then
      echo "bytes = ${BYTES}"
    fi
    if [[ "$PATTERN" == "skipstep" ]]; then
      echo "skip  = ${SKIP}"
    fi
    if [[ "$PATTERN" == "smart" ]]; then
      echo "frac  = ${FRAC}"
    fi
    if [[ "$PATTERN" == "animagus" ]]; then
      echo "animagus_frac = ${ANIM_FRAC}"
    fi
    # New: start_offset (as string so TOML preserves the suffix)
    if [[ -n "$START_OFFSET" ]]; then
      echo "start_offset = \"${START_OFFSET}\""
    fi
    # New: skip_metadata (boolean)
    if [[ $SKIP_METADATA -eq 1 ]]; then
      echo "skip_metadata = true"
    fi
    echo
  fi

  cat <<'EOF'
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
} > "$CFG"

# ---------- write run.sh ----------
RUN="$WORKDIR/run.sh"

# Part 1: inject fixed values + the chosen start offset
cat > "$RUN" <<EOF
#!/usr/bin/env bash
# Run PERSim clone mode using the generated config in this working dir.
set -euo pipefail

ROOT="$ROOT"
WORKDIR="$WORKDIR"
START_OFFSET="$START_OFFSET"
SKIP_METADATA="$SKIP_METADATA"
EOF

# Part 2: the logic (quoted heredoc to prevent expansion at generation time)
cat >> "$RUN" <<'EOF'
CFG="$WORKDIR/configs/clone.toml"
STAMP=$(date +%Y%m%d-%H%M%S)
MANIFEST="$WORKDIR/manifests/manifest_${STAMP}.json"
AUDIT="$WORKDIR/audits/audit_${STAMP}.ndjson"
LOG="$WORKDIR/logs/run_${STAMP}.log"

BIN="$ROOT/build/persim"

# Build if needed (prefer existing build.sh if present)
if [[ ! -x "$BIN" ]]; then
  if [[ -x "$ROOT/build.sh" ]]; then
    "$ROOT/build.sh" | tee -a "$LOG"
  else
    echo "[build] persim not found; running CMake directly..." | tee -a "$LOG"
    cmake -S "$ROOT" -B "$ROOT/build" -DCMAKE_BUILD_TYPE=Release | tee -a "$LOG"
    cmake --build "$ROOT/build" -j | tee -a "$LOG"
  fi
fi

# Extract output_root from the TOML (trim quotes/spaces)
OUT_DIR=$(awk -F'=' '/^output_root/{gsub(/"| /,"",$2); print $2}' "$CFG")

mkdir -p "$OUT_DIR"
if [[ ! -w "$OUT_DIR" ]]; then
  echo "[error] output_root not writable: $OUT_DIR" | tee -a "$LOG"
  exit 1
fi

echo "[run ] persim --config $CFG" | tee -a "$LOG"

EXTRA=()
# Forward start offset at runtime too (CLI overrides TOML if both present)
if [[ -n "$START_OFFSET" ]]; then
  EXTRA+=(--start-offset "$START_OFFSET")
fi
# Forward skip-metadata at runtime to override TOML if provided
if [[ "$SKIP_METADATA" -eq 1 ]]; then
  EXTRA+=(--skip-metadata)
fi

"$BIN" \
  --config "$CFG" \
  --manifest "$MANIFEST" \
  --audit "$AUDIT" \
  --stats \
  "${EXTRA[@]}" | tee -a "$LOG"

echo "[done] manifest: $MANIFEST" | tee -a "$LOG"
echo "[done] audit   : $AUDIT" | tee -a "$LOG"
EOF

chmod +x "$RUN"

# ---------- helpful README ----------
cat > "$WORKDIR/README.txt" <<EOF
PERSim clone-mode working directory
===================================

Config:
  $CFG

Run:
  $RUN

Outputs:
  Manifests -> $WORKDIR/manifests/
  Audits    -> $WORKDIR/audits/
  Logs      -> $WORKDIR/logs/
  Cloned files -> ${OUTPUT_ROOT}

Pattern:       ${PATTERN}
Cipher:        ${CIPHER}
Chunk size:    ${CHUNK_SIZE}
Start offset:  ${START_OFFSET:-"(none)"}
Skip metadata: $([[ $SKIP_METADATA -eq 1 ]] && echo "yes" || echo "no")
Key file:      $( (( WITH_KEY )) && echo "$KEY_PATH" || echo "(random per run)" )
EOF

echo "[ok] Working dir ready: $WORKDIR"
echo "     Edit $CFG if needed, then run:"
echo "       $RUN"
