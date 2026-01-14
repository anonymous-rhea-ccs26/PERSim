# PERSim — End-to-End Quickstart (Clone “Attack” Example)

These steps walk you through **installing prerequisites**, **building**, **setting up**, and **running** PERSim in **clone mode**. The example keeps everything in a clean **working directory** so outputs and logs are easy to find.

> Assumptions:
> - OS: Ubuntu 22.04
> - You’re at the repo root (where `build.sh`, `setup-clone-attack.sh`, etc. live).
> - You have a dataset under `sample_data/` (use your own path if you prefer).

---

## 0) Install prerequisites

```bash
# Update package lists
sudo apt-get update

# Core toolchain & helpers
sudo apt-get install -y build-essential cmake git pkg-config python3 curl wget

# wolfSSL (crypto backend)
sudo apt-get install -y libwolfssl-dev

# (Optional, but recommended) System nlohmann/json single-header
sudo apt-get install -y nlohmann-json3-dev
```

> Notes
> - If `nlohmann-json3-dev` isn’t available, `build.sh` will vendor the header into `third_party/`.
> - No database/server dependencies are required for **clone** mode.

---

## 1) Build the executables

### A. Using the provided build script (recommended)

```bash
# Make executable once
chmod +x ./build.sh

# Build (Release by default). Produces ./build/persim
./build.sh

# (Optional) Debug build:
BUILD_TYPE=Debug ./build.sh
```

### B. Manual build (fallback)

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

> Verify:
> ```bash
> ./build/persim --help
> ```

---

## 2) Prepare data (example)

If you already have data, skip this. Otherwise:

```bash
# If your repo provides a sample tree generator:
if [[ -x ./tools/make_sample_tree.sh ]]; then
  bash ./tools/make_sample_tree.sh
fi

# Or point to your own dataset (update in Step 3).
```

---

## 3) Set up a **clone attack** working directory

Use `setup-clone-attack.sh` to scaffold a timestamped **work dir** with:
- `configs/clone.toml` (ready to run)
- `manifests/`, `audits/`, `logs/`
- `clone_out/` (default `output_root`)
- `key.bin` (32 bytes) for reproducible decryption/verification
- `run.sh` wrapper

Command I am using for fast encryption:
```bash
./setup-clone-attack.sh --input-root /home/cslab/project/rhea/sample_data --output-root /home/cslab/project/persim/tmp --pattern fast --bytes 4096 --cipher aes-ctr
```

or we can use --skip-metadata to not to encrypt metadata regions
```bash
./setup-clone-attack.sh --input-root /home/cslab/project/rhea/sample_data --output-root /home/cslab/project/persim/tmp --pattern fast --bytes 4096 --cipher aes-ctr --skip-metadata
```

We can also run it for full, skip-step, smart, and animagus patterns:
```bash
# Full (encrypt everything, optionally skipping format metadata)
./setup-clone-attack.sh \
  --input-root /home/cslab/project/rhea/sample_data \
  --output-root /home/cslab/project/persim/tmp \
  --pattern full \
  --cipher aes-ctr
```
```bash
# Skip-step (encrypt N bytes, then skip S bytes, repeat)
./setup-clone-attack.sh \
  --input-root /home/cslab/project/rhea/sample_data \
  --output-root /home/cslab/project/persim/tmp \
  --pattern skipstep \
  --bytes 4096 \
  --skip 4096 \
  --cipher aes-ctr
```
```bash
# Smart (encrypt a head chunk, then P% of each of 10 equal segments)
./setup-clone-attack.sh \
  --input-root /home/cslab/project/rhea/sample_data \
  --output-root /home/cslab/project/persim/tmp \
  --pattern smart \
  --bytes 4096 \
  --frac 30 \
  --cipher aes-ctr
```
```bash
# Animagus (per 4 KiB page, encrypt a small window = F% of the page)
./setup-clone-attack.sh \
  --input-root /home/cslab/project/rhea/sample_data \
  --output-root /home/cslab/project/persim/tmp \
  --pattern animagus \
  --animagus-frac 25 \
  --cipher aes-ctr
```


```bash
# Make executable once
chmod +x ./setup-clone-attack.sh

# Example 1: use defaults (pattern=smart, cipher=chacha20)
# - input_root defaults to:  ./sample_data
# - output_root defaults to: ./work/clone-<timestamp>/clone_out
./setup-clone-attack.sh
```

**Override paths and pattern (recommended in real runs):**
```bash
# Example 2: custom input and output roots, explicit pattern args
./setup-clone-attack.sh \
  --input-root  /data/samples/originals \
  --output-root /mnt/rocky/cloned_tree \
  --pattern smart --bytes 1048576 --frac 25 \
  --cipher chacha20 --chunk-size 1048576
```

> The script prints:
> - The **working directory** path
> - The generated config path (`…/configs/clone.toml`)
> - The wrapper runner path (`…/run.sh`)

---

## 4) Run the clone attack

```bash
# Replace with the working dir printed by Step 3
WORKDIR=$(ls -d ./work/clone-* | tail -n1)

# Run (builds if needed, executes, logs, and writes manifest/audit)
"$WORKDIR/run.sh"
```

What happens:
- PERSim reads plaintext from `input_root` and writes **ciphertext** to **cloned** files under `output_root` (e.g., `cloned-<basename>`), preserving the tree.
- It emits:
  - Manifest JSON → `"$WORKDIR/manifests/manifest_<timestamp>.json"`
  - Audit NDJSON → `"$WORKDIR/audits/audit_<timestamp>.ndjson"`
  - Console + file logs → `"$WORKDIR/logs/"`

---

## 5) Verify correctness (digests + optional round-trip decrypt)

The repo auto-drops `tools/verify_persim.py` (via other scripts). If not present, copy it from your scripts or re-run `run_and_verify.sh` once to generate it.

```bash
# Paths
MANIFEST=$(ls -1 "$WORKDIR/manifests"/manifest_*.json | tail -n1)
KEYFILE="$WORKDIR/key.bin"
CFG="$WORKDIR/configs/clone.toml"

# Extract input_root from the config (awk trims quotes/spaces)
INPUT_ROOT=$(awk -F'=' '/^input_root/{gsub(/"| /,"",$2); print $2}' "$CFG")

# Digest-only verification:
python3 ./tools/verify_persim.py \
  --manifest "$MANIFEST" \
  --attack clone

# Full round-trip verification (requires openssl and the fixed key):
#   - Decrypts the ciphertext regions and checks equality with the source
if command -v openssl >/dev/null 2>&1; then
  python3 ./tools/verify_persim.py \
    --manifest "$MANIFEST" \
    --attack clone \
    --input-root "$INPUT_ROOT" \
    --decrypt \
    --key-file "$KEYFILE"
else
  echo "[warn] openssl not found; skipped round-trip decryption test."
fi
```

> Notes
> - Round-trip requires a fixed 32-byte key file. `setup-clone-attack.sh` creates `key.bin` for you unless you pass `--no-key`.
> - AES-CBC requires `chunk_size` to be a **multiple of 16** (the program enforces this).

---

## 6) (Optional) Clean build artifacts or working dirs

```bash
# Make executable once
chmod +x ./clean.sh

# Remove ./build only
./clean.sh

# Remove build + ./out (if used elsewhere)
./clean.sh --out

# Remove vendored headers too (third_party/)
./clean.sh --deps

# Everything (no prompt)
FORCE=1 ./clean.sh --all

# Remove a specific working dir (replace path)
rm -rf ./work/clone-YYYYmmdd-HHMMSS
```

---

## Troubleshooting

- **“wolfSSL headers not found”**  
  Install `libwolfssl-dev`:
  ```bash
  sudo apt-get install -y libwolfssl-dev
  ```
- **“nlohmann/json.hpp missing”**  
  Install `nlohmann-json3-dev` or let `build.sh` vendor it.
- **Permission issues on output_root**  
  Ensure the mount or directory is writable:
  ```bash
  mkdir -p /mnt/rocky/cloned_tree
  touch /mnt/rocky/cloned_tree/.w && rm /mnt/rocky/cloned_tree/.w
  ```
- **Abort: source file changed during processing (clone mode)**  
  The tool enforces source immutability; don’t modify files while it runs.
- **AES-CBC + chunk_size**  
  Set `chunk_size` to a 16-byte multiple:
  ```toml
  chunk_size = 1048576  # OK (1 MiB)
  ```
- **Verify script missing**  
  Ensure `tools/verify_persim.py` exists. If not, re-run the helper scripts that generate it or copy it from your repo.
- **Need to reconfigure build type**  
  ```bash
  rm -rf build
  BUILD_TYPE=Debug ./build.sh
  ```

---

## One-shot demo: from scratch to verified run

```bash
# 1) Prereqs
sudo apt-get update
sudo apt-get install -y build-essential cmake git pkg-config python3 curl wget libwolfssl-dev nlohmann-json3-dev

# 2) Build
chmod +x ./build.sh
./build.sh

# 3) Setup workdir (point to your actual dataset and Rocky mount if desired)
chmod +x ./setup-clone-attack.sh
./setup-clone-attack.sh \
  --input-root  ./sample_data \
  --output-root /mnt/rocky/cloned_tree \
  --pattern smart --bytes 1048576 --frac 25 \
  --cipher chacha20

# 4) Run
WORKDIR=$(ls -d ./work/clone-* | tail -n1)
"$WORKDIR/run.sh"

# 5) Verify (digest + optional decrypt)
MANIFEST=$(ls -1 "$WORKDIR/manifests"/manifest_*.json | tail -n1)
KEYFILE="$WORKDIR/key.bin"
CFG="$WORKDIR/configs/clone.toml"
INPUT_ROOT=$(awk -F'=' '/^input_root/{gsub(/"| /,"",$2); print $2}' "$CFG")

python3 ./tools/verify_persim.py --manifest "$MANIFEST" --attack clone

if command -v openssl >/dev/null 2>&1; then
  python3 ./tools/verify_persim.py \
    --manifest "$MANIFEST" \
    --attack clone \
    --input-root "$INPUT_ROOT" \
    --decrypt \
    --key-file "$KEYFILE"
fi
```

