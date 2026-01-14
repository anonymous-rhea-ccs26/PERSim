#!/usr/bin/env bash
# Run PERSim and verify correctness.
# Modes:
#   clone  - run configs/example_clone.toml and verify digests + round-trip decrypt
#   direct - create loop device, run spray, verify device digests, detach
#
# Env tunables (direct):
#   SIZE=1G            # loop device size
#   BURSTS=8           # number of bursts
#   BYTES=1048576      # bytes per burst (must be multiple of logical sector)
#   RANGE_START_BLOCK=2048
#   CIPHER=aes-cbc     # aes-cbc | aes-ctr | chacha20
#
# Common env:
#   BUILD=<path>       # default: $ROOT/build
#   BIN=<path>         # default: $BUILD/persim
#   OUT=<path>         # default: $ROOT/out
#   PERSIM_ROOT=<path> # repo root; auto-detected if not set

set -euo pipefail

MODE="${1:-}"
if [[ -z "$MODE" || ! "$MODE" =~ ^(clone|direct|all)$ ]]; then
  echo "Usage: $0 <clone|direct|all>" >&2
  exit 1
fi

ROOT="${PERSIM_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
BUILD="${BUILD:-$ROOT/build}"
BIN="${BIN:-$BUILD/persim}"
OUT="${OUT:-$ROOT/out}"
mkdir -p "$OUT"

# ---------- ensure verifier present (drops in tools/verify_persim.py if missing) ----------
if [[ ! -x "$ROOT/tools/verify_persim.py" ]]; then
  mkdir -p "$ROOT/tools"
  cat > "$ROOT/tools/verify_persim.py" <<'PYEOF'
#!/usr/bin/env python3
import argparse, json, os, sys, hashlib, subprocess, shutil
def sha256_file_region(path, start, end, bufsize=1024*1024):
    h = hashlib.sha256(); n=end-start
    with open(path,'rb',buffering=0) as f:
        f.seek(start)
        while n>0:
            chunk=f.read(min(bufsize,n))
            if not chunk: raise RuntimeError(f"Short read in {path}")
            h.update(chunk); n-=len(chunk)
    return "sha256:"+h.hexdigest()
def read_file_region(path, start, end):
    with open(path,'rb',buffering=0) as f:
        f.seek(start); return f.read(end-start)
def derive_iv_hex(run_id, rel_path_utf8, start, end, cipher):
    m=hashlib.sha256()
    m.update(run_id.encode()); m.update(rel_path_utf8.encode())
    m.update(int(start).to_bytes(8,'little')); m.update(int(end).to_bytes(8,'little'))
    H=m.digest()
    if cipher=="aes-ctr": iv=H[:12]+b"\x00\x00\x00\x00"
    elif cipher=="aes-cbc": iv=H[:16]
    elif cipher=="chacha20": iv=H[:12]
    else: raise ValueError("unknown cipher")
    return iv.hex()
def have_openssl(): return shutil.which("openssl") is not None
def openssl_decrypt(cipher, key_hex, iv_hex, ciphertext):
    if cipher=="aes-ctr": name="aes-256-ctr"
    elif cipher=="aes-cbc": name="aes-256-cbc"
    else: raise RuntimeError("only aes-ctr/cbc")
    args=["openssl","enc",f"-{name}","-d","-K",key_hex,"-iv",iv_hex,"-nopad"]
    p=subprocess.run(args,input=ciphertext,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if p.returncode!=0: raise RuntimeError("openssl decrypt failed: "+p.stderr.decode(errors='ignore'))
    return p.stdout
def verify_file_modes(manifest_path, input_root, decrypt, key_file):
    man=json.load(open(manifest_path,'r')); run_id=man["run_id"]; cipher=man["cipher"]
    files=man.get("files",[]); key_hex=None
    if decrypt:
        if not have_openssl(): print("[fail] openssl not found.",file=sys.stderr); sys.exit(2)
        if not key_file: print("[fail] --key-file required",file=sys.stderr); sys.exit(2)
        key=open(key_file,'rb').read()
        if len(key)!=32: print("[fail] key_file must be 32 bytes.",file=sys.stderr); sys.exit(2)
        key_hex=key.hex()
    ok=True; total=0; dig_ok=0; rt_ok=0
    for jf in files:
        rel=jf["path"]; out_target=jf["out_target"]
        for r in jf["regions"]:
            total+=1
            act=r["actual"]; s=int(act["start"]); e=int(act["end"])
            exp=r["ciphertext_digest"]; got=sha256_file_region(out_target,s,e)
            if got!=exp:
                ok=False; print(f"[FAIL] digest mismatch: {out_target} [{s}:{e}]"); print(f"       manifest={exp} computed={got}")
            else: dig_ok+=1
            if decrypt:
                iv_hex=derive_iv_hex(run_id,rel,s,e,cipher)
                ct=read_file_region(out_target,s,e)
                if cipher in ("aes-ctr","aes-cbc"):
                    pt=openssl_decrypt(cipher,key_hex,iv_hex,ct)
                    src=os.path.join(input_root,rel)
                    src_bytes=read_file_region(src,s,e)
                    if pt!=src_bytes:
                        ok=False; print(f"[FAIL] decrypt mismatch: {rel} [{s}:{e}]")
                    else: rt_ok+=1
    print(f"[summary] regions total={total}, digest_ok={dig_ok}" + (f", roundtrip_ok={rt_ok}" if decrypt else ""))
    return ok
def verify_spray(manifest_path):
    man=json.load(open(manifest_path,'r')); bursts=man.get("spray",[])
    if not bursts: print("[info] no spray bursts"); return True
    dev=bursts[0]["device"]; 
    if not os.path.exists(dev): print(f"[fail] device {dev} not found"); return False
    ok=True; verified=0
    with open(dev,'rb',buffering=0) as d:
        for b in bursts:
            off=int(b["start_block"])*512; n=int(b["len_bytes"])
            d.seek(off); left=n; h=hashlib.sha256()
            while left>0:
                ch=d.read(min(1024*1024,left))
                if not ch: print(f"[fail] short read @ {off}"); ok=False; break
                h.update(ch); left-=len(ch)
            got="sha256:"+h.hexdigest()
            if got!=b["ciphertext_digest"]:
                print(f"[FAIL] spray digest mismatch @ block {b['start_block']} len={n}")
                print(f"       manifest={b['ciphertext_digest']} computed={got}")
                ok=False
            else: verified+=1
    print(f"[summary] spray bursts verified={verified}/{len(bursts)}")
    return ok
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--manifest",required=True)
    ap.add_argument("--attack",choices=["overwrite","clone","direct"],required=True)
    ap.add_argument("--input-root"); ap.add_argument("--decrypt",action="store_true")
    ap.add_argument("--key-file")
    a=ap.parse_args()
    if a.attack in ("overwrite","clone"):
        if a.decrypt and not a.input_root: ap.error("--decrypt requires --input-root")
        ok=verify_file_modes(a.manifest,a.input_root,a.decrypt,a.key_file)
    else:
        ok=verify_spray(a.manifest)
    sys.exit(0 if ok else 1)
if __name__=="__main__": main()
PYEOF
  chmod +x "$ROOT/tools/verify_persim.py"
fi

# ---------- helpers ----------
have() { command -v "$1" >/dev/null 2>&1; }

ensure_built() {
  if [[ ! -x "$BIN" ]]; then
    echo "[build] configuring and building..."
    cmake -S "$ROOT" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release
    cmake --build "$BUILD" -j
  fi
}

ensure_sample_data() {
  if [[ ! -d "$ROOT/sample_data" ]]; then
    if [[ -x "$ROOT/tools/make_sample_tree.sh" ]]; then
      bash "$ROOT/tools/make_sample_tree.sh"
    else
      echo "[error] sample_data missing and tools/make_sample_tree.sh not found." >&2
      exit 1
    fi
  fi
}

ensure_key() {
  if [[ ! -f "$OUT/key.bin" ]]; then
    echo "[key] creating 32-byte key at $OUT/key.bin"
    if [[ -x "$ROOT/tools/gen_key32.py" ]]; then
      python3 "$ROOT/tools/gen_key32.py" "$OUT/key.bin"
    else
      head -c 32 /dev/urandom > "$OUT/key.bin"
    fi
  fi
}

run_clone() {
  ensure_built
  ensure_sample_data
  ensure_key
  export PERSIM_ROOT="$ROOT"

  local MAN="$OUT/manifest_clone.json"
  local AUD="$OUT/audit_clone.ndjson"

  echo "[run ] clone…"
  "$BIN" \
    --config "$ROOT/configs/example_clone.toml" \
    --manifest "$MAN" \
    --audit "$AUD" \
    --stats

  echo "[verify] clone digests + round-trip (AES)"
  if have openssl; then
    python3 "$ROOT/tools/verify_persim.py" \
      --manifest "$MAN" \
      --attack clone \
      --input-root "$ROOT/sample_data" \
      --decrypt \
      --key-file "$OUT/key.bin"
  else
    echo "[warn] openssl not found; doing digest-only verification"
    python3 "$ROOT/tools/verify_persim.py" --manifest "$MAN" --attack clone
  fi
}

run_direct() {
  ensure_built
  ensure_sample_data

  local SIZE="${SIZE:-1G}"
  local BURSTS="${BURSTS:-8}"
  local BYTES="${BYTES:-1048576}"
  local RANGE_START_BLOCK="${RANGE_START_BLOCK:-2048}"
  local CIPHER="${CIPHER:-aes-cbc}"

  local TMP; TMP="$(mktemp -d -t persim_spray.XXXXXX)"
  local BACKING="$TMP/loop.img"
  local CONF_GEN="$TMP/direct_spray.toml"
  local LOOPDEV=""

  trap 'set +e; [[ -n "$LOOPDEV" ]] && sudo losetup -d "$LOOPDEV" >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

  echo "[setup] creating $SIZE backing file at $BACKING"
  truncate -s "$SIZE" "$BACKING"

  echo "[setup] attaching loop device…"
  LOOPDEV=$(sudo losetup --show -f "$BACKING")
  echo "[info ] loop: $LOOPDEV"

  # sanity: not mounted
  if findmnt -S "$LOOPDEV" >/dev/null 2>&1; then
    echo "[error] $LOOPDEV appears mounted; abort." >&2
    exit 1
  fi

  local SECTOR DEV_SIZE END_BLOCK
  SECTOR=$(cat "/sys/block/$(basename "$LOOPDEV")/queue/logical_block_size")
  DEV_SIZE=$(sudo blockdev --getsize64 "$LOOPDEV")
  END_BLOCK=$(( DEV_SIZE / 512 ))
  echo "[info ] size=${DEV_SIZE}B, logical_sector=${SECTOR}B, range_end_block=${END_BLOCK}"

  if (( BYTES % SECTOR != 0 )); then
    echo "[error] BYTES=$BYTES must be a multiple of sector ($SECTOR)." >&2
    exit 1
  fi
  if (( RANGE_START_BLOCK >= END_BLOCK )); then
    echo "[error] RANGE_START_BLOCK ($RANGE_START_BLOCK) >= END_BLOCK ($END_BLOCK)" >&2
    exit 1
  fi

  # ensure enough source bytes: sum(sample_data) >= BURSTS*BYTES
  local SRC_DIR="$ROOT/sample_data"
  local required=$(( BURSTS * BYTES ))
  local avail need mib
  avail=$(find "$SRC_DIR" -type f -printf '%s\n' | awk '{s+=$1} END{print s+0}')
  need=$(( required - avail ))
  if (( need > 0 )); then
    mib=$(( (need + 1048575) / 1048576 ))
    echo "[fill] adding $mib MiB to $SRC_DIR/_spray_filler.bin"
    dd if=/dev/urandom of="$SRC_DIR/_spray_filler.bin" bs=1M count=$mib status=none
  fi

  # Generate TOML
  cat > "$CONF_GEN" <<EOF
schema  = "persim-config/v1"
attack  = "direct"
pattern = "spray"
cipher  = "$CIPHER"
chunk_size = 1048576

[direct]
input_dir = "${ROOT}/sample_data"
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

  local MAN="$OUT/manifest_spray.json"
  local AUD="$OUT/audit_spray.ndjson"

  echo "[run ] spray -> $LOOPDEV"
  "$BIN" \
    --config "$CONF_GEN" \
    --manifest "$MAN" \
    --audit "$AUD" \
    --stats

  echo "[verify] spray digests on device"
  sudo python3 "$ROOT/tools/verify_persim.py" \
    --manifest "$MAN" \
    --attack direct

  echo "[clean] detaching $LOOPDEV"
  sudo losetup -d "$LOOPDEV" || true
  LOOPDEV=""
  rm -rf "$TMP"
  trap - EXIT
}

case "$MODE" in
  clone)  run_clone ;;
  direct) run_direct ;;
  all)    run_clone; echo; run_direct ;;
esac

echo "✅ done."
