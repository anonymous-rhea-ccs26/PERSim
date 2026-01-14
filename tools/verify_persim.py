#!/usr/bin/env python3
import argparse, json, os, sys, hashlib, subprocess, shutil

def sha256_file_region(path, start, end, bufsize=1024*1024):
    h = hashlib.sha256()
    n = end - start
    with open(path, 'rb', buffering=0) as f:
        f.seek(start)
        while n > 0:
            chunk = f.read(min(bufsize, n))
            if not chunk:
                raise RuntimeError(f"Short read in {path}")
            h.update(chunk)
            n -= len(chunk)
    return "sha256:" + h.hexdigest()

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()

def read_file_region(path, start, end):
    with open(path, 'rb', buffering=0) as f:
        f.seek(start)
        return f.read(end - start)

def derive_iv_hex(run_id, rel_path_utf8, start, end, cipher):
    # H = SHA256(run_id || rel_path_utf8 || le64(start) || le64(end))
    m = hashlib.sha256()
    m.update(run_id.encode('utf-8'))
    m.update(rel_path_utf8.encode('utf-8'))
    m.update(int(start).to_bytes(8, 'little'))
    m.update(int(end).to_bytes(8, 'little'))
    H = m.digest()
    if cipher == "aes-ctr":
        iv = H[:12] + b"\x00\x00\x00\x00"   # 16 bytes
    elif cipher == "aes-cbc":
        iv = H[:16]                          # 16 bytes
    elif cipher == "chacha20":
        iv = H[:12]                          # 12-byte nonce (not used by openssl section)
    else:
        raise ValueError("unknown cipher")
    return iv.hex()

def have_openssl():
    return shutil.which("openssl") is not None

def openssl_decrypt(cipher, key_hex, iv_hex, ciphertext):
    # Map to openssl enc names
    if cipher == "aes-ctr":
        enc_name = "aes-256-ctr"
        args = ["openssl", "enc", f"-{enc_name}", "-d", "-K", key_hex, "-iv", iv_hex, "-nopad"]
    elif cipher == "aes-cbc":
        enc_name = "aes-256-cbc"
        # No padding was used in PERSim; use -nopad to avoid openssl padding logic
        args = ["openssl", "enc", f"-{enc_name}", "-d", "-K", key_hex, "-iv", iv_hex, "-nopad"]
    else:
        raise RuntimeError("openssl decrypt helper only supports aes-ctr / aes-cbc")
    p = subprocess.run(args, input=ciphertext, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError(f"openssl decrypt failed: {p.stderr.decode('utf-8','ignore')}")
    return p.stdout

def fmt_bytes(n): 
    return f"{n} B"

def verify_file_modes(manifest_path, input_root, decrypt, key_file):
    with open(manifest_path, 'r') as f:
        man = json.load(f)

    run_id  = man["run_id"]
    cipher  = man["cipher"]
    files   = man.get("files", [])

    key_hex = None
    if decrypt:
        if not have_openssl():
            print("[fail] openssl not found; cannot do decrypt checks. Install openssl or run without --decrypt.", file=sys.stderr)
            sys.exit(2)
        if not key_file:
            print("[fail] --key-file is required for --decrypt.", file=sys.stderr)
            sys.exit(2)
        with open(key_file, 'rb') as kf:
            key = kf.read()
        if len(key) != 32:
            print("[fail] key_file must be exactly 32 bytes.", file=sys.stderr)
            sys.exit(2)
        key_hex = key.hex()

    ok = True
    total_regions = 0
    verified_digests = 0
    verified_roundtrip = 0

    for jf in files:
        rel = jf["path"]       # relative to input_root
        out_target = jf["out_target"]
        regions = jf["regions"]
        for r in regions:
            total_regions += 1
            req = r["requested"]
            act = r["actual"]
            start, end = int(act["start"]), int(act["end"])
            # 1) ciphertext digest matches file bytes
            expected_digest = r["ciphertext_digest"]
            got_digest = sha256_file_region(out_target, start, end)
            if got_digest != expected_digest:
                ok = False
                print(f"[FAIL] digest mismatch: {out_target} [{start}:{end}]")
                print(f"       manifest={expected_digest} computed={got_digest}")
            else:
                verified_digests += 1

            # 2) optional round-trip decrypt check (clone mode recommended)
            if decrypt:
                iv_hex = derive_iv_hex(run_id, rel, start, end, cipher)
                # read ciphertext region
                ct = read_file_region(out_target, start, end)
                if cipher in ("aes-ctr", "aes-cbc"):
                    pt = openssl_decrypt(cipher, key_hex, iv_hex, ct)
                    # compare to source bytes
                    src_path = os.path.join(input_root, rel)
                    src = read_file_region(src_path, start, end)
                    if pt != src:
                        ok = False
                        print(f"[FAIL] decrypt mismatch: {rel} [{start}:{end}]")
                    else:
                        verified_roundtrip += 1
                else:
                    # chacha20 not decrypted here (openssl CLI portability); skip
                    pass

    print(f"[summary] regions total={total_regions}, digest_ok={verified_digests}", end="")
    if decrypt:
        print(f", roundtrip_ok={verified_roundtrip}")
    else:
        print()
    return ok

def verify_spray(manifest_path):
    with open(manifest_path, 'r') as f:
        man = json.load(f)

    ok = True
    bursts = man.get("spray", [])
    if not bursts:
        print("[info] no spray bursts found in manifest.")
        return True

    # All bursts refer to the same device path in this manifest; take from first
    dev = bursts[0]["device"]
    if not os.path.exists(dev):
        print(f"[fail] device {dev} not found. Run this as root and ensure loop device still attached.")
        return False

    verified = 0
    with open(dev, 'rb', buffering=0) as d:
        for b in bursts:
            off = int(b["start_block"]) * 512
            n   = int(b["len_bytes"])
            d.seek(off)
            remaining = n
            h = hashlib.sha256()
            while remaining > 0:
                chunk = d.read(min(1024*1024, remaining))
                if not chunk:
                    print(f"[fail] short read from device @ {off}")
                    ok = False
                    break
                h.update(chunk)
                remaining -= len(chunk)
            got = "sha256:" + h.hexdigest()
            if got != b["ciphertext_digest"]:
                print(f"[FAIL] spray digest mismatch at block {b['start_block']} len={n}")
                print(f"       manifest={b['ciphertext_digest']} computed={got}")
                ok = False
            else:
                verified += 1

    print(f"[summary] spray bursts verified={verified}/{len(bursts)}")
    return ok

def main():
    ap = argparse.ArgumentParser(description="Verify PERSim correctness (digests and optional decryption).")
    ap.add_argument("--manifest", required=True, help="manifest JSON path")
    ap.add_argument("--attack", choices=["overwrite","clone","direct"], required=True,
                    help="which mode this manifest corresponds to")
    ap.add_argument("--input-root", help="root of original plaintext tree (needed for --decrypt in file modes)")
    ap.add_argument("--decrypt", action="store_true", help="attempt AES round-trip (clone mode recommended)")
    ap.add_argument("--key-file", help="32-byte session key file (required for --decrypt)")
    args = ap.parse_args()

    ok = True
    if args.attack in ("overwrite", "clone"):
        if args.decrypt and not args.input_root:
            ap.error("--decrypt requires --input-root for file modes.")
        ok = verify_file_modes(args.manifest, args.input_root, args.decrypt, args.key_file)
    elif args.attack == "direct":
        ok = verify_spray(args.manifest)

    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
