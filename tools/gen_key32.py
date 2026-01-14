#!/usr/bin/env python3
"""
Generate a 32-byte random key (binary, NOT hex) and write to a file.

Usage:
  python3 tools/gen_key32.py out/key.bin
"""
import os, sys, stat

def main():
    if len(sys.argv) != 2:
        print("Usage: gen_key32.py <output_key_path>", file=sys.stderr)
        sys.exit(1)
    path = sys.argv[1]
    key = os.urandom(32)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(key)
    # best-effort: restrict permissions to owner read-only
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0o600
    except Exception:
        pass
    print(f"Wrote 32-byte key to {path}")

if __name__ == "__main__":
    main()
