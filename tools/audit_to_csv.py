#!/usr/bin/env python3
import sys, json, csv, os

def main():
    if len(sys.argv) != 3:
        print("Usage: audit_to_csv.py <audit.ndjson> <out.csv>", file=sys.stderr)
        sys.exit(1)
    src, dst = sys.argv[1], sys.argv[2]
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    fields = [
        "type", "run_id", "path", "out_target", "device",
        "file_offset", "device_offset", "burst_offset",
        "length", "cipher", "iv_or_nonce_hex", "ciphertext_sha256"
    ]
    with open(src, "r") as f, open(dst, "w", newline="") as out:
        w = csv.DictWriter(out, fieldnames=fields)
        w.writeheader()
        for line in f:
            if not line.strip(): continue
            ev = json.loads(line)
            row = {k: "" for k in fields}
            row["type"] = ev.get("type","")
            row["run_id"] = ev.get("run_id","")
            row["cipher"] = ev.get("cipher","")
            row["iv_or_nonce_hex"] = ev.get("iv_or_nonce_hex","")
            row["ciphertext_sha256"] = ev.get("ciphertext_sha256","")
            if "file_chunk" == row["type"]:
                row["path"] = ev.get("path","")
                row["out_target"] = ev.get("out_target","")
                ch = ev.get("chunk",{})
                row["file_offset"] = ch.get("file_offset","")
                row["length"] = ch.get("length","")
            elif "spray_chunk" == row["type"]:
                row["device"] = ev.get("device","")
                row["device_offset"] = ev.get("device_offset","")
                row["burst_offset"]  = ev.get("burst_offset","")
                row["length"] = ev.get("length","")
            w.writerow(row)
    print(f"Wrote {dst}")

if __name__ == "__main__":
    main()
