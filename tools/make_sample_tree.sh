#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
data="$root/sample_data"

mkdir -p "$data"
# Text files
cat > "$data/alpha.txt" <<'TXT'
This is alpha.txt — a tiny test file for PERSim memory-only runs.
Line 1
Line 2
Line 3
TXT

cat > "$data/ipsum.txt" <<'TXT'
Lorem ipsum dolor sit amet, consectetur adipiscing elit. Maecenas non urna vel
nisi faucibus viverra. Vestibulum ante ipsum primis in faucibus orci luctus et
ultrices posuere cubilia curae; Integer dignissim, mi sed cursus dictum, tellus
quam aliquam orci, in elementum lectus augue at nibh. Sed a nunc sed neque
porttitor posuere. Duis blandit, velit vitae vulputate egestas, nunc felis
sagittis mi, sed tincidunt ipsum odio sed risus.
TXT

# Binary file (64 KiB)
dd if=/dev/urandom of="$data/random.bin" bs=1024 count=64 status=none

echo "Sample data created under $data:"
ls -lh "$data"
