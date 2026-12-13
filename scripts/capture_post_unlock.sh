#!/usr/bin/env bash
# Strictly read-only post-BL-unlock Fastboot capture & verification script.
# Zero flash/erase/set_active/oem commands.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_FB="/Users/apple/.gemini/antigravity/scratch/tools/platform-tools/fastboot"

if command -v fastboot >/dev/null 2>&1; then
  FB="fastboot"
elif [ -x "$DEFAULT_FB" ]; then
  FB="$DEFAULT_FB"
else
  echo "ERROR: fastboot not found in PATH or $DEFAULT_FB" >&2
  exit 2
fi

OUT_DIR="${1:-$REPO_DIR/captures}"
mkdir -p "$OUT_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
RAW_FILE="$OUT_DIR/getvar-$STAMP.txt"
REPORT_FILE="$OUT_DIR/post-unlock-$STAMP.json"

DEV_COUNT="$("$FB" devices | awk 'NF >= 2 {c++} END {print c+0}')"
if [ "$DEV_COUNT" -ne 1 ]; then
  echo "ERROR: expected exactly 1 fastboot device, found $DEV_COUNT" >&2
  echo "Put Xiaomi Pad 6 Max 14 into Fastboot mode (hold Volume Down + Power) and retry." >&2
  exit 1
fi

echo "Capturing read-only fastboot getvar all -> $RAW_FILE ..."
"$FB" getvar all > "$RAW_FILE" 2>&1

echo "Running yudi_cli.py post-unlock gate -> $REPORT_FILE ..."
python3 "$REPO_DIR/yudi_cli.py" post-unlock "$RAW_FILE" --out "$REPORT_FILE"
echo "PASS: post-unlock verification succeeded. Redacted report saved to $REPORT_FILE"
