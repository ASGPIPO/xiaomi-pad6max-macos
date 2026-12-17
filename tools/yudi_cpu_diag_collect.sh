#!/usr/bin/env bash
# Read-only CPU / display / debug telemetry collector for Xiaomi Pad 6 Max 14 (yudi) macOS.
# Strictly read-only: no register writes, no nvram/plist edits, no flashing.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
YUDI_SSH="${SCRIPT_DIR}/yudi_ssh.sh"
YUDI_PORT0="${SCRIPT_DIR}/yudi_port0.py"

echo "=== [1] sysctl hw.ncpu hw.activecpu ==="
"$YUDI_SSH" '/usr/sbin/sysctl hw.ncpu hw.activecpu'

echo "=== [2] sysctl kern.osbuildconfig & perflevels ==="
"$YUDI_SSH" '/usr/sbin/sysctl kern.osbuildconfig hw.nperflevels hw.perflevel0.name hw.perflevel0.physicalcpu hw.perflevel0.logicalcpu hw.perflevel1.name hw.perflevel1.physicalcpu hw.perflevel1.logicalcpu 2>/dev/null || true'

echo "=== [3] sysctl kern.bootargs ==="
"$YUDI_SSH" '/usr/sbin/sysctl -n kern.bootargs'

echo "=== [4] top -l 2 -n 15 -o cpu ==="
"$YUDI_SSH" '/usr/bin/top -l 2 -n 15 -o cpu'

if ls /dev/cu.usbmodem* >/dev/null 2>&1; then
  echo "=== [5] Port 0 read-only clocks & thermal snapshot ==="
  python3 "$YUDI_PORT0" clocks || true
  echo "=== [6] Port 0 read-only display / direct scanout snapshot ==="
  python3 "$YUDI_PORT0" dpu || true
  echo "=== [7] Port 0 read-only keyboard snapshot ==="
  python3 "$YUDI_PORT0" kbd || true
fi
