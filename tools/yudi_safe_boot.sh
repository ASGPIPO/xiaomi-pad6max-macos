#!/usr/bin/env bash
# Safe fastboot RAM-boot wrapper for Xiaomi Pad 6 Max 14 (yudi):
#  1. Enforces `sudo -n sync` BEFORE rebooting to fastboot if currently online.
#  2. Makes ZERO persistent writes to the tablet.
#  3. Appends every fastboot boot outcome to $YUDI_BOOT_LOG (default: docs/BOOT_RELIABILITY_LOG.md).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IMG="${1:-}"
WAIT_SECS="${2:-75}"
FB="${YUDI_FASTBOOT:-fastboot}"
SSH="${SCRIPT_DIR}/yudi_ssh.sh"
PORT0="${SCRIPT_DIR}/yudi_port0.py"
LOG_MD="${YUDI_BOOT_LOG:-${REPO_ROOT}/docs/BOOT_RELIABILITY_LOG.md}"
SSH_USER="${YUDI_SSH_USER:-yudi}"

if [[ -z "$IMG" || ! -f "$IMG" ]]; then
  echo "Usage: $0 <path/to/boot-yudi-macos-26C5035r.img> [wait_secs=75]" >&2
  exit 2
fi

SHA12="$(shasum -a 256 "$IMG" | awk '{print substr($1,1,12)}')"
SHORT_IMG="$(basename "$(dirname "$IMG")")/$(basename "$IMG")"
TS="$(date '+%Y-%m-%d %H:%M:%S')"

FB_COUNT="$("$FB" devices | grep -c 'fastboot$' || true)"
if [[ "$FB_COUNT" -eq 0 ]]; then
  echo "[safe-boot] Tablet not in fastboot; running sudo -n sync before reboot..."
  "$SSH" "sudo -n sync" || true
  ssh -S "${YUDI_SSH_SOCK:-/tmp/yudi_cdc.sock}" -O exit "${SSH_USER}@yudi-cdc" 2>/dev/null || true
  rm -f "${YUDI_SSH_SOCK:-/tmp/yudi_cdc.sock}"
  python3 "$PORT0" "reboot fastboot" >/dev/null 2>&1 || true
  for _ in $(seq 1 25); do
    FB_COUNT="$("$FB" devices | grep -c 'fastboot$' || true)"
    [[ "$FB_COUNT" -ge 1 ]] && break
    sleep 1
  done
fi

if [[ "$FB_COUNT" -lt 1 ]]; then
  echo "[safe-boot] ERROR: Tablet did not enter fastboot." >&2
  exit 1
fi

echo "[safe-boot] Booting $SHORT_IMG (sha256=$SHA12)..."
if ! "$FB" boot "$IMG"; then
  echo "| $TS | \`$SHORT_IMG\` | \`$SHA12\` | \`FASTBOOT_ERR\` | fastboot boot failed |" >> "$LOG_MD"
  exit 1
fi

echo "[safe-boot] Waiting ${WAIT_SECS}s for USB CDC bring-up..."
OUTCOME="UNKNOWN"
NOTE=""
for t in $(seq 1 "$WAIT_SECS"); do
  sleep 1
  if ls /dev/cu.usbmodem* >/dev/null 2>&1; then
    OUTCOME="OK"
    NOTE="T+${t}s USB CDC online (pre-reboot sync)"
    break
  fi
  if [[ "$t" -ge 15 ]]; then
    FB_BACK="$("$FB" devices | grep -c 'fastboot$' || true)"
    if [[ "$FB_BACK" -ge 1 ]]; then
      OUTCOME="FAIL_TO_FB"
      NOTE="T+${t}s returned to fastboot before USB CDC"
      break
    fi
  fi
done

if [[ "$OUTCOME" == "UNKNOWN" ]]; then
  NOTE="T+${WAIT_SECS}s neither USB CDC nor fastboot detected"
fi

echo "| $TS | \`$SHORT_IMG\` | \`$SHA12\` | \`$OUTCOME\` | $NOTE |" >> "$LOG_MD"
echo "[safe-boot] Result: $OUTCOME — $NOTE"
[[ "$OUTCOME" == "OK" ]]
