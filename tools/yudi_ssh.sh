#!/usr/bin/env bash
# Portable Mac/Linux host helper for Xiaomi Pad 6 Max 14 (yudi) macOS over USB-C CDC.
# Override defaults via env: YUDI_SSH_USER, YUDI_SSH_KEY, YUDI_FASTBOOT, YUDI_BOOT_IMG.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOCK="${YUDI_SSH_SOCK:-/tmp/yudi_cdc.sock}"
SSH_USER="${YUDI_SSH_USER:-yudi}"
KEY="${YUDI_SSH_KEY:-$HOME/.ssh/yudi_ed25519}"
PIPE="${SCRIPT_DIR}/yudi_cdc_pipe.py"
FB="${YUDI_FASTBOOT:-fastboot}"

find_ports() {
  PORTS=($(ls /dev/cu.usbmodem* 2>/dev/null | sort || true))
}

ensure_master() {
  if ssh -S "$SOCK" -O check "${SSH_USER}@yudi-cdc" >/dev/null 2>&1; then
    return 0
  fi
  find_ports
  if [ "${#PORTS[@]}" -lt 2 ]; then
    echo "ERROR: Need 2 USB-C CDC ports (/dev/cu.usbmodem*), found ${#PORTS[@]}." >&2
    exit 1
  fi
  rm -f "$SOCK"
  ssh -fNM -S "$SOCK" \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o BatchMode=yes -o ConnectTimeout=20 \
    -o ProxyCommand="python3 $PIPE ${PORTS[1]}" \
    -i "$KEY" \
    "${SSH_USER}@yudi-cdc"
}

case "${1:-}" in
  boot)
    if [[ -z "${YUDI_BOOT_IMG:-}" ]]; then
      echo "ERROR: Set YUDI_BOOT_IMG=/path/to/boot-yudi-macos-26C5035r.img" >&2
      exit 2
    fi
    "$FB" boot "$YUDI_BOOT_IMG"
    ;;
  fastboot)
    ensure_master
    ssh -S "$SOCK" "${SSH_USER}@yudi-cdc" 'sudo -n sync; sudo -n reboot' || true
    ssh -S "$SOCK" -O exit "${SSH_USER}@yudi-cdc" 2>/dev/null || true
    rm -f "$SOCK"
    echo "Clean APFS sync + reboot to Fastboot triggered."
    ;;
  console)
    find_ports
    if [ "${#PORTS[@]}" -lt 1 ]; then
      echo "ERROR: No /dev/cu.usbmodem* port found." >&2
      exit 1
    fi
    exec screen "${PORTS[0]}" 115200
    ;;
  "")
    ensure_master
    exec ssh -S "$SOCK" "${SSH_USER}@yudi-cdc"
    ;;
  *)
    ensure_master
    exec ssh -S "$SOCK" "${SSH_USER}@yudi-cdc" "$@"
    ;;
esac
