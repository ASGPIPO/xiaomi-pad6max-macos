#!/bin/bash
# Xiaomi Pad 6 Max 14 (yudi) macOS 27.3 — P1 & P3 Userspace Performance & Anti-Black-Screen Tuning
# Run on the tablet via SSH: bash /tmp/yudi_perf_tune.sh
set -euo pipefail

echo "[1/4] Persisting anti-sleep / anti-black-screen power settings (P1)..."
sudo pmset -a displaysleep 0 sleep 0 disksleep 0 powernap 0 standby 0 autopoweroff 0

echo "[2/4] Disabling Spotlight indexing on /System/Volumes/Data to stop UFS I/O contention (P3)..."
sudo mdutil -i off / >/dev/null 2>&1 || true
sudo mdutil -i off /System/Volumes/Data >/dev/null 2>&1 || true
mdutil -s / /System/Volumes/Data || true

echo "[3/4] Disabling heavy background analysis agents (photoanalysisd / mediaanalysisd / suggestd)..."
UID_NUM="$(id -u)"
for agent in \
    com.apple.photoanalysisd \
    com.apple.mediaanalysisd \
    com.apple.suggestd \
    com.apple.parsec-fbf \
    com.apple.knowledge-agent; do
    launchctl disable "gui/${UID_NUM}/${agent}" 2>/dev/null || true
    launchctl bootout "gui/${UID_NUM}/${agent}" 2>/dev/null || true
done

echo "[4/5] Tuning UI animation responsiveness..."
defaults write NSGlobalDomain NSAutomaticWindowAnimationsEnabled -bool false
defaults write NSGlobalDomain NSWindowResizeTime -float 0.001
defaults write com.apple.dock expose-animation-duration -float 0.1
defaults write com.apple.dock autohide-delay -float 0
killall Dock 2>/dev/null || true

echo "[5/5] Disabling stalled IPv6 & setting fast IPv4 DNS on Wi-Fi (fixes slow first webpage load)..."
WIFI_SVC="$(networksetup -listallnetworkservices 2>/dev/null | grep -iE '^wi-fi$' | head -n 1 || true)"
if [[ -n "$WIFI_SVC" ]]; then
    sudo networksetup -setv6off "$WIFI_SVC" 2>/dev/null || true
    sudo networksetup -setdnsservers "$WIFI_SVC" 223.5.5.5 119.29.29.29 2>/dev/null || true
    echo "Configured $WIFI_SVC: IPv6=Off, DNS=223.5.5.5 119.29.29.29"
fi
sync

echo "DONE! P1 + P3 + Wi-Fi userspace tuning applied and synced."
