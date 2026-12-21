#!/bin/bash
# Launch Chromium-based browser on yudi macOS 27.3 with NativeAdrenoMetal GPU acceleration (P11)
set -euo pipefail

APP="${1:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
if [[ ! -x "$APP" ]]; then
    echo "Browser binary not found: $APP"
    echo "Usage: $0 \"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome\""
    exit 1
fi

exec "$APP" \
    --use-angle=metal \
    --enable-gpu-rasterization \
    --enable-zero-copy \
    --ignore-gpu-blocklist \
    --enable-features=Vulkan,DefaultANGLEMetal,CanvasOopRasterization \
    "${@:2}"
