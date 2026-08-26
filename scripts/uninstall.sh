#!/bin/bash
# Uninstall KernelLens
set -euo pipefail

BINARY="/usr/local/bin/kernellens"
SERVICE="/etc/systemd/system/kernellens.service"

echo "==> Removing KernelLens..."

if [ -f "$BINARY" ]; then
    rm -f "$BINARY"
    echo "    removed ${BINARY}"
else
    echo "    ${BINARY} not found (already removed?)"
fi

if [ -f "$SERVICE" ]; then
    systemctl stop kernellens 2>/dev/null || true
    systemctl disable kernellens 2>/dev/null || true
    rm -f "$SERVICE"
    systemctl daemon-reload
    echo "    removed systemd service"
fi

echo ""
echo "  ✓ KernelLens uninstalled."
