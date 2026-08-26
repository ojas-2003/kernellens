#!/bin/bash
# kernellens — macOS wrapper that runs KernelLens inside the Lima VM.
# Install: sudo cp scripts/kernellens-wrapper.sh /usr/local/bin/kernellens

set -euo pipefail

LIMA_INSTANCE="${KERNELLENS_LIMA_INSTANCE:-default}"
KERNELLENS_PATH="/Users/ojasgupta/Desktop/Just project/eBPF/kernellens/kernellens"

# Check if Lima is running
if ! limactl list --format '{{.Name}}' 2>/dev/null | grep -q "^${LIMA_INSTANCE}$"; then
    echo "error: Lima instance '${LIMA_INSTANCE}' not found or not running." >&2
    echo "       Start it with: limactl start ${LIMA_INSTANCE}" >&2
    exit 1
fi

# Forward all arguments to the binary inside the VM
exec limactl shell "$LIMA_INSTANCE" sudo "$KERNELLENS_PATH" "$@"
