#!/usr/bin/env bash
# Stop the demo on this Mac (the VM keeps running; `limactl stop <vm>` shuts it down).
set -euo pipefail
source "$(dirname "$0")/common.sh"
VM=$(pick_vm)
limactl shell "$VM" -- sudo "$DEMO/client/client.sh" stop || true
limactl shell "$VM" -- sudo "$DEMO/offline/offline.sh" stop || true
