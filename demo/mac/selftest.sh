#!/usr/bin/env bash
# Check the running demo gives the expected pattern (about 2 minutes). Start the demo first.
#   demo/mac/selftest.sh [--n 20]
set -euo pipefail
source "$(dirname "$0")/common.sh"
VM=$(pick_vm)
limactl shell "$VM" -- python3 "$DEMO/client/selftest.py" "$@"
