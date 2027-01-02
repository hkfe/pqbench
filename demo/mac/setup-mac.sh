#!/usr/bin/env bash
# One-time setup of a Mac for the demo: Homebrew's Lima, then a small Ubuntu 26.04 VM called
# "pqdemo" with the demo's tools (about 10 minutes, needs internet once).
#   demo/mac/setup-mac.sh
set -euo pipefail
source "$(dirname "$0")/common.sh"
VM=$(pick_vm)   # an existing "pqbench" VM is reused; otherwise "pqdemo" is created
if ! command -v limactl >/dev/null; then
  command -v brew >/dev/null || { echo "Install Homebrew first: https://brew.sh (then run this again)"; exit 1; }
  echo "== installing Lima"
  brew install lima
fi
if limactl list -q | grep -qx "$VM"; then
  echo "== VM $VM already exists"
else
  echo "== creating the Linux VM $VM (downloads Ubuntu 26.04, about 700 MB)"
  limactl create --tty=false --name="$VM" "$DEMO/lima/pqdemo.yaml"
fi
ensure_running "$VM"
echo "== checking the VM"
limactl shell "$VM" -- bash -c '
  set -e
  echo "kernel $(uname -r)"
  python3 -c "import ssl,sys; print(ssl.OPENSSL_VERSION); sys.exit(ssl.OPENSSL_VERSION_INFO < (3,5))" \
    || { echo "OpenSSL in the VM is too old (need 3.5+)"; exit 1; }
  ip link show lima0 >/dev/null || { echo "no lima0 interface: vzNAT networking is missing"; exit 1; }
  for t in clang bpftool tc ethtool; do command -v $t >/dev/null || { echo "missing $t"; exit 1; }; done
  echo "tools OK"'
limactl shell "$VM" -- test -r "$DEMO/client/pqdemo_client.py" || { echo "the VM cannot see $DEMO"; exit 1; }
echo
echo "Setup complete. Start the demo with:"
echo "  $DEMO/mac/start-demo.sh <server-ip>      (online)"
echo "  $DEMO/mac/start-demo.sh --offline        (no internet)"
