# shared by the demo/mac scripts (sourced)
DEMO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CONF="$DEMO/mac/server.conf"
# which VM: $PQDEMO_VM, else "pqdemo" if it exists, else "pqbench" (the project's own VM), else "pqdemo"
pick_vm() {
  if [[ -n ${PQDEMO_VM:-} ]]; then echo "$PQDEMO_VM"; return; fi
  for vm in pqdemo pqbench; do
    limactl list -q 2>/dev/null | grep -qx "$vm" && { echo "$vm"; return; }
  done
  echo pqdemo
}
ensure_running() {
  local vm=$1
  command -v limactl >/dev/null || { echo "Lima is not installed: run demo/mac/setup-mac.sh first"; exit 1; }
  limactl list -q | grep -qx "$vm" || { echo "no VM called $vm: run demo/mac/setup-mac.sh first"; exit 1; }
  if [[ $(limactl list --format '{{.Status}}' "$vm") != Running ]]; then
    echo "starting the Linux VM ($vm)..."
    limactl start "$vm" >/dev/null
  fi
}
case $DEMO in
  "$HOME"/*) ;;
  *) echo "The pqbench folder must be inside your home folder ($HOME) so the VM can see it."; exit 1;;
esac
