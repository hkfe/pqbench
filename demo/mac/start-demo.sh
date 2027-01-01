#!/usr/bin/env bash
# Start the demo on this Mac and open it in the browser.
#   demo/mac/start-demo.sh <server-ip> [--name "Your name"]   online: chat through the Linux server
#   demo/mac/start-demo.sh                                    online, with the last server used
#   demo/mac/start-demo.sh --offline [--rtt 60]               no internet: everything inside the VM
set -euo pipefail
source "$(dirname "$0")/common.sh"
VM=$(pick_vm)
SERVER=""; NAME=$(scutil --get ComputerName 2>/dev/null || hostname -s); OFFLINE=""; RTT=60
while [[ $# -gt 0 ]]; do
  case $1 in
    --offline) OFFLINE=1; shift;;
    --rtt) RTT=$2; shift 2;;
    --name) NAME=$2; shift 2;;
    -*) echo "unknown option $1"; exit 2;;
    *) SERVER=$1; shift;;
  esac
done
ensure_running "$VM"
# stop whichever mode was running before (both use http://localhost:8480)
limactl shell "$VM" -- sudo "$DEMO/client/client.sh" stop >/dev/null 2>&1 || true
limactl shell "$VM" -- sudo "$DEMO/offline/offline.sh" stop >/dev/null 2>&1 || true
if [[ -n $OFFLINE ]]; then
  limactl shell "$VM" -- sudo "$DEMO/offline/offline.sh" start --rtt "$RTT" --name "$NAME"
else
  if [[ -z $SERVER && -f $CONF ]]; then SERVER=$(cat "$CONF"); fi
  [[ -n $SERVER ]] || { echo "usage: $0 <server-ip>   (or --offline)"; exit 2; }
  echo "$SERVER" >"$CONF"
  limactl shell "$VM" -- sudo "$DEMO/client/client.sh" start --server "$SERVER" --name "$NAME"
fi
for _ in $(seq 30); do curl -s -o /dev/null http://localhost:8480/api/state && break; sleep 0.5; done
[[ -n ${PQDEMO_NO_OPEN:-} ]] || open "http://localhost:8480" 2>/dev/null || echo "open http://localhost:8480 in your browser"
