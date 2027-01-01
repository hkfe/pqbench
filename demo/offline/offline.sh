#!/usr/bin/env bash
# Offline backup mode: server AND client in this one Linux VM, no internet needed.
#
# The server runs in its own network namespace (pqdemo<ID>), joined to the VM by a veth pair with
# netem delay on both ends, so the round trip is RTT ms. ack_hold2 is attached to the server's veth
# (port 18446 only). The client backend runs in the VM's main namespace, bound to the host-side veth,
# and serves the web page on 127.0.0.1:8480 (Lima forwards it to the Mac).
#
#   sudo demo/offline/offline.sh start [--rtt 60] [--worker-id 0] [--name Ana]
#   sudo demo/offline/offline.sh stop  [--worker-id 0]
#   sudo demo/offline/offline.sh status [--worker-id 0]
set -euo pipefail
DEMO=$(cd "$(dirname "$0")/.." && pwd)
REPO=$(cd "$DEMO/.." && pwd)
CMD=${1:-start}; shift || true
RTT=60; ID=0; NAME=${SUDO_USER:-visitor}; HTTP=127.0.0.1:8480
while [[ $# -gt 0 ]]; do
  case $1 in
    --rtt) RTT=$2; shift 2;;
    --worker-id) ID=$2; shift 2;;
    --name) NAME=$2; shift 2;;
    --http) HTTP=$2; shift 2;;
    *) echo "unknown option $1"; exit 2;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 2; }
NS=pqdemo$ID; VH=pqd${ID}h; VS=pqd${ID}s
HIP=10.77.$ID.1; SIP=10.77.$ID.2
RUN=/var/lib/pqdemo/offline$ID; BUILD=/var/tmp/pqdemo-build
mkdir -p "$RUN" "$BUILD"

stop() {
  for p in client server; do
    if [[ -f $RUN/$p.pid ]]; then
      pid=$(cat "$RUN/$p.pid")
      if kill -0 "$pid" 2>/dev/null; then
        kill "$pid"
        for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        kill -9 "$pid" 2>/dev/null || true
      fi
      rm -f "$RUN/$p.pid"
    fi
  done
  ip netns del "$NS" 2>/dev/null || true   # also removes the veth pair
  rm -rf "/sys/fs/bpf/pqdemo_${VS}_18446" "/sys/fs/bpf/pqdemo_drop_${VH}"
  echo "offline demo $ID stopped"
}

status() {
  for p in server client; do
    if [[ -f $RUN/$p.pid ]] && kill -0 "$(cat "$RUN/$p.pid")" 2>/dev/null; then echo "$p: running"; else echo "$p: stopped"; fi
  done
  ip netns list | grep -q "^$NS" && echo "namespace $NS: up (RTT ${RTT} ms set at start)" || echo "namespace $NS: down"
}

start() {
  stop >/dev/null
  for t in clang bpftool tc ethtool python3 openssl; do command -v $t >/dev/null || { echo "missing $t (run demo/client/vm-setup.sh)"; exit 1; }; done
  python3 -c 'import ssl,sys; sys.exit(ssl.OPENSSL_VERSION_INFO < (3,5))' || { echo "OpenSSL >= 3.5 needed"; exit 1; }
  # the network: VM <-> veth <-> namespace, half the RTT each way
  ip netns add "$NS"
  ip link add "$VH" type veth peer name "$VS"
  ip link set "$VS" netns "$NS"
  ip addr add "$HIP/24" dev "$VH"; ip link set "$VH" up
  ip netns exec "$NS" ip addr add "$SIP/24" dev "$VS"
  ip netns exec "$NS" ip link set "$VS" up
  ip netns exec "$NS" ip link set lo up
  ethtool -K "$VH" tso off gso off gro off >/dev/null 2>&1 || true
  ip netns exec "$NS" ethtool -K "$VS" tso off gso off gro off >/dev/null 2>&1 || true
  HALF=$(awk "BEGIN{print $RTT/2}")
  tc qdisc add dev "$VH" root netem delay "${HALF}ms" limit 10000
  ip netns exec "$NS" tc qdisc add dev "$VS" root netem delay "${HALF}ms" limit 10000
  # certificates and the ack_hold2 object (Ethernet build: a veth has a link-layer header)
  "$DEMO/server/make-certs.sh" "$RUN/certs" "IP:$SIP" >/dev/null
  [[ -f $BUILD/pqtc_passthru.bpf.o ]] || clang -O2 -g -Wall -Werror -target bpf -I/usr/include/"$(uname -m)"-linux-gnu \
      -c "$DEMO/bpf/pqtc_passthru.bpf.c" -o "$BUILD/pqtc_passthru.bpf.o"
  ip netns exec "$NS" setsid python3 -u "$DEMO/server/pqdemo_server.py" --bind "$SIP" --cert-dir "$RUN/certs" \
      --tc-iface "$VS" --bpf-obj "$BUILD/pqtc_passthru.bpf.o" >"$RUN/server.log" 2>&1 &
  echo $! >"$RUN/server.pid"
  for _ in $(seq 50); do grep -q ready "$RUN/server.log" && break; sleep 0.2; done
  grep -q ready "$RUN/server.log" || { echo "server failed:"; cat "$RUN/server.log"; stop; exit 1; }
  setsid python3 -u "$DEMO/client/pqdemo_client.py" --server "$SIP" --iface "$VH" --ca "$RUN/certs/ca.pem" \
      --name "$NAME" --http "$HTTP" --state-dir "$RUN/client" --build-dir "$BUILD" >"$RUN/client.log" 2>&1 &
  echo $! >"$RUN/client.pid"
  for _ in $(seq 50); do grep -q "open http" "$RUN/client.log" && break; sleep 0.2; done
  grep -q "open http" "$RUN/client.log" || { echo "client failed:"; cat "$RUN/client.log"; stop; exit 1; }
  echo "offline demo $ID running: RTT ${RTT} ms, server $SIP in namespace $NS"
  echo "open http://localhost:${HTTP##*:} on the Mac. Logs: $RUN/{server,client}.log"
}

case $CMD in
  start) start;;
  stop) stop;;
  status) status;;
  *) echo "usage: $0 start|stop|status [--rtt MS] [--worker-id N] [--name NAME]"; exit 2;;
esac
