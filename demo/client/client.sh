#!/usr/bin/env bash
# Start / stop the chat client backend INSIDE the Linux VM (normally called by demo/mac/start-demo.sh).
#
#   sudo demo/client/client.sh start --server 20.1.2.3 [--name Ana] [--iface lima0] [--http 127.0.0.1:8480]
#   sudo demo/client/client.sh stop
#   sudo demo/client/client.sh status
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RUN=/var/lib/pqdemo/online
PIDFILE=$RUN/client.pid
LOG=$RUN/client.log
CMD=${1:-status}; shift || true
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 2; }
mkdir -p "$RUN"

running() { [[ -f $PIDFILE ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

stop() {
  if running; then
    pid=$(cat "$PIDFILE"); kill "$pid"
    for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$PIDFILE"
  echo "client stopped"
}

start() {
  local server="" name="${SUDO_USER:-visitor}" iface=lima0 http=127.0.0.1:8480
  while [[ $# -gt 0 ]]; do
    case $1 in
      --server) server=$2; shift 2;;
      --name) name=$2; shift 2;;
      --iface) iface=$2; shift 2;;
      --http) http=$2; shift 2;;
      *) echo "unknown option $1"; exit 2;;
    esac
  done
  [[ -n $server ]] || { echo "--server IP is required"; exit 2; }
  stop >/dev/null
  ip link show dev "$iface" >/dev/null 2>&1 || { echo "no interface $iface in this VM (is vzNAT networking on?)"; exit 1; }
  ethtool -K "$iface" tso off gso off >/dev/null 2>&1 || true
  PYTHONDONTWRITEBYTECODE=1 setsid python3 -u "$HERE/pqdemo_client.py" --server "$server" --iface "$iface" \
    --name "$name" --http "$http" --state-dir "$RUN" >"$LOG" 2>&1 </dev/null &
  echo $! >"$PIDFILE"
  for _ in $(seq 100); do grep -q "open http" "$LOG" && break; running || break; sleep 0.2; done
  if ! grep -q "open http" "$LOG"; then echo "client failed to start:"; cat "$LOG"; stop >/dev/null; exit 1; fi
  echo "client running: server $server via $iface; open http://localhost:${http##*:}"
}

case $CMD in
  start) start "$@";;
  stop) stop;;
  status) if running; then echo "running"; tail -n 3 "$LOG"; else echo "stopped"; fi;;
  log) tail -n 50 "$LOG";;
  *) echo "usage: $0 start|stop|status|log"; exit 2;;
esac
