#!/usr/bin/env bash
# Start / stop the demo chat server on a Linux machine (NixOS devbox or Ubuntu 24.04 with Nix).
#
#   demo/server/server.sh start [--iface IF] [--bind IP] [--cpus 0-3] [--no-tc] [--san IP:1.2.3.4]
#   demo/server/server.sh stop
#   demo/server/server.sh status
#   demo/server/server.sh log
#
# --iface  interface the clients arrive on; ack_hold2 is attached there for port 18446 only
#          (default: the interface of the default route). Use tailscale0 on the devbox.
# --bind   listen address (default 0.0.0.0)
# --cpus   pin the server to these CPUs (taskset), e.g. 0-3 on the devbox
# The tools (Python with OpenSSL >= 3.5, clang, bpftool, tc) come from demo/server/shell.nix when
# the system ones are missing or too old. Needs sudo for tc/eBPF.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
STATE=${PQDEMO_STATE:-$HERE/state}
mkdir -p "$STATE" 2>/dev/null && [[ -w $STATE ]] || { STATE=/var/tmp/pqdemo-server; mkdir -p "$STATE"; }
CMD=${1:-status}; shift || true
ARGS=("$@")

have_tools() {
  command -v python3 >/dev/null && command -v clang >/dev/null && command -v bpftool >/dev/null &&
    command -v tc >/dev/null && python3 -c 'import ssl,sys; sys.exit(ssl.OPENSSL_VERSION_INFO < (3,5))' 2>/dev/null
}

if [[ $CMD == start && -z ${PQDEMO_IN_NIX:-} ]] && ! have_tools; then
  command -v nix-shell >/dev/null || { echo "need Python+OpenSSL>=3.5, clang, bpftool, tc (or Nix: run deploy-ubuntu.sh)"; exit 1; }
  NIXARGS=()
  nix-instantiate --find-file nixpkgs >/dev/null 2>&1 || NIXARGS=(-I nixpkgs=channel:nixos-25.11)
  export PQDEMO_IN_NIX=1
  exec nix-shell "${NIXARGS[@]}" "$HERE/shell.nix" --run "$(printf '%q ' "$0" "$CMD" "${ARGS[@]}")"
fi

PIDFILE=$STATE/server.pid
LOG=$STATE/server.log
PREF=4901

running() { [[ -f $PIDFILE ]] && sudo kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

start() {
  local iface="" bind=0.0.0.0 cpus="" notc="" san=""
  while [[ $# -gt 0 ]]; do
    case $1 in
      --iface) iface=$2; shift 2;;
      --bind) bind=$2; shift 2;;
      --cpus) cpus=$2; shift 2;;
      --no-tc) notc=1; shift;;
      --san) san=$2; shift 2;;
      *) echo "unknown option $1"; exit 2;;
    esac
  done
  if running; then echo "already running (pid $(cat "$PIDFILE"))"; exit 0; fi
  [[ -n $iface ]] || iface=$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  local kv; kv=$(uname -r | awk -F. '{print $1*100+$2}')
  (( kv >= 606 )) || echo "WARNING: kernel $(uname -r) < 6.6; ack_hold2 may not load"
  [[ -n $san ]] || { [[ $bind != 0.0.0.0 ]] && san="IP:$bind"; } || true
  "$HERE/make-certs.sh" "$STATE/certs" "$san" >/dev/null
  local obj=$STATE/pqtc_passthru.bpf.o defs=()
  if ip -o link show dev "$iface" | grep -q link/none; then obj=$STATE/pqtc_passthru_l3.bpf.o; defs=(-DPQTC_L3); fi
  if [[ -z $notc && ! -f $obj ]]; then
    # shellcheck disable=SC2086
    clang -O2 -g -Wall -Werror -target bpf "${defs[@]}" ${BPF_CFLAGS:-} -I/usr/include/"$(uname -m)"-linux-gnu \
      -c "$REPO/demo/bpf/pqtc_passthru.bpf.c" -o "$obj"
  fi
  local pre=()
  [[ -n $cpus ]] && pre=(taskset -c "$cpus")
  local tcargs=(--tc-iface "$iface" --bpf-obj "$obj")
  [[ -n $notc ]] && tcargs=(--no-tc)
  : >"$LOG"
  sudo env PATH="$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 setsid "${pre[@]}" python3 "$HERE/pqdemo_server.py" --bind "$bind" \
    --cert-dir "$STATE/certs" "${tcargs[@]}" --pidfile "$PIDFILE" >>"$LOG" 2>&1 < /dev/null &
  for _ in $(seq 60); do grep -q "ready" "$LOG" 2>/dev/null && break; sleep 0.25; done
  if ! grep -q ready "$LOG"; then echo "server failed to start:"; cat "$LOG"; exit 1; fi
  cat "$LOG"
  echo "demo server running (pid $(cat "$PIDFILE")): ports 18444 classical, 18445 pq-baseline, 18446 pq-ack2"
  echo "ack_hold2: ${notc:+OFF}${notc:-on $iface, port 18446 only}. Stop with: $0 stop"
}

stop() {
  if running; then
    local pid; pid=$(cat "$PIDFILE")
    sudo kill -TERM "$pid"
    for _ in $(seq 60); do sudo kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
    sudo kill -KILL "$pid" 2>/dev/null || true
  fi
  rm -f "$PIDFILE"
  # belt and braces: remove OUR filters (pref $PREF) and pins wherever they were left; touch nothing else
  for dev in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1); do
    for hook in ingress egress; do
      if sudo tc filter show dev "$dev" "$hook" 2>/dev/null | grep -q "pref $PREF "; then
        sudo tc filter del dev "$dev" "$hook" pref "$PREF" && echo "removed leftover filter on $dev $hook"
      fi
    done
  done
  sudo sh -c 'rm -rf /sys/fs/bpf/pqdemo_*_1844[0-9]' 2>/dev/null || true
  echo "demo server stopped"
}

status() {
  if running; then echo "running (pid $(cat "$PIDFILE"))"; else echo "stopped"; fi
  sudo ss -ltnp 2>/dev/null | grep -E ':1844[4-6] ' || echo "nothing listening on 18444-18446"
  for dev in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1); do
    sudo tc filter show dev "$dev" egress 2>/dev/null | grep -q "pref $PREF " && echo "ack_hold2 filter attached on $dev"
  done
  return 0
}

case $CMD in
  start) start "${ARGS[@]}";;
  stop) stop;;
  status) status;;
  log) tail -n 50 "$LOG";;
  *) echo "usage: $0 start|stop|status|log"; exit 2;;
esac
