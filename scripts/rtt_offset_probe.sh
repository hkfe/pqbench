#!/usr/bin/env bash
# rtt_offset_probe.sh -- measure the netem RTT offset (measured - configured) under controlled
# variations, to find where the "+7 ms at 50 ms" of the Lima/vz VM comes from.
#
# Root only (ip netns, tc, ping -i < 0.2).  Builds its own throwaway namespaces (tfp_c / tfp_s,
# 10.250.0.0/30) the same way pqbench's NamespaceManager does (veth, MTU 1500, offloads off), so it
# never touches a sweep's namespaces.  Everything it changes is undone on exit (trap): busy loops are
# killed, offlined CPUs are brought back online, the namespaces are deleted.
#
# Output: one TSV row per probe on stdout:
#   case  configured_ms  n  min  median  p90  max  offset_median  offset_min
# Usage: sudo [SECTIONS="A B ..."] [CORE=path CERTS=dir] scripts/rtt_offset_probe.sh [COUNT]
#   COUNT pings per probe (default 40).  SECTIONS selects from A..I (default: all but I);
#   section I (handshake cost of the fixes) needs CORE (pqbench-core binary) and CERTS
#   (a fixtures/certs root containing mldsa44/depth1).
set -euo pipefail
COUNT=${1:-40}
SECTIONS=${SECTIONS:-A B C D E F G H J}
KEEP_PIDS=()
C=tfp_c S=tfp_s VC=tfp-vc VS=tfp-vs CIP=10.250.0.1 SIP=10.250.0.2
BUSY_PIDS=()
OFFLINED=()

cleanup() {
  for p in "${BUSY_PIDS[@]:-}" "${KEEP_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  for c in "${OFFLINED[@]:-}"; do [ -n "$c" ] && echo 1 >"/sys/devices/system/cpu/cpu$c/online" 2>/dev/null || true; done
  ip netns del "$C" 2>/dev/null || true
  ip netns del "$S" 2>/dev/null || true
  tc qdisc del dev lo root 2>/dev/null || true
}
trap cleanup EXIT

setup() {
  cleanup
  ip netns add "$C"; ip netns add "$S"
  ip link add "$VC" type veth peer name "$VS"
  ip link set "$VC" netns "$C"; ip link set "$VS" netns "$S"
  ip -n "$C" addr add "$CIP/30" dev "$VC"; ip -n "$S" addr add "$SIP/30" dev "$VS"
  for pair in "$C:$VC" "$S:$VS"; do
    ns=${pair%%:*} dev=${pair##*:}
    ip -n "$ns" link set dev "$dev" mtu 1500
    ip netns exec "$ns" ethtool -K "$dev" tso off gso off gro off tx off >/dev/null 2>&1 || true
    ip -n "$ns" link set dev "$dev" up
    ip -n "$ns" link set dev lo up
  done
  # static ARP, as pqbench does
  mac_c=$(ip -n "$C" -o link show "$VC" | sed -E 's/.*link\/ether ([0-9a-f:]+).*/\1/')
  mac_s=$(ip -n "$S" -o link show "$VS" | sed -E 's/.*link\/ether ([0-9a-f:]+).*/\1/')
  ip -n "$C" neigh replace "$SIP" lladdr "$mac_s" dev "$VC" nud permanent
  ip -n "$S" neigh replace "$CIP" lladdr "$mac_c" dev "$VS" nud permanent
}

netem() {  # netem NS DEV ARGS...   (empty ARGS = delete)
  local ns=$1 dev=$2; shift 2
  if [ $# -eq 0 ]; then tc -n "$ns" qdisc del dev "$dev" root 2>/dev/null || true
  else tc -n "$ns" qdisc replace dev "$dev" root netem limit 1000 "$@"; fi
}

split() {  # split RTT_MS [extra netem args]  -- half on each veth egress (pqbench's model)
  local rtt=$1; shift
  local us; us=$(awk -v r="$rtt" 'BEGIN{printf "%d", r*500}')
  netem "$C" "$VC" delay "${us}us" "$@"; netem "$S" "$VS" delay "${us}us" "$@"
}

clear_qdiscs() { netem "$C" "$VC"; netem "$S" "$VS"; }

# probe CASE CONFIGURED_MS [ping args...]  -- pings SIP from C unless PING_NS/PING_DST override
probe() {
  local case=$1 cfg=$2; shift 2
  local ns=${PING_NS:-$C} dst=${PING_DST:-$SIP}
  ip netns exec "$ns" ping -n -q -c 3 -i 0.2 "$dst" >/dev/null 2>&1 || true   # warm (neigh, caches)
  ip netns exec "$ns" ${PING_PREFIX:-} ping -n -c "$COUNT" "${@:--i0.2}" -W 2 "$dst" 2>/dev/null \
    | awk -v label="$case" -v cfg="$cfg" '
      /time=/ { for (i=1;i<=NF;i++) if ($i ~ /^time=/) { sub("time=","",$i); v[n++]=$i+0 } }
      END {
        if (n==0) { printf "%s\t%s\t0\tNA\tNA\tNA\tNA\tNA\tNA\n", label, cfg; exit }
        # insertion sort (n is small)
        for (i=1;i<n;i++) { x=v[i]; j=i-1; while (j>=0 && v[j]>x) { v[j+1]=v[j]; j-- } v[j+1]=x }
        med = (n%2) ? v[int(n/2)] : (v[n/2-1]+v[n/2])/2
        p90 = v[int(0.9*(n-1))]
        printf "%s\t%s\t%d\t%.3f\t%.3f\t%.3f\t%.3f\t%+.3f\t%+.3f\n", label, cfg, n, v[0], med, p90, v[n-1], med-cfg, v[0]-cfg
      }'
}

busy_on() {  # busy_on CPU...  -- a pinned spin loop per CPU (keeps the vCPU out of WFI)
  for c in "$@"; do taskset -c "$c" sh -c 'while :; do :; done' & BUSY_PIDS+=($!); done
  sleep 0.5
}
busy_off() { for p in "${BUSY_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; BUSY_PIDS=(); sleep 0.3; }


# A SCHED_IDLE spinner per CPU: the vCPU never executes WFI, but any runnable task preempts it.
idle_spin_on() { for c in "$@"; do taskset -c "$c" chrt -i 0 nice -n 19 sh -c 'while :; do :; done' & BUSY_PIDS+=($!); done; sleep 0.5; }

# keeper_on PERIOD_S CPU...  -- a pinned periodic sleeper (timer slack 1 ns) per CPU: the vCPU still
# idles, but wakes every PERIOD_S, and a waking CPU runs every hrtimer that has already expired.
keeper_on() {
  local per=$1; shift
  for c in "$@"; do
    taskset -c "$c" python3 -c "import ctypes,time
ctypes.CDLL(None).prctl(29,1,0,0,0)
while True: time.sleep($per)" & KEEP_PIDS+=($!)
  done
  sleep 0.5
}
keeper_off() { for p in "${KEEP_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; KEEP_PIDS=(); sleep 0.3; }

# guest_busy_pct SECONDS -- non-idle share of all guest CPUs over SECONDS (from /proc/stat)
guest_busy_pct() {
  local a b; a=$(awk '/^cpu /{print $2+$3+$4+$7+$8, $5+$6}' /proc/stat); sleep "$1"
  b=$(awk '/^cpu /{print $2+$3+$4+$7+$8, $5+$6}' /proc/stat)
  awk -v a="$a" -v b="$b" 'BEGIN{split(a,x," ");split(b,y," ");bu=y[1]-x[1];id=y[2]-x[2];printf "%.1f", 100*bu/(bu+id)}'
}

want() { case " $SECTIONS " in *" $1 "*) return 0;; *) return 1;; esac; }

printf 'case\tconfigured_ms\tn\tmin\tmedian\tp90\tmax\toffset_median\toffset_min\n'
setup
ncpu=$(nproc)

if want A; then  # delay dependence (split model, ping -i 0.2)
  for rtt in 0 1 2 5 10 20 50 100 200; do
    if [ "$rtt" = 0 ]; then clear_qdiscs; else split "$rtt"; fi
    probe "A.delay split i=0.2" "$rtt"
  done
fi

if want B; then  # placement: all delay on one end; netem on lo inside one namespace
  clear_qdiscs; netem "$C" "$VC" delay 50ms; probe "B.one-end veth-c 50ms" 50
  clear_qdiscs; netem "$S" "$VS" delay 50ms; probe "B.one-end veth-s 50ms" 50
  clear_qdiscs
  tc -n "$C" qdisc replace dev lo root netem limit 1000 delay 25ms
  PING_NS=$C PING_DST=127.0.0.1 probe "B.lo in ns 25ms/pass (x2)" 50
  tc -n "$C" qdisc del dev lo root
fi

if want C; then  # netem options: rate, slot
  split 50 rate 1gbit;             probe "C.split 50 + rate 1gbit" 50
  split 50 slot 0us 0us 2>/dev/null && probe "C.split 50 + slot 0us" 50 || echo -e "C.slot\tunsupported"
  split 50;                        probe "C.split 50 baseline" 50
fi

if want D; then  # ping interval
  split 50
  for iv in 0.01 0.05 0.2 1; do
    n=$COUNT; [ "$iv" = 1 ] && n=$(( COUNT < 15 ? COUNT : 15 ))
    COUNT=$n probe "D.split 50 i=$iv" 50 -i "$iv"
  done
fi

if want E; then  # CPU idle: spin loops (normal priority) on 1 sibling, on all CPUs; PM QoS
  split 50
  busy_on 7;                    probe "E.busy 1 cpu (cpu7)" 50; busy_off
  busy_on $(seq 0 $((ncpu-1))); probe "E.busy all $ncpu cpus" 50; busy_off
  busy_on $(seq 1 $((ncpu-1))); PING_PREFIX="taskset -c 0" probe "E.busy cpus 1..N-1, ping on cpu0" 50; busy_off
  exec 9>/dev/cpu_dma_latency; printf '\x00\x00\x00\x00' >&9
  probe "E.cpu_dma_latency=0 held" 50
  exec 9>&-
  probe "E.idle again" 50
fi

if want F; then  # vCPU count: temporarily offline CPUs 1..N-1 (restored by the trap)
  split 50
  for c in $(seq 1 $((ncpu-1))); do echo 0 >"/sys/devices/system/cpu/cpu$c/online" && OFFLINED+=("$c"); done
  probe "F.1 vcpu online" 50
  for rtt in 10 200; do split "$rtt"; probe "F.1 vcpu split $rtt" "$rtt"; done
  split 50
  for c in "${OFFLINED[@]}"; do echo 1 >"/sys/devices/system/cpu/cpu$c/online"; done; OFFLINED=()
  sleep 0.5
  probe "F.$ncpu vcpus again" 50
fi

if want G; then  # candidate fixes that stay inside the guest and are undone on exit
  idle_spin_on $(seq 0 $((ncpu-1)))
  for rtt in 1 10 50 200; do split "$rtt"; probe "G.SCHED_IDLE spin all, split $rtt" "$rtt"; done
  echo -e "G.SCHED_IDLE spin all\tguest_busy_pct=$(guest_busy_pct 3)"
  busy_off
  for per in 0.002 0.001 0.0005; do
    keeper_on "$per" $(seq 0 $((ncpu-1)))
    for rtt in 10 50 200; do split "$rtt"; probe "G.keeper ${per}s all cpus, split $rtt" "$rtt"; done
    echo -e "G.keeper ${per}s\tguest_busy_pct=$(guest_busy_pct 3)"
    keeper_off
  done
  echo -e "G.idle\tguest_busy_pct=$(guest_busy_pct 3)"
fi

if want H; then  # stability of the idle offset: repeated idle baselines ~10 s apart
  split 50
  for r in 1 2 3 4 5 6; do probe "H.idle repeat $r" 50; sleep 10; done
fi

if want J; then  # the chosen fix (1 ms keeper on every CPU) across the delay range, and repeated
  keeper_on 0.001 $(seq 0 $((ncpu-1)))
  for rtt in 0 1 2 5 10 20 50 100 200; do
    if [ "$rtt" = 0 ]; then clear_qdiscs; else split "$rtt"; fi
    probe "J.keeper 1ms, split" "$rtt"
  done
  split 50
  for r in 1 2 3 4 5 6; do probe "J.keeper 1ms repeat $r" 50; sleep 10; done
  keeper_off
fi

if want I; then  # handshake cost of the fixes (needs CORE and CERTS)
  : "${CORE:?set CORE=pqbench-core}" "${CERTS:?set CERTS=fixtures/certs root}"
  hs() {  # hs LABEL CFG KEX  -- N handshakes, fresh server each (as a sweep does)
    local label=$1 cfg=$2 kex=$3 port=44400 out; out=$(mktemp)
    for i in $(seq 1 "${N:-30}"); do
      ip netns exec "$S" "$CORE" server --bind "$SIP:$port" --kex "$kex" --cert-dir "$CERTS/mldsa44/depth1" >/dev/null &
      local sp=$!
      for k in $(seq 1 50); do ip netns exec "$S" ss -ltn | grep -q ":$port" && break; sleep 0.01; done
      ip netns exec "$C" "$CORE" client --connect "$SIP:$port" --kex "$kex" --ca "$CERTS/mldsa44/depth1/ca.pem" >>"$out" 2>/dev/null || true
      wait "$sp" || true; port=$((port+1))
    done
    python3 - "$label" "$cfg" "$kex" "$out" <<'PY'
import json,sys,statistics as st
label,cfg,kex,path=sys.argv[1:5]
rows=[json.loads(l) for l in open(path) if l.startswith("{")]
ok=[r for r in rows if r["success"]]
q=lambda v,p: sorted(v)[min(len(v)-1,int(p*(len(v)-1)))]
hs=[r["handshake_ns"]/1e6 for r in ok]; tc=[r["tcp_connect_ns"]/1e6 for r in ok]
print(f"I.{label}\t{cfg}\t{kex}\t{len(ok)}/{len(rows)}\tconnect med {st.median(tc):.3f} p90 {q(tc,.9):.3f}\thandshake med {st.median(hs):.3f} p90 {q(hs,.9):.3f} min {min(hs):.3f}")
PY
    rm -f "$out"
  }
  for cfg in 0 50; do
    if [ "$cfg" = 0 ]; then clear_qdiscs; else split "$cfg"; fi
    hs idle "$cfg" pq_only
    idle_spin_on $(seq 0 $((ncpu-1))); hs "SCHED_IDLE spin all" "$cfg" pq_only; busy_off
    # The shipped keeper period (KEEPER_PERIOD_US = 1000), and 0.5 ms for comparison.
    keeper_on 0.001 $(seq 0 $((ncpu-1))); hs "keeper 0.001s" "$cfg" pq_only; keeper_off
    keeper_on 0.0005 $(seq 0 $((ncpu-1))); hs "keeper 0.0005s" "$cfg" pq_only; keeper_off
  done
fi
