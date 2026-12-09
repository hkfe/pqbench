#!/usr/bin/env bash
# ack_hold go/no-go ORACLE (docs/swarm/WAVE1-IDEATION.md, Spec 1, step 0).
#
# A minimal, self-contained two-namespace setup (its own namespace names, so it never touches a
# running sweep's ns_client/ns_server) that reproduces the harness's emulation guards
# (offloads off, gso_max_segs 1, tcp_min_tso_segs 1, IPv6 off, netem RTT/2 per egress) and runs
# N handshakes of the real pqbench-core binary with a browser-size hybrid ClientHello (2 segments
# at MTU 1500, +307 B padding, Chrome key-share layout). Per trial:
#
#   * FORCED DROP ch_seg2 (both modes): nft in the SERVER namespace's prerouting hook drops the
#     first sub-MSS client data segment of the connection, once (ct mark bit 0). That segment is
#     the ClientHello tail. The drop is on the RECEIVER's ingress on purpose: an nft drop in the
#     client's OUTPUT hook makes ip_local_out() return -EPERM, so TCP never marks the segment sent
#     and simply re-sends it on the next ACK (observed: 2.5 RTT handshakes, zero retransmits).
#     That is local back-pressure, not loss. A drop after the sender's stack is path loss.
#   * mode=base : nothing else. The server quick-ACKs seg1 (a partial ACK); the client re-arms
#                 with packets_out==1 and waits for TLP = 2*SRTT + rto_min, capped by the RTO.
#   * mode=hold : nft in the SERVER namespace's output hook also drops the server's FIRST pure,
#                 SACK-free ACK (ip length 52 = 20 IP + 32 TCP with timestamps, no SYN/FIN/RST),
#                 once per connection (ct mark bit 1). That is the partial ACK of seg1. Dropping a
#                 pure ACK in OUTPUT is harmless to the server (tcp_send_ack ignores the error and
#                 the -EPERM is negative, so no CWR). Prediction: the client's TLP fires at about
#                 2*SRTT with packets_out==2 and retransmits the tail.
#
# Packets are captured on the client veth (everything the client sent, everything it received).
#
# IMPL=bpf (environment) replaces both nft rules with the production tc programs (bpf/pqtc.bpf.c,
# `make bpf`): c_egress drops ch_seg2 with TC_ACT_STOLEN on the client veth's egress, and s_egress
# withholds the partial ACK (mode=hold) on the server veth's egress. Same wire result expected.
#
# Usage (root, Linux):  sudo [IMPL=bpf] scripts/ackhold_oracle.sh CORE_BIN CERT_ROOT RTT_MS N OUTDIR [base|hold] [kex]
set -euo pipefail

CORE=${1:?core binary}
CERTS=${2:?cert root (gen-certs --out)}
RTT=${3:-20}
N=${4:-10}
OUT=${5:-/tmp/ackhold-oracle}
MODE=${6:-base}
KEX=${7:-hybrid}
NSC=ah_c
NSS=ah_s
HALF_US=$(( RTT * 1000 / 2 ))
PORT=4433
mkdir -p "$OUT"

cleanup() { ip netns del $NSC 2>/dev/null || true; ip netns del $NSS 2>/dev/null || true; }
trap cleanup EXIT
cleanup
ip netns add $NSC
ip netns add $NSS
ip link add ahc netns $NSC type veth peer name ahs netns $NSS
for pair in "$NSC ahc 10.77.0.1" "$NSS ahs 10.77.0.2"; do
  set -- $pair
  ip netns exec "$1" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv4.tcp_min_tso_segs=1 net.ipv4.tcp_no_metrics_save=1
  ip -n "$1" link set "$2" mtu 1500 gso_max_segs 1
  ip netns exec "$1" ethtool -K "$2" tso off gso off gro off tx off >/dev/null 2>&1 || true
  ip -n "$1" addr add "$3/24" dev "$2"
  ip -n "$1" link set "$2" up
  ip -n "$1" link set lo up
  tc -n "$1" qdisc replace dev "$2" root netem delay ${HALF_US}us limit 10000
done

IMPL=${IMPL:-nft}
if [ "$IMPL" = bpf ]; then
  OBJ=${BPF_OBJ:-$(dirname "$0")/../bpf/build/pqtc.bpf.o}
  PIN=/sys/fs/bpf/pqah-oracle
  rm -rf $PIN
  bpftool prog loadall "$OBJ" $PIN pinmaps $PIN/maps type classifier
  trap 'cleanup; rm -rf $PIN' EXIT
  # nsenter --net keeps the root mount namespace (ip netns exec remounts /sys and hides bpffs)
  nsenter --net=/run/netns/$NSC tc qdisc add dev ahc clsact
  nsenter --net=/run/netns/$NSC tc filter add dev ahc egress bpf da object-pinned $PIN/c_egress
  nsenter --net=/run/netns/$NSS tc qdisc add dev ahs clsact
  nsenter --net=/run/netns/$NSS tc filter add dev ahs ingress bpf da object-pinned $PIN/s_ingress
  nsenter --net=/run/netns/$NSS tc filter add dev ahs egress bpf da object-pinned $PIN/s_egress
  HOLD=0; [ "$MODE" = hold ] && HOLD=1
  # struct cfg {drop_target=2 (ch_seg2), ack_hold, port=4433, hold_max=1, hold_window_ms=200}, little endian
  bpftool map update pinned $PIN/maps/pq_cfg key hex 00 00 00 00 \
      value hex 02 00 00 00 0$HOLD 00 00 00 51 11 00 00 01 00 00 00 c8 00 00 00
fi
HOLD_RULE=""
if [ "$IMPL" = bpf ]; then
  :
elif [ "$MODE" = hold ]; then
  HOLD_RULE="tcp sport $PORT ip length 52 tcp flags & (syn|fin|rst) == 0 ct mark & 0x2 == 0 ct mark set ct mark | 0x2 counter drop"
fi
[ "$IMPL" = bpf ] || ip netns exec $NSS nft -f - <<EOF
table ip ahs {
  chain pre {
    type filter hook prerouting priority -150; policy accept;
    tcp dport $PORT tcp flags & (syn|fin|rst) == 0 ip length > 52 ip length < 1500 ct mark & 0x1 == 0 ct mark set ct mark | 0x1 counter drop
  }
  chain out {
    type filter hook output priority 0; policy accept;
    $HOLD_RULE
  }
}
EOF

CD="$CERTS/rsa2048/depth2"
SUM="$OUT/summary-$MODE-$RTT.csv"
# IMPL=nft drops the tail at the SERVER, so the client tap sees the original and its retransmission.
# IMPL=bpf steals it on veth-c egress BEFORE the tap: the first copy the tap sees IS the
# retransmission, so that column is named for what it holds (and ch_seg2_rexmit_ms stays empty).
if [ "$IMPL" = bpf ]; then SEG2_COL=ch_seg2_rtx_ms; else SEG2_COL=ch_seg2_first_ms; fi
printf 'trial,mode,rtt_ms,handshake_ms,client_retrans,client_rto,%s,ch_seg2_rexmit_ms,partial_ack_seen_ms,rexmit_gap_ms\n' "$SEG2_COL" > "$SUM"
for i in $(seq 1 "$N"); do
  ip netns exec $NSC conntrack -F 2>/dev/null || true
  ip netns exec $NSS conntrack -F 2>/dev/null || true
  P="$OUT/$MODE-$RTT-$i"
  rm -f "$P"-*   # fs.protected_regular: root cannot reopen a stale tcpdump-owned file in /tmp
  ip netns exec $NSC tcpdump --immediate-mode -U -s 128 -i ahc -w "$P-c.pcap" tcp port $PORT 2>"$P-tcpdump.err" &
  T1=$!
  # tcpdump needs ~0.4 s before it captures; wait for its "listening on" line
  for _ in $(seq 1 200); do grep -q listening "$P-tcpdump.err" 2>/dev/null && break; sleep 0.01; done
  sleep 0.1
  ip netns exec $NSS "$CORE" server --bind 10.77.0.2:$PORT --kex "$KEX" --cert-dir "$CD" --timeout-ms 10000 \
      >"$P-server.json" 2>"$P-server.err" &
  S=$!
  for _ in $(seq 1 100); do grep -q READY "$P-server.err" 2>/dev/null && break; sleep 0.02; done
  ip netns exec $NSC "$CORE" client --connect 10.77.0.2:$PORT --kex "$KEX" --ca "$CD/ca.pem" --timeout-ms 10000 \
      --client-hello-extra 307 --fallback-x25519 >"$P-client.json" 2>"$P-client.err" || true
  wait $S || true
  sleep 0.3
  kill $T1 2>/dev/null || true
  wait $T1 2>/dev/null || true
  # Wire timings from the client tap: t=0 at the first client data segment (ClientHello seg1).
  python3 - "$P-client.json" "$P-c.pcap" "$i" "$MODE" "$RTT" >>"$SUM" <<'PY'
import json, struct, sys
d = json.load(open(sys.argv[1]))
ti = d.get("tcp_info") or {}
raw = open(sys.argv[2], "rb").read()
le = raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
nsres = raw[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
E = "<" if le else ">"
off, pk = 24, []
while off + 16 <= len(raw):
    sec, frac, incl, _ = struct.unpack(E + "IIII", raw[off:off + 16])
    f = raw[off + 16: off + 16 + incl]
    off += 16 + incl
    t = sec + frac / (1e9 if nsres else 1e6)
    ip = f[14:]
    ihl = (ip[0] & 15) * 4
    tot = struct.unpack(">H", ip[2:4])[0]
    src = ".".join(map(str, ip[12:16]))
    tcp = ip[ihl:]
    seq, ack = struct.unpack(">II", tcp[4:12])
    doff = (tcp[12] >> 4) * 4
    flags = tcp[13]
    pk.append((t, src, seq, ack, tot - ihl - doff, bool(flags & 2)))
cdata = [p for p in pk if p[1] == "10.77.0.1" and p[4] > 0]
t0 = cdata[0][0] if cdata else None
seg1_end = cdata[0][2] + cdata[0][4] if cdata else None
seg2 = [p for p in cdata if p[2] == seg1_end]
first = (seg2[0][0] - t0) * 1e3 if seg2 else None
rex = (seg2[1][0] - t0) * 1e3 if len(seg2) > 1 else None
pack = [p for p in pk if p[1] == "10.77.0.2" and not p[5] and p[4] == 0 and p[3] == seg1_end]
pa = (pack[0][0] - t0) * 1e3 if pack else None
gap = (rex - first) if (rex is not None and first is not None) else None
fm = lambda v: "" if v is None else f"{v:.2f}"
print(f"{sys.argv[3]},{sys.argv[4]},{sys.argv[5]},{(d.get('handshake_ns') or 0)/1e6:.2f},"
      f"{ti.get('total_retrans')},{ti.get('total_rto')},{fm(first)},{fm(rex)},{fm(pa)},{fm(gap)}")
PY
done
ip netns exec $NSS nft list ruleset 2>/dev/null | grep counter || true
[ "$IMPL" = bpf ] && bpftool map dump pinned $PIN/maps/pq_stats
cat "$SUM"
