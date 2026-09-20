# pcap parsing, packet metrics, statistics and sweep planning — design

Status: design, verified against the installed toolchain on 2026-09-19 (dpkt 1.9.8, scapy 2.7.0,
numpy 2.5.3, matplotlib 3.11.2, tcpdump 4.99.6 / libpcap 1.10.6, kernel 6.18.33.2-microsoft-standard-WSL2,
rustls 0.23.45 and aws-lc-rs 1.18.1 sources in `~/.cargo/registry`). Every code block in §1–§3 and §5 is
lifted from `docs/research/pcap_analysis_prototype.py`, which runs end to end without root
(`OUT=/tmp/x .venv/bin/python docs/research/pcap_analysis_prototype.py`) and exercises nine synthetic
captures (clean micro + nano, duplicate server segment, SYN retransmit, reordering, duplicated ClientHello
segment, HelloRetryRequest, sender-side tap, 16 KB ML-DSA-like flight). §6–§8 snippets were run once
against synthetic data as well.

Corrections to the shared context discovered while verifying: `tcpdump` (4.99.6, TPACKET_V3, `--nano`
supported) and `ethtool` **are** installed. The kernel also ships `sch_ingress` (clsact), `act_mirred`,
`cls_matchall`, `cls_bpf`, `dummy` and `ifb` as modules with `CONFIG_NET_CLS_ACT=y`; `CONFIG_HZ=250`.

---

## 0. Decisions in one screen

| Topic | Decision |
|---|---|
| Parser | dpkt for Ethernet/IPv4/TCP decode; **own 40-line pcap record reader** so timestamps stay exact integers (dpkt's `Reader` returns `float` for µs files and `Decimal` for ns files). |
| Timestamps | `timestamp_ns` = absolute CLOCK_REALTIME epoch nanoseconds (`int64`). Capture with `--time-stamp-precision=nano`; parser accepts both magics. |
| Capture point | tcpdump on `veth-c` in `ns_client` (spec topology). **This tap sits after the netem qdisc**: frames are seen delayed and frames netem drops are never seen. Consequences are documented and mitigated (§1.3). |
| `packet_count_c2s/s2c` | all in-flow TCP frames in that direction at the capture point (SYN/ACK/FIN/pure ACKs/retransmits included). Companion columns `data_packet_count_*` = payload-bearing, non-retransmitted. |
| `max_packet_size` | max Ethernet frame wire length (no FCS on veth); must be 1514 with MTU 1500. |
| `retransmit_count` | payload-bearing frame whose byte range overlaps bytes already seen in that direction + SYN/SYN-ACK + FIN repeats. Out-of-order originals and duplicate ACKs are counted separately, never as retransmits. Authoritative loss-driven count comes from `TCP_INFO.tcpi_total_retrans` (Rust side, recommended). |
| `direction_changes` | transitions in the sequence of payload-bearing, non-retransmitted segments in capture order (= flights − 1). |
| TLS cross-check | per-direction seq-ordered reassembly with range de-duplication → record scan → `client_hello_bytes_pcap`, `server_flight_bytes_pcap`, HRR flag, offered/selected named groups. |
| Sanity | 17 coded checks (§4) in two classes: *emulation broken* (abort the sweep) and *capture broken* (NULL the packet columns, count, abort above a threshold). |
| Fixtures | scapy `PcapWriter(nano=True)` + `EDecimal` times; `HandshakeFixture` dataclass builds a TLS-1.3-shaped exchange with optional retransmit/reorder/HRR scenarios. |
| Statistics | `numpy.percentile(..., method="linear")` (Hyndman–Fan type 7); p25/p50/p75/p95/p99 + n; never means. Tidy CSV: one row per (figure, condition, kex, cert, chain_depth, metric, statistic). |
| Plots | matplotlib OO API (`matplotlib.figure.Figure`, Agg implicit), fixed colour per kex group, marker per group, linestyle per cert profile, asymmetric `yerr`, log-y for time figures, PNG 300 dpi + SVG with `Date` stripped and `svg.hashsalt` fixed. |
| Duration | `T = Σ_profiles(netem + ping) + Σ_trials(T_fixed + T_network + T_loss)`, constants from this kernel (RTO_min 200 ms, SYN RTO 1 s, IW 10); `T_fixed` calibrated from the smoke run. Default grid ≈ 2.8 h (range 2.4–4.2 h). |
| Warm-up | `repetition_index` assigned **after shuffling, in execution order per cell**; `is_warmup = repetition_index < warmup_count`. No extra global burst (argued in §8). |

---

## 1. Reading the capture

### 1.1 What tcpdump writes and how to invoke it

`tcpdump -w` writes classic **pcap** (libpcap `pcap_dump_open`), never pcapng, in the host's byte order
(little-endian on x86: file starts `d4 c3 b2 a1`, or `4d 3c b2 a1` with `--time-stamp-precision=nano`).
Link type on a veth device is `DLT_EN10MB` (1): 14-byte Ethernet header, no FCS, and — because veth is a
software device — **no padding to the 60-byte Ethernet minimum**. Expected frame sizes with MTU 1500 and
TCP timestamps on: pure ACK 66, SYN 74, SYN/ACK 74, full segment 1514 (= 14 + 20 + 32 + 1448).

Recommended invocation (run by `PacketCapture`, inside the namespace):

```
ip netns exec ns_client tcpdump -i veth-c -w <trial>.pcap \
    --time-stamp-precision=nano --immediate-mode -U -B 4096 -s 0 -n -q -Z root \
    'tcp and host 10.0.0.1 and host 10.0.0.2 and port <server_port>'
```

* `--time-stamp-precision=nano` — libpcap 1.10.6 with TPACKET_V3 delivers kernel `ktime_get_real_ns`
  stamps; the file magic changes to `0xa1b23c4d`. Supported by this build (`tcpdump -h` lists `--nano`).
  `PacketCapture` should check for the flag in `tcpdump -h` output and fall back to microseconds.
* `--immediate-mode` — no libpcap buffering delay, so the "listening on" line and the last frames are not
  held back; `-U` flushes each packet to the file, so a killed tcpdump loses at most one record.
* `-B 4096` (KiB) plus parsing the stop summary on stderr (`N packets captured`, `M packets received by
  filter`, `K packets dropped by kernel`) gives the `CAP_KERNEL_DROPS` check. On the SIGINT / normal-exit
  path of a live capture tcpdump 4.99.6 calls `info(1)` (tcpdump.c), which prints those as **three separate
  lines without the `tcpdump: ` prefix** (a fourth `K packets dropped by interface` line only when non-zero);
  the comma-joined one-line form is `info(0)`, emitted only on SIGUSR1/SIGINFO. Parse the three counters
  independently (`capture.parse_tcpdump_summary`); they may be partially absent (`pcap_stats: <err>` only,
  or nothing after a SIGKILL).
* `-Z root` — tcpdump otherwise drops to the `tcpdump` user and cannot write into the run directory.
  Ubuntu's AppArmor profile for tcpdump only allows writing `*.pcap` files and paths under `@{HOME}`; keep
  the `.pcap` suffix and the run directory under the WSL2 home.
* Readiness: poll stderr for `listening on veth-c, link-type EN10MB`. Stop with SIGINT and wait; SIGKILL
  truncates the last record (the reader tolerates it and sets `truncated_tail`).
* The BPF filter keeps ARP, IPv6 ND and the ping verification out of the file; anything that still slips
  in (stray RST from a previous trial's socket) is counted as `foreign_frames`.

### 1.2 Reader: exact integer nanoseconds

`dpkt.pcap.Reader(fileobj)` yields `(ts, buf)` with `ts = tv_sec + tv_frac / divisor`, a `float` for
microsecond files and a `Decimal` for nanosecond files. The float has ~0.24 µs resolution at the current
epoch (fine for µs data, but it forces `round(ts * 1e6) * 1000` gymnastics), so the design reads the two
fixed-size headers itself and keeps `int` nanoseconds. dpkt is still used for everything above the pcap
layer.

```python
_PCAP_MAGICS = {  # magic read as little-endian u32 -> (struct endianness, ns per tick)
    0xA1B2C3D4: ("<", 1000), 0xA1B23C4D: ("<", 1),      # written by a little-endian host (x86)
    0xD4C3B2A1: (">", 1000), 0x4D3CB2A1: (">", 1),      # big-endian host
}
_PCAPNG_MAGIC = 0x0A0D0D0A

@dataclass(frozen=True)
class RawFrame:
    index: int      # 0-based position in the file
    ts_ns: int      # absolute CLOCK_REALTIME ns, exact
    wire_len: int   # pcap 'len' (length on the wire)
    data: bytes     # captured bytes, len == caplen

class PcapFrameReader:
    def __init__(self, f: BinaryIO) -> None:
        head = f.read(24)
        if len(head) < 24:
            raise CaptureFormatError("pcap file header truncated (tcpdump never wrote a frame?)")
        magic = struct.unpack("<I", head[:4])[0]
        if magic == _PCAPNG_MAGIC:
            raise CaptureFormatError("pcapng detected; pqbench expects classic pcap (tcpdump -w)")
        try:
            endian, self.ns_per_tick = _PCAP_MAGICS[magic]
        except KeyError as exc:
            raise CaptureFormatError(f"unknown pcap magic {magic:#010x}") from exc
        (_, self.version_major, self.version_minor, _tz, _sig,
         self.snaplen, self.linktype) = struct.unpack(endian + "IHHiIII", head)
        self._pkt_hdr = struct.Struct(endian + "IIII")   # tv_sec, tv_frac, caplen, len
        self._f = f
        self.truncated_tail = False

    def __iter__(self) -> Iterator[RawFrame]:
        idx = 0
        while True:
            h = self._f.read(16)
            if not h:
                return
            if len(h) < 16:
                self.truncated_tail = True
                return
            sec, frac, caplen, wirelen = self._pkt_hdr.unpack(h)
            data = self._f.read(caplen)
            if len(data) < caplen:
                self.truncated_tail = True
                return
            yield RawFrame(idx, sec * 1_000_000_000 + frac * self.ns_per_tick, wirelen, data)
            idx += 1
```

pcapng: not produced by `tcpdump -w`; if a file ever is pcapng, `dpkt.pcapng.Reader` exists and yields
`(float_ts, buf)` (block-based; `if_tsresol` honoured) — a fallback branch can convert with
`int(round(ts * 1e9))` at float precision. Do not design around it.

`timestamp_ns` semantics for the `packets` table: absolute epoch ns as captured. Relative times
(`ts - first_in_trial`) are computed in analysis; storing absolute values keeps the rows comparable
with the trial's wall-clock bookkeeping and with a second capture point if one is added later.

### 1.3 Where the tap really is (cross-cutting finding)

On Linux, AF_PACKET taps fire for **egress after the root qdisc dequeues** (`sch_direct_xmit →
dev_hard_start_xmit → xmit_one → dev_queue_xmit_nit`) and for **ingress before the ingress hook**
(`__netif_receive_skb_core`). With netem on the egress of both veth ends and tcpdump on `veth-c`:

* client→server frames are stamped **after** the client's netem delay (½ RTT late) and frames netem drops
  **never appear**;
* server→client frames are stamped when they arrive, i.e. after the server's netem (and its drops).

So the capture is effectively "what each side actually receives". Consequences:

1. The SYN→SYN/ACK gap in the pcap ≈ **RTT/2** + server processing, not RTT (the prototype's
   `mirror_tap` scenario shows 20 ms vs 10 ms for the same 20 ms RTT). Use it only as a soft check.
2. A retransmission whose original was dropped looks like a normal in-order segment; only
   ACK-loss/spurious retransmissions produce a visible duplicate. `retransmit_count` from this pcap is
   therefore a **lower bound** on loss-driven retransmits. Mitigations, in order of preference:
   * **Rust side (recommended, root-free, exact):** after the handshake call
     `getsockopt(SOL_TCP, TCP_INFO)` and emit `tcpi_total_retrans`, `tcpi_lost`, `tcpi_retrans`,
     `tcpi_rtt`, `tcpi_rttvar`, `tcpi_snd_mss`, `tcpi_snd_cwnd` on both client and server (`libc`
     crate: `libc::tcp_info`, `libc::TCP_INFO`). Store `client_tcpi_total_retrans` /
     `server_tcpi_total_retrans`; their sum is the authoritative retransmit count.
   * **Namespace counters (root, exact):** delta of `TcpRetransSegs` in `/proc/net/snmp` inside each
     namespace across the trial (one connection per namespace, so the delta is the trial's).
   * **Sender-side tap (root, optional):** kernel has clsact + `act_mirred` + `dummy`. In `ns_client`:
     `ip link add mon-c type dummy && ip link set mon-c up`,
     `tc qdisc add dev veth-c clsact`,
     `tc filter add dev veth-c egress matchall action mirred egress mirror dev mon-c`,
     `tc filter add dev veth-c ingress matchall action mirred egress mirror dev mon-c`,
     then `tcpdump -i mon-c`. The clsact egress hook runs **before** the root netem qdisc, so the mirror
     carries every original client transmission (pre-loss, un-delayed) plus every arrival. Same parser,
     `runs.capture_point = 'clsact-mirror'`. Not required for the baseline; keep as an upgrade path.
3. Record `capture_point` in `runs` (`'veth-c-post-qdisc'` default) so every retransmit figure states
   what it measures.

Also on this path: **`ethtool -K veth-c tso off gso off gro off` and the same on `veth-s`** (netns
designer). Without it the TCP stack hands 2–64 KB super-segments to the qdisc and tcpdump prints
frames > 1514 bytes; GRO merges arrivals before the ingress tap. The `MTU_OVERSIZE` check (§4) is the
detector.

---

## 2. Frame decoding, direction, counts, retransmissions

### 2.1 dpkt decode

```python
class FrameDecoder:
    def __init__(self, linktype: int) -> None:
        self.linktype = linktype
        self.counters = DecodeCounters()          # non_ipv4, non_tcp, ip_fragments, malformed

    def decode(self, raw: RawFrame) -> TcpFrame | None:
        try:
            if self.linktype == DLT_EN10MB:        # 1: veth
                ip = dpkt.ethernet.Ethernet(raw.data).data
            elif self.linktype == DLT_LINUX_SLL:   # 113: 'tcpdump -i any' on old libpcap
                ip = dpkt.sll.SLL(raw.data).data
            elif self.linktype == DLT_LINUX_SLL2:  # 276: 'tcpdump -i any' on libpcap >= 1.10
                ip = dpkt.sll2.SLL2(raw.data).data
            else:
                raise CaptureFormatError(f"unsupported link type {self.linktype}")
        except dpkt.UnpackError:
            self.counters.malformed += 1
            return None
        if not isinstance(ip, dpkt.ip.IP):         # IPv6 ND, ARP, ... (filtered out by BPF normally)
            self.counters.non_ipv4 += 1
            return None
        if ip.p != dpkt.ip.IP_PROTO_TCP:
            self.counters.non_tcp += 1
            return None
        fragment = bool(ip.mf) or ip.offset != 0   # TCP over veth must never fragment
        if fragment or not isinstance(ip.data, dpkt.tcp.TCP):
            self.counters.ip_fragments += 1
            return None
        tcp = ip.data
        mss = None
        if tcp.flags & dpkt.tcp.TH_SYN:
            try:
                for kind, val in dpkt.tcp.parse_opts(tcp.opts):
                    if kind == dpkt.tcp.TCP_OPT_MSS and len(val) == 2:
                        mss = struct.unpack(">H", val)[0]
            except dpkt.UnpackError:
                pass
        return TcpFrame(index=raw.index, ts_ns=raw.ts_ns, frame_len=raw.wire_len, caplen=len(raw.data),
                        src=socket.inet_ntop(socket.AF_INET, ip.src), dst=socket.inet_ntop(socket.AF_INET, ip.dst),
                        sport=tcp.sport, dport=tcp.dport, seq=tcp.seq, ack=tcp.ack, flags=tcp.flags,
                        payload=bytes(tcp.data), ip_len=ip.len, ip_fragment=fragment, mss=mss)
```

API facts verified in dpkt 1.9.8: `Ethernet.type`/`.data`; `IP.src/.dst` are 4-byte `bytes`
(`socket.inet_ntop`), `IP.len`, `IP.p`, properties `IP.mf`, `IP.offset`, `IP.df`; `IP.unpack` trims the
payload to `ip.len`, so Ethernet padding never leaks into the TCP payload length; `TCP.sport/.dport/.seq/
.ack/.flags/.off/.opts/.data`; flag constants `TH_FIN=1, TH_SYN=2, TH_RST=4, TH_PUSH=8, TH_ACK=16`; option
kinds `TCP_OPT_MSS=2, TCP_OPT_WSCALE=3, TCP_OPT_SACKOK=4, TCP_OPT_SACK=5, TCP_OPT_TIMESTAMP=8`;
`dpkt.tcp.parse_opts(buf) -> list[(kind, bytes)]`. Frame size for `size_bytes` is the pcap **wire
length**, not `len(buf)` (equal when `-s 0`; the `CAP_TRUNCATED` check compares them).

### 2.2 Flow identification and direction

The trial's connection is the 4-tuple `(10.0.0.1, ephemeral, 10.0.0.2, server_port)`. The ephemeral port is
learned from the first frame with `SYN && !ACK`, `src == client_ip`, `dport == server_port`; if no SYN is
present (`CAP_NO_SYN`) the first frame touching the server port supplies it. Direction is decided on the
full 4-tuple, not on the source IP alone, so a stray RST from an earlier trial's socket (same IPs, other
port) is counted as *foreign* rather than misattributed:

```python
def _direction(self, f: TcpFrame, client_port: int) -> str | None:
    if (f.src, f.sport, f.dst, f.dport) == (self.client_ip, client_port, self.server_ip, self.server_port):
        return "c2s"
    if (f.src, f.sport, f.dst, f.dport) == (self.server_ip, self.server_port, self.client_ip, client_port):
        return "s2c"
    return None            # foreign frame -> counted, excluded from every metric
```

### 2.3 Per-frame classification (single pass, capture order)

Relative sequence numbers: `rel = (seq - isn) mod 2^32` where `isn` is the SYN's (or SYN/ACK's) seq, so
the SYN occupies `rel 0` and the first payload byte is `rel 1`. Without a SYN in a direction, `isn` is
anchored to `first_seq - 1` and the trial is flagged.

Coverage is tracked with a tiny interval set per direction (a handshake has < 100 segments):

```python
class ByteRangeSet:
    def add(self, start: int, end: int) -> tuple[int, int]:
        """Add [start, end). Returns (bytes_already_covered, bytes_new); merges ranges."""
    @property
    def max_end(self) -> int: ...
```

Rules, applied to every in-flow frame `f` in direction `d`:

| Frame | Rule | Counted in |
|---|---|---|
| payload > 0, `covered > 0` | **retransmission** (byte range overlaps bytes already captured in `d`; partial overlaps count) | `retransmits[d]`, `is_retransmit=1` |
| payload > 0, `covered == 0`, `rel < max_end_before - len` | **out-of-order original** (fills a hole below the high-water mark; netem jitter reorders) | `out_of_order[d]`, `data_frames[d]` |
| payload > 0 otherwise | ordinary data segment | `data_frames[d]`, `unique_payload_bytes[d] += new` |
| `SYN` when an ISN is already known for `d` | **SYN (or SYN/ACK) retransmission** | `syn_retransmits[d]`, `is_retransmit=1` |
| `FIN` whose sequence number `rel + payload_len` (the FIN follows any payload it rides on) was seen before in `d`; not double-counted when the frame is already a data retransmission (an FPA repeat) | FIN retransmission (a FIN on a data segment — Linux `tcp_send_fin()` tacking FIN onto the last unsent skb — also sets `saw_fin`) | `fin_retransmits[d]`, `is_retransmit=1` |
| payload 0, no SYN/FIN/RST, `ack == last_ack[d]`, `win == last_win[d]`, `win != 0` | **duplicate ACK** (RFC 5681 / Wireshark: same ACK number AND unchanged non-zero window; a window update or a zero-window ACK is not a dup ACK; `last_ack`/`last_win` are taken from the last ACK-bearing frame in `d`, data segments included) | `dup_acks[d]` only |
| every in-flow frame | | `frames[d]`, `frame_bytes[d]`, `max_frame_len[d]` |

`retransmit_count = Σ_d (retransmits + syn_retransmits + fin_retransmits)`. Duplicate ACKs and
out-of-order originals are **never** retransmissions (the `reorder` fixture proves the discrimination:
`ooo=1, retx=0`; `server_seg_dup` gives `retx=1`).

### 2.4 Direction changes and flights

Take the payload-bearing, non-retransmitted frames in capture order and collapse consecutive same-direction
frames into *flights*; `direction_changes = len(flights) - 1`.

```python
flights: list[Flight] = []
for d, n, ts in data_frames_in_capture_order:          # (direction, payload_len, ts_ns)
    if flights and flights[-1].direction == d:
        flights[-1] = flights[-1].extended_by(n, ts)
    else:
        flights.append(Flight(d, segments=1, payload_bytes=n, first_ts_ns=ts, last_ts_ns=ts))
```

Expected for a clean TLS 1.3 trial with rustls (tickets disabled, client closes first, capture spans the
close): `[c2s ClientHello | s2c server flight | c2s CCS+Finished+close_notify | s2c close_notify]` →
**3**; 2 if the capture stops before the server's close_notify; an HRR adds 2; NewSessionTickets add 1.
Retransmissions are excluded so that a duplicate does not manufacture a flight boundary.

### 2.5 Column semantics (for the schema document)

| Column | Definition |
|---|---|
| `packet_count_c2s`, `packet_count_s2c` | number of in-flow TCP frames in that direction observed at the capture point during the trial — SYN, SYN/ACK, pure ACKs, FIN, RST, data and retransmitted frames all included; foreign frames excluded. "What the wire carried." Matches `tcpdump`'s own count split by direction. |
| `data_packet_count_c2s`, `data_packet_count_s2c` *(new)* | frames with TCP payload > 0 that are not retransmissions. This is the packet-boundary quantity ("the ClientHello took 2 packets"); figure 4 uses it. |
| `max_packet_size` | maximum Ethernet frame wire length over all in-flow frames, both directions (no FCS). 1514 with MTU 1500; anything larger means offloads are on. |
| `retransmit_count` | §2.3 rule, both directions, as visible at `runs.capture_point`. Lower bound on loss-driven retransmits at the post-qdisc tap (§1.3). |
| `client_tcpi_total_retrans`, `server_tcpi_total_retrans` *(new, nullable)* | kernel `TCP_INFO.tcpi_total_retrans` reported by the Rust binaries; authoritative. |
| `direction_changes` *(new)* | §2.4. |
| `dup_ack_count`, `out_of_order_count` *(new, optional)* | diagnostics, not retransmissions. |
| `packets.sequence` | 0-based index of the frame among the trial's in-flow frames, capture order. |
| `packets.direction` | `'c2s'` / `'s2c'` (TEXT with CHECK). |
| `packets.size_bytes` | Ethernet frame wire length. |
| `packets.timestamp_ns` | absolute epoch ns from the pcap header (exact). |
| `packets.is_retransmit` | §2.3 rule. Optional extras that cost nothing: `payload_len`, `tcp_flags`, `rel_seq`. |

---

## 3. TLS record awareness (independent cross-check of the Rust counters)

### 3.1 Reassembly with range de-duplication

Per direction, sort the captured `(rel_seq, payload)` segments and build the contiguous prefix from
`rel 1`; bytes already present are skipped (and compared — a retransmission must carry identical bytes,
otherwise `mismatched_overlap`), a hole stops the prefix (`gap_at`):

```python
def reassemble(segments: Iterable[tuple[int, bytes]]) -> ReassembledStream:
    buf, expected, gap_at, mismatch = bytearray(), 1, None, False
    for start, payload in sorted(segments, key=lambda s: s[0]):
        end = start + len(payload)
        if end <= expected:                       # fully old bytes (retransmit)
            mismatch |= buf[start - 1:start - 1 + len(payload)] != payload
            continue
        if start > expected:                      # hole: nothing after it is contiguous
            gap_at = expected
            break
        overlap = expected - start                # partial overlap (partial retransmit / reordering)
        mismatch |= bool(overlap) and buf[start - 1:expected - 1] != payload[:overlap]
        buf += payload[overlap:]
        expected = end
    return ReassembledStream(bytes(buf), gap_at, mismatch)
```

Loss handling: a lost-and-retransmitted segment is either invisible (original dropped before the tap) or a
duplicate (skipped here), so reassembly is unaffected. A gap can only mean the capture ended early or a
segment was never retransmitted within the capture — both are sanity failures (`TLS_STREAM_GAP`).

### 3.2 Record scan

TLS record header = `content_type(1) legacy_version(2) length(2)`; accepted types 20 (CCS), 21 (alert),
22 (handshake), 23 (application_data — every encrypted TLS 1.3 record); version `0x0300–0x0304`;
length ≤ 2^14 + 256. Anything else means the scanner desynchronised (`TLS_PARSE_FAIL`).

```python
def scan_records(stream: bytes) -> list[TlsRecord]:
    records, off = [], 0
    while off + 5 <= len(stream):
        ctype = stream[off]
        ver, blen = struct.unpack(">HH", stream[off + 1:off + 5])
        if ctype not in (20, 21, 22, 23) or not (0x0300 <= ver <= 0x0304) or blen > 16384 + 256:
            break
        complete = off + 5 + blen <= len(stream)
        hs_type = stream[off + 5] if (ctype == 22 and blen and complete) else None   # plaintext only
        records.append(TlsRecord(off, ctype, ver, blen, complete, hs_type))
        off += 5 + blen
    return records
```

### 3.3 The two cross-check quantities

* **`client_hello_bytes_pcap`** = `5 + body_len` of the first client record, which must be a complete
  type-22 record whose first handshake byte is 1 (ClientHello). rustls sends the ClientHello as exactly one
  record (`legacy_record_version 0x0301`), so this equals the Rust `client_hello_bytes` if the Rust side
  counts the record including its 5-byte header — **define it that way in the Rust design**.
* **`server_flight_bytes_pcap`** = `payload_bytes` of the first `s2c` flight (§2.4), i.e. the unique server
  payload bytes captured before the client's next payload-bearing segment. This is a stream-level number
  and compares directly with the Rust client's "bytes read before writing Finished". The records fully
  inside that range are listed and `server_flight_aligned` asserts the boundary falls on a record boundary
  (the prototype shows `[(22, 1210), (20, 1), (23, 6000)]`, aligned).

Timing-order is robust to loss: the client cannot send its second flight until the whole server flight has
arrived, so retransmissions/reorderings of server segments always precede the client's Finished at the
client-side tap.

### 3.4 Handshake-content checks (cheap, high value)

ClientHello and ServerHello are plaintext, so the pcap can verify the Rust configuration was applied:

```python
NAMED_GROUPS = {0x001D: "X25519", 0x0017: "secp256r1", 0x0201: "MLKEM768",
                0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768"}   # rustls 0.23.45 msgs/enums.rs
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
```

`parse_client_hello(body)` walks `legacy_version, random, session_id, cipher_suites, compression,
extensions` and extracts `supported_groups` (ext 10) and `key_share` (ext 51) as `(group, share_len)`;
`parse_server_hello(body)` extracts `key_share.selected_group` and `is_hrr = random == HRR_RANDOM`.

Sizes to expect (aws-lc-rs 1.18.1 `kem.rs`): ML-KEM-768 encapsulation key 1184 B, ciphertext 1088 B →
X25519MLKEM768 client share 1216 B, server share 1120 B; pure MLKEM768 1184 / 1088; X25519 32 / 32.
rustls (`client/hs.rs` `hybrid_component()`) also offers a separate X25519 share next to the hybrid one,
so a hybrid ClientHello carries `[(0x11EC, 1216), (0x001D, 32)]` and is ~1.4–1.6 KB → **two segments**
at MSS 1448; a classical ClientHello is ~0.3 KB → one segment. Checks:

* `KEX_MISMATCH` if the configured group is not among the offered key shares or is not the selected group.
* `HRR` if the first ServerHello is a HelloRetryRequest: the server rejected the offered share and the
  handshake silently costs an extra round trip — this would corrupt the comparison.

### 3.5 rustls behaviours the cross-check depends on (for the Rust designer)

* `ServerConfig::send_tls13_tickets` defaults to **2**: the server sends two NewSessionTicket records after
  the client's Finished, adding s2c bytes, one more flight and possibly one more packet. Set it to **0**
  (spec: no resumption) so `bytes_s2c` and `direction_changes` describe the handshake only.
* Both rustls client (`client/tls13.rs:421`, "middlebox compatibility") and server (`server/tls13.rs:612`)
  send a 6-byte ChangeCipherSpec record; the fixture includes both.
* `ClientConfig::max_fragment_size` defaults to 16 KB records; a ~15 KB ML-DSA chain still fits one
  application_data record but exceeds IW10 (14 480 B of payload) and needs a second RTT — a real effect,
  not a bug (§7).
* `send_half_rtt_data` must stay `false`.

---

## 4. Sanity checks

`CaptureSanityChecker.check(flow, tls, trial_json, profile, tcpdump_stderr) -> list[Issue(code, severity,
detail)]`. Two severities: **EMULATION** (the network is not what the DB says → stop the sweep, no data
from this profile is trustworthy) and **CAPTURE** (this trial's packet columns become NULL, `capture_ok=0`,
`capture_issues` holds the codes; stop the profile if > 5 % of its trials fail).

| Code | Severity | Rule | What it catches |
|---|---|---|---|
| `RTT_OUT_OF_TOLERANCE` | EMULATION | `abs(median_ping_rtt - configured_rtt) > max(1.0 ms, 0.05·rtt, 0.5·jitter)`; use the **median** of ≥ 20 pings and require ≥ 80 %·(1−p)² replies | netem not applied / applied once / doubled |
| `HANDSHAKE_FASTER_THAN_RTT` | EMULATION | `tcp_connect_ns < 0.9·(rtt − jitter)·1e6` or `handshake_ns < 0.9·(rtt − jitter)·1e6`, only when `rtt − jitter > 0` (netem's provable RTT floor is `latency − jitter`; jitter == latency disables the check) | netem silently missing — both phases need ≥ 1 RTT |
| `MSS_MISMATCH` | EMULATION | SYN or SYN/ACK MSS option ≠ `mtu − 40` (1460) | MTU not 1500 on one end (65483 = loopback-like) |
| `MTU_OVERSIZE` | EMULATION | any `frame_len > mtu + 14` (1514) | TSO/GSO/GRO not disabled → packet boundaries are fake |
| `IP_FRAGMENTS` | EMULATION | any IPv4 fragment | PMTU/DF misconfiguration |
| `HRR` | EMULATION | HelloRetryRequest seen | kex negotiation mismatch, +1 RTT |
| `KEX_MISMATCH` | EMULATION | offered/selected named group ≠ configured | Rust config not applied |
| `CAP_EMPTY` | CAPTURE | zero in-flow frames | tcpdump started late / wrong iface / bad filter |
| `CAP_NO_SYN`, `CAP_NO_SYNACK` | CAPTURE | connection frames without SYN / SYN-ACK | capture started after connect |
| `CAP_KERNEL_DROPS` | CAPTURE | tcpdump summary `dropped by kernel > 0` | buffer too small / host overloaded |
| `CAP_TRUNCATED` | CAPTURE | `caplen < wire_len` or `truncated_tail` | snaplen too small / SIGKILL |
| `CAP_FOREIGN_FRAMES` | warn (does **not** clear `capture_ok`: foreign frames are excluded from every metric by the 4-tuple match; stored in `foreign_frames`/`capture_issues` for audit) | `foreign_frames > 0` | filter too loose / stale sockets |
| `TLS_PARSE_FAIL` | CAPTURE | first client record not a complete ClientHello, or record scan desynchronised | not TLS / corrupted stream |
| `TLS_STREAM_GAP` | CAPTURE | `gap_at` inside the handshake | capture stopped early / missing segment |
| `FLIGHT_MISMATCH` | CAPTURE (warn) | `server_flight_bytes_pcap ≠ server_flight_bytes` or `client_hello_bytes_pcap ≠ client_hello_bytes` | Rust counter definition drift |
| `NO_CLOSE` | info | neither FIN nor RST seen | capture stopped before close (fine if intentional) |
| `SYN_GAP_IMPLAUSIBLE` | info | `syn_to_synack_ns` not within 0.25–0.75·configured RTT at the post-qdisc tap (0.75–1.5 at a mirror tap) | tap point differs from `runs.capture_point` |

The profile-level checks (`RTT_OUT_OF_TOLERANCE`) belong to `SweepExecutor` before the profile's trials;
the per-trial ones run in `TrialRunner` right after parsing. Store `measured_rtt_ms` (median),
`measured_rtt_p95_ms` and the reply fraction per profile block.

---

## 5. Synthetic captures for unit tests (scapy 2.7.0, no root)

### 5.1 API facts (verified)

* Imports: `from scapy.layers.l2 import Ether`, `from scapy.layers.inet import IP, TCP`,
  `from scapy.packet import Raw`, `from scapy.utils import PcapWriter, wrpcap, EDecimal, rdpcap`.
  Importing these specific modules costs ~0.2 s; avoid `from scapy.all import *` in tests.
* `wrpcap(filename, pkts, **kw)` = `PcapWriter(filename, **kw).write(pkts)`. `PcapWriter(filename,
  linktype=None, gz=False, endianness='', append=False, sync=False, nano=False, snaplen=65535,
  bufsz=4096)`. `linktype=None` is inferred from the first packet's class (`Ether` → `DLT_EN10MB`); pass
  `linktype=1` explicitly to be tcpdump-identical.
* Per-packet time: `pkt.time`. A `float` is stored as float and **loses nanosecond precision**
  (`1758300000.123456789` → `…716` ns); assign `EDecimal("1758300000.123456789")` (scapy's Decimal
  subclass) for `nano=True` files. `write_packet` computes `sec=int(t)`,
  `usec=round((t-sec)*1e9 or 1e6)`.
* `TCP(flags="S")`, `"SA"`, `"A"`, `"PA"`, `"FA"`; `options=[("MSS", 1460), ("SAckOK", b""),
  ("Timestamp", (tsval, tsecr)), ("NOP", None), ("WScale", 7)]`; `IP(flags="DF")`. Checksums and lengths
  are computed on `bytes(pkt)`.
* Scapy-free alternative for very fast tests: `dpkt.pcap.Writer(fileobj, snaplen=1500, linktype=1,
  nano=False).writepkt(bytes, ts=float)`; dpkt also builds frames
  (`dpkt.ethernet.Ethernet(src, dst, type, data=dpkt.ip.IP(..., data=dpkt.tcp.TCP(...)))`) and fills
  checksums on `bytes()`.

### 5.2 `HandshakeFixture`

A frozen-ish dataclass with the knobs that matter and a `packets() -> list[Packet]` / `write(path,
nano=True)` pair. It models the **post-qdisc tap** by default (client frames stamped ½ RTT after the
logical send time) and can model a sender-side mirror (`tap="sender_mirror"`) so that the
`SYN_GAP_IMPLAUSIBLE` logic is testable.

```python
@dataclass
class HandshakeFixture:
    rtt_ms: float = 20.0
    mss: int = 1448
    client_ip: str = "10.0.0.1"; server_ip: str = "10.0.0.2"
    client_port: int = 40000;    server_port: int = 4433
    kex_group: int = 0x11EC                 # X25519MLKEM768
    client_share_len: int = 1216 + 32       # hybrid share + rustls' extra X25519 share
    server_ct_len: int = 1120
    client_hello_target: int | None = None  # pad the CH record to N bytes (e.g. 1900 -> 2 segments)
    encrypted_flight_len: int = 6000        # EE+Certificate+CertificateVerify+Finished ciphertext
    client_finished_len: int = 58
    hrr: bool = False
    scenario: str | None = None             # 'server_seg_dup' | 'syn_retx' | 'reorder' | 'ch_seg_dup'
    tap: str = "post_qdisc"                 # or 'sender_mirror'
    t0: Decimal = Decimal("1758300000.000000000")
    include_close: bool = True
```

Exchange produced (logical times, ε = 0.05 ms host processing):

1. `SYN` (MSS 1460, SACK, TS, WScale) at 0; `SYN/ACK` at ½RTT+ε; both stamped per the tap model.
2. ClientHello = one type-22 record (`0x0301`) built by `build_client_hello(groups=[kex, 0x001D],
   share_lens=[1216, 32], target_len=...)` — structurally valid (session_id, 3 suites, SNI,
   supported_versions, supported_groups, signature_algorithms, key_share, padding ext 21 to hit the
   target). Split into `mss`-sized segments, `PA` on the last, ACK piggybacked.
3. Server flight = ServerHello record (`build_server_hello(group, ct_len, hrr)`) + CCS record +
   `application_data` records of `encrypted_flight_len` (chunked at 16 384), segmented at `mss`; one client
   pure ACK per segment (quickack), interleaved.
4. Client second flight = CCS + one `application_data` record (Finished) in one segment; server ACK.
5. Optional close: client `close_notify` (app-data, 24 B) + FIN; server ACK, `close_notify`, FIN; client
   ACK.

Scenarios: `server_seg_dup` repeats server segment 2 at +220 ms (spurious RTO; expected `retx=1` in s2c);
`syn_retx` emits the SYN twice 1 s apart (`TCP_TIMEOUT_INIT`; expected `syn_retransmits=1`); `reorder`
swaps server segments 2 and 3 (expected `out_of_order=1`, `retx=0`); `ch_seg_dup` with
`client_hello_target=1900` duplicates the second CH segment (`retx=1` in c2s, `CH=1900`); `hrr=True`
returns an HRR ServerHello and a second ClientHello (`hello_retry_request=True`, `direction_changes=2`).

Prototype output for the clean case: 21 frames (11 c2s / 10 s2c), 3 + 6 data frames, `max=1514`,
`mss=1460`, `flights=[(c2s,1,1400),(s2c,5,7226),(c2s,2,93),(s2c,1,24)]`, `direction_changes=3`,
`CH=1400`, `flight=7226` aligned to `[(22,1210),(20,1),(23,6000)]`, offered
`[(X25519MLKEM768,1216),(X25519,32)]`, selected `X25519MLKEM768`, SYN→SYN/ACK 10.05 ms for RTT 20
(post-qdisc) vs 20.05 ms (mirror). `mldsa_depth3` (`encrypted_flight_len=15500`): 12-segment
16 726-byte flight — the case that exceeds IW10.

### 5.3 Test list for `tests/test_pcap_analysis.py`

* micro vs nano file → identical metrics, `ns_per_tick` 1000 vs 1; `timestamp_ns` exact
  (`1758300000010000000`).
* counts per direction, `max_packet_size == 1514`, `mss == 1460`, `direction_changes == 3`.
* each scenario's retransmit / ooo / syn-retx expectations; `is_retransmit` set on exactly the duplicated
  `PacketRecord`.
* TLS: CH bytes equal `len(record)`; flight bytes equal `len(sh)+6+len(enc_records)`; alignment true;
  HRR flag; key-share extraction; `KEX_MISMATCH` when the fixture's `kex_group` differs from the
  configured one.
* sanity: truncated file (`f.write(data[:-7])`) → `CAP_TRUNCATED`; frame with `Raw(b"x"*3000)` → `MTU_OVERSIZE`;
  SYN with `MSS 65483` → `MSS_MISMATCH`; a fixture whose first frame is dropped → `CAP_NO_SYN`; empty
  writer → `CAP_EMPTY`; foreign RST from `10.0.0.1:39999` → `foreign_frames == 1` and no metric change.
* `reassemble` unit tests with hand-built `(rel, bytes)` lists: duplicates, partial overlaps, gaps,
  mismatching duplicate.

---

## 6. Statistics, tidy CSV and figures

### 6.1 Statistics

```python
QUANTILES = {"p25": 25.0, "p50": 50.0, "p75": 75.0, "p95": 95.0, "p99": 99.0}

def summarize(values: np.ndarray) -> dict[str, float]:
    v = np.asarray(values, dtype=np.float64)
    if v.size == 0:
        return {k: math.nan for k in QUANTILES} | {"n": 0}
    q = np.percentile(v, list(QUANTILES.values()), method="linear")   # Hyndman & Fan type 7
    return dict(zip(QUANTILES, (float(x) for x in q))) | {"n": int(v.size)}
```

* `method="linear"` (numpy ≥ 1.22 keyword; the default, R's type 7): interpolates between order statistics,
  so p50 equals `np.median` exactly. State the method in the CSV header comment and the figure caption.
  With n = 90 after warm-up removal, p99 sits between the two largest observations — report it, but mark
  in the caption that p99 rests on ≤ 2 samples per cell; p95 is the defensible tail statistic at n = 90.
* Never emit means. If a dispersion for the median is wanted, add a percentile bootstrap
  (`np.random.default_rng(seed)`, 2000 resamples, 2.5/97.5 %) as `p50_ci_low/high` columns — optional.
* Input rows: `success = 1`, `is_warmup = 0`, `capture_ok = 1` for packet metrics (timing figures need
  only the first two), grouped by `(latency_ms, loss_pct, kex_group, cert_profile, chain_depth)`.
  Convert ns → ms as `float` at the query boundary.

### 6.2 Tidy CSV — one row per (figure, condition, kex, cert, chain_depth, metric, statistic)

```
figure,latency_ms,loss_pct,kex_group,cert_profile,chain_depth,metric,statistic,value,n
fig1_handshake_vs_latency,20,0.0,hybrid,ecdsa_p256,1,handshake_ms,p25,20.7741,90
fig1_handshake_vs_latency,20,0.0,hybrid,ecdsa_p256,1,handshake_ms,p50,21.0161,90
fig1_handshake_vs_latency,20,0.0,hybrid,ecdsa_p256,1,handshake_ms,p75,21.3018,90
```

`statistic ∈ {p25,p50,p75,p95,p99}` (and `count`/`fraction` for the histogram figure, `sum` never); `n` is
the number of trials behind the row; rows sorted by the key columns for byte-stable diffs; write with
`csv.DictWriter` and `f"{v:.6g}"`. The CSV contains **exactly** what the figure draws: fig1 uses p25/p50/p75
only, fig5 p50/p95/p99, fig3 p50 of `bytes_c2s + bytes_s2c` (and the two directions separately), fig4 the
per-integer histogram (`metric=data_packet_count_total`, `statistic=fraction`, `value` per bin column
`bin`).

### 6.3 Plot conventions (matplotlib 3.11, Agg)

Use the object API so there is no global pyplot state: `from matplotlib.figure import Figure;
fig = Figure(figsize=(6.4, 4.0), constrained_layout=True); ax = fig.subplots()`; `fig.savefig` renders with
Agg without calling `matplotlib.use`. Wrap in `matplotlib.rc_context({...})` per figure.

```python
KEX_STYLE = {"classical": ("#2a78d6", "o"), "hybrid": ("#eb6834", "s"), "pq_only": ("#1baf7a", "^")}
CERT_LINESTYLE = {"ecdsa_p256": "-", "mldsa44": "--"}
RC = {"svg.hashsalt": "pqbench", "font.size": 9, "axes.grid": True, "grid.color": "#e1e0d9",
      "grid.linewidth": 0.6, "axes.edgecolor": "#c3c2b7", "legend.frameon": False}

with matplotlib.rc_context(RC):
    fig = Figure(figsize=(6.4, 4.0), constrained_layout=True)
    ax = fig.subplots()
    for kex, (color, marker) in KEX_STYLE.items():          # fixed order, colour follows the entity
        med, p25, p75 = series[kex]                          # arrays over latency
        ax.errorbar(latency_ms, med, yerr=np.vstack([med - p25, p75 - med]),   # asymmetric distances
                    fmt=marker + CERT_LINESTYLE[cert], color=color, ms=5, lw=1.5, capsize=3, label=kex)
    ax.set_yscale("log")
    ax.set_xlabel("configured RTT (ms)")
    ax.set_ylabel("handshake time, median (ms); bars p25–p75")
    ax.legend()
    fig.savefig(out.with_suffix(".png"), dpi=300)
    fig.savefig(out.with_suffix(".svg"), metadata={"Date": None})   # reproducible SVG
```

* Colours: the three kex groups take the first three slots of a colour-blind-validated categorical set in
  fixed order (blue, orange, aqua above); the same hue for the same group in every figure, marker shape as
  the secondary encoding, cert profile as linestyle (solid ECDSA, dashed ML-DSA), chain depth as separate
  panels. Never recolour when a group is absent (`pq_only` unavailable → its slot stays empty).
* `yerr` shape `(2, N)`: row 0 = distance down to p25, row 1 = up to p75 (matplotlib's asymmetric form).
  Clamp negatives to 0 (cannot occur with quantiles of one sample, but guards NaN cells).
* Log y for figures 1, 2 and 5 (0.5 ms … 1 s span); linear x. Figure 2: x = loss %, one panel per RTT
  (or the 50 ms RTT only in the main figure, others in an appendix panel grid).
* Figure 3 (bytes on the wire): grouped bars, x = cert profile × chain depth, one bar per kex group, value
  = p50 of `bytes_c2s + bytes_s2c`; also a second panel with `frame_bytes` from pcap (Ethernet cost) —
  same colours; 2 px gap between bars, thin rounded tops optional, no borders.
* Figure 4 (packet count): x = integer `data_packet_count_c2s + data_packet_count_s2c` (also show the
  s2c-only variant), side-by-side discrete bars per kex group centred on integers
  (`bins = np.arange(lo - 0.5, hi + 1.5)`), height = fraction of trials; one panel per cert profile.
  Pure ACKs are excluded on purpose (their number depends on delayed-ACK heuristics, not on the protocol).
* Figure 5 (tail): small multiples by kex group, x = condition label `"{rtt}ms/{loss}%"` sorted by RTT then
  loss, for each condition a thin vertical segment p50→p99 with a filled dot at p50, dash at p95, hollow dot
  at p99; one legend for the three marks.
* Export: PNG at `dpi=300`, SVG with `metadata={"Date": None}` and `svg.hashsalt` fixed so identical data
  gives identical bytes; CSV beside both with the same stem.

---

## 7. Sweep duration estimate

### 7.1 Model

For each trial in cell `c = (kex, cert, chain_depth)` under profile `π = (rtt, jitter, p)`:

```
T_trial(c, π) = T_fixed + T_network(c, π) + T_loss(c, π)

T_network = rtt                       # TCP connect (SYN, SYN/ACK; ACK rides with the ClientHello)
          + rtt · (1 + extra_rtts(c)) # TLS 1.3 handshake: CH -> server flight -> Finished
          + rtt / 2                   # client sends close_notify+FIN and exits without waiting
          + T_crypto(c)               # ML-KEM ~0.1–0.3 ms, ML-DSA sign/verify ~1–3 ms; matters only at rtt = 0
extra_rtts(c) = max(0, ceil(server_flight_bytes(c) / (IW · MSS)) - 1),  IW = 10, MSS = 1448
              # a flight > 14 480 B does not fit the initial window: +1 RTT (the ML-DSA depth-3 case)

T_loss   = p · [ 2 · T_syn_rto + N_data(c) · T_rec(rtt) ]
T_syn_rto = 1.0 s                     # TCP_TIMEOUT_INIT: a lost SYN or SYN/ACK costs a full second
T_rec(rtt) = rtt + max(rtt/2, 0.200 s) # RTO of a fresh connection: srtt + rttvar, rttvar floored at
                                       # TCP_RTO_MIN = HZ/5 = 200 ms (CONFIG_HZ=250). TLP (tcp_early_retrans=3,
                                       # RACK on) recovers a tail loss in ~2·rtt + 200 ms; same order.
N_data(c) = payload-bearing segments both directions (classical/ECDSA ≈ 7, hybrid/ECDSA ≈ 9,
            hybrid/ML-DSA depth 3 ≈ 16); pure-ACK losses and double losses are ignored (cumulative ACKs).
p = loss_pct / 100 per packet: loss is configured per direction on each veth egress and every packet
    traverses exactly one netem instance, so the per-packet drop probability equals the configured value.

T_sweep = Σ_π [ T_netem + T_ping(π) ] + Σ_trials T_trial
T_netem  ≈ 0.5 s (a few tc calls);  T_ping(π) = n_ping · interval + rtt + 0.2 s  (20 · 0.1 s → 2.2 s + rtt)
```

Print the total and a range `[0.85·T, 1.5·T]` plus the four components; loss variance dominates the upper
end.

### 7.2 Implementation sketch for `SweepPlanner`

```python
IW_SEGMENTS, MSS, RTO_MIN_S, SYN_RTO_S = 10, 1448, 0.200, 1.0

@dataclass(frozen=True)
class CellProfile:              # per (kex_group, cert_profile, chain_depth)
    data_frames: int            # payload-bearing segments, both directions, loss-free
    server_flight_bytes: int
    crypto_s: float = 0.002

def trial_seconds(rtt_ms: float, loss_pct: float, cell: CellProfile, fixed_s: float) -> dict[str, float]:
    rtt, p = rtt_ms / 1000, loss_pct / 100
    extra_rtts = max(0, math.ceil(cell.server_flight_bytes / (IW_SEGMENTS * MSS)) - 1)
    t_net = rtt + rtt * (1 + extra_rtts) + rtt / 2 + cell.crypto_s
    t_rec = rtt + max(rtt / 2, RTO_MIN_S)
    t_loss = p * (2 * SYN_RTO_S + cell.data_frames * t_rec)
    return {"fixed": fixed_s, "network": t_net, "loss": t_loss}
```

With placeholder cells (`data_frames` 7/9/9 for ECDSA, 10/12/12 for ML-DSA; flights 2.2–7.7 KB) and
`T_fixed = 0.40 s`, the default 15 000-trial grid estimates to **fixed 1.67 h + network 0.78 h + loss
0.33 h + setup 0.02 h ≈ 2.8 h (range 2.4–4.2 h)**; the 30-trial smoke test ≈ 27 s.

### 7.3 Calibration from the smoke run

* Add `wall_clock_ns` to `trials` (TrialRunner: from server spawn to DB write). Then
  `T_fixed = median(wall_clock_ns − total_ns)` over loss-free smoke trials, and per cell
  `data_frames = median(data_packet_count_c2s + data_packet_count_s2c)`,
  `server_flight_bytes = median(server_flight_bytes)` — the pcap analysis feeds the planner directly.
* Persist as `<db>.calibration.json` (`{"fixed_s": …, "cells": {"hybrid|ecdsa_p256|1": {...}}, "source_run_id": N}`)
  and echo it into `runs.notes`. `pqbench sweep` prints which calibration it used, or "defaults
  (uncalibrated)".
* Print a rolling re-estimate every profile block from the observed mean trial wall time in the block.

---

## 8. Warm-up and ordering

**Decision:** shuffle first, then assign `repetition_index` per cell in execution order, then
`is_warmup = repetition_index < warmup_count`.

```python
plan = [Trial(profile, kex, cert, depth) for ... for _ in range(reps)]       # cross product × reps
rng = random.Random(seed)
by_profile = {pid: rng.sample(trials, len(trials)) for pid, trials in grouped(plan).items()}
profile_order = rng.sample(list(by_profile), len(by_profile))               # executor groups by profile
counters: dict[CellKey, int] = defaultdict(int)
for pid in profile_order:
    for t in by_profile[pid]:
        idx = counters[t.cell_key]; counters[t.cell_key] += 1
        yield replace(t, repetition_index=idx, is_warmup=idx < warmup_count)
```

Why this and not the alternatives:

* *Pre-shuffle index < warmup* marks 10 **random** trials per cell. With a fresh server/client/tcpdump
  process pair per trial, that discards 10 % of the data and removes no first-run effect at all.
* *First 10 executed per cell* is the only definition under which the discarded trials are the ones that
  actually ran first: the first executions of a cell inside a profile block carry the freshly applied netem
  qdisc, cold ARP/neighbour and route caches (the very first exchange after setup pays an ARP round trip
  inside `tcp_connect_ns`), cold page cache for that cert profile's files, and CPU frequency ramp. It also
  satisfies the spec text literally ("discard the first 10 trials of each configuration").
* Assigning the index after the shuffle costs nothing for resume: the plan is a pure function of
  `(sweep.yaml, seed)`; `--resume` regenerates it and skips `(run_id, profile_id, kex_group,
  cert_profile, chain_depth, repetition_index)` tuples already stored. Record `seed` in `runs`.
* **No separate global warm-up burst.** Sweep-level cold-start effects (binary and Python page cache,
  tcpdump/libpcap first load) affect the first handful of trials of the whole sweep; every one of those is
  necessarily the first or second execution of its cell and hence already `is_warmup`. The ping
  verification before each profile primes the neighbour cache, and `check-env`/smoke run precede the sweep.
  A burst would add untracked trials or a pseudo-profile for no additional protection. Trade-off accepted:
  if `warmup_count` is set below ~3 the guarantee weakens — validate `warmup_count >= 3` in the config.
* Keep warm-up trials in the DB (`is_warmup = 1`) and let `analysis/queries.py` exclude them; a
  before/after comparison of warm-up vs measured medians per cell is a cheap first-run-effect audit for the
  report.

---

## 9. Requests to the other designers (summary)

* **Schema:** add `direction_changes`, `data_packet_count_c2s/s2c`, `client_hello_bytes_pcap`,
  `server_flight_bytes_pcap`, `hello_retry_request`, `offered_groups` (TEXT), `selected_group` (TEXT),
  `syn_mss`, `capture_ok`, `capture_issues` (JSON text), `client_tcpi_total_retrans`,
  `server_tcpi_total_retrans`, `wall_clock_ns`, `pcap_path` to `trials`; `capture_point`,
  `timestamp_precision`, `tcpdump_version`, `loss_model = 'per_direction'`, `seed`, `warmup_count` to
  `runs`; `measured_rtt_ms` as the ping **median** plus `measured_rtt_p95_ms`.
* **Rust:** `send_tls13_tickets = 0`, `send_half_rtt_data = false`; `client_hello_bytes` = record incl.
  5-byte header; `server_flight_bytes` = bytes read before writing the client's second flight;
  `TCP_INFO` fields in `TrialResult` (both roles).
* **Netns:** `ethtool -K veth-{c,s} tso off gso off gro off` after MTU; consider static neighbour
  entries; expose configured RTT; optional clsact mirror as described in §1.3.
* **Capture:** invocation from §1.1; readiness by stderr line; SIGINT + parse the stop summary; store the
  summary counters.
* **Runner:** run all §4 checks; abort semantics as specified; measure `wall_clock_ns`.

Reference implementation: `docs/research/pcap_analysis_prototype.py` (tested; classes `PcapFrameReader`,
`FrameDecoder`, `ByteRangeSet`, `TcpFlowAnalyzer`, `reassemble`, `scan_records`, `parse_client_hello`,
`parse_server_hello`, `TlsRecordScanner`, `HandshakeFixture`).
