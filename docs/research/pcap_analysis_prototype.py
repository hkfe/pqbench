"""Tested prototype for docs/research/pcap-analysis.md (pcap parsing, TLS record scan, scapy fixtures). Run: OUT=/tmp/x .venv/bin/python docs/research/pcap_analysis_prototype.py

pqbench/capture.py is the authoritative, tested port. Review fixes mirrored here: SYN retransmits flag
is_retransmit; the fixture's flight ACKs are cumulative (stop at the first hole). NOT mirrored (see
capture.py / pcap-analysis.md §2.3): FIN riding on a data segment (saw_fin, FIN rule on rel + payload_len),
duplicate-ACK window equality, truncated-header classification, warn-tier CAP_FOREIGN_FRAMES.
"""
from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from decimal import Decimal
from typing import BinaryIO, Iterable, Iterator, Sequence

import dpkt

# --------------------------------------------------------------------------- reader

_PCAP_MAGICS = {  # magic read as little-endian u32 -> (struct endianness, ns per tick)
    0xA1B2C3D4: ("<", 1000),
    0xA1B23C4D: ("<", 1),
    0xD4C3B2A1: (">", 1000),
    0x4D3CB2A1: (">", 1),
}
_PCAPNG_MAGIC = 0x0A0D0D0A
DLT_EN10MB = 1
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276


class CaptureFormatError(ValueError):
    pass


@dataclass(frozen=True)
class RawFrame:
    index: int          # 0-based position in the capture file
    ts_ns: int          # absolute CLOCK_REALTIME nanoseconds (exact integer)
    wire_len: int       # length on the wire (pcap 'len')
    data: bytes         # captured bytes (len == caplen)


class PcapFrameReader:
    """Classic-pcap reader that keeps timestamps as exact integer ns (micro or nano files)."""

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
        self._pkt_hdr = struct.Struct(endian + "IIII")
        self._f = f
        self.truncated_tail = False  # set if the last record is cut (tcpdump SIGKILLed)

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


# --------------------------------------------------------------------------- decode

@dataclass(frozen=True)
class TcpFrame:
    index: int
    ts_ns: int
    frame_len: int      # wire length incl. 14-byte Ethernet header, no FCS on veth
    caplen: int
    src: str
    dst: str
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    payload: bytes
    ip_len: int
    ip_fragment: bool
    mss: int | None     # from TCP options (SYN/SYN-ACK only)

    @property
    def payload_len(self) -> int:
        return len(self.payload)

    @property
    def is_syn(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_SYN)

    @property
    def is_fin(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_FIN)

    @property
    def is_rst(self) -> bool:
        return bool(self.flags & dpkt.tcp.TH_RST)

    @property
    def is_pure_ack(self) -> bool:
        return self.payload_len == 0 and not (self.flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST))


@dataclass
class DecodeCounters:
    non_ipv4: int = 0
    non_tcp: int = 0
    ip_fragments: int = 0
    malformed: int = 0


class FrameDecoder:
    """Ethernet/IPv4/TCP decode with dpkt; returns None (and counts why) for anything else."""

    def __init__(self, linktype: int) -> None:
        self.linktype = linktype
        self.counters = DecodeCounters()

    def decode(self, raw: RawFrame) -> TcpFrame | None:
        try:
            if self.linktype == DLT_EN10MB:
                ip = dpkt.ethernet.Ethernet(raw.data).data
            elif self.linktype == DLT_LINUX_SLL:
                ip = dpkt.sll.SLL(raw.data).data
            elif self.linktype == DLT_LINUX_SLL2:
                ip = dpkt.sll2.SLL2(raw.data).data
            else:
                raise CaptureFormatError(f"unsupported link type {self.linktype}")
        except dpkt.UnpackError:
            self.counters.malformed += 1
            return None
        if not isinstance(ip, dpkt.ip.IP):
            self.counters.non_ipv4 += 1
            return None
        if ip.p != dpkt.ip.IP_PROTO_TCP:
            self.counters.non_tcp += 1
            return None
        fragment = bool(ip.mf) or ip.offset != 0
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
        return TcpFrame(
            index=raw.index, ts_ns=raw.ts_ns, frame_len=raw.wire_len, caplen=len(raw.data),
            src=socket.inet_ntop(socket.AF_INET, ip.src), dst=socket.inet_ntop(socket.AF_INET, ip.dst),
            sport=tcp.sport, dport=tcp.dport, seq=tcp.seq, ack=tcp.ack, flags=tcp.flags,
            payload=bytes(tcp.data), ip_len=ip.len, ip_fragment=fragment, mss=mss,
        )


# --------------------------------------------------------------------------- flow analysis

C2S = "c2s"
S2C = "s2c"


class ByteRangeSet:
    """Small interval set over relative TCP sequence space (a handshake has < 100 segments)."""

    def __init__(self) -> None:
        self._ranges: list[tuple[int, int]] = []  # sorted, non-overlapping [start, end)

    def add(self, start: int, end: int) -> tuple[int, int]:
        """Add [start, end). Returns (bytes_already_covered, bytes_new)."""
        covered = 0
        for s, e in self._ranges:
            lo, hi = max(s, start), min(e, end)
            if lo < hi:
                covered += hi - lo
        new = (end - start) - covered
        self._ranges.append((start, end))
        self._ranges.sort()
        merged: list[tuple[int, int]] = []
        for s, e in self._ranges:
            if merged and s <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        self._ranges = merged
        return covered, new

    @property
    def max_end(self) -> int:
        return self._ranges[-1][1] if self._ranges else 0


@dataclass
class PacketRecord:
    """One row of the `packets` table (plus a few analysis-only fields)."""
    sequence: int          # 0-based capture order within the trial (all in-flow frames)
    direction: str         # 'c2s' | 's2c'
    size_bytes: int        # Ethernet frame length on the wire
    timestamp_ns: int      # absolute epoch ns from the pcap header
    is_retransmit: bool
    payload_len: int
    tcp_flags: int
    rel_seq: int           # seq relative to that direction's ISN
    is_out_of_order: bool = False
    is_dup_ack: bool = False


@dataclass
class DirectionStats:
    frames: int = 0              # every in-flow frame in this direction (SYN, ACK, FIN, data, retransmits)
    data_frames: int = 0         # payload_len > 0 and not a retransmit
    retransmits: int = 0         # data-bearing frames overlapping bytes already seen
    syn_retransmits: int = 0
    fin_retransmits: int = 0
    dup_acks: int = 0
    out_of_order: int = 0
    frame_bytes: int = 0         # sum(frame_len) over all frames
    unique_payload_bytes: int = 0
    max_frame_len: int = 0
    isn: int | None = None
    mss: int | None = None


@dataclass(frozen=True)
class Flight:
    direction: str
    segments: int
    payload_bytes: int
    first_ts_ns: int
    last_ts_ns: int


@dataclass
class FlowSummary:
    client_port: int | None
    c2s: DirectionStats
    s2c: DirectionStats
    packets: list[PacketRecord]
    flights: list[Flight]
    foreign_frames: int
    saw_syn: bool
    saw_synack: bool
    saw_fin: bool
    saw_rst: bool
    first_ts_ns: int | None
    last_ts_ns: int | None
    syn_to_synack_ns: int | None
    c2s_segments: list[tuple[int, bytes]]   # (rel_seq, payload) for reassembly
    s2c_segments: list[tuple[int, bytes]]

    @property
    def direction_changes(self) -> int:
        return max(0, len(self.flights) - 1)

    @property
    def retransmit_count(self) -> int:
        return sum(d.retransmits + d.syn_retransmits + d.fin_retransmits for d in (self.c2s, self.s2c))

    @property
    def max_packet_size(self) -> int:
        return max(self.c2s.max_frame_len, self.s2c.max_frame_len)


class TcpFlowAnalyzer:
    """Classifies one trial's frames into a single TCP flow and derives the packet-level metrics."""

    def __init__(self, client_ip: str, server_ip: str, server_port: int) -> None:
        self.client_ip, self.server_ip, self.server_port = client_ip, server_ip, server_port

    def _find_client_port(self, frames: Sequence[TcpFrame]) -> tuple[int | None, bool]:
        for f in frames:  # prefer the SYN
            if f.is_syn and not (f.flags & dpkt.tcp.TH_ACK) and f.src == self.client_ip \
                    and f.dst == self.server_ip and f.dport == self.server_port:
                return f.sport, True
        for f in frames:  # capture started late: fall back to the first frame touching the server port
            if f.dst == self.server_ip and f.dport == self.server_port and f.src == self.client_ip:
                return f.sport, False
            if f.src == self.server_ip and f.sport == self.server_port and f.dst == self.client_ip:
                return f.dport, False
        return None, False

    def _direction(self, f: TcpFrame, client_port: int) -> str | None:
        if (f.src, f.sport, f.dst, f.dport) == (self.client_ip, client_port, self.server_ip, self.server_port):
            return C2S
        if (f.src, f.sport, f.dst, f.dport) == (self.server_ip, self.server_port, self.client_ip, client_port):
            return S2C
        return None

    def analyze(self, frames: Sequence[TcpFrame]) -> FlowSummary:
        client_port, saw_syn = self._find_client_port(frames)
        stats = {C2S: DirectionStats(), S2C: DirectionStats()}
        ranges = {C2S: ByteRangeSet(), S2C: ByteRangeSet()}
        last_ack: dict[str, int | None] = {C2S: None, S2C: None}
        fin_seen: dict[str, set[int]] = {C2S: set(), S2C: set()}
        segments: dict[str, list[tuple[int, bytes]]] = {C2S: [], S2C: []}
        packets: list[PacketRecord] = []
        data_dirs: list[tuple[str, int, int]] = []  # (direction, payload_len, ts) of non-retransmit data frames
        foreign = 0
        saw_synack = saw_fin = saw_rst = False
        syn_ts = synack_ts = None

        for f in frames:
            d = self._direction(f, client_port) if client_port is not None else None
            if d is None:
                foreign += 1
                continue
            st = stats[d]
            st.frames += 1
            st.frame_bytes += f.frame_len
            st.max_frame_len = max(st.max_frame_len, f.frame_len)
            if f.is_rst:
                saw_rst = True
            is_retx = ooo = dup = False
            if f.is_syn:
                if st.isn is None:
                    st.isn = f.seq
                    st.mss = f.mss
                    if d == C2S:
                        syn_ts = f.ts_ns
                    else:
                        saw_synack = True
                        synack_ts = f.ts_ns
                else:
                    st.syn_retransmits += 1
                    is_retx = True                        # every frame in retransmit_count is flagged
            if st.isn is None:  # no SYN seen in this direction: anchor on the first frame
                st.isn = (f.seq - 1) & 0xFFFFFFFF
            rel = (f.seq - st.isn) & 0xFFFFFFFF          # SYN occupies rel 0; first data byte is rel 1
            if f.payload_len:
                covered, new = ranges[d].add(rel, rel + f.payload_len)
                if covered:
                    is_retx = True                        # overlaps bytes already captured in this direction
                    st.retransmits += 1
                else:
                    if rel < ranges[d].max_end - f.payload_len:  # filled a hole below the high-water mark
                        ooo = True
                        st.out_of_order += 1
                    st.data_frames += 1
                    data_dirs.append((d, f.payload_len, f.ts_ns))
                st.unique_payload_bytes += new
                segments[d].append((rel, f.payload))
            elif f.is_fin:
                saw_fin = True
                if rel in fin_seen[d]:
                    st.fin_retransmits += 1
                    is_retx = True
                fin_seen[d].add(rel)
            elif f.is_pure_ack and (f.flags & dpkt.tcp.TH_ACK):
                if last_ack[d] is not None and f.ack == last_ack[d]:
                    dup = True
                    st.dup_acks += 1
            if f.flags & dpkt.tcp.TH_ACK:
                last_ack[d] = f.ack
            packets.append(PacketRecord(len(packets), d, f.frame_len, f.ts_ns, is_retx, f.payload_len,
                                        f.flags, rel, ooo, dup))

        flights: list[Flight] = []
        for d, n, ts in data_dirs:
            if flights and flights[-1].direction == d:
                prev = flights[-1]
                flights[-1] = Flight(d, prev.segments + 1, prev.payload_bytes + n, prev.first_ts_ns, ts)
            else:
                flights.append(Flight(d, 1, n, ts, ts))
        ts_all = [p.timestamp_ns for p in packets]
        return FlowSummary(
            client_port=client_port, c2s=stats[C2S], s2c=stats[S2C], packets=packets, flights=flights,
            foreign_frames=foreign, saw_syn=saw_syn, saw_synack=saw_synack, saw_fin=saw_fin, saw_rst=saw_rst,
            first_ts_ns=min(ts_all) if ts_all else None, last_ts_ns=max(ts_all) if ts_all else None,
            syn_to_synack_ns=(synack_ts - syn_ts) if (syn_ts is not None and synack_ts is not None) else None,
            c2s_segments=segments[C2S], s2c_segments=segments[S2C],
        )


# --------------------------------------------------------------------------- TLS records

TLS_CCS, TLS_ALERT, TLS_HANDSHAKE, TLS_APPDATA = 20, 21, 22, 23
HS_CLIENT_HELLO, HS_SERVER_HELLO = 1, 2
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
EXT_SUPPORTED_GROUPS, EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS = 10, 51, 43
NAMED_GROUPS = {0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1",
                0x0201: "MLKEM768", 0x0200: "MLKEM512", 0x0202: "MLKEM1024",
                0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
MAX_RECORD_BODY = 16384 + 256


@dataclass(frozen=True)
class TlsRecord:
    offset: int          # byte offset in the reassembled direction stream
    content_type: int
    legacy_version: int
    body_len: int
    complete: bool       # False if the stream ended inside this record
    handshake_type: int | None   # first byte of a plaintext handshake record

    @property
    def wire_len(self) -> int:
        return 5 + self.body_len


@dataclass
class ReassembledStream:
    data: bytes
    gap_at: int | None       # rel seq where contiguous data stops short of a later segment (lost & never retransmitted / truncated capture)
    mismatched_overlap: bool  # retransmitted bytes differed from the original (should never happen)


def reassemble(segments: Iterable[tuple[int, bytes]]) -> ReassembledStream:
    """Contiguous prefix from rel seq 1 (first byte after SYN), de-duplicated by seq range."""
    buf = bytearray()
    expected = 1
    gap_at = None
    mismatch = False
    for start, payload in sorted(segments, key=lambda s: s[0]):
        end = start + len(payload)
        if end <= expected:          # entirely old bytes (retransmit): verify they match
            off = start - 1
            if buf[off:off + len(payload)] != payload:
                mismatch = True
            continue
        if start > expected:         # hole: nothing after it is contiguous
            gap_at = expected
            break
        overlap = expected - start
        if overlap and buf[start - 1:expected - 1] != payload[:overlap]:
            mismatch = True
        buf += payload[overlap:]
        expected = end
    return ReassembledStream(bytes(buf), gap_at, mismatch)


def scan_records(stream: bytes) -> list[TlsRecord]:
    records: list[TlsRecord] = []
    off = 0
    while off + 5 <= len(stream):
        ctype, ver, blen = stream[off], struct.unpack(">H", stream[off + 1:off + 3])[0], \
            struct.unpack(">H", stream[off + 3:off + 5])[0]
        if ctype not in (TLS_CCS, TLS_ALERT, TLS_HANDSHAKE, TLS_APPDATA) or not (0x0300 <= ver <= 0x0304) \
                or blen > MAX_RECORD_BODY:
            break  # desynchronised: caller flags TLS_PARSE_FAIL
        complete = off + 5 + blen <= len(stream)
        hs_type = stream[off + 5] if (ctype == TLS_HANDSHAKE and blen >= 1 and complete) else None
        records.append(TlsRecord(off, ctype, ver, blen, complete, hs_type))
        off += 5 + blen
    return records


def _u16(b: bytes, i: int) -> int:
    return struct.unpack(">H", b[i:i + 2])[0]


def parse_client_hello(body: bytes) -> dict:
    """body = handshake message incl. 4-byte header. Returns supported_groups and key_share (group, len) lists."""
    assert body[0] == HS_CLIENT_HELLO
    i = 4 + 2 + 32                        # header, legacy_version, random
    i += 1 + body[i]                      # session_id
    i += 2 + _u16(body, i)                # cipher_suites
    i += 1 + body[i]                      # compression_methods
    ext_end = i + 2 + _u16(body, i)
    i += 2
    out: dict = {"supported_groups": [], "key_shares": [], "extensions": []}
    while i + 4 <= ext_end:
        et, el = _u16(body, i), _u16(body, i + 2)
        data = body[i + 4:i + 4 + el]
        out["extensions"].append(et)
        if et == EXT_SUPPORTED_GROUPS:
            n = _u16(data, 0)
            out["supported_groups"] = [_u16(data, 2 + k) for k in range(0, n, 2)]
        elif et == EXT_KEY_SHARE:
            n, j = _u16(data, 0), 2
            while j + 4 <= 2 + n:
                g, kl = _u16(data, j), _u16(data, j + 2)
                out["key_shares"].append((g, kl))
                j += 4 + kl
        i += 4 + el
    return out


def parse_server_hello(body: bytes) -> dict:
    assert body[0] == HS_SERVER_HELLO
    random_ = body[6:38]
    i = 38
    i += 1 + body[i]                      # session_id echo
    i += 2 + 1                            # cipher_suite, compression
    ext_end = i + 2 + _u16(body, i)
    i += 2
    out: dict = {"is_hrr": random_ == HRR_RANDOM, "selected_group": None, "key_exchange_len": None}
    while i + 4 <= ext_end:
        et, el = _u16(body, i), _u16(body, i + 2)
        data = body[i + 4:i + 4 + el]
        if et == EXT_KEY_SHARE:
            out["selected_group"] = _u16(data, 0)
            out["key_exchange_len"] = _u16(data, 2) if el >= 4 else None  # HRR carries only the group
        i += 4 + el
    return out


@dataclass
class TlsSummary:
    client_hello_bytes: int | None          # 5 + body length of the first client record
    server_flight_bytes: int | None         # unique server payload bytes before the client's next data segment
    server_flight_records: list[TlsRecord]
    server_flight_aligned: bool             # flight boundary falls on a record boundary
    client_records: list[TlsRecord]
    server_records: list[TlsRecord]
    ch_key_shares: list[tuple[int, int]]
    ch_supported_groups: list[int]
    sh_selected_group: int | None
    hello_retry_request: bool
    c2s_gap_at: int | None
    s2c_gap_at: int | None
    parse_errors: list[str]


class TlsRecordScanner:
    def summarize(self, flow: FlowSummary) -> TlsSummary:
        errors: list[str] = []
        c = reassemble(flow.c2s_segments)
        s = reassemble(flow.s2c_segments)
        if c.mismatched_overlap or s.mismatched_overlap:
            errors.append("retransmitted bytes differ from original")
        crec, srec = scan_records(c.data), scan_records(s.data)
        ch_bytes = None
        ch_info: dict = {"key_shares": [], "supported_groups": []}
        if crec and crec[0].content_type == TLS_HANDSHAKE and crec[0].handshake_type == HS_CLIENT_HELLO and crec[0].complete:
            ch_bytes = crec[0].wire_len
            try:
                ch_info = parse_client_hello(c.data[5:5 + crec[0].body_len])
            except (IndexError, struct.error):
                errors.append("ClientHello body parse failed")
        else:
            errors.append("first client record is not a complete ClientHello")
        sh_info: dict = {"is_hrr": False, "selected_group": None}
        if srec and srec[0].content_type == TLS_HANDSHAKE and srec[0].handshake_type == HS_SERVER_HELLO and srec[0].complete:
            try:
                sh_info = parse_server_hello(s.data[5:5 + srec[0].body_len])
            except (IndexError, struct.error):
                errors.append("ServerHello body parse failed")
        else:
            errors.append("first server record is not a complete ServerHello")
        # Server first flight = first run of server data frames (capture order) before the client's next data frame.
        flight_bytes = None
        flight_records: list[TlsRecord] = []
        aligned = False
        for fl in flow.flights:
            if fl.direction == S2C:
                flight_bytes = fl.payload_bytes
                break
        if flight_bytes is not None:
            flight_records = [r for r in srec if r.offset + r.wire_len <= flight_bytes]
            aligned = sum(r.wire_len for r in flight_records) == flight_bytes
            if s.gap_at is not None and s.gap_at <= flight_bytes:
                errors.append(f"server stream has a gap at rel seq {s.gap_at} inside the first flight")
        return TlsSummary(ch_bytes, flight_bytes, flight_records, aligned, crec, srec,
                          ch_info["key_shares"], ch_info["supported_groups"], sh_info["selected_group"],
                          sh_info["is_hrr"], c.gap_at, s.gap_at, errors)


# --------------------------------------------------------------------------- fixture (scapy)

def _tls_ext(etype: int, data: bytes) -> bytes:
    return struct.pack(">HH", etype, len(data)) + data


def build_client_hello(*, groups: Sequence[int], share_lens: Sequence[int], target_len: int | None = None) -> bytes:
    """A structurally valid TLS 1.3 ClientHello handshake message (header included)."""
    body = b"\x03\x03" + bytes(range(32)) + b"\x20" + bytes(32)           # legacy_version, random, session_id
    body += struct.pack(">H", 6) + b"\x13\x01\x13\x02\x13\x03"             # cipher_suites
    body += b"\x01\x00"                                                     # compression
    ks = b"".join(struct.pack(">HH", g, l) + bytes([g & 0xFF]) * l for g, l in zip(groups, share_lens))
    exts = _tls_ext(0, struct.pack(">HBH", 15, 0, 12) + b"pqbench.test") \
        + _tls_ext(EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04") \
        + _tls_ext(EXT_SUPPORTED_GROUPS, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups)) \
        + _tls_ext(13, struct.pack(">H", 6) + b"\x04\x03\x08\x04\x08\x07") \
        + _tls_ext(EXT_KEY_SHARE, struct.pack(">H", len(ks)) + ks)
    if target_len is not None:
        fixed = 4 + len(body) + 2 + len(exts) + 4 + 5   # + padding ext header + record header
        pad = max(0, target_len - fixed)
        exts += _tls_ext(21, bytes(pad))
    body += struct.pack(">H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def build_server_hello(*, group: int, ct_len: int, hrr: bool = False) -> bytes:
    body = b"\x03\x03" + (HRR_RANDOM if hrr else bytes(range(32, 64))) + b"\x20" + bytes(32) + b"\x13\x01\x00"
    ks = struct.pack(">H", group) if hrr else struct.pack(">HH", group, ct_len) + b"\xcc" * ct_len
    exts = _tls_ext(EXT_SUPPORTED_VERSIONS, b"\x03\x04") + _tls_ext(EXT_KEY_SHARE, ks)
    body += struct.pack(">H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def record(ctype: int, body: bytes, version: int = 0x0303) -> bytes:
    return struct.pack(">BHH", ctype, version, len(body)) + body


@dataclass
class HandshakeFixture:
    """Builds a realistic TLS 1.3 exchange as seen by a tap on veth-c AFTER the client's netem qdisc."""
    rtt_ms: float = 20.0
    mss: int = 1448
    client_ip: str = "10.0.0.1"
    server_ip: str = "10.0.0.2"
    client_port: int = 40000
    server_port: int = 4433
    kex_group: int = 0x11EC
    client_share_len: int = 1216 + 32     # X25519MLKEM768 client share (+ an extra X25519 share is common)
    server_ct_len: int = 1120
    client_hello_target: int | None = None  # pad CH record to this many bytes (None = natural size)
    encrypted_flight_len: int = 6000      # EE + Certificate + CertificateVerify + Finished ciphertext
    client_finished_len: int = 58
    hrr: bool = False
    scenario: str | None = None           # None | 'server_seg_dup' | 'syn_retx' | 'reorder' | 'ch_seg_dup'
    tap: str = "post_qdisc"               # 'post_qdisc' (spec topology) | 'sender_mirror'
    t0: Decimal = Decimal("1758300000.000000000")
    include_close: bool = True

    def _t(self, ms: float) -> Decimal:
        return self.t0 + (Decimal(repr(ms)) / 1000)

    def packets(self) -> list:
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether
        from scapy.packet import Raw
        from scapy.utils import EDecimal

        half = self.rtt_ms / 2
        eps = 0.05                         # host processing per hop, ms
        cdelay = half if self.tap == "post_qdisc" else 0.0   # client egress is seen after its own netem
        eth_c2s = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        eth_s2c = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
        ip_c2s = IP(src=self.client_ip, dst=self.server_ip, flags="DF")
        ip_s2c = IP(src=self.server_ip, dst=self.client_ip, flags="DF")
        cisn, sisn = 1_000_000, 2_000_000
        out: list = []
        opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]

        def emit(pkt, ms: float) -> None:
            pkt.time = EDecimal(self._t(ms))
            out.append(pkt)

        def c2s(flags: str, seq: int, ack: int, payload: bytes = b"", ms: float = 0.0, options=None):
            p = eth_c2s / ip_c2s / TCP(sport=self.client_port, dport=self.server_port, seq=seq, ack=ack,
                                        flags=flags, window=65535, options=options or [("NOP", None), ("NOP", None), ("Timestamp", (1, 1))])
            if payload:
                p = p / Raw(payload)
            emit(p, ms)

        def s2c(flags: str, seq: int, ack: int, payload: bytes = b"", ms: float = 0.0, options=None):
            p = eth_s2c / ip_s2c / TCP(sport=self.server_port, dport=self.client_port, seq=seq, ack=ack,
                                        flags=flags, window=65535, options=options or [("NOP", None), ("NOP", None), ("Timestamp", (1, 1))])
            if payload:
                p = p / Raw(payload)
            emit(p, ms)

        def segments(data: bytes) -> list[bytes]:
            return [data[i:i + self.mss] for i in range(0, len(data), self.mss)]

        # --- TCP handshake. Client sends SYN at logical time 0.
        t_syn = 0.0
        if self.scenario == "syn_retx":       # first SYN's SYN/ACK was lost: SYN seen twice, 1 s apart (TCP_TIMEOUT_INIT)
            c2s("S", cisn, 0, ms=t_syn + cdelay, options=opts)
            t_syn = 1000.0
        c2s("S", cisn, 0, ms=t_syn + cdelay, options=opts)
        t_synack = t_syn + half + eps                      # server sends; seen at tap after server netem
        s2c("SA", sisn, cisn + 1, ms=t_synack + half, options=opts)
        t_client_has_synack = t_synack + half
        # --- ClientHello (first flight), piggybacks the handshake ACK.
        ch = record(TLS_HANDSHAKE, build_client_hello(groups=[self.kex_group, 0x001D],
                                                        share_lens=[self.client_share_len - 32, 32],
                                                        target_len=self.client_hello_target), version=0x0301)
        cseq = cisn + 1
        t = t_client_has_synack + eps
        ch_segs = segments(ch)
        for i, seg in enumerate(ch_segs):
            flags = "PA" if i == len(ch_segs) - 1 else "A"
            c2s(flags, cseq, sisn + 1, seg, ms=t + cdelay + i * 0.01)
            if self.scenario == "ch_seg_dup" and i == 1:  # ACK for 2nd segment lost -> RTO retransmit
                c2s(flags, cseq, sisn + 1, seg, ms=t + cdelay + 210.0)
            cseq += len(seg)
        t_server_has_ch = t + half + eps
        # --- Server first flight: SH (plaintext) [+ CCS] + encrypted records.
        sh = record(TLS_HANDSHAKE, build_server_hello(group=self.kex_group, ct_len=self.server_ct_len, hrr=self.hrr))
        if self.hrr:
            flight = sh
        else:
            enc = b"\xaa" * self.encrypted_flight_len
            enc_records = b"".join(record(TLS_APPDATA, enc[i:i + 16384]) for i in range(0, len(enc), 16384))
            flight = sh + record(TLS_CCS, b"\x01") + enc_records
        sseq = sisn + 1
        segs = segments(flight)
        arrival = []
        order = list(range(len(segs)))
        if self.scenario == "reorder" and len(segs) >= 3:
            order[1], order[2] = order[2], order[1]           # jitter reorders two segments at the tap
        for k, i in enumerate(order):
            seg = segs[i]
            seg_seq = sseq + sum(len(x) for x in segs[:i])
            flags = "PA" if i == len(segs) - 1 else "A"
            ts = t_server_has_ch + half + k * 0.02
            s2c(flags, seg_seq, cseq, seg, ms=ts)
            arrival.append(ts)
            # quickack: one cumulative ACK per segment, acknowledging the contiguous prefix received so far
            # (a real receiver's ACK stops at the first hole: in the reorder scenario the ACK after the early
            # segment repeats the previous ACK number -- that is the duplicate ACK)
            received = set(order[:k + 1])
            n = 0
            while n in received:
                n += 1
            c2s("A", cseq, sseq + sum(len(x) for x in segs[:n]), ms=ts + eps + cdelay)
        if self.scenario == "server_seg_dup" and len(segs) >= 2:
            s2c("A", sseq + len(segs[0]), cseq, segs[1], ms=arrival[-1] + 220.0)   # spurious RTO retransmit of segment 2
        sseq_end = sseq + len(flight)
        t_client_has_flight = arrival[-1]
        if self.hrr:
            # Client answers HRR with a second ClientHello, then the real flight follows (not modelled further).
            ch2 = record(TLS_HANDSHAKE, build_client_hello(groups=[self.kex_group], share_lens=[self.client_share_len]), version=0x0303)
            for i, seg in enumerate(segments(ch2)):
                c2s("PA" if i == len(segments(ch2)) - 1 else "A", cseq, sseq_end, seg, ms=t_client_has_flight + eps + cdelay + i * 0.01)
                cseq += len(seg)
            return out
        # --- Client second flight: CCS + Finished (encrypted), 1 segment.
        fin_flight = record(TLS_CCS, b"\x01") + record(TLS_APPDATA, b"\xbb" * self.client_finished_len)
        t = t_client_has_flight + eps
        c2s("PA", cseq, sseq_end, fin_flight, ms=t + cdelay)
        cseq += len(fin_flight)
        t_server_has_fin = t + half + eps
        s2c("A", sseq_end, cseq, ms=t_server_has_fin + half)
        if self.include_close:
            # Client: close_notify alert (encrypted) + FIN; server ACKs, sends its own close_notify + FIN; client ACKs.
            cn = record(TLS_APPDATA, b"\xcc" * 19)
            c2s("PA", cseq, sseq_end, cn, ms=t + 0.1 + cdelay)
            cseq += len(cn)
            c2s("FA", cseq, sseq_end, ms=t + 0.12 + cdelay)
            t_srv = t + 0.12 + half + eps
            s2c("A", sseq_end, cseq + 1, ms=t_srv + half)
            s2c("PA", sseq_end, cseq + 1, cn, ms=t_srv + 0.05 + half)
            s2c("FA", sseq_end + len(cn), cseq + 1, ms=t_srv + 0.06 + half)
            c2s("A", cseq + 1, sseq_end + len(cn) + 1, ms=t_srv + 0.06 + half + eps + cdelay)
        return out

    def write(self, path: str, nano: bool = True) -> str:
        from scapy.utils import PcapWriter
        w = PcapWriter(path, linktype=DLT_EN10MB, nano=nano)   # linktype explicit: DLT_EN10MB like tcpdump on veth
        try:
            w.write(self.packets())
        finally:
            w.close()
        return path


# --------------------------------------------------------------------------- driver

def analyze_file(path: str, client_ip="10.0.0.1", server_ip="10.0.0.2", server_port=4433):
    with open(path, "rb") as f:
        reader = PcapFrameReader(f)
        decoder = FrameDecoder(reader.linktype)
        frames = [tf for raw in reader if (tf := decoder.decode(raw)) is not None]
        truncated = reader.truncated_tail
    flow = TcpFlowAnalyzer(client_ip, server_ip, server_port).analyze(frames)
    tls = TlsRecordScanner().summarize(flow)
    return reader, decoder, frames, flow, tls, truncated


if __name__ == "__main__":
    import sys
    d = os.environ.get("OUT", ".")
    cases = {
        "clean": HandshakeFixture(),
        "clean_micro": HandshakeFixture(),
        "server_seg_dup": HandshakeFixture(scenario="server_seg_dup"),
        "syn_retx": HandshakeFixture(scenario="syn_retx"),
        "reorder": HandshakeFixture(scenario="reorder"),
        "ch_seg_dup": HandshakeFixture(scenario="ch_seg_dup", client_hello_target=1900),
        "hrr": HandshakeFixture(hrr=True, include_close=False),
        "mirror_tap": HandshakeFixture(tap="sender_mirror"),
        "mldsa_depth3": HandshakeFixture(encrypted_flight_len=15500),
    }
    for name, fx in cases.items():
        path = fx.write(f"{d}/{name}.pcap", nano=(name != "clean_micro"))
        reader, decoder, frames, flow, tls, truncated = analyze_file(path)
        print(f"== {name}: linktype={reader.linktype} ns/tick={reader.ns_per_tick} frames={len(frames)} "
              f"decode={decoder.counters} truncated={truncated}")
        print(f"   c2s frames={flow.c2s.frames} data={flow.c2s.data_frames} retx={flow.c2s.retransmits} syn_retx={flow.c2s.syn_retransmits} "
              f"dupack={flow.c2s.dup_acks} ooo={flow.c2s.out_of_order} bytes={flow.c2s.unique_payload_bytes} max={flow.c2s.max_frame_len} mss={flow.c2s.mss}")
        print(f"   s2c frames={flow.s2c.frames} data={flow.s2c.data_frames} retx={flow.s2c.retransmits} syn_retx={flow.s2c.syn_retransmits} "
              f"dupack={flow.s2c.dup_acks} ooo={flow.s2c.out_of_order} bytes={flow.s2c.unique_payload_bytes} max={flow.s2c.max_frame_len} mss={flow.s2c.mss}")
        print(f"   retransmit_count={flow.retransmit_count} direction_changes={flow.direction_changes} max_packet={flow.max_packet_size} "
              f"flights={[(f.direction, f.segments, f.payload_bytes) for f in flow.flights]} foreign={flow.foreign_frames} "
              f"syn={flow.saw_syn} synack={flow.saw_synack} fin={flow.saw_fin} syn->synack={flow.syn_to_synack_ns/1e6 if flow.syn_to_synack_ns else None} ms "
              f"span={(flow.last_ts_ns-flow.first_ts_ns)/1e6:.3f} ms first_ts={flow.first_ts_ns}")
        print(f"   TLS: CH={tls.client_hello_bytes} flight={tls.server_flight_bytes} aligned={tls.server_flight_aligned} "
              f"flight_records={[(r.content_type, r.body_len) for r in tls.server_flight_records]} hrr={tls.hello_retry_request} "
              f"ch_shares={[(NAMED_GROUPS.get(g,g), l) for g,l in tls.ch_key_shares]} sh_group={NAMED_GROUPS.get(tls.sh_selected_group, tls.sh_selected_group)} "
              f"gaps=({tls.c2s_gap_at},{tls.s2c_gap_at}) errors={tls.parse_errors}")
        retx_pk = [(p.sequence, p.direction, p.rel_seq, p.payload_len) for p in flow.packets if p.is_retransmit]
        if retx_pk:
            print(f"   retransmit packets: {retx_pk}")
