"""Per-connection metrics from one realnet pcap (Ethernet or Linux cooked, IPv4/TCP). Pure stdlib.

All times are seconds, relative to the client's first SYN. "rel" sequence numbers are relative to the
sender's ISN + 1. See docs/swarm/REALNET-PREREG.md for the definitions used in the report.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field, asdict
from pathlib import Path

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
GROUPS = {0x001d: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001e: "x448",
          0x11ec: "X25519MLKEM768", 0x11eb: "SecP256r1MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
          0x6399: "X25519Kyber768Draft00", 0x0201: "MLKEM768"}


@dataclass
class Pkt:
    t: float
    out: bool
    flags: int
    seq: int
    ack: int
    payload: bytes
    opts: bytes
    ttl: int
    win: int


@dataclass
class ConnMetrics:
    ok: bool = False
    reason: str = ""
    n_pkts: int = 0
    syn_retx: int = 0
    rtt_ms: float | None = None
    srv_ttl: int | None = None
    srv_mss: int | None = None
    srv_sack: bool | None = None
    srv_ts: bool | None = None
    srv_wscale: int | None = None
    ch_len: int | None = None            # ClientHello TLS record length incl. 5-byte header
    seg1_len: int | None = None
    ch_segments: int | None = None       # data segments the first ClientHello transmission used
    t_seg1_ms: float | None = None       # client's first data segment sent (from SYN)
    tail_first_seen_ms: float | None = None  # first transmission of the tail seen in the pcap
    tail_tx_count: int = 0               # transmissions of the tail seen in the pcap
    partial_ack: bool = False            # a server pure ACK acknowledging exactly the head
    partial_ack_ms: float | None = None  # its arrival minus t_seg1
    partial_ack_n: int = 0               # number of such ACKs (dup ACKs of the head)
    partial_ack_sack: bool = False       # did any of them carry a SACK block
    full_ack_ms: float | None = None     # first server ACK covering the whole ClientHello, minus t_seg1
    sh_ms: float | None = None           # first server data (ServerHello / HRR) arrival minus t_seg1
    tls_kind: str | None = None          # ServerHello / HRR / alert / other
    tls_version: str | None = None
    group: str | None = None
    hrr_group: str | None = None
    second_sh_ms: float | None = None    # after an HRR: the real ServerHello, minus t_seg1
    client_retx_segs: int = 0            # client data retransmissions (any)
    server_retx_segs: int = 0
    timeline: list = field(default_factory=list)

    def row(self) -> dict:
        d = asdict(self)
        d.pop("timeline")
        return d


def _read_pcap(path: Path):
    data = path.read_bytes()
    if len(data) < 24:
        return None, []
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (0xa1b2c3d4, 0xa1b23c4d):
        endian = "<"
    else:
        endian = ">"
    nsec = magic in (0xa1b23c4d, 0x4d3cb2a1)
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off, recs = 24, []
    while off + 16 <= len(data):
        ts, tf, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        recs.append((ts + tf / (1e9 if nsec else 1e6), data[off:off + incl]))
        off += incl
    return linktype, recs


def _parse(linktype: int, frame: bytes):
    if linktype == 1:
        if len(frame) < 14 or frame[12:14] != b"\x08\x00":
            return None
        ip = frame[14:]
    elif linktype == 113:
        if len(frame) < 16 or frame[14:16] != b"\x08\x00":
            return None
        ip = frame[16:]
    elif linktype == 276:
        if len(frame) < 20 or frame[0:2] != b"\x08\x00":
            return None
        ip = frame[20:]
    elif linktype in (101, 12):
        ip = frame
    else:
        return None
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    ihl = (ip[0] & 15) * 4
    tot = struct.unpack("!H", ip[2:4])[0]
    ttl = ip[8]
    src, dst = ip[12:16], ip[16:20]
    tcp = ip[ihl:tot]
    if len(tcp) < 20:
        return None
    sport, dport, seq, ack = struct.unpack("!HHII", tcp[:12])
    doff = (tcp[12] >> 4) * 4
    flags = tcp[13]
    win = struct.unpack("!H", tcp[14:16])[0]
    return src, dst, sport, dport, seq, ack, flags, tcp[20:doff], tcp[doff:], ttl, win


def _opts(opts: bytes) -> dict:
    res, i = {}, 0
    while i < len(opts):
        k = opts[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        if ln < 2:
            break
        res.setdefault(k, []).append(opts[i + 2:i + ln])
        i += ln
    return res


def _tls_first(stream: bytes) -> dict:
    """Classify the first TLS record(s) the server sent."""
    out: dict = {"kind": "other"}
    if len(stream) < 5:
        return out
    ctype = stream[0]
    if ctype == 0x15:
        out["kind"] = "alert"
        return out
    if ctype != 0x16 or len(stream) < 9 or stream[5] != 2:
        return out
    body = stream[9:]
    if len(body) < 38:
        out["kind"] = "ServerHello?"
        return out
    legacy_ver = body[0:2]
    random_ = body[2:34]
    sid_len = body[34]
    p = 35 + sid_len + 2 + 1  # session id, cipher suite, compression
    is_hrr = random_ == HRR_RANDOM
    out["kind"] = "HRR" if is_hrr else "ServerHello"
    version = {b"\x03\x03": "TLS1.2", b"\x03\x01": "TLS1.0", b"\x03\x02": "TLS1.1"}.get(legacy_ver, legacy_ver.hex())
    group = None
    if p + 2 <= len(body):
        ext_len = struct.unpack("!H", body[p:p + 2])[0]
        q, end = p + 2, min(len(body), p + 2 + ext_len)
        while q + 4 <= end:
            et, el = struct.unpack("!HH", body[q:q + 4])
            ev = body[q + 4:q + 4 + el]
            if et == 43 and len(ev) >= 2:
                version = {b"\x03\x04": "TLS1.3"}.get(ev[:2], ev[:2].hex())
            if et == 51 and len(ev) >= 2:
                group = struct.unpack("!H", ev[:2])[0]
            q += 4 + el
    out["version"] = version
    if group is not None:
        out["group"] = GROUPS.get(group, f"0x{group:04x}")
    return out


def analyse(path: Path, client_port: int) -> ConnMetrics:
    m = ConnMetrics()
    linktype, recs = _read_pcap(path)
    if not recs:
        m.reason = "empty_pcap"
        return m
    pkts: list[Pkt] = []
    for ts, frame in recs:
        p = _parse(linktype, frame)
        if not p:
            continue
        src, dst, sport, dport, seq, ack, flags, opts, payload, ttl, win = p
        if sport == client_port:
            out = True
        elif dport == client_port:
            out = False
        else:
            continue
        pkts.append(Pkt(ts, out, flags, seq, ack, payload, opts, ttl, win))
    m.n_pkts = len(pkts)
    syns = [p for p in pkts if p.out and p.flags & 0x02 and not p.flags & 0x10]
    if not syns:
        m.reason = "no_syn"
        return m
    t0 = syns[0].t
    cisn = syns[0].seq
    m.syn_retx = len(syns) - 1
    synacks = [p for p in pkts if not p.out and p.flags & 0x12 == 0x12]
    if not synacks:
        m.reason = "no_synack"
        return m
    sa = synacks[0]
    sisn = sa.seq
    m.rtt_ms = (sa.t - syns[-1].t) * 1e3
    m.srv_ttl = sa.ttl
    o = _opts(sa.opts)
    m.srv_mss = struct.unpack("!H", o[2][0])[0] if 2 in o and len(o[2][0]) == 2 else None
    m.srv_sack = 4 in o
    m.srv_ts = 8 in o
    m.srv_wscale = o[3][0][0] if 3 in o and o[3][0] else None

    def crel(s: int) -> int:
        return (s - cisn - 1) & 0xffffffff

    def srel(s: int) -> int:
        return (s - sisn - 1) & 0xffffffff

    cdata = [p for p in pkts if p.out and p.payload]
    head = next((p for p in cdata if crel(p.seq) == 0), None)
    if not head:
        m.reason = "no_client_data"
        return m
    if len(head.payload) >= 5 and head.payload[0] == 0x16:
        m.ch_len = 5 + struct.unpack("!H", head.payload[3:5])[0]
    m.seg1_len = len(head.payload)
    t1 = head.t
    m.t_seg1_ms = (t1 - t0) * 1e3

    def rel_ms(t: float) -> float:
        return (t - t1) * 1e3

    ch_end = m.ch_len if m.ch_len else m.seg1_len
    seen: dict[int, int] = {}
    for p in cdata:
        r = crel(p.seq)
        if r >= 0x80000000:
            continue
        seen[r] = seen.get(r, 0) + 1
    m.client_retx_segs = sum(c - 1 for c in seen.values())
    # segments of the first ClientHello transmission: distinct starting offsets inside the record
    starts = sorted(r for r in seen if r < ch_end)
    m.ch_segments = len(starts)
    tails = [p for p in cdata if 0 < crel(p.seq) < ch_end <= crel(p.seq) + len(p.payload)]
    m.tail_tx_count = len(tails)
    if tails:
        m.tail_first_seen_ms = rel_ms(tails[0].t)

    sin = [p for p in pkts if not p.out and not (p.flags & 0x02)]
    for p in sin:
        if not p.flags & 0x10:
            continue
        a = crel(p.ack)
        if not p.payload and a == m.seg1_len and m.seg1_len < ch_end and p.t >= t1:
            m.partial_ack_n += 1
            if not m.partial_ack:
                m.partial_ack = True
                m.partial_ack_ms = rel_ms(p.t)
            if 5 in _opts(p.opts):
                m.partial_ack_sack = True
        if m.full_ack_ms is None and a >= ch_end and a < 0x80000000:
            m.full_ack_ms = rel_ms(p.t)
    sdata = [p for p in sin if p.payload]
    sseen: dict[int, int] = {}
    for p in sdata:
        sseen[srel(p.seq)] = sseen.get(srel(p.seq), 0) + 1
    m.server_retx_segs = sum(c - 1 for c in sseen.values())
    first = next((p for p in sdata if srel(p.seq) == 0), None)
    if first:
        m.sh_ms = rel_ms(first.t)
        # reassemble the first ~4 KB of the server stream for the ServerHello fields
        buf = bytearray()
        for p in sorted(sdata, key=lambda q: srel(q.seq)):
            r = srel(p.seq)
            if r <= len(buf) < r + len(p.payload):
                buf += p.payload[len(buf) - r:]
            if len(buf) > 4096:
                break
        tls = _tls_first(bytes(buf))
        m.tls_kind = tls.get("kind")
        m.tls_version = tls.get("version")
        if m.tls_kind == "HRR":
            m.hrr_group = tls.get("group")
            # the second ServerHello follows the client's second ClientHello
            sh2 = [p for p in sdata if srel(p.seq) > 0 and p.payload[:1] == b"\x16" and len(p.payload) > 5
                   and p.payload[5:6] == b"\x02"]
            if sh2:
                m.second_sh_ms = rel_ms(sh2[0].t)
                t2 = _tls_first(sh2[0].payload)
                m.group = t2.get("group")
                m.tls_version = t2.get("version", m.tls_version)
        else:
            m.group = tls.get("group")
    for p in pkts:
        fl = "".join(c for c, b in zip("FSRPAU", (1, 2, 4, 8, 16, 32)) if p.flags & b)
        if p.out:
            desc = f"C>S {fl} seq={crel(p.seq) if not p.flags & 2 else 'ISN'} len={len(p.payload)}"
        else:
            sack = " SACK" if 5 in _opts(p.opts) else ""
            desc = f"S>C {fl} ack={crel(p.ack) if p.flags & 0x10 else '-'} len={len(p.payload)}{sack}"
        m.timeline.append((round((p.t - t0) * 1e3, 2), desc))
    if m.sh_ms is None:
        m.reason = "no_server_data"
        return m
    m.ok = True
    return m
