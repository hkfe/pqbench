"""Synthetic TLS 1.3 handshake captures for unit tests (scapy, no root).

:class:`HandshakeFixture` is the tested port of the prototype in
``docs/research/pcap_analysis_prototype.py`` (pcap-analysis.md §5.2). It models
the exchange as seen by a tcpdump tap on ``veth-c`` *after* the client's netem
qdisc (client frames stamped ½ RTT after their logical send time) and offers
the scenarios the analyzer tests need: duplicated server segment, SYN
retransmit, reordering, duplicated ClientHello segment, HelloRetryRequest, a
GSO super-segment (offloads left on), a wrong MSS, a missing SYN, a foreign RST
and stray ARP/ICMP frames.

Only ``scapy.layers.l2``, ``scapy.layers.inet``, ``scapy.packet`` and
``scapy.utils`` are imported (``scapy.all`` costs seconds).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Sequence

from scapy.layers.inet import ICMP, IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import EDecimal, PcapWriter

DLT_EN10MB = 1
TLS_CCS, TLS_ALERT, TLS_HANDSHAKE, TLS_APPDATA = 20, 21, 22, 23
HS_CLIENT_HELLO, HS_SERVER_HELLO = 1, 2
EXT_SUPPORTED_GROUPS, EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS = 10, 51, 43
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
X25519, MLKEM768, X25519MLKEM768 = 0x001D, 0x0201, 0x11EC

CLIENT_MAC = "02:50:51:00:00:01"
SERVER_MAC = "02:50:51:00:00:02"


def tls_ext(etype: int, data: bytes) -> bytes:
    """Encode one TLS extension (type, length, data)."""
    return struct.pack(">HH", etype, len(data)) + data


def build_client_hello(*, groups: Sequence[int], share_lens: Sequence[int], target_len: int | None = None) -> bytes:
    """A structurally valid TLS 1.3 ClientHello handshake message (4-byte header included).

    ``target_len`` pads the *record* (header included) to exactly that many
    bytes with a padding extension (type 21), e.g. 1900 to force two segments.
    """
    body = b"\x03\x03" + bytes(range(32)) + b"\x20" + bytes(32)  # legacy_version, random, session_id
    body += struct.pack(">H", 6) + b"\x13\x01\x13\x02\x13\x03"  # cipher_suites
    body += b"\x01\x00"  # compression
    ks = b"".join(struct.pack(">HH", g, n) + bytes([g & 0xFF]) * n for g, n in zip(groups, share_lens, strict=True))
    exts = (
        tls_ext(0, struct.pack(">HBH", 15, 0, 12) + b"pqbench.test")
        + tls_ext(EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04")
        + tls_ext(EXT_SUPPORTED_GROUPS, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups))
        + tls_ext(13, struct.pack(">H", 6) + b"\x04\x03\x08\x04\x08\x07")
        + tls_ext(EXT_KEY_SHARE, struct.pack(">H", len(ks)) + ks)
    )
    if target_len is not None:
        fixed = 4 + len(body) + 2 + len(exts) + 4 + 5  # + padding ext header + record header
        pad = max(0, target_len - fixed)
        exts += tls_ext(21, bytes(pad))
    body += struct.pack(">H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def build_server_hello(*, group: int, ct_len: int, hrr: bool = False) -> bytes:
    """A TLS 1.3 ServerHello (or HelloRetryRequest when ``hrr``) handshake message."""
    body = b"\x03\x03" + (HRR_RANDOM if hrr else bytes(range(32, 64))) + b"\x20" + bytes(32) + b"\x13\x01\x00"
    ks = struct.pack(">H", group) if hrr else struct.pack(">HH", group, ct_len) + b"\xcc" * ct_len
    exts = tls_ext(EXT_SUPPORTED_VERSIONS, b"\x03\x04") + tls_ext(EXT_KEY_SHARE, ks)
    body += struct.pack(">H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def tls_record(ctype: int, body: bytes, version: int = 0x0303) -> bytes:
    """Wrap ``body`` in a TLS record header."""
    return struct.pack(">BHH", ctype, version, len(body)) + body


@dataclass(frozen=True)
class HandshakeFixture:
    """Builds a realistic TLS 1.3 exchange as seen by a tap on veth-c AFTER the client's netem qdisc.

    Exchange: SYN / SYN-ACK; ClientHello (one record, ``mss``-sized segments);
    server flight = ServerHello + CCS + application_data records of
    ``encrypted_flight_len`` bytes, one client pure ACK per segment; client CCS +
    Finished; server ACK; optional close (client close_notify + FIN, server ACK
    + close_notify + FIN, client ACK).

    Scenarios: ``server_seg_dup`` (spurious RTO retransmit of server segment 2,
    +220 ms), ``syn_retx`` (SYN twice, 1 s apart), ``reorder`` (server segments 2
    and 3 swapped), ``ch_seg_dup`` (second ClientHello segment duplicated; use
    ``client_hello_target=1900``). Knobs: ``hrr`` (HelloRetryRequest and a second
    ClientHello, nothing further), ``server_gso`` (whole server flight in one
    oversized frame), ``syn_mss``/``synack_mss``, ``drop_syn`` (capture started
    late), ``foreign_rst`` (RST from another client socket), ``arp_frames`` /
    ``icmp_frames`` (stray frames the BPF filter lets through),
    ``fin_on_data`` (the close_notify segments carry the FIN, flags FPA, and no
    standalone FIN frames are sent), ``tap="sender_mirror"`` (frames stamped at
    logical send time).

    Loss knobs (netem drops, so the dropped original NEVER reaches the post-qdisc tap and only its
    repair is captured): ``ch_drop`` / ``server_drop`` are 0-based segment indices of the ClientHello
    / server first flight dropped on the first pass.  A dropped segment with a delivered segment
    after it is repaired by SACK/RACK ~1.25 RTT after its original; a dropped tail (no delivered
    segment after it) waits for the timer: ``tail_recovery="rto"`` (RTT + 220 ms, the RTO re-armed
    at the first ACK) or ``"tlp"`` (2 RTT + 8 ms).  ``client_syn_lost`` drops the client's first SYN:
    the tap sees only its repair, one second later (TCP_TIMEOUT_INIT), and nothing else differs.
    ``ch_cwnd_one`` sends each ClientHello segment only after the previous one's ACK (Linux sets
    cwnd = 1 after more than one SYN retransmission): a late segment that is NOT a loss.
    ``server_compute_ms`` / ``client_compute_ms`` delay the whole server flight / ClientHello (a slow
    key exchange or signature, a busy host): late first sends, never losses.

    Client ACKs during the server flight are cumulative: each acknowledges the
    contiguous prefix received so far, so in the ``reorder`` scenario the ACK
    sent after the early segment repeats the previous ACK number (the duplicate
    ACK) and the ACK after the hole-filling segment jumps ahead.
    """

    rtt_ms: float = 20.0
    mss: int = 1448
    client_ip: str = "10.0.0.1"
    server_ip: str = "10.0.0.2"
    client_port: int = 40000
    server_port: int = 4433
    kex_group: int = X25519MLKEM768
    client_share_len: int = 1216 + 32  # hybrid share + rustls' extra X25519 share
    server_ct_len: int = 1120
    client_hello_target: int | None = None
    encrypted_flight_len: int = 6000  # EE + Certificate + CertificateVerify + Finished ciphertext
    client_finished_len: int = 58
    hrr: bool = False
    scenario: str | None = None  # None | 'server_seg_dup' | 'syn_retx' | 'reorder' | 'ch_seg_dup'
    tap: str = "post_qdisc"  # 'post_qdisc' (spec topology) | 'sender_mirror'
    t0: Decimal = Decimal("1758300000.000000000")
    include_close: bool = True
    fin_on_data: bool = False  # close_notify segments carry the FIN (flags FPA), no standalone FIN frames
    syn_mss: int = 1460
    synack_mss: int = 1460
    server_gso: bool = False
    drop_syn: bool = False
    foreign_rst: bool = False
    arp_frames: int = 0
    icmp_frames: int = 0
    extra_packets: tuple[Any, ...] = field(default_factory=tuple)
    ch_drop: tuple[int, ...] = ()
    server_drop: tuple[int, ...] = ()
    tail_recovery: str = "rto"  # 'rto' | 'tlp': how a dropped tail segment is repaired
    client_syn_lost: bool = False
    ch_cwnd_one: bool = False  # cwnd = 1 (after two SYN timeouts): each CH segment waits for the previous one's ACK
    server_compute_ms: float = 0.0  # extra server time between the ClientHello and its first flight (kex + signature)
    client_compute_ms: float = 0.0  # extra client time between connect() returning and the ClientHello write
    #: the tail guard (DESIGN.md §13.39): this many 6-byte CCS records right after the ClientHello,
    #: each its own frame (or, with ``guard_coalesced``, riding in the hello's last segment); the
    #: client's second flight then carries no CCS (pqbench-core suppresses rustls's own)
    tail_guards: int = 0
    guard_coalesced: bool = False
    #: the FIRST guard's original was dropped by the client's netem.  The guard is the client's tail
    #: (the server's ACKs show no hole), so it is repaired by the client's TLP/RTO timer, independent
    #: of the server's data; the repair reaches the tap right after server first-flight segment
    #: ``guard_repair_after_s2c`` (0-based) -- AFTER the server started replying and before the
    #: client's Finished: the 5 %-loss case that must not be read as the client's second flight
    guard_repair_after_s2c: int | None = None
    #: rustls writes its compatibility CCS the moment it processes the ServerHello: with this knob it
    #: leaves as its own frame right after the server's FIRST segment reaches the client (so, with a
    #: lost server tail, it reaches the tap mid server flight) and the Finished follows alone
    compat_ccs_early: bool = False

    # -- derived sizes (so tests can assert against the same numbers) ------

    def client_hello_record(self) -> bytes:
        """The ClientHello record exactly as the fixture sends it."""
        return tls_record(
            TLS_HANDSHAKE,
            build_client_hello(
                groups=[self.kex_group, X25519],
                share_lens=[self.client_share_len - 32, 32],
                target_len=self.client_hello_target,
            ),
            version=0x0301,
        )

    def server_flight(self) -> bytes:
        """The server's first flight (ServerHello [+ CCS + encrypted records])."""
        sh = tls_record(TLS_HANDSHAKE, build_server_hello(group=self.kex_group, ct_len=self.server_ct_len, hrr=self.hrr))
        if self.hrr:
            return sh
        enc = b"\xaa" * self.encrypted_flight_len
        enc_records = b"".join(tls_record(TLS_APPDATA, enc[i : i + 16384]) for i in range(0, len(enc), 16384))
        return sh + tls_record(TLS_CCS, b"\x01") + enc_records

    def client_second_flight(self) -> bytes:
        """CCS + encrypted Finished (no CCS when the tail guard already sent it)."""
        fin = tls_record(TLS_APPDATA, b"\xbb" * self.client_finished_len)
        return fin if (self.tail_guards or self.compat_ccs_early) else tls_record(TLS_CCS, b"\x01") + fin

    # -- packet construction -------------------------------------------------

    def repair_delay_ms(self, index: int, dropped: Sequence[int], count: int) -> float:
        """Logical delay between a dropped segment's original send and its repair."""
        delivered = [i for i in range(count) if i not in dropped]
        if delivered and index < max(delivered):
            return 1.25 * self.rtt_ms + 0.3  # SACK -> RACK
        tail_run = sorted(i for i in dropped if not delivered or i > max(delivered))
        base = (self.rtt_ms + 220.0) if self.tail_recovery == "rto" else (2 * self.rtt_ms + 8.0)
        return base + tail_run.index(index) * (self.rtt_ms + 0.1)  # one repair per ACK after the first

    def _t(self, ms: float) -> Decimal:
        return self.t0 + (Decimal(repr(ms)) / 1000)

    def packets(self) -> list[Any]:
        """Return the scapy packets in capture order with exact ``EDecimal`` timestamps."""
        half = self.rtt_ms / 2
        eps = 0.05  # host processing per hop, ms
        cdelay = half if self.tap == "post_qdisc" else 0.0  # client egress is seen after its own netem
        eth_c2s = Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        eth_s2c = Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        ip_c2s = IP(src=self.client_ip, dst=self.server_ip, flags="DF")
        ip_s2c = IP(src=self.server_ip, dst=self.client_ip, flags="DF")
        cisn, sisn = 1_000_000, 2_000_000
        out: list[Any] = []
        ts_opts = [("NOP", None), ("NOP", None), ("Timestamp", (1, 1))]
        syn_opts = [("MSS", self.syn_mss), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
        synack_opts = [("MSS", self.synack_mss), ("SAckOK", b""), ("Timestamp", (1, 1)), ("NOP", None), ("WScale", 7)]

        def emit(pkt: Any, ms: float) -> None:
            pkt.time = EDecimal(self._t(ms))
            out.append(pkt)

        def c2s(flags: str, seq: int, ack: int, payload: bytes = b"", ms: float = 0.0, options: Any = None) -> None:
            p = eth_c2s / ip_c2s / TCP(
                sport=self.client_port, dport=self.server_port, seq=seq, ack=ack, flags=flags, window=65535,
                options=options or ts_opts,
            )
            if payload:
                p = p / Raw(payload)
            emit(p, ms)

        def s2c(flags: str, seq: int, ack: int, payload: bytes = b"", ms: float = 0.0, options: Any = None) -> None:
            p = eth_s2c / ip_s2c / TCP(
                sport=self.server_port, dport=self.client_port, seq=seq, ack=ack, flags=flags, window=65535,
                options=options or ts_opts,
            )
            if payload:
                p = p / Raw(payload)
            emit(p, ms)

        def segments(data: bytes, size: int | None = None) -> list[bytes]:
            n = size or self.mss
            return [data[i : i + n] for i in range(0, len(data), n)]

        for k in range(self.arp_frames):  # stray neighbour resolution before the SYN
            emit(eth_c2s / ARP(op=1, psrc=self.client_ip, pdst=self.server_ip, hwsrc=CLIENT_MAC), -1.0 + k * 0.01)
        for k in range(self.icmp_frames):
            emit(eth_c2s / ip_c2s / ICMP(type=8, id=7, seq=k), -0.5 + k * 0.01)

        # --- TCP handshake. Client sends SYN at logical time 0.
        t_syn = 0.0
        if self.scenario == "syn_retx":  # first SYN's SYN/ACK was lost: SYN seen twice, 1 s apart (TCP_TIMEOUT_INIT)
            c2s("S", cisn, 0, ms=t_syn + cdelay, options=syn_opts)
            t_syn = 1000.0
        if self.client_syn_lost:  # netem dropped the first SYN: the tap only ever sees the repair
            t_syn = 1000.0
        if not self.drop_syn:
            c2s("S", cisn, 0, ms=t_syn + cdelay, options=syn_opts)
        t_synack = t_syn + half + eps  # server sends; seen at tap after server netem
        s2c("SA", sisn, cisn + 1, ms=t_synack + half, options=synack_opts)
        t_client_has_synack = t_synack + half
        # --- ClientHello (first flight), piggybacks the handshake ACK.
        ch = self.client_hello_record()
        cseq = cisn + 1
        t = t_client_has_synack + eps
        guard = tls_record(TLS_CCS, b"\x01")
        ch_segs = segments(ch + (guard * self.tail_guards if self.guard_coalesced else b""))
        ch_offsets = [sum(len(x) for x in ch_segs[:i]) for i in range(len(ch_segs) + 1)]
        ch_sent: list[float] = []  # logical send time of the copy that reaches the server
        for i, seg in enumerate(ch_segs):
            flags = "PA" if i == len(ch_segs) - 1 else "A"
            sent = t + self.client_compute_ms + i * 0.01
            if self.ch_cwnd_one and i > 0:  # ACK-clocked: the previous segment's ACK made a round trip
                sent = ch_sent[i - 1] + self.rtt_ms + 2 * eps
            if i in self.ch_drop:
                sent += self.repair_delay_ms(i, self.ch_drop, len(ch_segs))
            c2s(flags, cseq, sisn + 1, seg, ms=sent + cdelay)
            ch_sent.append(sent)
            if self.scenario == "ch_seg_dup" and i == 1:  # ACK for the 2nd segment lost -> RTO retransmit
                c2s(flags, cseq, sisn + 1, seg, ms=t + cdelay + 210.0)
            cseq += len(seg)
        if self.ch_drop or self.ch_cwnd_one:  # the server ACKs every arriving segment (cumulative: stops at the first hole)
            got: set[int] = set()
            for i in sorted(range(len(ch_segs)), key=lambda k: ch_sent[k]):
                got.add(i)
                n_ok = 0
                while n_ok in got:
                    n_ok += 1
                s2c("A", sisn + 1, cisn + 1 + ch_offsets[n_ok], ms=ch_sent[i] + half + eps + half)
        guard_repair_seq: int | None = None
        if not self.guard_coalesced:
            for k in range(self.tail_guards):
                if k == 0 and self.guard_repair_after_s2c is not None:
                    guard_repair_seq = cseq  # dropped before the tap: only the repair is captured, later
                else:
                    c2s("PA", cseq, sisn + 1, guard, ms=t + self.client_compute_ms + cdelay + (len(ch_segs) + k) * 0.01)
                cseq += len(guard)
        t_server_has_ch = max(ch_sent) + half + eps
        # --- Server first flight: SH (plaintext) [+ CCS] + encrypted records.
        flight = self.server_flight()
        sseq = sisn + 1
        segs = segments(flight, size=len(flight) if self.server_gso else None)
        arrival: list[float] = []
        order = list(range(len(segs)))
        if self.scenario == "reorder" and len(segs) >= 3:
            order[1], order[2] = order[2], order[1]  # jitter reorders two segments at the tap
        seg_offsets = [sum(len(x) for x in segs[:i]) for i in range(len(segs) + 1)]
        t_flight = t_server_has_ch + self.server_compute_ms
        tap_at = {i: t_flight + half + k * 0.02 for k, i in enumerate(order)}
        for i in self.server_drop:  # dropped by the server's netem: only the repair reaches the tap
            tap_at[i] = t_flight + half + i * 0.02 + self.repair_delay_ms(i, self.server_drop, len(segs))
        received: set[int] = set()
        for i in sorted(tap_at, key=lambda k: tap_at[k]):
            seg = segs[i]
            seg_seq = sseq + seg_offsets[i]
            flags = "PA" if i == len(segs) - 1 else "A"
            ts = tap_at[i]
            s2c(flags, seg_seq, cseq, seg, ms=ts)
            arrival.append(ts)
            # quickack: one cumulative ACK per segment, acknowledging the contiguous prefix received so
            # far (a real receiver's ACK stops at the first hole, so in the reorder scenario the ACK
            # after the early segment repeats the previous ACK number: that is the duplicate ACK)
            received.add(i)
            n = 0
            while n in received:
                n += 1
            ack_to = sseq + seg_offsets[n]
            c2s("A", cseq, ack_to, ms=ts + eps + cdelay)
            if self.compat_ccs_early and i == 0 and not self.tail_guards:
                c2s("PA", cseq, ack_to, guard, ms=ts + eps + cdelay)
                cseq += len(guard)
            if guard_repair_seq is not None and i == self.guard_repair_after_s2c:
                c2s("PA", guard_repair_seq, ack_to, guard, ms=ts + 0.01)  # timer-driven: lands before server frame k+1
        if self.scenario == "server_seg_dup" and len(segs) >= 2:
            s2c("A", sseq + len(segs[0]), cseq, segs[1], ms=arrival[-1] + 220.0)  # spurious RTO retransmit of segment 2
        sseq_end = sseq + len(flight)
        t_client_has_flight = max(arrival)
        if self.hrr:
            # Client answers the HRR with a second ClientHello; the real flight is not modelled further.
            ch2 = tls_record(
                TLS_HANDSHAKE,
                build_client_hello(groups=[self.kex_group], share_lens=[self.client_share_len]),
                version=0x0303,
            )
            ch2_segs = segments(ch2)
            for i, seg in enumerate(ch2_segs):
                c2s("PA" if i == len(ch2_segs) - 1 else "A", cseq, sseq_end, seg, ms=t_client_has_flight + eps + cdelay + i * 0.01)
                cseq += len(seg)
            out.extend(self._tail_frames(eth_c2s, ip_c2s, t_client_has_flight + 1.0, cdelay))
            return self._in_capture_order(out)
        # --- Client second flight: CCS + Finished (encrypted), 1 segment.
        fin_flight = self.client_second_flight()
        t = t_client_has_flight + eps
        c2s("PA", cseq, sseq_end, fin_flight, ms=t + cdelay)
        cseq += len(fin_flight)
        t_server_has_fin = t + half + eps
        s2c("A", sseq_end, cseq, ms=t_server_has_fin + half)
        t_end = t_server_has_fin + half
        if self.include_close:
            # Client: close_notify alert (encrypted) + FIN; server ACKs, sends its own close_notify + FIN; client ACKs.
            cn = tls_record(TLS_APPDATA, b"\xcc" * 19)
            if self.fin_on_data:
                # Linux tcp_send_fin() tacks the FIN onto the last unsent skb when close() follows a
                # write still queued (cwnd-limited, common in the loss cells): one FPA frame per side.
                c2s("FPA", cseq, sseq_end, cn, ms=t + 0.1 + cdelay)
                cseq += len(cn)
                t_srv = t + 0.1 + half + eps
                s2c("A", sseq_end, cseq + 1, ms=t_srv + half)
                s2c("FPA", sseq_end, cseq + 1, cn, ms=t_srv + 0.05 + half)
                c2s("A", cseq + 1, sseq_end + len(cn) + 1, ms=t_srv + 0.05 + half + eps + cdelay)
                t_end = t_srv + 0.05 + half + eps + cdelay
            else:
                c2s("PA", cseq, sseq_end, cn, ms=t + 0.1 + cdelay)
                cseq += len(cn)
                c2s("FA", cseq, sseq_end, ms=t + 0.12 + cdelay)
                t_srv = t + 0.12 + half + eps
                s2c("A", sseq_end, cseq + 1, ms=t_srv + half)
                s2c("PA", sseq_end, cseq + 1, cn, ms=t_srv + 0.05 + half)
                s2c("FA", sseq_end + len(cn), cseq + 1, ms=t_srv + 0.06 + half)
                c2s("A", cseq + 1, sseq_end + len(cn) + 1, ms=t_srv + 0.06 + half + eps + cdelay)
                t_end = t_srv + 0.06 + half + eps + cdelay
        out.extend(self._tail_frames(eth_c2s, ip_c2s, t_end + 1.0, cdelay))
        return self._in_capture_order(out)

    @staticmethod
    def _in_capture_order(pkts: list[Any]) -> list[Any]:
        """tcpdump writes frames in timestamp order; a stable sort keeps same-time frames in emission order."""
        return sorted(pkts, key=lambda p: p.time)

    def _tail_frames(self, eth_c2s: Any, ip_c2s: Any, ms: float, cdelay: float) -> list[Any]:
        """Foreign RST and caller-supplied extra packets appended after the flow."""
        tail: list[Any] = []
        if self.foreign_rst:  # stale socket from an earlier trial: same IPs, other client port
            p = eth_c2s / ip_c2s / TCP(sport=39999, dport=self.server_port, seq=777, ack=0, flags="R", window=0)
            p.time = EDecimal(self._t(ms + cdelay))
            tail.append(p)
        for k, pkt in enumerate(self.extra_packets):
            pkt.time = EDecimal(self._t(ms + 0.5 + k * 0.01))
            tail.append(pkt)
        return tail

    def write(self, path: Path | str, nano: bool = True) -> Path:
        """Write the packets as classic pcap (``DLT_EN10MB``, nano or micro timestamps)."""
        out = Path(path)
        writer = PcapWriter(str(out), linktype=DLT_EN10MB, nano=nano)
        try:
            writer.write(self.packets())
        finally:
            writer.close()
        return out


@dataclass(frozen=True)
class BulkTransferFixture:
    """A lossy one-direction bulk TCP transfer as a tap on veth-c sees it.

    Models what ``pqbench check-env --full``'s drop-granularity gate drives: a
    SYN / SYN-ACK / ACK, then ``segments`` MSS-sized data segments in
    ``direction`` with one cumulative ACK per arrival, then the repair of every
    hole.

    ``drops`` are the indices of the sender's segments netem removed, so they are
    absent from the first pass and (when ``retransmit``) come back after the
    stream has moved on.  **Adjacent indices model one netem drop of a
    multi-segment GSO super-packet**: ``drops=(4, 5)`` leaves a single 2-MSS hole,
    the signature of the ``tcp_min_tso_segs=2`` bug, while ``drops=(4, 9)`` leaves
    two 1-MSS holes (honest per-packet loss).

    ``tail_bytes`` makes the last segment short, so a hole that swallows a partial
    segment can be exercised too.
    """

    mss: int = 1448
    segments: int = 24
    drops: tuple[int, ...] = ()
    direction: str = "s2c"  # which side sends the bulk data
    retransmit: bool = True
    tail_bytes: int | None = None
    client_ip: str = "10.99.0.1"
    server_ip: str = "10.99.0.2"
    client_port: int = 40001
    server_port: int = 9001
    syn_mss: int = 1460
    t0: Decimal = Decimal("1758300000.000000000")

    def segment_lengths(self) -> list[int]:
        """Payload length of every segment the sender writes (the last one may be short)."""
        lengths = [self.mss] * self.segments
        if self.tail_bytes is not None and self.segments:
            lengths[-1] = self.tail_bytes
        return lengths

    def packets(self) -> list[Any]:
        """The scapy packets in capture order."""
        eth_c2s = Ether(src=CLIENT_MAC, dst=SERVER_MAC)
        eth_s2c = Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        ip_c2s = IP(src=self.client_ip, dst=self.server_ip, flags="DF")
        ip_s2c = IP(src=self.server_ip, dst=self.client_ip, flags="DF")
        cisn, sisn = 3_000_000, 4_000_000
        ts_opts = [("NOP", None), ("NOP", None), ("Timestamp", (1, 1))]
        syn_opts = [("MSS", self.syn_mss), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
        out: list[Any] = []

        def emit(pkt: Any, ms: float) -> None:
            pkt.time = EDecimal(self.t0 + (Decimal(repr(ms)) / 1000))
            out.append(pkt)

        def frame(to_server: bool, flags: str, seq: int, ack: int, payload: bytes, ms: float, options: Any = None) -> None:
            eth, ip = (eth_c2s, ip_c2s) if to_server else (eth_s2c, ip_s2c)
            sport, dport = (self.client_port, self.server_port) if to_server else (self.server_port, self.client_port)
            pkt = eth / ip / TCP(
                sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, window=65535, options=options or ts_opts
            )
            if payload:
                pkt = pkt / Raw(payload)
            emit(pkt, ms)

        frame(True, "S", cisn, 0, b"", 0.0, syn_opts)
        frame(False, "SA", sisn, cisn + 1, b"", 0.1, syn_opts)
        frame(True, "A", cisn + 1, sisn + 1, b"", 0.2)

        sender_to_server = self.direction == "c2s"
        base = (cisn + 1) if sender_to_server else (sisn + 1)
        peer_seq = (sisn + 1) if sender_to_server else (cisn + 1)
        lengths = self.segment_lengths()
        offsets = [sum(lengths[:i]) for i in range(len(lengths) + 1)]
        dropped = {i for i in self.drops if 0 <= i < len(lengths)}
        t = 1.0
        for index, length in enumerate(lengths):
            if index in dropped:  # netem removed it: it never reaches the tap
                continue
            frame(sender_to_server, "PA", base + offsets[index], peer_seq, bytes([0x78]) * length, t)
            t += 0.05
            # cumulative ACK: stops at the first hole, exactly like a real receiver
            acked = 0
            while acked <= index and acked not in dropped:
                acked += 1
            frame(not sender_to_server, "A", peer_seq, base + offsets[acked], b"", t)
            t += 0.05
        if self.retransmit:
            t += 200.0  # RTO_min-scale repair, after the stream has moved on
            for index in sorted(dropped):
                frame(sender_to_server, "PA", base + offsets[index], peer_seq, bytes([0x78]) * lengths[index], t)
                t += 0.05
                frame(not sender_to_server, "A", peer_seq, base + offsets[-1], b"", t)
                t += 0.05
        return sorted(out, key=lambda p: p.time)

    def write(self, path: Path | str, nano: bool = True) -> Path:
        """Write the packets as classic pcap (``DLT_EN10MB``)."""
        out = Path(path)
        writer = PcapWriter(str(out), linktype=DLT_EN10MB, nano=nano)
        try:
            writer.write(self.packets())
        finally:
            writer.close()
        return out


def write_empty_pcap(path: Path | str, nano: bool = True) -> Path:
    """Write a pcap that holds only the 24-byte file header (tcpdump captured nothing)."""
    out = Path(path)
    writer = PcapWriter(str(out), linktype=DLT_EN10MB, nano=nano)
    writer.close()
    return out


def truncate_file(path: Path | str, drop_bytes: int = 7) -> Path:
    """Cut ``drop_bytes`` off the end of ``path`` (simulates a SIGKILLed tcpdump)."""
    out = Path(path)
    data = out.read_bytes()
    out.write_bytes(data[: len(data) - drop_bytes])
    return out


def truncate_frames(path: Path | str, caplen: int) -> Path:
    """Rewrite every record of a classic pcap so at most ``caplen`` bytes are kept (``len`` untouched).

    scapy's ``PcapWriter(snaplen=...)`` only stamps the file header; this
    produces what ``tcpdump -s N`` really writes: ``caplen < len`` per record.
    """
    out = Path(path)
    data = out.read_bytes()
    magic = struct.unpack("<I", data[:4])[0]
    endian = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
    hdr = struct.Struct(endian + "IIII")
    pieces = [data[:24]]
    off = 24
    while off + 16 <= len(data):
        sec, frac, cl, wl = hdr.unpack(data[off : off + 16])
        frame = data[off + 16 : off + 16 + cl]
        kept = frame[:caplen]
        pieces.append(hdr.pack(sec, frac, len(kept), wl) + kept)
        off += 16 + cl
    out.write_bytes(b"".join(pieces))
    return out


def oversized_data_frame(fixture: HandshakeFixture, payload_len: int = 3000) -> Any:
    """A server->client data frame far above the MTU (what an un-disabled GSO produces)."""
    return (
        Ether(src=SERVER_MAC, dst=CLIENT_MAC)
        / IP(src=fixture.server_ip, dst=fixture.client_ip, flags="DF")
        / TCP(sport=fixture.server_port, dport=fixture.client_port, seq=5_000_000, ack=1, flags="PA", window=65535)
        / Raw(b"x" * payload_len)
    )
