"""Packet capture with tcpdump and pcap analysis for pqbench trials.

Two responsibilities live here:

* :class:`PacketCapture` runs ``tcpdump`` (through the injectable
  :class:`~pqbench.commands.CommandRunner`) on the client veth inside
  ``ns_client``, waits for the ``listening on`` readiness line on stderr,
  stops it with SIGINT (SIGKILL fallback) and parses the multi-line stop summary
  tcpdump prints on that path.
* :class:`PcapAnalyzer` reads the resulting classic-pcap file with an exact
  integer-nanosecond record reader, decodes Ethernet/IPv4/TCP with dpkt,
  classifies every in-flow frame (direction, retransmission, out-of-order,
  duplicate ACK), reassembles both TCP directions to scan TLS record headers
  (ClientHello record size, server first-flight size, offered/selected named
  groups, HelloRetryRequest) and emits a :class:`CaptureSummary` plus one
  :class:`CapturedPacket` per in-flow frame.

Where the tap sits (read before trusting any pcap timing): the capture point is
``veth-c`` in ``ns_client`` *after* the egress netem qdisc. Client-to-server
frames are therefore stamped after the client's netem delay and frames netem
drops never appear; server-to-client frames are seen when they arrive. The
SYN->SYN/ACK gap in a pcap is about RTT/2, never the RTT, and
``retransmit_count`` is a lower bound on loss-driven retransmits. The Rust
``Instant`` timers are the timing authority; the pcap is authoritative for
sizes, counts, order and record boundaries.
"""

from __future__ import annotations

import logging
import re
import signal
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, BinaryIO, Final, Iterable, Iterator, Mapping, Sequence

import dpkt
import dpkt.arp
import dpkt.ethernet
import dpkt.icmp
import dpkt.ip
import dpkt.sll
import dpkt.sll2
import dpkt.tcp

from pqbench import PqbenchError

if TYPE_CHECKING:
    from pqbench.commands import CommandRunner, ProcessHandle

__all__ = [
    "ANOMALY_CODES",
    "ByteRangeSet",
    "CAPTURED_RE",
    "CAPTURE_WARN_CODES",
    "CaptureError",
    "CaptureFormatError",
    "CaptureProcessStats",
    "CaptureSummary",
    "CapturedPacket",
    "DLT_EN10MB",
    "DLT_LINUX_SLL",
    "DLT_LINUX_SLL2",
    "FIRST_FLIGHT_COLUMNS",
    "FirstFlightSummary",
    "FlightAttribution",
    "RECOVERY_MODES",
    "SynPhase",
    "attribute_first_flights",
    "ccs_run_after_hello",
    "classify_recovery",
    "DROPPED_RE",
    "DecodeCounters",
    "Flight",
    "FlowSummary",
    "FrameDecoder",
    "HRR_RANDOM",
    "NAMED_GROUPS",
    "PacketCapture",
    "PcapAnalyzer",
    "PcapFrameReader",
    "RawFrame",
    "READY_RE",
    "RECEIVED_RE",
    "ReassembledStream",
    "SUMMARY_RE",
    "TcpFlowAnalyzer",
    "TcpFrame",
    "TcpdumpCommand",
    "TlsRecord",
    "TlsRecordScanner",
    "TlsSummary",
    "capture_usable",
    "hello_timing",
    "parse_client_hello",
    "parse_server_hello",
    "parse_tcpdump_summary",
    "pre_reply_ccs",
    "srv_trailer_wire",
    "reassemble",
    "scan_records",
]

_LOG_NAME: Final[str] = "pqbench.capture"


# --------------------------------------------------------------------------- errors


class CaptureError(PqbenchError):
    """Raised when tcpdump cannot be started/stopped or a capture file is unusable."""


class CaptureFormatError(CaptureError):
    """Raised for a missing or unreadable pcap header (bad magic, pcapng, truncated header)."""


# --------------------------------------------------------------------------- tcpdump process


class TcpdumpCommand:
    """Pure argv builders for the tcpdump invocation (asserted verbatim by the tests)."""

    @staticmethod
    def build(
        ns: str,
        interface: str,
        pcap_path: Path,
        bpf_filter: str,
        *,
        snaplen: int = 0,
        nano: bool = True,
        buffer_kib: int = 4096,
    ) -> list[str]:
        """Return the tcpdump argv.

        ``ns == ""`` means loopback/functional mode: the ``ip netns exec`` prefix is
        omitted. ``-Z root`` keeps the savefile root-owned when running as root
        (Debian builds otherwise drop to the ``tcpdump`` user before opening the
        file); tcpdump ignores ``-Z`` when it is not started as root, so the flag is
        harmless in loopback mode.
        """
        argv: list[str] = []
        if ns:
            argv += ["ip", "netns", "exec", ns]
        argv += [
            "tcpdump",
            "-i",
            interface,
            "-s",
            str(snaplen),
            "-n",
            "-U",
            "--immediate-mode",
            "-B",
            str(buffer_kib),
            "-Z",
            "root",
        ]
        if nano:
            argv.append("--time-stamp-precision=nano")
        argv += ["-w", str(pcap_path), bpf_filter]
        return argv

    @staticmethod
    def bpf_filter(client_ip: str, server_ip: str, server_port: int) -> str:
        """BPF filter keeping the trial's TCP flow plus any ARP/ICMP (both flag the trial)."""
        return f"arp or icmp or (tcp and host {client_ip} and host {server_ip} and port {server_port})"


READY_RE: Final[re.Pattern[str]] = re.compile(r"listening on (?P<iface>\S+), link-type (?P<lt>\w+)")

# tcpdump's stop summary. On the SIGINT / normal-exit path of a LIVE capture tcpdump calls
# ``info(1)`` (tcpdump.c 4.99.6: pcap_loop returns after pcap_breakloop -> ``info(1)``), which
# prints three separate lines WITHOUT the ``tcpdump: `` program-name prefix::
#
#     23 packets captured
#     23 packets received by filter
#     0 packets dropped by kernel
#     [1 packet dropped by interface]        <- only when non-zero, also on its own line
#
# The one-line comma-joined form (``tcpdump: 23 packets captured, 23 packets received by filter,
# 0 packets dropped by kernel``) is ``info(0)``, printed only on SIGUSR1/SIGINFO, which
# :class:`PacketCapture` never sends. When ``pcap_stats`` fails tcpdump prints only
# ``pcap_stats: <error>`` and after the SIGKILL fallback nothing at all, so each counter is
# searched for independently and may be ``None`` on its own.
CAPTURED_RE: Final[re.Pattern[str]] = re.compile(r"(\d+) packets? captured\b")
RECEIVED_RE: Final[re.Pattern[str]] = re.compile(r"(\d+) packets? received by filter\b")
DROPPED_RE: Final[re.Pattern[str]] = re.compile(r"(\d+) packets? dropped by kernel\b")
SUMMARY_RE: Final[re.Pattern[str]] = re.compile(
    r"(\d+) packets? captured(?:,\s*|\s*\n\s*)"
    r"(\d+) packets? received by filter(?:,\s*|\s*\n\s*)"
    r"(\d+) packets? dropped by kernel"
)
"""Convenience pattern matching either summary form in one go (three groups).

Only complete summaries match; :func:`parse_tcpdump_summary` (the parse path
used by :meth:`PacketCapture.stop`) tolerates a partially present summary.
"""


def parse_tcpdump_summary(stderr: str) -> tuple[int | None, int | None, int | None]:
    """Extract ``(captured, received_by_filter, dropped_by_kernel)`` from tcpdump's stderr.

    Each counter is searched for independently over the whole text, so the
    three-line ``info(1)`` form, the one-line ``info(0)`` form and a partial
    summary all work; an absent counter is ``None``.
    """

    def first(pattern: re.Pattern[str]) -> int | None:
        match = pattern.search(stderr)
        return int(match.group(1)) if match else None

    return first(CAPTURED_RE), first(RECEIVED_RE), first(DROPPED_RE)


@dataclass(frozen=True, slots=True)
class CaptureProcessStats:
    """tcpdump's own stop summary plus its stderr and exit status."""

    captured: int | None
    received_by_filter: int | None
    dropped_by_kernel: int | None
    stderr: str
    returncode: int | None


class PacketCapture:
    """Context manager around one tcpdump process writing one pcap per trial.

    ``__enter__`` starts tcpdump and blocks until the ``listening on`` line
    appears on stderr (or raises :class:`CaptureError`); ``__exit__`` stops it and
    never raises. All process interaction goes through the injected
    :class:`~pqbench.commands.CommandRunner`, so the class is fully testable with a
    fake runner and without root.
    """

    def __init__(
        self,
        runner: CommandRunner,
        namespace: str,
        interface: str,
        pcap_path: Path,
        bpf_filter: str,
        snaplen: int = 0,
        *,
        nano: bool = True,
        ready_timeout_s: float = 5.0,
        stop_grace_s: float = 0.2,
    ) -> None:
        self._runner = runner
        self.namespace = namespace
        self.interface = interface
        self.pcap_path = Path(pcap_path)
        self.bpf_filter = bpf_filter
        self.snaplen = snaplen
        self.nano = nano
        self.ready_timeout_s = ready_timeout_s
        self.stop_grace_s = stop_grace_s
        self.argv: list[str] = TcpdumpCommand.build(
            namespace, interface, self.pcap_path, bpf_filter, snaplen=snaplen, nano=nano
        )
        self._log = logging.getLogger(_LOG_NAME)
        self._proc: ProcessHandle | None = None
        self._reader: threading.Thread | None = None
        self._lines: list[str] = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._stats: CaptureProcessStats | None = None

    # -- lifecycle ---------------------------------------------------------

    @property
    def stats(self) -> CaptureProcessStats | None:
        """Stop summary once :meth:`stop` has run (``None`` while capturing)."""
        return self._stats

    @property
    def pid(self) -> int | None:
        """PID of the tcpdump process (``ip netns exec`` execs in place, so it is tcpdump's)."""
        return self._proc.pid if self._proc is not None else None

    def start(self) -> None:
        """Spawn tcpdump and wait for readiness.

        Raises :class:`CaptureError` when tcpdump exits before printing the
        readiness line or when the line does not appear within
        ``ready_timeout_s`` (the process is SIGKILLed first).
        """
        if self._proc is not None:
            raise CaptureError("packet capture already started")
        self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
        self._log.debug("starting tcpdump: %s", " ".join(self.argv))
        proc = self._runner.popen(self.argv, stdout=False, stderr=True, stdin=False, start_new_session=True)
        self._proc = proc
        self._reader = threading.Thread(
            target=self._pump_stderr, name=f"tcpdump-stderr-{proc.pid}", daemon=True
        )
        self._reader.start()
        deadline = time.monotonic() + self.ready_timeout_s
        while True:
            if self._ready.wait(timeout=0.02) and proc.poll() is None:
                self._log.debug("tcpdump pid %d ready", proc.pid)
                return
            rc = proc.poll()
            if rc is not None:
                self._join_reader(1.0)
                stderr = self._stderr_text()
                self._stats = CaptureProcessStats(None, None, None, stderr, rc)
                self._close_stderr()
                raise CaptureError(f"tcpdump exited early (rc={rc}) before capturing: {stderr.strip()}")
            if time.monotonic() >= deadline:
                self._kill_quietly(proc)
                self._join_reader(1.0)
                stderr = self._stderr_text()
                self._stats = CaptureProcessStats(None, None, None, stderr, proc.poll())
                self._close_stderr()
                raise CaptureError(
                    f"tcpdump not ready after {self.ready_timeout_s:g}s (argv={self.argv!r}): {stderr.strip()}"
                )

    def stop(self, *, grace_s: float | None = None) -> CaptureProcessStats:
        """Stop tcpdump cleanly and return its summary; idempotent.

        Sleeps ``grace_s`` (default ``stop_grace_s``; the runner passes
        ``rtt_s + 0.2``) so netem-delayed tail frames are still captured, sends
        SIGINT, waits up to 5 s, falls back to SIGKILL (the ``-U`` flag keeps the
        file consistent), joins the stderr reader and parses the stop summary
        (three separate lines on the SIGINT path, see :data:`CAPTURED_RE`).
        """
        if self._stats is not None:
            return self._stats
        proc = self._proc
        if proc is None:
            raise CaptureError("packet capture was never started")
        grace = self.stop_grace_s if grace_s is None else grace_s
        if grace > 0:
            time.sleep(grace)
        rc = proc.poll()
        if rc is None:
            proc.send_signal(signal.SIGINT)
            rc = self._wait(proc, 5.0)
            if rc is None:
                self._log.warning("tcpdump pid %d did not exit on SIGINT; sending SIGKILL", proc.pid)
                proc.kill()
                rc = self._wait(proc, 2.0)
        else:
            self._log.warning("tcpdump pid %d exited (rc=%s) before stop()", proc.pid, rc)
        self._join_reader(2.0)
        stderr = self._stderr_text()
        captured, received, dropped = parse_tcpdump_summary(stderr)
        if captured is None and received is None and dropped is None:
            self._log.warning(
                "tcpdump stop summary missing from stderr (expected after SIGINT; absent after the SIGKILL "
                "fallback or when pcap_stats failed): %r",
                stderr.strip(),
            )
        elif dropped:
            self._log.warning("tcpdump reported %d packets dropped by kernel", dropped)
        self._stats = CaptureProcessStats(captured, received, dropped, stderr, rc)
        self._close_stderr()
        return self._stats

    def __enter__(self) -> PacketCapture:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        try:
            if self._proc is not None:
                self.stop()
        except Exception:  # noqa: BLE001 - __exit__ must never mask the trial's own outcome
            self._log.exception("stopping tcpdump failed")

    # -- internals ---------------------------------------------------------

    def _pump_stderr(self) -> None:
        proc = self._proc
        stream = proc.stderr if proc is not None else None
        if stream is None:
            return
        try:
            for line in stream:
                with self._lock:
                    self._lines.append(line)
                if not self._ready.is_set() and READY_RE.search(line):
                    self._ready.set()
        except (OSError, ValueError):  # pipe closed underneath us
            return

    def _stderr_text(self) -> str:
        with self._lock:
            return "".join(self._lines)

    def _join_reader(self, timeout: float) -> None:
        if self._reader is not None and self._reader.is_alive():
            self._reader.join(timeout=timeout)

    def _close_stderr(self) -> None:
        proc = self._proc
        if proc is not None and proc.stderr is not None and not self._reader_alive():
            try:
                proc.stderr.close()
            except (OSError, ValueError):
                pass

    def _reader_alive(self) -> bool:
        return self._reader is not None and self._reader.is_alive()

    @staticmethod
    def _wait(proc: ProcessHandle, timeout: float) -> int | None:
        """``proc.wait(timeout)`` that returns ``poll()`` (``None`` while running) instead of raising.

        ``ProcessHandle.wait`` raises ``subprocess.TimeoutExpired``, a name this
        module must not import (DESIGN §4: no ``subprocess`` outside
        ``commands.py``). Until ``commands.py`` re-exports it as
        ``ProcessTimeout`` the same broad catch as ``runner._wait`` is used and
        ``poll()`` decides whether the process is still alive.
        """
        try:
            return proc.wait(timeout=timeout)
        except Exception:  # noqa: BLE001 - subprocess.TimeoutExpired, not importable here by design
            return proc.poll()

    def _kill_quietly(self, proc: ProcessHandle) -> None:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                return
            self._wait(proc, 2.0)


# --------------------------------------------------------------------------- pcap reader

_PCAP_MAGICS: Final[Mapping[int, tuple[str, int]]] = MappingProxyType(
    {  # magic read as little-endian u32 -> (endianness, ns per tick)
        0xA1B2C3D4: ("<", 1000),
        0xA1B23C4D: ("<", 1),
        0xD4C3B2A1: (">", 1000),
        0x4D3CB2A1: (">", 1),
    }
)
_PCAPNG_MAGIC: Final[int] = 0x0A0D0D0A
DLT_EN10MB: Final[int] = 1
DLT_LINUX_SLL: Final[int] = 113
DLT_LINUX_SLL2: Final[int] = 276
_SUPPORTED_LINKTYPES: Final[frozenset[int]] = frozenset({DLT_EN10MB, DLT_LINUX_SLL, DLT_LINUX_SLL2})


@dataclass(frozen=True, slots=True)
class RawFrame:
    """One pcap record: exact integer timestamp, wire length and captured bytes."""

    index: int
    ts_ns: int
    wire_len: int
    data: bytes

    @property
    def caplen(self) -> int:
        """Number of bytes actually captured (``< wire_len`` means a truncated frame)."""
        return len(self.data)


class PcapFrameReader:
    """Classic-pcap reader keeping timestamps as exact integer nanoseconds.

    dpkt's reader returns ``float`` (µs files) or ``Decimal`` (ns files); reading
    the two fixed-size headers here keeps ``timestamp_ns`` exact for both magics.
    Raises :class:`CaptureFormatError` for a truncated header, pcapng, an unknown
    magic or an unsupported link type. A record cut short at the end of the file
    (tcpdump SIGKILLed) sets :attr:`truncated_tail` instead of raising.
    """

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
        (_, self.version_major, self.version_minor, _tz, _sig, self.snaplen, self.linktype) = struct.unpack(
            endian + "IHHiIII", head
        )
        if self.linktype not in _SUPPORTED_LINKTYPES:
            raise CaptureFormatError(f"unsupported pcap link type {self.linktype}")
        self._pkt_hdr = struct.Struct(endian + "IIII")
        self._f = f
        self.truncated_tail = False

    def __iter__(self) -> Iterator[RawFrame]:
        idx = 0
        while True:
            header = self._f.read(16)
            if not header:
                return
            if len(header) < 16:
                self.truncated_tail = True
                return
            sec, frac, caplen, wire_len = self._pkt_hdr.unpack(header)
            data = self._f.read(caplen)
            if len(data) < caplen:
                self.truncated_tail = True
                return
            yield RawFrame(idx, sec * 1_000_000_000 + frac * self.ns_per_tick, wire_len, data)
            idx += 1


# --------------------------------------------------------------------------- frame decode


@dataclass(frozen=True, slots=True)
class TcpFrame:
    """A decoded IPv4/TCP frame (everything the flow analyzer needs)."""

    index: int
    ts_ns: int
    frame_len: int
    caplen: int
    src: str
    dst: str
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    win: int  # raw 16-bit window field (the scale is constant per connection, so raw equality suffices)
    payload: bytes
    ip_len: int
    mss: int | None

    @property
    def payload_len(self) -> int:
        """TCP payload length in bytes."""
        return len(self.payload)

    @property
    def is_syn(self) -> bool:
        """SYN flag set (SYN or SYN/ACK)."""
        return bool(self.flags & dpkt.tcp.TH_SYN)

    @property
    def is_ack(self) -> bool:
        """ACK flag set."""
        return bool(self.flags & dpkt.tcp.TH_ACK)

    @property
    def is_fin(self) -> bool:
        """FIN flag set."""
        return bool(self.flags & dpkt.tcp.TH_FIN)

    @property
    def is_rst(self) -> bool:
        """RST flag set."""
        return bool(self.flags & dpkt.tcp.TH_RST)

    @property
    def is_pure_ack(self) -> bool:
        """No payload and none of SYN/FIN/RST."""
        return self.payload_len == 0 and not (self.flags & (dpkt.tcp.TH_SYN | dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST))


@dataclass(slots=True)
class DecodeCounters:
    """Why frames were excluded from TCP flow analysis (mutable accumulator)."""

    arp: int = 0
    icmp: int = 0
    ip_fragments: int = 0
    other_non_ipv4: int = 0
    other_non_tcp: int = 0
    malformed: int = 0
    truncated_frames: int = 0

    @property
    def stray(self) -> int:
        """Frames that the BPF filter should never have let through (counted as foreign)."""
        return self.other_non_ipv4 + self.other_non_tcp + self.malformed


class FrameDecoder:
    """Ethernet/SLL -> IPv4 -> TCP decode with dpkt; counts everything it rejects."""

    def __init__(self, linktype: int) -> None:
        self.linktype = linktype
        self.counters = DecodeCounters()

    def decode(self, raw: RawFrame) -> TcpFrame | None:
        """Return a :class:`TcpFrame` for IPv4/TCP frames, ``None`` (and a counter bump) otherwise.

        A record whose ``caplen`` is below its wire length is counted once in
        ``truncated_frames`` (-> ``CAP_TRUNCATED``). When the cut falls inside a
        header dpkt leaves the undecodable layer as ``bytes``; such a frame is a
        capture defect, not a stray/foreign frame and not an IP fragment, so it is
        NOT counted again in ``malformed``/``other_non_ipv4``/``ip_fragments``.
        """
        truncated = raw.caplen < raw.wire_len
        if truncated:
            self.counters.truncated_frames += 1
        try:
            if self.linktype == DLT_EN10MB:
                network = dpkt.ethernet.Ethernet(raw.data).data
            elif self.linktype == DLT_LINUX_SLL:
                network = dpkt.sll.SLL(raw.data).data
            else:
                network = dpkt.sll2.SLL2(raw.data).data
        except (dpkt.UnpackError, struct.error, ValueError):
            if not truncated:
                self.counters.malformed += 1
            return None
        if isinstance(network, dpkt.arp.ARP):
            self.counters.arp += 1
            return None
        if not isinstance(network, dpkt.ip.IP):
            if not (truncated and isinstance(network, (bytes, bytearray))):  # cut inside the IP header
                self.counters.other_non_ipv4 += 1
            return None
        ip = network
        if ip.p == dpkt.ip.IP_PROTO_ICMP:
            self.counters.icmp += 1
            return None
        if ip.p != dpkt.ip.IP_PROTO_TCP:
            self.counters.other_non_tcp += 1
            return None
        if bool(ip.mf) or ip.offset != 0:  # dpkt still decodes TCP inside an MF-set first fragment
            self.counters.ip_fragments += 1
            return None
        if not isinstance(ip.data, dpkt.tcp.TCP):
            # dpkt swallowed NeedData/UnpackError from TCP.unpack and left bytes: a full-length
            # frame with an undecodable TCP header is genuinely malformed (-> stray ->
            # CAP_FOREIGN_FRAMES); a truncated one was already counted above (-> CAP_TRUNCATED).
            if not truncated:
                self.counters.malformed += 1
            return None
        tcp = ip.data
        mss: int | None = None
        if tcp.flags & dpkt.tcp.TH_SYN:
            try:
                for kind, val in dpkt.tcp.parse_opts(tcp.opts):
                    if kind == dpkt.tcp.TCP_OPT_MSS and len(val) == 2:
                        mss = struct.unpack(">H", val)[0]
            except (dpkt.UnpackError, struct.error):
                pass
        return TcpFrame(
            index=raw.index,
            ts_ns=raw.ts_ns,
            frame_len=raw.wire_len,
            caplen=raw.caplen,
            src=socket.inet_ntop(socket.AF_INET, ip.src),
            dst=socket.inet_ntop(socket.AF_INET, ip.dst),
            sport=tcp.sport,
            dport=tcp.dport,
            seq=tcp.seq,
            ack=tcp.ack,
            flags=tcp.flags,
            win=tcp.win,
            payload=bytes(tcp.data),
            ip_len=ip.len,
            mss=mss,
        )


# --------------------------------------------------------------------------- flow analysis

C2S: Final[str] = "c2s"
S2C: Final[str] = "s2c"


class ByteRangeSet:
    """Small interval set over relative TCP sequence space (a handshake has < 100 segments)."""

    def __init__(self) -> None:
        self._ranges: list[tuple[int, int]] = []  # sorted, non-overlapping [start, end)

    def add(self, start: int, end: int) -> tuple[int, int]:
        """Add ``[start, end)``; return ``(bytes_already_covered, bytes_new)`` and merge ranges."""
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
        """Highest relative sequence number seen so far (exclusive)."""
        return self._ranges[-1][1] if self._ranges else 0

    def covers(self, start: int, end: int) -> bool:
        """Whether every byte of ``[start, end)`` is in the set."""
        return any(s <= start and end <= e for s, e in self._ranges)


@dataclass(frozen=True, slots=True)
class CapturedPacket:
    """One in-flow frame of a trial (becomes a ``packets`` row when packet storage is on).

    ``sequence`` counts in-flow frames only (foreign, ARP and ICMP frames are
    skipped), ``size_bytes`` is the Ethernet wire length (no FCS on veth),
    ``timestamp_ns`` the absolute epoch nanosecond stamp from the pcap header.
    """

    sequence: int
    direction: str
    size_bytes: int
    timestamp_ns: int
    is_retransmit: bool
    payload_len: int
    tcp_flags: int
    rel_seq: int
    is_out_of_order: bool = False
    is_dup_ack: bool = False


@dataclass(slots=True)
class _DirectionStats:
    frames: int = 0
    data_frames: int = 0
    retransmits: int = 0
    syn_retransmits: int = 0
    fin_retransmits: int = 0
    dup_acks: int = 0
    out_of_order: int = 0
    frame_bytes: int = 0
    unique_payload_bytes: int = 0
    max_frame_len: int = 0
    isn: int | None = None
    mss: int | None = None


@dataclass(frozen=True, slots=True)
class Flight:
    """A run of consecutive same-direction, non-retransmitted data frames in capture order."""

    direction: str
    segments: int
    payload_bytes: int
    wire_bytes: int
    first_ts_ns: int
    last_ts_ns: int

    def extended_by(self, payload_len: int, wire_len: int, ts_ns: int) -> Flight:
        """Return the flight with one more segment appended."""
        return Flight(
            self.direction,
            self.segments + 1,
            self.payload_bytes + payload_len,
            self.wire_bytes + wire_len,
            self.first_ts_ns,
            ts_ns,
        )


@dataclass(frozen=True, slots=True)
class FlowSummary:
    """Everything :class:`TcpFlowAnalyzer` derives from one trial's frames."""

    client_port: int | None
    packets: tuple[CapturedPacket, ...]
    flights: tuple[Flight, ...]
    foreign_frames: int
    saw_syn: bool
    saw_synack: bool
    saw_fin: bool
    saw_rst: bool
    first_ts_ns: int | None
    last_ts_ns: int | None
    syn_to_synack_ns: int | None
    syn_mss: int | None
    synack_mss: int | None
    frames_c2s: int
    frames_s2c: int
    data_frames_c2s: int
    data_frames_s2c: int
    retransmits_c2s: int
    retransmits_s2c: int
    syn_retransmits: int
    fin_retransmits: int
    dup_acks: int
    out_of_order: int
    frame_bytes_c2s: int
    frame_bytes_s2c: int
    unique_payload_c2s: int
    unique_payload_s2c: int
    max_frame_len: int
    c2s_segments: tuple[tuple[int, bytes], ...]
    s2c_segments: tuple[tuple[int, bytes], ...]

    @property
    def direction_changes(self) -> int:
        """Number of flights minus one (0 when there is no data at all)."""
        return max(0, len(self.flights) - 1)

    @property
    def retransmit_count(self) -> int:
        """Data + SYN + FIN retransmissions over both directions (lower bound at a post-qdisc tap)."""
        return self.retransmits_c2s + self.retransmits_s2c + self.syn_retransmits + self.fin_retransmits

    @property
    def in_flow_frames(self) -> int:
        """Total in-flow frames, both directions."""
        return self.frames_c2s + self.frames_s2c

    def first_flight(self, direction: str) -> Flight | None:
        """The first flight in ``direction`` (the server's first flight for ``"s2c"``)."""
        for flight in self.flights:
            if flight.direction == direction:
                return flight
        return None


class TcpFlowAnalyzer:
    """Classify one trial's TCP frames into a single flow and derive the packet-level metrics.

    Rules (pcap-analysis.md §2.3): a payload-bearing frame whose byte range
    overlaps bytes already captured in its direction is a retransmission; a
    payload-bearing frame filling a hole below the high-water mark is an
    out-of-order original (counted as data, never as a retransmit); a second
    SYN/SYN-ACK is a SYN retransmission; a FIN whose sequence number
    (``rel + payload_len``, the FIN follows any payload it rides on) was already
    seen in that direction is a FIN retransmission (not double-counted when the
    frame is already a data retransmission); a pure ACK repeating the previous
    ACK number with an unchanged, non-zero window is a duplicate ACK (a window
    update or a zero-window ACK is not). Every frame counted in
    ``retransmit_count`` (data, SYN or FIN) carries ``is_retransmit=True``.
    """

    def __init__(self, client_ip: str, server_ip: str, server_port: int) -> None:
        self.client_ip = client_ip
        self.server_ip = server_ip
        self.server_port = server_port

    def find_client_port(self, frames: Sequence[TcpFrame]) -> int | None:
        """Learn the ephemeral client port from the first SYN, else from any frame touching the server port."""
        for f in frames:
            if f.is_syn and not f.is_ack and f.src == self.client_ip and f.dst == self.server_ip and f.dport == self.server_port:
                return f.sport
        for f in frames:
            if f.src == self.client_ip and f.dst == self.server_ip and f.dport == self.server_port:
                return f.sport
            if f.src == self.server_ip and f.sport == self.server_port and f.dst == self.client_ip:
                return f.dport
        return None

    def direction(self, f: TcpFrame, client_port: int) -> str | None:
        """``"c2s"``/``"s2c"`` on the full 4-tuple, ``None`` for a foreign frame."""
        if (f.src, f.sport, f.dst, f.dport) == (self.client_ip, client_port, self.server_ip, self.server_port):
            return C2S
        if (f.src, f.sport, f.dst, f.dport) == (self.server_ip, self.server_port, self.client_ip, client_port):
            return S2C
        return None

    def analyze(self, frames: Sequence[TcpFrame], *, client_port: int | None = None) -> FlowSummary:
        """Single pass over ``frames`` in capture order."""
        if client_port is None:
            client_port = self.find_client_port(frames)
        stats = {C2S: _DirectionStats(), S2C: _DirectionStats()}
        ranges = {C2S: ByteRangeSet(), S2C: ByteRangeSet()}
        last_ack: dict[str, int | None] = {C2S: None, S2C: None}
        last_win: dict[str, int | None] = {C2S: None, S2C: None}
        # RFC 7323 §2.2: the window field of a SYN segment is never scaled, so it cannot be compared
        # with a later ACK's (scaled) window.  After a SYN-ACK only the ACK number can be compared --
        # otherwise the server's first SACK for a lost ClientHello segment is never a dup ACK
        # (DESIGN.md §13.34).
        last_was_syn: dict[str, bool] = {C2S: False, S2C: False}
        fin_seen: dict[str, set[int]] = {C2S: set(), S2C: set()}
        segments: dict[str, list[tuple[int, bytes]]] = {C2S: [], S2C: []}
        packets: list[CapturedPacket] = []
        flights: list[Flight] = []
        foreign = 0
        saw_syn = saw_synack = saw_fin = saw_rst = False
        syn_ts: int | None = None
        synack_ts: int | None = None

        for f in frames:
            d = self.direction(f, client_port) if client_port is not None else None
            if d is None:
                foreign += 1
                continue
            st = stats[d]
            st.frames += 1
            st.frame_bytes += f.frame_len
            st.max_frame_len = max(st.max_frame_len, f.frame_len)
            if f.is_rst:
                saw_rst = True
            if f.is_fin:  # a FIN may ride on a data segment (Linux tcp_send_fin tacks it onto the last skb)
                saw_fin = True
            is_retx = ooo = dup = False
            if f.is_syn:
                if st.isn is None:
                    st.isn = f.seq
                    st.mss = f.mss
                    if d == C2S:
                        saw_syn = True
                        syn_ts = f.ts_ns
                    else:
                        saw_synack = True
                        synack_ts = f.ts_ns
                else:
                    st.syn_retransmits += 1
                    is_retx = True
            if st.isn is None:  # no SYN captured in this direction: anchor on the first frame
                st.isn = (f.seq - 1) & 0xFFFFFFFF
            rel = (f.seq - st.isn) & 0xFFFFFFFF  # SYN occupies rel 0; first payload byte is rel 1
            if f.payload_len:
                covered, new = ranges[d].add(rel, rel + f.payload_len)
                if covered:
                    is_retx = True
                    st.retransmits += 1
                else:
                    if rel < ranges[d].max_end - f.payload_len:  # filled a hole below the high-water mark
                        ooo = True
                        st.out_of_order += 1
                    st.data_frames += 1
                    if flights and flights[-1].direction == d:
                        flights[-1] = flights[-1].extended_by(f.payload_len, f.frame_len, f.ts_ns)
                    else:
                        flights.append(Flight(d, 1, f.payload_len, f.frame_len, f.ts_ns, f.ts_ns))
                st.unique_payload_bytes += new
                segments[d].append((rel, f.payload))
            elif f.is_pure_ack and f.is_ack:
                # RFC 5681 (duplicate ACK) / Wireshark: same ACK number, unchanged non-zero window,
                # no payload. A window update or a zero-window ACK is not a duplicate ACK.
                same_window = f.win == last_win[d] or last_was_syn[d]
                if last_ack[d] is not None and f.ack == last_ack[d] and same_window and f.win != 0:
                    dup = True
                    st.dup_acks += 1
            if f.is_fin:
                fin_rel = rel + f.payload_len  # the FIN occupies the sequence number after any payload
                if fin_rel in fin_seen[d] and not is_retx:  # an FIN+data repeat is already a data retransmit
                    st.fin_retransmits += 1
                    is_retx = True
                fin_seen[d].add(fin_rel)
            if f.is_ack:
                last_ack[d] = f.ack
                last_win[d] = f.win
                last_was_syn[d] = f.is_syn
            packets.append(
                CapturedPacket(
                    sequence=len(packets),
                    direction=d,
                    size_bytes=f.frame_len,
                    timestamp_ns=f.ts_ns,
                    is_retransmit=is_retx,
                    payload_len=f.payload_len,
                    tcp_flags=f.flags,
                    rel_seq=rel,
                    is_out_of_order=ooo,
                    is_dup_ack=dup,
                )
            )

        ts_all = [p.timestamp_ns for p in packets]
        c, s = stats[C2S], stats[S2C]
        return FlowSummary(
            client_port=client_port,
            packets=tuple(packets),
            flights=tuple(flights),
            foreign_frames=foreign,
            saw_syn=saw_syn,
            saw_synack=saw_synack,
            saw_fin=saw_fin,
            saw_rst=saw_rst,
            first_ts_ns=min(ts_all) if ts_all else None,
            last_ts_ns=max(ts_all) if ts_all else None,
            syn_to_synack_ns=(synack_ts - syn_ts) if (syn_ts is not None and synack_ts is not None) else None,
            syn_mss=c.mss if saw_syn else None,
            synack_mss=s.mss if saw_synack else None,
            frames_c2s=c.frames,
            frames_s2c=s.frames,
            data_frames_c2s=c.data_frames,
            data_frames_s2c=s.data_frames,
            retransmits_c2s=c.retransmits,
            retransmits_s2c=s.retransmits,
            syn_retransmits=c.syn_retransmits + s.syn_retransmits,
            fin_retransmits=c.fin_retransmits + s.fin_retransmits,
            dup_acks=c.dup_acks + s.dup_acks,
            out_of_order=c.out_of_order + s.out_of_order,
            frame_bytes_c2s=c.frame_bytes,
            frame_bytes_s2c=s.frame_bytes,
            unique_payload_c2s=c.unique_payload_bytes,
            unique_payload_s2c=s.unique_payload_bytes,
            max_frame_len=max(c.max_frame_len, s.max_frame_len),
            c2s_segments=tuple(segments[C2S]),
            s2c_segments=tuple(segments[S2C]),
        )


# --------------------------------------------------------------------------- TLS records

TLS_CCS: Final[int] = 20
_CCS_RECORD_LEN: Final[int] = 6
"""Wire length of a TLS 1.3 middlebox-compat change_cipher_spec record (5-byte header + 1)."""
TLS_ALERT: Final[int] = 21
TLS_HANDSHAKE: Final[int] = 22
TLS_APPDATA: Final[int] = 23
HS_CLIENT_HELLO: Final[int] = 1
HS_SERVER_HELLO: Final[int] = 2
HRR_RANDOM: Final[bytes] = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
EXT_SUPPORTED_GROUPS: Final[int] = 10
EXT_KEY_SHARE: Final[int] = 51
NAMED_GROUPS: Final[Mapping[int, str]] = MappingProxyType(
    {  # rustls 0.23.45 msgs/enums.rs
        0x001D: "X25519",
        0x0017: "secp256r1",
        0x0018: "secp384r1",
        0x0200: "MLKEM512",
        0x0201: "MLKEM768",
        0x0202: "MLKEM1024",
        0x11EC: "X25519MLKEM768",
        0x11EB: "SecP256r1MLKEM768",
        0x11ED: "SecP384r1MLKEM1024",
    }
)
MAX_RECORD_BODY: Final[int] = 16384 + 256
_VALID_CONTENT_TYPES: Final[frozenset[int]] = frozenset({TLS_CCS, TLS_ALERT, TLS_HANDSHAKE, TLS_APPDATA})


@dataclass(frozen=True, slots=True)
class TlsRecord:
    """One TLS record header found in a reassembled direction stream."""

    offset: int
    content_type: int
    legacy_version: int
    body_len: int
    complete: bool
    handshake_type: int | None

    @property
    def wire_len(self) -> int:
        """Record length including its 5-byte header."""
        return 5 + self.body_len


@dataclass(frozen=True, slots=True)
class ReassembledStream:
    """Contiguous prefix of one direction's payload, from relative sequence 1."""

    data: bytes
    gap_at: int | None
    mismatched_overlap: bool


def reassemble(segments: Iterable[tuple[int, bytes]]) -> ReassembledStream:
    """Build the contiguous prefix from rel seq 1, de-duplicated by sequence range.

    Fully old bytes (retransmits) are skipped after being compared with the
    original; a partial overlap contributes only its new tail; a hole stops the
    prefix and is reported as ``gap_at``.
    """
    buf = bytearray()
    expected = 1
    gap_at: int | None = None
    mismatch = False
    for start, payload in sorted(segments, key=lambda s: s[0]):
        end = start + len(payload)
        if end <= expected:
            off = start - 1
            if buf[off : off + len(payload)] != payload:
                mismatch = True
            continue
        if start > expected:
            gap_at = expected
            break
        overlap = expected - start
        if overlap and buf[start - 1 : expected - 1] != payload[:overlap]:
            mismatch = True
        buf += payload[overlap:]
        expected = end
    return ReassembledStream(bytes(buf), gap_at, mismatch)


def scan_records(stream: bytes) -> list[TlsRecord]:
    """Walk TLS record headers; stops (desynchronised) at the first invalid header."""
    records: list[TlsRecord] = []
    off = 0
    while off + 5 <= len(stream):
        ctype = stream[off]
        ver, blen = struct.unpack(">HH", stream[off + 1 : off + 5])
        if ctype not in _VALID_CONTENT_TYPES or not (0x0300 <= ver <= 0x0304) or blen > MAX_RECORD_BODY:
            break
        complete = off + 5 + blen <= len(stream)
        hs_type = stream[off + 5] if (ctype == TLS_HANDSHAKE and blen >= 1 and complete) else None
        records.append(TlsRecord(off, ctype, ver, blen, complete, hs_type))
        off += 5 + blen
    return records


def _scan_consumed(records: Sequence[TlsRecord]) -> int:
    return records[-1].offset + records[-1].wire_len if records else 0


def _u16(b: bytes, i: int) -> int:
    return struct.unpack(">H", b[i : i + 2])[0]


def parse_client_hello(body: bytes) -> dict[str, list[Any]]:
    """Parse a ClientHello handshake message (4-byte header included).

    Returns ``supported_groups`` (list of ints), ``key_shares`` (list of
    ``(group, share_len)``) and ``extensions`` (extension types in order).
    Raises ``ValueError`` when the first byte is not ClientHello.
    """
    if not body or body[0] != HS_CLIENT_HELLO:
        raise ValueError("not a ClientHello")
    i = 4 + 2 + 32  # header, legacy_version, random
    i += 1 + body[i]  # session_id
    i += 2 + _u16(body, i)  # cipher_suites
    i += 1 + body[i]  # compression_methods
    ext_end = i + 2 + _u16(body, i)
    i += 2
    out: dict[str, list[Any]] = {"supported_groups": [], "key_shares": [], "extensions": []}
    while i + 4 <= ext_end:
        et, el = _u16(body, i), _u16(body, i + 2)
        data = body[i + 4 : i + 4 + el]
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


def parse_server_hello(body: bytes) -> dict[str, Any]:
    """Parse a ServerHello: ``is_hrr`` (random == HRR sentinel), ``selected_group``, ``key_exchange_len``."""
    if not body or body[0] != HS_SERVER_HELLO:
        raise ValueError("not a ServerHello")
    random_ = body[6:38]
    i = 38
    i += 1 + body[i]  # session_id echo
    i += 2 + 1  # cipher_suite, compression
    ext_end = i + 2 + _u16(body, i)
    i += 2
    out: dict[str, Any] = {"is_hrr": random_ == HRR_RANDOM, "selected_group": None, "key_exchange_len": None}
    while i + 4 <= ext_end:
        et, el = _u16(body, i), _u16(body, i + 2)
        data = body[i + 4 : i + 4 + el]
        if et == EXT_KEY_SHARE and el >= 2:
            out["selected_group"] = _u16(data, 0)
            out["key_exchange_len"] = _u16(data, 2) if el >= 4 else None  # HRR carries only the group
        i += 4 + el
    return out


@dataclass(frozen=True, slots=True)
class TlsSummary:
    """TLS-level cross-check quantities derived from the reassembled streams."""

    client_hello_bytes: int | None
    server_flight_bytes: int | None
    server_flight_records: tuple[TlsRecord, ...]
    server_flight_aligned: bool | None
    client_records: tuple[TlsRecord, ...]
    server_records: tuple[TlsRecord, ...]
    ch_key_shares: tuple[tuple[int, int], ...]
    ch_supported_groups: tuple[int, ...]
    sh_selected_group: int | None
    hello_retry_request: bool | None
    c2s_gap_at: int | None
    s2c_gap_at: int | None
    c2s_stream_len: int
    s2c_stream_len: int
    parse_errors: tuple[str, ...]


class TlsRecordScanner:
    """Reassemble both directions of a flow and scan the TLS records (pcap-analysis.md §3)."""

    def summarize(self, flow: FlowSummary) -> TlsSummary:
        """Compute the TLS cross-check quantities for ``flow``."""
        errors: list[str] = []
        c = reassemble(flow.c2s_segments)
        s = reassemble(flow.s2c_segments)
        if c.mismatched_overlap or s.mismatched_overlap:
            errors.append("retransmitted bytes differ from the original")
        crec, srec = scan_records(c.data), scan_records(s.data)
        # A stream whose scan stopped with >= 5 unread bytes hit an invalid record header.
        if len(c.data) - _scan_consumed(crec) >= 5:
            errors.append("client record scan desynchronised")
        if len(s.data) - _scan_consumed(srec) >= 5:
            errors.append("server record scan desynchronised")

        ch_bytes: int | None = None
        ch_info: dict[str, list[Any]] = {"key_shares": [], "supported_groups": []}
        if crec and crec[0].content_type == TLS_HANDSHAKE and crec[0].handshake_type == HS_CLIENT_HELLO and crec[0].complete:
            ch_bytes = crec[0].wire_len
            try:
                ch_info = parse_client_hello(c.data[5 : 5 + crec[0].body_len])
            except (IndexError, struct.error, ValueError):
                errors.append("ClientHello body parse failed")
        else:
            errors.append("first client record is not a complete ClientHello")

        sh_info: dict[str, Any] = {"is_hrr": None, "selected_group": None}
        if srec and srec[0].content_type == TLS_HANDSHAKE and srec[0].handshake_type == HS_SERVER_HELLO and srec[0].complete:
            try:
                sh_info = parse_server_hello(s.data[5 : 5 + srec[0].body_len])
            except (IndexError, struct.error, ValueError):
                errors.append("ServerHello body parse failed")
        elif len(s.data) >= 5:
            errors.append("first server record is not a complete ServerHello")

        flight = flow.first_flight(S2C)
        flight_bytes = flight.payload_bytes if flight is not None else None
        flight_records: tuple[TlsRecord, ...] = ()
        aligned: bool | None = None
        if flight_bytes is not None:
            flight_records = tuple(r for r in srec if r.offset + r.wire_len <= flight_bytes)
            aligned = sum(r.wire_len for r in flight_records) == flight_bytes
        return TlsSummary(
            client_hello_bytes=ch_bytes,
            server_flight_bytes=flight_bytes,
            server_flight_records=flight_records,
            server_flight_aligned=aligned,
            client_records=tuple(crec),
            server_records=tuple(srec),
            ch_key_shares=tuple((int(g), int(n)) for g, n in ch_info["key_shares"]),
            ch_supported_groups=tuple(int(g) for g in ch_info["supported_groups"]),
            sh_selected_group=sh_info["selected_group"],
            hello_retry_request=sh_info["is_hrr"],
            c2s_gap_at=c.gap_at,
            s2c_gap_at=s.gap_at,
            c2s_stream_len=len(c.data),
            s2c_stream_len=len(s.data),
            parse_errors=tuple(errors),
        )


# --------------------------------------------------------------------------- first-flight loss attribution
#
# DESIGN.md §13.38.  The tap is post-qdisc on the client veth, so a frame netem dropped NEVER appears
# in the pcap -- in either direction -- and its repair appears exactly once.  A first-pass hole is
# therefore not visible as "a frame sent twice"; it is visible as a segment that turns up LATE:
#
# * out of order (a higher-sequence segment of the same flight was seen first: netem without jitter
#   preserves order, so the lower one's original must have been dropped), or
# * in order but after a gap no back-to-back burst can explain (the tail case: nothing after it to
#   betray the hole, only the timer that repaired it).
#
# Timing references, all on the tap's own clock: a c2s frame is stamped half an RTT after the client
# sent it, an s2c frame when it reaches the client.  So "the peer reacts to a frame the tap saw at t"
# shows up at about t + RTT/2 in either direction.

RECOVERY_FAST: Final[str] = "fast"
"""The first repair came within ~1.6 RTT of the original: SACK/RACK (or dup-ACK) fast recovery."""
RECOVERY_TLP: Final[str] = "tlp"
"""Later than fast recovery but well short of the socket's RTO: a tail loss probe (2·SRTT + 2 jiffies)."""
RECOVERY_RTO: Final[str] = "rto"
"""At least ¾ of the socket's retransmission timeout after the original: the RTO fired."""
RECOVERY_UNKNOWN: Final[str] = "unknown"
"""A hole was found but there was no timing reference (no RTT, no surviving original) to classify it."""
RECOVERY_MODES: Final[frozenset[str]] = frozenset({RECOVERY_FAST, RECOVERY_TLP, RECOVERY_RTO, RECOVERY_UNKNOWN})

FAST_RECOVERY_RTT_FACTOR: Final[float] = 1.6
"""Fast recovery repairs a hole one RTT (the SACK's round trip) plus RACK's reordering window
(min_rtt/4) after the original: ~1.25 RTT measured; 1.6 leaves headroom without reaching TLP (>= 2 RTT)."""
FAST_RECOVERY_SLACK_NS: Final[int] = 2_000_000
"""Absolute slack on the fast threshold so scheduling noise at a ~0 ms RTT is not read as a TLP
(Linux's TLP adds at least TCP_TIMEOUT_MIN = 2 jiffies = 8 ms at HZ=250, so 2 ms stays clear of it)."""
RTO_FRACTION: Final[float] = 0.75
"""A repair at least this fraction of the socket's RTO after the original is classed as a timeout."""
LINUX_RTO_MIN_NS: Final[int] = 200_000_000
"""TCP_RTO_MIN: the RTO reference when the socket's own ``tcpi_rto`` is unknown is RTT + 200 ms."""
BURST_GAP_MIN_NS: Final[int] = 2_000_000
"""Smallest gap between consecutive in-order segments read as "not the same burst"; the actual
threshold is max(this, RTT/2) -- far above back-to-back spacing, far below any timer (TLP >= 2 RTT + 8 ms)."""
ANCHOR_SLACK_NS: Final[Mapping[str, int]] = MappingProxyType({C2S: 5_000_000, S2C: 25_000_000})
"""Extra allowance between the anchor event and a flight's first original: the client writes its
ClientHello right after connect() returns (sub-ms); the server must first run the key exchange and sign.

Exceeding it only makes the flight's head a SUSPECT (:attr:`FlightAttribution.head_repair`): compute
time varies by kex, certificate and chain, so a late head is confirmed as a repair only by the sender's
own retransmission counter or, without one, by a timer-sized delay (DESIGN.md §13.38)."""
SYN_RTO_INIT_NS: Final[int] = 1_000_000_000
"""TCP_TIMEOUT_INIT: the SYN / SYN-ACK retransmission timer.  A connect() that took more than half
of it beyond the RTT lost something in the SYN exchange, even when the pcap cannot show it."""


def classify_recovery(delay_ns: int | None, rtt_ns: int | None, rto_ns: int | None = None) -> str | None:
    """Classify a first retransmission by how long after its (lost) original it appeared.

    ``delay_ns`` is that gap on the tap's clock, ``rtt_ns`` the trial's RTT (SYN RTT when clean),
    ``rto_ns`` the sending socket's ``tcpi_rto`` (RTT + 200 ms when unknown).  Returns ``None`` when
    there is no delay to classify and :data:`RECOVERY_UNKNOWN` when there is no RTT to compare it to.
    """
    if delay_ns is None:
        return None
    if rtt_ns is None or rtt_ns < 0:
        return RECOVERY_UNKNOWN
    if delay_ns <= FAST_RECOVERY_RTT_FACTOR * rtt_ns + FAST_RECOVERY_SLACK_NS:
        return RECOVERY_FAST
    reference = rto_ns if rto_ns else rtt_ns + LINUX_RTO_MIN_NS
    if delay_ns >= RTO_FRACTION * reference:
        return RECOVERY_RTO
    return RECOVERY_TLP


@dataclass(frozen=True, slots=True)
class FlightAttribution:
    """Which segments of one first flight were lost on the first pass, and how the first hole was repaired.

    ``segments`` is the flight's data-segment count (segment boundaries are the start sequence numbers
    observed on the wire), ``lost`` the 0-based indices of the segments whose original never reached
    the tap, ``first_retx_delay_ns`` the gap between the earliest repair and the time its original
    would have been seen (``None`` when nothing was lost or there was no reference).
    """

    direction: str
    segments: int
    lost: tuple[int, ...]
    first_retx_delay_ns: int | None
    head_repair: FlightAttribution | None = None
    """The attribution IF the flight's late head is a repair rather than a late first send.

    Set when the earliest in-order segment(s) reached the tap later than the anchor allows with no
    on-time segment before them.  The pcap alone cannot tell a lost-and-repaired head from a sender
    that was simply slow (the server's key exchange and signature, a busy host), so ``lost`` treats
    the head as on time and :meth:`resolve` picks this alternative only on independent evidence."""
    head_delay_ns: int | None = None
    """How far after the anchor the suspect head reached the tap (``None`` without a suspect)."""

    def resolve(self, *, total_retrans: int | None, phase_retrans: int = 0,
                rtt_ns: int | None = None, rto_ns: int | None = None) -> FlightAttribution:
        """The final attribution given the sender's own ``tcpi_total_retrans``.

        A sender that retransmitted nothing lost nothing: ``total_retrans == 0`` clears every hole.
        A suspect head (:attr:`head_repair`) is accepted when the sender's retransmissions, less the
        ``phase_retrans`` it spent on the SYN exchange, cover every hole of that alternative; when the
        counter is unknown (Darwin, missing tcp_info) only a timer-sized delay accepts it -- at least
        :data:`RTO_FRACTION` of the sender's RTO (RTT + 200 ms without one), which a lone outstanding
        packet's TLP (2·SRTT + rto_min) also meets.  Never a cascade: the head decides for its run.
        """
        base = FlightAttribution(self.direction, self.segments, self.lost, self.first_retx_delay_ns)
        if total_retrans == 0:
            return FlightAttribution(self.direction, self.segments, (), None)
        alt = self.head_repair
        if alt is None or self.head_delay_ns is None:
            return base
        if total_retrans is not None:
            accepted = total_retrans - phase_retrans >= len(alt.lost)
        elif rtt_ns is None and rto_ns is None:
            accepted = False
        else:
            reference = rto_ns if rto_ns else (rtt_ns or 0) + LINUX_RTO_MIN_NS
            accepted = self.head_delay_ns >= RTO_FRACTION * reference
        return alt if accepted else base

    @property
    def lost_count(self) -> int:
        """Number of first-pass holes."""
        return len(self.lost)

    @property
    def head_lost(self) -> bool:
        """The flight's first segment was lost (repairable by SACK/RACK when a later one arrives)."""
        return 0 in self.lost

    @property
    def tail_lost(self) -> bool:
        """The flight's LAST segment was lost (nothing after it to trigger SACK: a timer must repair it)."""
        return self.segments > 0 and (self.segments - 1) in self.lost

    def recovery_mode(self, rtt_ns: int | None, rto_ns: int | None = None) -> str | None:
        """:func:`classify_recovery` of the first repair; ``None`` when nothing was lost."""
        if not self.lost:
            return None
        if self.first_retx_delay_ns is None:
            return RECOVERY_UNKNOWN
        return classify_recovery(self.first_retx_delay_ns, rtt_ns, rto_ns)


@dataclass(frozen=True, slots=True)
class SynPhase:
    """What the tap shows of the SYN exchange.

    ``syn_retransmits`` / ``synack_retransmits`` count the extra SYNs / SYN-ACKs that reached the tap
    (a client SYN netem dropped is invisible: only its repair, one second later, is captured).
    ``syn_rtt_ns`` is 2 x (SYN-ACK arrival - SYN at the tap) -- the tap sees a c2s frame half an RTT
    after it was sent -- and ``None`` when either was repeated, because then the pair is ambiguous.
    """

    syn_retransmits: int
    synack_retransmits: int
    syn_rtt_ns: int | None

    def lost(self, tcp_connect_ns: int | None = None, rtt_ns: int | None = None) -> bool | None:
        """Whether the SYN exchange lost a packet.

        ``True`` on any visible repeat, or when ``tcp_connect_ns`` (the client's own connect() time)
        exceeds the RTT by more than half the 1 s SYN timer -- the signature of a client SYN dropped
        before the tap.  ``False`` when the connect time rules that out; ``None`` when it is unknown
        and nothing was visibly repeated (a hidden SYN drop cannot be excluded from the pcap alone).
        """
        if self.syn_retransmits or self.synack_retransmits:
            return True
        if tcp_connect_ns is None:
            return None
        reference = self.syn_rtt_ns if self.syn_rtt_ns is not None else (rtt_ns or 0)
        return tcp_connect_ns - reference > SYN_RTO_INIT_NS // 2


@dataclass(frozen=True, slots=True)
class FirstFlightSummary:
    """Per-trial loss attribution of the ClientHello flight, the server's first flight and the SYN exchange."""

    client: FlightAttribution | None
    server: FlightAttribution | None
    syn: SynPhase
    rtt_ns: int | None
    """The RTT the classification uses: the clean SYN RTT, else the caller's hint, else ``None``."""

    def row_dict(self, *, client_rto_us: int | None = None, server_rto_us: int | None = None,
                 tcp_connect_ns: int | None = None, client_total_retrans: int | None = None,
                 server_total_retrans: int | None = None) -> dict[str, Any]:
        """The schema-v4 ``trials`` columns (DESIGN.md §13.38), keyed by column name.

        ``client_rto_us`` / ``server_rto_us`` are each socket's ``tcpi_rto`` (the client repairs the
        ClientHello, the server its own flight); ``tcp_connect_ns`` is the client's connect() time,
        the only witness of a client SYN dropped before the tap.  ``client_total_retrans`` /
        ``server_total_retrans`` are each socket's ``tcpi_total_retrans``: they settle whether a late
        flight head was lost or merely sent late (:meth:`FlightAttribution.resolve`).
        """
        syn_lost = self.syn.lost(tcp_connect_ns, self.rtt_ns)
        # Retransmissions each sender spent on the SYN exchange, which the first flights cannot claim:
        # the client's repeated SYNs (a hidden SYN drop counts once), the server's repeated SYN-ACKs.
        client_phase = self.syn.syn_retransmits or (
            1 if syn_lost and not self.syn.synack_retransmits else 0)
        server_phase = self.syn.synack_retransmits
        out: dict[str, Any] = {}
        for prefix, raw, rto_us, retrans, phase in (
                ("ch", self.client, client_rto_us, client_total_retrans, client_phase),
                ("sf", self.server, server_rto_us, server_total_retrans, server_phase)):
            if raw is None:
                out.update({f"{prefix}_{k}": None for k in (
                    "segments", "lost_segments", "lost_count", "head_lost", "tail_lost",
                    "recovery_mode", "recovery_delay_us")})
                continue
            flight = raw.resolve(total_retrans=retrans, phase_retrans=phase, rtt_ns=self.rtt_ns,
                                 rto_ns=rto_us * 1000 if rto_us else None)
            out[f"{prefix}_segments"] = flight.segments
            out[f"{prefix}_lost_segments"] = "[" + ",".join(str(i) for i in flight.lost) + "]"
            out[f"{prefix}_lost_count"] = flight.lost_count
            out[f"{prefix}_head_lost"] = flight.head_lost
            out[f"{prefix}_tail_lost"] = flight.tail_lost
            out[f"{prefix}_recovery_mode"] = flight.recovery_mode(
                self.rtt_ns, rto_us * 1000 if rto_us else None)
            out[f"{prefix}_recovery_delay_us"] = (
                flight.first_retx_delay_ns // 1000 if flight.lost and flight.first_retx_delay_ns is not None else None)
        out["syn_retransmits"] = self.syn.syn_retransmits
        out["synack_retransmits"] = self.syn.synack_retransmits
        out["syn_phase_loss"] = syn_lost
        out["syn_rtt_us"] = self.syn.syn_rtt_ns // 1000 if self.syn.syn_rtt_ns is not None else None
        return out


FIRST_FLIGHT_COLUMNS: Final[tuple[str, ...]] = tuple(
    FirstFlightSummary(None, None, SynPhase(0, 0, None), None).row_dict()
)
"""Every column :meth:`FirstFlightSummary.row_dict` emits (the schema-v4 ``trials`` additions)."""


def _is_syn(p: CapturedPacket) -> bool:
    return bool(p.tcp_flags & dpkt.tcp.TH_SYN)


def _is_ack(p: CapturedPacket) -> bool:
    return bool(p.tcp_flags & dpkt.tcp.TH_ACK)


def _syn_phase(packets: Sequence[CapturedPacket]) -> SynPhase:
    syns = [p for p in packets if p.direction == C2S and _is_syn(p) and not _is_ack(p)]
    synacks = [p for p in packets if p.direction == S2C and _is_syn(p) and _is_ack(p)]
    syn_rtt: int | None = None
    if len(syns) == 1 and len(synacks) == 1 and synacks[0].timestamp_ns >= syns[0].timestamp_ns:
        syn_rtt = 2 * (synacks[0].timestamp_ns - syns[0].timestamp_ns)
    return SynPhase(max(0, len(syns) - 1), max(0, len(synacks) - 1), syn_rtt)


def _attribute_flight(
    packets: Sequence[CapturedPacket],
    direction: str,
    end: int,
    *,
    anchor_ns: int | None,
    rtt_ns: int | None,
) -> tuple[FlightAttribution | None, int | None]:
    """Attribute first-pass holes in ``direction``'s flight covering relative bytes ``[1, end)``.

    Returns the attribution (``None`` when the flight's bytes were never fully observed from byte 1)
    and the tap time at which the flight became complete (``None`` likewise).  ``anchor_ns`` is the
    tap time at which the flight's first original is expected (``None``: no anchor check).
    """
    frames = [p for p in packets if p.direction == direction and p.payload_len and 1 <= p.rel_seq < end]
    if not frames:
        return None, None
    starts = sorted({p.rel_seq for p in frames})
    if starts[0] != 1:
        return None, None
    first_ts: list[int] = []
    for start in starts:
        covering = [p.timestamp_ns for p in frames if p.rel_seq <= start < p.rel_seq + p.payload_len]
        first_ts.append(min(covering))
    # every byte must have been seen for the flight to be complete
    seen = ByteRangeSet()
    for p in frames:
        seen.add(p.rel_seq, min(end, p.rel_seq + p.payload_len))
    if not seen.covers(1, end):
        return None, None
    gap_ns = max(BURST_GAP_MIN_NS, (rtt_ns or 0) // 2)
    half_rtt = (rtt_ns or 0) // 2
    peer = S2C if direction == C2S else C2S
    peer_acks = [p.timestamp_ns for p in packets if p.direction == peer and _is_ack(p)]
    n = len(starts)
    limit = anchor_ns + gap_ns + ANCHOR_SLACK_NS[direction] if anchor_ns is not None else None

    def classify(head_is_repair: bool) -> tuple[tuple[int, ...], int | None, int | None]:
        """(lost, first repair delay, suspect head index).  ``head_is_repair`` False: a segment with no
        on-time predecessor is a late first send, whatever the anchor says; True: past the anchor's
        limit it is a repair, and so is every in-order segment after it (an original sent on time
        would have overtaken the repaired head)."""
        late = [False] * n
        suspect: int | None = None
        for i in range(n):
            overtaken_by = min((first_ts[j] for j in range(i + 1, n)), default=None)
            if overtaken_by is not None and overtaken_by < first_ts[i]:
                # A later segment beat it to the tap.  A repair needs the peer's SACK to make a round
                # trip first, so anything less than half an RTT behind is reordering (netem jitter).
                if first_ts[i] - overtaken_by > half_rtt:
                    late[i] = True  # its original was dropped
                continue
            prev = next((j for j in range(i - 1, -1, -1) if not late[j]), None)
            if prev is None:
                if limit is not None and first_ts[i] > limit:
                    suspect = i if suspect is None else suspect
                    late[i] = head_is_repair
                continue
            if first_ts[i] - first_ts[prev] <= gap_ns:
                continue
            if any(first_ts[prev] < a < first_ts[i] and first_ts[i] - a <= half_rtt + gap_ns for a in peer_acks):
                # Clocked out by the peer's ACK (a cwnd-limited send: a large flight beyond initcwnd,
                # or cwnd = 1 after a SYN timeout -- Linux tcp_init_transfer), not a repair: an
                # ACK-clocked segment reaches the tap RTT/2 after that ACK, a TLP >= 1.5 RTT + 8 ms.
                continue
            late[i] = True
        lost = tuple(i for i in range(n) if late[i])
        delay: int | None = None
        if lost:
            k = min(lost, key=lambda i: first_ts[i])
            below = next((j for j in range(k - 1, -1, -1) if not late[j]), None)
            above = next((j for j in range(k + 1, n) if not late[j]), None)
            if below is not None:
                reference: int | None = first_ts[below]
            elif above is not None:
                reference = first_ts[above]
            elif anchor_ns is not None:
                reference = anchor_ns
            else:
                reference = None
            if reference is not None:
                delay = max(0, first_ts[k] - reference)
        return lost, delay, suspect

    lost, delay, suspect = classify(head_is_repair=False)
    head_repair: FlightAttribution | None = None
    head_delay: int | None = None
    if suspect is not None and anchor_ns is not None:
        alt_lost, alt_delay, _ = classify(head_is_repair=True)
        head_repair = FlightAttribution(direction, n, alt_lost, alt_delay)
        head_delay = first_ts[suspect] - anchor_ns
    return FlightAttribution(direction, n, lost, delay, head_repair, head_delay), max(first_ts)


def attribute_first_flights(
    packets: Sequence[CapturedPacket],
    *,
    client_hello_bytes: int | None,
    rtt_hint_ns: int | None = None,
    guard_bytes: int | None = None,
    ccs_bytes: int | None = None,
) -> FirstFlightSummary:
    """Per-trial first-flight loss attribution from one flow's classified frames (DESIGN.md §13.38).

    ``client_hello_bytes`` is the ClientHello record's wire length (the client flight is relative bytes
    ``[1, 1 + client_hello_bytes)``); without it the client flight ends at the c2s high-water mark when
    the first server data arrives.  The server flight is every s2c byte seen before the client's
    second flight (its Finished) starts.  ``rtt_hint_ns`` (the configured RTT) stands in for the SYN
    RTT when the SYN exchange was repeated.  A segment clocked out by a peer ACK (cwnd-limited) is a
    new send, not a repair.

    The client's change_cipher_spec records directly after the ClientHello belong to neither flight
    (DESIGN.md §13.42): the tail guard (``tail_guard`` arms, written right after the hello) and
    rustls's own compatibility CCS (every other arm), which rustls writes the moment it processes
    the ServerHello -- i.e. after the server's FIRST segment, so when the server's tail is late
    (lost, or cwnd-limited) that 6-byte frame reaches the tap in the middle of the server flight.
    The second flight therefore starts at the first c2s data beyond the hello AND that CCS run which
    arrives after the first s2c data: in practice the client's Finished, which cannot leave before
    the whole server flight has arrived.  ``ccs_bytes`` is the run's length read off the client's
    byte stream (:func:`ccs_run_after_hello`); ``guard_bytes`` is the guard size the client
    reported, used when the stream could not be read and to keep the guard out of the ClientHello in
    the fallback without a hello length (the pre-reply high-water mark is trimmed by a guard that
    rode its own frame(s)).  Both ``None`` (or 0) with a parsed hello: the second flight starts at
    the first c2s data beyond the hello after the first s2c data.  Both ``None`` (or 0) WITHOUT a
    parsed hello: a lone 6-byte c2s frame starting at the hello's end after the first s2c data is
    taken as the compat CCS and skipped (no encrypted record is that short).
    """
    syn = _syn_phase(packets)
    rtt_ns = syn.syn_rtt_ns if syn.syn_rtt_ns is not None else rtt_hint_ns
    half_rtt = rtt_ns // 2 if rtt_ns is not None else None

    data = [p for p in packets if p.payload_len and p.rel_seq >= 1]
    guard = max(0, guard_bytes or 0)
    skip = max(guard, ccs_bytes or 0)  # the CCS run after the hello: guard and/or rustls's compat CCS
    if client_hello_bytes:
        ch_end: int | None = 1 + client_hello_bytes
    else:
        first_s2c = next((p.timestamp_ns for p in data if p.direction == S2C), None)
        pre = [(p.rel_seq, p.rel_seq + p.payload_len) for p in data
               if p.direction == C2S and (first_s2c is None or p.timestamp_ns < first_s2c)]
        ch_end = max(b for _, b in pre) if pre else None
        if ch_end is not None and guard > 0:
            # The guard rode its own frame(s) (MSG_EOR) right after the hello: trim it off the high-water
            # mark when a frame ends exactly where it starts and nothing straddles that boundary.  A guard
            # that netem dropped was not seen before the reply, so the mark is the hello's end already.
            cut = ch_end - guard
            if any(b == cut for _, b in pre) and all(a >= cut for a, b in pre if b > cut):
                ch_end = cut

    client: FlightAttribution | None = None
    ch_complete_ns: int | None = None
    if ch_end is not None:
        first_ch = next((p.timestamp_ns for p in data if p.direction == C2S and p.rel_seq < ch_end), None)
        synacks = [p.timestamp_ns for p in packets if p.direction == S2C and _is_syn(p) and _is_ack(p)
                   and (first_ch is None or p.timestamp_ns <= first_ch)]
        anchor = synacks[-1] + half_rtt if (synacks and half_rtt is not None) else None
        client, ch_complete_ns = _attribute_flight(
            packets, C2S, ch_end, anchor_ns=anchor, rtt_ns=rtt_ns)

    server: FlightAttribution | None = None
    # The client's second flight is its first data beyond the ClientHello AND the CCS run after it
    # (the tail guard, or rustls's compat CCS written on reading the ServerHello) that arrives AFTER
    # server data: c2s bytes past ch_end that precede every s2c byte belong to the first flight's
    # tail, and the CCS run is skipped outright, because it can reach the tap mid server flight (a
    # guard repaired by the client's timer; a compat CCS sent while the server's tail is still lost)
    # and would cut the server flight short, hiding exactly its tail losses (DESIGN.md §13.42).
    first_s2c_ts = next((p.timestamp_ns for p in data if p.direction == S2C), None)
    if not client_hello_bytes and skip == 0 and ch_end is not None and first_s2c_ts is not None:
        # Fallback without a hello length on a guard-less arm: no CCS run could be read off the byte
        # stream, so a lone 6-byte c2s frame starting exactly at the hello's end and seen after the
        # server's first data is taken as rustls's compat CCS and skipped.  No encrypted record is that
        # short (a Finished is >= 53 B), and a CCS coalesced with the Finished rides a longer frame.
        lone = next((p for p in data if p.direction == C2S and p.timestamp_ns > first_s2c_ts
                     and p.rel_seq + p.payload_len > ch_end), None)
        if lone is not None and lone.rel_seq == ch_end and lone.payload_len == _CCS_RECORD_LEN:
            skip = _CCS_RECORD_LEN
    second_from = ch_end + skip if ch_end is not None else None
    second_c2s = next((p.timestamp_ns for p in data
                       if p.direction == C2S and second_from is not None and p.rel_seq + p.payload_len > second_from
                       and first_s2c_ts is not None and p.timestamp_ns > first_s2c_ts), None)
    sf_ends = [p.rel_seq + p.payload_len for p in data
               if p.direction == S2C and (second_c2s is None or p.timestamp_ns < second_c2s)]
    if sf_ends:
        anchor = ch_complete_ns + half_rtt if (ch_complete_ns is not None and half_rtt is not None) else None
        server, _ = _attribute_flight(
            packets, S2C, max(sf_ends), anchor_ns=anchor, rtt_ns=rtt_ns)
    return FirstFlightSummary(client, server, syn, rtt_ns)


def pre_reply_ccs(flow: FlowSummary, client_records: Sequence[TlsRecord]) -> tuple[int, int]:
    """``(records, frames)``: client CCS records that left BEFORE the server's first data frame.

    The on-the-wire proof of the tail guard (DESIGN.md §13.42).  ``records`` counts the distinct
    client ``change_cipher_spec`` records whose bytes are covered by c2s data frames captured
    before the first s2c payload frame; ``frames`` counts those that rode ALONE in such a frame
    (frame range == record range, i.e. its own TCP segment).  rustls sends its own compatibility
    CCS only after processing the ServerHello, so on ``base`` both are 0 by construction; on a
    guard arm they equal the guard count when every guard left as its own segment, and
    ``records > frames`` means a guard was coalesced into a neighbouring segment.

    The tap is post-qdisc on the client (DESIGN §13.4): a guard netem dropped never appears, and
    its retransmission leaves after the server has replied, so under loss both numbers are LOWER
    bounds.  They are exact at 0 % loss, which is why every guard sweep keeps zero-loss cells.
    """
    first_reply = min(
        (p.timestamp_ns for p in flow.packets if p.direction == S2C and p.payload_len > 0),
        default=None,
    )
    # each packet carries its own relative sequence number and payload length, so the frame range is
    # read off the packet itself (no reliance on c2s_segments being index-aligned with the packets)
    spans = [
        (p.rel_seq, p.rel_seq + p.payload_len)
        for p in flow.packets
        if p.direction == C2S and p.payload_len > 0 and (first_reply is None or p.timestamp_ns < first_reply)
    ]
    records = frames = 0
    for rec in client_records:
        if rec.content_type != TLS_CCS or not rec.complete:
            continue
        start = rec.offset + 1  # stream offset 0 is relative sequence 1 (the SYN occupies 0)
        end = start + rec.wire_len
        covered = ByteRangeSet()
        for a, b in spans:
            if a < end and b > start:
                covered.add(max(a, start), min(b, end))
        if _covers(covered, start, end):
            records += 1
            if (start, end) in spans:
                frames += 1
    return records, frames


#: wire length of the ``srv_trailer`` record: a 1-byte TLS 1.3 application-data record (5-byte header +
#: 1 byte of data + 1 inner content type + 16-byte AEAD tag).  No other server record of a pqbench
#: handshake has this length (an encrypted close_notify is 24 B, every handshake record is larger).
SRV_TRAILER_RECORD_LEN: Final[int] = 23


def srv_trailer_wire(flow: FlowSummary, server_records: Sequence[TlsRecord]) -> tuple[int, int]:
    """``(records, frames)``: complete s2c application-data records of exactly 23 wire bytes, and how
    many of them rode ALONE in a captured s2c frame (frame range == record range: its own segment).

    The on-the-wire proof of the ``srv_trailer`` arm (DESIGN.md §13.47): 1 / 1 when the trailer left as
    its own segment, 1 / 0 when it was coalesced with the flight, 0 / 0 on ``base``.  The tap is on the
    client's veth, so a trailer lost on the path is not seen (only a retransmission of it, which the
    kernel may have collapsed): the numbers are exact at 0 % loss and in the ``srv_tail`` cells (only the
    flight's tail is dropped), which is where the pre-registered manipulation check reads them.
    """
    spans = {(p.rel_seq, p.rel_seq + p.payload_len) for p in flow.packets
             if p.direction == S2C and p.payload_len > 0}
    records = frames = 0
    for rec in server_records:
        if rec.content_type != TLS_APPDATA or not rec.complete or rec.wire_len != SRV_TRAILER_RECORD_LEN:
            continue
        start = rec.offset + 1  # stream offset 0 is relative sequence 1 (the SYN occupies 0)
        end = start + rec.wire_len
        covered = ByteRangeSet()
        for a, b in spans:
            if a < end and b > start:
                covered.add(max(a, start), min(b, end))
        if _covers(covered, start, end):
            records += 1
            if (start, end) in spans:
                frames += 1
    return records, frames


def ccs_run_after_hello(client_records: Sequence[TlsRecord], client_hello_bytes: int | None) -> int:
    """Bytes of the complete change_cipher_spec records that directly follow the ClientHello.

    In the client's reassembled byte stream, whenever they were sent: the tail guard on the guard
    arms (DESIGN.md §13.42), rustls's compatibility CCS on every other arm (6 B either way; 12 B for
    ``guard_ccs_x2``).  :func:`attribute_first_flights` skips this run when it looks for the client's
    second flight.  0 without a parsed hello length or when the hello is not followed by a CCS.
    """
    if not client_hello_bytes:
        return 0
    at = client_hello_bytes  # stream offset of the byte right after the hello (offset 0 = relative seq 1)
    total = 0
    for rec in sorted(client_records, key=lambda r: r.offset):
        if rec.offset < at:
            continue
        if rec.offset > at or rec.content_type != TLS_CCS or not rec.complete:
            break
        total += rec.wire_len
        at += rec.wire_len
    return total


def hello_timing(flow: FlowSummary, client_hello_bytes: int | None) -> tuple[int | None, int | None]:
    """``(hello_head_ns, hello_tail_ns)``: when the ClientHello's FIRST and LAST bytes first left the client.

    Both are measured from the first captured SYN-ACK (the client writes the hello as soon as the
    handshake completes) to the first captured c2s frame whose byte range covers relative sequence 1
    (the hello's first byte) and relative sequence ``client_hello_bytes`` (its last byte).  This is the
    ARM-AGNOSTIC tail-loss classifier of DESIGN §13.42 / configs/sweeps/sweep-guard.yaml S1: the tap is post-qdisc
    on the client (§13.4), so a frame netem dropped never appears and its retransmission is NOT
    flagged ``is_retransmit`` (nothing overlapping it was captured first).  What the capture does see
    on every arm alike is WHEN the byte first got out: one client-egress netem delay after the SYN-ACK
    on a clean trial (the tap sits after the client's qdisc), at least ~1 RTT later (SACK/RACK) or a
    full RTO later when that frame was lost -- so the classifier is "later than the zero-loss
    baseline of the same cell by more than half an RTT" (configs/sweeps/sweep-guard.yaml S1).  It does
    not depend on what follows the hello (the guard, or nothing), so the same rule selects the same
    trials on ``base`` and on the guard arms, and a lost guard alone never moves either number.

    For a one-segment hello the two coincide.  ``None`` when there is no SYN-ACK, no complete
    ClientHello, or the byte was never captured.
    """
    if not client_hello_bytes:
        return None, None
    synack = next(
        (p.timestamp_ns for p in flow.packets if p.direction == S2C and p.tcp_flags & dpkt.tcp.TH_SYN),
        None,
    )
    if synack is None:
        return None, None

    def first_cover(rel: int) -> int | None:
        for p in flow.packets:
            if p.direction == C2S and p.payload_len > 0 and p.rel_seq <= rel < p.rel_seq + p.payload_len:
                return p.timestamp_ns - synack
        return None

    return first_cover(1), first_cover(client_hello_bytes)


def _covers(ranges: ByteRangeSet, start: int, end: int) -> bool:
    """Whether ``ranges`` covers every byte of ``[start, end)``."""
    _, new = ranges.add(start, end)
    return new == 0


# --------------------------------------------------------------------------- summary

ANOMALY_CODES: Final[frozenset[str]] = frozenset(
    {
        "CAP_EMPTY",
        "CAP_NO_SYN",
        "CAP_NO_SYNACK",
        "CAP_TRUNCATED",
        "CAP_FOREIGN_FRAMES",
        "TLS_PARSE_FAIL",
        "TLS_STREAM_GAP",
        "MTU_OVERSIZE",
        "IP_FRAGMENTS",
        "MSS_MISMATCH",
        "HRR",
        "ARP_SEEN",
        "ICMP_SEEN",
        "NO_CLOSE",
    }
)
"""Anomaly codes the analyzer itself can emit (the runner appends KEX_MISMATCH,
FLIGHT_MISMATCH, HANDSHAKE_FASTER_THAN_RTT and CAP_KERNEL_DROPS)."""

CAPTURE_WARN_CODES: Final[frozenset[str]] = frozenset({"CAP_FOREIGN_FRAMES"})
"""``CAP_``-prefixed codes of warn tier that do NOT make a capture unusable.

Foreign frames are excluded from every metric by the 4-tuple match (the row and
packets of a capture with a stray RST are identical to the clean capture), so
they are recorded (``foreign_frames``, ``capture_issues``) but do not NULL the
packet columns or count toward the capture-failure abort threshold.
"""


def capture_usable(codes: Iterable[str]) -> bool:
    """The single ``capture_ok`` predicate: no ``CAP_``/``TLS_`` code outside :data:`CAPTURE_WARN_CODES`.

    Shared with the sweep, which evaluates it over the analyzer codes plus the
    runner-appended ones (``CAP_KERNEL_DROPS``, ``CAP_START_FAILED``,
    ``CAP_STOP_FAILED``, ``CAP_ANALYZE_FAILED``).
    """
    return not any(code.startswith(("CAP_", "TLS_")) and code not in CAPTURE_WARN_CODES for code in codes)


@dataclass(frozen=True, slots=True)
class CaptureSummary:
    """Packet-level metrics of one trial (semantics fixed by DESIGN.md §7 / decisions §13.3).

    ``packet_count_*`` counts every in-flow TCP frame (SYN, ACK, FIN, RST, data,
    retransmits); ``data_packet_count_*`` only payload-bearing, non-retransmitted
    frames (the packet-boundary quantity); ``max_packet_size`` is the largest
    Ethernet wire length (1514 with MTU 1500); ``retransmit_count`` sums data,
    SYN and FIN retransmissions and is a lower bound at the post-qdisc tap;
    ``direction_changes`` is flights − 1 over non-retransmitted data frames.
    """

    packet_count_c2s: int
    packet_count_s2c: int
    data_packet_count_c2s: int
    data_packet_count_s2c: int
    max_packet_size: int
    retransmit_count: int
    direction_changes: int
    bytes_c2s_wire: int
    bytes_s2c_wire: int
    client_hello_record_bytes: int | None
    server_flight_payload_bytes: int | None
    server_flight_wire_bytes: int | None
    server_flight_aligned: bool | None
    hello_retry_request: bool | None
    offered_groups: tuple[int, ...]
    selected_group: int | None
    syn_mss: int | None
    syn_to_synack_ns: int | None
    dup_ack_count: int
    out_of_order_count: int
    foreign_frames: int
    first_ts_ns: int | None
    last_ts_ns: int | None
    client_port: int | None
    truncated_tail: bool
    anomalies: tuple[str, ...]
    packets: tuple[CapturedPacket, ...] = field(repr=False)
    first_flights: FirstFlightSummary | None = None
    """Per-trial first-flight loss attribution (schema v4; DESIGN.md §13.38)."""
    #: client CCS records that left before the server's first data frame, and how many of them
    #: rode alone in a frame (:func:`pre_reply_ccs`; the tail guard's wire proof, 0/0 on ``base``)
    pre_reply_ccs_records: int | None = None
    pre_reply_ccs_frames: int | None = None
    #: ns from the first SYN-ACK to the first c2s frame covering the ClientHello's first / last byte
    #: (:func:`hello_timing`; the arm-agnostic tail-loss classifier of configs/sweeps/sweep-guard.yaml S1)
    hello_head_ns: int | None = None
    hello_tail_ns: int | None = None
    #: 23-byte s2c application-data records and how many rode alone in a frame (:func:`srv_trailer_wire`;
    #: the srv_trailer arm's wire proof, 0/0 on ``base``)
    srv_trailer_wire_records: int | None = None
    srv_trailer_wire_frames: int | None = None

    @property
    def capture_ok(self) -> bool:
        """True when no anomaly code starts with ``CAP_``/``TLS_`` except the warn-tier :data:`CAPTURE_WARN_CODES`."""
        return capture_usable(self.anomalies)

    def to_row_dict(self) -> dict[str, Any]:
        """The capture-derived ``trials`` columns (DESIGN.md §9.2), keyed by column name.

        ``anomalies`` is emitted as ``capture_issues`` and :attr:`capture_ok` is
        included; ``packets``, ``first_ts_ns``, ``last_ts_ns`` and
        ``truncated_tail`` have no ``trials`` column and are left out.
        """
        return {
            "packet_count_c2s": self.packet_count_c2s,
            "packet_count_s2c": self.packet_count_s2c,
            "data_packet_count_c2s": self.data_packet_count_c2s,
            "data_packet_count_s2c": self.data_packet_count_s2c,
            "max_packet_size": self.max_packet_size,
            "retransmit_count": self.retransmit_count,
            "direction_changes": self.direction_changes,
            "dup_ack_count": self.dup_ack_count,
            "out_of_order_count": self.out_of_order_count,
            "foreign_frames": self.foreign_frames,
            "bytes_c2s_wire": self.bytes_c2s_wire,
            "bytes_s2c_wire": self.bytes_s2c_wire,
            "client_hello_record_bytes": self.client_hello_record_bytes,
            "server_flight_payload_bytes": self.server_flight_payload_bytes,
            "server_flight_wire_bytes": self.server_flight_wire_bytes,
            "server_flight_aligned": self.server_flight_aligned,
            "hello_retry_request": self.hello_retry_request,
            "offered_groups": self.offered_groups,
            "selected_group": self.selected_group,
            "syn_mss": self.syn_mss,
            "syn_to_synack_ns": self.syn_to_synack_ns,
            "client_port": self.client_port,
            "pre_reply_ccs_records": self.pre_reply_ccs_records,
            "pre_reply_ccs_frames": self.pre_reply_ccs_frames,
            "hello_head_ns": self.hello_head_ns,
            "hello_tail_ns": self.hello_tail_ns,
            "srv_trailer_wire_records": self.srv_trailer_wire_records,
            "srv_trailer_wire_frames": self.srv_trailer_wire_frames,
            "capture_ok": self.capture_ok,
            "capture_issues": self.anomalies,
        }


class PcapAnalyzer:
    """Turn one trial's pcap into a :class:`CaptureSummary`.

    Only a missing/unreadable pcap header raises (:class:`CaptureFormatError`);
    every other problem becomes an anomaly code on the summary so a single bad
    capture never aborts a sweep.
    """

    def __init__(self, client_ip: str, server_ip: str, *, mtu: int = 1500) -> None:
        self.client_ip = client_ip
        self.server_ip = server_ip
        self.mtu = mtu
        self._log = logging.getLogger(_LOG_NAME)

    def analyze(self, pcap_path: Path, server_port: int, *, client_port: int | None = None,
                rtt_hint_ns: int | None = None, guard_bytes: int | None = None) -> CaptureSummary:
        """Read, decode, classify and cross-check ``pcap_path`` for the flow to ``server_port``.

        ``client_port`` (the Rust client's reported local port) pins the flow when
        given; otherwise it is learned from the first SYN towards ``server_port``.
        ``rtt_hint_ns`` (the configured RTT) feeds the first-flight loss attribution (:func:`attribute_first_flights`) when the SYN RTT is unusable.
        ``guard_bytes`` is the tail-guard size the client reported (``None``: no guard block, e.g. the
        control arm); the CCS run after the hello is also read off the capture
        (:func:`ccs_run_after_hello`), on every arm.
        """
        path = Path(pcap_path)
        try:
            handle = path.open("rb")
        except OSError as exc:
            raise CaptureFormatError(f"cannot open pcap {path}: {exc}") from exc
        with handle:
            reader = PcapFrameReader(handle)
            decoder = FrameDecoder(reader.linktype)
            frames: list[TcpFrame] = []
            for raw in reader:
                decoded = decoder.decode(raw)
                if decoded is not None:
                    frames.append(decoded)
            truncated_tail = reader.truncated_tail
        flow = TcpFlowAnalyzer(self.client_ip, self.server_ip, server_port).analyze(frames, client_port=client_port)
        tls = TlsRecordScanner().summarize(flow)
        counters = decoder.counters
        foreign_frames = flow.foreign_frames + counters.stray
        anomalies = self._anomalies(flow, tls, counters, truncated_tail, foreign_frames)
        if anomalies:
            self._log.debug("%s: anomalies %s", path.name, ",".join(anomalies))
        server_flight = flow.first_flight(S2C)
        try:
            first_flights: FirstFlightSummary | None = attribute_first_flights(
                flow.packets, client_hello_bytes=tls.client_hello_bytes, rtt_hint_ns=rtt_hint_ns,
                guard_bytes=guard_bytes,
                ccs_bytes=ccs_run_after_hello(tls.client_records, tls.client_hello_bytes))
        except Exception:  # noqa: BLE001 - an attribution bug must never cost the trial its capture columns
            self._log.exception("%s: first-flight attribution failed; its columns stay NULL", path.name)
            first_flights = None
        ccs_records, ccs_frames = pre_reply_ccs(flow, tls.client_records)
        hello_head_ns, hello_tail_ns = hello_timing(flow, tls.client_hello_bytes)
        trailer_records, trailer_frames = srv_trailer_wire(flow, tls.server_records)
        return CaptureSummary(
            packet_count_c2s=flow.frames_c2s,
            packet_count_s2c=flow.frames_s2c,
            data_packet_count_c2s=flow.data_frames_c2s,
            data_packet_count_s2c=flow.data_frames_s2c,
            max_packet_size=flow.max_frame_len,
            retransmit_count=flow.retransmit_count,
            direction_changes=flow.direction_changes,
            bytes_c2s_wire=flow.frame_bytes_c2s,
            bytes_s2c_wire=flow.frame_bytes_s2c,
            client_hello_record_bytes=tls.client_hello_bytes,
            server_flight_payload_bytes=tls.server_flight_bytes,
            server_flight_wire_bytes=server_flight.wire_bytes if server_flight is not None else None,
            server_flight_aligned=tls.server_flight_aligned,
            hello_retry_request=tls.hello_retry_request,
            offered_groups=tuple(g for g, _ in tls.ch_key_shares),
            selected_group=tls.sh_selected_group,
            syn_mss=flow.syn_mss,
            syn_to_synack_ns=flow.syn_to_synack_ns,
            dup_ack_count=flow.dup_acks,
            out_of_order_count=flow.out_of_order,
            foreign_frames=foreign_frames,
            first_ts_ns=flow.first_ts_ns,
            last_ts_ns=flow.last_ts_ns,
            client_port=flow.client_port,
            truncated_tail=truncated_tail,
            anomalies=anomalies,
            packets=flow.packets,
            first_flights=first_flights,
            pre_reply_ccs_records=ccs_records,
            pre_reply_ccs_frames=ccs_frames,
            hello_head_ns=hello_head_ns,
            hello_tail_ns=hello_tail_ns,
            srv_trailer_wire_records=trailer_records,
            srv_trailer_wire_frames=trailer_frames,
        )

    def _anomalies(
        self,
        flow: FlowSummary,
        tls: TlsSummary,
        counters: DecodeCounters,
        truncated_tail: bool,
        foreign_frames: int,
    ) -> tuple[str, ...]:
        codes: set[str] = set()
        if counters.arp:
            codes.add("ARP_SEEN")
        if counters.icmp:
            codes.add("ICMP_SEEN")
        if counters.ip_fragments:
            codes.add("IP_FRAGMENTS")
        if truncated_tail or counters.truncated_frames:
            codes.add("CAP_TRUNCATED")
        if foreign_frames:
            codes.add("CAP_FOREIGN_FRAMES")
        if flow.in_flow_frames == 0:
            codes.add("CAP_EMPTY")
            return tuple(sorted(codes))
        if not flow.saw_syn:
            codes.add("CAP_NO_SYN")
        if not flow.saw_synack:
            codes.add("CAP_NO_SYNACK")
        if flow.max_frame_len > self.mtu + 14:
            codes.add("MTU_OVERSIZE")
        expected_mss = self.mtu - 40
        if (flow.syn_mss is not None and flow.syn_mss != expected_mss) or (
            flow.synack_mss is not None and flow.synack_mss != expected_mss
        ):
            codes.add("MSS_MISMATCH")
        if tls.parse_errors:
            codes.add("TLS_PARSE_FAIL")
        if tls.c2s_gap_at is not None or tls.s2c_gap_at is not None:
            codes.add("TLS_STREAM_GAP")
        if tls.hello_retry_request:
            codes.add("HRR")
        if not (flow.saw_fin or flow.saw_rst):
            codes.add("NO_CLOSE")
        return tuple(sorted(codes))
