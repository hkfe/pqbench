"""tc/BPF programs of the ``ack_hold`` arm and the forced-drop cells (DESIGN.md §13.40).

``bpf/pqtc.bpf.c`` (built by ``make bpf``) holds three clsact programs that share their maps:

* ``c_egress``  on veth-c egress (client -> server): forced drops of a ClientHello segment;
* ``s_ingress`` on veth-s ingress (client -> server): learns each flow's client ISN and the
  ClientHello record end from the record's 5-byte TLS header;
* ``s_egress``  on veth-s egress (server -> client): the ``ack_hold`` withholding and the
  ``srv_tail`` forced drop.

:class:`TcPrograms` loads the object ONCE per namespace pair (``bpftool prog loadall ... pinmaps``),
attaches the three programs, and then only rewrites a one-entry config map between trials, so arms
interleave inside a netem block without attach/detach churn.  With the config all-zero every program
parses and returns ``TC_ACT_OK``.  Every arm's trial config sets ``observe``, which only COUNTS the
server's partial ACKs of the ClientHello and times the first one (``partial_acks_seen``,
``first_partial_ack_ns``): the control arm's packets are untouched, but its partial ACK is on record.  The programs are only
attached at all when the sweep needs them (an ``ack_hold`` arm or a forced-drop profile), so a sweep
without either runs exactly the qdisc path it always ran.

:class:`AckHoldModel` is a pure-Python reference model of the programs' per-flow decisions (record
boundary, partial ACK, the one-ACK bound, the forced drops).  The unit tests drive it with
synthetic segment sequences; it mirrors the C code line for line, and a test checks that the
constants and struct layouts below match the C source.
"""

from __future__ import annotations

import json
import logging
import os
import struct
from collections.abc import Mapping, Sequence
import dataclasses
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from pqbench.commands import CommandRunner, CompletedCommand
from pqbench.profiles import TC_RECOVERY_ARMS, DropTarget, RecoveryArm, TrialConfig

__all__ = [
    "ACK_HOLD_WINDOW_MS",
    "ACK_HOLD_FRESH_MS",
    "ACK_HOLD_MAX_PER_CONNECTION",
    "AckHoldModel",
    "DROP_TARGET_CODES",
    "Segment",
    "TcConfig",
    "TcPrograms",
    "TcProgramsError",
    "TcTrialStats",
    "only_timestamp_options",
    "sweep_needs_tc",
]

log = logging.getLogger(__name__)

#: ``DT_*`` in ``bpf/pqtc.bpf.c``.
DROP_TARGET_CODES: Final[Mapping[DropTarget, int]] = {
    DropTarget.NONE: 0,
    DropTarget.CH_SEG1: 1,
    DropTarget.CH_SEG2: 2,
    DropTarget.SRV_TAIL: 3,
    DropTarget.CH_ALL_PROBE: 4,
}
#: The pre-registered bound: at most ONE ACK is withheld per connection ...
ACK_HOLD_MAX_PER_CONNECTION: Final[int] = 1
#: ... and never later than this after the ClientHello head reached the server (RFC 5681 §4.2 /
#: RFC 9293 MUST-40 put the hard ceiling for a delayed ACK at 500 ms; 200 ms is the stock
#: ``TCP_DELACK_MAX``).
ACK_HOLD_WINDOW_MS: Final[int] = 200
#: ``ack_hold2`` (DESIGN.md §13.45): withhold only when the ClientHello head arrived less than this
#: after the client's handshake-completing ACK.  A fresh head follows that ACK back to back (0-1 ms
#: in every overnight pcap); a head re-sent by RTO arrives at least ``TCP_RTO_MIN`` (200 ms) later.
ACK_HOLD_FRESH_MS: Final[int] = 50

TLS_HANDSHAKE: Final[int] = 0x16
TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10

#: ``struct cfg`` (7 x u32, little endian on every Linux this runs on: x86-64 and aarch64).
_CFG: Final[struct.Struct] = struct.Struct("<7I")
CFG_FIELDS: Final[tuple[str, ...]] = (
    "drop_target", "ack_hold", "port", "hold_max", "hold_window_ms", "observe", "fresh_ms",
)
#: ``struct stats`` (11 x u64).
_STATS: Final[struct.Struct] = struct.Struct("<11Q")
STATS_FIELDS: Final[tuple[str, ...]] = (
    "drops_done", "drop_seq_rel", "acks_withheld", "acks_passed_partial", "hold_expired",
    "ch_records_seen", "ch_record_len", "non_tls_head", "partial_acks_seen", "first_partial_ack_ns",
    "gso_skipped",
)
PROGRAMS: Final[tuple[str, ...]] = ("c_egress", "s_ingress", "s_egress")
_CMD_TIMEOUT_S: Final[float] = 15.0


class TcProgramsError(RuntimeError):
    """The tc programs could not be loaded, attached, switched or read."""


def sweep_needs_tc(arms: Sequence[RecoveryArm], drop_targets: Sequence[DropTarget]) -> bool:
    """Whether a sweep must attach the tc programs (an ``ack_hold`` arm or a forced-drop cell)."""
    return any(a in TC_RECOVERY_ARMS for a in arms) or any(d is not DropTarget.NONE for d in drop_targets)


@dataclass(frozen=True, slots=True)
class TcConfig:
    """The one-entry ``pq_cfg`` map: what the programs do for the NEXT trial."""

    drop_target: DropTarget = DropTarget.NONE
    ack_hold: bool = False
    port: int = 0  # 0 = any port (the namespaces carry nothing but the trial)
    hold_max: int = ACK_HOLD_MAX_PER_CONNECTION
    hold_window_ms: int = ACK_HOLD_WINDOW_MS
    #: count (never drop) the server's partial ACKs on every arm, so the arms can be compared
    observe: bool = False
    #: ``ack_hold2``'s fresh-head gate (0 = off, the original ``ack_hold``)
    fresh_ms: int = 0

    @classmethod
    def for_trial(cls, trial: TrialConfig) -> TcConfig:
        """The config of ``trial``: its profile's forced drop, withholding iff its arm is ``ack_hold``,
        and the observe-only partial-ACK counters on every arm."""
        return cls(drop_target=trial.profile.drop_target, ack_hold=trial.recovery_arm in TC_RECOVERY_ARMS,
                   observe=True,
                   fresh_ms=ACK_HOLD_FRESH_MS if trial.recovery_arm.gates_hold_on_fresh_head else 0)

    @property
    def is_idle(self) -> bool:
        """Whether the config changes no packet (``observe`` only counts)."""
        return self.drop_target is DropTarget.NONE and not self.ack_hold

    def pack(self) -> bytes:
        return _CFG.pack(DROP_TARGET_CODES[self.drop_target], int(self.ack_hold), self.port, self.hold_max,
                         self.hold_window_ms, int(self.observe), self.fresh_ms)

    def hex_words(self) -> list[str]:
        """``bpftool map update ... value hex`` arguments."""
        return [f"{b:02x}" for b in self.pack()]


IDLE: Final[TcConfig] = TcConfig(hold_max=0, hold_window_ms=0)


@dataclass(frozen=True, slots=True)
class TcTrialStats:
    """``pq_stats`` after one trial (it is zeroed before each)."""

    drops_done: int = 0
    drop_seq_rel: int = 0
    acks_withheld: int = 0
    acks_passed_partial: int = 0
    hold_expired: int = 0
    ch_records_seen: int = 0
    ch_record_len: int = 0
    non_tls_head: int = 0
    partial_acks_seen: int = 0
    first_partial_ack_ns: int = 0
    gso_skipped: int = 0

    @property
    def first_partial_ack_us(self) -> int | None:
        """First partial ACK minus the ClientHello head's arrival at veth-s, in µs; ``None`` if none was seen."""
        return self.first_partial_ack_ns // 1000 if self.partial_acks_seen else None

    @classmethod
    def unpack(cls, raw: bytes) -> TcTrialStats:
        return cls(*_STATS.unpack(raw[: _STATS.size]))

    @classmethod
    def from_bpftool_json(cls, text: str) -> TcTrialStats:
        """Parse ``bpftool -j map dump`` of the one-entry ARRAY (BTF-formatted or raw hex)."""
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise TcProgramsError(f"bpftool returned invalid JSON: {text[:200]!r}") from exc
        if not isinstance(parsed, list) or not parsed:
            raise TcProgramsError(f"bpftool map dump returned no entry: {text[:200]!r}")
        entry = parsed[0]
        if isinstance(entry, dict) and isinstance(entry.get("formatted"), dict):
            entry = entry["formatted"]
        value = entry.get("value") if isinstance(entry, dict) else None
        if isinstance(value, dict):
            return cls(**{name: int(value.get(name, 0)) for name in STATS_FIELDS})
        if isinstance(value, list):
            return cls.unpack(bytes(int(str(b), 16) for b in value))
        raise TcProgramsError(f"unexpected bpftool map dump shape: {text[:200]!r}")


class TcPrograms:
    """Context manager: the three programs loaded, pinned and attached for one namespace pair.

    ``arm(trial)`` before a trial, ``collect()`` after it.  ``__exit__`` removes both clsact qdiscs
    (which detaches every filter) and the pin directory, also after a failure.
    """

    def __init__(self, runner: CommandRunner, namespaces: Any, bpf_object: Path,
                 pin_dir: Path | None = None, port: int = 0) -> None:
        self._port = int(port)  # 0 = any port; a fixed trial port keeps a competing flow out of the programs
        self._runner = runner
        self._ns = namespaces
        self.bpf_object = Path(bpf_object)
        self.pin_dir = Path(pin_dir) if pin_dir is not None else Path(f"/sys/fs/bpf/pqbench-{os.getpid()}")
        self._attached: list[tuple[str, str]] = []
        self._loaded = False
        self.config: TcConfig = IDLE

    # -- plumbing ---------------------------------------------------------------------------
    def _run(self, argv: Sequence[str], *, tolerate: Sequence[str] = ()) -> CompletedCommand:
        result = self._runner.run([str(a) for a in argv], timeout=_CMD_TIMEOUT_S)
        if result.ok or any(t in result.stderr for t in tolerate):
            return result
        raise TcProgramsError(f"`{' '.join(result.argv)}` failed ({result.returncode}): {result.stderr.strip()[:400]}")

    @staticmethod
    def _in_ns(ns: str, argv: Sequence[str]) -> list[str]:
        # nsenter --net keeps the ROOT mount namespace; `ip netns exec` remounts /sys, which hides
        # the bpffs the programs are pinned in
        return ["nsenter", f"--net=/run/netns/{ns}", *argv]

    @property
    def maps_dir(self) -> Path:
        return self.pin_dir / "maps"

    def _map_update(self, name: str, value: bytes) -> None:
        self._run(["bpftool", "map", "update", "pinned", str(self.maps_dir / name), "key", "hex", "00", "00", "00",
                   "00", "value", "hex", *[f"{b:02x}" for b in value]])

    # -- lifecycle --------------------------------------------------------------------------
    def __enter__(self) -> TcPrograms:
        if not self.bpf_object.is_file():
            raise TcProgramsError(f"BPF object not built: {self.bpf_object} (run `make bpf`)")
        try:
            self._run(["rm", "-rf", str(self.pin_dir)])
            self._run(["bpftool", "prog", "loadall", str(self.bpf_object), str(self.pin_dir), "pinmaps",
                       str(self.maps_dir), "type", "classifier"])
            self._loaded = True
            ns = self._ns
            plan = (
                (ns.client_ns, ns.veth_client, "egress", "c_egress"),
                (ns.server_ns, ns.veth_server, "ingress", "s_ingress"),
                (ns.server_ns, ns.veth_server, "egress", "s_egress"),
            )
            for ns_name, dev in {(p[0], p[1]) for p in plan}:
                self._run(self._in_ns(ns_name, ["tc", "qdisc", "add", "dev", dev, "clsact"]))
                self._attached.append((ns_name, dev))
            for ns_name, dev, hook, prog in plan:
                self._run(self._in_ns(ns_name, ["tc", "filter", "add", "dev", dev, hook, "bpf", "da",
                                                "object-pinned", str(self.pin_dir / prog)]))
            self.set_config(IDLE)
            self.reset_stats()
        except BaseException:
            try:
                self.close()
            except Exception as exc:  # noqa: BLE001 - never mask the cause
                log.error("tc program cleanup after a failed attach also failed: %s", exc)
            raise
        log.info("tc programs attached (%s; pinned at %s)", self.bpf_object.name, self.pin_dir)
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        try:
            self.close()
        except Exception as cleanup_exc:
            if exc is not None:
                log.error("tc program cleanup failed while handling %r: %s", exc, cleanup_exc)
                return
            raise

    def close(self) -> None:
        """Detach (delete each clsact qdisc) and unpin; tolerant of namespaces already gone."""
        gone = ("Cannot find device", "No such file", "Cannot open network namespace", "Invalid handle",
                "Cannot delete qdisc with handle of zero")
        first: Exception | None = None
        for ns_name, dev in self._attached:
            try:
                self._run(self._in_ns(ns_name, ["tc", "qdisc", "del", "dev", dev, "clsact"]), tolerate=gone)
            except TcProgramsError as exc:
                first = first or exc
        self._attached.clear()
        if self._loaded:
            self._run(["rm", "-rf", str(self.pin_dir)])
            self._loaded = False
        if first is not None:
            raise first

    # -- per trial --------------------------------------------------------------------------
    def set_config(self, config: TcConfig) -> None:
        self._map_update("pq_cfg", config.pack())
        self.config = config

    def reset_stats(self) -> None:
        self._map_update("pq_stats", bytes(_STATS.size))

    def read_stats(self) -> TcTrialStats:
        result = self._run(["bpftool", "-j", "map", "dump", "pinned", str(self.maps_dir / "pq_stats")])
        return TcTrialStats.from_bpftool_json(result.stdout)

    def arm(self, trial: TrialConfig) -> TcConfig:
        """Zero the counters and switch the programs to ``trial``'s config (before the trial)."""
        config = dataclasses.replace(TcConfig.for_trial(trial), port=self._port)
        self.reset_stats()
        self.set_config(config)
        return config

    def collect(self) -> TcTrialStats:
        """Read the trial's counters and switch the programs back to idle (after the trial)."""
        stats = self.read_stats()
        self.set_config(IDLE)
        return stats


# --------------------------------------------------------------------------------------------
# reference model
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Segment:
    """One TCP segment as the programs see it (sequence numbers absolute, 32-bit)."""

    seq: int
    ack: int = 0
    flags: int = TCP_ACK
    payload: bytes = b""
    #: TCP option kinds present (8 = timestamps; 5 = SACK; ...), encoded by :meth:`option_bytes`
    options: tuple[int, ...] = (8,)
    t_ms: float = 0.0
    #: the raw TCP option bytes, overriding ``options`` (for malformed / EOL-terminated lists)
    raw_options: bytes | None = None
    #: ``skb->gso_segs`` (the programs assume 1)
    gso_segs: int = 1

    @property
    def payload_len(self) -> int:
        return len(self.payload)

    def option_bytes(self) -> bytes:
        """The option area as on the wire: NOP/EOL one byte, timestamps 10, SACK-permitted 2,
        anything else 2 + 8 bytes."""
        if self.raw_options is not None:
            return self.raw_options
        out = bytearray()
        for kind in self.options:
            if kind in (TCPOPT_EOL, TCPOPT_NOP):
                out.append(kind)
            elif kind == TCPOPT_TIMESTAMP:
                out += bytes((kind, 10)) + bytes(8)
            elif kind == 4:
                out += bytes((kind, 2))
            else:
                out += bytes((kind, 10)) + bytes(8)
        return bytes(out)


TCPOPT_EOL, TCPOPT_NOP, TCPOPT_TIMESTAMP = 0, 1, 8
MAX_TCP_OPTS: Final[int] = 40


def only_timestamp_options(opts: bytes) -> bool:
    """Mirror of ``only_timestamp_options`` in the C: NOP / EOL / 10-byte timestamps only, the walk
    stopping at EOL (whatever follows it is padding)."""
    n = len(opts)
    if n == 0:
        return True
    if n > MAX_TCP_OPTS:
        return False
    i = 0
    for _ in range(MAX_TCP_OPTS):
        if i >= n or i >= MAX_TCP_OPTS:
            break
        kind = opts[i]
        if kind == TCPOPT_EOL:
            break
        if kind == TCPOPT_NOP:
            i += 1
            continue
        if kind != TCPOPT_TIMESTAMP:
            return False
        if i + 1 >= n or i + 1 >= MAX_TCP_OPTS:
            return False  # a truncated option: malformed, never withhold
        length = opts[i + 1]
        if length != 10:
            return False
        i += length
    return True


def _s32(x: int) -> int:
    """``(__s32)`` of a u32 difference."""
    x &= 0xFFFFFFFF
    return x - (1 << 32) if x & 0x80000000 else x


def record_end(isn: int, payload: bytes) -> int | None:
    """The sequence number one past the ClientHello record whose 5-byte header starts ``payload``
    (the segment at ``isn + 1``), or ``None`` when it is not a TLS handshake record."""
    if len(payload) < 5 or payload[0] != TLS_HANDSHAKE:
        return None
    length = (payload[3] << 8) | payload[4]
    return (isn + 1 + 5 + length) & 0xFFFFFFFF


@dataclass
class AckHoldModel:
    """Python mirror of ``c_egress`` / ``s_ingress`` / ``s_egress`` for ONE flow.

    Feed it the flow's packets in the order each hook sees them; each ``*_`` method returns
    ``True`` when the program would drop (``TC_ACT_STOLEN``) the packet.
    """

    config: TcConfig = field(default_factory=TcConfig)
    stats: dict[str, int] = field(default_factory=lambda: dict.fromkeys(STATS_FIELDS, 0))
    # client-egress flow state
    c_isn: int | None = None
    c_ch_end: int | None = None  # the C's flag bit 4: None = no record head parsed (any value is valid)
    c_dropped: bool = False
    c_head_drops: int = 0  # ch_all_probe: the C's flag 8
    c_tail_drops: int = 0  # ch_all_probe: the C's flags 16 / 32
    # server flow state
    s_isn: int | None = None
    s_ch_end: int = 0
    s_t0_ms: float = 0.0
    s_held: int = 0
    s_have_ch: bool = False
    s_done: bool = False
    s_tail_dropped: bool = False
    s_first_partial_timed: bool = False
    s_sisn: int | None = None
    s_tack_ms: float | None = None  # the handshake-completing ACK's arrival (the C's flag 64)

    def _gso_skip(self, p: Segment) -> bool:
        if p.gso_segs <= 1:
            return False
        self.stats["gso_skipped"] += 1
        return True

    def c_egress(self, p: Segment) -> bool:
        if self._gso_skip(p):
            return False
        if (p.flags & TCP_SYN) and not (p.flags & TCP_ACK):
            self.c_isn, self.c_ch_end, self.c_dropped = p.seq, None, False
            self.c_head_drops = self.c_tail_drops = 0
            return False
        if p.payload_len == 0 or (p.flags & (TCP_SYN | TCP_RST)) or self.c_isn is None:
            return False
        rel = _s32(p.seq - (self.c_isn + 1))
        if rel == 0 and self.c_ch_end is None:
            self.c_ch_end = record_end(self.c_isn, p.payload)  # None again on a non-TLS head
        if self.c_dropped:
            return False
        target = self.config.drop_target
        is_tail = (self.c_ch_end is not None and rel > 0
                   and _s32(p.seq - self.c_ch_end) < 0 and _s32(p.seq + p.payload_len - self.c_ch_end) >= 0)
        drop = (target is DropTarget.CH_SEG1 and rel == 0) or (target is DropTarget.CH_SEG2 and is_tail)
        if target is DropTarget.CH_ALL_PROBE:
            if rel == 0 and not self.c_head_drops:
                self.c_head_drops, drop = 1, True
            elif is_tail and self.c_tail_drops < 2:
                self.c_tail_drops, drop = self.c_tail_drops + 1, True
            if drop and self.c_head_drops and self.c_tail_drops == 2:
                self.c_dropped = True  # head once + tail twice: done
        if drop:
            if target is not DropTarget.CH_ALL_PROBE:
                self.c_dropped = True
            self.stats["drops_done"] += 1
            self.stats["drop_seq_rel"] = rel & 0xFFFFFFFF
        return drop

    def s_ingress(self, p: Segment) -> bool:
        if self._gso_skip(p):
            return False
        if (p.flags & TCP_SYN) and not (p.flags & TCP_ACK):
            self.s_isn, self.s_ch_end, self.s_held = p.seq, 0, 0
            self.s_have_ch = self.s_done = self.s_tail_dropped = self.s_first_partial_timed = False
            self.s_sisn = self.s_tack_ms = None
            return False
        if self.s_isn is None or self.s_have_ch:
            return False
        if p.payload_len == 0:
            if p.flags == TCP_ACK and self.s_tack_ms is None:
                self.s_tack_ms = p.t_ms
            return False
        if p.seq != (self.s_isn + 1) & 0xFFFFFFFF:
            return False  # only the head carries the record header; a lone tail is never parsed
        end = record_end(self.s_isn, p.payload)
        if end is None:
            self.stats["non_tls_head"] += 1
            self.s_done = True
            return False
        self.s_ch_end, self.s_t0_ms, self.s_have_ch = end, p.t_ms, True
        self.stats["ch_records_seen"] += 1
        self.stats["ch_record_len"] = (p.payload[3] << 8) | p.payload[4]
        return False

    def s_egress(self, p: Segment) -> bool:
        cfg = self.config
        if not cfg.ack_hold and cfg.drop_target is not DropTarget.SRV_TAIL and not cfg.observe:
            return False
        if self._gso_skip(p):
            return False
        if self.s_isn is None:
            return False
        if (p.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK):
            self.s_sisn = p.seq
            return False
        if (cfg.drop_target is DropTarget.SRV_TAIL and p.payload_len > 0 and (p.flags & TCP_PSH)
                and not self.s_tail_dropped):
            self.s_tail_dropped = True
            self.stats["drops_done"] += 1
            if self.s_sisn is not None:
                self.stats["drop_seq_rel"] = (p.seq - (self.s_sisn + 1)) & 0xFFFFFFFF
            return True
        if p.payload_len != 0 or p.flags != TCP_ACK:
            return False  # not a pure ACK
        if not self.s_have_ch or self.s_done:
            return False
        if _s32(p.ack - self.s_ch_end) >= 0:
            self.s_done = True  # the whole ClientHello is acknowledged
            return False
        if _s32(p.ack - (self.s_isn + 1)) <= 0:
            return False  # acknowledges none of the ClientHello (a duplicate ACK)
        age_ms = p.t_ms - self.s_t0_ms
        if cfg.observe:
            self.stats["partial_acks_seen"] += 1
            if not self.s_first_partial_timed:
                self.s_first_partial_timed = True
                self.stats["first_partial_ack_ns"] = int(round(age_ms * 1e6))
        if not cfg.ack_hold:
            return False
        stale = bool(cfg.fresh_ms) and (self.s_tack_ms is None or self.s_t0_ms - self.s_tack_ms >= cfg.fresh_ms)
        if stale or not only_timestamp_options(p.option_bytes()) or self.s_held >= cfg.hold_max:
            self.stats["acks_passed_partial"] += 1
            return False
        if age_ms >= cfg.hold_window_ms:
            self.stats["hold_expired"] += 1
            self.stats["acks_passed_partial"] += 1
            return False
        self.s_held += 1
        self.stats["acks_withheld"] += 1
        return True
