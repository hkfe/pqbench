"""Behavioural equivalence of ``bpf/pqtc.bpf.c`` and ``pqbench.tcbpf.AckHoldModel`` (DESIGN.md §13.40).

Runs the BUILT object in the kernel with ``BPF_PROG_TEST_RUN`` (``bpftool prog run``), feeding each
program the same synthetic segments the unit tests feed the Python model, and compares every
verdict (TC_ACT_OK / TC_ACT_STOLEN) and the counters.  Needs root, bpftool and ``make bpf``; touches
no namespace and no interface (test runs are not attached anywhere).

Usage (in the VM):  sudo PYTHONPATH=. python3 scripts/ackhold_prog_test.py [bpf/build/pqtc.bpf.o]
Exit status 0 when every scenario matches.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from pqbench.profiles import DropTarget
from pqbench.tcbpf import (
    STATS_FIELDS,
    TCP_ACK,
    TCP_PSH,
    TCP_SYN,
    AckHoldModel,
    Segment,
    TcConfig,
    TcTrialStats,
)

TC_ACT_OK, TC_ACT_STOLEN = 0, 4
CADDR, SADDR, SPORT = bytes([10, 77, 0, 1]), bytes([10, 77, 0, 2]), 443
MSS, C_ISN, S_ISN = 1448, 1_000_000, 7_000_000
#: time-dependent; compared as "set or not"
TIMED = {"first_partial_ack_ns"}


def tcp_packet(seg: Segment, *, c2s: bool, cport: int) -> bytes:
    opts = seg.option_bytes()
    opts += bytes(-len(opts) % 4)  # EOL padding (also what the model walks: see pad())
    doff = (20 + len(opts)) // 4
    sport, dport = (cport, SPORT) if c2s else (SPORT, cport)
    src, dst = (CADDR, SADDR) if c2s else (SADDR, CADDR)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seg.seq, seg.ack, doff << 4, seg.flags, 65535, 0, 0) + opts
    tot = 20 + len(tcp) + seg.payload_len
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 0, 0x4000, 64, 6, 0, src, dst)
    eth = bytes(6) + bytes(6) + b"\x08\x00"
    return eth + ip + tcp + seg.payload


def pad(seg: Segment) -> Segment:
    opts = seg.option_bytes()
    return replace(seg, raw_options=opts + bytes(-len(opts) % 4))


def client_hello(record_len: int) -> bytes:
    return bytes([0x16, 0x03, 0x01, record_len >> 8, record_len & 0xFF]) + bytes(record_len)


def segments_of(payload: bytes, isn: int = C_ISN) -> list[Segment]:
    out, off = [], 0
    while off < len(payload):
        chunk = payload[off: off + MSS]
        out.append(Segment(seq=(isn + 1 + off) & 0xFFFFFFFF, ack=S_ISN + 1, flags=TCP_ACK | TCP_PSH, payload=chunk))
        off += len(chunk)
    return out


def syn(isn: int = C_ISN) -> Segment:
    return Segment(seq=isn, flags=TCP_SYN, options=(8,))


def synack() -> Segment:
    return Segment(seq=S_ISN, ack=C_ISN + 1, flags=TCP_SYN | TCP_ACK)


def ack(n: int, **kw: object) -> Segment:
    kw.setdefault("flags", TCP_ACK)
    kw.setdefault("t_ms", 0.5)  # after the head (t = 0): the model's first-partial-ACK time is then non-zero
    return Segment(seq=S_ISN + 1, ack=n & 0xFFFFFFFF, **kw)  # type: ignore[arg-type]


HYB = client_hello(1744)
Event = tuple[str, Segment]  # hook ("c_egress" | "s_ingress" | "s_egress"), segment


def handshake_prefix(isn: int = C_ISN, record: bytes = HYB) -> list[Event]:
    segs = segments_of(record, isn)
    return [("c_egress", syn(isn)), ("s_ingress", syn(isn)), ("s_egress", replace(synack(), ack=isn + 1)),
            ("c_egress", segs[0]), ("s_ingress", segs[0])]


def scenarios() -> dict[str, tuple[TcConfig, list[Event]]]:
    head_end = C_ISN + 1 + MSS
    full = C_ISN + 1 + len(HYB)
    segs = segments_of(HYB)
    wrap_isn = (-(1 + len(HYB))) & 0xFFFFFFFF
    wsegs = segments_of(HYB, wrap_isn)
    return {
        "ack_hold withholds one partial ACK": (
            TcConfig(ack_hold=True, observe=True),
            [*handshake_prefix(), ("s_egress", ack(head_end, options=(1, 1, 8))),
             ("s_egress", ack(head_end, options=(1, 1, 8))), ("c_egress", segs[1]), ("s_ingress", segs[1]),
             ("s_egress", ack(full))]),
        "ack_hold2 withholds after a fresh handshake ACK": (
            TcConfig(ack_hold=True, observe=True, fresh_ms=1000),  # wide: bpftool runs are real time apart
            [*handshake_prefix()[:3], ("s_ingress", Segment(seq=C_ISN + 1, ack=S_ISN + 1, flags=TCP_ACK)),
             *handshake_prefix()[3:], ("s_egress", ack(head_end, options=(1, 1, 8))), ("s_egress", ack(full))]),
        "ack_hold2 passes when no handshake ACK preceded the head": (
            TcConfig(ack_hold=True, observe=True, fresh_ms=1000),
            [*handshake_prefix(), ("s_egress", ack(head_end, options=(1, 1, 8))), ("s_egress", ack(full))]),
        "base observes, never drops": (
            TcConfig(observe=True),
            [*handshake_prefix(), ("s_egress", ack(head_end)), ("s_egress", ack(full))]),
        "idle config counts nothing": (
            TcConfig(hold_max=0, hold_window_ms=0),
            [*handshake_prefix(), ("s_egress", ack(head_end))]),
        "SACK ACK passes": (
            TcConfig(ack_hold=True, observe=True),
            [*handshake_prefix(), ("s_egress", ack(head_end, options=(1, 1, 5)))]),
        "bad timestamp length passes": (
            TcConfig(ack_hold=True, observe=True),
            [*handshake_prefix(), ("s_egress", ack(head_end, raw_options=b"\x01\x01\x08\x06" + bytes(4)))]),
        "EOL ends the option list": (
            TcConfig(ack_hold=True, observe=True),
            [*handshake_prefix(), ("s_egress", ack(head_end, raw_options=b"\x08\x0a" + bytes(8) + b"\x00\x05"))]),
        "ack with PSH is not pure": (
            TcConfig(ack_hold=True, observe=True),
            [*handshake_prefix(), ("s_egress", ack(head_end, flags=TCP_ACK | TCP_PSH))]),
        "ch_seg1 drops the head once": (
            TcConfig(drop_target=DropTarget.CH_SEG1, observe=True),
            [("c_egress", syn()), ("c_egress", segs[0]), ("c_egress", segs[1]), ("c_egress", segs[0])]),
        "ch_seg2 drops the tail once": (
            TcConfig(drop_target=DropTarget.CH_SEG2, observe=True),
            [("c_egress", syn()), ("c_egress", segs[0]), ("c_egress", segs[1]), ("c_egress", segs[1])]),
        "ch_seg2 with the record end at sequence 0": (
            TcConfig(drop_target=DropTarget.CH_SEG2),
            [("c_egress", syn(wrap_isn)), ("c_egress", wsegs[0]), ("c_egress", wsegs[1])]),
        "ch_all_probe drops the head once and the tail twice": (
            TcConfig(drop_target=DropTarget.CH_ALL_PROBE, observe=True),
            [("c_egress", syn()), ("c_egress", segs[0]), ("c_egress", segs[1]), ("c_egress", segs[1]),
             ("c_egress", segs[0]), ("c_egress", segs[1]), ("c_egress", segs[1])]),
        "ch_all_probe, RTO before the probe": (
            TcConfig(drop_target=DropTarget.CH_ALL_PROBE),
            [("c_egress", syn(C_ISN + 77)), *[("c_egress", s) for s in segments_of(HYB, C_ISN + 77)],
             *[("c_egress", s) for s in segments_of(HYB, C_ISN + 77)], ("c_egress", segments_of(HYB, C_ISN + 77)[1])]),
        "srv_tail drops the first PSH data segment and records its seq": (
            TcConfig(drop_target=DropTarget.SRV_TAIL, observe=True),
            [*handshake_prefix(),
             ("s_egress", Segment(seq=S_ISN + 1, ack=full, flags=TCP_ACK, payload=bytes(MSS))),
             ("s_egress", Segment(seq=S_ISN + 1 + MSS, ack=full, flags=TCP_ACK | TCP_PSH, payload=bytes(700))),
             ("s_egress", Segment(seq=S_ISN + 1 + MSS, ack=full, flags=TCP_ACK | TCP_PSH, payload=bytes(700)))]),
    }


class Kernel:
    def __init__(self, obj: Path, pin: Path) -> None:
        self.pin = pin
        subprocess.run(["rm", "-rf", str(pin)], check=True)
        subprocess.run(["mkdir", "-p", str(pin)], check=True)
        subprocess.run(["bpftool", "prog", "loadall", str(obj), str(pin / "progs"), "pinmaps", str(pin / "maps"),
                        "type", "classifier"], check=True)

    def _update(self, name: str, value: bytes) -> None:
        subprocess.run(["bpftool", "map", "update", "pinned", str(self.pin / "maps" / name), "key", "hex", "00",
                        "00", "00", "00", "value", "hex", *[f"{b:02x}" for b in value]], check=True)

    def configure(self, cfg: TcConfig) -> None:
        self._update("pq_stats", bytes(8 * len(STATS_FIELDS)))
        self._update("pq_cfg", cfg.pack())

    def run(self, prog: str, packet: bytes) -> int:
        with tempfile.NamedTemporaryFile(suffix=".bin") as f:
            f.write(packet)
            f.flush()
            out = subprocess.run(["bpftool", "-j", "prog", "run", "pinned", str(self.pin / "progs" / prog),
                                  "data_in", f.name, "repeat", "1"], check=True, capture_output=True, text=True)
        return int(json.loads(out.stdout)["retval"])

    def stats(self) -> TcTrialStats:
        out = subprocess.run(["bpftool", "-j", "map", "dump", "pinned", str(self.pin / "maps" / "pq_stats")],
                             check=True, capture_output=True, text=True)
        return TcTrialStats.from_bpftool_json(out.stdout)

    def close(self) -> None:
        subprocess.run(["rm", "-rf", str(self.pin)], check=False)


def main(obj: str = "bpf/build/pqtc.bpf.o") -> int:
    kernel = Kernel(Path(obj), Path("/sys/fs/bpf/pqbench-progtest"))
    failures = 0
    try:
        for i, (name, (cfg, events)) in enumerate(scenarios().items()):
            cport = 40000 + i  # a fresh flow per scenario (the flow maps are keyed by the 4-tuple)
            kernel.configure(cfg)
            model = AckHoldModel(config=cfg)
            hooks: dict[str, Callable[[Segment], bool]] = {
                "c_egress": model.c_egress, "s_ingress": model.s_ingress, "s_egress": model.s_egress}
            got, want = [], []
            for hook, seg in events:
                seg = pad(seg)
                want.append(TC_ACT_STOLEN if hooks[hook](seg) else TC_ACT_OK)
                got.append(kernel.run(hook, tcp_packet(seg, c2s=hook != "s_egress", cport=cport)))
            k = kernel.stats()
            mismatched = [f for f in STATS_FIELDS
                          if (bool(getattr(k, f)) != bool(model.stats[f]) if f in TIMED
                              else getattr(k, f) != model.stats[f])]
            ok = got == want and not mismatched
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}: verdicts {got}"
                  + ("" if got == want else f" (model {want})")
                  + ("" if not mismatched else
                     " stats " + ", ".join(f"{f}: kernel {getattr(k, f)} model {model.stats[f]}" for f in mismatched)))
    finally:
        kernel.close()
    print(f"{failures} scenario(s) differ")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
