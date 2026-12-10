"""The ack_hold arm and the forced-drop cells (DESIGN.md §13.40): the record-boundary logic of the
tc programs (through the pure-Python reference model ``pqbench.tcbpf.AckHoldModel``, cross-checked
against ``bpf/pqtc.bpf.c``), the per-trial config / counter plumbing, the sweep grid and the row
columns.  No root, no kernel: the end-to-end proof is the VM smoke recorded in the PR.
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any

import pytest

from pqbench.commands import CompletedCommand
from pqbench.profiles import CertProfile, DropTarget, KexConfig, NetworkProfile, RecoveryArm, TrialConfig
from pqbench.runner import CoreResult
from pqbench.sweep import SweepConfig, SweepPlanner, build_trial
from pqbench.tcbpf import IDLE
from pqbench.tcbpf import (
    ACK_HOLD_FRESH_MS,
    ACK_HOLD_WINDOW_MS,
    CFG_FIELDS,
    DROP_TARGET_CODES,
    PROGRAMS,
    STATS_FIELDS,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_SYN,
    AckHoldModel,
    Segment,
    TcConfig,
    TcPrograms,
    TcTrialStats,
    only_timestamp_options,
    record_end,
    sweep_needs_tc,
)
from tests.test_sweep import _outcome, _verdict

BPF_SOURCE = Path(__file__).resolve().parents[1] / "bpf" / "pqtc.bpf.c"
MSS = 1448
C_ISN = 1_000_000
S_ISN = 7_000_000


def client_hello(record_len: int) -> bytes:
    """A TLS handshake record of ``record_len`` body bytes (5-byte header + body)."""
    return bytes([0x16, 0x03, 0x01, record_len >> 8, record_len & 0xFF]) + bytes(record_len)


def segments_of(payload: bytes, isn: int = C_ISN, mss: int = MSS) -> list[Segment]:
    out, off = [], 0
    while off < len(payload):
        chunk = payload[off: off + mss]
        out.append(Segment(seq=(isn + 1 + off) & 0xFFFFFFFF, ack=S_ISN + 1, flags=TCP_ACK | TCP_PSH, payload=chunk))
        off += len(chunk)
    return out


def syn(isn: int = C_ISN) -> Segment:
    return Segment(seq=isn, flags=TCP_SYN, options=(2, 4, 8, 1, 3))


def pure_ack(ack: int, *, options: tuple[int, ...] = (1, 1, 8), t_ms: float = 0.5, flags: int = TCP_ACK) -> Segment:
    return Segment(seq=S_ISN + 1, ack=ack & 0xFFFFFFFF, flags=flags, options=options, t_ms=t_ms)


def model(*, drop: DropTarget = DropTarget.NONE, hold: bool = False, observe: bool = False) -> AckHoldModel:
    return AckHoldModel(config=TcConfig(drop_target=drop, ack_hold=hold, observe=observe))


def server_saw(m: AckHoldModel, segs: list[Segment], isn: int = C_ISN) -> None:
    m.s_ingress(syn(isn))
    for seg in segs:
        m.s_ingress(seg)


def handshake_ack(t_ms: float) -> Segment:
    """The client's handshake-completing pure ACK, as the server ingress sees it."""
    return Segment(seq=C_ISN + 1, ack=S_ISN + 1, flags=TCP_ACK, t_ms=t_ms)


class TestFreshHeadGate:
    """``ack_hold2`` (DESIGN.md §13.45): withhold only a partial ACK of a head that followed the handshake ACK."""

    HEAD = segments_of(client_hello(1744))[0]

    def gated(self, fresh_ms: int = ACK_HOLD_FRESH_MS) -> AckHoldModel:
        return AckHoldModel(config=TcConfig(ack_hold=True, observe=True, fresh_ms=fresh_ms))

    def test_a_fresh_head_is_held_as_by_ack_hold(self) -> None:
        m = self.gated()
        m.s_ingress(syn())
        m.s_ingress(handshake_ack(0.0))
        m.s_ingress(Segment(**{**_seg_kw(self.HEAD), "t_ms": 0.2}))
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, t_ms=0.7)) is True
        assert m.stats["acks_withheld"] == 1

    def test_a_head_resent_by_rto_is_never_held(self) -> None:
        # trial-002285 of overnight-N: head and tail lost, the RTO re-sends the head 270 ms after the ACK
        m = self.gated()
        m.s_ingress(syn())
        m.s_ingress(handshake_ack(0.0))
        m.s_ingress(Segment(**{**_seg_kw(self.HEAD), "t_ms": 270.0}))
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, t_ms=270.5)) is False
        assert m.stats["acks_withheld"] == 0 and m.stats["acks_passed_partial"] == 1

    def test_without_the_handshake_ack_nothing_is_held(self) -> None:
        m = self.gated()
        server_saw(m, [self.HEAD])
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS)) is False
        assert m.stats["acks_passed_partial"] == 1

    def test_gate_off_reproduces_the_original_hold(self) -> None:
        m = self.gated(fresh_ms=0)
        m.s_ingress(syn())
        m.s_ingress(handshake_ack(0.0))
        m.s_ingress(Segment(**{**_seg_kw(self.HEAD), "t_ms": 270.0}))
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, t_ms=270.5)) is True

    def test_only_the_first_pure_ack_is_the_reference_and_a_new_syn_clears_it(self) -> None:
        m = self.gated()
        m.s_ingress(syn())
        m.s_ingress(handshake_ack(0.0))
        m.s_ingress(handshake_ack(260.0))  # a later pure ACK (e.g. a window update) does not refresh it
        assert m.s_tack_ms == 0.0
        m.s_ingress(syn())
        assert m.s_tack_ms is None

    def test_the_arm_predicates(self) -> None:
        assert RecoveryArm.ACK_HOLD2.holds_server_acks and RecoveryArm.ACK_HOLD2.gates_hold_on_fresh_head
        assert RecoveryArm.TAIL_GUARD_ACK_HOLD2.without_tail_guard is RecoveryArm.ACK_HOLD2
        assert not RecoveryArm.ACK_HOLD.gates_hold_on_fresh_head
        assert not RecoveryArm.ACK_HOLD2.late_floor_client and not RecoveryArm.ACK_HOLD2.lowers_rto_floor


def _seg_kw(seg: Segment) -> dict[str, Any]:
    return {"seq": seg.seq, "ack": seg.ack, "flags": seg.flags, "payload": seg.payload}


# ------------------------------------------------------------------ record boundary


class TestRecordBoundary:
    HYBRID_RECORD = 1744  # browser-size hybrid ClientHello measured in the oracle (2 segments at MTU 1500)

    def test_record_end_reads_the_5_byte_header(self) -> None:
        assert record_end(C_ISN, client_hello(self.HYBRID_RECORD)) == C_ISN + 1 + 5 + self.HYBRID_RECORD
        assert record_end(C_ISN, b"\x17\x03\x03\x00\x10" + bytes(16)) is None  # application data, not a hello
        assert record_end(C_ISN, b"\x16\x03") is None  # too short to carry a header

    def test_record_end_wraps_the_sequence_space(self) -> None:
        isn = 0xFFFFFF00
        assert record_end(isn, client_hello(1000)) == (isn + 1 + 1005) & 0xFFFFFFFF

    def test_two_segment_hello_withholds_exactly_the_partial_ack(self) -> None:
        m = model(hold=True)
        segs = segments_of(client_hello(self.HYBRID_RECORD))
        assert len(segs) == 2
        server_saw(m, segs[:1])
        assert m.s_ch_end == C_ISN + 1 + 5 + self.HYBRID_RECORD
        seg1_end = segs[0].seq + segs[0].payload_len
        assert m.s_egress(pure_ack(seg1_end)) is True  # the partial ACK of segment 1
        assert m.stats["acks_withheld"] == 1
        assert m.s_egress(pure_ack(m.s_ch_end)) is False  # the full ACK passes ...
        assert m.s_done
        assert m.s_egress(pure_ack(seg1_end)) is False  # ... and the flow is finished

    def test_at_most_one_ack_per_connection(self) -> None:
        m = model(hold=True)
        server_saw(m, segments_of(client_hello(3000))[:1])  # 3 segments
        first_end = C_ISN + 1 + MSS
        assert m.s_egress(pure_ack(first_end)) is True
        assert m.s_egress(pure_ack(first_end + MSS)) is False  # a second partial ACK passes
        assert m.stats == {**m.stats, "acks_withheld": 1, "acks_passed_partial": 1}

    def test_hold_window_bounds_the_withholding(self) -> None:
        m = model(hold=True)
        server_saw(m, segments_of(client_hello(self.HYBRID_RECORD))[:1])
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, t_ms=ACK_HOLD_WINDOW_MS + 1)) is False
        assert m.stats["hold_expired"] == 1 and m.stats["acks_withheld"] == 0

    @pytest.mark.parametrize("options", [(1, 1, 5, 8), (30,), (19,), (29,)])  # SACK, MPTCP, MD5, AO
    def test_acks_with_other_options_are_never_withheld(self, options: tuple[int, ...]) -> None:
        m = model(hold=True)
        server_saw(m, segments_of(client_hello(self.HYBRID_RECORD))[:1])
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, options=options)) is False

    @pytest.mark.parametrize("flags", [TCP_ACK | TCP_PSH, TCP_ACK | TCP_FIN, TCP_ACK | 0x40])
    def test_only_pure_acks_qualify(self, flags: int) -> None:
        m = model(hold=True)
        server_saw(m, segments_of(client_hello(self.HYBRID_RECORD))[:1])
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, flags=flags)) is False

    def test_data_carrying_segments_are_never_withheld(self) -> None:
        m = model(hold=True)
        server_saw(m, segments_of(client_hello(self.HYBRID_RECORD))[:1])
        flight = Segment(seq=S_ISN + 1, ack=C_ISN + 1 + MSS, payload=bytes(1000))
        assert m.s_egress(flight) is False

    def test_one_segment_classical_hello_never_withholds(self) -> None:
        m = model(hold=True)
        segs = segments_of(client_hello(512))
        assert len(segs) == 1
        server_saw(m, segs)
        assert m.s_egress(pure_ack(m.s_ch_end)) is False  # its ACK covers the whole record
        assert m.stats["acks_withheld"] == 0  # failure criterion (e): classical withheld must be 0

    def test_head_loss_dup_ack_passes_and_the_tail_is_never_parsed(self) -> None:
        """ch_seg1 lost: the tail arrives first, mid-record, and is not taken for a record head."""
        m = model(hold=True)
        segs = segments_of(client_hello(self.HYBRID_RECORD))
        server_saw(m, segs[1:])  # only the tail
        assert not m.s_have_ch
        assert m.s_egress(pure_ack(C_ISN + 1, options=(1, 1, 8, 5))) is False  # the SACK dup ACK
        m.s_ingress(segs[0])  # the head's retransmission
        assert m.s_egress(pure_ack(m.s_ch_end)) is False and m.stats["acks_withheld"] == 0

    def test_non_tls_first_segment_disables_the_flow(self) -> None:
        m = model(hold=True)
        server_saw(m, [Segment(seq=C_ISN + 1, payload=b"GET / HTTP/1.1\r\n" + bytes(2000))])
        assert m.stats["non_tls_head"] == 1
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS)) is False

    def test_idle_config_touches_nothing(self) -> None:
        m = model()
        segs = segments_of(client_hello(self.HYBRID_RECORD))
        assert not any(m.c_egress(s) for s in [syn(), *segs])
        server_saw(m, segs[:1])
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS)) is False
        assert m.s_egress(Segment(seq=S_ISN + 1, ack=C_ISN + 1, flags=TCP_ACK | TCP_PSH, payload=bytes(900))) is False
        # the ingress parser still learns the record (diagnostics), but nothing is dropped or held
        assert m.stats["drops_done"] == m.stats["acks_withheld"] == m.stats["acks_passed_partial"] == 0
        assert m.stats["ch_records_seen"] == 1


# ------------------------------------------------------------------ observe-only counters, GSO guard


class TestObserveAndGuards:
    HYBRID_RECORD = 1744

    @pytest.mark.parametrize("hold", [False, True])
    def test_every_arm_counts_and_times_its_partial_acks(self, hold: bool) -> None:
        m = model(hold=hold, observe=True)
        segs = segments_of(client_hello(self.HYBRID_RECORD))
        server_saw(m, segs[:1])
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, t_ms=0.4)) is hold
        assert m.s_egress(pure_ack(C_ISN + 1 + MSS, t_ms=42.0)) is False  # bound reached / observe only
        assert m.stats["partial_acks_seen"] == 2
        assert m.stats["first_partial_ack_ns"] == 400_000  # the FIRST one, from the head's arrival
        assert m.stats["acks_withheld"] == int(hold)
        # a full ACK is not partial
        assert m.s_egress(pure_ack(C_ISN + 1 + 5 + self.HYBRID_RECORD, t_ms=43.0)) is False
        assert m.stats["partial_acks_seen"] == 2

    def test_without_observe_nothing_is_counted(self) -> None:
        m = model()
        server_saw(m, segments_of(client_hello(self.HYBRID_RECORD))[:1])
        m.s_egress(pure_ack(C_ISN + 1 + MSS))
        assert m.stats["partial_acks_seen"] == 0

    def test_gso_skbs_pass_untouched_and_are_counted(self) -> None:
        m = model(drop=DropTarget.CH_SEG1, hold=True, observe=True)
        m.c_egress(syn())
        seg = segments_of(client_hello(self.HYBRID_RECORD))[0]
        gso = Segment(seq=seg.seq, ack=seg.ack, flags=seg.flags, payload=seg.payload, gso_segs=2)
        assert m.c_egress(gso) is False
        assert m.c_egress(seg) is True
        assert m.stats["gso_skipped"] == 1

    @pytest.mark.parametrize(("raw", "ok"), [
        (b"", True),
        (b"\x01\x01\x08\x0a" + bytes(8), True),
        (b"\x08\x0a" + bytes(8) + b"\x00\x05\x0a", True),     # EOL ends the list: what follows is padding
        (b"\x01\x01\x08\x06" + bytes(4), False),              # a timestamp option of the wrong length
        (b"\x01\x01\x08", False),                               # truncated
        (b"\x01\x01\x05\x0a" + bytes(8), False),              # SACK
        (bytes(41), False),                                       # longer than any option area
    ])
    def test_option_walk_matches_the_c(self, raw: bytes, ok: bool) -> None:
        assert only_timestamp_options(raw) is ok
        m = model(hold=True)
        server_saw(m, segments_of(client_hello(self.HYBRID_RECORD))[:1])
        ack = Segment(seq=S_ISN + 1, ack=C_ISN + 1 + MSS, flags=TCP_ACK, raw_options=raw, t_ms=0.5)
        assert m.s_egress(ack) is ok


# ------------------------------------------------------------------ forced drops


class TestForcedDrops:
    def test_ch_seg1_drops_the_head_once(self) -> None:
        m = model(drop=DropTarget.CH_SEG1)
        segs = segments_of(client_hello(1744))
        m.c_egress(syn())
        assert [m.c_egress(s) for s in segs] == [True, False]
        assert m.c_egress(segs[0]) is False  # its retransmission passes
        assert m.stats["drops_done"] == 1 and m.stats["drop_seq_rel"] == 0

    def test_ch_seg2_drops_the_tail_once(self) -> None:
        m = model(drop=DropTarget.CH_SEG2)
        segs = segments_of(client_hello(1744))
        m.c_egress(syn())
        assert [m.c_egress(s) for s in segs] == [False, True]
        assert m.c_egress(segs[1]) is False  # the TLP / retransmission passes
        assert m.stats["drops_done"] == 1 and m.stats["drop_seq_rel"] == MSS

    def test_ch_seg2_is_the_tail_not_the_middle_of_a_three_segment_hello(self) -> None:
        m = model(drop=DropTarget.CH_SEG2)
        segs = segments_of(client_hello(3000))
        assert len(segs) == 3
        m.c_egress(syn())
        assert [m.c_egress(s) for s in segs] == [False, False, True]

    def test_ch_seg2_is_a_no_op_on_a_one_segment_hello(self) -> None:
        m = model(drop=DropTarget.CH_SEG2)
        m.c_egress(syn())
        assert [m.c_egress(s) for s in segments_of(client_hello(512))] == [False]
        assert m.stats["drops_done"] == 0  # the classical safety cell: drop_done = 0

    def test_srv_tail_drops_the_first_psh_data_segment_once(self) -> None:
        m = model(drop=DropTarget.SRV_TAIL)
        server_saw(m, segments_of(client_hello(1744)))
        head = Segment(seq=S_ISN + 1, ack=C_ISN + 1750, flags=TCP_ACK, payload=bytes(MSS))
        tail = Segment(seq=S_ISN + 1 + MSS, ack=C_ISN + 1750, flags=TCP_ACK | TCP_PSH, payload=bytes(700))
        assert [m.s_egress(head), m.s_egress(tail), m.s_egress(tail)] == [False, True, False]
        assert m.stats["drops_done"] == 1

    def test_srv_tail_records_its_seq_relative_to_the_server_isn(self) -> None:
        m = model(drop=DropTarget.SRV_TAIL)
        m.s_ingress(syn())
        assert m.s_egress(Segment(seq=S_ISN, ack=C_ISN + 1, flags=TCP_SYN | TCP_ACK)) is False
        for seg in segments_of(client_hello(1744)):
            m.s_ingress(seg)
        tail = Segment(seq=S_ISN + 1 + 2 * MSS, ack=C_ISN + 1750, flags=TCP_ACK | TCP_PSH, payload=bytes(700))
        assert m.s_egress(tail) is True
        assert m.stats["drop_seq_rel"] == 2 * MSS

    def test_ch_seg2_works_when_the_record_end_is_sequence_zero(self) -> None:
        # ch_end == 0 is a legal sequence number: validity is a flag, not a sentinel value
        record = client_hello(1744)
        isn = (-(1 + len(record))) & 0xFFFFFFFF
        assert record_end(isn, record) == 0
        m = model(drop=DropTarget.CH_SEG2)
        m.c_egress(syn(isn))
        assert [m.c_egress(s) for s in segments_of(record, isn=isn)] == [False, True]

    def test_ch_all_probe_drops_the_head_once_and_the_tail_twice(self) -> None:
        # head + tail lost, the TLP probe (the tail again) lost, then the RTO head and the tail pass
        m = model(drop=DropTarget.CH_ALL_PROBE)
        head, tail = segments_of(client_hello(1744))
        m.c_egress(syn())
        assert [m.c_egress(s) for s in (head, tail, tail, head, tail, head, tail)] == [
            True, True, True, False, False, False, False]
        assert m.stats["drops_done"] == 3 and m.stats["drop_seq_rel"] == MSS

    def test_ch_all_probe_when_the_rto_resends_the_head_before_any_probe(self) -> None:
        # (rto_low: an 8 ms RTO can fire before the probe) the second tail drop hits whichever copy comes next
        m = model(drop=DropTarget.CH_ALL_PROBE)
        head, tail = segments_of(client_hello(1744))
        m.c_egress(syn())
        assert [m.c_egress(s) for s in (head, tail, head, tail, tail)] == [True, True, False, True, False]
        assert m.stats["drops_done"] == 3

    def test_ch_all_probe_leaves_the_middle_of_a_three_segment_hello(self) -> None:
        m = model(drop=DropTarget.CH_ALL_PROBE)
        segs = segments_of(client_hello(3000))
        m.c_egress(syn())
        assert [m.c_egress(s) for s in segs] == [True, False, True]

    def test_ch_all_probe_on_a_one_segment_hello_drops_only_the_head(self) -> None:
        m = model(drop=DropTarget.CH_ALL_PROBE)
        (only,) = segments_of(client_hello(512))
        m.c_egress(syn())
        assert [m.c_egress(only), m.c_egress(only)] == [True, False]
        assert m.stats["drops_done"] == 1

    def test_ch_all_probe_resets_on_a_new_syn(self) -> None:
        m = model(drop=DropTarget.CH_ALL_PROBE)
        head, tail = segments_of(client_hello(1744))
        m.c_egress(syn())
        assert [m.c_egress(head), m.c_egress(tail), m.c_egress(tail)] == [True, True, True]
        m.c_egress(syn(C_ISN + 5_000))
        h2, t2 = segments_of(client_hello(1744), isn=C_ISN + 5_000)
        assert [m.c_egress(h2), m.c_egress(t2)] == [True, True]

    def test_ch_all_probe_with_ack_hold_holds_the_resent_head_and_ack_hold2_does_not(self) -> None:
        # the regression mechanism end to end through the model: the server sees the handshake ACK at 0,
        # then (head, tail and probe all stolen at c_egress) the RTO copy of the head at 270 ms
        for fresh_ms, held in ((0, True), (ACK_HOLD_FRESH_MS, False)):
            m = AckHoldModel(config=TcConfig(drop_target=DropTarget.CH_ALL_PROBE, ack_hold=True, observe=True,
                                             fresh_ms=fresh_ms))
            head, tail = segments_of(client_hello(1744))
            m.c_egress(syn())
            m.s_ingress(syn())
            m.s_ingress(handshake_ack(0.0))
            assert [m.c_egress(head), m.c_egress(tail), m.c_egress(tail)] == [True, True, True]
            assert m.c_egress(head) is False
            m.s_ingress(Segment(**{**_seg_kw(head), "t_ms": 270.0}))
            assert m.s_egress(pure_ack(C_ISN + 1 + MSS, t_ms=270.5)) is held

    def test_a_new_syn_resets_the_flow(self) -> None:
        m = model(drop=DropTarget.CH_SEG1)
        m.c_egress(syn())
        m.c_egress(segments_of(client_hello(1744))[0])
        m.c_egress(syn(C_ISN + 5_000))
        assert m.c_egress(segments_of(client_hello(1744), isn=C_ISN + 5_000)[0]) is True


# ------------------------------------------------------------------ C source cross-check


class TestMatchesTheCSource:
    source = BPF_SOURCE.read_text(encoding="utf-8")

    def test_drop_target_codes(self) -> None:
        defines = {m.group(1): int(m.group(2)) for m in re.finditer(r"#define DT_(\w+) (\d+)", self.source)}
        assert defines == {d.name: code for d, code in DROP_TARGET_CODES.items()}

    @staticmethod
    def _struct_fields(source: str, name: str) -> list[str]:
        body = re.search(rf"struct {name} \{{(.*?)\n\}};", source, re.S)
        assert body, name
        return re.findall(r"__u(?:32|64) (\w+);", body.group(1))

    def test_cfg_layout(self) -> None:
        assert self._struct_fields(self.source, "cfg") == list(CFG_FIELDS)
        assert re.search(r"struct cfg \{(.*?)\n\};", self.source, re.S).group(1).count("__u32") == 7  # type: ignore[union-attr]

    def test_stats_layout(self) -> None:
        assert self._struct_fields(self.source, "stats") == list(STATS_FIELDS)

    def test_program_sections(self) -> None:
        assert re.findall(r'SEC\("tc"\)\nint (\w+)', self.source) == list(PROGRAMS)

    def test_every_drop_is_stolen_never_shot(self) -> None:
        assert "TC_ACT_SHOT" not in self.source.split("*/", 1)[1]  # SHOT would be local back-pressure


# ------------------------------------------------------------------ plumbing


class FakeRunner:
    def __init__(self, dump: dict[str, Any] | None = None) -> None:
        self.calls: list[list[str]] = []
        self.dump = dump or {"drops_done": 1, "acks_withheld": 1, "ch_records_seen": 1, "ch_record_len": 1744}

    def run(self, argv, *, check=False, capture=True, timeout=None, input=None, env=None):  # noqa: A002, ANN001
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        out = ""
        if argv[:4] == ["bpftool", "-j", "map", "dump"]:
            out = json.dumps([{"key": 0, "value": {k: self.dump.get(k, 0) for k in STATS_FIELDS}}])
        return CompletedCommand(tuple(argv), 0, out, "", 0.0)


class FakeNs:
    client_ns, server_ns, veth_client, veth_server = "ns_client", "ns_server", "veth-c", "veth-s"


def trial(arm: str = "base", drop: DropTarget = DropTarget.NONE, kex: str = "hybrid") -> TrialConfig:
    return TrialConfig(NetworkProfile(20.0, drop_target=drop), KexConfig(kex), CertProfile.RSA2048, 2, 0, False, True,
                       recovery_arm=RecoveryArm(arm))


class TestPlumbing:
    def test_config_encoding(self) -> None:
        cfg = TcConfig.for_trial(trial("ack_hold", DropTarget.CH_SEG2))
        assert struct.unpack("<7I", cfg.pack()) == (2, 1, 0, 1, ACK_HOLD_WINDOW_MS, 1, 0)
        cfg2 = TcConfig.for_trial(trial("ack_hold2"))
        assert struct.unpack("<7I", cfg2.pack()) == (0, 1, 0, 1, ACK_HOLD_WINDOW_MS, 1, ACK_HOLD_FRESH_MS)
        assert TcConfig.for_trial(trial("tail_guard_ack_hold2")).fresh_ms == ACK_HOLD_FRESH_MS
        assert TcConfig.for_trial(trial("ack_hold_tlp_floor_cs")).fresh_ms == 0
        # every arm observes (counts partial ACKs, changes nothing); the idle config between trials does not
        assert all(TcConfig.for_trial(trial(a)).observe for a in ("base", "ack_hold", "delack_srv"))
        assert struct.unpack("<7I", IDLE.pack()) == (0, 0, 0, 0, 0, 0, 0)
        assert TcConfig.for_trial(trial("base")).is_idle
        assert TcConfig.for_trial(trial("delack_srv")).is_idle  # delack is a socket option, not tc
        assert not TcConfig.for_trial(trial("base", DropTarget.CH_SEG1)).is_idle

    def test_stats_parse_formatted_and_raw(self) -> None:
        formatted = json.dumps([{"key": 0, "value": {"drops_done": 1, "acks_withheld": 1}}])
        assert TcTrialStats.from_bpftool_json(formatted).acks_withheld == 1
        raw = struct.pack("<11Q", 1, 1448, 1, 0, 0, 1, 1744, 0, 2, 41_000_000, 0)
        hexed = json.dumps([{"key": ["0x00"] * 4, "value": [f"0x{b:02x}" for b in raw]}])
        stats = TcTrialStats.from_bpftool_json(hexed)
        assert (stats.drops_done, stats.drop_seq_rel, stats.ch_record_len) == (1, 1448, 1744)
        assert (stats.partial_acks_seen, stats.first_partial_ack_us, stats.gso_skipped) == (2, 41_000, 0)
        assert TcTrialStats(first_partial_ack_ns=5).first_partial_ack_us is None  # none seen -> NULL
        btf = json.dumps([{"key": 0, "formatted": {"value": {"acks_withheld": 1}}}])
        assert TcTrialStats.from_bpftool_json(btf).acks_withheld == 1

    def test_lifecycle_attaches_three_programs_and_cleans_up(self, tmp_path: Path) -> None:
        obj = tmp_path / "pqtc.bpf.o"
        obj.write_bytes(b"\x7fELF")
        runner = FakeRunner()
        with TcPrograms(runner, FakeNs(), obj, pin_dir=tmp_path / "pin") as tc:
            assert tc.arm(trial("ack_hold", DropTarget.CH_SEG2)).ack_hold
            stats = tc.collect()
            assert stats.acks_withheld == 1 and tc.config.is_idle
        flat = [" ".join(c) for c in runner.calls]
        assert sum("tc filter add" in c for c in flat) == 3
        assert any("veth-c egress bpf da object-pinned" in c and c.endswith("/c_egress") for c in flat)
        assert any("veth-s ingress" in c for c in flat) and any("veth-s egress" in c for c in flat)
        assert all(c.startswith("nsenter --net=/run/netns/") for c in flat if c.startswith(("nsenter", "tc ")))
        assert sum("tc qdisc del" in c for c in flat) == 2
        assert flat[-1].startswith("rm -rf")

    def test_missing_object_is_a_clear_error(self, tmp_path: Path) -> None:
        with pytest.raises(RuntimeError, match="make bpf"), TcPrograms(FakeRunner(), FakeNs(), tmp_path / "nope.o"):
            pass

    def test_needs_tc(self) -> None:
        assert not sweep_needs_tc([RecoveryArm.BASE, RecoveryArm.RTO_LOW, RecoveryArm.DELACK_SRV], [DropTarget.NONE])
        assert sweep_needs_tc([RecoveryArm.BASE, RecoveryArm.ACK_HOLD], [DropTarget.NONE])
        assert sweep_needs_tc([RecoveryArm.BASE], [DropTarget.NONE, DropTarget.CH_SEG2])


# ------------------------------------------------------------------ profiles, grid, rows


class TestGridAndRows:
    def test_profile_id_is_unchanged_without_a_drop(self) -> None:
        # the id every pre-§13.40 database carries for 20 ms / 0 % / MTU 1500
        plain = NetworkProfile(20.0)
        assert plain.profile_id == NetworkProfile.from_dict(plain.to_dict()).profile_id
        assert "drop_target" not in plain.to_dict()
        dropped = NetworkProfile(20.0, drop_target="ch_seg2")
        assert dropped.profile_id != plain.profile_id and dropped.label() == "20ms/0%/drop:ch_seg2"
        assert NetworkProfile.from_dict(dropped.to_dict()) == dropped
        with pytest.raises(ValueError, match="drop_target"):
            NetworkProfile(20.0, drop_target="ch_seg9")

    def test_forced_drops_only_at_zero_loss(self) -> None:
        cfg = SweepConfig(latencies_ms=(20.0, 100.0), losses_pct=(0.0, 2.0), drop_targets=("none", "ch_seg2"),
                          repetitions=3, warmup=1)
        labels = sorted(p.label() for p in cfg.profiles())
        assert labels == sorted(["20ms/0%", "20ms/2%", "20ms/0%/drop:ch_seg2",
                                 "100ms/0%", "100ms/2%", "100ms/0%/drop:ch_seg2"])
        assert cfg.needs_tc_programs
        assert SweepConfig.from_json(cfg.to_json()) == cfg
        with pytest.raises(ValueError, match="0 % loss"):
            SweepConfig(latencies_ms=(20.0,), losses_pct=(2.0,), drop_targets=("ch_seg1",))
        plain = SweepConfig(latencies_ms=(20.0,))
        assert "drop_targets" not in plain.to_dict() and not plain.needs_tc_programs

    def test_arms_interleave_inside_a_drop_block(self) -> None:
        cfg = SweepConfig(latencies_ms=(20.0,), drop_targets=("ch_seg2",), kex_configs=("hybrid",),
                          cert_profiles=("rsa2048",), recovery_arms=("base", "ack_hold", "delack_srv", "rto_low"),
                          repetitions=4, warmup=1)
        plan = SweepPlanner(cfg, ["hybrid"], ["rsa2048"]).plan(seed=3)
        assert {t.profile.drop_target for t in plan} == {DropTarget.CH_SEG2}
        assert len({t.recovery_arm for t in plan[:8]}) > 1  # shuffled, not arm after arm

    def test_build_trial_columns(self) -> None:
        cfg = trial("ack_hold", DropTarget.CH_SEG2)
        stats = TcTrialStats(drops_done=1, acks_withheld=1, ch_records_seen=1, ch_record_len=1744)
        row = build_trial(1, cfg, _outcome(cfg), _verdict(20.0), None, None, tc_stats=stats)
        assert (row.recovery_arm, row.drop_target, row.drop_done, row.server_acks_withheld) == (
            "ack_hold", "ch_seg2", 1, 1)
        assert row.tc_ch_record_len == 1744 and row.server_delack is None
        assert row.server_partial_acks_seen == 0 and row.server_first_partial_ack_us is None
        assert row.drop_seq_rel == 0 and row.tc_gso_skipped == 0
        seen = TcTrialStats(partial_acks_seen=1, first_partial_ack_ns=40_500_000)
        base_row = build_trial(1, trial(), _outcome(trial()), _verdict(20.0), None, None, tc_stats=seen)
        assert (base_row.server_partial_acks_seen, base_row.server_first_partial_ack_us) == (1, 40_500)
        assert base_row.drop_seq_rel is None  # no drop happened
        plain = build_trial(1, trial(), _outcome(trial()), _verdict(20.0), None, None)
        assert plain.drop_target == "none" and plain.drop_done is None and plain.server_acks_withheld is None

    def test_build_trial_records_the_delack_audit(self) -> None:
        from tests.test_sweep import _core_json
        cfg = trial("delack_srv")
        rec = {"arm": "delack_srv", "requested_us": None, "default_us": 200_000, "applied_us": 200_000,
               "restored_us": None, "error": None,
               "delack": {"listener_set": True, "inherited": True, "accepted_delack": True, "error": None}}
        server = CoreResult.parse(_core_json("server", "hybrid", recovery=rec))
        row = build_trial(1, cfg, _outcome(cfg, server=server), _verdict(20.0), None, None)
        assert row.server_delack is True and row.server_delack_inherited is True
