"""Per-trial first-flight loss attribution (DESIGN.md §13.38) over synthetic post-qdisc captures.

The tap sits after the client's netem qdisc, so a netem-dropped original never appears in the pcap
and only its repair is captured.  ``HandshakeFixture``'s ``ch_drop`` / ``server_drop`` /
``client_syn_lost`` knobs model exactly that; every test below runs the real :class:`PcapAnalyzer`
over a written pcap, so the frame decoding and flow classification are exercised too.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pqbench.capture import (
    FIRST_FLIGHT_COLUMNS,
    RECOVERY_FAST,
    RECOVERY_RTO,
    RECOVERY_TLP,
    RECOVERY_UNKNOWN,
    CaptureSummary,
    FirstFlightSummary,
    FlightAttribution,
    PcapAnalyzer,
    SynPhase,
    attribute_first_flights,
    classify_recovery,
)
from tests.pcap_synth import HandshakeFixture

BROWSER_HELLO = 1749  # browser-size hybrid ClientHello: 2 segments at MSS 1448
MS = 1_000_000


def analyze(tmp_path: Path, *, rtt_hint: bool = True, **knobs: Any) -> tuple[HandshakeFixture, CaptureSummary]:
    knobs.setdefault("client_hello_target", BROWSER_HELLO)
    fx = HandshakeFixture(**knobs)
    pcap = fx.write(tmp_path / "trial.pcap")
    hint = int(fx.rtt_ms * MS) if rtt_hint else None
    summary = PcapAnalyzer(fx.client_ip, fx.server_ip).analyze(pcap, fx.server_port, rtt_hint_ns=hint)
    assert summary.first_flights is not None
    return fx, summary


def row(summary: CaptureSummary, **kwargs: Any) -> dict[str, Any]:
    assert summary.first_flights is not None
    return summary.first_flights.row_dict(**kwargs)


# ------------------------------------------------------------------------------------------------
# the five required scenarios
# ------------------------------------------------------------------------------------------------


def test_no_loss_attributes_nothing(tmp_path: Path) -> None:
    fx, summary = analyze(tmp_path)
    r = row(summary, tcp_connect_ns=int(fx.rtt_ms * MS))
    assert r["ch_segments"] == 2 and r["sf_segments"] == 5
    assert r["ch_lost_segments"] == "[]" and r["sf_lost_segments"] == "[]"
    assert r["ch_lost_count"] == 0 and r["sf_lost_count"] == 0
    assert r["ch_head_lost"] is False and r["ch_tail_lost"] is False
    assert r["sf_head_lost"] is False and r["sf_tail_lost"] is False
    assert r["ch_recovery_mode"] is None and r["sf_recovery_mode"] is None  # NULL = nothing lost
    assert r["ch_recovery_delay_us"] is None and r["sf_recovery_delay_us"] is None
    assert r["syn_retransmits"] == 0 and r["synack_retransmits"] == 0
    assert r["syn_phase_loss"] is False
    assert r["syn_rtt_us"] == pytest.approx(fx.rtt_ms * 1000, abs=200)  # 2 x (SYN-ACK - SYN) at the tap
    assert summary.anomalies == ()


def test_clienthello_first_segment_lost_is_fast_recovery(tmp_path: Path) -> None:
    fx, summary = analyze(tmp_path, ch_drop=(0,))
    r = row(summary)
    assert r["ch_segments"] == 2
    assert r["ch_lost_segments"] == "[0]" and r["ch_lost_count"] == 1
    assert r["ch_head_lost"] is True and r["ch_tail_lost"] is False
    assert r["ch_recovery_mode"] == RECOVERY_FAST  # SACK -> RACK, ~1.25 RTT
    assert r["ch_recovery_delay_us"] == pytest.approx(1.25 * fx.rtt_ms * 1000, rel=0.1)
    assert r["sf_lost_segments"] == "[]"  # the server's flight was delayed, not lost
    # the existing classifier saw the repair as an out-of-order ORIGINAL, never as a retransmit:
    # exactly why loss has to be attributed by timing rather than by the retransmit flag
    assert summary.retransmit_count == 0 and summary.out_of_order_count == 1


def test_clienthello_tail_lost_waits_for_the_rto(tmp_path: Path) -> None:
    fx, summary = analyze(tmp_path, ch_drop=(1,))
    r = row(summary, client_rto_us=220_000)
    assert r["ch_lost_segments"] == "[1]"
    assert r["ch_tail_lost"] is True and r["ch_head_lost"] is False
    assert r["ch_recovery_mode"] == RECOVERY_RTO
    assert r["ch_recovery_delay_us"] == pytest.approx((fx.rtt_ms + 220) * 1000, rel=0.02)
    # in order, nothing out of order, nothing retransmitted at the tap: only the gap betrays it
    assert summary.retransmit_count == 0 and summary.out_of_order_count == 0


def test_server_tail_lost_is_attributed_to_the_server_flight(tmp_path: Path) -> None:
    fx, summary = analyze(tmp_path, server_drop=(4,))
    r = row(summary, server_rto_us=220_000)
    assert r["ch_lost_segments"] == "[]"
    assert r["sf_segments"] == 5
    assert r["sf_lost_segments"] == "[4]" and r["sf_tail_lost"] is True and r["sf_head_lost"] is False
    assert r["sf_recovery_mode"] == RECOVERY_RTO
    assert r["sf_recovery_delay_us"] == pytest.approx((fx.rtt_ms + 220) * 1000, rel=0.02)


def test_client_syn_lost_is_visible_only_through_the_connect_time(tmp_path: Path) -> None:
    fx, summary = analyze(tmp_path, client_syn_lost=True)
    first_flights = summary.first_flights
    assert first_flights is not None
    # the dropped SYN never reached the tap: the capture itself looks clean ...
    assert first_flights.syn.syn_retransmits == 0 and first_flights.syn.synack_retransmits == 0
    assert first_flights.syn.lost() is None  # ... so without the connect time it cannot be excluded
    # ... but connect() took the 1 s SYN timer plus an RTT
    r = row(summary, tcp_connect_ns=int((1000 + fx.rtt_ms) * MS))
    assert r["syn_phase_loss"] is True
    assert r["ch_lost_segments"] == "[]" and r["sf_lost_segments"] == "[]"
    assert r["syn_rtt_us"] == pytest.approx(fx.rtt_ms * 1000, abs=200)  # the surviving pair is still clean


def test_synack_lost_shows_a_visible_syn_repeat(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, scenario="syn_retx")
    r = row(summary)  # no connect time needed: the repeat is on the wire
    assert r["syn_retransmits"] == 1 and r["synack_retransmits"] == 0
    assert r["syn_phase_loss"] is True
    assert r["syn_rtt_us"] is None  # ambiguous pair: the configured RTT hint is used instead
    assert summary.first_flights is not None and summary.first_flights.rtt_ns == 20 * MS


# ------------------------------------------------------------------------------------------------
# further cases
# ------------------------------------------------------------------------------------------------


def test_ack_clocked_segment_after_syn_timeouts_is_not_a_loss(tmp_path: Path) -> None:
    """cwnd = 1 after two SYN timeouts: the second segment waits an RTT for the first one's ACK.

    Seen in the first VM smoke run (trial 44) before the ACK-clock rule applied below initcwnd.
    """
    _, summary = analyze(tmp_path, ch_cwnd_one=True)
    assert row(summary)["ch_lost_segments"] == "[]"
    _, lossy = analyze(tmp_path, ch_cwnd_one=True, ch_drop=(1,))  # ... while a real tail loss still shows
    assert row(lossy, client_rto_us=220_000)["ch_lost_segments"] == "[1]"


def test_tail_repaired_by_a_loss_probe_is_tlp(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, ch_drop=(1,), tail_recovery="tlp")
    assert row(summary, client_rto_us=220_000)["ch_recovery_mode"] == RECOVERY_TLP


def test_whole_clienthello_lost_is_measured_from_the_synack_anchor(tmp_path: Path) -> None:
    fx, summary = analyze(tmp_path, ch_drop=(0, 1))
    r = row(summary)
    assert r["ch_lost_segments"] == "[0,1]" and r["ch_head_lost"] is True and r["ch_tail_lost"] is True
    assert r["ch_recovery_mode"] == RECOVERY_RTO
    assert r["ch_recovery_delay_us"] == pytest.approx((fx.rtt_ms + 220) * 1000, rel=0.02)


def test_server_middle_and_head_losses_are_fast(tmp_path: Path) -> None:
    _, mid = analyze(tmp_path, server_drop=(2,))
    assert row(mid)["sf_lost_segments"] == "[2]" and row(mid)["sf_recovery_mode"] == RECOVERY_FAST
    _, head = analyze(tmp_path, server_drop=(0,))
    assert row(head)["sf_head_lost"] is True and row(head)["sf_recovery_mode"] == RECOVERY_FAST


def test_both_flights_lossy_at_200ms(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, rtt_ms=200.0, ch_drop=(0,), server_drop=(4,))
    r = row(summary)  # no tcpi_rto: the RTT + 200 ms reference applies
    assert (r["ch_lost_segments"], r["ch_recovery_mode"]) == ("[0]", RECOVERY_FAST)
    assert (r["sf_lost_segments"], r["sf_recovery_mode"]) == ("[4]", RECOVERY_RTO)


def test_jitter_reordering_is_not_loss(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, scenario="reorder")
    assert summary.out_of_order_count == 1
    assert row(summary)["sf_lost_segments"] == "[]"


def test_spurious_retransmit_of_a_delivered_segment_is_not_a_hole(tmp_path: Path) -> None:
    _, dup = analyze(tmp_path, scenario="server_seg_dup")
    assert dup.retransmit_count == 1 and row(dup)["sf_lost_segments"] == "[]"
    _, chdup = analyze(tmp_path, scenario="ch_seg_dup")
    assert chdup.retransmit_count == 1 and row(chdup)["ch_lost_segments"] == "[]"


def test_near_zero_rtt_tail_loss(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, rtt_ms=0.05, ch_drop=(1,))
    r = row(summary, client_rto_us=204_000)
    assert r["ch_tail_lost"] is True and r["ch_recovery_mode"] == RECOVERY_RTO


def test_single_segment_hello_head_is_tail(tmp_path: Path) -> None:
    fx, summary = analyze(tmp_path, client_hello_target=None, ch_drop=(0,))
    r = row(summary)
    assert r["ch_segments"] == 1
    assert r["ch_head_lost"] is True and r["ch_tail_lost"] is True
    assert r["ch_recovery_mode"] == RECOVERY_RTO  # nothing after it: only the timer, measured from the anchor


def test_without_any_rtt_reference_a_tail_loss_is_unknown() -> None:
    flight = FlightAttribution("c2s", 2, (1,), None)
    assert flight.recovery_mode(20 * MS) == RECOVERY_UNKNOWN
    assert FlightAttribution("c2s", 2, (), None).recovery_mode(20 * MS) is None


def test_hello_retry_request_flight_is_attributed(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, hrr=True)
    r = row(summary)
    assert r["sf_segments"] == 1 and r["sf_lost_segments"] == "[]"


def test_no_packets_gives_null_flights() -> None:
    summary = attribute_first_flights((), client_hello_bytes=None)
    r = summary.row_dict()
    assert set(r) == set(FIRST_FLIGHT_COLUMNS)
    assert r["ch_segments"] is None and r["sf_segments"] is None and r["syn_phase_loss"] is None


# ------------------------------------------------------------------------------------------------
# classification boundaries
# ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay_ms", "rtt_ms", "rto_ms", "expected"),
    [
        (25.0, 20.0, None, RECOVERY_FAST),     # 1.25 RTT: SACK -> RACK
        (34.0, 20.0, None, RECOVERY_FAST),     # 1.6 RTT + 2 ms is the edge
        (48.0, 20.0, 220.0, RECOVERY_TLP),     # 2 SRTT + 8 ms
        (240.0, 20.0, 220.0, RECOVERY_RTO),
        (165.0, 20.0, None, RECOVERY_RTO),     # >= 0.75 x (RTT + 200 ms) without tcpi_rto
        (10.0, 0.05, 12.0, RECOVERY_RTO),      # rto_low arm: ~12 ms timeout at ~0 RTT
        (1.0, 0.05, None, RECOVERY_FAST),      # scheduling slack at ~0 RTT
    ],
)
def test_classify_recovery(delay_ms: float, rtt_ms: float, rto_ms: float | None, expected: str) -> None:
    rto = int(rto_ms * MS) if rto_ms is not None else None
    assert classify_recovery(int(delay_ms * MS), int(rtt_ms * MS), rto) == expected


def test_classify_recovery_without_inputs() -> None:
    assert classify_recovery(None, 20 * MS) is None
    assert classify_recovery(5 * MS, None) == RECOVERY_UNKNOWN


def test_syn_phase_connect_time_rule() -> None:
    clean = SynPhase(0, 0, 20 * MS)
    assert clean.lost(tcp_connect_ns=21 * MS) is False
    assert clean.lost(tcp_connect_ns=1_021 * MS) is True
    assert SynPhase(0, 1, None).lost() is True
    assert SynPhase(0, 0, None).lost(tcp_connect_ns=30 * MS, rtt_ns=20 * MS) is False


def test_row_dict_uses_each_senders_rto() -> None:
    flight_c = FlightAttribution("c2s", 2, (1,), 100 * MS)
    flight_s = FlightAttribution("s2c", 5, (4,), 100 * MS)
    summary = FirstFlightSummary(flight_c, flight_s, SynPhase(0, 0, 20 * MS), 20 * MS)
    r = summary.row_dict(client_rto_us=120_000, server_rto_us=400_000)
    assert r["ch_recovery_mode"] == RECOVERY_RTO   # 100 ms >= 0.75 x 120 ms
    assert r["sf_recovery_mode"] == RECOVERY_TLP   # 100 ms <  0.75 x 400 ms
    assert r["ch_recovery_delay_us"] == 100_000


# ------------------------------------------------------------------------------------------------
# a slow sender is not a lossy one (review of PR #2: the anchor rule must not cascade)
# ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("rtt_ms", "compute_ms"), [(0.0, 30.0), (0.0, 120.0), (20.0, 60.0), (200.0, 200.0)])
@pytest.mark.parametrize("server_total_retrans", [None, 0, 1])
def test_slow_server_compute_is_not_a_lost_flight(
    tmp_path: Path, rtt_ms: float, compute_ms: float, server_total_retrans: int | None
) -> None:
    """Kex + signature time varies by arm; a late flight must never read as five lost segments."""
    _, summary = analyze(tmp_path, rtt_ms=rtt_ms, server_compute_ms=compute_ms)
    assert summary.first_flights is not None and summary.first_flights.server is not None
    assert summary.first_flights.server.head_repair is not None  # the head IS late against the anchor ...
    rto_us = int((rtt_ms + 204) * 1000)  # tcpi_rto ~ SRTT + rto_min after a clean handshake
    r = row(summary, server_rto_us=rto_us, server_total_retrans=server_total_retrans)
    assert r["sf_segments"] == 5 and r["sf_lost_segments"] == "[]"  # ... but nothing confirms a repair
    assert r["sf_recovery_mode"] is None and r["sf_recovery_delay_us"] is None
    assert r["ch_lost_segments"] == "[]"


@pytest.mark.parametrize("rtt_ms", [0.0, 20.0])
def test_slow_client_is_not_a_lost_clienthello(tmp_path: Path, rtt_ms: float) -> None:
    _, summary = analyze(tmp_path, rtt_ms=rtt_ms, client_compute_ms=20.0)
    for retrans in (None, 0, 1):
        r = row(summary, client_rto_us=204_000, client_total_retrans=retrans)
        assert r["ch_lost_segments"] == "[]" and r["ch_recovery_mode"] is None


@pytest.mark.parametrize("rtt_ms", [0.0, 20.0])
def test_slow_server_with_a_real_tail_loss_keeps_only_the_tail(tmp_path: Path, rtt_ms: float) -> None:
    _, summary = analyze(tmp_path, rtt_ms=rtt_ms, server_compute_ms=60.0, server_drop=(4,))
    for retrans in (None, 1):
        r = row(summary, server_rto_us=204_000, server_total_retrans=retrans)
        assert r["sf_lost_segments"] == "[4]" and r["sf_tail_lost"] is True and r["sf_head_lost"] is False
        assert r["sf_recovery_mode"] == RECOVERY_RTO


def test_whole_clienthello_loss_is_confirmed_by_the_retransmission_counter(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, ch_drop=(0, 1))
    assert row(summary, client_total_retrans=2)["ch_lost_segments"] == "[0,1]"
    # two holes need two retransmissions: one (or one spent on a repeated SYN) cannot be both
    assert row(summary, client_total_retrans=1)["ch_lost_segments"] == "[]"
    # a sender that retransmitted nothing lost nothing
    assert row(summary, client_total_retrans=0)["ch_lost_segments"] == "[]"


def test_zero_rtt_whole_hello_loss_needs_the_counter(tmp_path: Path) -> None:
    """At 0 ms RTT under rto_low a ~12 ms timer looks exactly like a slow client: only tcpi decides."""
    _, summary = analyze(tmp_path, rtt_ms=0.0, client_hello_target=None, ch_drop=(0,))
    assert row(summary, client_total_retrans=1)["ch_lost_segments"] == "[0]"
    assert row(summary, client_total_retrans=0)["ch_lost_segments"] == "[]"


def test_resolve_rules() -> None:
    alt = FlightAttribution("c2s", 1, (0,), 10 * MS)
    suspect = FlightAttribution("c2s", 1, (), None, alt, 10 * MS)
    # counter known: the retransmissions left after the SYN exchange must cover every hole
    assert suspect.resolve(total_retrans=1).lost == (0,)
    assert suspect.resolve(total_retrans=1, phase_retrans=1).lost == ()
    # counter unknown: a timer-sized delay against the sender's own RTO (rto_low: ~12 ms)
    assert suspect.resolve(total_retrans=None, rtt_ns=0, rto_ns=12 * MS).lost == (0,)
    assert suspect.resolve(total_retrans=None, rtt_ns=0, rto_ns=204 * MS).lost == ()
    assert suspect.resolve(total_retrans=None).lost == ()  # no reference at all: not accepted
    # a pcap-structural hole is cleared only by a zero counter
    plain = FlightAttribution("s2c", 5, (4,), 220 * MS)
    assert plain.resolve(total_retrans=None).lost == (4,)
    assert plain.resolve(total_retrans=0).lost == ()


def test_hidden_syn_drop_is_charged_to_the_client_phase(tmp_path: Path) -> None:
    _, summary = analyze(tmp_path, client_syn_lost=True, ch_drop=(0, 1))
    # connect() took the SYN timer: one of the client's two retransmissions repaired the SYN
    r = row(summary, tcp_connect_ns=1_020 * MS, client_total_retrans=2)
    assert r["syn_phase_loss"] is True and r["ch_lost_segments"] == "[]"
    r = row(summary, tcp_connect_ns=1_020 * MS, client_total_retrans=3)
    assert r["ch_lost_segments"] == "[0,1]"


def test_dummy_ccs_after_the_hello_does_not_end_the_server_flight() -> None:
    """A middlebox-compat CCS written right after the ClientHello (tail_guard) is not the second flight."""
    from pqbench.capture import C2S, S2C, CapturedPacket

    syn, ack, psh = 0x02, 0x10, 0x08
    pkts: list[CapturedPacket] = []

    def add(direction: str, ms: float, rel_seq: int, payload: int, flags: int) -> None:
        pkts.append(CapturedPacket(len(pkts), direction, 54 + payload, int(ms * MS), False, payload, flags, rel_seq))

    add(C2S, 0.0, 0, 0, syn)
    add(S2C, 10.0, 0, 0, syn | ack)
    add(C2S, 20.0, 1, 1448, ack)
    add(C2S, 20.01, 1449, 301, ack | psh)
    add(C2S, 20.02, 1750, 6, ack | psh)  # dummy ChangeCipherSpec, its own segment
    for k in range(3):
        add(S2C, 30.5 + k * 0.02, 1 + k * 1448, 1448, ack)
    add(C2S, 40.6, 1756, 80, ack | psh)  # the client's Finished
    add(S2C, 50.6, 1 + 3 * 1448, 200, ack | psh)  # post-handshake ticket: NOT the first flight
    summary = attribute_first_flights(pkts, client_hello_bytes=1749)
    r = summary.row_dict()
    assert r["ch_segments"] == 2 and r["ch_lost_segments"] == "[]"
    assert r["sf_segments"] == 3 and r["sf_lost_segments"] == "[]"


def test_attribution_failure_keeps_the_capture_columns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import pqbench.capture as capture_mod

    def boom(*_a: Any, **_k: Any) -> FirstFlightSummary:
        raise RuntimeError("attribution bug")

    monkeypatch.setattr(capture_mod, "attribute_first_flights", boom)
    fx = HandshakeFixture(client_hello_target=BROWSER_HELLO)
    pcap = fx.write(tmp_path / "trial.pcap")
    summary = PcapAnalyzer(fx.client_ip, fx.server_ip).analyze(pcap, fx.server_port)
    assert summary.first_flights is None
    assert summary.data_packet_count_s2c and summary.client_hello_record_bytes


# ------------------------------------------------------------------------------------------------
# the tail guard (DESIGN.md §13.42): the dummy CCS right after the hello is neither a ClientHello
# segment nor the start of the client's second flight
# ------------------------------------------------------------------------------------------------


def _guard_analyze(tmp_path: Path, *, guard_bytes: int | None, **knobs: Any) -> CaptureSummary:
    knobs.setdefault("client_hello_target", BROWSER_HELLO)
    fx = HandshakeFixture(**knobs)
    pcap = fx.write(tmp_path / "trial.pcap")
    summary = PcapAnalyzer(fx.client_ip, fx.server_ip).analyze(
        pcap, fx.server_port, rtt_hint_ns=int(fx.rtt_ms * MS), guard_bytes=guard_bytes)
    assert summary.first_flights is not None
    return summary


@pytest.mark.parametrize("guards", [1, 2])
@pytest.mark.parametrize("reported", [True, False])
def test_clean_guard_trial_attributes_both_flights(tmp_path: Path, guards: int, reported: bool) -> None:
    """With or without the client's report, a guard seen before the server replied is skipped."""
    summary = _guard_analyze(tmp_path, guard_bytes=6 * guards if reported else None, tail_guards=guards)
    r = row(summary)
    assert r["ch_segments"] == 2 and r["ch_lost_segments"] == "[]"
    assert r["sf_segments"] == 5 and r["sf_lost_segments"] == "[]"
    assert r["sf_head_lost"] is False and r["sf_tail_lost"] is False


@pytest.mark.parametrize("after", [0, 2, 4])
def test_guard_repaired_after_the_server_replied_is_not_the_second_flight(tmp_path: Path, after: int) -> None:
    """5 % loss: the guard's original was dropped and its repair reaches the tap mid server flight.

    With the client's reported guard size it is skipped, so the server flight keeps all five
    segments (before the fix it ended at the repair: ``sf_segments`` = ``after + 1``).
    """
    summary = _guard_analyze(tmp_path, guard_bytes=6, tail_guards=1, guard_repair_after_s2c=after)
    r = row(summary)
    assert r["ch_segments"] == 2 and r["ch_lost_segments"] == "[]"
    assert r["sf_segments"] == 5 and r["sf_lost_segments"] == "[]"


def test_late_guard_repair_without_a_report_is_skipped_from_the_byte_stream(tmp_path: Path) -> None:
    """Without the client's report the CCS run after the hello is read off the client's byte stream."""
    summary = _guard_analyze(tmp_path, guard_bytes=None, tail_guards=1, guard_repair_after_s2c=2)
    r = row(summary)
    assert r["ch_segments"] == 2 and r["ch_lost_segments"] == "[]"
    assert r["sf_segments"] == 5 and r["sf_lost_segments"] == "[]"


@pytest.mark.parametrize("recovery", ["rto", "tlp"])
def test_base_compat_ccs_sent_on_the_serverhello_does_not_hide_a_server_tail_loss(
        tmp_path: Path, recovery: str) -> None:
    """Seen in the VM smoke on ``base``: rustls writes its compat CCS on processing the ServerHello, so
    with the server's tail lost that 6-byte frame reaches the tap mid server flight.  Taken as the
    second flight it cut the server flight to the segments before it and the tail loss vanished."""
    summary = _guard_analyze(tmp_path, guard_bytes=None, compat_ccs_early=True, server_drop=(4,),
                             tail_recovery=recovery)
    r = row(summary)
    assert r["ch_segments"] == 2 and r["ch_lost_segments"] == "[]"
    assert r["sf_segments"] == 5 and r["sf_lost_segments"] == "[4]" and r["sf_tail_lost"] is True


def test_base_compat_ccs_early_without_loss(tmp_path: Path) -> None:
    r = row(_guard_analyze(tmp_path, guard_bytes=None, compat_ccs_early=True))
    assert r["ch_segments"] == 2 and r["sf_segments"] == 5 and r["sf_lost_segments"] == "[]"


def test_base_arm_is_unchanged_by_the_guard_logic(tmp_path: Path) -> None:
    """``guard_bytes=0`` (or None) on base: the second flight starts with the segment carrying the
    client's Finished (in this fixture the compat CCS rides in the same segment and its bytes are
    skipped; the segment counts because the Finished is in it), so all five server segments count."""
    for gb in (None, 0):
        r = row(_guard_analyze(tmp_path, guard_bytes=gb))
        assert r["ch_segments"] == 2 and r["sf_segments"] == 5


def _guard_packets(*, guard_ms: float) -> list[Any]:
    """Hand-built guard trial: 2-segment hello, one 6-byte guard at ``guard_ms``, 3-segment server flight."""
    from pqbench.capture import C2S, S2C, CapturedPacket

    syn, ack, psh = 0x02, 0x10, 0x08
    pkts: list[CapturedPacket] = []

    def add(direction: str, ms: float, rel_seq: int, payload: int, flags: int) -> None:
        pkts.append(CapturedPacket(len(pkts), direction, 54 + payload, int(ms * MS), False, payload, flags, rel_seq))

    add(C2S, 0.0, 0, 0, syn)
    add(S2C, 10.0, 0, 0, syn | ack)
    add(C2S, 20.0, 1, 1448, ack)
    add(C2S, 20.01, 1449, 301, ack | psh)
    add(C2S, guard_ms, 1750, 6, ack | psh)  # the guard (or its repair)
    for k in range(3):
        add(S2C, 30.5 + k * 0.02, 1 + k * 1448, 1448, ack)
    add(C2S, 40.6, 1756, 58, ack | psh)  # the client's Finished
    add(S2C, 50.6, 1 + 3 * 1448, 200, ack | psh)  # post-handshake ticket: NOT the first flight
    return sorted(pkts, key=lambda p: p.timestamp_ns)


@pytest.mark.parametrize("guard_ms", [20.02, 30.53])
def test_guard_is_not_a_clienthello_segment_without_a_parsed_hello(guard_ms: float) -> None:
    """Fallback (no parsed hello length): the hello ends at the c2s high-water mark before the server
    replied, minus the reported guard -- the guard is never a ``ch_*`` segment."""
    r = attribute_first_flights(_guard_packets(guard_ms=guard_ms), client_hello_bytes=None, guard_bytes=6).row_dict()
    assert r["ch_segments"] == 2 and r["ch_lost_segments"] == "[]"
    assert r["sf_segments"] == 3 and r["sf_lost_segments"] == "[]"


@pytest.mark.parametrize(("guard_bytes", "ccs_bytes"), [(6, None), (None, 6), (6, 6)])
def test_ccs_between_server_segments_keeps_the_whole_server_flight(guard_bytes: int | None,
                                                                   ccs_bytes: int | None) -> None:
    """A 6-byte CCS at the tap between server segments (a timer-repaired guard, or the base arm's compat
    CCS) is skipped whether the span comes from the client's report or from the byte stream."""
    r = attribute_first_flights(_guard_packets(guard_ms=30.51), client_hello_bytes=1749,
                                guard_bytes=guard_bytes, ccs_bytes=ccs_bytes).row_dict()
    assert r["ch_segments"] == 2 and r["sf_segments"] == 3 and r["sf_lost_segments"] == "[]"


def test_without_any_ccs_span_the_mid_flight_ccs_still_ends_the_server_flight() -> None:
    """The pre-fix behaviour, kept for callers that pass neither span."""
    r = attribute_first_flights(_guard_packets(guard_ms=30.51), client_hello_bytes=1749).row_dict()
    assert r["sf_segments"] == 1


@pytest.mark.parametrize("guard_bytes", [None, 0])
def test_fallback_skips_a_lone_compat_ccs_mid_server_flight(guard_bytes: int | None) -> None:
    """No parsed hello length on base: a lone 6-byte c2s frame at the hello's end, seen between server
    segments, is rustls's compat CCS and must not cut the server flight short."""
    r = attribute_first_flights(_guard_packets(guard_ms=30.51), client_hello_bytes=None,
                                guard_bytes=guard_bytes).row_dict()
    assert r["ch_segments"] == 2 and r["sf_segments"] == 3 and r["sf_lost_segments"] == "[]"


def test_fallback_does_not_skip_a_longer_frame_after_the_hello() -> None:
    """Only an exactly-6-byte frame is skipped: a Finished (or CCS+Finished) frame still starts the second flight."""
    from dataclasses import replace

    pkts = [replace(p, payload_len=64) if p.payload_len == 6 else p for p in _guard_packets(guard_ms=30.51)]
    pkts = [p for p in pkts if not (p.direction == "c2s" and p.rel_seq == 1756)]
    r = attribute_first_flights(pkts, client_hello_bytes=None).row_dict()
    assert r["sf_segments"] == 1
