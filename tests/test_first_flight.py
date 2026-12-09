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
