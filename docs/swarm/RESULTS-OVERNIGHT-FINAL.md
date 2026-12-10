# Overnight pre-registered sweep: final verdicts

All three parts are complete. N finished all 8 waves at 05:44:52Z, ahead of the 07:30 stop rule, so no wave was truncated. Every file passes the harness checks (Q5/Q6), with 0 clock steps in every window. Full report: `overnight/analysis-final.md` (+ `.json`). Data: `data/overnight-{M,clean,N}.db.gz`. Command:
`scripts/analyse_overnight.py --M … --clean … --N … --synctime M=0 --synctime clean=0 --synctime N=0` (B = 2000, fixed seed).

## Verdicts

| test | claim | verdict |
|---|---|---|
| P1 | AF < base, forced PQ ClientHello tail loss | **PASS** |
| P2 | AF beats each component where that component is blind | **PASS** |
| P3 | AF < base, natural loss, trials where only the ClientHello tail was lost | **PASS** (44 vs 471 ms at RTT 20; 210 vs 709 ms at RTT 100; small n: 14/13 and 18/25) |
| P4 | AF < base, mean excess over **all** natural-loss trials | **FAIL**. The point estimate is AF *worse* by 25.5 ms (78.1 vs 52.7 ms; one-sided p = 0.98) |
| S1–S4, S8 | forced-drop mechanism claims | supported |
| S5, S6 | AF < ack_hold, AF < tlp_floor_cs on the population mean | not supported |
| S7 | AF no worse than rto_low (+5 ms) on the population mean | not supported: rto_low is better (39.0 vs 78.1 ms) |
| S9 | tail_guard + ack_hold < tail_guard, natural tail-only | not supported |
| Q1–Q2, Q4 | clean-link safety (no spurious retransmits, ±1 ms) | PASS for every arm |
| Q3 | withheld-ACK invariant | FAIL as written (mis-specified, see RESULTS-OVERNIGHT-M.md) |

**Failure criteria that apply, stated as pre-registered:**
- **F2:** through the mis-specified Q3 clause.
- **F3:** the population claim fails. Only the per-event effect (P3) can be reported, and the population effect is not distinguishable from zero at these loss rates. The point estimate actually goes the wrong way.
- **F5:** the prior-art rto_low is better on the population metric.

## What the data say (descriptive, from the report's N tables)

1. **The per-event mechanism holds under real bursty loss.** When only the ClientHello tail is lost, ack_hold and AF recover in about 44 ms at RTT 20 and about 209 ms at RTT 100, exactly as with forced drops. Base takes about 470 and 709 ms.
2. **That event is rare.** At GE burst-2 with 2–5 % loss, only 0.4–2 % of handshakes lose just the ClientHello tail, so it moves the population mean very little. That was expected.
3. **The unexpected part: ack_hold makes double-loss trials worse.** Trials where two or more ClientHello segments are lost, or the ClientHello and the server flight are both lost, fall into fast and slow clusters. Median of the slow cluster:

| RTT | base | ack_hold | tlp_floor_cs | AF | rto_low | tail_guard |
|---|---|---|---|---|---|---|
| 20 | 498 | **742** | 275 | **741** | 256 | 294 |
| 100 | 618 | **1,276** | 672 | **1,251** | 613 | 618 |

The arms that withhold the ACK roughly double the recovery time when a second loss follows. AF also has more such trials (40 vs 21 at RTT 20). These rare multi-second outcomes dominate the mean. That explains P4, and why AF's p99 is about 2.5 s at RTT 100 with 5 % loss.

4. **rto_low**, the existing 8 ms floor set before the SYN (prior art), has the best population mean at every RTT and loss level. tlp_floor_cs is close behind.

## Interpretation (to be confirmed by the pcap diagnosis that follows)

The likely mechanism: withholding the partial ACK also withholds the client's only RTT sample and window/RTO update from that flight. If the tail-loss probe or a later segment is lost too, the client falls back to an RTO that was never re-armed or tightened. **This is a regression in a rare case. It breaks the project's "no regressions" requirement for ack_hold as built**, even though the clean-link and single-loss results are excellent. A diagnosis of the slow-cluster pcaps follows, along with any repaired variant (for example, releasing the withheld ACK on a timer instead of dropping it).
