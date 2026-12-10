# Overnight sweep, part M (forced drops): results

Status: **final for parts M and clean**. N (natural loss) runs until 07:30 UTC; P3, P4, S5–S7 and S9 await it.

- Run: `sweep-overnight-M.yaml`, commit 9e94c42, 2026-12-09 23:41:59Z → 2026-12-10 00:36:45Z, timer keeper on, lima-guestagent stopped (SyncTime count 37 at start and end: zero clock steps).
- 4,928 trials (448 warm-up, 4,480 measured), **0 failures**, all 16 netem blocks passed RTT verification, every forced drop landed (Q5).
- Data: `data/overnight-M.db.gz` (schema v8). Full pre-registered report: `overnight/analysis-M.md` (+ `.json`), produced by `scripts/analyse_overnight.py --M … --synctime M=0` (B = 2000, fixed seed).
- n = 20 measured per cell. Medians of excess (handshake minus the same arm's no-drop median), ms.

## Pre-registered verdicts available from M

| test | claim | verdict |
|---|---|---|
| **P1** | combined arm AF < base, hybrid ch_seg2, both RTTs | **PASS** (43.7 vs 247.1; 209.6 vs 407.7) |
| **P2** | AF beats each component where that component cannot help (6 cells) | **PASS** (all 6) |
| S1 | ack_hold alone < base on hybrid ch_seg2 (the server-only claim) | supported (Holm) |
| S2 | ack_hold < tlp_floor_cs at 100 ms | supported |
| S3 | AF ≡ ack_hold on ch_seg2 (TOST) — the floor does not interfere with the hold | supported |
| S4 | AF ≡ tlp_floor_cs on its own cells (TOST) — the hold costs nothing elsewhere | supported |
| S8 | ack_hold < server delayed ACK at 100 ms (pilot replication) | supported (210 vs 456) |

## One pre-registered failure criterion applies, and why

**F2 applies as written.** Q3 required `server_acks_withheld = 1` on every hybrid trial of the ack_hold arms. 161 of 640 had 0. Of these, 160 are forced `ch_seg1` trials (first ClientHello segment lost) and 1 is a trial where both segments arrived before the server ACKed. In both cases the server never sends a partial-ClientHello ACK, so there is nothing to withhold and `withheld = 0` is the correct behaviour. Zero violations remain once those trials are excluded.

This is a **mistake in how the invariant was written in the pre-registration, not a safety failure**. The pre-registered rule is still applied literally. The exclusion is reported as a labelled, post-hoc note, and the verdict is not rewritten after seeing data. The clean-cell safety tests (Q1, Q2) are the real safety evidence for AF and come from the clean sweep.

## Median excess, ms (selected cells; full table in the report)

| lost packet | RTT | base | ack_hold | tlp_floor_cs | **AF** | rto_low | delack_srv | tail_guard | tail_guard + tlp_floor_cs |
|---|---|---|---|---|---|---|---|---|---|
| hybrid ClientHello seg 2 | 20 | 247.1 | 43.8 | 70.2 | **43.7** | 70.2 | 43.8 | 28.7 | 29.0 |
| hybrid ClientHello seg 2 | 100 | 407.7 | 210.2 | 315.5 | **209.6** | 316.3 | 455.9 | 129.9 | 129.7 |
| classical ClientHello (1 seg) | 20 | 227.0 | 228.1 | 49.9 | **49.9** | 49.9 | 227.4 | 28.7 | 29.1 |
| classical ClientHello (1 seg) | 100 | 307.0 | 307.4 | 214.9 | **213.7** | 215.3 | 308.3 | 130.0 | 130.1 |
| server flight tail | 20 | 245.7 | 243.6 | 70.5 | **69.6** | 69.8 | 245.8 | 246.6 | 69.8 |
| server flight tail | 100 | 406.3 | 406.6 | 313.3 | **314.6** | 313.6 | 406.8 | 405.3 | 314.7 |
| hybrid ClientHello seg 1 | 20 / 100 | 29 / 130 | all arms equal (already fast: SACK → RACK) | | | | | | |

p90 is within about 5 ms of the median in every cell (largest gap: classical hello loss at 100 ms on base, 307.0 vs 311.7 ms); the spread is small because forced drops are deterministic.

## What M shows

1. **The combination works exactly as designed.** ack_hold fixes the post-quantum ClientHello tail. tlp_floor_cs fixes the single-segment hello and the server tail. AF matches the better of the two on every cell (S3 and S4 equivalence) and beats each where the other is blind (P2). The arms don't interfere.
2. **ack_hold vs plain delayed ACK (S8):** they are equal at 20 ms. At 100 ms delayed ACK is *worse than doing nothing* (456 vs 408 ms), while ack_hold saves 198 ms.
3. **Unplanned finding (exploratory, not pre-registered): tail_guard is the strongest single client-side arm on forced ClientHello loss.** It sends a 6-byte compat CCS as its own segment behind the hello. That segment arrives, the server SACKs it, and the client fast-retransmits in about 1.3 RTT: 29 ms at 20 ms RTT and 130 ms at 100 ms, for both hybrid and classical hellos. It does nothing for the server tail. Combined with tlp_floor_cs (GF) it covers every forced cell. Caveats:
   - **Natural loss untested for GF:** forced drops never lose the guard itself. Under natural loss the guard can be lost too, and part N tests G and GA under real bursty loss (S9).
   - **Client change:** tail_guard changes the client's byte stream (one extra record, which RFC 8446 compatibility mode already permits). ack_hold is server-only.
   - **Exploratory only:** GF was not in the pre-registered primary family and is not in part N, so any claim about it stays exploratory.
4. **Remaining floor:** at 100 ms RTT, ack_hold is bounded by Linux's TLP timeout (2·SRTT ≈ 200 ms). Only a segment *after* the hole (tail_guard, a fast retransmit) gets below that. The sender-side kernel proposal (`SENDER-FIX-PROPOSAL.md`) addresses this at the root.

## Clean safety cells (sweep `overnight-clean`, 01:03:52Z end, 0 clock steps)

2,800 measured hybrid trials at 0 % loss, RTT 20 and 100 ms, 7 arms × 400, **0 failures**. Report: `overnight/analysis-M-clean.md`; data `data/overnight-clean.db.gz`.

- **Q1, spurious retransmission:** 0 of 400 trials with any retransmit or D-SACK on every arm (base, ack_hold, tlp_floor_cs, AF, rto_low, tail_guard, tail_guard_ack_hold). The one-sided 95 % upper bound is 0.75 % per arm, so all PASS.
- **Q2, clean-handshake cost:** every arm's median handshake is within ±1 ms of base (TOST). The largest observed shift is 0.03 ms, with all 90 % CIs inside [−0.06, +0.09] ms. All PASS.
- **Q3 on clean links:** 1,200 of 1,200 hybrid ack_hold-family trials withheld exactly one ACK, and 0 of 1,600 other trials withheld any. PASS. That confirms the reading of the M violations above: on every trial where a partial-ClientHello ACK exists, it is withheld.
- **Q4, floor read-back and restore:** PASS.

**On clean links, none of the interventions has any measurable cost.** F2 still applies on paper, through the M-file Q3 clause only.
