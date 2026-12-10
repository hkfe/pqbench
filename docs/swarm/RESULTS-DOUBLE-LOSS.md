# Double-loss test: ack_hold2 removes the ack_hold regression (pre-registered; all four hypotheses pass)

Pre-registration and frozen analysis script: PR #29 (`sweep-double-loss-{forced,natural}.yaml`, `scripts/analyse_double_loss.py`). Forced target `ch_all_probe`: PR #27, DESIGN §13.46. It drops the ClientHello head, the tail and the client's tail-loss probe, which deterministically reproduces the overnight regression (pcaps match overnight trial-002285 step for step). Run at commit 6e160b9, timer keeper on, lima-guestagent inactive. Forced run 11:43–11:57Z, natural run 11:57–12:47Z (stopped by its 50-minute timeout). Complete waves only. Full output: `overnight/analysis-double-loss.md`. Data: `data/double-loss-{forced,natural}.db.gz`.

**Gates:** harness gate Q **PASS** (every forced drop landed). Manipulation check M **PASS**: ack_hold withheld on 100 % of ch_all_probe trials and was 450 / 649 ms slower than base, so the test can detect the regression.

| test | claim | result | verdict |
|---|---|---|---|
| H1 | forced double loss: ack_hold2 no worse than base (+50 ms margin) | 293 vs 292 ms (RTT 20); 615 vs 616 ms (RTT 100); n = 38 each | **PASS** |
| H2 | forced double loss: ack_hold2 < ack_hold | 293 vs 742 ms; 615 vs 1,264 ms | **PASS** |
| K | single loss (ch_seg2): ack_hold2 < base (the win is kept) | 44 vs 247 ms; 209 vs 409 ms | **PASS** |
| H3 | natural co-loss (GE burst-3 10 %, RTT 100): ack_hold2 no worse than base (+100 ms margin) | median 615 (n = 54) vs 1,227 (n = 29); upper 95 % bound −97 ms | **PASS** |

**Conclusion.** The regression is fixed. On the exact failure sequence, ack_hold2 behaves like base: it never withholds, takes 1 RTO and gets no D-SACK. ack_hold takes 2 RTOs every time. ack_hold2 also keeps the full single-loss win. This settles H2 of the earlier confirmation (RESULTS-ACKHOLD2-CONFIRM.md), which failed only for lack of events.

**Caveats.**
- The natural cell is a single harsh setting (10 % bursty loss, RTT 100). Co-loss counts differ between arms (54 vs 29), so the co-loss conditioning is not identical across arms, and the H3 margin is wide.
- p90 under natural loss is higher for ack_hold2 (611 vs 409 ms), and failures are similar (13 vs 15). No population-mean claim is made, because none was pre-registered here.
- rto_low (prior art) is faster on forced double loss at RTT 20 (128 ms): it lowers the client's RTO, which ack_hold2 cannot do from the server.
