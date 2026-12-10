# Overnight combined-interventions sweep: pre-registered analysis

Implements docs/swarm/PREREG-OVERNIGHT.md as frozen. Lima/vz VM data: never pooled with data/*.db. Bootstrap B = 10000, seed 20261209.

Arm codes: B = base, A = ack_hold, F = tlp_floor_cs, Fc = tlp_floor_c, AF = ack_hold_tlp_floor_cs, R = rto_low, D = delack_srv, G = tail_guard, GA = tail_guard_ack_hold, GF = tail_guard_tlp_floor_cs, GAF = tail_guard_ack_hold_tlp_floor_cs, GR = tail_guard_rto_low, GFc = tail_guard_tlp_floor_c, GD = tail_guard_delack_srv.

## Inputs

| file | path | run | status | git | plan seed | trials | complete waves | measured trials in partial waves (excluded) |
|---|---|---|---|---|---|---|---|---|
| M | `/Users/helios/.claude/jobs/c7f094be/tmp/ov/overnight-M.db` | 1 (latest) | finished | 9e94c42ca3 | 704219089 | 4928 (4480 measured) | 2/2 [0, 1] | 0 |
| clean | `/Users/helios/.claude/jobs/c7f094be/tmp/ov/overnight-clean.db` | 1 (latest) | finished | 9e94c42ca3 | 217741 | 2940 (2800 measured) | 2/2 [0, 1] | 0 |
| N | `/Users/helios/.claude/jobs/c7f094be/tmp/ov/overnight-N.db` | 1 (latest) | finished | 9e94c42ca3 | 1906854548 | 22400 (22120 measured) | 8/8 [0, 1, 2, 3, 4, 5, 6, 7] | 0 |


## Harness checks (Q5, Q6) and F6

| file | check | verdict | detail |
|---|---|---|---|
| M | Q6_failed_share | PASS | {"failed": 0, "measured": 4480, "share": 0.0, "kinds": {}} |
| M | Q6_recovery_error | PASS | {"counts": {}} |
| M | Q6_tc_gso_skipped | PASS | {"total": 0} |
| M | Q6_guard_records_sent | PASS | {"guard_trials": 2464, "violations": 0, "values": {}} |
| M | Q6_rtt_verification | PASS | {"blocks_verified": 16, "failed": [], "profiles_without_verification": []} |
| M | Q6_wall_clock | PASS | {"backward_steps": 0, "max_backward_s": 0.0} |
| M | Q6_synctime_operator | PASS | {"synctime_steps_in_window": 0} |
| M | Q5_drop_done | PASS | {"forced_trials": 3360, "violations": {}} |
| clean | Q6_failed_share | PASS | {"failed": 0, "measured": 2800, "share": 0.0, "kinds": {}} |
| clean | Q6_recovery_error | PASS | {"counts": {}} |
| clean | Q6_tc_gso_skipped | PASS | {"total": 0} |
| clean | Q6_guard_records_sent | PASS | {"guard_trials": 840, "violations": 0, "values": {}} |
| clean | Q6_rtt_verification | PASS | {"blocks_verified": 4, "failed": [], "profiles_without_verification": []} |
| clean | Q6_wall_clock | PASS | {"backward_steps": 0, "max_backward_s": 0.0} |
| clean | Q6_synctime_operator | PASS | {"synctime_steps_in_window": 0} |
| N | Q6_failed_share | PASS | {"failed": 30, "measured": 22120, "share": 0.00135623869801085, "kinds": {"timeout": 20, "server_timeout": 10}} |
| N | Q6_recovery_error | PASS | {"counts": {}} |
| N | Q6_tc_gso_skipped | PASS | {"total": 0} |
| N | Q6_guard_records_sent | PASS | {"guard_trials": 6388, "violations": 0, "values": {}} |
| N | Q6_rtt_verification | PASS | {"blocks_verified": 30, "failed": [], "profiles_without_verification": []} |
| N | Q6_wall_clock | PASS | {"backward_steps": 0, "max_backward_s": 0.0} |
| N | Q6_synctime_operator | PASS | {"synctime_steps_in_window": 0} |

- F6 does not apply: every present file passes Q5/Q6.

## Safety / non-inferiority (Q1-Q4)

**Q1 spurious retransmission at 0 % loss** (client/server total_retrans > 0 or D-SACK > 0; one-sided 95 % Clopper-Pearson upper bound; FAIL above 1 %)

| arm | n | trials with retrans/DSACK | upper bound | verdict |
|---|---|---|---|---|
| B | 400 | 0 | 0.75 % | PASS |
| A | 400 | 0 | 0.75 % | PASS |
| F | 400 | 0 | 0.75 % | PASS |
| AF | 400 | 0 | 0.75 % | PASS |
| R | 400 | 0 | 0.75 % | PASS |
| G | 400 | 0 | 0.75 % | PASS |
| GA | 400 | 0 | 0.75 % | PASS |

**Q2 clean median shift vs B** (TOST +-1 ms on the median handshake, 90 % bootstrap CI)

| arm | RTT | n | n(B) | median diff (ms) | 90 % CI | verdict |
|---|---|---|---|---|---|---|
| A | 20 | 200 | 200 | -0.02 | [-0.06, 0.02] | PASS |
| F | 20 | 200 | 200 | 0.03 | [-0.02, 0.08] | PASS |
| AF | 20 | 200 | 200 | 0.02 | [-0.02, 0.07] | PASS |
| R | 20 | 200 | 200 | -0.01 | [-0.05, 0.04] | PASS |
| G | 20 | 200 | 200 | -0.00 | [-0.04, 0.05] | PASS |
| GA | 20 | 200 | 200 | 0.01 | [-0.03, 0.06] | PASS |
| A | 100 | 200 | 200 | 0.03 | [-0.01, 0.09] | PASS |
| F | 100 | 200 | 200 | -0.02 | [-0.05, 0.03] | PASS |
| AF | 100 | 200 | 200 | 0.01 | [-0.03, 0.06] | PASS |
| R | 100 | 200 | 200 | 0.01 | [-0.03, 0.04] | PASS |
| G | 100 | 200 | 200 | -0.01 | [-0.05, 0.05] | PASS |
| GA | 100 | 200 | 200 | 0.02 | [-0.02, 0.06] | PASS |

**Q3 withheld-ACK invariants** (successful measured trials)

| file | rule | n | violations | by arm | values | of which ch_head_lost | of which no partial ACK seen | verdict |
|---|---|---|---|---|---|---|---|---|
| M | classical trials: withheld = 0 | 2240 | 0 | {} | {} | 0 | 0 | PASS |
| M | non-ack_hold arms: withheld = 0 | 3200 | 0 | {} | {} | 0 | 0 | PASS |
| M | hybrid A/AF/GA/GAF: withheld = 1 | 640 | 161 | {"A": 40, "GA": 40, "AF": 41, "GAF": 40} | {"0": 161} | 160 | 1 | **FAIL** |
| clean | non-ack_hold arms: withheld = 0 | 1600 | 0 | {} | {} | 0 | 0 | PASS |
| clean | hybrid A/AF/GA/GAF: withheld = 1 | 1200 | 0 | {} | {} | 0 | 0 | PASS |
| N | non-ack_hold arms: withheld = 0 | 12631 | 0 | {} | {} | 0 | 0 | PASS |
| N | hybrid A/AF/GA/GAF: withheld = 1 | 9459 | 213 | {"A": 69, "GA": 84, "AF": 60} | {"0": 213} | 208 | 5 | **FAIL** |

> Note (not pre-registered, does not change the verdict above): when the FIRST ClientHello segment is lost (ch_head_lost = 1, e.g. every forced ch_seg1 trial), or both segments reach the server before it ACKs (server_partial_acks_seen = 0), the server never ACKs a partial ClientHello, so there is no ACK to withhold and withheld = 0 is the expected mechanism. Violations remaining after excluding those trials: M: hybrid A/AF/GA/GAF: withheld = 1: 0, clean: hybrid A/AF/GA/GAF: withheld = 1: 0, N: hybrid A/AF/GA/GAF: withheld = 1: 0. The pre-registered rule is applied as written; the coordinator should read F2's Q3 clause with this in mind.

**Q4 floor read-back and restore** (restored value compared with the default_us each process recorded before setting the floor; verdict counts F/Fc/AF only; guard floor arms shown for information)

| file | arm | n | violations | sockets with no recorded default (vs 200000) | verdict |
|---|---|---|---|---|---|
| M | F | 320 | - | 0 | PASS |
| M | Fc | 320 | - | 0 | PASS |
| M | AF | 320 | - | 0 | PASS |
| M | GF (not pre-registered) | 320 | - | 0 | PASS |
| M | GAF (not pre-registered) | 320 | - | 0 | PASS |
| M | GFc (not pre-registered) | 320 | - | 0 | PASS |
| clean | F | 400 | - | 0 | PASS |
| clean | AF | 400 | - | 0 | PASS |
| N | F | 3157 | - | 0 | PASS |
| N | AF | 3153 | - | 0 | PASS |

## Primary hypotheses (fixed-sequence gatekeeping, one-sided alpha = 0.05 each)

Order P1 -> P2 -> P3 -> P4; the sequence stops at the first test that does not pass. Tests after the stop are **not reached**: their estimates are shown as exploratory only. M/N medians are of excess (ms); P4 is the pre-registered stratified-bootstrap **MEAN** excess (not a median).

| test | raw result | gatekept verdict |
|---|---|---|
| P1 | pass | **PASS** |
| P2 | pass | **PASS** |
| P3 | pass | **PASS** |
| P4 | fail | **FAIL** |

**P1**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| P1 AF<B hybrid ch_seg2 RTT 20 | 20/20 | 43.7 | 247.1 | -203.4 | -203.3 | < -202.6 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| P1 AF<B hybrid ch_seg2 RTT 100 | 20/20 | 209.6 | 407.7 | -198.1 | -198.4 | < -196.5 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**P2**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| P2 AF<A classical ch_seg1 RTT 20 | 20/20 | 49.9 | 228.1 | -178.3 | -178.2 | < -177.0 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| P2 AF<A classical ch_seg1 RTT 100 | 20/20 | 213.7 | 307.4 | -93.7 | -93.4 | < -91.5 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| P2 AF<A hybrid srv_tail RTT 20 | 20/20 | 69.6 | 243.6 | -174.0 | -173.8 | < -173.2 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| P2 AF<A hybrid srv_tail RTT 100 | 20/20 | 314.6 | 406.6 | -91.9 | -92.0 | < -89.3 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| P2 AF<F hybrid ch_seg2 RTT 20 | 20/20 | 43.7 | 70.2 | -26.5 | -26.5 | < -25.9 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| P2 AF<F hybrid ch_seg2 RTT 100 | 20/20 | 209.6 | 315.5 | -105.9 | -106.2 | < -104.4 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**P3**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| P3 AF<B N tail-only RTT 20 (GE 2+5 % pooled) | 14/13 | 44.3 | 471.0 | -426.7 | -426.7 | < -203.8 (95 % upper) | 0.0001 | pass | n per loss %: AF 2: 5, 5: 9; B 2: 5, 5: 8 |
| P3 AF<B N tail-only RTT 100 (GE 2+5 % pooled) | 18/25 | 209.5 | 709.2 | -499.7 | -204.7 | < -199.6 (95 % upper) | 0.0001 | pass | n per loss %: AF 2: 6, 5: 12; B 2: 9, 5: 16 |

**P4**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| P4 AF<B N mean excess, all measured trials (stratified RTT x loss x wave) | 3153/3158 | 78.1 | 52.7 | 25.5 | - | < 47.6 (95 % upper) | 0.9800 | **FAIL** | DEVIATION: successful trials only (failed/measured AF 7/3160, B 2/3160); sensitivity with failures at timeout: diff 56.8 ms, upper 95.5, fail |

**DEVIATION from the pre-registration (P4, S5, S6, S7).** The pre-registered population is ALL measured trials of the 2 % and 5 % cells (unconditional). A failed trial has no handshake time, so the tests above use the successful ones; since only the arm can cause a failure, this can drop an arm's worst outcomes. Failed / measured per arm and cell (analysed waves), and the sensitivity that imputes each failure at trial_timeout_s (20 s), are in the component notes above and here:

| arm | RTT/loss 20/2 %: failed/measured | RTT/loss 20/5 %: failed/measured | RTT/loss 100/2 %: failed/measured | RTT/loss 100/5 %: failed/measured |
|---|---|---|---|---|
| B | 0/790 | 1/790 | 0/790 | 1/790 |
| A | 0/790 | 2/790 | 1/790 | 3/790 |
| F | 0/790 | 0/790 | 1/790 | 2/790 |
| AF | 0/790 | 1/790 | 1/790 | 5/790 |
| R | 0/790 | 0/790 | 0/790 | 1/790 |

## Secondary hypotheses (one Holm family of 9 at alpha = 0.05)

A hypothesis spanning cells is an intersection-union (p = max of its components). A test that cannot be evaluated enters the family with p = 1. 'Holm: reject H0' means the claim is supported.

| test | raw (alpha 0.05, unadjusted) | p | Holm-adjusted p | Holm verdict |
|---|---|---|---|---|
| S1 | pass | 0.0001 | 0.0009 | **supported** |
| S2 | pass | 0.0001 | 0.0009 | **supported** |
| S3 | pass | 0.0001 | 0.0009 | **supported** |
| S4 | pass | 0.0001 | 0.0009 | **supported** |
| S5 | fail | 0.8256 | 1.0000 | not supported |
| S6 | fail | 0.9831 | 1.0000 | not supported |
| S7 | fail | 0.9992 | 1.0000 | not supported |
| S8 | pass | 0.0001 | 0.0009 | **supported** |
| S9 | fail | 1.0000 | 1.0000 | not supported |

**S1**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S1 A<B hybrid ch_seg2 RTT 20 | 20/20 | 43.8 | 247.1 | -203.3 | -203.5 | < -202.6 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| S1 A<B hybrid ch_seg2 RTT 100 | 20/20 | 210.2 | 407.7 | -197.5 | -198.0 | < -195.9 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**S2**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S2 A<F hybrid ch_seg2 RTT 100 | 20/20 | 210.2 | 315.5 | -105.3 | -105.8 | < -103.8 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**S3**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S3 AF==A hybrid ch_seg2 RTT 20 (+-15.0 ms) | 20/20 | 43.7 | 43.8 | -0.1 | 0.1 | [-0.5, 0.6] (90 %) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| S3 AF==A hybrid ch_seg2 RTT 100 (+-25.0 ms) | 20/20 | 209.6 | 210.2 | -0.6 | -0.4 | [-2.2, 1.4] (90 %) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**S4**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S4 AF==F classical ch_seg1 RTT 20 (+-15.0 ms) | 20/20 | 49.9 | 49.9 | -0.0 | -0.0 | [-0.4, 0.2] (90 %) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| S4 AF==F classical ch_seg1 RTT 100 (+-25.0 ms) | 20/20 | 213.7 | 214.9 | -1.2 | -0.2 | [-2.7, 1.9] (90 %) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| S4 AF==F hybrid srv_tail RTT 20 (+-15.0 ms) | 20/20 | 69.6 | 70.5 | -0.9 | -0.6 | [-1.1, -0.3] (90 %) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |
| S4 AF==F hybrid srv_tail RTT 100 (+-25.0 ms) | 20/20 | 314.6 | 313.3 | 1.3 | 1.1 | [-0.2, 3.3] (90 %) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**S5**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S5 AF<A N mean excess (P4 statistic) | 3153/3154 | 78.1 | 64.9 | 13.2 | - | < 36.5 (95 % upper) | 0.8256 | **FAIL** | DEVIATION: successful trials only (failed/measured AF 7/3160, A 6/3160); sensitivity with failures at timeout: diff 19.4 ms, upper 62.4, fail |

**S6**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S6 AF<F N mean excess (P4 statistic) | 3153/3157 | 78.1 | 51.2 | 26.9 | - | < 48.9 (95 % upper) | 0.9831 | **FAIL** | DEVIATION: successful trials only (failed/measured AF 7/3160, F 3/3160); sensitivity with failures at timeout: diff 52.0 ms, upper 90.8, fail |

**S7**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S7 AF non-inferior to R, N mean excess, margin +5 ms | 3153/3159 | 78.1 | 39.0 | 39.1 | - | < 60.2 (95 % upper) | 0.9992 | **FAIL** | DEVIATION: successful trials only (failed/measured AF 7/3160, R 1/3160); sensitivity with failures at timeout: diff 76.7 ms, upper 113.0, fail |

**S8**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S8 A<D hybrid ch_seg2 RTT 100 | 20/20 | 210.2 | 455.9 | -245.7 | -246.0 | < -244.2 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**S9**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S9 GA<G N tail-only, RTT 20+100 pooled (mean of per-RTT median differences) | 7/12 | 298.1 | 452.6 | 97.0 | 1.9 | < 97.8 (95 % upper) | 1.0000 | **FAIL** |  |

## Failure criteria (pre-registered text, then the verdict)

- **F1** The combination claim fails if P2 fails: "ack_hold and tlp_floor_cs are not complementary on <cell>".  
  Verdict: does not apply. P2 passed.
- **F2** AF fails as a contribution if P1 fails, or AF's forced hybrid ch_seg2 median excess at RTT 20 exceeds 0.5 x B's, or any safety criterion Q1-Q4 fails for AF.  
  Verdict: **APPLIES**. AF fails Q3 (every AF Q3 violation has ch_head_lost = 1 or server_partial_acks_seen = 0: there was no partial-ClientHello ACK to withhold, see the note under Q3; the pre-registered rule is applied as written).
- **F3** The population claim fails if P4 fails: report the per-event effect (P3) only, and say the population effect is not distinguishable from zero at these loss rates.  
  Verdict: **APPLIES**. Report the per-event effect (P3) only; the population effect is not distinguishable from zero at these loss rates.
- **F4** Interference: if S3's TOST fails with AF > A, the floor interferes with the hold; report it.  
  Verdict: does not apply. S3's TOST passed.
- **F5** If S7 fails, the prior-art rto_low is better on the population metric; say so in the write-up.  
  Verdict: **APPLIES**. The prior-art rto_low is better on the population metric (S7 not supported).
- **F6** A run whose Q5/Q6 checks fail is a harness failure, not a result: no hypothesis is evaluated on it.  
  Verdict: does not apply. every present file passes Q5/Q6.

## M: forced-drop cells, median excess (ms) by arm

Excess = handshake minus the median of the same RTT x kex x arm `none` cell. classical ch_seg2 has no second segment (drop_done = 0): a no-op safety cell.

n per cell: 20-20

| cell | RTT | B | A | F | Fc | AF | R | D | G | GA | GF | GAF | GR | GFc | GD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| classical ch_seg1 | 20 | 227.0 | 228.1 | 49.9 | 50.1 | 49.9 | 49.9 | 227.4 | 28.7 | 29.0 | 29.1 | 29.1 | 28.8 | 28.9 | 28.9 |
| classical ch_seg1 | 100 | 307.0 | 307.4 | 214.9 | 215.5 | 213.7 | 215.3 | 308.3 | 130.0 | 129.9 | 130.1 | 129.9 | 129.8 | 129.8 | 130.2 |
| classical ch_seg2 | 20 | -0.2 | -0.1 | -0.1 | -0.0 | -0.1 | -0.1 | -0.0 | -0.2 | -0.1 | -0.1 | -0.2 | -0.1 | -0.1 | -0.1 |
| classical ch_seg2 | 100 | 0.0 | 0.1 | 0.2 | 0.1 | 0.2 | 0.2 | 0.2 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 |
| classical srv_tail | 20 | 246.6 | 245.4 | 69.7 | 245.7 | 69.8 | 69.8 | 245.6 | 246.8 | 246.6 | 69.9 | 69.9 | 69.8 | 245.4 | 245.0 |
| classical srv_tail | 100 | 406.2 | 406.6 | 314.5 | 408.8 | 313.5 | 313.6 | 408.5 | 407.8 | 407.7 | 313.5 | 315.3 | 314.0 | 407.4 | 407.8 |
| hybrid ch_seg1 | 20 | 29.0 | 29.1 | 28.9 | 28.8 | 29.0 | 29.0 | 28.8 | 28.9 | 28.7 | 29.0 | 29.0 | 29.2 | 28.8 | 29.0 |
| hybrid ch_seg1 | 100 | 129.8 | 129.7 | 130.1 | 130.2 | 130.3 | 129.7 | 130.0 | 129.7 | 129.9 | 129.9 | 129.8 | 129.8 | 130.0 | 130.0 |
| hybrid ch_seg2 | 20 | 247.1 | 43.8 | 70.2 | 70.1 | 43.7 | 70.2 | 43.8 | 28.7 | 28.7 | 29.0 | 29.2 | 28.7 | 28.8 | 29.0 |
| hybrid ch_seg2 | 100 | 407.7 | 210.2 | 315.5 | 314.9 | 209.6 | 316.3 | 455.9 | 129.9 | 129.8 | 129.7 | 129.8 | 129.8 | 129.6 | 129.9 |
| hybrid srv_tail | 20 | 245.7 | 243.6 | 70.5 | 245.9 | 69.6 | 69.8 | 245.8 | 246.6 | 245.0 | 69.8 | 69.9 | 70.4 | 245.9 | 245.6 |
| hybrid srv_tail | 100 | 406.3 | 406.6 | 313.3 | 407.7 | 314.6 | 313.6 | 406.8 | 405.3 | 406.9 | 314.7 | 314.2 | 313.1 | 405.6 | 407.9 |

**p90 excess (ms)**

| cell | RTT | B | A | F | Fc | AF | R | D | G | GA | GF | GAF | GR | GFc | GD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| classical ch_seg1 | 20 | 229.0 | 230.3 | 50.7 | 50.7 | 50.9 | 51.0 | 230.6 | 29.6 | 29.8 | 29.7 | 29.6 | 29.4 | 29.6 | 30.1 |
| classical ch_seg1 | 100 | 311.7 | 311.2 | 218.6 | 218.2 | 217.8 | 218.0 | 311.6 | 130.9 | 131.2 | 131.0 | 130.5 | 130.7 | 131.0 | 131.0 |
| classical ch_seg2 | 20 | -0.0 | 0.2 | 0.1 | 0.3 | 0.1 | 0.1 | 0.2 | -0.1 | 0.2 | 0.2 | 0.2 | 0.0 | 0.1 | 0.3 |
| classical ch_seg2 | 100 | 0.3 | 0.4 | 0.5 | 0.3 | 0.3 | 0.4 | 0.5 | 0.3 | 0.4 | 0.3 | 0.3 | 0.2 | 0.3 | 0.3 |
| classical srv_tail | 20 | 248.7 | 248.0 | 70.6 | 248.9 | 71.2 | 70.8 | 248.8 | 249.1 | 249.3 | 71.0 | 71.1 | 70.5 | 247.8 | 248.8 |
| classical srv_tail | 100 | 410.2 | 409.4 | 317.6 | 409.8 | 317.1 | 317.0 | 409.9 | 410.5 | 409.8 | 317.0 | 317.6 | 318.2 | 410.2 | 409.5 |
| hybrid ch_seg1 | 20 | 29.5 | 29.5 | 29.7 | 29.3 | 29.5 | 29.3 | 29.7 | 29.7 | 29.9 | 29.7 | 29.7 | 30.0 | 29.9 | 29.6 |
| hybrid ch_seg1 | 100 | 130.5 | 130.6 | 130.9 | 130.7 | 130.8 | 130.6 | 131.1 | 131.1 | 130.9 | 130.5 | 130.3 | 131.0 | 131.5 | 130.8 |
| hybrid ch_seg2 | 20 | 249.1 | 45.0 | 71.4 | 71.2 | 44.9 | 71.4 | 44.9 | 29.3 | 29.2 | 29.4 | 29.9 | 29.5 | 29.6 | 29.7 |
| hybrid ch_seg2 | 100 | 411.1 | 212.3 | 318.3 | 318.5 | 212.2 | 318.7 | 457.8 | 130.7 | 130.4 | 130.9 | 130.7 | 131.1 | 130.8 | 131.4 |
| hybrid srv_tail | 20 | 247.7 | 246.2 | 71.3 | 248.8 | 70.4 | 70.9 | 249.1 | 248.3 | 248.8 | 70.6 | 70.6 | 71.3 | 248.3 | 248.0 |
| hybrid srv_tail | 100 | 410.0 | 410.4 | 316.5 | 410.1 | 317.7 | 316.5 | 409.6 | 409.7 | 409.2 | 317.0 | 316.6 | 317.1 | 408.6 | 410.4 |

**Recovery mode (heuristic labels, never counters): most common label (count)**

| cell | RTT | B | A | F | Fc | AF | R | D | G | GA | GF | GAF | GR | GFc | GD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| classical ch_seg1 | 20 | rto (20) | rto (20) | tlp (20) | tlp (20) | tlp (20) | rto (20) | rto (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) |
| classical ch_seg1 | 100 | rto (20) | rto (20) | tlp (20) | tlp (20) | tlp (20) | tlp (20) | rto (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) |
| classical srv_tail | 20 | rto (20) | rto (20) | tlp (20) | rto (20) | tlp (20) | rto (20) | rto (20) | rto (20) | rto (20) | tlp (20) | tlp (20) | rto (20) | rto (20) | rto (20) |
| classical srv_tail | 100 | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) |
| hybrid ch_seg1 | 20 | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) |
| hybrid ch_seg1 | 100 | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) | fast (20) |
| hybrid ch_seg2 | 20 | rto (20) | tlp (20) | tlp (20) | tlp (20) | tlp (20) | rto (20) | tlp (20) | - (20) | - (20) | - (20) | - (20) | - (20) | - (20) | - (20) |
| hybrid ch_seg2 | 100 | rto (20) | tlp (20) | rto (20) | rto (20) | tlp (20) | rto (20) | rto (20) | - (20) | - (20) | - (20) | - (20) | - (20) | - (20) | - (20) |
| hybrid srv_tail | 20 | rto (20) | rto (20) | tlp (20) | rto (20) | tlp (20) | rto (20) | rto (20) | rto (20) | rto (20) | tlp (20) | tlp (20) | rto (20) | rto (20) | rto (20) |
| hybrid srv_tail | 100 | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) | rto (20) |

### Exploratory: guard factorial in M (median excess difference, guard arm minus partner, ms)

| cell | RTT | G-B | GA-A | GF-F | GAF-AF | GR-R | GFc-Fc | GD-D |
|---|---|---|---|---|---|---|---|---|
| classical ch_seg1 | 20 | -198.2 | -199.2 | -20.8 | -20.8 | -21.1 | -21.1 | -198.5 |
| classical ch_seg1 | 100 | -177.0 | -177.5 | -84.8 | -83.8 | -85.5 | -85.7 | -178.1 |
| classical ch_seg2 | 20 | 0.0 | 0.0 | 0.0 | -0.0 | 0.0 | -0.1 | -0.1 |
| classical ch_seg2 | 100 | 0.1 | 0.0 | -0.1 | -0.1 | -0.1 | -0.0 | -0.2 |
| classical srv_tail | 20 | 0.2 | 1.3 | 0.2 | 0.1 | -0.0 | -0.3 | -0.6 |
| classical srv_tail | 100 | 1.5 | 1.1 | -0.9 | 1.7 | 0.4 | -1.4 | -0.7 |
| hybrid ch_seg1 | 20 | -0.1 | -0.4 | 0.1 | -0.0 | 0.2 | 0.0 | 0.2 |
| hybrid ch_seg1 | 100 | -0.1 | 0.2 | -0.2 | -0.5 | 0.1 | -0.2 | 0.0 |
| hybrid ch_seg2 | 20 | -218.3 | -15.1 | -41.2 | -14.5 | -41.4 | -41.3 | -14.9 |
| hybrid ch_seg2 | 100 | -277.8 | -80.4 | -185.8 | -79.8 | -186.5 | -185.3 | -326.0 |
| hybrid srv_tail | 20 | 1.0 | 1.4 | -0.7 | 0.3 | 0.6 | -0.0 | -0.2 |
| hybrid srv_tail | 100 | -1.0 | 0.3 | 1.4 | -0.4 | -0.5 | -2.1 | 1.1 |

## N: natural loss (GE burst-2), descriptive metrics

Excess = handshake minus the clean run's median for the same RTT x arm. Timer band: 2*RTT + 150 < excess < 900 ms; sensitivity (the pre-registration does not name the threshold, so both are varied, one at a time): lower cut -50 / +50 ms, upper cut 850 / 950 ms; 95 % Clopper-Pearson interval. Tail-only: ch_tail_lost = 1, ch_lost_count = 1, sf_lost_count = 0, syn_phase_loss = 0. Server-tail-only: sf_tail_lost = 1, sf_lost_count = 1, ch_lost_count = 0. The **mean** column is the P4 statistic (a mean by design).

| RTT | loss % | arm | n | median | p90 | p95 | p99 | mean (P4 stat) | band % [95 % CI] | band % lower -50 / +50 | band % upper 850 / 950 | tail-only n (pi) | tail-only median | srv-tail-only n | srv-tail-only median |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | 2 | B | 790 | 0.0 | 0.4 | 28.7 | 300.2 | 16.78 | 2.41 [1.45, 3.73] | 2.41 / 2.41 | 2.41 / 2.53 | 5 (0.6 %) | 478.7 | 5 | 245.1 |
| 20 | 2 | A | 790 | 0.0 | 0.4 | 29.0 | 738.9 | 35.26 | 2.53 [1.55, 3.88] | 2.53 / 1.90 | 2.53 / 2.66 | 4 (0.5 %) | 44.2 | 6 | 246.6 |
| 20 | 2 | F | 790 | 0.0 | 0.4 | 29.1 | 290.4 | 18.00 | 1.77 [0.97, 2.96] | 1.77 / 1.77 | 1.77 / 1.77 | 7 (0.9 %) | 71.3 | 5 | 71.1 |
| 20 | 2 | AF | 790 | 0.0 | 0.7 | 49.7 | 740.7 | 29.08 | 2.28 [1.36, 3.58] | 2.28 / 2.28 | 2.28 / 2.28 | 5 (0.6 %) | 43.5 | 9 | 70.0 |
| 20 | 2 | R | 790 | 0.0 | 1.9 | 29.7 | 132.9 | 7.70 | 0.76 [0.28, 1.65] | 0.76 / 0.63 | 0.76 / 0.76 | 6 (0.8 %) | 197.3 | 6 | 70.4 |
| 20 | 2 | G | 790 | 0.0 | 0.4 | 24.2 | 291.4 | 11.73 | 1.65 [0.88, 2.80] | 1.65 / 1.52 | 1.65 / 1.77 | 2 (0.3 %) | 294.2 | 6 | 247.3 |
| 20 | 2 | GA | 789 | -0.0 | 0.4 | 29.7 | 741.9 | 34.15 | 2.66 [1.65, 4.04] | 2.66 / 2.03 | 2.66 / 2.92 | 2 (0.3 %) | 298.8 | 7 | 920.6 |
| 20 | 5 | B | 789 | 0.1 | 29.7 | 262.8 | 1008.0 | 56.27 | 5.70 [4.19, 7.56] | 5.70 / 5.70 | 5.70 / 6.21 | 8 (1.0 %) | 470.3 | 15 | 246.9 |
| 20 | 5 | A | 788 | 0.1 | 50.5 | 282.9 | 857.5 | 61.31 | 6.98 [5.30, 8.99] | 6.98 / 6.47 | 6.98 / 6.98 | 11 (1.4 %) | 43.9 | 10 | 246.8 |
| 20 | 5 | F | 790 | 0.1 | 30.2 | 84.6 | 744.9 | 33.40 | 3.92 [2.68, 5.52] | 3.92 / 3.92 | 3.92 / 3.92 | 23 (2.9 %) | 71.8 | 11 | 71.1 |
| 20 | 5 | AF | 789 | 0.0 | 52.6 | 275.0 | 1741.3 | 107.91 | 3.55 [2.37, 5.09] | 3.55 / 3.55 | 3.55 / 3.55 | 9 (1.1 %) | 44.3 | 14 | 70.1 |
| 20 | 5 | R | 790 | 0.1 | 48.9 | 84.2 | 272.4 | 35.89 | 1.52 [0.79, 2.64] | 1.90 / 1.27 | 1.52 / 1.52 | 16 (2.0 %) | 71.1 | 12 | 69.9 |
| 20 | 5 | G | 788 | 0.1 | 29.6 | 246.4 | 480.8 | 65.98 | 5.46 [3.98, 7.28] | 5.46 / 5.20 | 5.46 / 5.58 | 5 (0.6 %) | 291.5 | 15 | 247.1 |
| 20 | 5 | GA | 787 | 0.0 | 30.1 | 248.7 | 585.0 | 45.39 | 6.61 [4.97, 8.57] | 6.61 / 5.46 | 6.61 / 6.73 | 4 (0.5 %) | 297.1 | 15 | 248.3 |
| 100 | 2 | B | 790 | 0.0 | 0.5 | 129.5 | 823.4 | 50.34 | 2.66 [1.65, 4.03] | 2.91 / 2.66 | 2.66 / 2.66 | 9 (1.1 %) | 414.5 | 6 | 409.5 |
| 100 | 2 | A | 789 | -0.0 | 0.5 | 229.2 | 1229.3 | 43.79 | 2.28 [1.36, 3.58] | 2.92 / 2.28 | 2.28 / 2.28 | 3 (0.4 %) | 208.0 | 8 | 406.5 |
| 100 | 2 | F | 789 | 0.1 | 0.5 | 129.0 | 618.1 | 28.66 | 1.39 [0.70, 2.48] | 2.28 / 1.39 | 1.39 / 1.39 | 5 (0.6 %) | 318.6 | 3 | 313.4 |
| 100 | 2 | AF | 789 | 0.0 | 0.7 | 133.0 | 616.9 | 28.96 | 1.52 [0.79, 2.64] | 2.66 / 1.52 | 1.52 / 1.65 | 6 (0.8 %) | 208.5 | 10 | 315.2 |
| 100 | 2 | R | 790 | 0.0 | 1.8 | 229.8 | 616.8 | 29.77 | 1.90 [1.07, 3.11] | 4.18 / 1.90 | 1.90 / 1.90 | 5 (0.6 %) | 317.4 | 8 | 316.0 |
| 100 | 2 | G | 790 | 0.0 | 0.5 | 129.3 | 708.9 | 37.40 | 2.28 [1.36, 3.58] | 2.28 / 2.28 | 2.28 / 2.28 | 3 (0.4 %) | 612.4 | 8 | 559.8 |
| 100 | 2 | GA | 790 | -0.0 | 0.5 | 129.4 | 618.7 | 48.67 | 1.27 [0.61, 2.32] | 1.65 / 1.27 | 1.27 / 1.27 | 0 (0.0 %) | - | 6 | 1632.6 |
| 100 | 5 | B | 789 | 0.1 | 131.1 | 411.8 | 1352.8 | 87.31 | 6.59 [4.96, 8.55] | 7.10 / 6.59 | 6.59 / 6.59 | 16 (2.0 %) | 709.3 | 15 | 408.3 |
| 100 | 5 | A | 787 | 0.0 | 229.0 | 411.9 | 2462.6 | 119.43 | 5.46 [3.98, 7.29] | 7.12 / 5.46 | 5.46 / 5.46 | 7 (0.9 %) | 208.2 | 13 | 408.3 |
| 100 | 5 | F | 788 | 0.1 | 311.7 | 614.8 | 1392.1 | 124.93 | 5.20 [3.76, 6.99] | 8.50 / 5.20 | 5.20 / 5.20 | 22 (2.8 %) | 319.7 | 16 | 515.2 |
| 100 | 5 | AF | 785 | 0.1 | 311.4 | 613.2 | 2465.8 | 146.96 | 4.84 [3.45, 6.58] | 7.90 / 4.71 | 4.84 / 5.10 | 12 (1.5 %) | 209.9 | 28 | 315.3 |
| 100 | 5 | R | 789 | 0.1 | 250.2 | 516.1 | 1237.4 | 82.86 | 5.20 [3.75, 6.98] | 8.62 / 5.20 | 5.20 / 5.20 | 15 (1.9 %) | 616.9 | 13 | 319.5 |
| 100 | 5 | G | 789 | 0.1 | 130.6 | 527.9 | 2453.7 | 126.54 | 5.45 [3.97, 7.27] | 5.45 / 5.45 | 5.45 / 5.45 | 2 (0.3 %) | 2463.0 | 23 | 707.8 |
| 100 | 5 | GA | 786 | 0.1 | 231.2 | 610.2 | 2546.2 | 134.11 | 5.60 [4.10, 7.44] | 7.00 / 5.47 | 5.60 / 5.60 | 1 (0.1 %) | 803.8 | 21 | 708.8 |

Single-segment-hello analogue: absent (N is hybrid only).

### Exploratory

- GAF vs AF in N: GAF is not in N's arm list (sweep-overnight-N.yaml), so there is nothing to compare.

**Per-wave drift: median excess (ms) per arm per wave, both losses pooled** (complete waves only, as analysed)

| RTT | arm | wave 0 | wave 1 | wave 2 | wave 3 | wave 4 | wave 5 | wave 6 | wave 7 |
|---|---|---|---|---|---|---|---|---|---|
| 20 | B | -0.0 | 0.1 | 0.0 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 |
| 20 | A | 0.0 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 | 0.0 | 0.1 |
| 20 | F | -0.1 | 0.0 | 0.0 | 0.1 | -0.0 | 0.0 | 0.0 | 0.0 |
| 20 | AF | -0.0 | 0.0 | 0.1 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 20 | R | 0.0 | 0.0 | 0.1 | 0.0 | 0.1 | 0.0 | 0.1 | 0.0 |
| 20 | G | -0.0 | 0.1 | 0.0 | 0.0 | 0.1 | 0.0 | 0.0 | 0.0 |
| 20 | GA | -0.1 | 0.0 | 0.0 | 0.0 | 0.0 | 0.1 | 0.1 | 0.0 |
| 100 | B | -0.0 | 0.0 | 0.0 | 0.1 | 0.0 | 0.1 | 0.1 | 0.1 |
| 100 | A | -0.1 | 0.0 | 0.0 | -0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| 100 | F | 0.0 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 | 0.1 |
| 100 | AF | -0.0 | 0.1 | 0.0 | 0.1 | 0.0 | 0.1 | 0.0 | 0.1 |
| 100 | R | 0.0 | 0.1 | 0.0 | 0.1 | 0.1 | 0.0 | 0.0 | 0.1 |
| 100 | G | -0.0 | 0.1 | 0.1 | 0.0 | 0.1 | 0.1 | 0.1 | 0.1 |
| 100 | GA | -0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |

**Double-loss / co-loss trials (ch_lost_count >= 2, or CH and server flight both lost), reported as two clusters split at the timer-band lower cut 2*RTT + 150 ms (never pooled into one median)**

| RTT | arm | n | fast n | fast median | slow n | slow median |
|---|---|---|---|---|---|---|
| 20 | B | 21 | 1 | 64.7 | 20 | 497.5 |
| 20 | A | 23 | 8 | 64.6 | 15 | 742.4 |
| 20 | F | 21 | 5 | 64.3 | 16 | 275.3 |
| 20 | AF | 40 | 8 | 69.8 | 32 | 740.9 |
| 20 | R | 25 | 16 | 108.6 | 9 | 255.7 |
| 20 | G | 18 | 11 | 49.3 | 7 | 293.9 |
| 20 | GA | 24 | 10 | 62.4 | 14 | 294.0 |
| 100 | B | 20 | 5 | 308.6 | 15 | 617.6 |
| 100 | A | 25 | 7 | 310.0 | 18 | 1275.7 |
| 100 | F | 24 | 6 | 311.4 | 18 | 671.7 |
| 100 | AF | 25 | 6 | 309.9 | 19 | 1250.7 |
| 100 | R | 27 | 5 | 311.4 | 22 | 612.6 |
| 100 | G | 17 | 9 | 231.7 | 8 | 618.4 |
| 100 | GA | 25 | 11 | 230.8 | 14 | 536.6 |

**Model-based decomposition Delta = pi_tail x Delta_tail (AF vs B; means, both losses pooled)**

| RTT | pi_tail (%) | Delta_tail (ms) | model Delta (ms) | direct mean diff (ms) |
|---|---|---|---|---|
| 20 | 0.97 | -793.2 | -7.68 | 31.96 |
| 100 | 0.96 | -655.7 | -6.30 | 19.00 |


_JSON with every number: `docs/swarm/overnight/analysis-final.json`_
