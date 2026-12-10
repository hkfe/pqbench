# Overnight combined-interventions sweep: pre-registered analysis

Implements docs/swarm/PREREG-OVERNIGHT.md as frozen. Lima/vz VM data: never pooled with data/*.db. Bootstrap B = 10000, seed 20261209.

Arm codes: B = base, A = ack_hold, F = tlp_floor_cs, Fc = tlp_floor_c, AF = ack_hold_tlp_floor_cs, R = rto_low, D = delack_srv, G = tail_guard, GA = tail_guard_ack_hold, GF = tail_guard_tlp_floor_cs, GAF = tail_guard_ack_hold_tlp_floor_cs, GR = tail_guard_rto_low, GFc = tail_guard_tlp_floor_c, GD = tail_guard_delack_srv.

## Inputs

| file | path | run | status | git | plan seed | trials | complete waves | measured trials in partial waves (excluded) |
|---|---|---|---|---|---|---|---|---|
| M | `/Users/helios/.claude/jobs/c7f094be/tmp/ov/overnight-M.db` | 1 (latest) | finished | 9e94c42ca3 | 704219089 | 4928 (4480 measured) | 2/2 [0, 1] | 0 |
| clean | `/Users/helios/.claude/jobs/c7f094be/tmp/ov/overnight-clean.db` | 1 (latest) | finished | 9e94c42ca3 | 217741 | 2940 (2800 measured) | 2/2 [0, 1] | 0 |
| N | MISSING | - | - | - | - | - | - | - |

- **N missing**: every test that needs it is reported as not evaluable.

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

> Note (not pre-registered, does not change the verdict above): when the FIRST ClientHello segment is lost (ch_head_lost = 1, e.g. every forced ch_seg1 trial), or both segments reach the server before it ACKs (server_partial_acks_seen = 0), the server never ACKs a partial ClientHello, so there is no ACK to withhold and withheld = 0 is the expected mechanism. Violations remaining after excluding those trials: M: hybrid A/AF/GA/GAF: withheld = 1: 0, clean: hybrid A/AF/GA/GAF: withheld = 1: 0. The pre-registered rule is applied as written; the coordinator should read F2's Q3 clause with this in mind.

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

## Primary hypotheses (fixed-sequence gatekeeping, one-sided alpha = 0.05 each)

Order P1 -> P2 -> P3 -> P4; the sequence stops at the first test that does not pass. Tests after the stop are **not reached**: their estimates are shown as exploratory only. M/N medians are of excess (ms); P4 is the pre-registered stratified-bootstrap **MEAN** excess (not a median).

| test | raw result | gatekept verdict |
|---|---|---|
| P1 | pass | **PASS** |
| P2 | pass | **PASS** |
| P3 | not evaluable | **NOT EVALUABLE** |
| P4 | not evaluable | not reached (exploratory: not evaluable) |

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
| P3 AF<B N tail-only RTT 20 (GE 2+5 % pooled) | 0/0 | - | - | - | - | < - (95 % upper) | 1.0000 | **NOT EVALUABLE** | N file missing |
| P3 AF<B N tail-only RTT 100 (GE 2+5 % pooled) | 0/0 | - | - | - | - | < - (95 % upper) | 1.0000 | **NOT EVALUABLE** | N file missing |

**P4**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| P4 AF<B N mean excess, all measured trials (stratified RTT x loss x wave) | 0/0 | - | - | - | - | < - (95 % upper) | 1.0000 | **NOT EVALUABLE** | N file missing |

## Secondary hypotheses (one Holm family of 9 at alpha = 0.05)

A hypothesis spanning cells is an intersection-union (p = max of its components). A test that cannot be evaluated enters the family with p = 1. 'Holm: reject H0' means the claim is supported.

| test | raw (alpha 0.05, unadjusted) | p | Holm-adjusted p | Holm verdict |
|---|---|---|---|---|
| S1 | pass | 0.0001 | 0.0009 | **supported** |
| S2 | pass | 0.0001 | 0.0009 | **supported** |
| S3 | pass | 0.0001 | 0.0009 | **supported** |
| S4 | pass | 0.0001 | 0.0009 | **supported** |
| S5 | not evaluable | 1.0000 | 1.0000 | not evaluable |
| S6 | not evaluable | 1.0000 | 1.0000 | not evaluable |
| S7 | not evaluable | 1.0000 | 1.0000 | not evaluable |
| S8 | pass | 0.0001 | 0.0009 | **supported** |
| S9 | not evaluable | 1.0000 | 1.0000 | not evaluable |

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
| S5 AF<A N mean excess (P4 statistic) | 0/0 | - | - | - | - | < - (95 % upper) | 1.0000 | **NOT EVALUABLE** | N file missing |

**S6**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S6 AF<F N mean excess (P4 statistic) | 0/0 | - | - | - | - | < - (95 % upper) | 1.0000 | **NOT EVALUABLE** | N file missing |

**S7**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S7 AF non-inferior to R, N mean excess, margin +5 ms | 0/0 | - | - | - | - | < - (95 % upper) | 1.0000 | **NOT EVALUABLE** | N file missing |

**S8**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S8 A<D hybrid ch_seg2 RTT 100 | 20/20 | 210.2 | 455.9 | -245.7 | -246.0 | < -244.2 (95 % upper) | 0.0001 | pass | baseline SE 0.1 ms (not in CI) |

**S9**

| component | n (x/y) | x (ms) | y (ms) | diff (ms) | HL shift | bootstrap bound | p (boot) | verdict | note |
|---|---|---|---|---|---|---|---|---|---|
| S9 GA<G N tail-only, RTT 20+100 pooled (mean of per-RTT median differences) | 0/0 | - | - | - | - | < - (95 % upper) | 1.0000 | **NOT EVALUABLE** | N file missing |

## Failure criteria (pre-registered text, then the verdict)

- **F1** The combination claim fails if P2 fails: "ack_hold and tlp_floor_cs are not complementary on <cell>".  
  Verdict: does not apply. P2 passed.
- **F2** AF fails as a contribution if P1 fails, or AF's forced hybrid ch_seg2 median excess at RTT 20 exceeds 0.5 x B's, or any safety criterion Q1-Q4 fails for AF.  
  Verdict: **APPLIES**. AF fails Q3 (every AF Q3 violation has ch_head_lost = 1 or server_partial_acks_seen = 0: there was no partial-ClientHello ACK to withhold, see the note under Q3; the pre-registered rule is applied as written).
- **F3** The population claim fails if P4 fails: report the per-event effect (P3) only, and say the population effect is not distinguishable from zero at these loss rates.  
  Verdict: undetermined. P4 verdict: not reached.
- **F4** Interference: if S3's TOST fails with AF > A, the floor interferes with the hold; report it.  
  Verdict: does not apply. S3's TOST passed.
- **F5** If S7 fails, the prior-art rto_low is better on the population metric; say so in the write-up.  
  Verdict: undetermined. S7 not evaluable.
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


_JSON with every number: `docs/swarm/overnight/analysis-M-clean.json`_
