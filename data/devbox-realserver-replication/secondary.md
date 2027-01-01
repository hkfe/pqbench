# Replication of devbox test 1: frozen secondary analysis output

Rows 10000, valid 10000.

## S1. Drop case: p90 and p99 of time to ServerHello (95 % bootstrap intervals)

| quantile | base | ack_hold2 | ack_hold2 - base |
|---|---|---|---|
| p50 | 478.9 [478.4, 479.3] | 276.7 [276.2, 277.1] | -202.1 [-202.7, -201.5] |
| p90 | 489.5 [488.8, 490.1] | 289.7 [288.8, 290.6] | -199.8 [-200.9, -198.6] |
| p99 | 503.2 [501.0, 506.2] | 303.6 [301.7, 307.8] | -199.6 [-202.6, -194.3] |

Maximum (incl. failures ranked +inf): base 684.2, ack_hold2 487.9 ms.

## S2. Drop case: tail retransmit delay after the head

Excess = tail delay - 2 x the trial's own RTT. "Near 2 RTT" = excess < 100 ms (nearer 2 RTT than 2 RTT + 200 ms).

| arm | n | tail delay p1 / p10 / p50 / p90 / p99 (ms) | excess p1 / p10 / p50 / p90 / p99 (ms) | near 2 RTT (Wilson 95 %) |
|---|---|---|---|---|
| base | 2500 | 375.0 / 380.8 / 388.6 / 397.5 / 406.9 | 196.3 / 203.9 / 212.5 / 220.4 / 228.2 | 1/2500 = 0.0% [0.0%, 0.2%] |
| ack_hold2 | 2500 | 170.3 / 177.1 / 186.8 / 198.3 / 209.4 | 3.5 / 5.5 / 10.3 / 16.2 / 20.0 | 2500/2500 = 100.0% [99.8%, 100.0%] |

Histogram of the excess (20 ms bins; the end bins include everything beyond them):

| excess bin (ms) | base | ack_hold2 |
|---|---|---|
| [-40, -20) | 0 | 4 |
| [0, 20) | 1 | 2472 |
| [20, 40) | 0 | 24 |
| [100, 120) | 4 | 0 |
| [180, 200) | 80 | 0 |
| [200, 220) | 2123 | 0 |
| [220, 240) | 288 | 0 |
| [240, 260) | 3 | 0 |
| [320, 340) | 1 | 0 |

## S3. Stability across blocks and time of day

- per-block median, base D: 250 blocks; min 470.1, p10 474.1, median 479.2, p90 484.0, max 491.8 ms
- per-block median, base C: 250 blocks; min 90.3, p10 92.2, median 93.8, p90 95.6, max 98.0 ms
- per-block median, ack_hold2 D: 250 blocks; min 265.0, p10 271.4, median 276.6, p90 282.5, max 291.2 ms
- per-block median, ack_hold2 C: 250 blocks; min 89.4, p10 92.1, median 93.8, p90 95.9, max 99.8 ms
- per-block-pair drop saving (median base D block 2p - median ack_hold2 D block 2p+1): 250 pairs; min 190.8, p10 195.4, median 202.1, p90 208.1, max 215.8 ms; pairs with a positive saving 250/250
- Spearman correlation of the pair saving with the pair's start time: 0.238
- per-block-pair control difference (ack_hold2 - base): median 0.06, p10 -2.20, p90 2.84 ms

Per UTC hour (by the client's connection start; 95 % bootstrap intervals):

| UTC hour | n (bD/aD/bC/aC) | median RTT | base D | ack_hold2 D | ack_hold2 - base, D | base C | ack_hold2 C | ack_hold2 - base, C |
|---|---|---|---|---|---|---|---|---|
| 2027-01-01 14 | 488/480/488/480 | 87.9 | 476.9 | 277.0 | -200.0 [-201.1, -198.1] | 93.0 | 93.2 | 0.11 [-0.52, 0.63] |
| 2027-01-01 15 | 846/850/843/850 | 88.3 | 480.2 | 278.7 | -201.5 [-202.5, -200.7] | 94.0 | 94.2 | 0.20 [-0.18, 0.62] |
| 2027-01-01 16 | 846/848/849/848 | 87.2 | 477.9 | 274.5 | -203.4 [-204.3, -202.6] | 93.6 | 93.8 | 0.14 [-0.22, 0.54] |
| 2027-01-01 17 | 320/322/320/322 | 87.7 | 480.4 | 276.9 | -203.5 [-205.0, -202.1] | 93.8 | 93.6 | -0.13 [-0.55, 0.39] |

## S4. Controls: withholding and early partial ACKs

- ack_hold2 controls withheld (server `acks_withheld` >= 1): 1790/2500 = 71.6% [Wilson 95 % 69.8%, 73.3%]
- base controls with a partial ACK at the client: 1747/2500 = 69.9% [Wilson 95 % 68.1%, 71.6%]
- control median, ack_hold2 withheld 94.4 (n 1790) vs not withheld 93.0 (n 710); base with a partial ACK 94.0 (n 1747) vs without 93.2 (n 753) ms
- control p90 / p99: base 99.0 / 103.2, ack_hold2 99.5 / 104.4 ms

## S5. Data quality per UTC hour

| UTC hour | rows | valid | joined | other statuses |
|---|---|---|---|---|
| 2027-01-01 14 | 1936 | 1936 | 1936 | - |
| 2027-01-01 15 | 3389 | 3389 | 3389 | - |
| 2027-01-01 16 | 3391 | 3391 | 3391 | - |
| 2027-01-01 17 | 1284 | 1284 | 1284 | - |

## S6. Comparison with the n = 200 run (same estimators)

| quantity | n = 200 run | replication | replication - n = 200 |
|---|---|---|---|
| median base D | 480.53 | 478.87 | -1.66 |
| median ack_hold2 D | 276.28 | 276.74 | 0.46 |
| median base C | 93.74 | 93.67 | -0.07 |
| median ack_hold2 C | 94.16 | 93.78 | -0.38 |
| H1 difference (ack_hold2 - base, D) | -204.25 | -202.13 | 2.12 |
| base penalty (D - C) | 386.79 | 385.20 | -1.59 |
| ack_hold2 penalty (D - C) | 182.12 | 182.96 | 0.84 |
| median RTT | 88.39 | 87.78 | -0.61 |
| H2 excess (penalty - 2 RTT) | 5.35 | 7.41 | 2.06 |
| H3 difference (ack_hold2 - base, C) | 0.42 | 0.11 | -0.31 |
| p90 base D | 487.61 | 489.50 | 1.89 |
| p90 ack_hold2 D | 287.35 | 289.68 | 2.33 |
| p99 base D | 496.45 | 503.19 | 6.74 |
| p99 ack_hold2 D | 299.63 | 303.63 | 4.00 |
