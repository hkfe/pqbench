# Double-loss test: pre-registered analysis

## Forced file

Complete waves analysed: [0, 1, 2, 3] of 4; measured trials in them 912 (0 failed); partial-wave trials excluded: 0

Gate Q (harness): ch_all_probe: drop_done = 3 on 304/304 (100.0 %); ch_seg2: drop_done = 1 on 304/304 (100.0 %); trials with tc_gso_skipped != 0: 0 -> **PASS**

Baselines (median handshake of the `none` cell, ms): A@20=21.4, B@20=21.4, R@20=21.4, ack_hold2@20=21.5, A@100=102.1, B@100=102.1, R@100=102.1, ack_hold2@100=102.1

Manipulation check M: RTT 20: A withheld on 100 % of trials, median excess A - B = 450 ms; RTT 100: A withheld on 100 % of trials, median excess A - B = 649 ms -> **PASS**

### Descriptive, forced cells (excess ms; failures at 20 s)

| drop | RTT | arm | n | failed | median | p10 | p90 | withheld | DSACK>0 | client RTOs (median) |
|---|---|---|---|---|---|---|---|---|---|---|
| none | 20 | base | 38 | 0 | 0.0 | -0 | 0 | 0 | 0 | 0 |
| none | 20 | ack_hold | 38 | 0 | 0.0 | -0 | 0 | 38 | 0 | 0 |
| none | 20 | ack_hold2 | 38 | 0 | 0.0 | -0 | 0 | 38 | 0 | 0 |
| none | 20 | rto_low | 38 | 0 | 0.0 | -0 | 0 | 0 | 0 | 0 |
| none | 100 | base | 38 | 0 | 0.0 | -0 | 0 | 0 | 0 | 0 |
| none | 100 | ack_hold | 38 | 0 | -0.0 | -0 | 0 | 38 | 0 | 0 |
| none | 100 | ack_hold2 | 38 | 0 | 0.0 | -0 | 0 | 38 | 0 | 0 |
| none | 100 | rto_low | 38 | 0 | 0.0 | -0 | 0 | 0 | 0 | 0 |
| ch_seg2 | 20 | base | 38 | 0 | 246.8 | 244 | 251 | 0 | 0 | 0 |
| ch_seg2 | 20 | ack_hold | 38 | 0 | 44.0 | 44 | 45 | 38 | 0 | 0 |
| ch_seg2 | 20 | ack_hold2 | 38 | 0 | 44.2 | 43 | 45 | 38 | 0 | 0 |
| ch_seg2 | 20 | rto_low | 38 | 0 | 70.5 | 70 | 72 | 0 | 0 | 0 |
| ch_seg2 | 100 | base | 38 | 0 | 408.7 | 406 | 411 | 0 | 0 | 0 |
| ch_seg2 | 100 | ack_hold | 38 | 0 | 208.6 | 206 | 212 | 38 | 0 | 0 |
| ch_seg2 | 100 | ack_hold2 | 38 | 0 | 208.8 | 206 | 212 | 38 | 0 | 0 |
| ch_seg2 | 100 | rto_low | 38 | 0 | 315.0 | 313 | 318 | 0 | 0 | 0 |
| ch_all_probe | 20 | base | 38 | 0 | 291.7 | 289 | 296 | 0 | 0 | 1 |
| ch_all_probe | 20 | ack_hold | 38 | 0 | 741.5 | 739 | 745 | 38 | 38 | 2 |
| ch_all_probe | 20 | ack_hold2 | 38 | 0 | 293.1 | 290 | 296 | 0 | 0 | 1 |
| ch_all_probe | 20 | rto_low | 38 | 0 | 127.9 | 127 | 129 | 0 | 0 | 1 |
| ch_all_probe | 100 | base | 38 | 0 | 615.7 | 612 | 618 | 0 | 0 | 1 |
| ch_all_probe | 100 | ack_hold | 38 | 0 | 1264.2 | 1231 | 1279 | 38 | 38 | 2 |
| ch_all_probe | 100 | ack_hold2 | 38 | 0 | 615.4 | 613 | 618 | 0 | 0 | 1 |
| ch_all_probe | 100 | rto_low | 38 | 0 | 614.6 | 612 | 618 | 0 | 0 | 1 |

## Natural file

Complete waves analysed: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17] of 30; successful analysed trials 1764; failed measured trials in those waves 28 (base: 15, ack_hold2: 13); partial-wave trials excluded: 73

Baselines (median no-loss handshake, ms): B=102.1, ack_hold2=102.1

### Descriptive, natural cell (excess ms)

| arm | n | failed | median | p90 | p99 | co-loss n | co-loss median | co-loss withheld | tail-only n | tail-only median |
|---|---|---|---|---|---|---|---|---|---|---|
| base | 881 | 15 | 0.1 | 409 | 5011 | 29 | 1227 | 0 | 18 | 1639 |
| ack_hold2 | 883 | 13 | 0.1 | 611 | 5138 | 54 | 615 | 5 | 7 | 212 |

## Pre-registered hypotheses (fixed sequence H1 -> H2 -> K -> H3, stop at the first failure)

| test | estimate | raw | gatekept |
|---|---|---|---|
| H1 | RTT 20: ack_hold2 293.1 (n=38) vs B 291.7 (n=38), diff 1.4, upper 95 % 2.6 (need < +50); RTT 100: ack_hold2 615.4 (n=38) vs B 615.7 (n=38), diff -0.2, upper 95 % 1.3 (need < +50) | pass | **PASS** |
| H2 | RTT 20: ack_hold2 293.1 (n=38) vs A 741.5 (n=38), diff -448.5, upper 95 % -447.1 (need < +0); RTT 100: ack_hold2 615.4 (n=38) vs A 1264.2 (n=38), diff -648.8, upper 95 % -638.0 (need < +0) | pass | **PASS** |
| K | RTT 20: ack_hold2 44.2 (n=38) vs B 246.8 (n=38), diff -202.6, upper 95 % -201.7 (need < +0); RTT 100: ack_hold2 208.8 (n=38) vs B 408.7 (n=38), diff -199.9, upper 95 % -199.1 (need < +0) | pass | **PASS** |
| H3 | co-loss: A2 615.0 (n=54) vs B 1226.9 (n=29), diff -611.9, upper 95 % -97.0 (need < +100) | pass | **PASS** |
