# ack_hold2 confirmation: pre-registered analysis

Complete waves analysed: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22] of 30; successful analysed trials 3615; failed measured trials in those waves 1

Excess baselines (median no-loss handshake, ms): B@20/2%=21.4, F@20/2%=21.4, R@20/2%=21.4, ack_hold2@20/2%=21.5, B@20/5%=21.5, F@20/5%=21.4, R@20/5%=21.5, ack_hold2@20/5%=21.5, B@100/2%=102.1, F@100/2%=102.1, R@100/2%=102.1, ack_hold2@100/2%=102.1, B@100/5%=102.1, F@100/5%=102.2, R@100/5%=102.1, ack_hold2@100/5%=102.1

## Pre-registered hypotheses (fixed sequence H1 -> H2 -> H3, stop at the first failure)

| test | estimate | raw | gatekept |
|---|---|---|---|
| H1 | tail-only median excess A2 < B (pooled): 208.2 (n=7) vs 409.4 (n=15); diff -201.2, upper 95 % -38.4, p 0.0130 | pass | **PASS** |
| H2 | co-loss median excess A2 - B < +100 ms: 311.4 (n=12) vs 602.8 (n=19); diff -291.4, upper 95 % 383.4 | fail | **FAIL** |
| H3 | stratified mean excess A2 < B (failures at 20 s): 101.0 vs 57.9; diff 43.0, upper 95 % 94.1, p 0.9330 | fail | not reached (exploratory) |

## Descriptive (no test): per arm, all cells pooled and per cell

| RTT | loss % | arm | n | failed | median | p90 | p99 | mean | tail-only n / median | co-loss n / median |
|---|---|---|---|---|---|---|---|---|---|---|
| 20 | 2.0 | base | 226 | 0 | 0.0 | 0 | 603 | 12.8 | 0 / nan | 2 / 334 |
| 20 | 2.0 | ack_hold2 | 226 | 0 | 0.0 | 0 | 294 | 19.6 | 1 / 44 | 0 / nan |
| 20 | 2.0 | rto_low | 226 | 0 | 0.0 | 0 | 127 | 5.6 | 0 / nan | 0 / nan |
| 20 | 2.0 | tlp_floor_cs | 226 | 0 | 0.0 | 0 | 70 | 2.9 | 1 / 70 | 2 / 169 |
| 20 | 5.0 | base | 226 | 0 | 0.1 | 64 | 739 | 42.7 | 6 / 245 | 6 / 284 |
| 20 | 5.0 | ack_hold2 | 226 | 0 | 0.0 | 44 | 3461 | 83.7 | 2 / 44 | 6 / 289 |
| 20 | 5.0 | rto_low | 226 | 0 | 0.1 | 64 | 263 | 24.0 | 9 / 133 | 6 / 85 |
| 20 | 5.0 | tlp_floor_cs | 226 | 0 | 0.1 | 31 | 1642 | 41.8 | 4 / 71 | 6 / 196 |
| 100 | 2.0 | base | 226 | 0 | 0.1 | 1 | 1260 | 39.2 | 2 / 888 | 2 / 1374 |
| 100 | 2.0 | ack_hold2 | 226 | 0 | 0.0 | 1 | 2448 | 64.7 | 2 / 210 | 3 / 610 |
| 100 | 2.0 | rto_low | 226 | 0 | 0.0 | 1 | 411 | 30.8 | 1 / 317 | 0 / nan |
| 100 | 2.0 | tlp_floor_cs | 226 | 0 | 0.0 | 1 | 751 | 73.9 | 3 / 1243 | 2 / 565 |
| 100 | 5.0 | base | 226 | 0 | 0.1 | 230 | 2589 | 137.8 | 7 / 1114 | 9 / 817 |
| 100 | 5.0 | ack_hold2 | 225 | 1 | 0.1 | 310 | 2456 | 155.1 | 2 / 5235 | 3 / 314 |
| 100 | 5.0 | rto_low | 226 | 0 | 0.1 | 229 | 1256 | 93.7 | 2 / 315 | 6 / 1089 |
| 100 | 5.0 | tlp_floor_cs | 226 | 0 | 0.1 | 314 | 1567 | 126.0 | 6 / 620 | 5 / 612 |
| all | all | base | 904 | 0 | 0.0 | 30 | 1259 | 58.1 | 15 / 409 | 19 / 603 |
| all | all | ack_hold2 | 903 | 1 | 0.0 | 29 | 2445 | 80.7 | 7 / 208 | 12 / 311 |
| all | all | rto_low | 904 | 0 | 0.0 | 64 | 1243 | 38.5 | 12 / 199 | 12 / 221 |
| all | all | tlp_floor_cs | 904 | 0 | 0.0 | 30 | 1221 | 61.1 | 14 / 316 | 15 / 377 |
