# ack_hold2 pre-registered confirmation: results

Pre-registration: `sweep-ackhold2-confirm.yaml` (PR #24). The analysis script was frozen before unblinding (PR #25). Full output: `overnight/analysis-ackhold2-confirm.md`. Data: `data/ackhold2-confirm.db.gz`.

**Protocol deviation:** the 10:42 UTC stop signal did not reach the sweep process, so it was stopped by hand at about 10:58 UTC. The analysis uses only the 23 complete waves of 30 (3,615 successful trials, about 904 per arm), as pre-registered. The extra 16 minutes of data are inside complete waves; no partial wave is used.

| test | result | verdict |
|---|---|---|
| H1: lost-ClientHello-tail-only trials, median excess, ack_hold2 < base | 208 vs 409 ms (n = 7 vs 15), upper 95 % bound −38 ms | **PASS** |
| H2: double-loss trials, ack_hold2 no more than 100 ms worse than base | point estimate 311 vs 603 ms (better), but the upper 95 % bound is +383 ms with n = 12 vs 19 | **FAIL** (not shown, too few events) |
| H3: population mean excess, failures at 20 s | 101 vs 58 ms; one ack_hold2 timeout contributes about 20 ms of this | not reached (fixed sequence stopped at H2) |

Descriptive: rto_low again has the lowest mean (38.5 ms) and the best double-loss median (221 ms).

**Conclusion, stated as pre-registered:** the per-event win replicated on fresh data (H1). The double-loss fix is **not shown**: the point estimate favours ack_hold2, but the interval is too wide to rule out a regression. No population claim for ack_hold2. A larger sweep, targeted at double-loss events, is needed to settle H2.
