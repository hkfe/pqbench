# ack_hold2 population test on the H7 devbox (test 2): results

- **Pre-registration:** `docs/swarm/PREREG-DEVBOX-POPULATION.md` (PR #37). It was merged before any trial ran, together with the frozen script `scripts/analyse_devbox_population.py`.
- **Full output:** `overnight/analysis-devbox-population.md` and `.json`, produced by running the frozen script unchanged with B = 2000.
- **Environment:** an Azure VM (H7 devbox, 32 vCPU, 125 GB RAM) running NixOS 25.11 on **kernel 6.12.93**. The network is **emulated with Linux network namespaces, veth and netem**, not a real path. There are 28 parallel workers pinned to CPUs 4–31, and the timer keeper is off. None of these data are comparable with, or pooled with, the Lima-VM datasets.
- **Run:** the calibration ran 2027-01-01 12:47–13:34Z (single worker). The parallel run went from 2027-01-01 13:34:08Z to 2027-01-02 07:10:56Z (17.6 h) and ended naturally: all 45 waves were complete in all 28 workers, and the 24 h cap was not reached.
- **Measured trials analysed: 2,015,104.** Of these, 2,285 failed: 1,151 ack_hold2 and 1,134 base. Failures are included, imputed at the 20 s timeout.

## Verdicts (exactly as pre-registered)

| test | result | verdict |
|---|---|---|
| **V** (validity gate: single-worker calibration vs parallel) | all 16 checks pass. Per-cell medians differ by −0.02 to −0.12 ms (limit ±2 ms), and every parallel timer-band share lies inside the calibration's 99.38 % Clopper–Pearson interval | **PASS**: the parallel data are not shown to be compromised |
| **Q1** population mean excess, failures at 20 s, ack_hold2 < base | 82.1 vs 81.7 ms. Difference +0.5 ms, upper 95 % bound +2.3 ms, p = 0.63 | **FAIL** |
| **Q2** p99 excess, ack_hold2 − base < +50 ms | 1,244.6 vs 1,237.8 ms. Difference +6.8 ms, upper 95 % bound +16.0 ms | **not reached**: the fixed sequence stopped at Q1. It would pass, but only as an exploratory result |

Secondary tests form one Holm family, m = 10, α = 0.05. With B = 2000 the smallest attainable p is 1/2001, so the smallest Holm-adjusted p is 0.0050.

| test | n A2 / B | A2 | B | A2 − B | upper 95 % | Holm p | verdict |
|---|---|---|---|---|---|---|---|
| S1 tail-only median excess, A2 < B | 7,977 / 15,269 | 203.5 | 409.1 | −205.6 | −205.4 | 0.0050 | **PASS** |
| S2 co-loss median excess, A2 − B < +100 ms | 15,567 / 15,638 | 511.1 | 512.3 | −1.2 | −0.7 | 0.0050 | **PASS** |
| Q1 @ 20 ms / 2 % | 251,888 each | 30.7 | 32.8 | −2.2 | +0.2 | 0.25 | FAIL |
| Q1 @ 20 ms / 5 % | 251,888 each | 98.1 | 94.7 | +3.5 | +7.7 | 1.00 | FAIL |
| Q1 @ 100 ms / 2 % | 251,888 each | 50.4 | 50.5 | −0.0 | +2.8 | 1.00 | FAIL |
| Q1 @ 100 ms / 5 % | 251,888 each | 149.3 | 148.8 | +0.5 | +5.5 | 1.00 | FAIL |
| Q2 @ 20 ms / 2 % | 251,888 each | 293.9 | 468.1 | −174.2 | −122.2 | 0.0050 | **PASS** |
| Q2 @ 20 ms / 5 % | 251,888 each | 1,653.0 | 1,640.2 | +12.7 | +25.3 | 0.0060 | **PASS** |
| Q2 @ 100 ms / 2 % | 251,888 each | 706.2 | 709.8 | −3.6 | −1.9 | 0.0050 | **PASS** |
| Q2 @ 100 ms / 5 % | 251,888 each | 2,458.8 | 2,448.0 | +10.8 | +27.1 | 0.055 | FAIL |

ack_hold2 vs rto_low: **not evaluable** (see Deviations).

## Conclusion, stated as pre-registered

**Q1 failed, so no population benefit for ack_hold2 is shown at these loss rates. Report the per-event effect (S1) only.**

- **The per-event effect is large.** When the ClientHello tail is the only first-flight loss, the median excess halves, from 409 to 204 ms. This is pooled over the four cells; in the descriptive table, 465 → 44 ms at 20 ms RTT and 409 → 207 ms at 100 ms.
- **Co-loss trials are not made worse** (S2), so the regression fix replicates at scale.
- **The population mean does not move.** The difference is +0.5 ms, with a 95 % upper bound of +2.3 ms. The design had about 80 % power to detect a 3 ms improvement, so a mean benefit of more than about 2–3 ms is ruled out here.
- **The reason is in the descriptive table.** The tail-only event that ack_hold2 speeds up is rare: it is ~1 % of trials at 2 % loss and ~2 % at 5 % loss. Its saving of about 200 ms per event is diluted to around 2 ms of mean, and that is lost among the dominant loss patterns ack_hold2 does not touch: co-loss, server-flight loss and RTO recovery.
- **The p99 is not worse.** Q2 was not reached, but its estimate (+6.8 ms, upper bound +16 ms) is well inside the +50 ms margin. In the per-cell p99 tests, ack_hold2 is better at 20 ms / 2 % (−174 ms) and non-inferior in two more cells. The 100 ms / 5 % cell misses after Holm adjustment (upper bound +27 ms, adjusted p = 0.055).

## Deviations and notes

1. **Arms.** `rto_low` and `tlp_floor_cs` were planned but not run. They need the `TCP_RTO_MIN_US` socket option (Linux ≥ 6.15); the devbox kernel is 6.12.93 and could not be changed. This was recorded in the pre-registration before launch. The planned descriptive comparison of ack_hold2 with rto_low is therefore missing.
2. **Progress-snapshot gap.** Blind health snapshots were pushed about every 2 h to `results/devbox-population-progress` and are in `devbox-progress/` here. The 00:28Z and 02:34Z snapshots on 2 Jan are missing because SSH to the devbox was down from about 00:00 to 04:09Z (the Tailscale "check" approval expired until the owner re-approved it). The sweep ran on the box and was unaffected: there are no aborts, and all 45 waves are complete in every worker.
3. **Failures** are imputed at 20 s, as pre-registered. By kind:

   | arm | timeout | server_timeout | io |
   |---|---|---|---|
   | ack_hold2 | 749 | 368 | 34 |
   | base | 726 | 385 | 23 |

   The failure rate is the same in both arms (0.11 %).
4. **Observation, not a test: the tail-only count is halved under ack_hold2** (7,977 vs 15,269), while the co-loss counts match. ack_hold2 changes the ACK stream the pcap-based attribution sees, so this "tail-only" subset is post-treatment and not the same set of network events in both arms. S1 is reported as pre-registered, but it should be read as a conditional comparison. The unconditional Q1 is the clean population test.
5. **Validity and fairness evidence:**
   - Every worker passed every per-block RTT check: 160–175 checks per worker, with measured medians of 20.03–20.10 ms and 100.03–100.09 ms.
   - Softirq was 0.17–0.19 % per worker CPU, each worker CPU was 16.4 % busy, and the 1-minute load average was 7.1 on average (peak 11.7).
   - Per-worker mean excess is in the per-worker table of the full output. Both arms ran inside every block of every worker.
6. **Timer keeper:** it was off. `check-env` measured an idle overshoot of 0.048 ms, below the 0.5 ms threshold.

## Data

- `data/devbox-population-trials.csv.gz` (10 MB; SHA-256 `5f36c167…b0ef`): one row per analysed measured trial (2,015,104 rows) with worker, RTT, loss, arm, wave, success, handshake, the loss-attribution flags, excess and error kind.
- `data/devbox-calibration.db.gz` (1 MB; SHA-256 `8e7a0a53…32f1`): the single-worker calibration database.
- `data/MANIFEST-devbox-population.txt`: SHA-256 and size of the 28 full worker databases, about 300 MB each and 8.2 GB in total. These are too large for the repository and stay on the devbox under `~/work/adam/data/population/`. **They will be lost when the box is deleted** unless someone copies them off first.
