# Pre-registration: ack_hold2 population test on the H7 devbox (test 2)

Written and committed on 2027-01-01, **before any trial of this sweep or its calibration has run**. The frozen analysis is `scripts/analyse_devbox_population.py`, committed in the same PR, which is merged before launch. Configs: `sweep-devbox-population.yaml` (the parallel run) and `sweep-devbox-calibration.yaml` (the single-worker calibration).

## Why

ack_hold2 has passed its per-event tests (RESULTS-ACKHOLD2-CONFIRM H1, RESULTS-DOUBLE-LOSS H1–H3). No population-mean benefit has ever been pre-registered and passed:

- In RESULTS-OVERNIGHT-FINAL, P4 failed for the original ack_hold.
- In RESULTS-ACKHOLD2-CONFIRM, the population test H3 was not reached.

This test mirrors P4 with enough trials to settle the question. The mean is taken over **all** measured trials, with failures imputed at the 20 s timeout.

## Environment (label every result with it)

- H7 devbox: an Azure VM, 32 vCPU, 125 GB RAM, NixOS 25.11, **kernel 6.12.93**.
- Network emulation: Linux network namespaces, veth pairs and netem, as in every earlier pqbench sweep. It is not a real path and not comparable with the Lima-VM data in `data/*.db`. Nothing is pooled with earlier data.
- Toolchain: `scripts/devbox/shell.nix` (rustc 1.91.1, clang 21, libbpf 1.6.2, iproute2 6.17, Python 3.13.12). pqbench-core 0.1.0, rustls 0.23.45, aws-lc-rs 1.18.1.
- BPF: `bpf/pqtc.bpf.c` built with clang 21. The `BPF_PROG_TEST_RUN` equivalence test (`scripts/ackhold_prog_test.py`) shows 0 differing scenarios on this kernel.
- check-env: `check-env --full --timer-keeper on` passes 13 of 13. The idle 25 ms sleep overshoots by 0.048 ms (median of 20), well below the 0.5 ms keeper threshold of DESIGN §13.41, so **the timer keeper is OFF** for both runs (`--timer-keeper off`, recorded in `runs.notes`).
- **Arm deviation from the plan:** `rto_low` and `tlp_floor_cs` need the `TCP_RTO_MIN_US` socket option (Linux ≥ 6.15). The harness refuses them on 6.12.93, and the box's kernel may not be changed (no rebuild, no reboot). **Only `base` and `ack_hold2` run.** The planned descriptive comparison of ack_hold2 with rto_low is therefore not evaluable. Neither primary hypothesis involves those arms.

## Design

- **Cells:** hybrid X25519MLKEM768 with the realistic configuration:
  - RSA-2048 chain of depth 2;
  - Chrome key-share layout (`client_fallback_x25519: true`) and +307 B ClientHello padding;
  - MTU 1500.

  RTT is 20 or 100 ms, and loss is Gilbert–Elliott with mean burst 2 at 2 % or 5 %. That gives 4 network cells, and 4 × 2 arms = 8 cells.
- **Parallel run:** 28 workers (`pqbench sweep --worker-id 0..27`, PR #36), started by `scripts/devbox/run_workers.sh`.
  - Worker *w* is pinned with `taskset` to CPU 4 + *w*. CPUs 0–3 are left to the kernel, softirqs and the concurrent test-1 agent.
  - Each worker has private namespaces and its own SQLite file, and uses seed 20270101 + *w*.
  - **Every worker runs the whole design:** all 4 network cells, with both arms interleaved inside every block, in the same shuffled-wave plan (DESIGN §13.44). So any contention hits both arms alike.
  - Each block re-verifies the netem RTT per worker. The harness aborts a worker whose RTT is out of tolerance.
- **Size:** 9,000 repetitions per cell per worker (4 warm-up) in 45 waves of 200. That is 72,000 trials per worker and **2,015,104 measured trials** in total (251,888 per arm per network cell).
- **Packets:** tcpdump and the per-trial pcap analysis run for every trial, because the loss attribution behind S1/S2 comes from the pcap. With `pcap_retain: false` (PR #36) each pcap is deleted once its row is committed, so no pcap files accumulate. The calibration keeps its pcaps.
- **Throughput and ETA:** measured in a 28-worker pilot of 3,584 trials (data not analysed here; same cells).
  - A trial takes 0.75 s of wall time on average, plus about 0.17 s of per-trial bookkeeping and about 11 s per block for the RTT and loss checks.
  - Expected duration: 72,000 × 0.92 s + 180 blocks × 11 s ≈ **19 h** (about €38 of box time at €2/h). The calibration adds about 45 min before it.
  - Pilot CPU load: each worker's core was 6 % busy with 0.17 % softirq, and the load average stayed below 3.
- **Disk:** about 3.4 kB per trial in SQLite, so about 7 GB for the 28 worker files. 110 GB is free.

### Calibration (validity gate V), run first

`sweep-devbox-calibration.yaml` runs as a single worker (worker 0, CPU 4, seed 20270100) with nothing else of test 2 running. It has the same cells, 400 repetitions per cell (4 warm-up) in 4 waves, so 3,168 measured trials, with pcaps kept.

For each of the 8 RTT × loss × arm cells:

- **V-med:** |median handshake of the successful measured trials, parallel − calibration| ≤ 2 ms. This equals the median excess when both runs use the same baseline.
- **V-band:** the parallel run's timer-band share must lie inside the calibration's two-sided Clopper–Pearson interval at confidence 1 − 0.05/8. The band is 2·RTT + 150 < excess < 900 ms, with both runs' excess taken against the calibration's baselines.

**V passes iff all 16 checks pass.** If V fails, the parallel data are reported as **compromised**: every verdict below is printed, but labelled "PARALLEL DATA COMPROMISED (validity gate failed)", and no claim is made from them.

Also recorded, descriptively:

- per worker: the RTT verification results (count, ok, range of measured medians);
- the load average and per-CPU softirq and busy share, sampled every 10 s by `scripts/devbox/sysmon.sh`.

## Metrics (frozen, as in analyse_ackhold2_confirm.py)

- **Analysed waves:** a wave counts only when it is complete in every worker. Warm-up trials are never analysed.
- **Excess baseline:** the median handshake of the successful analysed trials with no loss attributed (ch_lost_count = 0, sf_lost_count = 0, syn_phase_loss = 0) in the same RTT × loss × arm, all workers pooled. It is a fixed constant in the bootstrap.
- **excess:** handshake − baseline for a successful trial, or 20,000 ms − baseline for a failed one (a failure is imputed at the timeout).
- **Bootstrap:** B = 2000, seed 20270101 (combined with a CRC of the test name). Each arm is resampled independently within strata.
  - Strata for Q1, Q2 and the per-cell tests: **worker × RTT × loss × wave** (per cell: worker × wave).
  - Strata for S1 and S2: worker × RTT × loss, because their events are too sparse per wave.
- **Tail-only and co-loss:** as defined in analyse_overnight.py (`tail_only`, `co_loss`).

## Hypotheses

**Primary, in fixed sequence, one-sided α = 0.05. Q2 is confirmatory only if Q1 passes.**

- **Q1:** population mean excess over ALL measured trials, with failures imputed at 20 s. The statistic is, per arm, the mean over strata of the stratum means. It tests ack_hold2 < base. **Pass iff the upper 95 % bound of (A2 − B) < 0.**
- **Q2:** the 99th percentile of the excess of the pooled measured population, failures imputed. It tests that ack_hold2 is non-inferior to base. **Pass iff the upper 95 % bound of (A2 − B) < +50 ms.**

**Secondary: one Holm family, α = 0.05, m = 10.** One-sided bootstrap p = (1 + #{diff ≥ margin}) / (B + 1).

- **S1:** median excess of the tail-only trials, ack_hold2 < base.
- **S2:** median excess of the co-loss trials, ack_hold2 − base < +100 ms (non-inferiority).
- **Q1 per cell**, for each of the 4 RTT × loss cells (strata worker × wave).
- **Q2 per cell**, for each of the 4 cells, margin +50 ms.

**Descriptive only:** per-cell and per-arm n, failures, median, p90, p99, mean, tail-only and co-loss n and median, timer-band share, failures by error kind, and the per-worker table. ack_hold2 vs rto_low is not evaluable (see Environment).

## Power

The variance comes from `data/overnight-N.db.gz` and `data/ackhold2-confirm.db.gz`: the per-cell SD of excess with failures imputed, taking the larger of the two datasets for each arm.

| arm | 20 ms / 2 % | 20 ms / 5 % | 100 ms / 2 % | 100 ms / 5 % |
|---|---|---|---|---|
| ack_hold2 (or ack_hold) | 450 | 1,080 | 755 | 1,565 |
| base | 122 | 780 | 434 | 842 |

Var(Q1 diff) = (1/16) Σ_cells (SD_A² + SD_B²) / n, where Σ ≈ 5.91 × 10⁶ ms².

- **80 % power for a 10 ms difference** (one-sided α = 0.05) needs SE ≤ 4.0 ms, so **n ≥ 22,800 per arm per cell** (about 182,000 trials).
- The planned n = 251,888 per arm per cell gives SE ≈ 1.2 ms. Power for 10 ms is above 99.9 %, and the minimum detectable difference at 80 % power is about 3 ms.
- The stratified design can only lower the variance, so these figures are conservative.
- If the 24 h cap stops the run early, at least 5 complete waves (28,000 per arm per cell, about 224,000 trials) keep 80 % power for 10 ms.

## Stop rule

- **Natural end:** all workers finish.
- **Safety cap:** `scripts/devbox/launch_timecap.sh` runs 24 h after launch. If any worker is still running, `scripts/devbox/stop_workers.sh` sends SIGTERM to each worker's python PID (from `pids.txt`, and only if `/proc/PID/cmdline` starts with the anchored command `<repo>/.venv/bin/python -m pqbench sweep `). It then clears the workers' private namespaces.
- Only complete waves are analysed. A stop by hand for an operational reason is a protocol deviation and is reported as one.

## Failure statements, fixed in advance

- **V fails:** the parallel data are compromised by the parallel execution. Report it, and make no claim from the parallel run.
- **Q1 fails:** no population benefit for ack_hold2 is shown at these loss rates. Report the per-event effect (S1) only.
- **Q1 passes but Q2 fails:** the mean improves, but ack_hold2 is not shown to keep the p99 within +50 ms of base. Report the tail risk.
- **A worker aborts** (RTT out of tolerance, configuration or capture failures): its file is analysed only for waves it completed. Since waves must be complete in every worker, the abort limits the analysed waves. It is reported.

## Outputs

- `docs/swarm/RESULTS-DEVBOX-POPULATION.md`, with the verdicts exactly as above.
- `data/devbox-population-trials.csv.gz`: a compact per-trial CSV of the analysed population, written by the script's `--csv-out`.
- `data/devbox-calibration.db.gz`.
- A manifest with the SHA-256 of each full worker database. The full databases (about 7 GB) stay on the box.
