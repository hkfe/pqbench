# Pre-registration: server-flight trailer (`srv_trailer`) lab test on the H7 devbox

Written and committed on 2027-01-02, **before any counted trial** (calibration or parallel run). The frozen analysis is `scripts/analyse_srv_trailer.py`, committed in the same PR, which is merged before launch. Configs: `sweep-srv-trailer.yaml` (the parallel run) and `sweep-srv-trailer-calibration.yaml` (the single-worker calibration). Launcher: `scripts/devbox/run_srv_trailer.sh`.

## Why

In PRELIM-SRV-TRAILER, a lost server-flight tail cost 246 → 29 ms at RTT 20 and 406 → 129 ms at RTT 100. That prototype had two weaknesses:

- it was switched on by an environment variable recorded only in `runs.notes`;
- its control and trailer runs were separate sweeps, not interleaved.

PR #48 made the trailer a proper recovery arm, `srv_trailer` (DESIGN §13.47, schema v10). The arm is recorded per trial, has kill-switch columns and a capture-derived wire proof, and uses `MSG_EOR` so the trailer cannot be coalesced into the flight. This test runs `base` and `srv_trailer` **interleaved in the same blocks**, at a size that gives tight intervals. It is SIDE-PROPOSAL Tier 1 #2, eager variant only.

## Environment (label every result with it)

- H7 devbox: an Azure VM, 32 vCPU, NixOS 25.11, **kernel 6.12.93**. Same toolchain as test 2 (`scripts/devbox/shell.nix`): rustls 0.23.45, aws-lc-rs 1.18.1.
- Netns emulation (veth + netem), as in every pqbench sweep. It is not a real path, and nothing is pooled with earlier data.
- The timer keeper is OFF (`--timer-keeper off`), as in test 2.
- CPUs 0–3 are not used: they are busy with a concurrent compression job.

## Design

- **Realistic configuration, as in test 2:**
  - hybrid X25519MLKEM768;
  - RSA-2048 chain of depth 2;
  - Chrome key-share layout (`client_fallback_x25519: true`) and +307 B ClientHello padding;
  - MTU 1500.
- **RTT:** 20 or 100 ms.
- **Conditions** (each is its own profile block):
  - **(a) forced:** `drop_target: srv_tail` at 0 % loss. The tc program steals the server flight's last data segment once, as in earlier sweeps. On `srv_trailer` the trailer is a later write, so the stolen segment is still the flight's last one.
  - **(b) nodrop:** no drop at 0 % loss. This is the cost check.
  - **(c) ge2:** Gilbert–Elliott with mean burst 2 at 2 % loss. Natural loss; secondary and exploratory.
- **Arms:** `base` and `srv_trailer`, interleaved inside every block (DESIGN §13.44), so that there are 2 RTT × 3 conditions × 2 arms = 12 cells.
- **Parallel run:** 28 workers (`pqbench sweep --worker-id 0..27`).
  - Worker *w* is pinned to CPU 4 + *w* and uses seed 20270102 + *w*.
  - Each worker has private namespaces and its own SQLite file (`run_workers.sh`).
  - Every worker runs the whole design in its own shuffled-wave plan.
  - The netem RTT is re-verified per block.
- **Size:** 300 repetitions per cell per worker (2 warm-up) in 5 waves of 60. That is 3,600 trials per worker and 100,128 measured trials in total: **8,344 per arm per cell**. This is ≥ 1,000 per arm per RTT for the forced and no-drop conditions, as required.
- **Packets:** tcpdump and the per-trial pcap analysis run for every trial (the manipulation check reads `srv_trailer_wire_*` from the capture). With `pcap_retain: false` the parallel run's pcaps are deleted after analysis; the calibration keeps its own.
- **Throughput pilot (not analysed for any hypothesis; data not reused):** run 2027-01-02 08:02 UTC, 28 workers × 144 trials with the same cells, commit 23bb99b. It took 2.5 min, so about 1.04 s of wall time per trial including block overhead. The expected main-run duration is 3,600 × ~0.72 s ≈ **43 min**, plus about 9 min for the calibration.
- **Disclosure:** the pilot data were also used once to check that this analysis script runs end to end. Those pilot numbers look like PRELIM (forced 29 / 129 vs 246 / 405 ms, no-drop difference ≤ 0.02 ms, M 99.9 %). The hypotheses and thresholds below are the ones the task specified before the pilot and were not changed after it. The GE secondary was visibly noisy in the pilot (1 failure among 280 trials per cell dominates the mean); that is expected, and it is why it is secondary.

### Calibration (validity gate V), run first

`sweep-srv-trailer-calibration.yaml` runs as a single worker (worker 0, CPU 4, seed 20270199), with nothing else of this test running. It has the same 12 cells, 60 repetitions each (2 warm-up), in 1 wave, so 696 measured trials, with pcaps kept.

- **V:** for each of the 12 cells, |median handshake of the successful measured trials, parallel − calibration| ≤ 2 ms.
- **V passes iff all 12 checks pass.** If V fails, every verdict is printed but labelled "PARALLEL DATA COMPROMISED (validity gate failed)", and no claim is made from the parallel run.

## Metrics (frozen in `scripts/analyse_srv_trailer.py`)

- **Analysed waves:** a wave counts only when it is complete in every worker. Warm-up trials are never analysed. Failures are included and imputed at the 20 s timeout.
- **Baseline per RTT:** the median handshake of the successful analysed **base** no-drop trials, all workers pooled. It is one constant per RTT, shared by both arms, so any cost of the trailer shows up in its excess.
- **excess:** handshake − baseline for a successful trial, or 20,000 ms − baseline for a failed one.
- **Bootstrap:** B = 2000, seed 20270102 combined with a CRC of the test name. Each arm is resampled independently within strata of **worker × wave**.

## Hypotheses: primary, in fixed sequence (H1 → H2 → H3), α = 0.05

- **H1 (forced):** at each RTT, the median excess is lower for srv_trailer than for base.
  - One-sided bootstrap p = (1 + #{diff ≥ 0}) / (B + 1), with Holm across the two RTTs.
  - **H1 passes iff both RTTs reject.**
- **H2 (nodrop; confirmatory only if H1 passes):** TOST at each RTT. The 90 % percentile interval of the bootstrap difference (srv_trailer − base median excess) must lie inside (−1, +1) ms.
  - **H2 passes iff it does at both RTTs.**
- **H3 (forced, srv_trailer only; confirmatory only if H2 passes):** the upper 95 % bootstrap bound of the srv_trailer median excess must be ≤ 1.5·RTT + 20 ms, i.e. **≤ 50 ms at RTT 20 and ≤ 170 ms at RTT 100**. That bound is what RACK recovery in about 1 RTT allows.
  - **H3 passes iff it holds at both RTTs.**

## Manipulation check M (gates the interpretation)

M is read on the forced and no-drop cells, where the client-side tap sees every s2c frame.

- **M1:** in ≥ 95 % of srv_trailer trials, the 23-byte trailer record leaves as its own segment (`srv_trailer_wire_frames ≥ 1`). A missing capture counts as a miss.
- **M2:** zero base trials carry a 23-byte application-data record (`srv_trailer_wire_records ≥ 1`).

If M fails, every verdict is printed labelled "MANIPULATION CHECK FAILED". No claim is then made that the effect comes from the trailer leaving as its own segment.

The kill-switch columns (`srv_trailer_records` = 1 on srv_trailer, NULL on base) are reported descriptively.

## Secondary (exploratory; one Holm family, m = 2)

- **S (ge2):** at each RTT, the stratified mean excess (mean over worker × wave strata of the stratum means; failures imputed) is lower for srv_trailer than for base. One-sided bootstrap p, as for H1.
- **Descriptive only:** per-cell n, failures, median / p90 / p99 / mean excess, `drop_done`, `sf_tail_lost`, first-flight recovery modes, failures by error kind, and the per-worker RTT checks.
- Note: on srv_trailer the pcap attribution treats the trailer as the flight's last segment, so `sf_tail_lost` is 0 in forced srv_trailer trials by construction. It is descriptive only.

## Stop rule

- **Natural end:** all workers finish.
- **Time cap:** `launch_timecap.sh` runs **60 min** after the parallel launch. If any worker is still running, `stop_workers.sh` (with REPO set to this checkout) sends SIGTERM to each worker's python PID from `pids.txt`, but only if `/proc/PID/cmdline` starts with the anchored `<repo>/.venv/bin/python -m pqbench sweep `. It then clears the workers' namespaces.
- Only complete waves are analysed. A stop by hand for an operational reason is a protocol deviation and is reported as one.

## Failure statements, fixed in advance

- **V fails:** the parallel data are compromised. Report it and make no claim.
- **H1 fails:** the trailer is not shown to shorten the forced server-tail loss at both RTTs. H2 and H3 are reported as exploratory.
- **H1 passes, H2 fails:** the trailer shortens tail-loss recovery but is not shown to be free on loss-free handshakes (±1 ms). Report the cost.
- **H3 fails:** the trailer helps, but recovery is not within 1.5·RTT + 20 ms. Report the distribution.
- **A worker aborts:** its file counts only for waves complete in every worker, which limits the analysed waves. Report it.

## Outputs

- `docs/swarm/RESULTS-SRV-TRAILER.md`, with the verdicts exactly as above and the deviations.
- `data/srv-trailer-trials.csv.gz` (the script's `--csv-out`) and `data/srv-trailer-calibration.db.gz`, both < 50 MB.
- A manifest with the SHA-256 of each worker database.
