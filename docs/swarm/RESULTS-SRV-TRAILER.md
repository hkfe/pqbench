# Results: server-flight trailer (`srv_trailer`) lab test on the H7 devbox

Pre-registration: [PREREG-SRV-TRAILER.md](PREREG-SRV-TRAILER.md) (PR #49, merged before any counted trial). Arm: DESIGN §13.47 (PR #48). Frozen analysis: `scripts/analyse_srv_trailer.py`, run unchanged. Its full output is in [srv-trailer-analysis-output.md](srv-trailer-analysis-output.md).

**Lab only:** H7 devbox (Azure VM, kernel 6.12.93), netns + netem emulation, pqbench rustls client and server, 28 parallel workers. It is not a real path and not a browser. Nothing here is pooled with earlier data.

## Verdicts (exactly as pre-registered)

| Gate / hypothesis | Result | Verdict |
|---|---|---|
| **V** (calibration vs parallel medians, all 12 cells within ±2 ms) | largest \|diff\| 1.24 ms (RTT 20, forced, base); every other cell ≤ 0.37 ms | **PASS** |
| **M** (trailer as its own segment) | M1: 33,375 / 33,376 srv_trailer trials = 99.997 % (≥ 95 %). M2: 0 of 33,376 base trials carry a 23-byte record | **PASS** |
| **H1** (forced srv_tail, median excess T < B, Holm over 2 RTTs) | RTT 20: **245.3 → 28.6 ms** (diff −216.7, 90 % interval [−216.8, −216.7]). RTT 100: **405.3 → 128.7 ms** (diff −276.6, [−276.7, −276.6]). p = 0.0005 each; Holm 0.0010 | **PASS** |
| **H2** (no drop, TOST ±1 ms) | T − B median excess: +0.02 ms [0.01, 0.02] at RTT 20; +0.01 ms [0.01, 0.01] at RTT 100 | **PASS** |
| **H3** (T forced median excess ≤ 1.5·RTT + 20) | 28.6 ms (q95 28.6) ≤ 50 at RTT 20; 128.7 ms (q95 128.7) ≤ 170 at RTT 100 | **PASS** |
| **Secondary S** (GE 2 %, stratified mean excess T < B, Holm m = 2) | RTT 20: 30.1 vs 40.4 ms (−10.3, [−25.1, +3.6]), p 0.118. RTT 100: 43.0 vs 49.8 ms (−6.8, [−21.2, +7.4]), p 0.209. Holm p 0.236 for both | **FAIL** (not shown) |

n = 8,344 measured trials per arm per cell (12 cells, 100,128 in total). All 5 waves were complete in all 28 workers. 18 trials failed, all in the GE cells and split evenly between the arms (9 each: 7 client timeouts and 2 server timeouts per arm).

## What this means

- **A lost server-flight tail, with the trailer:** the trailer removes about 217 ms at RTT 20 and about 277 ms at RTT 100.
  - What remains is about 1.4 RTT at RTT 20 and about 1.3 RTT at RTT 100, instead of about 12 RTT / 4 RTT for base.
  - Base recovered every forced trial by RTO (8,344 / 8,344 at each RTT, first-flight attribution).
  - The distributions are very tight: p99 − median ≤ 1.4 ms in both forced srv_trailer cells.
  - This confirms PRELIM-SRV-TRAILER (246 → 29 ms and 406 → 129 ms), now with interleaved arms, a per-trial arm record and about 140 times the n.
- **Cost on a loss-free handshake:** at most 0.02 ms at the median (TOST ±1 ms passes). The client completes its handshake on the server Finished and never waits for the trailer.
- **The manipulation held.** With `MSG_EOR` on the flight, the 23-byte record left as its own segment in every srv_trailer trial but one (RTT 20, forced). Base never produced one. The server reported exactly one trailer record in every srv_trailer trial (33,376 / 33,376).
- **Natural loss (GE 2 %, secondary):**
  - The point estimates favour the trailer: mean excess −10 ms at RTT 20 and −7 ms at RTT 100, and p99 469.8 → 311.5 ms at RTT 20.
  - The test does not pass. The mean is dominated by the rare 20 s failures (4–5 per cell, about 2.4 ms of mean each) and by losses the trailer cannot help (ClientHello, SYN, multiple losses).
  - Descriptively, among first-flight tail losses the recovery mix shifts from RTO to TLP and faster at RTT 20 (base rto 68 / tlp 44; T rto 23 / tlp 58). That shift is NOT tested and NOT comparable across arms, because on srv_trailer the pcap attribution treats the trailer as the flight's tail.
  - As in test 2, a per-event gain does not automatically show up as a population-mean gain at these loss rates.

## Deviations and notes

1. **Config paths moved after the run.** PR #50, which merged while the run was in progress, moved the sweep configs to `configs/sweeps/`. This PR moves `sweep-srv-trailer.yaml` and `sweep-srv-trailer-calibration.yaml` there with their contents unchanged.
   - The run used them at the repository root, at commit ec556da, which is recorded in every `driver.log` line.
   - The frozen pre-registration and `scripts/devbox/run_srv_trailer.sh` still name the root paths and are left unedited. To re-run, pass the new paths (or set up symlinks).
2. **Pilot.** A 28-worker throughput pilot (08:02 UTC, not counted) was run before the pre-registration, and it was also used once to check that the analysis script runs. This is disclosed in the pre-registration. Thresholds and hypotheses were not changed.
3. **Stop rule:** natural end. All 28 workers finished at 09:07:07 UTC (47.5–48.4 min after launch), so the 60 min cap did not fire, and no manual stop was made. The calibration ran alone from 08:07:33 to 08:17:20 UTC (9.7 min, 0 failures).
4. **Descriptive artefact:** `sf_tail_lost` is 0 in the forced srv_trailer cells, because the capture attribution sees the trailer as the flight's last segment. This was declared in advance as descriptive only. `drop_done = 1` in all 16,688 forced trials of both arms, so the flight tail was stolen in every forced trial.
5. **Environment:** CPUs 0–3 were left unused, and all workers ran on CPUs 4–31. The timer keeper was off. Each worker passed 28–30 netem RTT checks; the measured medians were 20.03–20.10 and 100.03–100.09 ms.
6. **Time:** arm PR, build, smoke, pilot, pre-registration, calibration and main run took about 1 h 35 min of box time (07:35–09:10 UTC).

## Limits

- Lab emulation with one server stack (rustls with `send_half_rtt_data`) and one client (rustls). No browser, middlebox or HTTP stack was tested, and neither was 0.5-RTT policy, i.e. data sent before the client is authenticated. In real deployments the trailer would be an HTTP/2 SETTINGS frame or an early stateless NewSessionTicket, in its own segment.
- Only a single forced tail loss was tested, plus GE 2 %. Not tested: a lost trailer, the lazy variant, a server TLP floor, other kex / certificate / MTU combinations, and kernels other than 6.12.93.

## Data (`data/srv-trailer/`)

- `srv-trailer-trials.csv.gz`: per-trial CSV of the analysed population (100,128 rows; the script's `--csv-out`).
- `srv-trailer-workers.tar.zst`: all 28 worker SQLite databases (zstd −19, 22 MB). `srv-trailer-worker-dbs.sha256` holds their SHA-256s.
- `srv-trailer-calibration.db.gz`: the calibration database. Its pcaps (5.7 MB) stay on the box.
- `srv-trailer-analysis.json`: the script's `--json`.
