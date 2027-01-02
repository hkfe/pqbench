# PRELIMINARY: a PQ-sized server initial window (`iw_fit`), netns lab

**Status: PRELIMINARY / exploratory. Not pre-registered. Lab only (Azure devbox, netns + netem, no bandwidth limit).**
102,144 measured handshakes, 28 parallel workers, all 5 waves complete in every worker. Run 2027-01-02 11:01-11:52 UTC
(50.4 min, natural end, no failed workers), code and configs as committed in `c355207` (the box copy has no `.git`; the
analysis scripts were edited afterwards and are in the PR). Several analyses below were added after seeing the data and are
marked **post hoc**.

## Question

With ML-DSA certificate chains the server's first flight can exceed TCP's initial congestion window (IW10, 10 x 1448 =
14,480 B at MSS 1448). The server then sends 10 segments and must wait for ACKs before sending the rest: one extra round trip
on **every** handshake, lossy or not. Does sizing the server's initial window to the flight, `initcwnd = ceil(flight_bytes /
MSS) + 1` on the server's route to the client, remove that round trip and lower the **mean** handshake time over a population
of conditions? Does the bigger burst cost anything under loss? And how does it combine with the existing fixes `ack_hold2` and
`srv_trailer`?

## What was built (DESIGN section 13.48, schema v11)

* Arms `iw_fit`, `iw_fit_ack_hold2`, `iw_fit_srv_trailer`: a Python-side modifier like the tail guard. The two
  `pqbench-core` processes run the **core arm** (`base`, `ack_hold2`, `srv_trailer`), so there is no Rust change and the
  binary is the one already built for the `srv_trailer` test.
* Before **every** trial of a sweep that contains an `iw_fit` arm the orchestrator re-installs the server namespace's
  connected route (`ip -n <server_ns> route replace <subnet> dev <veth> proto kernel scope link src <ip> [initcwnd N]`) and
  reads it back (a mismatch aborts the sweep). Non-iw arms get the route **without** the metric, so the control is never left
  wide by the previous trial. `N = max(10, ceil(flight_bytes / MSS) + 1)`: the window is never lowered below the default, so a
  flight that already fits IW10 runs exactly as the control (those cells are a built-in placebo).
* `flight_bytes` per chain comes from a new sweep key `iw_fit_flight_bytes` (`"kex|cert|depth": bytes`), measured in the pilot.
* No `initrwnd` is set: the client's SYN advertises 64,240 B (pcap, every trial of the pilot), far above any flight here.
* New column `trials.server_initcwnd` (read-back; CHECK 1..1000; NULL when the sweep has no iw arm), arm CHECK rebuilt
  (schema v11, migration v10 to v11 tested). 15 new tests in `tests/test_iw_fit.py` plus updated migration tests; the
  Python suite passes on the Mac checkout (`tests/test_runner.py::test_client_exit2_is_config_error` is flaky on macOS and
  fails on clean `main` too). The suite was started on the box but not run to completion; the Rust tests were not run.
* **The harness cannot combine `ack_hold2` with `srv_trailer`** (one arm enum value each, one core arm per process). The
  requested `iw_fit + ack_hold2 + srv_trailer` arm was therefore **not run**. Instead the design is a 2 x 3 factorial:
  {default window, fitted window} x {no fix, `ack_hold2`, `srv_trailer`}.

## What ran

Pilot (`configs/sweeps/sweep-iw-fit-pilot.yaml`, one worker, 22 trials per cell and arm of which 20 measured, pcaps retained): measured the
server's first flight per chain and checked the burst on the wire. Main run (`configs/sweeps/sweep-iw-fit.yaml`,
`scripts/devbox/run_iw_fit.sh`): 28 workers on CPUs 4-31 (private netns per worker, seeds 20270302+w, timer keeper off),
hybrid X25519MLKEM768 with the Chrome-like ClientHello layout of the trailer test (1,749 B, fallback X25519 share), MTU 1500.

| Factor | Levels |
|---|---|
| Chain | RSA-2048 depth 2 and 3 (classical); ML-DSA-44 depth 2 and 3. (Only ML-DSA-44 exists in the fixtures; depth 1 to 3.) |
| First flight (pilot pcap, TCP payload) | RSA d2 3,255 B (3 segments), RSA d3 4,085 B (3), ML-DSA d2 11,819 B (9), **ML-DSA d3 15,849 B (11 segments, 1 more than IW10)** |
| RTT | 20 ms, 100 ms |
| Loss | 0 %, Gilbert-Elliott burst-2 at 2 % |
| Arms, interleaved in every block | `base`, `iw_fit`, `ack_hold2`, `iw_fit_ack_hold2`, `srv_trailer`, `iw_fit_srv_trailer` |
| Fitted window `N` | 12 on ML-DSA d3, 10 on the other three chains (identical to the control) |

16 cells (4 chains x 2 RTT x 2 loss), 1,064 measured trials per arm per cell (38 per worker, 2 warm-up discarded per cell and
arm, 5 waves). Metric: the harness's `handshake_ns` (client side, TCP connected to handshake complete: it is 1 RTT plus
processing when the flight arrives in one burst, 2 RTT when the server waits for ACKs). A failed trial is imputed at the 20 s
timeout (38 of 102,144, all in 2 % cells; see below). Excess = handshake minus the median of the `base` arm at 0 % loss
for the same RTT and chain.

Validity check against the single-worker pilot (0 % loss, `base`): medians agree within 0.2 ms in every chain and RTT (for
example ML-DSA d3: 40.77 / 201.06 ms in the pilot, 40.7 / 200.9 ms in the 28-worker run).

## Manipulation check: the flight leaves in one burst, or is split by an ACK wait

From the **pilot** pcaps (captured on the client veth; 20 trials per cell and arm, RTT 20 and 100 ms; table in
`iw-fit/manipulation-check-pcap.tsv`, timelines in `iw-fit/timelines-sample.txt`). A flight is split when two consecutive server
data segments are more than 0.5 RTT apart.

| Chain | Arm | Segments in the flight | Flight in one burst | Gap before the last segment | Handshake median (RTT 20 / 100) |
|---|---|---|---|---|---|
| ML-DSA d3 | `base` | 11 (first burst **10**) | **0 of 20** at both RTTs | 20.0 ms / 100.1 ms (= 1 RTT) | 40.8 / 201.1 ms |
| ML-DSA d3 | `iw_fit` | 11 (first burst 11) | **20 of 20** at both RTTs | 0.01 ms | 20.9 / 101.1 ms |
| ML-DSA d2 (9 segments) | both | 9 | 20 of 20 | 0.01 ms | 20.8 / 101.0 ms |
| RSA d2, d3 | both | 3 | 20 of 20 | 0.01 ms | 21.1 / 101.3 ms |

In the base ML-DSA d3 flight ten 1,448 B segments leave back to back, then the eleventh (1,369 B) leaves exactly one RTT later,
when the first ACK returns. With the fitted window all eleven leave together. The pilot ran before the measured-flight table was
in the config, so its `iw_fit` used the model's default window (15 on d3, 11 on d2); the main run used the measured values (12, 10).
The main run kept no pcaps (disk). Its evidence is the per-trial read-back (`server_initcwnd` = 10 on every non-iw trial, 12 on
every iw trial of ML-DSA d3, 10 on iw trials of the other chains, no exceptions) and the handshake distribution itself: at
0 % loss the handshake on ML-DSA d3 is a single narrow mode at 2 RTT (base) or 1 RTT (`iw_fit`): the 99th percentile is 40.9 / 21.0 ms
(RTT 20) and 201.1 / 101.2 ms (RTT 100) for base / `iw_fit`, within 0.3 ms of the median. The manipulation check passes.

## Results

All CIs are 95 % percentile bootstrap intervals (B = 2,000, each cell and arm resampled independently within worker x wave
strata). No multiplicity correction. Full tables: `iw-fit/analysis-iw-fit.txt` (failures imputed at 20 s) and
`iw-fit/analysis-iw-fit-successful-only.txt` (**post hoc** second view without the 38 failed trials), with the same content as JSON.
Per-trial data: `iw-fit/trials.csv.gz`.

### 0 % loss: minus one RTT on the chain that overflows IW10, nothing elsewhere

Medians equal means here (spread under 0.3 ms). Difference = `iw_fit` minus `base`, ms.

| RTT | Chain | base median | iw_fit median | Difference of means [95 % CI] |
|---|---|---|---|---|
| 20 | RSA-2048 d2 | 21.1 | 21.1 | +0.00 [+0.00, +0.01] |
| 20 | RSA-2048 d3 | 21.1 | 21.1 | -0.00 [-0.00, +0.00] |
| 20 | ML-DSA-44 d2 | 20.7 | 20.7 | +0.00 [-0.00, +0.01] |
| 20 | **ML-DSA-44 d3** | **40.7** | **20.8** | **-19.90 [-19.90, -19.89]** |
| 100 | RSA-2048 d2 | 101.2 | 101.2 | -0.00 [-0.01, +0.01] |
| 100 | RSA-2048 d3 | 101.2 | 101.2 | +0.00 [-0.00, +0.01] |
| 100 | ML-DSA-44 d2 | 100.9 | 100.9 | +0.00 [-0.01, +0.01] |
| 100 | **ML-DSA-44 d3** | **200.9** | **100.9** | **-99.96 [-99.97, -99.95]** |

This matches the expectation: about -1 RTT (19.9 and 99.96 ms) when the flight exceeds IW10, about 0 otherwise. The ML-DSA d2 flight
(9 segments, 11.8 KB) fits in IW10 with one segment to spare, so it is a boundary control, not a win. The combined arms do the same
(`iw_fit_ack_hold2` and `iw_fit_srv_trailer` minus their counterpart: -19.90 and -19.89 ms at RTT 20, -99.97 and -99.95 ms at RTT 100,
ML-DSA d3); `ack_hold2` and `srv_trailer` alone change nothing at 0 % loss (at most +0.02 ms, the trailer's 23 bytes).

### 2 % GE burst-2 loss

Medians are the no-loss values (most connections see no loss), so the medians show the same -1 RTT on ML-DSA d3 and 0 elsewhere.
The means are dominated by rare 200 ms to 1 s recoveries and 20 s failures. Mean excess is relative to the `base` arm's 0 % median, so
on ML-DSA d3 the `iw_fit` excess has the -1 RTT built in. Difference = `iw_fit` minus `base`, mean handshake, ms.

| RTT | Chain | Median base / iw_fit | Mean excess base / iw_fit, successful only | Difference, successful only [CI] | Difference, failures imputed [CI] |
|---|---|---|---|---|---|
| 20 | RSA-2048 d2 | 21.1 / 21.1 | 11.0 / 18.6 | +7.6 [-4.3, +23.1] | -11.2 [-51.0, +17.5] |
| 20 | RSA-2048 d3 | 21.1 / 21.1 | 20.9 / 22.8 | +1.9 [-13.6, +16.0] | +1.9 [-13.1, +17.3] |
| 20 | ML-DSA-44 d2 | 20.8 / 20.8 | 33.1 / 30.5 | -2.5 [-27.3, +20.1] | -2.5 [-27.3, +20.1] |
| 20 | **ML-DSA-44 d3** | 40.7 / 20.8 | 18.3 / 34.8 | +16.5 [-16.9, +57.1] | +53.9 [+1.9, +122.7] |
| 100 | RSA-2048 d2 | 101.2 / 101.2 | 20.9 / 41.0 | +20.2 [-2.3, +47.9] | -17.2 [-71.9, +32.6] |
| 100 | RSA-2048 d3 | 101.2 / 101.2 | 34.3 / 52.1 | +17.8 [-7.7, +46.6] | +36.4 [-1.4, +87.1] |
| 100 | ML-DSA-44 d2 | 100.9 / 100.9 | 55.3 / 48.4 | -6.9 [-36.8, +24.4] | -6.9 [-37.3, +23.4] |
| 100 | **ML-DSA-44 d3** | 200.9 / 100.9 | 43.7 / -46.9 | **-90.6 [-114.1, -67.8]** | -34.6 [-89.4, +33.1] |

The three identical-window cells per RTT (RSA d2, d3, ML-DSA d2) show differences of up to +20 ms with nominal CIs that mostly
include 0, although `iw_fit` and `base` ran the same window there: that is the noise level of a mean of a heavy-tailed
distribution at 1,064 trials. Any 2 % loss mean difference below about 20 ms in a single cell is not distinguishable from zero.
The only 2 % cell with a clear mean effect is ML-DSA d3 at RTT 100 ms (-90.6 ms, against -100 ms at 0 % loss). At RTT 20 ms on
ML-DSA d3 the mean moved the other way (+16.5 ms successful only, wide CI), which is within the placebo noise.

### Does the bigger burst cost anything under loss? (post hoc)

Loss-induced excess of an arm = its mean at 2 % loss minus its own mean at 0 % loss (same RTT, chain). The cost of the window is the
iw arm's loss-induced excess minus its counterpart's (`iw_fit` vs `base`, `iw_fit_ack_hold2` vs `ack_hold2`,
`iw_fit_srv_trailer` vs `srv_trailer`), averaged over cells and pairs. The cells where the window is identical to the control act as a placebo.

| Cells | Successful trials only [CI] | Failures imputed at 20 s [CI] |
|---|---|---|
| Window differs (ML-DSA d3, 2 RTT x 3 arm pairs) | **+6.3 ms [-3.7, +16.8]** | +25.0 ms [+5.5, +45.9] |
| Window identical (placebo, 18 cell-pairs) | +2.4 ms [-3.5, +8.5] | +2.4 ms [-8.8, +14.5] |

Among trials that completed, a loss cost of the fitted window is not shown: the point estimate is a few ms (about a tenth of the
60 ms per-connection benefit on these cells at 0 % loss) with an interval that includes 0 and the placebo. The failures-imputed
estimate excludes 0, but it rests on ten rare events: of the 38 failed trials (0.04 %) on ML-DSA d3 **8 were iw arms and 2 were non-iw arms**
(12,768 trials each; the four non-d3 chains: 14 and 14 of 38,304). A split of 8 vs 2 has a two-sided binomial p of about 0.11
(post hoc, one of several looks). It is the one place a real cost (an iw-sized burst that more often ends in a 20 s timeout) could
hide, and this experiment is far too small to settle it. Net effect on ML-DSA d3 at 2 % loss: `iw_fit` minus `base` is +16.5 ms (RTT 20) and -90.6 ms (RTT 100) on
successful trials, mean -37.1 ms, against -59.9 ms at 0 % loss; with failures imputed +53.9 and -34.6 ms. Pooled over all four d3 cells (both
loss levels) it is -48.5 ms [-58.7, -36.4] on successful trials and -25.1 ms [-45.3, -1.4] with failures imputed.

### Population-style pooled mean and the combined arms

Equal-weight mean of the 16 cell means (a hand-picked "population": 1 in 4 chains overflows IW10, half the cells lossy). Mean handshake, ms.

| Arm | Failures imputed [CI] | Successful only (post hoc) [CI] |
|---|---|---|
| `base` | 94.3 [90.3, 98.9] | 90.8 [88.6, 93.2] |
| `iw_fit` | 88.1 [82.0, 95.1] | 81.1 [77.3, 84.9] |
| `ack_hold2` | 102.5 [95.9, 109.3] | 95.5 [91.8, 100.0] |
| `iw_fit_ack_hold2` | 87.6 [81.2, 94.9] | 77.0 [74.6, 80.0] |
| `srv_trailer` | 97.1 [91.4, 103.6] | 89.0 [86.8, 91.5] |
| `iw_fit_srv_trailer` | 85.5 [79.2, 92.2] | 77.3 [74.4, 81.1] |

| Difference of pooled means, ms | Failures imputed [CI] | Successful only [CI] |
|---|---|---|
| `iw_fit` - `base` | -6.3 [-14.1, +2.2] | **-9.7 [-14.2, -5.2]** |
| `iw_fit_ack_hold2` - `ack_hold2` | **-14.9 [-24.3, -5.4]** | **-18.5 [-23.3, -13.8]** |
| `iw_fit_srv_trailer` - `srv_trailer` | **-11.6 [-21.0, -2.5]** | **-11.6 [-15.5, -7.5]** |
| `iw_fit_ack_hold2` - `base` | -6.8 [-14.7, +1.5] | -13.8 [-17.3, -10.1] |
| `iw_fit_srv_trailer` - `base` | -8.8 [-16.6, -0.8] | -13.5 [-17.5, -9.2] |
| `ack_hold2` - `base` | +8.2 [-0.0, +16.3] | +4.7 [+0.1, +9.9] |
| `srv_trailer` - `base` | +2.8 [-4.8, +10.5] | -1.8 [-5.0, +1.4] |

Split by loss (same pooling, 8 cells each): at 0 % loss `iw_fit` is exactly -15.0 ms (= -1 RTT on 2 of 8 cells: (19.9 + 99.96) / 8) in
every arm pair, CI width under 0.02 ms. At 2 % loss `iw_fit` - `base` is +2.5 ms [-13.2, +19.4] (imputed) or -4.5 ms [-13.4, +4.6]
(successful only), where -15 ms would be expected if the loss cells kept the whole 0 % benefit: consistent with a retained benefit plus noise
and with a few ms of loss cost, not distinguishable from either. By RTT: RTT 100 ms pools to -15.3 [-27.3, -2.6] (imputed) / -19.9 [-26.4, -13.3]
(successful only); RTT 20 ms to +2.8 [-6.3, +12.5] / +0.4 [-5.5, +6.6].

What this says about the fixes: the -1 RTT of the fitted window and the effect of `ack_hold2` or `srv_trailer` look additive, and the
window is the only one of the three with a measurable mean effect in this population. `ack_hold2` alone is nominally +4.7 ms [+0.1, +9.9]
(successful only) or +8.2 [-0.0, +16.3] (imputed) **worse** than `base` here (the earlier population test found its mean effect
effectively unchanged, +0.5 ms), but the placebo cells show nominally "significant" differences of the same size (for example `iw_fit` - `base` on RSA d2 is
+6.9 [+0.3, +14.7] successful only, where the window is identical), so this is not a finding against `ack_hold2`. The 0 % cells confirm that
neither fix costs anything when nothing is lost.

### Failures

38 of 102,144 trials failed (timeouts, I/O; all in 2 % cells): `base` 3, `iw_fit` 6, `ack_hold2` 6, `iw_fit_ack_hold2` 9, `srv_trailer` 7,
`iw_fit_srv_trailer` 7 (of 17,024 each). There is no sign of an iw-specific excess outside ML-DSA d3 (14 iw vs 14 non-iw) and a weak
one on ML-DSA d3 (8 vs 2, above). Each failure adds 18.8 ms to a cell mean when imputed at 20 s, which is why the imputed means are noisy.

## Limitations

1. **Emulated path without a bottleneck.** No bandwidth limit, no queue, loss is random (Gilbert-Elliott). The main real-world cost of a
   larger initial window, the burst itself overflowing a buffer (and congestion loss that follows), cannot occur here. "No loss cost" means
   "no cost from random loss hitting a slightly longer burst", not "safe to deploy".
2. **One flight that just overflows.** Only ML-DSA-44 exists; depth 3 has an 11-segment flight, one more than IW10. The -1 RTT is measured for
   that case only. Larger PQ chains (ML-DSA-65/87, or more SCTs) would cost base two or more round trips and are the more interesting case.
3. **The "population" is hand-made.** Sixteen cells, equal weights, one overflowing chain in four. The pooled -6 to -10 ms mean is the product
   of that weighting; it is not an estimate for real traffic. Real savings scale with the share of connections whose flight exceeds the window.
4. **Mean of a heavy-tailed variable.** 38 rare failures move the means by more than the effect in lossy cells. Both the imputed and the
   successful-only view are shown; the second was added after seeing the data. Bootstrap CIs are nominal: identical-window placebo cells produce
   nominal "significant" differences of 5 to 9 ms at 2 % loss, and no multiplicity correction was applied. Treat any 2 % loss mean difference
   under about 10 ms as noise. The loss-cost analysis and the failure counts (8 vs 2) are post hoc.
5. **No `ack_hold2` + `srv_trailer` + `iw_fit` arm.** The harness cannot combine the two existing fixes, so only pairs with the window were run.
6. **Receive side and client diversity.** The client advertises 64 KB in the SYN (Linux default); a client with a smaller initial receive window
   would cap the burst and `initrwnd` would matter. One client stack (rustls on Linux 6.12), TLS 1.3, no resumption, no HelloRetryRequest.
   Server-side pacing (`fq`) and TCP metrics caching were not examined; the route metric applies to new connections only.
7. **Flight sizes were hard-coded from the pilot** (`iw_fit_flight_bytes`); a real deployment needs the size per certificate chain and a way to
   know the client can take it. The pilot's own manipulation check used a different window (15) from the main run (12).
8. **Single run, single box**, one kernel, one emulation; no replication, no pre-registered primary test. Timer keeper off; the parallel run
   agrees with the single-worker pilot to 0.2 ms at 0 % loss, so interference between workers is small at 0 % loss. No inference beyond this lab.

## Prior art and contribution

A larger initial window (IW10, RFC 6928) and per-route `initcwnd` / `initrwnd` (`ip route`) are established techniques, and operators such as CDNs
tune them per destination. That a long post-quantum certificate chain overflows IW10 and costs a round trip is also known. This was not re-surveyed
in this run and no novelty is claimed for the mechanism. The contribution is the measurement inside this harness: the exact one-RTT effect for an
ML-DSA-44 chain that overflows IW10 by one segment (19.90 ms at RTT 20, 99.96 ms at RTT 100), the absence of any effect on chains that fit,
a placebo-checked look at the cost under random burst loss, and its additivity with `ack_hold2` and `srv_trailer`. Unlike those two, which repair lost
packets, this changes a deterministic cost paid by every connection.

## Files

* Code: `pqbench/profiles.py`, `pqbench/netns.py` (`set_server_initcwnd`), `pqbench/sweep.py` (`server_initcwnd_for`, `_set_server_iw`),
  `pqbench/storage/*` (schema v11), `tests/test_iw_fit.py`, DESIGN section 13.48.
* Configs: `configs/sweeps/sweep-iw-fit-pilot.yaml`, `configs/sweeps/sweep-iw-fit.yaml`; launcher `scripts/devbox/run_iw_fit.sh`.
* Analysis: `scripts/analyse_iw_fit.py` (`--drop-failures` for the second view), `scripts/analyse_iw_fit_pcap.py`.
* Data (`docs/swarm/prelim/iw-fit/`): `trials.csv.gz` (102,144 measured trials), `analysis-iw-fit.{txt,json}`,
  `analysis-iw-fit-successful-only.{txt,json}`, `manipulation-check-pcap.{tsv,json}`, `timelines-sample.txt`.
* Box time: pilot 10:55-11:02 UTC, main run 11:01:36-11:52:01 UTC (28 workers on CPUs 4-31), analysis on CPUs 0-3 afterwards.
  Workspaces left on the box: `~/work/adam/pqbench-iw` and `~/work/adam/data-iw` (raw per-worker databases, 461 MB). No netns, tc
  state, routes (they lived in the workers' namespaces) or processes remain.
