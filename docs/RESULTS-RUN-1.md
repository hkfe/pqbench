# pqbench run #1 — results and verdicts

**What this is:** the findings-and-verdicts document for run #1 — every headline number re-derived
from the database, with the queries, and the threats to validity stated in full.
**Who it is for:** anyone about to cite, review, re-derive or build on a run #1 result; read
`docs/HANDOFF.md` first if you are picking the whole project up cold.

**Dataset:** `run_id = 1` in `results.db` (63 MB, 15,000 trials, 15,000 pcaps under `runs/1/pcaps/`,
138 MB). **Written:** 2026-09-21. **Status of the dataset:** complete, zero failures, and **pre-fix** —
see §5, which is a threat to validity you must read before you use §2's key-exchange verdict for anything.

> ### Where this run sits, and the one caveat that travels with every number in it
>
> **This run is part of the BASELINE, which is what the project claims.** The baseline is the harness
> plus this run and the post-fix MTU sweep in `docs/RESULTS-CLIFF.md` — which is the headline result, and
> which this run's design motivated. The `base` vs `rto_low` recovery-arm run in `results-arms.db`
> (`docs/RESULTS-ARMS.md`) is a **worked example** showing the harness can evaluate an intervention
> against a control; it is **not** the project's optimisation, and that optimisation is still to be
> designed and built by the author (`docs/ADDING-AN-OPTIMISATION.md`). Nothing in this document depends
> on that arm.
>
> **Two results, two different standings — state both whenever you cite this run.** The
> **certificate** verdict stands: ML-DSA-44 raises the retransmission rate **7.87 % → 11.11 %, +3.24 pp,
> z = 5.75**, and it survives the pre-fix defect comfortably (a ~4-segment difference against an
> artefact that costs ~1 segment of sensitivity). The **key-exchange** verdict is **NOT RESOLVED** — never
> "no effect", never "null", never "the key exchange is free". Its effect size sits exactly in the range
> the `tcp_min_tso_segs = 2` artefact could mask (§5), and post-fix, with MTU swept, `cliff.db` measures
> **+3.43 pp** once the post-quantum ClientHello splits. The rule: **quote §2's certificate number
> freely; quote §2's key-exchange number only with "pre-fix, NOT RESOLVED" attached.**
>
> **No number, statistic, query or conclusion below this box has been changed.** Three verdict
> *labels* were tightened to match this rule — Verdict 1's heading and §7's item 2 now read **NOT
> RESOLVED** where they read "not significant" — and a pointer to the post-fix result was added beside
> each. The arithmetic is untouched.

## How to read the provenance tags

Every number in this document carries one of three tags. Nothing is asserted without one.

| Tag | Meaning |
|---|---|
| `[DB]` | Computed by the author of this document from `results.db` (read-only) or from `runs/1/pcaps/`. The query or script is in Appendix A and can be re-run. |
| `[BRIEF]` | Taken from the project handoff brief / `docs/IMPLEMENTATION-NOTES.md` / `docs/DESIGN.md` without independent re-derivation here. |
| `[BRIEF≠DB]` | The brief and the database disagree. Both figures are shown, and the database is treated as authoritative. There are **six** of these; they are collected in §6.4. Do not skip them. |

Latency is always reported as a **percentile** (p50 / p95 / p99). No mean of a latency appears in
this document. Loss is always reported as a **rate** (events / trials) with a Wald 95 % interval.

---

## 1. What was run, exactly

### 1.1 Identity and provenance `[DB]`

| Field | Value |
|---|---|
| `run_id` | 1 |
| `status` | `finished` |
| `started_at` | 2026-09-20T18:51:20Z |
| `finished_at` | 2026-09-20T21:53:55Z |
| Duration | **3 h 02 m 35 s = 10,955 s** (0.730 s per trial) |
| First trial began | 2026-09-20T18:51:32.964169Z |
| Last trial began | 2026-09-20T21:53:54.399357Z |
| `git_commit` | `uncommitted` — **the code was not under version control when this ran** (see §6.2) |
| `plan_seed` | 2116275230 |
| `pqbench_version` | 0.1.0 |
| `rustls_version` / provider | 0.23.45 / aws-lc-rs 1.18.1 |
| `kernel_version` | 6.18.33.2-microsoft-standard-WSL2 |
| `cpu_model` / cores | 13th Gen Intel(R) Core(TM) i9-13900F / 32 logical |
| `wsl_version` / `python_version` / `tcpdump_version` | 2.7.14.0 / 3.14.4 / 4.99.6 |
| `hostname` | helios01k |
| `initcwnd` | 10 |
| `capture_point` | `veth-c-post-qdisc` |
| `timestamp_precision` | `nano` |
| `loss_model` | `per_direction` |
| `delay_model` | `rtt_split_half_per_direction` |
| `ac_power` | `unknown` — **not recorded.** A thermal/P-state excursion during the run cannot be excluded from the record (it would not affect §2's verdicts, which are loss-event *counts*, but it is an unverified condition). |
| `notes` | `default grid; tcp_metrics_policy=flush_per_trial; calibration=/home/heliosfr/pqbench/calibration.json` |

Note what the `notes` field does **not** contain: `segmentation_guard=one_segment_per_skb/v1`. That
absence is the machine-checkable marker that this is a pre-fix dataset (§5, §6.3).

### 1.2 The grid `[DB]` (`runs.sweep_config_json`, verbatim)

| Axis | Values | Levels |
|---|---|---|
| Configured RTT (`latencies_ms`) | 0, 20, 50, 100, 200 ms | 5 |
| Jitter | 0 ms | 1 |
| Per-direction loss (`losses_pct`) | 0, 0.5, 1, 2, 5 % | 5 |
| Key exchange (`kex_configs`) | `classical`, `hybrid`, `pq_only` | 3 |
| Certificate (`cert_profiles`) | `ecdsa_p256`, `mldsa44` | 2 |
| Chain depth (`chain_depths`) | **1 only** | 1 |
| MTU | 1500 | — |
| Bandwidth limit | none (`null`) | — |
| Repetitions per cell | 100, of which the first **10** in shuffled order are `is_warmup=1` | — |
| pcap per trial | yes (`pcap: true`); per-packet rows: **no** (`capture_packets: false`) | — |
| RTT tolerance | `max(2.0 ms, 10 % × configured)` | — |
| Loss probe | on, 1000 replies per lossy block | — |
| Per-trial timeout | 20 s | — |

Codenames are display labels only; the database stores the canonical config names. `[BRIEF]`
Sparrow = `classical` = X25519 (`0x001d`), Osprey = `hybrid` = X25519MLKEM768 (`0x11ec`),
Falcon = `pq_only` = MLKEM768 (`0x0201`). "Falcon" here is the key-exchange codename and has
nothing to do with the FN-DSA/Falcon signature scheme.

### 1.3 Counts, and the negative checks `[DB]`

| Check | Result |
|---|---|
| Trials stored | 15,000 = 5 × 5 × 3 × 2 × 1 × 100 exactly |
| Warm-ups (excluded everywhere below) | 1,500 |
| **Measured trials** | **13,500** |
| Failed trials (`success = 0`) | **0** |
| Cells (profile × kex × cert × depth) | 150, and **every one has exactly 90 measured trials** |
| Distinct emulation profiles | 25 |
| Emulation blocks verified | **25 / 25 with `ok = 1`** |
| Trials with a usable capture (`capture_ok = 1`) | **15,000 / 15,000** |
| tcpdump frames dropped by the kernel | **0** (sum and max over all 15,000 captures) |
| Foreign frames in any capture | **0** |
| TLS version / cipher / handshake kind | `TLSv1_3` / `TLS13_AES_128_GCM_SHA256` / `Full` on **all 15,000** |
| HelloRetryRequest | **0** trials — every key exchange was negotiated in one round trip, as intended |
| SYN MSS | 1460 on all 15,000; `client_tcpi_snd_mss` = 1448 on all |
| Negotiated group matches the configured arm | yes, 5,000 trials each at codepoints 29 / 4588 / 513 |
| Certificate chain sent | `cert_chain_len = 1` on all 15,000 (depth 1, root never sent) |

Group counts are 5,000 per arm across the whole run and 4,500 per arm after warm-up removal;
1,800 per (kex × cert) on lossy profiles. Nothing is unbalanced anywhere.

### 1.4 Execution order `[DB]`

Blocks ran in an order shuffled by `plan_seed = 2116275230`, not in grid order — the first block
executed was (100 ms, 1 %) and the last was (100 ms, 0 %). This matters: it means a slow drift in
machine state during the 3 hours cannot align with a grid axis. Per-block spans ran from 3 m 25 s
(0 ms, 0 % loss) to 14 m 50 s (200 ms, 5 % loss). Per-trial wall clock, p50 / p95:
0.338 / 0.540 s at 0 ms, 0.423 / 0.664 s at 20 ms, 0.541 / 0.876 s at 50 ms,
0.744 / 1.157 s at 100 ms, 1.147 / 2.112 s at 200 ms. No trial approached the 20 s timeout.

### 1.5 The emulation actually did what it was told `[DB]`

All 25 blocks passed the pre-block ping check. Measured median RTT against configured, from
`profile_verifications` (five blocks per latency, one per loss level):

| Configured RTT | Tolerance | Measured medians (ms) | Measured minima (ms) | mdev (ms) | Reply-line resolution |
|---|---|---|---|---|---|
| 0 ms | ±2.0 | 0.0355, 0.0355, 0.037, 0.047, 0.056 | 0.028 – 0.039 | 0.007 – 0.015 | 0.001 ms |
| 20 ms | ±2.0 | 20.101, 20.105, 20.200, 20.200, 20.200 | 20.101 – 20.121 | 0.028 – 0.055 | 0.1 ms |
| 50 ms | ±5.0 | 50.100, 50.100, 50.100, 50.200, 50.200 | 50.066 – 50.132 | 0.018 – 0.083 | 0.1 ms |
| 100 ms | ±10.0 | 100.080, 100.087, 100.114, 100.114, 100.136 | 100.080 – 100.136 | 0.025 – 0.276 | 1 ms |
| 200 ms | ±20.0 | 200.060, 200.093, 200.097, 200.105, 200.117 | 200.060 – 200.117 | 0.031 – 0.152 | 1 ms |

The worst deviation anywhere is **+0.200 ms at a configured 20 ms** (+1.0 % relative); every other
block is inside +0.14 ms absolute. The `rtt_quantum_ms` column records ping's print resolution per
block, which is why the 100 ms and 200 ms medians equal their minima — at 1 ms reply-line resolution
the median order statistic is not more precise than the minimum (this is the bug-2 fix from
`IMPLEMENTATION-NOTES`, working as designed, not a measurement artefact).

An **independent** RTT measurement confirms it, from the kernel's own `TCP_INFO` inside the
handshake rather than from ping — `client_tcpi_rtt_us`, p50 over the clean trials of each latency:
0.048 ms, 20.245 ms, 50.164 ms, 100.206 ms, 200.232 ms. Two unrelated instruments agree to within
0.25 ms at every rung.

---

## 2. The headline verdicts

All four are stated in terms of the **retransmission rate**: the fraction of measured trials in
which `client_tcpi_total_retrans + server_tcpi_total_retrans > 0`, i.e. in which either endpoint's
kernel reported at least one retransmission. This is the authoritative counter (§3.4 shows why the
pcap-derived count is not). Rates are pooled over all **lossy** cells (loss > 0): 3,600 measured
trials per key-exchange arm, 5,400 per certificate arm. Intervals are Wald 95 % on the difference of
two independent proportions; `z` is the two-proportion pooled-variance statistic; "significant"
means |z| ≥ 1.96 (two-sided α = 0.05).

### Verdict 1 — Post-quantum key exchange: **NOT RESOLVED** `[DB]`

*(Not significant at this sample size, on a grid fixed at MTU 1500, on pre-fix data whose sensitivity
to exactly this one-segment difference was later found to be roughly halved — §5. Report it as **NOT
RESOLVED**, never as "no effect". The table's per-arm `NOT SIGNIFICANT` cells are the statistical
label for the individual test, not the verdict on the question.)*

| Arm | Retransmitting trials | Rate (95 % CI) | Δ vs Sparrow | 95 % CI on Δ | z | Verdict |
|---|---|---|---|---|---|---|
| Sparrow (`classical`, X25519) | 327 / 3600 | **9.083 %** ±0.939 | — | — | — | baseline |
| Osprey (`hybrid`, X25519MLKEM768) | 347 / 3600 | **9.639 %** ±0.964 | **+0.556 pp** | ±1.346 | **0.81** | **NOT SIGNIFICANT** |
| Falcon (`pq_only`, MLKEM768) | 351 / 3600 | **9.750 %** ±0.969 | **+0.667 pp** | ±1.349 | **0.97** | **NOT SIGNIFICANT** |

Osprey vs Falcon: +0.111 pp ±1.367, z = 0.16 — **NOT SIGNIFICANT**.

Both post-quantum arms sit *above* the classical baseline, in the order
`classical < hybrid < pq_only`, which is the direction theory predicts — but **the effect is roughly
half the width of the interval the harness can resolve at this sample size** (§4.2), and the ordering
is not stable under slicing (in §3.1 Osprey falls *below* Sparrow at 100 ms and with an ECDSA
certificate, and Falcon falls below both at 1 % loss). This is **NOT RESOLVED** — a null at the
resolution achieved, not evidence of no effect. §4 quantifies the resolution; §5 explains why this
particular null is the one the segmentation bug could have manufactured. Post-fix, with the MTU swept
instead of held at 1500, the question *is* resolved in the other direction: `docs/RESULTS-CLIFF.md`
measures **+3.43 pp** once the post-quantum ClientHello stops fitting one segment.

### Verdict 2 — Post-quantum certificate: **SIGNIFICANT** `[DB]`

| Arm | Retransmitting trials | Rate (95 % CI) | Δ | 95 % CI on Δ | z | Verdict |
|---|---|---|---|---|---|---|
| `ecdsa_p256` | 425 / 5400 | **7.870 %** ±0.718 | — | — | — | baseline |
| `mldsa44` | 600 / 5400 | **11.111 %** ±0.838 | **+3.241 pp** | ±1.104 | **5.75** | **SIGNIFICANT** |

An ML-DSA-44 certificate makes a TLS 1.3 handshake **1.41× more likely to suffer a retransmission**
on a lossy link than an ECDSA P-256 certificate, on this grid. The effect is ~2.9× the interval
half-width and is present at every latency and every loss level (§3.2).

### Verdict 3 — Handshake latency is unchanged by key exchange: **NO DETECTABLE DIFFERENCE** `[DB]`

On clean links the median handshake time is set by the configured RTT and is the same for all three
key exchanges at every rung, to within 0.099 ms:

| Configured RTT | Sparrow p50 | Osprey p50 | Falcon p50 | max spread |
|---|---|---|---|---|
| 0 ms | 0.510 ms | 0.563 ms | 0.519 ms | 0.053 ms |
| 20 ms | 20.991 ms | 21.052 ms | 20.991 ms | 0.061 ms |
| 50 ms | 50.687 ms | 50.762 ms | 50.696 ms | 0.075 ms |
| 100 ms | 100.848 ms | 100.892 ms | 100.827 ms | 0.065 ms |
| 200 ms | 200.864 ms | 200.928 ms | 200.829 ms | 0.099 ms |

(n = 180 per cell; loss = 0 %.) TLS 1.3 completes in one round trip and the measured handshake time
tracks the configured RTT to within 1.1 ms at every rung. There is nothing to optimise in the
median. §3.5 shows the same thing for certificates.

### Verdict 4 — On a clean link there is nothing to measure at all: **CONFIRMED** `[DB]`

Across all **2,700** measured trials at 0 % loss: `client_tcpi_total_retrans +
server_tcpi_total_retrans = 0` in every one, pcap `retransmit_count` sums to **0**, and
`netem_drops_c2s + netem_drops_s2c` sums to **0**. Every configuration is identical on a lossless
link. All of §2's loss verdicts are therefore statements about the lossy half of the grid only.

---

## 3. Supporting evidence

### 3.1 Verdict 1 in detail — the key-exchange rate does not separate anywhere `[DB]`

By latency, pooled over the four lossy levels and both certificates (n = 720 per cell):

| Configured RTT | Sparrow | Osprey | Falcon |
|---|---|---|---|
| 0 ms | 58/720 = 8.06 % ±1.99 | 67/720 = 9.31 % ±2.12 | 68/720 = 9.44 % ±2.14 |
| 20 ms | 70/720 = 9.72 % ±2.16 | 78/720 = 10.83 % ±2.27 | 69/720 = 9.58 % ±2.15 |
| 50 ms | 62/720 = 8.61 % ±2.05 | 75/720 = 10.42 % ±2.23 | 65/720 = 9.03 % ±2.09 |
| 100 ms | 63/720 = 8.75 % ±2.06 | **51/720 = 7.08 % ±1.87** | 73/720 = 10.14 % ±2.20 |
| 200 ms | 74/720 = 10.28 % ±2.22 | 76/720 = 10.56 % ±2.24 | 76/720 = 10.56 % ±2.24 |

The sign of the Osprey–Sparrow difference **flips** at 100 ms (Osprey lower). Retransmission
probability has no causal dependence on RTT here — the flight sizes and the loss rate are what set
it — so the spread across these five rows is a direct read of the sampling noise: the Osprey column
ranges over 7.08–10.83 % with no physical reason to.

By loss level, pooled over all five latencies and both certificates (n = 900 per cell):

| Per-direction loss | Sparrow | Osprey | Falcon |
|---|---|---|---|
| 0.5 % | 17/900 = 1.89 % ±0.89 | 18/900 = 2.00 % ±0.91 | 22/900 = 2.44 % ±1.01 |
| 1 % | 44/900 = 4.89 % ±1.41 | 44/900 = 4.89 % ±1.41 | 41/900 = 4.56 % ±1.36 |
| 2 % | 84/900 = 9.33 % ±1.90 | 88/900 = 9.78 % ±1.94 | 92/900 = 10.22 % ±1.98 |
| 5 % | 182/900 = 20.22 % ±2.62 | 197/900 = 21.89 % ±2.70 | 196/900 = 21.78 % ±2.70 |

The rate scales with the configured loss as expected, and at every loss level the three arms are
inside each other's intervals. The 1 % row has Falcon *below* Sparrow. The full 25-profile × 3-arm
table is in Appendix B.

Splitting by certificate (n = 1,800 per cell, lossy only) shows the same non-separation twice over,
with no interaction:

| Certificate | Sparrow | Osprey | Falcon |
|---|---|---|---|
| `ecdsa_p256` | 140/1800 = 7.78 % ±1.24 | 136/1800 = 7.56 % ±1.22 | 149/1800 = 8.28 % ±1.27 |
| `mldsa44` | 187/1800 = 10.39 % ±1.41 | 211/1800 = 11.72 % ±1.49 | 202/1800 = 11.22 % ±1.46 |

With ECDSA, Osprey is *below* Sparrow. The certificate effect (rows) is visible by eye; the
key-exchange effect (columns) is not.

### 3.2 Verdict 2 in detail — the certificate effect is present in every slice `[DB]`

By loss level (n = 1,350 per cell):

| Per-direction loss | `ecdsa_p256` | `mldsa44` | Δ | 95 % CI | z | Verdict |
|---|---|---|---|---|---|---|
| 0.5 % | 25/1350 = 1.85 % | 32/1350 = 2.37 % | +0.52 pp | ±1.08 | 0.94 | not significant |
| 1 % | 50/1350 = 3.70 % | 79/1350 = 5.85 % | +2.15 pp | ±1.61 | **2.62** | **SIGNIFICANT** |
| 2 % | 109/1350 = 8.07 % | 155/1350 = 11.48 % | +3.41 pp | ±2.24 | **2.98** | **SIGNIFICANT** |
| 5 % | 241/1350 = 17.85 % | 334/1350 = 24.74 % | +6.89 pp | ±3.08 | **4.37** | **SIGNIFICANT** |

By latency, pooled over the four lossy levels (n = 1,080 per cell):

| Configured RTT | `ecdsa_p256` | `mldsa44` | Δ | 95 % CI | z | Verdict |
|---|---|---|---|---|---|---|
| 0 ms | 81/1080 = 7.50 % | 112/1080 = 10.37 % | +2.87 pp | ±2.40 | **2.34** | **SIGNIFICANT** |
| 20 ms | 98/1080 = 9.07 % | 119/1080 = 11.02 % | +1.94 pp | ±2.53 | 1.50 | not significant |
| 50 ms | 79/1080 = 7.31 % | 123/1080 = 11.39 % | +4.07 pp | ±2.45 | **3.25** | **SIGNIFICANT** |
| 100 ms | 77/1080 = 7.13 % | 110/1080 = 10.19 % | +3.06 pp | ±2.37 | **2.52** | **SIGNIFICANT** |
| 200 ms | 90/1080 = 8.33 % | 136/1080 = 12.59 % | +4.26 pp | ±2.58 | **3.23** | **SIGNIFICANT** |

**The sign is positive in all nine sub-slices** (4 loss × 5 latency), significant in 7 of 9, and
monotone in loss. This is what a real effect looks like at this sample size, and it is the contrast
against which §3.1's null should be judged: same data, same estimator, same n — one contrast
separates and the other does not.

### 3.3 Why: the byte and packet counts `[DB]`

Measured on the 2,700 clean (0 % loss, zero-retransmission) trials, so these are the uncontaminated
protocol sizes. Application-level TLS bytes, from the Rust core:

| Arm | ClientHello | Server first flight, ECDSA P-256 | Server first flight, ML-DSA-44 | Cert chain sent |
|---|---|---|---|---|
| Sparrow | **220 B** (all 900) | 753–756 B (mode 755, n = 223/450) | **6,701 B** (all 450) | 462 B / 4,059 B |
| Osprey | **1,404 B** (all 900) | 1,841–1,844 B (mode 1,843, n = 213/450) | **7,789 B** (all 450) | 462 B / 4,059 B |
| Falcon | **1,372 B** (all 900) | 1,810–1,812 B (mode 1,811, n = 219/450) | **7,757 B** (all 450) | 462 B / 4,059 B |

The ECDSA flights vary over a 3–4 byte range because a P-256 signature's DER encoding does; the
ML-DSA flights are byte-identical across all 450 trials each. **The deltas are exact regardless**:

- ClientHello, Osprey − Sparrow = 1404 − 220 = **+1,184 B** = the ML-KEM-768 encapsulation key.
- Server flight, Osprey − Sparrow = 7789 − 6701 = 1844 − 756 = **+1,088 B** = the ML-KEM-768 ciphertext.
- Osprey − Falcon = **+32 B in each direction** = Osprey's additional X25519 share.
- ML-DSA-44 − ECDSA P-256 server flight = 6701 − 756 = 7789 − 1844 = 7757 − 1812 = **+5,945 B**.
- ML-DSA-44 chain 4,059 B vs ECDSA P-256 chain 462 B at depth 1 = **+3,597 B**.

These match FIPS 203's key and ciphertext sizes exactly. And here is the number that explains both
verdicts — **wire frames per direction**, identical in every one of the 450 clean trials per cell:

| Arm | ECDSA: data frames c2s / s2c | ML-DSA: data frames c2s / s2c | ECDSA: total frames s2c | ML-DSA: total frames s2c |
|---|---|---|---|---|
| Sparrow | 3 / **2** | 4 / **6** | 7 | 11 |
| Osprey | 3 / **3** | 4 / **7** | 8 | 12 |
| Falcon | 3 / **3** | 4 / **7** | 8 | 12 |

The **s2c** columns are identical in all 450 clean trials of every cell. The **c2s** column is not
quite: `data_packet_count_c2s` is 3 in 436/450 Osprey+ECDSA and 439/450 Falcon+ECDSA trials and 4 in
the remaining 14 and 11 (the client's small records are merged by `tcp_autocorking`, so the split
varies); every other cell is uniform. The mode is what the table shows, and the conclusion — the
post-quantum key exchange adds **no** c2s frame — is unaffected.

`max_packet_size` is 1,514 B (a full Ethernet frame) for every arm except Sparrow+ECDSA (819–822 B).
`server_flight_aligned = 1` on **14,650 of 15,000** trials (13,177 of the 13,500 measured): the
server's flight ends on a record boundary except in the **350** trials the pcap flagged
`FLIGHT_MISMATCH` (323 of them measured — see §3.4), which are lossy trials whose reconstructed
flight boundary was torn by retransmission. On every clean trial it is 1.

So:

- **The post-quantum key exchange adds exactly one server-to-client data frame** (2 → 3 with ECDSA,
  6 → 7 with ML-DSA) and **zero** client-to-server frames: the 1,404 B ClientHello still fits inside
  one 1,448-byte segment. One extra exposed frame out of 7–12 is a ~+8–14 % relative increase in
  loss exposure, i.e. ~+0.8–1.4 pp of absolute retransmission rate at the ~9 % baseline. That is
  *below* the ±1.35 pp the harness resolves (§4). The null in Verdict 1 is exactly what a correct
  harness with this sample size would produce whether or not the effect is real.
- **The post-quantum certificate adds four server-to-client data frames** (2 → 6, +200 %). That is
  well above the resolution, and it is what Verdict 2 measures.

### 3.4 Which retransmission counter, and why `[DB]`

The two available counters disagree, so the choice matters and has to be justified. Over the 10,800
measured lossy trials:

| | pcap says 0 | pcap says ≥ 1 |
|---|---|---|
| `TCP_INFO` says 0 | 9,620 | **155** |
| `TCP_INFO` says ≥ 1 | **767** | 258 |

`TCP_INFO` reports a retransmission in 1,025 trials; the pcap heuristic in 413. The 767 disagreements
in the lower-left are structural, not noise: **the capture sits on `veth-c` post-qdisc**, so a
retransmission that netem itself dropped never reaches the capture point — in the c2s direction
because the drop happens upstream of the capture, and in the s2c direction because it happens at the
far end. The kernel's own counter cannot miss its own retransmissions. The 155 in the upper-right are
the pcap classifier calling a reordered or otherwise duplicated segment a retransmission when the
sender never retransmitted.

`TCP_INFO` is therefore used for every rate in this document. Using the pcap counter instead would
give 134 / 133 / 146 of 3,600 for Sparrow / Osprey / Falcon — the same null, on a third of the
events, so the choice does not rescue Verdict 1 either way.

Supporting pcap totals over lossy trials, for completeness: 556 pcap-visible retransmissions,
549 duplicate ACKs, 946 out-of-order segments; `TCP_INFO` totals 704 client-side and 1,299
server-side retransmissions.

**Capture anomalies `[DB]`.** 359 of all 15,000 captures carry a non-empty `capture_issues`:
`FLIGHT_MISMATCH` on 350, `ICMP_SEEN` on 8, `NO_CLOSE` on 2. Restricting to the 13,500 **measured**
trials leaves **323** `FLIGHT_MISMATCH`. Every one of those 323 is on a lossy profile (190 at 5 %,
74 at 2 %, 47 at 1 %, 11 at 0.5 % — plus one that also carries `NO_CLOSE`), **319 of them
retransmitted**, and **290 of them carry an ML-DSA certificate** (33 carry ECDSA). Among the ML-DSA
ones the three key exchanges are even — classical 97, hybrid 99, pq_only 93 — so the flag tracks
flight size and loss, not the arm. It fires when a large flight is torn by loss and the pcap's
reconstructed flight boundary no longer matches the endpoint's report; it does not touch `TCP_INFO`.
No trial was excluded on this basis.

### 3.5 Verdict 3 in detail, and what loss does to the tail `[DB]`

Certificates do not move the clean median either (n = 270 per cell, 0 % loss): p50 / p95 in ms,
`ecdsa_p256` vs `mldsa44` — 0.508/0.665 vs 0.555/0.709 at 0 ms; 21.003/21.344 vs 21.035/21.431 at
20 ms; 50.701/50.939 vs 50.723/50.922 at 50 ms; 100.847/101.166 vs 100.853/101.173 at 100 ms;
200.847/201.211 vs 200.892/201.200 at 200 ms. The largest difference at any real latency is
0.045 ms.

**ML-KEM's own computation is visible only at 0 ms RTT, and it is small.** `[BRIEF≠DB]` At
0 ms / 0 % loss the p50 handshake is Sparrow 0.510 ms, Osprey 0.563 ms, Falcon 0.519 ms — a
**+0.053 ms** hybrid penalty. Split by certificate it is +0.065 ms with ECDSA P-256
(0.478 → 0.543 ms) and +0.030 ms with ML-DSA-44 (0.554 → 0.584 ms). Falcon sits between the two
(0.501 ms with ECDSA, 0.535 ms with ML-DSA), i.e. *faster* than Osprey, consistent with it doing one
key agreement instead of two. **The brief's "Sparrow 0.56 ms vs Osprey 0.77 ms,
about 0.2 ms" is not supported by this database** — neither figure appears in run #1 under any
slicing tried (measured-only, warm-ups included, warm-ups only, all loss levels; Appendix A, query
A9). Whatever 0.77 ms refers to, it is not run #1's 0 ms/0 %-loss median. The qualitative claim
survives: the compute cost vanishes into network time at every real latency, because +0.05 ms is
0.25 % of a 20 ms RTT.

Where loss does show up is the tail. p95 and p99 of handshake time, pooled over all four lossy levels
(n = 720 per cell):

| RTT | Sparrow p95 / p99 | Osprey p95 / p99 | Falcon p95 / p99 |
|---|---|---|---|
| 0 ms | 1.13 / 208.3 ms | 7.02 / 208.3 ms | 1.19 / 208.1 ms |
| 20 ms | 72.5 / 282.0 ms | 74.0 / 314.0 ms | 105.9 / 297.5 ms |
| 50 ms | 56.9 / 334.4 ms | 169.8 / 413.1 ms | 100.9 / 397.2 ms |
| 100 ms | 330.6 / 509.2 ms | 200.8 / 637.3 ms | 406.4 / 643.0 ms |
| 200 ms | 811.8 / 1233.2 ms | 657.5 / 1234.6 ms | 808.3 / 1285.2 ms |

**These tails are not usable as a comparison between arms** and are shown only to demonstrate that.
Osprey's p95 is 3× Sparrow's at 50 ms and 0.6× Sparrow's at 100 ms; Falcon's p95 at 20 ms exceeds
its own p95 at 50 ms. §4.1 explains why: at n = 720 with a ~9 % event rate, the p95 of the pooled
distribution lands in the middle of the ~65-event retransmitting tail and moves by tens of
milliseconds when one trial changes.

### 3.6 What a retransmission costs when it lands `[DB]`

Comparing the p50 handshake time of retransmitting vs non-retransmitting lossy trials at each
latency (certificates and key exchanges pooled, which is legitimate because §3.5 shows neither moves
the clean median):

| RTT | Clean p50 (n) | Retransmitting p50 / p95 (n) | Δ p50 |
|---|---|---|---|
| 0 ms | 0.609 ms (1,967) | 6.97 / 208.7 ms (193) | **+6.4 ms** |
| 20 ms | 20.831 ms (1,943) | 86.94 / 316.3 ms (217) | **+66.1 ms** |
| 50 ms | 50.799 ms (1,958) | 169.20 / 460.8 ms (202) | **+118.4 ms** |
| 100 ms | 100.853 ms (1,973) | 406.09 / 725.0 ms (187) | **+305.2 ms** |
| 200 ms | 200.962 ms (1,934) | 659.28 / 1439.6 ms (226) | **+458.3 ms** |

At every real latency the penalty is close to **2–3 RTTs** — the shape of an RTO-driven recovery on a
flight too short to trigger fast retransmit. This is the mechanism that makes the certificate result
matter: a 3.24 pp higher chance of paying 2–3 RTTs.

**Expected cost per handshake, averaged over a lossy link `[BRIEF≠DB]`.** Weighting each latency's
Δ p50 above by that certificate's retransmission rate at that latency, then averaging the five
latencies with equal weight (the grid is balanced):

| Certificate | Per-latency contributions (ms) | Expected extra per handshake |
|---|---|---|
| `ecdsa_p256` | 0.48, 6.00, 8.66, 21.76, 38.18 | **≈ +15.0 ms** |
| `mldsa44` | 0.66, 7.29, 13.49, 31.10, 57.70 | **≈ +22.1 ms** |

Ratio 1.47×. **The brief's "+11 ms (ECDSA) vs +32 ms (ML-DSA)" is not reproducible from this
database with this estimator**, and the brief attributes those figures to an earlier partial-run
analysis. Treat the ratio (~1.4–1.5×, which follows directly from the 1.41× rate ratio) as the
robust claim and the absolute milliseconds as estimator-dependent. Specifically: computing Δ p50
*within* a (certificate × latency) cell is unstable — the ECDSA/50 ms cell has only 79 retransmitting
trials and yields Δ p50 = **+0.55 ms**, an obvious artefact of a bimodal distribution whose median
falls on the clean side. That instability is why the table above pools latencies for Δ and uses the
certificate only for the rate.

---

## 4. What the data does not show, and cannot show

### 4.1 n = 90 per cell makes every per-cell tail statistic useless

Each of the 150 cells holds exactly 90 measured trials `[DB]`. A 95th percentile of 90 samples is
determined by the largest ~4.5 observations (90 × 0.05 = 4.5). At the pooled ~9.6 % retransmission
rate a cell contains roughly 9 retransmitting trials, and at the 0.5 % loss rung roughly 2. So a
per-cell p95 is set by **about four order statistics**, of which one or two are the only
retransmissions in the cell. Its sampling distribution is wide enough to swamp any effect this
project is looking for, which is why:

- **no per-cell 95th percentile appears in this document as evidence**, and the pooled tails in §3.5
  are shown only to demonstrate their own instability;
- **the retransmission rate is the sound estimator.** It is a binomial proportion, it pools cleanly
  across cells because the grid is exactly balanced (§1.3), and its uncertainty is analytic.

### 4.2 The resolution of the harness, stated as a number

At full sample (3,600 trials per key-exchange arm, ~9 % base rate) the 95 % interval half-width on a
difference of two arms' rates is **±1.35 pp** `[DB]`. §3.3 predicts the key-exchange effect at
~+0.8–1.4 pp. **The effect the project exists to measure is at or below the harness's resolution at
15,000 trials.** Detecting a +1.0 pp difference at 80 % power near a 9 % baseline needs roughly
13,000 trials per arm, i.e. a grid ~3.6× this one (≈11 h at this machine's 0.73 s/trial), or a design
change that raises the effect size — more loss, deeper chains, or a metric with more events per
trial than "did anything retransmit".

### 4.3 Specific things this dataset cannot be used to claim

- **Chain depths 2 and 3 were not run.** `chain_depths: [1]` and `cert_chain_len = 1` on all 15,000
  trials `[DB]`. Any depth-3 byte counts in the handoff brief (14,761 / 15,849 / 15,817 B server
  flight; 12,109 B ML-DSA chain) come from elsewhere and **are not in run #1** `[BRIEF]`. Depth is
  where the certificate effect should grow, and it is untested here.
- **Jitter, bandwidth limits, reordering, correlated/bursty loss, ECN, IPv6, session resumption,
  client certificates, 0-RTT, and HelloRetryRequest are all absent.** `jitter_ms: [0]`,
  `bandwidth_mbit: null`, `handshake_kind = 'Full'` and `hello_retry_request = 0` on all 15,000 `[DB]`.
- **One machine, one kernel, one TLS implementation, one crypto provider, one run.** No
  cross-implementation or cross-kernel claim is supported, and there is no second run to estimate
  run-to-run variance. Every interval here is *within-run* sampling error only.
- **`git_commit = 'uncommitted'`** `[DB]`: the exact source that produced this dataset is not pinned
  by a hash. It is reconstructable only from the working tree as it stood on 2026-09-20.
- **Absolute latency percentiles are emulator numbers, not internet numbers.** netem's constant delay
  with zero jitter is a far kinder link than any real path.
- **No claim of novelty is made here.** `docs/RESEARCH-DIRECTION.md` records that this measurement
  result is already published (Paquin et al. 2020; Cloudflare 2021; Kampanakis & Aggarwal, NIST PQC
  2024 reached the same conclusion on essentially this grid) `[BRIEF]`. This document reports what
  run #1 measured; it does not argue that measuring it was a contribution.
- **The loss cross-check does not fully validate itself** — see §5.4.

---

## 5. Threat to validity: run #1 is pre-fix data

This section is the reason the two verdicts in §2 must be treated differently. **Read it before
citing Verdict 1.**

### 5.1 The defect

`netem loss random p%` was assumed to drop one *wire packet* with probability p. It drops one *skb*.
With the kernel default `net.ipv4.tcp_min_tso_segs = 2`, `tcp_tso_autosize()` puts a floor of **two
segments** in every skb, and in Linux the qdisc runs *before* `validate_xmit_skb()` splits a GSO skb
(`__dev_queue_xmit` → `__dev_xmit_skb` → qdisc; the `validate_xmit_skb_list()` split happens on the
way to the driver). So netem enqueued — and dropped — a **two-segment unit as one packet** `[BRIEF]`,
and the drop granularity of this experiment was 2 MSS, not 1 MSS.

Every guard in place passed, and had to: `ethtool -K … tso off gso off gro off tx off` was genuinely
in effect and bounds the *wire frames*, not the skb the stack hands the qdisc, so the pcaps show
correct ≤ 1,514 B frames throughout — which §1.3 confirms (`max_packet_size` max = 1,514) `[DB]`.
A frame-size assertion cannot see this failure. Only the size of the *holes* the first pass leaves
behind can.

### 5.2 The evidence, re-measured from this dataset `[DB]`

Independently re-measured for this document over the **whole finished run** (the brief and
`IMPLEMENTATION-NOTES` cite a smaller mid-run slice), using `pqbench.cli.first_pass_gaps` on the
stored pcaps with each trial's own `client_tcpi_snd_mss` (1,448 B on all 15,000):

**Server → client**, restricted to trials with **exactly one** recorded netem drop in that direction
and **none** in the other (`netem_drops_s2c = 1 AND netem_drops_c2s = 0`):

| | Count |
|---|---|
| Trials in the slice | **1,004** |
| Trials with ≥ 1 measurable first-pass sequence hole | **80** |
| Holes of exactly 1 MSS (1,448 B) | **30** |
| Holes of exactly **2 MSS (2,896 B)** | **50** |
| Holes of ≥ 3 MSS, or ragged (non-multiple) | **0** |

Every hole is an exact multiple of the MSS, and **62.5 % of them are two segments wide — produced by
a single recorded drop.** Under honest per-packet loss this is impossible: a 2-MSS hole would require
a second drop, the slice is selected to contain exactly one, and at ≤ 5 % per-direction loss a
coincident second drop should be ~p times rarer, not 1.67× more common. Mean segments removed per
drop = (30 × 1 + 50 × 2) / 80 = **1.625**, so byte-level loss ran at **≈ 1.63× the configured rate**.
(The brief's 1.67× came from the earlier 14-paired/7-single scan. **1.625× is the full-run figure and
supersedes it**; this measurement was independently reproduced when the handoff documents were
integrated — same 1,004 / 80 / 50 / 30 / 0.)

**Client → server**, `netem_drops_c2s = 1 AND netem_drops_s2c = 0`: 1,178 trials, 143 with a hole,
and **every hole is ragged** — 58 B (×53), 6 B (×48), 64 B (×42), never a multiple of the MSS. The
client's flight is a handful of tiny records that `tcp_autocorking` merges into one sub-MSS segment,
so a c2s drop removes one small packet either way. **The defect is confined to the server→client
direction** — which is the direction that carries the post-quantum bytes, i.e. exactly the direction
the experiment is about.

**Reconciling the netem counters `[DB]`.** A sceptic will notice that `netem_pkts_s2c` equals the
captured wire frame count `packet_count_s2c` in 12,777 of 13,500 measured trials, and is never
*below* it — which looks like it contradicts skb-granular enqueueing. It does not: Linux's
`qdisc_bstats_update()` credits `skb_is_gso(skb) ? gso_segs : 1` to the `packets` counter while
`drops` counts whole dropped skbs. So `netem_pkts` counts **segments** and `netem_drops` counts
**skbs**, and the two are in different units. Consequence: `netem_drops_*` **under-reports the bytes
lost by the segments-per-skb factor**, and the observed `netem_pkts − packet_count` residual (0 in
11,443 trials, 1 in 394, 2 in 10, for s2c at zero drops) is the dropped-and-never-captured remainder.
The hole measurement above does not depend on this reconciliation — it measures what was actually
removed from the wire.

### 5.3 Consequences, verdict by verdict

| Consequence | Effect |
|---|---|
| Byte-level loss ran at ≈1.63× the configured rate | The absolute rates in §2 correspond to a harsher link than the labels say. |
| Losses arrived **correlated in pairs**, not i.i.d. | The binomial intervals in §2 assume independent trials, not independent packets, so they remain valid as trial-level intervals; but any packet-level model fitted to these rates is wrong. |
| Loss-exposure granularity was **2 segments** | **This is the serious one.** |

The last row is what breaks Verdict 1. §3.3 established that the post-quantum key exchange adds
**exactly one** s2c data frame (2 → 3, or 6 → 7). If drops remove segments in pairs, then whether
that one extra segment is exposed at all depends on where it falls relative to the pairing boundary —
roughly half the time it is swallowed into a unit that was going to be hit or missed anyway. The
harness's sensitivity to a one-segment difference is therefore **roughly halved**, on top of the
resolution limit in §4.2. The predicted effect of +0.8–1.4 pp becomes an effective ~+0.4–0.7 pp
against a ±1.35 pp interval.

- **Verdict 2 (certificate, z = 5.75) survives comfortably.** It rests on a **four**-segment
  difference (2 → 6 s2c data frames, +200 %). Pair-granular loss cannot hide a 4-segment difference;
  at worst it degrades it to an effective 2-unit difference, still far above resolution. The effect
  is significant, monotone in loss, and positive in all nine sub-slices (§3.2). Fixing the
  segmentation should make it *larger*, not smaller.
- **Verdict 1 (key exchange, z = 0.81 / 0.97) does not survive.** It sits precisely in the range
  where this artefact could mask a real effect. **It must be read as "not resolved by this dataset",
  never as "no effect".** A corrected re-run is the only way to distinguish the two, and a null that
  survives the fix would be a much stronger result than this one.

### 5.4 The loss cross-check does not fully validate itself either `[DB]`

The 1000-reply ping probe is an independent check that both netem instances drop. Pooled over the
five blocks at each loss rung (ping sends single packets, so it is not subject to §5.1's
aggregation):

| Per-direction loss | Expected round-trip loss | Measured (pooled) | Ratio | Per-block measurements |
|---|---|---|---|---|
| 0.5 % | 0.9975 % | 86 / 5,086 = **1.691 %** | **1.70×** | 1.186, 1.478, 1.865, 1.283, 2.629 % |
| 1 % | 1.990 % | 130 / 5,130 = **2.534 %** | 1.27× | 1.575, 2.248, 2.534, 2.724, 3.568 % |
| 2 % | 3.960 % | 248 / 5,248 = **4.726 %** | 1.19× | 3.754, 5.213, 5.303, 4.031, 5.303 % |
| 5 % | 9.750 % | 523 / 5,523 = **9.469 %** | 0.97× | 9.666, 8.925, 9.420, 9.829, 9.502 % |

(Per-block figures listed in ascending latency order: 0, 20, 50, 100, 200 ms.) The probe over-reports
at low configured loss (z ≈ 5 at 0.5 %) and matches at 5 %, and within each low rung the excess
grows with latency. **Most likely explanation, offered as inference and not as a verified finding:**
under `ping -c N -w deadline`, `-c` counts *replies*, so ping exits the moment the Nth reply arrives
while ~RTT/interval packets are still in flight; those count as transmitted-but-unanswered, i.e. as
loss. At the measured ~9.8 ms effective send interval that is ~0 extra at 0 ms RTT rising to ~20 at
200 ms — the right order of magnitude for the excess (12, 15, 19, 13, 27 observed losses at 0.5 %
against ~10 expected from loss alone), though not a quantitative fit at 100 ms. **Either way the
probe is what its own docstring claims — a presence-and-order-of-magnitude cross-check, not a
measurement of the loss rate** — and it cannot be used to bound §5.1's inflation factor. The
inflation factor in §5.2 comes from the hole measurement, which is direct.

### 5.5 The fix exists, and it was never applied *to this dataset*

`[BRIEF]` The fix is implemented in `pqbench/netns.py`: `net.ipv4.tcp_min_tso_segs=1` in both
namespaces (removes `tcp_tso_autosize`'s floor) and `gso_max_segs 1` on both veth ends (removes
`tcp_tso_segs()`'s `min_t(u32, segs, sk->sk_gso_max_segs)` ceiling), both read back at setup with
loud failure if either did not take. `gso_max_size` is deliberately only recorded, not changed, and
`tcp_autocorking` is left at 1. `check-env --full` gained the gate that would have caught this: it
drives ~1 MiB each way through a 5 %-loss link and asserts that 1-MSS first-pass holes dominate in
both directions.

> **UPDATE (2026-09-21 evening). The gate has since been executed under root, and it passed:**
> 1-MSS granularity in both directions (server→client 20 of 21 measurable gaps single-segment,
> client→server 27 of 27). An earlier version of this section said the gate had never been run on any
> machine; **that is no longer true and should not be repeated.** Two honest caveats remain. The gate
> wrote **no log file**, and the captures it measured have since been overwritten (`pcap_path` is
> derived from `run_id`, which restarts at 1 in every database — `docs/RESULTS-CLIFF.md` §5.1), so the
> pass is *recorded* rather than re-derivable; re-running it with its output captured is cheap and is
> an open action in `docs/HANDOFF.md`. What **is** machine-checkable is the post-fix dataset's own
> guard read-back (`tcp_min_tso_segs=1` in both namespaces and `gso_max_segs=1` on both veth ends,
> `verified:true`, identical in all 50 of `cliff.db`'s blocks), zero oversized frames at every MTU, and
> a small one-sided netem-counter residual — all consistent with 1-MSS granularity, none of them the
> direct measurement.
>
> **None of this changes anything about run #1.** The gate ran *after* this dataset was collected, and
> the fix was not applied to it. Everything §5.1–§5.4 says about run #1 stands, and its key-exchange
> verdict remains **NOT RESOLVED**. The post-fix dataset that answers the key-exchange question on a
> sharper design is `cliff.db` — `docs/RESULTS-CLIFF.md`.

---

## 6. Reproduction, and how to tell a post-fix dataset from this one

### 6.1 Commands

Preconditions: the repo on the **WSL2 filesystem** (`/home/...`, never under `/mnt/c` — the 9p
translation layer corrupts timing); `build-essential cmake pkg-config tcpdump ethtool iproute2`
installed; Rust via rustup **inside** WSL2 (1.98.1 verified); the venv built with
`python3 -m venv --without-pip .venv` and pip bootstrapped from `get-pip.py`, because this Ubuntu's
python3 ships neither `ensurepip` nor `pip` `[BRIEF]`.

```sh
cd ~/pqbench
make venv                      # .venv + pqbench installed editable, with test deps
make build-core                # cargo build --release  (several minutes the first time)
make test-core                 # cargo test + clippy -D warnings + fmt --check
make test                      # pytest
make certs                     # -> fixtures/certs/{ecdsa_p256,mldsa44}/depth{1,2,3}/
pqbench check-env              # no root; one loopback handshake per (kex, cert)

# The root gate that must pass before a post-fix run is trustworthy.
# It was NEVER RUN for this dataset. It HAS since been run, under root, and it passed -- see 5.5.
sudo $(pwd)/.venv/bin/python -m pqbench check-env --full

pqbench sweep --config sweep.yaml --dry-run    # plan size + duration estimate, no root
pqbench sweep --config sweep.yaml --db results.db     # the run; re-execs under sudo, prompts once
make analyse RUN_ID=1 DB=results.db OUT=figures
make watch DB=results.db PORT=8787             # read-only live dashboard, http://127.0.0.1:8787
```

`sweep.yaml` in the repo is byte-for-byte the configuration that produced run #1; `runs.sweep_config_json`
for `run_id = 1` is the authoritative copy. Expect ~3 h and, on the evidence of run #1, ~140 MB of
pcaps (the planning figure in `README.md` budgets 0.5 GB as an upper bound). An interrupted run
resumes with `pqbench sweep --config sweep.yaml --resume [RUN_ID]`.

### 6.2 Seeds and what is and is not deterministic

`plan_seed = 2116275230` `[DB]` fixes the shuffled execution order of blocks and of repetitions
within a cell, so a re-run with the same seed visits the grid in the same order. **Nothing else is
deterministic**: netem's loss draws, the kernel's RTO timing, port numbers and TLS randoms are not
seeded, so per-trial outcomes will not reproduce. The reproducible objects are the *rates* and the
*byte/packet counts*, not the trial-by-trial record. Because `git_commit = 'uncommitted'`, an exact
code-level reproduction of run #1 is not possible; only the working tree of 2026-09-20 can approximate it.

### 6.3 Telling a post-fix dataset from this one

Three independent markers, in decreasing order of directness:

1. **`runs.notes`** — a post-fix run carries `segmentation_guard=one_segment_per_skb/v1`. Run #1's
   notes are `default grid; tcp_metrics_policy=flush_per_trial; calibration=/home/heliosfr/pqbench/calibration.json`
   and contain no such marker `[DB]`:
   ```sql
   SELECT run_id, status, notes LIKE '%segmentation_guard=%' AS post_fix FROM runs;
   -- run 1 -> post_fix = 0
   ```
2. **`profile_verifications.netem_json`** — a post-fix row carries a `segmentation` block (guard id,
   the sysctls set, both read-backs, the exact argv). Run #1's rows have none.
3. **The hole histogram itself** — re-run the §5.2 measurement (Appendix A, query A8). A post-fix
   dataset must show 1-MSS holes dominating server→client. If it does not, the guard did not take,
   whatever `notes` says. **This is the only check that tests the kernel rather than the metadata,
   and it is the one to trust.**

### 6.4 The six places the brief and the database disagree

Collected here so a reviewer does not have to hunt for them. The database is authoritative in all six.

| # | Brief says | Database says | Where |
|---|---|---|---|
| 1 | Duration "3 h 01 m, 10955 s" | **3 h 02 m 35 s**; 10,955 s is correct, the h/m rendering is not | §1.1 |
| 2 | ML-KEM compute: "Sparrow 0.56 ms vs Osprey 0.77 ms", ~0.2 ms | **0.510 vs 0.563 ms p50, Δ +0.053 ms**; the 0.2 ms figure is not reproducible under any slicing tried | §3.5 |
| 3 | Server first flight, ECDSA: "756 / 1842 / 1811 B" | Ranges **753–756 / 1841–1844 / 1810–1812 B**, modes 755 / 1843 / 1811 (P-256 DER signature length varies). Deltas unaffected | §3.3 |
| 4 | Retransmission cost "+4.8 ms at 0 ms RTT, +50 to +66 ms at 20 ms, +119 at 50, +306 at 100, +458 to +612 at 200" | **+6.4 / +66.1 / +118.4 / +305.2 / +458.3 ms**; close, but the 0 ms figure and the ranges are not what this database yields | §3.6 |
| 5 | Expected cost "+11 ms (ECDSA) vs +32 ms (ML-DSA)" | **≈ +15.0 vs ≈ +22.1 ms** with the estimator stated in §3.6; the brief attributes its figures to an earlier partial-run analysis. The ~1.4–1.5× ratio is the robust claim | §3.6 |
| 6 | Segmentation evidence: "400 trials with exactly one netem drop s2c; of the 39 with a measurable gap, 26 lost 2.0 MSS and 13 lost ~1.0 MSS" (`IMPLEMENTATION-NOTES` §"netem dropped 2-MSS super-packets" says **19** single / **20** paired of the same 39, and cites an earlier 1200-pcap scan at 14 paired / 7 single) | Over the **whole finished run**: **1,004** trials in the slice, **80** with a measurable hole, **50** paired / **30** single / 0 ragged. All three measurements support the same conclusion; the counts differ because they were taken on different (mid-run) slices | §5.2 |

Also note that the brief's byte counts for **chain depth 3** (14,761 / 15,849 / 15,817 B server
flight; 12,109 B ML-DSA chain) are **not from run #1**, which ran depth 1 only (§4.3).

---

## 7. Bottom line

1. An ML-DSA-44 certificate raises the probability that a TLS 1.3 handshake retransmits on a lossy
   link by **+3.24 pp ±1.10 (7.87 % → 11.11 %, z = 5.75, SIGNIFICANT)**, and when a retransmission
   lands it costs 2–3 RTTs. The mechanism is measured and unambiguous: the server's first flight goes
   from 2 to 6 wire data frames. This verdict survives the segmentation defect.
2. Post-quantum **key exchange** is **NOT RESOLVED** here: the difference is not significant
   (+0.56 pp, z = 0.81 for hybrid; +0.67 pp, z = 0.97 for ML-KEM-only) — but the effect size predicted
   by the measured frame counts
   (+0.8–1.4 pp from one extra s2c segment) is **at or below the harness's ±1.35 pp resolution**, and
   the pre-fix 2-segment drop granularity roughly halves the harness's sensitivity to exactly that
   one-segment difference. **This is an unresolved question, not a negative result.**
3. Median handshake time is set by the RTT and by nothing else here: identical across all three key
   exchanges at every latency to within 0.10 ms, and across both certificates to within 0.05 ms.
   ML-KEM's own compute cost is +0.05 ms, visible only at 0 ms RTT.
4. On a clean link there is nothing to measure: zero retransmissions in 2,700 trials.
5. **The obvious next step** is a corrected re-run (~3 h) with `check-env --full` passing first, so
   that the segmentation gate has actually been executed against this kernel for the first time. A
   re-run also wants a larger n or a stronger design (§4.2: ~3.6× the trials for 80 % power at
   +1.0 pp), and depth 2/3 in the grid, where the certificate effect should grow.

---

## Appendix A — queries and scripts

All reads were `sqlite3.connect('file:/home/heliosfr/pqbench/results.db?mode=ro', uri=True)` under
`/home/heliosfr/pqbench/.venv/bin/python`. The common filter is written once:

```sql
-- B := FROM trials WHERE run_id = 1 AND is_warmup = 0 AND success = 1
-- RT := (client_tcpi_total_retrans + server_tcpi_total_retrans)
```

**A1 — counts, balance and negative checks (§1.3).**
```sql
SELECT COUNT(*) FROM trials WHERE run_id=1;                                    -- 15000
SELECT COUNT(*) FROM trials WHERE run_id=1 AND is_warmup=1;                    -- 1500
SELECT COUNT(*) FROM trials WHERE run_id=1 AND success=0;                      -- 0
SELECT COUNT(*), SUM(ok) FROM profile_verifications WHERE run_id=1;            -- 25, 25
SELECT capture_ok, COUNT(*) FROM trials WHERE run_id=1 GROUP BY 1;             -- (1, 15000)
SELECT SUM(tcpdump_dropped_by_kernel), SUM(foreign_frames) FROM trials WHERE run_id=1;   -- 0, 0
SELECT tls_version, cipher_suite, handshake_kind, hello_retry_request, COUNT(*)
  FROM trials WHERE run_id=1 GROUP BY 1,2,3,4;                                 -- one row, 15000
SELECT kex_group, kex_group_name, kex_codepoint, COUNT(*)
  FROM trials WHERE run_id=1 GROUP BY 1,2,3;
SELECT n, COUNT(*) FROM (SELECT COUNT(*) n FROM trials
  WHERE run_id=1 AND is_warmup=0 GROUP BY profile_id,kex_group,cert_profile,chain_depth)
  GROUP BY 1;                                                                  -- (90, 150)
```

**A2 — the retransmission-rate estimator, and why this one (§2, §3.4).**
```sql
-- the rate used throughout:
SELECT kex_group, SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1;
  -- classical 327/3600, hybrid 347/3600, pq_only 351/3600
SELECT cert_profile, SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1;
  -- ecdsa_p256 425/5400, mldsa44 600/5400
-- rejected alternatives, for comparison:
SELECT kex_group, SUM(retransmit_count>0), COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1;
  -- pcap: 134/133/146 of 3600 -- same null on a third of the events
SELECT (retransmit_count>0), (RT>0), COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1,2;
  -- the 2x2 disagreement table in §3.4
-- zero-loss control:
SELECT SUM(RT>0), SUM(retransmit_count), SUM(netem_drops_c2s+netem_drops_s2c), COUNT(*)
  /*B*/ AND loss_pct=0;                                                        -- 0,0,0,2700
```
Statistics: Wald interval `1.96*sqrt(p(1-p)/n)`; difference interval
`1.96*sqrt(p1q1/n1 + p2q2/n2)`; `z = (p2-p1)/sqrt(p̄(1-p̄)(1/n1+1/n2))`.

**A3 — breakdowns (§3.1, §3.2).** Add `AND latency_ms=?`, `AND loss_pct=?`, `AND cert_profile=?`
to A2's first two queries and group as the tables show.

**A4 — bytes and frames (§3.3).** Restricted to `loss_pct=0` so no retransmission pollutes a count.
```sql
SELECT kex_group, cert_profile, client_hello_bytes, COUNT(*) /*B*/ AND loss_pct=0 GROUP BY 1,2,3;
SELECT kex_group, cert_profile, server_flight_bytes, COUNT(*) /*B*/ AND loss_pct=0 GROUP BY 1,2,3;
SELECT kex_group, cert_profile, data_packet_count_c2s, data_packet_count_s2c,
       packet_count_s2c, peer_cert_chain_bytes, max_packet_size, COUNT(*)
  /*B*/ AND loss_pct=0 GROUP BY 1,2,3,4,5,6,7;
SELECT server_flight_aligned, COUNT(*) FROM trials WHERE run_id=1 GROUP BY 1;   -- (0, 350) (1, 14650)
```

**A5 — handshake percentiles (§2 Verdict 3, §3.5, §3.6).** `handshake_ns` selected per cell and
reduced in Python with linear interpolation between order statistics
(`k=(n-1)p; v[floor]+(v[ceil]-v[floor])*(k-floor)`), converted to ms. No means anywhere.
```sql
SELECT handshake_ns /*B*/ AND loss_pct=0  AND latency_ms=? AND kex_group=?;
SELECT handshake_ns /*B*/ AND loss_pct>0  AND latency_ms=? AND RT=0;   -- clean arm of §3.6
SELECT handshake_ns /*B*/ AND loss_pct>0  AND latency_ms=? AND RT>0;   -- retransmitting arm
```

**A6 — emulation verification (§1.5).**
```sql
SELECT profile_id, configured_rtt_ms, tolerance_ms, ok, rtt_min_ms, rtt_median_ms, rtt_p95_ms,
       rtt_mdev_ms, rtt_quantum_ms, ping_sent, ping_received,
       loss_probe_sent, loss_probe_received, loss_probe_loss_pct, expected_e2e_loss_pct, reason
  FROM profile_verifications WHERE run_id=1 ORDER BY configured_rtt_ms, profile_id;
SELECT latency_ms, client_tcpi_rtt_us /*B*/ AND loss_pct=0;   -- second, independent RTT instrument
```
The §5.4 table pools `loss_probe_*` across the five blocks of each loss rung, joining
`profile_verifications.profile_id` to `(latency_ms, loss_pct)` via
`SELECT DISTINCT profile_id, latency_ms, loss_pct FROM trials WHERE run_id=1` (the mapping is in
Appendix C).

**A7 — netem counter semantics (§5.2).**
```sql
SELECT netem_pkts_s2c - packet_count_s2c, COUNT(*) /*B*/ GROUP BY 1;
SELECT netem_drops_s2c, netem_pkts_s2c - packet_count_s2c, COUNT(*) /*B*/ GROUP BY 1,2;
SELECT netem_drops_s2c, COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1;
  -- 0:9147  1:1378  2:231  3:39  4:3  5:2
```

**A8 — the hole-granularity re-measurement (§5.2).** The one result here that is not a SQL query.
Run under `/home/heliosfr/pqbench/.venv/bin/python` from the repo root:
```python
import sqlite3, collections, sys
sys.path.insert(0, '/home/heliosfr/pqbench')
from pqbench import capture as cap
from pqbench.cli import first_pass_gaps

c = sqlite3.connect('file:/home/heliosfr/pqbench/results.db?mode=ro', uri=True)

def decode(pcap, server_port, client_port):
    frames = []
    with open(pcap, 'rb') as h:
        r = cap.PcapFrameReader(h); d = cap.FrameDecoder(r.linktype)
        for raw in r:
            x = d.decode(raw)
            if x is not None: frames.append(x)
    return cap.TcpFlowAnalyzer("10.0.0.1", "10.0.0.2", server_port).analyze(
        frames, client_port=client_port)

def run(where, direction):
    rows = c.execute(f"""SELECT trial_id, pcap_path, client_tcpi_snd_mss, server_port, client_port
        FROM trials WHERE run_id=1 AND is_warmup=0 AND success=1 AND {where}
        ORDER BY trial_id""").fetchall()
    hist, sizes, withgap = collections.Counter(), collections.Counter(), 0
    for _tid, p, mss, sp, cp in rows:
        g = first_pass_gaps(decode(p, sp, cp).packets, direction, mss=mss or 1448)
        if g.total: withgap += 1
        for k in ('single', 'paired', 'larger', 'ragged'): hist[k] += getattr(g, k)
        for x in g.gaps_bytes: sizes[x] += 1
    print(len(rows), withgap, dict(hist), sizes.most_common(12))

run("netem_drops_s2c=1 AND netem_drops_c2s=0", "s2c")
# -> 1004 80 {'single': 30, 'paired': 50, 'larger': 0, 'ragged': 0} [(2896, 50), (1448, 30)]
run("netem_drops_c2s=1 AND netem_drops_s2c=0", "c2s")
# -> 1178 143 {'single': 0, 'paired': 0, 'larger': 0, 'ragged': 143} [(58,53),(6,48),(64,42)]
```
`first_pass_gaps` is a pure classifier (`pqbench/cli.py`): it counts a hole when a payload-bearing
segment starts above the highest contiguous byte seen so far, so a retransmission that repairs a
hole is never counted as a new one, and each drop event is counted once.

**A9 — the failed attempts to reproduce the brief's 0.77 ms (§3.5, §6.4 #2).** For the record, all
four slicings tried, `latency_ms=0 AND loss_pct=0` unless stated, p50 in ms
(classical / hybrid / pq_only):
`is_warmup=0` → 0.510 / 0.563 / 0.519; warm-ups included → 0.517 / 0.564 / 0.518;
warm-ups only (n=20) → 0.554 / 0.579 / 0.515; `latency_ms=0`, all loss levels → 0.569 / 0.627 / 0.574.
Companion timing columns at 0 ms / 0 %: `total_ns` p50 0.648 / 0.704 / 0.666;
`server_handshake_ns` p50 0.484 / 0.543 / 0.497; `tcp_connect_ns` p50 0.116 / 0.123 / 0.122.
None is 0.56 / 0.77.

---

## Appendix B — per-profile retransmission rate, all 25 profiles

`[DB]` `SUM(RT>0)/COUNT(*)` per cell. Key-exchange columns pool the two certificates (n = 180);
certificate columns pool the three key exchanges (n = 270).

| RTT | Loss | Sparrow | Osprey | Falcon | `ecdsa_p256` | `mldsa44` |
|---:|---:|---|---|---|---|---|
| 0 | 0 % | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/270 (0.00 %) | 0/270 (0.00 %) |
| 0 | 0.5 % | 3/180 (1.67 %) | 1/180 (0.56 %) | 4/180 (2.22 %) | 5/270 (1.85 %) | 3/270 (1.11 %) |
| 0 | 1 % | 7/180 (3.89 %) | 7/180 (3.89 %) | 4/180 (2.22 %) | 9/270 (3.33 %) | 9/270 (3.33 %) |
| 0 | 2 % | 19/180 (10.56 %) | 23/180 (12.78 %) | 19/180 (10.56 %) | 23/270 (8.52 %) | 38/270 (14.07 %) |
| 0 | 5 % | 29/180 (16.11 %) | 36/180 (20.00 %) | 41/180 (22.78 %) | 44/270 (16.30 %) | 62/270 (22.96 %) |
| 20 | 0 % | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/270 (0.00 %) | 0/270 (0.00 %) |
| 20 | 0.5 % | 6/180 (3.33 %) | 2/180 (1.11 %) | 7/180 (3.89 %) | 8/270 (2.96 %) | 7/270 (2.59 %) |
| 20 | 1 % | 8/180 (4.44 %) | 11/180 (6.11 %) | 4/180 (2.22 %) | 10/270 (3.70 %) | 13/270 (4.81 %) |
| 20 | 2 % | 15/180 (8.33 %) | 15/180 (8.33 %) | 15/180 (8.33 %) | 22/270 (8.15 %) | 23/270 (8.52 %) |
| 20 | 5 % | 41/180 (22.78 %) | 50/180 (27.78 %) | 43/180 (23.89 %) | 58/270 (21.48 %) | 76/270 (28.15 %) |
| 50 | 0 % | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/270 (0.00 %) | 0/270 (0.00 %) |
| 50 | 0.5 % | 6/180 (3.33 %) | 4/180 (2.22 %) | 4/180 (2.22 %) | 6/270 (2.22 %) | 8/270 (2.96 %) |
| 50 | 1 % | 9/180 (5.00 %) | 10/180 (5.56 %) | 10/180 (5.56 %) | 7/270 (2.59 %) | 22/270 (8.15 %) |
| 50 | 2 % | 13/180 (7.22 %) | 20/180 (11.11 %) | 18/180 (10.00 %) | 19/270 (7.04 %) | 32/270 (11.85 %) |
| 50 | 5 % | 34/180 (18.89 %) | 41/180 (22.78 %) | 33/180 (18.33 %) | 47/270 (17.41 %) | 61/270 (22.59 %) |
| 100 | 0 % | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/270 (0.00 %) | 0/270 (0.00 %) |
| 100 | 0.5 % | 0/180 (0.00 %) | 3/180 (1.67 %) | 4/180 (2.22 %) | 3/270 (1.11 %) | 4/270 (1.48 %) |
| 100 | 1 % | 12/180 (6.67 %) | 5/180 (2.78 %) | 15/180 (8.33 %) | 12/270 (4.44 %) | 20/270 (7.41 %) |
| 100 | 2 % | 13/180 (7.22 %) | 13/180 (7.22 %) | 17/180 (9.44 %) | 16/270 (5.93 %) | 27/270 (10.00 %) |
| 100 | 5 % | 38/180 (21.11 %) | 30/180 (16.67 %) | 37/180 (20.56 %) | 46/270 (17.04 %) | 59/270 (21.85 %) |
| 200 | 0 % | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/180 (0.00 %) | 0/270 (0.00 %) | 0/270 (0.00 %) |
| 200 | 0.5 % | 2/180 (1.11 %) | 8/180 (4.44 %) | 3/180 (1.67 %) | 3/270 (1.11 %) | 10/270 (3.70 %) |
| 200 | 1 % | 8/180 (4.44 %) | 11/180 (6.11 %) | 8/180 (4.44 %) | 12/270 (4.44 %) | 15/270 (5.56 %) |
| 200 | 2 % | 24/180 (13.33 %) | 17/180 (9.44 %) | 23/180 (12.78 %) | 29/270 (10.74 %) | 35/270 (12.96 %) |
| 200 | 5 % | 40/180 (22.22 %) | 40/180 (22.22 %) | 42/180 (23.33 %) | 46/270 (17.04 %) | 76/270 (28.15 %) |

Read the Sparrow/Osprey/Falcon columns row by row and the reason Verdict 1 is a null becomes
visual: the arm with the highest rate changes almost at random from row to row. Counting each row's
top arm over the 20 lossy rows (3 rows are ties, counted for each arm that tied): **Sparrow 5,
Osprey 10, Falcon 9**. Read the two certificate columns instead and `mldsa44` is higher in **17** of
the 20 lossy rows, equal in 1 and lower in 2.

## Appendix C — `profile_id` → (RTT, loss), in execution order `[DB]`

Execution order, not grid order: shuffled by `plan_seed = 2116275230`. Each block ran 600 trials.

| # | `profile_id` | RTT | Loss | First trial (UTC) | Block span |
|---:|---|---:|---:|---|---|
| 1 | `3dc02c57670d` | 100 ms | 1 % | 18:51:32.964 | 7 m 54 s |
| 2 | `e943a0818a5a` | 200 ms | 5 % | 18:59:41.196 | 14 m 50 s |
| 3 | `7e24c9b2a378` | 200 ms | 2 % | 19:14:45.605 | 12 m 58 s |
| 4 | `fb4bdbe2de74` | 200 ms | 0 % | 19:27:46.912 | 11 m 31 s |
| 5 | `13b5ad9fc139` | 20 ms | 2 % | 19:39:32.264 | 4 m 37 s |
| 6 | `dc2c2985f637` | 0 ms | 0 % | 19:44:11.402 | 3 m 25 s |
| 7 | `486f0b0fa04c` | 50 ms | 5 % | 19:47:49.719 | 7 m 04 s |
| 8 | `3b51ab7fd95b` | 0 ms | 2 % | 19:55:01.825 | 3 m 55 s |
| 9 | `72e5d17825d9` | 100 ms | 2 % | 19:59:09.482 | 8 m 05 s |
| 10 | `920dbee8308f` | 0 ms | 5 % | 20:07:23.825 | 4 m 50 s |
| 11 | `4291177d1a5a` | 50 ms | 0 % | 20:12:16.272 | 5 m 26 s |
| 12 | `9e65a191c076` | 50 ms | 1 % | 20:17:54.987 | 5 m 45 s |
| 13 | `213516de3216` | 100 ms | 5 % | 20:23:54.052 | 9 m 17 s |
| 14 | `57319c97b66d` | 50 ms | 0.5 % | 20:33:24.311 | 5 m 50 s |
| 15 | `f963ddc7967c` | 20 ms | 0 % | 20:39:16.509 | 4 m 26 s |
| 16 | `7af37ddc4dcf` | 100 ms | 0.5 % | 20:43:54.795 | 7 m 49 s |
| 17 | `85d9e9bdc5b6` | 0 ms | 1 % | 20:51:51.776 | 3 m 44 s |
| 18 | `b288c633f9fb` | 200 ms | 0.5 % | 20:55:49.058 | 11 m 51 s |
| 19 | `0e5f77525ef2` | 20 ms | 5 % | 21:07:54.412 | 6 m 06 s |
| 20 | `82a34483214b` | 200 ms | 1 % | 21:14:13.753 | 12 m 12 s |
| 21 | `a2573355932d` | 20 ms | 1 % | 21:26:39.069 | 4 m 37 s |
| 22 | `23b8ac4d4a74` | 0 ms | 0.5 % | 21:31:24.091 | 3 m 38 s |
| 23 | `3e3d61b165ac` | 20 ms | 0.5 % | 21:35:14.727 | 4 m 30 s |
| 24 | `1c946884b3ab` | 50 ms | 2 % | 21:39:58.099 | 6 m 20 s |
| 25 | `5798842aa341` | 100 ms | 0 % | 21:46:20.265 | 7 m 34 s |
