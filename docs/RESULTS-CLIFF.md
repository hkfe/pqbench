# pqbench cliff run — the ClientHello packet boundary: results and verdicts

**What this is:** the findings-and-verdicts document for the **cliff** run — the MTU sweep that moves
the one-segment threshold underneath a fixed ClientHello, so that the packet boundary is the only
thing varying. Every headline number is re-derived here from the database, with the queries, and the
threats to validity are stated in full.
**Who it is for:** anyone about to cite, review, re-derive or build on a cliff result; read
`docs/HANDOFF.md` first if you are picking the whole project up cold, `docs/RESULTS-RUN-1.md`
for the pre-fix grid this run was designed to replace, and **`docs/STRIPE-YOUNG-SCIENTIST.md`** for
what these results are being *claimed* to establish and against which prior art. Where that document
and this one disagree about a **number**, this one wins — it holds the query; where they disagree
about what is being **claimed**, that one wins — it is the competition entry.

**Dataset:** `run_id = 1` in `cliff.db` (18 MB, 4,500 trials). **Written:** 2026-09-21.
**Status of the dataset:** complete, 1 failed trial (a warm-up), and **post-fix** — it was collected
after the `tcp_min_tso_segs` segmentation defect that invalidates run #1's key-exchange verdict was
found and closed, and the guard's own read-back is in the database (§1.6).
**One provenance defect you must read before citing anything packet-level: this run's 4,500 pcaps no
longer exist** — see §5.1. Nothing in this document depends on re-reading them, and §5.1 says
exactly which claim is therefore `[BRIEF]` rather than `[DB]`.

**This dataset is the project's headline result.** The baseline — this run, run #1 and the harness — is
what the project claims; see `docs/STRIPE-YOUNG-SCIENTIST.md`'s framing box. The `base` vs `rto_low`
recovery-arm run in `results-arms.db` is **a worked example** showing that the harness can evaluate an
intervention against a control, written up in **`docs/RESULTS-ARMS.md`** (complete, in this document's
structure, zero-loss safety cells read first). **It is not this project's optimisation** — that is
still to be designed by the author — and nothing in this document depends on it. §7 states what this
dataset licenses and what it hands forward.

## How to read the provenance tags

Every number in this document carries one of three tags. Nothing is asserted without one.

| Tag | Meaning |
|---|---|
| `[DB]` | Computed by the author of this document from `cliff.db` (opened read-only). The query is in Appendix A and can be re-run. |
| `[BRIEF]` | Taken from the project handoff brief / `sweep-cliff.yaml`'s header / `docs/IMPLEMENTATION-NOTES.md` without independent re-derivation here. Where a `[BRIEF]` figure *cannot* be re-derived, §5 says why. |
| `[BRIEF≠DB]` | The brief and the database disagree, or the brief's wording is looser than the database supports. Both are shown, and the database is treated as authoritative. There are **five**; they are collected in §6.4. Do not skip them. |

Latency is always reported as a **percentile** (p50 / p90 / p95 / p99). No mean of a latency appears
in this document except one explicitly-labelled expected-cost estimator in §3.9. Loss is always
reported as a **rate** (events / trials) with a Wald 95 % interval.

**On the `z` statistic.** Two conventions are in circulation. `z_pooled` uses the pooled-variance
two-proportion statistic (`z = (p₂−p₁)/√(p̄(1−p̄)(1/n₁+1/n₂))`) and is what `RESULTS-RUN-1.md` uses;
`z_unpooled` is the same difference divided by the standard error of the *difference*
(`√(p₁q₁/n₁ + p₂q₂/n₂)`), i.e. the one implied by the 95 % CI printed beside it. **Both are given
for every test in this document**, because the brief quotes the unpooled one and run #1 quotes the
pooled one, and on the headline test they straddle nothing important (2.25 vs 2.40 — significant
either way). Where they would disagree about significance, that is stated.

---

## 1. What was run, exactly

### 1.1 Identity and provenance `[DB]`

| Field | Value |
|---|---|
| `run_id` | 1 (in `cliff.db`; **not** the same run as `results.db`'s `run_id = 1`) |
| `status` | `finished` |
| `started_at` | 2026-09-21T13:46:49Z |
| `finished_at` | 2026-09-21T14:43:47Z |
| Duration | **56 m 58 s = 3,418 s** (0.760 s per trial) |
| First trial began | 2026-09-21T13:47:03.420630Z |
| Last trial began | 2026-09-21T14:43:46.551568Z |
| `git_commit` | `7f2e4e2461dd37a79b918158434f86cadb72c109-dirty` — under version control this time, but **dirty**: the working tree held uncommitted changes (contrast run #1, which recorded `uncommitted`) |
| `plan_seed` | 1438440079 |
| `pqbench_version` / `pqbench_core_version` | 0.1.0 / 0.1.0 |
| `rustls_version` / provider | 0.23.45 / aws-lc-rs 1.18.1 |
| `kernel_version` | 6.18.33.2-microsoft-standard-WSL2 |
| `cpu_model` / cores | 13th Gen Intel(R) Core(TM) i9-13900F / 32 logical |
| `wsl_version` / `python_version` / `tcpdump_version` | 2.7.14.0 / 3.14.4 / 4.99.6 |
| `iproute2_version` / `ethtool_version` | iproute2-6.19.0, libbpf 1.6.3 / 6.19 |
| `hostname` | helios01k |
| `initcwnd` | 10 |
| `capture_point` | `veth-c-post-qdisc` |
| `timestamp_precision` | `nano` |
| `loss_model` / `delay_model` | `per_direction` / `rtt_split_half_per_direction` |
| `ac_power` | `unknown` — **not recorded**, same gap as run #1. A thermal/P-state excursion during the 57 minutes cannot be excluded from the record. It would not affect the verdicts below, which are loss-event *counts* and deterministic segment counts. |
| `notes` | `cliff: MTU sweep 1500-1280 with fixed ecdsa_p256/depth1 -- isolates the ClientHello packet boundary from the key-exchange algorithm; tcp_metrics_policy=flush_per_trial; segmentation_guard=one_segment_per_skb/v1; calibration=/home/heliosfr/pqbench/calibration.json` |

Note what the `notes` field **does** contain and run #1's did not:
`segmentation_guard=one_segment_per_skb/v1`. That token is the machine-checkable marker of a
post-fix dataset (run #1's §6.3), and §1.6 re-derives the guard's own read-back from all 50 blocks.

### 1.2 The grid `[DB]` (`runs.sweep_config_json`, verbatim)

| Axis | Values | Levels |
|---|---|---|
| **MTU (`mtus`) — the primary variable** | **1500, 1450, 1400, 1360, 1280** | **5** |
| Configured RTT (`latencies_ms`) | 20, 100 ms | 2 |
| Jitter | 0 ms | 1 |
| Per-direction loss (`losses_pct`) | 0, 0.5, 1, 2, 5 % | 5 |
| Key exchange (`kex_configs`) | `classical`, `hybrid`, `pq_only` | 3 |
| Certificate (`cert_profiles`) | **`ecdsa_p256` only — HELD CONSTANT** | 1 |
| Chain depth (`chain_depths`) | **1 only** | 1 |
| Recovery arm (`recovery_arms`) | **`base` only** — no socket option is set anywhere in this run | 1 |
| Bandwidth limit | none (`null`) | — |
| Repetitions per cell | 30, of which the first **5** in shuffled order are `is_warmup = 1` | — |
| pcap per trial | yes (`pcap: true`); per-packet rows: **no** (`capture_packets: false`) | — |
| RTT tolerance | `max(2.0 ms, 10 % × configured)` | — |
| Loss probe | on, 1000 replies per lossy block | — |
| Per-trial timeout | 20 s | — |
| `rto_min_us` in the config | 8000 — **present but inert**, because `recovery_arms` is `['base']`; §1.3 shows the read-back is 200,000 µs on every socket | — |

**Two things are held constant on purpose, and that is the whole design.** The certificate is fixed
at `ecdsa_p256` depth 1 so the server's flight does not vary; the crypto is fixed so the
ClientHello's *bytes* do not vary. The only thing that changes across the MTU axis is **how many
segments the link cuts a byte-identical ClientHello into**. Any effect is therefore attributable to
the packet boundary and to nothing else — which is exactly what comparing ML-KEM-768 against
ML-KEM-1024 could not do, because that confounds "bigger ClientHello" with "different parameter
set". `[BRIEF]`, from `sweep-cliff.yaml`'s header.

Codenames are display labels only; the database stores the canonical config names (source of truth
`pqbench/codenames.py`). `[BRIEF]` Sparrow = `classical` = X25519 (`0x001d`), Osprey = `hybrid` =
X25519MLKEM768 (`0x11ec`), Falcon = `pq_only` = MLKEM768 (`0x0201`). "Falcon" is the key-exchange
codename and has nothing to do with the FN-DSA/Falcon signature scheme. Condor (`pq_only_1024`,
MLKEM1024) is **deliberately absent** from this grid: at 1,756 B it is already two segments at MTU
1500, so including it would reintroduce the algorithm confound the design removes. `[BRIEF]`

### 1.3 Counts, and the negative checks `[DB]`

| Check | Result |
|---|---|
| Trials stored | 4,500 = 5 × 2 × 5 × 3 × 1 × 1 × 30 exactly |
| Warm-ups (excluded everywhere below) | 750 |
| **Measured trials** | **3,750** |
| Failed trials (`success = 0`) | **1** — and it is a **warm-up**, so no measured trial is missing (§5.3) |
| Cells (profile × kex × cert × depth × arm) | 150, and **every one has exactly 25 measured trials** |
| Distinct emulation profiles | 50 = 5 MTU × 2 RTT × 5 loss |
| Emulation blocks verified | **50 / 50 with `ok = 1`** |
| Trials with a usable capture (`capture_ok = 1`) | **4,499 / 4,500** — the one exception is the failed warm-up |
| tcpdump frames dropped by the kernel | **0** (sum and max over all 4,500 captures) |
| Foreign frames in any capture | **0** |
| TLS version / cipher / handshake kind | `TLSv1_3` / `TLS13_AES_128_GCM_SHA256` / `Full` on **all 4,500** |
| HelloRetryRequest | **0** trials — every key exchange was negotiated in one round trip, as intended |
| Negotiated group matches the configured arm | yes, 1,500 trials each at codepoints 29 / 4588 / 513; `selected_group` equals `kex_codepoint` on every row |
| Certificate chain sent | `cert_profile = ecdsa_p256`, `chain_depth = 1`, `cert_chain_len = 1`, `peer_cert_chain_bytes = 462` on **all 4,500** — the held-constant axis really is constant |
| `recovery_arm` | `base` on all 3,750 measured; `recovery_error` NULL, `recovery_late_set = 0` on all |
| `client_rto_min_us` / `server_rto_min_us` read back off the socket | **200,000 / 200,000 on all 3,750** — the kernel default. No socket option was set. This is the control arm in the strict sense. |
| Spurious retransmissions (`tcpi_dsack_dups`) | **1 event in 3,750 measured trials**, in a 5 %-loss cell; **0 at every loss level below 5 %** and **0 at 0 % loss** |

**Verdict 0 — on a clean link there is still nothing to measure `[DB]`.** Across all **750** measured
trials at 0 % loss: `client_tcpi_total_retrans + server_tcpi_total_retrans = 0` in every one, pcap
`retransmit_count` sums to 0, `netem_drops_c2s + netem_drops_s2c` sums to 0,
`client_tcpi_total_rto + server_tcpi_total_rto` sums to 0, and `tcpi_dsack_dups` sums to 0. This
reproduces run #1's Verdict 4 on the post-fix harness and at five MTUs. Every rate in this document
is therefore pooled over the **3,000 measured lossy trials** (loss > 0); the 750 clean trials are
used only for the deterministic size and segment-count measurements, where they are the
uncontaminated sample.

### 1.4 Execution order `[DB]`

Blocks ran in an order shuffled by `plan_seed = 1438440079`, not in grid order. The first block
executed was (MTU 1400, 100 ms, 5 %) and the last was (MTU 1400, 100 ms, 0.5 %); the MTU axis is
scattered through the hour (Appendix C lists all 50 in execution order). **This matters more here
than in run #1**: the MTU is reconfigured on both veth ends between blocks, so if MTU order
correlated with time, a slow drift in machine state would masquerade as an MTU effect. It does not.

Per-block spans ran from 37.5 s (MTU 1400, 20 ms, 0 % loss) to 85.1 s (MTU 1400, 100 ms, 5 % loss).
Per-trial wall clock, p50 / p95 / max: 0.413 / 0.651 / 6.550 s at 20 ms and 0.733 / 1.188 / 6.313 s
at 100 ms. No trial approached the 20 s timeout. The whole run finished in 57 minutes against a
pre-registered estimate of ~55 min and a pessimistic `--dry-run` bound of 84 min `[BRIEF]`.

### 1.5 The emulation actually did what it was told `[DB]`

All 50 blocks passed the pre-block ping check (`ok = 1`, `reason` NULL). Measured RTT against
configured, from `profile_verifications`, summarised over the 25 blocks at each rung:

| Configured RTT | Tolerance | Blocks | Measured medians (ms) | Measured minima (ms) | worst mdev (ms) | Reply-line resolution |
|---|---|---|---|---|---|---|
| 20 ms | ±2.0 | 25 / 25 ok | **20.100 in all 25** | 20.046 – 20.100 | 0.071 | 0.1 ms |
| 100 ms | ±10.0 | 25 / 25 ok | **100.058 – 100.089** | 100.058 – 100.089 | 0.173 | 1 ms |

The worst deviation anywhere is **+0.100 ms at a configured 20 ms** (+0.5 % relative). As in run #1,
the 100 ms medians equal their minima because `rtt_quantum_ms = 1.0` at that rung — ping's reply-line
print resolution, not a measurement artefact (the bug-2 fix from `IMPLEMENTATION-NOTES`, working as
designed). Two of the 20 ms blocks and one of the 100 ms blocks received 18 or 19 of 20 pings, which
is the configured loss doing its job.

**An independent RTT instrument confirms it**, from the kernel's own `TCP_INFO` inside the handshake
rather than from ping — `client_tcpi_rtt_us` over the 375 clean trials of each rung: p50
**20.110 ms** (range 20.073 – 20.329) and **100.171 ms** (range 100.114 – 100.525). Two unrelated
instruments agree to within 0.18 ms at both rungs, at every MTU.

**The loss probe `[DB]`.** Each lossy block fired a 1,000-reply probe. Pooled over the 10 blocks of
each rung (`loss_probe_sent` / `loss_probe_received`):

| Expected end-to-end loss | Probes sent | Replies | Raw measured | Tail-corrected measured |
|---|---|---|---|---|
| 0.997 % | 10,153 | 10,000 | 1.507 % | **1.019 %** |
| 1.990 % | 10,254 | 10,000 | 2.477 % | **1.999 %** |
| 3.960 % | 10,461 | 10,000 | 4.407 % | **3.948 %** |
| 9.750 % | 11,117 | 10,000 | 10.048 % | **9.641 %** |

The raw column overshoots by a nearly constant **≈5 packets per block**, which is what a
stop-after-1,000-replies rule does: the packets still in flight when the thousandth reply arrives are
counted as sent and never as received. The right-hand column subtracts 5 per block (50 per rung) and
is **mine, not the harness's** — it is an estimate, not an instrument reading, and it is shown
because without it a reader will conclude the link was 50 % lossier than configured at the 1 % rung.
With it, the emulated loss matches the configured loss to within 0.11 pp at every rung. This is the
same class of stopping-rule artefact `RESULTS-RUN-1.md` §5.4 discusses; it is **not** the
segmentation defect, which is a different thing and is closed here (§1.6).

### 1.6 The segmentation fix is in this dataset, and machine-checkably so `[DB]`

Run #1 is invalidated for packet-count-sized effects because `net.ipv4.tcp_min_tso_segs` defaulted
to 2, so netem dropped **two** segments per drop. This run installs a guard and records its own
read-back in `profile_verifications.netem_json`. Re-derived here over **all 50 blocks**, every one
identical:

| Guard field | Value in all 50 blocks |
|---|---|
| `segmentation.guard` | `one_segment_per_skb/v1` |
| `segmentation.applied` / `.verified` | `true` / `true` |
| `sysctl_readback.ns_client["net.ipv4.tcp_min_tso_segs"]` | `"1"` |
| `sysctl_readback.ns_server["net.ipv4.tcp_min_tso_segs"]` | `"1"` |
| `link_readback["veth-c"].gso_max_segs` | `1` |
| `link_readback["veth-s"].gso_max_segs` | `1` |
| `netem_limit` | 1000 |
| `reorder_guard` | `null` (no reordering configured) |

**Oversized frames: zero, at every MTU `[DB]`.** `max_packet_size` never exceeds MTU + 14 (the
Ethernet header) in any of the 3,750 measured trials, and **equals** MTU + 14 exactly at each MTU —
1514, 1464, 1414, 1374, 1294 — so full-size frames really were produced and the ceiling really was
the configured MTU:

| MTU | max `max_packet_size` | MTU + 14 | trials over the ceiling |
|---|---|---|---|
| 1500 | 1514 | 1514 | **0** / 750 |
| 1450 | 1464 | 1464 | **0** / 750 |
| 1400 | 1414 | 1414 | **0** / 750 |
| 1360 | 1374 | 1374 | **0** / 750 |
| 1280 | 1294 | 1294 | **0** / 750 |

**The drop-granularity gate itself is `[BRIEF]` and cannot be re-derived — see §5.1.** The brief
records that the gate passed at 1 MSS in both directions (s2c: 20 of 21 measurable gaps
single-segment; c2s: 27 of 27), measured on this run's captures at the time. Those captures have
since been overwritten. What survives in the database is the guard read-back above, the
zero-oversized-frame check above, and the residual cross-check below — all of which are consistent
with 1-MSS granularity and none of which is the direct measurement.

**The netem-counter residual `[DB]`.** `netem_pkts_s2c − packet_count_s2c` is 0 in 3,592 of 3,750
measured trials, 1 in 151 and 2 in 7 — never negative, and bounded by the recorded drop count
(`netem_drops_s2c = 0` ⟹ residual ≤ 2, in 74 of 2,555 such trials). The c2s side is the same shape
(0 in 3,601, 1 in 142, 2 in 7). As run #1 §5.2 explains, `netem_pkts` counts **segments** and
`netem_drops` counts **skbs**; with `gso_max_segs = 1` those units coincide, which is why the
residual here is small and one-sided rather than the two-per-drop pattern run #1 exhibited.

---

## 2. The headline verdicts

Rates are the fraction of measured trials in which
`client_tcpi_total_retrans + server_tcpi_total_retrans > 0` — the same authoritative `TCP_INFO`
estimator run #1 justified in its §3.4, for the same reason (the capture sits post-qdisc on `veth-c`,
so a retransmission netem itself dropped never reaches the capture point; the kernel's own counter
cannot miss its own retransmissions). Rates are pooled over the 3,000 measured lossy trials.

### Verdict 1 — The crossing point is exactly where the arithmetic says, and it is visible on the wire: **CONFIRMED** `[DB]`

`client_hello_bytes` is **byte-identical across all 1,250 measured trials of each arm**, at every MTU
and every loss level: Sparrow **220 B**, Falcon **1,372 B**, Osprey **1,404 B**. The in-handshake MSS
is **MTU − 52** on all 3,750 trials (`client_tcpi_snd_mss`) and the SYN's advertised MSS is
**MTU − 40** (`syn_mss`). Predicted segment counts and measured `data_packet_count_c2s` agree
everywhere:

| MTU | MSS = MTU − 52 | Sparrow 220 B | Falcon 1372 B | Osprey 1404 B | |
|---|---|---|---|---|---|
| 1500 | 1448 | 1 | 1 | 1 | control: nothing splits |
| 1450 | 1398 | 1 | 1 | **2** | **Osprey crosses here** |
| 1400 | 1348 | 1 | **2** | 2 | **Falcon crosses here** |
| 1360 | 1308 | 1 | 2 | 2 | |
| 1280 | 1228 | 1 | 2 | 2 | IPv6 floor; Sparrow **still 1** |

Measured `data_packet_count_c2s` steps up by **exactly one** at exactly those MTUs and nowhere else:
Sparrow 3 in 250/250 clean trials at every MTU; Osprey 3 at 1500 and 4 at 1450–1280; Falcon 3 at 1500
and 1450 and 4 at 1400–1280 (uniform in 250/250 clean trials per (arm × MTU) except Osprey at
MTU 1400, where 1 of 50 shows 5 — `tcp_autocorking` merging the client's small records differently).

**And the wire bytes confirm it independently of any packet classifier `[DB]`.** `bytes_c2s_wire`
jumps by exactly **+66 B** — one Ethernet + IPv4 + timestamped-TCP header set (14 + 20 + 32) — at
each arm's own crossing, and by nothing at all for Sparrow:

| Arm | 1500 | 1450 | 1400 | 1360 | 1280 |
|---|---|---|---|---|---|
| Sparrow | 778 | 778 | 778 | 778 | 778 |
| Osprey | 2028 | **2094** | 2094 | 2094 | 2094 |
| Falcon | 1996 | 1996 | **2062** | 2062 | 2062 |

(Minimum over the 50 clean trials of each cell; a handful of trials add a further 66 B from
autocorking variation — Osprey at 1450/1400 reaches 2160, Falcon at 1360/1280 reaches 2128.)
The crossing points are therefore **Osprey below MTU 1456** and **Falcon below MTU 1424** — 1404 and
1372 against MTU − 52 — confirmed on this grid at the two adjacent rungs that bracket each.
`[BRIEF]` records this as confirmed "to the byte in all 20 verification cells"; that 20-cell figure
is a **pre-sweep** measurement recorded in `sweep-cliff.yaml`'s header, not a `cliff.db` statistic
(§6.4 #1). In `cliff.db` the confirmation holds in all **15** (arm × MTU) combinations, 250 measured
trials each.

Note the shape of Osprey's first split: at MTU 1450 it is 1398 B **plus six bytes**. `[BRIEF]` The
hypothesis does not need the second segment to be large. It needs it to exist.

### Verdict 2 — A two-segment ClientHello raises the retransmission rate: **SIGNIFICANT** `[DB]`

Pooling the two post-quantum arms on **split state** rather than on MTU — which is the pooling the
design exists to make possible, because split state is what the arithmetic predicts and MTU is only
its proxy:

| ClientHello occupies | Retransmitting trials | Rate (95 % CI) | Δ | 95 % CI on Δ | z_pooled | z_unpooled | Verdict |
|---|---|---|---|---|---|---|---|
| **one** segment | 51 / 600 | **8.500 %** ±2.232 | — | — | — | — | baseline |
| **two** segments | 167 / 1400 | **11.929 %** ±1.698 | **+3.429 pp** | **±2.796** | **2.25** | **2.40** | **SIGNIFICANT** |

The one-segment stratum is Osprey at MTU 1500 plus Falcon at 1500 and 1450 (3 × 2 latencies × 4 loss
levels × 25 = 600). The two-segment stratum is Osprey at 1450–1280 plus Falcon at 1400–1280
(7 × 2 × 4 × 25 = 1400). The strata are defined by `client_hello_bytes > mtu − 52`, a deterministic
per-row predicate, and the 10 (arm × MTU) cells fall into them exactly as Verdict 1's table says.

A post-quantum handshake whose ClientHello needs two segments is **1.40× more likely** to suffer a
retransmission on a lossy link than one whose ClientHello fits in one, with the crypto held
byte-for-byte identical on both sides of the comparison.

### Verdict 3 — The classical control is flat, so the effect is the boundary and not the MTU: **CONFIRMED** `[DB]`

Sparrow's 220 B ClientHello cannot split at any MTU this grid tests, so whatever the MTU does to
Sparrow is the harness's own MTU sensitivity and must be subtracted:

| Arm | MTU 1500 | MTU < 1500 | Δ | 95 % CI on Δ | z_pooled | z_unpooled |
|---|---|---|---|---|---|---|
| Sparrow (`classical`) | 17 / 200 = 8.500 % | 62 / 800 = 7.750 % | **−0.750 pp** | ±4.291 | **−0.35** | **−0.34** |

**Difference-in-differences: +3.429 − (−0.750) = +4.179 pp.** The post-quantum arms gain 3.4 pp when
their ClientHello splits; the classical control loses 0.8 pp over the same MTU range, where nothing
splits. The MTU change by itself does not raise the retransmission rate on this rig — if anything it
lowers it slightly, which is the expected direction for smaller segments under per-packet loss.

### Verdict 4 — Falcon's sign flips exactly at its own crossing point: **CONFIRMED** `[DB]`

The single cleanest demonstration in the dataset, because Falcon has an MTU rung (1450) at which it
is still one segment while Osprey has already split. Each arm compared against **its own** MTU 1500
baseline, pooled over both latencies and all four lossy levels (n = 200 per cell):

| MTU | Sparrow rate (Δ vs own 1500) | Falcon rate (Δ) | Osprey rate (Δ) |
|---|---|---|---|
| 1500 | 8.50 % — baseline | 8.00 % — baseline | 10.50 % — baseline |
| 1450 | 9.50 % (**+1.00**) | **7.00 % (−1.00)** ← still 1 segment | **12.50 % (+2.00)** ← **splits** |
| 1400 | 8.50 % (**0.00**) | **10.00 % (+2.00)** ← **splits** | 12.50 % (+2.00) |
| 1360 | 6.50 % (**−2.00**) | 12.50 % (**+4.50**) | 11.50 % (+1.00) |
| 1280 | 6.50 % (**−2.00**) | 11.00 % (**+3.00**) | 13.50 % (+3.00) |

Read the signs, not the decimals (§4.2). Falcon goes **below** its own 1500 baseline at the one MTU
where it still fits a single segment, then above it at every MTU where it does not, and the flip
lands on the packet boundary the arithmetic predicted before the run. Osprey, which crosses one rung
earlier, is above baseline at every rung below 1500. Sparrow, which never crosses, drifts **down**.
Three arms, three different predicted crossing points (none, 1424, 1456), three matching step
patterns.

### Verdict 5 — The first flight cannot fast-retransmit: **CONFIRMED, and this is the mechanism** `[DB]`

Among the 164 lossy trials whose **handshake itself** was delayed by a loss (§3.7 defines the class
and separates it from SYN-phase losses), split by which direction netem dropped in:

| Direction dropped | Trials | with `dup_ack_count > 0` | share |
|---|---|---|---|
| **c2s only** (the ClientHello's direction) | 69 | **0** | **0.0 %** |
| s2c only (the server's flight) | 72 | 30 | 41.7 % |
| both | 23 | 8 | 34.8 % |

**Zero of sixty-nine.** Δ = +41.67 pp ±11.39, **z_pooled = 6.04** — significant by any convention.
A loss in the client-to-server direction produces no duplicate ACK in any trial of this dataset,
because fast recovery needs duplicate ACKs, duplicate ACKs need data arriving after the gap, and the
ClientHello is the first thing on the connection with nothing behind it. A loss in the server's
direction produces duplicate ACKs 42 % of the time, because the server's flight is several segments
long. Same rig, same trials, same counters — the asymmetry is the protocol's, not the harness's.

The cost is correspondingly a full timer interval regardless of direction: median handshake excess
**+225.3 ms (c2s-only)** and **+226.7 ms (s2c-only)** at 20 ms RTT, **+328.4 ms** and **+310.0 ms**
at 100 ms — in both cases **1.01–1.08 × the socket's own RTO** (§3.8).

### Verdict 6 — The MTU does not touch the median handshake: **NO DETECTABLE DIFFERENCE** `[DB]`

On clean links (loss = 0 %, n = 125 per cell) the median handshake time is set by the configured RTT
and is the same at every MTU and for every arm:

| Arm | 1500 | 1450 | 1400 | 1360 | 1280 |
|---|---|---|---|---|---|
| Sparrow | 60.960 | 60.747 | 60.751 | 60.792 | 60.724 |
| Osprey | 60.930 | 60.736 | 60.919 | 60.863 | 60.783 |
| Falcon | 60.754 | 60.764 | 61.037 | 60.697 | 60.758 |

(ms, p50, pooled over both latencies; the ~61 ms is the midpoint of a 20 ms and a 100 ms rung, not a
latency.) Split by latency, p50 / p95 in ms: at 20 ms, Sparrow 20.615/20.920, Osprey 20.681/20.929,
Falcon 20.620/20.870; at 100 ms, Sparrow 100.730/101.292, Osprey 100.810/101.273,
Falcon 100.742/101.257. **The largest spread between arms at either rung is 0.080 ms.** There is
nothing in the median. As in run #1, the effect lives entirely in the fraction of handshakes that
pay a timer, and in what that timer costs.

---

## 3. Supporting evidence

### 3.1 Sizes, MSS and segment counts, in full `[DB]`

Measured on the 750 clean trials, so nothing is polluted by a retransmission. Application-level TLS
bytes from the Rust core, with the certificate held constant at `ecdsa_p256` depth 1:

| Arm | ClientHello | Server first flight | Cert chain sent |
|---|---|---|---|
| Sparrow | **220 B** (all 250) | 754 – 756 B | 462 B |
| Falcon | **1,372 B** (all 250) | 1,809 – 1,812 B | 462 B |
| Osprey | **1,404 B** (all 250) | 1,841 – 1,844 B | 462 B |

The 3-byte spread on the server flights is a P-256 signature's DER encoding, exactly as in run #1.
The deltas are exact regardless: Osprey − Sparrow = **+1,184 B** of ClientHello (the ML-KEM-768
encapsulation key) and **+1,088 B** of server flight (the ciphertext); Osprey − Falcon = **+32 B**
in each direction (Osprey's extra X25519 share). These match FIPS 203's key and ciphertext sizes
exactly, and they reproduce run #1's §3.3 figures to the byte on a different sweep, different seed
and different MTUs.

Frame counts at loss = 0, per arm × MTU (mode over 50 trials each; `packet_count_*` is all frames
including SYN/ACK/FIN, `data_packet_count_*` only payload-bearing ones):

| Arm | MTU | c2s data frames | s2c data frames | total c2s frames | total s2c frames |
|---|---|---|---|---|---|
| Sparrow | all five | **3** | 2 | 7 | 7 |
| Osprey | 1500 | **3** | 3 | 8 | 8 |
| Osprey | 1450 – 1280 | **4** | 3 | 9 | 9 |
| Falcon | 1500, 1450 | **3** | 3 | 8 | 8 |
| Falcon | 1400 – 1280 | **4** | 3 | 9 | 9 |

The **s2c** column is flat across the MTU axis for each arm, which is the design working: holding
the certificate constant keeps the server's flight at 2 frames (Sparrow) or 3 (post-quantum) at
every MTU, so the MTU sweep moves the **client's** segment count and only the client's. The
post-quantum key exchange adds one s2c frame at every MTU (2 → 3) — the same +1 run #1 measured —
and that component is *constant* across the comparison Verdict 2 makes, so it cannot be what
Verdict 2 is measuring.

### 3.2 The per-MTU retransmission rates, all of them `[DB]`

Pooled over both latencies and the four lossy levels, n = 200 per (arm × MTU) cell, Wald 95 %:

| Arm | MTU | Retransmitting | Rate | 95 % CI | Δ vs own 1500 | CI on Δ | z_pooled |
|---|---|---|---|---|---|---|---|
| Sparrow | 1500 | 17 / 200 | 8.50 % | ±3.87 | — | — | — |
| Sparrow | 1450 | 19 / 200 | 9.50 % | ±4.06 | +1.00 | ±5.61 | +0.35 |
| Sparrow | 1400 | 17 / 200 | 8.50 % | ±3.87 | 0.00 | ±5.47 | 0.00 |
| Sparrow | 1360 | 13 / 200 | 6.50 % | ±3.42 | −2.00 | ±5.16 | −0.76 |
| Sparrow | 1280 | 13 / 200 | 6.50 % | ±3.42 | −2.00 | ±5.16 | −0.76 |
| Falcon | 1500 | 16 / 200 | 8.00 % | ±3.76 | — | — | — |
| Falcon | 1450 | 14 / 200 | 7.00 % | ±3.54 | −1.00 | ±5.16 | −0.38 |
| Falcon | 1400 | 20 / 200 | 10.00 % | ±4.16 | +2.00 | ±5.61 | +0.70 |
| Falcon | 1360 | 25 / 200 | 12.50 % | ±4.58 | +4.50 | ±5.93 | +1.48 |
| Falcon | 1280 | 22 / 200 | 11.00 % | ±4.34 | +3.00 | ±5.74 | +1.02 |
| Osprey | 1500 | 21 / 200 | 10.50 % | ±4.25 | — | — | — |
| Osprey | 1450 | 25 / 200 | 12.50 % | ±4.58 | +2.00 | ±6.25 | +0.63 |
| Osprey | 1400 | 25 / 200 | 12.50 % | ±4.58 | +2.00 | ±6.25 | +0.63 |
| Osprey | 1360 | 23 / 200 | 11.50 % | ±4.42 | +1.00 | ±6.13 | +0.32 |
| Osprey | 1280 | 27 / 200 | 13.50 % | ±4.74 | +3.00 | ±6.36 | +0.92 |

**Not one of these fifteen per-cell contrasts is individually significant**, and that is exactly why
the pooled split-state test in Verdict 2 is the estimator and the per-MTU table is the pattern.
n = 200 at a ~9 % base rate gives a ±4 pp interval on the rate and ±5.5 pp on a difference; the
effect is ~3.4 pp. §4.2 makes this quantitative.

Pooled over all three arms, per MTU, the MTU axis looks almost flat — because it mixes the arm that
never splits with the two that do:

| MTU | Retransmitting | Rate | 95 % CI |
|---|---|---|---|
| 1500 | 54 / 600 | 9.00 % | ±2.29 |
| 1450 | 58 / 600 | 9.67 % | ±2.36 |
| 1400 | 62 / 600 | 10.33 % | ±2.44 |
| 1360 | 61 / 600 | 10.17 % | ±2.42 |
| 1280 | 62 / 600 | 10.33 % | ±2.44 |

**This is the table a careless analysis would report, and it would conclude almost nothing.** The
monotone +1.3 pp drift across the whole MTU range is not significant (z_pooled = 0.78 for
1500 vs 1280). The signal only appears once the rows are re-pooled on split state, which requires
knowing each arm's own crossing point — i.e. requires Verdict 1 first. That is the analytical move
this experiment's design is for.

### 3.3 The split-state test, and how it is put together `[DB]`

| Stratum | Cells | n | Retransmitting | Rate |
|---|---|---|---|---|
| One segment | Osprey@1500, Falcon@1500, Falcon@1450 | 600 | 51 | 8.500 % |
| Two segments | Osprey@1450/1400/1360/1280, Falcon@1400/1360/1280 | 1400 | 167 | 11.929 % |

Δ = **+3.429 pp**, 95 % CI **±2.796**, z_pooled **2.25**, z_unpooled **2.40**, ratio **1.40×**.
`[BRIEF]` quotes ±2.80 and z = 2.40 — the CI reproduces exactly and the z is the unpooled
convention; the pooled convention gives 2.25 (§6.4 #2). Significant on both.

The strata are **not balanced** (600 vs 1400), because split state is a property of each arm's byte
count and the grid was laid out on MTU. Every cell inside each stratum has exactly 200 measured
lossy trials, both latencies are represented 50/50 in both strata, and all four lossy levels are
represented 25 % each in both strata, so the imbalance is in cell *count*, not in the distribution of
network conditions. Nothing needs reweighting.

### 3.4 The same test in the two slices that could have broken it `[DB]`

**By latency.** The pre-registered reason for including 100 ms was as a guard: it brings the RTT to
within one factor of the timer floor instead of ten, so a latency artefact would show up as the two
rungs disagreeing `[BRIEF]`.

| RTT | One segment | Two segments | Δ | CI | z_pooled | z_unpooled |
|---|---|---|---|---|---|---|
| 20 ms | 28 / 300 = 9.33 % | 82 / 700 = 11.71 % | +2.38 | ±4.06 | +1.10 | +1.15 |
| 100 ms | 23 / 300 = 7.67 % | 85 / 700 = 12.14 % | +4.48 | ±3.86 | **+2.09** | **+2.27** |

Same sign at both rungs; larger and individually significant at 100 ms. Neither rung refutes the
other, and the pooled result is not carried by one of them.

**By loss level.** Four independent replications of the same contrast at four different event rates:

| Per-direction loss | One segment | Two segments | Δ | CI | z_pooled |
|---|---|---|---|---|---|
| 0.5 % | 3 / 150 = 2.00 % | 13 / 350 = 3.71 % | +1.71 | ±2.99 | +1.00 |
| 1 % | 5 / 150 = 3.33 % | 19 / 350 = 5.43 % | +2.10 | ±3.73 | +1.00 |
| 2 % | 12 / 150 = 8.00 % | 42 / 350 = 12.00 % | +4.00 | ±5.52 | +1.32 |
| 5 % | 31 / 150 = 20.67 % | 93 / 350 = 26.57 % | +5.90 | ±7.96 | +1.40 |

**Four out of four are positive**, and the magnitude grows monotonically with the loss rate — which
is what an exposure mechanism predicts (more exposed segments matters more when more segments are
dropped) and what a fixed additive artefact would not. No individual rung is significant at these
sample sizes; the consistency is the evidence, and the pooled test is the statistic.

### 3.5 The exposure link, measured directly `[DB]`

Verdict 2 measures an *outcome*. The mechanism it is attributed to is a bigger target in the
client-to-server direction, and that is measurable on its own, without reference to
retransmissions:

| Post-quantum stratum | mean c2s frames (clean trials) | trials with `netem_drops_c2s > 0` | rate | total c2s drops |
|---|---|---|---|---|
| One segment | **8.000** | 88 / 600 | 14.67 % | 99 |
| Two segments | **9.014** | 248 / 1400 | 17.71 % | 293 |

Δ on the frame count: **+1.014** — exactly the one extra frame predicted, with the 0.014 being the
handful of autocorking outliers. Δ on the probability that netem dropped something in that
direction: **+3.05 pp ±3.47, z_pooled = 1.67** (not individually significant, correct sign, and
**numerically almost identical to the +3.43 pp retransmission-rate delta it is supposed to
explain**). The chain is: one more exposed segment → 3.0 pp more trials take a c2s drop → 3.4 pp
more trials retransmit → and, by Verdict 5, every one of those c2s drops costs a full timer
interval because there are no duplicate ACKs to be had.

### 3.6 One counter that does not mean what the pre-registration assumed `[DB]`

`sweep-cliff.yaml` pre-registers, as a confirmation criterion, that recovery should stay
"overwhelmingly TIMER-driven (`client_tcpi_total_rto` > 0 on nearly every retransmitting trial)"
`[BRIEF]`. **As literally written, that criterion fails, and it fails for a reason that strengthens
rather than weakens the hypothesis.** State this before anyone else finds it.

Over the 3,000 measured lossy trials, cross-tabulating whether the TCP connect phase itself was
slow (`tcp_connect_ns ≥ RTT + 20 ms`, i.e. a SYN or SYN-ACK was lost) against the two counters:

| | trials | with `total_rto > 0` | with `total_retrans > 0` |
|---|---|---|---|
| connect clean | 2,867 | **4** | 164 |
| connect slow (SYN-phase loss) | 133 | **133** | 133 |

**`tcpi_total_rto` in this dataset is almost entirely a SYN-phase counter.** All 133 SYN-loss trials
have it set (170 events between them) and their `tcp_connect_ns` sits at 1,021 – 2,150 ms, p50
**1,101 ms** — the 1 s initial SYN RTO, which cannot be floored by SRTT because no RTT sample exists
yet. Their `handshake_ns` is normal at the median, because `handshake_ns` starts after connect
returns. Meanwhile, of the 164 trials whose **handshake** was hit by a loss, `tcpi_total_rto` is
**zero in 160**.

The straightforward reading is that first-tail recovery on this kernel goes through the **tail loss
probe** path, which increments `tcpi_total_retrans` but not `tcpi_total_rto`, and whose probe timeout
for a single outstanding segment is `min(max(2·SRTT, 1.5·SRTT + 200 ms), RTO)` — which at both
tested RTTs clamps to the RTO exactly (20 ms: min(230, 224) = 224; 100 ms: min(350, 304) = 304). A
*second* tail loss then falls to the RTO timer proper and does get counted, which is why the 4
connect-clean trials with `total_rto > 0` are all trials with two or more retransmissions. **This
inference is not settled by this dataset**: settling it needs the packets, and the packets are gone
(§5.1). What *is* settled from the database is (a) the counter cannot be used as the timer-vs-fast
discriminator the pre-registration intended, and (b) the substantive claim — recovery is
timer-paced — is confirmed anyway by two independent measurements that do not use it: the absence of
duplicate ACKs in the c2s direction (Verdict 5, 0 / 69) and the delay quantum being exactly one RTO
(§3.8). The criterion was wrong about the instrument, not about the physics.

**The measured timer, for the record `[DB]`.** `client_tcpi_rto_us`, the effective retransmission
timeout each socket carried at the end of the handshake, is **224,000 µs on 1,824 of 1,875 measured
trials at 20 ms RTT** and **304,000 µs on 1,828 of 1,875 at 100 ms** (the remainder are trials that
retransmitted and left the socket in backoff, up to 5.88 s). That is `SRTT + max(2·SRTT, 200 ms)`
with SRTT ≈ RTT — **224 ms and 304 ms, not the 200 ms floor commonly quoted**, and it reproduces the
brief's figures exactly. The server side reads identically (p50 224,000 / 304,000 µs).

### 3.7 The recovery-mode decomposition `[DB]`

Classifying all 3,000 measured lossy trials. "Excess" is `handshake_ns` minus that latency's clean
p50 (20.616 ms at 20 ms, 100.776 ms at 100 ms); the timer unit is that latency's measured RTO
(224 / 304 ms from §3.6). The SYN-phase class is separated first, because its retransmission is real
but happens before `handshake_ns` starts:

| Class | n | share | handshake p50 | excess p50 | excess Σ | share of all handshake time | with dup-ACKs |
|---|---|---|---|---|---|---|---|
| **A** clean, nothing retransmitted anywhere | 2,703 | 90.10 % | 21.46 ms | 0.0 ms | 169 ms | 0.07 % | 66 |
| **B** SYN/SYN-ACK lost (connect paid it, not the handshake) | 133 | 4.43 % | 100.62 ms | 0.1 ms | 12,724 ms | 5.47 % | 36 |
| **C** handshake loss, sub-timeout recovery (excess < 0.75 RTO) | 59 | 1.97 % | 229.59 ms | 128.8 ms | 5,174 ms | 2.22 % | 33 |
| **D** handshake loss, **one timeout** (0.75 – 1.75 RTO) | 103 | 3.43 % | 295.08 ms | 274.5 ms | 31,614 ms | **13.59 %** | 5 |
| **E** handshake loss, **two or more timeouts** | 2 | 0.07 % | 484.29 ms | 463.7 ms | 927 ms | 0.40 % | 0 |

Total handshake time over the 3,000 lossy trials: **232,697 ms**.

Read the `dup-ACK` column against the classes: class **C** — the trials that recovered *faster* than
a timer — has duplicate ACKs in 33 of 59 (56 %), while class **D**, the timer-driven class, has them
in 5 of 103 (5 %). The two recovery paths are cleanly separated by the one signal the mechanism says
should separate them.

Per latency:

| Class | 20 ms (n = 1500) | excess Σ | 100 ms (n = 1500) | excess Σ |
|---|---|---|---|---|
| A clean | 1,353 (90.20 %) | 46 ms | 1,350 (90.00 %) | 123 ms |
| B SYN-phase | 67 (4.47 %) | 7,209 ms | 66 (4.40 %) | 5,515 ms |
| C sub-timeout | 25 (1.67 %) | 749 ms | 34 (2.27 %) | 4,425 ms |
| D one timeout | 53 (3.53 %) | 12,682 ms | 50 (3.33 %) | 18,932 ms |
| E two or more | 2 (0.13 %) | 927 ms | 0 | — |

Class shares barely move between the two rungs — the *incidence* of loss recovery is set by the loss
rate, not by the latency — while the cost per event scales with the RTO, which scales with the RTT.

**The excess is quantised, and the quantum is the RTO `[DB]`.** Histogram of excess handshake time
over the 164 connect-clean retransmitting trials, in 20 ms bins:

- **20 ms RTT** (clean p50 20.6 ms, RTO 224 ms): 20 ms ×10, 40 ms ×15, **220 ms ×22, 240 ms ×29**,
  280 ms ×1, 320 ms ×1, 460 ms ×1, 480 ms ×1.
- **100 ms RTT** (clean p50 100.8 ms, RTO 304 ms): 120 ms ×13, 140 ms ×21, **300 ms ×4, 320 ms ×15,
  340 ms ×3**, 400 ms ×5, **420 ms ×19**, 440 ms ×3, 520 ms ×1.

The modes at 220 – 240 ms and 300 – 340 ms are one RTO. The modes at 460 – 480 ms and 400 – 440 ms
are **one RTO plus one RTT** — the timer fires, the retransmitted flight is sent, and the rest of the
handshake still needs its round trip. The low modes (20 – 40 ms, 120 – 140 ms) are one to one-and-a-bit
RTTs: recovery inside the flight, which only the server's multi-segment direction can do.

### 3.8 What loss recovery costs, and its share of the total `[DB]`

Summing the excess over each latency's clean p50 across every trial that retransmitted anywhere:

| Measure | Value |
|---|---|
| Total handshake time, 3,000 measured lossy trials | **232,697 ms** |
| Trials that retransmitted anywhere | **297 = 9.90 %** |
| Their median **total** handshake | **229.78 ms** |
| Their median **excess** over the clean p50 | **129.00 ms** |
| Total excess | **50,440 ms = 21.68 % of all handshake time** |
| — of which, trials whose connect was clean (classes C/D/E) | 37,716 ms = 16.21 % |
| — of which, trials that also lost a SYN (class B) | 12,724 ms = 5.47 % |
| **Timer-driven only** (classes D + E) | **105 trials = 3.50 %**, 32,542 ms = **13.98 %**, median excess **304.9 ms** |

The **21.68 %** reproduces the brief's "loss recovery accounts for 21.7 % of all handshake time,
concentrated in 9.9 % of trials" exactly, and the 9.90 % incidence to two decimals. The brief's
"at a median 230 ms each" is the median **total handshake time** of an affected trial (229.78 ms),
not the median **cost** of the recovery, which is 129.00 ms — the difference being that 45 % of
retransmitting trials are class B, whose retransmission cost their connect a second and their
handshake nothing (§6.4 #3).

**Tail percentiles by split state, post-quantum arms, lossy trials `[DB]`.** Shown with the
instability warning of §4.2 attached:

| RTT | Stratum | n | p50 | p75 | p90 | p95 | p99 |
|---|---|---|---|---|---|---|---|
| 20 ms | one segment | 300 | 20.65 | 20.77 | 21.06 | 51.18 | 266.69 |
| 20 ms | two segments | 700 | 20.64 | 20.77 | 21.21 | 51.22 | 268.30 |
| 20 ms | Sparrow @1500 | 100 | 20.60 | 20.68 | 20.97 | 21.05 | 247.28 |
| 20 ms | Sparrow <1500 | 400 | 20.58 | 20.66 | 20.79 | 20.99 | 247.56 |
| 100 ms | one segment | 300 | 100.81 | 101.13 | 101.46 | 101.72 | 413.80 |
| 100 ms | two segments | 700 | 100.83 | 101.14 | **101.85** | **231.69** | **527.27** |
| 100 ms | Sparrow @1500 | 100 | 100.78 | 101.10 | 101.44 | 116.88 | 430.13 |
| 100 ms | Sparrow <1500 | 400 | 100.72 | 100.95 | 101.30 | 101.67 | 430.07 |

The p95 at 100 ms moves from 101.72 ms (one segment) to 231.69 ms (two segments) — a 2.3× jump that
is the direct user-visible consequence — but a p95 of 300 samples at a ~12 % event rate sits right
on the boundary of the retransmitting tail and can move by 130 ms when one trial changes. **Cite the
rate and the per-event cost; do not cite this p95 as an effect size.**

### 3.9 Expected cost per handshake `[DB]`, explicitly estimator-dependent

The one mean in this document. Averaging `max(0, handshake − that latency's clean p50)` over **all**
lossy trials of a stratum gives the extra milliseconds an average handshake on a lossy link pays:

| Stratum | n | mean extra per handshake |
|---|---|---|
| Post-quantum, one segment | 600 | **10.49 ms** |
| Post-quantum, two segments | 1400 | **23.53 ms** |
| Sparrow, MTU 1500 | 200 | 11.53 ms |
| Sparrow, MTU < 1500 | 800 | 11.49 ms |

Post-quantum difference **+13.04 ms**; classical control **−0.04 ms**; difference-in-differences
**+13.08 ms**. This is a mean of a heavily bimodal distribution and it is dominated by the ~10 % of
trials in the tail, so the *ratio* (2.24×) and the DiD sign are the robust claims and the absolute
milliseconds are estimator-dependent — the same caution `RESULTS-RUN-1.md` §3.6 attaches to its own
expected-cost figures. Averaged over this grid's loss mix (25 % each at 0.5/1/2/5 % per-direction
loss); a real link's mix is not this one.

### 3.10 A second, larger target this dataset stumbled into `[DB]`

Not a verdict, and not what the run was designed to measure, but it is in the data and it should not
be lost. Over the 3,000 measured lossy trials the **connect phase** consumed **320,290 ms** — more
than the 232,697 ms the handshakes themselves took. **133 trials (4.43 %) lost a SYN or SYN-ACK**,
and each paid the 1 s initial SYN RTO (p50 1,101 ms, p95 1,129 ms, max 2,150 ms). That is
**139,634 ms = 43.60 % of all connect time** spent in a single timer whose value is fixed at 1 s
because the kernel has no RTT sample when it arms it.

`handshake_ns` — the metric this project reports — **excludes** it. A user-visible
time-to-first-byte does not. The `rto_low` arm of `results-arms.db` installs its floor on the
*listening* socket before `accept` and on a socket created before `connect` precisely so that the
floor is in place before the first variance sample exists `[BRIEF]`, which means it is positioned to
affect this 1 s timer too. **This dataset does not test that** and the claim is not made here; it is
flagged as the larger of the two targets and as a thing to look for when the arms run lands.

---

## 4. What this dataset does not show, and cannot show

### 4.1 The timer-driven signal is directionally right but not significant on its own

Verdict 2 is about *whether* a handshake retransmits. The stronger claim — that a split ClientHello
specifically raises the incidence of **timer-driven** recovery, which is the mechanism — does not
reach significance in this dataset:

| Definition of "timer-driven" | One segment | Two segments | Δ | CI | z_pooled | z_unpooled | Verdict |
|---|---|---|---|---|---|---|---|
| excess ≥ 0.75 RTO (any connect state) | 19 / 600 = 3.17 % | 61 / 1400 = 4.36 % | +1.19 | ±1.76 | +1.25 | +1.32 | **NOT SIGNIFICANT** |
| classes D + E of §3.7 (connect clean) | 17 / 600 = 2.83 % | 52 / 1400 = 3.71 % | +0.88 | ±1.66 | +0.99 | +1.04 | **NOT SIGNIFICANT** |

Both are positive, both are about a third of the way to significance, and the corresponding
classical control is **exactly flat** under the same definition (Sparrow: 7 / 200 = 3.50 % at MTU
1500 vs 29 / 800 = 3.63 % below it; Δ +0.125 pp ±2.86, z_pooled = 0.08). Any *handshake-phase* loss,
which is the wider class, does separate: post-quantum 27 / 600 = 4.50 % → 101 / 1400 = 7.21 %,
Δ +2.71 pp ±2.14, **z_pooled = 2.27, SIGNIFICANT**, against a classical control of
3.50 % → 3.63 %, z = 0.08 — difference-in-differences **+2.59 pp**.

**So: report "a split ClientHello makes a handshake more likely to be hit by a loss it must recover
from, and that recovery is timer-paced" — both halves supported. Do not report "a split ClientHello
significantly raises the rate of timer-driven recovery" — that specific proportion is underpowered
here.** The mechanism half rests on Verdict 5 (0 / 69 duplicate ACKs, z = 6.04) and on §3.7's
quantised excess, which are strong; the incidence half rests on Verdict 2, which is significant; the
*conjunction* as a single proportion is not.

### 4.2 n = 25 per cell: read the step pattern, not the decimals

Each of the 150 cells holds exactly 25 measured trials `[DB]`. At a ~10 % retransmission rate a cell
contains **2.5 events**, so one trial changing moves a cell's rate by **4 pp**. The pre-registration
put the per-cell resolution at "roughly ±10 pp — enough to see a doubling of the exposed segment
count but nowhere near enough for a few-pp claim" `[BRIEF]`; the realised Wald half-width on a
200-trial (arm × MTU) cell is **±3.4 to ±4.7 pp**, and on a difference between two such cells
**±5.2 to ±6.4 pp**. The effect is 3.4 pp.

Consequences, and they are not optional:

- **No per-cell contrast in §3.2 is evidence by itself.** Fifteen of them are listed; none is
  significant; the *pattern* across them (Verdict 4's sign flip, each arm at its own predicted
  crossing) is what carries information, because the predicted crossing points were fixed before the
  run and differ between arms.
- **No per-cell percentile appears as evidence anywhere.** §3.8's tail table is pooled to 300 – 700
  trials and still carries a warning.
- **The one deterministic measurement is the segment count.** `data_packet_count_c2s`,
  `client_hello_bytes`, `client_tcpi_snd_mss` and `bytes_c2s_wire` are not statistical: they are
  identical in 250 of 250 clean trials per cell (249 of 250 in one cell). Verdict 1 is not a
  statistical claim at all, which is why it is the foundation the rest is pooled on.
- Do not read the 1360-vs-1280 ordering, Osprey's dip at 1360, or Sparrow's fall to 6.50 % as
  anything. Those are 2-to-4-trial movements.

### 4.3 The ClientHello here is minimal, not browser-sized

Sparrow's ClientHello is **220 B** `[DB]`. A real browser's is several times that: ALPN, SNI, a
session ticket, GREASE entries, a longer group and signature-algorithm list, key shares for more than
one group, padding. This matters in two specific directions and it is easy to get the sign wrong:

- **The crossing points measured here are lower bounds on the MTU at which real clients cross.** A
  production post-quantum ClientHello is *larger* than 1,404 B, so it splits at a *higher* MTU than
  1,456 — possibly at 1500 itself, with no MTU reduction needed at all. The Meta report that
  ML-KEM-768's key share breaks TCP Fast Open `[BRIEF]` is the same boundary seen from the other
  side.
- **Sparrow's flatness is partly an artefact of how small 220 B is.** A real classical ClientHello of
  ~600 B still would not split at 1280, so the control's validity survives; but a reader must not
  conclude "classical clients never cross the boundary" from a 220 B measurement.

Nothing here involves TLS Fast Open, 0-RTT resumption, session tickets, a piggybacked HTTP request,
a post-quantum certificate, a chain deeper than 1, or a bandwidth-limited link.

### 4.4 Specific things this dataset cannot be used to claim

- **Anything about post-quantum certificates.** `cert_profile` is `ecdsa_p256` on all 4,500 rows by
  design. Run #1's certificate verdict (+3.24 pp, z = 5.75) is the reference for that, with run #1's
  pre-fix caveat attached to its key-exchange verdict but *not* to its certificate verdict.
- **Anything about pure key-exchange effects at fixed MTU.** Osprey sits 2.50 pp above Falcon at
  MTU 1500 (21/200 vs 16/200) and 2.00 pp above Sparrow; at n = 200 that is z ≈ 0.86, noise. This
  run does not re-test run #1's Verdict 1 and does not resolve it. Run #1's key-exchange result
  remains **NOT RESOLVED**, never "no effect" — the segmentation defect halved its sensitivity to
  exactly the one-segment differences it was looking for.
- **Anything about ML-KEM's compute cost.** There is no 0 ms latency rung in this grid, so this
  dataset contains no cell in which computation is visible. Run #1 measured +0.053 ms at 0 ms RTT
  (0.0565 % of handshake time); an earlier 0.2 ms figure was wrong. `[BRIEF]` ML-KEM-768's arithmetic
  is *cheaper* than the X25519 it ships beside (9.4 µs encapsulation vs 20.6 µs locally), and the
  40 % CPU figure reported elsewhere is hybrid running both algorithms, not ML-KEM being slow.
- **Anything about recovery-arm interventions.** `recovery_arm = base` on every row, and
  `rto_min_us` read back at the kernel default 200,000 µs on every socket. The `rto_low` comparison
  lives in `results-arms.db`, the worked example, and is reported in `docs/RESULTS-ARMS.md` — not
  here, and not as a baseline claim.
- **Anything about burst loss, reordering, or congestion.** netem was configured `loss random` with
  no correlation, no reorder, no rate limit, and `limit 1000` — so the queue never filled and no
  drop in this dataset is a congestion drop.
- **Anything cross-machine.** One host, one kernel (6.18.33.2-microsoft-standard-WSL2 under WSL2),
  `initcwnd 10`, `ac_power unknown`.

---

## 5. Threats to validity, and one real provenance defect

### 5.1 This run's 4,500 pcaps no longer exist `[DB]`

**The defect.** `trials.pcap_path` in `cliff.db` points at
`/home/heliosfr/pqbench/runs/1/pcaps/trial-000000.pcap` … `trial-004499.pcap`. That directory is
derived from `run_id`, and **`run_id` restarts at 1 in every database file.** Three different runs
have therefore claimed the same 4,500 filenames:

| Run | Wrote those names | Evidence |
|---|---|---|
| `results.db` `run_id = 1` (15,000 trials) | 2026-09-20, 18:51 – 21:53 | `runs/1/pcaps` holds 15,000 files; `trial-014999.pcap` mtime 2026-09-20 22:53 |
| `cliff.db` `run_id = 1` (this run, 4,500) | 2026-09-21, 13:47 – 14:43 | this run's own timestamps |
| `results-arms.db` `run_id = 1` (the worked example; it was in flight when this table was written, and has since finished at 10,000 trials) | 2026-09-21, from 16:46 | `trial-000000.pcap` mtime **2026-09-21 17:46:53**, `trial-006400.pcap` mtime **19:03:11** |

`trial-000000.pcap` and `trial-004499.pcap` both carry mtimes **after this run finished at 14:43:47**
(17:46:53 and 18:45:31), which is the arms run overwriting them. **Every capture this run produced is
gone**, and the files now sitting at those paths belong to a different experiment with a different
grid — so a naive re-analysis that trusts `pcap_path` would not merely fail, it would silently
analyse the wrong packets.

**What this does and does not invalidate.** Every pcap-derived **column** in `cliff.db` is still
valid: `data_packet_count_c2s`, `packet_count_*`, `max_packet_size`, `retransmit_count`,
`dup_ack_count`, `out_of_order_count`, `bytes_*_wire`, `client_hello_record_bytes`,
`server_flight_*`, `capture_issues`, `tcpdump_*` were all computed from the real captures at capture
time and stored. Every number in this document comes from those columns or from `TCP_INFO`, and every
one is re-derivable. What is **not** re-derivable is anything needing the packet timeline: sequence-hole
sizes, the drop-granularity gate (§1.6), and the tail-loss-probe-versus-RTO question (§3.6).

**What to do about it.** Two things, and neither is optional before the next sweep:
1. Make the capture directory unique per database as well as per run (e.g. derive it from the db
   filename or a run UUID, not from `run_id` alone), and refuse to start a sweep whose target
   capture directory is non-empty.
2. Treat §1.6's drop-granularity figures as `[BRIEF]` wherever they are cited, and re-run the gate
   on a fresh post-fix dataset whose captures still exist before any packet-level claim is published.

### 5.2 One trial failed, and it is not where the brief says `[BRIEF≠DB]`

`trial_id = 2527`: `is_warmup = 1`, `success = 0`, `error_kind = server_timeout`,
`error_message = "server did not exit within 5s after the client finished"`,
`capture_ok = 0`, `capture_issues = ["FLIGHT_MISMATCH","TLS_STREAM_GAP"]`. Its cell is
**MTU 1360, 20 ms RTT, 5 % loss, `pq_only`** — profile `ea5379650fe6`.

The brief calls it "a warm-up, server teardown timeout at the hardest cell". It is a warm-up and it
is a teardown timeout; it is **not** the hardest cell on this grid, which is MTU 1280 / 100 ms / 5 %.
Because it is a warm-up, **no measured trial is missing**: all 150 cells hold exactly 25 measured
trials, and the failure is excluded from every number in this document by the `is_warmup = 0 AND
success = 1` filter. The client had completed its handshake; only the server process's exit was slow.

### 5.3 Capture anomalies `[DB]`

`capture_issues` is non-empty on 81 of 4,500 captures: `FLIGHT_MISMATCH` on 60, `ICMP_SEEN` on 19,
`NO_CLOSE` on 1, and one trial carrying `FLIGHT_MISMATCH` + `TLS_STREAM_GAP` (the failed warm-up).
Restricting to the **3,750 measured** trials leaves **51 `FLIGHT_MISMATCH` and 1 `NO_CLOSE`, and
zero `ICMP_SEEN`** — every ICMP sighting is in a warm-up. `server_flight_aligned = 0` on 61 of 4,500
and is 1 on every clean trial. As in run #1, `FLIGHT_MISMATCH` fires when loss tears a flight and the
pcap's reconstructed boundary no longer matches the endpoint's report; it does not touch `TCP_INFO`,
which is what every rate here uses. **No trial was excluded on this basis.**

### 5.4 The loss probe's stopping rule biases it upward

Stated in full in §1.5. Raw pooled probe loss overshoots the configured value by ≈5 packets per
block at every rung; with that tail subtracted the agreement is within 0.11 pp. The correction is the
author's estimate, not an instrument reading. This does not affect any rate in this document — the
netem configuration itself is recorded verbatim per block in `netem_json` (`loss random 5%`,
`delay 50000us`, `limit 1000`, plus the qdisc's own `packets`/`drops` counters) and the per-trial
`netem_drops_*` deltas are what the mechanism analysis uses.

### 5.5 Conditions not recorded

`ac_power = unknown` (same gap as run #1). `git_commit` is
`7f2e4e2461dd37a79b918158434f86cadb72c109-dirty` — better than run #1's `uncommitted`, but the
`-dirty` suffix means the exact source is not recoverable from the hash alone. No per-packet rows
were stored (`capture_packets: false`), which combined with §5.1 means the packet timeline of this
run exists nowhere.

---

## 6. Reproduction, and what to check first

### 6.1 Commands

```bash
# Re-run the sweep (needs root for the namespaces; ~57 min on this machine).
# NOTE: fix the pcap-directory collision of 5.1 first, or point --db at a fresh
# directory, or this will overwrite whatever is currently in runs/1/pcaps.
cd /home/heliosfr/pqbench
make sweep CONFIG=sweep-cliff.yaml DB=cliff.db
# or directly:
.venv/bin/python -m pqbench sweep --config sweep-cliff.yaml --db cliff.db

# Cost estimate without running anything:
make sweep-dry-run CONFIG=sweep-cliff.yaml DB=cliff.db

# Figures and the dashboard:
make analyse RUN_ID=1 DB=cliff.db OUT=figures
make watch DB=cliff.db PORT=8765
```

The pre-registered query helpers named in `sweep-cliff.yaml` are
`pqbench.analysis.queries.BoundaryQueries`: `client_hello_segments()` for Verdict 1,
`incidence("retransmitted")` for Verdicts 2 – 4, `timer_driven()` for §3.7 — with §3.6's warning
about what `tcpi_total_rto` actually counts attached to the last of those.

### 6.2 The pre-registered CONFIRM / REFUTE criteria, scored

`sweep-cliff.yaml` fixed these before the run `[BRIEF]`. Scoring them honestly:

| Criterion | Outcome |
|---|---|
| `data_packet_count_c2s` steps up by exactly one at the predicted MTU, with `client_hello_bytes` and `client_tcpi_snd_mss` confirming size and MSS | **PASS** — exactly, in every cell (Verdict 1) |
| The fraction of handshakes that retransmit rises materially at that same MTU | **PASS** on the pooled split-state test (+3.43 pp, z 2.25/2.40); **not** significant cell-by-cell (§3.2, §4.2) |
| Recovery stays overwhelmingly timer-driven, `client_tcpi_total_rto > 0` on nearly every retransmitting trial | **FAILS AS WRITTEN, for an instrument reason** — the counter is a SYN-phase counter here (§3.6). The substance passes on two independent measurements: 0/69 duplicate ACKs in the c2s direction and an excess quantised at exactly 1 RTO. |
| Sparrow shows no such step at any MTU | **PASS** — −0.75 pp, z −0.35 on the retransmission rate; +0.13 pp, z 0.08 on the timer-driven classes (and exactly 0.00 pp under §4.1's first, wider timer definition) |
| REFUTED if the step appears at an MTU other than the predicted crossing | **not triggered** — every step is at its predicted crossing |
| REFUTED if a material share of retransmitting trials recover by fast retransmit | **not triggered in the c2s direction** (0 of 69); 42 % of s2c-direction losses do, which is expected and is the contrast that makes the c2s zero meaningful |

### 6.3 Telling this dataset from run #1's

| Marker | run #1 (`results.db`) | this run (`cliff.db`) |
|---|---|---|
| `runs.notes` contains `segmentation_guard=one_segment_per_skb/v1` | no | **yes** |
| `netem_json.segmentation.verified` | absent | `true` in all 50 blocks |
| `mtu` distinct values | 1 (1500) | **5** |
| `cert_profile` distinct values | 2 | **1** (`ecdsa_p256`) |
| `latency_ms` distinct values | 5 (0 – 200) | 2 (20, 100) |
| Measured trials per cell | 90 | 25 |
| `client_rto_min_us` | NULL (pre-schema-v3) | 200,000 |

### 6.4 The five places the brief and the database disagree

1. **"confirmed to the byte in all 20 verification cells."** That 20-cell figure is a **pre-sweep**
   measurement recorded in `sweep-cliff.yaml`'s header (5 MTU × 2 latency × 2 post-quantum arms), not
   a `cliff.db` statistic. In `cliff.db` the byte-exact confirmation holds in all **15** (arm × MTU)
   combinations, 250 measured trials each, plus `client_tcpi_snd_mss = MTU − 52` and
   `syn_mss = MTU − 40` on all **3,750** measured trials.
2. **"z = 2.40" on the split-state test.** That is the unpooled statistic. The pooled statistic —
   the one `RESULTS-RUN-1.md` uses throughout — is **2.25**. Both exceed 1.96; the CI (±2.796)
   reproduces the brief exactly. Same for the classical control: brief −0.34 (unpooled),
   pooled −0.35.
3. **"at a median 230 ms each."** 229.78 ms is the median **total handshake time** of an affected
   trial, not the median **cost** of its recovery, which is **129.00 ms** — because 133 of the 297
   affected trials lost a SYN and paid for it in `tcp_connect_ns`, not in `handshake_ns` (§3.7,
   §3.8).
4. **"1 failed (a warm-up, server teardown timeout at the hardest cell)."** Correct except for the
   cell: it is MTU 1360 / 20 ms / 5 %, not the hardest cell on the grid (§5.2).
5. **"recovery stays timer-driven, `client_tcpi_total_rto` > 0 on nearly every retransmitting
   trial."** `tcpi_total_rto` is 0 on 160 of the 164 handshake-phase-loss trials and > 0 on all 133
   SYN-phase ones. The conclusion survives on other evidence; the instrument does not (§3.6, §6.2).

---

## 7. Bottom line

**What this dataset establishes, at the level of "a sceptic can re-derive it":**

1. A post-quantum ClientHello crosses the one-segment boundary at a **specific, arithmetically
   predictable MTU** — Osprey below 1456, Falcon below 1424 — and the crossing is visible three
   independent ways in the database: the segment count steps by exactly one, the wire bytes step by
   exactly one header set (+66 B), and the MSS is exactly MTU − 52 on every row. **Verdict 1 is not a
   statistical claim.** `[DB]`
2. When that crossing happens, the retransmission rate rises **+3.43 pp (8.50 % → 11.93 %),
   1.40×, z 2.25 / 2.40, CI ±2.80**, with the crypto held byte-for-byte identical across the
   comparison. `[DB]`
3. The classical control over the same MTU range moves **−0.75 pp (z −0.35)**, so the
   difference-in-differences is **+4.18 pp** and the effect is the packet boundary, not the MTU.
   `[DB]`
4. Falcon's sign **flips at its own crossing point and not at Osprey's** — −1.0 pp at the MTU where
   it still fits one segment, then +2.0, +4.5, +3.0 once it does not. Three arms, three predicted
   crossings, three matching step patterns. `[DB]`
5. The reason it costs anything is that **the ClientHello cannot fast-retransmit**: 0 of 69
   c2s-direction losses produced a duplicate ACK, against 30 of 72 in the server's direction
   (z 6.04). Every such loss therefore falls to a timer. `[DB]`
6. That timer is **224 ms at 20 ms RTT and 304 ms at 100 ms**, not the 200 ms floor commonly
   quoted — `SRTT + max(2·SRTT, 200 ms)`, read back off the socket on 3,652 of 3,750 measured
   trials. The measured handshake excess is quantised at exactly that value, sometimes plus one RTT.
   `[DB]`
7. Loss recovery accounts for **21.68 % of all handshake time** on this grid's lossy links,
   concentrated in **9.90 %** of trials; timer-driven recovery alone is **3.50 % of trials and
   13.98 % of the time**, at a median **305 ms** each. `[DB]`

**What it does not establish:** that a split ClientHello significantly raises the *timer-driven*
rate specifically (z 1.00 – 1.32, underpowered — §4.1); anything about post-quantum certificates,
about key exchange at fixed MTU, about compute, or about any recovery intervention (§4.4); and
nothing packet-level is re-derivable, because the captures are gone (§5.1).

**Where it sits in the project.** Run #1 measured the certificate effect and left the key-exchange
question **NOT RESOLVED** because a segmentation defect halved its sensitivity to exactly
one-segment differences. This run replaces that question with a sharper one it *can* answer, on a
fixed harness: not "does a bigger key share cost something" but "**what does the packet boundary
cost, and why is it the first flight that pays**". The answer is a located bottleneck with a
mechanism, a threshold, a price and a control — and, per `docs/RESEARCH-DIRECTION.md` and
`docs/MLKEM768-BOTTLENECKS.md` `[BRIEF]`, neither the MTU crossing point nor the fast-retransmit
failure on the first flight has been published by anyone.

**What it hands forward.** This dataset specifies an optimisation's target precisely, without naming
the optimisation: the cost is not bytes, not CPU, and not the median — it is a **224 – 304 ms timer on a
flight that cannot use fast recovery**, paid by ~4 % of handshakes on a 1 %-loss link and by more as
loss rises. **Designing the intervention that exploits that is the author's own work** and is not done;
`docs/STRIPE-YOUNG-SCIENTIST.md` §7.1 states the constraints it will have to meet. What *has* been done
is a **worked example** — `results-arms.db` lowers that timer's floor for the duration of the handshake
and is written up in `docs/RESULTS-ARMS.md` — whose purpose is to show the rig can referee such a
candidate, safety cells and all, rather than to be the candidate. §3.10 adds a second, larger target
this run found by accident: **43.60 % of all connect time on lossy links goes to the 1 s initial SYN
RTO**, a timer armed before any RTT sample exists — which is exactly the placement problem (floor the
listening socket before `accept`, not the accepted socket after) that §1.8 of `docs/RESULTS-ARMS.md`
documents, and which the arms implementation already solves.

---

## Appendix A — queries, so a sceptic can re-derive every number

All reads were
`sqlite3.connect('file:/home/heliosfr/pqbench/cliff.db?mode=ro', uri=True)` under
`/home/heliosfr/pqbench/.venv/bin/python`. The common filter and the two derived predicates are
written once:

```sql
-- B   := FROM trials WHERE run_id = 1 AND is_warmup = 0 AND success = 1
-- RT  := (client_tcpi_total_retrans + server_tcpi_total_retrans)
-- RTO := (client_tcpi_total_rto     + server_tcpi_total_rto)
-- SPLIT      := client_hello_bytes >  (mtu - 52)     -- ClientHello needs two segments
-- ONE_SEG    := client_hello_bytes <= (mtu - 52)     -- ClientHello fits one segment
-- PQ         := kex_group IN ('hybrid','pq_only')
-- CONNECT_OK := tcp_connect_ns < (latency_ms + 20) * 1000000   -- no SYN-phase timeout
```

**A1 — identity, grid, counts, balance and the negative checks (§1.1 – §1.3).**
```sql
SELECT * FROM runs;                                                        -- 1 row; sweep_config_json is the grid
SELECT COUNT(*), SUM(is_warmup), SUM(success=0) FROM trials WHERE run_id=1;  -- 4500, 750, 1
SELECT COUNT(DISTINCT profile_id) FROM trials;                             -- 50
SELECT COUNT(*), SUM(ok) FROM profile_verifications;                       -- 50, 50
SELECT capture_ok, COUNT(*) FROM trials GROUP BY 1;                        -- (0,1) (1,4499)
SELECT SUM(tcpdump_dropped_by_kernel), MAX(tcpdump_dropped_by_kernel),
       SUM(foreign_frames) FROM trials;                                    -- 0, 0, 0
SELECT tls_version, cipher_suite, handshake_kind, COUNT(*) FROM trials GROUP BY 1,2,3;  -- one row, 4500
SELECT SUM(hello_retry_request) FROM trials;                               -- 0
SELECT kex_group, kex_group_name, kex_codepoint, selected_group, COUNT(*)
  FROM trials GROUP BY 1,2,3,4;         -- classical/X25519/29, hybrid/X25519MLKEM768/4588, pq_only/MLKEM768/513; 1500 each
SELECT cert_profile, chain_depth, cert_chain_len, COUNT(*) FROM trials GROUP BY 1,2,3;  -- one row, 4500
SELECT peer_cert_chain_bytes, COUNT(*) /*B*/ GROUP BY 1;                   -- (462, 3750)
SELECT n, COUNT(*) FROM (SELECT COUNT(*) n FROM trials
  WHERE is_warmup=0 GROUP BY profile_id, kex_group) GROUP BY 1;            -- (25, 150)
SELECT recovery_arm, recovery_error, recovery_late_set, COUNT(*) /*B*/ GROUP BY 1,2,3;  -- (base, NULL, 0, 3750)
SELECT client_rto_min_us, server_rto_min_us, COUNT(*) /*B*/ GROUP BY 1,2;  -- (200000, 200000, 3750)
SELECT trial_id, is_warmup, success, profile_id, kex_group, mtu, latency_ms, loss_pct,
       error_kind, error_message, capture_ok, capture_issues
  FROM trials WHERE success=0;                                             -- the single failed warm-up, 5.2
-- Verdict 0, the zero-loss control:
SELECT COUNT(*), SUM(RT>0), SUM(retransmit_count),
       SUM(netem_drops_c2s+netem_drops_s2c), SUM(RTO),
       SUM(client_tcpi_dsack_dups+server_tcpi_dsack_dups)
  /*B*/ AND loss_pct=0;                                                    -- 750, 0, 0, 0, 0, 0
SELECT loss_pct, SUM(client_tcpi_dsack_dups+server_tcpi_dsack_dups) /*B*/ GROUP BY 1;  -- 0,0,0,0,1
```

**A2 — execution order and block durations (§1.4).**
```sql
SELECT profile_id, mtu, latency_ms, loss_pct, MIN(started_at), MAX(started_at), COUNT(*)
  FROM trials GROUP BY 1 ORDER BY 5;        -- 50 rows; Appendix C. Duration = MAX-MIN per block.
SELECT latency_ms, wall_clock_ns /*B*/;     -- reduced to p50/p95/max in Python
```

**A3 — emulation verification and the loss probe (§1.5).**
```sql
SELECT configured_rtt_ms, COUNT(*), SUM(ok), MIN(rtt_median_ms), MAX(rtt_median_ms),
       MIN(rtt_min_ms), MAX(rtt_mdev_ms), MIN(rtt_quantum_ms), MAX(rtt_quantum_ms),
       MIN(ping_received), MIN(ping_sent)
  FROM profile_verifications GROUP BY 1;
SELECT ROUND(expected_e2e_loss_pct,3), COUNT(*), SUM(loss_probe_sent), SUM(loss_probe_received),
       ROUND(MIN(loss_probe_loss_pct),3), ROUND(MAX(loss_probe_loss_pct),3)
  FROM profile_verifications GROUP BY 1 ORDER BY 1;
-- raw pooled loss = (sent-received)/sent; the tail-corrected column subtracts 5 in-flight per block:
--   (sent - 5*blocks - received) / (sent - 5*blocks)
SELECT latency_ms, client_tcpi_rtt_us /*B*/ AND loss_pct=0;   -- the second, independent RTT instrument
```

**A4 — the segmentation guard and the oversized-frame gate (§1.6).** `netem_json` is JSON; the guard
block is read per row:
```python
import json, sqlite3, collections
c = sqlite3.connect('file:/home/heliosfr/pqbench/cliff.db?mode=ro', uri=True)
seen = collections.Counter()
for pid, nj in c.execute("SELECT profile_id, netem_json FROM profile_verifications"):
    s = json.loads(nj)['segmentation']
    seen[(s['guard'], s['applied'], s['verified'], s['gso_max_segs_requested'],
          s['sysctl_readback']['ns_client']['net.ipv4.tcp_min_tso_segs'],
          s['sysctl_readback']['ns_server']['net.ipv4.tcp_min_tso_segs'],
          s['link_readback']['veth-c']['gso_max_segs'],
          s['link_readback']['veth-s']['gso_max_segs'])] += 1
print(seen)   # -> one key, count 50: ('one_segment_per_skb/v1', True, True, 1, '1', '1', 1, 1)
```
```sql
SELECT mtu, SUM(max_packet_size > mtu+14), MAX(max_packet_size), COUNT(*) /*B*/ GROUP BY 1;
  -- (1280,0,1294,750) (1360,0,1374,750) (1400,0,1414,750) (1450,0,1464,750) (1500,0,1514,750)
SELECT netem_pkts_s2c - packet_count_s2c, COUNT(*) /*B*/ GROUP BY 1;   -- 0:3592 1:151 2:7
SELECT netem_pkts_c2s - packet_count_c2s, COUNT(*) /*B*/ GROUP BY 1;   -- 0:3601 1:142 2:7
```

**A5 — sizes, MSS and segment counts (Verdict 1, §3.1).** Restricted to `loss_pct=0` so no
retransmission pollutes a count.
```sql
SELECT kex_group, client_hello_bytes, client_hello_record_bytes, COUNT(*) /*B*/ AND loss_pct=0 GROUP BY 1,2,3;
  -- classical 220 (250), hybrid 1404 (250), pq_only 1372 (250)
SELECT kex_group, MIN(client_hello_bytes), MAX(client_hello_bytes),
       COUNT(DISTINCT client_hello_bytes), COUNT(*) /*B*/ GROUP BY 1;   -- 1 distinct value per arm over all 1250
SELECT mtu, syn_mss, client_tcpi_snd_mss, COUNT(*) /*B*/ GROUP BY 1,2,3;
  -- (1280,1240,1228,750) (1360,1320,1308,750) (1400,1360,1348,750) (1450,1410,1398,750) (1500,1460,1448,750)
SELECT kex_group, mtu, data_packet_count_c2s, COUNT(*) /*B*/ AND loss_pct=0 GROUP BY 1,2,3 ORDER BY 1,2,3;
  -- classical 3 everywhere; hybrid 3@1500 then 4; pq_only 3@1500,1450 then 4 (one hybrid@1400 trial shows 5)
SELECT kex_group, mtu, packet_count_c2s, packet_count_s2c, data_packet_count_s2c, COUNT(*)
  /*B*/ AND loss_pct=0 GROUP BY 1,2,3,4,5;
SELECT kex_group, mtu, MIN(bytes_c2s_wire), MAX(bytes_c2s_wire),
       MIN(bytes_s2c_wire), MAX(bytes_s2c_wire) /*B*/ AND loss_pct=0 GROUP BY 1,2;
  -- the +66 B step: classical 778 flat; hybrid 2028 -> 2094 at 1450; pq_only 1996 -> 2062 at 1400
SELECT kex_group, MIN(server_flight_bytes), MAX(server_flight_bytes), COUNT(*)
  /*B*/ AND loss_pct=0 GROUP BY 1;
```

**A6 — the retransmission rates (Verdicts 2 – 4, §3.2 – §3.4).**
```sql
-- per (arm, MTU), the table of 3.2:
SELECT kex_group, mtu, SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1,2;
-- per MTU, all arms pooled:
SELECT mtu, SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1;
-- THE headline test, Verdict 2:
SELECT SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 AND PQ AND ONE_SEG;   -- 51 / 600
SELECT SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 AND PQ AND SPLIT;     -- 167 / 1400
-- the cells those strata contain, as a cross-check:
SELECT (client_hello_bytes > mtu-52), kex_group, mtu, COUNT(*)
  /*B*/ AND loss_pct>0 AND PQ GROUP BY 1,2,3;
-- Verdict 3, the classical control:
SELECT SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 AND kex_group='classical' AND mtu=1500;   -- 17 / 200
SELECT SUM(RT>0), COUNT(*) /*B*/ AND loss_pct>0 AND kex_group='classical' AND mtu<1500;   -- 62 / 800
-- the slices of 3.4: add AND latency_ms=? or AND loss_pct=? to the two headline queries.
```
Statistics, in Python: Wald interval `1.96*sqrt(p*(1-p)/n)`; difference interval
`1.96*sqrt(p1*q1/n1 + p2*q2/n2)`; `z_pooled = (p2-p1)/sqrt(pbar*(1-pbar)*(1/n1+1/n2))`;
`z_unpooled = (p2-p1)/sqrt(p1*q1/n1 + p2*q2/n2)`. Difference-in-differences is the arithmetic
difference of two such deltas; no interval is claimed for it.

**A7 — the exposure link (§3.5).**
```sql
SELECT SUM(netem_drops_c2s>0), COUNT(*), SUM(netem_drops_c2s) /*B*/ AND loss_pct>0 AND PQ AND ONE_SEG;  -- 88, 600, 99
SELECT SUM(netem_drops_c2s>0), COUNT(*), SUM(netem_drops_c2s) /*B*/ AND loss_pct>0 AND PQ AND SPLIT;    -- 248, 1400, 293
SELECT AVG(packet_count_c2s) /*B*/ AND loss_pct=0 AND PQ AND ONE_SEG;   -- 8.000
SELECT AVG(packet_count_c2s) /*B*/ AND loss_pct=0 AND PQ AND SPLIT;     -- 9.014
```

**A8 — the counters, and what `tcpi_total_rto` actually counts (§3.6).**
```sql
SELECT CONNECT_OK, COUNT(*), SUM(RTO>0), SUM(RT>0) /*B*/ AND loss_pct>0 GROUP BY 1;
  -- (0, 133, 133, 133)  (1, 2867, 4, 164)
SELECT RT, RTO, COUNT(*), MIN(tcp_connect_ns)/1e6, MAX(tcp_connect_ns)/1e6
  /*B*/ AND loss_pct>0 AND CONNECT_OK GROUP BY 1,2;
SELECT client_tcpi_total_retrans, server_tcpi_total_retrans,
       client_tcpi_total_rto, server_tcpi_total_rto, COUNT(*)
  /*B*/ AND loss_pct>0 GROUP BY 1,2,3,4 ORDER BY 5 DESC;
SELECT latency_ms, client_tcpi_rto_us, COUNT(*) /*B*/ GROUP BY 1,2 ORDER BY 3 DESC;
  -- 224000 on 1824/1875 at 20 ms; 304000 on 1828/1875 at 100 ms
SELECT dup_ack_count, COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1;   -- 0:2860 1:134 2:6
SELECT out_of_order_count, COUNT(*) /*B*/ AND loss_pct>0 GROUP BY 1;
```

**A9 — the recovery-mode decomposition and Verdict 5 (§3.7, §3.8).** Pull the rows and classify in
Python; `handshake_ns` percentiles use linear interpolation between order statistics
(`k=(n-1)p; v[floor] + (v[ceil]-v[floor])*(k-floor)`), converted to ms, no means.
```python
RTO_MS = {20.0: 224.0, 100.0: 304.0}          # measured, from client_tcpi_rto_us (A8)
rows = c.execute("""SELECT latency_ms, mtu, kex_group, client_hello_bytes, handshake_ns,
    tcp_connect_ns, client_tcpi_total_retrans + server_tcpi_total_retrans AS rt,
    dup_ack_count, netem_drops_c2s, netem_drops_s2c
  FROM trials WHERE run_id=1 AND is_warmup=0 AND success=1 AND loss_pct>0""").fetchall()
# clean_p50[lat] = p50 of handshake_ns/1e6 over rt==0 at that latency  -> 20.616183, 100.776229
# excess = handshake_ms - clean_p50[lat];  u = excess / RTO_MS[lat]
# class A: rt == 0
# class B: rt > 0 and tcp_connect_ns >= (lat+20) ms      (a SYN/SYN-ACK was lost)
# class C: rt > 0, connect clean, u <  0.75
# class D: rt > 0, connect clean, 0.75 <= u < 1.75
# class E: rt > 0, connect clean, u >= 1.75
# Verdict 5: among classes C+D+E, group by drop direction and count dup_ack_count > 0
#   -> c2s only 0/69, s2c only 30/72, both 8/23
# 3.8: share = sum(excess over the selected class) / sum(all lossy handshake_ms)   (232697 ms)
```
The 0.75 / 1.75 boundaries are *mine*, chosen to sit in the empty regions of the excess histogram in
§3.7 (nothing lands between 0.5 and 0.9 RTO, or between 1.6 and 2.0 RTO), not fitted to an outcome;
§4.1 reports the timer-driven test under a second definition so the choice can be audited.

**A10 — expected cost per handshake (§3.9).** `mean(max(0, handshake_ms − clean_p50[lat]))` over all
lossy trials of the stratum, using the same `clean_p50` as A9. One mean, flagged as such.

**A11 — the connect-phase observation (§3.10).**
```sql
SELECT latency_ms, tcp_connect_ns/1e6 /*B*/ AND loss_pct>0;     -- reduced in Python
-- clean connect p50: 20.168 ms at 20 ms, 100.242 ms at 100 ms  (and 20.163 / 100.240 at loss=0)
-- slow (>= lat+20 ms): n=133, p50 1101.3, p95 1129.0, max 2149.6
-- excess = 139634 ms of 320290 ms total connect time = 43.60 %
```

**A12 — the pcap-path collision (§5.1).** Not a query. Compare `pcap_path` across databases and the
filesystem's own mtimes:
```bash
stat -c '%y %s %n' /home/heliosfr/pqbench/runs/1/pcaps/trial-000000.pcap \
                   /home/heliosfr/pqbench/runs/1/pcaps/trial-004499.pcap \
                   /home/heliosfr/pqbench/runs/1/pcaps/trial-006500.pcap
# trial-000000.pcap  2026-09-21 17:46:53   <- AFTER this run finished at 14:43:47
# trial-004499.pcap  2026-09-21 18:45:31   <- AFTER this run finished at 14:43:47
# trial-006500.pcap  2026-09-20 21:16:48   <- beyond this run's 4,500; still results.db run #1's file
```
The arms run had reached `trial-006400.pcap` (mtime 2026-09-21 19:03:11) while this document was
being written, so the overwrite of this run's range was already complete.
```python
for db in ('results.db', 'cliff.db', 'results-arms.db'):
    k = sqlite3.connect(f'file:/home/heliosfr/pqbench/{db}?mode=ro', uri=True)
    print(db, k.execute("SELECT run_id, COUNT(*), MIN(pcap_path), MAX(pcap_path)"
                        " FROM trials GROUP BY 1").fetchall())
# all three name runs/<run_id>/pcaps, and all three have a run_id = 1
```

---

## Appendix B — every lossy cell `[DB]`

Retransmitting trials / measured trials, pooled over both latencies (so 50 trials per entry), then
pooled over loss as well. Split state is marked: **·1·** = ClientHello fits one segment, **·2·** =
two segments.

| MTU | Arm | seg | 0.5 % | 1 % | 2 % | 5 % | pooled lossy |
|---|---|---|---|---|---|---|---|
| 1500 | Sparrow | ·1· | 3/50 | 0/50 | 5/50 | 9/50 | 17/200 = 8.50 % |
| 1500 | Falcon | ·1· | 1/50 | 2/50 | 5/50 | 8/50 | 16/200 = 8.00 % |
| 1500 | Osprey | ·1· | 0/50 | 2/50 | 6/50 | 13/50 | 21/200 = 10.50 % |
| 1450 | Sparrow | ·1· | 1/50 | 3/50 | 7/50 | 8/50 | 19/200 = 9.50 % |
| 1450 | Falcon | ·1· | 2/50 | 1/50 | 1/50 | 10/50 | 14/200 = 7.00 % |
| 1450 | Osprey | **·2·** | 2/50 | 1/50 | 8/50 | 14/50 | 25/200 = 12.50 % |
| 1400 | Sparrow | ·1· | 3/50 | 2/50 | 6/50 | 6/50 | 17/200 = 8.50 % |
| 1400 | Falcon | **·2·** | 2/50 | 2/50 | 3/50 | 13/50 | 20/200 = 10.00 % |
| 1400 | Osprey | **·2·** | 4/50 | 6/50 | 2/50 | 13/50 | 25/200 = 12.50 % |
| 1360 | Sparrow | ·1· | 0/50 | 2/50 | 4/50 | 7/50 | 13/200 = 6.50 % |
| 1360 | Falcon | **·2·** | 1/50 | 0/50 | 11/50 | 13/50 | 25/200 = 12.50 % |
| 1360 | Osprey | **·2·** | 1/50 | 5/50 | 7/50 | 10/50 | 23/200 = 11.50 % |
| 1280 | Sparrow | ·1· | 0/50 | 4/50 | 1/50 | 8/50 | 13/200 = 6.50 % |
| 1280 | Falcon | **·2·** | 1/50 | 1/50 | 4/50 | 16/50 | 22/200 = 11.00 % |
| 1280 | Osprey | **·2·** | 2/50 | 4/50 | 7/50 | 14/50 | 27/200 = 13.50 % |

Sum of the `·1·` post-quantum rows: 51 / 600. Sum of the `·2·` rows: 167 / 1400. Sum of the Sparrow
rows below 1500: 62 / 800. Those are Verdicts 2 and 3, re-derivable by hand from this table.
**Every 0 % loss cell is 0/50 and is omitted.** Read the pooled column, not the per-loss columns
(§4.2: one trial = 2 pp in a 50-trial entry).

## Appendix C — `profile_id` → (MTU, RTT, loss), in execution order `[DB]`

| # | `profile_id` | MTU | RTT | loss | | # | `profile_id` | MTU | RTT | loss |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `99bc46b2d0fc` | 1400 | 100 | 5 % | | 26 | `bcdceb594c07` | 1400 | 100 | 0 % |
| 2 | `7af37ddc4dcf` | 1500 | 100 | 0.5 % | | 27 | `b68e99b5ccfe` | 1400 | 20 | 1 % |
| 3 | `a0ec87ac8de3` | 1280 | 20 | 5 % | | 28 | `410241a052f0` | 1360 | 100 | 0 % |
| 4 | `82349fe578de` | 1360 | 20 | 2 % | | 29 | `ea5379650fe6` | 1360 | 20 | 5 % ← the failed warm-up |
| 5 | `bfef591fef9e` | 1450 | 100 | 1 % | | 30 | `f963ddc7967c` | 1500 | 20 | 0 % |
| 6 | `a3b341568cd5` | 1450 | 20 | 5 % | | 31 | `53702c875361` | 1400 | 20 | 0.5 % |
| 7 | `bd3a20483a8d` | 1360 | 100 | 1 % | | 32 | `ea8e959985a7` | 1450 | 20 | 2 % |
| 8 | `13b5ad9fc139` | 1500 | 20 | 2 % | | 33 | `72e5d17825d9` | 1500 | 100 | 2 % |
| 9 | `567af5998269` | 1360 | 20 | 0.5 % | | 34 | `5f98dc073440` | 1400 | 20 | 5 % |
| 10 | `d885debba389` | 1360 | 100 | 2 % | | 35 | `a4937704a4c8` | 1450 | 100 | 0 % |
| 11 | `213516de3216` | 1500 | 100 | 5 % | | 36 | `3dc02c57670d` | 1500 | 100 | 1 % |
| 12 | `402cf0b609b9` | 1280 | 20 | 0 % | | 37 | `a54625467ebf` | 1400 | 100 | 2 % |
| 13 | `0e5f77525ef2` | 1500 | 20 | 5 % | | 38 | `f6ac5c494da1` | 1360 | 20 | 0 % |
| 14 | `f3eda0c308c0` | 1450 | 20 | 1 % | | 39 | `ce1f6e895708` | 1280 | 100 | 1 % |
| 15 | `a3024bfc6fbd` | 1280 | 100 | 5 % | | 40 | `a2573355932d` | 1500 | 20 | 1 % |
| 16 | `ec2162cebe22` | 1280 | 100 | 0.5 % | | 41 | `327eb56e6837` | 1450 | 100 | 5 % |
| 17 | `4c4e6d418fa1` | 1280 | 100 | 0 % | | 42 | `4db8ae630673` | 1450 | 100 | 2 % |
| 18 | `13a93760be34` | 1280 | 20 | 1 % | | 43 | `636fe26edb46` | 1400 | 100 | 1 % |
| 19 | `22a7fca0d882` | 1360 | 20 | 1 % | | 44 | `9cf617efb333` | 1400 | 20 | 0 % |
| 20 | `5547075c9af8` | 1280 | 20 | 0.5 % | | 45 | `22534bb1b269` | 1280 | 100 | 2 % |
| 21 | `3e3d61b165ac` | 1500 | 20 | 0.5 % | | 46 | `a2c566f8c7ac` | 1400 | 20 | 2 % |
| 22 | `acfe46c39345` | 1280 | 20 | 2 % | | 47 | `29bf25cff57c` | 1450 | 20 | 0 % |
| 23 | `ec6f19959de4` | 1450 | 100 | 0.5 % | | 48 | `c4c3cae6ecf7` | 1360 | 100 | 5 % |
| 24 | `7856f15abdce` | 1360 | 100 | 0.5 % | | 49 | `967c0fc8c207` | 1450 | 20 | 0.5 % |
| 25 | `5798842aa341` | 1500 | 100 | 0 % | | 50 | `f0cefeceb05a` | 1400 | 100 | 0.5 % |

The MTU column is the thing to scan: 1400, 1500, 1280, 1360, 1450, 1450, 1360, 1500, … The primary
variable is scattered through the hour, so no MTU effect in this dataset can be a time effect.
