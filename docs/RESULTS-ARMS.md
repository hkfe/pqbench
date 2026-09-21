# Worked example — the recovery arms (`base` vs `rto_low`): results and verdicts

> ### Read this framing before any number below.
>
> **This document is an appendix to the baseline, not a peer of it, and its result is not this
> project's contribution.** The project's headline is the **baseline**: the harness, and the finding
> that post-quantum key exchange has a **threshold rather than a slope**, located at one network
> segment on the client's first flight — `docs/RESULTS-CLIFF.md` and `docs/RESULTS-RUN-1.md`, argued in
> `docs/STRIPE-YOUNG-SCIENTIST.md` §1–§3.
>
> **What this run is for:** it demonstrates that the harness can take an intervention the baseline
> suggests, run it against a concurrent interleaved control with a pre-registration and a zero-count
> safety kill switch, and return a verdict a sceptic can re-derive — including refuting two of its own
> pre-registered claims (§7, §10.4). That loop, not its outcome, is why the run exists. The intervention
> is also prior art in mechanism (per-socket RTO tuning: TCP-BPF, `docs/STRIPE-YOUNG-SCIENTIST.md`
> §5.1), its floor value was never swept (§8.5), and its safety evidence stops at the handshake's last
> byte (§8.6).
>
> **The optimisation the competition asks for is still to be designed and built by the author.** It is
> not this arm. Nothing here should be quoted as "the project's optimisation" or as its achievement;
> quote it as *the rig evaluating an intervention*. The one part of it that transfers on its own is
> §1.8 (and §11, item 7) — the Linux fact that a floor installed after `accept` or `connect` is a
> no-op.
>
> **Nothing below this box has been changed.** Every number, query, verdict and threat to validity is
> as originally derived from `results-arms.db`.

**What this is:** the findings-and-verdicts document for the **arms** run — the controlled experiment
that measures what happens when TCP's retransmission-timeout floor is lowered from Linux's 200 ms
default to 8 ms **for the duration of a TLS handshake only**. It is the *worked example* half of the
documentation set; `docs/RESULTS-RUN-1.md` and `docs/RESULTS-CLIFF.md` are the baseline that specified
its target and that carries the project's claims. Every headline number here is re-derived from the
database, with the queries, and the threats to validity are stated in full.

**Who it is for:** anyone about to cite, review, re-derive or build on this run — including the author,
when §4's arm is used as an **ablation or a baseline to beat** for an optimisation of their own, which
is its proper use. Read `docs/HANDOFF.md` first if you are picking the project up cold,
`docs/RESULTS-CLIFF.md` for the mechanism this run intervenes on, and
**`docs/STRIPE-YOUNG-SCIENTIST.md` §4** for the pre-registration this run is scored against. Where that
document and this one disagree about a **number**, this one wins — it holds the query; where they
disagree about what is being **claimed**, that one wins — it is the competition entry.

**Dataset:** `run_id = 1` in `results-arms.db` (42 MB, 10,000 executions). **Written:** 2026-09-21.
**Status of the dataset:** complete, **zero failed trials**, post-fix (collected on the harness that
carries the `one_segment_per_skb/v1` segmentation guard, §1.7).

> **Filename note.** Four forward references in three documents —
> `docs/STRIPE-YOUNG-SCIENTIST.md` §4.5, `docs/RESULTS-CLIFF.md` (intro) and `docs/HANDOFF.md`
> (§2, §2.1, §3.3) — name this write-up as **`docs/RESULTS-ARMS.md`**, and this file is
> `docs/RESULTS-ARMS.md`, so **they resolve**. (They were written before it existed; the documentation
> pass of 2026-09-21 checked every one of them.) Note that `docs/RESULTS-RUN-2.md` — the post-fix
> re-run of run 1's full grid, a **baseline** item — is a *different* document that still does not
> exist. Do not conflate the three names.

---

## How to read the provenance tags

Every number in this document carries one of three tags. Nothing is asserted without one.

| Tag | Meaning |
|---|---|
| `[DB]` | Computed by the author of this document from `results-arms.db` (opened read-only). The query is in Appendix A and can be re-run. |
| `[BRIEF]` | Taken from the orchestrator's brief, `sweep-arms.yaml`'s header, or `docs/STRIPE-YOUNG-SCIENTIST.md` without independent re-derivation here. |
| `[BRIEF≠DB]` | The brief and the database disagree, or the brief's wording is looser than the database supports. Both are shown, the database is authoritative. There are **nine**; they are collected in §10.4. **Two of them are substantive** (the pre-registration's model of where the floor binds, and the proposed explanation of the 100 ms cell) and are dealt with in §7. |

**Latency is always reported as a percentile** (p50 / p90 / p95 / p99) **except** where the
document says, in the same sentence, that it is reporting a **mean excess**. The mean excess is an
expected-cost estimator over a heavily bimodal distribution; it is used because the pre-registration
names it, and it is flagged every single time. Loss is always reported as a **rate**
(events / trials) with a Wald 95 % interval. Arm differences carry a bootstrap 95 % CI.

**The excess estimator, stated once.** For every trial,

```
excess = max(0, handshake_ns/1e6 − clean_p50[latency])
```

where `clean_p50[latency]` is the **median handshake time of the 0 %-loss cells at that latency,
pooled over both arms and both certificates** `[DB]`: **0.5691, 20.6857, 50.7551, 100.7507 and
200.7488 ms** at 0 / 20 / 50 / 100 / 200 ms. This is the same estimator `RESULTS-CLIFF.md` §3.9
uses. Three things about it:

- The `max(0, ·)` matters to the second decimal and to nothing else. Without the clip the arm means
  are 27.567 and 16.965 ms instead of 27.589 and 16.987; the difference (10.60 ms) and the reduction
  (38.4 %) are identical to three significant figures either way `[DB]`.
- The baseline is **per latency, not per certificate**. Per-certificate clean medians differ by at
  most 0.047 ms (§1.6), so re-deriving the whole headline against per-certificate baselines changes
  the difference by **0.0000 ms** `[DB]`. The choice is immaterial.
- The baseline is pooled across arms *on purpose*. Per-arm clean medians differ by at most 0.016 ms
  and using them changes the headline difference from 10.6023 to 10.6007 ms `[DB]`. Pooling avoids
  giving each arm its own goalposts.

The pre-registration words this as "against that cell's 0 %-loss median" `[BRIEF]`, which taken
literally means the clean cell matching in latency **and** certificate **and** arm. The three bullets
above are that sensitivity analysis: every one of the four readings — per latency, per
latency × certificate, per latency × arm, clipped or not — gives a headline difference of
**10.60 ms** `[DB]`. The estimator choice cannot be the source of any result in this document.

**Bootstrap intervals.** Every arm-difference CI in this document is a two-sample percentile
bootstrap of the **difference in mean excess**: resample each arm's trials independently with
replacement to its own size, 4,000 resamples, `numpy.random.default_rng(7)`, 2.5th/97.5th
percentiles `[DB]`. The recipe is stated because it has to be: "4,000 resamples, seed 7" does not
pin an interval down, and the Monte-Carlo noise on these intervals is about **±0.2 ms** at each end
(measured: re-running the headline at seeds 1, 2, 7 and 11 and at 40,000 and 200,000 resamples gives
lower bounds of 5.20 – 5.46 and upper bounds of 15.82 – 16.08). Every interval here should be read
to the nearest 0.1 ms. The analytic Welch interval on the headline is **[5.20, 16.00]**, which the
bootstrap reproduces — so nothing in the headline depends on the resampling scheme.

---

## 1. What was run, exactly

### 1.1 Identity and provenance `[DB]`

| Field | Value |
|---|---|
| `run_id` | 1 (in `results-arms.db`; **not** the same run as `results.db`'s or `cliff.db`'s `run_id = 1`) |
| `status` | `finished` |
| `started_at` | 2026-09-21T16:46:40Z |
| `finished_at` | 2026-09-21T18:47:52Z |
| Duration | **2 h 01 m 12 s = 7,272 s** (0.727 s per execution) |
| First trial began | 2026-09-21T16:46:52.933751Z |
| Last trial began | 2026-09-21T18:47:52.458198Z |
| `git_commit` | `7f2e4e2461dd37a79b918158434f86cadb72c109-dirty` — **and this is misleading; see the warning below** |
| `plan_seed` | 290979797 |
| `pqbench_version` | 0.1.0 |
| `rustls_version` / provider | 0.23.45 / aws-lc-rs 1.18.1 |
| `kernel_version` | 6.18.33.2-microsoft-standard-WSL2 |
| `cpu_model` / cores | 13th Gen Intel(R) Core(TM) i9-13900F / 32 logical |
| `wsl_version` / `python_version` / `tcpdump_version` | 2.7.14.0 / 3.14.4 / 4.99.6 |
| `initcwnd` | 10 |
| `capture_point` | `veth-c-post-qdisc` |
| `timestamp_precision` | `nano` |
| `loss_model` / `delay_model` | `per_direction` / `rtt_split_half_per_direction` |
| `ac_power` | `unknown` — **not recorded**, the same gap as runs #1 and cliff. A thermal or P-state excursion over the two hours cannot be excluded from the record. §9.4 argues why it cannot produce this result. |
| `notes` | `run #2: recovery arms base vs rto_low (TCP_RTO_MIN_US 8000 us), kex fixed to hybrid; tcp_metrics_policy=flush_per_trial; segmentation_guard=one_segment_per_skb/v1; calibration=/home/heliosfr/pqbench/calibration.json` |

> **`runs.git_commit` does not identify the code that ran, and a reader who resolves it will conclude
> the intervention does not exist.** `7f2e4e2` is the first-phase commit; it does **not** contain
> `pqbench-core`'s `rto.rs`, which is the entire intervention. The sweep was launched before the
> second phase was committed, so the hash records the last commit that existed at launch, not the
> working tree that ran. The code that actually ran is what **`de57e00`** ("MTU cliff experiment,
> ML-KEM-768 bottleneck survey, and the recovery-arm optimisation", 2026-09-21 19:39, 48 files,
> +6,977 / −548) now contains. The `-dirty` suffix is the only hint in the database that the tree
> differed from the hash. **This is a real reproducibility defect** — it is recorded here because
> `docs/HANDOFF.md` §9 convention 8 ("every deviation gets written down") asks for exactly that, and it is repeated in §9.1 below. `[BRIEF]` for
> the identification of `de57e00` as the correct commit; `[DB]` for what the database says.

### 1.2 The grid `[DB]` (`runs.sweep_config_json`, verbatim)

| Axis | Values | Levels |
|---|---|---|
| **Recovery arm (`recovery_arms`) — the primary variable** | **`base`, `rto_low`** | **2** |
| **`rto_min_us`** (the floor `rto_low` installs) | **8000** µs | — |
| Configured RTT (`latencies_ms`) | 0, 20, 50, 100, 200 ms | 5 |
| Jitter | 0 ms | 1 |
| Per-direction loss (`losses_pct`) | 0, 0.5, 1, 2, 5 % | 5 |
| Key exchange (`kex_configs`) | **`hybrid` only — HELD CONSTANT** (X25519MLKEM768) | 1 |
| Certificate (`cert_profiles`) | `ecdsa_p256`, `mldsa44` | 2 |
| Chain depth (`chain_depths`) | 1 only | 1 |
| MTU | 1500 (`mtus: [1500]`) | 1 |
| Bandwidth limit | none (`null`) | — |
| Repetitions per cell | 100, of which the first **10** in shuffled order are `is_warmup = 1` | — |
| pcap per trial | yes (`pcap: true`); per-packet rows: **no** (`capture_packets: false`) | — |
| RTT tolerance | `max(2.0 ms, 10 % × configured)` | — |
| Loss probe | on, 1000 replies per lossy block | — |
| Per-trial timeout | 20 s | — |

**The design in one sentence.** 25 network profiles × 1 key exchange × 2 certificates × 1 depth ×
**2 arms** × 100 repetitions = **100 cells, 10,000 executions**; every cell is run under both arms,
and the two arms are shuffled together *inside* each netem profile block, so the two arms of a cell
see the same machine, the same qdisc, the same minute, and the same loss process. This is a
**concurrent** control, not a historical comparison against run #1.

**What was cut, and why `[BRIEF]`.** `sweep-arms.yaml`'s header states it: run #1 did not resolve a
key-exchange effect on the loss cost (+0.56 pp, z = 0.81), so the kex is fixed to `hybrid` — what
browsers ship — and the two thirds of budget that frees pays for the second arm. Per-cell power is
therefore identical to run #1 (100 repetitions, 90 measured), and the RTT × loss grid and both
certificate profiles are kept at run #1's full resolution.

> **That premise must be quoted with run #1's caveat, and it does not weaken this design.** Run #1 is
> **pre-fix** data (`tcp_min_tso_segs = 2`, 1.625 MSS removed per drop), so its key-exchange comparison
> is **NOT RESOLVED**, never "no effect" — `docs/RESULTS-RUN-1.md` §5, `docs/HANDOFF.md` §3.1. Only run
> #1's **certificate** verdict stands unqualified. Post-fix, `cliff.db` shows the key exchange does
> change the loss cost once its ClientHello splits (+3.43 pp, `docs/RESULTS-CLIFF.md`). Fixing the kex
> to `hybrid` here is still sound — this run holds MTU at 1500, where all three ClientHellos fit one
> segment, and asks a question about the **timer**, not about the key exchange — but it means this run
> says nothing about an intervention's behaviour *below* the MTU threshold, which is where the baseline
> located the cost. Any successor arm should sweep MTU as well; see `docs/ADDING-AN-OPTIMISATION.md` §5.

### 1.3 Counts, and the negative checks `[DB]`

| Check | Result |
|---|---|
| Executions stored | 10,000 = 25 × 1 × 2 × 1 × 2 × 100 exactly |
| Warm-ups (excluded everywhere below) | 1,000 — 500 per arm |
| **Measured trials** | **9,000** — **4,500 per arm** |
| Failed trials (`success = 0`) | **0**, warm-ups included. A clean two-hour sweep. |
| Cells (profile × kex × cert × depth × arm) | 100, and **every one has exactly 90 measured trials** |
| Distinct emulation profiles | 25 = 5 RTT × 5 loss |
| Emulation blocks verified | **25 / 25 with `ok = 1`** |
| Trials with a usable capture (`capture_ok = 1`) | **10,000 / 10,000** |
| tcpdump frames dropped by the kernel | **0** (sum and max over all 10,000 captures) |
| Foreign frames in any capture | **0** |
| TLS version / cipher / handshake kind | `TLSv1_3` / `TLS13_AES_128_GCM_SHA256` / `Full` on **all 10,000** |
| HelloRetryRequest | **0** trials |
| Negotiated group | `hybrid` / `X25519MLKEM768` / codepoint **4588** on all 10,000, and `selected_group` equals `kex_codepoint` on every row |
| Certificate chains sent | `ecdsa_p256` → `cert_chain_len = 1`, `peer_cert_chain_bytes = 462`; `mldsa44` → 1, **4,059** — 4,500 measured trials each |
| ClientHello size | **1,404 B on all 10,000** — one segment at MTU 1500 (MSS 1448), so this grid sits on the *flat* side of the cliff run's packet boundary and the boundary effect is not in play |
| Server flight | ecdsa_p256 **1,843 – 1,844 B in 3 data packets**; mldsa44 **7,789 B in 7 data packets**, identical in all 900 clean trials each |

> **A count in the brief to correct `[BRIEF≠DB]`.** The brief says "5,000 successful trials per arm".
> That is **5,000 successful *executions* per arm** — 4,500 measured plus 500 warm-ups. The
> **measured** count is **4,500 per arm, 9,000 in total**, and every statistic below uses that. The
> "10,000 trials" of `STRIPE-YOUNG-SCIENTIST.md` §4.3 is likewise the execution count. (§4.5 of that
> document, written mid-flight, says "~11,000 executions (10,000 measured + 1,000 warm-ups)"; the
> grid produces 10,000 executions in total, not 11,000.)

### 1.4 Arm integrity: the floor is proved, not asserted `[DB]`

This is the check that decides whether the experiment happened at all. `client_rto_min_us` and
`server_rto_min_us` are the value **read back off the socket the handshake ran on** with
`getsockopt(TCP_RTO_MIN_US)` — not the value that was requested.

| Check | `base` | `rto_low` |
|---|---|---|
| `client_rto_min_us` read back | **200,000 on all 5,000 executions** | **8,000 on all 5,000 executions** |
| `server_rto_min_us` read back | **200,000 on all 5,000** | **8,000 on all 5,000** |
| `recovery_error` | NULL on all 5,000 | NULL on all 5,000 |
| `recovery_late_set` (the fallback flag) | **0 on all 5,000** | **0 on all 5,000** |

No trial fell back to a late set, no trial errored, and **no trial in either arm carries the other
arm's floor**. The control really is the kernel default and the treatment really is 8,000 µs, on
both peers, on every single execution including warm-ups.

**And the floor changed TCP's behaviour, not just a socket option.** `client_tcpi_rto_us` is the
effective retransmission timeout the socket carried at the end of the handshake. On the 180 clean
(0 %-loss) trials of each (latency × arm) cell it has **zero variance** — one value, 180 times:

| Configured RTT | `base` effective RTO | `rto_low` effective RTO | Reduction |
|---|---|---|---|
| 0 ms | **204,000 µs** | **12,000 µs** | −192 ms |
| 20 ms | 224,000 µs | **64,000 µs** | −160 ms |
| 50 ms | 252,000 µs | **152,000 µs** | −100 ms |
| 100 ms | 304,000 µs | **304,000 µs** | **0** |
| 200 ms | 604,000 µs | **604,000 µs** | **0** |

The server side reads identically. **Read the last two rows now, before anything else in this
document**: at 100 and 200 ms RTT the intervention leaves the retransmission timeout *bit-identical*.
That is not a defect in the implementation — it is what Linux's formula does — and §6 and §7 are
built on it. It also contradicts `sweep-arms.yaml`'s header, which pre-registers that the floor
"binds at EVERY RTT in the grid" `[BRIEF≠DB]`; see §10.4 #4.

### 1.5 Execution order, and the interleaving that makes this a controlled comparison `[DB]`

Blocks ran in an order shuffled by `plan_seed = 290979797`. The first block executed was
(20 ms, 2 %) and the last was (20 ms, 0.5 %); the RTT and loss axes are scattered through the two
hours (Appendix C lists all 25 in execution order with their spans). Per-block span ran from
**139.3 s** (0 ms, 0 % loss) to **565.5 s** (200 ms, 5 % loss). No trial approached the 20 s timeout.

**The arms are genuinely interleaved, and here is the measurement.** Within each of the 50
(profile × certificate) cells, the 200 executions ordered by `started_at` alternate between arms
**102.6 times on average**, with a minimum of **87** in any cell. Perfect random interleaving of 100
and 100 would give about 100.5 alternations; full segregation would give 2. The first forty arms of
the least-interleaved cell read
`b r b r b b r r b b b r r b b b r b r b r b b b b b r r r b r b r b r r b b b b`.
Machine drift over a block therefore cannot land on one arm and not the other.

The balance check agrees: median per-execution wall clock is **541.47 ms** on `base` and
**539.63 ms** on `rto_low`, and the two arms consumed 3,111.2 s and 3,095.5 s of wall clock
respectively over the same blocks.

### 1.6 The emulation actually did what it was told `[DB]`

All 25 blocks passed the pre-block ping check (`ok = 1`, `reason` NULL).

| Configured RTT | Tolerance | Blocks | Measured medians (ms) | worst mdev (ms) | Reply-line resolution |
|---|---|---|---|---|---|
| 0 ms | ±2.0 | 5 / 5 ok | **0.030 – 0.036** | 0.017 | 0.001 ms |
| 20 ms | ±2.0 | 5 / 5 ok | **20.100 in all 5** | 0.221 | 0.1 ms |
| 50 ms | ±5.0 | 5 / 5 ok | **50.100 in all 5** | 0.048 | 0.1 ms |
| 100 ms | ±10.0 | 5 / 5 ok | **100.060 – 100.080** | 0.041 | 1 ms |
| 200 ms | ±20.0 | 5 / 5 ok | **200.047 – 200.068** | 0.046 | 1 ms |

The worst deviation anywhere is **+0.100 ms at a configured 20 ms**. As in the cliff run, the 100 and
200 ms medians equal their minima because `rtt_quantum_ms = 1.0` at those rungs — ping's reply-line
print resolution, not a measurement artefact.

**The clean-cell medians are the second, independent confirmation `[DB]`.** The handshake medians on
the 0 %-loss cells — 0.5691 / 20.6857 / 50.7551 / 100.7507 / 200.7488 ms — sit one RTT plus
0.57 ms above zero at every rung, and are flat across arms (largest arm difference **0.016 ms**, at the 50 ms rung) and
across certificates (largest difference **0.047 ms**, mldsa44 above ecdsa_p256, which is the extra
compute and the extra flight, and is exactly the size run #1 measured).

**The loss probe `[DB]`.** Each lossy block fired a 1,000-reply probe. Pooled over the 5 blocks of
each rung: expected 0.997 % → 5,084 sent / 5,000 replies; 1.990 % → 5,139 / 5,000; 3.960 % →
5,229 / 5,000; 9.750 % → 5,571 / 5,000. The raw rates overshoot by the same ≈5-packets-per-block
stopping-rule artefact `RESULTS-CLIFF.md` §1.5 and `RESULTS-RUN-1.md` §5.4 document; correcting for
it brings each rung within ~0.1 pp of configured. **No rate in this document uses the probe** — the
per-trial `netem_drops_*` deltas and the kernel counters are what the analysis reads.

**And the loss the two arms actually received is the same `[DB]`** — this matters, because if the
treatment arm had been handed an easier link the whole result would be an artefact:

| Configured per-direction loss | `base` realised drop rate | `rto_low` realised drop rate |
|---|---|---|
| 0.5 % | 0.634 % (118 / 18,620) | 0.424 % (79 / 18,624) |
| 1 % | 0.998 % (186 / 18,637) | 0.981 % (183 / 18,651) |
| 2 % | 1.993 % (371 / 18,618) | 2.011 % (375 / 18,643) |
| 5 % | 5.251 % (987 / 18,796) | 5.341 % (1,007 / 18,855) |

Three of four rungs match to within 0.1 pp. **The 0.5 % rung does not**: `base` drew 118 drops and
`rto_low` 79, i.e. the control arm was handed ~50 % more drops at the lightest loss setting. That is
a 39-event difference on a Poisson-ish process with mean ≈100, which is a ~2.8σ excursion — it is
most likely chance, but it is not negligible, and **it inflates the `rto_low` advantage in the
0.5 %-loss cells specifically** (§5.4, §8.3). Every rung above 0.5 % is clean.

### 1.7 The segmentation guard is in this dataset `[DB]`

`profile_verifications.netem_json` carries the guard's own read-back, identical in **all 25 blocks**:
`segmentation.guard = one_segment_per_skb/v1`, `applied` / `verified` both `true`,
`net.ipv4.tcp_min_tso_segs = "1"` in both namespaces, `gso_max_segs = 1` on both veth ends,
`netem_limit = 1000`, `reorder_guard = null`. This is the post-fix harness; netem drops one segment
per drop, not two. `[DB]`

### 1.8 The implementation detail — the one part of this run that transfers on its own

This section is the mechanism of the *implementation*, not of the result. It is `[BRIEF]` for the
diagnostic measurement and `[DB]` for the confirmation, and it is the reason a naive version of this
experiment would have produced a well-supported wrong answer.

**Setting the floor on the accepted or connected socket does almost nothing.** Linux does not floor
the RTO directly. It floors the RTT **variance** term. From `tcp_rtt_estimator()`:

```
first RTT sample m:   srtt    = m << 3            (so srtt/8 = m)
                      mdev    = m << 1
                      rttvar  = max(mdev, tcp_rto_min_us(sk))
later windows:        mdev_max is reset to tcp_rto_min_us(sk) each window and
                      rttvar decays toward it by a quarter per RTT window
RTO                 = srtt/8 + rttvar             (rounded up to a jiffy; CONFIG_HZ=250 → 4 ms)
```

A connection's **first RTT sample is the SYN/SYN-ACK exchange**, which has already happened by the
time `connect()` returns or `accept()` hands a socket over. Set the floor then and `rttvar` stays
pinned at the *old* floor; a handshake is far too short for the quarter-per-window decay to work it
down. Measured on this machine over loopback with the floor moved 200,000 → 8,000 µs **after**
`accept` `[BRIEF]`:

| Round trip | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|
| `tcpi_rto` (µs) | 204,000 | 156,000 | 120,000 | 92,000 | 72,000 | 56,000 |

It never reaches 8,000. A naive implementation would therefore have measured "the intervention does
nothing", and that null would have looked perfectly well supported.

**The working implementation installs the floor before the SYN exchange on both peers:** on the
**listening** socket before `accept` (accepted sockets inherit it) and on a socket created before
`connect`. It then reads the value back with `getsockopt` on the accepted/connected socket and stores
it per trial, so the dataset *proves* the floor rather than asserting it; a floor the kernel refuses
fails the trial rather than silently degrading into the control arm.

**The database confirms it worked `[DB]`:** §1.4's read-back is 8,000 µs on all 5,000 `rto_low`
executions with `recovery_late_set = 0` everywhere, and the effective RTO at 0 ms RTT moves
**204,000 → 12,000 µs on both peers** — which is `m + max(2m, 8000)` with m ≈ 30 µs, rounded up to
three jiffies. That is the placement working exactly as intended.

**One correction to how this is described elsewhere `[BRIEF≠DB]`.** `STRIPE-YOUNG-SCIENTIST.md` §4.2
says that with the floor installed before the SYN, "`tcpi_rto` is **8,000–12,000 µs from the first
sample onwards**". That is true **at 0 ms RTT only**. At 20 / 50 / 100 / 200 ms the effective RTO in
the `rto_low` arm is 64,000 / 152,000 / 304,000 / 604,000 µs (§1.4), because the RTT itself and the
variance term derived from it are still in the sum. The sentence should read "at 0 ms RTT".

---

## 2. Safety first: the kill switch `[DB]`

`STRIPE-YOUNG-SCIENTIST.md` §4.4 pre-registers this, and it is reported first because **a failed
kill switch would invalidate everything below it**:

> **The kill switch.** Run 1 saw **zero** retransmissions in its 0%-loss cells. Every arm therefore
> keeps a 0%-loss cell at every RTT (20 cells in total). **Any non-zero `tcpi_dsack_dups` or
> `tcpi_total_rto` in a zero-loss cell means the lower floor is causing harm** — a spurious
> retransmission — and needs no statistical argument at all, because the baseline count is zero.
> **That number has not been read yet.**

*(Quoted as the pre-registration stood **before** the run. §4.4 of that document now records the
answer alongside it; the wording there changed, the criterion did not.)*

It has now been read. Over the **900 measured trials per arm** in the 0 %-loss cells (20 cells, 10
per arm, 90 trials each):

| Counter | `base` | `rto_low` |
|---|---|---|
| `client_tcpi_dsack_dups + server_tcpi_dsack_dups` (spurious retransmissions) | **0** | **0** |
| `client_tcpi_total_rto + server_tcpi_total_rto` (timeouts fired) | **0** | **0** |
| `client_tcpi_total_retrans + server_tcpi_total_retrans` (retransmissions of any kind) | **0** | **0** |
| `client_tcpi_total_rto_time_ms + server_tcpi_total_rto_time_ms` | **0** | **0** |
| pcap-derived `retransmit_count` | **0** | **0** |
| `netem_drops_c2s + netem_drops_s2c` | **0** | **0** |
| `dup_ack_count` | **0** | **0** |
| `out_of_order_count` | **0** | **0** |

Broken out, every one of the twenty zero-loss cells is a zero in every column, in both arms:

| RTT | `base` n | RT>0 | RTO>0 | DSACK>0 | `rto_low` n | RT>0 | RTO>0 | DSACK>0 |
|---|---|---|---|---|---|---|---|---|
| 0 ms | 180 | 0 | 0 | 0 | 180 | 0 | 0 | 0 |
| 20 ms | 180 | 0 | 0 | 0 | 180 | 0 | 0 | 0 |
| 50 ms | 180 | 0 | 0 | 0 | 180 | 0 | 0 | 0 |
| 100 ms | 180 | 0 | 0 | 0 | 180 | 0 | 0 | 0 |
| 200 ms | 180 | 0 | 0 | 0 | 180 | 0 | 0 | 0 |

### **VERDICT: THE KILL SWITCH PASSED.**

An 8 ms retransmission floor, installed before the SYN on both peers, **manufactures no spurious
traffic whatsoever on a clean link at any round-trip time in this grid** — not one retransmission,
not one timeout, not one duplicate-acknowledged byte, in 1,800 handshakes. This reproduces run #1's
Verdict 4 and the cliff run's Verdict 0 on a third harness, and it settles the one question that had
to be settled before any efficacy number could be quoted.

**The honest extension, which is not a kill-switch cell `[DB]`.** In the **lossy** cells, where
spurious retransmissions are possible in principle, `tcpi_dsack_dups` fires **3 times in `base`'s
3,600 trials** (one at 0.5 % loss, two at 5 %) and **4 times in `rto_low`'s 3,600** (all four at
5 %). One extra event across 3,600 handshakes is not a signal — the Wald interval on a 4/3,600 rate
is 0.11 % ± 0.11 % — but it is the number, and it is reported rather than omitted. There is no
latency at which the treatment arm shows a spurious-retransmission excess.

---

## 3. The pre-registered criteria, scored one by one

`STRIPE-YOUNG-SCIENTIST.md` §4.4 fixed these before the run, explicitly "so that a null is a result
rather than an embarrassment". Each is quoted verbatim, then answered.

### 3.1 Success criterion 1 — mean excess at low RTT

> **Success.** Mean excess handshake time (per trial, against that cell's 0%-loss median) drops
> materially in the `rto_low` arm at low RTT, where the 200 ms floor overshoots the path by orders
> of magnitude […]

**VERDICT: PASS, decisively, and it is the strongest result in the dataset.** `[DB]`

| RTT | `base` mean excess | `rto_low` mean excess | Reduction | Bootstrap 95 % CI |
|---|---|---|---|---|
| **0 ms** | **8.360 ms** | **0.702 ms** | **−91.6 %** | **[4.80, 10.74]** — excludes zero |
| **20 ms** | 17.726 ms | 11.309 ms | −36.2 % | [−5.51, 17.65] — **spans zero** |
| **50 ms** | 25.029 ms | 11.048 ms | −55.9 % | [3.59, 26.58] — excludes zero |

At 0 ms RTT — the rung where the 200 ms floor overshoots the path by four orders of magnitude — the
mean excess falls by **91.6 %** and the p99 handshake falls from **207.84 ms to 16.95 ms**. Two of
the three low-RTT cells have intervals excluding zero; the 20 ms cell does not (§8.1). Pooled over
the three low-RTT rungs (2,160 trials per arm) the reduction is **17.038 → 7.686 ms, −54.9 %, CI
[3.99, 15.18]** — which is the criterion as written, and it excludes zero.

### 3.2 Success criterion 2 — the fraction of handshakes that pay a timer

> […] `P(excess > 150 ms)` — the fraction of handshakes that pay a timer — falls […]

**VERDICT: PASS.** `[DB]` Over all 3,600 lossy measured trials per arm:

| Slice | `base` | `rto_low` | Δ | z (pooled) |
|---|---|---|---|---|
| **All lossy** | **224 / 3,600 = 6.22 % ± 0.79** | **131 / 3,600 = 3.64 % ± 0.61** | **−2.58 pp** | **−5.06** |
| 0 ms | 29 / 720 = 4.03 % ± 1.44 | **0 / 720 = 0.00 %** | −4.03 pp | −5.44 |
| 20 ms | 35 / 720 = 4.86 % ± 1.57 | 2 / 720 = 0.28 % ± 0.38 | −4.58 pp | −5.50 |
| 50 ms | 31 / 720 = 4.31 % ± 1.48 | 16 / 720 = 2.22 % ± 1.08 | −2.08 pp | −2.22 |
| 100 ms | 48 / 720 = 6.67 % ± 1.82 | 42 / 720 = 5.83 % ± 1.71 | −0.83 pp | −0.65 |
| 200 ms | 81 / 720 = 11.25 % ± 2.31 | 71 / 720 = 9.86 % ± 2.18 | −1.39 pp | −0.86 |

The criterion passes pooled at z = −5.06 and at 0, 20 and 50 ms individually; it does not reach
significance at 100 or 200 ms, which is the same pattern §3.1 shows and which §6 and §7 explain.
**At 0 ms RTT the count is exactly zero: not one handshake in 720 pays 150 ms.** Two neighbouring
thresholds, for shape: `P(excess > 50 ms)` moves 8.39 % → 7.00 % (z = −2.21) and
`P(excess > 500 ms)` moves **1.42 % → 0.50 % (z = −3.99)** — the deeper into the tail, the larger
the relative effect.

### 3.3 Success criterion 3 — the mechanism counters

> […] and the mechanism counters move for the stated reason (`tcpi_total_rto`,
> `tcpi_total_rto_time`).

**VERDICT: FAILS AS WRITTEN, for an instrument reason — and it is the *same* instrument reason the
cliff run found.** `[DB]` State this before anyone else does.

| Counter, pooled over 3,600 lossy trials per arm | `base` | `rto_low` |
|---|---|---|
| Trials with `tcpi_total_rto > 0` | 144 | **169** — *more*, not fewer |
| Total RTO events | 210 | **229** |
| Total `tcpi_total_rto_time_ms` | 82,371 ms | 71,737 ms |
| Mean ms per RTO event | 392.2 ms | 313.3 ms |

The counter moves the **wrong way on incidence** and only modestly the right way on time. The reason
is that in this dataset, as in `cliff.db` (`RESULTS-CLIFF.md` §3.6), **`tcpi_total_rto` is almost
entirely a SYN-phase counter** — `tcp_connect_ns ≥ RTT + 20 ms` is the marker of a lost SYN or
SYN-ACK, since `handshake_ns` only starts once `connect()` has returned:

| Arm | Connect state | n | with `tcpi_total_rto > 0` | RTO events | RTO time | ms / event |
|---|---|---|---|---|---|---|
| `base` | connect clean | 3,469 | **13** | 15 | 2,302 ms | 153.5 |
| `base` | connect slow (SYN or SYN-ACK lost) | 131 | **131 — all of them** | 195 | 80,069 ms | 410.6 |
| `rto_low` | connect clean | 3,443 | **12** | 14 | 879 ms | 62.8 |
| `rto_low` | connect slow | 157 | **157 — all of them** | 215 | 70,858 ms | 329.6 |

**97 % of `base`'s RTO time and 99 % of `rto_low`'s is spent in the connect phase**, which
`handshake_ns` does not measure and which the floor cannot help (§6.6). The arm-level counts differ
because `rto_low` happened to draw 157 SYN losses against `base`'s 131 — a chance difference
(z = +1.56, §6.6) that has nothing to do with the intervention. **Of the 354 (`base`) and 329
(`rto_low`) connect-clean trials whose *handshake* was hit by a loss, `tcpi_total_rto` is zero in all
but 13 and 12 respectively** — so the counter sees 3.7 % of the events the intervention is about.

The straightforward reading — the same one the cliff run reached — is that first-tail recovery on
this kernel goes through the **tail loss probe**, which increments `tcpi_total_retrans` but **not**
`tcpi_total_rto`. §6 shows that this reading is not merely plausible here: the measured excess lands
on the tail-loss-probe timeout's predicted value, to the jiffy, at all five round-trip times and in
both arms.

**So: the criterion is wrong about the instrument, not about the physics.** The mechanism *is*
established in §6, by the effective-timer read-back (`tcpi_rto_us`, which has zero variance and is
not a counter) and by the quantisation of the excess onto predicted timer values. `tcpi_total_rto`
cannot be used as a timer-versus-fast discriminator in this dataset and **should be struck from the
pre-registration of any successor run**, replaced by `tcpi_rto_us` plus the excess quantum.

### 3.4 Failure criterion 1 — retransmission rates must not move

> **Failure, and it is a real possibility.** Retransmission *rates* should be unchanged between arms
> — the intervention changes recovery **speed**, not loss incidence — so if rates move, something
> other than the timer is being measured.

**VERDICT: NOT TRIGGERED. The rates are as unchanged as it is possible for them to be.** `[DB]`
Rate = fraction of measured lossy trials with
`client_tcpi_total_retrans + server_tcpi_total_retrans > 0`.

| RTT | `base` | `rto_low` | Δ | z (pooled) | z (unpooled) |
|---|---|---|---|---|---|
| 0 ms | 106 / 720 = 14.72 % ± 2.59 | 102 / 720 = 14.17 % ± 2.55 | −0.56 pp | −0.30 | −0.30 |
| 20 ms | 103 / 720 = 14.31 % ± 2.56 | 100 / 720 = 13.89 % ± 2.53 | −0.42 pp | −0.23 | −0.23 |
| 50 ms | 85 / 720 = 11.81 % ± 2.36 | 100 / 720 = 13.89 % ± 2.53 | +2.08 pp | +1.18 | +1.18 |
| 100 ms | 95 / 720 = 13.19 % ± 2.47 | 102 / 720 = 14.17 % ± 2.55 | +0.97 pp | +0.54 | +0.54 |
| 200 ms | 96 / 720 = 13.33 % ± 2.48 | 82 / 720 = 11.39 % ± 2.32 | −1.94 pp | −1.12 | −1.12 |
| **Pooled** | **485 / 3,600 = 13.47 %** | **486 / 3,600 = 13.50 %** | **+0.03 pp** | **+0.03** | **+0.03** |

Not one cell reaches |z| = 1.96; the pooled difference is **one trial out of 3,600**. Two independent
cross-checks agree: total retransmission *events* are 695 (`base`) against 701 (`rto_low`), and the
netem drop rates the two arms received match the configured loss at every rung above 0.5 % (§1.6).

**This is the validity check that makes the rest of the document mean what it says.** The
intervention is meant to change how fast a loss is **recovered**, not how often a loss **happens**.
If the rates had diverged, the excess reduction in §4 could have been "the treatment arm got an
easier link" rather than "the treatment arm recovered faster", and no amount of confidence interval
would have distinguished the two. They did not diverge.

**One more rate that does not move, and should not `[DB]`.** Run #1's certificate effect — ML-DSA
certificates raise the retransmission rate — is present in **both** arms at full strength:
`base` 10.17 % (ecdsa) → 16.78 % (mldsa), Δ +6.61 pp, z = +5.81; `rto_low` 11.22 % → 15.78 %,
Δ +4.56 pp, z = +4.00. The floor does not close the *incidence* gap, because the incidence gap comes
from the post-quantum server flight being 7,789 B in 7 packets instead of 1,843 B in 3 (§1.3), and no
timer can change how many packets a link drops. What the floor changes is what each of those drops
costs.

### 3.5 Failure criterion 2 — there must be no difference at 100/200 ms

> And at 100/200 ms RTT the round-trip term dominates the floor, so there should be **no difference
> there**; a difference at high RTT would mean the model is wrong.

**VERDICT: TRIGGERED AT 200 ms, AS WRITTEN. The pre-registered model is wrong, and this is the most
important honest finding in the document.** `[DB]`

| RTT | `base` mean excess | `rto_low` mean excess | Reduction | Bootstrap 95 % CI | Criterion |
|---|---|---|---|---|---|
| 100 ms | 30.951 ms | 29.686 ms | −4.1 % | [−13.72, 14.77] — spans zero | **satisfied** — no difference |
| **200 ms** | **55.881 ms** | **32.190 ms** | **−42.4 %** | **[8.66, 39.58] — excludes zero** | **VIOLATED** |

At 100 ms the pre-registration is right: there is no detectable difference. At 200 ms it is wrong:
there is a large difference, with an interval that excludes zero, and it survives every robustness
check in §5.4 and §6.3.

**What exactly was wrong.** The pre-registration's model was that the floor competes with the
round-trip term, so at high RTT the round-trip term wins and the floor is irrelevant. §1.4 shows
that model is **exactly right about the retransmission timeout**: `tcpi_rto_us` is
bit-identical between arms at 100 ms (304,000 µs) and at 200 ms (604,000 µs). What the model missed
is that `rto_min` enters a *second* timer — the tail loss probe — **additively rather than through a
maximum**, so it binds at every round-trip time in the grid. §6.1 gives the formula and §6.3 gives
the measurement that confirms it to the jiffy.

So the failure criterion fired, and the reason it fired is that the intervention does **more** than
the pre-registration predicted, through a channel the pre-registration did not model. That is still
a failed pre-registration. It is recorded as one, and §7 and §8.5 state plainly that the explanation
is **post-hoc** and rests on the kernel's documented algorithm plus the location of measured modes,
not on packet captures that were analysed for this purpose.

### 3.6 Scorecard

| Criterion | Verdict |
|---|---|
| **Kill switch** — zero `tcpi_dsack_dups` / `tcpi_total_rto` in zero-loss cells | **PASS** — zero of everything, 900 trials per arm, both arms (§2) |
| **Success 1** — mean excess drops materially at low RTT | **PASS** — −91.6 % at 0 ms, −55.9 % at 50 ms, −36.2 % at 20 ms (§3.1) |
| **Success 2** — `P(excess > 150 ms)` falls | **PASS** — 6.22 % → 3.64 %, z = −5.06 (§3.2) |
| **Success 3** — mechanism counters move for the stated reason | **FAILS AS WRITTEN** — `tcpi_total_rto` is a SYN-phase counter here; the mechanism passes on other instruments (§3.3, §6) |
| **Failure 1** — retransmission rates unchanged | **NOT TRIGGERED** — 13.47 % vs 13.50 %, z = +0.03 (§3.4) |
| **Failure 2** — no difference at 100/200 ms | **TRIGGERED at 200 ms** (−42.4 %, CI excludes zero); satisfied at 100 ms (§3.5, §7) |

**Two of six went against the pre-registration, and neither in the direction of "the intervention
does not work".** Both are instrument/model errors in the pre-registration, and both are also
reasons to distrust anyone — including this document — who claims the result was fully predicted.

---

## 4. The headline

**On the 3,600 measured lossy trials per arm, lowering the retransmission floor to 8 ms for the
duration of the handshake removes 10.60 ms of mean excess handshake time per handshake — a 38.4 %
reduction — with a bootstrap 95 % CI of [5.20, 16.00] ms.** `[DB]`

| Measure (lossy measured trials, 3,600 per arm) | `base` | `rto_low` |
|---|---|---|
| **Mean excess per handshake** *(a mean of a bimodal latency distribution — see the estimator note)* | **27.589 ms** | **16.987 ms** |
| Median excess | 0.0187 ms | 0.0175 ms |
| p90 excess | 19.99 ms | **0.81 ms** |
| p95 excess | 205.02 ms | **100.06 ms** |
| p99 excess | 621.05 ms | **400.09 ms** |
| Total excess across the grid | **99.322 s** | **61.153 s** |
| Total handshake time | 368.17 s | 330.00 s |
| Excess as a share of handshake time | **26.98 %** | **18.53 %** |

**Difference in mean excess: 10.602 ms, 38.43 %.** Bootstrap 95 % CI **[5.20, 16.00] ms** (4,000
resamples, `default_rng(7)`); analytic Welch 95 % CI **[5.20, 16.00] ms**. Across the whole grid that
is **38.168 s of excess removed out of 99.322 s** — the intervention deletes 38 % of all the time
loss recovery costs on this grid, at a cost of one `setsockopt` per socket and zero spurious packets.

**The median is unchanged, and that is correct, not a disappointment.** 0.0187 → 0.0175 ms. So is
every per-cell median handshake time in §5.3. The intervention acts **only on the tail**: a handshake
that loses nothing is byte-for-byte and microsecond-for-microsecond identical in the two arms, and
§6.5 shows that directly. Anyone quoting this result must quote it as a **tail** result.

> **Reconciliation with the brief `[BRIEF≠DB]`.** The brief gives 27.59 → 16.99 ms, −10.60 ms,
> −38.4 %, "38.2 s of 99.3 s", CI **[5.38, 16.04]**. Every point estimate reproduces exactly under
> the clipped estimator. The CI does not reproduce exactly — mine is [5.20, 16.00] — and the gap
> (0.18 ms at the lower end, 0.04 at the upper) is **Monte-Carlo noise in the resampling scheme**,
> not a disagreement: re-running the bootstrap at four seeds and three resample counts spans
> [5.20 – 5.46, 15.82 – 16.08], which contains both intervals, and the analytic Welch interval
> agrees with mine to three decimals. **The conclusion — the interval excludes zero and the
> reduction is between roughly 5 and 16 ms — is identical either way.** Do not quote the CI to two
> decimal places; quote it as **[5.2, 16.0] ms**.

---

## 5. The breakdowns

### 5.1 By round-trip time `[DB]`

Mean excess per handshake, 720 lossy measured trials per arm per rung.

| RTT | `base` | `rto_low` | Reduction | Bootstrap 95 % CI | Excess removed |
|---|---|---|---|---|---|
| **0 ms** | 8.360 ms | **0.702 ms** | **−91.6 %** | **[4.80, 10.74]** | 5.51 s |
| 20 ms | 17.726 ms | 11.309 ms | −36.2 % | [−5.51, 17.65] ⚠ spans zero | 4.62 s |
| **50 ms** | 25.029 ms | 11.048 ms | **−55.9 %** | **[3.59, 26.58]** | 10.07 s |
| 100 ms | 30.951 ms | 29.686 ms | **−4.1 %** | [−13.72, 14.77] ⚠ spans zero | 0.91 s |
| **200 ms** | 55.881 ms | 32.190 ms | **−42.4 %** | **[8.66, 39.58]** | 17.06 s |

**Two of the five rungs have intervals that span zero and are not evidence of an effect on their
own** — 20 ms and 100 ms. They are shown at full width and flagged in §8.1 rather than buried. The
three rungs whose intervals exclude zero (0, 50, 200 ms) carry the result.

The shape is **not monotone in RTT**, which is the single most interesting fact in the table and
is what §6 and §7 exist to explain: 91.6 %, 36.2 %, 55.9 %, **4.1 %**, 42.4 %.

### 5.2 By certificate `[DB]`

Mean excess per handshake, 1,800 lossy measured trials per arm per certificate.

| Certificate | `base` | `rto_low` | Reduction | Bootstrap 95 % CI |
|---|---|---|---|---|
| `ecdsa_p256` (462 B chain, 1,843 B flight, 3 packets) | 25.286 ms | 14.039 ms | **−44.5 %** | [3.95, 18.62] |
| `mldsa44` (4,059 B chain, 7,789 B flight, 7 packets) | 29.893 ms | 19.935 ms | **−33.3 %** | [2.25, 17.87] |

Both intervals exclude zero. **The intervention helps the post-quantum certificate slightly less on
both scales** — 9.96 ms removed against ecdsa_p256's 11.25 ms, and 33.3 % against 44.5 %. The reason
is visible in §3.4: the ML-DSA flight is dropped more often (16.78 % vs 10.17 % of trials
retransmit), so more of its excess comes from trials that lose more than one packet and therefore
need more than one recovery — and a lower floor makes each recovery cheaper without making a
multi-drop handshake into a single-drop one.

**The post-quantum certificate remains the more expensive one in both arms.** After the
intervention, `mldsa44` still pays 19.94 ms of mean excess against `ecdsa_p256`'s 14.04 ms. The gap
narrows from 4.61 ms to 5.90 ms — i.e. it does not narrow; it is statistically flat either way at
these interval widths. **This intervention does not make post-quantum certificates free.** It makes
loss recovery cheaper for everyone, and post-quantum certificates lose more packets, so they keep
more of the residual cost.

Per-certificate, per-rung (720 → 360 trials per arm per cell; read the pattern, not the decimals):

| RTT | ecdsa `base` → `rto_low` | cut | mldsa44 `base` → `rto_low` | cut |
|---|---|---|---|---|
| 0 ms | 8.036 → 0.780 | −90.3 % | 8.684 → 0.624 | −92.8 % |
| 20 ms | 12.676 → 4.273 | −66.3 % | 22.776 → 18.345 | −19.5 % |
| 50 ms | 29.125 → 7.226 | −75.2 % | 20.934 → 14.870 | −29.0 % |
| 100 ms | 28.496 → 26.235 | −7.9 % | 33.406 → 33.138 | −0.8 % |
| 200 ms | 48.096 → 31.681 | −34.1 % | 63.665 → 32.699 | −48.6 % |

### 5.3 Percentiles `[DB]`

Handshake time in ms, lossy measured trials, 720 per arm per rung. **This is the table to cite**: it
is order statistics, not a mean, and it shows where the intervention acts.

| RTT | Arm | n | p50 | p75 | p90 | p95 | p99 | max |
|---|---|---|---|---|---|---|---|---|
| 0 ms | `base` | 720 | 0.58 | 0.62 | 0.74 | 1.00 | **207.84** | 212.84 |
| 0 ms | `rto_low` | 720 | 0.57 | 0.63 | 0.71 | 1.06 | **16.95** | 33.27 |
| 20 ms | `base` | 720 | 20.71 | 20.84 | **49.45** | 62.11 | **267.79** | 2660.57 |
| 20 ms | `rto_low` | 720 | 20.71 | 20.82 | **40.76** | 60.79 | **116.48** | 2290.82 |
| 50 ms | `base` | 720 | 50.77 | 50.89 | **100.75** | 120.21 | **382.92** | 2592.74 |
| 50 ms | `rto_low` | 720 | 50.78 | 50.91 | **57.05** | 120.01 | **228.06** | 679.68 |
| 100 ms | `base` | 720 | 100.77 | 100.92 | 200.99 | **413.41** | **530.32** | 1175.17 |
| 100 ms | `rto_low` | 720 | 100.76 | 100.91 | 200.81 | **313.15** | **440.89** | 2860.19 |
| 200 ms | `base` | 720 | 200.79 | 200.96 | **400.85** | 811.34 | **1029.84** | 1429.29 |
| 200 ms | `rto_low` | 720 | 200.79 | 200.98 | **202.11** | 457.46 | **816.20** | 840.53 |

Three things to read out of it.

1. **The medians and p75s are unchanged at every rung, to within 0.03 ms.** The intervention is
   invisible to a handshake that does not lose a packet — as it must be, since on such a handshake no
   timer ever arms. Any claim that this makes TLS "faster" in general is false.
2. **The p99 falls at every single rung**: 207.8 → 17.0, 267.8 → 116.5, 382.9 → 228.1,
   530.3 → 440.9, 1029.8 → 816.2. That is the claim.
3. **The p90 movements are real where they are large and fragile where they are small.** At 50 ms
   (100.75 → 57.05) and 200 ms (400.85 → 202.11) the p90 crosses a whole recovery rung. But a p90 of
   720 trials at a ~13 % event rate sits **exactly on the boundary of the retransmitting tail**, so it
   can move by a whole rung when four or five trials change. §8.2 says so in full; the robust
   statements at those rungs are §6.3's mode positions and the p99, not the p90.

### 5.4 By loss rate, and the three cells that go the wrong way `[DB]`

| Per-direction loss | `base` | `rto_low` | Reduction | Bootstrap 95 % CI |
|---|---|---|---|---|
| 0.5 % | 5.557 ms | 1.552 ms | −72.1 % | [0.98, 7.26] — but see the caveat below |
| 1 % | 13.713 ms | 6.154 ms | −55.1 % | [1.69, 14.08] |
| 2 % | 22.643 ms | 15.484 ms | −31.6 % | [−0.69, 15.54] ⚠ spans zero |
| 5 % | 68.444 ms | 44.758 ms | −34.6 % | [5.75, 42.56] |

> **Caveat on the 0.5 % row.** §1.6 showed that at this rung the *control* arm was handed ~50 % more
> netem drops than the treatment arm: **118 against 79, where ~93 are expected in each**
> (0.5 % per direction over ~18,620 packets). Part of this row's 72.1 % is therefore a harder link,
> not a slower recovery. **The headline does not depend on it**: dropping the 0.5 % rung entirely
> leaves 2,700 trials per arm at 34.934 → 22.132 ms, **−36.7 %, CI [5.67, 20.13]** — still excluding
> zero, and within a couple of points of the full-grid 38.4 %. But this row should not be quoted on
> its own.

**Three of the twenty lossy (RTT × loss) cells move the wrong way**, and they are listed here rather
than omitted `[DB]`: 50 ms / 0.5 % (1.031 → 1.674 ms, −62.3 % *worse*), 50 ms / 1 % (3.492 → 3.946,
−13.0 % worse), and 100 ms / 5 % (74.999 → 82.823, −10.4 % worse). At 180 trials per cell and a ~13 %
event rate each cell contains ~23 recovery events, so a single deep-backoff trial moves a cell by
tens of milliseconds — and the 100 ms / 5 % cell is exactly that case (§7.3). **No per-cell number in
this document is evidence on its own.** The full 40-row cell table is Appendix B.

---

## 6. Mechanism: what the floor actually changes, and where

Everything in this section is derived from two instruments that are not statistical: the
**effective-timer read-back** `client_tcpi_rto_us` (zero variance within a cell, §1.4) and the
**quantisation of the measured excess** onto predicted timer values. Neither uses `tcpi_total_rto`,
for the reason §3.3 gives.

### 6.1 The floor enters two different timers, in two different ways `[DB]` + `[BRIEF]`

Linux exposes `rto_min` to two timers, and this is the whole explanation of the grid's shape.

**Timer 1 — the retransmission timeout.** As §1.8 quotes, `rttvar = max(mdev, rto_min)` where the
first sample sets `mdev = 2 × RTT`, so

```
RTO = RTT + max(2 × RTT, rto_min)
```

The floor enters through a **maximum**, so it binds **only while 2 × RTT < 200 ms**, i.e. only below
100 ms RTT. The crossover is at *exactly* 100 ms, where `2 × RTT = 200 ms = rto_min` and the two
terms are equal.

**Timer 2 — the tail loss probe.** From `tcp_schedule_loss_probe()`, when exactly one segment is
outstanding, the probe timeout is `(srtt_us >> 2) + tcp_rto_min_us(sk)` — i.e. **2 × SRTT plus the
floor** — then capped at the time remaining to the RTO. With SRTT ≈ RTT on this emulated link (§1.6
confirms that to within 0.18 ms):

```
PTO = min(2 × RTT + rto_min, RTO)
```

**The floor enters this one additively, not through a maximum**, so it binds at **every** round-trip
time in the grid. That single difference is the whole reason §3.5's failure criterion fired.

Putting the two together, with `rto_min` = 200,000 µs (`base`) and 8,000 µs (`rto_low`). All values
in ms, **before** the jiffy round-up:

| RTT | `RTO base` | `RTO low` | **ΔRTO** | `PTO base` | `PTO low` | **ΔPTO** |
|---|---|---|---|---|---|---|
| 0 ms | 200 | 8 | **192** | 200 | 8 | **192** |
| 20 ms | 220 | 60 | **160** | 220 | 48 | **172** |
| 50 ms | 250 | 150 | **100** | 250 | 108 | **142** |
| **100 ms** | **300** | **300** | **0** | **300** | **208** | **92** |
| **200 ms** | **600** | **600** | **0** | **600** | **408** | **192** |

`PTO base` sits within one jiffy of `RTO base` at every rung — when the floor binds, `2 × RTT + 200`
always reaches or exceeds `RTT + max(2 × RTT, 200)`, so the RTO cap is what takes effect. **That is
why the control arm shows only one timer value per rung and the treatment arm shows two** (§6.2), and
why a reader looking only at `tcpi_rto_us` would conclude the intervention cannot possibly work at
100 or 200 ms.

**The RTO half of this table is verified directly**, not inferred: §1.4's `tcpi_rto_us` read-back is
204 / 224 / 252 / 304 / 604 ms on `base` and 12 / 64 / 152 / 304 / 604 ms on `rto_low`, matching the
predicted column plus one-to-three jiffies of round-up, with zero variance over 180 clean trials per
cell. **The PTO half is verified indirectly**, by where the excess lands — §6.2.

Note the last column: **ΔPTO is not monotone in RTT and has its minimum at 100 ms** (192, 172, 142,
**92**, 192). That is the shape of §5.1's measured reductions.

### 6.2 The excess is quantised, and the quanta are those timers `[DB]`

Histogram of the measured excess over the lossy trials with excess > 5 ms, binned at **4 ms** (one
jiffy at CONFIG_HZ = 250) and then grouped into clusters, with the predicted timer for each cluster.
Bold rows are the timer clusters; the rest is in-flight recovery.

| RTT | Arm | Cluster (ms) | n | Predicted timer | What it is |
|---|---|---|---|---|---|
| 0 | `base` | **204 – 212** | **29** | **204** | 1 × RTO |
| 0 | `rto_low` | **8 – 32** | **31** | **12** | 1 × RTO |
| 20 | `base` | 16 – 48 | 59 | 20 / 40 | 1 – 2 × RTT, in flight |
| 20 | `base` | **224** | **12** | **224** | 1 × RTO |
| 20 | `base` | **244 – 276** | **21** | **244** | RTO + 1 RTT |
| 20 | `base` | 468, and 1 above 2 s | 2 | — | deeper ladders |
| 20 | `rto_low` | 16 – 40 | 51 | 20 / 40 | 1 – 2 × RTT, in flight |
| 20 | `rto_low` | **52** | **9** | **48** | **1 × PTO** |
| 20 | `rto_low` | **68 – 76** | **15** | **64 / 68** | 1 × RTO, or PTO + 1 RTT |
| 20 | `rto_low` | 84 – 124, and 2 above 2 s | 9 | — | smeared / deeper ladders |
| 50 | `base` | 12 – 100 | 44 | 50 / 100 | 1 – 2 × RTT, in flight |
| 50 | `base` | **256 – 280** | **9** | **252** | 1 × RTO |
| 50 | `base` | **304 – 344** | **16** | **302** | RTO + 1 RTT |
| 50 | `base` | 532 – 2,540 | 6 | — | deeper ladders |
| 50 | `rto_low` | 48 – 100 | 43 | 50 / 100 | 1 – 2 × RTT, in flight |
| 50 | `rto_low` | **112 – 116** | **13** | **108** | **1 × PTO** |
| 50 | `rto_low` | **160 – 180** | **9** | **152 / 158** | 1 × RTO, or PTO + 1 RTT |
| 50 | `rto_low` | 204 – 628 | 7 | — | deeper ladders |
| 100 | `base` | 96 – 228 | 45 | 100 / 200 | 1 – 2 × RTT, in flight |
| 100 | `base` | **308 – 332** | **16** | **304** | 1 × RTO |
| 100 | `base` | **404 – 452** | **19** | **404** | RTO + 1 RTT |
| 100 | `base` | 524 – 1,072 | 4 | — | deeper ladders |
| 100 | `rto_low` | 96 – 200 | 39 | 100 / 200 | 1 – 2 × RTT, in flight |
| 100 | `rto_low` | **212** | **14** | **208** | **1 × PTO** |
| 100 | `rto_low` | **312 – 340** | **18** | **308** | **PTO + 1 RTT** |
| 100 | `rto_low` | 416 – 724, and the 2 SYN-loss outliers of §7.3 | 7 | — | deeper ladders |
| 200 | `base` | 196 – 400 | 41 | 200 / 400 | 1 – 2 × RTT, in flight |
| 200 | `base` | **604 – 652** | **18** | **600 / 604** | **1 × PTO** (= RTO here) |
| 200 | `base` | **804 – 832** | **18** | **800** | **PTO + 1 RTT** |
| 200 | `base` | 892 – 1,228 | 4 | — | deeper ladders |
| 200 | `rto_low` | 200 – 260 | 45 | 200 | 1 × RTT, in flight |
| 200 | `rto_low` | **400 – 440** | **16** | **408** | **1 × PTO** (2 × RTT = 400 is coincident) |
| 200 | `rto_low` | **604 – 636** | **10** | **608** | **PTO + 1 RTT** |
| 200 | `rto_low` | above 636 | **0** | — | — |

Each arm's rows sum to its count of excess > 5 ms trials (`base` 29 / 94 / 75 / 84 / 81 and
`rto_low` 31 / 84 / 72 / 78 / 71 at 0 / 20 / 50 / 100 / 200 ms). The histogram is over **all** lossy
trials, including the SYN-loss ones; §7.1's fast-versus-timer decomposition is restricted to
connect-clean trials and therefore counts fewer.

**Every timer cluster in this table begins at a value the pair of formulae in §6.1 predicts**, in
both arms, at all five round-trip times. Clusters span a few jiffies above their predicted value —
the jiffy round-up, plus scheduling and the handshake's own crypto time — and none begins *below* one.
This is not a statistical claim: it is the location of a cluster in a histogram of 60 – 95 events.

**The one-for-one shift is the point.** At 100 ms the two `base` timer clusters (308 – 332, n = 16;
404 – 452, n = 19) map onto the two `rto_low` clusters (212, n = 14; 312 – 340, n = 18) — near-equal
counts, one rung lower, shifted by 96 and 92 ms against a predicted ΔPTO of 92 ms. At 200 ms
(604 – 652, n = 18; 804 – 832, n = 18) maps onto (400 – 440, n = 16; 604 – 636, n = 10) — shifted by
~200 ms against a predicted ΔPTO of 192 ms, with `base`'s four deepest trials (892 – 1,228 ms) having
no `rto_low` counterpart at all.

### 6.3 Item 2: the 200 ms result is a probe-timeout shift, not a conversion to fast retransmit `[DB]`

The question posed was: *base p90 400.8 ms is two round trips, rto_low p90 202.1 ms is one — does
lowering the floor convert a ~600 ms timeout into a ~208 ms one, so that timer recovery now completes
in about the time a fast retransmit would?*

**Answer: half yes, half no, and the "208 ms" is wrong.** `[BRIEF≠DB]` The timeout distribution at
200 ms RTT, mapped onto the predicted ladder:

| Recovery rung | `base` (PTO 600, RTO 604) | `rto_low` (PTO 408, RTO 604) |
|---|---|---|
| ≈ 1 × RTT, excess ∈ [150, 300) — in-flight / fast recovery | **36** | **45** |
| ≈ 2 × RTT, excess ∈ [300, PTO−40) | 5 | 0 |
| **≈ 1 × PTO**, excess ∈ [PTO−40, PTO+60) | **18** (at 600 – 660) | **16** (at 368 – 468) |
| **≈ PTO + 1 RTT**, excess ∈ [PTO+160, PTO+260) | **18** (at 760 – 860) | **10** (at 568 – 668) |
| **anything above PTO + 260** | **4** (up to 1,229 ms) | **0** |

So the floor **converts a ~600 ms probe timeout into a ~408 ms one** — a 192 ms saving per timer
event, exactly ΔPTO — and converts the "probe timeout plus one more round trip" rung from ~808 ms to
~608 ms. It does **not** convert it to ~208 ms; `2 × RTT = 400 ms` is still inside the probe timeout
and the 8 ms floor only removes the 200 ms addend. And it does **not** convert timer recovery into
fast retransmit: the number of in-flight recoveries (36 → 45) moves within noise, and the number of
probe-timeout recoveries (18 → 16) barely moves at all. **What changes is the price of each timer
event, not how many there are.** The one categorical change is the top row: `base` has four trials
costing 860 – 1,229 ms of excess and `rto_low` has **none above 668 ms**.

**About the p90s specifically, and read this before quoting them.** `base`'s p90 of 400.85 ms is an
*excess* of 200.1 ms — **one** extra round trip, not two — and `rto_low`'s p90 of 202.11 ms is an
excess of 1.4 ms, i.e. essentially none. The p90 moved a whole rung because the recovery tail got
*thinner* (81 → 71 trials with excess > 5 ms) as well as shorter, and the thinning is within the
noise of §3.4's unchanged retransmission rates (96 vs 82 trials with RT > 0 at this rung, z = −1.12).
**The robust 200 ms claims are the mode positions and the empty >668 ms bucket; the p90 is not a
robust claim at this cell size** (§8.2). A further ambiguity, stated because it is real: at 200 ms,
`2 × RTT = 400 ms` and `PTO_low = 408 ms` are only 8 ms apart, so in the treatment arm a
two-round-trip in-flight recovery and a probe timeout are nearly indistinguishable by excess alone.
Separating them needs the packets.

### 6.4 Item 3: the distribution of timer events, and the time each costs `[DB]`

Distribution of `client_tcpi_total_rto + server_tcpi_total_rto` per trial, over 3,600 lossy measured
trials per arm:

| RTO events in a trial | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| `base` | 3,456 | 83 | 57 | 3 | 1 |
| `rto_low` | 3,431 | 111 | 56 | 2 | 0 |

| | `base` | `rto_low` |
|---|---|---|
| Trials with ≥ 1 RTO event | 144 (4.00 %) | 169 (4.69 %) |
| Total RTO events | 210 | 229 |
| Total `tcpi_total_rto_time_ms` | 82,371 ms | 71,737 ms |
| **Mean time lost per timer event** | **392.2 ms** | **313.3 ms** |
| — of which, connect-clean trials | 15 events, 2,302 ms → **153.5 ms/event** | 14 events, 879 ms → **62.8 ms/event** |
| — of which, SYN-loss trials | 195 events, 80,069 ms → **410.6 ms/event** | 215 events, 70,858 ms → **329.6 ms/event** |

**Read this table with §3.3's warning attached.** 93 % of `base`'s RTO events and 94 % of
`rto_low`'s are in trials that lost a SYN or SYN-ACK, where the cost per event is the 1 s initial SYN
timeout and its backoff ladder — a timer the floor cannot reach (§6.6). The 79 ms drop in mean cost
per event (392.2 → 313.3) is therefore mostly a statement about how deep the SYN backoff ladders
happened to go in each arm, not about the intervention. The genuinely informative sub-row is the
connect-clean one: **153.5 → 62.8 ms per event**, on 15 and 14 events respectively — the right sign
and the right size, but on fourteen events, which is not enough to carry any weight, and it is shown
only for completeness.

### 6.5 Item 4: the benefit concentrates entirely in the trials that lost a packet `[DB]`

It should, because a handshake that loses nothing never arms a timer and the two arms are otherwise
byte-identical. It does, exactly:

| Slice of the 3,600 lossy trials per arm | `base` | `rto_low` | Reduction |
|---|---|---|---|
| **Trials that did NOT retransmit** (`RT = 0`) | n = 3,115, mean excess **0.0722 ms**, p50 0.0067, p99 0.644 | n = 3,114, mean excess **0.0710 ms**, p50 0.0052, p99 0.697 | **1.7 % — i.e. nothing** |
| **Trials that DID retransmit** (`RT > 0`) | n = 485, mean excess **204.32 ms**, median **100.58 ms** | n = 486, mean excess **125.37 ms**, median **50.11 ms** | **−38.6 %** |

**The conditional effect is 78.95 ms per affected handshake, and the conditional median falls from
100.58 ms to 50.11 ms.** That the conditional reduction (38.6 %) equals the unconditional one
(38.4 %) is arithmetic, not a coincidence: the arms have the same number of affected trials
(485 vs 486, §3.4) and the unaffected trials contribute 0.07 ms in both.

Per rung, conditional on `RT > 0`:

| RTT | `base` n / mean / median | `rto_low` n / mean / median | Reduction in mean |
|---|---|---|---|
| 0 ms | 106 / 56.60 / 0.07 | 102 / **4.73** / 0.08 | **−91.7 %** |
| 20 ms | 103 / 123.52 / 30.48 | 100 / 81.07 / 29.61 | −34.4 % |
| 50 ms | 85 / 211.35 / 69.15 | 100 / **79.09** / 58.97 | **−62.6 %** |
| 100 ms | 95 / 234.11 / 200.11 | 102 / 209.14 / **130.01** | −10.7 % |
| 200 ms | 96 / 418.43 / 260.30 | 82 / **281.73** / 256.46 | −32.7 % |

Note the 100 ms row: the conditional **mean** barely moves (−10.7 %) but the conditional **median**
moves from 200.11 to 130.01 ms. That is §7's finding in one line — the typical affected handshake at
100 ms *is* helped; the mean is not, because of two trials.

### 6.6 The 1 s initial SYN timeout is NOT touched, and that is a real negative result `[DB]`

`RESULTS-CLIFF.md` §3.10 flagged the initial SYN RTO as "the larger of the two targets" and noted
that because the `rto_low` arm installs its floor before the SYN exchange, it is "positioned to
affect this 1 s timer too". **It does not, and this dataset settles it.**

| | `base` | `rto_low` |
|---|---|---|
| Trials whose connect phase paid a SYN timeout (`tcp_connect_ns ≥ RTT + 20 ms`) | 131 / 3,600 = **3.64 % ± 0.61** | 157 / 3,600 = **4.36 % ± 0.67** (z = +1.56, not significant) |
| Their connect p50 / p95 / max | **1,058.56** / 1,227.39 / 3,053.20 ms | **1,063.27** / 1,220.85 / 2,239.64 ms |
| Total connect time over all lossy trials | 406.1 s | 429.5 s |

The median SYN-loss connect is **1,058.56 ms on `base` and 1,063.27 ms on `rto_low`** — the same
1 s, to within 5 ms. The reason is that Linux's initial SYN timeout is `TCP_TIMEOUT_INIT`, a
**constant one second**, not a value derived from `rttvar`; there is no RTT sample to floor, so there
is nothing for `rto_min` to floor. Installing the floor before `connect` is necessary to get the
*handshake* timers right (§1.8) but it does not and cannot reach the SYN timer.

**Consequence, and it should be carried forward:** on this grid the connect phase costs **406 – 430
seconds against the handshakes' 330 – 368**, and the arms run leaves all of it on the table. Whatever
addresses the 1 s SYN RTO, it is not `TCP_RTO_MIN_US`.

---

## 7. The 100 ms anomaly, resolved

The question posed was: *why is the gain only 4.1 % at 100 ms when 50 ms gives 55.9 % and 200 ms
gives 42.4 %?* — with the hypothesis that *at 100 ms the p90 of 201 ms is exactly two round trips,
i.e. recovery is already happening by fast retransmit rather than by timer, so there is no timer for
a lower floor to improve.*

### 7.1 The hypothesis is REFUTED `[BRIEF≠DB]`

Decomposing the connect-clean lossy trials with excess > 5 ms into fast (excess < 0.75 × the arm's
own probe timeout) and timer-driven, per rung:

| RTT | `base` fast | `base` timer | **`base` timer share** | `rto_low` fast | `rto_low` timer |
|---|---|---|---|---|---|
| 0 ms | 1 | 28 | **96.6 %** | 0 | 29 |
| 20 ms | 45 | 34 | **43.0 %** | 35 | 26 |
| 50 ms | 42 | 28 | **40.0 %** | 39 | 27 |
| **100 ms** | **32** | **35** | **52.2 %** | 31 | 34 |
| 200 ms | 32 | 38 | **54.3 %** | 38 | 22 |

**The timer-driven share at 100 ms is 52.2 % — higher than at 20 ms (43.0 %) and 50 ms (40.0 %),
both of which show large gains.** If the hypothesis were right, 100 ms would have the *lowest* timer
share in the grid; it has the second highest. Recovery at 100 ms is *more* timer-paced than at the
rungs where the intervention works best, not less. The hypothesis is refuted by its own prediction.

An independent signal says the same thing. Duplicate ACKs — the precondition for a fast retransmit —
are present in **29 of the 32** `base` fast-class trials at 100 ms and in only **5 of the 35**
timer-class trials, so the classification is real; and the fast class is 32 of 67 events at 100 ms
against 42 of 70 at 50 ms. There is no excess of fast retransmit at 100 ms to explain anything.

### 7.2 The real explanation, part 1: at 100 ms the floor does not bind on the RTO at all `[DB]`

§1.4 and §6.1 give it. `RTO = RTT + max(2 × RTT, rto_min)`, and at 100 ms RTT
`2 × RTT = 200 ms = rto_min` **exactly**. The two terms are equal, the maximum is indifferent, and
the retransmission timeout is **bit-identical in the two arms: 304,000 µs, on all 180 clean trials of
each arm, with zero variance.** Half the intervention's machinery is simply switched off at 100 ms,
and the same is true at 200 ms (604,000 µs both arms). 100 ms RTT is the exact crossover point of
Linux's 200 ms default floor.

### 7.3 The real explanation, part 2: ΔPTO is smallest at 100 ms, and two trials swallow it `[DB]`

What remains at 100 ms is the tail loss probe, where `rto_min` enters additively:
`PTO = min(2 × RTT + rto_min, RTO)`, so `PTO_base = min(400, 304) = 304` and
`PTO_low = min(208, 304) = 208`. **ΔPTO = 92 ms — the smallest value anywhere in the grid**
(192, 172, 142, **92**, 192; §6.1).

**And that 92 ms shift is present and measurable.** §6.2's clusters at 100 ms: `base` has its timer
clusters at **308 – 332 ms** (1 × RTO 304, n = 16) and **404 – 452 ms** (RTO + RTT ≈ 404, n = 19);
`rto_low` has its at **212 ms** (1 × PTO 208, n = 14) and **312 – 340 ms** (PTO + RTT ≈ 308, n = 18).
The whole timer ladder moves down by one rung of 92 – 96 ms, at near-identical counts, matching ΔPTO
to within one jiffy. §6.5 shows the same thing in the conditional median: **200.11 → 130.01 ms**.

**So why is the aggregate only 4.1 %? Because two trials in the treatment arm swallowed it.** `[DB]`

| Trial | Arm | Cell | `tcp_connect_ns` | Excess | `tcpi_rto_us` | RT / RTO |
|---|---|---|---|---|---|---|
| 8985 | `rto_low` | 100 ms / 5 % / ecdsa | **1,103.12 ms** (SYN lost) | **2,759.44 ms** | 3,244,000 | 5 / 2 |
| 9104 | `rto_low` | 100 ms / 5 % / mldsa44 | **1,103.63 ms** (SYN lost) | **2,646.13 ms** | 3,176,000 | 4 / 2 |

Those two trials contribute **5,406 ms — 25.3 % of the `rto_low` arm's entire 21,374 ms of excess at
100 ms**, against the `base` arm's 22,285 ms. Both lost a SYN, paid the 1 s initial timeout the
floor cannot touch (§6.6), and came out
of it with the socket in **deep exponential backoff** (`tcpi_rto_us` 3.2 s, an RTO that has doubled
past the point where any floor is relevant) — after which each further loss cost seconds. The
`base` arm's worst 100 ms trial is 1,074 ms. This is a draw, not a treatment effect: SYN losses are
distributed by netem, and §6.6 shows the treatment arm drew 157 of them against the control's 131
across the whole grid.

Symmetric trimming makes the point without special pleading — **drop the top k excess values from
*both* arms**, so the treatment arm gets no favour:

| Trimmed from each arm | `base` mean | `rto_low` mean | Reduction |
|---|---|---|---|
| 0 (as reported) | 30.951 | 29.686 | **−4.1 %** |
| 1 | 29.500 | 25.890 | −12.2 % |
| **2** | 28.475 | 22.240 | **−21.9 %** |
| 3 | 27.490 | 21.260 | −22.7 % |
| 5 | 26.195 | 19.852 | −24.2 % |

And restricting to connect-clean trials — i.e. excluding every SYN-loss trial from both arms, which
is the slice the intervention is even *about* — gives 26.202 → 19.353 ms, **−26.1 %**, CI
[−1.92, 16.22] `[DB]`.

### 7.4 The answer, stated in full

**The 100 ms cell is small for three compounding reasons, in descending order of importance:**

1. **The retransmission timeout is untouched there.** `2 × RTT = 200 ms` exactly equals Linux's
   default floor, so ΔRTO = 0 — verified to the microsecond, zero variance, 180 trials per arm.
   100 ms RTT is the precise crossover of the whole intervention.
2. **The one timer that is still touched moves least at 100 ms.** The tail-loss-probe timeout drops
   by 92 ms, the minimum of the grid's 192 / 172 / 142 / **92** / 192. The shift is real and visible —
   the timer modes move 304 → 208 and 404 → 308 ms, and the conditional median moves 200 → 130 ms —
   it is just small.
3. **Two SYN-loss trials in the treatment arm, in deep RTO backoff, contribute a quarter of that
   arm's excess at this rung.** Trimming two trials symmetrically from each arm takes the reduction
   from 4.1 % to 21.9 %; excluding SYN-loss trials from both arms takes it to 26.1 %.

**The stated hypothesis — that recovery at 100 ms is already fast-retransmit-paced so there is no
timer to improve — is wrong on its own terms**: the timer-driven share at 100 ms (52.2 %) is the
second highest in the grid, and the duplicate-ACK evidence confirms the classification. The gain does
**not** track the timer-driven share. It tracks **ΔPTO** — the amount by which the floor actually
moves a timer — which is what §6.1 computes from the kernel's formula and §6.2 measures in the
histogram.

**An order-of-magnitude check on that claim, shown with its limits `[DB]`.** Predicting the excess
removed at each rung as (number of `base` timer events) × ΔPTO:

| RTT | `base` timer events | ΔPTO | Predicted removed | Measured removed | Ratio |
|---|---|---|---|---|---|
| 0 ms | 28 | 192 ms | 5,376 ms | 5,514 ms | 1.03 |
| 20 ms | 34 | 172 ms | 5,848 ms | 4,620 ms | 0.79 |
| 50 ms | 28 | 142 ms | 3,976 ms | 10,066 ms | 2.53 |
| 100 ms | 35 | 92 ms | 3,220 ms | 910 ms | 0.28 |
| 200 ms | 38 | 192 ms | 7,296 ms | 17,057 ms | 2.34 |

The prediction gets the right sign everywhere and the right order of magnitude everywhere, and it
gets 100 ms right as the smallest predicted saving in the grid. It is wrong by factors of 2 – 3 at
50 and 200 ms (where multi-timeout ladders compound, so removing one rung removes more than one
ΔPTO) and by a factor of 3.5 at 100 ms (the two outliers). **This is a consistency check, not a
model fit**, and it is reported with its residuals rather than as agreement.

---

## 8. What this does NOT show, and cannot show

### 8.1 Two of the five latency cells have confidence intervals that span zero

20 ms: [−5.51, 17.65]. 100 ms: [−13.72, 14.77] `[DB]`. **Neither cell is evidence of an effect on its
own**, and neither may be cited as one. The pooled headline and the 0 / 50 / 200 ms rungs carry the
result; the 20 ms rung's point estimate (−36.2 %) is consistent with the rest of the grid but is not
independently significant, and the 100 ms rung is explained in §7 by a mechanism that predicts it
should be near zero *before* the outliers are considered. Three of the twenty (RTT × loss) cells run
the wrong way (§5.4). At 720 trials per rung and a ~13 % event rate, a rung holds ~95 recovery
events, which is where the interval widths come from.

### 8.2 No per-cell percentile is evidence, and the p90s are the fragile ones

At 720 trials per rung and a ~13 % event rate, the p90 sits **exactly on the boundary of the
retransmitting tail**, where four or five trials changing moves it a whole recovery rung. The 50 ms
p90 (100.75 → 57.05) and 200 ms p90 (400.85 → 202.11) are the two most quotable numbers in §5.3 and
the two least robust. **Cite the p99, the mode positions of §6.2, and the conditional effect of
§6.5; do not cite a p90 as an effect size.** The same caution applies with more force to Appendix B,
where cells hold 90 trials and therefore ~12 events.

### 8.3 One machine, one kernel, one emulated network

One host (`13th Gen Intel Core i9-13900F`, 32 logical cores), one kernel
(`6.18.33.2-microsoft-standard-WSL2` under WSL2), `initcwnd 10`, `ac_power unknown`, netem over a
veth pair in two network namespaces. The loss is `loss random` with **no correlation, no reordering,
no rate limit and `limit 1000`**, so no drop in this dataset is a congestion drop and no loss event
is bursty. Real links have correlated loss, bufferbloat, reordering, middleboxes, and cross-traffic,
all of which interact with an aggressive retransmission timer in ways this grid cannot see. The
0.5 %-loss rung's arm imbalance (§1.6) is a reminder that even the emulation is not perfectly
balanced. **Nothing here is a cross-machine, cross-kernel or real-network claim.**

### 8.4 Hybrid key exchange only, one MTU, one chain depth, leaf-only

`kex_group = hybrid` (X25519MLKEM768) on all 10,000 rows; MTU 1500 on all; `chain_depth = 1` on all.
The ClientHello is **1,404 B — one segment at MTU 1500** — so this grid sits entirely on the *flat*
side of the cliff run's packet boundary, and **nothing here speaks to the two-segment ClientHello
effect `RESULTS-CLIFF.md` measures**. There is no classical control arm, so this run cannot separate
"the floor helps post-quantum handshakes" from "the floor helps handshakes"; §5.2 shows it helps both
certificate profiles, which is the closest this dataset comes, and the honest reading is that the
intervention is **not post-quantum-specific** — it helps whatever loses packets, and post-quantum
flights lose more.

### 8.5 8 ms is this kernel's floor, not a tuned optimum — the optimum is unmeasured

`rto_min_us: 8000` was chosen because it is the **lowest value this kernel can express**
(`CONFIG_HZ = 250`, 4 ms per jiffy; ≤ 4,000 µs is `EINVAL` and 4,001 – 8,000 µs all read back as
8,000) `[BRIEF]`, and because `docs/RESEARCH-DIRECTION.md` names it as the static baseline to beat
`[BRIEF]`. **This run measures one point on a one-dimensional axis it never swept.** It does not show
that 8 ms is optimal, that lower would be better, that a value between 8 and 200 ms would capture
most of the benefit at less risk, or that the benefit is monotone in the floor. §6.1 in fact suggests
the axis is *not* simple: because the floor enters the RTO through a `max` and the probe timeout
additively, an intermediate floor would switch off the RTO channel at a lower RTT than 100 ms while
leaving the probe channel intact. **A floor sweep is the single most valuable follow-up and it has
not been run.**

### 8.6 No claim about application traffic

The floor is **restored to the kernel default before the socket closes** `[BRIEF]`, so every byte
this experiment sends after the handshake completes runs with the default timer — and in fact this
grid sends essentially none, because the trial ends at handshake completion. **This dataset contains
no evidence whatsoever about what an 8 ms floor does to bulk transfer, to congestion control, to a
long-lived HTTP/2 connection, or to a network carrying many such connections.** The safety argument
for the scoping (a handshake flight is the entire transfer; there is no queue behind it; a spurious
retransmission costs one packet while a missed recovery costs 200 – 600 ms) is an *argument*, stated
in `STRIPE-YOUNG-SCIENTIST.md` §4.1; §2 tests it only for the handshake window, only on a clean link,
and only in this grid. **Anyone extending this to application data is making a new claim that this
dataset does not support.**

### 8.7 The tail-loss-probe mechanism is inferred, not captured

§6.1's `PTO = min(2 × RTT + rto_min, RTO)` is the kernel's documented algorithm; §6.2 confirms it by
showing that the measured excess modes land on its predicted values, in both arms, at all five
round-trip times. **That is strong but it is not a packet-level demonstration.** No pcap was opened
for this analysis — `capture_packets: false`, so there are no per-packet rows, and settling
"was this specific recovery a tail loss probe or an RTO?" per trial requires reading the 10,000
capture files (which do exist, §9.2). Until that is done, §6.1's second row and everything in §6.3
and §7 that rests on it is an **inference from mode positions plus the kernel source**, and §3.5's
failed criterion is explained **post hoc**. Treat it accordingly.

### 8.8 Specific things this dataset cannot be used to claim

- **That post-quantum TLS is now as cheap as classical under loss.** §5.2: `mldsa44` still pays
  19.94 ms of mean excess after the intervention against `ecdsa_p256`'s 14.04, and §3.4: its
  retransmission rate is still 4.56 pp higher.
- **That the intervention helps the median user.** It does not move any median handshake time
  (§5.3). It moves p99s.
- **That it helps time-to-first-byte.** §6.6: the 1 s initial SYN timeout is untouched, and on this
  grid the connect phase costs more total time than the handshakes do.
- **That `tcpi_total_rto` shows the mechanism.** §3.3: it is a SYN-phase counter here.
- **Anything about the ClientHello packet boundary** — §8.4, one segment throughout.
- **Anything about 0-RTT, session resumption, TCP Fast Open, a piggybacked request, chains deeper
  than 1, or bandwidth-limited links.** None is in this grid.

---

## 9. Threats to validity, and two provenance defects

### 9.1 `runs.git_commit` does not identify the code that ran `[DB]` + `[BRIEF]`

Stated in §1.1 and repeated here because it is the more serious of the two. The database records
`7f2e4e2…-dirty`, a commit that **does not contain `rto.rs`** — i.e. resolving the recorded hash
produces a tree in which the intervention does not exist. The code that ran is what `de57e00` now
contains `[BRIEF]`. The fix for future runs is to refuse to start a sweep from a dirty tree, or to
stamp a content hash of the working tree rather than the last commit.

### 9.2 The pcap directory is shared between three datasets `[DB]`

`trials.pcap_path` points at `/home/heliosfr/pqbench/runs/1/pcaps/trial-000000.pcap` …
`trial-009999.pcap`. That directory is derived from `run_id`, and **`run_id` restarts at 1 in every
database file**, so three runs have claimed those names — the defect `RESULTS-CLIFF.md` §5.1
documents in full.

**For this dataset the news is good, and it is checkable:** `runs/1/pcaps` currently holds **15,000
files, of which the 10,000 named `trial-000000` … `trial-009999` are dated 2026-09-21 (this run) and
the 5,000 named `trial-010000` … `trial-014999` are dated 2026-09-20 (`results.db`'s run)** `[DB]`.
This run was the last writer, so **all 10,000 of its captures survive intact** — unlike the cliff
run's, which this run overwrote. But the directory is a **mixture of two experiments**, so a naive
re-analysis that globs it would silently analyse 5,000 rows from the wrong grid; and **the next sweep
will destroy these captures**, which matters because §8.7 says the packet-level confirmation of the
tail-loss-probe mechanism has not been done yet. **Copy `runs/1/pcaps/trial-00[0-9]*.pcap` somewhere
safe before running anything else.**

### 9.3 Capture anomalies `[DB]`

`capture_issues` is non-empty on **472 of 10,000** captures: `FLIGHT_MISMATCH` on 470,
`ICMP_SEEN` on 8, `NO_CLOSE` on 1 (two captures carry two issues). `server_flight_aligned = 0` on
472 and 1 on 9,528. As in runs #1 and cliff, `FLIGHT_MISMATCH` fires when loss tears a flight and the
pcap's reconstructed boundary no longer matches the endpoint's report; it does not touch `TCP_INFO`,
which is what every rate and every timer read-back in this document uses. **No trial was excluded on
this basis.** The rate here (4.7 %) is higher than cliff's (1.8 %) because this grid has a 200 ms
rung and a 7-packet server flight, both of which give loss more to tear.

### 9.4 Conditions not recorded, and why they cannot produce this result

`ac_power = unknown`. No per-packet rows (`capture_packets: false`). No CPU frequency, thermal or
load record over the two hours. **The interleaving of §1.5 is the defence**: a thermal excursion, a
background process, or a P-state change affects whichever arm is executing at that moment, and the
arms alternate ~102 times inside every 200-execution cell. For machine drift to produce §4's result
it would have to correlate with the arm label at sub-second granularity across 100 cells and two
hours. The per-arm wall-clock medians (541.47 vs 539.63 ms) and the balanced netem drop counts
(§1.6) are the direct checks, and both are flat.

### 9.5 The one thing that would most change these numbers

Not a threat so much as a caution: **the excess estimator is a mean of a bimodal distribution**, and
§7.3 shows two trials moving a rung's headline from 4.1 % to 21.9 %. The headline is pooled over
7,200 trials so it is far more stable than any rung — bootstrap, Welch, clipped and unclipped
estimators, per-arm and per-certificate baselines all agree on 10.6 ms — but every **per-cell** and
several **per-rung** figures in this document are one or two trials away from moving materially.
That is why §5.3's percentiles, §6.2's modes and §6.5's conditional medians are offered alongside
the means: they say the same thing without the leverage.

---

## 10. Reproduction, and where the brief and the database disagree

### 10.1 Commands

```bash
# Re-run the sweep (needs root for the namespaces; ~2 h 01 m on this machine).
# NOTE: this will OVERWRITE runs/1/pcaps/trial-000000..009999 -- see 9.2. Copy them first.
cd /home/heliosfr/pqbench
make sweep CONFIG=sweep-arms.yaml DB=results-arms.db
# or directly:
.venv/bin/python -m pqbench sweep --config sweep-arms.yaml --db results-arms.db

# Cost estimate without running anything (the duration model is arm-agnostic and
# assumes the 200 ms floor for BOTH arms, so its estimate is an UPPER bound):
make sweep-dry-run CONFIG=sweep-arms.yaml DB=results-arms.db

# Figures and the dashboard:
.venv/bin/python -m pqbench analyse --run-id 1 --db results-arms.db --out figures/arms/ --arms
make watch DB=results-arms.db PORT=8765
```

### 10.2 Telling this dataset from the other two

| Marker | run #1 (`results.db`) | cliff (`cliff.db`) | **this run (`results-arms.db`)** |
|---|---|---|---|
| `recovery_arm` distinct values | 1 (`base`, pre-schema-v3) | 1 (`base`) | **2 (`base`, `rto_low`)** |
| `client_rto_min_us` | NULL | 200,000 on all | **200,000 and 8,000, 4,500 measured each** |
| `mtu` distinct values | 1 (1500) | 5 | 1 (1500) |
| `kex_group` distinct values | 3 | 3 | **1 (`hybrid`)** |
| `cert_profile` distinct values | 2 | 1 | 2 |
| `latency_ms` distinct values | 5 (0 – 200) | 2 (20, 100) | 5 (0 – 200) |
| Measured trials per cell | 90 | 25 | **90** |
| `runs.notes` contains `segmentation_guard=…` | no | yes | **yes** |
| Failed trials | 0 (of 15,000) | 1 warm-up (of 4,500) | **0 (of 10,000)** |

### 10.3 Seeds and determinism

`plan_seed = 290979797` fixes the shuffled execution order of blocks, of repetitions within a cell,
and of the arm interleaving. It does **not** fix netem's loss draw (netem seeds itself per qdisc —
`options.seed` in `netem_json` records what it used, e.g. 9432659458609406809 for one block), so a
re-run reproduces the *design* exactly and the *loss realisation* not at all. Every bootstrap in this
document uses `numpy.random.default_rng(7)` and 4,000 resamples and is therefore reproducible to the
digit; see the estimator note for why that still does not make the interval unique.

### 10.4 The nine places the brief and the database disagree `[BRIEF≠DB]`

1. **"5,000 successful trials per arm."** That is 5,000 *executions* per arm. **Measured trials are
   4,500 per arm, 9,000 in total** (§1.3). `STRIPE-YOUNG-SCIENTIST.md` §4.3's "10,000 trials" is
   likewise the execution count, and its §4.5 "~11,000 executions (10,000 measured + 1,000
   warm-ups)" is wrong — the grid is 10,000 executions in total.
2. **The headline CI, [5.38, 16.04] vs [5.20, 16.00].** Monte-Carlo noise in the resampling scheme;
   the analytic Welch interval agrees with the database value to three decimals, and every seed and
   resample count tried spans both. Quote **[5.2, 16.0] ms** (§4). The per-rung CIs differ in the same
   way and at the same scale; the zero-crossing pattern is identical in both.
3. **The point estimates 27.59 / 16.99 / 10.60 / 38.4 %.** These reproduce **exactly**, but only
   under the **clipped** estimator `max(0, handshake − clean_p50)`. Unclipped they are 27.567 /
   16.965. The document states the estimator; the brief did not.
4. **`sweep-arms.yaml`'s header: "it binds at EVERY RTT in the grid … the RTO drops from ~200 ms +
   RTT to ~8 ms + RTT."** **False.** The floor enters `rttvar` through `max(mdev, rto_min)` with
   `mdev = 2 × RTT` on the first sample, so it stops binding on the RTO at RTT ≥ 100 ms.
   `tcpi_rto_us` is identical in both arms at 100 ms (304,000 µs) and 200 ms (604,000 µs), on all 180
   clean trials of each cell (§1.4, §6.1). This is the pre-registration's central modelling error.
5. **`STRIPE-YOUNG-SCIENTIST.md` §4.2: "`tcpi_rto` is 8,000–12,000 µs from the first sample
   onwards."** True **at 0 ms RTT only**; at 20 / 50 / 100 / 200 ms the `rto_low` effective RTO is
   64,000 / 152,000 / 304,000 / 604,000 µs (§1.4, §1.8).
6. **The proposed explanation of the 100 ms cell ("recovery is already happening by fast retransmit,
   so there is no timer for a lower floor to improve").** **Refuted** (§7.1): the timer-driven share
   at 100 ms is 52.2 %, the second highest in the grid, above both 20 ms (43.0 %) and 50 ms (40.0 %)
   where the intervention works well. The real explanation is §7.4.
7. **The proposed reading of the 200 ms cell ("converts a ~600 ms timeout into a ~208 ms one, so that
   timer recovery now completes in about the time a fast retransmit would").** It converts it to
   **~408 ms**, not ~208 ms (§6.3), and it does not convert timer recovery into fast retransmit — the
   count of each is unchanged; only the price of a timer event falls.
8. **`STRIPE-YOUNG-SCIENTIST.md` §4.4: "the mechanism counters move for the stated reason
   (`tcpi_total_rto`, `tcpi_total_rto_time`)."** **Fails as written** — `tcpi_total_rto` is a
   SYN-phase counter in this dataset (97 – 99 % of its recorded time is connect-phase) and its
   incidence moves the *wrong way* between arms, for a reason unrelated to the intervention (§3.3,
   §6.4).
9. **The filename.** Four forward references in three documents name `docs/RESULTS-ARMS.md`; this
   file is `docs/RESULTS-ARMS.md`, so they resolve — checked in the 2026-09-21 documentation pass
   (intro note).

---

## 11. Bottom line

**What this dataset establishes, at the level of "a sceptic can re-derive it":**

1. **The safety question is settled.** An 8 ms retransmission floor installed before the SYN on both
   peers produces **zero** spurious retransmissions, **zero** retransmissions of any kind, **zero**
   timeouts and **zero** duplicate-ACKed bytes across **900 measured clean-link handshakes per arm**
   at five round-trip times. The pre-registered kill switch passed, in both arms, on every counter.
   `[DB]`
2. **The intervention removes 38.4 % of all loss-recovery cost on this grid** — mean excess per
   handshake 27.59 → 16.99 ms, a reduction of **10.60 ms, 95 % CI [5.2, 16.0] ms**, or **38.2 s of
   99.3 s** across 3,600 lossy handshakes per arm. `[DB]`
3. **It acts only on the tail, and only on handshakes that lost a packet.** Medians are unchanged
   everywhere; p99s fall at every rung (207.8 → 17.0 ms at 0 ms RTT, 1029.8 → 816.2 ms at 200 ms);
   handshakes that did not retransmit have identical excess in the two arms (0.0722 vs 0.0710 ms);
   handshakes that did fall from 204.32 to 125.37 ms mean and from 100.58 to 50.11 ms median.
   **`P(excess > 150 ms)` falls from 6.22 % to 3.64 %, z = −5.06.** `[DB]`
4. **It is not buying that with extra loss.** Retransmission rates are **13.47 % vs 13.50 %,
   z = +0.03** pooled, with no rung reaching |z| = 1.2, and the realised netem drop rates match the
   configured loss in both arms at every rung above 0.5 %. The intervention changes recovery speed,
   not loss incidence — which is exactly the pre-registered validity condition. `[DB]`
5. **The mechanism is located precisely, and it is two timers, not one.** `rto_min` enters the
   retransmission timeout through a **maximum** (`RTO = RTT + max(2 × RTT, rto_min)`), so it stops
   binding at RTT ≥ 100 ms — verified to the microsecond with zero variance — and it enters the tail
   loss probe **additively** (`PTO = min(2 × RTT + rto_min, RTO)`), so it binds everywhere. Every
   timer cluster in the measured excess, in both arms at all five round-trip times, **begins** at a
   value this pair of formulae predicts, and the whole ladder shifts down by exactly ΔPTO between the
   arms. `[DB]` for the RTO half and for the cluster positions; **inference** for the probe half
   (§8.7).
6. **The 100 ms cell is not an anomaly once the mechanism is known — it is the crossover point.**
   ΔRTO = 0 there by arithmetic, ΔPTO is the grid's minimum at 92 ms, and two SYN-loss trials in deep
   backoff absorb a quarter of the treatment arm's excess at that rung. Symmetric trimming of two
   trials from each arm moves it from −4.1 % to −21.9 %. `[DB]`
7. **The implementation detail is the part that transfers** (and the only part of this run offered as
   more than a demonstration — it is a fact about Linux, not an optimisation). Installing the floor on the
   listening socket before `accept` and on a socket created before `connect` is not an optimisation of
   the naive version — it is the difference between an intervention and a no-op, because Linux floors
   the RTT *variance* and the first variance sample is the SYN exchange. A naive implementation
   measures "no effect" and looks well supported doing it. `[BRIEF]` for the decay measurement,
   `[DB]` for the 204 → 12 ms confirmation.

**What it does not establish:** that the effect is real at 20 or 100 ms individually (both CIs span
zero, §8.1); that 8 ms is the right floor (the axis was never swept, §8.5); anything about
application traffic after the handshake (§8.6), about time-to-first-byte (§6.6: the 1 s SYN timeout
is untouched), about the two-segment ClientHello (§8.4), or about any machine, kernel or network
other than this one (§8.3). And two of six pre-registered criteria went against the pre-registration
(§3.6) — the mechanism counter is the wrong instrument, and the "no difference at high RTT"
prediction is violated at 200 ms because the pre-registration's model of the floor was incomplete.
**Both errors are the pre-registration's, and both are recorded here rather than quietly dropped.**

**Where it sits in the project — the same sentence as the opening box.** This run is a **worked
example**: it demonstrates that the harness can referee an intervention, and it is **not** the project's
contribution. The baseline is what the project claims (`RESULTS-CLIFF.md`, `RESULTS-RUN-1.md`), and **the optimisation the
competition asks for is still to be designed by the author** (`STRIPE-YOUNG-SCIENTIST.md` §7.1,
`ADDING-AN-OPTIMISATION.md`). With that said: `RESULTS-RUN-1.md` established that post-quantum certificates raise
the retransmission rate; `RESULTS-CLIFF.md` established why (a first flight cannot fast-retransmit)
and priced it (a 224 – 304 ms timer paid by ~4 % of handshakes on a 1 %-loss link). This run tests
the obvious consequence — lower the timer for the handshake only — and finds that **it works, it is
safe on a clean link, it removes over a third of the cost, and it stops working above 100 ms RTT for
a reason that is arithmetic rather than accident.** The next two experiments it argues for are a
**floor sweep** between 8 and 200 ms (§8.5) and a **packet-level confirmation** of the probe-timeout
channel before this run's captures are overwritten (§8.7, §9.2).

---

## Appendix A — queries, so a sceptic can re-derive every number

All reads were
`sqlite3.connect('file:/home/heliosfr/pqbench/results-arms.db?mode=ro', uri=True)` under
`/home/heliosfr/pqbench/.venv/bin/python`. The common filter and derived predicates, written once:

```sql
-- B      := FROM trials WHERE run_id = 1 AND is_warmup = 0 AND success = 1   (9,000 rows)
-- LOSSY  := B AND loss_pct > 0                                               (3,600 per arm)
-- CLEAN  := B AND loss_pct = 0                                               (900 per arm)
-- RT     := (client_tcpi_total_retrans + server_tcpi_total_retrans)
-- RTO    := (client_tcpi_total_rto     + server_tcpi_total_rto)
-- RTOT   := (client_tcpi_total_rto_time_ms + server_tcpi_total_rto_time_ms)
-- DSACK  := (client_tcpi_dsack_dups   + server_tcpi_dsack_dups)
-- HS     := handshake_ns / 1e6                                               (ms)
-- CONNECT_OK := tcp_connect_ns < (latency_ms + 20) * 1000000   -- no SYN-phase timeout
-- clean_p50[lat] = median(HS) over CLEAN at that latency, POOLED over arms and certificates
--                = 0.5691, 20.6857, 50.7551, 100.7507, 200.7488  ms
-- excess     := max(0, HS - clean_p50[latency_ms])
```

**A1 — identity, grid, counts and the negative checks (§1.1 – §1.3).**
```sql
SELECT * FROM runs;                                                       -- 1 row; sweep_config_json is the grid
SELECT COUNT(*), SUM(is_warmup), SUM(success=0) FROM trials WHERE run_id=1;         -- 10000, 1000, 0
SELECT recovery_arm, is_warmup, COUNT(*) FROM trials GROUP BY 1,2;        -- 4500/500 per arm
SELECT COUNT(DISTINCT profile_id) FROM trials;                            -- 25
SELECT COUNT(*), SUM(ok) FROM profile_verifications;                      -- 25, 25
SELECT n, COUNT(*) FROM (SELECT COUNT(*) n FROM trials WHERE is_warmup=0 AND success=1
  GROUP BY profile_id, kex_group, cert_profile, chain_depth, recovery_arm) GROUP BY 1;  -- (90, 100)
SELECT capture_ok, COUNT(*) FROM trials GROUP BY 1;                       -- (1, 10000)
SELECT SUM(tcpdump_dropped_by_kernel), MAX(tcpdump_dropped_by_kernel),
       SUM(foreign_frames) FROM trials;                                   -- 0, 0, 0
SELECT tls_version, cipher_suite, handshake_kind, COUNT(*) FROM trials GROUP BY 1,2,3;  -- one row, 10000
SELECT SUM(hello_retry_request) FROM trials;                              -- 0
SELECT kex_group, kex_group_name, kex_codepoint, selected_group, COUNT(*)
  FROM trials GROUP BY 1,2,3,4;                                           -- hybrid/X25519MLKEM768/4588/4588, 10000
SELECT cert_profile, chain_depth, cert_chain_len, peer_cert_chain_bytes, COUNT(*)
  /*B*/ GROUP BY 1,2,3,4;                        -- (ecdsa_p256,1,1,462,4500) (mldsa44,1,1,4059,4500)
SELECT mtu, bandwidth_mbit, jitter_ms, COUNT(*) FROM trials GROUP BY 1,2,3;         -- (1500, NULL, 0.0, 10000)
SELECT cert_profile, client_hello_bytes, server_flight_bytes, data_packet_count_s2c,
       COUNT(*) /*CLEAN*/ GROUP BY 1,2,3,4;      -- 1404 both; 1843/1844 x3 pkts; 7789 x7 pkts
```

**A2 — arm integrity (§1.4). This is the check the experiment stands or falls on.**
```sql
SELECT recovery_arm, client_rto_min_us, server_rto_min_us, COUNT(*) FROM trials GROUP BY 1,2,3;
  -- (base, 200000, 200000, 5000) and (rto_low, 8000, 8000, 5000) -- EXACTLY two rows
SELECT recovery_arm, recovery_error, recovery_late_set, COUNT(*) FROM trials GROUP BY 1,2,3;
  -- (base, NULL, 0, 5000) and (rto_low, NULL, 0, 5000)
-- the effective timer, and the fact that it is a constant within a cell:
SELECT latency_ms, recovery_arm, client_tcpi_rto_us, server_tcpi_rto_us, COUNT(*)
  /*CLEAN*/ GROUP BY 1,2,3,4;
  -- 10 rows of 180: 204000/224000/252000/304000/604000 (base), 12000/64000/152000/304000/604000 (rto_low)
```

**A3 — the kill switch (§2). Run this before anything else.**
```sql
SELECT recovery_arm, COUNT(*), SUM(RT), SUM(RTO), SUM(DSACK), SUM(RTOT),
       SUM(retransmit_count), SUM(netem_drops_c2s+netem_drops_s2c),
       SUM(dup_ack_count), SUM(out_of_order_count)
  /*CLEAN*/ GROUP BY 1;                         -- (base,900,0,0,0,0,0,0,0,0) (rto_low,900,0,0,0,0,0,0,0,0)
SELECT latency_ms, recovery_arm, COUNT(*), SUM(RT>0), SUM(RTO>0), SUM(DSACK>0)
  /*CLEAN*/ GROUP BY 1,2;                       -- 10 rows, all (180,0,0,0)
SELECT loss_pct, recovery_arm, SUM(DSACK), SUM(DSACK>0) /*B*/ GROUP BY 1,2;
  -- lossy: base 1 event at 0.5%, 2 at 5%; rto_low 4 at 5%; zero everywhere else
```

**A4 — the emulation and the loss the arms received (§1.6).**
```sql
SELECT configured_rtt_ms, COUNT(*), SUM(ok), MIN(rtt_median_ms), MAX(rtt_median_ms),
       MIN(rtt_min_ms), MAX(rtt_mdev_ms), MIN(rtt_quantum_ms), MIN(ping_received)
  FROM profile_verifications GROUP BY 1 ORDER BY 1;
SELECT ROUND(expected_e2e_loss_pct,3), COUNT(*), SUM(loss_probe_sent), SUM(loss_probe_received)
  FROM profile_verifications GROUP BY 1 ORDER BY 1;
SELECT loss_pct, recovery_arm,
       SUM(netem_drops_c2s+netem_drops_s2c), SUM(netem_pkts_c2s+netem_pkts_s2c)
  /*LOSSY*/ GROUP BY 1,2;                       -- the per-arm realised drop rate; 0.5% is the imbalanced rung
-- the segmentation guard, read per block out of netem_json (JSON):
--   json.loads(netem_json)['segmentation'] -> one key over all 25 blocks:
--   ('one_segment_per_skb/v1', True, True, 1, '1', '1', 1, 1)
```

**A5 — execution order and interleaving (§1.5).**
```sql
SELECT profile_id, latency_ms, loss_pct, MIN(started_at), MAX(started_at), COUNT(*)
  FROM trials GROUP BY 1 ORDER BY 4;            -- 25 rows; Appendix C. span = MAX-MIN.
SELECT recovery_arm FROM trials
  WHERE profile_id = ? AND cert_profile = ? ORDER BY started_at;   -- per cell; count label changes
-- alternation blocks = 1 + #{i : seq[i] != seq[i-1]}; mean 102.6 over the 50 cells, min 87
SELECT recovery_arm, COUNT(*), SUM(wall_clock_ns)/1e9 /*B*/ GROUP BY 1;   -- 3111.2 s vs 3095.5 s
```

**A6 — the headline and every breakdown (§4, §5). Computed in Python from this one read:**
```python
import sqlite3, numpy as np
c = sqlite3.connect('file:/home/heliosfr/pqbench/results-arms.db?mode=ro', uri=True)
rows = c.execute("""SELECT latency_ms, loss_pct, cert_profile, recovery_arm,
    handshake_ns/1e6, tcp_connect_ns/1e6,
    client_tcpi_total_retrans + server_tcpi_total_retrans,
    client_tcpi_total_rto + server_tcpi_total_rto,
    client_tcpi_total_rto_time_ms + server_tcpi_total_rto_time_ms,
    client_tcpi_dsack_dups + server_tcpi_dsack_dups, client_tcpi_rto_us, dup_ack_count
  FROM trials WHERE run_id=1 AND is_warmup=0 AND success=1""").fetchall()
# clean_p50[lat] = median(hs) over loss_pct==0 at that latency, pooled over arms and certs
# excess        = max(0.0, hs - clean_p50[lat])
# headline      = mean(excess | arm) over loss_pct>0        -> 27.589 vs 16.987, diff 10.602 (38.43%)
# CI            = two-sample percentile bootstrap of the difference in means:
def boot(b, l, n=4000, seed=7):
    rng = np.random.default_rng(seed); b = np.asarray(b); l = np.asarray(l)
    d = [b[rng.integers(0,len(b),len(b))].mean() - l[rng.integers(0,len(l),len(l))].mean()
         for _ in range(n)]
    return np.percentile(d, 2.5), np.percentile(d, 97.5)          # -> (5.225, 15.817)
```
Group the same `excess` array by `latency_ms` for §5.1, by `cert_profile` for §5.2, by `loss_pct`
for §5.4, by `(latency_ms, loss_pct, cert_profile)` for Appendix B. §5.3's percentiles are
`numpy.percentile` over `handshake_ns/1e6` on the lossy rows of each (latency × arm).

**A7 — rates, thresholds and the validity checks (§3.2, §3.4).**
```sql
SELECT latency_ms, recovery_arm, COUNT(*), SUM(RT>0) /*LOSSY*/ GROUP BY 1,2;   -- §3.4's rate table
SELECT recovery_arm, COUNT(*), SUM(RT>0) /*LOSSY*/ GROUP BY 1;                 -- 485/3600 vs 486/3600
SELECT recovery_arm, cert_profile, COUNT(*), SUM(RT>0) /*LOSSY*/ GROUP BY 1,2; -- the certificate gap in both arms
-- z_pooled   = (p2-p1) / sqrt(pbar(1-pbar)(1/n1+1/n2));  z_unpooled uses sqrt(p1q1/n1 + p2q2/n2)
-- P(excess>T): count excess > T per arm in Python from A6's array; T = 50, 150, 500
```

**A8 — the mechanism (§6, §7).**
```sql
-- the effective timer per cell:                A2's last query (zero variance within a cell)
-- excess modes: histogram A6's excess in 4 ms bins (one jiffy at CONFIG_HZ=250), lossy, excess>5
-- predicted timers, computed not queried:
--   RTO = RTT + max(2*RTT, rto_min);   PTO = min(2*RTT + rto_min, RTO)
--   rto_min = 200000 us (base) / 8000 us (rto_low)
-- recovery classification: FAST := excess < 0.75*PTO_arm, TIMER := excess >= 0.75*PTO_arm,
--   restricted to CONNECT_OK and excess > 5 ms.  Cross-check with dup_ack_count > 0.
SELECT recovery_arm, RTO, COUNT(*) /*LOSSY*/ GROUP BY 1,2;               -- §6.4's event distribution
SELECT recovery_arm, SUM(RTO>0), SUM(RTO), SUM(RTOT) /*LOSSY*/ GROUP BY 1;
SELECT recovery_arm, tcp_connect_ns >= (latency_ms+20)*1000000 AS syn_loss,
       COUNT(*), SUM(RTO>0), SUM(RT>0), SUM(RTO), SUM(RTOT)
  /*LOSSY*/ GROUP BY 1,2;                                                -- §3.3, §6.4, §6.6
SELECT recovery_arm, COUNT(*), SUM(RT>0) /*LOSSY AND RT>0*/ GROUP BY 1;  -- §6.5 conditional effect
SELECT trial_id, loss_pct, cert_profile, handshake_ns/1e6, tcp_connect_ns/1e6,
       RT, RTO, RTOT, client_tcpi_rto_us
  /*LOSSY*/ AND latency_ms=100 AND recovery_arm='rto_low' ORDER BY handshake_ns DESC LIMIT 4;
  -- trials 8985 and 9104: connect 1103 ms, excess 2759/2646 ms, tcpi_rto_us 3.2 s  (§7.3)
```

**A9 — the capture provenance check (§9.2).** Not SQL:
```bash
ls -l /home/heliosfr/pqbench/runs/1/pcaps | wc -l              # 15000
# 10,000 files trial-000000..009999 dated 2026-09-21 (this run);
#  5,000 files trial-010000..014999 dated 2026-09-20 (results.db's run)
sqlite3 'file:results-arms.db?mode=ro' \
  'SELECT MIN(pcap_path), MAX(pcap_path), COUNT(DISTINCT pcap_path) FROM trials;'
```

---

## Appendix B — every lossy cell, both arms `[DB]`

90 measured trials per arm per row. **No row here is evidence on its own** (§8.2): at ~13 % event
rate a cell holds about 12 recovery events, so one trial moves a mean by tens of milliseconds.
"mean ex" is mean clipped excess in ms; p90/p99 are handshake time in ms.

| RTT | loss | cert | n/arm | base RT>0 | low RT>0 | base mean ex | low mean ex | base p90 | low p90 | base p99 | low p99 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 0 | 0.5 | ecdsa_p256 | 90 | 4 | 2 | 4.58 | 0.20 | 0.65 | 0.64 | 205.20 | 2.71 |
| 0 | 0.5 | mldsa44 | 90 | 7 | 4 | 2.31 | 0.04 | 0.70 | 0.68 | 23.29 | 0.96 |
| 0 | 1 | ecdsa_p256 | 90 | 6 | 3 | 4.59 | 0.15 | 0.66 | 0.62 | 205.69 | 2.06 |
| 0 | 1 | mldsa44 | 90 | 6 | 9 | 2.31 | 0.33 | 0.68 | 0.71 | 23.30 | 13.34 |
| 0 | 2 | ecdsa_p256 | 90 | 5 | 10 | 0.04 | 0.96 | 0.68 | 0.78 | 0.78 | 17.35 |
| 0 | 2 | mldsa44 | 90 | 19 | 15 | 11.54 | 0.56 | 0.76 | 0.72 | 208.54 | 16.23 |
| 0 | 5 | ecdsa_p256 | 90 | 23 | 27 | 22.93 | 1.81 | 205.06 | 9.85 | 208.37 | 18.37 |
| 0 | 5 | mldsa44 | 90 | 36 | 32 | 18.59 | 1.57 | 8.56 | 1.00 | 208.78 | 18.79 |
| 20 | 0.5 | ecdsa_p256 | 90 | 0 | 1 | 0.07 | 0.28 | 20.91 | 20.91 | 21.06 | 23.27 |
| 20 | 0.5 | mldsa44 | 90 | 10 | 1 | 7.65 | 0.90 | 21.57 | 20.93 | 268.14 | 29.48 |
| 20 | 1 | ecdsa_p256 | 90 | 5 | 2 | 10.97 | 0.39 | 20.89 | 20.82 | 266.76 | 24.42 |
| 20 | 1 | mldsa44 | 90 | 8 | 7 | 7.19 | 2.11 | 21.14 | 21.07 | 245.53 | 53.40 |
| 20 | 2 | ecdsa_p256 | 90 | 10 | 10 | 9.97 | 3.38 | 41.58 | 20.94 | 247.87 | 96.79 |
| 20 | 2 | mldsa44 | 90 | 10 | 14 | 10.37 | 4.15 | 40.73 | 23.08 | 271.20 | 94.21 |
| 20 | 5 | ecdsa_p256 | 90 | 23 | 25 | 29.69 | 13.04 | 70.92 | 73.85 | 316.41 | 135.97 |
| 20 | 5 | mldsa44 | 90 | 37 | 40 | 65.88 | 66.23 | 245.41 | 93.58 | 558.48 | 2226.62 |
| 50 | 0.5 | ecdsa_p256 | 90 | 1 | 3 | 0.08 | 2.69 | 50.95 | 51.07 | 51.32 | 130.19 |
| 50 | 0.5 | mldsa44 | 90 | 3 | 3 | 1.98 | 0.66 | 51.03 | 50.99 | 123.82 | 57.55 |
| 50 | 1 | ecdsa_p256 | 90 | 2 | 7 | 3.51 | 3.42 | 51.01 | 51.06 | 123.79 | 125.07 |
| 50 | 1 | mldsa44 | 90 | 5 | 4 | 3.48 | 4.48 | 51.21 | 51.05 | 119.80 | 170.25 |
| 50 | 2 | ecdsa_p256 | 90 | 5 | 15 | 10.97 | 7.19 | 50.96 | 50.98 | 363.10 | 170.26 |
| 50 | 2 | mldsa44 | 90 | 12 | 14 | 15.39 | 15.69 | 100.99 | 103.15 | 379.53 | 242.20 |
| 50 | 5 | ecdsa_p256 | 90 | 20 | 15 | 101.94 | 15.60 | 360.20 | 56.24 | 2563.97 | 266.59 |
| 50 | 5 | mldsa44 | 90 | 37 | 39 | 62.88 | 38.66 | 321.53 | 164.08 | 472.57 | 344.16 |
| 100 | 0.5 | ecdsa_p256 | 90 | 4 | 3 | 9.50 | 1.50 | 100.91 | 100.96 | 443.08 | 115.39 |
| 100 | 0.5 | mldsa44 | 90 | 7 | 2 | 11.20 | 2.32 | 101.07 | 101.02 | 414.97 | 200.88 |
| 100 | 1 | ecdsa_p256 | 90 | 5 | 6 | 9.99 | 14.28 | 101.06 | 100.90 | 416.70 | 414.10 |
| 100 | 1 | mldsa44 | 90 | 6 | 2 | 13.22 | 1.17 | 101.12 | 100.93 | 422.85 | 112.49 |
| 100 | 2 | ecdsa_p256 | 90 | 8 | 9 | 22.95 | 16.66 | 100.99 | 100.95 | 526.15 | 414.81 |
| 100 | 2 | mldsa44 | 90 | 12 | 20 | 30.76 | 35.92 | 203.95 | 230.84 | 530.99 | 418.24 |
| 100 | 5 | ecdsa_p256 | 90 | 23 | 26 | 71.54 | 72.50 | 511.02 | 313.78 | 545.18 | 684.65 |
| 100 | 5 | mldsa44 | 90 | 30 | 34 | 78.45 | 93.15 | 304.92 | 323.44 | 900.14 | 1037.46 |
| 200 | 0.5 | ecdsa_p256 | 90 | 2 | 0 | 15.90 | 0.05 | 200.92 | 200.86 | 839.97 | 201.08 |
| 200 | 0.5 | mldsa44 | 90 | 2 | 3 | 2.29 | 6.88 | 200.99 | 201.02 | 223.21 | 424.13 |
| 200 | 1 | ecdsa_p256 | 90 | 5 | 6 | 33.78 | 11.45 | 200.92 | 200.89 | 1008.26 | 457.71 |
| 200 | 1 | mldsa44 | 90 | 9 | 7 | 48.10 | 23.77 | 201.19 | 201.06 | 1054.89 | 623.71 |
| 200 | 2 | ecdsa_p256 | 90 | 11 | 12 | 46.89 | 40.36 | 201.32 | 227.43 | 1069.27 | 834.19 |
| 200 | 2 | mldsa44 | 90 | 15 | 11 | 67.56 | 29.98 | 457.30 | 400.89 | 1018.81 | 600.86 |
| 200 | 5 | ecdsa_p256 | 90 | 21 | 20 | 95.82 | 74.86 | 811.39 | 617.84 | 1030.34 | 829.36 |
| 200 | 5 | mldsa44 | 90 | 31 | 23 | 136.71 | 70.16 | 817.91 | 413.83 | 1110.03 | 808.86 |

---

## Appendix C — `profile_id` → (RTT, loss), in execution order `[DB]`

Shuffled by `plan_seed = 290979797`. Each block holds 400 executions (2 certificates × 2 arms × 100
repetitions), with the two arms interleaved throughout (§1.5). "Span" is
`MAX(started_at) − MIN(started_at)` within the block, in seconds.

| # | `profile_id` | RTT (ms) | loss (%) | Started (UTC) | Span (s) |
|---|---|---|---|---|---|
| 1 | `13b5ad9fc139` | 20 | 2.0 | 16:46:52 | 187.7 |
| 2 | `72e5d17825d9` | 100 | 2.0 | 16:50:13 | 323.5 |
| 3 | `a2573355932d` | 20 | 1.0 | 16:55:50 | 176.8 |
| 4 | `82a34483214b` | 200 | 1.0 | 16:59:00 | 476.1 |
| 5 | `3dc02c57670d` | 100 | 1.0 | 17:07:10 | 307.5 |
| 6 | `0e5f77525ef2` | 20 | 5.0 | 17:12:32 | 233.5 |
| 7 | `3b51ab7fd95b` | 0 | 2.0 | 17:16:33 | 156.8 |
| 8 | `fb4bdbe2de74` | 200 | 0.0 | 17:19:13 | 459.3 |
| 9 | `b288c633f9fb` | 200 | 0.5 | 17:27:06 | 463.3 |
| 10 | `1c946884b3ab` | 50 | 2.0 | 17:35:03 | 241.0 |
| 11 | `486f0b0fa04c` | 50 | 5.0 | 17:39:18 | 284.1 |
| 12 | `7af37ddc4dcf` | 100 | 0.5 | 17:44:15 | 305.1 |
| 13 | `5798842aa341` | 100 | 0.0 | 17:49:23 | 296.5 |
| 14 | `4291177d1a5a` | 50 | 0.0 | 17:54:22 | 217.9 |
| 15 | `85d9e9bdc5b6` | 0 | 1.0 | 17:58:08 | 145.0 |
| 16 | `dc2c2985f637` | 0 | 0.0 | 18:00:35 | 139.3 |
| 17 | `e943a0818a5a` | 200 | 5.0 | 18:03:09 | 565.5 |
| 18 | `9e65a191c076` | 50 | 1.0 | 18:12:48 | 229.2 |
| 19 | `57319c97b66d` | 50 | 0.5 | 18:16:50 | 226.9 |
| 20 | `7e24c9b2a378` | 200 | 2.0 | 18:20:51 | 495.2 |
| 21 | `23b8ac4d4a74` | 0 | 0.5 | 18:29:14 | 144.0 |
| 22 | `920dbee8308f` | 0 | 5.0 | 18:31:47 | 190.3 |
| 23 | `213516de3216` | 100 | 5.0 | 18:35:11 | 399.8 |
| 24 | `f963ddc7967c` | 20 | 0.0 | 18:41:54 | 169.6 |
| 25 | `3e3d61b165ac` | 20 | 0.5 | 18:44:56 | 175.6 |

The RTT and loss axes are scattered through the two hours: the 0 %-loss blocks (the kill-switch
cells) ran 8th, 13th, 14th, 16th and 24th, spread from 17:19 to 18:44, so §2's result is not a
property of one quiet stretch of the run.
