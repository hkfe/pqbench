# RESEARCH-ALIGNMENT-KEM.md — does the ML-KEM run agree with the literature, and where could it be biased?

**What this is:** the literature check done before launching `configs/sweeps/sweep-kem.yaml` (X25519 vs pure ML-KEM-768,
ECDSA held fixed, link MTU 1500→1280, 10,000 trials, Lima VM on an Apple M4). Written 2026-09-22 from three
parallel literature/code surveys. Every external claim carries a URL and a tag: **M** = the source measured
it, **A** = the source asserted it (spec, code, blog claim), **D** = derived here from cited code.
Caveat: some sources were read through a paraphrasing fetch tool; the quotes marked "verified" below were
checked verbatim, paywalled papers were not read in full.

**Bottom line.**
1. The project's framing — *ML-KEM-768 is a size problem, not a compute problem, and the size only bites at a
   segment boundary* — **aligns** with the literature. It is also *widely asserted and never measured*: Google
   attributes Chrome's ~4 % median slowdown to the ClientHello splitting into two packets, Meta says the same
   in prose; no source found varies MTU/MSS under loss to locate the crossing. Claim it as **the first
   controlled measurement of a widely asserted effect**, not as a discovery.
2. The mechanism wording must change: **"the ClientHello cannot fast-retransmit" is only true of its tail
   segment on modern Linux** (§2). The pre-registration in `configs/sweeps/sweep-kem.yaml` H4 was corrected before the run.
3. The VM's +3–12 ms delay bias does **not** threaten the primary comparison (retransmission *rate*, arms
   interleaved within every netem block); it does threaten absolute latency/RTO numbers (§3).
4. The biggest external-validity limit: **real browsers' ClientHellos (~1.7 kB) already exceed one segment at
   MTU 1500**, so the MTU cliff applies to lean single-key-share clients (rustls, Go, SDKs, IoT) on reduced-MTU
   paths — which Cloudflare's p10 path MTU of 1420 says is at least ~10 % of paths (§4).

---

## 1. Alignment table

| Our figure | Literature | Verdict |
|---|---|---|
| ML-KEM-768 compute cheaper than X25519 (9.4 vs 20.6 µs); hybrid +0.053 ms | Cloudflare 2024: ML-KEM far faster than X25519 per op (M) <https://blog.cloudflare.com/pq-2024/>; Sosnowski et al. CoNEXT'23 "no performance drawback from hybrid" (M) <https://tumi8.github.io/pqs-tls-measurements/>; AWS 2022 ~+0.25 ms for older hybrid Kyber (M) | **Aligns** |
| ClientHello +1,184 B, server flight +1,088 B | FIPS 203 sizes; Cloudflare, Meta quote 1,184 B (A) | **Aligns exactly** (note: arXiv 2603.11006 lists 800 B for the ML-KEM-768 share — appears wrong, do not cite for sizes) |
| rustls ClientHello 1,372 B (pure) / 1,404 B (hybrid) fits one segment at MTU 1500 | Google: "The extra size from Kyber causes the TLS ClientHello to be split into two packets" (A, verified) <https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/>; Chrome's ClientHello ≈1.7 kB (A, weak source) | **Diverges — by design.** Browsers are past the cliff at every MTU; this rig's minimal ClientHello is a lower bound (HANDOFF §8) |
| MTU cliff: +3.43 pp retransmitting handshakes, classical flat (cliff.db) | Chrome field: +4 % median handshake time (M, never decomposed); Cloudflare 2025 attributes the same 4 % to "the extra 1.1kB from server-to-client and 1.2kB from client-to-server" (A, verified) <https://blog.cloudflare.com/pq-2025/> | **Consistent in direction.** The public attributions of the 4 % *conflict* — an open question this project can speak to |
| Recovery of a lost ClientHello p50 224 ms @20 ms RTT, 304 ms @100 ms | Linux: first RTO = SRTT + max(2·RTT, 200 ms) → 220 / 300 ms (D from `tcp_input.c`) | **Aligns almost exactly** (§2) |
| Larger flights cost more under loss | Paquin, Stebila & Tamvada 2020: loss above 3–5 % hurts algorithms that "fragment across many packets" (M) <https://eprint.iacr.org/2019/1447>; Henrich et al. ISC'23 (M) | **Aligns**; neither varied MTU |
| ML-DSA-44 chain +3.24 pp at ~7.8 kB | Westerbaan 2021: walls near 10 kB / 40 kB from initcwnd (M) <https://blog.cloudflare.com/sizing-up-post-quantum-signatures/>; Cloudflare 2024 +9 kB ≈ 15 % slower (M) | **Aligns**; 7.8 kB < initcwnd so only the loss effect shows |
| Closest field evidence to the cliff | Langley 2018: a 1,100 B dummy extension cost +6.4 % desktop median; on resumption, where the hello may cross two packets, +12.5 % (M) <https://www.imperialviolet.org/2018/04/11/pqconftls.html> | **Consistent**, not isolated |

## 2. The TCP mechanism, checked against the Linux source

From `net/ipv4/tcp_input.c` / `tcp_output.c` (Linux master; A, code) and RFC 8985 (RACK-TLP):

* **First RTO** = `srtt + rttvar` with `rttvar = max(2·RTT, tcp_rto_min=200 ms)` → **SRTT + max(2·RTT, 200 ms)**.
  Not RFC 6298's `max(200, srtt+4·rttvar)`. Initial 1 s RTO applies only before any RTT sample (the SYN).
* **Tail-loss probe** timeout = 2·SRTT, **plus tcp_rto_min (200 ms) when exactly one segment is outstanding**,
  clamped to the RTO deadline. So a single outstanding segment's probe fires *at the RTO deadline*.
* **RACK** marks a segment lost once a later segment is SACKed and RTT + reordering window has passed — **one
  SACK is enough**, no three-dupACK threshold.

Expected recovery time from the original send (D):

| Case | Mechanism | @20 ms RTT | @100 ms RTT |
|---|---|---|---|
| One-segment ClientHello lost | probe clamped to RTO | ~220 ms | ~300 ms |
| Segment 1 of 2 lost, segment 2 arrives | SACK → RACK | ~25 ms | ~125 ms |
| Segment 2 of 2 lost | re-armed with 1 outstanding → ~RTO | ~220–240 ms | ~300–400 ms |
| Both lost | probe with 2 outstanding (2·SRTT+2 ms), then RACK/RTO | ~42 ms + | ~202 ms + |

Consequences, all written into `configs/sweeps/sweep-kem.yaml` H4 before the run:
* Splitting the ClientHello does **not** make each loss slower; it adds a second loss exposure (≈2p vs p). The
  primary prediction is about **rate**; the excess-time distribution at split MTUs should become **bimodal**.
* The earlier measured 224 / 304 ms match the formula — the reference results are internally consistent.
* `tcpi_total_rto` near zero for ClientHello losses is *expected*: those recoveries are mostly **TLPs**, which
  that counter does not count (RESULTS-CLIFF §3.6 was right, now with a reason).

## 3. Bias risks and what this run does about them

| # | Risk | Severity | Status in this run |
|---|---|---|---|
| 1 | **VM delay bias** +3–12 ms, drifting. Most likely macOS waking the idle guest vCPU late (timer coalescing leeway by QoS tier; netem's hrtimer is pinned to the enqueuing vCPU). WFI exit itself is µs (M, LWN). | high for absolute latency, low for rates | Both arms interleaved **within every netem block**, so the offset cancels in every contrast. Per-block measured RTT stored; per-trial `client_tcpi_rtt_us` and `syn_to_synack_ns` recorded — analyse latency against those, never the configured RTT. RTO in absolute ms at 100 ms RTT carries roughly ±3× the offset. |
| 2 | **Server-flight confound**: Falcon's server flight carries the 1,088 B ciphertext → 2 segments vs Sparrow's 1, at every MTU | high if it varied with MTU | Constant across the MTU range (checked in the pilot) → removed by the difference-in-differences. Report c2s and s2c drops separately (`netem_drops_*`). |
| 3 | GSO/TSO: netem dropping multi-segment skbs | high | Fixed and **verified in this VM**: `one_segment_per_skb/v1` guard read back per block; drop granularity 31/32 and 33/34 single-segment (`~/pqbench-logs/check-env-full-lima.log` in the VM) |
| 4 | Mechanism wording ("cannot fast-retransmit") | medium | Corrected in H4 (§2) |
| 5 | Independent random loss is not internet-like (Paxson: losses are bursty, M) | medium | Record as a limitation; report every loss level separately. A Gilbert-Elliott sensitivity cell is a future run |
| 6 | Pooling across blocks understates standard errors; 50 cells invite multiple comparisons | medium | One pre-registered primary contrast (H2, DiD) with a bootstrap CI; block as a factor in any model; Holm/BH on secondaries; Wilson intervals for proportions |
| 7 | Metric mismatch: literature reports latency percentiles | medium | Report p50/p90/p95 handshake time per cell alongside rates |
| 8 | Pure ML-KEM is not what is deployed (X25519MLKEM768 is) | low-medium | Deliberate here (isolates the KEM); cliff.db has hybrid on the reference box |
| 9 | HelloRetryRequest adding an RTT | low | Checked in the pilot (`hello_retry_request`) |
| 10 | Spurious TLP/RTO from wake-up spikes | low | Clean-link null: 0 % loss must show zero retransmissions in every cell |

## 4. External validity (for the proposal)

* **Browsers already cross the boundary at MTU 1500** (Chrome ~1.7 kB with ML-KEM + GREASE + ECH, A;
  tldr.fail and Chromium issue 336007383 document the breakage two-packet ClientHellos caused, M). OpenSSL 3.5
  sends two key shares by default (A), also >1 segment. So the MTU cliff is the story for **lean clients**:
  rustls, Go, API/SDK traffic, IoT.
* **Reduced-MTU paths are common:** Cloudflare 2025 — median path MTU 1500, **p10 1420** (M)
  <https://blog.cloudflare.com/measuring-network-connections-at-scale/>; APNIC 2019 — roughly a third or more
  of clients offered MSS ≤ 1400 (M) <https://blog.apnic.net/2019/07/31/tcp-mss-values-whats-changed/>;
  Custura et al. TMA'18 — MSS clamping in >20 % of edge networks (M).
* Windows does not negotiate TCP timestamps by default → MSS = MTU − 40 there, shifting the thresholds 12 B.
* **QUIC is worse, not immune:** an ML-KEM ClientHello spans two Initial packets and the first PTO has no RTT
  sample (~1 s, RFC 9002) — the same problem with a bigger timer.

## 5. Prior art the author's optimisation must not walk into

Lowering the RTO floor (`tcp_rto_min_us`, per-route `rto_min`, BPF hooks — the `rto_low` worked example is
this); TLP itself (RFC 8985); TCP Fast Open (RFC 7413, SYN data ≤ 1 MSS); HelloRetryRequest/key-share
prediction to avoid large hellos (draft-ietf-uta-pqc-app); Cloudflare's automatic key exchange for origins;
all certificate-size work (HANDOFF §6). **Apparently open** (not exhaustively searched): a mechanism aimed at
the ClientHello's **tail segment** — the one Linux inflates to ~SRTT+200 ms — e.g. making it probe early or
sending it redundantly. That is where this run's bimodal prediction points.

## 6. Citations for the proposal

1. C. Paquin, D. Stebila, G. Tamvada. *Benchmarking Post-Quantum Cryptography in TLS.* PQCrypto 2020. <https://eprint.iacr.org/2019/1447>
2. D. Sikeridis, P. Kampanakis, M. Devetsikiotis. *Post-Quantum Authentication in TLS 1.3: A Performance Study.* NDSS 2020. <https://eprint.iacr.org/2020/071>
3. P. Kampanakis, W. Childs-Klein. *The impact of data-heavy, post-quantum TLS 1.3 on the Time-To-Last-Byte of real-world connections.* 2024. <https://eprint.iacr.org/2024/176>
4. J. Henrich et al. *Performance Impact of PQC KEMs on TLS 1.3 Under Varying Network Characteristics.* ISC 2023. <https://link.springer.com/chapter/10.1007/978-3-031-49187-0_14>
5. M. Sosnowski et al. *The Performance of Post-Quantum TLS 1.3.* CoNEXT Companion 2023. <https://doi.org/10.1145/3624354.3630585>
6. A. Langley. *Post-quantum confidentiality for TLS.* 2018. <https://www.imperialviolet.org/2018/04/11/pqconftls.html>
7. D. Adrian, B. Beck, D. Benjamin, D. O'Brien. *Advancing Our Amazing Bet on Asymmetric Cryptography.* Google, 2024. <https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/>
8. B. Westerbaan. *The state of the post-quantum Internet.* Cloudflare, 2024. <https://blog.cloudflare.com/pq-2024/>
9. Meta Engineering. *Post-quantum readiness for TLS at Meta.* 2024. <https://engineering.fb.com/2024/05/22/security/post-quantum-readiness-tls-pqr-meta/>
10. N. Cardwell et al. *RFC 8985: The RACK-TLP Loss Detection Algorithm for TCP.* 2021. <https://www.rfc-editor.org/rfc/rfc8985>
11. A. Jurgelionis et al. *An empirical study of NetEm network emulation functionalities.* ICCCN 2011. <https://ieeexplore.ieee.org/document/6005933/>
12. N. Handigol et al. *Reproducible network experiments using container-based emulation* (Mininet-HiFi). CoNEXT 2012.

**To check before claiming novelty** (paywalled, not read in full): Henrich et al. ISC 2023/2025; a 2025
*Computer Networks* QUIC-vs-TLS PQ paper; Kempf et al. 2024 (arXiv 2405.09264, QUIC, may vary MTU without loss).
