# ML-KEM-768 bottlenecks: what is real, what is conditional, what is folklore

Status: synthesis document. Built from four independent surveys (academic literature; industry
deployment reports; local implementation/hardware measurement on this machine; and a re-analysis
of this project's own two databases) plus direct re-queries of `results.db` and `cliff.db`.
Every quantitative claim below carries either a URL with a MEASURED/ASSERTED label, or the
SQL that produced it.

Scope discipline used throughout: **ML-KEM-768 (FIPS 203) is a key encapsulation mechanism.
ML-DSA-44 (FIPS 204) is a signature scheme.** They are different algorithms with different
sizes, different cost profiles, and different positions in the handshake. Most of the
"ML-KEM bottleneck" material on the internet is measuring ML-DSA, or measuring both at once
and labelling the result "post-quantum". Wherever that has happened it is flagged
`CONFLATED WITH ML-DSA`.

---

## 1. The one-paragraph answer

ML-KEM-768 is not a compute problem. It is a **size** problem, and the size only costs you
anything where it interacts with a **structural boundary in the network stack** — the TCP
maximum segment size, the initial congestion window, a TCP Fast Open SYN, or a peer's
one-`read()`-per-ClientHello assumption. On the arithmetic, ML-KEM-768 is *cheaper* than the
elliptic curve it is deployed alongside: Meta measured that "Kyber768 standalone key exchange
is faster than x25519" and attributed their "roughly 40 percent increase in CPU cycles" to the
hybrid doing *both* primitives
(<https://engineering.fb.com/2024/05/22/security/post-quantum-readiness-tls-pqr-meta/>, MEASURED);
local measurement on this machine puts pure ML-KEM-768 server-side cost at 9.4 us against
X25519's 20.6 us, a 2.2x win; and this project's own 0 ms-RTT cells put the whole hybrid compute
delta at **+0.0531 ms, 95% CI [+0.0336, +0.0694]**, which is **0.0565% of all handshake time
across the 13,500-trial grid**. What ML-KEM-768 actually does is add **+1,184 B to the
ClientHello** (the encapsulation key) and **+1,088 B to the server's first flight** (the
ciphertext), both verified exactly in `results.db` (§3). Those bytes are free on an
uncongested, unloaded, standard-MTU path — and expensive the moment they push the ClientHello
across a segment boundary, because the ClientHello is the one flight in a TLS 1.3 handshake
that **cannot be recovered by fast retransmit** and must therefore wait out a retransmission
timeout. That is the whole story: a byte budget, a boundary, and a timer.

Two corrections to material circulating in this project's own briefs, both important enough to
state at the top:

- **The "ML-KEM compute cost is ~0.2 ms" figure is wrong.** The databases say **0.053 ms**
  (§3.2). `docs/RESULTS-RUN-1.md` §3.5 already flags this as `[BRIEF!=DB]`.
- **Run 1 did *not* use correct single-segment loss emulation.** `docs/RESULTS-RUN-1.md` §5 is
  an entire section titled "Threat to validity: run #1 is pre-fix data": netem drops whole
  skbs, and with `net.ipv4.tcp_min_tso_segs=2` the qdisc ran before GSO segmentation, so the
  drop unit was 2 MSS. Re-measured: of 1,004 trials with exactly one s2c netem drop and none
  c2s, 80 had a measurable first-pass hole — 50 of exactly 2 MSS (2,896 B), 30 of exactly 1 MSS,
  0 ragged; mean 1.625 segments per recorded drop. **Consequence: the key-exchange null result
  must be read as "not resolved", never as "no effect".** The certificate result (a four-segment
  difference, z=5.75) survives comfortably.

---

## 2. The taxonomy

Verdict key: **REAL** (measured, attributable to ML-KEM-768) · **CONDITIONAL** (real only under
a stated condition) · **FOLKLORE** (no source measures it; evidence points the other way) ·
**CONFLATED WITH ML-DSA** (the effect is real but belongs to the signature scheme).

### 2.1 Compute layer

| # | Claim | Who measured it | Magnitude | Verdict |
|---|---|---|---|---|
| C1 | ML-KEM-768 keygen/encaps/decaps is a meaningful share of handshake time | pq-crystals AVX2 on i7-4770K: 52,732 / 67,624 / 53,156 cycles ≈ 15/19/15 us (<https://pq-crystals.org/kyber/>, MEASURED). Zhou et al. AVX-512: 19,684 / 18,760 / 21,308 cycles (<https://arxiv.org/html/2404.13544v2>, MEASURED). Paquin/Stebila/Tamvada: Kyber512-90s 7/9/6 us vs ECDH P-256 72 us (<https://eprint.iacr.org/2019/1447>, MEASURED). Local: keygen 8,827 / encaps 9,391 / decaps 9,883 ns on an i9-13900F through aws-lc-rs 1.18.1, medians of 30,000, reproduced on 3 cores within 6% | 15-19 us/op; ~30 us of server arithmetic per handshake; **0.0565% of this grid's total handshake time** | **FOLKLORE as a bottleneck.** The cost is real and now cleanly separable in this project's data, but the sign is the opposite of the claim: the PQ KEM is 8-10x faster than the ECDH it replaces in Paquin's own harness |
| C2 | The hybrid's compute cost is ML-KEM's cost | `results.db` run 1, 0 ms RTT / 0% loss, n=90/cell, 20,000-sample bootstrap: **hybrid − classical = +0.0531 ms [+0.0336, +0.0694]** (separable); **pq_only − classical = +0.0087 ms [−0.0088, +0.0272]** (not separable from zero). Meta MEASURED the same shape (40% more cycles for the hybrid; standalone Kyber768 faster than X25519) | +53 us hybrid, +9 us pure | **CONFLATED — with X25519.** The hybrid's compute cost is the cost of running **two** key agreements. ML-KEM *replacing* X25519 is free |
| C3 | Keccak/SHAKE, not the NTT, is the hot spot inside ML-KEM | ~39.7% of Kyber-768 encaps in Keccak + ~12.5% in the permutation (~52% combined) is widely repeated but traces to a single unvetted Go-fork PR — **LOW CONFIDENCE**. Verified locally in source: AWS-LC ships mlkem-native with `MLK_CONFIG_USE_NATIVE_BACKEND_ARITH` and 20 AVX2 `.S` objects linked (confirmed with `nm`), *and* routes FIPS-202 through 4-way batched AVX2 Keccak (`crypto/fipsmodule/sha/keccak1600.c:462` dispatches s2n-bignum `sha3_keccak4_f1600_alt` when `CRYPTO_is_AVX2_capable()`). Weak local corroboration: keygen/encaps/decaps within 12% of each other, consistent with shared matrix expansion dominating | Keccak share plausibly ~40-52%, not established on this stack. Ceiling MEASURED by Zhou et al.: a 1.47-1.52x KEM speedup bought **only 5.4% more TLS handshakes/s** | **CONDITIONAL** on the implementation being unoptimised. On this stack both the NTT and Keccak are already vectorised; there is no free 1.5x lying around |
| C4 | AVX-512 gives a further 1.4-1.5x | Zhou et al., Xeon Platinum 8475B (<https://arxiv.org/html/2404.13544v2>, MEASURED): 1.47x/1.52x/1.43x | 1.43-1.52x on the primitive, 5.4% on handshakes/s | **CONDITIONAL and unavailable here.** The i9-13900F is Raptor Lake with AVX-512 fused off — verified absent from `/proc/cpuinfo`. Also already published |
| C5 | Library choice dominates any micro-optimisation | wolfSSL vs OpenSSL 3.5 on the same x86-64 box (<https://www.wolfssl.com/post-quantum-benchmark-comparison-ml-kem-wolfssl-5-8-0-vs-openssl-3-5/>, MEASURED, and explicitly *not* apples-to-apples — wolfSSL enabled assembly, OpenSSL has none): ML-KEM-768 keygen 163,900 vs 31,811 ops/s; encaps 152,500 vs 55,855; decaps 200,700 vs 35,390 | **3x to 5.7x** | **REAL**, and it dwarfs everything else at this layer. Local aws-lc-rs (113k/106k/101k ops/s incl. RNG) sits between the two |
| C6 | Wrapper and RNG overhead is part of what people report as "ML-KEM cost" | Local, MEASURED: `SystemRandom` fill of 32 B = 1,350 ns, 64 B = 1,362 ns, against encaps 9,391 ns / keygen 8,827 ns; heap alloc negligible (47 ns for 2,400 B) | **~14% of encaps, ~15% of keygen** | **REAL and under-reported.** If you benchmark through aws-lc-rs and say "ML-KEM costs X", ~15% of X is `getrandom` |
| C7 | FIPS mode changes the client's cost materially | VERIFIED in source: `aws-lc-sys-0.45.0/aws-lc/crypto/fipsmodule/ml_kem/mlkem_native_config.h` L29-31 enables the Pairwise Consistency Test iff `AWSLC_FIPS`; `mlkem/kem.c:148` `mlk_check_pct` runs a full encaps+decaps inside every keygen. Confirmed absent from this build by measurement (keygen 8.8 us < encaps alone, impossible if PCT ran) | Client keygen **8.8 → 28.1 us (3.18x)**; plausibly explains AWS's 80-150 us figure for FIPS endpoints | **REAL, and zero in this project's non-FIPS build** |
| C8 | Client-side operation asymmetry | Roles confirmed against `draft-ietf-tls-hybrid-design`: client = KeyGen + Decaps, server = Encaps. Local: client 18.7 us vs server 9.4 us | **2.0x client:server asymmetry**; pure ML-KEM server cost is **0.46x** X25519's | **REAL.** Note: arXiv 2404.13544, the most-cited throughput paper here, states the roles **backwards** (server keygen, client encaps) |
| C9 | The client-side penalty lives in the library plumbing between SYN-ACK and ClientHello, not in the KEM math | arXiv 2603.11006 (nginx 1.27.3 + OpenSSL 3.4.0 + liboqs 0.12.0, Keysight CyPerf, 100 tps, ~1M requests, MEASURED): TCP-to-TLS median **0.294 ms (X25519) → 1.90 ms (X25519MLKEM768)**, ~6x, while the TLS-handshake layer itself was algorithm-neutral (Glass's delta 0.03-0.33) <https://arxiv.org/html/2603.11006v1>. Against pq-crystals' 15 us of arithmetic, **~99% of that 1.6 ms is not KEM math and nobody has profiled what it is** | 6x on that interval; 6.0-14.1% of end-to-end connection time | **REAL and largely unclaimed** — but it is a *library* bottleneck, not an algorithm bottleneck, and it is OpenSSL/liboqs-specific (recent preprint; verify peer-review status) |

### 2.2 Memory layer

| # | Claim | Evidence | Magnitude | Verdict |
|---|---|---|---|---|
| M1 | ML-KEM-768 saturates memory bandwidth | Tested locally by differential scaling against two controls (i9-13900F, aws-lc-rs 1.18.1). A genuinely memory-bound kernel saturates at **1.90x on 16 threads** (31.8 GB/s, dual-channel DDR5); ML-KEM-768 encaps reaches **7.14x** and tracks a zero-working-set compute control and X25519. The ML-KEM/X25519 throughput ratio is **flat** across 1→16 threads (2.23, 2.21, 2.12, 2.21, 2.28) — if ML-KEM were bandwidth-limited and X25519 were not, that ratio would collapse. Structural confirmation from mlkem-native's own accounting: `MLK_TOTAL_ALLOC_768_ENCAPS = 13,248 B`, fits one 48 KB L1d. **Four targeted searches found no published source that even asserts this claim** | Zero attributable effect | **FOLKLORE** |
| M2 | Cache and TLB misses dominate | Graded eviction sweep before each encaps, with X25519 and compute-only controls. A 256 KiB sweep (kills all of L1d, much of L2) costs encaps **34 ns of ~11,700 = 0.3%**. Past L3, the first call after a 64 MiB sweep costs **+10,815 ns for ML-KEM and +11,092 ns for X25519 — indistinguishable** — and vanishes on the immediately following call; the compute-only control is immune (+3.2%), proving the instrument works | 0.3% for full L1+L2 eviction; +10.8 us one-time after total L3 eviction, statistically equal to X25519 | **FOLKLORE as an ML-KEM property.** CONDITIONAL only in the sense that a real effect exists under total L3 eviction — and it is cold code/page-table/TLB refill shared by *any* aws-lc call. Without the X25519 control the same experiment reads "+204% penalty, cache misses matter a lot". That is exactly the trap |
| M3 | Memory is a real ML-KEM constraint | It is — **on microcontrollers and in hardware.** 14.2 KB peak stack for ML-KEM-768 decaps on Cortex-M0+/RP2040 (<https://arxiv.org/html/2603.19340v5>, MEASURED); wolfSSL `WOLFSSL_SMALL_STACK` cuts ~23-42 KB to 2,112 B (<https://www.wolfssl.com/optimizing-post-quantum-algorithm-memory-usage-on-embedded-systems/>, MEASURED). Where "memory bandwidth bottleneck" is legitimately measured for ML-KEM it means **on-chip BRAM ports and NTT bank conflicts in FPGA/ASIC designs** (<https://doi.org/10.3390/electronics14244868>, <https://doi.org/10.1145/3787109.3815252>, PQShield NTT accelerator) | 14.2 KB MCU stack; 7.37 kB SRAM in hardware implementations | **CONDITIONAL on target.** This is almost certainly the origin of the server-memory folklore: a real bottleneck relocated from an FPGA's BRAM or an M0+'s SRAM to a server's DRAM, where it does not exist |

### 2.3 Network / packet layer

| # | Claim | Evidence | Magnitude | Verdict |
|---|---|---|---|---|
| N1 | The ClientHello crosses one MSS and splits into two TCP segments | **MEASURED in production by Google/Chrome desktop telemetry**, quoted verbatim from <https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/> (re-fetched and confirmed for this document): *"The extra size from Kyber causes the TLS ClientHello to be split into two packets, resulting in a 4% median latency increase to all TLS handshakes in Chrome on desktop."* Mechanism restated by David Adrian, Chrome TLS: <https://dadrian.io/blog/posts/pqc-signatures-2024/>. Independent wild sighting of a **1699 B** ClientHello: <https://github.com/openssl/openssl/discussions/28729>. Ivan Ristić MEASURED a real Chrome ClientHello at **2,117 B**: <https://redsift.com/blog/post-quantum-networking-performance>. Meta's budget: MSS 1440 B on TCP/IPv6, Kyber768 key share 1184 B, PSK 200-300 B, other extensions ~200 B — it does not fit | +1,184 B to the ClientHello; **4% median** across all Chrome desktop handshakes | **REAL but CONDITIONAL on total ClientHello size.** True for Chrome (~1700-2117 B), for OpenSSL 3.5 defaults (1699 B), and for Meta's 1440 B IPv6 MSS. **False for this project's minimal rustls client at MTU 1500**, where all three ClientHellos (220 / 1,372 / 1,404 B) fit the 1,448 B MSS in one segment. Both halves must always be stated together |
| N2 | The ClientHello is the one flight that cannot use fast retransmit, so every loss of it costs an RTO | Fast recovery needs three duplicate ACKs, which needs data following the gap; a ClientHello has none. **MEASURED here**, `cliff.db` (the only database with RTO columns populated — they are NULL on all 13,500 run-1 rows, schema v2 vs v3): across 3,000 lossy measured trials, **135 client-side and 33 server-side `tcpi_total_rto` events**; `client_tcpi_rto_us` p50 = 224,000 us at 20 ms RTT and 304,000 us at 100 ms RTT, i.e. the effective RTO is **SRTT + max(2·SRTT, 200 ms)**, *not* the flat 200 ms floor. (The own-data survey reported 141 client events; my re-query of measured lossy trials gives 135. Sources disagree by counting convention; use the query, not the prose) | Loss recovery is **260.662 s of the grid's 1,269.697 s = 20.53%** of all handshake time, of which **259.355 s (20.43%) lands in 1,025 of 13,500 trials (7.6%) at 253.03 ms per affected trial** | **REAL. This is the single largest variable cost anywhere in this project's data, and the strongest mechanism finding it owns** |
| N3 | More handshake bytes → more packets → higher chance one is lost | Paquin/Stebila/Tamvada, PQCrypto 2020, netem loss sweep 0-20%, MEASURED via tcpdump: 16 IP packets for a FrodoKEM client flight vs 5 for ECDH, and at p=5% a **58%** chance of at least one drop; "packet loss rates above 3-5% start to have a significant impact on post-quantum algorithms that fragment across many packets" <https://eprint.iacr.org/2019/1447>. Sosnowski et al. at 10% loss, MEASURED: "a high loss slowed down handshakes, but compared to the other parameters **it had the least impact**" <https://www.net.in.tum.de/fileadmin/bibtex/publications/papers/sosnowski2023PQTLS13.pdf>. Kampanakis & Childs-Klein: PQ percentiles +20-30% but classical was **already impaired 97-331%** by the loss itself <https://eprint.iacr.org/2024/176> | Significant above 3-5% loss for multi-packet flights | **REAL but dominated by the SIGNATURE.** By byte count: ML-DSA-44 adds 6-13 kB one way; ML-KEM-768 adds ~1.1 kB per direction, i.e. **exactly one extra s2c frame and zero extra c2s frames** (§3). No published work attributes loss to a specific flight — that decomposition is open ground |
| N4 | IP packet fragmentation of the post-quantum handshake | No paper in the peer-reviewed or preprint record reports IP fragmentation of a TLS-over-TCP handshake, because TLS runs over TCP, which **segments to the MSS rather than fragmenting**. Genuine datagram-level constraints exist only in QUIC/DTLS: QUIC's anti-amplification rule caps the server at 3x bytes received before address validation (~3,600 B from a 1,200 B Initial) — comfortably satisfied by ML-KEM-768's 1,088 B ciphertext, breached only by HQC-sized KEMs or ML-DSA chains (RFC 9000 §8.1; asserted by Cloudflare in <https://blog.cloudflare.com/pq-2024/>, no measured production failure published) | n/a for TLS-over-TCP | **FOLKLORE as stated.** The underlying size effect is real (N1, P1); the word "fragmentation" relocates it to the wrong layer. If a summary says "IP fragmentation", it was not written by someone who looked at a pcap |
| N5 | Low-MTU, mobile and VPN paths break PQ key exchange | Real where a tunnel drops the effective MSS below the ClientHello: Meta's IPv6 MSS is already 1,440 B, below the 1,448 B measured here, and VXLAN/WireGuard/IPsec/PPPoE push it lower. **MEASURED here**: hybrid splits below MTU 1456, pure PQ below 1424 (§3.3). But the most-cited "PQ low-MTU failure", <https://github.com/tailscale/tailscale/issues/18565>, is **not PQ-related** — the ClientHello was 328 B and arrived fine; a ~1,252 B ServerHello was silently dropped at an effective ~1,140 B MTU, a generic MSS-clamping bug. OpenVPN 2.7 breakage is group-negotiation incompatibility, not size | Split point moves to MTU 1456/1424 on a minimal client; lower with tunnel overhead. **No organisation has published a measured low-MTU PQ failure rate** | **CONDITIONAL, and half the cited examples are misattributed.** The missing measured failure rate is an evidence gap a netem MTU grid can fill |

### 2.4 Protocol layer

| # | Claim | Evidence | Magnitude | Verdict |
|---|---|---|---|---|
| P1 | ML-KEM-768's key share breaks TCP Fast Open, costing a full extra RTT | **MEASURED/observed in production by Meta**, re-fetched and confirmed: with TFO the whole ClientHello used to ride in the SYN; oversized, "the ClientHello is only partially sent. The client then has to wait for the TCP handshake to complete before sending the rest", adding a full RTT before any application data <https://engineering.fb.com/2024/05/22/security/post-quantum-readiness-tls-pqr-meta/>. **Meta states the effect and publishes no number. No other organisation has reproduced or quantified it.** Their mitigation was a security downgrade to Kyber512 on affected paths | **One full extra RTT** — roughly an order of magnitude worse than Chrome's 4%. Budget: 1184 + ~300 (PSK) + ~200 (extensions) > 1440 B | **REAL, production-observed, and the single least-followed-up finding in the entire corpus** |
| P2 | HelloRetryRequest is the price of *not* sending a large key share | **MEASURED at scale by Cloudflare**, >1M scanned domains: HRR rate **52% → 3.7%**; **more than 150 ms removed from p90** handshake latency; 99.2% of PQ origin connections now complete in one round trip, from 0% <https://blog.cloudflare.com/automatic-key-exchange-for-origins/>. Earlier safe-but-slow default and the 0.34% origin failure rate that forced it: <https://blog.cloudflare.com/post-quantum-to-origins/>. Standards fix in flight: draft-ietf-tls-key-share-prediction <https://datatracker.ietf.org/doc/draft-ietf-tls-key-share-prediction/> | **>150 ms at p90; one full RTT per affected handshake** | **REAL — and the largest measured latency effect in the whole industry corpus. Also already solved twice** (Cloudflare shipped it; the IETF is standardising it). Do not reinvent. Note what this means: the dominant cost of deploying PQ key exchange is **negotiation round trips**, not the KEM |
| P3 | The server's first flight exceeds the initial congestion window | **MEASURED** by Kampanakis & Childs-Klein (netem, Linux namespaces, AWS t2.medium, 1000 connections/scenario): the extra RTT for a 16 kB chain at initcwnd=10 disappears at initcwnd=20 <https://eprint.iacr.org/2024/176>. Originated by Sikeridis et al. (<https://eprint.iacr.org/2020/071>). Corroborated by Sosnowski et al. with hardware timestamping: "the CWND was still at the configured minimum ... resulting in occasional two to four RTTs" | +1 RTT. **ML-KEM's server contribution is 1,088 B ≈ 7.5% of a 14,480 B ICW — negligible. ML-DSA-44 adds ~15 kB and crosses it** (<https://blog.cloudflare.com/pq-2025/>); a naive all-ML-DSA swap is 14,724 B (Google) | **CONFLATED WITH ML-DSA.** This is the single most common error in popular ML-KEM summaries. The cliff is real; the KEM does not reach it |
| P4 | Total authentication bulk past ~10 kB is where handshakes fall apart | **MEASURED by Cloudflare** over 964,499 live connections / 454,218 truncated IPs / 11,239 ASNs, padding chains 1 kB at a time: median ~40% slowdown at +35 kB, p75 ~60%; visible breakage bumps at **10 kB and 30 kB**; a wall at ~40 kB matching Cloudflare's own 30-packet ICW <https://blog.cloudflare.com/sizing-up-post-quantum-signatures/>. Each extra 1 kB server→client costs **~1.5% median** handshake latency (Cloudflare, cited in dadrian.io) | 40-60% beyond +35 kB | **CONFLATED WITH ML-DSA.** This blog post is, as far as I can tell, the largest single source of the conflation the student is suffering from. It is entirely about signatures |
| P5 | Larger key shares raise median handshake latency 4-6% | Google's **4%** figure is MEASURED telemetry (blog.google, above). The widely-quoted **"4-6%"** comes from the Chromium Intent to Ship, **ASSERTED with no methodology or CI**, attributed to extra bytes not CPU <https://groups.google.com/a/chromium.org/g/blink-dev/c/6xfaov3Z4yo>. **Sources disagree; cite 4% and label 4-6% as asserted** | Google 4% (measured) / 4-6% (asserted). **Not reproduced here**: max median spread across all three key exchanges is 0.053 ms at 0 ms RTT and **0.049-0.29% at every real latency** (§3.2) | **CONDITIONAL on client profile and path MTU.** It is not a contradiction — Chrome's population splits its ClientHello and this rig's does not. The MTU sweep is the bridge between the two numbers |

### 2.5 Concurrency layer

| # | Claim | Evidence | Magnitude | Verdict |
|---|---|---|---|---|
| K1 | ML-KEM-768 collapses server throughput under high concurrency | **REFUTED by the only direct production measurement.** AWS, EC2 c6in.metal client against the public KMS endpoint, 500 one-second TPS samples per configuration: P-256 **108.7** TPS vs X25519MLKEM768 **106.2** TPS (**−2.3%**) with a fresh handshake per request; **216.1 vs 216.0 TPS (−0.05%)** with normal connection reuse <https://aws.amazon.com/blogs/security/ml-kem-post-quantum-tls-now-supported-in-aws-kms-acm-and-secrets-manager/>. Also MEASURED: Sosnowski et al. white-box, X25519+RSA-2048 = **402** handshakes/s at 3.1 ms server CPU vs kyber512+dilithium2 = **473** handshakes/s at **1.6 ms** — throughput up 17.7%, server CPU halved. arXiv 2603.11006: server CPU 14.61% (X25519) → 15.46% (hybrid), and pure MLKEM512 at 13.91%, **below** classical. Local scaling test: ML-KEM's curve is X25519's curve at every thread count (1.94x/3.30x/5.25x/7.35x at 2/4/8/16T); 16-thread aggregate 688k encaps/s | −2.3% worst case, −0.05% realistic | **FOLKLORE.** A −0.05% throughput cost is not a bottleneck. Real throughput collapse belongs to **SPHINCS+/SLH-DSA, a signature**: kyber512+sphincs128 = **59** handshakes/s at 24.1 ms server CPU (−85%) |
| K2 | Published PQ throughput drops prove ML-KEM is expensive | ScienceDirect S1389128625009223 (MEASURED): X25519 + P-256 ECDSA **5,456-5,683** conn/s vs X25519MLKEM768 + P-256 + ML-DSA-44 **3,769** and **2,778** on two platforms. But the PQ arm changed **both** the key exchange and the signature. That gap is ~82 us/handshake; local measurement caps the KEM's server cost at **9.4 us** | ~82 us gap, at most ~9.4 us of it attributable to the KEM | **CONFLATED WITH ML-DSA.** Arithmetic settles it |
| K3 | Hybrid is slower than pure PQ at the server | arXiv 2404.13544 (MEASURED): PQ-only ML-KEM-768 + Dilithium2 **3,416** HS/s (AVX2) vs X25519+ML-KEM-768 hybrid **1,966** HS/s. Note: this paper gives **no X25519-only baseline**, so it cannot establish the PQ-vs-classical delta it is routinely cited for | Hybrid ≈ 0.58x PQ-only | **REAL, and it points at X25519, not ML-KEM** — consistent with C2 and with Meta's 40% |
| K4 | Client-side keygen latency can exhaust the TCP retransmission budget on constrained devices | Krishnan & Malik, June 2026: five key exchanges on an ESP32, 16,000 trials, 8 network scenarios incl. a Gilbert-Elliott burst channel <https://link.springer.com/chapter/10.1007/978-3-032-29501-9_3> (paywalled; abstract and reported results only). Pearson r = 0.97 between client keygen time and the retransmission proxy rate; **P-384+ML-KEM-1024 at 1,255 ms keygen fails in 91-98% of trials; X25519+ML-KEM-768 and pure ML-KEM-512 are reliable in every scenario** | r = 0.97; 91-98% failure for the P-384 hybrid | **REAL but it indicts the CLASSICAL half.** Their own conclusion: the classical component of a hybrid matters more than the PQ parameter set. On Cortex-M0+, ML-KEM-768 is ~11x faster than ECDH P-256 (56.62 ms vs 617.0 ms, <https://arxiv.org/html/2603.19340v5>) |

### 2.6 Deployment layer

| # | Claim | Evidence | Magnitude | Verdict |
|---|---|---|---|---|
| D1 | Peers assume one `read()` returns the whole ClientHello | <https://tldr.fail/> (David Adrian), found by active testing: *"Most buggy servers are not prepared to have to call `read()` more than once to read the entire ClientHello."* Named and dated: Vercel 2023, ZScaler 2023, Envoy 2024, Broadcom ProxySG 2024, Cisco 2024 (unknown), **Ingress-NGINX 2024 (not patched)**, Palo Alto 2025, Apache Traffic Server 2025. Cloudflare MEASURED **<0.34% of origins failing** on a direct ML-KEM key share, twice, two years apart. Live reproductions: Traefik v3 HostSNI (SNI lands in the second segment) <https://community.traefik.io/t/tcp-router-hostsni-routing-fails-on-post-quantum-ml-kem-tls-1-3-connections-due-to-clienthello-fragmentation/29730>; HAProxy dispatching on 1 byte <https://github.com/openssl/openssl/discussions/28729>. Chrome 124 breakage wave across Fortinet/SonicWall/Palo Alto, reported but not quantified | **0.34% hard connection failure**, 8 named products | **REAL, but it is an implementation-bug bottleneck, not an ML-KEM cost** — and largely fixed upstream. Bad optimisation target, excellent context |
| D2 | ML-DSA certificate cost gets attributed to ML-KEM | Demonstrated two ways. This project's own network data: certificate drives retransmission (ECDSA 7.870% vs ML-DSA-44 11.111%, +3.241 pp, z=5.75) while key exchange does not resolve (hybrid +0.56 pp z=0.81, pure PQ +0.67 pp z=0.97). And at the CPU layer, K2's arithmetic | Most of the commonly cited "PQ TLS penalty" is FIPS 204, not FIPS 203 | **The meta-finding of this document.** If a summary gives one number for "post-quantum TLS", assume it is mostly ML-DSA until it tells you otherwise |

---

## 3. Cross-reference against this project's own measurements

All queries below were run against `results.db` and `cliff.db` opened read-only
(`sqlite3` URI `mode=ro`) for this document.

### 3.1 Sizes, exactly, from the wire

```sql
SELECT kex_group, cert_profile, client_hello_bytes, server_flight_bytes, client_tcpi_snd_mss
FROM trials WHERE run_id=1 AND is_warmup=0 AND mtu=1500 GROUP BY 1,2;
```

| kex | cert | ClientHello | Fits 1,448 MSS? | Server flight | % of 14,480 B ICW |
|---|---|---|---|---|---|
| classical (X25519) | ECDSA P-256 | **220 B** | yes | 753-756 B | 5.2% |
| classical | ML-DSA-44 | 220 B | yes | **6,701 B** | 46.3% |
| pq_only (MLKEM768) | ECDSA P-256 | **1,372 B** | yes | 1,809-1,812 B | 12.5% |
| pq_only | ML-DSA-44 | 1,372 B | yes | **7,757 B** | 53.6% |
| hybrid (X25519MLKEM768) | ECDSA P-256 | **1,404 B** | yes | 1,841-1,844 B | 12.7% |
| hybrid | ML-DSA-44 | 1,404 B | yes | **7,789 B** | 53.8% |

Exact deltas, matching FIPS 203 to the byte: ClientHello hybrid − classical = **+1,184 B**
(ML-KEM-768 encapsulation key); server flight hybrid − classical = **+1,088 B** (ciphertext);
hybrid − pq_only = **+32 B** each way (the X25519 share); ML-DSA-44 − ECDSA server flight =
**+5,945 B**. `client_tcpi_snd_mss = 1448` and `syn_mss = 1460` on all 15,000 trials;
`chain_depth = 1` and `cert_chain_len = 1` on all of them.

### 3.2 Compute, isolated at 0 ms RTT

Medians of `handshake_ns` at 0% loss (ms):

| RTT | classical | hybrid | pq_only | spread | as % of handshake |
|---|---|---|---|---|---|
| 0 ms | 0.5099 | 0.5630 | 0.5187 | 0.053 ms | 9.4% |
| 20 ms | 20.9912 | 21.0521 | 20.9911 | 0.061 ms | 0.29% |
| 50 ms | 50.6875 | 50.7623 | 50.6956 | 0.075 ms | 0.147% |
| 100 ms | 100.8476 | 100.8923 | 100.8268 | 0.066 ms | 0.065% |
| 200 ms | 200.8642 | 200.9278 | 200.8290 | 0.099 ms | 0.049% |

Additive budget, recomputed for this document over all 13,500 measured run-1 trials
(each trial's `handshake_ns` decomposed into one measured network RTT + that rung's clean
non-network floor + excess over the rung's clean p50 − below-baseline deficit; the four terms
sum exactly):

| component | seconds | share |
|---|---|---|
| total handshake time | 1,269.697 | 100.00% |
| one network RTT per trial | 1,001.457 | **78.87%** |
| local non-network floor (crypto + syscall) | 8.299 | **0.65%** |
| loss-recovery excess | 260.662 | **20.53%** |
| — of which in retransmitting trials | 259.355 | 20.43%, in 1,025/13,500 trials (7.6%), 253.03 ms each |
| below-baseline deficit | −0.721 | −0.06% |

ML-KEM-768's total contribution across the grid is 0.717 s of 1,269.697 s = **0.0565%**, and
**8.60% of the 0.65% non-network floor**. For reference, ML-DSA-44 *verification* costs
**+0.0464 ms [+0.0346, +0.0596]** — more than ML-KEM's +0.0531 ms of *added* hybrid cost, and
far more than ML-KEM's +0.0087 ms when it *replaces* X25519.

At 0% loss, all 2,700 measured trials produce **exactly zero** of everything:
`client_tcpi_total_retrans + server_tcpi_total_retrans = 0`, `retransmit_count = 0`,
`netem_drops = 0`, `hello_retry_request = 0`.

### 3.3 The cliff, from `cliff.db`

Retransmitting trials per (kex, MTU) over lossy measured trials, n=200 per cell:

| MTU | classical (220 B) | hybrid (1,404 B) | pq_only (1,372 B) |
|---|---|---|---|
| 1500 | 17 (3.00 c2s data pkts) | 21 (3.04) | 16 (3.04) |
| 1450 | 19 (3.00) | **25 (4.05 — split)** | 14 (3.02) |
| 1400 | 17 (3.00) | **25 (4.04)** | **20 (4.03 — split)** |
| 1360 | 13 (3.00) | **23 (4.03)** | **25 (4.03)** |
| 1280 | 13 (3.00) | **27 (4.04)** | **22 (4.05)** |

The `data_packet_count_c2s` column shows the split happening on the wire: 3 → 4 c2s data
packets exactly where the ClientHello crosses. Pooled PQ arms: **51/600 = 8.50%** at unsplit
MTUs vs **167/1400 = 11.93%** at split MTUs, **+3.43 pp, z=2.40**. Classical placebo at the
same MTUs: 17/200 vs 62/800, **−0.75 pp, z=−0.34**. Per-arm alone neither PQ arm is individually
significant (hybrid +2.00 pp z=0.78; pq_only +3.67 pp z=1.92) — the result lives in the pooled
comparison plus the classical placebo, and that must be stated to judges.

### 3.4 The cross-reference table

| # | Bottleneck | Status against this project's own data |
|---|---|---|
| C1 | KEM compute as a bottleneck | **CONTRADICTED.** 0.0565% of grid handshake time |
| C2 | Hybrid compute = two key agreements | **CONFIRMED.** +0.0531 ms hybrid separable; +0.0087 ms pure not separable from zero |
| C3 | Keccak vs NTT split | **UNTESTED** (needs a profiler; `perf` is not installed and root is unavailable) |
| C4 | AVX-512 | **UNTESTABLE.** AVX-512 fused off on this i9-13900F |
| C5 | Library choice (3-5.7x) | **UNTESTED.** Only aws-lc-rs is wired in; swapping to rustls+`ring`/OpenSSL is feasible but is a different project |
| C6 | RNG/wrapper overhead ~15% | **CONFIRMED** by local microbenchmark, not by the databases |
| C7 | FIPS PCT (3.18x client keygen) | **UNTESTED, cheap.** Verified absent from this non-FIPS build; a FIPS build would test it |
| C8 | Client/server asymmetry | **CONFIRMED** by microbenchmark; the rig's wall-clock deltas are consistent |
| C9 | Library plumbing SYN-ACK→ClientHello | **UNTESTED.** `syn_to_synack_ns` exists but there is no timestamp at ClientHello *write*; adding one is small |
| M1 | Memory bandwidth | **CONTRADICTED** (locally, by differential scaling). **UNTESTABLE on the rig itself** — no memory instrumentation exists |
| M2 | Cache/TLB | **CONTRADICTED** (locally, with controls). Untestable on the rig |
| M3 | MCU/hardware memory | **OUT OF SCOPE.** Different target |
| N1 | ClientHello split | **CONFIRMED AND BOUNDED.** Crossing points measured at MTU <1456 (hybrid) and <1424 (pure PQ); does *not* occur at MTU 1500 on this client. This is the rig's best result |
| N2 | No fast retransmit on the first flight → RTO | **CONFIRMED, and it is the largest variable cost in the data.** But RTO columns exist **only in `cliff.db`** (schema v3); they are NULL on all 13,500 run-1 rows |
| N3 | Byte count under loss | **PARTIALLY CONFIRMED, attribution unresolved.** Certificate significant (z=5.75); key exchange not resolved (see the §1 loss-granularity defect) |
| N4 | IP fragmentation | **CONTRADICTED.** Pcaps show TCP segmentation, no IP fragments |
| N5 | Low-MTU paths | **CONFIRMED** down to MTU 1280; tunnel-overhead cases untested |
| P1 | TFO extra RTT | **UNTESTED, and reachable.** The harness does not enable TFO; nothing structural prevents it |
| P2 | HelloRetryRequest | **CONFIRMED ABSENT by construction.** `hello_retry_request = 0` on all 15,000 trials — the client offers exactly the group the server accepts |
| P3 | Server flight vs ICW | **NOT REACHED — the one genuinely untested regime.** Largest flight run is 7,789 B = 53.8% of a 14,480 B ICW. The asserted 15,849 B depth-3 flight (109% of ICW) appears **nowhere in either database**; `chain_depths: [1] → [1,3]` is one YAML line |
| P4 | 10 kB / 30 kB authentication cliffs | **UNTESTED**, and reachable via the same YAML line |
| P5 | 4-6% median | **NOT REPRODUCED**, correctly: 0.049-0.29% at every real latency on a client whose ClientHello does not split |
| K1 | Concurrency throughput | **UNTESTABLE.** `pqbench-core/src/handshake/server.rs` accepts exactly one connection then `drop(listener)` — "never accept a second connection". Per-trial wall clock p50 is 0.338 s against a 0.533 ms handshake, ~640x harness overhead, so throughput is unmeasurable by construction |
| K2/K3 | Throughput conflation | **CONFIRMED by arithmetic**, not by the rig |
| K4 | Constrained-device keygen budget | **UNTESTABLE.** No embedded target |
| D1 | One-`read()` bugs | **UNTESTABLE.** Both ends are rustls, which loops correctly |
| D2 | ML-DSA attributed to ML-KEM | **CONFIRMED — this is the rig's strongest statistical result** (ECDSA 7.870% vs ML-DSA-44 11.111%, +3.241 pp ±1.104, z=5.75, over 5,400 lossy measured trials per arm) |

Two instrument caveats that belong in any write-up. **Server-side CPU time is measurable with
small changes**: add `clock_gettime(CLOCK_PROCESS_CPUTIME_ID)` or `getrusage(RUSAGE_SELF)`
around the existing timed window (there is currently no `rusage`, no `CLOCK_*` anywhere in
`pqbench-core/src` — only `Instant::now()` and `getsockopt`), plus a few `TrialResult` fields
and columns; `rto.rs` already demonstrates the libc pattern. At 0.5 ms/handshake the CPU clock
granularity is marginal on one sample, so it wants an N-handshakes-per-process mode — which
breaks the one-handshake-per-process invariant the pcap and netem-counter design depends on, so
it must be a separate mode. **`check-env --full`, the gate that verifies the segmentation fix
against the kernel, HAS since been executed under root and it PASSED** — 1-MSS drop granularity in
both directions (s2c 20 of 21, c2s 27 of 27). It wrote no log and the captures it measured have since
been overwritten (`docs/RESULTS-CLIFF.md` §5.1), so the pass is *recorded* rather than re-derivable;
what is machine-checkable is the post-fix guard read-back in all 50 of `cliff.db`'s blocks and zero
oversized frames at every MTU. Re-run it with its output captured — `docs/HANDOFF.md` §7.

---

## 4. The shortlist: three bottlenecks worth attacking, ranked

### #1 — Decompose Chrome's 4%: the ClientHello segment boundary and the RTO it exposes

**Mechanism.** ML-KEM-768's 1,184 B encapsulation key pushes a real ClientHello past the path
MSS. The flight becomes two segments. If either is lost, TCP cannot use fast retransmit —
fast recovery needs three duplicate ACKs, which needs data *after* the gap, and a ClientHello
has none — so recovery falls back to the retransmission timer, measured here as
SRTT + max(2·SRTT, 200 ms), i.e. **224 ms at 20 ms RTT and 304 ms at 100 ms RTT**, not the
200 ms floor everyone quotes.

**Evidence it is real.** Google MEASURED 4% median across all Chrome desktop handshakes and
attributed it to the split, in one sentence, with **no decomposition published** (blog.google,
above). Cloudflare and Google **hypothesised** the loss mechanism in 2019 and could not confirm
it, writing: *"A repeat of this experiment that includes collection of fine-grained TCP
telemetry could confirm this hypothesis"* <https://blog.cloudflare.com/the-tls-post-quantum-experiment/>.
That is a seven-year-old open request for exactly this instrument. This project has already
measured the cliff (+3.43 pp, z=2.40, crossing at MTU <1456 / <1424) and the timer
(135 client-side RTO events, p50 224/304 ms).

**Already published or deployed.** The 4% number (Google, unexplained). The mechanism in prose
(dadrian.io, tldr.fail). The 1-to-many-packet loss calculation for *unstructured* lattices at
16 packets (Paquin 2020 — a completely different regime from a 1→2 segment transition).
**Nobody has published the decomposition**: how much of the 4% is extra serialisation, how much
is RTO-driven loss recovery on the second segment, how much is compute. Nobody has located the
crossing point. Nobody has explained the fast-retransmit failure in print.

**What a novel contribution must add.** A *budget*: X% of the split penalty is bytes, Y% is
RTO-driven recovery, Z% is compute, as a function of MTU, RTT and loss — with the classical
placebo arm proving the effect is the boundary and not the algorithm. Plus the crossing-point
map (ClientHello size × path MTU → split probability → expected penalty) that lets someone
predict the penalty for *their* client, which is the thing a browser vendor actually needs and
does not have.

**How to measure it here.** Mostly done. What is missing: (i) re-run the grid with the
segmentation guard verified — `check-env --full` green, then the aborted run 2 completed;
(ii) extend `cliff.db`'s MTU sweep with a *padded* ClientHello arm that reaches browser size
(~1,700-2,100 B) so the result transfers to Chrome rather than only to a minimal client;
(iii) report per-arm as well as pooled, since neither PQ arm is individually significant today;
(iv) the RTO columns already exist in schema v3 — keep them.

**Risk to name honestly.** The per-arm statistics are weak and the run-1 loss granularity
defect halves sensitivity to exactly the one-segment difference the key exchange makes. Fix the
emulation before claiming anything.

### #2 — Quantify Meta's TCP Fast Open regression, which nobody has

**Mechanism.** With TFO the ClientHello rides in the SYN, so the server can have its
ServerHello ready immediately after SYN-ACK. At 1,184 B of key share plus a 200-300 B PSK plus
~200 B of other extensions against a 1,440 B IPv6 MSS, it no longer fits: TFO still fires, only
part of the ClientHello goes, and the client must wait for the TCP handshake to complete before
sending the rest. **A full extra RTT** — roughly an order of magnitude worse than Chrome's 4%.

**Evidence it is real.** Meta observed it in production and describes it in prose, verbatim
(quote in P1). **They publish no number. No one else has reproduced it.** Their mitigation was
to downgrade to Kyber512 on affected internal paths — a size-driven security downgrade in
production, which is about as strong a signal as a bottleneck can give.

**Already published or deployed.** One paragraph on one engineering blog, and a downgrade.
That is the entire prior art. This is the least-followed-up finding in the whole corpus.

**What a novel contribution must add.** Everything quantitative: the penalty as a function of
RTT, PSK size and MSS; the resumption-vs-full-handshake split; whether the effect survives
real-world TFO cookie behaviour and middlebox TFO stripping; and whether a smarter ordering of
ClientHello extensions (SNI and the key share placed to keep the first segment self-sufficient)
recovers part of it.

**How to measure it here.** Enable `TCP_FASTOPEN` on the listener and `TCP_FASTOPEN_CONNECT`
(or `sendto(MSG_FASTOPEN)`) on the client, add a session-resumption/PSK arm so the ClientHello
carries a PSK, and sweep the same netem MTU × RTT grid. The instrumentation already in place —
`syn_to_synack_ns`, `tcp_connect_ns`, per-direction packet counts, pcap — is exactly what is
needed to show the extra RTT on the wire. This is the highest ratio of novelty to engineering
effort on the list.

**Risk.** TFO is disabled or stripped on many paths; a netns veth pair is a friendly
environment, so the result will be a clean mechanism demonstration rather than a deployment
statistic. Say so.

### #3 — Reach the initial congestion window, and attribute it correctly

**Mechanism.** A server first flight larger than initcwnd × MSS (10 × 1,448 = 14,480 B on this
rig) cannot be sent in one burst; the server must wait for an ACK, costing a full extra RTT
before the handshake can complete.

**Evidence it is real.** MEASURED by Kampanakis & Childs-Klein (extra RTT at initcwnd=10 for a
16 kB chain, gone at initcwnd=20), Sikeridis et al., and Sosnowski et al. Cloudflare measured
breakage bumps at 10 kB and 30 kB and a wall at ~40 kB. **And it is a signature effect:**
ML-KEM-768 contributes 1,088 B, 7.5% of the ICW; ML-DSA-44 contributes ~15 kB and crosses it.

**Already published or deployed.** The existence of the cliff, three times over. Cloudflare's
padding experiment already maps the cost-per-kB curve (~1.5% median per extra kB server→client)
at far greater scale than any lab rig can reach.

**What a novel contribution must add.** Not the cliff — the **interaction**: what happens when
an oversized server flight meets *loss*, on a flight that (unlike the ClientHello) *can* use
fast retransmit, versus the ClientHello case that cannot. That is a genuine
mechanism comparison — two flights, same bytes, different recovery paths, different
penalties — and it is the natural companion result to #1. It also lets the student state the
KEM-vs-signature attribution as a measured decomposition rather than an argument.

**How to measure it here.** One YAML line: `chain_depths: [1] → [1,3]` (DESIGN.md §13
decision #11; both certificate profiles already report `available: true`). That reaches the
asserted 15,849 B depth-3 ML-DSA flight = 109% of ICW, the **first** configuration in this
project that overflows the window. Optionally sweep `initcwnd` 10 vs 20 to reproduce
Kampanakis's disappearance effect as a control. Cheapest new regime available.

**Risk.** It is replication with standardised algorithms, not discovery — `docs/RESEARCH-DIRECTION.md`
§4.2 already says three groups published the certificate result with an almost identical
netns+veth+netem methodology. It earns its place as the control arm that makes #1's attribution
airtight, not as a headline.

### Explicitly *not* on the list, and why

- **Speeding up ML-KEM arithmetic.** Ceiling MEASURED: a 1.5x primitive speedup bought 5.4%
  handshake throughput (Zhou et al.), and AVX-512 is fused off on this CPU anyway.
- **HelloRetryRequest elimination.** Worth >150 ms at p90 — the largest measured effect in the
  corpus — and already shipped by Cloudflare and standardised in
  draft-ietf-tls-key-share-prediction. Do not reinvent it.
- **Anything memory.** Folklore on x86 (§2.2), and unmeasurable on this rig.
- **Server concurrency.** Folklore (−0.05% with connection reuse), and it would require
  destroying the network emulation the rig exists for.
- **One-`read()` server bugs.** Real, well catalogued, mostly patched, and not an optimisation.

---

## 5. Where the ground is crowded and where it is empty

Crowded: **the primitive**. ML-KEM-768's cycle counts have been published by pq-crystals,
re-published with AVX-512 by Zhou et al., cross-checked by wolfSSL against OpenSSL, and formally
verified by Cryspen; the NTT and Keccak are both already vectorised in AWS-LC, verified in the
linked binary. Crowded: **the certificate**. Cloudflare padded chains over 964,499 live
connections; Kampanakis measured TTLB with netem in namespaces; Sosnowski measured it with
optical taps; Sikeridis measured it twice. A fourth netns+veth+netem replication of "ML-DSA
chains retransmit more" is a good undergraduate result and not a competition-winning one.
Crowded: **negotiation**. Cloudflare has shipped key-share prediction at production scale and
the IETF is standardising it. Crowded, and worth avoiding for a different reason: **server
throughput and memory behaviour**, where the claims are folklore and the honest result is a
null.

Empty, and this is the whole point: **the decomposition of the packet boundary.** Google
published a 4% and not a single term of it. Cloudflare asked for fine-grained TCP telemetry in
2019 and never got it. No academic paper locates the MSS crossing point for ML-KEM-768, and no
paper in this corpus explains in print why the ClientHello is the one flight that cannot use
fast retransmit — which is the reason the penalty is a 224-304 ms timer rather than a few
hundred microseconds of extra serialisation. Empty, and cheaper still: **Meta's TCP Fast Open
regression**, one paragraph of production prose, a full extra RTT, and not one number attached
to it anywhere. Those two are where a student with a netem MTU grid, pcaps, TCP_INFO and RTO
counters has an actual advantage over Google and Cloudflare — not scale, but *attribution*.
Take the decomposition, not the algorithm.
