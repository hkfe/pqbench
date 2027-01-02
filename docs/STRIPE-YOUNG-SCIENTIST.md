# Post-quantum TLS has a threshold, not a slope

**Stripe Young Scientist — project document.**
Project: `pqbench`. Written 2026-09-21. Read this one first; everything it claims is traceable to
a named database, a named query and a named section of the technical docs.

**What this document is for.** It is the argument, not the manual. A judge or supervisor should be
able to read it end to end, understand what was measured, see exactly where the novelty is
claimed and where it is not, and know which numbers to attack. The engineering is in
`docs/DESIGN.md` and `docs/IMPLEMENTATION-NOTES.md`; the raw verdicts are in
`docs/RESULTS-RUN-1.md` and `docs/RESULTS-CLIFF.md`; the prior-art survey is in
`docs/RESEARCH-DIRECTION.md` and `docs/MLKEM768-BOTTLENECKS.md`. The §4 worked example's own
verdicts are in `docs/RESULTS-ARMS.md`, which is an **appendix** to those two results documents,
not a peer of them.

> ### What is the contribution, and what is not. Read this before anything else.
>
> **What this project has established, and what this document argues, is the BASELINE:** the
> harness, and the finding that post-quantum key exchange has a **threshold rather than a slope** —
> a step located at one network segment on the client's first flight, inside the MTU range of
> ordinary VPN, tunnel and mobile paths. §1–§3 are that argument and that evidence, and they stand
> on their own.
>
> **§4 is NOT the contribution. It is a worked example.** A retransmission-timeout intervention was
> built and evaluated against a concurrent, interleaved control with a pre-registration and a
> zero-count safety kill switch. Its purpose in this document is to demonstrate one property of the
> baseline: **that the harness can take an intervention and return a defensible verdict on it** —
> including catching two errors in its own pre-registration. Its result is stated in §4.5 and
> written up in full in `docs/RESULTS-ARMS.md`. It is scaffolding and proof-of-capability, and it is
> deliberately not what this entry is built on.
>
> **The optimisation this competition requires is still to be designed and built by the author.** It
> does not exist yet; it is not §4; and no part of this document should be read as offering §4 in its
> place. What the baseline hands that future work is precise: the cost is not bytes and not CPU but a
> **224–304 ms retransmission timeout on the one flight in TLS 1.3 that cannot use fast retransmit**,
> and an instrument that can adjudicate a candidate intervention, safety cells and all, in about two
> hours of wall clock. §7.1 states the constraints any such candidate has to meet.

**Where each claim is re-derived.** Every `cliff.db` number in §3.3–§3.5 is re-derived from the
database, with its query, in **`docs/RESULTS-CLIFF.md`** (seven verdicts, five threats to validity,
a twelve-block query appendix). Every run-1 number is re-derived the same way in
`docs/RESULTS-RUN-1.md`. Where this document and one of those disagree, **the results document
wins** — it holds the query.

**On the `z` statistic.** Two conventions circulate. This document quotes the **unpooled** statistic
(the difference divided by the standard error of the difference — the one implied by the 95% CI
printed beside it); `docs/RESULTS-RUN-1.md` quotes the **pooled** one. On the headline test they are
**2.40 (unpooled) and 2.25 (pooled)**: significant either way. `docs/RESULTS-CLIFF.md` prints both
for every test. Nothing in this document changes significance under either convention.

**Terms, defined once.**

| Term | Meaning |
|---|---|
| **TLS 1.3 handshake** | The exchange at the start of an HTTPS connection that agrees a shared secret and proves the server's identity. Normally one round trip. |
| **Key exchange (KEM)** | How the two sides agree the secret. Classically X25519. Post-quantum: **ML-KEM-768** (FIPS 203). |
| **Certificate signature** | How the server proves who it is. Classically ECDSA P-256. Post-quantum: **ML-DSA-44** (FIPS 204). *A different algorithm from ML-KEM, with a different size and a different position in the handshake. Most published "post-quantum TLS is slow" numbers are about this one.* |
| **ClientHello** | The very first message the client sends after the TCP connection opens. It carries the key share. |
| **MTU / MSS** | MTU is the largest frame a network path will carry. MSS is how much TCP payload fits in one packet: on this rig, **MSS = MTU − 52** for data (IP + TCP + timestamps), while the SYN advertises MTU − 40. |
| **Fast retransmit** | TCP's quick loss recovery. It needs *duplicate acknowledgements*, which require data arriving **after** the gap. |
| **RTO (retransmission timeout)** | TCP's slow fallback: wait a timer, then resend. Measured here as `SRTT + max(2·SRTT, 200 ms)`. |
| **Codenames** | Display labels only. **Sparrow** = classical = X25519 (0x001d). **Osprey** = hybrid = X25519MLKEM768 (0x11ec). **Falcon** = pure post-quantum = ML-KEM-768 (0x0201; unrelated to the FN-DSA/Falcon signature scheme). **Condor** = ML-KEM-1024, added late and excluded from the experiments so that algorithm is never confounded with size. Canonical names (`classical`, `hybrid`, `pq_only`) are what appear in config, CLI and database. |

---

## 1. The question

Post-quantum key exchange makes the first message of every HTTPS connection about six times
larger, and the industry has published a single aggregate number for what that costs — Google
measured a **4% median latency increase across all Chrome desktop TLS handshakes** and did not
decompose it into its parts. This project asks where that cost actually lives, and finds that it
is not a smooth penalty for being bigger: it is a **threshold** that is worth almost nothing on
one side and several percentage points of extra packet loss on the other, and the threshold sits
inside the MTU range of ordinary VPN, tunnel and mobile paths.

---

## 2. The argument

Seven links. Each is separately attackable, and §3 gives the evidence for each one with its
sample size and its statistics.

**(1) Post-quantum key exchange is not a compute problem, and the sign of the effect is the
opposite of the folklore.** ML-KEM-768's arithmetic is *cheaper* than the elliptic curve it ships
beside. Measured locally through aws-lc-rs 1.18.1 on an i9-13900F: ML-KEM-768 server-side
encapsulation **9.4 µs** against X25519's **20.6 µs** — a 2.2× win. In this project's own
zero-latency cells the entire hybrid compute delta is **+0.0531 ms, 95% CI [+0.0336, +0.0694]**,
which is **0.0565% of all handshake time** across the 13,500-trial grid; pure ML-KEM *replacing*
X25519 costs **+0.0087 ms [−0.0088, +0.0272]**, i.e. not separable from zero. The published
40% CPU increase (Meta) is the cost of a *hybrid* running **both** primitives, which Meta says
itself. For calibration: ML-DSA-44 signature *verification* costs +0.0464 ms — more than ML-KEM
adds to a hybrid, and five times more than ML-KEM costs when it replaces X25519.

**(2) It is a size problem.** ML-KEM-768 adds exactly **+1,184 B to the ClientHello** (the
encapsulation key) and **+1,088 B to the server's first flight** (the ciphertext). Both were
confirmed to the byte on the wire.

**(3) Size only costs anything where it crosses a structural boundary.** Bytes on an uncongested
standard-MTU path are free: the grid shows the median handshake is *exactly one round trip* for
all three key exchanges at every latency, and the largest median spread across them at any real
latency is **0.049–0.29%**. Bytes become expensive only at a discontinuity in the stack — a
segment boundary, the initial congestion window, a TCP Fast Open SYN.

**(4) For the KEM, the boundary that matters is one network segment on the client's first
flight.** The server's post-quantum ciphertext is 1,088 B, about 7.5% of a 14,480 B initial
congestion window — it never reaches that cliff. (The flight that *does* cross the congestion
window is the ML-DSA certificate chain, at ~15 kB. That is the signature, not the key exchange,
and conflating the two is the single most common error in popular summaries.) The KEM's only
boundary is the MSS on the ClientHello, and it crosses it.

**(5) The ClientHello is uniquely unable to recover from loss quickly.** Fast retransmit needs
duplicate acknowledgements; duplicate acknowledgements need data arriving *after* the gap; the
ClientHello is the first thing on the connection and has nothing after it. **Every ClientHello
loss therefore falls back to a retransmission timeout.** Measured on this rig that timeout is
`SRTT + max(2·SRTT, 200 ms)` — **p50 224 ms at 20 ms RTT and 304 ms at 100 ms RTT**, not the
200 ms floor that is usually quoted.

**(6) Therefore post-quantum key exchange exhibits a threshold, not a slope.** Below the crossing
point the extra 1,184 B costs nothing measurable. Above it the flight becomes two segments, one
of which can be lost, and a loss costs a full timeout rather than a few hundred microseconds of
extra serialisation. The penalty function is a step, and the step is located at a specific,
predictable MTU.

**(7) The threshold sits inside the MTU range of real paths.** Osprey (hybrid) splits below
MTU 1456; Falcon (pure ML-KEM) below 1424. Meta's production IPv6 MSS is already 1,440 B.
WireGuard, IPsec, VXLAN and PPPoE all push the effective MTU below 1456. This is not a laboratory
regime — it is the regime a large fraction of mobile and corporate traffic already runs in.

**The one-paragraph version.** Post-quantum key exchange costs nothing in compute and nothing in
the median. It costs one extra network segment on the ClientHello, but only below a specific path
MTU; and because the ClientHello is the one flight in TLS that cannot use fast retransmit, the
price of that extra segment is not bytes but a 224–304 ms retransmission timeout.

**What that licenses, and what it does not.** It licenses one conclusion about *where* an
optimisation must act: an intervention that shrinks the message is aimed at a term worth microseconds,
while the term worth hundreds of milliseconds is **recovery time on a flight with nothing behind it**.
It does not name the optimisation. Designing that is the author's own work, and this document does not
pretend it is done — §4 only demonstrates that the rig can score such a candidate honestly, and §7.1
sets out what a candidate has to beat.

---

## 3. The evidence

### 3.0 The three datasets, and their standing

| Database | Trials | Wall clock | Failures | Standing |
|---|---|---|---|---|
| `results.db` (run 1) | 15,000 (13,500 measured, 1,500 warm-ups) | 3 h 02 m | 0 | **PRE-FIX. See §3.6 before citing.** Full grid: latency {0,20,50,100,200} ms × per-direction loss {0,0.5,1,2,5}% × 3 kex × 2 certs × depth 1 × 100 reps. 25/25 emulation blocks verified. |
| `cliff.db` | 4,500 (3,750 measured, 750 warm-ups) | 56 m 58 s | 1 — a **warm-up**, `server_timeout`, at MTU 1360 / 20 ms / 5% / `pq_only` (*not* the grid's hardest cell) | **POST-FIX, segmentation guard read back `verified:true` in all 50 blocks.** MTU {1500,1450,1400,1360,1280} × latency {20,100} × loss {0,0.5,1,2,5} × 3 kex, **certificate held constant** at ECDSA P-256 depth 1. This is the project's strongest result. Full write-up: `docs/RESULTS-CLIFF.md`. |
| `results-arms.db` | 10,000 (9,000 measured, 1,000 warm-ups) | 2 h 01 m | 0 | **NOT PART OF THE BASELINE — this is the §4 worked example.** Complete. Latency/loss grid × hybrid only × 2 certs × depth 1 × **2 interleaved arms** (`base`, `rto_low`) × 100 reps. It demonstrates that the harness can evaluate an intervention against a control; it is **not** offered as this project's optimisation (§4.5, §5.2). Full write-up: `docs/RESULTS-ARMS.md`. |

### 3.1 Link 1 — compute (local microbenchmarks + `results.db`)

Medians of 30,000 iterations through aws-lc-rs 1.18.1, reproduced on three cores within 6%:
keygen 8,827 ns, encapsulation 9,391 ns, decapsulation 9,883 ns. Role asymmetry confirmed
against `draft-ietf-tls-hybrid-design`: client does KeyGen + Decaps (18.7 µs), server does
Encaps (9.4 µs); pure ML-KEM's server cost is **0.46×** X25519's.

Median handshake time at 0% loss, `results.db`, n = 90 per cell:

| RTT | Sparrow (classical) | Osprey (hybrid) | Falcon (pure PQ) | spread | as % of handshake |
|---|---|---|---|---|---|
| 0 ms | 0.5099 ms | 0.5630 ms | 0.5187 ms | 0.053 ms | 9.4% |
| 20 ms | 20.9912 | 21.0521 | 20.9911 | 0.061 ms | 0.29% |
| 50 ms | 50.6875 | 50.7623 | 50.6956 | 0.075 ms | 0.147% |
| 100 ms | 100.8476 | 100.8923 | 100.8268 | 0.066 ms | 0.065% |
| 200 ms | 200.8642 | 200.9278 | 200.8290 | 0.099 ms | 0.049% |

**Significant:** the hybrid's +0.0531 ms at 0 ms RTT (bootstrap CI excludes zero).
**Not significant:** pure ML-KEM versus classical (+0.0087 ms, CI includes zero).
**Corrected:** an earlier brief in this project put the KEM compute delta at 0.2 ms. That figure
was wrong; the databases say 0.053 ms. Stated here so nobody finds it later and wonders.

Where the grid's time actually goes (all 13,500 measured run-1 trials; each trial's `handshake_ns`
is split into one measured network RTT + that rung's clean non-network floor + the excess over that
rung's clean p50 − the below-baseline deficit, so the four terms sum exactly. Full derivation:
`docs/MLKEM768-BOTTLENECKS.md` §3.2):

| Component | Seconds | Share |
|---|---|---|
| Total handshake time | 1,269.697 | 100.00% |
| One network RTT per trial | 1,001.457 | **78.87%** |
| Local non-network floor (all crypto + syscalls) | 8.299 | **0.65%** |
| Loss-recovery excess | 260.662 | **20.53%** |
| — of which inside trials that actually retransmitted | 259.355 | 20.43%, in **1,025 of 13,500 trials (7.6%) at 253.03 ms each** |
| Below-baseline deficit | −0.721 | −0.06% |

Read the two loss-recovery rows together: **20.53%** is all excess over the clean baseline, and
**20.43%** of it sits inside the 7.6% of trials that retransmitted. The "one network RTT" term is
the clean-p50 path minus the 0 ms floor, **not** `sum(configured_rtt_ms)`, which is 999.0 s over the
same trials.

ML-KEM-768's total contribution across the whole grid is 0.717 s of 1,269.697 s = **0.0565%**,
and 8.60% of the 0.65% non-network floor. That ratio — a three-orders-of-magnitude gap between
compute and recovery — is the baseline's single most useful hand-off to anyone designing an
optimisation here: **there is nothing to win in the arithmetic, and 20% of the grid's time sitting in
loss recovery.** §4's worked example spends that hint one way; it is not the only way to spend it,
and choosing how is the author's work (§7.1).

### 3.2 Links 2 and 4 — sizes, exactly, from the wire (`results.db`, MTU 1500)

| Key exchange | Certificate | ClientHello | Fits 1,448 B MSS? | Server flight | % of 14,480 B initial window |
|---|---|---|---|---|---|
| Sparrow (X25519) | ECDSA P-256 | **220 B** | yes | 753–756 B | 5.2% |
| Sparrow | ML-DSA-44 | 220 B | yes | **6,701 B** | 46.3% |
| Falcon (ML-KEM-768) | ECDSA P-256 | **1,372 B** | yes | 1,809–1,812 B | 12.5% |
| Falcon | ML-DSA-44 | 1,372 B | yes | **7,757 B** | 53.6% |
| Osprey (X25519MLKEM768) | ECDSA P-256 | **1,404 B** | yes | 1,841–1,844 B | 12.7% |
| Osprey | ML-DSA-44 | 1,404 B | yes | **7,789 B** | 53.8% |

Deltas match FIPS 203 to the byte: ClientHello hybrid − classical = **+1,184 B**; server flight
hybrid − classical = **+1,088 B**; hybrid − pure = **+32 B** each way (the X25519 share);
ML-DSA-44 − ECDSA server flight = **+5,945 B**. `client_tcpi_snd_mss = 1448` and `syn_mss = 1460`
on all 15,000 trials. **Note what this table says about MTU 1500: nothing splits.** That is why
the MTU sweep exists, and why any claim about the KEM's network cost has to state the path MTU it
holds for.

### 3.3 Link 7 — the crossing point (`cliff.db`, certificate held constant)

Effective data MSS is **MTU − 52**, with the SYN's advertised MSS at MTU − 40. Confirmed in
`cliff.db` on **all 3,750 measured trials** (`client_tcpi_snd_mss = MTU − 52`, `syn_mss = MTU − 40`),
and the ClientHello size is byte-identical in all **15** (key exchange × MTU) groups, 250 measured
trials each. *(A "20 verification cells" figure also circulates in this project: that is the
**pre-sweep** check recorded in `configs/sweeps/sweep-cliff.yaml`'s header — 5 MTU × 2 latency × 2 post-quantum
arms — not a `cliff.db` statistic. `docs/RESULTS-CLIFF.md` §6.4 #1.)*

| MTU | Effective MSS | Sparrow 220 B | Falcon 1,372 B | Osprey 1,404 B |
|---|---|---|---|---|
| 1500 | 1448 | 1 segment | 1 segment | 1 segment |
| 1450 | 1398 | 1 segment | 1 segment | **2 segments — splits** |
| 1400 | 1348 | 1 segment | **2 segments — splits** | 2 segments |
| 1360 | 1308 | 1 segment | 2 segments | 2 segments |
| 1280 | 1228 | 1 segment | 2 segments | 2 segments |

**Crossing points, confirmed on the wire:** Osprey splits below MTU **1456** (1,404 + 52),
Falcon below **1424** (1,372 + 52), Sparrow never splits at any tested MTU. The split is visible
in the packet counts, not inferred: `data_packet_count_c2s` goes **3.00 → 4.0x** exactly where
the crossing predicts it.

Retransmitting trials per (key exchange, MTU) over lossy measured trials, n = 200 per cell:

| MTU | Sparrow | Osprey | Falcon |
|---|---|---|---|
| 1500 | 17 (3.00 c2s data pkts) | 21 (3.04) | 16 (3.04) |
| 1450 | 19 (3.00) | **25 (4.05 — split)** | 14 (3.02) |
| 1400 | 17 (3.00) | **25 (4.04)** | **20 (4.03 — split)** |
| 1360 | 13 (3.00) | **23 (4.03)** | **25 (4.03)** |
| 1280 | 13 (3.00) | **27 (4.04)** | **22 (4.05)** |

### 3.4 Link 6 — the threshold itself: pool on split state, not on MTU

This is the central statistical result, and the pooling choice is the point. MTU is not the causal
variable; **whether the ClientHello occupies one segment or two** is. Pooling the post-quantum
arms on split state:

| Condition | Retransmitting | n | Rate |
|---|---|---|---|
| PQ ClientHello in **one** segment | 51 | 600 | **8.50%** |
| PQ ClientHello in **two** segments | 167 | 1,400 | **11.93%** |
| **Difference** | | | **+3.43 pp, 95% CI ±2.80, z = 2.40 unpooled / 2.25 pooled, ratio 1.40× — SIGNIFICANT** |

The classical placebo, same certificate, same MTU rungs, ClientHello never splits:

| Control (Sparrow, 220 B — never splits at any tested MTU) | Retransmitting | n | Rate |
|---|---|---|---|
| Sparrow at **MTU 1500** (its baseline rung) | 17 | 200 | 8.50% |
| Sparrow at **MTU 1450–1280** (the reduced rungs) | 62 | 800 | 7.75% |
| **Difference** | | | **−0.75 pp, z = −0.34 unpooled / −0.35 pooled — FLAT** |

**Difference-in-differences: +4.18 pp.** The classical placebo is what turns this from "lower MTU
is worse" into "crossing the boundary is worse": Sparrow travels the identical MTU range with the
identical certificate and does not move.

**Falcon is the cleanest single demonstration, because the sign flips at the boundary.** Measured
against its own MTU-1500 baseline: at MTU 1450 it still fits one segment and sits **1.0 pp
below** baseline; at 1400 it splits and goes **+2.0**; at 1360 **+4.5**; at 1280 **+3.0**. A
slope cannot produce a negative step followed by three positive ones. A threshold can.

**What it costs an average handshake.** Averaging the excess over each latency's clean p50 across
*all* lossy trials of a stratum: post-quantum goes **10.49 ms → 23.53 ms** across the boundary
(2.24×) while the classical control moves **11.53 → 11.49 ms**, a difference-in-differences of
**+13.08 ms**. This is a mean of a heavily bimodal distribution, dominated by the ~10% of trials in
the tail, so the **ratio and the sign are the robust claims and the absolute milliseconds are
estimator-dependent** — `docs/RESULTS-CLIFF.md` §3.9 states the same caution.

**What is *not* significant, stated plainly:** neither post-quantum arm reaches significance on
its own (Osprey +2.00 pp, z = 0.78; Falcon +3.67 pp, z = 1.92). The result lives in the pooled
comparison **plus** the classical placebo, and any presentation that hides that is misleading. The
honest claim is: the pooled split-state effect is significant, the per-arm effects are
underpowered, and the placebo rules out the obvious confound.

### 3.5 Link 5 — the mechanism: no fast retransmit on the first flight (`cliff.db`)

`cliff.db` is the only **finished** database with the RTO columns populated (they are NULL on every
row of `results.db` — both run 1 and the aborted run 2 — because those rows predate the schema-v3
instrumentation; `results-arms.db` has them, and it is the §4 worked example's dataset rather than a
baseline one).

**The mechanism is measured, not asserted.** Of the 164 trials whose *handshake* was delayed by a
loss, split by which direction netem dropped in: `dup_ack_count > 0` in **0 of 69** client→server
losses (the ClientHello's direction) against **30 of 72** server→client losses — **+41.67 pp,
z = 6.04**. Same rig, same trials, same counter; the asymmetry belongs to the protocol. A flight
with nothing behind it cannot generate the duplicate acknowledgements fast recovery needs, so every
loss of it falls to a timer. `docs/RESULTS-CLIFF.md` Verdict 5.

**The timer itself.** `client_tcpi_rto_us` — the effective retransmission timeout the socket carried
— is **224,000 µs on 1,824 of 1,875 measured trials at 20 ms RTT** and **304,000 µs on 1,828 of
1,875 at 100 ms**, the server side identical. That is `SRTT + max(2·SRTT, 200 ms)` with SRTT ≈ RTT,
and it **rules out** the flat 200 ms-floor model that most write-ups assume. The measured handshake
excess is visibly quantised at exactly that value, sometimes plus one RTT.

**What loss recovery costs.** Across `cliff.db`'s 3,000 measured lossy trials, recovery accounts for
**21.68% of all handshake time**, concentrated in **9.90% of trials**. Those trials' median *total*
handshake is **229.78 ms**; the median *cost* of the recovery itself is **129.00 ms** — the gap
being that 133 of the 297 affected trials lost a SYN and paid for it in `tcp_connect_ns`, which
`handshake_ns` excludes. **Quote 129 ms as the added latency, not 230 ms.** Timer-driven recovery
alone is **3.50% of trials and 13.98% of the time, at a median 305 ms each.**

> **One counter does not mean what its name suggests, and this is stated before anyone else finds
> it.** `tcpi_total_rto` is > 0 on 135 client-side trials here, but **133 of those are SYN-phase**:
> it is almost entirely a counter of the 1 s initial SYN RTO, and it is **zero on 160 of the 164
> handshake-phase-loss trials**. `configs/sweeps/sweep-cliff.yaml` pre-registered it as the timer-vs-fast
> discriminator and that criterion **fails as written**. The substantive claim survives on the two
> measurements above, neither of which uses it. The likely reason — first-tail recovery going
> through the tail-loss-probe path, whose probe timeout clamps to the RTO at both tested RTTs — is
> an **inference, not a measurement**, because settling it needs the packet timeline and this run's
> captures have been overwritten (§6, limitation 10). `docs/RESULTS-CLIFF.md` §3.6.

**A second, larger timer, found by accident.** Over the same 3,000 lossy trials the TCP *connect*
phase consumed 320,290 ms — more than the 232,697 ms the handshakes took — and the 133 SYN-loss
trials paid **139,634 ms = 43.60% of all connect time** in the 1 s initial SYN RTO, a timer armed
before any RTT sample exists. `handshake_ns` excludes it; a user's time-to-first-byte does not. This
is not tested here and no claim is made on it, but it is the same placement problem §4.2's worked
example solves, and any handshake-scoped timer intervention is positioned to hit it. `docs/RESULTS-CLIFF.md` §3.10.

**Zero-loss control, needing no statistics:** at 0% loss all 2,700 measured run-1 trials produce
**exactly zero** of everything — `client_tcpi_total_retrans + server_tcpi_total_retrans = 0`,
`retransmit_count = 0`, `netem_drops = 0`, `hello_retry_request = 0`. A count of zero is the most
valuable single asset in this project: it turns any safety question about an intervention into a
counting exercise that needs no statistics, which is exactly how §4's worked example uses it — and
how the author's own optimisation should be gated too.

### 3.6 Run 1's certificate result, and the defect that qualifies it

`results.db` run 1, over 5,400 lossy measured trials per arm:

- **Post-quantum CERTIFICATES:** retransmission rate **7.870% (ECDSA P-256) → 11.111%
  (ML-DSA-44)**, **+3.241 pp ± 1.104, z = 5.75 — SIGNIFICANT.**
- **Post-quantum KEY EXCHANGE: NOT RESOLVED.** Osprey +0.56 pp (z = 0.81); Falcon +0.67 pp
  (z = 0.97).
- Median handshake time identical across all three key exchanges everywhere. Zero
  retransmissions at 0% loss. Zero HelloRetryRequests on all 15,000 trials.

> ### ⚠ Run 1 is PRE-FIX data, and this must be stated wherever it is cited.
>
> After the run finished, a measurement-validity bug was found: `net.ipv4.tcp_min_tso_segs`
> defaults to **2** on this kernel, so `tcp_tso_autosize()` put two segments in every skb, and
> netem's qdisc runs *before* the skb is segmented — so one configured "per-packet" drop deleted
> **two TCP segments**. Evidence over the whole finished run: of **1,004** trials with exactly one
> server→client netem drop and none client→server, **80** had a measurable first-pass hole —
> **50 of exactly 2 MSS (2,896 B), 30 of exactly 1 MSS, 0 ragged**, i.e. **1.625 MSS removed per
> drop**. The client→server direction is entirely ragged, so the defect is confined to the
> direction carrying the post-quantum bytes. Every existing guard passed, because wire frames were
> correctly ≤ 1514 B — the guards bound the frames, not the skb handed to the qdisc.
>
> **Consequence.** The defect roughly halves sensitivity to packet-count differences. The
> certificate result is a ~4-segment difference and **survives comfortably**. The key-exchange
> result is a ~1-segment difference and sits exactly in the range the artefact could mask, so it
> must be reported as **"NOT RESOLVED"** and never as **"no effect"**.

**This is why `cliff.db` exists and why it, not run 1, carries the key-exchange claim.** `cliff.db`
was collected after the fix. Its validity evidence, and the honest standing of each piece:

| Evidence | Standing |
|---|---|
| The guard's own read-back, in the database: `segmentation.guard = one_segment_per_skb/v1`, `applied`/`verified` both `true`, `tcp_min_tso_segs = 1` in both namespaces, `gso_max_segs = 1` on both veth ends — **identical in all 50 blocks** | **Re-derived from `cliff.db`.** |
| **Zero oversized frames at every MTU**: `max_packet_size` equals MTU + 14 exactly and never exceeds it, in all 3,750 measured trials | **Re-derived from `cliff.db`.** |
| A small, one-sided `netem_pkts − packet_count` residual (0 in 3,592 of 3,750, 1 in 151, 2 in 7, never negative) — the shape 1-MSS granularity produces, not run 1's two-per-drop pattern | **Re-derived from `cliff.db`.** |
| The drop-granularity gate itself: `check-env --full` drove 1 MiB each way through a 5%-per-direction link and measured **1 MSS in both directions** (server→client 20 of 21 measurable gaps single-segment; client→server 27 of 27) | **The gate was executed and it passed** — but it wrote no log, and the captures it measured have since been overwritten (§6, limitation 10), so this figure **cannot now be re-derived**. It rests on the record of the run, not on a re-readable artefact. |

The three re-derivable rows are consistent with 1-MSS granularity; none of them is the direct
measurement. A sceptic should be told exactly that.

---

## 4. A worked example — showing that the harness can measure an intervention

> **This section is a demonstration, not the project's contribution.** It exists to answer one
> question about the baseline: *given a candidate intervention, can this rig return a verdict a
> sceptic would accept?* To answer it, the most obvious intervention the evidence suggests was built
> and evaluated — lowering TCP's retransmission-timeout floor for the duration of the handshake — with
> a concurrent control, a pre-registration written before the run, and a zero-count safety kill
> switch. **The answer is yes**, including the uncomfortable part: the run refuted two of its own
> pre-registered claims (§4.5).
>
> **The project's optimisation is still to be designed and built by the author.** It is not this. Read
> this section as evidence about the *instrument*, and §5.2 for the narrow, separable thing the
> implementation of it does contribute (§4.2, which is a fact about Linux that anyone building a
> handshake-scoped timer will otherwise get wrong).

The evidence in §3 says the penalty is a **timer**, not bandwidth. The worked example therefore
targets the timer, because that is the intervention the baseline most obviously implies — which is
exactly what makes it a fair test of the instrument rather than a contribution in its own right.

### 4.1 What the worked example changes

For the duration of the handshake only, lower TCP's retransmission-timeout floor from Linux's
default **200 ms** to **8 ms** (`setsockopt(TCP_RTO_MIN_US)`; 8 ms is the smallest value this
kernel can express — `CONFIG_HZ=250`, 4 ms per jiffy, and anything rounding to fewer than two
jiffies is `EINVAL`), then **restore the kernel default before the socket closes**, so nothing
downstream of the handshake is exposed to an aggressive timer.

The scoping is the defensible part of the idea. An aggressive timer is dangerous in general
because a spurious retransmission wastes a packet and perturbs congestion state. Inside a
handshake flight the asymmetry is different: **the flight is the entire transfer**. There is no
queue of application data behind it to be throttled, the receiver discards duplicate bytes at the
TCP layer, and a missed recovery costs 200–600 ms while a spurious one costs a single packet. That
argument does not hold for general TCP, and the implementation does not apply it to general TCP.

### 4.2 Why the naive version does not work — the one part of this section that is more than a settings change

**Setting the floor on the accepted or connected socket does almost nothing**, and the reason is
that Linux does not floor the RTO directly. It floors the RTT **variance** term:

```
tcp_rtt_estimator():  first sample → rttvar = max(mdev, tcp_rto_min_us(sk))
                      later windows → rttvar decays toward mdev_max by a quarter per RTT window
RTO = srtt/8 + rttvar
```

A connection's first RTT sample is the SYN/SYN-ACK exchange — which has **already happened** by
the time `connect()` returns or `accept()` hands over a socket. Set the floor then, and `rttvar`
stays pinned at the *old* floor, and a handshake is far too short for the quarter-per-window decay
to work it down. Measured on this machine over loopback, floor 200,000 → 8,000 µs installed
**after** `accept`:

| Round trip | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|
| `tcpi_rto` (µs) | 204,000 | 156,000 | 120,000 | 92,000 | 72,000 | 56,000 |

It never reaches 8,000. A naive implementation would therefore measure as "the intervention does
nothing", and the wrong conclusion would look well supported.

**The working implementation installs the floor before the SYN exchange on both peers:** on the
**listening** socket before `accept` (accepted sockets inherit it), and on a socket created
before `connect` (`connect_with_floor`). It then **reads the value back** with `getsockopt` on the
accepted/connected socket and stores it per trial (`trials.client_rto_min_us`,
`server_rto_min_us`), so the dataset proves the floor rather than asserting it; a floor the kernel
refuses **fails the trial** rather than silently degrading into the control arm. With the floor
installed before the SYN, `tcpi_rto` is **8,000–12,000 µs from the first sample onwards** —
verified: effective RTO moves from **204 ms to 12 ms on both peers**.

That mechanism — *where in the connection's life the option has to be set, and why* — is the
non-obvious content, and it is the one part of this section that would survive outside it: anyone who
builds a handshake-scoped timer intervention, including the author's own, has to install it before
the SYN or measure a no-op. It is also the reason a per-socket option is used rather than a sysctl or an
`ip route` setting: `setsockopt` is per-trial by construction, so the arm can be interleaved inside
every netem block instead of being a run-level setting that a reviewer could attack as
time-confounded.

### 4.3 How the worked example is measured against a control

`results-arms.db`: **25 profiles × hybrid only × 2 certificates × depth 1 × 2 arms × 100
repetitions = 10,000 trials**, ~1.9 h.

- **Arm `base`** is today's behaviour, **byte-for-byte unchanged**: `pqbench-core` performs no
  `setsockopt` at all on this arm (one read-only `getsockopt`, so the floor each control trial ran
  with is still recorded). It is a *concurrent* control present in every cell, not a historical
  comparison against run 1.
- **Arm `rto_low`** installs the 8 ms floor as described in §4.2 and restores the default at
  handshake completion.
- The two arms are **interleaved inside each netem profile block and shuffled together**, so
  machine drift over a block cannot land on one arm and not the other.
- The key exchange is fixed to hybrid — what browsers actually ship — justified by run 1's
  unresolved key-exchange null, and the trial budget that frees pays for the second arm. Per-cell
  power is identical to run 1 (100 reps, 90 measured after warm-up).

### 4.4 What was pre-registered as success, and what as failure

Pre-registered, so that a null is a result rather than an embarrassment:

**Success.** Mean excess handshake time (per trial, against that cell's 0%-loss median) drops
materially in the `rto_low` arm at low RTT, where the 200 ms floor overshoots the path by orders
of magnitude; `P(excess > 150 ms)` — the fraction of handshakes that pay a timer — falls; and the
mechanism counters move for the stated reason (`tcpi_total_rto`, `tcpi_total_rto_time`).

**Failure, and it is a real possibility.** Retransmission *rates* should be unchanged between arms
— the intervention changes recovery **speed**, not loss incidence — so if rates move, something
other than the timer is being measured. And at 100/200 ms RTT the round-trip term dominates the
floor, so there should be **no difference there**; a difference at high RTT would mean the model is
wrong.

**The kill switch.** Run 1 saw **zero** retransmissions in its 0%-loss cells. Every arm therefore
keeps a 0%-loss cell at every RTT (20 cells in total). **Any non-zero `tcpi_dsack_dups` or
`tcpi_total_rto` in a zero-loss cell means the lower floor is causing harm** — a spurious
retransmission — and needs no statistical argument at all, because the baseline count is zero.
**It has since been read, and it is zero on every counter in both arms** (§4.5).

### 4.5 What the worked example returned — and what it is, and is not, evidence for

The sweep finished: **10,000 executions, 9,000 measured, 0 failures, 2 h 01 m.** Full write-up, with
every number re-derived from the database and its query printed: **`docs/RESULTS-ARMS.md`**.

**Safety first, because it was pre-registered first.** Across 900 measured clean-link handshakes per
arm at five round-trip times: **zero** spurious retransmissions, **zero** retransmissions of any kind,
**zero** timeouts, **zero** duplicate-ACKed bytes — in **both** arms. The kill switch passed on every
counter, and it needed no statistics to do so, because the baseline count was zero.

**The primary contrast.** On 3,600 measured lossy trials per arm, mean excess handshake time falls
**27.59 ms → 16.99 ms, −10.60 ms, a 38.4% reduction, bootstrap 95% CI [5.2, 16.0] ms** (analytic
Welch agrees to three decimals). Medians do not move — **0.0187 → 0.0175 ms** — and that is correct
rather than disappointing: the intervention acts only on the tail, and only on handshakes that
actually lost a packet. Retransmission *rates* are unchanged (13.47% vs 13.50%, z = +0.03), which was
the pre-registered validity condition: the change buys recovery speed, not less loss.

**The run refuted two of its own pre-registered claims, and that is the most useful thing it did.**
The floor does **not** bind above 100 ms RTT — measured `tcpi_rto` is 304,000 µs in *both* arms at
100 ms and 604,000 in *both* at 200 ms, because Linux sets `rttvar = max(mdev, rto_min)` with
`mdev = 2·RTT` on the first sample, so the crossover is exactly 100 ms — and the gain that does appear
at high latency therefore comes from the **tail-loss-probe** timeout, where `rto_min` enters
*additively* and its delta is smallest at exactly 100 ms. Both errors belong to the pre-registration,
both are recorded rather than quietly dropped, and a rig that surfaces them is the point of this
section. `docs/RESULTS-ARMS.md` §7 and §10.4.

> **What this is evidence for: the instrument.** A candidate intervention was specified in advance,
> implemented, run against a concurrent control interleaved inside every netem block, gated on a
> zero-count safety check, scored against six pre-registered criteria, and reported with two of those
> criteria going against the pre-registration. That loop — not its outcome — is what §4 is here to
> show.
>
> **What this is not: the project's optimisation.** Lowering an RTO floor per socket is prior art
> (TCP-BPF, §5.1), the floor value 8 ms was never swept so it is this kernel's minimum rather than a
> tuned optimum, the effect is unproven at 20 and 100 ms individually, and nothing here observes what
> an aggressive timer does to application data after the handshake — the harness closes the connection
> at handshake completion and structurally cannot see it (§6, limitation 7). **The optimisation this
> entry will be judged on is still to be designed and built by the author**; §7.1 lists what it has to
> beat and what the rig will demand of it.

(*`docs/RESULTS-RUN-2.md` is a different, not-yet-written document: the post-fix re-run of run 1's full
grid, which is a **baseline** item — §7 row 2. Do not conflate the two.*)

---

## 5. Novelty, handled honestly

A judge who finds unacknowledged prior art will, correctly, discount everything else. So the prior
art comes first, in full, and the claim comes after it — narrowed to what survives.

### 5.1 What is already published or deployed

| Area | Who owns it | What they established | What it leaves open |
|---|---|---|---|
| **PQ-TLS network measurement** | Paquin, Stebila & Tamvada (PQCrypto 2020); Cloudflare's TLS post-quantum experiment (2021); Sosnowski et al. (CoNEXT-C 2023); Kampanakis & Childs-Klein (eprint 2024/176); Kampanakis & Aggarwal (NIST PQC 2024) | "Certificate not key exchange; tail not median", several with an almost identical network-namespace + veth + netem methodology. Paquin measured 16 IP packets for a large client flight vs 5 for ECDH and a 58% chance of a drop at 5% loss. | The **decomposition**. No one attributes the loss cost to a *specific flight*, and no one locates a crossing point. |
| **The headline aggregate** | Google / Chrome desktop telemetry | **4% median latency increase across all Chrome desktop TLS handshakes**, attributed in one sentence to the ClientHello splitting into two packets. | **Not one term of the 4% is published.** How much is bytes, how much is timer-driven recovery, how much is compute — all unpublished. |
| **The mechanism in prose** | David Adrian (Chrome TLS), `tldr.fail` | The split, and the class of servers that assume one `read()` returns a whole ClientHello (8 named products; Cloudflare measured <0.34% of origins failing). | The fast-retransmit failure on the first flight is, as far as this survey found, **nowhere in print**. |
| **Tail-loss probing / ack elicitation** | **RFC 8985 RACK-TLP**; **Flach et al., "Reducing Web Latency: the Virtue of Gentle Aggression", SIGCOMM 2013**; RFC 3042; RFC 5827; RFC 9002 §6.2.4 | The primitive, completely. Flach's *Reactive* is deployed on Google frontends across hundreds of billions of flows (p90 −43/−65/−18 ms). Standardised as TLP and **already enabled on the measuring kernel**. The dummy-packet-to-elicit-ACKs primitive is also **patented** (US 11902207 / 12445254; US 8819512 / 9246636). | Nothing this project claims. It is an ablation arm, never the contribution. |
| **Per-socket / per-connection RTO tuning** | **TCP-BPF (Brakmo, netdev 2.2, 2017)** — `BPF_SOCK_OPS_TIMEOUT_INIT`, `bpf_setsockopt(TCP_BPF_RTO_MIN)`, deployed at Google; **Vasudevan et al., SIGCOMM 2009** (eliminating the minimum RTO, with a safety argument for datacenters); `ip route rto_min`, `net.ipv4.tcp_rto_min_us`, `tcp_metrics` | That an RTO floor can be set from connection context, and that it is safe **in a datacenter**. | These are mechanisms and static/administrative configurations, set at connection init from route or peer identity. None is **phase-scoped** — set for one flight and restored — and none derives the timer from the flight's own recoverability. |
| **Certificate-size mitigation** | Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs`, Google + Cloudflare, live in Chrome); Abridged Certs; suppressing intermediates; Trust Anchor IDs; KEMTLS | ~15 kB → <1 kB. Google, Cloudflare, AWS and Mozilla are all here. | A student should not enter this area. This project deliberately does not. |
| **Negotiation round trips** | Cloudflare key-share prediction (HelloRetryRequest 52% → 3.7%, **>150 ms off p90**, >1M domains); `draft-ietf-tls-key-share-prediction` | The largest measured latency effect in the whole industry corpus — and already solved twice. | Nothing. Do not reinvent it. |
| **Forward error correction for handshakes** | QUIC-FEC and TCP-IR drafts (both expired); Google's XOR FEC in QUIC, **removed because it measurably degraded YouTube** | That it does not work. | This project's own original plan was FEC, and the project **falsified it with its own instrument** (see §5.3). |

### 5.2 What this project adds that those do not

Stated narrowly, in descending order of confidence. **Items 1–3 and 5 are the baseline and are what
this entry rests on. Item 4 is about the instrument and about one fact concerning Linux — it is
explicitly not a claim to an optimisation.**

1. **The crossing point, measured on the wire.** ClientHello sizes of 220 / 1,372 / 1,404 B against
   an effective MSS of MTU − 52, with split thresholds at **MTU 1456 (hybrid)** and **1424 (pure
   ML-KEM)**, confirmed to the byte in all 20 verification cells and visible as a 3 → 4 packet
   transition in the capture. Nobody has published this. It is what lets an engineer predict the
   penalty for *their* client on *their* path, which is the thing a browser or VPN vendor needs and
   does not have.
2. **The threshold shape, with a placebo.** The penalty is a **step function of split state**, not
   a slope in MTU: +3.43 pp (z = 2.40) pooled on split state, against a classical control that
   moves −0.75 pp (z = −0.34) over the identical MTU range with the identical certificate;
   difference-in-differences +4.18 pp. The sign flip in Falcon across its own boundary
   (−1.0 → +2.0 → +4.5 → +3.0 pp) is the cleanest single demonstration.
3. **The mechanism, in print, with numbers.** The ClientHello is the one flight in a TLS 1.3
   handshake that cannot use fast retransmit, because fast recovery needs data after the gap and
   the ClientHello has none. The penalty is therefore a retransmission timeout, and that timeout is
   measured as `SRTT + max(2·SRTT, 200 ms)` — **224 ms at 20 ms RTT, 304 ms at 100 ms RTT** — not
   the 200 ms floor that is usually quoted. Cloudflare and Google hypothesised this loss mechanism
   in 2019 and wrote that *"a repeat of this experiment that includes collection of fine-grained TCP
   telemetry could confirm this hypothesis."* This is that telemetry.
4. **An instrument that can adjudicate an intervention, demonstrated once — plus one transferable
   fact about Linux.** Lowering an RTO floor per socket is **not novel**: TCP-BPF owns per-connection
   RTO and is deployed at Google (§5.1). What §4 contributes is not the idea but (a) the demonstration
   that this rig can score a candidate against a concurrent, interleaved, byte-for-byte-unchanged
   control with a zero-count safety kill switch, and surface its own pre-registration's errors while
   doing it; and (b) the measured fact that installing such a floor on the **accepted or connected**
   socket is a **no-op**, because Linux floors the RTT-*variance* term and a connection's first
   variance sample is the SYN exchange — with the decay table (204,000 → 56,000 µs, never reaching
   8,000) to prove it, and 204 ms → 12 ms once installed before the SYN on both peers. Anyone
   building a handshake-scoped timer, including the author's own future optimisation, gets that wrong
   by default and measures "no effect" convincingly.
5. **A set of corrections to widely repeated claims**, each with a control (see §5.3).

**What is deliberately not claimed here: an optimisation.** The competition asks for a novel or
substantial improvement, and this document does **not** put §4's timer arm forward as it. That arm is
a worked example against known prior art. The improvement is the author's to design, on top of a
baseline that has already located the bottleneck, priced it, and proved it can referee a candidate
(§7.1).

### 5.3 What this project has already falsified, including its own plan

Negative results are part of the contribution, and they are cheap to check:

- **ML-KEM-768's arithmetic is cheaper than X25519's** (9.4 µs vs 20.6 µs), so the "post-quantum
  key exchange is a compute problem" framing has the sign backwards. Meta's 40% CPU increase is a
  *hybrid* running both primitives, which Meta says itself.
- **The "memory bandwidth / cache / TLB bottleneck" for x86 ML-KEM is folklore.** Four targeted
  literature searches found no source that even asserts it. Tested locally with controls: evicting
  all of L1 and much of L2 costs encapsulation **34 ns of ~11,700 = 0.3%**; past L3 the one-time
  penalty is **+10,815 ns for ML-KEM and +11,092 ns for X25519 — indistinguishable**, i.e. it is
  cold-code and page-table refill shared by any library call. Without the X25519 control the same
  experiment reads "+204%, cache misses matter a lot". The claim appears to have been transplanted
  from FPGA/microcontroller accelerator literature, where memory genuinely is the constraint.
- **The high-concurrency throughput collapse is folklore**: AWS measured −2.3% worst case with a
  fresh handshake per request and **−0.05%** with normal connection reuse. Real throughput collapse
  belongs to SLH-DSA, a signature.
- **"IP fragmentation of the handshake" is the wrong layer.** TLS runs over TCP, which segments to
  the MSS. The pcaps show segmentation and no IP fragments.
- **Most scary popular numbers about congestion windows and throughput belong to ML-DSA (FIPS 204),
  not ML-KEM (FIPS 203).** ML-KEM's server contribution is 1,088 B, 7.5% of a 14,480 B initial
  window; ML-DSA-44 adds ~15 kB and crosses it.
- **The project's own original plan was falsified by its own instrument.** The plan was a
  forward-error-correction layer for the key exchange. Two independent reasons killed it: the
  problem does not exist (the key-exchange flights never cross the initial window), and the
  mechanism could not have worked anyway — parity bytes written into the same TCP byte stream
  travel *behind* the hole they repair, and TCP's in-order delivery will not hand them to the peer
  until the missing bytes have themselves been retransmitted. A userland FEC layer over one TCP
  connection can never repair earlier than TCP does; it can only add bytes, and therefore loss
  exposure. Google independently removed XOR FEC from QUIC because it degraded YouTube.

### 5.4 The honest overall assessment

Four candidate contributions were generated and adversarially reviewed against this prior art.
They scored **18, 15, 13 and 12 out of 30**, with a best novelty sub-score of **5/10**. That
review is in `docs/RESEARCH-DIRECTION.md` and is not hidden here. The measurement layer of this
project is best described as **replication with the standardised algorithms** (ML-KEM and ML-DSA
rather than the Round-3 candidates in earlier work), and saying so first is what buys credibility
for the parts that are new: the crossing point, the threshold shape with its placebo, the
fast-retransmit mechanism with measured timer values, and the corrections in §5.3.

**And the honest statement about the optimisation, since the brief turns on it.** §4's timer arm is
**not** claimed as the substantial improvement the competition asks for: its mechanism is prior art,
its floor value is this kernel's minimum rather than a tuned optimum, and its safety argument stops at
the handshake's last byte. It is in this document because the rig's ability to referee an intervention
is itself part of the baseline's value. **The improvement is unbuilt and is the author's own work.**
A judge should read §1–§3 as the finished part, §4 as the instrument working, and §7.1 as the
statement of what remains — not as a gap being papered over.

---

## 6. Limitations

Stated here so that nobody has to find them.

1. **Run 1 is pre-fix data, and its key-exchange result is unresolved — not null.** Full detail in
   §3.6. The two-segment drop granularity halves sensitivity to exactly the one-segment difference
   the key exchange makes. The certificate result (~4 segments, z = 5.75) survives; the
   key-exchange comparison must be reported as **NOT RESOLVED**. `cliff.db`, which carries the
   key-exchange claim, is post-fix and its granularity gate passed.
2. **The validity gate passed, but it left no artefact.** `check-env --full`'s drop-granularity
   self-test **has been executed on this machine, under root, and it passed** (1 MSS in both
   directions: server→client 20 of 21, client→server 27 of 27). Its console output was not captured
   to any file, and the captures it measured are gone (limitation 10), so the pass is recorded rather
   than re-derivable. What *is* re-derivable from `cliff.db` is the guard's own read-back in all 50
   blocks, zero oversized frames at every MTU, and a one-sided netem-counter residual (§3.6). A
   reviewer will ask for the log; re-running the gate with its output captured is cheap and is the
   first thing to do. **Do not restate this as "the gate has never been run" — that was true of an
   earlier version of this project and is no longer true.**
3. **The ClientHello here is minimal, not browser-realistic.** This rig's rustls client sends
   220 / 1,372 / 1,404 B. Real Chrome ClientHellos have been measured at ~1,700–2,117 B, and
   OpenSSL 3.5 defaults produce 1,699 B. **Consequence: at MTU 1500 nothing in this project splits,
   while Chrome's population does.** The result therefore transfers to Chrome **by argument**, not
   yet by measurement — the argument being that the mechanism depends only on ClientHello size
   versus MSS, and a padded-ClientHello arm would test it directly. This is the single biggest gap,
   and §7 ranks it first.
4. **Per-cell sample sizes do not support per-cell percentiles.** At n = 90 per cell with a
   ~10–15% hit rate there are only ~9–13 events per cell; a bootstrap CI on one such cell came out
   as [9.3, 108.5] around a 46.2 ms mean. Cells are therefore treated as **strata, not units of
   inference**, and pooled, cell-stratified estimators with trial-level bootstrap CIs are used
   throughout. Retransmission *rate* is a weak endpoint (the harness resolves about 1.55 pp at full
   sample) and is used as a mechanism cross-check, never as the primary outcome for the
   optimisation.
5. **The uniform grid over-weights high RTT.** 68.8% of the grid's total excess latency sits in the
   200 ms cells purely because the grid weights latencies uniformly. Any pooled figure should also
   be reported reweighted to a realistic RTT mix and a realistic loss distribution, and it is.
6. **Emulated networks are not the internet.** netem's loss is independent and identically
   distributed per drop unit; real loss is bursty and tail-biased (Flach et al. measured the *x*-th
   packet of a burst as up to 2.4× more likely to be dropped). Every gain figure derived from an
   iid grid is optimistic by an unmeasured factor. There is no bottleneck queue, no cross traffic,
   no middleboxes and no real routers. The substrate is a WSL2 kernel over a veth pair; a reviewer
   should be expected to attack the substrate itself.
7. **The worked example's safety evidence stops at the handshake's last byte.** The clean-link half
   is now **measured**, not argued: zero spurious retransmissions, zero retransmissions, zero
   timeouts and zero duplicate-ACKed bytes across 900 measured clean-link handshakes per arm
   (§4.5). What remains unmeasurable on this harness is the cost that matters most for deployment:
   the harness closes the connection at handshake completion, so it **structurally cannot** observe
   congestion-state damage to application data that follows. The zero-loss cells prove the
   intervention does not *create* retransmissions; they cannot prove it does not slow a subsequent
   download. Any optimisation the author designs will hit the same wall until §7 row 4 is built.
8. **Two regimes are entirely untested.** The server flight never reaches the initial congestion
   window (largest measured flight 7,789 B = 53.8% of 14,480 B), and TCP Fast Open is not enabled
   at all — so Meta's reported TFO breakage is neither reproduced nor refuted here.
9. **Scope of the deployment claim.** The phase-scoping argument (the flight is terminal, nothing
   is queued behind it) weakens for stacks that put HTTP/2 SETTINGS in the 0.5-RTT slot or send
   half-RTT tickets when accepting 0-RTT data. The claim is scoped to full 1-RTT handshakes with no
   0.5-RTT application data.
10. **`cliff.db`'s 4,500 packet captures no longer exist, and this is a real provenance defect.**
   `pcap_path` is derived from `run_id`, and `run_id` restarts at 1 in every database, so
   `results.db` run 1, `cliff.db` and the in-flight `results-arms.db` all claim the same 4,500
   filenames under `runs/1/pcaps/`. The arms run has overwritten cliff's. **Every pcap-*derived
   column* in `cliff.db` is still valid** — it was computed at capture time, and no claim in this
   document is affected — but nothing packet-level can be re-derived, which is why the
   drop-granularity gate (§3.6) and the tail-loss-probe explanation (§3.5) are marked as
   non-re-derivable. A naive re-analysis that trusted `pcap_path` would silently read a different
   experiment's packets. Two fixes, both cheap: derive the capture directory per database, and refuse
   to start a sweep into a non-empty capture directory. `docs/RESULTS-CLIFF.md` §5.1.

---

## 7. What would strengthen the baseline most, ranked

This is the **baseline's** to-do list. The author's own optimisation is §7.1 and is deliberately kept
out of this ranking, because it is a different kind of work: this table is about making the existing
claims true and general, not about adding a new one.

| # | Work | Why it matters most | Effort |
|---|---|---|---|
| 1 | **A padded browser-size ClientHello arm** (~1,700–2,100 B) across the same MTU sweep | Closes limitation 3, the biggest gap. It converts "the mechanism should apply to Chrome" into "the mechanism was measured at Chrome's ClientHello size", and it is what connects this project's numbers to Google's 4%. | ~1 day to implement a padding extension arm + ~1 h of sweep |
| 2 | **Re-run `check-env --full` with its output captured to a file, then re-run run 1's grid post-fix** into `docs/RESULTS-RUN-2.md` | Turns the key-exchange result from NOT RESOLVED into resolved either way, and gives the passing gate (limitation 2) the artefact a reviewer will ask for. | ~1 h for the gate (needs interactive sudo) + ~3 h of sweep |
| 2a | **Make the pcap directory unique per database, and refuse to sweep into a non-empty one** | Closes limitation 10. Until it is done, the *next* sweep destroys the previous one's captures — it has already happened once, to `cliff.db`. | ~1 h |
| 3 | **Render the figures, including a boundary figure, and keep publishing the databases** | The project's strongest result currently has **no figure at all**: `BoundaryQueries` is implemented and tested but has no renderer, and no real run's five standard figures have ever been rendered. All three datasets already ship compressed under `data/`; reproducibility is cheap credibility. | ~half a day |
| 4 | **A post-handshake arm**: an optional transfer (e.g. 64 kB server → client) after the handshake, reporting time-to-last-byte | Converts limitation 7 from an argument into a measurement. **Any** timer-side optimisation — §4's worked example and whatever the author builds — is un-deployable until this exists, because this is where an aggressive timer's real cost would show. | ~2 days of core work + a sweep |
| 5 | **Quantify Meta's TCP Fast Open regression** — enable `TCP_FASTOPEN` / `TCP_FASTOPEN_CONNECT`, add a PSK/resumption arm, sweep the same MTU × RTT grid | The highest novelty-to-effort ratio available in the *measurement* layer: a full extra RTT, reported by Meta in prose with **zero numbers**, reproduced by nobody. The existing instrumentation (`syn_to_synack_ns`, `tcp_connect_ns`, per-direction packet counts, pcaps) is already exactly what is needed. | ~2–3 days + a sweep |
| 6 | **Reach the initial congestion window**: `chain_depths: [1] → [1,3]` | One YAML line reaches a ~15,849 B depth-3 ML-DSA flight = 109% of the initial window — the **first** configuration in this project that overflows it, and the only place a *median* effect should appear. It also lets the KEM-vs-signature attribution be a measured decomposition rather than an argument. | one line + ~2 h of sweep |
| 7 | **A bursty-loss arm** (a bottleneck queue with a short limit, e.g. `tbf`, alongside netem loss) | Directly addresses limitation 6. Bursty tail-biased loss is the regime where a first-flight mechanism is most exposed, and an iid grid flatters it. | ~1 day + a sweep |

**The ordering principle:** items 1–3 are about whether the existing claims are *true and
transferable*; items 4–7 are about whether they are *general*. Do the first three before making any
claim to a judge.

### 7.1 The author's own optimisation — what the baseline demands of it

**Status: not designed, not built, not claimed.** This is the part of the entry the author intends to
do personally, and the honest position today is that the baseline exists and the optimisation does
not. What the baseline has already bought is a specification for it, and a referee for it. **The
operational recipe — how to add an intervention to this codebase, what to pre-register, what to gate on,
and which mistakes here produced wrong answers — is `docs/ADDING-AN-OPTIMISATION.md`.** The seven
constraints:

1. **It has to act on recovery, not on bytes and not on compute.** The measured budget over 13,500
   trials is 78.87% network RTT, 20.53% loss recovery, **0.65%** everything local — of which ML-KEM is
   8.60% (§3.1). A candidate that shaves the message or the arithmetic is optimising a term worth
   microseconds against one worth hundreds of milliseconds.
2. **It has to survive §5.1's prior art explicitly, in writing, before it is built.** Per-connection
   RTO tuning is TCP-BPF's (deployed at Google). Tail-loss probing is RFC 8985's and Flach et al.'s,
   and the ack-eliciting primitive is patented. Certificate size is Merkle Tree Certificates' ground.
   HelloRetryRequest is key-share prediction's, solved twice. FEC over one TCP stream is physically
   unable to repair earlier than TCP does. A candidate that lands in any of those needs a sentence
   saying exactly which sliver is left.
3. **If it touches a timer, it has to be installed before the SYN exchange** — on the listening socket
   before `accept`, and on a socket created before `connect` — and read back per trial, or it will
   measure as a no-op for the reason in §4.2. This is the single most expensive thing in this document
   to rediscover.
4. **It has to be pre-registered before the sweep runs**, in `configs/sweeps/sweep-*.yaml`'s header: the success
   criteria, the failure criteria that would refute the mechanism, and a **zero-count safety cell at
   every RTT**. §4 is the template, and §4.5 is the reason the template matters — two of its six
   criteria failed, and they only counted as findings because they were written down first.
5. **It has to be evaluated against a concurrent control interleaved inside every netem block**, never
   against a historical run, so machine drift cannot land on one arm. `recovery_arms` already does
   this shape; a new intervention should reuse it rather than invent a run-level flag.
6. **It must state which datasets it may be compared against.** Never pool pre-fix with post-fix
   (`segmentation_guard=one_segment_per_skb/v1` in `runs.notes` is the machine-checkable marker), and
   never compare across MTU rungs without the classical placebo that makes §3.4 a threshold result
   rather than a slope.
7. **§4's arm is available to it as a baseline to beat or as an ablation** — that is its proper use —
   **and not as the contribution.** If the author's optimisation ends up adjacent to it, the honest
   framing is "against a known static-floor ablation, the new mechanism does X".

**Cost of one verdict, for planning:** ~2 h of wall clock for a 10,000-trial two-arm sweep on the
reference machine, plus the analysis. That is the budget the baseline hands forward: a candidate
intervention can be specified in the morning and refereed the same day.

---

## Appendix — provenance

Every number above comes from one of: `results.db` (run 1, pre-fix, 15,000 trials),
`cliff.db` (post-fix, 4,500 trials, MTU sweep), local microbenchmarks on an i9-13900F through
aws-lc-rs 1.18.1, or the cited external source. **`results-arms.db` (10,000 trials, complete)
contributes to §4 only** — the worked example — and to no baseline claim anywhere in §1–§3.

Databases are opened read-only for analysis:
`sqlite3.connect('file:cliff.db?mode=ro', uri=True)`.

Supporting documents, baseline first: `docs/RESULTS-CLIFF.md` (**every `cliff.db` number in
§3.3–§3.5 re-derived with its query**; seven verdicts, five threats to validity, the pcap provenance defect, a
twelve-block query appendix) · `docs/RESULTS-RUN-1.md` (every run-1 number re-derived with a
provenance tag; §5 is the validity threat in full) · `docs/MLKEM768-BOTTLENECKS.md` (the bottleneck taxonomy with
REAL / CONDITIONAL / FOLKLORE / CONFLATED-WITH-ML-DSA verdicts, and §3's cross-reference against
this project's own data) · `docs/RESEARCH-DIRECTION.md` (prior art, the adversarial review, the
switch trigger) · `docs/DESIGN.md` §13 (31 numbered decisions) ·
`docs/IMPLEMENTATION-NOTES.md` (every bug found and fixed, with evidence) · `docs/HANDOFF.md`
(state, traps, and the handover checklist) · `docs/ADDING-AN-OPTIMISATION.md` (the recipe for the
author's own intervention) · `docs/SETUP-WSL.md`, `docs/MOVING-TO-MAC.md` and `docs/SETUP-MACOS.md`
(standing up or moving a machine) · `pqbench/codenames.py` (the single source of truth for display labels). **For §4's worked
example only:** `docs/RESULTS-ARMS.md` (its verdicts, re-derived with queries — an appendix to the two
results documents above) · `pqbench-core/src/rto.rs` (the intervention, with the decay table in its
module docs) · `configs/sweeps/sweep-arms.yaml` (the arms grid and its pre-registration, heavily commented).

Test state: **878 Python tests and 58 Rust tests passing**, `cargo clippy --all-targets -- -D warnings`
silent and `cargo fmt --check` clean — **re-run and confirmed on 2026-09-21** with no sweep in flight
(the suites are never run alongside a sweep, because a test suite contaminates a latency benchmark).
The Rust 58 is 46 unit tests plus 12 in `tests/loopback.rs`; statically there are 59 `#[test]`
attributes in `pqbench-core`, of which 58 compile on Linux and 52 on macOS, where the measurement path
does not exist (`docs/MOVING-TO-MAC.md` §1.2). Python: 742 test functions across 20 files, which
`pytest.mark.parametrize` expands to the 878.
