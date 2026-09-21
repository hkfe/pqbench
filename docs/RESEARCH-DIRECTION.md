# Research direction: what to build next

Status: decision document. Written after (a) the first ~9,500 clean trials of the 15,000-trial
grid, (b) a prior-art scout pass, (c) a per-trial pcap mechanism analysis, (d) a harness
feasibility audit, and (e) four independently generated candidate contributions, each
adversarially reviewed. One primary direction is named. The other three are not fallbacks;
one narrowed piece of one of them is.

> ### ⚠ PARTLY SUPERSEDED — read this before quoting §1, §2, §4 or §6.
>
> This document was written mid-run-1. Its empirical framing has since been overtaken twice, and its
> answer to "what is the contribution?" has been overtaken once (point 3).
>
> **1. Its numbers are partial-run.** §1, §2's budget note and §4 quote the first 9,501 clean trials:
> hybrid +0.29 pp (z = 0.21), pure PQ +0.96 pp (z = 0.68), certificate +4.71 pp (z = 4.15), 2,160
> zero-loss trials. The **finished** run gives **+0.56 pp (z = 0.81)**, **+0.67 pp (z = 0.97)**,
> **+3.24 pp (z = 5.75)** and **2,700** zero-loss trials. Quote `docs/RESULTS-RUN-1.md`, not these.
>
> **2. Its central conclusion — "the key exchange is free" — is no longer defensible, for two
> independent reasons.** First, run 1 is **pre-fix data**: `net.ipv4.tcp_min_tso_segs` defaulted to 2,
> so one netem drop removed 1.625 MSS on average, which roughly halves sensitivity to exactly the
> one-segment difference the key exchange makes. Run 1's key-exchange comparison must therefore be
> reported as **NOT RESOLVED**, never as "no effect", "free", "statistically indistinguishable" or "a
> publishable negative result". Second, `cliff.db` (post-fix, certificate held constant, MTU swept)
> shows the key exchange is **not** free: once a post-quantum ClientHello crosses the MSS the
> retransmission rate rises **+3.43 pp (8.50 % → 11.93 %)** while the classical control over the same
> MTU range stays flat (−0.75 pp), difference-in-differences **+4.18 pp**. The crossing happens below
> MTU 1456 (hybrid) and 1424 (pure ML-KEM) — inside ordinary VPN, tunnel and mobile MTUs. See
> **`docs/RESULTS-CLIFF.md`**.
>
> **Every sentence in §1 and §4 that reads "the key exchange has no network effect" should be read as
> "at MTU 1500, on a harness with halved sensitivity, no effect was resolved."** The clause "even a
> 1,404-byte post-quantum ClientHello still fits one 1,448-byte segment" is the true and load-bearing
> part — it is a statement **about MTU 1500 specifically**, and `cliff.db` is what happens when you
> move the MTU.
>
> **3. Its §2 recommendation and its §6 pitch are superseded on the question of what the project's
> contribution is.** §2 recommends building HS-RTO — a handshake-scoped, flight-aware
> retransmission-timeout policy — and §6 pitches it in the first person. What was built afterwards is
> the **minimal** version of that idea and nothing more: the `rto_low` arm, a handshake-scoped floor of
> 8 ms measured against an interleaved control (`docs/RESULTS-ARMS.md`). **That arm is a worked example,
> not the project's optimisation.** Its mechanism is prior art (per-socket RTO tuning — §5.2), its floor
> value was never swept, and it exists as evidence that the harness can referee an intervention against
> a control. **The optimisation this project will be judged on is still to be designed and built by the
> author, and nothing in §2 or §6 settles what it is.** Read §2 as *one* candidate — a well-specified
> one whose minimal form has now been measured, and whose actual novelty claim (§2.2's flight-aware
> policy, as against a single static floor) remains untested. §2.3's first claim — that the cost is a
> timer artefact rather than a bandwidth problem — belongs to the **baseline** and stands; it is now
> measured directly in `docs/RESULTS-CLIFF.md`.
>
> **What in this document still stands, and is why it is still in the reading order:** the prior-art
> survey (§2.3, §5.2), the FEC post-mortem and its in-order-delivery argument, the harness feasibility
> audit, the thin-stream dead end, and the adversarial review's scores. The current state of the
> project is in `docs/HANDOFF.md`; the competition argument is in `docs/STRIPE-YOUNG-SCIENTIST.md`; the
> procedure for designing and building an intervention of your own is
> `docs/ADDING-AN-OPTIMISATION.md`.

---

## 1. Where the project stands

The harness works and it has already produced a real, coherent result: across 9,501 clean
trials in 18 of 25 (latency x loss) cells, the median TLS 1.3 handshake is *exactly one RTT*
for all 30 (latency x kex x cert) combinations, there are zero HelloRetryRequests, and the
three key exchanges — X25519, X25519MLKEM768, MLKEM768 — are statistically indistinguishable
**at this grid's fixed MTU of 1500, on a harness whose sensitivity was later found to be halved**
(hybrid +0.29 pp on retransmission rate, z=0.21; pure PQ +0.96 pp, z=0.68 — **NOT RESOLVED, not a
null**; see the banner above), because
even a 1,404-byte post-quantum ClientHello still fits one 1,448-byte segment. *Lower the MTU and it
does not: `cliff.db` measures +3.43 pp once the ClientHello splits.* What *is*
significant is the certificate: ecdsa_p256 10.63% of lossy handshakes retransmit versus
mldsa44 15.34% (+4.71 pp, z=4.15), 16 versus 24 packets, and the penalty when it lands is one
retransmission timeout — measured to be `SRTT + max(2*SRTT, 200 ms)` to within 3-5% across a
3x range of RTO, *not* the 200 ms floor — worth +4.8 ms at 0 ms RTT rising to +458-612 ms at
200 ms RTT. At 0% loss, 2,160 trials produce literally zero retransmissions and identical
medians. **The original plan — a forward-error-correction layer for the key exchange, slotted
in behind `trait Transport` — is no longer justified, and for two independent reasons.** First,
the problem it targets does not exist: the key-exchange flights never cross the initial
congestion window and never move the median. *(They do move the loss rate — but only below the MTU
at which the ClientHello splits, which FEC would not have helped either; `docs/RESULTS-CLIFF.md`.)*
Second, and more damagingly, the
mechanism could not have worked even if the problem had existed: parity bytes written into the
same TCP byte stream travel *behind* the hole they repair, and TCP's in-order delivery will not
hand them to the peer's transport until the missing bytes have themselves been retransmitted —
so a userland FEC layer over one TCP connection can never repair earlier than TCP does. It can
only add bytes, and therefore loss exposure. That is a result, not a setback: the project
falsified its own planned contribution with its own instrument, on evidence, before spending
six weeks building it, and in doing so located the real cost — the certificate, only under
loss, in the tail, and driven by a *timer* rather than by bandwidth. That relocation is what
the rest of this document builds on.

Read this next to §5 before you start: the reviewers did not find a strong proposal. They found
one grudging pass and three rejections, and they found real defects in the shared evidence base
(§5.1) that must be fixed before *any* of it is built on. The recommendation below is the
least-bad path, chosen because its central claim is the only one that survived contact with the
Linux source, and because its evaluation is also the evaluation of the backup.

---

## 2. THE RECOMMENDATION AS WRITTEN — build HS-RTO

> **Superseded as a verdict on the contribution; kept as a candidate specification (see the banner,
> point 3).** Only the minimal form of what follows was built — an 8 ms handshake-scoped floor, run as
> the `rto_low` **worked example** in `docs/RESULTS-ARMS.md` — and that arm is explicitly not the
> project's optimisation. The flight-aware policy specified in §2.2 has never been implemented or
> measured. The author's own optimisation is still to be designed, and this section is one input to
> that decision rather than the decision itself. Note also that §2.2's model is now known to be wrong
> in one respect that any successor must account for: `rto_min` floors the **RTT-variance** term, so it
> stops binding the RTO above exactly 100 ms RTT, and the gain measured at high latency came from the
> tail-loss-probe timeout instead (`docs/RESULTS-ARMS.md` §7, §10.4).

**HS-RTO: a handshake-scoped, flight-aware retransmission-timeout policy for the post-quantum
authentication flight.**

One sentence: because a TLS endpoint knows, at the instant it writes an authentication flight,
exactly how many segments that flight is, that it is the whole of the transfer, and that it is
terminal, it can compute a retransmission timer for the duration of that one flight that is
*derived from the flight's own recoverability* rather than from RFC 6298's single-sample
variance inflation — and then restore standard behaviour the moment the handshake completes, so
nothing after the handshake is exposed to the aggressive timer.

### 2.1 Why this is the lever, in one paragraph of mechanism

Linux gives a fresh connection exactly one RTT sample (the SYN/SYN-ACK exchange), so RFC 6298
sets `rttvar = m/2` and the first RTO becomes `SRTT + 4*rttvar = 3*SRTT`, floored at 200 ms.
That is precisely the measured penalty unit, and it is wrong in two different regimes for two
different reasons. At low RTT the *floor* dominates and overshoots the path by 200-400x: a
0 ms-RTT path pays 204 ms for one lost segment. At high RTT the floor is irrelevant and the
*variance estimate* dominates: at 200 ms RTT the RTO is ~604 ms, i.e. ~3x the path RTT, entirely
because rttvar was invented from one sample on a path whose measured jitter is zero. A single
static `rto_min` fixes only the first regime — and the reviewers measured that a static 8 ms
floor on both sockets removes 20.0% of all measured excess latency for free, which is the
baseline this project must beat. The second regime is where an algorithm is needed, and it is
where 68.8% of the grid's excess latency currently sits. Two further facts make the policy
flight-aware rather than a single number: (i) `tcp_rto_min_us(sk)` appears *inside* Linux's TLP
probe-timeout formula (`tcp_output.c`: `PTO = (srtt>>2) + (packets_out == 1 ? tcp_rto_min_us(sk)
: TCP_TIMEOUT_MIN_US)`, capped by `rto_delta`), so lowering the handshake's rto_min does not
merely lower the timer floor, it un-degenerates TLP for exactly the single-segment flights where
no SACK is physically possible; and (ii) whether ACK-based recovery is available at all is a
function of the flight's segment count, which is a *certificate* property — the 756 B ECDSA
depth-1 flight and the 220-1,404 B ClientHello are one segment (timer-only, 100% of their
losses are whole-flight tail losses), while the 6,701-7,789 B ML-DSA flights are 5-6 segments
(RACK can recover a mid-flight hole from a single SACK in ~min_rtt/4). **The post-quantum
certificate therefore changes which loss-recovery mechanism is available to the handshake at
all — and that, not the byte count, is the paper's spine.**

### 2.2 The algorithm (write this down before you code it)

At the moment an endpoint is about to write a flight it knows `B` (flight bytes, exactly),
`MSS` (TCP_MAXSEG), `SRTT` and `RTTVAR` (TCP_INFO on the accepted socket / post-connect socket),
and `min_rtt`. Define `n = ceil(B/MSS)`.

```
phase 1 (flight-local timer), computed once per flight:
  disp  = max(RTTVAR_observed, jitter_floor)        # observed dispersion, not m/2
  base  = SRTT + 4*disp                            # RFC 6298 form, honest variance
  if n == 1:                                       # no SACK is physically possible;
      r = clamp(base, r_lo, 200ms)                 # the timer is the ONLY recovery path,
      # and r also sets TLP's PTO, so the probe becomes useful
  else:                                            # RACK covers mid-flight from 1 SACK;
      r = clamp(base + reo_margin, r_lo, 200ms)    # the timer only has to cover tail loss,
      # so be less aggressive here and buy safety
  setsockopt(TCP_RTO_MIN_US, r)                    # per-socket, ~4 ms quantised, >=5 ms
phase 2 (on handshake completion):
  setsockopt(TCP_RTO_MIN_US, kernel_default)       # scope ends; application data unaffected
```

`r_lo` is the safety governor and is the scientific content of the policy, not a constant:
it is the smallest timer for which the *expected* cost of a spurious retransmit (one duplicate
segment, plus a cwnd reduction that Linux's DSACK/F-RTO undo path may or may not reverse) is
below the expected saving. The asymmetry that makes an aggressive timer defensible *only inside
a handshake* is that the flight is the entire transfer: there is no queue of application data
behind it to be throttled while the flight is outstanding, and the receiver discards duplicate
bytes at the TCP layer, so a spurious retransmit during the handshake costs one packet and a
recoverable congestion-state perturbation, whereas a missed one costs 200-600 ms. State that
asymmetry explicitly, then *measure* both sides of it (§2.5, safety arm).

The two branches are what make this a policy rather than a sysctl: a single global `rto_min`
cannot be simultaneously right for a 1-segment ECDSA flight at 0 ms RTT (where you want the
most aggressive legal timer, because it is also TLP's PTO) and a 6-segment ML-DSA flight at
200 ms RTT (where RACK already handles mid-flight loss and an over-tight timer buys spurious
retransmits for nothing). The policy is also *phase-scoped*, which no deployed mechanism is.

### 2.3 Novelty claim, stated narrowly enough to survive

Claim exactly three things, in this order:

1. **Mechanism finding (the strongest and most citable).** The loss cost of a post-quantum TLS
   authentication flight is a *retransmission-timer artifact*, not a bandwidth problem: it is
   one first-RTO, that RTO is `SRTT + max(2*SRTT, 200 ms)` rather than the 200 ms floor, and
   which recovery mechanism is even available is set by the flight's segment count, which the
   certificate choice determines. Corollary, and this is the headline: shrinking the ML-DSA
   chain all the way to ECDSA size — a bound no compression, abridgement or Merkle-tree scheme
   can beat — removes only ~34% of the measured added latency and leaves a floor that is
   ~100% timer-driven, because the flight it produces is one segment and one segment can never
   be recovered by ACK evidence. This is a direct, evidence-backed critique of the entire
   certificate-size agenda, and nobody has published it.
2. **Algorithm.** A handshake-scoped, flight-aware timer policy derived from quantities only the
   handshake knows (exact flight length in segments, that the flight is complete and terminal,
   the first RTT sample and observed dispersion), with an explicit asymmetric cost model and a
   defined end of scope at handshake completion.
3. **Result.** That policy beats the best single static configuration on held-out cells,
   specifically in the high-RTT regime where the static floor is provably inert — or it does
   not, which is also a publishable answer (see §3's trigger).

**Closest prior work, which you must cite first and distinguish honestly:**

- **TCP-BPF (Brakmo, netdev 2.2, 2017)** — `BPF_SOCK_OPS_TIMEOUT_INIT` sets the initial RTO
  per connection and `bpf_setsockopt(TCP_BPF_RTO_MIN)` the floor, from connection context,
  deployed at Google. *This is the dangerous one.* Your delta: it is a mechanism for expressing
  a policy, not a policy; it is set at connection init from the *peer's identity/route*, not
  from the flight's own recoverability; and it is not phase-scoped.
- **Vasudevan et al., "Safe and Effective Fine-grained TCP Retransmissions for Datacenter
  Communication", SIGCOMM 2009** — eliminating the minimum RTO, with a safety argument. Your
  delta: they argue safety from the datacenter environment; you argue it from the *object*
  (a terminal handshake flight with nothing behind it), which extends the argument to the wide
  area where they could not go.
- **`ip route ... rto_min`, `net.ipv4.tcp_rto_min_us`, `TCP_RTO_MIN_US`, `tcp_metrics`** — the
  static/administrative and per-destination-cached versions. These are the ablation arms.
- **RFC 8985 RACK-TLP; RFC 3042 Limited Transmit; RFC 5827 Early Retransmit; Flach et al.,
  "Reducing Web Latency: the Virtue of Gentle Aggression", SIGCOMM 2013 (Reactive *and*
  Proactive); RFC 9002 §6.2.4 (QUIC PTO PING probes).** These own the *ack-elicitation*
  primitive completely — Reactive is sender-side-only probing of an application-limited tail,
  published 2013, standardised as TLP, and already enabled on your kernel. Do not claim it.
  It is an arm (§2.5) and a secondary finding, never the contribution.
- **RFC 6298 §2.2/§5** — the single-sample `rttvar = m/2` initialisation you are second-guessing.
  Be explicit that you are not proposing to change RFC 6298 for general TCP; you are proposing
  a scoped override for one identifiable object.
- **PQ-side measurement**: Paquin/Stebila/Tamvada (PQCrypto 2020), Kampanakis & Childs-Klein
  (eprint 2024/176), Kampanakis & Aggarwal (NIST PQC 2024 TTLB paper), Sosnowski et al.
  (CoNEXT-C 2023), arXiv 2603.11006, arXiv 2604.24869. All of these already publish
  "certificate not key exchange, tail not median", several with the same netns+veth+netem
  methodology. Your grid is **replication with standardised algorithms**. Say so first; it buys
  you credibility for the part that is new.

### 2.4 Implementation, in this codebase, in order

**Phase 0 — validity gate (~2-3 days, needs root, run only after the sweep finishes). Do not
skip this; three of four reviewers independently flagged it, and one measured it.**
- The drop unit in the current data is 2 x MSS, not 1: hole start offsets are even multiples of
  MSS in 118 of 121 observed gaps, and the modal gap size is exactly 2 MSS. The most likely
  cause is GSO super-skbs being dropped whole by netem, i.e. `pqbench/netns.py::_offloads_off()`
  is not effective on the path netem actually sees (root-ns `tcp_min_tso_segs=2`;
  `veth_xmit` segments *after* the qdisc, so wire frames are still 1514 B and the
  `MTU_OVERSIZE` guard passes — the harness structurally cannot self-detect this). Check
  `ip netns exec ns_server ethtool -k veth-s`, add the sender-side clsact mirror tap from
  `docs/research/pcap-analysis.md` §1.3, and re-run one cell. Until this is settled, every
  erasure-burst constant and the whole `C(ACK budget)` curve is suspect.
- `runs.environment_json` currently records 24 keys including `initcwnd` but **no TCP sysctls**
  (verified). Add a `snapshot_tcp_sysctls()` capture of at least `tcp_recovery`,
  `tcp_early_retrans`, `tcp_sack`, `tcp_dsack`, `tcp_autocorking`, `tcp_min_tso_segs`,
  `tcp_rto_min_us`, `tcp_no_metrics_save`, plus per-veth offload state. "RACK-TLP is enabled"
  is currently an assumption in a document, on a 6.18 WSL2 kernel. Make it a recorded fact.
- Per-trial `/proc/net/netstat` deltas for `TCPLossProbes`, `TCPLossProbeRecovery`,
  `TCPTimeouts`, `TCPSpuriousRTOs`, `TCPDSACKRecv`, `TCPLostRetransmit`. This converts
  "83% of the cost is timer-driven" from an inference about magnitudes into an observation of
  which mechanism fired, and it is the single cheapest credibility purchase available.

**Phase 1 — instrumentation (~2 days, no behaviour change, ship and re-baseline first).**
- `pqbench-core/src/tcpinfo.rs` reads 8 of ~50 `tcp_info` fields. Add `tcpi_total_rto`,
  `tcpi_total_rto_time`, `tcpi_dsack_dups`, `tcpi_reord_seen`, `tcpi_bytes_retrans`, and move
  the length guard to the new deepest field (the kernel returns the full 280-byte struct here;
  libc 0.2.189 already declares them). `total_rto` is your mechanism outcome; `dsack_dups` is
  your safety outcome.
- Promote `rto_us` and `rttvar_us` to real `trials` columns — verified: they exist in
  `tcpinfo.rs` but there is no such column in the 88-column `trials` table, so they are only
  inside `client_json`/`server_json` today.
- DDL change means `SCHEMA_VERSION` 2 -> 3 in `pqbench/storage/repository.py:111`, and there is
  no migration path, so this is a **fresh database file**. Plan the cross-DB comparison up front
  and keep `results.db` untouched as the historical baseline.

**Phase 2 — the mechanism (~1 week).**
- New `transport.rs` impl, e.g. `TunedTcpTransport { policy: RtoPolicy }`. `CountingStream::
  get_ref()` already exists (currently `dead_code` outside tests) -> `as_raw_fd()` ->
  `libc::setsockopt`. `libc` is already a dependency; no new crates; `TrialResult.transport`
  records the arm for free. Forward `write_vectored` (see `counting.rs` module docs) or the
  server flight silently degenerates to one segment per TLS record.
- Server: set options on the `TcpListener` immediately after `bind()` in `handshake/server.rs`
  — verified that the accepted socket inherits them, which matters because the flight is written
  before you would otherwise get a chance.
- Client: `TcpStream::connect_timeout` has no pre-connect hook and applying the option
  post-connect is verified to lag by one RTT sample, so either accept that lag as a documented
  arm property or replace with `libc::socket` + `O_NONBLOCK` + `connect` + `poll`
  (~60 lines unsafe; `tcpinfo.rs::wait_readable` already establishes the poll pattern).
- Phase-2 restore (the scoping that is the novelty) goes at handshake completion in
  `handshake/{client,server}.rs`, before any post-handshake I/O.
- `main.rs`: add `--transport`, `--rto-policy`, `--rto-min-us`, `--probe <m>` and replace the two
  hard-coded `Box::new(TcpTransport)` sites (`main.rs:170` and `:188`).
- **Do not invoke `cargo` in `/home/heliosfr/pqbench` until the sweep finishes** —
  `target/release/pqbench-core` is the binary currently executing.

**Phase 3 — make the arm a per-trial factor, not a run-level setting (~1-2 days, mechanical).**
Add `recovery` to `pqbench/profiles.py` (`TrialConfig`, `cell_key`, `trial_key`),
`pqbench/sweep.py` (allowed keys ~L83, `cells()` ~L422, planner ~L450),
`pqbench/storage/models.py`, `pqbench/storage/repository.py` (DDL + version bump),
`pqbench/analysis/queries.py` (`CELL_FIELDS`, `ConditionKey`), `pqbench/plots.py`,
`pqbench/dashboard/data.py`, `pqbench/runner.py:381-417` (argv). `chain_depth` is the template
to copy. Per-trial matters: a sysctl or `ip route` arm would be run-level and time-confounded,
and a reviewer will attack that; `setsockopt` is per-trial by construction, which alone
justifies the Rust route over a 20-line Python shortcut.

**Phase 4 — runs and analysis (~1-1.5 weeks).**

### 2.5 Evaluation design

**Arms** (per-trial factor, interleaved inside every profile block):
1. `base` — today's stack. The control, present in every cell, never a historical comparison.
2. `static_lo` — one global aggressive `rto_min` on both sockets (the reviewers' 20.0%-for-free
   baseline). **This is the arm the contribution lives or dies against.**
3. `hsrto` — the derived, flight-aware, phase-scoped policy of §2.2.
4. `probe1` — a single proactive ack-eliciting record appended after the flight (the
   TLP/Reactive primitive, `m=1`). Included as an ablation and as the backup direction's
   arm, explicitly *not* claimed as novel.
5. `hsrto_probe1` — composition test.
6. `oracle` — the policy fed the cell's true loss rate and true RTT. Upper bound and estimator
   error budget, not a deployable arm.

**Grid.** latency {0,20,50,100,200} x per-direction loss {0,1,2,5}% plus the 0% no-harm cells x
cert {ecdsa_p256, mldsa44} x chain_depth {1,3} x arms, kex fixed to `x25519mlkem768` for the
main pass (justified **not** by a "measured null" — run 1's key-exchange comparison is NOT RESOLVED,
see the banner — but by hybrid being what browsers actually ship, which frees 3x the reps for the
second arm), with one small kex-crossed confirmation block at 50 ms to rule out an interaction.
`chain_depth: 3` is one YAML line, has **zero** trials in any existing DB, and is the only
configuration whose flight (14,761-15,849 B) crosses the initial window (14,480 B) — so it is
both a generality test and the only place a *median* effect should appear.
Budget note: keep the factorial honest. 6 arms x 5 latencies x 5 loss levels x 2 certs x 2 depths
= 600 cells; at 90 reps that is 54,000 trials (~10-12 h at the observed rate). If that is too
much, cut depth 3 to `{mldsa44} x {base, hsrto}` and drop the `hybrid` confirmation block first;
never cut the `base` or `static_lo` arms.

**Statistics — this is where the previous proposals were weakest, so be precise.**
- The harness resolves about **1.55 pp** on retransmission rate at full sample, and theory
  predicts ~1.7 pp for the key-exchange effect. So retransmission rate is a *weak* endpoint:
  use it only as a mechanism cross-check, never as a primary outcome. It is also mis-defined for
  any arm that adds bytes — `capture.py` classifies any duplicate byte range as a retransmit.
- With 540 trials per cell across 6 configs, **n = 90 per (cell, config)**. Per-cell p95 and p99
  are hopeless at n=90 with ~10-15% hit rate (~9-13 hit events per cell; the reviewers'
  bootstrap CI on one such cell was [9.3, 108.5] around a 46.2 ms mean). **Do not report
  per-cell percentiles as outcomes.** Cells are strata, not units of inference.
- **Primary outcome: mean excess handshake time per trial**, where excess = `handshake_ns` minus
  the per-(latency, kex, cert, depth) 0%-loss median, pooled over the lossy cells as a
  cell-stratified mean with a trial-level bootstrap CI, reported as an arm-vs-`base` paired
  difference within stratum. Pooling ~1,800-3,600 trials per arm-cert gives a standard error of
  roughly 3-6 ms against effects predicted at 10-20 ms, i.e. z >= 3. That is the powered contrast.
- **Co-primary: `P(excess > 150 ms)`**, a stratified binomial — the fraction of handshakes that
  pay a timer. This is the tail statement the percentiles cannot support at this n, and it is
  the number a reviewer actually wants.
- **Secondary (mechanism, must move for the stated reason):** `tcpi_total_rto`,
  `tcpi_total_rto_time`, netstat `TCPTimeouts`, `TCPLossProbeRecovery`, and the share of hit
  trials whose pcap-classified recovery is ACK-driven rather than timer-driven (re-run the
  existing hole/wave classifier, which had 0 false positives across 1,620 zero-loss trials).
- **Secondary (safety, must NOT move):** `tcpi_dsack_dups`, netstat `TCPSpuriousRTOs` and
  `TCPDSACKRecv`, median `handshake_ns`, and the 0%-loss cells, where 2,160 trials currently show
  zero retransmissions — so any spurious retransmit there is a pure harm signal with no
  statistical argument required.
- **Report both uniform-grid and RTT-reweighted pooling.** 68.8% of the grid's excess sits in the
  200 ms cells purely because the grid weights latencies uniformly; reweight to a realistic RTT
  mix (10-60 ms) and to the Mozilla loss distribution (67% of connections below 0.1% loss) and
  report both. A reviewer will do this to you otherwise, and the reweighting is exactly where
  `static_lo` looks best — so own it.
- **Hold cells out.** Fit any policy constant (`jitter_floor`, `r_lo`, `reo_margin`) on half the
  cells, then report the policy's regret against `oracle` and its margin over `static_lo` on the
  held-out half. This is what makes it an algorithm result rather than one more A/B.
- **Safety arm (strongly recommended, ~2 days of core work).** The harness closes the connection
  at handshake end, so it *structurally cannot* measure the one real cost of an aggressive
  timer: the congestion-state damage to the application data that follows. Add an optional
  post-handshake transfer (e.g. 64 KB server -> client) behind a flag and report time-to-last-byte
  for `base` vs `hsrto`. Without this, the safety claim is an argument; with it, it is a
  measurement, and it also connects the work to the TTLB literature (Kampanakis & Aggarwal).

### 2.6 Expected result, in measured units

- `static_lo` alone: the reviewers' read-only estimate is that a static 8 ms floor on both
  sockets removes **20.0%** of all measured excess, concentrated at 0-50 ms RTT. At 0 ms RTT,
  40% of hit trials currently pay a full ~204 ms RTO; those should become ~5-10 ms.
- `hsrto` over `static_lo`: the entire margin lives at 100-200 ms RTT, where the floor is inert
  and the RTO is ~3x RTT because `rttvar` was invented from one sample. Per tail event at
  200 ms RTT, `SRTT + 4*rttvar_observed` should be ~210-260 ms against a measured 604-616 ms,
  i.e. ~350 ms saved per event. **Pre-register this as the decisive contrast: `hsrto` beats
  `static_lo` by >= 10 ms in pooled mean excess at 100-200 ms RTT, and matches it within noise at
  0-20 ms.**
- Pooled over the lossy grid, mean added latency per handshake should move from the measured
  27.80 ms (ecdsa_p256) and 41.90 ms (mldsa44) to roughly 12-16 ms and 22-28 ms. The
  upper bound for *any* recovery-side intervention on this data is 12.12 / 25.83 ms (the
  "every timer loss recovers at feedback speed" counterfactual), so claim the range, not the bound.
- The comparison to quote in the abstract: **shrinking the ML-DSA chain all the way to ECDSA
  size buys 14.11 ms (34%) and leaves a floor that is ~100% timer cost; a scoped timer policy
  with zero added bytes buys at least as much, helps the classical baseline too, and composes
  with every certificate-size scheme.**
- Predicted median effect: **zero, everywhere except depth 3.** Say this in advance. It is the
  strongest falsification test you have, and depth 3 is the one place a median effect (the
  initial-window crossing) should appear at all — currently a projection with zero trials behind it.
- `probe1` is predicted to capture part of the tail-loss case for 22-88 bytes and to be
  *additive* with `hsrto` in the `n == 1` cells but not in the `n >= 6` cells.

---

## 3. Backup direction, and the trigger to switch

**Backup: FLARE-minimal — a single proactive, protocol-legal, semantically void record appended
after the server's Finished (and 1-2 middlebox CCS records after the ClientHello), turning
timer-driven tail recovery into ACK-driven recovery for ~22-88 bytes.**

This is arm `probe1` in §2.5, so **the primary's evaluation already builds the backup** — that is
the main reason it is the backup. Its defensible claims are narrow but real: bytes placed after
Finished cannot delay a Finished that TCP has already delivered in order, so a lost beacon is
free with respect to the primary metric; RFC 8446 §5.4 explicitly permits zero-length
`application_data` fragments and **no TLS library exposes them** (rustls's
`send_plain_non_buffering` refuses empty payloads), which is itself a reportable
implementation/standards gap; and beacons lift Linux's `packets_out == 1` cap on TLP's PTO, a
second, unclaimed mechanism. The write-up must front-load Flach et al.'s **Reactive** (not
Proactive) as the closest prior art, state that the primitive is standardised as TLP, enabled on
the measuring kernel, and even patented (US 11902207 / 12445254; US 8819512 / 9246636), and
reduce the claim to: proactive rather than post-timer, userspace rather than kernel, non-data
records rather than retransmissions, sized from the flight. Expect `m* = 1`, not 4; do **not**
hang the thesis on the `k* = dupthresh + burst - 1` formula, which is dupack-counting reasoning
that RACK does not use.

**Trigger to switch, decided by data, by end of week 3:** switch to the backup if, on the
held-out cells, `hsrto`'s pooled mean-excess margin over `static_lo` at 100-200 ms RTT is less
than 10 ms *or* less than 1.5x its bootstrap standard error (p >= 0.01) — i.e. if the derived
policy is not distinguishable from one global number, which is the primary's stated risk — **or**
if `hsrto` produces any nonzero `tcpi_dsack_dups` / `TCPSpuriousRTOs` in the 0%-loss cells, or
any time-to-last-byte regression in the safety arm. In that case the timer work becomes a
measured negative result and an ablation (which is publishable: "a scoped timer is not
distinguishable from a static floor, and here is why") and `probe1` becomes the contribution.

**Do not** switch to certificate-size work, flight re-segmentation, or FEC. §5 explains why.

---

## 4. What to do with the measurement work already done

Nothing is wasted; it changes role.

1. **It is the baseline.** Every arm is measured against an interleaved `base` arm in the same
   cells, but the existing 9,501 trials are the prior that says the harness is stable, that
   medians are exactly 1 RTT, and that 2,160 zero-loss trials produce zero retransmissions.
   That last fact is the most valuable single asset in the project: it is a no-harm control that
   needs no statistics, because the count is zero. Keep `results.db` frozen and untouched after
   the schema bump, and re-baseline a `base`-only block in the new DB to bridge the two.
2. **It is the motivation section**, and it should be presented as **replication with the
   standardised algorithms** (ML-KEM / ML-DSA rather than the Round-3 candidates in
   Paquin/Stebila/Tamvada), not as discovery. Three groups have published "certificate not key
   exchange, tail not median" with an almost identical netns+veth+netem methodology. Leading with
   it as new is the fastest way to lose a reviewer.
3. ~~**The publishable negative result, on its own**: *with standardised ML-KEM and ML-DSA, the
   key exchange is free and the signature is not.*~~ **WITHDRAWN — this was the document's biggest
   mistake and it is left here rather than deleted so nobody re-derives it.** Two things killed it.
   *(a)* Run 1 is **pre-fix**: at 1.625 MSS removed per netem drop the harness could not resolve a
   one-segment difference, so its key-exchange comparison is **NOT RESOLVED**, and a "publishable
   negative result" built on an unresolved null is not publishable. *(b)* `cliff.db` then **falsified
   the claim outright**: hold the certificate constant, sweep the MTU, and the key exchange costs
   **+3.43 pp (z = 2.40) once its ClientHello crosses the MSS**, against a flat classical control
   (−0.75 pp) — difference-in-differences **+4.18 pp**. What survives is the *conditional*: at MTU
   1500 all three ClientHellos fit one 1,448-byte segment and the KEM costs nothing measurable, while
   the certificate costs +3.24 pp (z = 5.75). **That conditional is the result — and "it depends on
   the path MTU, and here is the crossing point" is a far stronger paper than "stop worrying about the
   KEM" ever was.** See `docs/RESULTS-CLIFF.md` and `docs/STRIPE-YOUNG-SCIENTIST.md` §3.3. The FEC
   plan's abandonment does **not** depend on this item: it stands on the in-order-delivery argument in
   §1, which is about mechanism and not about effect size.
4. **The genuinely unpublished piece of the measurement work** is the per-trial pcap attribution
   of *which* loss-recovery mechanism fires on a post-quantum authentication flight, the
   finding that the penalty unit is one first-RTO of `SRTT + max(2*SRTT, 200 ms)` (fitted to
   3-5% across a 3x range, with the 200 ms-floor model wrong by 3.1x at 200 ms RTT), and the
   decomposition into timer-driven tail loss versus SACK-recoverable mid-flight loss. Publish
   that *after* Phase 0, with the netstat counters backing it, and with the `C(ACK budget)`
   curve either re-fitted properly or dropped (§5.1).

---

## 5. Risks, frankly

### 5.1 The shared evidence base has real defects. Fix these before building anything.

- **The 2-MSS drop lattice is probably a GSO artifact** (118/121 gap starts at even multiples of
  MSS; modal gap exactly 2 MSS). If so, every erasure-burst constant in the four proposals is
  fiction, and any mechanism that works by defeating a 2-MSS grouping works only in this harness.
  Phase 0 gates on this.
- **The `C(ACK budget)` curve is weak and may be an artifact.** n = 273 holes across 5 buckets,
  raw medians non-monotone (k=3 worse than k=2), and after removing confounds one reviewer got
  it down to 69 events in 3 cells with a *reversed* sign at fixed budget. Two proposals made it
  load-bearing. Do not. If you report it, re-fit it with the GSO bug fixed, with confounds
  (ClientHello loss, SYN retransmits, multi-event trials) excluded, and with CIs.
- **Kernel-behaviour claims that are refuted by the Linux source** (a reviewer checked v6.12):
  RACK's eligibility test `tcp_skb_sent_after()` has an explicit equal-timestamp sequence
  tie-break, so "all segments in a burst share an xmit timestamp therefore RACK is blind" is
  false; `tcp_rack_skb_timeout()` compares elapsed time against `rack.rtt_us + reo_wnd`, so RACK
  fires on the **first** SACK after ~min_rtt/4 with no dupthresh; and TLP-induced DSACKs are
  guarded twice against inflating `reo_wnd` (`FLAG_DSACK_TLP` plus the `reord_seen`
  precondition). Also `tcp_send_loss_probe()` already prefers new data over a retransmission.
  Any claim of the form "RACK/TLP cannot work here" must be verified against the source and
  against netstat counters before it is written down.
- **netem's loss is iid per drop unit; the real Internet's is not.** Flach et al. Figure 3 shows
  the x-th packet of a burst is up to 2.4x more likely to be dropped, "commonly at the tail".
  Every gain number derived from an iid grid is optimistic by an unmeasured factor, and any
  mechanism whose bytes live at the tail of the burst is most exposed. Add a bottleneck-queue arm
  (`tbf` with a short limit) alongside netem loss, or state the limitation prominently.
- **The substrate is a 6.18 WSL2 Microsoft kernel** over veth. Record everything (Phase 0),
  and expect a reviewer to attack the substrate itself.
- **The uniform grid over-weights 200 ms RTT** (68.8% of all excess). Always report a reweighted
  pooling as well.

### 5.2 Ground that is already taken — do not walk into it

- **All certificate-size mitigation.** Merkle Tree Certificates
  (`draft-ietf-plants-merkle-tree-certs`, Google+Cloudflare, live in Chrome, ~15 kB -> <1 kB),
  Abridged Certs (`draft-ietf-tls-cert-abridge`), suppressing intermediates (Kampanakis &
  Kallitsis CSCML 2022, `draft-kampanakis-tls-scas`), Trust Anchor IDs, RFC 7250 raw public keys,
  delegated credentials, KEMTLS/KEMTLS-PDK, MAYO/SNOVA. Google, Cloudflare, AWS and Mozilla are
  all in this area with drafts and deployments. A student should not enter it. The one small hole
  — nobody has published zlib/brotli/zstd ratios on real ML-DSA chains, everyone asserts
  incompressibility from first principles — is a table, not a thesis. Run it as a control arm
  and report it as a minor contribution.
- **FEC, in every form.** QUIC-FEC (`draft-michel-quic-fec`, expired), TCP-IR
  (`draft-flach-tcpm-fec`, expired 2014, one revision), and Google's XOR FEC in QUIC, **removed
  because it measurably degraded YouTube**. Plus the physics argument in §1. Cite the YouTube
  negative result if anyone asks why not FEC.
- **Ack-elicitation / dummy probes.** RFC 8985 TLP, RFC 3042, RFC 5827, RFC 9002 §6.2.4, Flach's
  Reactive (deployed on Google frontends, hundreds of billions of flows, p90 -43/-65/-18 ms) and
  Proactive. Also patented: US 11902207 / 12445254 claim sending "additional dummy packets to
  reach the expected number of packets for triggering the ACK response"; US 8819512 / 9246636
  claim one-byte probe segments to trigger SACKs. The primitive is not available as a novelty
  claim; only its placement, layer and sizing are.
- **Per-connection RTO from context.** TCP-BPF `BPF_SOCK_OPS_TIMEOUT_INIT` /
  `TCP_BPF_RTO_MIN` (Brakmo 2017, deployed at Google), Vasudevan SIGCOMM 2009, `tcp_metrics`,
  `ip route rto_min`. This is the primary's nearest prior art — see §2.3 for the delta that must
  carry the claim.
- **Record-size / flight re-segmentation for loss.** Cloudflare's dynamic TLS record sizing
  (2015) is a decade-old production instantiation *and Cloudflare reverted it*, i.e. the
  community already litigated the interior optimum and found it weak. Worse, the arithmetic
  fails: under the proposals' own fitted cost curve the objective is monotone increasing in
  segment count (4 exposures at the 0.33-RTO floor already exceed 1 exposure at 1.04), the
  existing data already show mean excess rising with segment count at 20/50/200 ms RTT
  (52.3 -> 114.9 ms at 200 ms), and "byte-neutral" is wrong by an order of magnitude (~74-93 B
  per extra segment, not 5 B). **Do not build flight re-segmentation.**
- **Thin-stream options are a verified dead end** on this kernel: `TCP_THIN_DUPACK` is gone
  (setsockopt returns 0, getsockopt always 0) and `TCP_THIN_LINEAR_TIMEOUTS` only affects retries
  2-6, which this data shows barely occur. Write it up as a negative result in one paragraph.

### 5.3 Risks specific to the primary

1. **The one that matters: a static `rto_min` may capture nearly all of the gain**, making the
   "algorithm" an engineering note. The design of §2.2 is specifically chosen so the margin lives
   at high RTT where the floor is inert — but that is a hypothesis, and §3's trigger exists
   because it may fail. Pre-register the contrast so the null is a result rather than an
   embarrassment.
2. **Safety may be unmeasurable in this harness.** The connection ends at the handshake, so cwnd
   damage to subsequent application data is invisible. Build the §2.5 safety arm or state the
   limitation loudly; do not claim safety you did not measure.
3. **Aggressive timers on real paths are genuinely dangerous**, and the literature knows it
   (Vasudevan's whole contribution is the safety argument). Your scoping argument — the flight is
   terminal and has nothing behind it — is good, but it weakens for HTTP/2 stacks that put
   SETTINGS in the 0.5-RTT slot and for servers that send half-RTT tickets when accepting 0-RTT.
   Scope the deployment claim to full 1-RTT handshakes with no 0.5-RTT application data.
4. **`TCP_RTO_MIN_US` is coarse** (~4 ms quantisation, EINVAL below ~5 ms), which bounds how
   aggressive the low-RTT branch can be and flattens the difference between nearby policy
   outputs. Verify the quantisation before fitting `r_lo` to a value the kernel cannot express.
5. **The client-side pre-connect hook** is real work (~60 lines of unsafe, or an accepted
   one-sample lag). The ClientHello is ~31% of the measured cost, so do not quietly drop it.

---

## 6. What to tell the supervisor (the two-sentence pitch)

> **SUPERSEDED — do not use the pitch below as written.** It is kept because it is the clearest
> one-paragraph statement of the *mechanism* argument, but two of its claims are no longer defensible:
> "nothing at all in the key exchange" is run 1's **NOT RESOLVED** comparison on pre-fix data (and
> `cliff.db` has since measured **+3.43 pp** once the ClientHello splits), and "So I am building HS-RTO"
> is not what the project claims. **The current pitch is baseline-first:**
>
> *"I built a rig that measures TLS 1.3 handshakes packet by packet across an emulated network grid,
> and used it to find that post-quantum key exchange has a threshold rather than a slope: it is free
> while its ClientHello fits one segment, and once it splits — below MTU 1456 for the hybrid, inside
> ordinary VPN and mobile MTUs — the share of handshakes that retransmit goes from 8.50 % to 11.93 %,
> +3.43 pp, while a classical control over the identical MTU range stays flat. The mechanism is that
> the ClientHello is the one flight in the handshake that cannot fast-retransmit, so every loss of it
> pays a 224–304 ms timer, which I measured directly. Separately, to show the rig can referee a fix and
> not just describe a problem, I ran one worked example — a handshake-scoped retransmission-timeout
> floor against an interleaved control, which removed 38.4 % of the excess handshake time and caught two
> errors in its own pre-registration. That example is prior art in mechanism and I am not presenting it
> as my contribution: the optimisation is what I am designing next, and the baseline tells me exactly
> what it has to beat."*
>
> The superseded original follows.

"My measurements show that post-quantum TLS costs nothing in the median and nothing at all in the
key exchange — the entire penalty is the certificate, it appears only under packet loss, and it
is one Linux retransmission timeout of `SRTT + max(2*SRTT, 200 ms)`, which means it is a
*timer* artifact rather than a bandwidth problem: shrinking the ML-DSA chain all the way to
ECDSA size, an upper bound no compression or Merkle-tree scheme can beat, removes only a third
of it and leaves a floor that is 100% timer-driven, because the flight it produces is a single
segment and a single segment can never be recovered by ACK evidence. So I am building HS-RTO, a
handshake-scoped, flight-aware retransmission policy that derives the timer from what the
handshake uniquely knows — the exact segment count of the flight, that the flight is the whole
transfer and is terminal, and the first RTT sample — and then restores standard behaviour at
handshake completion, and I am evaluating it against the honest baselines that would otherwise
kill it: a single static `rto_min`, an ack-eliciting probe, and a per-cell oracle."
