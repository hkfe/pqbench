# Fixing the PQ handshake-loss penalty for everyone, at the infrastructure level

**Status: research and ideation (2026-12-10). No new measurement was made for this document.** No VM command
was run, because a sweep was in progress. Every number carries one of these labels:

- **MEAS**: measured by pqbench. The source file is named.
- **DERIV**: derived from kernel source or an RFC, using the model in `SENDER-FIX-PROPOSAL.md` §2 and
  `WAVE3-RESEARCH.md` §3. Not measured.
- **EXT**: an external fact, with a source link (see §8).
- **SPEC**: speculation or a rough estimate. Treat it as a hypothesis to test.

The question: *which fix is deployable, does not break anything, needs no change on every client, and helps
every handshake, not just the rare 2-segment ClientHello tail loss?*

The short answer:

- **No single fix covers every loss event.** The losses split cleanly by *which host's timer* has to fire.
- **A server or edge operator can fix every loss whose recovery timer runs on the server**: the server flight
  tail, the SYN-ACK, and (through ack_hold2) the hybrid ClientHello tail. It can do this today, with stock
  kernels, using BPF sockops, tc-BPF and a TLS-library setting.
- **Losses whose timer runs on the client cannot be fixed by infrastructure alone.** These are the SYN, a
  single-segment ClientHello, and a ClientHello that loses both segments. They need the upstream Linux sender
  fix (the server-side package does not help them) or a change in a handful of browsers.

§1 sets out the cases, §2 lists the candidates, §3 evaluates each one, §4 ranks them, and §5 recommends what to
test before January 2027.

---

## 1. The loss events, and whose timer each one waits on

Forced-drop median excess, base arm, from `overnight/analysis-final.md` (M) (**MEAS**, n = 20 per cell):

| Loss event | Timer that must fire | Host | Base excess @20 / @100 ms | Best measured arm (excess) | Does that arm need the client? |
|---|---|---|---|---|---|
| Hybrid ClientHello **tail** (`ch_seg2`) | client TLP, re-armed by the server's partial ACK | client, steered by the server's ACK | 247 / 408 | ack_hold / ack_hold2: 44 / 210. tail_guard: 29 / 130 | ack_hold2: **no**. tail_guard: yes |
| Hybrid ClientHello **head** (`ch_seg1`) | client RACK, triggered by the server's SACK of the tail | client | 29 / 130 (already fast) | — | — |
| **Single-segment** (classical) ClientHello | client TLP (`packets_out == 1`, so +rto_min, capped by the RTO) | client | 227 / 307 | tail_guard 29 / 130; tlp_floor / rto_low 50 / 215 | **yes** for every arm |
| **Server flight tail** (`srv_tail`) | server TLP after the client's partial ACK (`packets_out == 1`) | **server** | 246 / 406 (classical and hybrid alike) | tlp_floor_cs / rto_low **server half**: 70 / 314 | **no**. tlp_floor_c (client only) = base, so the server half does all the work |
| ClientHello double loss (`ch_all_probe` / natural co-loss) | client RTO, then the partial ACK | client | slow-cluster median 498 / 618 (natural, N) | rto_low 256 / 613 (N); ack_hold2 617 at 100 (repair run) | partly |
| **SYN** | client initial RTO, 1 s (RFC 6298) | client | not measured (no forced SYN drop exists yet) | — | yes |
| **SYN-ACK** | server SYN-ACK RTO, 1 s; or the client's SYN retransmit, also 1 s | **server** (whichever fires first) | not measured | — | **no** |

Two facts decide the whole document:

1. **The server-flight tail is the same Linux bug as the ClientHello tail, with the roles reversed.** The
   client quick-ACKs the earlier server segments, the server is left with `packets_out == 1`, and its PTO
   gets `+ tcp_rto_min`, capped by an RTO re-armed at the partial ACK. Fixing it needs only the server, and
   the server half of tlp_floor_cs already does it (**MEAS**, 246→70 and 406→314). It is **not PQ-specific**:
   classical and hybrid flights pay the same 246 / 406 ms. For "helps all handshakes", that is an advantage.
2. **Single-segment and SYN losses wait only on client timers.** No server can make a client resend sooner:
   TCP has no NACK, and faking a SACK for data that never arrived would be lying to the sender. These events
   need a client-side change, or a different transport.

How often each event happens (natural GE burst-2 loss, overnight N, **MEAS**, about 790 trials per cell): at
5 % loss, "ClientHello-tail-only" is 1.0–2.9 % of trials and "server-tail-only" is 1.3–3.5 %. They are
**about equally common**, so a population fix has to cover both.

---

## 2. Candidate list (broad ideation)

| # | Candidate | Who deploys it | Layer |
|---|---|---|---|
| C1 | Upstream Linux sender fix (TLP after a prompt partial ACK: candidates A/B/C of `SENDER-FIX-PROPOSAL.md`) | kernel maintainers, then every OS vendor | client and server kernel |
| C2 | **ack_hold2 at the edge** (tc-BPF on the TLS terminator) | CDN / load balancer | server |
| C3 | **Server-side late TLP floor via BPF sockops** (`TCP_BPF_RTO_MIN`, scoped to the handshake flight) | CDN / load balancer | server kernel (no patch) |
| C4 | **Server flight-tail guard**: a tiny trailing record in its own segment (half-RTT data or early NewSessionTicket) | TLS library / CDN | server userspace |
| C5 | **SYN-ACK retransmit timer** via `BPF_SOCK_OPS_TIMEOUT_INIT` | CDN / load balancer | server kernel (no patch) |
| C6 | Blunt server `rto_min` (sysctl `tcp_rto_min_us`, or `ip route … rto_min`) | server admin | server kernel |
| C7 | Duplicating the last segment of each flight (tc-BPF clone) | either side | either |
| C8 | Making the ClientHello fit in one segment (trim extensions, key-share prediction, single share) | browsers / TLS libraries | client |
| C9 | QUIC / HTTP/3 migration | servers and browsers (mostly done) | transport |
| C10 | Browser tail_guard (relocated compat CCS) shipped in 3–4 browser TLS stacks | about 4 vendors | client userspace |
| C11 | PSH-aware first-flight ACK hold in the **receiver** kernel (a TLS-agnostic generalisation of ack_hold2) | kernel, then servers | server kernel |
| C12 | A TCPM "first-flight recovery" document: TLP.max_ack_delay = 0 during the first flight, plus guidance on SYN/SYN-ACK timers | IETF TCPM | standards |
| C13 | Peer-advertised ACK policy (the 2020 `TCP_BPF_DELACK_MAX` header-option design; draft-ietf-tcpm-ack-rate-request) | both ends | standards and kernel |
| C14 | IW / pacing changes for the server flight | server | server |

---

## 3. Evaluation

Each entry gives: deployers · reach · non-breaking? · losses covered · expected gain · risks and prior art ·
pqbench experiment.

### C1. Upstream Linux sender fix

- **Deployers:** netdev maintainers (Dumazet and Cardwell are the reviewers who matter for TLP), then
  distributions, Android GKI and cloud kernels.
- **Reach:** in the long run every Linux and Android sender. The roll-out is lopsided:
  - **Servers** run new kernels within 1–2 years.
  - **Android** devices get new kernel *features* only on new devices. A 2027 mainline feature (not a fix)
    would not be backported to existing GKI branches, so most phones would not have it before about
    2029–2030 (**SPEC**).
  - **Apple** clients do not need it: XNU anchors the PTO at transmit and does not re-arm it on a partial ACK
    (`SENDER-FIX-PROPOSAL.md` §2.5, source read).
  - **Windows** is unknown.
- **Non-breaking:** candidate A stays within an RFC 8985 MAY. B deviates from a SHOULD. C bets on the peer's
  delayed-ACK policy. The worst case of each is one spurious probe (bytes, not latency).
- **Losses covered:**
  - On clients: the hybrid ClientHello tail (A or B), and the single-segment ClientHello (C).
  - On **servers**, the same patch also covers the server-flight tail, because that is the same
    prompt-partial-ACK pattern. This is easy to miss and it matters: the server-kernel half of C1 is an
    infrastructure fix.
  - It does not cover the SYN.
- **Expected gain (DERIV):**
  - ClientHello tail: 240/400 → 62/302 (A) or 42/202 (B).
  - Classical single-segment ClientHello: 220/300 → 80/240 (C).
  - Server tail with A on the server kernel: about 62/302, close to the measured server floor (70/314).
- **Risks and prior art:**
  - The 2017 commit `ed66dfaf236c` exists to protect delayed tail ACKs, so maintainers may resist.
  - The gate fails on jittery paths (a 2.5 ms margin), which shrinks the real-world benefit.
  - The patch is untested, never even compiled.
  - Prior art: RFC 9002's handshake rule, and XNU's behaviour. No netdev proposal was found
    (`SENDER-FIX-PROPOSAL.md` §7; lore.kernel.org was not searched).
- **pqbench experiment:** as specified in `SENDER-FIX-PROPOSAL.md` §5. It needs a custom kernel in the VM, so
  it is **after January**. It is still the right long-term answer.

### C2. ack_hold2 at the edge

- **Deployers:** any TLS terminator with tc-BPF: a CDN edge, an L4 load balancer that terminates TCP (Katran
  does not, because it is L4 forwarding-only), or a Linux origin.
- **Reach:** every client whose sender re-arms the PTO on the partial ACK. That means Linux, Android and
  ChromeOS (**MEAS** on Linux 7.0), and Windows probably. It does nothing for Apple clients, which are already
  fine.
- **Non-breaking:**
  - The clean-link safety checks pass (Q1–Q2, **MEAS**).
  - The double-loss regression of the original ack_hold is removed (ACKHOLD-REGRESSION §5, **exploratory**).
  - Clients without TLP pay one spurious head retransmission (`WAVE3-RESEARCH.md` O6).
  - **H2 (no double-loss regression) is not yet confirmed** (`RESULTS-ACKHOLD2-CONFIRM.md`).
- **Losses covered:** only the 2-segment ClientHello tail.
- **Expected gain:**
  - Per event (**MEAS**, replicated, H1 pass): 247→44 ms at 20 ms RTT and 408→210 ms at 100 ms; under
    natural loss, 409→208 ms.
  - Population (**MEAS**, single cell, exploratory): mean excess 139.6 → 107.8 ms at GE 5 %, RTT 100.
- **Risks and prior art:** see `WAVE3-RESEARCH.md` §2 (the TI ACK-suppression patents, RFC 5681 delayed
  ACK). It is the project's contribution, and its "everyone" weakness is coverage: one loss event out of about
  six.
- **pqbench experiment:** already run (sweep-ackhold2-confirm). Still open: a larger sweep targeted at
  double-loss events to settle H2, which `ch_all_probe` now makes deterministic.

### C3. Server-side late TLP floor via BPF sockops (the strongest new infrastructure candidate)

- **What:** a sockops program attached to the listener's cgroup:
  - At `BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB`, `bpf_setsockopt(TCP_BPF_RTO_MIN, 8 ms)`.
  - Restore the default once the server's handshake flight is cumulatively ACKed (from
    `BPF_SOCK_OPS_RTT_CB` or `STATE_CB`, by comparing `snd_una` with the flight end), or after a fixed
    time limit.
  - It is the BPF version of the server half of `tlp_floor_cs`, which pqbench currently sets with
    `setsockopt(TCP_RTO_MIN_US)` from the application.
- **Why "late" matters (DERIV, `tlp_floor.rs` header).** On the passive side the SYN-ACK RTT sample is taken
  (`tcp_synack_rtt_meas`) *before* `tcp_init_transfer()` runs the PASSIVE_ESTABLISHED callback. So the RTO has
  already latched the 200 ms `rttvar` floor, and only the TLP, which reads `rto_min` live (since
  `1c2709cfff1d`), is lowered. The RTO keeps its conservative value: a lost probe still falls back to a normal
  RTO. This is exactly the decoupling the pqbench server arm relies on. **The ordering should be checked in
  `tcp_rcv_state_process()` before relying on it.**
- **Deployers:** the operator only. `TCP_BPF_RTO_MIN` has been in mainline since 2020 (commit `ca584ba0`,
  Martin KaFai Lau; that is v5.10 by its date, but the release tag was **not checked**). No kernel patch, no
  application change, no client change.
- **Reach:** every client OS, on every connection to that edge. The client's ACK behaviour does not matter to
  the server's TLP.
- **Non-breaking:**
  - It only shortens the server's *probe* timer during one flight. The worst case is one spurious TLP of one
    segment, if the client delays its ACK of the tail by more than about 2·SRTT + 8 ms.
  - Clients that may delay a first-flight ACK: Windows (200 ms delayed ACK by default; whether it delays
    first-flight ACKs is unverified) and XNU (`tcp_delack` 100 ms). That is a real, measurable risk, and it
    costs bytes, not latency.
  - Side effect (disclosed in `tlp_floor.rs`): the server's own delayed-ACK cap drops to about 7 ms during the
    floor.
- **Losses covered:** the server-flight tail (all handshakes, classical or PQ). Also any server flight that
  ends with one segment outstanding after a partial ACK, such as larger ML-DSA chains.
- **Expected gain:**
  - Per event (**MEAS** via setsockopt, forced `srv_tail`): 246→70 ms at RTT 20, 406→314 ms at RTT 100. It
    also works under natural loss (srv-tail-only median 247→70 at RTT 20; 408→315/320 at RTT 100).
  - Population (**SPEC**, rate × saving from N): about 3 ms at RTT 20 and about 2 ms at RTT 100, at 5 %
    loss. Small, but on an event as common as the ClientHello tail.
- **Risks and prior art:**
  - Not novel as a mechanism. Lowering rto_min is standard data-centre practice: the Google Cloud tuning note
    recommends going as low as 5 ms on 6.11+ kernels, with care below 50 ms. `TCP_BPF_RTO_MIN` was designed
    for per-connection RTO tuning.
  - What is new is narrow: *scoping* the floor to the handshake flight on the passive side, and showing that
    the "late" timing keeps the RTO conservative.
  - No evidence was found that a CDN does this today (**not verified either way**).
- **pqbench experiment (cheap, before January):**
  1. Add a server-only arm `tlp_floor_s`: the server half of `tlp_floor_cs` without the client half. That is a
     small change to the arm table, because the server path already exists.
  2. Optionally add `tlp_floor_s_bpf`: the same floor set by a cgroup sockops program, to prove the operator
     route matches the setsockopt route (TOST equivalence, ±5 ms).
  3. Cells: forced `srv_tail`, `ch_seg2`, `ch_seg1`, at RTT 20/100.
  4. Predictions:
     - `srv_tail` 70/314 (equal to tlp_floor_cs).
     - `ch_seg2` and `ch_seg1` unchanged from base. The client's timers are untouched, which is the honest
       negative.
     - Clean cells: no spurious retransmits.

### C4. Server flight-tail guard (a server-side analogue of tail_guard)

- **What:** right after its Finished, the server writes one more small record in its **own** TCP segment.
  If the real tail is lost, the client receives the trailer out of order and SACKs it, and the server's RACK
  recovers in about 1.25 RTT. If the trailer is lost too, the server still has `packets_out == 2` after the
  partial ACK, so its PTO stays at 2·SRTT + 2 ms. This is the same two-way protection tail_guard gives on the
  client. There are three RFC-legal trailers:
  - (a) an **early NewSessionTicket**. RFC 8446 §4.6.1 lets a server that does not request client auth send
    it immediately after its Finished. picotls does this by default, and wolfSSL has
    `WOLFSSL_TLS13_TICKET_BEFORE_FINISHED`.
  - (b) **half-RTT application data**, for example the HTTP/2 SETTINGS frame the server sends anyway.
    rustls has `send_half_rtt_data`.
  - (c) a **zero-length application_data record**, which RFC 8446 §5.1 permits. It costs about 22 B on the
    wire.

  A CCS **cannot** be used: after the server's Finished, the client must reject it (RFC 8446 §5).
- **Deployers:** the TLS library or the edge (userspace only). It needs the trailer flushed as a separate
  segment: a separate `write()` with `TCP_NODELAY` and no cork, or `MSG_EOR`.
- **Reach:** every client, every kernel.
- **Non-breaking:**
  - Options (a) and (b) are behaviour many servers already show. Option (c) needs a client census: a client
    that mishandles zero-length records would break (**unverified**).
  - It adds about 22–300 B per handshake.
  - Early tickets bind the ticket to a transcript without the client Finished. That is allowed, but some
    operators avoid it.
- **Losses covered:** the server-flight tail.
- **Expected gain (DERIV, by analogy with the measured client guard).** The client tail_guard took a
  single-segment ClientHello loss from 227/307 to 29/130 (**MEAS**, classical `ch_seg1`). The server guard is
  predicted to take `srv_tail` from 246/406 to about 30/130. That is **better than C3 at 100 ms** (314),
  because RACK recovers without waiting for any timer.
- **Caveats:**
  - Under bursty loss the trailer is often co-lost. The client guard did poorly in N: G's population mean was
    no better than base. So the natural-loss gain will be much smaller than the forced-drop gain.
  - netem's GE model is packet-clocked, so spacing the trailer by a few ms cannot be evaluated in pqbench
    (WAVE1 #11).
- **Prior art:** heavy. picotls, wolfSSL, and the expired Netli patent US7607062, which covers tail
  duplication. WAVE1 #8 refuted it *on novelty*, not on effect. For the "fix it for everyone" question,
  novelty is beside the point.
- **pqbench experiment (cheap, before January):**
  1. New server arm `srv_guard`: `send_half_rtt_data = true`, plus a 1-byte application record written after
     the flight is flushed, as a separate write. The client discards it.
  2. Cells: forced `srv_tail` (prediction about 30/130); a combination `srv_guard + tlp_floor_s` (the floor
     covers the co-lost case); a clean safety block (bytes and handshake time ±1 ms); natural GE N cells.
  3. Check that the trailer really leaves as its own segment in the pcap. Q5-style harness checks.

### C5. SYN-ACK retransmit timer via `BPF_SOCK_OPS_TIMEOUT_INIT`

- **What:** on a server, a lost SYN-ACK is resent after `TCP_TIMEOUT_INIT` = 1 s, or recovered by the
  client's SYN retransmit, also at 1 s. The sockops `TIMEOUT_INIT` hook (Brakmo, 2017) returns the initial
  timeout, and the request socket's SYN-ACK timer uses it (`tcp_conn_request()` →
  `tcp_timeout_init()`). **Verify the call site in v7.0.** The operator can then set, for example,
  250–300 ms, or a per-prefix value from an RTT history map.
- **Reach:** every client. **Covers:** only SYN-ACK loss. It does nothing for SYN loss, which the server
  never sees.
- **Gain (DERIV):** about 1,000 ms → about 300 ms per SYN-ACK loss. This is the largest single per-event saving
  in this document, on an event roughly as common as any single-packet loss.
- **Risks:**
  - More SYN-ACK retransmits under SYN floods. That is mitigated because syncookie mode keeps no request
    socket and so sends no retransmits.
  - On very long-RTT or satellite paths a short timeout causes spurious SYN-ACKs. They are harmless
    duplicates, but they are bytes.
  - RFC 6298 §2.1 suggests 1 s, and §5.7 allows a lower initial RTO when an RTT is known.
- **Prior art:** the hook itself, and its selftests. Data centres use it routinely. Not novel.
- **pqbench experiment:** add a forced `synack` drop target to `s_egress` (a few lines in `pqtc.bpf.c`) and an
  arm `synack_rto` that attaches a sockops program to the server netns cgroup. Prediction: excess 1,000 → about
  300 ms, at both RTTs. Also add a forced `syn` drop with base only, to document honestly the 1 s cost that no
  server can touch.

### C6. Blunt server `rto_min` (sysctl / route)

- Simpler than C3: `ip route change default … rto_min 8ms`, or `net.ipv4.tcp_rto_min_us`.
- It lowers the RTO *and* the TLP for **every** segment on **every** connection, so a mid-connection delayed
  ACK from a Windows or XNU peer can cause spurious RTOs, with a cwnd collapse until undo.
- rto_low (both ends, pre-SYN) has the best population mean in every run (**MEAS**: 39.0 vs 52.7 ms overall;
  38.5 in the confirmation run). But **how much of that comes from the server half alone has never been
  measured.**
- **Verdict:** a useful *measurement* arm (`rto_low_s`, server only). It is not a recommendation, because C3
  gets the handshake part with less blast radius.

### C7. Duplicating the last segment of each flight

- **Prior art:** Vulimiri CoNEXT '13, and the Netli patent. It costs one full segment per flight, it is
  co-lost under bursts, and cloning the SYN causes spurious SYN-ACKs (WAVE1 #11).
- C4 does the same job with about 22 B instead of about 1,448. **Dominated by C4.**

### C8. Making the ClientHello fit in one segment

- **Arithmetic (EXT plus pqbench sizes):**
  - The X25519MLKEM768 share is 1,216 B. Chrome adds a 32 B X25519 share.
  - At MSS 1,448 that leaves about 200 B for the record and handshake headers, SNI, ALPN,
    supported_versions, signature_algorithms, supported_groups, PSK modes, GREASE and ECH. A browser
    ClientHello carries about 500 B of these (pqbench's browser layout: 1,749 B in total).
  - So **no browser ClientHello fits**, even with the extra share removed. Key-share prediction
    (draft-ietf-tls-key-share-prediction-05, Oct 2026, not yet an RFC) saves at most 36 B.
- Prediction removes **HelloRetryRequest** round trips: Cloudflare cut HRRs on scanned origins from about 52 %
  to 3.7 %. That is a different, already-solved problem.
- A minimal non-browser client (curl, Go, IoT) might fit at MSS 1,448. It will not fit on paths with a smaller
  MSS (PPPoE, IPv6 with options, VPNs).
- **Verdict:** a dead end for "everyone". Worth one paragraph in the write-up. Compressed certificates
  (RFC 8879) shrink the *server* flight, which does not change the tail-loss mechanism.

### C9. QUIC / HTTP/3

- **Mechanism (DERIV, RFC 9000 §13.2.1, RFC 9002 §6.2):**
  - Initial and Handshake packets MUST be ACKed immediately, and `max_ack_delay` = 0 in those spaces.
  - The PTO is anchored at the last ack-eliciting send, with no single-packet allowance.
  - After the first RTT sample, `rttvar` = RTT/2, so PTO = SRTT + 4·RTTVAR = **3·RTT**.
  - So a lost second Initial of a 2-packet ClientHello is resent about 3·RTT after it was sent: an excess of
    about 60 ms at 20 ms RTT (versus TCP 247) and about 300 ms at 100 ms (versus TCP 408). **QUIC structurally
    lacks the bug.** At 100 ms it is still slower than ack_hold2 (210).
  - Side benefit: the larger, padded ClientHello *raises* the server's 3× anti-amplification budget.
- **What QUIC does not fix:**
  - The first-packet loss. With no RTT sample the PTO uses kInitialRtt = 333 ms, so it is about 1 s, the same
    as the SYN. Implementations may use a cached RTT (**unverified** for Chrome).
  - Coverage. HTTP/3 is a minority of connections. UDP is blocked on some networks. First visits often go
    over TCP until Alt-Svc is learned, unless an HTTPS DNS record is used.
- **Interop data point (EXT, `WAVE3-RESEARCH.md` §2):** ngtcp2 issue #1994 found that only Cloudflare ACKed
  the first half of a split QUIC ClientHello, so server behaviour varies.
- **Verdict:** QUIC is the reason the problem is shrinking anyway. It is not an infrastructure fix for TCP
  traffic. pqbench has no QUIC harness. Adding one (quinn on rustls, which supports X25519MLKEM768) is a
  multi-day job: **after January**.

### C10. Browser tail_guard

- "No change to every client" can be satisfied by changing a *few* clients. Chrome/BoringSSL, Safari,
  Firefox/NSS and Edge (which shares Chrome's stack) together carry most human traffic, and browser updates
  roll out in weeks rather than kernel-years.
- tail_guard is the fastest arm on forced ClientHello losses (**MEAS**: 29/130 for both the hybrid tail and
  the single-segment ClientHello).
- **But:** it is weak under bursty natural loss (G in N), it needs a TLS 1.3 gate (a TLS 1.2 server aborts on
  the early CCS), NSS accepts only one CCS, and it needs four vendors to agree.
- **Verdict:** a realistic *few-vendor* path, but not infrastructure. Ranked below the server package.

### C11. PSH-aware first-flight ACK hold in the receiver kernel (SPEC, possibly novel)

- **What:** a TLS-agnostic version of ack_hold2 that could live in the receiver's TCP stack. The pqbench
  pcaps show the client's ClientHello head leaves **without PSH** and the tail **with PSH** (Linux marks
  PUSH only on the last skb of a write; see the ACKHOLD-REGRESSION §3 timelines). A receiver in quickack mode
  could hold the ACK of a lone non-PSH segment during the connection's first data flight, until the PSH
  segment arrives or a bounded timer fires. That needs no record parsing, so it could be a kernel option.
  ack_hold2's "fresh head" gate carries over: hold only within about 50 ms of the handshake ACK.
- **Gain:** the same as ack_hold2 when the PSH heuristic matches the record boundary.
- **Risks:**
  - PSH placement is not guaranteed across stacks. Windows and XNU behaviour is **unverified**.
  - A bounded hold has to stay under the RFC 9293 500 ms delayed-ACK limit, and `WAVE3-RESEARCH.md` §4.3
    shows a short hold hurts clients without TLP.
- **Prior art:** not searched. Delayed ACK until PSH is an old embedded-stack idea, so assume it is **not
  novel** until a search says otherwise.
- **pqbench experiment:** a `psh_hold` variant of `s_egress` keyed on the TCP PSH bit instead of the record
  header. Prediction: identical to ack_hold2 in every forced cell. Low cost, but it only matters if someone
  takes C11 upstream.

### C12. A TCPM "first-flight recovery" document

- **Content:**
  - (i) During a connection's first data flight, after a prompt partial ACK, TLP.max_ack_delay SHOULD be 0.
    This mirrors RFC 9002's handshake rule.
  - (ii) A server MAY use an RTT-informed SYN-ACK timeout.
  - (iii) Servers SHOULD end a handshake flight so that a lone-tail loss is SACK-detectable (C4).
- **Reach:** eventually everyone. Timescale: years.
- **Non-novel parts:** RFC 9002 itself. What pqbench can contribute is the **measurement**: per-event and
  population numbers for each clause. A student can credibly bring that to a TCPM or MAPRG presentation, not a
  standards change.

### C13. Peer-advertised ACK policy

- The design behind `TCP_BPF_DELACK_MAX` / `TCP_BPF_RTO_MIN` (2020) has the receiver advertise its maximum
  delayed ACK in a TCP header option, and the sender then lowers its rto_min. draft-ietf-tcpm-ack-rate-request
  lets a sender ask the receiver to ACK immediately.
- Both need **both ends** to understand the option, so they fail the "no change to every client" test.
- **Prior art for the idea "the server tells the client it will not delay ACKs": complete.** Mention it, but
  do not pursue it.

### C14. IW / pacing

- IW matters for ML-DSA chains over 14.5 KB, not for ML-KEM's +1,088 B (`MLKEM768-BOTTLENECKS.md` #3).
- Pacing changes neither which segment is last nor the timer that recovers it.
- **Verdict:** not a fix for this problem.

---

## 4. Ranking

Scored for "fixes it for everyone" (reach × coverage × safety × deployability now), then for testability in
pqbench before January.

| Rank | Candidate | Deploy without client change? | Losses covered | Per-event gain @20/@100 | Evidence | Testable by Jan 2027? |
|---|---|---|---|---|---|---|
| **1** | **Edge package = C3 + C4 + C5 + C2** (server floor + server trailer + SYN-ACK timer + ack_hold2) | **yes**, stock kernels | server tail, SYN-ACK, hybrid ClientHello tail | srv_tail 246/406 → 70/314 (C3, **MEAS**) or about 30/130 (C4, DERIV); SYN-ACK about 1,000 → 300 (DERIV); ClientHello tail 247/408 → 44/210 (**MEAS**) | mixed | **yes**: C3 and C4 are cheap, C5 is moderate |
| 2 | C1 upstream sender fix (on client **and** server kernels) | yes on servers; clients slowly | ClientHello tail, single-segment ClientHello (C), server tail | 62/302 (A), 42/202 (B), 80/240 (C) (DERIV) | untested patch | no (custom kernel) |
| 3 | C9 QUIC | already deployed for a minority | everything after the first Initial | ClientHello tail about 60/300 (DERIV) | RFC | no (no harness) |
| 4 | C10 browser tail_guard | few vendors | ClientHello tail and single-segment ClientHello | 29/130 (**MEAS**, forced); weak under bursts | **MEAS** | already done |
| 5 | C6 blunt server rto_min | yes | as C3, plus mid-connection | as C3 | rto_low **MEAS** (both ends) | yes, as a measurement arm |
| 6 | C12 TCPM document | eventually | all | — | — | the measurement only |
| 7 | C11 PSH-aware receiver hold | yes (kernel) | ClientHello tail | as ack_hold2 | SPEC | yes, cheap |
| — | C7, C8, C13, C14 | — | — | dominated, dead end, needs the client, or off-target | — | — |

**Covered by nothing an operator can deploy:** SYN loss (1 s), single-segment ClientHello loss, and
ClientHello double loss (partly). They need C1 or C10, or QUIC with a cached RTT. **Be explicit about this in
the write-up.** The honest claim is "an operator can remove the server-timed half of the handshake-loss
penalty, for every client, today", not "an operator can fix everything".

---

## 5. Recommendation: the two paths to test before January 2027

### Path 1 (primary): "the server-only edge package"

**Why:** it is the only path that is deployable now by a few operators who terminate most TLS. It needs
stock kernels (sockops and tc-BPF, mainline since about 5.10), no client change, and works for every client
OS. It reuses components that are already built and measured: the server half of `tlp_floor_cs`, and
ack_hold2. Its weak spot is known and testable: does the server half alone capture a useful share of
rto_low's population advantage?

**Pre-registrable design (one sweep set, run after the current sweep ends):**

1. **New arms** (all server-only. The client is stock in every arm, which is the point):
   - `tlp_floor_s`: the server half of `tlp_floor_cs`.
   - `rto_low_s`: a pre-SYN 8 ms floor on the server socket only.
   - `edge` = `ack_hold2 + tlp_floor_s`.
   - Controls: `base`, `ack_hold2`, and `rto_low` (both ends, the population benchmark).
2. **Mechanism file (forced, 0 % loss, RTT 20/100, hybrid and classical, 20 reps):** `ch_seg2`, `ch_seg1`,
   `srv_tail`, `ch_all_probe`. Predictions:

   | Arm | `srv_tail` | hybrid `ch_seg2` | classical `ch_seg1` | Basis |
   |---|---|---|---|---|
   | `edge` | about 70/314 | about 44/210 | = base 227/307 | **MEAS** components |
   | `tlp_floor_s` | about 70/314 | = base | = base | **MEAS** components |

   The `ch_seg1` "no effect" row is a **pre-registered honest negative**, not a failure.
3. **Natural-loss file (GE burst-2, 2 % and 5 %, RTT 20/100, time-balanced waves):**
   - Primary: population mean excess, `edge` < `base`.
   - Key secondary: `edge` versus `rto_low`. **Report what fraction of rto_low's population gain the server
     alone achieves.** That single number answers the user's question with data.
   - Co-loss safety: the H2 bound from the ackhold2 confirmation, restated.
4. **Safety block (clean, plus 1 Mbit/s uplink with ±5 ms jitter):** spurious server TLPs (DSACKs at the
   client) per arm, with a binomial CI. ±1 ms median.
5. **Operator-realism cell (optional, about half a day of work):** `tlp_floor_s_bpf`, the same floor applied
   by a cgroup sockops program with no application change. Run a TOST against `tlp_floor_s` on forced
   `srv_tail`. This upgrades "a server can do it" to "**an operator can do it with a config push**".

**Also add C5** if time allows: a `synack` forced-drop target plus a `synack_rto` sockops arm. Its predicted
saving (about 700 ms per event) is the largest in the package. Add a `syn` drop with base only, to document
the 1 s cost no operator can touch.

### Path 2 (secondary, very cheap): the server flight-tail guard (C4)

**Why:** userspace only, works for every client and every kernel, RFC-legal, already behaviour in some stacks
(picotls, wolfSSL). Its forced-drop gain is predicted to beat the server floor at high RTT (about 130 vs 314
ms at 100 ms, DERIV), and combined with `tlp_floor_s` it also covers the co-lost-trailer case. It is **not
novel**, so present it as "the measured cost and benefit of a known practice". That is still useful, because
nobody has published that number for PQ-sized flights.

**Design:**
- Arm `srv_guard` (rustls `send_half_rtt_data = true`, plus a 1-byte application record written as a
  separate segment), and `srv_guard + tlp_floor_s`.
- Run them in the same mechanism and natural files as Path 1.
- Pre-register the prediction that the natural-loss gain will be much smaller than the forced-drop gain
  (co-loss under GE bursts), as the client guard showed.

### What to say about the rest

- **The upstream sender fix (C1) is the only route that also fixes client-timed losses.** Keep it as the
  "what the kernel should do" section, and point out that its server-kernel half is itself an infrastructure
  fix. Test it after January, on a custom kernel (`SENDER-FIX-PROPOSAL.md` §5).
- **QUIC already lacks the bug** (DERIV). Say so, quantify it with RFC 9002 arithmetic, and note that the
  first-packet loss (about 1 s, like the SYN) remains.
- **ClientHello trimming and key-share prediction do not solve this.** A browser ClientHello cannot fit one
  segment with ML-KEM-768.

---

## 6. What is novel and what is not (honest summary)

| Item | Novel? |
|---|---|
| Lowering rto_min / TLP floors | No (data-centre practice, Google Cloud guidance, `TCP_BPF_RTO_MIN` 2020) |
| Scoping a *late* server floor to the handshake flight, so the RTO keeps its value | Narrow. The Linux latching asymmetry is the claimable part; already claimed for the client in WAVE1 #2 |
| SYN-ACK timeout via sockops | No |
| Server trailing segment / early ticket | No (picotls, wolfSSL, Netli) |
| ack_hold / ack_hold2 | Likely novel as a specific mechanism (WAVE3 §1.3) |
| Showing that the server-flight tail is the *same* partial-ACK TLP pathology, and fixable server-side | The mechanism is known in general. **No published measurement** for TLS handshakes was found (moderate confidence) |
| The "who owns the timer" decomposition, and the operator-coverage number from Path 1 | This is the student's contribution: a measurement, not a mechanism |

---

## 7. Open checks before writing these up as fact

1. `tcp_rcv_state_process()` (v7.0): confirm `tcp_synack_rtt_meas()` runs before
   `tcp_init_transfer(…, BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)`. C3's "RTO keeps its value" depends on it.
2. `tcp_conn_request()` (v7.0): confirm the request socket's SYN-ACK timer uses `tcp_timeout_init()`, so the
   sockops `TIMEOUT_INIT` applies to SYN-ACK retransmits (C5).
3. The release tag of `ca584ba0` (`TCP_BPF_RTO_MIN`): `git tag --contains`.
4. Whether Windows and XNU delay the ACK of a lone first-flight segment from the server. This decides C3's
   spurious-probe risk. It is not testable in the VM, so a macOS host client is a possible later study.
5. A census of how clients handle a zero-length application_data record (C4 variant (c)).
6. A prior-art search for C11 (delayed ACK until PSH).

---

## 8. Sources

- Cloudflare, "State of the post-quantum Internet in 2025" (majority of human traffic PQ-encrypted by late
  October 2025): https://blog.cloudflare.com/pq-2025
- Cloudflare, "Is your domain using post-quantum encryption?" (about 70 % of browser traffic uses hybrid
  ML-KEM): https://blog.cloudflare.com/post-quantum-visibility/
- InfoQ (2026-09) on Cloudflare's automatic key-exchange selection (HRR on scanned origins about 52 % →
  3.7 %; 1,216 B share): https://www.infoq.com/news/2026/09/cloudflare-automatic-key-exchang/
- draft-ietf-tls-key-share-prediction-05 (Oct 2026):
  https://datatracker.ietf.org/doc/html/draft-ietf-tls-key-share-prediction-05
- Google Cloud, "A brief look at tuning TCP retransmission behaviour" (rto_min down to 5 ms on 6.11+, care
  below 50 ms): https://services.google.com/fh/files/misc/a_brief_look_at_tuning_tcp_retransmission_behaviour.pdf
- `TCP_BPF_RTO_MIN` patch (Martin KaFai Lau, 2020):
  https://go.mail-archive.com/netdev@vger.kernel.org/msg348211.html
- Google/Chromium, the 4 % median desktop handshake cost of the split ClientHello:
  https://blog.google/chromium/advancing-our-amazing-bet-on-asymmetric/
- IETF 123 slides, "Instant ACK in QUIC handshakes" (PTO depends on prior RTT samples; default 1 s):
  https://datatracker.ietf.org/meeting/123/materials/slides-123-quic-instant-acknowledgments-in-quic-handshakes-00
- RFC 8446 §4.6.1, §5, §5.1; RFC 8985 §7.2; RFC 9000 §13.2.1; RFC 9002 §6.2; RFC 6298 §2.1, §5.7 (as cited
  in `SENDER-FIX-PROPOSAL.md` and `WAVE3-RESEARCH.md`).
- Local: `RESULTS-OVERNIGHT-FINAL.md`, `overnight/analysis-final.md`, `ACKHOLD-REGRESSION.md`,
  `RESULTS-ACKHOLD2-CONFIRM.md`, `SENDER-FIX-PROPOSAL.md`, `WAVE1-IDEATION.md`, `WAVE3-RESEARCH.md`,
  `MLKEM768-BOTTLENECKS.md`, `pqbench-core/src/tlp_floor.rs`, `pqbench/profiles.py` (`DropTarget`), and the
  rustls 0.23.45 server (`send_half_rtt_data`, tickets emitted after the client Finished).
