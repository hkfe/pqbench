# Wave 3 research dossier: ack_hold

Status: research synthesis. It combines five research lenses (prior art, combinations, deployability, generalisation, statistics/design) and two critiques (a hostile review, and a kernel-source verification against Linux v7.0).

Mechanism numbers marked **(meas)** are on-the-wire measurements from the 30-trial forced-drop oracle on branch `wave2/ack-hold` (`docs/swarm/ackhold-oracle/*.csv`). Everything else is a prediction derived from kernel source and is labelled as such. Claims we could not confirm are marked **unverified**.

Notation:
- R = path RTT (20 or 100 ms).
- S = the client's SRTT at ClientHello time.
- A = ack_hold, F = tlp_floor_c, Ge = eager tail_guard / ccs_move, Gl = lazy guard (AGLG), R(arm) = rto_low, D = delack_srv.
- "Gap" = time from the original ClientHello tail transmission to the effective tail retransmission. Add about 0.5 RTT for delivery.

---

## 1. Executive summary

### 1.1 What ack_hold is, stated precisely

A post-quantum hybrid ClientHello (X25519MLKEM768, 1,749 B) spans two segments at MSS 1448. In stock Linux, the server quick-ACKs segment 1. If the tail is lost, that partial ACK leaves the client with `packets_out == 1`. Linux `tcp_schedule_loss_probe()` (net/ipv4/tcp_output.c, v7.0 L3101-3148) then computes `PTO = 2*SRTT + tcp_rto_min_us(sk)`. Because the call comes from an ACK (`tcp_set_xmit_timer`, tcp_input.c L3553, `advancing_rto=true`), the PTO is capped by the full `icsk_rto` measured from now. The client therefore waits roughly R + RTO.

ack_hold is a server-side tc clsact eBPF egress filter. It drops the one pure, SACK-free ACK whose ack_seq lies strictly inside the ClientHello record. The client keeps `packets_out == 2`, so its PTO stays at `2*SRTT + TCP_TIMEOUT_MIN_US` (2 ms), armed from the original send.

Measured gap (meas):
- 20 ms RTT: 248 ms (base) to 54 ms (ack_hold), about 4.6x faster.
- 100 ms RTT: 436 ms (base) to 224 ms (ack_hold), about 2x faster.

### 1.2 Where the gain comes from, by RTT (kernel critique and hostile review agree)

At SYN time `tcp_rtt_estimator` sets `rttvar = max(2m, tcp_rto_min)`, so `icsk_rto ≈ S + max(2S, 200 ms)`. In base, `min(2S+200, RTO)` always selects the RTO cap. Base's "RTO" is therefore really a TLP fired at the RTO deadline, which matches `client_rto = 0` in the oracle.

- **20 ms RTT:** RTO ≈ S + 200 ≈ 228 ms, so base ≈ R + 228 ≈ 248 (meas). Here tcp_rto_min enters twice: through the PTO term and through the rttvar floor.
- **100 ms RTT:** RTO ≈ 3S ≈ 333-336 ms, so base ≈ R + 336 ≈ 436 (meas). The rto_min term only lifts the PTO above the cap. Most of the difference between tlp_floor and ack_hold is the RTT that the partial-ACK re-arm adds: F is predicted at R + 2S + 8 ≈ 330 ms, against A at 2S + 2 ≈ 224 ms.

ack_hold removes both channels: no rto_min term, and no re-arm at the partial ACK.

### 1.3 Novelty verdict

ack_hold is **likely novel as a specific mechanism, with real obviousness exposure**.

No source found combines all four of these:
1. A receiver-side decision driven by a parsed TLS record header showing that the record is incomplete.
2. Suppressing exactly the one pure, SACK-free cumulative ACK that lies strictly inside that record.
3. The explicit purpose of keeping the sender's `packets_out >= 2`, so that the TLP PTO avoids the single-segment allowance and the RTO cap.
4. An unmodified client and zero added bytes.

The closest reference is the Texas Instruments "TCP ACK packet suppression" family (US11522979B2, US11050857B2). There the TLS layer tells TCP to suppress the ACK of a complete handshake message (the ClientHello is named as an example) and piggyback it on the next data packet, in order to save energy.

An obviousness argument could combine TI with RFC 8985 §7.2 (single-segment PTO inflation), draft-ietf-quic-recovery-12 §3.3.2 ("TCP's TLP assumes if at least 2 packets are outstanding, acks will not be delayed") and generic ACK-dropping filters.

Patent coverage was not systematic: no CPC search on Espacenet or USPTO PPUBS, and Google Patents XHR and patchwork were blocked. "No hit" is moderate evidence, not proof.

### 1.4 Narrowest defensible claim

**For the science-fair write-up.** "First published identification and wire measurement of a server-unilateral, zero-added-byte intra-record ACK suppression that converts RTO-bound ClientHello tail recovery on Linux/Android clients into TLP recovery (248 to 54 ms at 20 ms RTT, 436 to 224 ms at 100 ms; forced tail drops, 30 trials each)."

**Method wording, if formal novelty matters** (from the prior-art lens): "A method in which a TCP endpoint, upon observing that the bytes received so far form a strict prefix of an application record whose length is declared in a received record header, and while no out-of-order data is queued, suppresses transmission of the pure cumulative ACK covering only that prefix, so that the peer's unacknowledged-segment count stays above one and its tail-loss-probe timer is not inflated by the single-outstanding-segment delayed-ACK allowance; all other ACKs, including any SACK-bearing ACK and the ACK completing the record, are sent normally."

**Do not claim:** a new loss-recovery principle, RFC delayed-ACK compliance, benefit for every client OS, or "TLS-aware ACK suppression" in general.

### 1.5 Citation correction (mandatory)

The candidate text says "RFC 8985 §7.2 WCDelAckT allowance". That is wrong as written.
- RFC 8985 §7.2 calls the term **TLP.max_ack_delay**. The sender "MAY inflate the PTO by TLP.max_ack_delay" when FlightSize is one segment, and "The actual value of TLP.max_ack_delay is implementation specific". RFC 8985 gives no 200 ms value.
- The name "WCDelAckT" comes from the earlier TLP Internet-Draft (draft-dukkipati-tcpm-tcp-loss-probe; which revision is unverified) and from Microsoft's implementation (IETF 98 TCPM slides: WCDelAckT = 200 ms).
- Linux substitutes `tcp_rto_min_us(sk)`.

Cite `tcp_output.c:tcp_schedule_loss_probe` for the actual behaviour.

### 1.6 Strongest objections and their answers

| # | Objection | Answer | What still has to be measured |
|---|---|---|---|
| O1 | "You rediscovered delayed ACK." RFC 5681 §4.2 already allows leaving one full segment unACKed, and Linux's quickack at connection start (`tcp_event_data_recv` → `tcp_incr_quickack`) is the deviation. | Partly true, and the write-up should say so. What matters is not "delay" but "**hold until the record completes, or for at least about one client RTO**". A short delay is actively harmful (derived, §4.3): to help TLP clients the hold H must satisfy H > 2S + 2 − R (about 34 ms at 20 ms RTT, about 124 ms at 100 ms), and any H < RTO − R costs no-TLP clients one extra RTO. The stock 40 ms delayed ACK (delack_srv) helps only when SRTT < about 40 ms. A delay of 250 ms or more is predicted to tie the drop at 20 and 100 ms. At long RTTs the required hold exceeds the RFC 9293 MUST-40 / RFC 5681 500 ms bound (for example, about 600 ms at 300 ms RTT, where RTO ≈ 900 ms), so only the unbounded drop is RTT-independent. | A delay_D arm (D = 40, 120, 250 ms) on forced ch_seg2 and ch_tail_probe, with TLP and no-TLP clients (§6). |
| O2 | "It is a Linux sender quirk. Send a netdev patch." | Agreed on the root cause. XNU (macOS/iOS) arms its PTO at transmit time and does not re-arm it on a partial ACK, so Apple clients already probe at about 2·SRTT. The contribution is a **server-side workaround that helps unmodified Linux/Android clients now**, without waiting for a kernel update on billions of devices. Recommend the sender-side fix (anchor the PTO at transmit, or drop the rto_min hedge after an immediate ACK of a single segment) as future work. | A forced ch_seg2 cell with the client's tcp_rto_min_us lowered (the sysctl exists on VM kernel 7.0.0-38, value 200000). Prediction: at 100 ms A still beats a 5 ms floor by about one RTT (re-arm channel). Whether a 2025-2026 net-next change touches `tcp_schedule_loss_probe` or `tcp_set_xmit_timer` is **unverified**. |
| O3 | "So what? The population effect is tiny." | True. Tail-only loss is about 1.9-2.5% of lossy hybrid trials at 2-5% loss. Multiplied by about 200 ms, that is about 4-5 ms mean per lossy trial, and well under 1 ms per handshake at realistic 0.1-1% first-flight loss. Headline the **per-event** effect and report the population effect honestly. | The natural-loss file (§6) measures it rather than projecting it. |
| O4 | "TI already patented this." | Distinguish on four axes. Partial record vs complete handshake message. Loss-recovery purpose vs energy purpose. Drop vs piggyback. Stack-external egress filter vs a security-layer-to-transport signal. Not legal advice. | A CPC search (H04L 69/16, H04L 69/163, H04L 1/1854, H04L 47/193). |
| O5 | "Your oracle is noisy and your SRTT is back-solved." | Valid. S ≈ 26/111 ms is inferred from 2S + 2 = 54/224, which is circular. Trial 1 of every oracle cell is a cold-start outlier (hold-20 99.8 ms vs about 53; hold-100 423.6 vs about 224; base-100 handshake 847 vs about 545; bpf oracle hold-20 106.7, base-100 746). The likely cause is ARP: `scripts/ackhold_oracle.sh` installs no static neighbours, unlike `pqbench/netns.py` L493. This is **unverified** because tcpi_rtt was not logged. The ±6 ms spread with no netem jitter points to VM timer or scheduling noise. | Rerun with static neighbours, logging tcpi_rtt, tcpi_rttvar and tcpi_rto after connect(). Regress the gap on 2·tcpi_rtt. Replicate on bare metal or two cloud VMs. |
| O6 | "It is not zero-cost or invisible." | Reword. It adds zero bytes for TLP-capable clients on a single tail loss; otherwise at most one segment. No-TLP and non-SACK clients pay one spurious 1,448 B head retransmission plus a DSACK. On slow or jittery uplinks the spurious-probe margin shrinks from about 200 ms to 2 ms. Every PQ handshake through the server deterministically loses its first ACK, and the wire still looks like one lost ACK. | Safety cells: 1 Mbit/s uplink, ±5 ms jitter, no-TLP client (§6, phase 0). |
| O7 | "Lab-only: offloads off, one veth pair." | The kernel logic should carry over: packets_out counts `tcp_skb_pcount`, and `tcp_send_loss_probe` fragments a multi-segment last skb. This is untested. | Forced-drop oracle with TSO/GSO/GRO left on, with the drop placed after GSO (BPF on the physical egress or netem in a router namespace). |
| O8 | "Which real clients and servers?" | Not measured. Linux/Android: full gain (meas, by construction). Windows: probable. macOS/iOS: none. No-TLP clients: tie. | Real-browser client matrix, and a scapy Internet survey of how servers ACK a split ClientHello whose tail is missing (§7). |

---

## 2. Prior art

| Reference | What it does | Overlap with ack_hold | Key difference | Status / verification |
|---|---|---|---|---|
| **TI "TCP ACK packet suppression"**: WO2016011413A1, US11050857B2, US11522979B2, EP3170291B1, CN106576085B (priority 2014-07-17; inventors Weinrib, Shani, Gilboa) | When the transport receives a security packet, it hands it to the TLS/SSL layer. That layer signals TCP to suppress the dedicated ACK, and the ACK indication is added to the next data packet. The spec's rationale: "Because the next packet is guaranteed in SSL negotiations". The ClientHello is named among the examples. | A server withholds a TCP ACK during the TLS handshake. The ClientHello is explicit. The withheld ACK is effectively covered by the next flight. | TI triggers on a **complete** security packet; ack_hold triggers on a **partial** record that the TLS layer never saw. TI aims at energy and packet count (US11050857B2 claim 1: "preserve energy in a lower power mode"; US11522979B2 has no energy limitation). TI says nothing on TLP, the RTO or tail loss. TI piggybacks; ack_hold drops. ack_hold has no TLS-to-TCP signal. | US11050857B2 active (adjusted expiry 2037-01-22). US11522979B2 active (expiry about 2034-07-17; 4th-year fee 2026-05-22). WO ceased. Read directly: https://patents.google.com/patent/US11522979B2/en, https://patents.google.com/patent/US11050857B2/en, https://patents.google.com/patent/WO2016011413A1/en. **The patent to cite and distinguish.** |
| **Cisco US10742561B2** "Prevention of network retransmission timeout" (Barber, priority 2017-03-28) | An access point holds early ACKs until the max logged ACK time plus a constant, so the sender's RTO estimate does not shrink. Bulk flows only. | Deliberately shapes ACK timing to influence the sender's timers. | In-network, not at the endpoint. Delays, never drops. Applies to all ACKs of bulk flows. Its goal (inflate the RTO) is the opposite of ack_hold's. | Active (expiry 2037-04-21). https://patents.google.com/patent/US10742561, https://patents.justia.com/patent/20180287952 |
| **RFC 8985** §5.3, §7.2, §9.4 | PTO = 2·SRTT. MAY add TLP.max_ack_delay when FlightSize is one segment. Capped at the RTO expiration. §9.4 mentions the receiver's "delayed ACKs that it is withholding". | Documents the asymmetry ack_hold exploits. | Sender-side only; the receiver is passive. | https://www.rfc-editor.org/rfc/rfc8985.html |
| **draft-ietf-quic-recovery-12** §3.3.2 | "TCP's TLP assumes if at least 2 packets are outstanding, acks will not be delayed." | States the assumption ack_hold relies on. | No receiver action proposed. | https://datatracker.ietf.org/doc/html/draft-ietf-quic-recovery-12 |
| **Linux TLP**, commit "tcp: Tail loss probe (TLP)" (Dukkipati, 2013-03-11) | "packets_out == 1: schedule PTO in max(2*RTT, 1.5*RTT + 200ms)", "PTO = min(PTO, RTO)". | Origin of the single-segment inflation. | Sender-side. | https://lwn.net/Articles/542642/ |
| **Linux "tcp: adjust tail loss probe timeout"** (Cheng, 2017) | Introduced the `srtt>>2 + TCP_RTO_MIN` form. | Current formula. | Sender-side. | **Unverified in full** (search snippet only; patchwork blocked): https://patchwork.ozlabs.org/project/netdev/patch/20170719224126.103086-1-ycheng@google.com/ |
| **Linux `tcp_schedule_loss_probe`**, current mainline / v7.0 | `timeout_us = srtt_us>>2; packets_out==1 ? += tcp_rto_min_us : += TCP_TIMEOUT_MIN_US;` then a min with the RTO delta. | The exact behaviour ack_hold depends on. | — | Verified from source: https://raw.githubusercontent.com/torvalds/linux/v7.0/net/ipv4/tcp_output.c |
| **Linux `__tcp_ack_snd_check`** SO_RCVLOWAT clause | ACKs immediately while `rcv_nxt - copied_seq < sk_rcvlowat` (comment: "send ack now if we have not received enough bytes"). | A message-length-aware ACK policy already exists in the kernel. | Works in the opposite direction, and exists to avoid a window or receive-low-water stall, not to steer loss recovery. Present it as a **contrasting design**, not as "teaching away" (hostile review O12). Also a candidate kernel hook (§5). | Verified: https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp_input.c |
| **ngtcp2 issue #1994** (Jan-Mar 2026) | Only Cloudflare ACKed the first half of a multi-packet QUIC ClientHello. The maintainer says RFC 9000 requires an immediate ACK and calls non-ACKing servers the problem. | Shows that ACK behaviour on a split first flight varies across implementations. | QUIC has no single-packet PTO inflation, so its consensus does not teach away from a TCP hold. | https://github.com/ngtcp2/ngtcp2/issues/1994 |
| **ReACKed QUICer** (Mücke et al., IMC 2024, DOI 10.1145/3646547.3689022) | Servers send an instant ACK of the ClientHello so a certificate-fetch delay does not inflate the client's RTT and PTO. Notes spurious retransmits. | Server-side ACK timing used to shape client recovery. | The opposite lever (ACK sooner). QUIC. | https://arxiv.org/abs/2410.20602 |
| **draft-ietf-quic-ack-frequency-12** | Sender-requested ACK control (ACK_FREQUENCY, IMMEDIATE_ACK). | ACK-policy control. | Sender-driven; not a partial-message hold. | https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency-12 |
| **RFC 7765** RTO Restart (Hurtig et al., 2016) | The sender restarts the RTO with a smaller effective value when few segments are outstanding. | Tail-loss latency. | Sender-side; a conceptual neighbour of tlp_floor and rto_low, not of ack_hold. | https://www.rfc-editor.org/rfc/rfc7765.html |
| **Rajiullah et al.**, "An Evaluation of Tail Loss Recovery Mechanisms for TCP", ACM CCR 45(1), 2015, DOI 10.1145/2717646.2717648 | Evaluation of sender-side mechanisms. | Problem space. | Sender-side. | Bibliography confirmed, full text not read: https://www.simula.no/publications/evaluation-tail-loss-recovery-mechanisms-tcp |
| **US9246636B2 / US8819512B1** | A sender probe timer that elicits ACK/SACK. | TLP-like. | Sender-side. | https://patents.google.com/patent/US9246636B2/en |
| **"Probe or Wait"** (IFIP Networking 2017) | MPTCP tail-loss handling. | Problem space. | Sender-side. | https://dl.ifip.org/db/conf/networking/networking2017/1570351631.pdf |
| **CAKE ACK filter** (arXiv 1804.07617) | Drops redundant pure ACKs superseded in the queue; leaves dupACKs alone. | Drops pure ACKs. | Efficiency goal; ack_hold's ACK is not redundant. | https://arxiv.org/pdf/1804.07617 |
| **US9237109** | Identifies suppressible pure ACKs upstream. | ACK suppression. | Efficiency; not message-aware. | https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/9237109 |
| **US12316548** | Drops a queued ACK superseded by a same-flow ACK. | ACK dropping. | Efficiency. | Assignee and status **unverified**: https://patentsgazette.uspto.gov/week21/OG/html/1534-4/US12316548-20250527.html |
| **draft-gomez-tcpm-delack-suppr-reqs-00** (2020) | The sender asks the receiver to suppress delayed ACK. | ACK-policy signalling. | The opposite direction, and not about TLP. | https://datatracker.ietf.org/doc/html/draft-gomez-tcpm-delack-suppr-reqs-00 |
| **RFC 5690** ACK congestion control | Thins ACKs. | ACK thinning. | Congestion goal. | https://datatracker.ietf.org/doc/rfc5690 |
| **Savage et al. 1999**, "TCP Congestion Control with a Misbehaving Receiver" | ACK division, DupACK spoofing, optimistic ACK. | The closest "receiver manipulates ACKs to change sender timing" precedent. | Throughput by cheating cwnd; security literature. | https://research.google/pubs/tcp-congestion-control-with-a-misbehaving-receiver/ |
| **US9461931B1** (RTP over TCP) | Withholds stale lower-sequence ACKs. | Withholds ACKs. | Not message-aware. | https://patents.google.com/patent/US9461931B1/en |
| **US10218484** | Holds TCP ACKs until RLC gaps fill (cellular). | ACK hold. | Link-layer trigger. | https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10218484 |
| **US20110103379, US9294409** | ACK timing relative to partial frames or headers. | Partial-unit ACK timing. | Not about tail recovery. | Search-level only. |
| **XNU `tcp_set_pto`** (Apple) | PTO armed at transmit time; a partial ACK neither cancels nor re-arms it. | A sender design under which ack_hold's problem does not arise. | Sender-side. Supports the upstream-fix framing. | https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/netinet/tcp_timer.c |
| **RFC 9002** §6.2.1 | max_ack_delay = 0 for Initial and Handshake spaces. | The protocol-level version of "drop the hedge at handshake time". | QUIC, and the change is on the sender. | https://www.rfc-editor.org/rfc/rfc9002.html |
| **Cloudflare**, "Automatic Key Exchange for origins"; **Radar changelog 2026-05-29** | Split ClientHellos break middleboxes (about 0.34% of origins failed with a PQ keyshare first); split-ClientHello bug detection. | The PQ split-ClientHello problem. | Middlebox and retry framing; no ACK manipulation. | https://blog.cloudflare.com/automatic-key-exchange-for-origins/, https://developers.cloudflare.com/changelog/post/2026-05-29-radar-pq-tls-bug-detection/ |
| **dev.to Caddy 2.11 write-up** | Notes that a lost second fragment of a split ClientHello falls back to a timeout. | States the problem. | No fix. | https://dev.to/alexgeorgiev17/caddy-211s-default-post-quantum-key-exchange-sends-six-times-more-handshake-bytes-38g3 |

Negative results (moderate confidence): no relevant hits on the Akamai, Fastly, Google or Meta engineering blogs.

Coverage gaps: no CPC or claim-text search on Espacenet or USPTO PPUBS; Google Patents XHR and the HTML search were blocked or empty; patchwork returned an anti-bot page.

---

## 3. Combinations

### 3.1 The four kernel facts that decide almost every cell (verified against v7.0)

1. **TLP probes the last segment.** `tcp_send_loss_probe` (L3172-3231) retransmits `skb_rb_last(&sk->tcp_rtx_queue)` when there is no unsent data, then restarts the full RTO from the probe (`icsk_pending = 0; tcp_rearm_rto`). With a CCS guard outstanding, the probe resends the guard, not the lost tail.
2. **rto_min is added only when packets_out == 1, and an ACK re-arms the timer.** The re-arm needs FLAG_ACKED or a qualifying SACK RTT sample, and `tcp_rack_mark_lost` cancels it (tcp_input.c L3300-3312, L3735-3770). The shorthand "every ACK re-arms" should read "every cumulative ACK of new data re-arms". Anything that keeps packets_out ≥ 2 (ack_hold, or an outstanding guard) makes tlp_floor and rto_low irrelevant for the ClientHello.
3. **Out-of-order data gets an immediate SACK.** `__tcp_ack_snd_check` sends the first TCP_FASTRETRANS_THRESH (3) dup-ACKs at once, whatever the pingpong state. So a guard's SACK bypasses delack_srv, and because it carries SACK it passes ack_hold's filter.
4. **Delayed ACK timing.** ato = TCP_ATO_MIN = HZ/25 = 40 ms, capped by `tcp_delack_max = min(icsk_delack_max, max(tcp_rto_min, 2) − 1)`. That is 40 ms on stock settings and 7 ms with an 8 ms server floor (CONFIG_HZ = 1000 on the VM). TCP_QUICKACK=0 does enter pingpong mode (`__tcp_sock_set_quickack` → `inet_csk_enter_pingpong_mode`), which is now verified. Whether the delack_srv arm sets it before segment 1 arrives is **not** verified (the accept() race, §4).

**Newly identified mechanism (kernel critique): the RACK retransmit-sample skip.** `tcp_rack_advance` (tcp_input.c L1583-1606) returns early when `rtt_us < tcp_min_rtt(tp) && (sacked & TCPCB_RETRANS)`.

Every path of the form "the TLP probe resends the guard (or S2), it is SACKed, then RACK marks the tail lost" depends on that sample. On fixed-delay netem, the probe's RTT and min_rtt differ by microseconds. When the sample is skipped, no timer is re-armed (sacked_out 1 < reordering 3, and FLAG_SET_XMIT_TIMER is not set), and recovery falls to the RTO set at the probe.

Consequence: the co-loss and double-loss cells below may split into **two clusters**. Pre-register this and report the clusters separately. Plain ack_hold tail loss is unaffected (its probe completes the record and is cumulatively ACKed). The plain eager-guard tail loss is unaffected (the CCS is an original transmission).

**Requirement for tail_guard and AGLG: TCP_NODELAY on the client.** Nagle with the Minshall check (`tcp_nagle_check` L2213, `tcp_minshall_check` L2185) would hold the 6-byte CCS behind the unacked 301-byte tail, which is exactly the lost-tail case. The pqbench harness sets `set_nodelay(true)` (pqbench-core/src/counting.rs L722, L793). Whether browsers set TCP_NODELAY is **unverified**.

### 3.2 Predicted gap table (ms, @20 / @100)

Anchors:
- S ≈ 26/111. This is back-solved and must be checked against logged tcpi_rtt (O5).
- Base RTO_eff ≈ 228/336.
- RTO_syn under rto_low = 3S ≈ 78/333. The measured late-connection tcpi_rto is 64/304 (RESULTS-ARMS §1.4). The two disagree, so R-arm RTO-channel cells carry a ±14/±29 ms uncertainty.

| Loss case | Arm(s) | Prediction | Basis / caveat |
|---|---|---|---|
| **Tail lost** (guard delivered if present) | base | 248 / 436 | meas |
| | A | 54 / 224 | meas |
| | F, R(arm) | ≈80 / 330 | R + 2S + 8. The tlp_floor probe has **never been seen firing** on the wire (DESIGN.md decision 39). |
| | Ge | ≈30 / 135 | RACK at about 1.25·min_rtt + 2 ms on the CCS's SACK |
| | Gl | ≈45 / 215 | 2R + tau |
| | D (delack_srv) | ≈54 (fragile) / ≈470 | @20 the delayed ACK at about 60 ms lands after the 54 ms PTO (6 ms margin; jitter flips it to about 290). @100 the ACK at about 140 re-arms with packets_out == 1. Valid only if the accept() race is closed. |
| | A+F, A+R, A+D, A+Gl | = A | packets_out stays 2; ack_hold deletes AGLG's trigger (guard_fired must be 0); the delayed ACK is the one ack_hold drops |
| | A+Ge, F+Ge, Ge+R, Ge+D | = Ge | the guard's SACK arrives first |
| | F+Gl, Gl+R | = Gl | |
| | F+D | ≈54 / 370 | F + 40 at 100 ms |
| | Gl+D | ≈54 / 252 | |
| | R+D | ≈87 / 337 | server delack_max = 7 ms |
| **Tail + guard co-lost** | Ge | fast ≈94 / 424; slow ≈302 / 660 | R + (2S+2) + R. Slow cluster = RACK sample skipped, RTO from the probe. |
| | A+Ge | fast ≈74 / 324; slow ≈228 / 549 | No partial ACK; probe of the CCS at 2S+2, then SACK, then RACK. Slow: tlp_high_seq blocks a second probe, and the RTO deadline from S2's send decides. |
| | Gl, F+Gl | fast ≈97 / 437; slow similar to Ge | The lazy CCS becomes the probe target; interference |
| | F+Ge, R+Ge | ≈ Ge | |
| | D+Ge | ≈74 / 464 | |
| **Head (S1) lost** | all | ≈25 / 125 | Negative control: RACK on the tail's immediate SACK |
| **Both CH segments lost** | base and non-guard arms | fast ≈74 / 324; slow ≈280 / 560 | TLP resends S2, then SACK, then RACK resends S1. The slow cluster is my derivation (probe + RTO), **unverified**. |
| | any arm with Ge (guard delivered) | ≈25 / 125 | |
| | Gl | never fires | there is no partial ACK |
| **Server-flight tail lost** | base, A, F, Ge, Gl, D | ≈ base (≈248 / 436) | All client-side or ClientHello-only |
| | R(arm), and any combo containing it | ≈80 / 330 | The server floor of 8 ms gives PTO 2S+8 |
| **Tail + its TLP probe lost** | base | ≈476 / 772 | probe at the RTO deadline, then another RTO |
| | A | **≈302 / 660** (corrected) | The RTO from the probe resends the never-ACKed S1 first; the tail goes out one RTT later. The combinations lens's 282/560 leaves out that RTT. The deployability lens's 290/638 used S = 20. |
| | F | ≈308 / 666 | RTO latched at the SYN |
| | A+R | ≈140-150 / 630-660 (corrected) | probe (54/224) + RTO_syn (64-78 / 304-333) + R. The lens's 118/528 leaves out the RTT. |
| | Ge | ≈260 / 470 | The RACK retransmission is lost and the RTO times it. Not re-derived. |
| | Ge+R | ≈95 / 440 | Not re-derived. |
| **SYN lost** | all | 1000 | TCP_TIMEOUT_INIT |
| **Clean** | all | within 1 ms of base | A drops 1 ACK per hybrid trial. Ge moves the existing CCS earlier (zero added bytes). Gl sends nothing. R lowers the server delack_max to 7 ms. |

**Coverage outside the 2-segment case.** tlp_floor_c adds coverage only where ack_hold cannot act:
- Classical 1-segment hello: no partial ACK. F gives ≈60 / 230 vs ≈228 / 336.
- 3-segment hello (MTU 1280 / pq_only_1024): hold_max = 1 lets the second partial ACK through.

### 3.3 Mixtures by loss regime (predicted mean tail-loss gap, @20 / @100)

| Arm | GE burst-2 (P(guard co-lost given tail lost) ≈ 0.5) | Random 5% (P(co-lost) ≈ p) |
|---|---|---|
| A | 54 / 224 | 54 / 224 |
| Ge | ≈60 / 275 | ≈30 / 135 |
| Gl | ≈69 / 326 | ≈46 / 220 |
| F | ≈80 / 330 | ≈80 / 330 |
| **A+Ge** | **≈50 / 225** | **≈30 / 135** |
| F+Gl | ≈71 / 326 | ≈46 / 220 |

These figures use the fast cluster only. If RACK skips are common, the Ge and A+Ge co-loss contributions rise.

netem GE advances per packet, so the lazy guard's co-loss probability equals the eager one's. Real bursty paths are time-correlated, so AGLG probably does better in the wild than netem can show.

### 3.4 What combining does: summary

- **Complementary (the only one):** A + Ge. Each arm covers the other's failure mode. The guard removes the 2·SRTT wait when it is delivered. ack_hold removes the RTT that the PTO waits from the partial ACK when the guard is co-lost. A+Ge is the only arm that is best or tied under both GE-burst and random loss. This is the combination to headline.
- **Redundant:** A+F, A+R, A+D (each = A on hybrid); F+R (= R); F+Ge and R+Ge (= Ge on single tail loss).
- **Interfering:**
  - A+Gl = A, benignly: AGLG never fires, and the pair costs about 10 ms against Gl alone under random loss.
  - F+Gl: a co-lost lazy guard becomes the probe target, about R + tau worse than F alone at 100 ms.
  - D with any client-side timer arm at 100 ms: +40 ms.
- **Mechanistic lesson:** any guard turns a double loss into an extra RTT, because Linux TLP probes the last segment. That argues for the server-side lever (ack_hold) as the base layer of any package.
- **Not valid as an arm:** Ge+Gl (both relocate the same CCS).

### 3.5 Recommended factorial arms

- **Forced-drop mechanism file:** the full 2 × 2 × 3 factorial A{off,on} × F{off,on} × G{none, eager, lazy} = 12 arms, plus diagnostics R(arm), D (after fixing the race) and D+F = 15 arms. Add the delay_D arms (§6).
- **Natural-loss file:** base, A, F, Ge, A+Ge. The stats lens's choice of A+F as "the most informative combination" is withdrawn: both the combinations lens and the stats lens's own C2 predict A+F ≡ A, so spending about 6,400 GE trials on it would confirm an identity.
- **Required harness work:** three new `DropTarget` values. Today `pqbench/profiles.py` has only NONE / CH_SEG1 / CH_SEG2 / SRV_TAIL.
  - `ch_tail_guard`: drop the tail, and the next client segment only if it is the 6-byte CCS at ch_end. On non-guard arms it equals ch_seg2.
  - `ch_both`: drop S1 and S2.
  - `ch_tail_probe`: drop the tail and its first retransmission.
  - Composite arms also need wave2/tlp-floor and engine/tail-guard-arm merged with wave2/ack-hold, plus a composable `recovery_arm`. If this is not merged before the run, do not headline "combinations".

---

## 4. Deployability and safety

### 4.1 How to deploy

- **Mechanism:** a tc clsact BPF program, with an ingress record parser and an egress drop. No kernel patch.
- **What cannot do the drop:**
  - XDP is ingress-only, so it can parse but cannot drop the egress ACK.
  - sockops: `bpf_setsockopt` has no TCP_QUICKACK. `TCP_BPF_DELACK_MAX` accepts only [TCP_TIMEOUT_MIN, TCP_DELACK_MAX], so it can lower the delayed-ACK ceiling but never raise it above 200 ms. No sockops callback gives a verdict on an outgoing ACK (net/core/filter.c `sol_tcp_sockopt` L5479, `bpf_sol_tcp_setsockopt` L5375, v7.0).
- **What sockops can do:** `TCP_BPF_RTO_MIN` exists with the same bounds, so a server-side RTO floor (tlp_floor_s, or the server half of rto_low) can be deployed through sockops without application changes.
- **Production state:** pure ACKs carry `skb->sk` (tcp_output.c L1599-1600: `skb->destructor = skb_is_tcp_pure_ack(skb) ? __sock_wfree : tcp_wfree`). Production should key state on `bpf_sk_storage` via `bpf_tcp_sock`, not on a SYN-time 4-tuple LRU.
- **Placement:**
  - DSR L4 load balancers (Katran, which is DSR-only with IPIP to the backend, https://github.com/facebookincubator/katran; Maglev with GRE, NSDI'16, **unverified this session**): run ack_hold on the backend, and parse the decapsulated inner packet.
  - L7 proxies and CDNs: run it on the box that terminates TCP and emits the ACK.

### 4.2 Effect by client OS

| Client | Prediction | Basis | Confidence |
|---|---|---|---|
| Linux / Android / ChromeOS | Full gain (meas on Linux 7.0) | `tcp_schedule_loss_probe`. Requires tcp_early_retrans 3 or 4 (VM: 3) and SACK. Older and Android GKI kernels not checked. | high (Linux), medium (Android) |
| Windows 10/11 | Probable gain, possibly larger | IETF 98 TCPM slides: TLP on when RTT > 10 ms; single-packet PTO = max(PTO, 1.5·SRTT + WCDelAckT), WCDelAckT = 200 ms (https://datatracker.ietf.org/meeting/98/materials/slides-98-tcpm-tcp-improvements-in-windows-01.pdf). Microsoft blog: RTO "usually 300ms in WAN scenarios"; RACK only in Server 2022 / Windows 11 (https://techcommunity.microsoft.com/blog/networkingblog/algorithmic-improvements-boost-tcp-performance-on-the-internet/2347061). **Unverified:** whether Windows re-arms the PTO on a partial ACK (RFC 8985 §7.2 says SHOULD). | medium |
| macOS / iOS (XNU) | **No effect**: the problem does not exist | `tcp_set_pto`: pto = 2·srtt, +tcp_delack (100 ms) only when ≤ 1 MSS is outstanding, else +2; armed from the latest transmit. Called only from tcp_output when new data is sent. `TCPT_PTO` is cleared only when `th_ack == snd_max`. Main-branch source; which shipping releases contain it is **unverified**. | high (source), medium (releases) |
| No-TLP clients (no SACK, tcp_early_retrans = 0, Windows at RTT < 10 ms) | Tie on latency (≈248 / 436) plus one spurious head retransmission and a DSACK | Base: R + RTO (RFC 6298 rule 5.3 restarts the timer at the partial ACK). A: RTO from the send, which resends S1; the DSACK ACK passes; the tail follows one RTT later. Also ≈ R + RTO. Whether F-RTO changes this when there is no new data was **not traced**. The pre-registered "+0.5 RTT" regression bound is conservative; the model predicts about 0. | medium |
| SYN-cookie connections from clients that send no timestamps | Lose SACK, hence TLP, hence a tie as above | tcp_input.c L7702 (v7.0): `if (want_cookie && !tmp_opt.saw_tstamp) tcp_clear_options(&tmp_opt);`. That Windows sends no timestamps by default is **unverified**. | medium |
| QUIC (if someone copied the idea) | **Strongly harmful** | RFC 9002 §6.2.1: max_ack_delay = 0 for Initial and Handshake; PTO anchored at the last ack-eliciting send. RFC 9000 §13.2.1 MUST ACK Initial packets immediately. Withholding removes the RTT sample, so the PTO uses kInitialRtt: about 999 ms vs about 60 ms at 20 ms RTT. | high |

### 4.3 Drop vs delay (the answer to O1, derived)

These are worked from RFC 6298 rule 5.3 and the oracle anchors. All are predictions.

**TLP client.** A hold of H ms helps only if the released ACK arrives after the PTO, i.e. R + H > 2S + 2, so H > 34 ms at 20 ms RTT and H > 124 ms at 100 ms. A shorter hold re-arms the timer with packets_out == 1 and can be **worse than base**. Example: delay_120 at 100 ms RTT puts the ACK at about 220, just before the 224 ms PTO, giving about 220 + 336 ≈ 556 ms.

**No-TLP client.** Any H < RTO − R (208 ms at 20 ms RTT, 236 ms at 100 ms) re-arms the RTO and costs about H extra. The deployability lens's example: a ~200 ms delay at 20 ms RTT gives about 448 ms vs 248.

**delay_250:** predicted to tie the drop at both RTTs for both client types on a single tail loss. Behaviour on tail + probe loss is unpredicted; measure it.

**Implication.** The real requirement is "hold until the record completes, or for at least max(2S + 2 − R, RTO − R)". The drop is the RTT-independent limit. A compliant delay (≤ 500 ms, RFC 9293 §3.8.6.3 MUST-40, RFC 5681 §4.2) works at short RTT but not where the client RTO exceeds 500 ms + R. State this honestly: a long, RFC-compliant hold is a legitimate variant for short-RTT paths.

### 4.4 Worst cases and risks

- **Tail and its first retransmission both lost:** ack_hold is **better** than base. Corrected: about 302 vs 476 ms at 20 ms RTT, about 660 vs 772 ms at 100 ms. `tcp_send_loss_probe` restarts the RTO from the probe; the RTO resends S1, then the tail follows.
- **Spurious TLPs when nothing is lost.** The protection margin falls from about +200 ms to +2 ms. A spurious probe happens when the full ACK arrives more than 2·SRTT_syn + 2 ms after the tail was sent: roughly when 2·serialisation > R + 2 ms, or when the RTT doubles during the handshake (bufferbloat, cellular grant delay). At 1 Mbit/s (about 12 ms per segment), 24 > 22 at 20 ms RTT, so the probe is spurious; at 5 Mbit/s it is not. The cost is bytes (one segment plus a DSACK), not latency, and Linux undoes the TLP cwnd reduction (RFC 8985 §7.4). The pre-registered gate "hold only if the seg1-to-seg2 gap is < 1 ms" **cannot be evaluated on a lost-tail trial** (seg2 never arrives). Gate on the server's 3WHS SRTT or the uplink rate instead, or accept the byte cost.
- **Cold first RTT sample.** Recovery under ack_hold is 2·SRTT_syn. Anything that inflates the first sample (LTE/5G RRC idle-to-connected promotion, Wi-Fi power save, SYN-queue delay, ARP as in the oracle's trial 1) inflates the gain's floor proportionally. A retransmitted SYN leaves no RTT sample at all, so the PTO falls back to TCP_TIMEOUT_INIT.
- **Settings where it does nothing (fails safe):**
  - Split-TCP PEPs and carrier TCP proxies, which ACK the client themselves. Wang et al., SIGCOMM 2011, is cited from memory (**unverified**).
  - TCP Fast Open: the partial ACK is the SYN-ACK, and TLP is suppressed while `fastopen_rsk` is set. The prototype parses only seq == ISN+1.
  - MPTCP: the DSS option fails `only_timestamp_options()`.
  - TOE or ACK-offloading NICs: tc never sees the ACK.
  - ClientHellos of 3 or more segments (MSS ≲ 875 B) under hold_max = 1.
- **No interaction:** ACK-filter qdiscs (CAKE, DOCSIS ACK suppression), because this ACK is unique. GRO helps: with no loss, coalesced segments produce no partial ACK. Stateful firewalls see one lost ACK.
- **Prototype hardening gaps** (`bpf/pqtc.bpf.c` on branch wave2/ack-hold):
  - 4,096-entry LRU populated at SYN time (evicted under a SYN flood; fails safe).
  - IPv4 / Ethernet only (no IPv6, VLAN or tunnels).
  - hold_max = 1.
- **Unaffected by:** kTLS (the handshake runs in userspace), ECH, TLS 1.2. All still begin with a 0x16 record.

---

## 5. Generalisation

### 5.1 Preconditions for the general principle

The pathology needs all four of:
1. A message of N ≥ 2 segments, entirely in flight (N ≤ cwnd) and written in a single write.
2. A sender that is idle afterwards, waiting for a reply.
3. Tail-only loss.
4. A receiver that ACKs the head immediately.

**Soundness argument** (generalisation lens; medium confidence):
- Before the message completes, a partial cumulative ACK is not actionable for the sender. Its only effects are an RTT sample, freed buffer space, and a timer re-arm into the worse PTO branch.
- Withholding exactly one ACK is indistinguishable from losing it, so correctness is preserved.

**Bounded costs:**
- A late tail: one spurious TLP.
- Tail and probe both lost: still better than base (corrected, §4.4).
- No-TLP sender: about +0.
- A cwnd-limited message (N > cwnd): unsafe. The ACK clock stalls, so exclude it.
- A Nagle-held sub-MSS tail: a wait of about 2·SRTT until the PTO (TLP sends with TCP_NAGLE_OFF).
- A receiver that emits data before the message completes: the hold is defeated.

### 5.2 Sender-side reading

TCP adds the max_ack_delay hedge for one outstanding segment because the receiver might delay its ACK. But an immediate ACK of a single non-final segment shows that the receiver is in quickack mode, so the hedge is unjustified exactly when it bites. QUIC removes the hedge by contract for handshake spaces (RFC 9002 §6.2.1). This is the formal case for an upstream sender change.

A natural kernel hook is `sk_rcvlowat`: a TLS stack setting it to the remaining record length would declare exactly what ack_hold infers. Today's semantics push the ACK out instead, so this would need a new or inverted mode. That is a proposal, not existing behaviour.

### 5.3 Client-side mirror (server flight), measured from existing data

Source: read-only analysis of `~/pqbench-data/suite.db` and `real.db` plus pcaps in the Lima VM, using host scratch scripts `/tmp/ackgen/sf.py` and `/tmp/ackgen/sf3.py`.

**Prevalence and recovery time.** Server-flight tail-only loss occurs in 2.3-2.6% of lossy PQ trials (suite.db, ECDSA-P256, depth 1) and 1.3-1.9% (real.db, RSA-2048, depth 2). Recovery p50 is about 262 ms at 20 ms RTT and about 460-466 ms at 100 ms, the same RTO-class signature. A pure, SACK-free, intra-record partial ACK precedes the tail in about 95-100% of events.

**PQ-specific only with ECDSA certificates.** The classical ECDSA server flight is 1 segment (822 B wire), while PQ flights are 2 segments (1,621-2,424 B), because the ML-KEM ciphertext sits in ServerHello. With RSA the classical flight is already 2 segments. A lost single-segment classical flight also waits about one RTO, so the mirror would make PQ *better* than classical on this event rather than close a gap.

**New blocker: the rustls compat CCS carries the partial ACK.** In essentially every server-flight tail-only event, the 6-byte CCS leaves before the tail arrives and carries the partial ACK:
- suite: hybrid 85/85 and 89/89; pq_only_512 100/100 and 92/92.
- real.db: about 100%.
- Example: real.db trial-004502.

A drop-only filter therefore cannot hide that ACK. The exception is pq_only_1024, 0 of 184 events: ServerHello itself spans 2 segments. RFC 8446 Appendix D.4 says the client sends the CCS "immediately before its second flight", so deferring the CCS until the flight completes is RFC-literal and is a prerequisite for the mirror. Use pq_only_1024 as the positive control.

**Unexplained:** a fast-recovery subgroup in real.db classical RSA (p25 28.6 ms), probably an RTT-estimator artefact (**unverified**). This method cannot see events where every flight segment was lost.

### 5.4 Why ack_hold on the ClientHello is uniquely clean

The receiver of the connection's first application message has nothing to send until that message completes. So the partial ACK can only travel in a pure, filterable segment. Every later case (server flight, SSH replies, HTTP responses) has a receiver that may already be sending data (CCS, SETTINGS, KEXINIT) carrying the ACK. Those cases need the endpoint's stack to cooperate, not a filter.

### 5.5 Larger PQ signatures

Under i.i.d. loss, the per-flight tail-only probability is about p(1−p), independent of N.

Estimated depth-2 flights:

| Signature | Approx. flight size | Segments |
|---|---|---|
| ML-DSA-44 | ~12 KB | 9 |
| ML-DSA-65 | ~16 KB | 11-12 |
| ML-DSA-87 | ~21 KB | 15 |
| SLH-DSA-128s | ~26 KB | 18 |
| SLH-DSA-128f | ~53 KB | 37 |

FIPS 204/205 byte sizes were recalled rather than re-fetched (**unverified this session**).

Beyond about 14.5 KB (initcwnd 10 × 1448) the tail sits in a later slow-start round. Any hold must be restricted to "remaining in message ≤ 1 MSS". In TLS 1.3 only the TLS stack knows which encrypted record is the last of the flight.

### 5.6 Other protocols

| Protocol | Applicability | Basis |
|---|---|---|
| DNS over TCP | **Best non-TLS fit**: large DNSSEC and future PQ-DNSSEC responses after TC=1 fallback; 2-byte length prefix | RFC 7766 §8. Not measured. |
| IKEv2 over TCP | Plausible; 16-bit length prefix; PQ key exchanges in IKE_INTERMEDIATE are mostly 1-2 segments | RFC 8229 §3.1. Sizes **unverified**; deployment rare. |
| SSH (mlkem768x25519-sha256, the default since OpenSSH 10.0) | Marginal. The client KEX init (~1.2 KB) fits one segment unless MSS ≲ 1,250 (estimated). | https://www.openssh.com/txt/release-10.0, https://www.openssh.com/pq.html. RFC 4253 §6 from memory (**unverified**). |
| WireGuard | Not applicable (UDP, 148/92 B messages) | — |
| MQTT / IoT | The exposure is the TLS ClientHello at small MSS (536 B, 6LoWPAN, NB-IoT). Constrained stacks may lack TLP, making the hold useless or mildly harmful. | lwIP lacking TLP **unverified** |
| HTTP after the handshake | Requests usually fit one segment. Short responses inherit the record-visibility and piggyback issues. | — |

---

## 6. Recommended definitive experiment

This synthesises the stats-design lens with both critiques. Throughput, from real.db: 0.705 s per trial overall. GE hybrid cells average about 0.80 s, clean cells about 0.67 s, forced cells about 1.0 s.

### 6.1 Phase 0: gates before the main run (about 35 min). Failing a gate changes the plan.

| Gate | Content | Trials | Pass condition / action |
|---|---|---|---|
| G0a Oracle re-validation | base, A × forced ch_seg2 × RTT {20,100} × 30. Static neighbours. Log client tcpi_rtt, tcpi_rttvar and tcpi_rto immediately after connect() and just before the ClientHello. | 120 | The trial-1 outlier disappears. Regress the gap on 2·tcpi_rtt (slope ≈ 1, intercept ≈ 2 ms). If not, the 2S+2 model is wrong; stop and re-derive. |
| G0b delack_srv validity | 50 trials at 0% loss; pcap the S1-to-ACK delay at the server tap. Set QUICKACK=0 on the listener (child inheritance **unverified**) or use TCP_DEFER_ACCEPT. | 50 | ≥ 95% of S1 ACKs delayed by about 40 ms. Otherwise fix it or drop P4. |
| G0c Safety cells | base, A × {none, ch_seg2} × RTT {20,100} × {1 Mbit/s uplink, ±5 ms jitter, no-TLP client (tcp_early_retrans=0 in the client netns; confirm the sysctl is per-netns)} × 30 | 720 | Report tcpi_dsack_dups, extra client bytes, and latency. Abort the deployment claim if the no-TLP median exceeds base + 0.5 RTT. |
| G0d Harness | Implement ch_tail_guard, ch_both, ch_tail_probe and the composite arms; smoke 5 trials each. Per trial, log whether the tail was retransmitted by RACK, TLP or RTO (per-netns nstat TcpExtTCPLossProbes, TCPLostRetransmit, TCPTimeouts, or pcap timing). | ~100 | All targets drop exactly what they claim (drop_done). |

### 6.2 Main run, as 8 time-balanced waves (about 6.5 h)

Each wave holds 1/8 of every cell below, with arms shuffled within each netem block. Stopping after k waves (a time-based rule, fixed in advance) keeps the data balanced and costs no alpha. Analysis is stratified by wave, to absorb drift on the shared VM.

| File | Arms | Cells | Reps | Trials | Est. time |
|---|---|---|---|---|---|
| **M-core** (forced, 0% loss) | 15: full A × F × G{none, Ge, Gl} factorial (12) + R(arm), D, D+F | Hybrid targets {none, ch_seg1, ch_seg2, ch_tail_guard, ch_both, ch_tail_probe, srv_tail} × RTT {20,100} | 20 | 4,200 | ~1.15 h |
| **M-classical** | same 15 | classical {none, ch_seg1} × RTT 2 | 20 | 1,200 | ~0.25 h |
| **M-delay** | base, A, delay_40, delay_120, delay_250 | {none, ch_seg2, ch_tail_probe} × RTT 2 (TLP client), plus ch_seg2 × RTT 2 (no-TLP client) | 20 | 800 | ~0.2 h |
| **Clean / safety** | base, A, F, Ge, A+Ge | 0% loss: hybrid × RTT 2 (200 reps), classical × RTT 2 (50 reps) | 200 / 50 | 2,500 | ~0.47 h |
| **N** (natural loss) | base, A, F, Ge, A+Ge | Hybrid × GE burst-2 {2%, 5%} × RTT {20,100} | 1,000 | 20,000 | ~4.45 h |
| **Total** | | | | **~28,700** | **~6.5 h**, plus phase 0 ≈ 7.1 h |

Notes:
- 1% loss cells are dropped. A 5% trial carries about 6x the information of a 1% trial, and 2% about 2.4x. Using 2+5% matches the tlp-floor pre-registration definition of "lossy".
- Classical, pq_only and rto_low are removed from N. They are covered by real.db, the clean cells and M.
- **Optional wave 9, if time remains:** random 5% loss × {A, Ge, A+Ge} × RTT 2 × 500 = 3,000 trials (~0.7 h). This tests the predicted regime flip (Ge best under random loss, A best under GE). Otherwise schedule it as a follow-up night.
- **Fallback if composite arms are not merged:** N with {base, A, F} at about 1,670 reps per cell. Report "combinations not tested" rather than headline them.

### 6.3 Power (stats lens, recomputed for this allocation)

**Base timer-band share.** The band is 2R + 150 < excess < 900 ms. For hybrid GE 2+5% in real.db (n = 4,954) the share is 5.07% (6.16% without the 900 ms cap). The expected ack_hold reduction is π_tail × 0.85, i.e. 1.6 pp (π = 1.9%, the dossier's pcap count) to 2.1 pp (π ≈ 2.5%). The 2.5% figure is a proportional-rescaling assumption, **not measured**; recount it from pcaps-real.

**Unconditional effect at 4,000 per arm** (one-sided α 0.05, π = 1.9%): power ≈ 0.97 and MDE80 ≈ 1.15 pp. These are interpolated between the lens's computed points: 3,200 per arm gives 0.94 / 1.28 pp, and 4,800 gives 0.99 / 1.06 pp. The previously pre-registered 880-1,820 per arm had power of only 0.6-0.73.

**Conditional tail-only effect.** About 1,000 × (1.1-1.4% + 2.9-3.6%) ≈ 40-50 tail-only events per arm per RTT. The contaminated simulation needs only 10-15 events for power ≥ 0.95. This test requires the timing-based `ch_loss_class` classifier from the client-side tap (wave1-decision.json code_changes step 7).

**Forced cells.** ack_hold vs base has power ≈ 1.0 at n = 5. At n = 20 the shift MDE between near-equal arms is about 7-10 ms; quote 10-20 ms to allow for VM drift. The bootstrap resampled the oracle's 30 values, including the trial-1 artefact, so it is mildly contaminated (O5).

**Model-based decomposition (secondary).** Δ = π̂ × Δ̂_tail, about 2.5x more precise than the direct estimate, valid only if Δ_other ≈ 0. The ClientHello loss class is pre-treatment, because both segments leave back-to-back under IW10 before any ACK. Post-stratifying the direct estimator on loss class is worth about 17-26% more trials.

**Not yet computed:** the power for a continuous primary (mean excess per lossy trial; heavy-tailed). **Compute it from real.db before freezing the pre-registration.**

### 6.4 Hypotheses and multiplicity

**Primary: fixed-sequence gatekeeping at one-sided α = 0.05; stop at the first failure.**
- **P1, mechanism.** Forced ch_seg2: A < base on median gap, at both RTTs (intersection-union).
- **P2, per-event headline.** GE tail-only conditional: A < base on median recovery, per RTT (intersection-union).
- **P3, population.** GE 2+5% pooled: mean excess per lossy trial, A < base (stratified bootstrap over RTT × loss × wave, 10k resamples). The band share is co-reported with ±50 ms threshold sensitivity, but it is not the primary: at 100 ms, F's predicted ≈330 ms sits about 20 ms below the 350 ms cut, so band comparisons between fast arms hinge on jitter.
- **P4, not just the stock delayed ACK.** Forced ch_seg2 at 100 ms: A < D (only if G0b passed).

**Secondary: Holm at 0.05.**
- C1 (headline combination): on ch_tail_guard, (A+Ge) − Ge < 0. Predicted about −20 ms at 20 ms RTT and about −100 ms at 100 ms (fast cluster). Analyse with medians and the per-arm cluster proportions.
- C2: A+Gl ≡ A (TOST ±10 ms), and guard_fired == 0 on 100% of A+Gl trials.
- C3: on ch_tail_guard, (F+Gl) − F > 0 (interference). Predicted about +17 / +100 ms.
- C4: A+F ≡ A on hybrid ch_seg2 (TOST ±15 ms at 20 ms RTT, ±25 ms at 100 ms), and A+F < A on classical ch_seg1.
- C5: at 100 ms, (D+F) − F ≈ +40 ms (> 0).
- C6: A < F on forced ch_seg2 at 100 ms (predicted −90 to −120 ms; the re-arm channel).
- D1: delay_250 ≡ A (TOST) on ch_seg2, for TLP and no-TLP clients, at both RTTs.
- D2: delay_120 > A on the no-TLP client at 20 ms and on the TLP client at 100 ms.

**Exploratory.** A × F interaction on the GE band (descriptive; MDE ≈ 1.8 pp, underpowered). Per-cell p95 and p99. Cluster proportions on ch_both and ch_tail_guard. The Δ_other stratum. The model-based decomposition. Server-flight-tail behaviour of R-containing arms. ch_tail_probe values against the corrected predictions (A ≈ 302/660).

**Safety / non-inferiority** (Clopper-Pearson bounds):
- 0%-loss spurious retransmits or DSACKs: 0 of 400 per arm gives an upper 95% bound of 0.75%.
- Clean median shift: TOST ±1 ms.
- `server_acks_withheld == 0` on all classical trials.
- Withhold coverage ≥ 90% on tail-only events.

### 6.5 Failure criteria (pre-register)

**ack_hold fails as a contribution if any of these hold:**
- (a) P1 fails, or A's forced ch_seg2 median gap is > 0.5 × base at 20 ms RTT.
- (b) The clean median shifts by more than 1 ms, or the spurious-retransmit upper bound exceeds 1%.
- (c) The no-TLP client median exceeds base + 0.5 RTT (G0c or M-delay).
- (d) The ch_tail_probe median under A is worse than base.

**The combination claim fails if** the C1 CI includes 0, or the slow cluster dominates A+Ge on ch_tail_guard. Then report "combining is redundant or interfering; ack_hold alone is the base layer".

**The drop-vs-delay distinction collapses if** D1 holds at every RTT tested. Then reframe the contribution as "hold the intra-record ACK for at least one client RTO − RTT; the drop is the RTT-independent limit", and note that RFC-compliant delays fail at long RTTs (§4.3).

**The 2S+2 model fails if** the G0a regression slope departs from 1 by more than 0.2. Then re-derive all the predictions in §3.2.

### 6.6 Write-up framing

- Headline the per-event effect (4.6x at 20 ms, 2x at 100 ms) and the mechanism.
- Report the population effect honestly: a few ms per lossy handshake, under 1 ms at realistic loss.
- State that the benefit is for Linux/Android, Windows is probable but unverified, macOS/iOS are unaffected, and QUIC is not applicable (copying the idea there would be harmful).
- Cite and distinguish the TI patent family. Correct the WCDelAckT citation.
- Say "equivalent to one lost ACK", never "RFC-compliant".

---

## 7. Open questions

1. **Real clients.** Does the 248/436 ms behaviour reproduce for Chrome on Linux, Chrome on Android and Chrome/Edge on Windows 11 over a real path? Does Safari show no problem and no gain, as XNU source predicts? Run a matrix with 20 trials per client and a forced tail drop.
2. **Real servers.** How do the top N TLS origins ACK a split PQ ClientHello whose tail is missing: immediately, after about 40 ms, after about 200 ms, or never? Use a scapy raw-socket survey. If some already delay that ACK, part of ack_hold's behaviour exists in deployed practice.
3. **Windows partial-ACK re-arm.** RFC 8985 §7.2 says SHOULD; Windows behaviour is unverified. It decides the size of the Windows benefit.
4. **The RACK retransmit-sample skip.** How often does `tcp_rack_advance` discard the probe's SACK sample on netem vs a real path? This decides whether co-loss cells are bimodal. Test with netem jitter or a small extra probe-path delay.
5. **Anchors.** The true SRTT_syn (26/111 back-solved vs 21/101 implied by rto_low's tcpi_rto of 64/304). Is the trial-1 artefact caused by ARP? Settle both with G0a.
6. **delack_srv inheritance.** Does TCP_QUICKACK=0 or pingpong on the listener carry over to the child before S1 is processed?
7. **Offloads and bare metal.** Does the gain survive TSO/GSO/GRO on and a non-VM timer source?
8. **Prevalence.** Recount the tail-only prevalence per loss rate from pcaps-real; real.db has no per-trial tail_only column and an empty packets table.
9. **Upstream.** Has net-next changed `tcp_schedule_loss_probe` or `tcp_set_xmit_timer` in 2025-2026 (unverified)? Would netdev accept "anchor the PTO at transmit time" (XNU-style) or "drop the rto_min hedge after an immediate single-segment ACK"?
10. **Patents.** A systematic CPC search (H04L 69/16, H04L 69/163, H04L 1/1854, H04L 47/193) on Espacenet or USPTO PPUBS, with terms such as `acknowledg* AND (suppress* OR withhold*) AND (record OR "message length") AND (probe OR "retransmission timer")`. Check the US12316548 assignee and status. Verify the Cheng 2017 patch text in full.
11. **The mirror arm.** Does deferring the rustls compat CCS until the server flight completes (RFC 8446 D.4-literal) make a client-side mirror workable, and is pq_only_1024 a clean positive control?
12. **Production gating.** Is a gate on the server's 3WHS SRTT or the uplink rate effective against spurious probes on slow uplinks, or should the byte cost simply be reported?
13. **Unverified citations still used:** Wang et al. SIGCOMM 2011 (cellular middleboxes); Maglev NSDI'16; FIPS 204/205 byte sizes; RFC 4253 §6; whether Windows sends timestamps by default; browser use of TFO and TCP_NODELAY; lwIP lacking TLP; Holm (1979), Maurer-Hothorn-Lehmacher (1995) and Berger's intersection-union test as method references (URLs not fetched).

---

### Files and data referenced

- Oracle data and script (branch `wave2/ack-hold`): `docs/swarm/ackhold-oracle/summary-{base,hold}-{20,100}.csv`, `bpf-summary-*.csv`, `scripts/ackhold_oracle.sh` (no neighbour pinning).
- Static-neighbour setup: `/Users/helios/stripe-project/pqbench/pqbench/netns.py` (L287-289, L493-495).
- BPF prototype: `bpf/pqtc.bpf.c` on `wave2/ack-hold` (`s_ingress`, `s_egress`, `only_timestamp_options`, `gso_skip`, `parse`). The worktree `/Users/helios/stripe-project/pqbench-wt/ack-hold` may no longer be on disk.
- Harness: `pqbench/profiles.py` (`DropTarget`) and `pqbench/sweep.py` (`drop_targets` validation) on `wave2/ack-hold`; `pqbench-core/src/counting.rs` L722, L793 (`set_nodelay`).
- Wave 1 and 2 context: `docs/swarm/WAVE1-IDEATION.md`, `docs/swarm/wave1-decision.json` (branch `swarm/wave1-dossier`); `sweep-ackhold.yaml`; `sweep-tlpfloor.yaml` and `docs/DESIGN.md` decision 39 (branch `wave2/tlp-floor`); `docs/RESULTS-ARMS.md` §1.4; `docs/RESULTS-REAL.md`.
- Analysis scratch, outside the repo: `/tmp/ackgen/sf.py`, `/tmp/ackgen/sf3.py`, `/tmp/ackgen/{real,suite}.out`, `/tmp/ahscripts/power.py`, `/tmp/ahstat/real.db` (read-only copy).
- VM (read-only inspection): kernel 7.0.0-38-generic, CONFIG_HZ=1000, tcp_early_retrans=3, tcp_sack=1, tcp_recovery=1, tcp_reordering=3, tcp_pingpong_thresh=1, tcp_rto_min_us=200000, tcp_backlog_ack_defer=1.
