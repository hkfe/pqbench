# Sender-side root-cause fix for the partial-ACK TLP inflation (future work)

**Status: proposal for discussion. The patch here is UNTESTED: never compiled, booted or run.
It is NOT for submission to netdev without the author's review and a measured result.**
No kernel was built for this document, because the pre-registered overnight sweep was using the VM's
CPU. The only checks run were `git apply --check` on the nine touched files at each base.

**Revision 2 (after review on PR #17).** Changes from the first draft: the gate now also fires when
both ClientHello segments are one TSO/GSO skb, which is the default on real Linux and Android clients
(§3.0 test 1, §5.3); the gate now requires a pure ACK, and the safety argument is corrected (§3.0); a
`TcpExtTCPTLPPromptAck` MIB counter is part of the draft; the derived timings now use one scale,
S = RTT, throughout (§2.2); and the attribution to `ed66dfaf236c` is narrowed (§2.4).

This document does not change the project's contribution. ack_hold (a server-side workaround that
helps unmodified Linux and Android clients today) is still the contribution. This is the "send a
netdev patch" answer to objection O2 in `WAVE3-RESEARCH.md` §2, written out so that the author
can decide whether to take it further.

Notation follows `WAVE3-RESEARCH.md` §3. S is the client's SRTT (one handshake sample, so about the
RTT). R is when the server's partial ACK reaches the client, measured from the ClientHello send
(about the RTT). RTO is `icsk_rto`. "Derived" means predicted from the code, not measured.

---

## 1. Source base and what was checked

| Item | Value |
|---|---|
| Linux mainline | `torvalds/linux` master **`e844957d87c06463e4a63eae5a2544b9fec88b31`** (2026-12-09, "Merge tag 'nfsd-7.4-3'"), between v7.4-rc6 and v7.4 |
| Linux v7.0 | tag `v7.0`. The VM runs Ubuntu `7.0.0-38`, which is not byte-identical to it, so line numbers there may differ slightly |
| XNU | `apple-oss-distributions/xnu` main `f6217f891ac0` (xnu-12377.1.9, 2025-10-16) |
| Files read in full | `net/ipv4/tcp_output.c`, `tcp_input.c`, `tcp_recovery.c`, `tcp_timer.c`, `include/net/tcp.h`, `include/net/inet_connection_sock.h` |
| History | `git log` (GitHub API) of `tcp_output.c`, `tcp_input.c` and `tcp_recovery.c` from 2023-01-01, plus GraphQL `blame` of every cited line at master |
| netdev | patchwork `netdevbpf` API, 2023-01 to 2026-12, searched for "loss probe", "TLP", "rto_min", "rearm", "delayed ack", "partial ack", "xmit timer", "tail loss", "probe timeout", "rto". **lore.kernel.org was not reachable**: it returned an anti-bot page to scripted requests, so mailing-list threads that never became patches were not searched (§7) |

`tcp_schedule_loss_probe()` is the same at master and v7.0 apart from one line: master moved the
`!tp->packets_out` test into `tcp_set_xmit_timer()` (`fca59a2dd0b8`, §7). `tcp_rearm_rto()` is
identical in both.

---

## 2. The mechanism, with citations

Line numbers are given as **master e844957d87c0 / v7.0**.

### 2.1 Transmit: the PTO is armed for a 2-segment flight

The client sends both ClientHello segments in one `tcp_write_xmit()` call.

- `tcp_event_new_data_sent()` (tcp_output.c **L83 / L89**) adds each segment to `packets_out`.
- At the end of `tcp_write_xmit()`, `tcp_schedule_loss_probe(sk, false)` is called (**L3159 / L3095**)
  with `packets_out == 2`.
- In `tcp_schedule_loss_probe()` (**L3165 / L3101**):

```c
	if (tp->srtt_us) {
		timeout_us = tp->srtt_us >> 2;              /* 2*SRTT (srtt_us is 8x) */
		if (tp->packets_out == 1)                   /* L3194 / L3130 */
			timeout_us += tcp_rto_min_us(sk);       /* L3195 / L3131 */
		else
			timeout_us += TCP_TIMEOUT_MIN_US;       /* 2 ms */
		timeout = usecs_to_jiffies(timeout_us);
	} else {
		timeout = TCP_TIMEOUT_INIT;
	}
	rto_delta_us = advancing_rto ?                  /* L3204-3206 / L3140-3142 */
			jiffies_to_usecs(inet_csk(sk)->icsk_rto) :
			tcp_rto_delta_us(sk);
	if (rto_delta_us > 0)
		timeout = min_t(u32, timeout, usecs_to_jiffies(rto_delta_us));
	tcp_reset_xmit_timer(sk, ICSK_TIME_LOSS_PROBE, timeout, true);   /* L3210 / L3146 */
```

  On the transmit path (`advancing_rto == false`), the cap is `tcp_rto_delta_us()` (tcp.h **L2764**),
  which is the head skb's transmit time plus `icsk_rto`. The PTO therefore fires at
  **t0 + min(2S + 2 ms, RTO)**. This is the timer ack_hold preserves.

### 2.2 Partial ACK: the PTO is re-armed into the single-segment branch, measured from now

The server quick-ACKs segment 1. Segment 1 is the first data segment, so the receiver is in quickack
mode: `tcp_event_data_recv()` L1048, first-segment `tcp_incr_quickack()` L1066 (v7.0: L1016, L1034),
and `__tcp_ack_snd_check()` L6215 / L6134.

- `tcp_ack()` (tcp_input.c **L4313 / L4246**) calls `tcp_clean_rtx_queue()` (**L3639 / L3602**).
  Segment 1 is removed and `packets_out` drops to **1**. The RTT sample updates SRTT and RTO
  through `tcp_ack_update_rtt()` → `tcp_rtt_estimator()` → `tcp_set_rto()`.
- Because new data was cumulatively ACKed, `flag |= FLAG_SET_XMIT_TIMER` (**L3773 / L3736**).
- Unless RACK armed a reordering timer (`tcp_identify_packet_loss()` clears the flag when
  `tcp_rack_mark_lost()` returns true, **L3346-3347 / L3309-3310**), `tcp_ack()` calls
  `tcp_set_xmit_timer()` (**L4465-4466 / L4395-4396**):

```c
static void tcp_set_xmit_timer(struct sock *sk)          /* L3590 / L3553 */
{
	if (!tcp_sk(sk)->packets_out || !tcp_schedule_loss_probe(sk, true))
		tcp_rearm_rto(sk);
}
```

- Now `tcp_schedule_loss_probe(sk, advancing_rto = true)` runs with `packets_out == 1`. It adds
  `tcp_rto_min_us(sk)` (tcp.h **L953**; 200 ms by default, `TCP_RTO_MIN = HZ/5` at L162), and caps by
  the **full** `icsk_rto` **from now**, because `advancing_rto` takes the `icsk_rto` branch rather
  than `tcp_rto_delta_us()`. `tcp_reset_xmit_timer()` (tcp.h **L1693**) arms relative to now.

The probe therefore fires at **R + min(2S + rto_min, RTO)**. In the first flight the RTO is itself
inflated by `rto_min`, because the first sample sets `rttvar_us = max(mdev_us, tcp_rto_min_us(sk))`
(`tcp_rtt_estimator()` **L1165 / L1130**). So `rto_min` enters twice:

All derived values in this document use **one scale**: S = R = RTT exactly, and the first-flight RTO
is S + `rto_min` (from the `rttvar_us` floor above), i.e. 220 ms at 20 ms RTT and 300 ms at 100 ms.

| RTT | Transmit-armed PTO (what ack_hold keeps) | After the partial ACK (stock), derived | Same, with measured `tcpi_rto` | Pilot base (measured) |
|---|---|---|---|---|
| 20 ms | t0 + 2S + 2 ≈ 42 ms | R + min(2S + 200, RTO) = 20 + min(240, 220) ≈ **240 ms** | 20 + 225 ≈ 245 | 269 |
| 100 ms | t0 + 2S + 2 ≈ 202 ms | R + min(2S + 200, RTO) = 100 + min(400, 300) ≈ **400 ms** | 100 + 321 ≈ 421 | 436 |

At both RTTs the RTO cap, not 2S + `rto_min`, is what binds. The measured `tcpi_rto` is from
`PILOT-WAVE2.md` (225-226 ms at 20 ms, 321-322 ms at 100 ms). The pilot sits about 30-36 ms above the
derived value, the same offset seen for ack_hold (§3.4). An earlier draft wrote 248 / 436 here, using
"RTO ≈ 3S ≈ 336" from `WAVE3-RESEARCH.md` §1.2. That 336 is **empirical**: it was partly back-solved
from the 436 ms measurement, so it cannot also be used to show that the model matches the measurement.
What the model does predict is the **shape**: the probe leaves one R plus one full RTO after the
ClientHello instead of about 2S after it.

### 2.3 When it fires

`tcp_write_timer_handler()` dispatches `ICSK_TIME_LOSS_PROBE` to `tcp_send_loss_probe()`
(tcp_timer.c **L718 / L715**; tcp_output.c **L3236 / L3172**). With nothing unsent, it retransmits the
last skb, records `tlp_high_seq` (**L3288 / L3224**) and re-arms the RTO from now (**L3294 / L3230**).
The RACK half of RFC 8985 is in `tcp_recovery.c` (`tcp_rack_mark_lost()` L95, `tcp_rack_reo_timeout()`
L117). It plays no part in the single-tail-loss case, because nothing after the tail is SACKed.

### 2.4 Why the code is this way (git history)

| Commit | What it did | Relevance |
|---|---|---|
| `6ba8a3b19e76` "tcp: Tail loss probe (TLP)" (Dukkipati, 2013) | `packets_out == 1: PTO = max(2*RTT, 1.5*RTT + 200ms)`; `PTO = min(PTO, RTO)` | Origin of the single-segment allowance, which is there for the receiver's delayed ACK |
| `bb4d991a28cc` "tcp: adjust tail loss probe timeout" (Cheng, 2017) | `2*RTT + (inflight == 1 ? 200ms : 2ticks)` | Current form (wave 3 could only see this in a search snippet; it is now verified) |
| `df92c8394e6e` "tcp: fix xmit timer to only be reset if data ACKed/SACKed" (Cardwell, 2017) | Re-arm once per ACK, and only on forward progress | Why the re-arm happens exactly at the partial ACK. Re-arming on an ACK is older still: TLP as merged in 2013 already re-armed the PTO from now on each ACK |
| `a2815817ffa6` (Cardwell, 2017) | Compute the RTO cap from the head's transmit time (`tcp_rto_delta_us`) | The transmit-path cap |
| **`ed66dfaf236c`** "tcp: when scheduling TLP, time of RTO should account for current ACK" (Cardwell, 2017) | Added `advancing_rto`: on an ACK the cap is the full RTO **counted from now** instead of from the head's send time | It did **not** introduce the re-arm (that predates it, see above). It made the **cap** move with the re-arm, which is what lets the probe reach R + RTO in our case. Its commit message: after "t=100ms: receive an ACK for N-1 packets", capping from the original send "means if the ACK for the tail of the flight takes longer than an RTT to arrive (often due to delayed ACKs), then the TLP timer fires too quickly." |
| `1c2709cfff1d` (Cardwell, 2023) | `TCP_TIMEOUT_MIN_US` (2 ms) floor in µs, and `tcp_rto_min_us(sk)` in the TLP formula | Per-socket/route `rto_min` now flows into the PTO (which is why `tlp_floor` works) |
| `fca59a2dd0b8` "tcp: reduce calls to tcp_schedule_loss_probe()" (Dumazet, 2026-02) | Moved the `packets_out` test into `tcp_set_xmit_timer()` | Cosmetic for this purpose; the only v7.0 → master difference |

Any fix has to respect the case `ed66dfaf236c` describes. The scenario it protects is ours with one
difference: there, the **tail's ACK is delayed by the receiver**. Here the tail is **lost**. The sender cannot tell these
apart at the moment of the partial ACK. Every candidate below is a way to find evidence that the tail's
ACK will **not** be delayed.

### 2.5 Standards position

- RFC 8985 §7.2: the sender "SHOULD start or restart a loss probe PTO timer ... upon receiving an ACK
  that cumulatively acknowledges new data". When FlightSize is one segment it "MAY inflate the PTO by
  TLP.max_ack_delay", whose value "is implementation specific". If Now() + PTO is later than the RTO
  expiration, the PTO is moved to the RTO time. **Linux follows the RFC.** The inflation is a MAY,
  and Linux chose `tcp_rto_min` for it.
- RFC 9002 §6.2.1 and Appendix A.8 (QUIC): the PTO is restarted on send or acknowledgement, but
  `GetPtoTimeAndSpace()` computes it as `time_of_last_ack_eliciting_packet + duration`, which is
  **anchored at the last send**. `max_ack_delay` is 0 in the Initial and Handshake spaces. This is
  the closest standards precedent for candidate B.
- XNU `tcp_set_pto()` (bsd/netinet/tcp_timer.c **L3069-3114**) computes `pto = 2*srtt`, adds
  `tcp_delack` only if at most one MSS is outstanding **at transmit** (L3102-3106), otherwise adds 2
  ticks. It caps by `t_rxtcur` and arms from the latest transmit (`tcp_offset_from_latest_tx`, L3113).
  It is called only from `tcp_output()` when new data is sent (tcp_output.c L3078). The ACK path
  clears `TCPT_PTO` only when `th_ack == snd_max` (tcp_input.c L5552-5554); a partial ACK neither
  cancels nor re-arms it. XNU also deviates from the RFC 8985 SHOULD, in the direction of candidate B.

---

## 3. Candidate fixes

All three are draft bits of one netns sysctl, `net.ipv4.tcp_tlp_partial_ack`, default 0 (stock).
This is for testing (§5): one booted kernel can serve as control and treatment, and the setting can
differ between the client and server namespaces. An upstream submission would probably drop the sysctl.

### 3.0 Shared evidence test: the "prompt partial ACK" (`FLAG_ACK_PROMPT`)

Computed in `tcp_clean_rtx_queue()`, next to the existing `FLAG_ACK_MAYBE_DELAYED` heuristic
(L3754-3763). It is set only if **all** of the following hold:

0. The ACK is a **pure ACK**: the segment carrying it has no payload (`seq == end_seq` on the
   incoming skb; the same test `tcp_ack()` uses for `FLAG_DATA`, but `tcp_clean_rtx_queue()` cannot
   see the caller's flags, so it reads the incoming skb directly).
1. The ACK newly and cumulatively acknowledged **exactly one full-sized** (≥ `mss_cache`),
   never-retransmitted segment (`pkts_acked == 1`, Karn-clean), and it is not
   `FLAG_ACK_MAYBE_DELAYED`. The acknowledged segment may be a whole skb, or the head of a TSO/GSO
   skb that `tcp_tso_acked()` trimmed (`fully_acked == false`). The second case is the **default on
   real clients**: with the stock `net.ipv4.tcp_min_tso_segs = 2`, a 1,749 B ClientHello written in
   one `sendmsg()` is a single skb with `pcount == 2` (DESIGN §13.31). The first draft required
   `fully_acked`, which made A and B no-ops on every stock Linux and Android client. pqbench forces
   one segment per skb, so its testbed would not have shown this.
2. Nothing is SACKed, either before or after (`!prior_sacked`, `sacked_out == 0`), and `retrans_out == 0`.
3. Exactly one segment is still outstanding (`packets_out == 1`).
4. The ACK's RTT sample is within `margin` of `min_rtt`, where
   `margin = clamp(min_rtt/8, 2 ms, TCP_ATO_MIN/2 = 20 ms)`. So the ACK was not held by a delayed-ACK
   timer. Linux's first delayed-ACK timeout is `TCP_ATO_MIN` = 40 ms, which is above the margin.
5. The remaining segment was transmitted within `margin` of the acknowledged one, i.e. back-to-back.
   It therefore reached the receiver in essentially the same ACK state. In the TSO case the remaining
   segment is the trimmed skb itself, so the two transmit times are identical and this test holds
   trivially.

Why this addresses the allowance's reason. A receiver that delays ACKs (RFC 1122 §4.2.3.2, RFC 5681
§4.2, RFC 9293 §3.8.6.3) must ACK at least every second full-sized segment, and may hold a lone
segment's ACK up to 500 ms. A prompt **pure** ACK of a **single** full-sized segment is evidence that
the receiver is not delaying ACKs right now (Linux quickack mode, `TCP_QUICKACK`, or an
ACK-every-segment policy). It is evidence, not proof:

- **Piggybacked ACKs are excluded by test 0.** A delaying receiver that has data of its own to send
  sends the ACK at once on that data. This is common mid-connection (HTTP/2, pipelined
  request/response). Without test 0 the gate would pass, the tail's ACK could still be delayed
  (40 ms or more on Linux, 100-200 ms on XNU and Windows), and A or B would send a spurious probe.
  The first draft lacked this test and wrongly claimed such a receiver never ACKs promptly. For the
  TLS handshake test 0 costs nothing: the server sends no data until it has the whole ClientHello,
  so its ACK of segment 1 is always pure.
- **Residual cases that test 0 does not exclude.** A delaying receiver can still send a prompt pure
  ACK for other reasons: a window-update ACK after the application reads (Linux `tcp_cleanup_rbuf()`),
  a quickack budget that runs out between segments 1 and 2 (§3.1), or non-Linux policies that were
  not read for this document. In these cases A or B sends one spurious probe. The cost is bytes, not
  latency (§3.1).
- **A stricter variant was considered and not taken:** limiting the gate to the first flight
  (`tp->bytes_acked` below one initial window, as C does). On the first flight a Linux receiver is
  certainly in quickack mode. This would remove most mid-connection risk but also most
  mid-connection benefit. It is a one-line change if a reviewer prefers it.
- **The ACK-every-other receiver.** In the case `ed66dfaf236c` was written for, an ACK-every-other
  receiver whose pair was completed by the ACKed segment, the ACK covers **two** segments, so test 1
  fails and the stock allowance applies. This only works for flights of **more than two** segments.
  For our N = 2 flight, "N−1 ACKed" means `pkts_acked == 1`, exactly what test 1 accepts, so for
  N = 2 the protection rests on test 4: a receiver that delayed segment 1's ACK fails the margin.
- In Linux pingpong (delayed-ACK) mode, one full segment does not meet the "more than one full frame"
  rule in `__tcp_ack_snd_check()`. That segment's ACK is therefore delayed, and test 4 fails.

The gate's hit rate is counted in a new MIB counter, `TcpExtTCPTLPPromptAck`. It counts at every
sysctl setting, including 0, so a stock-mode run measures how often A and B **would** have fired.

**On jittery paths the gate will often fail.** The margin is clamp(min_rtt/8, 2 ms, 20 ms): about
2.5 ms at 20 ms RTT. On Wi-Fi and cellular paths (the Android target) RTT jitter is often larger
than that, so test 4 often fails and A and B silently fall back to stock behaviour. The derived
numbers in §3.1-§3.4 assume a jitter-free path such as the testbed. Real-path benefit is lower, by
an amount that has to be measured.

When the test fails, behaviour is exactly stock.

### 3.1 Candidate A: no delayed-ACK allowance after a prompt partial ACK (bit 0x1)

**Change.** In `tcp_schedule_loss_probe()`, if the caller is the ACK path and `FLAG_ACK_PROMPT` was
set, add `TCP_TIMEOUT_MIN_US` instead of `tcp_rto_min_us(sk)` even though `packets_out == 1`.
Keep everything else, including the re-arm from now and the RTO cap from now (`ed66dfaf236c`).

**Effect (derived).** The probe fires at R + min(2S + 2, RTO): **≈ 62 ms at 20 ms RTT and ≈ 302 ms at
100 ms**, against a derived 240 / 400 stock (§2.2). This is the same mechanism as `tlp_floor` (F, both peers'
`rto_min` = 8 ms; derived R + 2S + 8, pilot 104 / 339 measured). It is predicted to be about 6 ms
better on the derived scale, and it does not lower `rto_min` for the RTO or for any other segment. It does **not** remove
the re-arm channel, so at 100 ms it should still be about one RTT behind ack_hold (pilot 223).

**Safety against the allowance's reason (receiver delayed ACK).**
- It applies only after positive evidence that the receiver is not delaying ACKs right now (§3.0).
  This stays within RFC 8985's MAY: inflation is optional and its size is implementation-specific.
- Failure case: the receiver starts delaying in the few microseconds between segments 1 and 2. On
  Linux that happens if the quickack budget runs out. The budget is `min(rcv_wnd / (2·rcv_mss), 16)`
  at the first data segment, then decremented per ACK, so this is possible mid-connection but not on
  the first flight. Other possible causes are non-Linux receivers with unusual "ACK first, delay
  second" policies (**unverified**; no Windows or XNU receiver code was read for this) and ACK-thinning
  middleboxes that delay rather than drop.
- Cost of failure: one spurious TLP of one segment about 2S after the partial ACK. If the receiver
  sends a DSACK, `tcp_process_tlp_ack()` clears `tlp_high_seq` without a cwnd reduction (DSACK and
  pure-dupack branches). That is bytes, not latency, the same cost class as `WAVE3-RESEARCH.md` O6.
- Interaction with RACK, F-RTO and recovery: none. The change only touches the `TCP_CA_Open`/`CWR`
  branch, which `tcp_schedule_loss_probe()` already requires.

### 3.2 Candidate B: a prompt partial ACK must not postpone a pending PTO (bit 0x2)

**Change.** On the ACK path with `FLAG_ACK_PROMPT`, if a PTO is pending (`icsk_pending ==
ICSK_TIME_LOSS_PROBE`), no probe is outstanding (`!tlp_high_seq`), and the pending deadline is
**earlier** than the newly computed one, keep the pending timer. The partial ACK may pull the PTO
earlier but may not push it later. This is XNU's behaviour and RFC 9002's anchoring, limited to the
prompt-ACK case.

**Effect (derived).** The transmit-armed PTO survives: t0 + min(2S + 2, RTO) ≈ **42 ms at 20 ms RTT
and ≈ 202 ms at 100 ms**. This is the same timer ack_hold preserves (pilot measured 66 / 223), now
done by the client alone with no server cooperation. It removes both channels: the `rto_min` term
and the re-arm.

**Safety.**
- This partly reverts `ed66dfaf236c` for the gated case. Its concern was that, in a flight of N, the
  ACK for N−1 was followed by a **delayed** ACK for the tail. For N > 2 the gate (§3.0) excludes the
  ACK-every-other pattern that commit describes, because N−1 segments ACKed at once means
  `pkts_acked > 1`. For N = 2, our case, it does not: N−1 = 1 is exactly what test 1 accepts, and
  safety rests on tests 0 and 4 alone. Its cap problem (a small RTT variance making the RTO-from-send cap fire early) does not
  arise either, because B never shortens a timer below what was armed at transmit with
  `packets_out ≥ 2`.
- It deviates from an RFC 8985 §7.2 **SHOULD** ("restart ... upon receiving an ACK that cumulatively
  acknowledges new data"). Justification for a reviewer: the restart exists so the PTO reflects the
  latest RTT and the right segment, and RFC 9002 gets the same property by recomputing from the last
  send time. Keeping the earlier deadline is **not** the same as recomputing from send time: the
  partial ACK's RTT sample does change SRTT, and B ignores that change. What makes ignoring it safe
  is test 4. A sample inflated by serialization delay on a slow uplink (the ACK arriving well after
  min_rtt) fails test 4, so B never keeps a deadline that the new sample says is too early.
  Upstreaming this would need an explicit argument, since it is a SHOULD.
- RTO: while the PTO is pending, Linux keeps no separate RTO timer. If the kept PTO fires and the
  probe is sent, `tcp_send_loss_probe()` re-arms the RTO from now (L3290-3294). If the probe cannot
  be sent, `tcp_rearm_rto()` falls back to head-transmit + RTO (`tcp_rto_delta_us`). So in that one
  path the RTO is **not** restarted by the partial ACK, as RFC 6298 §5.3 would have it. A real patch
  should decide whether that matters (it errs early, by at most R).
- Cost of failure is the same as A, one spurious one-segment probe, but more likely: B fires at about
  2S after the first transmit, while A fires about R + 2S after it.

### 3.3 Candidate C: bounded allowance during the first flight (bit 0x4)

**Change.** While less than one initial window (`TCP_INIT_CWND · mss_cache`) has been cumulatively
ACKed (`tp->bytes_acked`), use `min(tcp_rto_min, TCP_ATO_MIN)` (40 ms) as TLP.max_ack_delay instead
of `tcp_rto_min`. This needs no ACK evidence, so it also covers the **classical single-segment
ClientHello**, where no partial ACK ever happens and `packets_out == 1` from the start.

**Effect (derived).** For the hybrid tail: R + min(2S + 40, RTO) ≈ **100 / 340 ms**, against a derived
240 / 400. For the classical one-segment hello: min(2S + 40, RTO) ≈ **80 / 240 ms**, against a derived
min(2S + 200, RTO) = 220 / 300 stock (pilot 230 / 329). ack_hold cannot help the classical case at all, which is why the
pre-registration pairs it with F in AF.

**Safety.** This is the weakest of the three, because it bets on the peer's policy without evidence:
- A Linux peer is in quickack mode for its first received data, so it does not delay at all. Its first
  delayed-ACK timer, if it did, would be `TCP_ATO_MIN` = 40 ms. Since `bbf80d713fe7` (2023) its
  delayed-ACK maximum is also bounded by its own `rto_min`.
- Non-Linux peers are the risk. XNU's `tcp_delack` is 100 ms (it adds this in `tcp_set_pto`), and
  Windows' delayed-ACK timer is 200 ms by default (IETF 98 TCPM slides, as cited in WAVE3 §5). If such
  a peer delays the ACK of a lone first-flight segment, C sends a spurious probe 60-160 ms early.
  Whether they delay **first-flight** ACKs is **unverified**.
- The cost is still bytes (one segment plus a DSACK), never added latency.
- It is the only candidate that also changes the transmit path, so it affects every connection's first
  flight, not only the partial-ACK case.

### 3.4 Summary

| | Changes | Gate | Hybrid tail lost (20 / 100 ms) | Classical hello lost | Main risk |
|---|---|---|---|---|---|
| Stock | none | n/a | derived 240 / 400; pilot 269 / 436 | derived 220 / 300; pilot 230 / 329 | n/a |
| ack_hold (server, the contribution) | server drops one ACK | intra-record ACK | derived 42 / 202; pilot 66 / 223 | no effect (pilot 232 / 328) | WAVE3 O6 |
| F tlp_floor (config) | `rto_min` 8 ms on the socket/route | none | derived 68 / 308; pilot 101-104 / 339 | derived 48 / 208; pilot 59 / 233 | lowers the RTO floor too |
| **A** | no `rto_min` term after a prompt partial ACK | §3.0 | ≈ 62 / 302 (derived) | no effect | spurious probe if a delaying peer still ACKs promptly (§3.0 residual cases); gate often fails on jittery paths |
| **B** | do not postpone a pending PTO | §3.0 | ≈ 42 / 202 (derived) ≈ ack_hold | no effect | partly reverts `ed66dfaf236c`; deviates from a SHOULD |
| **C** | allowance ≤ 40 ms in the first window | none | ≈ 100 / 340 (derived) | ≈ 80 / 240 (derived) | non-Linux peers with 100-200 ms delayed ACK |
| A+B+C (0x7) | all | | ≈ 42 / 202 | ≈ 80 / 240 | union |

Derived numbers are probe departure times on the same scale as WAVE3 §3. "Pilot" means the measured
median excess in `PILOT-WAVE2.md` (24 trials per cell). The pilot sits about 10-36 ms above the
derived values: for example, ack_hold measured 66 / 223 against a derived 42 / 202, and stock 269 / 436
against 240 / 400. So compare candidates
by their **derived differences**, not by the absolute numbers. **Recommendation for a first upstream conversation: A, possibly with B behind the same
gate.** A is the smallest change, stays within a MAY, and its gate is a strengthened form of a
heuristic Linux already has (`FLAG_ACK_MAYBE_DELAYED`). B is the one that matches ack_hold.

---

## 4. Draft patch (UNTESTED, NOT for submission without the author's review)

The full patch is in `docs/swarm/sender-fix/`:

- `tlp-partial-ack-DRAFT-master-e844957d87c0.diff`, against master `e844957d87c0`
- `tlp-partial-ack-DRAFT-v7.0.diff`, against tag `v7.0`, the base nearest the VM kernel

Both pass `git apply --check` on the nine touched files at their base (revision 2 adds
`include/uapi/linux/snmp.h` and `net/ipv4/proc.c` for the MIB counter). Nothing else is verified: they
have **never been compiled**, `checkpatch.pl` has not been run, and the
`Documentation/networking/net_cachelines/` docs were not updated (the new field is deliberately outside
the cacheline groups). The core of the change (master base; the sysctl table, netns field, default and
Documentation hunks are in the files):

```diff
--- a/include/net/tcp.h
+++ b/include/net/tcp.h
@@ -164,6 +164,12 @@ static_assert((1 << ATO_BITS) > TCP_DELACK_MAX);
 #define TCP_TIMEOUT_MIN_US (2*USEC_PER_MSEC) /* Min TCP timeout in microsecs */
 
+/* net.ipv4.tcp_tlp_partial_ack bits (DRAFT, see tcp_schedule_loss_probe()) */
+#define TCP_TLP_PA_NO_ALLOWANCE	0x1 /* prompt partial ACK: no rto_min term */
+#define TCP_TLP_PA_KEEP_DEADLINE	0x2 /* prompt partial ACK: never postpone PTO */
+#define TCP_TLP_PA_FIRST_FLIGHT	0x4 /* first window: allowance <= TCP_ATO_MIN */
+#define TCP_TLP_PA_ALL		0x7
+
@@ -780,7 +786,8 @@ void tcp_send_loss_probe(struct sock *sk);
-bool tcp_schedule_loss_probe(struct sock *sk, bool advancing_rto);
+bool tcp_schedule_loss_probe(struct sock *sk, bool advancing_rto,
+			     bool prompt_ack);
--- a/net/ipv4/tcp_input.c
+++ b/net/ipv4/tcp_input.c
@@ -105,6 +105,7 @@ int sysctl_tcp_max_orphans __read_mostly = NR_FILE;
 #define FLAG_TS_PROGRESS	0x40000 /* Positive timestamp delta */
+#define FLAG_ACK_PROMPT		0x80000 /* Prompt 1-seg ACK, 1 back-to-back seg left (DRAFT) */
@@ -3587,12 +3588,57 @@ void tcp_rearm_rto(struct sock *sk)
 /* Try to schedule a loss probe; if that doesn't work, then schedule an RTO. */
-static void tcp_set_xmit_timer(struct sock *sk)
+static void tcp_set_xmit_timer(struct sock *sk, int flag)
 {
-	if (!tcp_sk(sk)->packets_out || !tcp_schedule_loss_probe(sk, true))
+	if (!tcp_sk(sk)->packets_out ||
+	    !tcp_schedule_loss_probe(sk, true, !!(flag & FLAG_ACK_PROMPT)))
 		tcp_rearm_rto(sk);
 }
 
+/* DRAFT, UNTESTED. Evidence that the peer is currently ACKing every segment
+ * (for a Linux peer: it is in quickack mode), so the one segment still
+ * outstanding should not need a delayed-ACK allowance in the PTO:
+ *  - @ack_skb is a pure ACK. An ACK piggybacked on the peer's own data is
+ *    sent at once even by a receiver that is delaying ACKs, so it says
+ *    nothing about how the remaining segment will be ACKed;
+ *  - this ACK newly and cumulatively acknowledged exactly one full-sized,
+ *    never-retransmitted segment, and nothing is SACKed;
+ *  - its RTT sample is within @margin of min_rtt (not a delayed ACK);
+ *  - the single remaining segment @rem was sent within @margin of the
+ *    acknowledged one, i.e. it reached the receiver in the same state.
+ *    With GSO/TSO (default tcp_min_tso_segs = 2) both segments are often
+ *    one skb: tcp_tso_acked() then trimmed the acknowledged segment off
+ *    its head, @rem is that same skb, and the two share one timestamp.
+ * An ACK-every-other-segment receiver whose pair was completed by the
+ * acknowledged segment would have acknowledged two segments, not one
+ * (this exclusion only bites for flights of more than two segments).
+ */
+static bool tcp_ack_is_prompt(const struct sock *sk,
+			      const struct sk_buff *ack_skb,
+			      const struct sk_buff *rem,
+			      u32 pkts_acked, u32 acked_bytes,
+			      long seq_rtt_us, u64 last_ackt)
+{
+	const struct tcp_sock *tp = tcp_sk(sk);
+	u32 min_rtt = tcp_min_rtt(tp);
+	u32 margin;
+
+	if (TCP_SKB_CB(ack_skb)->seq != TCP_SKB_CB(ack_skb)->end_seq)
+		return false;
+
+	if (pkts_acked != 1 || acked_bytes < tp->mss_cache ||
+	    tp->packets_out != 1 || tp->sacked_out || tp->retrans_out ||
+	    seq_rtt_us < 0 || min_rtt == ~0U)
+		return false;
+
+	margin = clamp_t(u32, min_rtt >> 3, TCP_TIMEOUT_MIN_US,
+			 jiffies_to_usecs(TCP_ATO_MIN) / 2);
+	if (seq_rtt_us > (long)min_rtt + margin)
+		return false;
+
+	return (s64)(tcp_skb_timestamp_us(rem) - last_ackt) <= (s64)margin;
+}
+
@@ -3761,6 +3807,17 @@ static int tcp_clean_rtx_queue(struct sock *sk, const
 			flag |= FLAG_ACK_MAYBE_DELAYED;
 		}
+		/* skb is the remaining segment: either the next skb or, if
+		 * !fully_acked, the TSO skb whose head was just trimmed.
+		 */
+		if (skb && !prior_sacked &&
+		    !(flag & FLAG_ACK_MAYBE_DELAYED) &&
+		    tcp_ack_is_prompt(sk, ack_skb, skb, pkts_acked,
+				      tp->snd_una - prior_snd_una,
+				      seq_rtt_us, last_ackt)) {
+			flag |= FLAG_ACK_PROMPT;
+			NET_INC_STATS(sock_net(sk), LINUX_MIB_TCPTLPPROMPTACK);
+		}
 	}
@@ -4463,7 +4520,7 @@ static int tcp_ack(struct sock *sk, const struct sk_bu
 	if (flag & FLAG_SET_XMIT_TIMER)
-		tcp_set_xmit_timer(sk);
+		tcp_set_xmit_timer(sk, flag);
--- a/net/ipv4/tcp_output.c
+++ b/net/ipv4/tcp_output.c
@@ -3156,18 +3156,40 @@ repair:
 		if (push_one != 2)
-			tcp_schedule_loss_probe(sk, false);
+			tcp_schedule_loss_probe(sk, false, false);
 
-bool tcp_schedule_loss_probe(struct sock *sk, bool advancing_rto)
+/* RFC 8985 7.2 TLP.max_ack_delay: the budget for a delayed ACK of a lone
+ * segment. Stock Linux uses tcp_rto_min. DRAFT: with TCP_TLP_PA_FIRST_FLIGHT,
+ * while the first initial window is unacknowledged, bound it by TCP_ATO_MIN,
+ * the first delayed-ACK timeout a Linux receiver would use (it is normally
+ * still in quickack mode then and ACKs at once).
+ */
+static u32 tcp_tlp_max_ack_delay_us(const struct sock *sk, u8 pa_mode)
 {
+	const struct tcp_sock *tp = tcp_sk(sk);
+	u32 delay_us = tcp_rto_min_us(sk);
+
+	if ((pa_mode & TCP_TLP_PA_FIRST_FLIGHT) &&
+	    tp->bytes_acked < (u64)TCP_INIT_CWND * tp->mss_cache)
+		delay_us = min_t(u32, delay_us, jiffies_to_usecs(TCP_ATO_MIN));
+	return delay_us;
+}
+
+bool tcp_schedule_loss_probe(struct sock *sk, bool advancing_rto,
+			     bool prompt_ack)
+{
 	...
+	u8 pa_mode;
@@ -3189,10 +3211,12 @@ bool tcp_schedule_loss_probe(struct sock *sk, bool adv
+	pa_mode = READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_tlp_partial_ack);
 	if (tp->srtt_us) {
 		timeout_us = tp->srtt_us >> 2;
-		if (tp->packets_out == 1)
-			timeout_us += tcp_rto_min_us(sk);
+		if (tp->packets_out == 1 &&
+		    !(prompt_ack && (pa_mode & TCP_TLP_PA_NO_ALLOWANCE)))
+			timeout_us += tcp_tlp_max_ack_delay_us(sk, pa_mode);
 		else
 			timeout_us += TCP_TIMEOUT_MIN_US;
@@ -3206,6 +3230,18 @@ bool tcp_schedule_loss_probe(struct sock *sk, bool adv
 	if (rto_delta_us > 0)
 		timeout = min_t(u32, timeout, usecs_to_jiffies(rto_delta_us));
+
+	/* DRAFT: a prompt partial ACK may pull a pending, unfired PTO earlier
+	 * but never push it later, so the PTO stays anchored at the transmit
+	 * time of the flight (as XNU does, and as RFC 9002 A.8 anchors QUIC's
+	 * PTO at the last ack-eliciting send). No separate RTO timer runs while
+	 * the PTO is pending: tcp_send_loss_probe() re-arms the RTO when it fires.
+	 */
+	if (prompt_ack && (pa_mode & TCP_TLP_PA_KEEP_DEADLINE) &&
+	    !tp->tlp_high_seq &&
+	    READ_ONCE(icsk->icsk_pending) == ICSK_TIME_LOSS_PROBE &&
+	    time_before(tcp_timeout_expires(sk), jiffies + timeout))
+		return true;
 
 	tcp_reset_xmit_timer(sk, ICSK_TIME_LOSS_PROBE, timeout, true);
```

Open questions a reviewer should check before anyone compiles this:
- `last_ackt` is only assigned inside the loop. The new use is under the same `first_ackt` guard as the
  existing `ca_rtt_us` use, but a compiler may still warn.
- `min_rtt` is read **before** `tcp_ack_update_rtt()` folds in this ACK's sample, so on a first flight
  it is the handshake sample. That is intended, but the margin then also absorbs any difference in
  server processing between the SYN-ACK and the data ACK.
- TSO case: after `tcp_tso_acked()` the trimmed skb keeps its original `skb_mstamp_ns`, so
  `seq_rtt_us` is measured from the skb's send time. The GSO split happens microseconds later, well
  inside the margin. Check that no path re-stamps a partially acknowledged skb.
- The pure-ACK test reads `seq`/`end_seq` of the incoming skb. `end_seq` includes SYN and FIN, so an
  ACK carrying a FIN also fails the test. That is conservative and intended.
- `TcpExtTCPTLPPromptAck` is appended at the end of the UAPI MIB enum. An upstream version would
  more likely drop it or make it a tracepoint; it is here so the gate's hit rate can be measured.
- `jiffies + timeout` in B ignores the pacing offset that `tcp_reset_xmit_timer(..., true)` adds. That
  errs toward keeping the earlier deadline.
- Packetdrill tests are needed for each bit (prompt ACK, delayed ACK, two-segment ACK, SACKed tail,
  `TCP_QUICKACK=0` receiver, ACK piggybacked on data, and a 2-segment TSO skb partially ACKed)
  before any netdev posting.

---

## 5. How pqbench could test it later (not now)

**Nothing below may run while a sweep is running** (CLAUDE.md, "the measurement is the product").

### 5.1 Getting the kernel into the VM

1. After the overnight runs finish, build in the Lima VM (arm64, vz): take `v7.0` (or Ubuntu's
   `7.0.0-38` source package with the v7.0 diff refreshed), apply
   `tlp-partial-ack-DRAFT-v7.0.diff`, then `make localmodconfig` and `make -j8 bindeb-pkg`. Install it
   as an **additional** GRUB entry and keep the stock kernel as the default. Lima vz guests boot through
   EFI and GRUB, so a reboot into the chosen entry should be enough (not verified on this VM). Nested virtualisation (virtme-ng) is not
   an option: without KVM, TCG timing would be meaningless.
2. Record `uname -r` and the patch's SHA-256 in each run's notes. Never pool runs across kernels,
   just as keeper and non-keeper runs are never pooled (HANDOFF, DESIGN §13.41).
3. Optional cheaper path: a livepatch module (`kpatch-build`) against the running 7.0.0-38 headers
   replaces only the patched functions. It is unattractive here because the change adds a netns field.

### 5.2 Harness changes (small, each needs a DESIGN §13 entry)

- Add `net.ipv4.tcp_tlp_partial_ack` (and, for the comparison in O2, `net.ipv4.tcp_rto_min_us`) to the
  closed list `SYSCTL_OVERRIDE_KEYS` in `pqbench/netns.py`. `client_sysctls` already writes, reads back
  and stores the value per trial (`trials.client_sysctls`, DESIGN §13.39), so every row would prove its
  mode. The sweep must refuse to start if the key is missing, i.e. on a stock kernel.
- `client_sysctls` is per sweep file, not per arm. The simplest design is therefore one YAML per mode
  (0, 1, 2, 4, 7), run in time-balanced interleaved waves under the same patched kernel. A per-arm
  sysctl would be cleaner but is a larger change.
- The server namespace stays at mode 0 throughout (stock server, like a real deployment). Only the
  client, which is the sender being fixed, changes.

### 5.3 Cells and pre-registrable predictions

Mirror `sweep-overnight-M.yaml`: forced drops at 0 % loss, RTT 20 and 100 ms, classical and hybrid,
22 reps in 2 waves, base arm only (no server intervention). Then a clean-cell safety block and the
GE-burst natural-loss block from N.

| Check | Cell | Prediction (derived) |
|---|---|---|
| Kernel inertness | patched kernel, mode 0, vs stock kernel, all clean cells and forced `ch_seg2` | equivalent (TOST ±5 ms on median handshake); identical `ch_recovery_mode` |
| A works | hybrid `ch_seg2`, mode 1 | ≈ R + 2S + 2: ≈ 62 / 302 vs derived 240 / 400 (pilot base 269 / 436) |
| A and B work with **stock client segmentation** | hybrid `ch_seg2`, modes 1 and 2, client namespace at kernel defaults (`tcp_min_tso_segs = 2`, default `gso_max_segs`) so the ClientHello is one 2-segment skb. The drop of segment 2 must happen **after the GSO split**, e.g. on the server side's ingress, because netem on the client egress enqueues before `validate_xmit_skb()` and would drop both segments (DESIGN §13.31) | same as the one-segment-per-skb cells; `TcpExtTCPTLPPromptAck` > 0. This is the cell that shows the result carries over to real clients; without it a pass in the testbed means nothing for them |
| A is gated | hybrid `ch_seg2`, mode 1, **delack_srv** server (server's first ACK delayed; valid only once the accept() race in WAVE3 §3.1 fact 4 is closed) | `FLAG_ACK_PROMPT` not set; equals stock |
| B works | hybrid `ch_seg2`, mode 2 or 3 | ≈ 2S + 2 ≈ ack_hold (pilot 66 / 223); TOST against the ack_hold arm on a stock-mode client |
| C covers classical | classical `ch_seg1`, mode 4 | ≈ 80 / 240 vs derived 220 / 300 (pilot base 230 / 329) |
| Spurious probes, gate passes then the receiver delays (safety) | client modes 1 and 2, no jitter, a server that delays the ACK of the **tail** after promptly ACKing segment 1 (e.g. a test server put into pingpong mode, or with `TCP_QUICKACK` cleared, between the two segments; and a variant whose ACK of segment 1 is piggybacked on data, which test 0 must reject) | with a pure prompt ACK: spurious-TLP count > 0, which confirms the residual risk is real and measures it; with a piggybacked ACK: `TcpExtTCPTLPPromptAck` unchanged, spurious count = stock |
| Spurious probes on jittery paths (safety and coverage) | clean cells, 1 Mbit/s uplink, ±5 ms jitter (WAVE3 O6 cells) | spurious-TLP count (DSACK seen in pcap) per arm with a binomial CI, **and** the gate's hit rate from `TcpExtTCPTLPPromptAck`. With a 2.5-3 ms margin the gate is expected to fail on most trials here, so a low spurious count only means something together with the hit rate |
| Non-Linux receiver (risk for C) | not possible in the VM; note it as a limitation, or use a macOS host server in a later study | unverified |

Kernel instrumentation for these runs, at no CPU cost during the measurement window: read the client
netns `nstat` counters `TcpExtTCPLossProbes`, `TcpExtTCPLossProbeRecovery`, `TcpExtTCPDSACKRecv` and
**`TcpExtTCPTLPPromptAck`** before and after each block. The last one is in the draft and is
**mandatory** for every block: without the gate's hit rate, neither a benefit nor a low spurious count
can be interpreted.

### 5.4 Reading the result

If A ≈ F and B ≈ ack_hold, as predicted, then the root-cause story in `WAVE3-RESEARCH.md` §3.1 is
confirmed from the sender side, which is independent evidence for the mechanism ack_hold exploits.
It would also give the write-up an honest "what the kernel should do" paragraph. If B does **not**
match ack_hold, some part of the two-channel model is wrong, and that matters more than the fix itself.

---

## 6. What this means for the write-up

- Say plainly: "The root cause is a Linux sender behaviour that follows RFC 8985 (a SHOULD-restart on
  the partial ACK plus a MAY-inflate for one segment). Linux has re-armed the probe timer on ACKs since
  TLP was merged in 2013, and in 2017 (`ed66dfaf236c`) made its RTO cap count from the ACK too, to
  protect delayed tail ACKs. A sender-side change could remove the delay. We sketch one, untested."
- Do not claim the patch works, has been reviewed, or is the contribution.
- ack_hold's argument stands: it helps unmodified clients now, and kernel changes reach Android
  devices slowly.

---

## 7. netdev history 2023-2026 (what was and was not found)

Found on patchwork (`netdevbpf`). **None of these changes TLP re-arming on a partial ACK or the
single-segment allowance:**

| Date | Patch | Relation |
|---|---|---|
| 2023-09-20 | Dumazet, "tcp: derive delack_max from rto_min" (`bbf80d713fe7`) | The receiver's delayed-ACK maximum now follows its `rto_min`. This ties the receiver side to the same knob the sender's allowance uses; relevant to C |
| 2023-10-15 | Cardwell, "tcp: fix excessive TLP and RACK timeouts from HZ rounding" (`1c2709cfff1d`) | Introduced `TCP_TIMEOUT_MIN_US` and `tcp_rto_min_us(sk)` in the PTO |
| 2024-06-03 | Kevin Yang, "tcp: add sysctl_tcp_rto_min_us" (and "derive delack_max with tcp_rto_min helper") | The knob the `tlp_floor` arm and WAVE3 O2's test use |
| 2024-07-03 | Cardwell, "tcp: fix incorrect undo caused by DSACK of TLP retransmit" | Spurious-TLP undo correctness; supports the "bytes, not latency" failure cost |
| 2024-09-10 | Josh Hunt, "tcp: check skb is non-NULL in tcp_rto_delta_us()" | Robustness of the cap helper |
| 2024-10-23 | Jason Xing, "tcp: add more warn of socket in tcp_send_loss_probe()" | Diagnostics |
| 2025-02-07 | Dumazet, "tcp: allow to reduce max RTO" series (`tcp_reset_xmit_timer()` @pace_delay, TCP_RTO_MAX_MS) | Timer plumbing the draft relies on |
| 2025-03-17 | Jason Xing, "tcp: support TCP_RTO_MIN_US for set/getsockopt use" | Per-socket `rto_min` (what pqbench's core sets for F) |
| 2025-07-04 | Xin Guo, "tcp: update the comment for tcp_process_tlp_ack()" (changes requested) | Comment only |
| 2026-01-27 | Dumazet, "tcp: mark tcp_process_tlp_ack() as unlikely"; RACK helpers moved to tcp_input.c | Refactor |
| 2026-02-23 | Dumazet, "tcp: reduce calls to tcp_schedule_loss_probe()" (`fca59a2dd0b8`) | Moves the `packets_out` test; behaviour unchanged |
| 2026-11-18 | Chris Mason, "tcp: don't let __tcp_set_rto() return 0", "tcp: bound the rto_min of a route in tcp_rto_min()", RTT-sample clamps (`5d2a5ad03677`, `fa472d53d9b7`, ...) | Hardening of the inputs to the same formula |
| 2024-12 to 2026-11 | David Howells, rxrpc RACK-TLP implementation and fixes | Different transport (AF_RXRPC); not TCP |

**Not found:** any patch or patchwork-indexed discussion proposing to (a) skip the single-segment
allowance on evidence of prompt ACKs, (b) anchor the TCP PTO at transmit time, or (c) avoid
re-arming the PTO on a partial ACK. **Caveat:** lore.kernel.org full-text search was blocked by an
anti-bot page. Threads that never became patchwork entries (plain discussion, RFC mails without the
`[PATCH]` tag) were therefore **not** searched. Treat "no prior proposal" as moderate evidence. Re-check
on lore (`tcp_schedule_loss_probe`, `advancing_rto`, `"loss probe" "delayed ack"`) from a browser
before anyone posts.

---

## 8. Provenance

- Every Linux line number above was read from raw files at the named commit and tag, and every
  attribution comes from GitHub GraphQL `blame` at master. Commit messages were read via the GitHub
  API: `6ba8a3b19e76`, `bb4d991a28cc`, `df92c8394e6e`, `a2815817ffa6`, `ed66dfaf236c`, `1c2709cfff1d`,
  `54a378f43425`, `fca59a2dd0b8`.
- RFC text was read from rfc-editor.org: RFC 8985 §7.2 and RFC 9002 §6.2.1 / Appendix A.8.
- Revision 2: `include/uapi/linux/snmp.h` and `net/ipv4/proc.c` were read raw at both bases for the
  MIB hunks, and `tcp_tso_acked()` / the `fully_acked` handling in `tcp_clean_rtx_queue()` were
  re-read at master (L3597-3615, L3666-3727). The regenerated diffs were checked to reproduce the
  edited trees exactly from the pristine files (`git apply`, then `diff -r`).
- No VM command was run for this document, and no database was opened.
