# Faster recovery for post-quantum TLS handshakes by withholding one ACK

**Results status:** parts M (forced drops) and clean (no loss) are final. Part N (natural loss) is
pending until 07:30 UTC; every result that needs N is still a **[RESULT: …]** placeholder.

> **DRAFT for the author to edit and own.** Written from the repository's own records
> (`docs/swarm/PILOT-WAVE2.md`, `docs/swarm/WAVE3-RESEARCH.md`, `docs/swarm/PREREG-OVERNIGHT.md`,
> `docs/swarm/ackhold-oracle/`, `docs/DESIGN.md` §13.39, §13.40, §13.44). Every number below is copied
> from one of those files and says where it came from. Results from parts M and clean of the overnight
> pre-registered sweep are copied from `docs/swarm/RESULTS-OVERNIGHT-M.md` and
> `docs/swarm/overnight/analysis-M-clean.md` (+ `.json`). Results that need part N do not exist yet.
> They appear as **[RESULT: …]** placeholders. Fill them only from the analysis of `overnight-N.db`,
> and keep the pre-registered wording whether the result passes or fails.
>
> Notes for the author are set as quoted blocks like this one. Delete them before submission.

---

## 1. The problem

Post-quantum key exchange makes the first message of a secure web connection bigger. A TLS 1.3
ClientHello carrying the hybrid X25519MLKEM768 key share, laid out as Chrome lays it out, is 1,749
bytes. With TCP timestamps on (the Linux default), one Ethernet packet carries at most 1,448 bytes of
TCP payload (1,460 without timestamps), so the hello now leaves the client as **two packets**. A classical hello (527 bytes) fits in one. If the network loses the
**second** packet of the post-quantum hello, the client's operating system does not resend it
promptly. On Linux it waits roughly one retransmission timeout first. In our measurements that wait
added a median of **269 ms at 20 ms round-trip time and 436 ms at 100 ms** to a handshake that
otherwise takes about 25 ms or 108 ms (wave-2 pilot, 24 forced-drop trials per cell). The event is
rare, but when it happens, the handshake takes about 5 to 12 times as long as a loss-free one.

## 2. Why the wait happens

Three ordinary pieces of TCP behaviour combine.

1. **The server acknowledges the first packet at once.** At the start of a connection Linux is in
   "quick-ACK" mode, so when packet 1 of the hello arrives the server immediately sends an
   acknowledgement (ACK) for it. That ACK is a *partial* ACK: it covers only part of the hello.
2. **The client now has one packet outstanding, and Linux treats that case cautiously.** Linux
   repairs a lost last packet with a *tail loss probe* (TLP, RFC 8985): if nothing is heard for a
   short probe timeout (PTO), it resends the last packet. With two or more packets outstanding
   the PTO is 2·SRTT + 2 ms (SRTT is the smoothed round-trip time). With exactly **one** packet
   outstanding Linux adds a delayed-ACK allowance. It adds `tcp_rto_min`, 200 ms by default,
   because a receiver may legally delay its ACK of a single segment (`tcp_schedule_loss_probe` in
   `net/ipv4/tcp_output.c`, checked against Linux v7.0).
3. **The probe is re-armed from the partial ACK and capped by the retransmission timeout.** The
   partial ACK restarts the probe timer from the moment it arrives. The timer is capped at the
   retransmission timeout (RTO). Early in a connection Linux sets the RTO to about
   SRTT + max(2·SRTT, `tcp_rto_min`), which is about 225 ms at 20 ms RTT and about 321 ms at 100 ms
   (the pilot's client `tcpi_rto`). While SRTT is below about 200 ms the cap is smaller than
   2·SRTT + 200 ms, so the cap wins and the client waits about one RTT plus one RTO before it resends
   packet 2. That is about 248 ms at 20 ms RTT and 436 ms at 100 ms (oracle medians, 30 and 29 trials). The kernel records no
   RTO (`tcpi_total_rto` = 0 in every trial): technically it is a probe that fires at the RTO
   deadline.

The partial ACK tells the client nothing it can act on: the server cannot use half a ClientHello.
Its only effect is to move the client's timer into the slow branch.

### Timeline, 20 ms RTT, packet 2 of the hello lost

Times are approximate and taken from the oracle and pilot medians. "pkts_out" is the client
kernel's count of unacknowledged packets. The client SRTT of about 26 ms implied here was not measured:
it is back-solved from the oracle's 54 ms (2·SRTT + 2 = 54), so the diagram illustrates the model and
does not test it (`tcpi_rtt` was not logged in the oracle).

```text
STOCK LINUX (base)                         WITH ack_hold
client                 server              client                 server
  |                       |                  |                       |
0 |--CH pkt 1-----------> |                0 |--CH pkt 1-----------> |
  |--CH pkt 2--X (lost)   |                  |--CH pkt 2--X (lost)   |
  |  pkts_out=2           |                  |  pkts_out=2           |
  |  PTO armed: 2*SRTT+2  |                  |  PTO armed: 2*SRTT+2  |
  |                       | ~10 ms           |                       | ~10 ms: pkt 1 arrives;
  |                       | quick-ACK pkt 1  |                       | partial ACK WITHHELD
  | <---partial ACK-------|                  |                       | (dropped on egress)
~20 ms                    |                  |  still pkts_out=2     |
  |  pkts_out=1           |                  |                       |
  |  PTO re-armed from    |                  |                       |
  |  now: min(2*SRTT+200, |              ~54 ms: PTO fires           |
  |  RTO ~ 228) = 228     |                  |--TLP: resend pkt 2--> |
  |  ...waiting...        |                  |                       | ~64 ms: hello complete
  |                       |                  | <--ACK + ServerHello--|
~248 ms: probe fires      |                  |                       |
  |--resend pkt 2-------> |              handshake done ~ 66 ms later
  |                       | ~258 ms          than a loss-free one (pilot)
  | <--ACK + ServerHello--|
  |                       |
handshake done ~269 ms later than a loss-free one (pilot)
```

> Author: a hand-drawn version of this diagram, with two clocks, works well on a poster.

## 3. The idea: a slower ACK gives faster recovery

If the server **does not send** that one partial ACK, the client still has two packets outstanding.
Its probe timer stays where it was first set, at 2·SRTT + 2 ms after the original send, and fires
without the 200 ms allowance and without a fresh start. The client resends packet 2 about 54 ms
after sending it at 20 ms RTT, instead of about 248 ms (oracle medians).

The mechanism is called **ack_hold**: *record-aware ACK withholding*. "Record-aware" means the server
reads the 5-byte TLS record header at the start of the hello. The header states the hello's full
length, so the server knows when an ACK would cover only part of the record. The rule is narrow:

- withhold **at most one** ACK per connection;
- only a pure ACK (no data, no SACK option, no flags other than ACK);
- only if its acknowledgement number lies **strictly inside** the ClientHello record;
- only within 200 ms of the hello's first packet arriving;
- every other ACK goes out normally, including the one that completes the record and any ACK
  carrying SACK information (which the client needs if packet 1 was the one lost).

From the client's side, withholding one ACK looks exactly like the network losing one ACK, which
TCP is built to tolerate. The hold is deterministic, though: every post-quantum handshake through the
server loses its first partial ACK, whether or not anything else is lost.

## 4. How it was built

- **Where it runs:** a small eBPF program attached with `tc` (the Linux traffic-control "clsact"
  hook) to the server's network interface (`bpf/pqtc.bpf.c`). An ingress program learns each
  connection's starting sequence number from the SYN and the hello's end from its record header.
  An egress program withholds the one qualifying ACK.
- **What it needs:** no kernel patch, no change to the TLS library, no change to the client, and
  **zero added bytes** on the wire. The server application does not know it is running.
- **Drop, not delay:** the withheld ACK is discarded (`TC_ACT_STOLEN`), not postponed. A short delay
  can be worse than none: an ACK released before the client's probe fires re-arms the slow timer
  (Section 7).
- **Harness:** the measurements use pqbench, a harness that runs one instrumented TLS 1.3 handshake
  (Rust, rustls) per process between two Linux network namespaces joined by a virtual link. It
  emulates delay and loss with `netem`, captures every packet, and stores each trial's timings and
  kernel TCP counters in SQLite. Each intervention is an "arm", and all arms are interleaved in
  random order inside the same emulated network block, so they share conditions.

## 5. How it was tested

### 5.1 The forced-drop oracle (proof of mechanism)

The first test removes chance. A forced drop discards exactly packet 2 of the hello on every trial,
so every trial is the bad case. A standalone script (`scripts/ackhold_oracle.sh`) ran 30 trials per
condition. In this run both drops were `nft` rules in the server's network namespace: the hello's
packet 2 was dropped in the server's `prerouting` hook (on arrival, so the client's TCP stack counts
the packet as sent, as it would with real loss), and in hold mode the withheld ACK was dropped in the
server's `output` hook.

| RTT | Delay before packet 2 is resent, stock (median) | With ack_hold (median) | Speed-up |
|---|---|---|---|
| 20 ms | 248.7 ms | 54.1 ms | about 4.6x |
| 100 ms | 436.0 ms | 224.0 ms | about 2x |

Source: `docs/swarm/ackhold-oracle/summary-{base,hold}-{20,100}.csv`, column `rexmit_gap_ms`.
Base at 100 ms has 29 usable values (trial 1 has no `rexmit_gap_ms`); the other conditions have 30.

A second run (`IMPL=bpf`, 8 trials per condition) replaced both `nft` rules with the production tc
programs: the client's egress program drops packet 2 with `TC_ACT_STOLEN`, and the server's egress
program withholds the ACK. Its medians, from `bpf-summary-{base,hold}-{20,100}.csv`, column
`ch_seg2_rtx_ms`, are **254.7 → 51.9 ms** at 20 ms and **406.4 → 226.0 ms** at 100 ms over all 8 trials
(254.0 → 50.5 and 405.9 → 225.1 if trial 1 is left out). Because the BPF drop happens before the
client's capture point, this column times the resend from packet 1 rather than from the lost copy of
packet 2; the two leave the client back to back, so the columns are close but not identical, and the
two runs (different drop points, 8 vs 30 trials) are reported separately, not pooled. The first trial of each
oracle condition is a cold-start outlier (for example 99.8 ms at hold-20 against a median of 54); the
likely cause, untested, is ARP resolution on a fresh namespace.

### 5.2 The wave-2 pilot (all candidate mechanisms side by side)

The pilot ran six arms through every forced-drop case at two round-trip times, with 24 measured
trials per cell (`sweep-pilot-wave2.yaml`, 2,304 measured trials, 0 failures). **Excess** is the
handshake time minus the median handshake of the same RTT, key exchange and arm with no drop.

The arms:
- **base**: stock Linux;
- **ack_hold**: this project's mechanism (server only);
- **delack_srv**: the server uses an ordinary delayed ACK, the obvious alternative;
- **tlp_floor_c / tlp_floor_cs**: lower the per-socket `TCP_RTO_MIN_US` to 8 ms *after* the
  connection is set up, on the client (c) or on both client and server (cs). The late timing
  shrinks the probe's single-packet allowance from 200 ms to 8 ms but leaves the retransmission
  timeout as it was;
- **rto_low**: lower the same floor *before* connecting, which also lowers the retransmission
  timeout. This is the prior-art comparator and the project's worked example, not its contribution.

**Median excess, ms** (`docs/swarm/PILOT-WAVE2.md`):

| Loss case | RTT | base | ack_hold | delack_srv | tlp_floor_c | tlp_floor_cs | rto_low |
|---|---|---|---|---|---|---|---|
| PQ hello, packet 2 lost | 20 | 268.6 | **66.3** | **62.6** | 101.4 | 104.3 | 104.6 |
| PQ hello, packet 2 lost | 100 | 436.3 | **223.0** | 482.9 | 338.5 | 339.8 | 338.1 |
| PQ hello, packet 1 lost | 20 | 33.3 | 32.7 | 32.9 | 34.1 | 33.1 | 34.0 |
| PQ hello, packet 1 lost | 100 | 140.3 | 143.0 | 139.3 | 139.4 | 142.3 | 142.0 |
| Classical hello (1 packet) lost | 20 | 230.0 | 231.9 | 234.2 | **59.1** | **59.2** | 58.3 |
| Classical hello (1 packet) lost | 100 | 328.5 | 328.2 | 332.4 | **232.8** | **229.5** | 229.6 |
| PQ server flight, last packet lost | 20 | 259.0 | 257.0 | 257.9 | 257.8 | **84.7** | 83.4 |
| PQ server flight, last packet lost | 100 | 432.0 | 433.6 | 432.2 | 440.8 | **337.2** | 337.4 |
| Classical server flight, last packet lost | 20 / 100 | 256.1 / 435.1 | 257.6 / 442.4 | 255.1 / 436.6 | 256.7 / 429.4 | **87.5 / 336.4** | 84.7 / 334.7 |

What the pilot showed:
- **ack_hold works as designed** on the case it targets: 269 → 66 ms at 20 ms RTT and 436 → 223 ms
  at 100 ms. All 24 of those repairs were labelled tail loss probes. It changed nothing where it should
  change nothing: head loss (packet 1) and server-flight loss.
- **Safety with no loss:** every arm's median handshake was within 1.1 ms of base, no client RTO
  fired in any of the 2,304 trials, and there were no spurious-retransmission reports (D-SACKs).
  ack_hold withheld exactly one ACK on every post-quantum trial and none on any classical trial.
- **No arm improves head loss.** Linux's RACK already repairs it in about 1.6 RTT.
- The pilot is a mechanism check, not a test of any hypothesis: 24 trials per cell, deterministic
  drops, no random loss, medians only.

### 5.3 The pre-registered overnight experiment

Before any trial ran, the hypotheses, tests, stopping rule and failure criteria were written into
the headers of the three sweep files (`sweep-overnight-M.yaml`, `-clean.yaml`, `-N.yaml`; readable
copy in `docs/swarm/PREREG-OVERNIGHT.md`) and committed. Three parts ran back to back on the same
virtual machine:

| Part | What it measures | Design |
|---|---|---|
| **M** (mechanism) | forced drops at 0 % loss | 14 arms × {classical, PQ} × {no drop, packet 1, packet 2, server tail} × RTT {20, 100}; 20 measured trials per cell; 4,928 trials |
| **clean** (safety) | side effects with no loss | PQ, 7 headline arms, RTT {20, 100}; 400 measured trials per arm |
| **N** (natural loss) | realistic bursty loss | PQ, 7 headline arms, Gilbert-Elliott bursts of 2 at 2 % and 5 % loss, RTT {20, 100}; up to 8 time-balanced waves; stopped at 07:30 UTC whatever its state, and only complete waves are analysed |

The primary hypotheses are tested in a fixed order at one-sided α = 0.05, and testing stops at the
first failure. Where a claim covers several cells, every cell must pass (intersection-union).
Median differences use Hodges-Lehmann estimates with 10,000-resample bootstrap intervals. "AF" is
the combined arm (Section 6), "A" ack_hold, "F" tlp_floor_cs, "B" base.

| Hypothesis | Statement | Pilot-based prediction | Result |
|---|---|---|---|
| P1 mechanism (M) | AF < B on median excess, PQ packet 2 lost, at RTT 20 AND 100 | ≈66 / 223 vs 269 / 436 ms | **PASS.** RTT 20: AF 43.7 vs B 247.1 ms, HL shift −203.3 ms, one-sided 95 % bound < −202.6. RTT 100: AF 209.6 vs B 407.7 ms, HL shift −198.4 ms, bound < −196.5. n = 20 / 20 per cell. |
| P2 complementarity (M) | AF < A on lost classical hello and on lost PQ server tail; AF < F on lost PQ hello tail; each at 20 AND 100 (6 tests) | 59/233 vs 230/329; 85/337 vs 259/432; 66/223 vs 104/339 | **PASS (all 6).** AF vs A, classical hello lost: 49.9 vs 228.1 ms (HL −178.2, bound < −177.0) at 20; 213.7 vs 307.4 ms (HL −93.4, < −91.5) at 100. AF vs A, PQ server tail lost: 69.6 vs 243.6 ms (HL −173.8, < −173.2) at 20; 314.6 vs 406.6 ms (HL −92.0, < −89.3) at 100. AF vs F, PQ hello packet 2 lost: 43.7 vs 70.2 ms (HL −26.5, < −25.9) at 20; 209.6 vs 315.5 ms (HL −106.2, < −104.4) at 100. n = 20 / 20 per cell. |
| P3 per-event, natural loss (N) | Among trials where the hello tail was the only first-flight loss: AF < B on median excess, at RTT 20 AND 100, with the 2 % and 5 % loss cells pooled within each RTT | — | [RESULT, pending part N: P3: event counts per arm and RTT, medians, HL difference, pass/fail] |
| P4 population, natural loss (N) | **Mean** excess over all measured lossy trials: AF < B (stratified bootstrap over RTT × loss × wave, 10,000 resamples) | a few ms (projection, Section 7) | [RESULT, pending part N: P4: stratified-bootstrap MEAN excess for AF and B, difference and one-sided 95 % bound, pass/fail] |

Part M ran 4,928 trials (4,480 measured) with 0 failures; part clean ran 2,940 trials (2,800
measured) with 0 failures (`docs/swarm/overnight/analysis-M-clean.md`). Part M figures are medians
of excess; p90 values for every cell are in the same report.

**What P1-P4 do and do not test.** All four primary hypotheses compare the **combined** arm AF with
base. AF needs a client socket option and Linux v6.15 or later on the client (Section 6). A pass on
P1-P4 is therefore evidence for the server-plus-client package, **not** for ack_hold alone. The only
pre-registered test of the server-only claim (ack_hold < base) is **S1**, which uses forced drops and
sits in the Holm-corrected secondary family. No natural-loss comparison of ack_hold alone with base
was pre-registered. The N file does contain ack_hold and base trials, so that comparison can be
reported, but only as an exploratory, post-hoc result, labelled as such.

> Author: P4 is the one place the project reports a **mean** of a latency distribution. That is
> deliberate and pre-registered: a population cost is a mean. Say so wherever you quote it.

Secondary hypotheses, one family with Holm correction:

| | Statement | Result |
|---|---|---|
| S1 | A < B, PQ packet 2 lost, both RTTs (pilot replication) | **Supported** (Holm-adjusted p 0.0009). RTT 20: A 43.8 vs B 247.1 ms, HL −203.5, bound < −202.6. RTT 100: A 210.2 vs B 407.7 ms, HL −198.0, bound < −195.9. |
| S2 | A < F, PQ packet 2 lost, RTT 100 | **Supported** (Holm-adjusted p 0.0009). A 210.2 vs F 315.5 ms, HL −105.8, bound < −103.8. |
| S3 | AF ≡ A on PQ packet 2 lost (equivalence, ±15 ms at 20, ±25 ms at 100) | **Supported** (Holm-adjusted p 0.0009). RTT 20: 43.7 vs 43.8 ms, HL 0.1, 90 % CI [−0.5, 0.6]. RTT 100: 209.6 vs 210.2 ms, HL −0.4, 90 % CI [−2.2, 1.4]. |
| S4 | AF ≡ F on lost classical hello and lost PQ server tail | **Supported** (Holm-adjusted p 0.0009). Classical hello, RTT 20: 49.9 vs 49.9 ms, HL −0.0, [−0.4, 0.2]; RTT 100: 213.7 vs 214.9 ms, HL −0.2, [−2.7, 1.9]. PQ server tail, RTT 20: 69.6 vs 70.5 ms, HL −0.6, [−1.1, −0.3]; RTT 100: 314.6 vs 313.3 ms, HL 1.1, [−0.2, 3.3] (90 % CIs). |
| S5 | AF < A on P4's statistic | [RESULT, pending part N: S5] |
| S6 | AF < F on P4's statistic | [RESULT, pending part N: S6] |
| S7 | AF no more than 5 ms worse than rto_low on P4's statistic | [RESULT, pending part N: S7] |
| S8 | A < D (stock delayed ACK), PQ packet 2 lost, RTT 100 | **Supported** (Holm-adjusted p 0.0009). A 210.2 vs D 455.9 ms, HL −246.0, bound < −244.2. |
| S9 | tail_guard + ack_hold < tail_guard, natural-loss tail-only events | [RESULT, pending part N: S9] |

In the current analysis S5-S7 and S9 are not evaluable and enter the Holm family of 9 with p = 1
(`analysis-M-clean.md`). n = 20 / 20 per cell for S1-S4 and S8.

Safety checks Q1-Q6 (clean run, plus checks across all files):

| | Check | Result |
|---|---|---|
| Q1 | Spurious retransmissions or D-SACKs at 0 % loss: Clopper-Pearson 95 % upper bound ≤ 1 % per arm | **PASS** on all 7 clean arms (base, ack_hold, tlp_floor_cs, AF, rto_low, tail_guard, tail_guard_ack_hold): 0 of 400 trials per arm with any retransmission or D-SACK; upper bound 0.75 %. |
| Q2 | Clean median within ±1 ms of base (equivalence test), per arm and RTT | **PASS** for every arm at both RTTs (TOST, n = 200 / 200 per arm and RTT). Largest observed median shift 0.03 ms; every 90 % CI inside [−0.06, +0.09] ms. |
| Q3 | Exactly one ACK withheld on every PQ ack_hold-family trial, none elsewhere | **FAIL as pre-registered** (part M): 161 of 640 PQ trials of A, AF, GA and GAF withheld 0 ACKs (160 forced packet-1-lost trials, 1 trial where both hello packets arrived before the server ACKed). The "none elsewhere" clauses pass in M (0 of 2,240 classical trials, 0 of 3,200 non-ack_hold trials). Clean: 1,200 of 1,200 PQ ack_hold-family trials withheld exactly one ACK and 0 of 1,600 other trials withheld any: PASS. See F2 below. |
| Q4 | Floors read back as 8,000 µs and restored on every floor trial | **PASS** in M (F, Fc, AF; 320 trials each) and clean (F, AF; 400 trials each). |
| Q5 | Every forced drop fired | [RESULT, final after part N: Q5] |
| Q6 | Harness health (failed trials < 0.5 %, timing checks passed) | [RESULT, final after part N: Q6] |

Complete waves analysed in N: [RESULT, pending part N: k of 8 waves; measured lossy trials per arm].

Pre-registered failure criteria, quoted verbatim from `PREREG-OVERNIGHT.md`, with the verdict from
`analysis-M-clean.md`:

- **F1** "The combination claim fails if P2 fails: 'ack_hold and tlp_floor_cs are not complementary
  on `<cell>`'." Does not apply: P2 passed.
- **F2** "AF fails as a contribution if P1 fails, or AF's forced hybrid ch_seg2 median excess at RTT
  20 exceeds 0.5 x B's, or any safety criterion Q1-Q4 fails for AF." **F2 applies, as
  pre-registered.** It is triggered through its Q3 clause only: AF has 41 Q3 violations in part M.
  By the pre-registered rule, AF therefore fails as a contribution.
- **F3** "The population claim fails if P4 fails: report the per-event effect (P3) only, and say the
  population effect is not distinguishable from zero at these loss rates." [RESULT, pending part N: F3]
- **F4** "Interference: if S3's TOST fails with AF > A, the floor interferes with the hold; report it."
  Does not apply: S3's TOST passed.
- **F5** "If S7 fails, the prior-art rto_low is better on the population metric; say so in the
  write-up." [RESULT, pending part N: F5]
- **F6** "A run whose Q5/Q6 checks fail is a harness failure, not a result: no hypothesis is evaluated
  on it." Does not apply to M or clean: both files pass every Q5/Q6 check. N not yet checked.

**F2 disclosure.** Q3 was mis-specified. As written, it required exactly one withheld ACK on every PQ
trial of the ack_hold arms, including trials on which no partial ACK exists to withhold. Of the 161
part-M trials with 0 withheld, 160 are forced trials in which packet 1 of the hello was lost, and 1 is
a trial in which both packets reached the server before it ACKed. In neither case does the server
ever send a partial-ClientHello ACK, so withholding nothing is what the mechanism should do. If those
trials are excluded, 0 violations remain. That exclusion is **post hoc**: it was defined after seeing
the data, it is not part of the pre-registration, and it does not change the verdict. F2 still
applies. The clean-cell Q3 (1,200 of 1,200 PQ ack_hold-family trials withheld exactly one ACK; 0 of
1,600 other trials withheld any) confirms the mechanism: whenever a partial-ClientHello ACK exists,
it is withheld.

> Author: do not rewrite F2 as "passed" or "not really triggered". The rule was applied literally, and
> the honest account is the one above: a mistake in how the invariant was written, disclosed, with the
> clean-cell evidence beside it.

### 5.4 Exploratory finding (not pre-registered): tail_guard on forced ClientHello loss

This section is exploratory. No pre-registered hypothesis tests it.

tail_guard is a client-side arm: the client sends a 6-byte compatibility ChangeCipherSpec record as
its own segment behind the hello. When part of the hello is lost, that segment still arrives, the
server SACKs it, and the client fast-retransmits. In part M it was the fastest single arm on forced
ClientHello loss: median excess **28.7 ms at 20 ms RTT and 129.9 ms at 100 ms** for the lost PQ hello
packet 2, and 28.7 / 130.0 ms for the lost classical hello, about 29 / 130 ms in round numbers
(against 43.8 / 210.2 ms for ack_hold on the PQ case, and 247.1 / 407.7 ms for base). Caveats:

- **Client change.** tail_guard changes the client's byte stream (one extra record, which RFC 8446
  compatibility mode already permits). ack_hold changes only the server.
- **No help for the server tail.** With the last packet of the server's flight lost, tail_guard gave
  246.6 / 405.3 ms against base's 245.7 / 406.3 ms.
- **The guard itself is never lost under forced drops.** The forced drop removes only a hello packet,
  so these figures say nothing about what happens when the guard is lost too. Part N tests G and GA
  under bursty loss (S9, pending).
- **GF is exploratory only.** tail_guard combined with tlp_floor_cs (GF) covered every forced cell in
  M, but GF was not part of any pre-registered hypothesis and is not in part N, so any claim about it
  stays exploratory.

## 6. The combination finding

The pilot showed that the two working ideas repair **different** losses:

- **ack_hold fixes the post-quantum tail.** When packet 2 of a two-packet hello is lost, it is the
  best arm: 66 / 223 ms against 101-104 / 338-340 ms for the floors. It does nothing for a
  one-packet hello, which produces no partial ACK to withhold, or for the server's flight.
- **tlp_floor_cs fixes single-packet hellos and the server tail.** A lower single-packet allowance
  helps whenever exactly one packet is outstanding: the lost classical hello (230 → 59 ms at 20 ms)
  and the lost last packet of the server's reply (259 → 85 ms at 20 ms), on both client and server.
  On the post-quantum tail it helps less than ack_hold, because the partial ACK still restarts the
  probe timer, which costs about one extra RTT (at 100 ms: 340 against 223 ms in the pilot).
- **The combined arm ack_hold_tlp_floor_cs (AF)** turns on both. The prediction is that it behaves
  like ack_hold on the PQ tail (the floor is irrelevant while two packets are outstanding) and like
  tlp_floor_cs everywhere else (the withheld ACK does not exist there). P2, S3 and S4 test exactly
  this. The pilot did not run AF itself; part M did, and the prediction held. P2 passed on all six
  comparisons, S3 showed AF equivalent to ack_hold on the PQ hello tail (43.7 vs 43.8 ms at 20 ms RTT,
  209.6 vs 210.2 ms at 100 ms), and S4 showed AF equivalent to tlp_floor_cs on the lost classical
  hello and the lost PQ server tail. The floor does not interfere with the hold (F4 does not apply),
  and the hold costs nothing where it has no ACK to withhold.

An important asymmetry: **ack_hold changes only the server.** tlp_floor_cs needs a socket option
set by the client application as well as the server, and a kernel of v6.15 or later on both sides.
So the combined arm is a server-plus-client package. ack_hold alone is the part a server operator can
deploy today without touching any client. Its pre-registered evidence is S1 (forced drops) plus S2
and S8, all three supported in part M (Section 5.3); the natural-loss hypotheses P3 and P4 are about
AF, not about ack_hold alone.

## 7. Limitations

- **A stock delayed ACK matches it at short RTT.** At 20 ms RTT, delack_srv (the server simply
  delaying its ACK by the default ~40 ms) gave 62.6 ms against ack_hold's 66.3 ms, because the
  delayed ACK arrived after the client's probe had already fired. At 100 ms the delayed ACK arrived
  before the probe and made things **worse** than doing nothing (483 vs 436 ms), and ack_hold beat
  it by about 260 ms. The 20 ms tie is fragile: the delayed ACK lands only about 6 ms after the
  client's probe fires (WAVE3 estimate), and only 16 of its 24 repairs were labelled tail loss probes,
  so a little jitter could flip it either way. The novelty claim therefore rests on long-RTT paths and
  on the drop being independent of RTT. What matters is holding the ACK until the record completes, not delaying it
  by a fixed time.
- **Who benefits.** The gain applies to clients whose TCP stack behaves like Linux: Linux, Android
  and ChromeOS. Measured only on Linux 7.0; Android kernels were not checked. Windows is plausible
  but unverified. macOS and iOS are **expected** to be unaffected, from reading Apple's XNU source
  only (not measured, and which shipping releases contain that code is unverified): it arms its probe
  at send time and does not re-arm it on a partial ACK, so the problem should not arise there. For
  clients without TLP or SACK the model predicts no latency change and one spurious retransmission of
  packet 1; this is a prediction, not a measurement, and the interaction with F-RTO was not traced.
- **Large per-event effect, small population effect.** The hello's tail being the only loss is rare:
  about 1.9-2.5 % of lossy PQ handshakes at 2-5 % bursty loss (estimated from earlier pcaps, not yet
  recounted). About 200 ms saved on 2 % of lossy handshakes is a few milliseconds on average, and well
  under 1 ms per handshake at realistic first-flight loss rates of 0.1-1 %. These are projections. P4
  measures the population figure for the **combined arm AF**, not for ack_hold alone:
  [RESULT, pending part N: P4 in plain words, naming AF]. Any population figure for ack_hold alone is exploratory
  (Section 5.3).
- **Virtual machine, not bare metal.** All runs used a Lima/vz Linux VM on an Apple M4 laptop, with a
  1 ms timer-keeper process to stop idle virtual CPUs from making timers late. Segmentation offloads
  were off. Results were never pooled with the earlier `data/*.db` datasets from other hardware.
  Bare-metal and real-path replication have not been done.
- **Equivalent to one lost ACK, not "RFC-compliant delayed ACK".** RFC 5681 and RFC 9293 allow a
  receiver to delay an ACK, but bound the delay at 500 ms. Discarding an ACK is not a delay. The honest
  description is that the client sees exactly what it would see if the network had lost one ACK,
  which TCP must tolerate.
- **Spurious probes on slow uplinks.** When nothing is lost, the client's safety margin before an
  unnecessary probe shrinks by about 200 ms: it becomes roughly R + 2 ms − 2 × (the time to serialise
  one packet on the uplink), where R is the RTT, instead of about R + 200 ms. On very slow uplinks
  (about 1 Mbit/s at 20 ms RTT, by calculation) that margin goes negative and can cost one unnecessary
  1,448-byte resend. The cost is bytes, not time.
  Not yet measured.
- **QUIC: not applicable, and harmful if copied.** QUIC already removes the single-packet allowance
  for handshake packets (RFC 9002 §6.2.1) and requires Initial packets to be acknowledged immediately.
  Withholding there would remove the client's RTT sample and lengthen its probe timer to about a
  second.
- **Prototype scope.** IPv4 and Ethernet only, at most one withheld ACK (so a three-packet hello at
  small MSS is only partly covered), state kept in a 4,096-entry table keyed at SYN time.
- **Not covered:** TCP Fast Open, MPTCP, split-TCP proxies that ACK on the server's behalf, and NICs
  that generate ACKs in hardware. By design the program should then do nothing (it sees no
  qualifying ACK) and the connection behaves like stock Linux. This was not tested.

## 8. Prior art and how this differs

| Work | What it does | Difference from ack_hold |
|---|---|---|
| Texas Instruments, "TCP ACK packet suppression", US11522979B2 and US11050857B2 (priority 2014) | The TLS layer tells TCP to suppress the ACK of a **complete** handshake message (the ClientHello is an example) and piggyback it on the next data packet, to save energy and packets. | ack_hold acts on a **partial** record that the TLS layer has never seen. Its purpose is loss recovery, not energy. It discards the ACK instead of piggybacking it. It runs outside the stack, with no TLS-to-TCP signal. TI says nothing about TLP, RTO or tail loss. This is the closest reference; the comparison is not legal advice. |
| RFC 8985 (RACK-TLP) §7.2 | The sender "MAY inflate the PTO by TLP.max_ack_delay" when one segment is outstanding; the value is implementation-specific. | Describes the sender-side asymmetry that ack_hold exploits from the receiver side. (The name "WCDelAckT", sometimes cited here, comes from the earlier TLP Internet-Draft and Microsoft's implementation, not from RFC 8985. Linux uses `tcp_rto_min`.) |
| RFC 9002 §6.2.1 (QUIC recovery) | max_ack_delay is zero for Initial and Handshake packets. | The protocol-level version of "drop the allowance at handshake time", done by changing the sender. ack_hold gets a similar effect for TCP without changing the client. |
| Delayed ACK, RFC 5681 §4.2 and RFC 9293 §3.8.6.3 | A receiver may delay ACKs, up to 500 ms. | A fixed delay helps only in an RTT-dependent window and can make things worse (pilot, 100 ms). ack_hold holds until the record is complete, which is RTT-independent, and it is a discard, not a compliant delay. |
| Rajiullah et al., "An Evaluation of Tail Loss Recovery Mechanisms for TCP", ACM CCR 45(1), 2015 | Evaluates sender-side tail-loss mechanisms. | All sender-side; ack_hold is receiver-side. |
| RFC 7765, TCP RTO Restart (Experimental, 2016) | When fewer than four segments are outstanding and there is no new data to send, the sender re-arms its RTO so that it expires one RTO after the **earliest outstanding segment was sent**, instead of one RTO after the latest ACK. | This is the standards-track form of the sender-side fix in Section 9 (anchor the timer at send time), applied to the RTO rather than to the TLP timer. It is sender-side and needs a client change; ack_hold gets a similar effect from the server alone. |
| Savage, Cardwell, Wetherall and Anderson, "TCP Congestion Control with a Misbehaving Receiver", ACM CCR 29(5), 1999 | A receiver manipulates its ACKs (ACK division, duplicate-ACK spoofing, optimistic ACKs) to change the sender's behaviour. | The closest precedent for a receiver shaping the sender through its ACKs. Its goal is throughput by cheating congestion control, an attack. ack_hold suppresses one ACK, does not raise the sending rate, and aims at the sender's timer branch for loss recovery. |
| Linux TLP (Dukkipati, 2013) and `tcp_schedule_loss_probe` (v7.0) | Origin and current form of the single-segment allowance and the RTO cap. | The behaviour ack_hold depends on. |
| draft-ietf-quic-recovery-12 §3.3.2 | "TCP's TLP assumes if at least 2 packets are outstanding, acks will not be delayed." | States the assumption ack_hold relies on; proposes no receiver action. |

No source found combines all four of: a receiver decision driven by a parsed record header showing
the record is incomplete; suppression of exactly the one pure ACK inside that record; the purpose of
keeping the sender's outstanding count at two so its probe avoids the single-packet allowance; and
an unmodified client with zero added bytes. The patent search was not systematic (no CPC-class
search), so "not found" is moderate evidence, not proof.

## 9. What I would do next

1. **Fix it at the source.** The root cause is a sender-side choice in Linux. Propose to the Linux
   networking maintainers that the probe be anchored at send time (as Apple's stack does, and as
   RFC 7765 already specifies for the RTO), or that the delayed-ACK allowance be skipped once the
   receiver has shown it ACKs immediately. ack_hold is
   the workaround that helps existing clients until then.
2. **Real clients.** Chrome on Linux, Android and Windows 11, and Safari on macOS, over a real
   path with a forced tail drop. The prediction: a gain on the first three (Windows unverified) and
   no change on Safari.
3. **Real servers.** Survey how popular TLS servers acknowledge a split post-quantum hello whose
   tail is missing: at once, after a delay, or not at all.
4. **Bare metal and offloads on.** Repeat on physical machines with segmentation offloads enabled.
5. **Measure the remaining risks.** Slow uplinks, jittery paths, clients without TLP, and the
   case where the resent tail is lost again.
6. **Other protocols.** DNS over TCP (large DNSSEC answers) has the same shape: a length-prefixed
   first message that spans several packets.
7. **Production hardening.** IPv6, per-socket state instead of a SYN-time table, and a gate on the
   server's measured RTT.

## 10. Use of AI assistance (author to adapt)

> Author: rewrite this in your own words and make it accurate to what you did. Judges value a
> precise disclosure.

This project used an AI research assistant (Anthropic's Claude, run as a coordinated group of
agents) for parts of ideation, software engineering, literature search and review. The agents
proposed candidate mechanisms, wrote and tested parts of the measurement harness and the eBPF
program, checked kernel source, searched prior art, and critiqued the experimental design. I chose
which problem to pursue, selected ack_hold from the candidates, decided what counted as evidence,
fixed the hypotheses and failure criteria before the overnight experiment, ran and checked the
measurements, and judged every result and claim in this report. Where the AI's reasoning was wrong
(for example a mis-cited RFC term, corrected in Section 8), the correction is recorded in the
project's documents. The code, data and design decisions are all in the repository.

---

## Poster text (one page)

**Title:** A slower ACK, a faster handshake: fixing a post-quantum TLS stall with one withheld packet

**The problem.** Post-quantum key exchange makes the TLS ClientHello 1,749 bytes, so it now travels as
two packets. If the second packet is lost, a Linux client waits a quarter to nearly half a second
before resending it: 269 ms extra at 20 ms round-trip, 436 ms at 100 ms (median, 24 trials).

**Why.** The server instantly acknowledges packet 1. That leaves the client with one unacknowledged
packet, and for that case Linux adds a 200 ms safety allowance to its fast-repair timer, restarts the
timer, and caps it at the slow retransmission timeout.

**The idea.** Don't send that one acknowledgement. The server reads the hello's length from its TLS
header and withholds the single ACK that would cover only part of it. The client keeps two packets
outstanding and its fast-repair probe fires on time.

**How.** A small eBPF program on the server's network interface. No kernel patch, no client change,
zero extra bytes. To the client it looks like one lost ACK.

**Results.**
- Forced-loss test (29-30 trials per condition): resend delay 249 → 54 ms at 20 ms RTT; 436 → 224 ms at 100 ms.
- Pilot (24 trials per cell): extra handshake time 269 → 66 ms and 436 → 223 ms; no change with no
  loss (within 1.1 ms); no spurious retransmissions in 2,304 trials.
- Pre-registered overnight experiment, server-only ack_hold vs stock (forced drops, secondary test
  S1, 20 trials per cell): supported; 247.1 → 43.8 ms at 20 ms RTT and 407.7 → 210.2 ms at 100 ms.
  ack_hold also beat a plain delayed ACK at 100 ms (210.2 vs 455.9 ms, S8).
- Pre-registered overnight experiment, **combined arm** AF (ack_hold plus a client-and-server probe
  floor, which needs a client socket option and Linux 6.15 or later on the client) vs stock: P1 PASS
  (247.1 → 43.7 ms at 20 ms RTT, 407.7 → 209.6 ms at 100 ms); P2 PASS (all 6 comparisons);
  [RESULT, pending part N: P3], [RESULT, pending part N: P4, stratified-bootstrap mean]. These test
  the combination, not ack_hold alone.
- No-loss safety (2,800 trials): no spurious retransmissions on any arm (0 of 400 each); every arm's
  median handshake within 0.03 ms of stock.
- Disclosed: pre-registered failure criterion F2 applies, so by our own rule the combined arm fails
  as a contribution. Our safety check Q3 was mis-specified: it
  expected a withheld ACK even on trials with no partial ACK to withhold (161 of 640). Excluding those
  is a post-hoc step; on clean links 1,200 of 1,200 trials withheld exactly one ACK.

**Combining ideas.** ack_hold fixes the two-packet post-quantum hello. A lower probe floor
(tlp_floor_cs) fixes one-packet hellos and the server's reply. Together they cover all three cases:
the combined arm matched the better component on every case and beat each component where that
component cannot help (P2, S3, S4).

**Exploratory (not pre-registered).** A client-side "tail guard" (a tiny extra record sent behind the
hello) was the fastest single arm on forced hello loss: 29 ms at 20 ms RTT, 130 ms at 100 ms. It needs
a client change, does nothing for the server's reply, and forced drops never lost the guard itself.

**Limits.** A plain delayed ACK does as well at 20 ms RTT, but worse than nothing at 100 ms. Helps
Linux/Android clients; macOS/iOS should not have the problem (from source, not measured). Big per event, small on average at
realistic loss. Measured in a virtual machine. Not for QUIC.

**Closest prior work.** TI ACK-suppression patents (complete messages, energy saving), RFC 8985
§7.2 TLP.max_ack_delay, RFC 9002 §6.2.1, delayed ACK (RFC 5681 / 9293), RFC 7765, Rajiullah 2015,
Savage et al. 1999 (receiver ACK manipulation, as an attack on congestion control).
In a non-systematic search (no patent-class search), none was found that withholds a partial-record
ACK to speed recovery; this is moderate evidence, not proof.

**Next.** Propose the sender-side fix to Linux; test real browsers and real servers; bare metal.

**AI use.** An AI research assistant helped with ideation, engineering and review; the author
directed the work, fixed the hypotheses in advance and judged the results.
