# The ack_hold double-loss regression: mechanism and repair

**Status: diagnosis from the overnight N data (confirmatory data, post hoc reading); repair and its check are
EXPLORATORY.** The repair was designed after seeing the data. Nothing here is a pre-registered test.

## 1. What the overnight run showed

`RESULTS-OVERNIGHT-FINAL.md` §3: on double-loss ("co-loss") trials, where 2 or more ClientHello segments are lost
or the ClientHello and the server flight are both lost, the slow-cluster median goes from 498 to 742 ms at RTT 20
and from 618 to 1,276 ms at RTT 100 with ack_hold. AF (ack_hold + tlp_floor_cs) shows the same.

## 2. The slow cluster comes entirely from trials where an ACK was withheld

Overnight N, natural loss (GE burst-2, 2 % and 5 %), co-loss trials. Excess over the clean-run baseline, in ms.
Split by `server_acks_withheld`:

| RTT | arm | withheld | n | slow n | median (all) | median (slow) |
|---|---|---|---|---|---|---|
| 20 | base | 0 | 21 | 20 | 475 | 498 |
| 20 | ack_hold | 0 | 12 | 5 | 65 | 276 |
| 20 | ack_hold | **1** | 11 | 10 | **744** | **887** |
| 20 | AF | 0 | 17 | 12 | 272 | 273 |
| 20 | AF | **1** | 23 | 20 | **1,627** | **1,643** |
| 100 | base | 0 | 20 | 15 | 613 | 618 |
| 100 | ack_hold | 0 | 14 | 7 | 414 | 518 |
| 100 | ack_hold | **1** | 11 | 11 | **1,279** | **1,279** |
| 100 | AF | 0 | 9 | 3 | 312 | 512 |
| 100 | AF | **1** | 16 | 16 | **1,268** | **1,268** |

When the hold did not fire, ack_hold and AF are as fast as base or faster. When it fired, almost every co-loss
trial is slow. The slow, withheld trials also carry the two signatures of a spurious head retransmission:
`client_tcpi_dsack_dups = 1` and `client_tcpi_total_rto >= 2`. Base's slow trials have DSACK 0 and usually one RTO.

## 3. Mechanism (pcap timelines)

Capture timestamps (ms), relative sequence numbers. Client port first, then flags, seq, len, ack, SACK block.
The original head and tail, sent at about 1 RTT, are lost in both trials and do not appear.

**Base, RTT 20, trial-002609 (excess 296 ms):**
```
   0.0 client  SYN
  10.1 server  SYN-ACK
  20.2 client  ACK                      (handshake ACK; head + tail sent here, both lost; TLP probe lost)
 293.7 client  ACK  seq 1    len 1448   <- RTO 1 re-sends the head (cwnd 1)
 303.8 server  ACK  ack 1449            <- partial ACK, passed
 313.9 client  PSH  seq 1449 len 301    <- tail goes out one RTT later
 324.0 server  ACK  ack 1750            -> server flight follows, done at ~358
```

**ack_hold, RTT 20, trial-002285 (excess 741 ms):**
```
   0.0 client  SYN
  10.1 server  SYN-ACK
               (handshake ACK, head, tail, TLP probe: all lost)
 290.1 client  ACK  seq 1    len 1448   <- RTO 1 re-sends the head (cwnd 1)
               server's partial ACK 1449 WITHHELD by s_egress (server_acks_withheld = 1)
 737.1 client  ACK  seq 1    len 1448   <- RTO 2, backed off x2: the head AGAIN (spurious)
 747.3 server  ACK  ack 1449  SACK 1-1449   <- D-SACK; carries SACK, so the filter passes it
 757.5 client  PSH  seq 1449 len 301    <- only now the tail
 767.6 server  ACK  ack 1750            -> done at ~813
```

**ack_hold, RTT 100, trial-001942 (excess 1,264 ms)** shows the same pattern with the handshake ACK delivered:
ACK at 100.4, the head re-sent by RTO 1 at 613.4, its partial ACK withheld, the head again at 1,261.6 (RTO 2), a
D-SACK at 1,311.8, the tail at 1,361.9. The matching base trial (trial-003301, excess 613 ms) re-sends the head
at 608.1, gets the partial ACK at 658.4 and sends the tail at 708.9.

**So the mechanism is:** a burst takes the head, the tail and the client's tail-loss probe. The client's RTO
re-sends the head with `cwnd = 1`. The server's partial ACK of that re-sent head is now the only thing that lets
the client send the tail, and `s_egress` withholds it. It still qualifies: it is the first partial ACK of the
connection (`hold_max = 1`), it carries only timestamps, and the 200 ms window counts from the head's first
arrival at the server, which here IS the re-sent copy. The client then waits a second, doubled RTO, re-sends the
head again (the D-SACK), and only then sends the tail. The penalty is one backed-off RTO: about 450 ms at RTT 20
and about 650 ms at RTT 100. That roughly doubles the slow cluster.

**Against the candidate hypotheses:**
- **(d) The filter withholds an ACK it should not: CONFIRMED. This is the main cause.** Here that is the ACK
  of a head the client re-sent by RTO. Classifying every withheld trial by when its head reached the capture,
  52 of the 57 slow co-loss trials that withheld (ack_hold and AF, both RTTs) had a head re-sent by RTO:
  more than RTT + 100 ms after the SYN, at 267 to 4,924 ms. By arm: ack_hold 8/10 (RTT 20) and 11/11 (RTT 100);
  AF 20/20 and 13/16. The other 5 had a fresh head and fall in the ordinary 300 to 650 ms band.
- **(b) Exponential backoff: a consequence, not a separate cause.** The second RTO is the first one doubled.
  It costs time only because (d) forced a second RTO.
- **(a) The withheld ACK removes the RTT sample / RTO re-arm: not the driver.** The client's first RTO is the
  same in both arms (about 270 ms at RTT 20 and 510 ms at RTT 100). The cost is the extra RTO, not a badly
  armed first one.
- **(c) Suppressed SACK information: no.** The filter never withholds a SACK-carrying ACK, and the decisive ACK
  here carries no SACK.
- The design's own pre-registered worry (§13.40 (vii): a fresh head held, then the tail and the probe lost)
  accounts for at most the 5 fresh-head slow trials.

Confidence: **high** for (d) as the dominant mechanism. It is seen directly in every decoded pcap: 002285,
001942 and 004095 for ack_hold, 002609 and 003301 for base. It also matches the DSACK/RTO counters and the
52/57 head-timing classification.

## 4. The repair: `ack_hold2` (DESIGN §13.45)

Withhold only when the ClientHello head is **fresh**: it reached the server less than `fresh_ms = 50` ms after the
client's handshake-completing ACK. `s_ingress` records that ACK's arrival time, the first pure ACK before the
record head. A head that came later was re-sent by RTO, so the client is in loss recovery with `cwnd = 1` and the
ACK passes. If the handshake ACK was never seen, the ACK also passes.

Why this threshold separates cleanly (overnight, all 6,178 withholding trials with a handshake ACK in the
capture): fresh heads follow the ACK by 0 ms (5,868 trials) or 1 ms (211). Re-sent heads follow it by 267 ms or
more, because an RTO is at least `TCP_RTO_MIN`, 200 ms.

What it gives up: a fresh head whose handshake ACK was lost is no longer held. That happened in 47 overnight
withholding trials, only 5 of which had any excess at all. What it keeps: all 57 overnight tail-only wins had a
fresh head and an observed handshake ACK.

It is the same program. `fresh_ms = 0` is the original ack_hold, so `ack_hold` rows stay comparable. The
prog-test (`scripts/ackhold_prog_test.py`, BPF_PROG_TEST_RUN on kernel 7.0) passes all 13 scenarios, including
two new gate scenarios, and the Python model has 6 new unit tests.

## 5. Quick validation (EXPLORATORY, post hoc, small n)

VALIDATION_PLACEHOLDER
