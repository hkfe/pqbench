# PRELIMINARY: packet effect of ML-KEM variant ClientHello sizes (lab emulation)

**Exploratory, not pre-registered.** Run 2027-01-01 18:14–18:41Z on the Mac's Lima VM (Linux 7.0, netns lab, `--worker-id` workers, timer keeper on). Commit 8d65c0b.

**What this tests.** `MLKEM-INTERNAL-VARIANTS.md` §6 gives the hybrid ClientHello sizes that non-FIPS ML-KEM variants would produce. Here each size is **emulated** with a classical X25519 ClientHello padded (`--client-hello-extra`) to the exact byte count, so only the packet effect is measured. The variant crypto was not implemented.

- **Sizes:**
  - T0 1,749 B: ML-KEM-768 as in the pqbench Chrome-like model;
  - T1b 1,653 B;
  - T1 1,557 B;
  - T2 1,461 B: the best 768-class variant, 13 B over one segment;
  - T3 1,365 B: ML-KEM-512-class, fits in 1 segment.
- **Grid:** RTT 20/100 ms; 0 % loss with either no drop or a forced drop of ClientHello segment 2 (`ch_seg2`), plus GE burst-2 at 2 % with no forced drop; arms base and ack_hold2.
- **Trials:** 100 per cell, 2 warm-ups; 1,176 measured trials per size, 0 failures. `client_hello_bytes` matched the target in every trial, and the segment counts matched the prediction (T0–T2 = 2, T3 = 1).

"Excess" is the handshake time minus that size's own no-drop, 0 %-loss median for the same RTT and arm.

## Forced loss of ClientHello segment 2 (median excess, ms)

| size | CH bytes | segs | base RTT 20 | ack_hold2 RTT 20 | base RTT 100 | ack_hold2 RTT 100 |
|---|---|---|---|---|---|---|
| T0 | 1,749 | 2 | 246.0 | 43.9 | 405.4 | 208.1 |
| T1b | 1,653 | 2 | 246.2 | 43.8 | 406.4 | 207.4 |
| T1 | 1,557 | 2 | 245.8 | 43.9 | 405.8 | 207.7 |
| T2 | 1,461 | 2 | 245.4 | 43.9 | 406.2 | 207.0 |
| T3 | 1,365 | **1** | n/a: no segment 2 (0/98 drops done) | n/a | n/a | n/a |

## What it shows
1. **Only whether a 2nd segment exists matters, not its size.** From 1,461 to 1,749 B, i.e. a 2nd segment of 13 to 301 bytes, the tail-loss penalty is the same to within 1 ms: 246/406 ms on stock servers and 44/208 ms with ack_hold2. Shrinking ML-KEM without getting to one segment buys **nothing** against this penalty. That confirms, in the lab, the conclusion `MLKEM-INTERNAL-VARIANTS.md` derived from the cliff data.
2. **ack_hold2 works the same at every 2-segment size.** It saved about 202/198 ms in every case.
3. **Getting to one segment (T3, ML-KEM-512 class) removes the segment-2 event altogether,** but it gives up security. When the single segment itself is lost, the cost is the previously measured one-segment penalty (about 227/307 ms, `SIDE-PROPOSAL`), and ack_hold2 cannot help there. This run did not force a drop of the only segment.

## GE 2 % cells (noisy; descriptive only)
With n = 98 per cell, only 0–6 trials per cell hit a ClientHello tail loss, so the means are driven by a handful of events. One outlier, T1 base at RTT 20 (a single 7.2 s trial), dominates a mean. No conclusion should be drawn from these cells. The full table is below.

| size | CH B | RTT | loss% | drop | arm | n | CH segs | drops done | median excess | mean excess | tail-lost n | tail-lost median excess |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T0 | 1749 | 20.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 43.9 | 44.1 | 98 | 43.9 |
| T0 | 1749 | 20.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 246.0 | 246.1 | 98 | 246.0 |
| T0 | 1749 | 20.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.1 | 0 | None |
| T0 | 1749 | 20.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T0 | 1749 | 20.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 3.7 | 0 | None |
| T0 | 1749 | 20.0 | 2.0 | none | base | 98 | [2] | 0 | -0.0 | 51.1 | 4 | 248.5 |
| T0 | 1749 | 100.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 208.1 | 207.7 | 98 | 208.1 |
| T0 | 1749 | 100.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 405.4 | 405.6 | 98 | 405.4 |
| T0 | 1749 | 100.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T0 | 1749 | 100.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | -0.0 | 0 | None |
| T0 | 1749 | 100.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 22.8 | 3 | 610.3 |
| T0 | 1749 | 100.0 | 2.0 | none | base | 98 | [2] | 0 | -0.0 | 79.4 | 4 | 708.9 |
| T1b | 1653 | 20.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 43.8 | 43.9 | 98 | 43.8 |
| T1b | 1653 | 20.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 246.2 | 246.2 | 98 | 246.2 |
| T1b | 1653 | 20.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T1b | 1653 | 20.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T1b | 1653 | 20.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | -0.0 | 3.2 | 0 | None |
| T1b | 1653 | 20.0 | 2.0 | none | base | 98 | [2] | 0 | -0.0 | 29.8 | 3 | 244.1 |
| T1b | 1653 | 100.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 207.4 | 207.6 | 98 | 207.4 |
| T1b | 1653 | 100.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 406.4 | 406.4 | 98 | 406.4 |
| T1b | 1653 | 100.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T1b | 1653 | 100.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T1b | 1653 | 100.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 13.9 | 3 | 211.6 |
| T1b | 1653 | 100.0 | 2.0 | none | base | 98 | [2] | 0 | 0.1 | 14.9 | 0 | None |
| T1 | 1557 | 20.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 43.9 | 44.1 | 98 | 43.9 |
| T1 | 1557 | 20.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 245.8 | 246.0 | 98 | 245.8 |
| T1 | 1557 | 20.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T1 | 1557 | 20.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T1 | 1557 | 20.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | 0.1 | 13.1 | 0 | None |
| T1 | 1557 | 20.0 | 2.0 | none | base | 98 | [2] | 0 | 0.0 | 95.4 | 1 | 7234.8 |
| T1 | 1557 | 100.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 207.7 | 207.9 | 98 | 207.7 |
| T1 | 1557 | 100.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 405.8 | 406.1 | 98 | 405.8 |
| T1 | 1557 | 100.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T1 | 1557 | 100.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | -0.0 | 0 | None |
| T1 | 1557 | 100.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | 0.1 | 20.7 | 2 | 256.4 |
| T1 | 1557 | 100.0 | 2.0 | none | base | 98 | [2] | 0 | 0.0 | 13.0 | 2 | 507.0 |
| T2 | 1461 | 20.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 43.9 | 44.1 | 98 | 43.9 |
| T2 | 1461 | 20.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 245.4 | 245.6 | 98 | 245.4 |
| T2 | 1461 | 20.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.1 | 0 | None |
| T2 | 1461 | 20.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T2 | 1461 | 20.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 16.0 | 2 | 229.0 |
| T2 | 1461 | 20.0 | 2.0 | none | base | 98 | [2] | 0 | 0.0 | 31.6 | 6 | 380.4 |
| T2 | 1461 | 100.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [2] | 98 | 207.0 | 207.5 | 98 | 207.0 |
| T2 | 1461 | 100.0 | 0.0 | ch_seg2 | base | 98 | [2] | 98 | 406.2 | 406.0 | 98 | 406.2 |
| T2 | 1461 | 100.0 | 0.0 | none | ack_hold2 | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T2 | 1461 | 100.0 | 0.0 | none | base | 98 | [2] | 0 | 0.0 | 0.0 | 0 | None |
| T2 | 1461 | 100.0 | 2.0 | none | ack_hold2 | 98 | [2] | 0 | -0.0 | 25.0 | 3 | 509.0 |
| T2 | 1461 | 100.0 | 2.0 | none | base | 98 | [2] | 0 | -0.0 | 11.0 | 0 | None |
| T3 | 1365 | 20.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [1] | 0 | 0.0 | 0.1 | 0 | None |
| T3 | 1365 | 20.0 | 0.0 | ch_seg2 | base | 98 | [1] | 0 | -0.1 | -0.0 | 0 | None |
| T3 | 1365 | 20.0 | 0.0 | none | ack_hold2 | 98 | [1] | 0 | 0.0 | 0.0 | 0 | None |
| T3 | 1365 | 20.0 | 0.0 | none | base | 98 | [1] | 0 | 0.0 | 0.0 | 0 | None |
| T3 | 1365 | 20.0 | 2.0 | none | ack_hold2 | 98 | [1] | 0 | 0.1 | 54.5 | 6 | 678.4 |
| T3 | 1365 | 20.0 | 2.0 | none | base | 98 | [1] | 0 | 0.0 | 4.2 | 0 | None |
| T3 | 1365 | 100.0 | 0.0 | ch_seg2 | ack_hold2 | 98 | [1] | 0 | -0.0 | -0.0 | 0 | None |
| T3 | 1365 | 100.0 | 0.0 | ch_seg2 | base | 98 | [1] | 0 | 0.0 | 0.0 | 0 | None |
| T3 | 1365 | 100.0 | 0.0 | none | ack_hold2 | 98 | [1] | 0 | 0.0 | -0.1 | 0 | None |
| T3 | 1365 | 100.0 | 0.0 | none | base | 98 | [1] | 0 | 0.0 | -0.0 | 0 | None |
| T3 | 1365 | 100.0 | 2.0 | none | ack_hold2 | 98 | [1] | 0 | -0.0 | 26.3 | 5 | 313.0 |
| T3 | 1365 | 100.0 | 2.0 | none | base | 98 | [1] | 0 | 0.1 | 36.2 | 4 | 310.5 |

## Limits
- This is a packet-level emulation. Classical kex plus padding has the right byte count, but not ML-KEM's CPU cost or the real extension layout.
- It ran in a netns lab on one VM, not on a real network.
- Each cell has n = 98; the GE cells are underpowered.
- It was not pre-registered.

Data: `variant-sizes/data/var-*.db.gz`. Summary script: `variant-sizes/varsum.py` (run in the VM as `python3 -I varsum.py`).
