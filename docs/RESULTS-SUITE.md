# RESULTS-SUITE.md — six key exchanges, 10,000 handshakes each, browser-size ClientHellos at MTU 1500

**Dataset:** `suite.db` (VM `~/pqbench-data/suite.db`, sha256 `2de7984a05a93dfd…`), run 1, **finished**
2026-09-22 22:33Z → 2026-09-23 09:40Z (666.9 min), **60,000 executions, 59,520 measured, 480 warm-ups,
0 failures**, 8/8 netem blocks verified, **0 wall-clock steps** over the run (lima-guestagent stopped; chrony
at ~4.8 ppm). Commit `dcd4a16` (branch `browser-clienthello`, clean tree). **Pre-registration:**
`sweep-suite.yaml`. **Reproduce:** `scripts/analyse_suite.py`, `scripts/figs_suite.py` on a read-only copy;
output in `figures/suite/`. Lima VM on an Apple M4 — **not comparable with `data/*.db`**. All six key
exchanges ran interleaved inside every netem block. Every ClientHello padded by the same 345 B (derived
browser size, DESIGN §13.33 — browser-*sized*, not browser-*shaped*).

## Verdicts

| | Hypothesis | Result | Verdict |
|---|---|---|---|
| H0 | 0 % loss → no retransmissions | **0 of 14,880**; 0 spurious (D-SACK) | Holds |
| H1 | sizes and segment counts as tabled | exact: ClientHello 565 / 1,333 / 1,717 / 2,101 / 1,749 / 1,782 B; 1 / 1 / 2 / 2 / 2 / 2 segments at MSS 1448 | Holds |
| **H2 (primary)** | ML-KEM-768 (2-segment hello) retransmits more than ML-KEM-512 (1-segment) | **14.68 % vs 13.04 %: +1.64 pp, 95 % CI [+0.56, +2.70], z 2.90, one-sided P = 0.0019** | **Confirmed** |
| H3a | no difference among the 2-segment hellos (Falcon, Condor, Osprey, Harrier) | all six pairwise gaps within ±0.30 pp, every CI spans 0, Holm-adjusted P ≥ 0.93 | Holds |
| H3b | ML-KEM-512 > X25519 (bigger server flight only) | 13.04 % vs 9.83 %: **+3.21 pp [+2.22, +4.22], P = 3.5e-10** | Confirmed |
| H4 | fast (~1 RTT, SACK→RACK) recovery only for 2-segment hellos | **0 of 284** client→server-only losses fast for X25519/ML-KEM-512; **39–54 %** fast for every 2-segment config, **every** fast-mode trial carries a dup ACK | Holds |

## Retransmitting handshakes (lossy cells: loss 1/2/5 % per direction, RTT 20 + 100 ms; 7,440 per config)

| Key exchange | ClientHello | Rate | Wilson 95 % | vs X25519 |
|---|---|---|---|---|
| Sparrow X25519 | 565 B · 1 pkt | 9.83 % | [9.17, 10.52] | — |
| Kestrel ML-KEM-512 | 1,333 B · 1 pkt | 13.04 % | [12.29, 13.82] | +3.21 pp (1.33×) |
| Falcon ML-KEM-768 | 1,717 B · 2 pkt | 14.68 % | [13.89, 15.50] | +4.85 pp (1.49×) |
| Condor ML-KEM-1024 | 2,101 B · 2 pkt | 14.89 % | [14.10, 15.72] | +5.07 pp (1.52×) |
| Osprey X25519MLKEM768 (deployed) | 1,749 B · 2 pkt | 14.60 % | [13.81, 15.42] | +4.77 pp (1.49×) |
| Harrier SecP256r1MLKEM768 | 1,782 B · 2 pkt | 14.84 % | [14.05, 15.66] | +5.01 pp (1.51×) |

`figures/suite/fig9_suite_retransmission.png`. Every PQ config vs X25519: P ≤ 3.5e-10.

## What it means

1. **Packets, not bytes.** Condor's hello is 384 B larger than Falcon's, and the hybrids carry an extra
   32–65 B classical share, yet all four two-packet hellos retransmit at the same rate (±0.3 pp). What costs
   is the packet count.
2. **Decomposing ML-KEM-768's penalty over X25519 (+4.85 pp)** with ML-KEM-512 as the midpoint:
   * **~2/3 (+3.21 pp) is the server's extra packet.** ML-KEM's ciphertext makes the server flight 2 data
     segments instead of 1 even at ML-KEM-512 (1,491 B vs 755 B at MSS 1448).
   * **~1/3 (+1.64 pp) is the ClientHello splitting** into two packets.
   So Meta's choice of Kyber-512 "to fit one packet" avoids about a third of this retransmission penalty, not
   all of it — under this rig's conditions (ECDSA certificate, MTU 1500, independent loss).
3. **Recovery shape (H4).** For one-packet hellos a client→server loss always waits the timer
   (p50 ≈ 235 ms at 20 ms RTT, ≈ 349 ms at 100 ms). For two-packet hellos 39–54 % recover in ~1 RTT
   (p50 ≈ 42 ms / ≈ 146 ms — first segment lost, the second's SACK triggers RACK), and the rest wait **longer**
   than a one-packet hello's timer (p50 ≈ 264 ms / ≈ 462 ms — the tail segment lost, timer re-armed at the
   first segment's ACK). The expensive client-side event is precisely the loss of the ClientHello's last packet.
4. **Median unchanged, tail worse.** p50 handshake time is identical across all six (57.7–58.2 ms at 20 ms
   RTT; 229.4–230.2 ms at 100 ms). p90 at 20 ms: 60 ms (X25519) vs 163–312 ms (PQ); at 100 ms: 242 ms vs
   390–665 ms. p95/p99 (~1.05–1.4 s) are dominated by SYN loss (1 s initial RTO), common to all configs;
   do not read differences into them.

## Threats to validity
* Lima VM: netem RTT ran +0.3 to +11 ms high (median +9 ms) — larger than earlier runs — but identical for
  all six configs within each block, so rates are unaffected; absolute times should be quoted against the
  measured RTT.
* Browser size is derived, not measured; minimal and browser hellos differ in shape (no ECH/GREASE).
* Independent random loss at 1–5 % per direction is harsher and less bursty than typical internet paths;
  the absolute rates are specific to it, the *differences between key exchanges* are the result.
* Certificate held at ECDSA-P256 depth 1: a post-quantum certificate chain (ML-DSA) adds its own, larger cost.
* The retransmission metric counts either direction; the client/server split in point 2 is inferred from the
  ML-KEM-512 midpoint and segment counts, not from per-direction attribution.
