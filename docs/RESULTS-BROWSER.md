# RESULTS-BROWSER.md — browser-size ClientHellos at MTU 1500: classical vs hybrid vs pure ML-KEM

**Dataset:** `browser2.db` (VM `~/pqbench-data/browser2.db`, sha256 `1316e5d5811ecceb…`), run 1, **finished**,
1,008 executions, 912 measured, 96 warm-ups, **0 failures**, 8/8 netem blocks verified (RTT +3.5 to +5.5 ms
high), commit `9894b39` (branch `browser-clienthello`, clean tree). **Pre-registration:** `sweep-browser.yaml`.
**Reproduce:** `scripts/analyse_browser.py <read-only copy>`. Lima VM on an Apple M4 — **not comparable with
`data/*.db`**; all three arms interleaved inside every netem block.

**Browser size:** every ClientHello padded by the same 345 B (DESIGN §13.33), derived — not measured — from
BoringSSL's code and uTLS's Chrome 131 profile (band 297–407 B; every value in it gives the same segment
counts). The hellos are browser-*sized*, not browser-*shaped*.

## Verdicts

| | Hypothesis | Result | Verdict |
|---|---|---|---|
| H0 | 0 % loss → no retransmissions | 0 of 228; 0 spurious (D-SACK) | **Holds** |
| H1 | 565 / 1,749 / 1,717 B; 1 / 2 / 2 segments at MSS 1448 | exactly | **Holds** |
| **H2 (primary)** | hybrid retransmits more than classical (lossy cells pooled) | **15.79 % (36/228) vs 6.58 % (15/228): +9.21 pp, bootstrap 95 % CI [+3.95, +14.47], z 3.15, one-sided P = 0.0003** | **Confirmed** |
| — | pure ML-KEM vs classical (secondary) | 14.47 % vs 6.58 %: +7.89 pp [+2.63, +13.16], P = 0.0017 | confirmed |
| H3 | hybrid ≈ pure ML-KEM | +1.32 pp [−4.82, +7.46], P = 0.72 | **Holds** (no difference detected) |
| H4 | fast (~1 RTT, RACK) recovery mode only for the 2-segment hellos; now visible to `dup_ack_count` | fast mode appears only for hybrid / pure ML-KEM (11 of 19 c2s-only losses); **every fast-mode trial shows a dup ACK, no timer-mode trial does** (the §13.34 fix working on real traffic); classical: timer mode only (3 of 3) | **Holds** (small n) |

**What it means.** With browser-size hellos at the *standard* MTU, the post-quantum handshakes (which need two
packets) needed a retransmission about **2.2–2.4× as often** as the classical one (one packet). Median handshake
time is unchanged (48.7 vs 49.3 ms at 20 ms RTT; 215 vs 216 ms at 100 ms); the cost is in the tail — e.g. at
20 ms RTT the 90th percentile rises from 50 ms (classical) to 87–302 ms (PQ arms). This run is **pilot-sized**
(228 lossy trials per arm): the interval is wide, per-cell rates (38 trials each) are noisy and should not be
quoted individually, and the effect is plausibly anywhere from ~+4 to ~+14 pp.

**Consistency with `kem.db`.** There, *minimal* hellos at MTU 1500 (both 1 segment) gave Falcon − Sparrow
+3.3 pp, from the server-side ciphertext alone; at split MTUs +4.4 pp. Here the client hello is also split, and
the gap is larger (+7.9 pp for the same pure ML-KEM arm) — the direction the mechanism predicts, though the two
runs' intervals overlap.

## Validity notes

* **A first attempt (`browser.db`) aborted after 114 measured trials:** the RTT gate saw a ping reply of
  `time=0.000 ms` through a 100 ms delay. Cause, verified in the VM journal: Lima's guest agent was **stepping
  the wall clock** every ~70 s (≈100 ms each, "SyncTime … drift was 120.6ms") while chrony's frequency estimate
  was stuck at 1,602 ppm — the two were fighting. `ping` timestamps with the wall clock, so a step made one reply
  look instantaneous; handshake timings (monotonic clock) are unaffected. There were **zero** steps during
  `kem.db`'s run. Fix for this run: `lima-guestagent` stopped (chrony alone then disciplined the clock to 0.003 ppm;
  zero steps during the run), display sleep prevented (`caffeinate -d`). The aborted database is kept.
  Consequence to record: **pcap timestamps use the wall clock**, so any future run must confirm zero clock steps
  (`journalctl | grep -c SyncTime` over the run window) — this one did.
* Lima VM delay offset +3.5 to +5.5 ms, cancelling within block for rates.
* Pure ML-KEM is not shipped by any browser; its "browser size" is hypothetical. Hybrid is the deployed arm.
* Independent random loss at 1–5 % per direction is harsher and less bursty than typical paths.
