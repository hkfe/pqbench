# RESULTS-REAL.md — the realism run: RSA chain, Chrome's key shares, bursty loss

**Dataset:** `real.db` (VM `~/pqbench-data/real.db`, sha256 `742552a9c2432b11…`), run 1, **finished**
2026-09-23 17:27Z → 23:20Z (352.6 min), **30,000 executions, 29,737 measured successful, 23 failed (0.08 %)**,
8/8 netem blocks verified, **0 wall-clock steps**. Commit `7d88bf1` (branch `browser-clienthello`, clean tree).
**Pre-registration:** `sweep-real.yaml`. **Reproduce:** `scripts/analyse_real.py` on a read-only copy.
Lima VM on an Apple M4 — **not comparable with `data/*.db`**, and a different loss model from `suite.db`, so
the two are compared only as separate experiments.

**Setup (DESIGN §13.37):** RSA-2048 leaf + intermediate (server sends 2 certificates; our chain carries no
SCTs/OCSP, so it is smaller than a real site's), Chrome's key-share layout (hybrid sends X25519MLKEM768 + an
X25519 share), browser-size padding 307 B, Gilbert-Elliott bursty loss (mean burst 2 packets) at 1/2/5 % per
direction, MTU 1500, RTT 20/100 ms, all three arms interleaved in every block.

| Arm | ClientHello | Server flight (RSA chain) | Negotiated |
|---|---|---|---|
| Sparrow X25519 (pre-PQ Chrome) | 527 B · 1 pkt | 2,167 B · 2 pkts | X25519 |
| Kestrel ML-KEM-512 (midpoint, not deployed) | 1,297 B · 1 pkt | 2,903 B · 3 pkts | MLKEM512 |
| Osprey X25519MLKEM768, Chrome layout | 1,749 B · 2 pkts | 3,255 B · 3 pkts | X25519MLKEM768 |

Kestrel and Osprey have the **same number of server packets**, so Osprey − Kestrel isolates the ClientHello split.

## Verdicts

| | Hypothesis | Result | Verdict |
|---|---|---|---|
| H0 | 0 % loss → no retransmissions | 0 of 7,440; 0 spurious | Holds |
| H1 | sizes / segments / groups as tabled | exact | Holds |
| **H2 (primary)** | Chrome hybrid retransmits more than classical | **11.78 % vs 8.68 %: +3.11 pp, 95 % CI [+2.17, +4.06], P = 1.9e-10 (1.36×)** | **Confirmed** |
| **H3** | hybrid > Kestrel (ClientHello split only) | **+1.96 pp [+0.98, +2.90], P = 6e-05 (1.20×)** | **Confirmed** |
| Expl. | Kestrel − classical (server's extra packet) | +1.15 pp [+0.24, +2.07], two-sided P = 0.016; smaller than `suite.db`'s +3.21 pp, as expected | — |
| H4 | ~1 RTT (SACK→RACK) recovery only for the 2-packet hello | Osprey: 43 % / 37 % of c2s-only losses recover in p50 34.7 / 140.7 ms (20 / 100 ms RTT), ~80 % with a dup ACK. The 1-packet hellos show **no** RACK-mode group (see note) | Holds |

**H4 note.** For Sparrow and Kestrel ~12–21 % of c2s-only-loss trials show ≈ 0 ms extra time (p50 −2 to +1 ms).
That is not a recovery mode: a retransmitted packet that was off the handshake's critical path (most likely
the client's Finished, retransmitted after the client already counts the handshake complete). The same
category exists for Osprey but is outnumbered by the RACK group. The ~0 ms group was not seen in `suite.db`;
the bigger RSA server flight and bursty loss plausibly explain it, but that is not verified from the pcaps.

## The finding that matters

**In the realistic setup, the ClientHello split is most of the penalty.** Of the Chrome hybrid's +3.11 pp over
classical, **+1.96 pp (~63 %) comes from the ClientHello needing two packets** and +1.15 pp (~37 %) from the
server's extra packet. In `suite.db` (ECDSA single certificate, random loss) it was the reverse, roughly 1/3 and
2/3: with a real multi-packet certificate chain, one more server packet adds proportionally less, and the
client-side split dominates. That is the direction the pre-registration anticipated, and it strengthens the
case for targeting the ClientHello's delivery. Caveat: our RSA chain is smaller than a real one, which if
anything overstates the server-side share here.

**Failures.** 23 timeouts (6 / 11 / 6), all in lossy cells, mostly 100 ms / 5 %, consistent with bursty loss
hitting the same packet repeatedly (TCP doubles its wait each time) — not verified from the pcaps. Counting
every failure as a retransmitting handshake changes nothing: hybrid − classical +3.10 pp, hybrid − Kestrel +1.90 pp.

**Tail.** Median unchanged (≈ 56 ms at 20 ms RTT, ≈ 225 ms at 100 ms, all arms). p90: 60 → 99 ms at 20 ms RTT
and 241 → 361 ms at 100 ms (classical → Chrome hybrid). p99 ≈ 2–3 s in every arm: bursty loss repeatedly
hitting SYNs (1 s, then 2 s, … backoff), common to all arms.

## Threats to validity
* Lima VM; netem RTT +3.5 to +10 ms high (cancels within block for rates).
* RSA chain smaller than real sites'; padding is browser-sized, not browser-shaped; burst length 2 is an
  assumption; loss rates harsher than typical wired paths.
* The client/server split of the penalty rests on Kestrel as a midpoint (a non-deployed algorithm whose server
  flight matches the hybrid's packet count here), not on per-direction attribution.
* One run on one host; replication on bare metal (planned on the Dubsof server) is the next step.
