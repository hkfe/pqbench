# RESULTS-KEM.md — ML-KEM-768 vs X25519 across the ClientHello segment boundary (Lima VM run)

**Dataset:** `kem.db` (in the VM at `~/pqbench-data/kem.db`; sha256 `0b932261…faabc947`), run 1, **finished**
2026-09-22 18:20:47Z → 20:17:24Z (116.6 min), **10,000 executions, 9,000 measured, 1,000 warm-ups, 0 failures**,
50/50 netem blocks verified, commit `7cc477a` (clean tree), `segmentation_guard=one_segment_per_skb/v1`.
**Config and pre-registration:** `sweep-kem.yaml` (written before any trial ran). **Literature check:**
`docs/RESEARCH-ALIGNMENT-KEM.md`. **Reproduce:** `scripts/analyse_kem.py <db>`, `scripts/explore_kem.py <db>`,
`scripts/figs_kem.py <db> figures/kem` (all read-only via `ResultRepository.open_read_only`); outputs are in
`figures/kem/analysis-output.txt` and `explore-output.txt`.

> **Host caveat — read before quoting.** This run was measured in a **Lima VM (Apple Virtualization.framework)
> on an Apple M4**, kernel 7.0, CONFIG_HZ=1000. It is **not comparable** with `data/*.db` (reference WSL2 box)
> and must never be pooled with them. netem delivered the RTT **+3.0 to +9.0 ms high** (median +5.0 ms;
> measured RTT ≈ 24 ms and ≈ 105 ms for the 20/100 ms targets). Both key exchanges ran interleaved inside every
> netem block, so that offset cancels in every Falcon-vs-Sparrow comparison; absolute latencies below are
> quoted against the measured RTT.

---

## 1. Verdicts on the pre-registered hypotheses

| | Hypothesis (sweep-kem.yaml) | Result | Verdict |
|---|---|---|---|
| H0 | 0 % loss → zero retransmissions, every cell | 0 of 1,800 clean-link trials in 20/20 cells; 0 spurious (D-SACK) at 0 % loss | **Holds** |
| H1 | Falcon ClientHello 1,372 B = 1 segment at MTU 1500/1450, 2 at 1400/1360/1280; Sparrow 220 B always 1 | Exactly so: MSS = MTU − 52 at every MTU; Falcon c2s data packets 3 → 4 at the predicted MTUs (1 of 180 trials at 1360 showed 5) | **Holds** |
| **H2 (primary)** | Difference-in-differences of retransmitting-handshake rate (split − unsplit MTUs, Falcon − Sparrow) > 0, one-sided α 0.05 | **DiD +1.60 pp, bootstrap 95 % CI [−1.02, +4.26], one-sided P = 0.118** (block-level bootstrap: +1.60 pp, [−0.83, +4.21], P = 0.110; unpooled z = 1.14) | **Not confirmed at this sample size.** Right direction; the test was powered for the cliff.db-sized effect (+4.18 pp, power 0.91) but only 0.31 for the +1.6 pp estimated here |
| H3 | Sparrow split − unsplit ≈ 0 (placebo) | +0.35 pp, z = 0.38 | **Holds** |
| H4 | Split-ClientHello losses give a bimodal recovery time: a fast ~1 RTT (RACK) mode beside the SRTT + max(2·RTT, 200 ms) timer mode, for Falcon at split MTUs only | Exactly so (§3) | **Holds, strongly** |

**What the primary result means, in one sentence:** the MTU crossing *does* change how a lost ML-KEM ClientHello
is recovered (H4, unambiguous), but whether it changes *how often* a handshake has to recover is not resolved by
10,000 trials — the point estimate (+1.6 pp) is well under the reference box's +4.2 pp, and the interval
includes both zero and that value. Report it as **NOT RESOLVED**, never as "no effect".

## 2. Retransmitting handshakes (lossy cells, RTT 20 + 100 ms pooled)

| | unsplit MTUs (1500, 1450) | split MTUs (1400, 1360, 1280) | split − unsplit |
|---|---|---|---|
| Sparrow (X25519) | 109/1,440 = **7.57 %** [6.31, 9.05] | 171/2,160 = **7.92 %** [6.85, 9.13] | +0.35 pp |
| Falcon (ML-KEM-768) | 150/1,440 = **10.42 %** [8.94, 12.10] | 267/2,160 = **12.36 %** [11.04, 13.82] | +1.94 pp |
| **Falcon − Sparrow** | **+2.85 pp (z 2.67)** | **+4.44 pp (z 4.85)** | DiD **+1.60 pp** |

(Wilson 95 % intervals.) Per MTU, Falcon / Sparrow: 1500 10.69 / 7.36 %, 1450 10.14 / 7.78 %, **1400 14.03 / 7.64 %**,
1360 11.81 / 7.50 %, 1280 11.25 / 8.61 % — `figures/kem/fig7_mtu_walk.png`.

**The larger, robust finding is the level gap — exploratory, not the pre-registered test.** Across all MTUs, pure
ML-KEM-768 raises the retransmitting-handshake rate **from 7.78 % to 11.58 %, +3.81 pp, z = 5.47**, with the
certificate held fixed. It is present even where the ClientHello fits one segment (+2.85 pp), because ML-KEM's
bytes add packets in *both* directions: median packets through netem per trial rise from 7 to 8 each way at
unsplit MTUs and to 9 at split MTUs, and the probability of any loss rises with them (c2s 13.5 → 16.4 %, s2c
14.0 → 15.4 % at unsplit MTUs). The 1,088 B ciphertext makes Falcon's server flight 3 data segments against
Sparrow's 2 at every MTU (verified constant across MTUs in the pilot — which is why the DiD removes it). Under
independent loss, more segments means more exposure; that is the whole mechanism of the level gap. The sweep's
pre-registration listed this offset as a secondary observation, not a hypothesis, so quote it as exploratory.

Exploratory breakdowns of the DiD (not corrected for multiplicity; do not cherry-pick): by loss 0.5 % −2.31,
1 % +0.65, 2 % +2.04, **5 % +6.02** pp; by RTT 20 ms −0.69, **100 ms +3.89** pp. The effect, if real, lives at
high loss and high RTT — the natural place for a follow-up to pre-register (§6).

## 3. The recovery mechanism (H4) — the clearest result in the run

Trials that retransmitted and whose **only** netem drops were client→server, handshake phase (SYN-phase losses
excluded), extra time over the non-retransmitting median of the same block and key exchange
(`figures/kem/fig8_recovery_modes.png`). Fast = excess < 1.6·RTT + 15 ms; the analysis script's
"RTO-mode" column (150–600 ms) overlaps it at 100 ms RTT, so the counts below are fast / (n − fast):

| RTT (measured) | Sparrow, any MTU | Falcon, 1-segment ClientHello | Falcon, 2-segment ClientHello |
|---|---|---|---|
| 20 ms (≈24) | n 23, **all** in the timer mode, p50 ≈ 232 ms | n 20, **all** timer mode, p50 231.6 ms | n 28: **16 fast (p50 ≈ 35–41 ms)** + 12 timer mode (≈ 255–270 ms) |
| 100 ms (≈105) | n 22, all timer mode, p50 ≈ 334–357 ms | n 12, all timer mode, p50 332.8 ms | n 41: **24 fast (p50 ≈ 140–148 ms)** + 17 timer mode (≈ 420–460 ms) |

Against the values pre-registered from the Linux source (`RESEARCH-ALIGNMENT-KEM.md` §2):

* **Timer mode = SRTT + max(2·RTT, 200 ms).** At measured 24 ms → 224 ms; at 105 ms → 105 + 210 = **315 ms**
  (2·RTT exceeds the 200 ms floor at this RTT). Observed 232 / 333 ms — the formula plus ~8–18 ms of timer and
  wake-up slack, consistent with the VM's delay offset.
* **Fast mode = RACK after one SACK, ≈ 1.25 RTT.** Predicted ~30 / ~131 ms at the measured RTTs; observed
  ~35–41 / ~140–148 ms. It appears **only** for Falcon at split MTUs: when the first of two ClientHello segments
  is lost, the second one's SACK lets Linux recover in about one round trip.
* **Split timer mode is *later* than the unsplit one** (≈ 255–270 vs 232 ms; ≈ 420–460 vs 333 ms): when the
  *tail* segment is lost, the timer is re-armed at the ACK of the first segment — the case pre-registered as
  "up to ~240 / ~400 ms". Observed slightly above at 100 ms.

So the one-sentence mechanism the project has been using — "the ClientHello cannot fast-retransmit" — is
**correct only for its tail segment**, and the measured consequence of the split is a mix: about **58 %** (40 of 69) of
client→server ClientHello losses become *faster* to recover (~1 RTT instead of SRTT + 200 ms) and the rest
become *slower*. The expensive event is precisely **the loss of the ClientHello's last segment** (or of a
one-segment ClientHello), which Linux can only recover on a ≥ 200 ms timer because the client has nothing
else in flight to trigger a faster signal.

### 3.1 An instrument limitation this run exposed

`dup_ack_count` reported **0 of 442** Falcon trials with client→server-only drops seeing a duplicate ACK — while
the timing shows dozens of SACK-driven fast recoveries. Cause (read from `pqbench/capture.py`): a pure ACK is
counted as a duplicate only if its window field equals the previous ACK's, and the previous ACK here is the
**SYN-ACK, whose window is unscaled**, so the server's first SACK after a lost ClientHello segment can never
match. The counter is structurally blind to exactly the single-SACK RACK path. Consequences: (1) do not use
`dup_ack_count` as the fast-vs-timer discriminator; use recovery timing, as §3 does; (2) the reference box's
"**0 of 69** dup-ACK responses to c2s losses" (RESULTS-CLIFF, HANDOFF §5) is weaker evidence than it reads —
the timer-mode claim there still stands on its RTO timing. A fix belongs in `capture.py` with a DESIGN §13 entry.

## 4. Latency (lossy cells; medians and percentiles only)

| RTT | cell | p50 | p90 | p95 | p99 |
|---|---|---|---|---|---|
| 20 | Sparrow unsplit / split | 48.6 / 48.8 | 55.2 / 59.5 | 282.8 / 285.0 | 1,091 / 1,106 |
| 20 | Falcon unsplit / split | 48.7 / 49.1 | 82.3 / 81.8 | 304.9 / 306.7 | 1,111 / 1,118 |
| 100 | Sparrow unsplit / split | 219.5 / 219.3 | 237.0 / 237.8 | 600.8 / 588.0 | 1,261 / 1,272 |
| 100 | Falcon unsplit / split | 219.2 / 219.9 | 241.2 / **367.8** | 660.4 / 686.2 | 1,273 / 1,293 |

(ms; connect + handshake; SYN→SYN-ACK p50 12.5–12.6 ms and 54.9–55.1 ms, identical across arms.)
**Medians are identical across every arm and MTU** — on an unconstrained link ML-KEM's bytes cost nothing at the
median. The cost is in the **tail**: Falcon's p90 at 100 ms RTT rises from ≈ 238 to **368 ms** at split MTUs,
and its p95 is 20–100 ms above Sparrow's everywhere. The p99 (~1.1–1.3 s) is SYN loss (1 s initial RTO) and is
the same for both. This fits Chrome's field report (≈ 4 % at the median, larger in the tail) in direction; the
magnitude is not comparable (different client, link and population).

## 5. Threats to validity

1. **VM host** — delay offset +3 to +9 ms (per-block, stored); cancels within block for rates; absolute timer
   values carry ~+10–20 ms of slack. Not comparable with `data/*.db`.
2. **Minimal ClientHello** — rustls sends 1,372 B; browsers send ~1.7 kB and are split at MTU 1500 already. The
   MTU cliff applies to lean clients on reduced-MTU paths (RESEARCH-ALIGNMENT-KEM §4).
3. **Independent random loss** — real loss is bursty; tail-segment loss probabilities may differ in practice.
4. **Pure ML-KEM-768, not the deployed hybrid** — deliberate (isolates the KEM); hybrid's ClientHello is 32 B
   larger and crosses at MTU 1456.
5. **Pooling** — the headline rates pool RTT and loss; the within-block design protects the contrasts, and the
   block-level bootstrap (block as the unit) agrees with the trial bootstrap.
6. **dup_ack_count blind spot** (§3.1).

## 6. What to do next

* **To resolve H2:** the effect estimated here needs **≈ 47,000 trials** for 80 % power across the full grid —
  or, better, a **pre-registered follow-up confined to where the exploratory DiD lives** (loss 2 % and 5 %,
  RTT 100 ms), which buys far more power per trial. Write that pre-registration *before* looking further at
  per-cell numbers here.
* **For the author's optimisation:** the data localise the cost precisely — a lost **final ClientHello
  segment** (or a one-segment ClientHello) waits SRTT + max(2·RTT, 200 ms), while a lost *first* segment is
  recovered in ~1 RTT. What to do with that is the author's design question
  (`docs/ADDING-AN-OPTIMISATION.md`, `docs/STRIPE-YOUNG-SCIENTIST.md` §7.1); prior art to avoid is listed in
  `RESEARCH-ALIGNMENT-KEM.md` §5.
* **Fix `dup_ack_count`** (§3.1) before any future run relies on it.
