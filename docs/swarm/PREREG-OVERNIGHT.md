# Pre-registration: overnight combined-interventions sweep

This is a readable copy of the header of `sweep-overnight-M.yaml`, `sweep-overnight-clean.yaml` and `sweep-overnight-N.yaml` (identical text). It was frozen before any trial of these files ran.

```text
PRE-REGISTRATION: OVERNIGHT COMBINED-INTERVENTIONS SWEEP (written 2026-12-09, before any trial of these files ran)
Readable copy: docs/swarm/PREREG-OVERNIGHT.md (identical content). Design source: docs/swarm/WAVE3-RESEARCH.md §3, §6,
adapted with the wave-2 pilot (docs/swarm/PILOT-WAVE2.md).

FILES AND LAUNCH ORDER (one run, one new database each, run back to back on the Lima VM, timer keeper on):
  1. sweep-overnight-M.yaml      mechanism: forced drops at 0 % loss, 14 arms x {classical, hybrid}
  2. sweep-overnight-clean.yaml  safety: 0 % loss, hybrid, the 7 headline arms, 400 measured per arm
  3. sweep-overnight-N.yaml      natural loss: GE burst-2 at 2 % and 5 %, hybrid, the 7 headline arms, 8 waves
  Hard stop 07:30 UTC. Stopping rule (fixed now, time-based, not data-based): N is stopped at 07:30 UTC
  whatever its state; the confirmatory analysis of N uses COMPLETE waves only (k = waves finished),
  trials of a partial wave are reported but excluded. M and clean are not truncated (if they are, the
  same complete-wave rule applies; both have 2 waves).

ARM CODES: B base | A ack_hold | F tlp_floor_cs | Fc tlp_floor_c | AF ack_hold_tlp_floor_cs (NEW, DESIGN §13.44:
  server withholds its partial ClientHello ACK AND both peers' late 8 ms floor) | R rto_low (prior-art comparator)
  | D delack_srv | G tail_guard | GA tail_guard_ack_hold | GF tail_guard_tlp_floor_cs | GAF tail_guard_ack_hold_tlp_floor_cs
  | GR, GFc, GD the remaining guard combinations.
Common config: RSA-2048 depth 2, Chrome key-share layout (+X25519 share), +307 B padding (hybrid 1,749 B / 2 segments,
  classical 527 B / 1 segment), MTU 1500, RTT 20 and 100 ms, rto_min_us 8000, guard variant guard_ccs, pcap on.

METRICS (all from trials; medians and percentiles, never bare means of a latency distribution, except the
  pre-registered population mean P4, which is a mean of excess by design and is bootstrapped):
  excess      handshake_ns minus the median handshake of the same RTT x kex x arm in the 0 % no-drop cell
              (M: its own `none` cell; N: the clean run's cell of the same RTT x arm).
  tail-only   N, conditional: ch_tail_lost = 1 AND ch_lost_count = 1 AND sf_lost_count = 0 AND syn_phase_loss = 0
              (the ClientHello tail is the only first-flight loss; pre-treatment, both CH segments leave under IW10
              before any ACK). Also reported: single-segment-hello analogue is absent (hybrid only in N);
              server-tail-only: sf_tail_lost = 1 AND sf_lost_count = 1 AND ch_lost_count = 0.
  timer band  share of trials with 2*RTT + 150 ms < excess < 900 ms (co-reported with +-50 ms threshold sensitivity).
  recovery    ch_recovery_mode / sf_recovery_mode distribution (heuristic labels, never counters).

PRIMARY HYPOTHESES: fixed-sequence gatekeeping, one-sided alpha = 0.05 each, stop at the first failure.
  Tests: median differences by Hodges-Lehmann / bootstrap (10k) one-sided CI; intersection-union (IUT) where
  a claim spans cells (every component must pass at alpha).
  P1 mechanism (M). Forced hybrid ch_seg2: AF < B on median excess, at RTT 20 AND 100 (IUT).
     Prediction from the pilot: AF ~ A ~ 66 / 223 ms vs B 269 / 436.
  P2 complementarity (M). AF beats each component on the loss class the component cannot repair (IUT, 6 tests):
     AF < A on classical ch_seg1 (single-segment hello lost) at 20 and 100;
     AF < A on hybrid srv_tail (server-flight tail lost) at 20 and 100;
     AF < F on hybrid ch_seg2 (PQ ClientHello tail lost) at 20 and 100.
     Prediction: 59/233 vs 230/329; 85/337 vs 259/432; 66/223 vs 104/339.
  P3 per-event, natural loss (N). Tail-only conditional: AF < B on median excess, at RTT 20 AND 100 (IUT),
     GE 2 % and 5 % pooled within RTT.
  P4 population, natural loss (N). Mean excess over ALL measured trials of the 2 % and 5 % cells (unconditional,
     so no post-treatment selection): AF < B, stratified bootstrap over RTT x loss x wave, 10k resamples.

SECONDARY HYPOTHESES: one family, Holm at alpha = 0.05 (one-sided tests; TOST equivalence at the stated margins).
  S1 A < B, forced hybrid ch_seg2, RTT 20 and 100 (IUT; pilot replication).
  S2 A < F, forced hybrid ch_seg2 at RTT 100 (pilot 223 vs 339: ack_hold beats the floor on the PQ tail).
  S3 AF == A on forced hybrid ch_seg2 (TOST +-15 ms at 20, +-25 ms at 100): the floor adds nothing while the
     hold keeps packets_out >= 2 (WAVE3 §3.1 fact 2).
  S4 AF == F on forced classical ch_seg1 and hybrid srv_tail (TOST +-15 / +-25 ms): the hold costs nothing there.
  S5 AF < A, N, P4's statistic (population value of adding the floor to the hold).
  S6 AF < F, N, P4's statistic (population value of adding the hold to the floor).
  S7 AF non-inferior to R, N, P4's statistic, margin +5 ms (AF is at most 5 ms worse than the prior-art floor
     that also lowers the RTO itself).
  S8 A < D, forced hybrid ch_seg2 at RTT 100 (novelty against a stock delayed ACK; pilot 223 vs 483).
  S9 GA < G, N tail-only conditional, RTT 20 and 100 pooled (stratified): the hold rescues a co-lost guard.

EXPLORATORY (no test, descriptive): the full guard factorial in M (G, GA, GF, GAF, GR, GFc, GD vs their partners);
  GAF vs AF in N; timer-band share per arm and cell; p90/p95/p99; ch_seg1 (head loss: predicted no arm moves it);
  classical ch_seg2 (no tail: drop_done = 0, a no-op safety cell); double-loss / co-loss cases found in N
  (reported as the two predicted clusters, WAVE3 §3.1, never pooled into one median); per-wave drift; the
  model-based decomposition Delta = pi_tail x Delta_tail.

SAFETY / NON-INFERIORITY (clean file unless stated; Clopper-Pearson 95 % bounds):
  Q1 spurious retransmission: trials with client or server tcpi_total_retrans > 0 or dsack_dups > 0 at 0 % loss:
     0 / 400 per arm gives an upper bound of 0.75 %; FAIL if the upper bound exceeds 1 % for any arm.
  Q2 clean median shift vs B, per arm and RTT: TOST +-1 ms.
  Q3 server_acks_withheld = 0 on every classical trial (M) and on every non-ack_hold arm (all files);
     withheld = 1 on every hybrid trial of A, AF, GA, GAF.
  Q4 floor arms: client and server floors read back 8000 us and restored to the default on every F/Fc/AF trial;
     server_tcpi_unacked_at_restore = 0.
  Q5 forced drops fire: drop_done = 1 on every forced cell except classical ch_seg2 (0 by construction).
  Q6 harness health: failed trials < 0.5 % per file, recovery_error none, tc_gso_skipped = 0, guard_records_sent = 1
     on every guard arm, RTT verification passed in every block, no wall-clock step over the window.

FAILURE CRITERIA (pre-registered; report whichever applies, verbatim):
  F1 The combination claim fails if P2 fails: "ack_hold and tlp_floor_cs are not complementary on <cell>".
  F2 AF fails as a contribution if P1 fails, or AF's forced hybrid ch_seg2 median excess at RTT 20 exceeds
     0.5 x B's, or any safety criterion Q1-Q4 fails for AF.
  F3 The population claim fails if P4 fails: report the per-event effect (P3) only, and say the population
     effect is not distinguishable from zero at these loss rates.
  F4 Interference: if S3's TOST fails with AF > A, the floor interferes with the hold; report it.
  F5 If S7 fails, the prior-art rto_low is better on the population metric; say so in the write-up.
  F6 A run whose Q5/Q6 checks fail is a harness failure, not a result: no hypothesis is evaluated on it.

Host caveats: Lima/vz VM on an Apple M4, lima-guestagent stopped, 1 ms timer keeper on (DESIGN §13.41);
  not comparable with data/*.db. tc programs are attached on every arm (base is base-with-clsact).
```

## Size and duration

| File | Arms | Cells | Reps (warm-up) | Trials | Model estimate | Empirical estimate |
|---|---|---|---|---|---|---|
| `sweep-overnight-M.yaml` | 14 | 2 kex x 4 drops x 2 RTT | 22 (2), 2 waves | 4,928 | 0.77 h | 1.01 h (0.74 s/trial, pilot) |
| `sweep-overnight-clean.yaml` | 7 | hybrid x 2 RTT, 0 % | 210 (10), 2 waves | 2,940 | 0.45 h | 0.55 h (0.67 s/trial) |
| `sweep-overnight-N.yaml` | 7 | hybrid x GE {2,5} % x 2 RTT | 800 (10), 8 waves | 22,400 | 4.56 h | 4.98 h (0.80 s/trial) |
| **Total** | | | | **30,268** | **5.8 h** | **6.5 h** |

N is the only file expected to be truncated; each of its waves (2,800 trials, about 37 min) is a complete,
balanced pass, and the confirmatory analysis uses complete waves only.

## Launch (on the VM, in order; passwordless sudo; guest agent stopped)

```bash
cd ~/pqbench && git fetch && git checkout <merged main> && (cd pqbench-core && cargo build --release) && make bpf && .venv/bin/pip install -q -e .
sudo systemctl stop lima-guestagent; sudo journalctl | grep -c SyncTime    # record before and after
for f in M clean N; do
  sudo -n env PYTHONUNBUFFERED=1 ~/pqbench/.venv/bin/python -m pqbench sweep \
    --config ~/pqbench/sweep-overnight-$f.yaml --db ~/pqbench-data/overnight-$f.db \
    --pcap-dir ~/pqbench-data/pcaps-overnight-$f --cert-root ~/pqbench/fixtures/certs \
    --core ~/pqbench/pqbench-core/target/release/pqbench-core --timer-keeper on \
    --invoker-uid "$(id -u)" --invoker-gid "$(id -g)" --repo-root ~/pqbench \
    --git-commit "$(git -C ~/pqbench rev-parse HEAD)" --invoked-via-sudo
done
# At 07:30 UTC stop N (Ctrl-C / SIGINT) whatever its state; analyse complete waves only.
```
