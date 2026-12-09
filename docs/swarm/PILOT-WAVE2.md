# Wave-2 mechanism pilot (`sweep-pilot-wave2.yaml`)

**What this is:** a short mechanism pilot (30.7 min of VM time). Every arm merged on `main` at 3168cce ran through the deterministic forced-drop cells. The goal was to see on the wire which wave-2 mechanisms actually move the recovery, before the full pre-registered sweeps (`sweep-ackhold.yaml`, `sweep-tlpfloor.yaml`) get a slot.
**What this is not:** a test of any pre-registered hypothesis. It has 24 measured trials per cell, no random loss and no statistics beyond medians. Do not cite it as a result of Spec 1 or Spec 2. The numbers come from a Lima/vz VM on an Apple M4 and are not comparable with `data/*.db`.

- Run: `~/pqbench-data/pilot-wave2.db` in the VM, run_id 1, seed 1620718901, git 3168cce. Copy: `data/pilot-wave2.db.gz` (sha256 of the uncompressed file `88dacbb61245c22cb3ee0e65b9b736912de384315b42bf2b181ca7d9543150d9`).
- Grid: RTT {20, 100} ms × drop {none, ch_seg1, ch_seg2, srv_tail} × {classical, hybrid} × arms {base, ack_hold, delack_srv, tlp_floor_c, tlp_floor_cs, rto_low}. 0 % random loss, MTU 1500, RSA-2048 depth 2, Chrome key-share layout + 307 B padding (hybrid hello: 1,749 B in 2 segments; classical: 527 B in 1 segment). 26 reps per cell, of which 2 are warm-up: 2,496 trials, 2,304 measured.
- tail_guard and ccs (PR #3) are **not merged**, so they are not in this pilot.
- Health: 0 failed trials, 0 `recovery_error`, `tc_gso_skipped` = 0. No withheld ACK outside ack_hold+hybrid. Every forced drop fired (`drop_done` = 24/24 per cell), except classical ch_seg2, where there is no second segment (0, as intended). RTT verification passed in every block (15 ms tolerance; measured medians 23.5-27.6 ms at 20 ms, 105-106 ms at 100 ms). The lima-guestagent was stopped for the whole run, and the `SyncTime` journal count was 37 before and 37 after, so the wall clock was not stepped.

"Excess" means `handshake_ns` minus the median of the same RTT, kex and arm in the `none` cell.

## Headline (median excess, ms; 24 trials per cell)

| cell | base | ack_hold | delack_srv | tlp_floor_c | tlp_floor_cs | rto_low |
|---|---|---|---|---|---|---|
| hybrid ch_seg2 (CH tail lost), RTT 20 | 268.6 | **66.3** | **62.6** | 101.4 | 104.3 | 104.6 |
| hybrid ch_seg2, RTT 100 | 436.3 | **223.0** | 482.9 | 338.5 | 339.8 | 338.1 |
| hybrid ch_seg1 (CH head lost), RTT 20 | 33.3 | 32.7 | 32.9 | 34.1 | 33.1 | 34.0 |
| hybrid ch_seg1, RTT 100 | 140.3 | 143.0 | 139.3 | 139.4 | 142.3 | 142.0 |
| classical ch_seg1 (only CH segment lost), RTT 20 | 230.0 | 231.9 | 234.2 | **59.1** | **59.2** | 58.3 |
| classical ch_seg1, RTT 100 | 328.5 | 328.2 | 332.4 | **232.8** | **229.5** | 229.6 |
| hybrid srv_tail (server flight tail lost), RTT 20 | 259.0 | 257.0 | 257.9 | 257.8 | **84.7** | 83.4 |
| hybrid srv_tail, RTT 100 | 432.0 | 433.6 | 432.2 | 440.8 | **337.2** | 337.4 |
| classical srv_tail, RTT 20 / 100 | 256.1 / 435.1 | 257.6 / 442.4 | 255.1 / 436.6 | 256.7 / 429.4 | **87.5 / 336.4** | 84.7 / 334.7 |

Safety in the no-drop cells: every arm's median handshake is within 1.1 ms of base at the same RTT and kex, and the median client retransmission count is 0. Across all 2,304 trials no client RTO fired (`client_tcpi_total_rto` = 0) and there were no client or server D-SACKs. Each forced-drop trial had a median of 1 client retransmission.

Hybrid ch_seg2 handshake range (ms, min-max): at RTT 20, base 283-303, ack_hold 83-103, delack_srv 70-101 (unimodal, all 24 below 150 ms + RTT), tlp_floor_c 104-141. At RTT 100, base 524-563, ack_hold 321-341, delack_srv 572-611, tlp_floor_c 434-460.

## Judgement

- **ack_hold works on the wire as designed.** On the hybrid ClientHello tail drop the excess falls 269 → 66 ms at 20 ms and 436 → 223 ms at 100 ms. The repair is now a TLP (24/24) instead of the base's slow repair. These numbers reproduce the oracle (54/224 ms tail-retransmit delay). `server_acks_withheld` was 1 on every hybrid trial, including the clean cell, with no median shift, no retransmissions and no D-SACKs there. It was 0 on every classical trial. Head loss (ch_seg1) is unchanged (32.7 vs 33.3 ms; 143.0 vs 140.3 ms). It does nothing for server-flight loss, as expected.
- **Novelty against stock delayed ACK holds only at long RTT.** At RTT 20 `delack_srv` matched ack_hold (62.6 vs 66.3 ms median, unimodal 70-101 ms). The predicted bimodality did not appear: the server's first partial ACK came at about 45 ms and the client PTO won the race on every trial. At RTT 100 `delack_srv` was *worse* than base (483 vs 436 ms), because the late partial ACK re-arms the probe with the 200 ms allowance. ack_hold beat it by 260 ms. So the pre-registered novelty criterion (at 100 ms) passes, but H3's 20 ms prediction (ack_hold < delack_srv) looks likely to fail. The write-up should say that a stock delayed ACK already captures the gain at short RTT and hurts at long RTT.
- **tlp_floor_c works, and the decoupling holds.** The client `tcpi_rto` at restore equals base (225 vs 226 ms at 20; 322 vs 321 ms at 100). The read-back is 8000 µs on all 384 trials, the trigger was `first_server_bytes` on all of them, and `server_tcpi_unacked_at_restore` was 0 on all tlp_floor_cs trials. This pilot is also the first time the TLP half of Spec 2 has been seen on the wire, closing pre-flight item (i):
  - **Classical single-segment hello lost:** 230 → 59 ms at 20 and 329 → 233 ms at 100, recovered by TLP.
  - **Hybrid tail lost:** 269 → 101 ms at 20 and 436 → 339 ms at 100. At 100 ms the pcap classifier labels this repair `rto`, but it is the floor-shortened probe: the time is identical to rto_low's.
  - **Same gain as rto_low:** tlp_floor_c matched rto_low within about 3 ms in every ClientHello cell, so on these cells the whole rto_low gain comes through the TLP channel, while the client RTO stays at its base value.
- **ack_hold vs tlp_floor_c on the PQ tail:** ack_hold is better (66 vs 101 ms, 223 vs 339 ms). tlp_floor_c is the only one of the two that also repairs a lost single-segment hello. The two mechanisms are complementary, not substitutes.
- **tlp_floor_cs is the only new arm that repairs server-flight tail loss:** 259 → 85 ms at 20 and 432 → 337 ms at 100, equal to rto_low. tlp_floor_c (client only) has no effect there, as it should not.
- **No arm touches head-of-ClientHello loss** on hybrid: RACK already repairs it in about 1.6 RTT.

## Caveats

- 24 measured trials per cell, deterministic drops, 0 % random loss. The forced-drop cells barely overlap, but nothing here says how often these events happen under random loss or what happens on a double loss.
- The `ch_recovery_mode` labels are heuristic. `rto` on rto_low and tlp_floor at 100 ms is a label, not a counter: `client_tcpi_total_rto` was 0 on every trial.
- The tc programs are attached on every arm, so base here is base-with-clsact. Compare arms within this run only.

## Exact commands

```bash
# VM measurement checkout (origin is the Mac repo; its origin/main ref was fetched first)
cd ~/pqbench && git fetch -q origin +refs/remotes/origin/main:refs/remotes/gh/main && git merge -q --ff-only gh/main
export PATH=$HOME/.cargo/bin:$PATH; (cd pqbench-core && cargo build --release); make bpf; .venv/bin/pip install -q -e .
sudo journalctl | grep -c SyncTime          # 37
sudo systemctl stop lima-guestagent
.venv/bin/pqbench sweep --config sweep-pilot-wave2.yaml --dry-run   # 2496 trials, ~23 min estimate
# The CLI's sudo re-exec needs a TTY, so it was run as the command it printed (passwordless sudo):
sudo -n env PYTHONUNBUFFERED=1 ~/pqbench/.venv/bin/python3 -m pqbench sweep \
  --config ~/pqbench/sweep-pilot-wave2.yaml --db ~/pqbench-data/pilot-wave2.db \
  --pcap-dir ~/pqbench-data/pcaps-pilot-wave2 --cert-root ~/pqbench/fixtures/certs \
  --core ~/pqbench/pqbench-core/target/release/pqbench-core --seed 1620718901 \
  --invoker-uid 501 --invoker-gid 1000 --repo-root ~/pqbench \
  --git-commit 3168cceda5453b35d7e304f536b9fcea012436d4 --invoked-via-sudo
# -> run 1 finished in 30.7 min: executed 2496, skipped 0, failed 0
sudo journalctl | grep -c SyncTime          # 37 (no clock steps)
.venv/bin/python -I scripts/analyse_pilot_wave2.py ~/pqbench-data/pilot-wave2.db 1   # read-only
```

## Appendix: full per-cell output of `scripts/analyse_pilot_wave2.py`

#### hybrid

| RTT | drop | arm | n | ok | hs p50 | excess p50 | excess p90 | recovery mode | drop_done | withheld | partial ACKs seen | 1st partial ACK p50 (us) | client retrans p50 | client RTO>0 | DSACK>0 (c/s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | none | base | 24 | 24 | 24.8 | 0.0 | 0.5 | - (24) | 0 | 0 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | none | ack_hold | 24 | 24 | 24.9 | 0.0 | 0.3 | - (24) | 0 | 24 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | none | delack_srv | 24 | 24 | 24.9 | -0.0 | 0.3 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | none | tlp_floor_c | 24 | 24 | 24.6 | -0.0 | 0.6 | - (24) | 0 | 0 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | none | tlp_floor_cs | 24 | 24 | 25.0 | 0.0 | 0.3 | - (24) | 0 | 0 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | none | rto_low | 24 | 24 | 25.0 | 0.0 | 0.2 | - (24) | 0 | 0 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | ch_seg1 | base | 24 | 24 | 58.1 | 33.3 | 36.8 | fast (23) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | ack_hold | 24 | 24 | 57.6 | 32.7 | 36.0 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | delack_srv | 24 | 24 | 57.8 | 32.9 | 36.5 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | tlp_floor_c | 24 | 24 | 58.7 | 34.1 | 36.4 | fast (23) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | tlp_floor_cs | 24 | 24 | 58.0 | 33.1 | 35.9 | fast (23) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | rto_low | 24 | 24 | 59.0 | 34.0 | 35.5 | fast (22) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg2 | base | 24 | 24 | 293.4 | 268.6 | 275.9 | rto (24) | 24 | 0 | 24 | 3 | 1 | 0 | 0/0 |
| 20 | ch_seg2 | ack_hold | 24 | 24 | 91.3 | 66.3 | 76.4 | tlp (24) | 24 | 24 | 24 | 4 | 1 | 0 | 0/0 |
| 20 | ch_seg2 | delack_srv | 24 | 24 | 87.5 | 62.6 | 68.1 | tlp (16) | 24 | 0 | 24 | 44847 | 1 | 0 | 0/0 |
| 20 | ch_seg2 | tlp_floor_c | 24 | 24 | 126.0 | 101.4 | 110.4 | tlp (24) | 24 | 0 | 24 | 4 | 1 | 0 | 0/0 |
| 20 | ch_seg2 | tlp_floor_cs | 24 | 24 | 129.3 | 104.3 | 111.9 | tlp (24) | 24 | 0 | 24 | 3 | 1 | 0 | 0/0 |
| 20 | ch_seg2 | rto_low | 24 | 24 | 129.7 | 104.6 | 114.4 | rto (24) | 24 | 0 | 24 | 3 | 1 | 0 | 0/0 |
| 20 | srv_tail | base | 24 | 24 | 283.8 | 259.0 | 271.9 | - (24) | 24 | 0 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | srv_tail | ack_hold | 24 | 24 | 282.0 | 257.0 | 269.8 | - (24) | 24 | 24 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | srv_tail | delack_srv | 24 | 24 | 282.8 | 257.9 | 271.5 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | srv_tail | tlp_floor_c | 24 | 24 | 282.4 | 257.8 | 272.9 | - (24) | 24 | 0 | 24 | 4 | 0 | 0 | 0/0 |
| 20 | srv_tail | tlp_floor_cs | 24 | 24 | 109.6 | 84.7 | 106.2 | - (24) | 24 | 0 | 24 | 3 | 0 | 0 | 0/0 |
| 20 | srv_tail | rto_low | 24 | 24 | 108.5 | 83.4 | 106.9 | - (24) | 24 | 0 | 24 | 3 | 0 | 0 | 0/0 |
| 100 | none | base | 24 | 24 | 107.8 | 0.0 | 3.4 | - (24) | 0 | 0 | 24 | 14 | 0 | 0 | 0/0 |
| 100 | none | ack_hold | 24 | 24 | 107.9 | 0.0 | 2.9 | - (24) | 0 | 24 | 24 | 14 | 0 | 0 | 0/0 |
| 100 | none | delack_srv | 24 | 24 | 107.9 | 0.0 | 2.9 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | none | tlp_floor_c | 24 | 24 | 108.4 | 0.0 | 2.5 | - (24) | 0 | 0 | 24 | 13 | 0 | 0 | 0/0 |
| 100 | none | tlp_floor_cs | 24 | 24 | 107.6 | -0.0 | 3.3 | - (24) | 0 | 0 | 24 | 13 | 0 | 0 | 0/0 |
| 100 | none | rto_low | 24 | 24 | 106.9 | 0.0 | 3.5 | - (24) | 0 | 0 | 24 | 15 | 0 | 0 | 0/0 |
| 100 | ch_seg1 | base | 24 | 24 | 248.1 | 140.3 | 146.3 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | ack_hold | 24 | 24 | 250.9 | 143.0 | 147.4 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | delack_srv | 24 | 24 | 247.2 | 139.3 | 145.1 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | tlp_floor_c | 24 | 24 | 247.8 | 139.4 | 145.3 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | tlp_floor_cs | 24 | 24 | 249.9 | 142.3 | 145.8 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | rto_low | 24 | 24 | 248.9 | 142.0 | 146.8 | fast (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg2 | base | 24 | 24 | 544.1 | 436.3 | 446.1 | rto (24) | 24 | 0 | 24 | 8 | 1 | 0 | 0/0 |
| 100 | ch_seg2 | ack_hold | 24 | 24 | 330.9 | 223.0 | 231.5 | tlp (24) | 24 | 24 | 24 | 8 | 1 | 0 | 0/0 |
| 100 | ch_seg2 | delack_srv | 24 | 24 | 590.8 | 482.9 | 497.9 | rto (24) | 24 | 0 | 24 | 43999 | 1 | 0 | 0/0 |
| 100 | ch_seg2 | tlp_floor_c | 24 | 24 | 446.9 | 338.5 | 347.5 | rto (24) | 24 | 0 | 24 | 8 | 1 | 0 | 0/0 |
| 100 | ch_seg2 | tlp_floor_cs | 24 | 24 | 447.3 | 339.8 | 346.9 | rto (24) | 24 | 0 | 24 | 8 | 1 | 0 | 0/0 |
| 100 | ch_seg2 | rto_low | 24 | 24 | 445.0 | 338.1 | 349.0 | rto (24) | 24 | 0 | 24 | 8 | 1 | 0 | 0/0 |
| 100 | srv_tail | base | 24 | 24 | 539.8 | 432.0 | 442.5 | - (24) | 24 | 0 | 24 | 11 | 0 | 0 | 0/0 |
| 100 | srv_tail | ack_hold | 24 | 24 | 541.5 | 433.6 | 446.6 | - (24) | 24 | 24 | 24 | 12 | 0 | 0 | 0/0 |
| 100 | srv_tail | delack_srv | 24 | 24 | 540.1 | 432.2 | 445.5 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | srv_tail | tlp_floor_c | 24 | 24 | 549.2 | 440.8 | 447.8 | - (24) | 24 | 0 | 24 | 11 | 0 | 0 | 0/0 |
| 100 | srv_tail | tlp_floor_cs | 24 | 24 | 444.8 | 337.2 | 341.2 | - (24) | 24 | 0 | 24 | 11 | 0 | 0 | 0/0 |
| 100 | srv_tail | rto_low | 24 | 24 | 444.4 | 337.4 | 347.0 | - (24) | 24 | 0 | 24 | 12 | 0 | 0 | 0/0 |

#### classical

| RTT | drop | arm | n | ok | hs p50 | excess p50 | excess p90 | recovery mode | drop_done | withheld | partial ACKs seen | 1st partial ACK p50 (us) | client retrans p50 | client RTO>0 | DSACK>0 (c/s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | none | base | 24 | 24 | 25.0 | 0.0 | 0.3 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | none | ack_hold | 24 | 24 | 25.0 | 0.0 | 0.2 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | none | delack_srv | 24 | 24 | 24.8 | -0.0 | 0.2 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | none | tlp_floor_c | 24 | 24 | 24.9 | 0.0 | 0.3 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | none | tlp_floor_cs | 24 | 24 | 24.4 | 0.0 | 0.8 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | none | rto_low | 24 | 24 | 25.0 | -0.0 | 0.2 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | ch_seg1 | base | 24 | 24 | 255.0 | 230.0 | 234.9 | rto (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | ack_hold | 24 | 24 | 256.9 | 231.9 | 237.9 | rto (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | delack_srv | 24 | 24 | 259.0 | 234.2 | 239.0 | rto (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | tlp_floor_c | 24 | 24 | 83.9 | 59.1 | 63.3 | tlp (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | tlp_floor_cs | 24 | 24 | 83.6 | 59.2 | 63.6 | tlp (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg1 | rto_low | 24 | 24 | 83.3 | 58.3 | 62.9 | rto (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 20 | ch_seg2 | base | 24 | 24 | 29.7 | 4.7 | 5.1 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | ch_seg2 | ack_hold | 24 | 24 | 29.4 | 4.5 | 5.2 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | ch_seg2 | delack_srv | 24 | 24 | 28.0 | 3.2 | 4.0 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | ch_seg2 | tlp_floor_c | 24 | 24 | 29.7 | 4.8 | 5.1 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | ch_seg2 | tlp_floor_cs | 24 | 24 | 28.3 | 3.9 | 5.6 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | ch_seg2 | rto_low | 24 | 24 | 29.6 | 4.6 | 5.0 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | srv_tail | base | 24 | 24 | 281.1 | 256.1 | 265.7 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | srv_tail | ack_hold | 24 | 24 | 282.5 | 257.6 | 272.4 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | srv_tail | delack_srv | 24 | 24 | 280.0 | 255.1 | 269.8 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | srv_tail | tlp_floor_c | 24 | 24 | 281.6 | 256.7 | 268.5 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | srv_tail | tlp_floor_cs | 24 | 24 | 111.9 | 87.5 | 106.1 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 20 | srv_tail | rto_low | 24 | 24 | 109.7 | 84.7 | 105.3 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | none | base | 24 | 24 | 107.1 | 0.0 | 3.4 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | none | ack_hold | 24 | 24 | 107.9 | -0.0 | 2.8 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | none | delack_srv | 24 | 24 | 108.2 | -0.0 | 2.2 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | none | tlp_floor_c | 24 | 24 | 107.2 | -0.0 | 3.7 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | none | tlp_floor_cs | 24 | 24 | 107.5 | 0.0 | 4.7 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | none | rto_low | 24 | 24 | 107.9 | 0.0 | 3.0 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | ch_seg1 | base | 24 | 24 | 435.6 | 328.5 | 337.5 | rto (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | ack_hold | 24 | 24 | 436.1 | 328.2 | 340.1 | rto (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | delack_srv | 24 | 24 | 440.6 | 332.4 | 342.4 | rto (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | tlp_floor_c | 24 | 24 | 340.0 | 232.8 | 238.4 | tlp (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | tlp_floor_cs | 24 | 24 | 337.0 | 229.5 | 238.1 | tlp (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg1 | rto_low | 24 | 24 | 337.5 | 229.6 | 238.2 | tlp (24) | 24 | 0 | 0 | - | 1 | 0 | 0/0 |
| 100 | ch_seg2 | base | 24 | 24 | 110.0 | 2.8 | 3.5 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | ch_seg2 | ack_hold | 24 | 24 | 109.7 | 1.8 | 3.0 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | ch_seg2 | delack_srv | 24 | 24 | 106.9 | -1.2 | 1.7 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | ch_seg2 | tlp_floor_c | 24 | 24 | 108.2 | 1.0 | 3.4 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | ch_seg2 | tlp_floor_cs | 24 | 24 | 108.9 | 1.4 | 3.0 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | ch_seg2 | rto_low | 24 | 24 | 107.8 | -0.1 | 2.6 | - (24) | 0 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | srv_tail | base | 24 | 24 | 542.3 | 435.1 | 445.6 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | srv_tail | ack_hold | 24 | 24 | 550.3 | 442.4 | 449.3 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | srv_tail | delack_srv | 24 | 24 | 544.8 | 436.6 | 445.6 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | srv_tail | tlp_floor_c | 24 | 24 | 536.5 | 429.4 | 440.4 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | srv_tail | tlp_floor_cs | 24 | 24 | 443.9 | 336.4 | 342.4 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |
| 100 | srv_tail | rto_low | 24 | 24 | 442.6 | 334.7 | 341.6 | - (24) | 24 | 0 | 0 | - | 0 | 0 | 0/0 |

#### tlp_floor / rto_low read-back (all kex and drops pooled per RTT x arm)

| RTT | arm | n | client floor before restore (us) | restore trigger | server floor before restore (us) | client tcpi_rto at set p50 (us) | at restore p50 (us) | end p50 (us) | server unacked at restore |
|---|---|---|---|---|---|---|---|---|---|
| 20 | base | 192 | None:192 | None:192 | None:192 | - | - | 226000 | None:192 |
| 20 | tlp_floor_c | 192 | 8000:192 | first_server_bytes:192 | None:192 | 225000 | 225000 | 224000 | None:192 |
| 20 | tlp_floor_cs | 192 | 8000:192 | first_server_bytes:192 | 8000:192 | 225000 | 225000 | 225000 | 0:192 |
| 20 | rto_low | 192 | None:192 | None:192 | None:192 | - | - | 75000 | None:192 |
| 100 | base | 192 | None:192 | None:192 | None:192 | - | - | 321000 | None:192 |
| 100 | tlp_floor_c | 192 | 8000:192 | first_server_bytes:192 | None:192 | 322000 | 322000 | 320000 | None:192 |
| 100 | tlp_floor_cs | 192 | 8000:192 | first_server_bytes:192 | 8000:192 | 321000 | 321000 | 318000 | 0:192 |
| 100 | rto_low | 192 | None:192 | None:192 | None:192 | - | - | 318000 | None:192 |

#### Invariants and failures

- tc_gso_skipped total: 0
- withheld ACKs outside ack_hold/hybrid: 0 []
- recovery_error: none
