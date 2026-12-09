"""Per-cell summary of an ack_hold / forced-drop run (DESIGN.md §13.40), read-only.

Usage: python scripts/ackhold_smoke_check.py DB [RUN_ID]

Prints, per (drop_target, kex, arm): trials, successes, the distinct values of the mechanism
columns, the median handshake time and the client's RTO / retransmission counters. Medians only.
Exit status 1 when a mechanism invariant fails:
  * ack_hold + ch_seg2 on a two-segment hello: server_acks_withheld == 1 and drop_done == 1;
  * no classical trial withholds anything (failure criterion (e));
  * no arm other than the ack_hold arms (ack_hold, tail_guard_ack_hold) withholds anything;
  * every forced-drop trial of a two-segment hello has drop_done == 1 (ch_seg2 on classical: 0);
  * every delack_srv / tail_guard_delack_srv trial ran the server in delayed-ACK mode (server_delack == 1);
  * every tail-guard arm (DESIGN.md §13.42) wrote its guard (guard_records_sent >= 1, no guard_error),
    and at 0 % loss without a forced drop the capture saw it ride alone (pre_reply_ccs_frames >= 1);
  * ack_hold, no forced drop, 0 % loss, two-segment hello: server_acks_withheld == 1;
  * the observe-only counter is populated on every arm (server_partial_acks_seen not NULL), and
    any withheld ACK was also seen (seen >= withheld);
  * no tc program ever saw a multi-segment (GSO) skb (tc_gso_skipped == 0).
"""

from __future__ import annotations

import statistics
import sys
from collections import defaultdict

from pqbench.profiles import RecoveryArm
from pqbench.storage import ResultRepository


def main(db: str, run_id: int = 1) -> int:
    with ResultRepository.open_read_only(db) as repo:
        trials = repo.fetch_trials(run_id)
    cells: dict[tuple[str, str, str], list] = defaultdict(list)
    for t in trials:
        cells[(t.drop_target or "none", t.kex_group, t.recovery_arm)].append(t)

    def distinct(rows: list, attr: str) -> str:
        return ",".join(str(v) for v in sorted({getattr(r, attr) for r in rows}, key=str))

    cols = ("drop_done", "server_acks_withheld", "server_partial_acks_passed", "server_partial_acks_seen",
            "tc_ch_record_len", "drop_seq_rel", "tc_gso_skipped",
            "server_delack", "server_delack_inherited", "ch_head_lost", "ch_tail_lost", "sf_tail_lost",
            "client_tcpi_total_rto", "client_tcpi_total_retrans", "guard_records_sent", "pre_reply_ccs_frames")
    print("drop_target kex       arm                      n  ok  hs_p50_ms  " + "  ".join(cols))
    problems: list[str] = []
    for key in sorted(cells):
        rows = cells[key]
        drop, kex, arm = key
        hs = [r.handshake_ns / 1e6 for r in rows if r.handshake_ns]
        p50 = f"{statistics.median(hs):9.1f}" if hs else "      n/a"
        ok = sum(bool(r.success) for r in rows)
        print(f"{drop:11} {kex:9} {arm:24} {len(rows):2} {ok:3}  {p50}  "
              + "  ".join(f"{c}={distinct(rows, c)}" for c in cols))
        two_segments = kex != "classical"
        holds = RecoveryArm(arm).holds_server_acks
        delays = RecoveryArm(arm).delays_server_acks
        guard = RecoveryArm(arm).sends_tail_guard
        for r in rows:
            withheld = r.server_acks_withheld or 0
            if kex == "classical" and withheld:
                problems.append(f"trial {r.trial_id}: classical withheld {withheld}")
            if not holds and withheld:
                problems.append(f"trial {r.trial_id}: arm {arm} withheld {withheld}")
            if holds and drop == "ch_seg2" and two_segments and (withheld != 1 or r.drop_done != 1):
                problems.append(f"trial {r.trial_id}: {arm}/ch_seg2 withheld={withheld} drop_done={r.drop_done}")
            if drop != "none":
                want = 0 if (drop == "ch_seg2" and not two_segments) else 1
                if r.drop_done != want:
                    problems.append(f"trial {r.trial_id}: {drop}/{kex} drop_done={r.drop_done}, want {want}")
            if delays and r.server_delack is not True:
                problems.append(f"trial {r.trial_id}: {arm} with server_delack={r.server_delack}")
            if (holds and drop == "none" and two_segments and not r.loss_pct
                    and withheld != 1):
                problems.append(f"trial {r.trial_id}: {arm} clean {kex} withheld={withheld}, want 1")
            if guard and r.success and (not r.guard_records_sent or r.guard_error):
                problems.append(f"trial {r.trial_id}: {arm} guard_records_sent={r.guard_records_sent} "
                                f"guard_error={r.guard_error}")
            if guard and r.success and drop == "none" and not r.loss_pct and not r.pre_reply_ccs_frames:
                problems.append(f"trial {r.trial_id}: {arm} clean, guard not alone in a frame "
                                f"(pre_reply_ccs_frames={r.pre_reply_ccs_frames})")
            if not guard and r.guard_records_sent:
                problems.append(f"trial {r.trial_id}: {arm} sent a guard ({r.guard_records_sent})")
            if r.server_partial_acks_seen is None:
                problems.append(f"trial {r.trial_id}: arm {arm} has no observe-only partial-ACK count")
            elif r.server_partial_acks_seen < withheld:
                problems.append(f"trial {r.trial_id}: seen={r.server_partial_acks_seen} < withheld={withheld}")
            if r.tc_gso_skipped:
                problems.append(f"trial {r.trial_id}: tc_gso_skipped={r.tc_gso_skipped} (offloads on?)")
            if not r.success:
                problems.append(f"trial {r.trial_id}: failed ({r.error_kind}: {r.error_message})")
    for p in problems:
        print("PROBLEM:", p)
    print(f"{len(trials)} trials, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1))
