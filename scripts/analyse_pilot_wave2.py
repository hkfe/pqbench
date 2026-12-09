"""Wave-2 mechanism pilot (sweep-pilot-wave2.yaml): per RTT x drop cell x kex x arm summary, read-only.

Usage: python scripts/analyse_pilot_wave2.py DB [RUN_ID]

Prints Markdown tables (medians only, warm-up trials excluded):
  * excess = handshake_ns minus the median handshake_ns of the same RTT, kex and arm in the
    no-drop cell ("none");
  * recovery mode = the most common ch_recovery_mode (ClientHello drops) or sf_recovery_mode
    (srv_tail) with its count;
  * mechanism counters: drop_done, server_acks_withheld, server_partial_acks_seen, the median
    server_first_partial_ack_us, client RTO / retransmission / D-SACK counts, and for the
    tlp_floor arms the floor read-back (client_floor_before_restore_us, restore trigger, and the
    client tcpi_rto at restore).
"""

from __future__ import annotations

import statistics
import sys
from collections import Counter, defaultdict

from pqbench.storage import ResultRepository

ARMS = ("base", "ack_hold", "delack_srv", "tlp_floor_c", "tlp_floor_cs", "rto_low")
DROPS = ("none", "ch_seg1", "ch_seg2", "srv_tail")


def med(xs: list[float]) -> float | None:
    return statistics.median(xs) if xs else None


def pct(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, int(q * len(s)))]


def fmt(x: float | None, nd: int = 0) -> str:
    return "-" if x is None else f"{x:.{nd}f}"


def main(db: str, run_id: int = 1) -> int:
    with ResultRepository.open_read_only(db) as repo:
        trials = [t for t in repo.fetch_trials(run_id) if not t.is_warmup]
    cells: dict[tuple, list] = defaultdict(list)
    for t in trials:
        cells[(int(t.latency_ms), t.drop_target or "none", t.kex_group, t.recovery_arm)].append(t)

    def hs_ms(rows: list) -> list[float]:
        return [r.handshake_ns / 1e6 for r in rows if r.success and r.handshake_ns]

    failures = [t for t in trials if not t.success]
    print(f"run {run_id}: {len(trials)} measured trials, {len(failures)} failed\n")

    for kex in ("hybrid", "classical"):
        print(f"### {kex}\n")
        print("| RTT | drop | arm | n | ok | hs p50 | excess p50 | excess p90 | recovery mode | drop_done "
              "| withheld | partial ACKs seen | 1st partial ACK p50 (us) | client retrans p50 | client RTO>0 "
              "| DSACK>0 (c/s) |")
        print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for rtt in (20, 100):
            for drop in DROPS:
                for arm in ARMS:
                    rows = cells.get((rtt, drop, kex, arm), [])
                    if not rows:
                        continue
                    base_none = med(hs_ms(cells.get((rtt, "none", kex, arm), [])))
                    hs = hs_ms(rows)
                    exc = [h - base_none for h in hs] if base_none is not None else []
                    modes = Counter((r.sf_recovery_mode if drop == "srv_tail" else r.ch_recovery_mode) or "-"
                                    for r in rows)
                    mode, mcount = modes.most_common(1)[0]
                    ok = sum(bool(r.success) for r in rows)
                    fpa = med([r.server_first_partial_ack_us for r in rows
                               if r.server_first_partial_ack_us is not None])
                    retr = med([r.client_tcpi_total_retrans for r in rows
                                if r.client_tcpi_total_retrans is not None])
                    rto = sum(1 for r in rows if (r.client_tcpi_total_rto or 0) > 0)
                    dc = sum(1 for r in rows if (r.client_tcpi_dsack_dups or 0) > 0)
                    ds = sum(1 for r in rows if (r.server_tcpi_dsack_dups or 0) > 0)
                    print(f"| {rtt} | {drop} | {arm} | {len(rows)} | {ok} | {fmt(med(hs), 1)} | "
                          f"{fmt(med(exc), 1)} | {fmt(pct(exc, 0.9), 1)} | {mode} ({mcount}) | "
                          f"{sum(r.drop_done or 0 for r in rows)} | {sum(r.server_acks_withheld or 0 for r in rows)} | "
                          f"{sum(r.server_partial_acks_seen or 0 for r in rows)} | {fmt(fpa)} | {fmt(retr)} | "
                          f"{rto} | {dc}/{ds} |")
        print()

    print("### tlp_floor / rto_low read-back (all kex and drops pooled per RTT x arm)\n")
    print("| RTT | arm | n | client floor before restore (us) | restore trigger | server floor before restore (us) "
          "| client tcpi_rto at set p50 (us) | at restore p50 (us) | end p50 (us) | server unacked at restore |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for rtt in (20, 100):
        for arm in ("base", "tlp_floor_c", "tlp_floor_cs", "rto_low"):
            rows = [t for t in trials if int(t.latency_ms) == rtt and t.recovery_arm == arm]
            if not rows:
                continue

            def dist(attr: str) -> str:
                c = Counter(getattr(r, attr) for r in rows)
                return ", ".join(f"{k}:{v}" for k, v in sorted(c.items(), key=lambda kv: str(kv[0])))

            print(f"| {rtt} | {arm} | {len(rows)} | {dist('client_floor_before_restore_us')} | "
                  f"{dist('client_floor_restore_trigger')} | {dist('server_floor_before_restore_us')} | "
                  f"{fmt(med([r.client_tcpi_rto_at_set_us for r in rows if r.client_tcpi_rto_at_set_us]))} | "
                  f"{fmt(med([r.client_tcpi_rto_at_restore_us for r in rows if r.client_tcpi_rto_at_restore_us]))} | "
                  f"{fmt(med([r.client_tcpi_rto_us for r in rows if r.client_tcpi_rto_us]))} | "
                  f"{dist('server_tcpi_unacked_at_restore')} |")
    print()

    print("### Invariants and failures\n")
    gso = sum(r.tc_gso_skipped or 0 for r in trials)
    bad_withhold = [r.trial_id for r in trials if (r.server_acks_withheld or 0)
                    and (r.recovery_arm != "ack_hold" or r.kex_group == "classical")]
    rec_err = Counter(r.recovery_error for r in trials if r.recovery_error)
    print(f"- tc_gso_skipped total: {gso}")
    print(f"- withheld ACKs outside ack_hold/hybrid: {len(bad_withhold)} {bad_withhold[:10]}")
    print(f"- recovery_error: {dict(rec_err) or 'none'}")
    for f in failures[:20]:
        print(f"- failed trial {f.trial_id}: {f.latency_ms} ms {f.drop_target} {f.kex_group} {f.recovery_arm}: "
              f"{f.error_kind}: {(f.error_message or '')[:120]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1))
