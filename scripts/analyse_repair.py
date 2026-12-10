#!/usr/bin/env python3
"""EXPLORATORY analysis of the ack_hold2 repair check (sweep-repair-{forced,N}.yaml, docs/swarm/ACKHOLD-REGRESSION.md).

    python -I scripts/analyse_repair.py --forced repair-forced.db --N repair-N.db [--pcaps]

Descriptive only (medians, p90/p99, n); post hoc, not a confirmatory test.  Reuses the loaders and the
pre-registered event definitions of ``scripts/analyse_overnight.py`` (read-only repository access, complete waves
only).  ``--pcaps`` also times the ClientHello head against the handshake ACK in every withholding trial (tshark).
"""
from __future__ import annotations

import argparse
import shutil
import statistics as st
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analyse_overnight as ao  # noqa: E402

ARMS = ("base", "ack_hold", "ack_hold2", "rto_low")


def code(arm: str) -> str:
    """The analysis script's row label of ``arm`` (``B``, ``A``, ``R``; arms it does not know keep their name)."""
    return ao.CODE.get(arm, arm)


def q(xs: list[float], p: float) -> float | None:
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, int(round(p * (len(s) - 1))))]


def f(x: float | None) -> str:
    return "-" if x is None else f"{x:.0f}"


def head_gap_ms(pcap: str) -> tuple[float | None, float | None]:
    """(head arrival - handshake ACK, head arrival - SYN) in ms, from the capture; None when absent."""
    with tempfile.TemporaryDirectory() as d:
        local = Path(d) / "t.pcap"
        shutil.copy(pcap, local)
        out = subprocess.run(["tshark", "-r", str(local), "-o", "tcp.relative_sequence_numbers:TRUE", "-T", "fields",
                              "-E", "separator=,", "-e", "frame.time_relative", "-e", "tcp.srcport", "-e", "tcp.flags",
                              "-e", "tcp.seq", "-e", "tcp.len", "-e", "tcp.ack"], capture_output=True, text=True).stdout
    rows = []
    for ln in out.splitlines():
        v = ln.split(",")
        if len(v) < 6 or not v[2] or not v[3]:
            continue
        rows.append((float(v[0]) * 1000, v[1], int(v[2], 16), int(v[3]), int(v[4]), int(v[5])))
    if not rows:
        return None, None
    cport = rows[0][1]
    ack3 = next((r for r in rows if r[1] == cport and r[3] == 1 and r[4] == 0 and r[5] == 1 and not r[2] & 2), None)
    head = next((r for r in rows if r[1] == cport and r[3] == 1 and r[4] > 0), None)
    if head is None:
        return None, None
    return (head[0] - ack3[0] if ack3 else None), head[0] - rows[0][0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--forced", required=True)
    ap.add_argument("--N", required=True)
    ap.add_argument("--pcaps", action="store_true")
    ap.add_argument("--partial", action="store_true", help="include the N file's incomplete wave (interim only)")
    a = ap.parse_args()
    F = ao.load_file("forced", a.forced)
    N = ao.load_file("N", a.N, include_partial=a.partial)
    base = ao.baselines(F)
    ao.attach_excess(F, base)
    ao.attach_excess(N, base)
    print(f"forced file: complete waves {sorted(F.kept_waves)}; N file: complete waves {sorted(N.kept_waves)} "
          f"of {N.waves}; analysed {len(N.analysed)} (partial-wave trials excluded: {N.partial_measured})\n")

    print("## Forced hybrid ch_seg2 (median excess ms, n; withheld = trials with server_acks_withheld = 1)\n")
    print("| RTT | arm | n | median | p90 | withheld |\n|---|---|---|---|---|---|")
    for rtt in (20, 100):
        for arm in ARMS:
            rs = [r for r in F.analysed if r.arm == code(arm) and r.rtt == rtt and r.drop == "ch_seg2" and r.excess is not None]
            xs = [r.excess for r in rs]
            print(f"| {rtt} | {arm} | {len(xs)} | {f(st.median(xs) if xs else None)} | {f(q(xs, .9))} | "
                  f"{sum(1 for r in rs if (r.t.server_acks_withheld or 0) > 0)} |")
    print("\n0 % baselines (median handshake ms): "
          + ", ".join(f"{k[2]}@{k[0]}={v:.1f}" for k, v in sorted(base.items())))
    if a.partial:
        print("\n(--partial: the N file's incomplete current wave is INCLUDED; interim look only)")

    def rows(arm: str, cond=None) -> list:
        return [r for r in N.analysed if r.arm == code(arm) and r.excess is not None and (cond is None or cond(r) is True)]

    print("\n## Natural GE burst-2 5 %, RTT 100: all trials (excess ms)\n")
    print("| arm | n | median | p90 | p99 | mean | trials withheld | client DSACK > 0 |\n|---|---|---|---|---|---|---|---|")
    for arm in ARMS:
        rs = rows(arm)
        xs = [r.excess for r in rs]
        if not xs:
            print(f"| {arm} | 0 | - | - | - | - | - | - |")
            continue
        print(f"| {arm} | {len(xs)} | {f(st.median(xs))} | {f(q(xs, .9))} | {f(q(xs, .99))} | {st.fmean(xs):.1f} | "
              f"{sum(1 for r in rs if (r.t.server_acks_withheld or 0) > 0)} | "
              f"{sum(1 for r in rs if (r.t.client_tcpi_dsack_dups or 0) > 0)} |")
    cut = 2 * 100 + 150
    print(f"\n## Co-loss trials (analysis-script definition), split at 2*RTT+150 = {cut} ms\n")
    print("| arm | n | fast n | fast median | slow n | slow median | slow & withheld | slow & DSACK |\n"
          "|---|---|---|---|---|---|---|---|")
    for arm in ARMS:
        rs = [r for r in rows(arm) if ao.co_loss(r)]
        fast = [r.excess for r in rs if r.excess <= cut]
        slow = [r for r in rs if r.excess > cut]
        print(f"| {arm} | {len(rs)} | {len(fast)} | {f(st.median(fast) if fast else None)} | {len(slow)} | "
              f"{f(st.median([r.excess for r in slow]) if slow else None)} | "
              f"{sum(1 for r in slow if (r.t.server_acks_withheld or 0) > 0)} | "
              f"{sum(1 for r in slow if (r.t.client_tcpi_dsack_dups or 0) > 0)} |")
    print("\n## Tail-only trials (pre-registered P3 conditional)\n")
    print("| arm | n | median | p90 |\n|---|---|---|---|")
    for arm in ARMS:
        xs = [r.excess for r in rows(arm, ao.tail_only)]
        print(f"| {arm} | {len(xs)} | {f(st.median(xs) if xs else None)} | {f(q(xs, .9))} |")
    if a.pcaps:
        print("\n## Withholding trials: ClientHello head vs handshake ACK (pcap)\n")
        print("| arm | withheld trials | head > 50 ms after the ACK (re-sent) | no handshake ACK seen |\n|---|---|---|---|")
        for arm in ("ack_hold", "ack_hold2"):
            rs = [r for r in rows(arm) if (r.t.server_acks_withheld or 0) > 0 and r.t.pcap_path]
            late = noack = 0
            for r in rs:
                g, _ = head_gap_ms(r.t.pcap_path)
                if g is None:
                    noack += 1
                elif g >= 50:
                    late += 1
            print(f"| {arm} | {len(rs)} | {late} | {noack} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
