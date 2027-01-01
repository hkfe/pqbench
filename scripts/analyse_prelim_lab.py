#!/usr/bin/env python3
"""PRELIMINARY / exploratory: descriptive tables for the prelim lab sweeps (docs/swarm/prelim/).

    python -I scripts/analyse_prelim_lab.py LABEL=path.db [LABEL=path.db ...]

Read-only (analyse_overnight.load_file, complete waves only). Per file x RTT x loss x drop x arm:
n measured, failures, client_hello_bytes (min..max), ClientHello segments, drop_done, median / p90 /
mean handshake, and the excess over the same file's RTT x arm 0 % no-drop median. Under GE loss it
also gives the tail-only subset (ch_tail_lost, one CH loss, no server-flight or SYN-phase loss).
Descriptive only: no test, no CI.
"""
from __future__ import annotations

import statistics as st
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analyse_overnight as ao  # noqa: E402


def fmt(x, nd=0):
    return "-" if x is None else f"{x:.{nd}f}"


def q(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    return xs[min(len(xs) - 1, int(round(p * (len(xs) - 1))))]


def main(argv: list[str]) -> int:
    print("| file | RTT | loss % | drop | arm | n | fail | CH bytes | CH segs | drop_done=1 | median | p90 | mean | "
          "excess median | tail-only n | tail-only excess median |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for spec in argv:
        label, path = spec.split("=", 1)
        fd = ao.load_file(label, path)
        if fd is None:
            print(f"| {label} | missing |")
            continue
        base = ao.baselines(fd)
        ao.attach_excess(fd, base)
        meas = fd.measured_kept
        cells = sorted({(r.rtt, r.loss, r.drop, r.arm) for r in meas})
        for rtt, loss, drop, arm in cells:
            allc = [r for r in meas if (r.rtt, r.loss, r.drop, r.arm) == (rtt, loss, drop, arm)]
            ok = [r for r in fd.analysed if (r.rtt, r.loss, r.drop, r.arm) == (rtt, loss, drop, arm)]
            hs = [r.hs_ms for r in ok]
            ex = [r.excess for r in ok if r.excess is not None]
            chb = [r.t.client_hello_bytes for r in allc if r.t.client_hello_bytes]
            segs = sorted({r.t.ch_segments for r in allc if r.t.ch_segments is not None})
            dd = sum(1 for r in allc if (r.t.drop_done or 0) >= 1)
            to = [r.excess for r in ok if loss > 0 and ao.tail_only(r) and r.excess is not None]
            print(f"| {label} | {rtt} | {loss:g} | {drop} | {arm} | {len(allc)} | {len(allc) - len(ok)} | "
                  f"{min(chb) if chb else '-'}..{max(chb) if chb else '-'} | {segs} | {dd} | "
                  f"{fmt(st.median(hs) if hs else None)} | {fmt(q(hs, .9))} | {fmt(st.fmean(hs) if hs else None)} | "
                  f"{fmt(st.median(ex) if ex else None)} | {len(to) if loss > 0 else '-'} | "
                  f"{fmt(st.median(to) if to else None) if loss > 0 else '-'} |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
