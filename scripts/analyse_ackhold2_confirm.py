#!/usr/bin/env python3
"""Pre-registered analysis of sweep-ackhold2-confirm.yaml (H1-H3, fixed sequence; see the yaml header).

    python -I scripts/analyse_ackhold2_confirm.py --db ackhold2-confirm.db [--partial]

Read-only, complete waves only (``--partial`` is an interim look and is not confirmatory).  Reuses the loaders
and event definitions of ``scripts/analyse_overnight.py``.
"""
from __future__ import annotations

import argparse
import random
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analyse_overnight as ao  # noqa: E402

ARMS = ("base", "ack_hold2", "rto_low", "tlp_floor_cs")
B_BOOT, SEED, TIMEOUT_MS = 2000, 20261210, 20000.0


def code(arm: str) -> str:
    return ao.CODE.get(arm, arm)


def no_loss(r) -> bool:
    t = r.t
    return (t.ch_lost_count == 0) and (t.sf_lost_count == 0) and not t.syn_phase_loss


def q(xs, p):
    s = sorted(xs)
    return s[min(len(s) - 1, int(round(p * (len(s) - 1))))] if s else None


def boot_median_diff(x, y, rng):
    d = [st.median(rng.choices(x, k=len(x))) - st.median(rng.choices(y, k=len(y))) for _ in range(B_BOOT)]
    return st.median(x) - st.median(y), q(d, 0.95), sum(v >= 0 for v in d) / B_BOOT


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--partial", action="store_true")
    a = ap.parse_args()
    D = ao.load_file("confirm", a.db, include_partial=a.partial)
    # pre-registered excess baseline: median handshake of the same RTT x arm x loss cell's no-loss trials
    pool = defaultdict(list)
    for r in D.analysed:
        if no_loss(r):
            pool[(r.rtt, r.loss, r.arm)].append(r.hs_ms)
    base = {k: st.median(v) for k, v in pool.items()}
    for r in D.analysed:
        r.excess = r.hs_ms - base[(r.rtt, r.loss, r.arm)]
    fails = [r for r in D.measured_kept if not r.success]
    print(f"# ack_hold2 confirmation: pre-registered analysis\n\nComplete waves analysed: {sorted(D.kept_waves)} of "
          f"{D.waves}; successful analysed trials {len(D.analysed)}; failed measured trials in those waves {len(fails)}"
          + ("\n\n**--partial: interim look, NOT confirmatory**" if a.partial else "") + "\n")
    print("Excess baselines (median no-loss handshake, ms): "
          + ", ".join(f"{k[2]}@{k[0]}/{k[1]:g}%={v:.1f}" for k, v in sorted(base.items())) + "\n")
    rng = random.Random(SEED)

    def rows(arm, cond=None):
        return [r for r in D.analysed if r.arm == code(arm) and (cond is None or cond(r) is True)]

    A2, B = code("ack_hold2"), code("base")
    verdicts = []
    # H1
    x = [r.excess for r in rows("ack_hold2", ao.tail_only)]
    y = [r.excess for r in rows("base", ao.tail_only)]
    if x and y:
        d, ub, p = boot_median_diff(x, y, rng)
        h1 = ub < 0
        verdicts.append(("H1", f"tail-only median excess A2 < B (pooled): {st.median(x):.1f} (n={len(x)}) vs "
                               f"{st.median(y):.1f} (n={len(y)}); diff {d:.1f}, upper 95 % {ub:.1f}, p {p:.4f}", h1))
    else:
        verdicts.append(("H1", "not evaluable (no tail-only trials)", None))
    # H2
    x = [r.excess for r in rows("ack_hold2", ao.co_loss)]
    y = [r.excess for r in rows("base", ao.co_loss)]
    if x and y:
        d, ub, _ = boot_median_diff(x, y, rng)
        verdicts.append(("H2", f"co-loss median excess A2 - B < +100 ms: {st.median(x):.1f} (n={len(x)}) vs "
                               f"{st.median(y):.1f} (n={len(y)}); diff {d:.1f}, upper 95 % {ub:.1f}", ub < 100))
    else:
        verdicts.append(("H2", "not evaluable", None))
    # H3: stratified mean over all measured trials, failures imputed at the timeout
    strata = defaultdict(lambda: defaultdict(list))
    for r in D.analysed:
        strata[(r.rtt, r.loss, r.wave)][r.arm].append(r.excess)
    for r in fails:
        strata[(r.rtt, r.loss, r.wave)][r.arm].append(TIMEOUT_MS - base.get((r.rtt, r.loss, r.arm), 0.0))
    keys = sorted(k for k in strata if strata[k][A2] and strata[k][B])

    def smean(arm, resample):
        return st.fmean(st.fmean(rng.choices(strata[k][arm], k=len(strata[k][arm])) if resample else strata[k][arm])
                        for k in keys)
    obs = smean(A2, False) - smean(B, False)
    bd = [smean(A2, True) - smean(B, True) for _ in range(B_BOOT)]
    ub = q(bd, 0.95)
    verdicts.append(("H3", f"stratified mean excess A2 < B (failures at 20 s): {smean(A2, False):.1f} vs "
                           f"{smean(B, False):.1f}; diff {obs:.1f}, upper 95 % {ub:.1f}, p {sum(v >= 0 for v in bd) / B_BOOT:.4f}",
                     ub < 0))
    print("## Pre-registered hypotheses (fixed sequence H1 -> H2 -> H3, stop at the first failure)\n")
    print("| test | estimate | raw | gatekept |\n|---|---|---|---|")
    stopped = False
    for name, txt, ok in verdicts:
        raw = "pass" if ok else ("not evaluable" if ok is None else "fail")
        gk = "not reached (exploratory)" if stopped else ("**PASS**" if ok else "**FAIL**")
        if not ok:
            stopped = True
        print(f"| {name} | {txt} | {raw} | {gk} |")
    print("\n## Descriptive (no test): per arm, all cells pooled and per cell\n")
    print("| RTT | loss % | arm | n | failed | median | p90 | p99 | mean | tail-only n / median | co-loss n / median |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    cells = sorted({(r.rtt, r.loss) for r in D.analysed}) + [(None, None)]
    for rtt, loss in cells:
        for arm in ARMS:
            rs = [r for r in rows(arm) if rtt is None or (r.rtt == rtt and r.loss == loss)]
            nf = sum(1 for r in fails if r.arm == code(arm) and (rtt is None or (r.rtt == rtt and r.loss == loss)))
            xs = [r.excess for r in rs]
            to = [r.excess for r in rs if ao.tail_only(r) is True]
            co = [r.excess for r in rs if ao.co_loss(r)]
            if not xs:
                continue
            print(f"| {rtt or 'all'} | {loss if loss is not None else 'all'} | {arm} | {len(xs)} | {nf} | "
                  f"{st.median(xs):.1f} | {q(xs, .9):.0f} | {q(xs, .99):.0f} | {st.fmean(xs):.1f} | "
                  f"{len(to)} / {st.median(to) if to else float('nan'):.0f} | {len(co)} / {st.median(co) if co else float('nan'):.0f} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
