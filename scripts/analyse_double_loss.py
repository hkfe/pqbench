#!/usr/bin/env python3
"""Pre-registered analysis of the double-loss test (sweep-double-loss-forced.yaml + sweep-double-loss-natural.yaml).

    python -I scripts/analyse_double_loss.py --forced double-loss-forced.db [--natural double-loss-natural.db] [--partial]

Frozen with the pre-registration, before any trial ran. Read-only (ResultRepository.open_read_only via
analyse_overnight.load_file), complete waves only (``--partial`` is an interim look and is not confirmatory).

Hypotheses (fixed sequence H1 -> H2 -> K -> H3, one-sided alpha 0.05, stop at the first failure; a test with
an RTT 20 and an RTT 100 part passes only if both parts pass):
  H1  ch_all_probe: upper 95 % bound of median(A2) - median(B) excess < +50 ms, both RTTs
  H2  ch_all_probe: upper 95 % bound of median(A2) - median(A) excess < 0, both RTTs
  K   ch_seg2:      upper 95 % bound of median(A2) - median(B) excess < 0, both RTTs
  H3  natural co-loss trials: upper 95 % bound of median(A2) - median(B) excess < +100 ms
Excess (forced) = handshake - median handshake of the same RTT x arm ``none`` cell. Excess (natural) = handshake -
median handshake of the same arm's no-loss trials (ch_lost_count = 0, sf_lost_count = 0, syn_phase_loss = 0).
Failed trials (no handshake within the 20 s timeout) enter the forced median tests at 20,000 ms - baseline. In
the natural cell a failed trial cannot be classified as co-loss without a usable capture, so failures are
counted per arm and excluded from H3.
Gate Q (harness): drop_done = 3 on >= 95 % of ch_all_probe trials, = 1 on >= 95 % of ch_seg2 trials,
tc_gso_skipped = 0 everywhere. Q fails -> no hypothesis is evaluated.
Manipulation check M (not gating): >= 90 % of A's ch_all_probe trials withheld an ACK AND median excess A - B
>= 200 ms at both RTTs.
Percentile bootstrap of the difference of medians, B = 2000, one random.Random(20261211) consumed in the
order H1@20, H1@100, H2@20, H2@100, K@20, K@100, H3.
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

FORCED_ARMS = ("base", "ack_hold", "ack_hold2", "rto_low")
NATURAL_ARMS = ("base", "ack_hold2")
RTTS = (20, 100)
B_BOOT, SEED, TIMEOUT_MS = 2000, 20261211, 20000.0
MARGIN_H1, MARGIN_H3, M_GAP = 50.0, 100.0, 200.0


def code(arm: str) -> str:
    return ao.CODE.get(arm, arm)


def q(xs, p):
    s = sorted(xs)
    return s[min(len(s) - 1, int(round(p * (len(s) - 1))))] if s else None


def boot_median_diff(x, y, rng):
    d = [st.median(rng.choices(x, k=len(x))) - st.median(rng.choices(y, k=len(y))) for _ in range(B_BOOT)]
    return st.median(x) - st.median(y), q(d, 0.95)


def fmt(v, nd=0):
    return "n/a" if v is None else f"{v:.{nd}f}"


def no_loss(r) -> bool:
    t = r.t
    return t.ch_lost_count == 0 and t.sf_lost_count == 0 and not t.syn_phase_loss


def forced(path: str, partial: bool, rng: random.Random):
    D = ao.load_file("forced", path, include_partial=partial)
    if D is None:
        raise SystemExit(f"cannot read {path}")
    kept = D.measured_kept  # failures included
    print(f"## Forced file\n\nComplete waves analysed: {sorted(D.kept_waves)} of {D.waves}; measured trials in them "
          f"{len(kept)} ({sum(1 for r in kept if not r.success)} failed); partial-wave trials excluded: "
          f"{D.partial_measured}" + ("\n\n**--partial: interim look, NOT confirmatory**" if partial else "") + "\n")
    # gate Q
    want = {"ch_all_probe": 3, "ch_seg2": 1}
    q_ok, q_txt = True, []
    for drop, w in want.items():
        rs = [r for r in kept if r.drop == drop]
        good = sum(1 for r in rs if r.t.drop_done == w)
        frac = good / len(rs) if rs else 0.0
        q_ok &= frac >= 0.95
        q_txt.append(f"{drop}: drop_done = {w} on {good}/{len(rs)} ({100 * frac:.1f} %)")
    gso = sum(1 for r in kept if (r.t.tc_gso_skipped or 0) != 0)
    q_ok &= gso == 0
    q_txt.append(f"trials with tc_gso_skipped != 0: {gso}")
    print("Gate Q (harness): " + "; ".join(q_txt) + f" -> **{'PASS' if q_ok else 'FAIL'}**\n")
    # baselines and excess (failures imputed at the timeout)
    pool = defaultdict(list)
    for r in D.analysed:
        if r.drop == "none":
            pool[(r.rtt, r.arm)].append(r.hs_ms)
    base = {k: st.median(v) for k, v in pool.items()}
    print("Baselines (median handshake of the `none` cell, ms): "
          + ", ".join(f"{k[1]}@{k[0]}={v:.1f}" for k, v in sorted(base.items())) + "\n")

    def ex(drop, rtt, arm):
        out = []
        for r in kept:
            if r.drop == drop and r.rtt == rtt and r.arm == code(arm):
                hs = r.hs_ms if (r.success and r.hs_ms is not None) else TIMEOUT_MS
                out.append(hs - base[(rtt, code(arm))])
        return out

    def rows(drop, rtt, arm):
        return [r for r in kept if r.drop == drop and r.rtt == rtt and r.arm == code(arm)]

    # manipulation check M
    m_ok, m_txt = True, []
    for rtt in RTTS:
        rs = rows("ch_all_probe", rtt, "ack_hold")
        wf = sum(1 for r in rs if (r.t.server_acks_withheld or 0) >= 1) / len(rs) if rs else 0.0
        gap = st.median(ex("ch_all_probe", rtt, "ack_hold")) - st.median(ex("ch_all_probe", rtt, "base"))
        m_ok &= wf >= 0.90 and gap >= M_GAP
        m_txt.append(f"RTT {rtt}: A withheld on {100 * wf:.0f} % of trials, median excess A - B = {gap:.0f} ms")
    print("Manipulation check M: " + "; ".join(m_txt) + f" -> **{'PASS' if m_ok else 'FAIL'}**\n")

    tests = []
    for name, drop, x_arm, y_arm, margin in (("H1", "ch_all_probe", "ack_hold2", "base", MARGIN_H1),
                                             ("H2", "ch_all_probe", "ack_hold2", "ack_hold", 0.0),
                                             ("K", "ch_seg2", "ack_hold2", "base", 0.0)):
        parts, ok = [], True
        for rtt in RTTS:
            x, y = ex(drop, rtt, x_arm), ex(drop, rtt, y_arm)
            d, ub = boot_median_diff(x, y, rng)
            ok &= ub < margin
            parts.append(f"RTT {rtt}: {code(x_arm)} {st.median(x):.1f} (n={len(x)}) vs {code(y_arm)} {st.median(y):.1f} "
                         f"(n={len(y)}), diff {d:.1f}, upper 95 % {ub:.1f} (need < {margin:+.0f})")
        tests.append((name, "; ".join(parts), ok))
    # descriptive
    print("### Descriptive, forced cells (excess ms; failures at 20 s)\n")
    print("| drop | RTT | arm | n | failed | median | p10 | p90 | withheld | DSACK>0 | client RTOs (median) |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for drop in ("none", "ch_seg2", "ch_all_probe"):
        for rtt in RTTS:
            for arm in FORCED_ARMS:
                rs = rows(drop, rtt, arm)
                if not rs:
                    continue
                xs = ex(drop, rtt, arm)
                rto = [r.t.client_tcpi_total_rto for r in rs if r.t.client_tcpi_total_rto is not None]
                print(f"| {drop} | {rtt} | {arm} | {len(rs)} | {sum(1 for r in rs if not r.success)} | "
                      f"{st.median(xs):.1f} | {fmt(q(xs, .1))} | {fmt(q(xs, .9))} | "
                      f"{sum(1 for r in rs if (r.t.server_acks_withheld or 0) >= 1)} | "
                      f"{sum(1 for r in rs if (r.t.client_tcpi_dsack_dups or 0) > 0)} | "
                      f"{fmt(st.median(rto) if rto else None)} |")
    print()
    return q_ok, m_ok, tests


def natural(path: str | None, partial: bool, rng: random.Random):
    D = ao.load_file("natural", path, include_partial=partial) if path else None
    if D is None or not D.analysed:
        return ("H3", "not evaluable (no natural data / no complete wave)", None)
    fails = [r for r in D.measured_kept if not r.success]
    print(f"## Natural file\n\nComplete waves analysed: {sorted(D.kept_waves)} of {D.waves}; successful analysed "
          f"trials {len(D.analysed)}; failed measured trials in those waves {len(fails)} "
          f"({', '.join(f'{a}: {sum(1 for r in fails if r.arm == code(a))}' for a in NATURAL_ARMS)}); "
          f"partial-wave trials excluded: {D.partial_measured}"
          + ("\n\n**--partial: interim look, NOT confirmatory**" if partial else "") + "\n")
    pool = defaultdict(list)
    for r in D.analysed:
        if no_loss(r):
            pool[r.arm].append(r.hs_ms)
    base = {k: st.median(v) for k, v in pool.items()}
    for r in D.analysed:
        r.excess = r.hs_ms - base[r.arm]
    print("Baselines (median no-loss handshake, ms): " + ", ".join(f"{k}={v:.1f}" for k, v in sorted(base.items())) + "\n")
    x = [r.excess for r in D.analysed if r.arm == code("ack_hold2") and ao.co_loss(r)]
    y = [r.excess for r in D.analysed if r.arm == code("base") and ao.co_loss(r)]
    if x and y:
        d, ub = boot_median_diff(x, y, rng)
        res = ("H3", f"co-loss: A2 {st.median(x):.1f} (n={len(x)}) vs B {st.median(y):.1f} (n={len(y)}), diff {d:.1f}, "
                     f"upper 95 % {ub:.1f} (need < +{MARGIN_H3:.0f})", ub < MARGIN_H3)
    else:
        res = ("H3", f"not evaluable (co-loss n = {len(x)} vs {len(y)})", None)
    print("### Descriptive, natural cell (excess ms)\n")
    print("| arm | n | failed | median | p90 | p99 | co-loss n | co-loss median | co-loss withheld | "
          "tail-only n | tail-only median |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for arm in NATURAL_ARMS:
        rs = [r for r in D.analysed if r.arm == code(arm)]
        if not rs:
            continue
        xs = [r.excess for r in rs]
        co = [r for r in rs if ao.co_loss(r)]
        to = [r.excess for r in rs if ao.tail_only(r) is True]
        print(f"| {arm} | {len(rs)} | {sum(1 for r in fails if r.arm == code(arm))} | {st.median(xs):.1f} | "
              f"{fmt(q(xs, .9))} | {fmt(q(xs, .99))} | {len(co)} | {fmt(st.median([r.excess for r in co]) if co else None)} | "
              f"{sum(1 for r in co if (r.t.server_acks_withheld or 0) >= 1)} | {len(to)} | "
              f"{fmt(st.median(to) if to else None)} |")
    print()
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--forced", required=True)
    ap.add_argument("--natural")
    ap.add_argument("--partial", action="store_true")
    a = ap.parse_args()
    rng = random.Random(SEED)
    print("# Double-loss test: pre-registered analysis\n")
    q_ok, m_ok, tests = forced(a.forced, a.partial, rng)
    tests.append(natural(a.natural, a.partial, rng))
    print("## Pre-registered hypotheses (fixed sequence H1 -> H2 -> K -> H3, stop at the first failure)\n")
    if not q_ok:
        print("**Gate Q failed: harness failure, no hypothesis is evaluated.** Raw results below are not tests.\n")
    if not m_ok:
        print("**Manipulation check M failed:** the forced cell did not reproduce the mechanism; H1/H2 are "
              "uninformative about it.\n")
    print("| test | estimate | raw | gatekept |\n|---|---|---|---|")
    stopped = not q_ok
    for name, txt, ok in tests:
        raw = "pass" if ok else ("not evaluable" if ok is None else "fail")
        gk = "not reached (exploratory)" if stopped else ("**PASS**" if ok else "**FAIL**")
        if not ok:
            stopped = True
        print(f"| {name} | {txt} | {raw} | {gk} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
