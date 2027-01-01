#!/usr/bin/env python3
"""FROZEN secondary analysis of the large replication of devbox test 1
(docs/swarm/PREREG-DEVBOX-REALSERVER-REPLICATION.md).

The primary verdicts (M1, M2, H1-H3) come from the UNCHANGED frozen scripts/realserver/analyse_realserver.py.
This script only adds the pre-registered secondary / descriptive items that the larger n allows. It reads
the summary.csv that analyse_realserver.py wrote (one row per connection; no pcap is parsed again):

    python3 scripts/realserver/analyse_replication.py --summary OUT/summary.csv \\
        --prev-summary data/devbox-realserver/summary.csv --out OUT/secondary.md

Items (all descriptive, no pass/fail verdict):
    S1  drop-case p90 / p99 per arm, with 95 % bootstrap intervals, and their ack_hold2 - base differences;
    S2  the tail-retransmit delay after the head on drop trials: quantiles, the per-trial excess over
        2 * RTT (the trial's own SYN -> SYN-ACK time), its histogram, and the share nearer 2 * RTT than
        2 * RTT + 200 ms (excess < 100 ms);
    S3  stability: per-block medians, per-block-pair drop saving (base block 2p vs ack_hold2 block 2p+1),
        its Spearman correlation with time, and per-UTC-hour cell medians, H1 difference and control
        difference with 95 % bootstrap intervals;
    S4  withholding on controls: share of ack_hold2 controls withheld (Wilson 95 %), the base control
        partial-ACK-at-client share, and control medians split by those flags;
    S5  data quality per UTC hour (status counts, join rate);
    S6  comparison with the n = 200 run (--prev-summary), same estimators.
"""
from __future__ import annotations

import argparse
import csv
import math
import time
from pathlib import Path

import numpy as np

ARMS = ("base", "ack_hold2")
SEED = 20270102          # a different stream from the primary script's 20270101
B = 10_000
NEAR_2RTT_MS = 100.0     # excess over 2 * RTT below this = "nearer 2 RTT than 2 RTT + 200 ms"
HIST_EDGES = list(range(-40, 441, 20))


def load(path: Path) -> list[dict]:
    rows = []
    with path.open() as fh:
        for r in csv.DictReader(fh):
            for k in ("block", "idx"):
                r[k] = int(r[k])
            for k in ("t_wall", "rtt_ms", "tail_first_seen_ms", "outcome_ms", "srv_acks_withheld"):
                r[k] = float(r[k]) if r[k] not in ("", "None") else None
            r["partial_ack"] = r["partial_ack"] == "True"
            r["joined"] = r["joined"] == "True"
            rows.append(r)
    return rows


def q(x, p: float) -> float:
    x = np.asarray(x, dtype=float)
    return float(np.quantile(x, p)) if len(x) else math.nan


def boot_q(x: np.ndarray, p: float, rng: np.random.Generator, b: int = B) -> np.ndarray:
    out = np.empty(b)
    chunk = max(1, 2_000_000 // max(len(x), 1))
    for s in range(0, b, chunk):
        e = min(b, s + chunk)
        idx = rng.integers(0, len(x), size=(e - s, len(x)))
        out[s:e] = np.quantile(x[idx], p, axis=1)
    return out


def ci(d: np.ndarray, level: float = 0.95) -> tuple[float, float]:
    a = (1 - level) / 2
    return float(np.quantile(d, a)), float(np.quantile(d, 1 - a))


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return math.nan, math.nan
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def spearman(x, y) -> float:
    x, y = np.asarray(x, float), np.asarray(y, float)
    if len(x) < 3:
        return math.nan
    rx = np.argsort(np.argsort(x)).astype(float)
    ry = np.argsort(np.argsort(y)).astype(float)
    return float(np.corrcoef(rx, ry)[0, 1])


def f(x: float, nd: int = 1) -> str:
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "n/a"
    return "inf" if math.isinf(x) else f"{x:.{nd}f}"


def cell(valid: list[dict], arm: str, cond: str) -> np.ndarray:
    return np.array([r["outcome_ms"] for r in valid if r["arm"] == arm and r["cond"] == cond], dtype=float)


def core_estimates(rows: list[dict]) -> dict:
    valid = [r for r in rows if r["status"] == "valid"]
    c = {(a, k): cell(valid, a, k) for a in ARMS for k in ("D", "C")}
    rtt = np.median([r["rtt_ms"] for r in valid])
    m = {k: float(np.median(v)) for k, v in c.items()}
    return {"n": {k: len(v) for k, v in c.items()}, "median": m, "rtt": float(rtt),
            "h1": m[("ack_hold2", "D")] - m[("base", "D")],
            "penalty": m[("ack_hold2", "D")] - m[("ack_hold2", "C")],
            "base_penalty": m[("base", "D")] - m[("base", "C")],
            "h2_excess": m[("ack_hold2", "D")] - m[("ack_hold2", "C")] - 2 * float(rtt),
            "h3": m[("ack_hold2", "C")] - m[("base", "C")],
            "p90": {a: q(c[(a, "D")], .9) for a in ARMS}, "p99": {a: q(c[(a, "D")], .99) for a in ARMS}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--summary", type=Path, required=True)
    ap.add_argument("--prev-summary", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    rows = load(a.summary)
    valid = [r for r in rows if r["status"] == "valid"]
    rng = np.random.default_rng(SEED)
    L: list[str] = ["# Replication of devbox test 1: frozen secondary analysis output\n",
                    f"Rows {len(rows)}, valid {len(valid)}.\n"]

    # S1 ---------------------------------------------------------------- drop-case tail quantiles
    L.append("## S1. Drop case: p90 and p99 of time to ServerHello (95 % bootstrap intervals)\n")
    L.append("| quantile | base | ack_hold2 | ack_hold2 - base |\n|---|---|---|---|")
    bD, aD = cell(valid, "base", "D"), cell(valid, "ack_hold2", "D")
    for p in (0.5, 0.9, 0.99):
        bb, ba = boot_q(bD, p, rng), boot_q(aD, p, rng)
        lo_b, hi_b = ci(bb)
        lo_a, hi_a = ci(ba)
        lo_d, hi_d = ci(ba - bb)
        L.append(f"| p{int(round(p * 100))} | {f(q(bD, p))} [{f(lo_b)}, {f(hi_b)}] | {f(q(aD, p))} [{f(lo_a)}, "
                 f"{f(hi_a)}] | {f(q(aD, p) - q(bD, p))} [{f(lo_d)}, {f(hi_d)}] |")
    L.append(f"\nMaximum (incl. failures ranked +inf): base {f(float(bD.max()) if len(bD) else math.nan)}, "
             f"ack_hold2 {f(float(aD.max()) if len(aD) else math.nan)} ms.\n")

    # S2 ---------------------------------------------------------------- tail-retransmit delay
    L.append("## S2. Drop case: tail retransmit delay after the head\n")
    L.append("Excess = tail delay - 2 x the trial's own RTT. \"Near 2 RTT\" = excess < 100 ms (nearer 2 RTT than "
             "2 RTT + 200 ms).\n")
    L.append("| arm | n | tail delay p1 / p10 / p50 / p90 / p99 (ms) | excess p1 / p10 / p50 / p90 / p99 (ms) | "
             "near 2 RTT (Wilson 95 %) |\n|---|---|---|---|---|")
    hist: dict[str, list[int]] = {}
    for arm in ARMS:
        rs = [r for r in valid if r["arm"] == arm and r["cond"] == "D" and r["tail_first_seen_ms"] is not None]
        t = np.array([r["tail_first_seen_ms"] for r in rs])
        e = np.array([r["tail_first_seen_ms"] - 2 * r["rtt_ms"] for r in rs])
        k = int((e < NEAR_2RTT_MS).sum())
        lo, hi = wilson(k, len(e))
        qs = (0.01, 0.1, 0.5, 0.9, 0.99)
        L.append(f"| {arm} | {len(rs)} | {' / '.join(f(q(t, p)) for p in qs)} | {' / '.join(f(q(e, p)) for p in qs)} "
                 f"| {k}/{len(e)} = {k / len(e):.1%} [{lo:.1%}, {hi:.1%}] |" if len(e) else f"| {arm} | 0 | | | |")
        h, _ = np.histogram(np.clip(e, HIST_EDGES[0], HIST_EDGES[-1] - 1e-9), bins=HIST_EDGES)
        hist[arm] = h.tolist()
    L.append("\nHistogram of the excess (20 ms bins; the end bins include everything beyond them):\n")
    L.append("| excess bin (ms) | base | ack_hold2 |\n|---|---|---|")
    for i in range(len(HIST_EDGES) - 1):
        if hist["base"][i] or hist["ack_hold2"][i]:
            L.append(f"| [{HIST_EDGES[i]}, {HIST_EDGES[i + 1]}) | {hist['base'][i]} | {hist['ack_hold2'][i]} |")

    # S3 ---------------------------------------------------------------- stability
    L.append("\n## S3. Stability across blocks and time of day\n")
    blocks = sorted({r["block"] for r in valid})
    bm: dict[tuple[int, str], float] = {}
    btime: dict[int, float] = {}
    for b in blocks:
        rs = [r for r in valid if r["block"] == b]
        btime[b] = min(r["t_wall"] for r in rs)
        for c in ("D", "C"):
            x = [r["outcome_ms"] for r in rs if r["cond"] == c]
            if x:
                bm[(b, c)] = float(np.median(x))
    for arm in ARMS:
        for c in ("D", "C"):
            v = [bm[(b, c)] for b in blocks if (b, c) in bm and b % 2 == ARMS.index(arm)]
            if v:
                L.append(f"- per-block median, {arm} {c}: {len(v)} blocks; min {f(min(v))}, p10 {f(q(v, .1))}, "
                         f"median {f(q(v, .5))}, p90 {f(q(v, .9))}, max {f(max(v))} ms")
    pairs = [(p, bm[(2 * p, "D")] - bm[(2 * p + 1, "D")], btime[2 * p]) for p in range(max(blocks) // 2 + 1)
             if (2 * p, "D") in bm and (2 * p + 1, "D") in bm]
    if pairs:
        s = [x[1] for x in pairs]
        L.append(f"- per-block-pair drop saving (median base D block 2p - median ack_hold2 D block 2p+1): {len(s)} "
                 f"pairs; min {f(min(s))}, p10 {f(q(s, .1))}, median {f(q(s, .5))}, p90 {f(q(s, .9))}, max "
                 f"{f(max(s))} ms; pairs with a positive saving {sum(1 for v in s if v > 0)}/{len(s)}")
        L.append(f"- Spearman correlation of the pair saving with the pair's start time: "
                 f"{f(spearman([x[2] for x in pairs], s), 3)}")
        cp = [(bm[(2 * p + 1, "C")] - bm[(2 * p, "C")]) for p, _, _ in pairs
              if (2 * p, "C") in bm and (2 * p + 1, "C") in bm]
        L.append(f"- per-block-pair control difference (ack_hold2 - base): median {f(q(cp, .5), 2)}, p10 "
                 f"{f(q(cp, .1), 2)}, p90 {f(q(cp, .9), 2)} ms")
    L.append("\nPer UTC hour (by the client's connection start; 95 % bootstrap intervals):\n")
    L.append("| UTC hour | n (bD/aD/bC/aC) | median RTT | base D | ack_hold2 D | ack_hold2 - base, D | base C | "
             "ack_hold2 C | ack_hold2 - base, C |\n|---|---|---|---|---|---|---|---|---|")
    hour = lambda r: time.strftime("%Y-%m-%d %H", time.gmtime(r["t_wall"]))  # noqa: E731
    for h in sorted({hour(r) for r in valid}):
        rs = [r for r in valid if hour(r) == h]
        cs = {(arm, c): cell(rs, arm, c) for arm in ARMS for c in ("D", "C")}
        if any(len(v) == 0 for v in cs.values()):
            L.append(f"| {h} | {'/'.join(str(len(cs[(x, y)])) for y in ('D', 'C') for x in ARMS)} | (a cell is "
                     f"empty) | | | | | | |")
            continue
        dD = boot_q(cs[("ack_hold2", "D")], .5, rng, 2000) - boot_q(cs[("base", "D")], .5, rng, 2000)
        dC = boot_q(cs[("ack_hold2", "C")], .5, rng, 2000) - boot_q(cs[("base", "C")], .5, rng, 2000)
        m = {k: float(np.median(v)) for k, v in cs.items()}
        L.append(f"| {h} | {'/'.join(str(len(cs[(x, y)])) for y in ('D', 'C') for x in ARMS)} | "
                 f"{f(float(np.median([r['rtt_ms'] for r in rs])))} | {f(m[('base', 'D')])} | "
                 f"{f(m[('ack_hold2', 'D')])} | {f(m[('ack_hold2', 'D')] - m[('base', 'D')])} [{f(ci(dD)[0])}, "
                 f"{f(ci(dD)[1])}] | {f(m[('base', 'C')])} | {f(m[('ack_hold2', 'C')])} | "
                 f"{f(m[('ack_hold2', 'C')] - m[('base', 'C')], 2)} [{f(ci(dC)[0], 2)}, {f(ci(dC)[1], 2)}] |")

    # S4 ---------------------------------------------------------------- withholding on controls
    L.append("\n## S4. Controls: withholding and early partial ACKs\n")
    aC = [r for r in valid if r["arm"] == "ack_hold2" and r["cond"] == "C"]
    bC = [r for r in valid if r["arm"] == "base" and r["cond"] == "C"]
    k = sum(1 for r in aC if (r["srv_acks_withheld"] or 0) >= 1)
    lo, hi = wilson(k, len(aC))
    L.append(f"- ack_hold2 controls withheld (server `acks_withheld` >= 1): {k}/{len(aC)} = "
             f"{k / max(len(aC), 1):.1%} [Wilson 95 % {lo:.1%}, {hi:.1%}]")
    k2 = sum(1 for r in bC if r["partial_ack"])
    lo2, hi2 = wilson(k2, len(bC))
    L.append(f"- base controls with a partial ACK at the client: {k2}/{len(bC)} = {k2 / max(len(bC), 1):.1%} "
             f"[Wilson 95 % {lo2:.1%}, {hi2:.1%}]")
    aw = [r["outcome_ms"] for r in aC if (r["srv_acks_withheld"] or 0) >= 1]
    an = [r["outcome_ms"] for r in aC if not (r["srv_acks_withheld"] or 0) >= 1]
    bp = [r["outcome_ms"] for r in bC if r["partial_ack"]]
    bn = [r["outcome_ms"] for r in bC if not r["partial_ack"]]
    L.append(f"- control median, ack_hold2 withheld {f(q(aw, .5))} (n {len(aw)}) vs not withheld {f(q(an, .5))} "
             f"(n {len(an)}); base with a partial ACK {f(q(bp, .5))} (n {len(bp)}) vs without {f(q(bn, .5))} "
             f"(n {len(bn)}) ms")
    L.append(f"- control p90 / p99: base {f(q([r['outcome_ms'] for r in bC], .9))} / "
             f"{f(q([r['outcome_ms'] for r in bC], .99))}, ack_hold2 {f(q([r['outcome_ms'] for r in aC], .9))} / "
             f"{f(q([r['outcome_ms'] for r in aC], .99))} ms")

    # S5 ---------------------------------------------------------------- data quality
    L.append("\n## S5. Data quality per UTC hour\n")
    L.append("| UTC hour | rows | valid | joined | other statuses |\n|---|---|---|---|---|")
    for h in sorted({hour(r) for r in rows}):
        rs = [r for r in rows if hour(r) == h]
        st: dict[str, int] = {}
        for r in rs:
            if r["status"] != "valid":
                st[r["status"]] = st.get(r["status"], 0) + 1
        L.append(f"| {h} | {len(rs)} | {sum(1 for r in rs if r['status'] == 'valid')} | "
                 f"{sum(1 for r in rs if r['joined'])} | {', '.join(f'{k} {v}' for k, v in sorted(st.items())) or '-'} |")

    # S6 ---------------------------------------------------------------- comparison with n = 200
    if a.prev_summary:
        L.append("\n## S6. Comparison with the n = 200 run (same estimators)\n")
        new, old = core_estimates(rows), core_estimates(load(a.prev_summary))
        L.append("| quantity | n = 200 run | replication | replication - n = 200 |\n|---|---|---|---|")
        items = [("median base D", lambda e: e["median"][("base", "D")]),
                 ("median ack_hold2 D", lambda e: e["median"][("ack_hold2", "D")]),
                 ("median base C", lambda e: e["median"][("base", "C")]),
                 ("median ack_hold2 C", lambda e: e["median"][("ack_hold2", "C")]),
                 ("H1 difference (ack_hold2 - base, D)", lambda e: e["h1"]),
                 ("base penalty (D - C)", lambda e: e["base_penalty"]),
                 ("ack_hold2 penalty (D - C)", lambda e: e["penalty"]),
                 ("median RTT", lambda e: e["rtt"]),
                 ("H2 excess (penalty - 2 RTT)", lambda e: e["h2_excess"]),
                 ("H3 difference (ack_hold2 - base, C)", lambda e: e["h3"]),
                 ("p90 base D", lambda e: e["p90"]["base"]), ("p90 ack_hold2 D", lambda e: e["p90"]["ack_hold2"]),
                 ("p99 base D", lambda e: e["p99"]["base"]), ("p99 ack_hold2 D", lambda e: e["p99"]["ack_hold2"])]
        for name, g in items:
            L.append(f"| {name} | {f(g(old), 2)} | {f(g(new), 2)} | {f(g(new) - g(old), 2)} |")
    a.out.write_text("\n".join(L) + "\n")
    print(a.out.read_text())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
