#!/usr/bin/env python3
"""Pre-registered analysis of the devbox population test (docs/swarm/PREREG-DEVBOX-POPULATION.md).

    python -I scripts/analyse_devbox_population.py --workers-dir DIR --calibration CAL.db \
        [--sysmon DIR/sysmon.csv] [--json out.json] [--csv-out trials.csv.gz] [--B 2000] [--seed 20270101] [--partial]

DIR holds one SQLite file per parallel worker (w00.db ... w27.db, each written by
``pqbench sweep --worker-id N``).  Every file is opened read-only through ``scripts/analyse_overnight.py``'s
loader (``ao.load_file``); nothing is written to any database.  ``--partial`` is an interim look: it is printed
as NOT CONFIRMATORY.

FROZEN with the pre-registration.  Definitions (all fixed in advance, none data-driven):

* Analysed waves: the waves that are complete (every planned cell holds all repetitions//waves trials of that
  wave) in EVERY worker file.  Warm-up trials are never analysed.
* Measured population: every non-warm-up trial of the analysed waves, failures INCLUDED.
* Excess baseline: median handshake (ms) of the successful analysed trials with no loss attributed
  (ch_lost_count = 0, sf_lost_count = 0, syn_phase_loss = 0) of the same RTT x loss x arm, all workers pooled
  (the definition of scripts/analyse_ackhold2_confirm.py).  It is a fixed constant in every bootstrap.
* excess = handshake - baseline for a successful trial; trial_timeout_s (20 s) - baseline for a failed one.
* Strata: worker x RTT x loss x wave for Q1/Q2 and the per-cell tests (per cell: worker x wave);
  worker x RTT x loss for the conditional medians S1/S2 (their events are too sparse per wave).
  Each bootstrap resample draws, independently per arm, len(stratum) trials with replacement within each
  stratum.
* Q1 statistic: per arm, the mean over strata of the stratum mean excess (strata holding both arms).
  Pass iff the upper 95 % percentile bound of (A2 - B) < 0.
* Q2 statistic: per arm, the 99th percentile (numpy 'linear') of the excess of the pooled measured population.
  Pass iff the upper 95 % percentile bound of (A2 - B) < +50 ms.
* Q1 -> Q2 is a fixed sequence at one-sided alpha 0.05: Q2 is confirmatory only if Q1 passes.
* Secondary family (Holm, alpha 0.05, m = 10): S1 tail-only median A2 < B; S2 co-loss median A2 - B < +100 ms;
  Q1 per cell (4); Q2 per cell (4).  One-sided bootstrap p = (1 + #{diff >= margin}) / (B + 1).
* Validity gate V (single-worker calibration vs the parallel run, per RTT x loss x arm, 8 cells):
    V-med   |median handshake (successful measured trials) parallel - calibration| <= 2 ms;
    V-band  the parallel run's timer-band share (2*RTT + 150 < excess < 900 ms, both runs' excess taken against
            the CALIBRATION baseline so the two are comparable) lies inside the calibration's two-sided
            Clopper-Pearson interval at confidence 1 - 0.05/8.
  V passes iff all 16 checks pass.  If V fails, every verdict is reported with the label
  "PARALLEL DATA COMPROMISED (validity gate failed)".
"""
from __future__ import annotations

import argparse
import gzip
import json
import math
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import analyse_overnight as ao  # noqa: E402

from pqbench.analysis import overnight_stats as ost  # noqa: E402

A2, B = "ack_hold2", "base"
ARMS = (B, A2)
TIMEOUT_MS = 20000.0
ALPHA = 0.05
Q2_MARGIN, S2_MARGIN = 50.0, 100.0
V_MED_MS = 2.0
WORKER_RE = re.compile(r"\bworker_id=(\d+)\b")


# ---- loading -----------------------------------------------------------------------------------


class Data:
    """Compact column arrays of every measured trial of the analysed waves (failures included)."""

    def __init__(self) -> None:
        self.cols: dict[str, list[Any]] = defaultdict(list)

    def add(self, **kw: Any) -> None:
        for k, v in kw.items():
            self.cols[k].append(v)

    def freeze(self) -> dict[str, np.ndarray]:
        out = {k: np.asarray(v) for k, v in self.cols.items()}
        self.cols.clear()
        return out


def _arm(r: ao.Row) -> str:
    return r.t.recovery_arm


def _flags(r: ao.Row) -> tuple[int, int, int]:
    t = r.t
    nl = int(t.ch_lost_count == 0 and t.sf_lost_count == 0 and t.syn_phase_loss is not None and not t.syn_phase_loss)
    to = ao.tail_only(r)
    return nl, (-1 if to is None else int(to)), int(ao.co_loss(r))


def load_workers(workers_dir: Path, partial: bool) -> tuple[dict[str, np.ndarray], dict[str, Any]]:
    files = sorted(workers_dir.glob("w*.db"))
    if not files:
        raise SystemExit(f"no worker databases (w*.db) under {workers_dir}")
    fds = []
    for p in files:
        fd = ao.load_file(p.stem, str(p), include_partial=partial)
        if fd is None:
            raise SystemExit(f"{p}: no run")
        m = WORKER_RE.search(fd.run.notes or "")
        if m is None:
            raise SystemExit(f"{p}: runs.notes carries no worker_id")
        fds.append((int(m.group(1)), fd))
    waves = {fd.waves for _, fd in fds}
    if len(waves) != 1:
        raise SystemExit(f"worker files disagree on waves: {waves}")
    nwaves = waves.pop()
    kept = set(range(nwaves)) if partial else set.intersection(*(set(fd.complete) for _, fd in fds))
    d = Data()
    verif: dict[int, list[Any]] = {}
    meta = {"files": [str(p) for p in files], "waves_planned": nwaves, "waves_analysed": sorted(kept),
            "per_worker_complete": {w: len(fd.complete) for w, fd in fds}, "workers": sorted(w for w, _ in fds),
            "partial_measured_excluded": 0, "run_ids": {w: fd.run_id for w, fd in fds}}
    for w, fd in fds:
        verif[w] = fd.verifications
        for r in fd.all_rows:
            if r.warm:
                continue
            if r.wave not in kept:
                meta["partial_measured_excluded"] += 1
                continue
            nl, to, co = _flags(r)
            d.add(worker=w, rtt=r.rtt, loss=r.loss, arm=_arm(r), wave=r.wave, success=int(r.success and r.hs_ms is not None),
                  hs=(r.hs_ms if (r.success and r.hs_ms is not None) else np.nan), no_loss=nl, tail_only=to, co_loss=co,
                  error=(r.t.error_kind or ""))
        fd.all_rows.clear()
        fd.analysed.clear()
    meta["verifications"] = verif
    return d.freeze(), meta


def load_calibration(path: Path, partial: bool) -> dict[str, np.ndarray]:
    fd = ao.load_file("calibration", str(path), include_partial=partial)
    if fd is None:
        raise SystemExit(f"{path}: no run")
    d = Data()
    keep = fd.kept_waves
    for r in fd.all_rows:
        if r.warm or r.wave not in keep:
            continue
        nl, to, co = _flags(r)
        d.add(worker=-1, rtt=r.rtt, loss=r.loss, arm=_arm(r), wave=r.wave, success=int(r.success and r.hs_ms is not None),
              hs=(r.hs_ms if (r.success and r.hs_ms is not None) else np.nan), no_loss=nl, tail_only=to, co_loss=co,
              error=(r.t.error_kind or ""))
    return d.freeze()


def baselines(D: dict[str, np.ndarray]) -> dict[tuple[int, float, str], float]:
    out = {}
    ok = (D["success"] == 1) & (D["no_loss"] == 1)
    for rtt in np.unique(D["rtt"]):
        for loss in np.unique(D["loss"]):
            for arm in ARMS:
                m = ok & (D["rtt"] == rtt) & (D["loss"] == loss) & (D["arm"] == arm)
                if m.any():
                    out[(int(rtt), float(loss), arm)] = float(np.median(D["hs"][m]))
    return out


def excess(D: dict[str, np.ndarray], base: dict[tuple[int, float, str], float]) -> np.ndarray:
    b = np.array([base.get((int(r), float(l), a), np.nan) for r, l, a in zip(D["rtt"], D["loss"], D["arm"])])
    return np.where(D["success"] == 1, D["hs"] - b, TIMEOUT_MS - b)


# ---- stratified bootstrap -----------------------------------------------------------------------


class Strat:
    """Pre-indexed strata of one arm's values, for fast vectorised within-stratum resampling."""

    def __init__(self, values: np.ndarray, labels: np.ndarray) -> None:
        order = np.argsort(labels, kind="stable")
        self.v = values[order]
        lab = labels[order]
        self.keys, self.start, self.size = np.unique(lab, return_index=True, return_counts=True)
        self.rep_start = np.repeat(self.start, self.size)
        self.rep_size = np.repeat(self.size, self.size)
        self.sid = np.repeat(np.arange(len(self.keys)), self.size)

    def sample(self, rng: np.random.Generator) -> np.ndarray:
        idx = self.rep_start + (rng.random(self.v.size) * self.rep_size).astype(np.int64)
        return self.v[idx]

    def strat_mean(self, vals: np.ndarray, keep: np.ndarray) -> float:
        sums = np.bincount(self.sid, weights=vals, minlength=len(self.keys))
        return float(np.mean(sums[keep] / self.size[keep]))


def _labels(D: dict[str, np.ndarray], m: np.ndarray, fields: tuple[str, ...]) -> np.ndarray:
    parts = [D[f][m].astype(str) for f in fields]
    out = parts[0].astype(object)
    for p in parts[1:]:
        out = out + "|" + p
    return out.astype(str)


def boot_compare(D: dict[str, np.ndarray], x: np.ndarray, sel: np.ndarray, fields: tuple[str, ...], stat: str,
                 B_: int, seed: int, name: str) -> dict[str, Any]:
    """A2 - B on ``stat`` ('smean' | 'p99' | 'median'), each arm resampled within ``fields`` strata."""
    mA = sel & (D["arm"] == A2) & np.isfinite(x)
    mB = sel & (D["arm"] == B) & np.isfinite(x)
    if not mA.any() or not mB.any():
        return {"name": name, "evaluable": False, "nA": int(mA.sum()), "nB": int(mB.sum())}
    sA, sB = Strat(x[mA], _labels(D, mA, fields)), Strat(x[mB], _labels(D, mB, fields))
    common = np.intersect1d(sA.keys, sB.keys)
    kA, kB = np.isin(sA.keys, common), np.isin(sB.keys, common)

    def value(s: Strat, vals: np.ndarray, keep: np.ndarray) -> float:
        if stat == "smean":
            return s.strat_mean(vals, keep)
        if stat == "p99":
            return float(np.percentile(vals, 99, method="linear"))
        return float(np.median(vals))

    estA, estB = value(sA, sA.v, kA), value(sB, sB.v, kB)
    rng = np.random.default_rng(ost.seed_for(seed, name))
    diffs = np.empty(B_)
    for i in range(B_):
        diffs[i] = value(sA, sA.sample(rng), kA) - value(sB, sB.sample(rng), kB)
    return {"name": name, "evaluable": True, "stat": stat, "A2": estA, "B": estB, "diff": estA - estB,
            "lo95": float(np.quantile(diffs, 0.05)), "ub95": float(np.quantile(diffs, 0.95)),
            "nA": int(mA.sum()), "nB": int(mB.sum()), "strata": int(len(common)), "diffs": diffs}


def p_one_sided(res: dict[str, Any], margin: float) -> float:
    if not res.get("evaluable"):
        return 1.0
    d = res["diffs"]
    return float((1 + np.sum(d >= margin)) / (d.size + 1))


# ---- report -------------------------------------------------------------------------------------


def fmt(x: float | None, nd: int = 1) -> str:
    return "-" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.{nd}f}"


def cells_of(D: dict[str, np.ndarray]) -> list[tuple[int, float]]:
    return sorted({(int(r), float(l)) for r, l in zip(D["rtt"], D["loss"])})


def validity_gate(P: dict[str, np.ndarray], C: dict[str, np.ndarray]) -> tuple[bool, list[list[Any]], dict[str, Any]]:
    cbase = baselines(C)
    xP, xC = excess(P, cbase), excess(C, cbase)
    rows, checks = [], {}
    conf = 1 - ALPHA / 8
    ok_all = True
    for rtt, loss in cells_of(C):
        for arm in ARMS:
            mp = (P["rtt"] == rtt) & (P["loss"] == loss) & (P["arm"] == arm)
            mc = (C["rtt"] == rtt) & (C["loss"] == loss) & (C["arm"] == arm)
            hp = P["hs"][mp & (P["success"] == 1)]
            hc = C["hs"][mc & (C["success"] == 1)]
            if hp.size == 0 or hc.size == 0:
                rows.append([rtt, loss, arm, "-", "-", "-", "not evaluable", "-", "-", "not evaluable"])
                ok_all = False
                continue
            dmed = float(np.median(hp) - np.median(hc))
            med_ok = abs(dmed) <= V_MED_MS
            kc, nc = ost.band_share(list(xC[mc]), rtt)
            kp, np_ = ost.band_share(list(xP[mp]), rtt)
            lo, hi = ost.clopper_pearson(kc, nc, conf)
            sp = kp / np_ if np_ else float("nan")
            band_ok = lo <= sp <= hi
            ok_all &= med_ok and band_ok
            rows.append([rtt, loss, arm, fmt(float(np.median(hc)), 2), fmt(float(np.median(hp)), 2), f"{dmed:+.2f}",
                         "pass" if med_ok else "FAIL", f"{kc}/{nc} [{100*lo:.2f}, {100*hi:.2f}] %",
                         f"{kp}/{np_} = {100*sp:.2f} %", "pass" if band_ok else "FAIL"])
            checks[f"{rtt}/{loss:g}/{arm}"] = {"dmed": dmed, "med_ok": med_ok, "band_cal": [kc, nc, lo, hi],
                                               "band_par": [kp, np_], "band_ok": band_ok}
    return ok_all, rows, checks


def sysmon_summary(path: Path) -> list[list[Any]]:
    """Per CPU: mean softirq and busy share over the run (jiffy deltas), plus the load-average range."""
    if not path.is_file():
        return []
    first: dict[int, list[int]] = {}
    last: dict[int, list[int]] = {}
    loads = []
    with open(path) as fh:
        next(fh)
        for line in fh:
            p = line.strip().split(",")
            if len(p) < 11:
                continue
            cpu = int(p[3])
            vals = [int(v) for v in p[4:11]]
            first.setdefault(cpu, vals)
            last[cpu] = vals
            loads.append(float(p[1]))
    out = []
    for cpu in sorted(last):
        d = [b - a for a, b in zip(first[cpu], last[cpu])]
        tot = sum(d) or 1
        user, nice, system, idle, iowait, irq, softirq = d
        out.append([cpu, f"{100*softirq/tot:.2f}", f"{100*(tot-idle-iowait)/tot:.1f}"])
    if loads:
        out.append(["load1", f"min {min(loads):.2f}", f"max {max(loads):.2f} mean {sum(loads)/len(loads):.2f}"])
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers-dir", required=True, type=Path)
    ap.add_argument("--calibration", type=Path, default=None)
    ap.add_argument("--sysmon", type=Path, default=None)
    ap.add_argument("--json", type=Path, default=None)
    ap.add_argument("--csv-out", type=Path, default=None, help="per-trial compact CSV.gz of the analysed population")
    ap.add_argument("--B", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=20270101)
    ap.add_argument("--partial", action="store_true")
    a = ap.parse_args()

    P, meta = load_workers(a.workers_dir, a.partial)
    base = baselines(P)
    x = excess(P, base)
    n = x.size
    fails = int(np.sum(P["success"] == 0))
    out: dict[str, Any] = {"meta": {k: v for k, v in meta.items() if k != "verifications"}, "baselines":
                           {f"{k[0]}/{k[1]:g}/{k[2]}": v for k, v in base.items()}}
    print("# Devbox population test: pre-registered analysis\n")
    if a.partial:
        print("**--partial: interim look, NOT CONFIRMATORY**\n")
    print(f"Workers: {len(meta['workers'])} ({', '.join(map(str, meta['workers']))}). Waves analysed (complete in every "
          f"worker): {len(meta['waves_analysed'])} of {meta['waves_planned']}. Measured trials analysed: {n:,} "
          f"(failed: {fails:,}); measured trials in partial waves excluded: {meta['partial_measured_excluded']:,}.\n")
    print("Excess baselines (median no-loss handshake, ms): "
          + ", ".join(f"{k[2]}@{k[0]}/{k[1]:g}%={v:.2f}" for k, v in sorted(base.items())) + "\n")

    # validity gate
    v_ok: bool | None = None
    if a.calibration is not None and a.calibration.is_file():
        C = load_calibration(a.calibration, a.partial)
        v_ok, vrows, vchecks = validity_gate(P, C)
        out["validity"] = {"pass": v_ok, "checks": vchecks, "calibration_n": int(C["arm"].size)}
        print(f"## Validity gate V (single-worker calibration, n = {C['arm'].size:,}, vs the parallel run)\n")
        print(ao.table(["RTT", "loss %", "arm", "cal median", "par median", "diff ms", "V-med (+-2 ms)",
                        f"cal band share, {100*(1-ALPHA/8):.2f} % CI", "par band share", "V-band"], vrows))
        print(f"\n**V: {'PASS' if v_ok else 'FAIL: PARALLEL DATA COMPROMISED (validity gate failed)'}**\n")
    else:
        print("## Validity gate V\n\nnot evaluable: no calibration database given\n")
    label = "" if v_ok else " (PARALLEL DATA COMPROMISED)" if v_ok is False else " (validity not evaluated)"

    allm = np.ones(n, dtype=bool)
    S4 = ("worker", "rtt", "loss", "wave")
    q1 = boot_compare(P, x, allm, S4, "smean", a.B, a.seed, "Q1")
    q2 = boot_compare(P, x, allm, S4, "p99", a.B, a.seed, "Q2")
    q1_pass = q1["evaluable"] and q1["ub95"] < 0
    q2_pass = q2["evaluable"] and q2["ub95"] < Q2_MARGIN
    print("## Primary (fixed sequence Q1 -> Q2, one-sided alpha 0.05)" + label + "\n")
    prim = [
        ["Q1", "stratified mean excess, failures at 20 s: A2 < B", fmt(q1.get("A2")), fmt(q1.get("B")), fmt(q1.get("diff")),
         fmt(q1.get("ub95")), f"{p_one_sided(q1, 0):.4f}", "PASS" if q1_pass else "FAIL"],
        ["Q2", "p99 excess, failures at 20 s: A2 - B < +50 ms", fmt(q2.get("A2")), fmt(q2.get("B")), fmt(q2.get("diff")),
         fmt(q2.get("ub95")), f"{p_one_sided(q2, Q2_MARGIN):.4f}",
         ("PASS" if q2_pass else "FAIL") if q1_pass else f"not reached ({'pass' if q2_pass else 'fail'}, exploratory)"],
    ]
    print(ao.table(["test", "statistic", "A2", "B", "A2 - B", "upper 95 %", "p", "verdict"], prim))
    print(f"\nn per arm: A2 {q1.get('nA', 0):,}, B {q1.get('nB', 0):,}; strata {q1.get('strata', 0):,}; B = {a.B}.\n")

    # secondary Holm family
    S3 = ("worker", "rtt", "loss")
    to, co = P["tail_only"] == 1, P["co_loss"] == 1
    succ = P["success"] == 1
    sec = {"S1": (boot_compare(P, x, to & succ, S3, "median", a.B, a.seed, "S1"), 0.0,
                  "tail-only median excess A2 < B"),
           "S2": (boot_compare(P, x, co & succ, S3, "median", a.B, a.seed, "S2"), S2_MARGIN,
                  "co-loss median excess A2 - B < +100 ms")}
    for rtt, loss in cells_of(P):
        m = (P["rtt"] == rtt) & (P["loss"] == loss)
        sec[f"Q1@{rtt}/{loss:g}"] = (boot_compare(P, x, m, ("worker", "wave"), "smean", a.B, a.seed, f"Q1@{rtt}/{loss:g}"),
                                     0.0, f"Q1 in cell RTT {rtt} / GE {loss:g} %")
    for rtt, loss in cells_of(P):
        m = (P["rtt"] == rtt) & (P["loss"] == loss)
        sec[f"Q2@{rtt}/{loss:g}"] = (boot_compare(P, x, m, ("worker", "wave"), "p99", a.B, a.seed, f"Q2@{rtt}/{loss:g}"),
                                     Q2_MARGIN, f"Q2 in cell RTT {rtt} / GE {loss:g} %")
    pv = {k: p_one_sided(r, mg) for k, (r, mg, _) in sec.items()}
    hol = ost.holm(pv, ALPHA)
    print(f"## Secondary (one Holm family, m = {len(sec)}, alpha 0.05){label}\n")
    srows = []
    for k, (r, mg, txt) in sec.items():
        srows.append([k, txt, f"{r.get('nA', 0):,} / {r.get('nB', 0):,}", fmt(r.get("A2")), fmt(r.get("B")), fmt(r.get("diff")),
                      fmt(r.get("ub95")), f"{pv[k]:.4f}", f"{hol[k]['p_adj']:.4f}",
                      ("PASS" if hol[k]["reject"] else "FAIL") if r.get("evaluable") else "not evaluable"])
    print(ao.table(["test", "hypothesis", "n A2 / B", "A2", "B", "A2 - B", "upper 95 %", "p", "Holm p", "verdict"], srows))
    print("\nack_hold2 vs rto_low: not evaluable (rto_low was not run: kernel 6.12 lacks TCP_RTO_MIN_US; see the "
          "pre-registration).\n")

    # descriptive
    print("## Descriptive (no test)\n")
    drows = []
    for rtt, loss in cells_of(P) + [(None, None)]:
        for arm in ARMS:
            m = P["arm"] == arm
            if rtt is not None:
                m &= (P["rtt"] == rtt) & (P["loss"] == loss)
            xs = x[m]
            nf = int(np.sum(m & ~succ))
            drows.append([rtt or "all", "all" if loss is None else f"{loss:g}", arm, f"{int(m.sum()):,}", nf,
                          fmt(float(np.median(xs))), fmt(float(np.percentile(xs, 90))), fmt(float(np.percentile(xs, 99))),
                          fmt(float(np.mean(xs))), f"{int(np.sum(m & to)):,} / {fmt(float(np.median(x[m & to & succ])) if np.any(m & to & succ) else None, 0)}",
                          f"{int(np.sum(m & co)):,} / {fmt(float(np.median(x[m & co & succ])) if np.any(m & co & succ) else None, 0)}",
                          f"{100*ost.band_share(list(x[m]), rtt)[0]/max(1, int(m.sum())):.2f} %" if rtt else "-"])
    print(ao.table(["RTT", "loss %", "arm", "n", "failed", "median", "p90", "p99", "mean", "tail-only n / median",
                    "co-loss n / median", "timer band"], drows))
    errs = defaultdict(int)
    for arm, e, s in zip(P["arm"], P["error"], P["success"]):
        if not s:
            errs[(arm, e)] += 1
    print("\nFailures by arm and error kind: " + (", ".join(f"{a_}:{e or '?'}={c}" for (a_, e), c in sorted(errs.items()))
                                                 or "none") + "\n")

    # per worker
    print("## Per worker (descriptive)\n")
    wrows = []
    for w in meta["workers"]:
        m = P["worker"] == w
        vs = meta["verifications"].get(w, [])
        by_rtt = defaultdict(list)
        for v in vs:
            if v.rtt_median_ms is not None:
                by_rtt[int(round(v.configured_rtt_ms))].append(v.rtt_median_ms)
        wrows.append([w, f"{int(m.sum()):,}", int(np.sum(m & ~succ)), fmt(float(np.mean(x[m & (P['arm'] == B)])) if np.any(m & (P['arm'] == B)) else None),
                      fmt(float(np.mean(x[m & (P['arm'] == A2)])) if np.any(m & (P['arm'] == A2)) else None),
                      f"{len(vs)} / {sum(1 for v in vs if v.ok)}",
                      "; ".join(f"{r}: {min(v):.2f}-{max(v):.2f}" for r, v in sorted(by_rtt.items()))])
    print(ao.table(["worker", "n", "failed", "mean excess B", "mean excess A2", "RTT checks / ok", "measured RTT median range (ms)"],
                   wrows))
    if a.sysmon is not None:
        sm = sysmon_summary(a.sysmon)
        if sm:
            print("\nCPU softirq and busy share over the run (from sysmon.csv; workers on CPUs 4-31):\n")
            print(ao.table(["cpu", "softirq %", "busy %"], sm))
    print()

    out["primary"] = {k: {kk: vv for kk, vv in r.items() if kk != "diffs"} for k, r in (("Q1", q1), ("Q2", q2))}
    out["primary"]["Q1"]["pass"], out["primary"]["Q2"]["pass"] = bool(q1_pass), bool(q2_pass)
    out["primary"]["Q2"]["confirmatory"] = bool(q1_pass)
    out["secondary"] = {k: {**{kk: vv for kk, vv in r.items() if kk != "diffs"}, "p": pv[k], **hol[k]}
                        for k, (r, _, _) in sec.items()}
    if a.json:
        a.json.write_text(json.dumps(out, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o)))
    if a.csv_out:
        with gzip.open(a.csv_out, "wt") as fh:
            fh.write("worker,rtt_ms,loss_pct,arm,wave,success,handshake_ms,no_loss,tail_only,co_loss,excess_ms,error_kind\n")
            for i in range(n):
                hs = P["hs"][i]
                fh.write(f"{P['worker'][i]},{P['rtt'][i]},{P['loss'][i]:g},{P['arm'][i]},{P['wave'][i]},{P['success'][i]},"
                         f"{'' if math.isnan(hs) else f'{hs:.3f}'},{P['no_loss'][i]},{P['tail_only'][i]},{P['co_loss'][i]},"
                         f"{x[i]:.3f},{P['error'][i]}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
