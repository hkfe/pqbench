#!/usr/bin/env python3
"""Pre-registered analysis of the srv_trailer lab test (docs/swarm/PREREG-SRV-TRAILER.md).

    python -I scripts/analyse_srv_trailer.py --workers-dir DIR --calibration CAL.db \
        [--json out.json] [--csv-out trials.csv.gz] [--B 2000] [--seed 20270102] [--partial]

DIR holds one SQLite file per parallel worker (w00.db ... w27.db, each written by ``pqbench sweep --worker-id N``
with sweep-srv-trailer.yaml).  Every file is opened READ-ONLY through ``ResultRepository.open_read_only``; nothing
is written to any database.  ``--partial`` is an interim look, printed as NOT CONFIRMATORY.

FROZEN with the pre-registration.  Definitions (all fixed in advance, none data-driven):

* Conditions (cells are RTT x condition x arm, RTT 20 / 100 ms, arms base / srv_trailer):
    forced  = drop_target srv_tail at 0 % loss (the server flight's last segment is stolen once);
    nodrop  = drop_target none at 0 % loss;
    ge2     = drop_target none at Gilbert-Elliott 2 %, mean burst 2.
* Analysed waves: the waves complete (every planned cell holds all repetitions//waves trials of that wave) in
  EVERY worker file.  Warm-up trials are never analysed.  Failures are INCLUDED, imputed at the 20 s timeout.
* Baseline (per RTT): the median handshake (ms) of the successful analysed BASE-arm nodrop trials, all workers
  pooled.  One constant per RTT, shared by both arms (so a trailer cost would show up in its excess).
* excess = handshake - baseline(RTT) for a successful trial; 20,000 ms - baseline(RTT) for a failed one.
* Bootstrap: B = 2000, seed 20270102 combined with a CRC of the test name (ost.seed_for); each arm resampled
  independently within strata worker x wave (the calibration has one worker).
* H1 (per RTT, forced): median excess, srv_trailer - base < 0.  One-sided p = (1 + #{diff >= 0}) / (B + 1);
  Holm across the two RTTs at alpha 0.05.  H1 passes iff BOTH RTTs are rejected.
* H2 (per RTT, nodrop; evaluated confirmatorily only if H1 passes): TOST, median excess srv_trailer - base
  within +-1 ms: the 90 % percentile interval [q05, q95] of the bootstrap difference lies inside (-1, +1).
  H2 passes iff it does at BOTH RTTs.
* H3 (per RTT, forced, srv_trailer only; confirmatory only if H2 passes): the upper 95 % bootstrap bound (q95)
  of the srv_trailer median excess <= 1.5 * RTT + 20 ms (50 ms at RTT 20, 170 ms at RTT 100).  Passes iff at
  BOTH RTTs.
* Manipulation check M (on the forced and nodrop cells, where the capture is exact):
    M1  srv_trailer: share of analysed trials with srv_trailer_wire_frames >= 1 (the 23-byte record rode alone
        in a captured frame) >= 95 %, pooled over both RTTs and both conditions.  A missing capture counts as
        a miss.
    M2  base: zero analysed trials with srv_trailer_wire_records >= 1.
  If M fails, every verdict is still printed, labelled "MANIPULATION CHECK FAILED", and no claim is made that
  the effect comes from the trailer leaving as its own segment.
* Secondary S (per RTT, ge2; one Holm family, m = 2): stratified mean excess (mean over worker x wave strata of
  the stratum means), srv_trailer - base < 0, one-sided p as H1.  Plus descriptive statistics.
* Validity gate V (single-worker calibration vs the parallel run, all 12 RTT x condition x arm cells):
  |median handshake of the successful measured trials, parallel - calibration| <= 2 ms in every cell.  If V
  fails, every verdict is labelled "PARALLEL DATA COMPROMISED (validity gate failed)".
"""
from __future__ import annotations

import argparse
import gzip
import itertools
import json
import math
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np

from pqbench.analysis import overnight_stats as ost
from pqbench.storage import ResultRepository

B_ARM, T_ARM = "base", "srv_trailer"
ARMS = (B_ARM, T_ARM)
CONDS = ("forced", "nodrop", "ge2")
RTTS = (20, 100)
TIMEOUT_MS = 20000.0
ALPHA = 0.05
TOST_MS = 1.0
V_MED_MS = 2.0
M1_MIN = 0.95
WORKER_RE = re.compile(r"\bworker_id=(\d+)\b")


def h3_bound(rtt: int) -> float:
    return 1.5 * rtt + 20.0


def cond_of(loss: float, drop: str) -> str | None:
    if drop == "srv_tail" and loss == 0:
        return "forced"
    if drop == "none" and loss == 0:
        return "nodrop"
    if drop == "none" and loss == 2:
        return "ge2"
    return None


# ---- loading -----------------------------------------------------------------------------------


def planned_cells(cfg: dict[str, Any]) -> list[tuple]:
    out = []
    for lat, loss, drop, kex, arm in itertools.product(cfg.get("latencies_ms", []), cfg.get("losses_pct", [0]),
                                                       cfg.get("drop_targets") or ["none"], cfg.get("kex_configs", []),
                                                       cfg.get("recovery_arms", ["base"])):
        if drop != "none" and float(loss) != 0:
            continue  # the planner never combines a forced drop with random loss (SweepConfig.profiles)
        out.append((int(round(lat)), float(loss), drop, kex, arm))
    return out


def load_db(path: Path) -> tuple[Any, list[Any], list[Any], dict[str, Any]]:
    with ResultRepository.open_read_only(path) as repo:
        rid = repo.latest_run_id()
        if rid is None:
            raise SystemExit(f"{path}: no run")
        run = repo.get_run(rid)
        trials = repo.fetch_trials(rid, include_warmup=True)
        verifs = repo.fetch_profile_verifications(rid)
    return run, trials, verifs, json.loads(run.sweep_config_json)


COLS = ("worker", "rtt", "cond", "arm", "wave", "success", "hs", "wire_frames", "wire_records", "srv_records",
        "drop_done", "sf_tail_lost", "sf_mode", "error")


def to_rows(worker: int, trials: list[Any], cfg: dict[str, Any], reps: int, partial: bool,
            keep: set[int] | None) -> tuple[dict[str, list[Any]], list[int], int]:
    waves = int(cfg.get("waves", 1) or 1)
    key = lambda t: (int(round(t.latency_ms)), float(t.loss_pct), t.drop_target or "none", t.kex_group,  # noqa: E731
                     t.recovery_arm)
    complete = ost.complete_waves(((key(t), t.repetition_index) for t in trials), planned_cells(cfg), reps, waves)
    if keep is None:
        keep = set(range(waves)) if partial else set(complete)
    cols: dict[str, list[Any]] = defaultdict(list)
    excluded = 0
    for t in trials:
        if t.is_warmup:
            continue
        wave = ost.wave_of(t.repetition_index, reps, waves)
        if wave not in keep:
            excluded += 1
            continue
        cond = cond_of(float(t.loss_pct), t.drop_target or "none")
        if cond is None:
            continue
        ok = bool(t.success and t.handshake_ns)
        vals = (worker, int(round(t.latency_ms)), cond, t.recovery_arm, wave, int(ok),
                (t.handshake_ns / 1e6) if ok else np.nan,
                -1 if t.srv_trailer_wire_frames is None else int(t.srv_trailer_wire_frames),
                -1 if t.srv_trailer_wire_records is None else int(t.srv_trailer_wire_records),
                -1 if t.srv_trailer_records is None else int(t.srv_trailer_records),
                -1 if t.drop_done is None else int(t.drop_done),
                -1 if t.sf_tail_lost is None else int(t.sf_tail_lost),
                t.sf_recovery_mode or "", t.error_kind or "")
        for c, v in zip(COLS, vals):
            cols[c].append(v)
    return cols, complete, excluded


def freeze(cols: dict[str, list[Any]]) -> dict[str, np.ndarray]:
    return {k: np.asarray(cols.get(k, [])) for k in COLS}


def load_workers(d: Path, partial: bool) -> tuple[dict[str, np.ndarray], dict[str, Any]]:
    files = sorted(d.glob("w*.db"))
    if not files:
        raise SystemExit(f"no worker databases (w*.db) under {d}")
    loaded = []
    for p in files:
        run, trials, verifs, cfg = load_db(p)
        m = WORKER_RE.search(run.notes or "")
        if m is None:
            raise SystemExit(f"{p}: runs.notes carries no worker_id")
        loaded.append((int(m.group(1)), run, trials, verifs, cfg))
    waves = {int(c.get("waves", 1) or 1) for *_, c in loaded}
    if len(waves) != 1:
        raise SystemExit(f"worker files disagree on waves: {waves}")
    nwaves = waves.pop()
    completes = {}
    for w, run, trials, _, cfg in loaded:
        _, completes[w], _ = to_rows(w, trials, cfg, int(run.repetitions), partial, set())
    keep = set(range(nwaves)) if partial else set.intersection(*(set(c) for c in completes.values()))
    allc: dict[str, list[Any]] = defaultdict(list)
    excluded = 0
    verif = {}
    for w, run, trials, verifs, cfg in loaded:
        cols, _, ex = to_rows(w, trials, cfg, int(run.repetitions), partial, keep)
        excluded += ex
        for k, v in cols.items():
            allc[k].extend(v)
        verif[w] = verifs
    meta = {"files": [str(p) for p in files], "waves_planned": nwaves, "waves_analysed": sorted(keep),
            "per_worker_complete": {w: len(c) for w, c in completes.items()}, "workers": sorted(completes),
            "partial_measured_excluded": excluded}
    return freeze(allc), {**meta, "verifications": verif}


def load_calibration(path: Path, partial: bool) -> dict[str, np.ndarray]:
    run, trials, _, cfg = load_db(path)
    cols, _, _ = to_rows(-1, trials, cfg, int(run.repetitions), partial, None)
    return freeze(cols)


def baselines(D: dict[str, np.ndarray]) -> dict[int, float]:
    out = {}
    for rtt in RTTS:
        m = (D["success"] == 1) & (D["arm"] == B_ARM) & (D["cond"] == "nodrop") & (D["rtt"] == rtt)
        if m.any():
            out[rtt] = float(np.median(D["hs"][m]))
    return out


def excess(D: dict[str, np.ndarray], base: dict[int, float]) -> np.ndarray:
    b = np.array([base.get(int(r), np.nan) for r in D["rtt"]])
    return np.where(D["success"] == 1, D["hs"] - b, TIMEOUT_MS - b)


# ---- stratified bootstrap -----------------------------------------------------------------------


class Strat:
    """Pre-indexed strata of one arm's values, for vectorised within-stratum resampling."""

    def __init__(self, values: np.ndarray, labels: np.ndarray) -> None:
        order = np.argsort(labels, kind="stable")
        self.v = values[order]
        self.keys, self.start, self.size = np.unique(labels[order], return_index=True, return_counts=True)
        self.rep_start = np.repeat(self.start, self.size)
        self.rep_size = np.repeat(self.size, self.size)
        self.sid = np.repeat(np.arange(len(self.keys)), self.size)

    def sample(self, rng: np.random.Generator) -> np.ndarray:
        return self.v[self.rep_start + (rng.random(self.v.size) * self.rep_size).astype(np.int64)]

    def strat_mean(self, vals: np.ndarray) -> float:
        sums = np.bincount(self.sid, weights=vals, minlength=len(self.keys))
        return float(np.mean(sums / self.size))


def _labels(D: dict[str, np.ndarray], m: np.ndarray) -> np.ndarray:
    return np.char.add(np.char.add(D["worker"][m].astype(str), "|"), D["wave"][m].astype(str))


def _stat(s: Strat, vals: np.ndarray, stat: str) -> float:
    return s.strat_mean(vals) if stat == "smean" else float(np.median(vals))


def boot_diff(D: dict[str, np.ndarray], x: np.ndarray, sel: np.ndarray, stat: str, B_: int, seed: int,
              name: str) -> dict[str, Any]:
    """srv_trailer - base on ``stat`` ('median' | 'smean'), each arm resampled within worker x wave strata."""
    mT, mB = sel & (D["arm"] == T_ARM), sel & (D["arm"] == B_ARM)
    if not mT.any() or not mB.any():
        return {"name": name, "evaluable": False, "nT": int(mT.sum()), "nB": int(mB.sum())}
    sT, sB = Strat(x[mT], _labels(D, mT)), Strat(x[mB], _labels(D, mB))
    eT, eB = _stat(sT, sT.v, stat), _stat(sB, sB.v, stat)
    rng = np.random.default_rng(ost.seed_for(seed, name))
    diffs = np.array([_stat(sT, sT.sample(rng), stat) - _stat(sB, sB.sample(rng), stat) for _ in range(B_)])
    return {"name": name, "evaluable": True, "stat": stat, "T": eT, "B": eB, "diff": eT - eB,
            "q05": float(np.quantile(diffs, 0.05)), "q95": float(np.quantile(diffs, 0.95)),
            "nT": int(mT.sum()), "nB": int(mB.sum()), "diffs": diffs}


def boot_one(D: dict[str, np.ndarray], x: np.ndarray, sel: np.ndarray, B_: int, seed: int, name: str) -> dict[str, Any]:
    m = sel & (D["arm"] == T_ARM)
    if not m.any():
        return {"name": name, "evaluable": False, "n": 0}
    s = Strat(x[m], _labels(D, m))
    rng = np.random.default_rng(ost.seed_for(seed, name))
    meds = np.array([float(np.median(s.sample(rng))) for _ in range(B_)])
    return {"name": name, "evaluable": True, "median": float(np.median(s.v)), "q95": float(np.quantile(meds, 0.95)),
            "n": int(m.sum())}


def p_one_sided(res: dict[str, Any], margin: float = 0.0) -> float:
    if not res.get("evaluable"):
        return 1.0
    d = res["diffs"]
    return float((1 + np.sum(d >= margin)) / (d.size + 1))


# ---- report -------------------------------------------------------------------------------------


def fmt(x: float | None, nd: int = 1) -> str:
    return "-" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.{nd}f}"


def table(head: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def validity_gate(P: dict[str, np.ndarray], C: dict[str, np.ndarray]) -> tuple[bool, list[list[Any]]]:
    rows, ok_all = [], True
    for rtt in RTTS:
        for cond in CONDS:
            for arm in ARMS:
                sel = lambda D: (D["rtt"] == rtt) & (D["cond"] == cond) & (D["arm"] == arm) & (D["success"] == 1)  # noqa: E731
                hp, hc = P["hs"][sel(P)], C["hs"][sel(C)]
                if hp.size == 0 or hc.size == 0:
                    rows.append([rtt, cond, arm, hc.size, hp.size, "-", "-", "-", "not evaluable"])
                    ok_all = False
                    continue
                d = float(np.median(hp) - np.median(hc))
                ok = abs(d) <= V_MED_MS
                ok_all &= ok
                rows.append([rtt, cond, arm, f"{hc.size:,}", f"{hp.size:,}", fmt(float(np.median(hc)), 2),
                             fmt(float(np.median(hp)), 2), f"{d:+.2f}", "pass" if ok else "FAIL"])
    return ok_all, rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers-dir", required=True, type=Path)
    ap.add_argument("--calibration", type=Path, default=None)
    ap.add_argument("--json", type=Path, default=None)
    ap.add_argument("--csv-out", type=Path, default=None)
    ap.add_argument("--B", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=20270102)
    ap.add_argument("--partial", action="store_true")
    a = ap.parse_args()

    P, meta = load_workers(a.workers_dir, a.partial)
    base = baselines(P)
    x = excess(P, base)
    n = int(x.size)
    succ = P["success"] == 1
    out: dict[str, Any] = {"meta": {k: v for k, v in meta.items() if k != "verifications"},
                           "baselines": {str(k): v for k, v in base.items()}}
    print("# srv_trailer lab test: pre-registered analysis\n")
    if a.partial:
        print("**--partial: interim look, NOT CONFIRMATORY**\n")
    print(f"Workers: {len(meta['workers'])}. Waves analysed (complete in every worker): {len(meta['waves_analysed'])} "
          f"of {meta['waves_planned']}. Measured trials analysed: {n:,} (failed: {int((~succ).sum()):,}); measured "
          f"trials in incomplete waves excluded: {meta['partial_measured_excluded']:,}.\n")
    print("Baselines (median handshake of successful base no-drop trials, ms): "
          + ", ".join(f"RTT {k}: {v:.2f}" for k, v in sorted(base.items())) + "\n")

    labels: list[str] = []
    # ---- validity gate V
    v_ok: bool | None = None
    if a.calibration is not None and a.calibration.is_file():
        C = load_calibration(a.calibration, a.partial)
        v_ok, vrows = validity_gate(P, C)
        out["validity"] = {"pass": v_ok, "calibration_n": int(C["arm"].size)}
        print(f"## Validity gate V (single-worker calibration, n = {C['arm'].size:,})\n")
        print(table(["RTT", "condition", "arm", "n cal", "n par", "cal median", "par median", "diff ms", "V (+-2 ms)"],
                    vrows))
        print(f"\n**V: {'PASS' if v_ok else 'FAIL: PARALLEL DATA COMPROMISED (validity gate failed)'}**\n")
    else:
        print("## Validity gate V\n\nnot evaluable: no calibration database given\n")
    if v_ok is False:
        labels.append("PARALLEL DATA COMPROMISED (validity gate failed)")
    elif v_ok is None:
        labels.append("validity not evaluated")

    # ---- manipulation check M
    mc = np.isin(P["cond"], ("forced", "nodrop"))
    mT, mB = mc & (P["arm"] == T_ARM), mc & (P["arm"] == B_ARM)
    alone = int(np.sum(mT & (P["wire_frames"] >= 1)))
    nT = int(mT.sum())
    share = alone / nT if nT else float("nan")
    m1 = nT > 0 and share >= M1_MIN
    base_hits = int(np.sum(mB & (P["wire_records"] >= 1)))
    m2 = int(mB.sum()) > 0 and base_hits == 0
    m_ok = bool(m1 and m2)
    print("## Manipulation check M (forced + no-drop cells)\n")
    mrows = []
    for rtt in RTTS:
        for cond in ("forced", "nodrop"):
            s = (P["rtt"] == rtt) & (P["cond"] == cond)
            t, b = s & (P["arm"] == T_ARM), s & (P["arm"] == B_ARM)
            mrows.append([rtt, cond, f"{int(np.sum(t & (P['wire_frames'] >= 1))):,} / {int(t.sum()):,}",
                          f"{int(np.sum(t & (P['wire_records'] >= 1))):,}", f"{int(np.sum(t & (P['srv_records'] == 1))):,}",
                          f"{int(np.sum(t & (P['wire_frames'] < 0))):,}", f"{int(np.sum(b & (P['wire_records'] >= 1))):,} / {int(b.sum()):,}",
                          f"{int(np.sum(b & (P['srv_records'] >= 0))):,}"])
    print(table(["RTT", "condition", "T: trailer alone in a frame / n", "T: trailer record seen",
                 "T: server reported 1 record", "T: no capture", "B: 23-B record seen / n", "B: trailer block present"],
                mrows))
    print(f"\nM1: {alone:,} / {nT:,} = {100*share:.2f} % of srv_trailer trials (threshold 95 %): "
          f"{'pass' if m1 else 'FAIL'}. M2: {base_hits} base trials carry a 23-byte record: {'pass' if m2 else 'FAIL'}.\n")
    print(f"**M: {'PASS' if m_ok else 'FAIL: MANIPULATION CHECK FAILED'}**\n")
    out["manipulation"] = {"pass": m_ok, "m1_share": share, "m1_alone": alone, "m1_n": nT, "m2_base_hits": base_hits}
    if not m_ok:
        labels.append("MANIPULATION CHECK FAILED")
    label = "" if not labels else " (" + "; ".join(labels) + ")"

    # ---- H1
    h1 = {rtt: boot_diff(P, x, (P["rtt"] == rtt) & (P["cond"] == "forced"), "median", a.B, a.seed, f"H1@{rtt}")
          for rtt in RTTS}
    h1p = {f"H1@{rtt}": p_one_sided(h1[rtt]) for rtt in RTTS}
    h1h = ost.holm(h1p, ALPHA)
    h1_pass = all(h1[r]["evaluable"] and h1h[f"H1@{r}"]["reject"] for r in RTTS)
    # ---- H2
    h2 = {rtt: boot_diff(P, x, (P["rtt"] == rtt) & (P["cond"] == "nodrop"), "median", a.B, a.seed, f"H2@{rtt}")
          for rtt in RTTS}
    h2ok = {r: bool(h2[r]["evaluable"] and -TOST_MS < h2[r]["q05"] and h2[r]["q95"] < TOST_MS) for r in RTTS}
    h2_pass = all(h2ok.values())
    # ---- H3
    h3 = {rtt: boot_one(P, x, (P["rtt"] == rtt) & (P["cond"] == "forced"), a.B, a.seed, f"H3@{rtt}") for rtt in RTTS}
    h3ok = {r: bool(h3[r]["evaluable"] and h3[r]["q95"] <= h3_bound(r)) for r in RTTS}
    h3_pass = all(h3ok.values())

    def gate(ok: bool, reached: bool) -> str:
        return ("PASS" if ok else "FAIL") if reached else f"not reached ({'pass' if ok else 'fail'}, exploratory)"

    print("## Primary hypotheses (fixed sequence H1 -> H2 -> H3, alpha 0.05)" + label + "\n")
    rows = []
    for r in RTTS:
        rows.append([f"H1@{r}", "forced: median excess T - B < 0", fmt(h1[r].get("T")), fmt(h1[r].get("B")),
                     fmt(h1[r].get("diff")), f"[{fmt(h1[r].get('q05'))}, {fmt(h1[r].get('q95'))}]",
                     f"{h1p[f'H1@{r}']:.4f} (Holm {h1h[f'H1@{r}']['p_adj']:.4f})",
                     f"{h1[r].get('nT', 0):,} / {h1[r].get('nB', 0):,}"])
    for r in RTTS:
        rows.append([f"H2@{r}", "no drop: median excess T - B within +-1 ms (TOST)", fmt(h2[r].get("T"), 2),
                     fmt(h2[r].get("B"), 2), fmt(h2[r].get("diff"), 2),
                     f"[{fmt(h2[r].get('q05'), 2)}, {fmt(h2[r].get('q95'), 2)}]", "in (-1, +1)" if h2ok[r] else "outside",
                     f"{h2[r].get('nT', 0):,} / {h2[r].get('nB', 0):,}"])
    for r in RTTS:
        rows.append([f"H3@{r}", f"forced: T median excess <= {h3_bound(r):g} ms", fmt(h3[r].get("median")), "-", "-",
                     f"q95 {fmt(h3[r].get('q95'))}", "<= bound" if h3ok[r] else "above bound", f"{h3[r].get('n', 0):,} / -"])
    print(table(["test", "hypothesis", "T", "B", "T - B", "90 % interval", "p / check", "n T / B"], rows))
    print(f"\n**H1: {'PASS' if h1_pass else 'FAIL'}. H2: {gate(h2_pass, h1_pass)}. "
          f"H3: {gate(h3_pass, h1_pass and h2_pass)}.**{label}\n")
    out["H1"] = {"pass": h1_pass, **{str(r): {**{k: v for k, v in h1[r].items() if k != 'diffs'}, "p": h1p[f'H1@{r}'],
                                              **h1h[f'H1@{r}']} for r in RTTS}}
    out["H2"] = {"pass": h2_pass, "confirmatory": h1_pass,
                 **{str(r): {**{k: v for k, v in h2[r].items() if k != 'diffs'}, "ok": h2ok[r]} for r in RTTS}}
    out["H3"] = {"pass": h3_pass, "confirmatory": h1_pass and h2_pass,
                 **{str(r): {**h3[r], "bound": h3_bound(r), "ok": h3ok[r]} for r in RTTS}}

    # ---- secondary
    s = {rtt: boot_diff(P, x, (P["rtt"] == rtt) & (P["cond"] == "ge2"), "smean", a.B, a.seed, f"S@{rtt}") for rtt in RTTS}
    sp = {f"S@{r}": p_one_sided(s[r]) for r in RTTS}
    sh = ost.holm(sp, ALPHA)
    print("## Secondary: GE 2 % stratified mean excess, T - B < 0 (Holm, m = 2)" + label + "\n")
    print(table(["test", "T", "B", "T - B", "90 % interval", "p", "Holm p", "verdict", "n T / B"],
                [[f"S@{r}", fmt(s[r].get("T"), 2), fmt(s[r].get("B"), 2), fmt(s[r].get("diff"), 2),
                  f"[{fmt(s[r].get('q05'), 2)}, {fmt(s[r].get('q95'), 2)}]", f"{sp[f'S@{r}']:.4f}",
                  f"{sh[f'S@{r}']['p_adj']:.4f}", ("PASS" if sh[f"S@{r}"]["reject"] else "FAIL") if s[r]["evaluable"]
                  else "not evaluable", f"{s[r].get('nT', 0):,} / {s[r].get('nB', 0):,}"] for r in RTTS]))
    out["secondary"] = {str(r): {**{k: v for k, v in s[r].items() if k != "diffs"}, "p": sp[f"S@{r}"], **sh[f"S@{r}"]}
                        for r in RTTS}

    # ---- descriptive
    print("\n## Descriptive (no test)\n")
    drows = []
    for rtt in RTTS:
        for cond in CONDS:
            for arm in ARMS:
                m = (P["rtt"] == rtt) & (P["cond"] == cond) & (P["arm"] == arm)
                if not m.any():
                    continue
                xs = x[m]
                modes = Counter(P["sf_mode"][m & (P["sf_tail_lost"] == 1)])
                drows.append([rtt, cond, arm, f"{int(m.sum()):,}", int(np.sum(m & ~succ)), fmt(float(np.median(xs))),
                              fmt(float(np.percentile(xs, 90))), fmt(float(np.percentile(xs, 99))), fmt(float(np.mean(xs))),
                              f"{int(np.sum(m & (P['drop_done'] == 1))):,}", f"{int(np.sum(m & (P['sf_tail_lost'] == 1))):,}",
                              ", ".join(f"{k or '-'}:{v}" for k, v in sorted(modes.items())) or "-"])
    print(table(["RTT", "condition", "arm", "n", "failed", "median excess", "p90", "p99", "mean", "drop_done = 1",
                 "sf_tail_lost", "sf recovery modes (tail lost)"], drows))
    errs = Counter((a_, e) for a_, e, ok in zip(P["arm"], P["error"], P["success"]) if not ok)
    print("\nFailures by arm and error kind: " + (", ".join(f"{a_}:{e or '?'}={c}" for (a_, e), c in sorted(errs.items()))
                                                 or "none") + "\n")
    print("## Per worker (descriptive)\n")
    wrows = []
    for w in meta["workers"]:
        vs = meta["verifications"].get(w, [])
        by = defaultdict(list)
        for v in vs:
            if v.rtt_median_ms is not None:
                by[int(round(v.configured_rtt_ms))].append(v.rtt_median_ms)
        m = P["worker"] == w
        wrows.append([w, f"{int(m.sum()):,}", int(np.sum(m & ~succ)), f"{len(vs)} / {sum(1 for v in vs if v.ok)}",
                      "; ".join(f"{r}: {min(v):.2f}-{max(v):.2f}" for r, v in sorted(by.items()))])
    print(table(["worker", "n", "failed", "RTT checks / ok", "measured RTT median range (ms)"], wrows))
    print()

    if a.json:
        a.json.write_text(json.dumps(out, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o)))
    if a.csv_out:
        with gzip.open(a.csv_out, "wt") as fh:
            fh.write("worker,rtt_ms,condition,arm,wave,success,handshake_ms,excess_ms,trailer_wire_frames,"
                     "trailer_wire_records,srv_trailer_records,drop_done,sf_tail_lost,sf_recovery_mode,error_kind\n")
            for i in range(n):
                hs = P["hs"][i]
                fh.write(f"{P['worker'][i]},{P['rtt'][i]},{P['cond'][i]},{P['arm'][i]},{P['wave'][i]},{P['success'][i]},"
                         f"{'' if math.isnan(hs) else f'{hs:.3f}'},{x[i]:.3f},{P['wire_frames'][i]},{P['wire_records'][i]},"
                         f"{P['srv_records'][i]},{P['drop_done'][i]},{P['sf_tail_lost'][i]},{P['sf_mode'][i]},{P['error'][i]}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
