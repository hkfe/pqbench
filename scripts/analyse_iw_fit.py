#!/usr/bin/env python3
"""PRELIMINARY analysis of the iw_fit lab experiment (docs/swarm/prelim/PRELIM-IW-FIT.md).  Not pre-registered.

    python -I scripts/analyse_iw_fit.py --workers-dir DIR [--json out.json] [--csv-out trials.csv.gz] [--B 2000]
                                        [--seed 20270302] [--partial]

DIR holds one SQLite file per parallel worker (w00.db ...).  Every file is opened READ-ONLY.  Definitions:

* Cell = RTT x loss (0 % / GE burst-2 2 %) x chain (kex|cert|depth).  Arms: base, iw_fit, ack_hold2, iw_fit_ack_hold2,
  srv_trailer, iw_fit_srv_trailer (a 2 x 3 factorial: window x fix).
* Metric = the harness's primary handshake time, ``handshake_ns`` (client, TCP established to handshake complete).
  A failed trial is imputed at the 20 s trial timeout.  Warm-up trials are never analysed.  Only waves that are
  complete in EVERY worker file are used (unless --partial).
* Baseline per (RTT, chain) = median handshake of the successful base-arm trials at 0 % loss; excess = handshake -
  baseline (both arms and both loss levels share it, so arm differences of excess equal arm differences of handshake).
* Bootstrap: B resamples, each (cell, arm) resampled independently within strata worker x wave; 95 % percentile CIs of
  the arm differences (mean and median).  The pooled "population" mean is the equal-weight mean of the cell means
  over the cells of the stated family (all 12; or by loss level; or by chain).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import itertools
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np

from pqbench.analysis import overnight_stats as ost
from pqbench.storage import ResultRepository

TIMEOUT_MS = 20000.0
WORKER_RE = re.compile(r"\bworker_id=(\d+)\b")
ARMS = ("base", "iw_fit", "ack_hold2", "iw_fit_ack_hold2", "srv_trailer", "iw_fit_srv_trailer")
#: (label, arm_a, arm_b): difference = a - b
CONTRASTS = (
    ("iw_fit - base", "iw_fit", "base"),
    ("ack_hold2 - base", "ack_hold2", "base"),
    ("srv_trailer - base", "srv_trailer", "base"),
    ("iw_fit+ack_hold2 - base", "iw_fit_ack_hold2", "base"),
    ("iw_fit+srv_trailer - base", "iw_fit_srv_trailer", "base"),
    ("iw_fit+ack_hold2 - ack_hold2", "iw_fit_ack_hold2", "ack_hold2"),
    ("iw_fit+srv_trailer - srv_trailer", "iw_fit_srv_trailer", "srv_trailer"),
)


def load_db(path: Path) -> tuple[Any, list[Any], dict[str, Any]]:
    with ResultRepository.open_read_only(path) as repo:
        rid = repo.latest_run_id()
        run = repo.get_run(rid)
        trials = repo.fetch_trials(rid, include_warmup=True)
    return run, trials, json.loads(run.sweep_config_json)


def cell_key(t: Any) -> tuple:
    return (int(round(t.latency_ms)), float(t.loss_pct), f"{t.kex_group}|{t.cert_profile}|d{t.chain_depth}")


def planned(cfg: dict[str, Any]) -> list[tuple]:
    out = []
    for lat, loss, kex, cert, depth, arm in itertools.product(
        cfg["latencies_ms"], cfg["losses_pct"], cfg["kex_configs"], cfg["cert_profiles"], cfg["chain_depths"],
        cfg["recovery_arms"],
    ):
        out.append((int(round(lat)), float(loss), f"{kex}|{cert}|d{depth}", arm))
    return out


COLS = ("worker", "wave", "rtt", "loss", "chain", "arm", "success", "hs", "iw", "srv_retrans", "srv_rto", "cli_rto",
        "s2c_drops", "retrans_wire", "error")


def rows_of(worker: int, trials: list[Any], cfg: dict[str, Any], reps: int, keep: set[int] | None, partial: bool):
    waves = int(cfg.get("waves", 1) or 1)
    complete = ost.complete_waves(((cell_key(t) + (t.recovery_arm,), t.repetition_index) for t in trials), planned(cfg), reps, waves)
    if keep is None:
        keep = set(range(waves)) if partial else set(complete)
    cols: dict[str, list[Any]] = defaultdict(list)
    for t in trials:
        if t.is_warmup:
            continue
        wave = ost.wave_of(t.repetition_index, reps, waves)
        if wave not in keep:
            continue
        ok = bool(t.success and t.handshake_ns)
        c = cell_key(t)
        vals = (worker, wave, c[0], c[1], c[2], t.recovery_arm, int(ok), t.handshake_ns / 1e6 if ok else np.nan,
                -1 if t.server_initcwnd is None else t.server_initcwnd,
                -1 if t.server_tcpi_total_retrans is None else t.server_tcpi_total_retrans,
                -1 if t.server_tcpi_total_rto is None else t.server_tcpi_total_rto,
                -1 if t.client_tcpi_total_rto is None else t.client_tcpi_total_rto,
                -1 if t.netem_drops_s2c is None else t.netem_drops_s2c,
                -1 if t.retransmit_count is None else t.retransmit_count, t.error_kind or "")
        for k, v in zip(COLS, vals):
            cols[k].append(v)
    return cols, complete


def load(d: Path, partial: bool):
    files = sorted(d.glob("w*.db"))
    if not files:
        raise SystemExit(f"no worker databases under {d}")
    loaded = []
    for p in files:
        run, trials, cfg = load_db(p)
        m = WORKER_RE.search(run.notes or "")
        loaded.append((int(m.group(1)) if m else len(loaded), run, trials, cfg))
    completes = {w: rows_of(w, tr, cfg, int(run.repetitions), set(), partial)[1] for w, run, tr, cfg in loaded}
    nwaves = int(loaded[0][3].get("waves", 1) or 1)
    keep = set(range(nwaves)) if partial else set.intersection(*(set(c) for c in completes.values()))
    allc: dict[str, list[Any]] = defaultdict(list)
    for w, run, tr, cfg in loaded:
        cols, _ = rows_of(w, tr, cfg, int(run.repetitions), keep, partial)
        for k, v in cols.items():
            allc[k].extend(v)
    D = {k: np.asarray(allc.get(k, [])) for k in COLS}
    meta = {"workers": len(loaded), "waves_planned": nwaves, "waves_analysed": sorted(keep),
            "arms": loaded[0][3]["recovery_arms"], "repetitions": int(loaded[0][1].repetitions),
            "commits": sorted({r.git_commit for _, r, _, _ in loaded})}
    return D, meta


class Strat:
    """One (cell, arm) sample with its strata, for vectorised within-stratum resampling."""

    def __init__(self, values: np.ndarray, labels: np.ndarray) -> None:
        order = np.argsort(labels, kind="stable")
        self.v = values[order]
        _, start, size = np.unique(labels[order], return_index=True, return_counts=True)
        self.rs = np.repeat(start, size)
        self.rz = np.repeat(size, size)

    def boot(self, rng: np.random.Generator, B: int) -> tuple[np.ndarray, np.ndarray]:
        idx = self.rs[None, :] + (rng.random((B, self.v.size)) * self.rz[None, :]).astype(np.int64)
        x = self.v[idx]
        return x.mean(axis=1), np.median(x, axis=1)


def ci(x: np.ndarray) -> tuple[float, float]:
    return float(np.percentile(x, 2.5)), float(np.percentile(x, 97.5))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers-dir", required=True, type=Path)
    ap.add_argument("--json", type=Path)
    ap.add_argument("--csv-out", type=Path)
    ap.add_argument("--B", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=20270302)
    ap.add_argument("--partial", action="store_true")
    ap.add_argument("--drop-failures", action="store_true",
                    help="secondary view: analyse the successful trials only (the default imputes failures at the timeout)")
    args = ap.parse_args()
    D, meta = load(args.workers_dir, args.partial)
    fail_mask = D["success"] != 1
    failures = {"total": int(fail_mask.sum())}
    by_arm: dict[str, list[int]] = {}
    for arm in ARMS:
        ma = D["arm"] == arm
        by_arm[arm] = [int((fail_mask & ma).sum()), int(ma.sum())]
    failures["by_arm"] = by_arm
    failures["by_chain_and_iw_effect"] = {}
    for label, chain_sel in (("window differs (ML-DSA d3)", "hybrid|mldsa44|d3"), ("window identical (other chains)", None)):
        cm = (D["chain"] == chain_sel) if chain_sel else (D["chain"] != "hybrid|mldsa44|d3")
        for fam, arms_ in (("iw arms", ("iw_fit", "iw_fit_ack_hold2", "iw_fit_srv_trailer")), ("non-iw arms", ("base", "ack_hold2", "srv_trailer"))):
            m = cm & np.isin(D["arm"], arms_)
            failures["by_chain_and_iw_effect"][f"{label} / {fam}"] = [int((fail_mask & m).sum()), int(m.sum())]
    failures["list"] = [[int(D["worker"][i]), int(D["rtt"][i]), D["chain"][i], D["arm"][i], D["error"][i]] for i in np.nonzero(fail_mask)[0]]
    if args.drop_failures:
        D = {k: v[~fail_mask] for k, v in D.items()}
    rng = np.random.default_rng(args.seed)
    B = args.B

    if args.csv_out:
        with gzip.open(args.csv_out, "wt", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(COLS)
            for i in range(len(D["hs"])):
                w.writerow([D[c][i] if c != "hs" else ("" if np.isnan(D[c][i]) else f"{D[c][i]:.4f}") for c in COLS])

    hs = np.where(D["success"] == 1, D["hs"], TIMEOUT_MS)
    cells = sorted({(int(r), float(l), c) for r, l, c in zip(D["rtt"], D["loss"], D["chain"])})
    arms = [a for a in ARMS if a in set(D["arm"])]
    base_ms: dict[tuple, float] = {}
    for rtt, _, chain in cells:
        m = (D["arm"] == "base") & (D["loss"] == 0) & (D["rtt"] == rtt) & (D["chain"] == chain) & (D["success"] == 1)
        if m.any():
            base_ms[(rtt, chain)] = float(np.median(D["hs"][m]))

    stats: dict[tuple, dict[str, Any]] = {}
    boots: dict[tuple, tuple[np.ndarray, np.ndarray]] = {}
    for cell in cells:
        rtt, loss, chain = cell
        for arm in arms:
            m = (D["rtt"] == rtt) & (D["loss"] == loss) & (D["chain"] == chain) & (D["arm"] == arm)
            if not m.any():
                continue
            v = hs[m]
            strata = np.array([f"{w}_{wv}" for w, wv in zip(D["worker"][m], D["wave"][m])])
            boots[cell + (arm,)] = Strat(v, strata).boot(rng, B)
            bl = base_ms.get((rtt, chain), np.nan)
            ok = D["success"][m] == 1
            stats[cell + (arm,)] = {
                "n": int(m.sum()), "failures": int((~ok).sum()), "median_ms": float(np.median(v)),
                "mean_ms": float(v.mean()), "p95_ms": float(np.percentile(v, 95)), "p99_ms": float(np.percentile(v, 99)),
                "baseline_ms": bl, "median_excess_ms": float(np.median(v) - bl), "mean_excess_ms": float(v.mean() - bl),
                "server_initcwnd": sorted(int(x) for x in set(D["iw"][m])),
                "srv_retrans_mean": float(D["srv_retrans"][m][D["srv_retrans"][m] >= 0].mean()) if (D["srv_retrans"][m] >= 0).any() else None,
                "srv_rto_share": float((D["srv_rto"][m] > 0).mean()),
                "cli_rto_share": float((D["cli_rto"][m] > 0).mean()),
                "s2c_drops_mean": float(D["s2c_drops"][m][D["s2c_drops"][m] >= 0].mean()) if (D["s2c_drops"][m] >= 0).any() else None,
            }

    contrasts: dict[tuple, dict[str, Any]] = {}
    for cell in cells:
        for label, a, b in CONTRASTS:
            ka, kb = cell + (a,), cell + (b,)
            if ka not in boots or kb not in boots:
                continue
            dm = boots[ka][0] - boots[kb][0]
            dd = boots[ka][1] - boots[kb][1]
            contrasts[cell + (label,)] = {
                "mean_diff_ms": stats[ka]["mean_ms"] - stats[kb]["mean_ms"], "mean_ci": ci(dm),
                "median_diff_ms": stats[ka]["median_ms"] - stats[kb]["median_ms"], "median_ci": ci(dd),
            }

    def pooled(family: list[tuple], name: str) -> dict[str, Any]:
        out: dict[str, Any] = {"cells": len(family), "arms": {}, "contrasts": {}}
        for arm in arms:
            ks = [c + (arm,) for c in family if c + (arm,) in boots]
            if len(ks) != len(family):
                continue
            pm = np.mean([boots[k][0] for k in ks], axis=0)
            out["arms"][arm] = {"mean_ms": float(np.mean([stats[k]["mean_ms"] for k in ks])), "ci": ci(pm),
                                "median_of_cell_medians_ms": float(np.mean([stats[k]["median_ms"] for k in ks]))}
        for label, a, b in CONTRASTS:
            if a in out["arms"] and b in out["arms"]:
                da = np.mean([boots[c + (a,)][0] for c in family], axis=0)
                db = np.mean([boots[c + (b,)][0] for c in family], axis=0)
                out["contrasts"][label] = {"mean_diff_ms": out["arms"][a]["mean_ms"] - out["arms"][b]["mean_ms"], "ci": ci(da - db)}
        return out

    # loss-induced excess of an arm = mean handshake at 2 % loss minus the SAME arm's mean at 0 % loss (same RTT, chain);
    # the window's cost under loss (a bigger burst) is the iw arm's loss-induced excess minus its counterpart's
    loss_pairs = (("iw_fit", "base"), ("iw_fit_ack_hold2", "ack_hold2"), ("iw_fit_srv_trailer", "srv_trailer"))
    loss_levels = sorted({l for _, l, _ in cells} - {0.0})
    lossx: dict[str, Any] = {"per_cell": {}, "pooled": {}}
    for lv in loss_levels:
        for a, b in loss_pairs:
            per = []
            for rtt, chain in sorted({(r, c) for r, _, c in cells}):
                k = {x: (rtt, lv, chain, x) for x in (a, b)}
                z = {x: (rtt, 0.0, chain, x) for x in (a, b)}
                if not all(v in boots for v in (*k.values(), *z.values())):
                    continue
                ea = boots[k[a]][0] - boots[z[a]][0]
                eb = boots[k[b]][0] - boots[z[b]][0]
                pt = (stats[k[a]]["mean_ms"] - stats[z[a]]["mean_ms"], stats[k[b]]["mean_ms"] - stats[z[b]]["mean_ms"])
                lossx["per_cell"][f"{rtt}|{lv:g}|{chain}|{a} vs {b}"] = {
                    "loss_excess_a_ms": pt[0], "loss_excess_a_ci": ci(ea), "loss_excess_b_ms": pt[1],
                    "loss_excess_b_ci": ci(eb), "diff_ms": pt[0] - pt[1], "diff_ci": ci(ea - eb)}
                per.append((ea, eb, pt))
            if per:
                ea = np.mean([x[0] for x in per], axis=0)
                eb = np.mean([x[1] for x in per], axis=0)
                lossx["pooled"][f"{lv:g} %|{a} vs {b}"] = {
                    "cells": len(per), "loss_excess_a_ms": float(np.mean([x[2][0] for x in per])),
                    "loss_excess_b_ms": float(np.mean([x[2][1] for x in per])),
                    "diff_ms": float(np.mean([x[2][0] - x[2][1] for x in per])), "diff_ci": ci(ea - eb)}

    # the window differs from the control only on ML-DSA d3 (flight 15.8 KB > IW10); on every other chain the iw arms
    # run the SAME window as their counterparts, so those cells are a placebo for the loss-cost estimate
    lossx["combined"] = {}
    for lv in loss_levels:
        for name, sel in (("window differs (ML-DSA d3 cells, 3 arm pairs)", lambda c: c == "hybrid|mldsa44|d3"),
                          ("window identical (placebo: other 6 chain-pairs x arms)", lambda c: c != "hybrid|mldsa44|d3")):
            reps, pts = [], []
            for a, b in loss_pairs:
                for rtt, chain in sorted({(r, c) for r, _, c in cells}):
                    if not sel(chain):
                        continue
                    k = {x: (rtt, lv, chain, x) for x in (a, b)}
                    z = {x: (rtt, 0.0, chain, x) for x in (a, b)}
                    if not all(v in boots for v in (*k.values(), *z.values())):
                        continue
                    reps.append((boots[k[a]][0] - boots[z[a]][0]) - (boots[k[b]][0] - boots[z[b]][0]))
                    pts.append((stats[k[a]]["mean_ms"] - stats[z[a]]["mean_ms"]) - (stats[k[b]]["mean_ms"] - stats[z[b]]["mean_ms"]))
            if reps:
                lossx["combined"][f"{lv:g} %|{name}"] = {"cells_x_pairs": len(reps), "diff_ms": float(np.mean(pts)),
                                                          "diff_ci": ci(np.mean(reps, axis=0))}

    chains = sorted({c for _, _, c in cells})
    fams = {"all cells": cells}
    for loss in sorted({l for _, l, _ in cells}):
        fams[f"loss {loss:g} %"] = [c for c in cells if c[1] == loss]
    for ch in chains:
        fams[f"chain {ch}"] = [c for c in cells if c[2] == ch]
    for rtt in sorted({r for r, _, _ in cells}):
        fams[f"RTT {rtt} ms"] = [c for c in cells if c[0] == rtt]
    pooled_out = {name: pooled(fam, name) for name, fam in fams.items()}

    # ---- text report
    def f1(x: float) -> str:
        return f"{x:.1f}"
    print(f"# iw_fit analysis (PRELIMINARY)  workers={meta['workers']} waves={meta['waves_analysed']}/{meta['waves_planned']} "
          f"trials={len(hs)} commits={meta['commits']}")
    print("\n## failures (trials that did not complete; imputed at 20 s unless --drop-failures)")
    print(f"total {failures['total']}")
    for arm, (f, n) in failures["by_arm"].items():
        print(f"  {arm:22s} {f:3d} / {n}")
    for k, (f, n) in failures["by_chain_and_iw_effect"].items():
        print(f"  {k:60s} {f:3d} / {n}")
    print("\n## per-cell arm levels (handshake ms; excess = over the base 0 %-loss median of that RTT and chain)")
    print("rtt\tloss\tchain\tarm\tn\tfail\tmedian\tmean\tmed_excess\tmean_excess\tp95\tp99\tiw\tsrv_rto_share")
    for cell in cells:
        for arm in arms:
            s = stats.get(cell + (arm,))
            if s:
                print("\t".join([str(cell[0]), f"{cell[1]:g}", cell[2], arm, str(s["n"]), str(s["failures"]), f1(s["median_ms"]),
                                 f1(s["mean_ms"]), f1(s["median_excess_ms"]), f1(s["mean_excess_ms"]), f1(s["p95_ms"]),
                                 f1(s["p99_ms"]), ",".join(map(str, s["server_initcwnd"])), f"{s['srv_rto_share']:.3f}"]))
    print("\n## per-cell arm differences (ms, 95 % bootstrap CI)")
    print("rtt\tloss\tchain\tcontrast\tmean_diff [CI]\tmedian_diff [CI]")
    for cell in cells:
        for label, _, _ in CONTRASTS:
            c = contrasts.get(cell + (label,))
            if c:
                print(f"{cell[0]}\t{cell[1]:g}\t{cell[2]}\t{label}\t{c['mean_diff_ms']:+.2f} [{c['mean_ci'][0]:+.2f}, {c['mean_ci'][1]:+.2f}]"
                      f"\t{c['median_diff_ms']:+.2f} [{c['median_ci'][0]:+.2f}, {c['median_ci'][1]:+.2f}]")
    print("\n## pooled population mean (equal-weight mean of cell means)")
    for name, p in pooled_out.items():
        print(f"### {name} ({p['cells']} cells)")
        for arm, a in p["arms"].items():
            print(f"  {arm:22s} mean {a['mean_ms']:8.2f} ms  CI [{a['ci'][0]:.2f}, {a['ci'][1]:.2f}]")
        for label, c in p["contrasts"].items():
            print(f"  diff {label:34s} {c['mean_diff_ms']:+8.2f} ms  CI [{c['ci'][0]:+.2f}, {c['ci'][1]:+.2f}]")
    print("\n## loss-induced excess (mean at loss minus the same arm's mean at 0 %), iw arm minus its counterpart")
    for key, c in lossx["per_cell"].items():
        print(f"  {key:70s} a {c['loss_excess_a_ms']:+7.2f}  b {c['loss_excess_b_ms']:+7.2f}  diff {c['diff_ms']:+7.2f} [{c['diff_ci'][0]:+.2f}, {c['diff_ci'][1]:+.2f}]")
    for key, c in lossx["pooled"].items():
        print(f"  POOLED {key:50s} a {c['loss_excess_a_ms']:+7.2f}  b {c['loss_excess_b_ms']:+7.2f}  diff {c['diff_ms']:+7.2f} [{c['diff_ci'][0]:+.2f}, {c['diff_ci'][1]:+.2f}] ({c['cells']} cells)")
    for key, c in lossx["combined"].items():
        print(f"  COMBINED {key:80s} diff {c['diff_ms']:+7.2f} [{c['diff_ci'][0]:+.2f}, {c['diff_ci'][1]:+.2f}] ({c['cells_x_pairs']} cell-pairs)")
    if args.json:
        ser = lambda k: "|".join(str(x) for x in k)  # noqa: E731
        args.json.write_text(json.dumps({
            "meta": meta, "B": B, "seed": args.seed, "timeout_ms": TIMEOUT_MS,
            "baseline_ms": {f"{k[0]}|{k[1]}": v for k, v in base_ms.items()},
            "cells": {ser(k): v for k, v in stats.items()}, "contrasts": {ser(k): v for k, v in contrasts.items()},
            "pooled": pooled_out, "loss_excess": lossx, "failures": failures, "drop_failures": args.drop_failures}, indent=1, default=float))


if __name__ == "__main__":
    main()
