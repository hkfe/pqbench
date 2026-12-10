"""Figures for the pre-registered overnight analysis (read-only; same data selection as analyse_overnight.py).

Usage:
  python -I scripts/figs_overnight.py --M overnight-M.db --clean overnight-clean.db --N overnight-N.db \
      --out figs/ [--include-partial-waves]

Writes (PNG + SVG), each only when its input is present:
  fig_m_recovery.*   forced-drop excess by arm x cell x RTT (box + strip), M
  fig_n_cdf.*        natural-loss excess ECDF per arm, RTT x loss facets, N (baseline from clean)
  fig_n_band.*       timer-band share per arm with 95 % Clopper-Pearson CIs and the +-50 ms sensitivity, N
Complete waves only, like the analysis (the stopping rule), unless --include-partial-waves.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import matplotlib
import numpy as np

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyse_overnight import (  # noqa: E402
    ARM_ORDER,
    FORCED_CELLS,
    RTTS,
    attach_excess,
    baselines,
    load_file,
)

from pqbench.analysis import overnight_stats as st  # noqa: E402

# reference categorical palette (dataviz skill), fixed order, never cycled
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
HIGHLIGHT = {"AF": SERIES[0], "A": SERIES[1], "F": SERIES[2], "B": "#7a7a7a"}
LINESTYLES = ["-", "--", "-.", ":", (0, (5, 1)), (0, (3, 1, 1, 1)), (0, (1, 1))]


def _style(ax: plt.Axes) -> None:
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(INK2)
    ax.tick_params(colors=INK2, labelsize=7)


def _save(fig: plt.Figure, out: Path, name: str) -> None:
    for ext in ("png", "svg"):
        fig.savefig(out / f"{name}.{ext}", dpi=160)
    plt.close(fig)
    print(f"wrote {out / name}.png/.svg")


def fig_m(M, out: Path, partial: bool) -> None:
    cells = [c for c in FORCED_CELLS if c != ("classical", "ch_seg2")]
    arms = [a for a in ARM_ORDER if any(r.arm == a for r in M.analysed)]
    fig, axes = plt.subplots(len(cells), len(RTTS), figsize=(11, 2.2 * len(cells)), squeeze=False)
    rng = np.random.default_rng(0)
    for i, (kex, drop) in enumerate(cells):
        for j, rtt in enumerate(RTTS):
            ax = axes[i][j]
            data = [[r.excess for r in M.analysed if r.kex == kex and r.drop == drop and r.rtt == rtt
                     and r.arm == a and r.excess is not None] for a in arms]
            pos = [k for k, d in enumerate(data) if d]
            ax.boxplot([data[k] for k in pos], positions=pos, widths=0.6, showfliers=False,
                       medianprops={"color": INK, "lw": 1.5}, boxprops={"color": INK2, "lw": 0.8},
                       whiskerprops={"color": INK2, "lw": 0.8}, capprops={"color": INK2, "lw": 0.8})
            for k in pos:
                col = HIGHLIGHT.get(arms[k], "#9c9c9c")
                ax.scatter(k + rng.uniform(-0.18, 0.18, len(data[k])), data[k], s=6, color=col, alpha=0.7,
                           lw=0, zorder=3)
            ax.set_xticks(range(len(arms)))
            ax.set_xticklabels(arms, rotation=0)
            ax.set_title(f"{kex} {drop}, RTT {rtt} ms", fontsize=8, color=INK, loc="left")
            if j == 0:
                ax.set_ylabel("excess (ms)", fontsize=7, color=INK2)
            _style(ax)
    note = " DEVELOPMENT: partial waves included, not confirmatory." if partial else ""
    fig.suptitle("Forced-drop excess over the arm's own no-drop median, by arm (M; box = IQR, line = median; "
                 "dots = trials; AF blue, A orange, F aqua, B grey)." + note, fontsize=9, color=INK, x=0.01,
                 ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    _save(fig, out, "fig_m_recovery")


def fig_n_cdf(N, out: Path, partial: bool) -> None:
    arms = [a for a in ARM_ORDER if any(r.arm == a for r in N.analysed)]
    losses = sorted({r.loss for r in N.analysed if r.loss > 0})
    fig, axes = plt.subplots(len(RTTS), len(losses), figsize=(10, 7), squeeze=False, sharey=True)
    for i, rtt in enumerate(RTTS):
        for j, loss in enumerate(losses):
            ax = axes[i][j]
            for k, a in enumerate(arms):
                xs = np.sort([r.excess for r in N.analysed if r.arm == a and r.rtt == rtt and r.loss == loss
                              and r.excess is not None])
                if xs.size == 0:
                    continue
                y = np.arange(1, xs.size + 1) / xs.size
                ax.step(xs, y, where="post", color=SERIES[k % len(SERIES)], ls=LINESTYLES[k % len(LINESTYLES)],
                        lw=1.6, label=f"{a} (n={xs.size})")
            ax.axvspan(2 * rtt + 150, 900, color="#f2f2f2", zorder=0)
            ax.set_xscale("symlog", linthresh=10)
            ax.set_ylim(0.8, 1.001)
            ax.set_title(f"RTT {rtt} ms, GE {loss:g} %", fontsize=8, color=INK, loc="left")
            ax.set_xlabel("excess (ms, symlog)", fontsize=7, color=INK2)
            if j == 0:
                ax.set_ylabel("cumulative share of trials", fontsize=7, color=INK2)
            ax.legend(fontsize=6, frameon=False, loc="lower right")
            _style(ax)
    note = " DEVELOPMENT: partial waves included." if partial else ""
    fig.suptitle("Natural-loss excess ECDF per arm, top 20 % of trials shown (N; baseline = clean run's median; "
                 "shaded = timer band 2*RTT+150 to 900 ms)." + note, fontsize=9, color=INK, x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    _save(fig, out, "fig_n_cdf")


def fig_n_band(N, out: Path, partial: bool) -> None:
    arms = [a for a in ARM_ORDER if any(r.arm == a for r in N.analysed)]
    losses = sorted({r.loss for r in N.analysed if r.loss > 0})
    fig, axes = plt.subplots(len(RTTS), len(losses), figsize=(10, 6), squeeze=False, sharey=True)
    for i, rtt in enumerate(RTTS):
        for j, loss in enumerate(losses):
            ax = axes[i][j]
            for k, a in enumerate(arms):
                xs = [r.excess for r in N.analysed if r.arm == a and r.rtt == rtt and r.loss == loss
                      and r.excess is not None]
                if not xs:
                    continue
                kk, n = st.band_share(xs, rtt)
                lo, hi = st.clopper_pearson(kk, n)
                p = kk / n
                ax.errorbar([k], [100 * p], yerr=[[100 * (p - lo)], [100 * (hi - p)]], fmt="o", ms=5,
                            color=SERIES[0], ecolor=SERIES[0], capsize=3, lw=1.2)
                for shift, mk in ((-50, "v"), (50, "^")):
                    ks, _ = st.band_share(xs, rtt, shift_ms=shift)
                    ax.plot([k + 0.22], [100 * ks / n], marker=mk, ms=4, color=INK2, ls="none")
            ax.set_xticks(range(len(arms)))
            ax.set_xticklabels(arms)
            ax.set_title(f"RTT {rtt} ms, GE {loss:g} %", fontsize=8, color=INK, loc="left")
            if j == 0:
                ax.set_ylabel("trials in timer band (%)", fontsize=7, color=INK2)
            _style(ax)
    note = " DEVELOPMENT: partial waves included." if partial else ""
    fig.suptitle("Timer-band share per arm (2*RTT+150 < excess < 900 ms; dot = share, bar = 95 % Clopper-Pearson; "
                 "grey triangles = lower cut -50 / +50 ms)." + note, fontsize=9, color=INK, x=0.01, ha="left")
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    _save(fig, out, "fig_n_band")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--M", dest="m")
    ap.add_argument("--clean")
    ap.add_argument("--N", dest="n")
    ap.add_argument("--out", required=True)
    ap.add_argument("--include-partial-waves", action="store_true")
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    ip = a.include_partial_waves
    M = load_file("M", a.m, include_partial=ip)
    C = load_file("clean", a.clean, include_partial=ip)
    N = load_file("N", a.n, include_partial=ip)
    if M is not None:
        attach_excess(M, baselines(M))
        fig_m(M, out, ip)
    else:
        print("M missing: no forced-drop figure")
    if N is not None and C is not None:
        attach_excess(N, baselines(C))
        fig_n_cdf(N, out, ip)
        fig_n_band(N, out, ip)
    else:
        print("N or clean missing: no natural-loss figures (N's excess baseline is the clean run)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
