"""Figures for one sweep run: matplotlib object API, one method per figure.

Rendering is headless by construction: figures are built with
:class:`matplotlib.figure.Figure` (never pyplot) and ``Figure.savefig`` picks the
Agg renderer for ``.png`` and the SVG renderer for ``.svg`` from the file suffix,
so no global backend is selected and importing this module has no side effect.

Every figure method writes three files into ``out_dir`` with the same stem
(``<name>.png`` at ``dpi`` (default 300), ``<name>.svg`` with a fixed hash salt and
no date so identical data gives identical bytes, and ``<name>.csv`` containing
*exactly* the plotted numbers in tidy form) and returns a :class:`FigureOutput`.
A figure that ends up with no data rows still writes its three files and logs a
warning naming it (logger ``pqbench.analysis.plots``).

Encoding conventions (fixed across all figures): colour and marker follow the key
exchange config (:data:`KEX_STYLE`; the colour is the config's fixed palette slot
from :mod:`pqbench.codenames`), certificate profile is the line style
(:data:`CERT_LINESTYLE`), chain depth gets its own panel.  Wherever a figure names a
key-exchange config to a human (legend entries, panel labels) it prints the display
codename, ``Osprey (X25519MLKEM768)``; the CSV ``kex_group`` column keeps the
canonical ``classical | hybrid | pq_only``.  Only medians and percentiles are drawn
or written; never an arithmetic average.
"""

from __future__ import annotations

import csv
import logging
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

import matplotlib
import numpy as np
from matplotlib.axes import Axes
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.lines import Line2D

from pqbench.analysis.queries import (
    CELL_FIELDS,
    CONTROL_ARM,
    PERCENTILE_METHOD,
    ArmKey,
    ArmQueries,
    ConditionKey,
    ConditionQueries,
    MetricSamples,
    MetricTable,
    Summary,
    histogram,
    summarize,
)
from pqbench.codenames import CODENAMES, figure_label, ordered_configs

if TYPE_CHECKING:  # pragma: no cover - typing only
    from pqbench.storage.repository import ResultRepository

LOG = logging.getLogger(__name__)

#: Marker per config, in the same FIXED slot order as :func:`~pqbench.codenames.ordered_configs`.
KEX_MARKERS: Final[Mapping[str, str]] = MappingProxyType(
    {"classical": "o", "hybrid": "s", "pq_only": "^", "pq_only_1024": "D", "pq_only_512": "v", "hybrid_p256": "P"}
)

KEX_STYLE: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {name: (CODENAMES[name].color_light, KEX_MARKERS[name]) for name in ordered_configs()}
)
"""kex config name -> (colour, marker); the colour is the config's fixed light-surface palette
slot from :data:`pqbench.codenames.CODENAMES`, so the same hue marks the same group in every figure.
Derived from :func:`~pqbench.codenames.ordered_configs`, so adding a config cannot leave it stale."""

CERT_LINESTYLE: Final[Mapping[str, str]] = MappingProxyType({"ecdsa_p256": "-", "mldsa44": "--"})
"""cert profile -> line style (solid ECDSA, dashed ML-DSA)."""

FALLBACK_STYLE: Final[tuple[str, str]] = ("#7a7a7a", "x")
"""Style for a kex config name that is not in :data:`KEX_STYLE` (never expected)."""

RC: Final[Mapping[str, Any]] = MappingProxyType(
    {
        "svg.hashsalt": "pqbench",
        "font.size": 9,
        "axes.grid": True,
        "grid.color": "#e1e0d9",
        "grid.linewidth": 0.6,
        "axes.edgecolor": "#c3c2b7",
        "legend.frameon": False,
    }
)
"""rc parameters applied (via ``rc_context``) while each figure is built and saved."""

FIGURES: Final[tuple[str, ...]] = (
    "fig1_handshake_vs_latency",
    "fig2_handshake_vs_loss",
    "fig3_bytes_on_wire",
    "fig4_packet_count_distribution",
    "fig5_tail_latency",
)
"""File stems, in :meth:`Plotter.render_all` order."""

ARM_FIGURE: Final[str] = "fig6_recovery_arms"
"""File stem of the recovery-arm comparison.

Deliberately NOT in :data:`FIGURES`: it only says something about a run that executed more than
one ``recovery_arm``, so ``render_all`` does not produce it and the five SPEC figures stay untouched.
``pqbench analyse --arms`` (or :meth:`Plotter.recovery_arm_comparison`) renders it.
"""

ARM_CSV_HEADER: Final[tuple[str, ...]] = (
    "figure",
    "recovery_arm",
    "latency_ms",
    "loss_pct",
    "cert_profile",
    "metric",
    "statistic",
    "value",
    "n",
)
"""Tidy CSV columns of :data:`ARM_FIGURE` (its own header: the arm split has its own key columns)."""

ARM_STYLE: Final[Mapping[str, tuple[str, str]]] = MappingProxyType(
    {
        CONTROL_ARM: ("#4c4c4c", "o"),
        "rto_low": ("#d62728", "s"),
        "tlp_floor_c": ("#1f77b4", "^"),
        "tlp_floor_cs": ("#2ca02c", "D"),
        "ack_hold": ("#9467bd", "v"),
        "delack_srv": ("#ff7f0e", "P"),
        "ack_hold_tlp_floor_cs": ("#8c564b", "*"),
        "tail_guard": ("#17becf", "X"),
        "tail_guard_rto_low": ("#e377c2", "s"),
        "tail_guard_tlp_floor_c": ("#aec7e8", "^"),
        "tail_guard_tlp_floor_cs": ("#98df8a", "D"),
        "tail_guard_ack_hold": ("#c5b0d5", "v"),
        "tail_guard_delack_srv": ("#ffbb78", "P"),
        "tail_guard_ack_hold_tlp_floor_cs": ("#c49c94", "*"),
        "ack_hold2": ("#393b79", "<"),
        "tail_guard_ack_hold2": ("#9c9ede", "<"),
        "srv_trailer": ("#17becf", ">"),
        "iw_fit": ("#bcbd22", "<"),
        "iw_fit_ack_hold2": ("#8c564b", "^"),
        "iw_fit_srv_trailer": ("#e377c2", "v"),
        "profile": ("#d62728", "D"),
    }
)
"""``{arm: (colour, marker)}``; the control is grey, ``rto_low`` red, the TLP-only floor arms blue / green,
``ack_hold`` purple and its ``delack_srv`` baseline orange, ``ack_hold_tlp_floor_cs`` brown, ``tail_guard`` cyan; each combined
``tail_guard_<arm>`` arm keeps its component's marker in a lighter shade (``tail_guard_rto_low`` pink)."""

CSV_HEADER: Final[tuple[str, ...]] = (
    "figure",
    "latency_ms",
    "loss_pct",
    "jitter_ms",
    "kex_group",
    "cert_profile",
    "chain_depth",
    "metric",
    "statistic",
    "bin",
    "value",
    "n",
)
"""Tidy CSV columns; ``bin`` is empty except for the histogram figure."""

MAX_FIGURE_WIDTH_IN: Final[float] = 12.0
"""Upper bound on the width of the condition-grid figure (fig 5) so the default grid fits a page."""

SEGMENTS_XLABEL: Final[str] = "data-bearing TCP segments (c2s + s2c)"
"""Per-panel x label of figure 4 (kept short so adjacent panels never overlap)."""

HANDSHAKE_METRIC: Final[str] = "handshake_ns"
"""Client-side handshake duration column (first TLS byte written -> handshake complete)."""

LEGEND_MAX_WIDTH_FRACTION: Final[float] = 0.96
"""A figure legend may span at most this fraction of the figure width; more columns than fit are dropped."""

FOOTNOTE_HEIGHT: Final[float] = 0.035
"""Fraction of the figure height kept free below the panels for :data:`FOOTNOTE`."""

FOOTNOTE: Final[str] = (
    f"n = successful, non-warm-up trials per condition; percentiles: numpy '{PERCENTILE_METHOD}' "
    "(Hyndman-Fan type 7), p50 = median"
)


@dataclass(frozen=True, slots=True)
class FigureOutput:
    """The three files written for one figure and the number of CSV data rows."""

    name: str
    png: Path
    svg: Path
    csv: Path
    rows: int


@dataclass(frozen=True, slots=True)
class CsvRow:
    """One tidy CSV record: exactly one plotted number.

    Network fields are ``None`` when the figure pooled over them (figures 3 and 4);
    ``bin`` is set only for histogram fractions.
    """

    figure: str
    latency_ms: float | None
    loss_pct: float | None
    jitter_ms: float | None
    kex_group: str
    cert_profile: str
    chain_depth: int
    metric: str
    statistic: str
    bin: int | None
    value: float
    n: int

    def record(self) -> dict[str, str]:
        """The row as ``csv.DictWriter`` expects it (floats formatted ``.6g``, blanks for None)."""
        return {
            "figure": self.figure,
            "latency_ms": _fmt(self.latency_ms),
            "loss_pct": _fmt(self.loss_pct),
            "jitter_ms": _fmt(self.jitter_ms),
            "kex_group": self.kex_group,
            "cert_profile": self.cert_profile,
            "chain_depth": str(self.chain_depth),
            "metric": self.metric,
            "statistic": self.statistic,
            "bin": "" if self.bin is None else str(self.bin),
            "value": _fmt(self.value),
            "n": str(self.n),
        }

    def sort_key(self) -> tuple[Any, ...]:
        """Byte-stable ordering by the key columns."""
        return (
            _sort_float(self.latency_ms),
            _sort_float(self.loss_pct),
            _sort_float(self.jitter_ms),
            self.kex_group,
            self.cert_profile,
            self.chain_depth,
            self.metric,
            self.statistic,
            -1 if self.bin is None else self.bin,
        )

    @classmethod
    def from_key(
        cls,
        figure: str,
        key: ConditionKey,
        *,
        metric: str,
        statistic: str,
        value: float,
        n: int,
        bin: int | None = None,
    ) -> CsvRow:
        """Build a row from a :class:`ConditionKey` (NaN network fields become blanks)."""
        return cls(
            figure=figure,
            latency_ms=_none_if_nan(key.latency_ms),
            loss_pct=_none_if_nan(key.loss_pct),
            jitter_ms=_none_if_nan(key.jitter_ms),
            kex_group=key.kex_group,
            cert_profile=key.cert_profile,
            chain_depth=key.chain_depth,
            metric=metric,
            statistic=statistic,
            bin=bin,
            value=value,
            n=n,
        )


@dataclass(frozen=True, slots=True)
class ArmCsvRow:
    """One tidy record of the recovery-arm CSV (:data:`ARM_CSV_HEADER`)."""

    figure: str
    key: ArmKey
    metric: str
    statistic: str
    value: float
    n: int

    def record(self) -> dict[str, str]:
        """The row as ``csv.DictWriter`` expects it (floats formatted ``.6g``)."""
        return {
            "figure": self.figure,
            "recovery_arm": self.key.recovery_arm,
            "latency_ms": _fmt(self.key.latency_ms),
            "loss_pct": _fmt(self.key.loss_pct),
            "cert_profile": self.key.cert_profile,
            "metric": self.metric,
            "statistic": self.statistic,
            "value": _fmt(self.value),
            "n": str(self.n),
        }

    def sort_key(self) -> tuple[Any, ...]:
        """Byte-stable ordering by the key columns."""
        return (*self.key.sort_key(), self.metric, self.statistic)


class Plotter:
    """Renders the five SPEC figures for one run from a :class:`ResultRepository`.

    Construct with the repository and an output directory (created on first
    write).  ``queries`` may be injected for tests; ``dpi`` applies to the PNG only.
    """

    def __init__(
        self,
        repository: ResultRepository | Any,
        out_dir: Path,
        *,
        queries: ConditionQueries | None = None,
        dpi: int = 300,
    ) -> None:
        self._queries = queries if queries is not None else ConditionQueries(repository)
        self._out_dir = Path(out_dir)
        self._dpi = int(dpi)

    @property
    def out_dir(self) -> Path:
        """Directory the figure files are written to."""
        return self._out_dir

    @property
    def dpi(self) -> int:
        """PNG resolution in dots per inch."""
        return self._dpi

    # -- figure 1 -----------------------------------------------------------------------------

    def handshake_time_vs_latency(
        self,
        run_id: int,
        *,
        loss_pct: float | None = None,
        jitter_ms: float | None = None,
    ) -> FigureOutput:
        """Median handshake time vs configured RTT, one line per kex config (x cert profile).

        Error bars are asymmetric p25-p75 distances; one panel per chain depth; log y
        when every plotted value is positive.  Data at ``loss_pct`` and ``jitter_ms``
        only.  ``loss_pct=None`` (the default) selects 0 % when the run has a
        lossless cell and otherwise the smallest loss present, so a run without a
        0 % cell still gets its core comparison figure; an explicit ``loss_pct``
        never falls back (no such cell -> an empty figure that says so).
        ``jitter_ms=None`` selects the smallest jitter present.  CSV statistics:
        p25, p50, p75 of ``handshake_ms``.
        """
        name = FIGURES[0]
        table = self._queries.metric_table(run_id, HANDSHAKE_METRIC)
        loss_pct = _resolve_loss(table, loss_pct)
        jitter = _resolve_jitter(table, jitter_ms)
        depths = table.distinct("chain_depth") or [1]
        rows: list[CsvRow] = []
        with matplotlib.rc_context(RC):
            fig = Figure(figsize=(max(6.4, 3.4 * len(depths)), 4.4), layout="constrained")
            axes = fig.subplots(1, len(depths), sharey=True, squeeze=False)[0]
            plotted: list[np.ndarray] = []
            for ax, depth in zip(axes, depths, strict=True):
                for kex, colour, marker in _kex_styles(table.distinct("kex_group")):
                    for cert, linestyle in _cert_linestyles(table.distinct("cert_profile")):
                        where = {
                            "loss_pct": loss_pct,
                            "jitter_ms": jitter,
                            "kex_group": kex,
                            "cert_profile": cert,
                            "chain_depth": depth,
                        }
                        xs, summaries = table.series("latency_ms", where=where)
                        if xs.size == 0:
                            continue
                        p25, p50, p75 = _percentile_arrays(summaries, ("p25", "p50", "p75"))
                        ax.errorbar(
                            xs,
                            p50,
                            yerr=_yerr(p50, p25, p75),
                            fmt=marker + linestyle,
                            color=colour,
                            ms=5,
                            lw=1.5,
                            capsize=3,
                            label=_series_label(kex, cert),
                        )
                        plotted.extend((p25, p50, p75))
                        for x, summary in zip(xs, summaries, strict=True):
                            key = ConditionKey(float(x), float(loss_pct), float(jitter), kex, cert, depth)
                            rows.extend(_summary_rows(name, key, table.metric, summary, ("p25", "p50", "p75")))
                ax.set_title(f"chain depth {depth}")
                ax.set_xlabel("configured RTT (ms)")
            axes[0].set_ylabel(f"handshake time ({table.unit}): median, bars p25-p75")
            _apply_log_y(axes, plotted)
            _figure_legend(fig, axes)
            fig.suptitle(f"Handshake time vs RTT at {loss_pct:g}% per-direction loss, run {run_id}")
            _footnote(fig)
            if not rows:
                _annotate_empty(axes[0], _missing_cell_text(run_id, loss_pct, jitter, has_data=len(table) > 0))
            return self._write(name, fig, rows)

    # -- figure 2 -----------------------------------------------------------------------------

    def handshake_time_vs_loss(
        self,
        run_id: int,
        *,
        latency_ms: float | None = None,
        jitter_ms: float | None = None,
    ) -> FigureOutput:
        """Median handshake time vs per-direction packet loss, one line per kex config.

        Same encoding as figure 1; panels are a grid of chain depth (rows) x RTT
        (columns), or a single RTT column when ``latency_ms`` is given.  CSV
        statistics: p25, p50, p75 of ``handshake_ms``.
        """
        name = FIGURES[1]
        table = self._queries.metric_table(run_id, HANDSHAKE_METRIC)
        jitter = _resolve_jitter(table, jitter_ms)
        rtts = [float(latency_ms)] if latency_ms is not None else (table.distinct("latency_ms") or [0.0])
        depths = table.distinct("chain_depth") or [1]
        rows: list[CsvRow] = []
        with matplotlib.rc_context(RC):
            fig = Figure(
                figsize=(max(6.4, 3.0 * len(rtts)), max(4.4, 3.2 * len(depths))),
                layout="constrained",
            )
            grid = fig.subplots(len(depths), len(rtts), sharey=True, squeeze=False)
            plotted: list[np.ndarray] = []
            for r, depth in enumerate(depths):
                for c, rtt in enumerate(rtts):
                    ax = grid[r][c]
                    for kex, colour, marker in _kex_styles(table.distinct("kex_group")):
                        for cert, linestyle in _cert_linestyles(table.distinct("cert_profile")):
                            where = {
                                "latency_ms": rtt,
                                "jitter_ms": jitter,
                                "kex_group": kex,
                                "cert_profile": cert,
                                "chain_depth": depth,
                            }
                            xs, summaries = table.series("loss_pct", where=where)
                            if xs.size == 0:
                                continue
                            p25, p50, p75 = _percentile_arrays(summaries, ("p25", "p50", "p75"))
                            ax.errorbar(
                                xs,
                                p50,
                                yerr=_yerr(p50, p25, p75),
                                fmt=marker + linestyle,
                                color=colour,
                                ms=5,
                                lw=1.5,
                                capsize=3,
                                label=_series_label(kex, cert),
                            )
                            plotted.extend((p25, p50, p75))
                            for x, summary in zip(xs, summaries, strict=True):
                                key = ConditionKey(float(rtt), float(x), float(jitter), kex, cert, depth)
                                rows.extend(_summary_rows(name, key, table.metric, summary, ("p25", "p50", "p75")))
                    ax.set_title(f"RTT {rtt:g} ms, chain depth {depth}")
                    if r == len(depths) - 1:
                        ax.set_xlabel("per-direction packet loss (%)")
                    if c == 0:
                        ax.set_ylabel(f"handshake time ({table.unit}): median, bars p25-p75")
            flat_axes = [ax for row_axes in grid for ax in row_axes]
            _apply_log_y(flat_axes, plotted)
            _figure_legend(fig, flat_axes)
            fig.suptitle(f"Handshake time vs packet loss, run {run_id}")
            _footnote(fig)
            if not rows:
                if not len(table):
                    text = f"no data for run {run_id}"
                else:
                    selected = f"jitter {jitter:g} ms" + (f", RTT {latency_ms:g} ms" if latency_ms is not None else "")
                    text = f"no trials at {selected} in run {run_id}"
                _annotate_empty(flat_axes[0], text)
            return self._write(name, fig, rows)

    # -- figure 3 -----------------------------------------------------------------------------

    def bytes_on_wire(self, run_id: int) -> FigureOutput:
        """Grouped bars of median bytes per handshake: x = cert profile x depth, bar per kex.

        Values are the p50 of ``bytes_c2s + bytes_s2c`` (client-side stream bytes,
        which do not depend on the emulated network), pooled over every network
        condition of the run.  The CSV also carries the p50 of each direction.
        """
        name = FIGURES[2]
        total = self._queries.bytes_total_samples(run_id).pooled()
        c2s = self._queries.metric_samples(run_id, "bytes_c2s").pooled()
        s2c = self._queries.metric_samples(run_id, "bytes_s2c").pooled()
        cells = sorted({(key.cert_profile, key.chain_depth) for key in total})
        kexes = _kex_styles(sorted({key.kex_group for key in total}))
        rows: list[CsvRow] = []
        with matplotlib.rc_context(RC):
            fig = Figure(figsize=(max(6.4, 1.2 + 1.6 * len(cells)), 4.4), layout="constrained")
            ax = fig.subplots()
            positions = np.arange(len(cells), dtype=np.float64)
            width = 0.8 / max(1, len(kexes))
            for i, (kex, colour, _marker) in enumerate(kexes):
                heights: list[float] = []
                for cert, depth in cells:
                    sample = total.get(_pooled_key(kex, cert, depth))
                    heights.append(summarize(sample).p50 if sample is not None else math.nan)
                offsets = positions + (i - (len(kexes) - 1) / 2) * width
                bars = ax.bar(offsets, heights, width=width * 0.92, color=colour, label=_kex_label(kex))
                ax.bar_label(
                    bars,
                    labels=[f"{h:.0f}" if math.isfinite(h) else "" for h in heights],
                    fontsize=7,
                    padding=2,
                )
            for metric, pooled in (("bytes_total", total), ("bytes_c2s", c2s), ("bytes_s2c", s2c)):
                for key, sample in pooled.items():
                    summary = summarize(sample)
                    rows.append(
                        CsvRow.from_key(name, key, metric=metric, statistic="p50", value=summary.p50, n=summary.n)
                    )
            ax.set_xticks(positions, [f"{cert}\nchain depth {depth}" for cert, depth in cells])
            ax.set_xlabel("certificate profile x chain depth")
            ax.set_ylabel("bytes on the wire per handshake (bytes), median")
            ax.set_title(
                f"Bytes on the wire by key exchange and certificate, run {run_id}\n"
                "(client stream bytes, both directions, pooled over all network conditions)"
            )
            if kexes:
                ax.legend(title="key exchange")
            _footnote(fig)
            if not rows:
                _annotate_empty(ax, f"no data for run {run_id}")
            return self._write(name, fig, rows)

    # -- figure 4 -----------------------------------------------------------------------------

    def packet_count_distribution(self, run_id: int, *, loss_pct: float | None = None) -> FigureOutput:
        """Discrete histogram of data-bearing TCP segments per handshake, bars per kex config.

        Uses ``data_packet_count_c2s + data_packet_count_s2c`` of trials with
        ``capture_ok = 1`` at ``loss_pct``, pooled over RTT and jitter; one panel per
        cert profile x chain depth; bar height = fraction of trials.  CSV:
        ``statistic=fraction`` with the segment count in ``bin``.

        ``loss_pct=None`` (the default) is 0 % and deliberately never falls back to a
        lossy cell: the capture tap sits after the netem qdisc, so a retransmission
        of a dropped segment is counted as a fresh data segment and would
        contaminate the packet-boundary histogram.  Without a 0 % cell the figure is
        empty and says so.  An explicit non-zero ``loss_pct`` is honoured and the
        title carries that caveat.
        """
        name = FIGURES[3]
        loss_pct = 0.0 if loss_pct is None else float(loss_pct)
        samples = self._queries.packet_count_samples(run_id, direction="both")
        pooled = samples.pooled(("loss_pct", *CELL_FIELDS), where={"loss_pct": loss_pct})
        cells: list[tuple[str, int]] = sorted({(key.cert_profile, key.chain_depth) for key in pooled})
        kexes = _kex_styles(sorted({key.kex_group for key in pooled}))
        rows: list[CsvRow] = []
        with matplotlib.rc_context(RC):
            panel_count = max(1, len(cells))
            fig = Figure(figsize=(max(6.4, 3.4 * panel_count), 4.4), layout="constrained")
            axes = fig.subplots(1, panel_count, sharey=True, squeeze=False)[0]
            for ax, (cert, depth) in zip(axes, cells, strict=False):
                present: list[tuple[str, str, ConditionKey, np.ndarray]] = []
                for kex, colour, _marker in kexes:
                    key = ConditionKey(math.nan, float(loss_pct), math.nan, kex, cert, depth)
                    sample = pooled.get(key)
                    if sample is not None and sample.size:
                        present.append((kex, colour, key, sample))
                if not present:
                    _annotate_empty(ax)
                    continue
                hists = {kex: histogram(sample) for kex, _, _, sample in present}
                bins = sorted({b for hist in hists.values() for b in hist})
                width = 0.8 / len(present)
                for i, (kex, colour, key, sample) in enumerate(present):
                    hist = hists[kex]
                    xs = np.asarray(sorted(hist), dtype=np.float64)
                    ys = np.asarray([hist[int(b)] for b in xs], dtype=np.float64)
                    ax.bar(
                        xs + (i - (len(present) - 1) / 2) * width,
                        ys,
                        width=width * 0.92,
                        color=colour,
                        label=_kex_label(kex),
                    )
                    for b, fraction in hist.items():
                        rows.append(
                            CsvRow.from_key(
                                name,
                                key,
                                metric=samples.metric,
                                statistic="fraction",
                                value=fraction,
                                n=int(sample.size),
                                bin=b,
                            )
                        )
                ax.set_xticks(np.arange(bins[0], bins[-1] + 1))
                ax.set_title(f"{cert}, chain depth {depth}")
                ax.set_xlabel(SEGMENTS_XLABEL)
            if not cells:
                axes[0].set_xlabel(SEGMENTS_XLABEL)
                if samples.groups:
                    text = _missing_cell_text(run_id, loss_pct, None, has_data=True)
                    if loss_pct == 0.0:
                        text += " (fig4 requires a lossless cell)"
                else:
                    # `capture_packets` only gates the `packets` table; the per-trial counts this
                    # figure reads are filled whenever the sweep YAML has `pcap: true`.
                    text = (
                        f"no packet-capture data for run {run_id} "
                        "(pcap: false in the sweep YAML, or capture_ok = 0 on every trial)"
                    )
                _annotate_empty(axes[0], text)
            axes[0].set_ylabel("fraction of trials")
            _figure_legend(fig, list(axes))
            # kept to <= ~60 characters per line so the title fits the narrowest (6.4 in) figure
            subtitle = (
                "(segments per handshake, pooled over RTT and jitter;\n"
                "retransmitted and pure-ACK segments excluded)"
            )
            if loss_pct > 0.0:
                subtitle += (
                    "\ncaution: at non-zero loss a retransmission of a netem-dropped\n"
                    "segment is counted as a fresh data segment"
                )
            fig.suptitle(f"Packet count distribution at {loss_pct:g}% per-direction loss, run {run_id}\n{subtitle}")
            _footnote(fig)
            return self._write(name, fig, rows)

    # -- figure 5 -----------------------------------------------------------------------------

    def tail_latency(self, run_id: int) -> FigureOutput:
        """p50 / p95 / p99 handshake time per network condition, a kex x RTT panel grid.

        Panels are laid out with one row per kex config and one column per
        configured RTT, so the figure width grows with the number of RTT values
        (capped at :data:`MAX_FIGURE_WIDTH_IN`) rather than with RTT x loss.  Inside
        a panel the x axis is the per-direction loss (a ``/jN`` suffix marks a
        non-zero jitter); each condition is a vertical segment from p50 to p99 with a
        filled dot at p50, a dash at p95 and a hollow dot at p99; cert profile x
        chain depth variants are offset side by side and keep the cert line style.
        Log y when every plotted value is positive.  The CSV is unchanged by the
        layout: p50/p95/p99 of ``handshake_ms`` per condition.
        """
        name = FIGURES[4]
        table = self._queries.metric_table(run_id, HANDSHAKE_METRIC)
        kexes = _kex_styles(table.distinct("kex_group"))
        rtts: list[float] = table.distinct("latency_ms") or [0.0]
        x_conditions = sorted({(key.loss_pct, key.jitter_ms) for key, _ in table.rows})
        variants = sorted({(key.cert_profile, key.chain_depth) for key, _ in table.rows})
        rows: list[CsvRow] = []
        with matplotlib.rc_context(RC):
            n_rows, n_cols = max(1, len(kexes)), len(rtts)
            fig = Figure(figsize=_grid_figsize(n_rows, n_cols, len(x_conditions)), layout="constrained")
            grid = fig.subplots(n_rows, n_cols, sharey=True, squeeze=False)
            positions = np.arange(len(x_conditions), dtype=np.float64)
            step = 0.8 / max(1, len(variants))
            plotted: list[np.ndarray] = []
            for r, (kex, colour, _marker) in enumerate(kexes):
                for c, rtt in enumerate(rtts):
                    ax = grid[r][c]
                    for j, (cert, depth) in enumerate(variants):
                        linestyle = _cert_linestyle(cert)
                        offset = (j - (len(variants) - 1) / 2) * step
                        for idx, (loss, jitter) in enumerate(x_conditions):
                            matches = table.by(
                                latency_ms=rtt,
                                loss_pct=loss,
                                jitter_ms=jitter,
                                kex_group=kex,
                                cert_profile=cert,
                                chain_depth=depth,
                            )
                            if not matches:
                                continue
                            key, summary = matches[0]
                            x = positions[idx] + offset
                            ax.plot([x, x], [summary.p50, summary.p99], color=colour, lw=1.2, ls=linestyle)
                            ax.plot([x], [summary.p50], marker="o", color=colour, ms=4.5, ls="none")
                            ax.plot([x], [summary.p95], marker="_", color=colour, ms=8, mew=1.6, ls="none")
                            ax.plot([x], [summary.p99], marker="o", mfc="white", mec=colour, ms=4.5, ls="none")
                            plotted.append(np.asarray([summary.p50, summary.p95, summary.p99]))
                            rows.extend(_summary_rows(name, key, table.metric, summary, ("p50", "p95", "p99")))
            flat_axes = [ax for row_axes in grid for ax in row_axes]
            for r in range(n_rows):
                for c in range(n_cols):
                    ax = grid[r][c]
                    ax.set_xticks(positions, [_loss_label(loss, jitter) for loss, jitter in x_conditions])
                    ax.set_xlim(-0.6, max(0.0, len(x_conditions) - 1) + 0.6)
                    if r == 0:
                        ax.set_title(f"RTT {rtts[c]:g} ms")
                    if r == n_rows - 1:
                        ax.set_xlabel("per-direction packet loss (%)")
                    if c == 0:
                        kex_name = _kex_label(kexes[r][0]) if r < len(kexes) else ""
                        ax.set_ylabel(f"{kex_name}\nhandshake time ({table.unit})")
            _apply_log_y(flat_axes, plotted)
            handles = [
                Line2D([], [], marker="o", color="#444", ls="none", ms=5, label="p50"),
                Line2D([], [], marker="_", color="#444", ls="none", ms=9, mew=1.6, label="p95"),
                Line2D([], [], marker="o", mfc="white", mec="#444", color="#444", ls="none", ms=5, label="p99"),
            ]
            if len(variants) > 1:
                handles.extend(
                    Line2D([], [], color="#444", ls=_cert_linestyle(cert), label=f"{cert}, depth {depth}")
                    for cert, depth in variants
                )
            fig.legend(
                handles=handles,
                loc="outside lower center",
                ncol=_legend_columns(fig, handles, [h.get_label() for h in handles], max_columns=6),
            )
            fig.suptitle(
                f"Tail latency by condition, run {run_id}\n"
                "(rows: key exchange; columns: configured RTT; p50 dot, p95 dash, p99 hollow)"
            )
            _footnote(fig)
            if not rows:
                _annotate_empty(flat_axes[0], f"no data for run {run_id}")
            return self._write(name, fig, rows)

    # -- all ---------------------------------------------------------------------------------

    def render_all(
        self,
        run_id: int,
        *,
        loss_pct: float | None = None,
        jitter_ms: float | None = None,
    ) -> list[FigureOutput]:
        """Render the five figures in :data:`FIGURES` order (15 files); empty data still writes files.

        ``loss_pct`` selects the cell of figures 1 and 4 (``None``: figure 1 takes 0 %
        or, failing that, the smallest loss present; figure 4 always 0 %) and
        ``jitter_ms`` the jitter of figures 1 and 2 (``None``: the smallest present).
        """
        return [
            self.handshake_time_vs_latency(run_id, loss_pct=loss_pct, jitter_ms=jitter_ms),
            self.handshake_time_vs_loss(run_id, jitter_ms=jitter_ms),
            self.bytes_on_wire(run_id),
            self.packet_count_distribution(run_id, loss_pct=loss_pct),
            self.tail_latency(run_id),
        ]

    # -- recovery-arm comparison (opt-in; not part of render_all) --------------------------------

    def recovery_arm_comparison(self, run_id: int, *, cert_profile: str | None = None) -> FigureOutput:
        """Compare the recovery arms of one run: handshake time, and the two incidence rates.

        Three panels, x = configured RTT, one line per (arm x loss cell):

        1. median handshake time (bars p25-p75) -- does the intervention help?
        2. retransmission incidence (% of trials with a non-zero ``tcpi_total_retrans``) -- the
           run-#1 headline quantity, so the arms are comparable with it;
        3. SPURIOUS retransmission incidence (% with a non-zero ``tcpi_dsack_dups``) -- the safety
           check.  A lower floor that only trades real retransmissions for spurious ones is no
           improvement, and this panel is what rules that out.  The 0 %-loss cells are the control:
           run #1 measured zero retransmissions there, so any bar above zero at 0 % loss is harm.

        ``cert_profile=None`` draws every profile present.  CSV statistics: p25/p50/p75 of
        ``handshake_ms`` plus ``retransmitted_pct`` / ``spurious_pct`` / ``rto_fired_pct``.
        """
        name = ARM_FIGURE
        arms = ArmQueries(self._repository_for_arms())
        table = arms.table(run_id, HANDSHAKE_METRIC)
        incidences = {kind: arms.incidence(run_id, kind) for kind in ("retransmitted", "spurious", "rto_fired")}
        if cert_profile is not None:
            table = {k: v for k, v in table.items() if k.cert_profile == cert_profile}
            incidences = {
                kind: {k: v for k, v in rows.items() if k.cert_profile == cert_profile}
                for kind, rows in incidences.items()
            }
        present_arms = sorted({k.recovery_arm for k in table}, key=lambda a: (a != CONTROL_ARM, a))
        rows: list[ArmCsvRow] = []
        with matplotlib.rc_context(RC):
            fig = Figure(figsize=(11.0, 4.2), layout="constrained")
            axes = fig.subplots(1, 3, squeeze=False)[0]
            plotted: list[np.ndarray] = []
            for arm in present_arms:
                colour, marker = ARM_STYLE.get(arm, FALLBACK_STYLE)
                for cert, linestyle in _cert_linestyles(sorted({k.cert_profile for k in table})):
                    for loss in sorted({k.loss_pct for k in table}):
                        keys = sorted(
                            (k for k in table if k.recovery_arm == arm and k.cert_profile == cert and k.loss_pct == loss),
                            key=lambda k: k.latency_ms,
                        )
                        if not keys:
                            continue
                        xs = np.asarray([k.latency_ms for k in keys], dtype=np.float64)
                        summaries = [table[k] for k in keys]
                        p25, p50, p75 = _percentile_arrays(summaries, ("p25", "p50", "p75"))
                        label = f"{arm} {cert} {loss:g}%"
                        axes[0].errorbar(
                            xs, p50, yerr=_yerr(p50, p25, p75), fmt=marker + linestyle, color=colour,
                            ms=5, lw=1.5, capsize=3, label=label,
                        )
                        plotted.extend((p25, p50, p75))
                        for key, summary in zip(keys, summaries, strict=True):
                            rows.extend(
                                ArmCsvRow(name, key, metric="handshake_ms", statistic=stat,
                                          value=summary.statistic(stat), n=summary.n)
                                for stat in ("p25", "p50", "p75")
                            )
                        for ax, kind in ((axes[1], "retransmitted"), (axes[2], "spurious")):
                            cells = [incidences[kind].get(k) for k in keys]
                            ys = np.asarray(
                                [math.nan if c is None else c.percent for c in cells], dtype=np.float64
                            )
                            ax.plot(xs, ys, marker + linestyle, color=colour, ms=5, lw=1.5, label=label)
                        for kind, rows_by_key in incidences.items():
                            for key in keys:
                                cell = rows_by_key.get(key)
                                if cell is not None:
                                    rows.append(
                                        ArmCsvRow(name, key, metric=f"{kind}_pct", statistic="incidence",
                                                  value=cell.percent, n=cell.n)
                                    )
            axes[0].set_ylabel("handshake time (ms): median, bars p25-p75")
            axes[1].set_ylabel("trials with a retransmission (%)")
            axes[2].set_ylabel("trials with a SPURIOUS retransmission (%)")
            for ax, title in zip(
                axes,
                ("handshake time", "retransmission incidence", "spurious (DSACK) incidence"),
                strict=True,
            ):
                ax.set_xlabel("configured RTT (ms)")
                ax.set_title(title)
            _apply_log_y(axes[:1], plotted)
            axes[2].set_ylim(bottom=0.0)
            _figure_legend(fig, axes)
            floors = arms.applied_floors_us(run_id)
            floor_note = "; ".join(
                f"{arm}: {'/'.join(str(v) for v in sorted(floors[arm]))} us" for arm in sorted(floors)
            )
            fig.suptitle(
                f"Recovery arms, run {run_id}"
                + (f" -- TCP_RTO_MIN_US read back: {floor_note}" if floor_note else "")
            )
            _footnote(fig)
            if not rows:
                _annotate_empty(
                    axes[0],
                    f"run {run_id} has no multi-arm data"
                    if arms.available
                    else "this data source cannot serve arm-split rows",
                )
            return self._write_arms(name, fig, rows)

    def _repository_for_arms(self) -> Any:
        """The row source the arm queries read from (the repository the plotter was built on)."""
        return getattr(self._queries, "_repository", self._queries)

    def _write_arms(self, name: str, fig: Figure, rows: Sequence[ArmCsvRow]) -> FigureOutput:
        """:meth:`_write` for the arm figure, which has its own CSV header."""
        self._out_dir.mkdir(parents=True, exist_ok=True)
        png = self._out_dir / f"{name}.png"
        svg = self._out_dir / f"{name}.svg"
        csv_path = self._out_dir / f"{name}.csv"
        fig.savefig(png, dpi=self._dpi)
        fig.savefig(svg, metadata={"Date": None})
        ordered = sorted(rows, key=ArmCsvRow.sort_key)
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=ARM_CSV_HEADER)
            writer.writeheader()
            for row in ordered:
                writer.writerow(row.record())
        if not rows:
            LOG.warning("%s has no data rows (empty figure and header-only CSV written to %s)", name, self._out_dir)
        return FigureOutput(name=name, png=png, svg=svg, csv=csv_path, rows=len(rows))

    # -- output ------------------------------------------------------------------------------

    def _write(self, name: str, fig: Figure, rows: Sequence[CsvRow]) -> FigureOutput:
        """Save PNG (``dpi``), SVG (no date, fixed hash salt) and the tidy CSV; return the paths.

        A figure with no data rows is still written (empty axes, header-only CSV) and
        reported with a warning so an unmatched selector never passes silently.
        """
        self._out_dir.mkdir(parents=True, exist_ok=True)
        png = self._out_dir / f"{name}.png"
        svg = self._out_dir / f"{name}.svg"
        csv_path = self._out_dir / f"{name}.csv"
        fig.savefig(png, dpi=self._dpi)
        fig.savefig(svg, metadata={"Date": None})
        _write_csv(csv_path, rows)
        if not rows:
            LOG.warning("%s has no data rows (empty figure and header-only CSV written to %s)", name, self._out_dir)
        return FigureOutput(name=name, png=png, svg=svg, csv=csv_path, rows=len(rows))


def _write_csv(path: Path, rows: Iterable[CsvRow]) -> None:
    """Write :data:`CSV_HEADER` and the rows sorted by their key columns."""
    ordered = sorted(rows, key=CsvRow.sort_key)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_HEADER)
        writer.writeheader()
        for row in ordered:
            writer.writerow(row.record())


def _summary_rows(
    figure: str,
    key: ConditionKey,
    metric: str,
    summary: Summary,
    statistics: Sequence[str],
) -> list[CsvRow]:
    return [
        CsvRow.from_key(figure, key, metric=metric, statistic=stat, value=summary.statistic(stat), n=summary.n)
        for stat in statistics
    ]


def _percentile_arrays(summaries: Sequence[Summary], statistics: Sequence[str]) -> tuple[np.ndarray, ...]:
    return tuple(np.asarray([s.statistic(stat) for s in summaries], dtype=np.float64) for stat in statistics)


def _yerr(p50: np.ndarray, p25: np.ndarray, p75: np.ndarray) -> np.ndarray:
    """Asymmetric error bars ``(2, N)``: row 0 down to p25, row 1 up to p75; NaN/negatives -> 0."""
    down = np.nan_to_num(p50 - p25, nan=0.0)
    up = np.nan_to_num(p75 - p50, nan=0.0)
    return np.vstack([np.clip(down, 0.0, None), np.clip(up, 0.0, None)])


def _kex_styles(kexes: Iterable[str]) -> list[tuple[str, str, str]]:
    """``(kex, colour, marker)`` in :data:`KEX_STYLE` order for the groups present, then unknown ones."""
    present = set(kexes)
    ordered = [(kex, colour, marker) for kex, (colour, marker) in KEX_STYLE.items() if kex in present]
    ordered.extend((kex, *FALLBACK_STYLE) for kex in sorted(present - set(KEX_STYLE)))
    return ordered


def _cert_linestyle(cert: str) -> str:
    return CERT_LINESTYLE.get(cert, ":")


def _cert_linestyles(certs: Iterable[str]) -> list[tuple[str, str]]:
    present = set(certs)
    ordered = [(cert, style) for cert, style in CERT_LINESTYLE.items() if cert in present]
    ordered.extend((cert, ":") for cert in sorted(present - set(CERT_LINESTYLE)))
    return ordered


def _kex_label(kex: str) -> str:
    """Display codename of a kex config, ``"Osprey (X25519MLKEM768)"``; an unknown name is printed as is."""
    try:
        return figure_label(kex)
    except ValueError:
        return kex


def _series_label(kex: str, cert: str) -> str:
    return f"{_kex_label(kex)} / {cert}"


def _loss_label(loss_pct: float, jitter_ms: float) -> str:
    """Short tick label inside a fixed-RTT panel: the loss value, ``/jN`` when jitter is non-zero."""
    label = f"{loss_pct:g}"
    return f"{label}/j{jitter_ms:g}" if jitter_ms > 0 else label


def _grid_figsize(n_rows: int, n_cols: int, n_x: int) -> tuple[float, float]:
    """Size of the kex x RTT panel grid: ~0.4 in per x position per column, width capped, rows stacked."""
    per_column = max(2.0, 0.4 * n_x + 0.7)
    width = min(MAX_FIGURE_WIDTH_IN, max(6.4, 0.6 + n_cols * per_column))
    height = max(4.0, 0.8 + 2.3 * n_rows)
    return (width, height)


def _pooled_key(kex: str, cert: str, depth: int) -> ConditionKey:
    return ConditionKey(math.nan, math.nan, math.nan, kex, cert, depth)


def _resolve_jitter(table: MetricTable, jitter_ms: float | None) -> float:
    """The jitter value a figure is drawn at: the given one, else the smallest present (0 when none)."""
    if jitter_ms is not None:
        return float(jitter_ms)
    values = table.distinct("jitter_ms")
    return float(values[0]) if values else 0.0


def _resolve_loss(table: MetricTable | MetricSamples, loss_pct: float | None) -> float:
    """The loss value a figure is drawn at: the given one, else 0 when the run has it, else the smallest present.

    An explicit ``loss_pct`` is returned unchanged even when no such cell exists, so a
    caller's selector is always honoured; only the default falls back.
    """
    if loss_pct is not None:
        return float(loss_pct)
    values = table.distinct("loss_pct")
    if not values or any(v == 0.0 for v in values):
        return 0.0
    return float(values[0])


def _missing_cell_text(run_id: int, loss_pct: float, jitter_ms: float | None, *, has_data: bool) -> str:
    """Annotation for an empty figure: names the selected cell when the run has data elsewhere."""
    if not has_data:
        return f"no data for run {run_id}"
    where = f"{loss_pct:g}% per-direction loss"
    if jitter_ms is not None and jitter_ms > 0:
        where += f", jitter {jitter_ms:g} ms"
    return f"no trials at {where} in run {run_id}"


def _apply_log_y(axes: Sequence[Axes], plotted: Sequence[np.ndarray]) -> None:
    """Log y on every axis when all plotted values are finite and > 0 (linear otherwise)."""
    if not plotted:
        return
    values = np.concatenate([np.asarray(p, dtype=np.float64).ravel() for p in plotted])
    values = values[np.isfinite(values)]
    if values.size and float(values.min()) > 0.0:
        for ax in axes:
            ax.set_yscale("log")


def _figure_legend(fig: Figure, axes: Sequence[Axes]) -> None:
    """One de-duplicated legend below the panels (kex / cert series), as many columns as fit."""
    seen: dict[str, Any] = {}
    for ax in axes:
        handles, labels = ax.get_legend_handles_labels()
        for handle, label in zip(handles, labels, strict=True):
            seen.setdefault(label, handle)
    if seen:
        handles, labels = list(seen.values()), list(seen)
        fig.legend(
            handles,
            labels,
            loc="outside lower center",
            ncol=_legend_columns(fig, handles, labels, max_columns=3),
        )


def _legend_columns(fig: Figure, handles: Sequence[Any], labels: Sequence[str], *, max_columns: int) -> int:
    """The largest column count ``<= max_columns`` whose legend fits :data:`LEGEND_MAX_WIDTH_FRACTION` of the figure.

    Codename entries (``"Osprey (X25519MLKEM768) / ecdsa_p256"``) are wide, so the count is
    measured rather than guessed: each candidate legend is built, its extent taken with an
    Agg renderer of the figure size and the probe removed again.  Falls back to one column.
    """
    limit = fig.bbox.width * LEGEND_MAX_WIDTH_FRACTION
    renderer = FigureCanvasAgg(fig).get_renderer()
    for ncol in range(min(max_columns, len(labels)), 1, -1):
        probe = fig.legend(handles, labels, loc="outside lower center", ncol=ncol)
        width = probe.get_window_extent(renderer).width
        probe.remove()
        if width <= limit:
            return ncol
    return 1


def _annotate_empty(ax: Axes, text: str = "no data for this run") -> None:
    ax.text(0.5, 0.5, text, transform=ax.transAxes, ha="center", va="center", color="#777777", wrap=True)


def _footnote(fig: Figure) -> None:
    """Method note in the bottom-right corner; the layout rect reserves the strip it occupies."""
    engine = fig.get_layout_engine()
    if engine is not None:
        engine.set(rect=(0.0, FOOTNOTE_HEIGHT, 1.0, 1.0 - FOOTNOTE_HEIGHT))
    fig.text(0.995, 0.004, FOOTNOTE, ha="right", va="bottom", fontsize=6, color="#666666")


def _fmt(value: float | None) -> str:
    if value is None or (isinstance(value, float) and not math.isfinite(value)):
        return ""
    return f"{value:.6g}"


def _none_if_nan(value: float) -> float | None:
    return None if math.isnan(value) else float(value)


def _sort_float(value: float | None) -> tuple[int, float]:
    return (0, 0.0) if value is None else (1, value)


__all__ = [
    "CERT_LINESTYLE",
    "CSV_HEADER",
    "FIGURES",
    "HANDSHAKE_METRIC",
    "KEX_STYLE",
    "MAX_FIGURE_WIDTH_IN",
    "RC",
    "CsvRow",
    "FigureOutput",
    "Plotter",
]
