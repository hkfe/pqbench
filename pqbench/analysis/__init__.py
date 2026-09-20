"""Analysis layer: numpy percentile tables (:mod:`.queries`) and figures (:mod:`.plots`).

Medians and percentiles only; the storage layer supplies rows (no SQL here).
"""

from __future__ import annotations

from pqbench.analysis.plots import CSV_HEADER, FIGURES, KEX_STYLE, FigureOutput, Plotter
from pqbench.analysis.queries import (
    PERCENTILE_METHOD,
    QUANTILES,
    ConditionKey,
    ConditionQueries,
    MetricSamples,
    MetricTable,
    Summary,
    histogram,
    summarize,
)

__all__ = [
    "CSV_HEADER",
    "FIGURES",
    "KEX_STYLE",
    "PERCENTILE_METHOD",
    "QUANTILES",
    "ConditionKey",
    "ConditionQueries",
    "FigureOutput",
    "MetricSamples",
    "MetricTable",
    "Plotter",
    "Summary",
    "histogram",
    "summarize",
]
