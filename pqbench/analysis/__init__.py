"""Analysis layer: numpy percentile tables (:mod:`.queries`) and figures (:mod:`.plots`).

Medians and percentiles only; the storage layer supplies rows (no SQL here).
"""

from __future__ import annotations

from pqbench.analysis.plots import (
    ARM_CSV_HEADER,
    ARM_FIGURE,
    CSV_HEADER,
    FIGURES,
    KEX_STYLE,
    FigureOutput,
    Plotter,
)
from pqbench.analysis.queries import (
    BOUNDARY_METRICS,
    PERCENTILE_METHOD,
    QUANTILES,
    ArmKey,
    ArmQueries,
    BoundaryKey,
    BoundaryQueries,
    ConditionKey,
    ConditionQueries,
    MetricSamples,
    MetricTable,
    Summary,
    histogram,
    summarize,
)

__all__ = [
    "ARM_CSV_HEADER",
    "ARM_FIGURE",
    "ArmKey",
    "ArmQueries",
    "BOUNDARY_METRICS",
    "BoundaryKey",
    "BoundaryQueries",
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
