"""Percentile aggregation over trial rows fetched from :class:`ResultRepository`.

This module contains **no SQL**.  It consumes the plain rows returned by
``ResultRepository.fetch_metric_rows`` / ``ResultRepository.conditions`` (see
``docs/DESIGN.md`` section 9.4) and reduces them with numpy into per-condition
percentile summaries.  A *condition* is the tuple
``(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth)``.

Statistics policy (SPEC section 4.5, pcap-analysis.md section 6.1): medians and
percentiles only, never an arithmetic average.  Every percentile is computed with
``numpy.percentile(..., method="linear")`` (Hyndman-Fan type 7), so ``p50`` equals
``numpy.median`` exactly.

Warm-up trials (``is_warmup = 1``) and failed trials (``success = 0``) are excluded
by ``fetch_metric_rows`` itself, per the storage contract; this module relies on
that and additionally requires ``capture_ok = 1`` for pcap-derived metrics.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Protocol

import numpy as np

if TYPE_CHECKING:  # pragma: no cover - typing only, keeps this module importable standalone
    from pqbench.storage.repository import ResultRepository

QUANTILES: Final[Mapping[str, float]] = MappingProxyType(
    {
        "p25": 25.0,
        "p50": 50.0,
        "p75": 75.0,
        "p95": 95.0,
        "p99": 99.0,
    }
)
"""Statistic name -> percentile rank, in the fixed order used everywhere (read-only)."""

PERCENTILE_METHOD: Final[str] = "linear"
"""``numpy.percentile`` method: linear interpolation between order statistics
(Hyndman & Fan type 7, R's default).  ``p50`` therefore equals the median exactly."""

CONDITION_FIELDS: Final[tuple[str, ...]] = (
    "latency_ms",
    "loss_pct",
    "jitter_ms",
    "kex_group",
    "cert_profile",
    "chain_depth",
)
"""Field names of :class:`ConditionKey`, in row order."""

NETWORK_FIELDS: Final[tuple[str, ...]] = ("latency_ms", "loss_pct", "jitter_ms")
"""The network-condition subset of :data:`CONDITION_FIELDS`."""

CELL_FIELDS: Final[tuple[str, ...]] = ("kex_group", "cert_profile", "chain_depth")
"""The protocol-configuration subset of :data:`CONDITION_FIELDS`."""

NS_TO_MS_METRICS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "tcp_connect_ns": "tcp_connect_ms",
        "handshake_ns": "handshake_ms",
        "total_ns": "total_ms",
    }
)
"""Client-side nanosecond columns and the millisecond metric names they become.
Any other column ending in ``_ns`` is converted the same way (``<stem>_ms``)."""

BYTES_TOTAL_METRIC: Final[str] = "bytes_total"
"""Virtual metric: ``bytes_c2s + bytes_s2c`` per trial (stream-level wire bytes)."""

PACKET_COUNT_METRICS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "both": "data_packet_count_total",
        "c2s": "data_packet_count_c2s",
        "s2c": "data_packet_count_s2c",
    }
)
"""Direction selector -> metric name for :meth:`ConditionQueries.packet_count_samples`."""

PCAP_METRICS: Final[frozenset[str]] = frozenset(
    {
        "packet_count_c2s",
        "packet_count_s2c",
        "data_packet_count_c2s",
        "data_packet_count_s2c",
        "max_packet_size",
        "retransmit_count",
        "direction_changes",
        "dup_ack_count",
        "out_of_order_count",
        "foreign_frames",
        "bytes_c2s_wire",
        "bytes_s2c_wire",
        "client_hello_record_bytes",
        "server_flight_payload_bytes",
        "server_flight_wire_bytes",
        "syn_mss",
        "syn_to_synack_ns",
        "tcpdump_captured",
        "tcpdump_received_by_filter",
        "tcpdump_dropped_by_kernel",
    }
)
"""Trial columns derived from the pcap; rows are only used when ``capture_ok = 1``."""

CAPTURE_OK_COLUMN: Final[str] = "capture_ok"

RawMetricRow = tuple[float, float, float, str, str, int, Mapping[str, Any]]
"""The row shape documented for ``ResultRepository.fetch_metric_rows``:
``(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth, {metric: value | None})``."""


class MetricRowSource(Protocol):
    """The two ``ResultRepository`` methods this module needs (structural type).

    ``ResultRepository`` satisfies it; tests may substitute an in-memory stand-in
    that honours the same contract (warm-up and failed trials already excluded).
    """

    def fetch_metric_rows(self, run_id: int, metrics: Sequence[str]) -> Sequence[Any]:
        """Return one row per non-warm-up, successful trial of ``run_id``."""
        ...

    def conditions(self, run_id: int) -> Sequence[tuple[float, float, float, str, str, int]]:
        """Return the distinct, sorted ``(latency, loss, jitter, kex, cert, depth)`` tuples."""
        ...


@dataclass(frozen=True, slots=True, eq=False)
class ConditionKey:
    """One measurement condition: network profile x key exchange x certificate x chain depth.

    ``kex_group`` holds the *config name* (``classical | hybrid | pq_only``), exactly
    as stored in ``trials.kex_group``.  Pooled aggregates (figures 3 and 4) use
    ``math.nan`` for the network fields they pool over; equality and hashing treat
    NaN as equal to NaN (``eq=False`` above, custom ``__eq__``/``__hash__`` below) so
    such keys work as dictionary keys.
    """

    latency_ms: float
    loss_pct: float
    jitter_ms: float
    kex_group: str
    cert_profile: str
    chain_depth: int

    def _canonical(self) -> tuple[float | None, float | None, float | None, str, str, int]:
        return (
            _canonical_float(self.latency_ms),
            _canonical_float(self.loss_pct),
            _canonical_float(self.jitter_ms),
            self.kex_group,
            self.cert_profile,
            self.chain_depth,
        )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ConditionKey):
            return NotImplemented
        return self._canonical() == other._canonical()

    def __hash__(self) -> int:
        return hash(self._canonical())

    def label(self) -> str:
        """Short network label used on figure axes, e.g. ``"50ms/1%"``."""
        return f"{self.latency_ms:g}ms/{self.loss_pct:g}%"

    def sort_key(self) -> tuple[float, float, float, str, str, int]:
        """Total ordering: network fields first, then kex, cert, depth (NaN sorts first)."""
        return (
            _sortable(self.latency_ms),
            _sortable(self.loss_pct),
            _sortable(self.jitter_ms),
            self.kex_group,
            self.cert_profile,
            self.chain_depth,
        )

    def get(self, field: str) -> Any:
        """Return one field by name; ``ValueError`` for an unknown field."""
        if field not in CONDITION_FIELDS:
            raise ValueError(f"unknown condition field {field!r}; expected one of {CONDITION_FIELDS}")
        return getattr(self, field)

    def matches(self, where: Mapping[str, Any]) -> bool:
        """True when every ``field == value`` pair in ``where`` holds (NaN matches NaN)."""
        return all(_equal(self.get(field), value) for field, value in where.items())

    @classmethod
    def from_tuple(cls, values: Sequence[Any]) -> ConditionKey:
        """Build from a ``(latency, loss, jitter, kex, cert, depth)`` sequence, coercing types."""
        if len(values) != len(CONDITION_FIELDS):
            raise ValueError(f"condition tuple must have {len(CONDITION_FIELDS)} items, got {len(values)}")
        latency, loss, jitter, kex, cert, depth = values
        return cls(float(latency), float(loss), float(jitter), str(kex), str(cert), int(depth))


@dataclass(frozen=True, slots=True)
class Summary:
    """Percentile summary of one sample; all statistics are ``NaN`` when ``n == 0``."""

    n: int
    p25: float
    p50: float
    p75: float
    p95: float
    p99: float

    def statistic(self, name: str) -> float:
        """Return the statistic called ``name`` (one of :data:`QUANTILES`)."""
        if name not in QUANTILES:
            raise ValueError(f"unknown statistic {name!r}; expected one of {tuple(QUANTILES)}")
        return float(getattr(self, name))

    def as_dict(self) -> dict[str, float]:
        """Statistic name -> value, in :data:`QUANTILES` order."""
        return {name: self.statistic(name) for name in QUANTILES}


def summarize(values: Sequence[float] | np.ndarray) -> Summary:
    """Reduce a sample to ``n`` and the p25/p50/p75/p95/p99 percentiles.

    Uses ``numpy.percentile(values, [25, 50, 75, 95, 99], method="linear")``:
    linear interpolation between the two nearest order statistics (Hyndman-Fan
    type 7).  Non-finite entries are dropped first; an empty sample yields ``n=0``
    and ``NaN`` for every percentile.  No arithmetic average is ever computed.
    """
    array = np.asarray(values, dtype=np.float64).ravel()
    array = array[np.isfinite(array)]
    if array.size == 0:
        return Summary(0, math.nan, math.nan, math.nan, math.nan, math.nan)
    ranks = list(QUANTILES.values())
    q = np.percentile(array, ranks, method=PERCENTILE_METHOD)
    p25, p50, p75, p95, p99 = (float(x) for x in q)
    return Summary(int(array.size), p25, p50, p75, p95, p99)


def histogram(values: Sequence[float] | np.ndarray) -> dict[int, float]:
    """Discrete histogram: integer value -> fraction of the sample, keys ascending.

    Values are rounded to the nearest integer (packet counts are integers already);
    an empty sample yields ``{}``.
    """
    array = np.asarray(values, dtype=np.float64).ravel()
    array = array[np.isfinite(array)]
    if array.size == 0:
        return {}
    bins, counts = np.unique(np.rint(array).astype(np.int64), return_counts=True)
    total = float(array.size)
    return {int(b): float(c) / total for b, c in zip(bins, counts, strict=True)}


@dataclass(frozen=True, slots=True)
class MetricTable:
    """Percentile summaries of one metric for every condition of a run."""

    metric: str
    unit: str
    rows: tuple[tuple[ConditionKey, Summary], ...]

    def __len__(self) -> int:
        return len(self.rows)

    def by(self, **fixed: Any) -> list[tuple[ConditionKey, Summary]]:
        """Rows whose key equals every ``field=value`` given (e.g. ``by(kex_group="hybrid")``)."""
        return [(key, summary) for key, summary in self.rows if key.matches(fixed)]

    def series(self, x: str, *, where: Mapping[str, Any]) -> tuple[np.ndarray, list[Summary]]:
        """One line of a figure: sorted distinct ``x`` values and their summaries.

        ``where`` must pin every other condition field that varies, otherwise two
        rows would share an ``x`` value and ``ValueError`` is raised (a silent merge
        would mix conditions).
        """
        if x not in CONDITION_FIELDS:
            raise ValueError(f"unknown condition field {x!r}; expected one of {CONDITION_FIELDS}")
        selected = sorted(self.by(**where), key=lambda row: _sortable(row[0].get(x)))
        xs = [row[0].get(x) for row in selected]
        if len(set(xs)) != len(xs):
            raise ValueError(
                f"ambiguous series for {self.metric}: several conditions share an {x} value under {dict(where)!r}"
            )
        return np.asarray(xs, dtype=np.float64), [summary for _, summary in selected]

    def distinct(self, field: str) -> list[Any]:
        """Sorted distinct values of one condition field across all rows."""
        if field not in CONDITION_FIELDS:
            raise ValueError(f"unknown condition field {field!r}; expected one of {CONDITION_FIELDS}")
        return sorted({key.get(field) for key, _ in self.rows}, key=_sortable)


@dataclass(frozen=True, slots=True)
class MetricSamples:
    """Raw per-condition samples of one metric (the input to :class:`MetricTable`).

    Keeping the samples lets figures that pool across network conditions (bytes on
    the wire, packet-count histograms) compute percentiles of the pooled data
    rather than percentiles of percentiles.
    """

    metric: str
    unit: str
    groups: Mapping[ConditionKey, np.ndarray]

    def table(self) -> MetricTable:
        """Summarise every condition; rows sorted by :meth:`ConditionKey.sort_key`."""
        rows = tuple(
            (key, summarize(self.groups[key])) for key in sorted(self.groups, key=ConditionKey.sort_key)
        )
        return MetricTable(self.metric, self.unit, rows)

    def distinct(self, field: str) -> list[Any]:
        """Sorted distinct values of one condition field across all groups."""
        if field not in CONDITION_FIELDS:
            raise ValueError(f"unknown condition field {field!r}; expected one of {CONDITION_FIELDS}")
        return sorted({key.get(field) for key in self.groups}, key=_sortable)

    def pooled(
        self,
        by: Sequence[str] = CELL_FIELDS,
        *,
        where: Mapping[str, Any] | None = None,
    ) -> dict[ConditionKey, np.ndarray]:
        """Concatenate samples across every field not in ``by`` (optionally filtered by ``where``).

        The returned keys carry ``math.nan`` in the pooled *network* fields; a pooled
        cell field is not supported (``ValueError``) because kex/cert/depth are
        never mixed in any figure.
        """
        for field in by:
            if field not in CONDITION_FIELDS:
                raise ValueError(f"unknown condition field {field!r}; expected one of {CONDITION_FIELDS}")
        missing_cell = [field for field in CELL_FIELDS if field not in by]
        if missing_cell:
            raise ValueError(f"pooling over {missing_cell} is not supported; kex/cert/depth are never mixed")
        filters = dict(where or {})
        buckets: dict[ConditionKey, list[np.ndarray]] = {}
        for key, sample in self.groups.items():
            if not key.matches(filters):
                continue
            pooled_key = ConditionKey(
                latency_ms=key.latency_ms if "latency_ms" in by else math.nan,
                loss_pct=key.loss_pct if "loss_pct" in by else math.nan,
                jitter_ms=key.jitter_ms if "jitter_ms" in by else math.nan,
                kex_group=key.kex_group,
                cert_profile=key.cert_profile,
                chain_depth=key.chain_depth,
            )
            buckets.setdefault(pooled_key, []).append(np.asarray(sample, dtype=np.float64))
        return {
            key: np.concatenate(buckets[key]) for key in sorted(buckets, key=ConditionKey.sort_key)
        }


class ConditionQueries:
    """Aggregation queries over one run, built on ``ResultRepository`` row fetches.

    All heavy lifting is numpy; the repository only supplies rows.  Nanosecond
    metrics are converted to float milliseconds at this boundary; rows whose metric
    is ``None`` are dropped; pcap-derived metrics additionally require
    ``capture_ok = 1``.
    """

    def __init__(self, repository: ResultRepository | MetricRowSource) -> None:
        self._repository = repository

    # -- conditions -------------------------------------------------------------------------

    def conditions(self, run_id: int) -> list[ConditionKey]:
        """Every distinct condition the repository reports for the run (the executed grid), sorted."""
        keys = [ConditionKey.from_tuple(row) for row in self._repository.conditions(run_id)]
        return sorted(keys, key=ConditionKey.sort_key)

    # -- single metrics ---------------------------------------------------------------------

    def metric_samples(self, run_id: int, metric: str) -> MetricSamples:
        """Raw samples of one trials column (or the virtual ``bytes_total``) per condition."""
        if metric == BYTES_TOTAL_METRIC:
            return self.bytes_total_samples(run_id)
        for direction, name in PACKET_COUNT_METRICS.items():
            if metric == name:
                return self.packet_count_samples(run_id, direction=direction)
        out_name, scale = _output_name_and_scale(metric)
        return self._collect(
            run_id,
            columns=[metric],
            combine=lambda values: _scaled(values.get(metric), scale),
            require_capture=metric in PCAP_METRICS,
            metric=out_name,
            unit=unit_for(out_name),
        )

    def metric_table(self, run_id: int, metric: str) -> MetricTable:
        """Percentile table of one metric per condition (``handshake_ns`` -> ``handshake_ms``)."""
        return self.metric_samples(run_id, metric).table()

    # -- derived metrics --------------------------------------------------------------------

    def bytes_total_samples(self, run_id: int) -> MetricSamples:
        """``bytes_c2s + bytes_s2c`` per trial (client-side stream bytes), per condition."""

        def combine(values: Mapping[str, Any]) -> float | None:
            c2s, s2c = values.get("bytes_c2s"), values.get("bytes_s2c")
            if c2s is None or s2c is None:
                return None
            return float(c2s) + float(s2c)

        return self._collect(
            run_id,
            columns=["bytes_c2s", "bytes_s2c"],
            combine=combine,
            require_capture=False,
            metric=BYTES_TOTAL_METRIC,
            unit="bytes",
        )

    def bytes_total_table(self, run_id: int) -> MetricTable:
        """Percentile table of :data:`BYTES_TOTAL_METRIC` per condition."""
        return self.bytes_total_samples(run_id).table()

    def packet_count_samples(self, run_id: int, *, direction: str = "both") -> MetricSamples:
        """Payload-bearing, non-retransmitted TCP segments per trial (``capture_ok = 1`` only).

        ``direction`` is ``"both"`` (c2s + s2c), ``"c2s"`` or ``"s2c"``.
        """
        if direction not in PACKET_COUNT_METRICS:
            raise ValueError(f"direction must be one of {tuple(PACKET_COUNT_METRICS)}, got {direction!r}")
        columns = {
            "both": ["data_packet_count_c2s", "data_packet_count_s2c"],
            "c2s": ["data_packet_count_c2s"],
            "s2c": ["data_packet_count_s2c"],
        }[direction]

        def combine(values: Mapping[str, Any]) -> float | None:
            parts = [values.get(column) for column in columns]
            if any(part is None for part in parts):
                return None
            return float(sum(float(part) for part in parts))

        return self._collect(
            run_id,
            columns=columns,
            combine=combine,
            require_capture=True,
            metric=PACKET_COUNT_METRICS[direction],
            unit="packets",
        )

    def packet_count_histogram(self, run_id: int, *, direction: str = "both") -> dict[ConditionKey, dict[int, float]]:
        """Per condition: ``{segment count: fraction of trials}`` (see :func:`histogram`)."""
        samples = self.packet_count_samples(run_id, direction=direction)
        return {key: histogram(sample) for key, sample in samples.groups.items()}

    # -- internals --------------------------------------------------------------------------

    def _collect(
        self,
        run_id: int,
        *,
        columns: Sequence[str],
        combine: Callable[[Mapping[str, Any]], float | None],
        require_capture: bool,
        metric: str,
        unit: str,
    ) -> MetricSamples:
        """Fetch ``columns`` (plus ``capture_ok`` when required) and group ``combine(row)`` by condition."""
        requested = list(columns)
        if require_capture and CAPTURE_OK_COLUMN not in requested:
            requested.append(CAPTURE_OK_COLUMN)
        buckets: dict[ConditionKey, list[float]] = {}
        for raw in self._repository.fetch_metric_rows(run_id, requested):
            key, values = adapt_row(raw)
            if require_capture and not _truthy(values.get(CAPTURE_OK_COLUMN)):
                continue
            value = combine(values)
            if value is None or not math.isfinite(value):
                continue
            buckets.setdefault(key, []).append(value)
        groups = {
            key: np.asarray(buckets[key], dtype=np.float64) for key in sorted(buckets, key=ConditionKey.sort_key)
        }
        return MetricSamples(metric, unit, groups)


def adapt_row(raw: Any) -> tuple[ConditionKey, Mapping[str, Any]]:
    """Normalise one ``fetch_metric_rows`` row into ``(ConditionKey, {metric: value})``.

    The documented shape is the 7-tuple of :data:`RawMetricRow` (a ``NamedTuple``
    qualifies).  For robustness an attribute-shaped row (dataclass with the six
    condition fields and a ``metrics``/``values`` mapping) and a flat mapping row
    are accepted as well.
    """
    if isinstance(raw, Mapping):
        nested = raw.get("metrics", raw.get("values"))
        values = dict(nested) if isinstance(nested, Mapping) else {
            k: v for k, v in raw.items() if k not in CONDITION_FIELDS
        }
        return ConditionKey.from_tuple([raw[field] for field in CONDITION_FIELDS]), values
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        if len(raw) == len(CONDITION_FIELDS) + 1 and isinstance(raw[-1], Mapping):
            return ConditionKey.from_tuple(raw[:-1]), dict(raw[-1])
        raise ValueError(f"metric row must be a 7-tuple ending in a mapping, got {raw!r}")
    for attribute in ("metrics", "values"):
        nested = getattr(raw, attribute, None)
        if isinstance(nested, Mapping):
            return ConditionKey.from_tuple([getattr(raw, field) for field in CONDITION_FIELDS]), dict(nested)
    raise ValueError(f"unsupported metric row shape: {type(raw).__name__}")


def unit_for(metric: str) -> str:
    """Axis unit for a metric name (``ms``, ``ns``, ``bytes``, ``packets`` or ``count``)."""
    if metric.endswith("_ms"):
        return "ms"
    if metric.endswith("_ns") or metric.endswith("_us"):
        return metric[-2:]
    if "bytes" in metric or metric in {"max_packet_size", "syn_mss"}:
        return "bytes"
    if "packet_count" in metric or metric in {"retransmit_count", "direction_changes"}:
        return "packets"
    return "count"


def _output_name_and_scale(metric: str) -> tuple[str, float]:
    """Metric name after unit conversion and the multiplier applied to raw values."""
    if metric in NS_TO_MS_METRICS:
        return NS_TO_MS_METRICS[metric], 1e-6
    if metric.endswith("_ns"):
        return metric[: -len("_ns")] + "_ms", 1e-6
    return metric, 1.0


def _scaled(value: Any, scale: float) -> float | None:
    return None if value is None else float(value) * scale


def _truthy(value: Any) -> bool:
    return value is not None and bool(int(value))


def _canonical_float(value: float) -> float | None:
    """NaN -> None so pooled keys compare and hash consistently."""
    return None if math.isnan(value) else float(value)


def _sortable(value: Any) -> Any:
    """Sort helper: NaN network fields sort before every number; strings/ints unchanged."""
    if isinstance(value, float):
        return (0, 0.0) if math.isnan(value) else (1, value)
    return (1, value)


def _equal(a: Any, b: Any) -> bool:
    if isinstance(a, float) and isinstance(b, (int, float)):
        return (math.isnan(a) and math.isnan(float(b))) or a == float(b)
    return bool(a == b)


__all__ = [
    "BYTES_TOTAL_METRIC",
    "CAPTURE_OK_COLUMN",
    "CELL_FIELDS",
    "CONDITION_FIELDS",
    "ConditionKey",
    "ConditionQueries",
    "MetricRowSource",
    "MetricSamples",
    "MetricTable",
    "NETWORK_FIELDS",
    "NS_TO_MS_METRICS",
    "PACKET_COUNT_METRICS",
    "PCAP_METRICS",
    "PERCENTILE_METHOD",
    "QUANTILES",
    "RawMetricRow",
    "Summary",
    "adapt_row",
    "histogram",
    "summarize",
    "unit_for",
]
