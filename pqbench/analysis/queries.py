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

import dataclasses
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Protocol

import numpy as np

from pqbench.codenames import ordered_configs
from pqbench.profiles import effective_mss, segments_for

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


# ------------------------------------------------------------------ recovery-arm comparison


CONTROL_ARM: Final[str] = "base"
"""The control arm's name (``trials.recovery_arm``); it sorts first everywhere."""

#: The per-trial columns the arm comparison reads: the client-side handshake duration, the floor
#: read back off each socket, the RTO mechanism counters and the spurious-retransmission signal.
ARM_METRICS: Final[tuple[str, ...]] = (
    "handshake_ns",
    "client_rto_min_us",
    "server_rto_min_us",
    "client_tcpi_rto_us",
    "server_tcpi_rto_us",
    "client_tcpi_total_retrans",
    "server_tcpi_total_retrans",
    "client_tcpi_total_rto",
    "server_tcpi_total_rto",
    "client_tcpi_total_rto_time_ms",
    "server_tcpi_total_rto_time_ms",
    "client_tcpi_dsack_dups",
    "server_tcpi_dsack_dups",
)

#: ``{name: (column, ...)}`` -- an incidence is counted when ANY of the columns is > 0 on a trial.
#: ``retransmitted`` is the run-#1 headline quantity; ``spurious`` is the safety check that decides
#: whether a lower floor is an improvement or merely a different failure mode.
ARM_INCIDENCE_COLUMNS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "retransmitted": ("client_tcpi_total_retrans", "server_tcpi_total_retrans"),
        "rto_fired": ("client_tcpi_total_rto", "server_tcpi_total_rto"),
        "spurious": ("client_tcpi_dsack_dups", "server_tcpi_dsack_dups"),
    }
)


@dataclass(frozen=True, slots=True)
class ArmKey:
    """One cell of the arm comparison: recovery arm x network x certificate profile.

    Deliberately NOT a :class:`ConditionKey`: the arms sweep fixes the key exchange and the chain
    depth, so adding the arm to ``ConditionKey`` would change the shape every existing figure and
    CSV depends on for no gain.
    """

    recovery_arm: str
    latency_ms: float
    loss_pct: float
    cert_profile: str

    def label(self) -> str:
        """``"20ms/1% mldsa44 rto_low"`` -- the cell, the certificate and the arm."""
        return f"{self.latency_ms:g}ms/{self.loss_pct:g}% {self.cert_profile} {self.recovery_arm}"

    def sort_key(self) -> tuple[float, float, str, int, str]:
        """Network, certificate, then arm with the control first."""
        return (
            self.latency_ms,
            self.loss_pct,
            self.cert_profile,
            0 if self.recovery_arm == CONTROL_ARM else 1,
            self.recovery_arm,
        )

    def paired_with(self, recovery_arm: str) -> ArmKey:
        """The same cell in another arm (how a pair of arms is compared)."""
        return dataclasses.replace(self, recovery_arm=recovery_arm)


@dataclass(frozen=True, slots=True)
class Incidence:
    """How often something happened in one cell: ``hits`` of ``n`` trials."""

    n: int
    hits: int

    @property
    def fraction(self) -> float:
        """``hits / n``, or NaN for an empty cell (never a silent 0)."""
        return math.nan if self.n == 0 else self.hits / self.n

    @property
    def percent(self) -> float:
        """:attr:`fraction` in percent."""
        return self.fraction * 100.0


class ArmQueries:
    """Split one run by ``trials.recovery_arm``: percentiles, incidences and the applied floors.

    Reads through ``fetch_arm_rows``; a source without that method (an older repository or a test
    stand-in) yields empty results rather than raising, so a figure over a single-arm run simply
    says it has no data.
    """

    def __init__(self, repository: ResultRepository | Any) -> None:
        self._repository = repository

    @property
    def available(self) -> bool:
        """Whether the underlying source can serve arm-split rows at all."""
        return callable(getattr(self._repository, "fetch_arm_rows", None))

    def rows(self, run_id: int, metrics: Sequence[str] = ARM_METRICS) -> list[Any]:
        """The arm-split rows of the run (``[]`` when the source cannot serve them)."""
        fetch = getattr(self._repository, "fetch_arm_rows", None)
        return [] if fetch is None else list(fetch(run_id, list(metrics)))

    def arms(self, run_id: int) -> list[str]:
        """Arms present in the run, control first (from the rows, so it never over-reports)."""
        seen = {str(row[0]) for row in self.rows(run_id, ["handshake_ns"])}
        return sorted(seen, key=lambda a: (a != CONTROL_ARM, a))

    def samples(self, run_id: int, metric: str = "handshake_ns") -> dict[ArmKey, np.ndarray]:
        """Per-cell samples of one metric (``*_ns`` converted to float ms), cells sorted."""
        _, scale = _output_name_and_scale(metric)
        buckets: dict[ArmKey, list[float]] = {}
        for row in self.rows(run_id, [metric]):
            key = _arm_key(row)
            value = _scaled(row[4].get(metric), scale)
            if value is None or not math.isfinite(value):
                continue
            buckets.setdefault(key, []).append(value)
        return {k: np.asarray(buckets[k], dtype=np.float64) for k in sorted(buckets, key=ArmKey.sort_key)}

    def table(self, run_id: int, metric: str = "handshake_ns") -> dict[ArmKey, Summary]:
        """Percentile summary of one metric per cell."""
        return {key: summarize(sample) for key, sample in self.samples(run_id, metric).items()}

    def incidence(self, run_id: int, kind: str = "retransmitted") -> dict[ArmKey, Incidence]:
        """Per cell: how many trials had a non-zero counter of ``kind`` (see :data:`ARM_INCIDENCE_COLUMNS`).

        A trial counts as a hit when EITHER peer's counter is > 0.  Trials where every requested
        counter is NULL are excluded from ``n``: an unmeasured trial is not evidence of absence.
        """
        if kind not in ARM_INCIDENCE_COLUMNS:
            raise ValueError(f"unknown incidence {kind!r}; expected one of {sorted(ARM_INCIDENCE_COLUMNS)}")
        columns = ARM_INCIDENCE_COLUMNS[kind]
        counts: dict[ArmKey, list[int]] = {}
        for row in self.rows(run_id, columns):
            present = [row[4].get(column) for column in columns]
            if all(value is None for value in present):
                continue
            hit = any(value is not None and float(value) > 0 for value in present)
            bucket = counts.setdefault(_arm_key(row), [0, 0])
            bucket[0] += 1
            bucket[1] += int(hit)
        return {
            key: Incidence(n=counts[key][0], hits=counts[key][1])
            for key in sorted(counts, key=ArmKey.sort_key)
        }

    def applied_floors_us(self, run_id: int) -> dict[str, set[int]]:
        """``{arm: {every TCP_RTO_MIN_US value read back off a socket in that arm}}``.

        The dataset's own proof that the arm did what it says: the control must show only the
        kernel default and ``rto_low`` only the configured floor.  More than one value in an arm
        says the run is not what its configuration claims.
        """
        floors: dict[str, set[int]] = {}
        for row in self.rows(run_id, ["client_rto_min_us", "server_rto_min_us"]):
            bucket = floors.setdefault(str(row[0]), set())
            for column in ("client_rto_min_us", "server_rto_min_us"):
                value = row[4].get(column)
                if value is not None:
                    bucket.add(int(value))
        return floors


# ------------------------------------------------------------ packet-boundary comparison


#: The per-trial columns the boundary comparison reads.  Everything needed to check the mechanism
#: end to end is already stored: the ClientHello size, the MSS the sender actually used, how many
#: client-to-server data segments the handshake took, whether anything was retransmitted, and
#: whether recovery was timer-driven (``*_total_rto``) or fast/SACK (retransmits without an RTO).
BOUNDARY_METRICS: Final[tuple[str, ...]] = (
    "client_hello_bytes",
    "client_tcpi_snd_mss",
    "syn_mss",
    "data_packet_count_c2s",
    "packet_count_c2s",
    "retransmit_count",
    "handshake_ns",
    "client_tcpi_total_retrans",
    "server_tcpi_total_retrans",
    "client_tcpi_total_rto",
    "server_tcpi_total_rto",
    "capture_ok",
)

#: ``{name: (column, ...)}`` -- an incidence is counted when ANY column is > 0 on the trial.
#: ``retransmitted`` is the headline; ``rto_fired`` is the same quantity restricted to
#: TIMER-driven recovery, which is what the ClientHello hypothesis is actually about.
BOUNDARY_INCIDENCE_COLUMNS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "retransmitted": ("client_tcpi_total_retrans", "server_tcpi_total_retrans"),
        "rto_fired": ("client_tcpi_total_rto", "server_tcpi_total_rto"),
        "pcap_retransmit": ("retransmit_count",),
    }
)


@dataclass(frozen=True, slots=True)
class BoundaryKey:
    """One cell of the boundary comparison: MTU x key exchange x network.

    The MTU is first because it is the swept variable: the same ClientHello is measured on either
    side of the one-segment threshold, so the key exchange (and therefore the crypto) is a control
    rather than a confound.
    """

    mtu: int
    kex_group: str
    latency_ms: float
    loss_pct: float

    def label(self) -> str:
        """``"mtu1400 hybrid 20ms/1%"`` -- the link, the key exchange and the network cell."""
        return f"mtu{self.mtu} {self.kex_group} {self.latency_ms:g}ms/{self.loss_pct:g}%"

    def sort_key(self) -> tuple[int, int, str, float, float]:
        """MTU descending (1500 first, the unsplit control), then config slot order, then network."""
        order = ordered_configs()
        slot = order.index(self.kex_group) if self.kex_group in order else len(order)
        return (-self.mtu, slot, self.kex_group, self.latency_ms, self.loss_pct)


class BoundaryQueries:
    """Split one run by MTU and key exchange: sizes, segment counts and recovery incidences.

    Reads through ``fetch_boundary_rows``; a source without that method (an older repository or a
    test stand-in) yields empty results rather than raising, so an analysis over a single-MTU run
    simply says it has no data.
    """

    def __init__(self, repository: ResultRepository | Any) -> None:
        self._repository = repository

    @property
    def available(self) -> bool:
        """Whether the underlying source can serve MTU-split rows at all."""
        return callable(getattr(self._repository, "fetch_boundary_rows", None))

    def rows(self, run_id: int, metrics: Sequence[str] = BOUNDARY_METRICS) -> list[Any]:
        """The MTU-split rows of the run (``[]`` when the source cannot serve them)."""
        fetch = getattr(self._repository, "fetch_boundary_rows", None)
        return [] if fetch is None else list(fetch(run_id, list(metrics)))

    def mtus(self, run_id: int) -> list[int]:
        """MTUs present in the run, descending (1500 -- the unsplit control -- first)."""
        return sorted({int(row[0]) for row in self.rows(run_id, ["client_hello_bytes"])}, reverse=True)

    def samples(self, run_id: int, metric: str = "data_packet_count_c2s") -> dict[BoundaryKey, np.ndarray]:
        """Per-cell samples of one metric (``*_ns`` converted to float ms), cells sorted."""
        _, scale = _output_name_and_scale(metric)
        buckets: dict[BoundaryKey, list[float]] = {}
        for row in self.rows(run_id, [metric]):
            value = _scaled(row[4].get(metric), scale)
            if value is None or not math.isfinite(value):
                continue
            buckets.setdefault(_boundary_key(row), []).append(value)
        return {k: np.asarray(buckets[k], dtype=np.float64) for k in sorted(buckets, key=BoundaryKey.sort_key)}

    def table(self, run_id: int, metric: str = "data_packet_count_c2s") -> dict[BoundaryKey, Summary]:
        """Percentile summary of one metric per cell."""
        return {key: summarize(sample) for key, sample in self.samples(run_id, metric).items()}

    def incidence(self, run_id: int, kind: str = "retransmitted") -> dict[BoundaryKey, Incidence]:
        """Per cell: how many trials had a non-zero counter of ``kind``.

        A trial counts as a hit when EITHER peer's counter is > 0.  Trials where every requested
        counter is NULL are excluded from ``n``: an unmeasured trial is not evidence of absence.
        """
        if kind not in BOUNDARY_INCIDENCE_COLUMNS:
            raise ValueError(f"unknown incidence {kind!r}; expected one of {sorted(BOUNDARY_INCIDENCE_COLUMNS)}")
        columns = BOUNDARY_INCIDENCE_COLUMNS[kind]
        counts: dict[BoundaryKey, list[int]] = {}
        for row in self.rows(run_id, columns):
            present = [row[4].get(column) for column in columns]
            if all(value is None for value in present):
                continue
            hit = any(value is not None and float(value) > 0 for value in present)
            bucket = counts.setdefault(_boundary_key(row), [0, 0])
            bucket[0] += 1
            bucket[1] += int(hit)
        return {key: Incidence(n=counts[key][0], hits=counts[key][1]) for key in sorted(counts, key=BoundaryKey.sort_key)}

    def timer_driven(self, run_id: int) -> dict[BoundaryKey, Incidence]:
        """Per cell: of the trials that retransmitted AT ALL, how many had an RTO fire.

        This is the hypothesis's actual claim.  Fast retransmit needs three duplicate ACKs, which
        needs data after the gap; a one- or two-segment ClientHello cannot produce them, so its
        recovery must fall to the timer.  ``n`` counts only trials that retransmitted, so a cell
        with no loss is empty (NaN) rather than a misleading 0.
        """
        retrans = BOUNDARY_INCIDENCE_COLUMNS["retransmitted"]
        rto = BOUNDARY_INCIDENCE_COLUMNS["rto_fired"]
        counts: dict[BoundaryKey, list[int]] = {}
        for row in self.rows(run_id, (*retrans, *rto)):
            present = [row[4].get(c) for c in (*retrans, *rto)]
            if all(v is None for v in present):
                continue
            had_retrans = any(row[4].get(c) is not None and float(row[4][c]) > 0 for c in retrans)
            if not had_retrans:
                continue
            had_rto = any(row[4].get(c) is not None and float(row[4][c]) > 0 for c in rto)
            bucket = counts.setdefault(_boundary_key(row), [0, 0])
            bucket[0] += 1
            bucket[1] += int(had_rto)
        return {key: Incidence(n=counts[key][0], hits=counts[key][1]) for key in sorted(counts, key=BoundaryKey.sort_key)}

    def client_hello_segments(self, run_id: int) -> dict[BoundaryKey, dict[str, float]]:
        """Per cell: the measured ClientHello size, the MSS in force, and the predicted segments.

        ``segments_measured`` is the p50 ``data_packet_count_c2s`` from the pcap (what the wire
        did); ``segments_predicted`` is ``ceil(client_hello_bytes / effective_mss(mtu))`` (what the
        arithmetic says).  The two disagreeing is the signal that the emulation is not doing what
        the configuration claims.
        """
        out: dict[BoundaryKey, dict[str, float]] = {}
        sizes = self.table(run_id, "client_hello_bytes")
        mss = self.table(run_id, "client_tcpi_snd_mss")
        segments = self.table(run_id, "data_packet_count_c2s")
        for key in sorted(sizes, key=BoundaryKey.sort_key):
            hello = sizes[key].p50
            out[key] = {
                "client_hello_bytes": hello,
                "snd_mss": mss[key].p50 if key in mss else math.nan,
                "effective_mss": float(effective_mss(key.mtu)),
                "segments_predicted": float(segments_for(round(hello), key.mtu)) if math.isfinite(hello) else math.nan,
                "segments_measured": segments[key].p50 if key in segments else math.nan,
            }
        return out


def _boundary_key(row: Any) -> BoundaryKey:
    """``(mtu, kex_group, latency_ms, loss_pct, values)`` -> :class:`BoundaryKey`."""
    return BoundaryKey(int(row[0]), str(row[1]), float(row[2]), float(row[3]))


def _arm_key(row: Any) -> ArmKey:
    """``(recovery_arm, latency_ms, loss_pct, cert_profile, values)`` -> :class:`ArmKey`."""
    return ArmKey(str(row[0]), float(row[1]), float(row[2]), str(row[3]))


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
    "ARM_INCIDENCE_COLUMNS",
    "ARM_METRICS",
    "BYTES_TOTAL_METRIC",
    "CONTROL_ARM",
    "ArmKey",
    "ArmQueries",
    "Incidence",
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
