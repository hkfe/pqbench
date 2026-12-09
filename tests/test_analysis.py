"""Tests for pqbench.analysis (queries + plots).

Two data paths:

* ``StandInRepository`` -- an in-memory stand-in honouring the ``ResultRepository``
  contract of DESIGN.md section 9.4 (``fetch_metric_rows`` returns the 7-tuple row
  shape and already excludes warm-up and failed trials; ``conditions`` returns the
  distinct sorted condition tuples).  Every deterministic, hand-computed assertion
  runs against it so the analysis layer is testable before storage exists.
* the real ``ResultRepository`` (SQLite) when ``pqbench.storage`` is importable,
  both on a DB built from the same synthetic dataset and on the shared
  ``synthetic_populated_db`` conftest fixture; those tests skip otherwise.
"""

from __future__ import annotations

import csv
import dataclasses
import importlib
import logging
import math
import struct
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, NamedTuple

import matplotlib
import matplotlib.axes
import matplotlib.colors
import numpy as np
import pytest
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure

from pqbench.analysis.plots import (
    ARM_CSV_HEADER,
    ARM_FIGURE,
    CERT_LINESTYLE,
    CSV_HEADER,
    FALLBACK_STYLE,
    FIGURES,
    KEX_STYLE,
    MAX_FIGURE_WIDTH_IN,
    RC,
    CsvRow,
    FigureOutput,
    Plotter,
    _kex_label,
    _yerr,
)
from pqbench.analysis.queries import (
    CONDITION_FIELDS,
    ArmKey,
    ArmQueries,
    BoundaryKey,
    BoundaryQueries,
    Incidence,
    NS_TO_MS_METRICS,
    PACKET_COUNT_METRICS,
    PERCENTILE_METHOD,
    QUANTILES,
    ConditionKey,
    ConditionQueries,
    MetricTable,
    Summary,
    adapt_row,
    histogram,
    summarize,
    unit_for,
)
from pqbench.codenames import CODENAMES, figure_label, ordered_configs

# --------------------------------------------------------------------------------------------
# synthetic dataset (hand-computable)
# --------------------------------------------------------------------------------------------

RUN_ID = 1
LATENCIES = (0.0, 20.0, 100.0)
LOSSES = (0.0, 1.0)
KEXES = ("classical", "hybrid")
CERT = "ecdsa_p256"
DEPTH = 1
REPS = 12
WARMUP = 2
VALID_PER_CELL = REPS - WARMUP - 1  # one failure per cell -> 9
WARMUP_HANDSHAKE_NS = 9_999_000_000  # absurd value: must never influence any statistic
FAILED_HANDSHAKE_NS = 8_888_000_000
BYTES_S2C = {"classical": 1200, "hybrid": 2400}
BYTES_C2S_BASE = {"classical": 300, "hybrid": 1500}
NUMERIC_COLUMNS = frozenset(
    {
        "tcp_connect_ns", "handshake_ns", "total_ns", "server_handshake_ns", "server_total_ns",
        "bytes_c2s", "bytes_s2c", "client_hello_bytes", "server_flight_bytes",
        "peer_cert_chain_bytes", "cert_chain_len",
        "packet_count_c2s", "packet_count_s2c", "max_packet_size", "retransmit_count",
        "data_packet_count_c2s", "data_packet_count_s2c", "direction_changes",
        "dup_ack_count", "out_of_order_count", "foreign_frames", "bytes_c2s_wire", "bytes_s2c_wire",
        "client_hello_record_bytes", "server_flight_payload_bytes", "server_flight_wire_bytes",
        "syn_mss", "syn_to_synack_ns", "capture_ok", "measured_rtt_ms",
        "tcpdump_captured", "tcpdump_received_by_filter", "tcpdump_dropped_by_kernel",
    }
)


def base_handshake_ms(latency_ms: float, loss_pct: float, kex: str) -> float:
    """Hand-computable per-cell offset: valid trial i has handshake = base + i ms."""
    return latency_ms + 1.0 + (0.5 if kex == "hybrid" else 0.0) + 2.0 * loss_pct


@dataclass(frozen=True, slots=True)
class SynthTrial:
    """One synthetic trials row (only the columns the analysis layer touches)."""

    run_id: int
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    kex_group: str
    cert_profile: str
    chain_depth: int
    repetition_index: int
    is_warmup: bool
    success: bool
    values: Mapping[str, Any]


def build_dataset(
    run_id: int = RUN_ID,
    *,
    latencies: Sequence[float] = LATENCIES,
    losses: Sequence[float] = LOSSES,
    kexes: Sequence[str] = KEXES,
    certs: Sequence[str] = (CERT,),
    depths: Sequence[int] = (DEPTH,),
) -> list[SynthTrial]:
    """Default: 3 latencies x 2 losses x 2 kex x 1 cert x depth 1, 12 reps: 2 warm-ups + 1 failure per cell.

    The grid axes are overridable so layout tests can build wider grids (two cert
    profiles, the SPEC default 5 x 5 x 3 grid, a run without a 0 % loss cell) while
    every per-trial value keeps the same hand-computable layout.
    """
    trials: list[SynthTrial] = []
    for latency in latencies:
        for loss in losses:
            for kex in kexes:
                for cert in certs:
                    for depth in depths:
                        trials.extend(
                            _cell_trials(run_id, latency, loss, kex, cert, depth)
                        )
    return trials


def _cell_trials(run_id: int, latency: float, loss: float, kex: str, cert: str, depth: int) -> list[SynthTrial]:
    base_ns = int(round(base_handshake_ms(latency, loss, kex) * 1e6))
    trials: list[SynthTrial] = []
    valid_index = 0
    for rep in range(REPS):
        is_warmup = rep < WARMUP
        failed = rep == REPS - 1
        if is_warmup:
            values: dict[str, Any] = {
                "handshake_ns": WARMUP_HANDSHAKE_NS,
                "bytes_c2s": 1, "bytes_s2c": 1,
                "data_packet_count_c2s": 77, "data_packet_count_s2c": 77, "capture_ok": 1,
            }
        elif failed:
            values = {
                "handshake_ns": FAILED_HANDSHAKE_NS,
                "bytes_c2s": None, "bytes_s2c": None,
                "data_packet_count_c2s": 88, "data_packet_count_s2c": 88, "capture_ok": 1,
            }
        else:
            i = valid_index
            valid_index += 1
            captured = i % 3 != 2  # 6 of the 9 valid trials carry a usable capture
            values = {
                "handshake_ns": base_ns + i * 1_000_000,
                "tcp_connect_ns": int(latency * 1e6) + 100_000,
                "bytes_c2s": BYTES_C2S_BASE.get(kex, 1300) + (i % 2),
                "bytes_s2c": BYTES_S2C.get(kex, 1800),
                "capture_ok": 1 if captured else 0,
                # counts of trials WITHOUT capture_ok are poisoned on purpose
                "data_packet_count_c2s": 2 if captured else 99,
                "data_packet_count_s2c": (1 if kex == "classical" else 2 + (i % 2)) if captured else 99,
            }
        trials.append(SynthTrial(run_id, latency, loss, 0.0, kex, cert, depth, rep, is_warmup, not failed, values))
    return trials


class StandInRepository:
    """In-memory stand-in for the two ``ResultRepository`` methods the analysis layer uses.

    Mirrors the storage contract: rows are 7-tuples
    ``(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth, {metric: value})``,
    warm-up (``is_warmup=1``) and failed (``success=0``) trials are excluded, and metric
    names are validated against an allow-list of numeric trials columns.
    """

    def __init__(self, trials: Iterable[SynthTrial]) -> None:
        self._trials = tuple(trials)
        self.requests: list[tuple[int, tuple[str, ...]]] = []

    def _valid(self, run_id: int) -> list[SynthTrial]:
        return [t for t in self._trials if t.run_id == run_id and not t.is_warmup and t.success]

    def fetch_metric_rows(self, run_id: int, metrics: Sequence[str]) -> list[tuple[Any, ...]]:
        for metric in metrics:
            if metric not in NUMERIC_COLUMNS:
                raise ValueError(f"metric {metric!r} is not an allow-listed numeric trials column")
        self.requests.append((run_id, tuple(metrics)))
        return [
            (t.latency_ms, t.loss_pct, t.jitter_ms, t.kex_group, t.cert_profile, t.chain_depth,
             {m: t.values.get(m) for m in metrics})
            for t in self._valid(run_id)
        ]

    def conditions(self, run_id: int) -> list[tuple[float, float, float, str, str, int]]:
        return sorted({
            (t.latency_ms, t.loss_pct, t.jitter_ms, t.kex_group, t.cert_profile, t.chain_depth)
            for t in self._valid(run_id)
        })


@pytest.fixture
def dataset() -> list[SynthTrial]:
    return build_dataset()


@pytest.fixture
def stand_in(dataset: list[SynthTrial]) -> StandInRepository:
    return StandInRepository(dataset)


@pytest.fixture
def queries(stand_in: StandInRepository) -> ConditionQueries:
    return ConditionQueries(stand_in)


@pytest.fixture
def plotter(stand_in: StandInRepository, tmp_path: Path) -> Plotter:
    return Plotter(stand_in, tmp_path / "figures")


@pytest.fixture
def captured_figures(monkeypatch: pytest.MonkeyPatch) -> dict[str, Figure]:
    """Record the ``Figure`` each ``Plotter`` method hands to ``_write`` (keyed by figure name)."""
    figures: dict[str, Figure] = {}
    original = Plotter._write

    def recording(self: Plotter, name: str, fig: Figure, rows: Sequence[CsvRow]) -> FigureOutput:
        figures[name] = fig
        return original(self, name, fig, rows)

    monkeypatch.setattr(Plotter, "_write", recording)
    return figures


def draw(fig: Figure) -> Any:
    """Attach an Agg canvas, run the layout engine and return the renderer (for text extents)."""
    with matplotlib.rc_context(RC):
        canvas = FigureCanvasAgg(fig)
        canvas.draw()
        return canvas.get_renderer()


def axes_texts(fig: Figure) -> list[str]:
    return [text.get_text() for ax in fig.axes for text in ax.texts]


def legend_labels(fig: Figure) -> list[str]:
    """Entries of the figure-level legend, or of the single axes legend (figure 3)."""
    legends = list(fig.legends) or [legend for ax in fig.axes if (legend := ax.get_legend()) is not None]
    return [text.get_text() for legend in legends for text in legend.get_texts()]


def rendered_strings(fig: Figure) -> list[str]:
    """Every string a reader of the figure can see (legend, titles, axis labels, ticks, annotations)."""
    strings = [*legend_labels(fig), fig.get_suptitle(), *axes_texts(fig)]
    for ax in fig.axes:
        strings.extend([ax.get_title(), ax.get_xlabel(), ax.get_ylabel()])
        strings.extend(tick.get_text() for tick in (*ax.get_xticklabels(), *ax.get_yticklabels()))
    return [s for s in strings if s]


def png_size_px(path: Path) -> tuple[int, int]:
    """Width and height from the PNG IHDR chunk."""
    data = path.read_bytes()
    assert data[12:16] == b"IHDR"
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == list(CSV_HEADER)
        return list(reader)


def png_pixels_per_metre(path: Path) -> int:
    """Parse the PNG pHYs chunk (dpi is stored as pixels per metre)."""
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    offset = 8
    while offset < len(data):
        length, kind = struct.unpack(">I4s", data[offset:offset + 8])
        if kind == b"pHYs":
            x_ppm, _y_ppm, unit = struct.unpack(">IIB", data[offset + 8:offset + 17])
            assert unit == 1
            return x_ppm
        offset += 12 + length
    raise AssertionError("PNG has no pHYs chunk")


# --------------------------------------------------------------------------------------------
# statistics
# --------------------------------------------------------------------------------------------


class TestSummarize:
    def test_hand_computed_percentiles(self) -> None:
        s = summarize([1, 2, 3, 4])
        assert s.n == 4
        assert s.p50 == 2.5
        assert s.p25 == pytest.approx(1.75)
        assert s.p75 == pytest.approx(3.25)
        assert s.p95 == pytest.approx(3.85)
        assert s.p99 == pytest.approx(3.97)

    def test_order_independent_and_matches_numpy_linear(self) -> None:
        rng = np.random.default_rng(7)
        values = rng.lognormal(mean=3.0, sigma=0.8, size=91)  # skewed like handshake times
        s = summarize(values)
        assert s.p50 == float(np.median(values))
        expected = np.percentile(values, list(QUANTILES.values()), method=PERCENTILE_METHOD)
        assert [s.p25, s.p50, s.p75, s.p95, s.p99] == pytest.approx(list(expected))
        assert summarize(values[::-1]) == s

    def test_nine_valid_trials_layout(self) -> None:
        values = [10.0 + i for i in range(VALID_PER_CELL)]
        s = summarize(values)
        assert s == Summary(9, 12.0, 14.0, 16.0, pytest.approx(17.6), pytest.approx(17.92))

    def test_empty_and_non_finite(self) -> None:
        s = summarize([])
        assert s.n == 0
        assert all(math.isnan(v) for v in s.as_dict().values())
        assert summarize([math.nan, 5.0, math.inf]).p50 == 5.0

    def test_statistic_lookup(self) -> None:
        s = summarize([1, 2, 3])
        assert s.statistic("p50") == 2.0
        assert list(s.as_dict()) == ["p25", "p50", "p75", "p95", "p99"]
        with pytest.raises(ValueError):
            s.statistic("average")


def test_histogram_fractions() -> None:
    assert histogram([3, 3, 4, 5, 5, 5]) == {3: pytest.approx(1 / 3), 4: pytest.approx(1 / 6), 5: 0.5}
    assert histogram([]) == {}
    assert sum(histogram([1, 2, 2, 9]).values()) == pytest.approx(1.0)


def test_unit_for() -> None:
    assert unit_for("handshake_ms") == "ms"
    assert unit_for("bytes_total") == "bytes"
    assert unit_for("data_packet_count_total") == "packets"
    assert unit_for("syn_to_synack_ns") == "ns"


# --------------------------------------------------------------------------------------------
# row adaptation and table helpers
# --------------------------------------------------------------------------------------------


class _NamedRow(NamedTuple):
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    kex_group: str
    cert_profile: str
    chain_depth: int
    metrics: dict[str, Any]


@dataclass(frozen=True)
class _DataclassRow:
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    kex_group: str
    cert_profile: str
    chain_depth: int
    metrics: dict[str, Any]


@pytest.mark.parametrize(
    "raw",
    [
        (20.0, 0.5, 0.0, "hybrid", "mldsa44", 2, {"handshake_ns": 5}),
        _NamedRow(20, 0.5, 0, "hybrid", "mldsa44", 2, {"handshake_ns": 5}),
        _DataclassRow(20.0, 0.5, 0.0, "hybrid", "mldsa44", 2, {"handshake_ns": 5}),
        {"latency_ms": 20, "loss_pct": 0.5, "jitter_ms": 0, "kex_group": "hybrid", "cert_profile": "mldsa44",
         "chain_depth": 2, "handshake_ns": 5},
    ],
)
def test_adapt_row_shapes(raw: Any) -> None:
    key, values = adapt_row(raw)
    assert key == ConditionKey(20.0, 0.5, 0.0, "hybrid", "mldsa44", 2)
    assert isinstance(key.latency_ms, float) and isinstance(key.chain_depth, int)
    assert values == {"handshake_ns": 5}


def test_adapt_row_rejects_unknown_shape() -> None:
    with pytest.raises(ValueError):
        adapt_row((1.0, 2.0, 3.0))
    with pytest.raises(ValueError):
        adapt_row(object())


def test_condition_key_label_and_matching() -> None:
    key = ConditionKey(50.0, 1.0, 0.0, "pq_only", "ecdsa_p256", 3)
    assert key.label() == "50ms/1%"
    assert key.matches({"latency_ms": 50, "kex_group": "pq_only"})
    assert not key.matches({"loss_pct": 0.0})
    assert ConditionKey(math.nan, 0.0, 0.0, "a", "b", 1).matches({"latency_ms": math.nan})
    with pytest.raises(ValueError):
        key.get("mtu")
    assert ConditionKey.from_tuple([0, 0, 0, "classical", "ecdsa_p256", "1"]).chain_depth == 1


class TestMetricTable:
    def test_by_series_distinct(self, queries: ConditionQueries) -> None:
        table = queries.metric_table(RUN_ID, "handshake_ns")
        assert table.metric == "handshake_ms" and table.unit == "ms"
        assert len(table) == len(LATENCIES) * len(LOSSES) * len(KEXES)
        assert table.distinct("latency_ms") == list(LATENCIES)
        assert table.distinct("kex_group") == sorted(KEXES)
        xs, summaries = table.series(
            "latency_ms",
            where={"loss_pct": 1.0, "jitter_ms": 0.0, "kex_group": "hybrid", "cert_profile": CERT, "chain_depth": DEPTH},
        )
        assert xs.tolist() == list(LATENCIES)
        assert [s.p50 for s in summaries] == [base_handshake_ms(lat, 1.0, "hybrid") + 4.0 for lat in LATENCIES]
        assert len(table.by(kex_group="classical")) == len(LATENCIES) * len(LOSSES)
        assert table.by(kex_group="pq_only") == []

    def test_series_refuses_ambiguity(self, queries: ConditionQueries) -> None:
        table = queries.metric_table(RUN_ID, "handshake_ns")
        with pytest.raises(ValueError, match="ambiguous"):
            table.series("latency_ms", where={"kex_group": "hybrid"})  # loss not pinned
        with pytest.raises(ValueError):
            table.series("mtu", where={})
        with pytest.raises(ValueError):
            table.by(profile_id="x")

    def test_empty_table(self) -> None:
        table = MetricTable("handshake_ms", "ms", ())
        xs, summaries = table.series("latency_ms", where={"kex_group": "hybrid"})
        assert xs.size == 0 and summaries == []
        assert table.distinct("chain_depth") == []


# --------------------------------------------------------------------------------------------
# ConditionQueries against the stand-in
# --------------------------------------------------------------------------------------------


class TestConditionQueries:
    def test_conditions(self, queries: ConditionQueries) -> None:
        keys = queries.conditions(RUN_ID)
        assert len(keys) == 12
        assert keys[0] == ConditionKey(0.0, 0.0, 0.0, "classical", CERT, DEPTH)
        assert keys == sorted(keys, key=ConditionKey.sort_key)
        assert queries.conditions(999) == []

    def test_ns_to_ms_and_hand_computed_percentiles(self, queries: ConditionQueries) -> None:
        table = queries.metric_table(RUN_ID, "handshake_ns")
        for key, s in table.rows:
            base = base_handshake_ms(key.latency_ms, key.loss_pct, key.kex_group)
            assert s.n == VALID_PER_CELL
            assert s.p25 == pytest.approx(base + 2.0)
            assert s.p50 == pytest.approx(base + 4.0)
            assert s.p75 == pytest.approx(base + 6.0)
            assert s.p95 == pytest.approx(base + 7.6)
            assert s.p99 == pytest.approx(base + 7.92)

    def test_warmup_and_failed_trials_are_excluded(self, queries: ConditionQueries, stand_in: StandInRepository) -> None:
        table = queries.metric_table(RUN_ID, "handshake_ns")
        biggest = max(s.p99 for _, s in table.rows)
        assert biggest < WARMUP_HANDSHAKE_NS / 1e6 / 10
        assert biggest < FAILED_HANDSHAKE_NS / 1e6 / 10
        assert all(s.n == VALID_PER_CELL for _, s in table.rows)
        # the repository was asked for the metric column only (no flags leak into the request)
        assert stand_in.requests[-1] == (RUN_ID, ("handshake_ns",))

    def test_rows_with_none_are_dropped(self) -> None:
        trials = build_dataset()
        # two valid classical trials at 0 ms / 0 % carry no handshake measurement
        patched = [
            dataclasses.replace(t, values={**t.values, "handshake_ns": None})
            if (t.latency_ms == 0.0 and t.loss_pct == 0.0 and t.kex_group == "classical" and t.repetition_index in (2, 3))
            else t
            for t in trials
        ]
        table = ConditionQueries(StandInRepository(patched)).metric_table(RUN_ID, "handshake_ns")
        n_by_key = {key: s.n for key, s in table.rows}
        assert n_by_key[ConditionKey(0.0, 0.0, 0.0, "classical", CERT, DEPTH)] == VALID_PER_CELL - 2
        assert n_by_key[ConditionKey(0.0, 0.0, 0.0, "hybrid", CERT, DEPTH)] == VALID_PER_CELL

    def test_generic_ns_metric_conversion(self, queries: ConditionQueries) -> None:
        table = queries.metric_table(RUN_ID, "tcp_connect_ns")
        assert table.metric == "tcp_connect_ms" and table.unit == "ms"
        key = ConditionKey(20.0, 0.0, 0.0, "classical", CERT, DEPTH)
        assert dict(table.rows)[key].p50 == pytest.approx(20.1)

    def test_unknown_metric_propagates_repository_error(self, queries: ConditionQueries) -> None:
        with pytest.raises(ValueError):
            queries.metric_table(RUN_ID, "drop table trials")

    def test_bytes_total_table(self, queries: ConditionQueries) -> None:
        table = queries.bytes_total_table(RUN_ID)
        assert table.metric == "bytes_total" and table.unit == "bytes"
        for key, s in table.rows:
            assert s.n == VALID_PER_CELL
            # per cell: five values at base, four at base+1 -> p50 (index 4 of 9) is the base
            assert s.p50 == BYTES_C2S_BASE[key.kex_group] + BYTES_S2C[key.kex_group]
        pooled = queries.bytes_total_samples(RUN_ID).pooled()
        assert set(pooled) == {ConditionKey(math.nan, math.nan, math.nan, k, CERT, DEPTH) for k in KEXES}
        for key, sample in pooled.items():
            assert sample.size == VALID_PER_CELL * len(LATENCIES) * len(LOSSES)
            assert summarize(sample).p50 == BYTES_C2S_BASE[key.kex_group] + BYTES_S2C[key.kex_group]

    def test_packet_count_requires_capture_ok(self, queries: ConditionQueries, stand_in: StandInRepository) -> None:
        hist = queries.packet_count_histogram(RUN_ID)
        assert stand_in.requests[-1] == (RUN_ID, ("data_packet_count_c2s", "data_packet_count_s2c", "capture_ok"))
        classical = hist[ConditionKey(0.0, 0.0, 0.0, "classical", CERT, DEPTH)]
        hybrid = hist[ConditionKey(0.0, 0.0, 0.0, "hybrid", CERT, DEPTH)]
        assert classical == {3: 1.0}
        assert hybrid == {4: 0.5, 5: 0.5}
        assert all(198 not in h and 176 not in h for h in hist.values())  # poisoned rows never counted
        s2c = queries.packet_count_samples(RUN_ID, direction="s2c")
        assert s2c.metric == "data_packet_count_s2c" and s2c.unit == "packets"
        assert s2c.groups[ConditionKey(0.0, 0.0, 0.0, "classical", CERT, DEPTH)].size == 6
        with pytest.raises(ValueError):
            queries.packet_count_samples(RUN_ID, direction="sideways")

    def test_pooled_filters_and_guards(self, queries: ConditionQueries) -> None:
        samples = queries.packet_count_samples(RUN_ID)
        pooled = samples.pooled(("loss_pct", "kex_group", "cert_profile", "chain_depth"), where={"loss_pct": 0.0})
        key = ConditionKey(math.nan, 0.0, math.nan, "hybrid", CERT, DEPTH)
        assert set(pooled) == {key, ConditionKey(math.nan, 0.0, math.nan, "classical", CERT, DEPTH)}
        assert pooled[key].size == 6 * len(LATENCIES)
        assert histogram(pooled[key]) == {4: 0.5, 5: 0.5}
        with pytest.raises(ValueError):
            samples.pooled(("latency_ms",))  # would mix kex groups
        with pytest.raises(ValueError):
            samples.pooled(("mtu", *CONDITION_FIELDS[3:]))

    def test_metric_samples_dispatches_virtual_metrics(self, queries: ConditionQueries) -> None:
        assert queries.metric_samples(RUN_ID, "bytes_total").metric == "bytes_total"
        assert queries.metric_samples(RUN_ID, "data_packet_count_total").metric == "data_packet_count_total"


# --------------------------------------------------------------------------------------------
# Plotter
# --------------------------------------------------------------------------------------------


def assert_output_files(output: FigureOutput, out_dir: Path) -> None:
    for path, suffix in ((output.png, ".png"), (output.svg, ".svg"), (output.csv, ".csv")):
        assert path.parent == out_dir
        assert path.name == output.name + suffix
        assert path.is_file() and path.stat().st_size > 0
    assert output.png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    assert b"<svg" in output.svg.read_bytes()[:600]


class TestPlotter:
    def test_render_all_writes_fifteen_files(self, plotter: Plotter) -> None:
        outputs = plotter.render_all(RUN_ID)
        assert [o.name for o in outputs] == list(FIGURES)
        for output in outputs:
            assert_output_files(output, plotter.out_dir)
            assert output.rows == len(read_csv(output.csv))
        files = sorted(p.name for p in plotter.out_dir.iterdir())
        assert len(files) == 15
        assert files == sorted(f"{name}{ext}" for name in FIGURES for ext in (".png", ".svg", ".csv"))

    def test_png_is_300_dpi_by_default(self, plotter: Plotter, stand_in: StandInRepository, tmp_path: Path) -> None:
        output = plotter.bytes_on_wire(RUN_ID)
        assert png_pixels_per_metre(output.png) == round(300 / 0.0254)
        low = Plotter(stand_in, tmp_path / "low", dpi=72).bytes_on_wire(RUN_ID)
        assert png_pixels_per_metre(low.png) == round(72 / 0.0254)

    def test_fig1_csv_exact_contents(self, plotter: Plotter) -> None:
        output = plotter.handshake_time_vs_latency(RUN_ID)
        rows = read_csv(output.csv)
        assert len(rows) == len(LATENCIES) * len(KEXES) * 3  # loss 0 only; p25/p50/p75
        assert {r["figure"] for r in rows} == {FIGURES[0]}
        assert {r["loss_pct"] for r in rows} == {"0"}
        assert {r["metric"] for r in rows} == {"handshake_ms"}
        assert {r["statistic"] for r in rows} == {"p25", "p50", "p75"}
        assert {r["bin"] for r in rows} == {""}
        assert {r["n"] for r in rows} == {str(VALID_PER_CELL)}
        by = {(float(r["latency_ms"]), r["kex_group"], r["statistic"]): float(r["value"]) for r in rows}
        assert by[(20.0, "hybrid", "p50")] == pytest.approx(base_handshake_ms(20.0, 0.0, "hybrid") + 4.0)
        assert by[(20.0, "hybrid", "p25")] == pytest.approx(base_handshake_ms(20.0, 0.0, "hybrid") + 2.0)
        assert by[(100.0, "classical", "p75")] == pytest.approx(base_handshake_ms(100.0, 0.0, "classical") + 6.0)
        # sorted by key columns -> byte-stable
        keys = [(float(r["latency_ms"]), r["kex_group"], r["statistic"]) for r in rows]
        assert keys == sorted(keys)

    def test_fig1_loss_selector(self, plotter: Plotter) -> None:
        output = plotter.handshake_time_vs_latency(RUN_ID, loss_pct=1.0)
        rows = read_csv(output.csv)
        assert {r["loss_pct"] for r in rows} == {"1"}
        assert len(rows) == len(LATENCIES) * len(KEXES) * 3
        none = plotter.handshake_time_vs_latency(RUN_ID, loss_pct=7.0)
        assert none.rows == 0 and read_csv(none.csv) == []

    def test_fig2_csv(self, plotter: Plotter) -> None:
        output = plotter.handshake_time_vs_loss(RUN_ID)
        rows = read_csv(output.csv)
        assert len(rows) == len(LATENCIES) * len(LOSSES) * len(KEXES) * 3
        assert {r["statistic"] for r in rows} == {"p25", "p50", "p75"}
        single = plotter.handshake_time_vs_loss(RUN_ID, latency_ms=20)
        rows = read_csv(single.csv)
        assert {r["latency_ms"] for r in rows} == {"20"}
        assert len(rows) == len(LOSSES) * len(KEXES) * 3
        by = {(float(r["loss_pct"]), r["kex_group"], r["statistic"]): float(r["value"]) for r in rows}
        assert by[(1.0, "classical", "p50")] == pytest.approx(base_handshake_ms(20.0, 1.0, "classical") + 4.0)

    def test_fig3_csv(self, plotter: Plotter) -> None:
        output = plotter.bytes_on_wire(RUN_ID)
        rows = read_csv(output.csv)
        assert len(rows) == 3 * len(KEXES)  # bytes_total, bytes_c2s, bytes_s2c x kex, one cert x depth cell
        assert {r["statistic"] for r in rows} == {"p50"}
        assert {r["latency_ms"] for r in rows} == {""} and {r["loss_pct"] for r in rows} == {""}
        n = VALID_PER_CELL * len(LATENCIES) * len(LOSSES)
        assert {r["n"] for r in rows} == {str(n)}
        by = {(r["kex_group"], r["metric"]): float(r["value"]) for r in rows}
        assert by[("hybrid", "bytes_total")] == BYTES_C2S_BASE["hybrid"] + BYTES_S2C["hybrid"]
        assert by[("hybrid", "bytes_c2s")] == BYTES_C2S_BASE["hybrid"]
        assert by[("classical", "bytes_s2c")] == BYTES_S2C["classical"]

    def test_fig4_csv(self, plotter: Plotter) -> None:
        output = plotter.packet_count_distribution(RUN_ID)
        rows = read_csv(output.csv)
        assert {r["statistic"] for r in rows} == {"fraction"}
        assert {r["metric"] for r in rows} == {"data_packet_count_total"}
        assert {r["loss_pct"] for r in rows} == {"0"} and {r["latency_ms"] for r in rows} == {""}
        by = {(r["kex_group"], int(r["bin"])): (float(r["value"]), int(r["n"])) for r in rows}
        assert by == {
            ("classical", 3): (1.0, 6 * len(LATENCIES)),
            ("hybrid", 4): (0.5, 6 * len(LATENCIES)),
            ("hybrid", 5): (0.5, 6 * len(LATENCIES)),
        }

    def test_fig5_csv(self, plotter: Plotter) -> None:
        output = plotter.tail_latency(RUN_ID)
        rows = read_csv(output.csv)
        assert len(rows) == len(LATENCIES) * len(LOSSES) * len(KEXES) * 3
        assert {r["statistic"] for r in rows} == {"p50", "p95", "p99"}
        by = {(float(r["latency_ms"]), float(r["loss_pct"]), r["kex_group"], r["statistic"]): float(r["value"]) for r in rows}
        base = base_handshake_ms(100.0, 1.0, "hybrid")
        assert by[(100.0, 1.0, "hybrid", "p50")] == pytest.approx(base + 4.0)
        assert by[(100.0, 1.0, "hybrid", "p95")] == pytest.approx(base + 7.6)
        assert by[(100.0, 1.0, "hybrid", "p99")] == pytest.approx(base + 7.92)

    def test_no_csv_row_is_an_average(self, plotter: Plotter) -> None:
        for output in plotter.render_all(RUN_ID):
            statistics = {r["statistic"] for r in read_csv(output.csv)}
            assert statistics <= {"p25", "p50", "p75", "p95", "p99", "fraction"}
            assert "mean" not in statistics and "avg" not in statistics

    def test_empty_run_still_writes_all_files(self, plotter: Plotter, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="pqbench.analysis.plots"):
            outputs = plotter.render_all(999)
        assert len(outputs) == 5
        for output in outputs:
            assert_output_files(output, plotter.out_dir)
            assert output.rows == 0
            assert read_csv(output.csv) == []
        # every empty figure is reported by name; a silent empty figure is the failure mode guarded here
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING and r.name == "pqbench.analysis.plots"]
        assert sorted(r.getMessage().split(" ")[0] for r in warnings) == sorted(FIGURES)

    def test_populated_run_logs_no_warning(self, plotter: Plotter, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="pqbench.analysis.plots"):
            outputs = plotter.render_all(RUN_ID)
        assert all(o.rows > 0 for o in outputs)
        assert [r for r in caplog.records if r.name == "pqbench.analysis.plots"] == []

    def test_svg_output_is_deterministic(self, stand_in: StandInRepository, tmp_path: Path) -> None:
        first = Plotter(stand_in, tmp_path / "a").handshake_time_vs_latency(RUN_ID)
        second = Plotter(stand_in, tmp_path / "b").handshake_time_vs_latency(RUN_ID)
        assert first.svg.read_bytes() == second.svg.read_bytes()
        assert first.csv.read_bytes() == second.csv.read_bytes()

    def test_kex_colours_are_fixed_per_group(self) -> None:
        assert list(KEX_STYLE) == ["classical", "hybrid", "pq_only", "pq_only_1024", "pq_only_512", "hybrid_p256"]
        assert len({colour for colour, _ in KEX_STYLE.values()}) == len(KEX_STYLE)

    def test_csv_row_formatting(self) -> None:
        row = CsvRow(FIGURES[2], None, None, None, "hybrid", CERT, 1, "bytes_total", "p50", None, 3900.0, 54)
        record = row.record()
        assert tuple(record) == CSV_HEADER
        assert record["latency_ms"] == "" and record["bin"] == "" and record["value"] == "3900" and record["n"] == "54"
        key = ConditionKey(20.0, 0.5, 0.0, "hybrid", CERT, 1)
        from_key = CsvRow.from_key(FIGURES[0], key, metric="handshake_ms", statistic="p50", value=21.0161, n=90)
        assert from_key.record()["latency_ms"] == "20" and from_key.record()["value"] == "21.0161"
        assert row.sort_key() < from_key.sort_key()  # pooled (blank) network fields sort first


# --------------------------------------------------------------------------------------------
# Plotter: error bars are what the CSV says (asymmetric p25-p75, never symmetric)
# --------------------------------------------------------------------------------------------

SKEW_MS = (0, 0, 0, 1, 2, 4, 8, 16, 32)
"""Valid-trial offsets for the skewed dataset: p25 = base + 0, p50 = base + 2, p75 = base + 8."""


def skewed_dataset() -> list[SynthTrial]:
    """The default dataset with right-skewed handshake times, so p50 - p25 (2 ms) != p75 - p50 (6 ms)."""
    out: list[SynthTrial] = []
    for t in build_dataset():
        if t.is_warmup or not t.success:
            out.append(t)
            continue
        base_ns = int(round(base_handshake_ms(t.latency_ms, t.loss_pct, t.kex_group) * 1e6))
        offset_ns = SKEW_MS[t.repetition_index - WARMUP] * 1_000_000
        out.append(dataclasses.replace(t, values={**t.values, "handshake_ns": base_ns + offset_ns}))
    return out


class TestErrorBars:
    def test_yerr_rows_are_down_to_p25_and_up_to_p75(self) -> None:
        assert _yerr(np.array([10.0]), np.array([9.0]), np.array([13.0])).tolist() == [[1.0], [3.0]]
        # NaN percentiles (n == 0) and inverted inputs clip to a zero-length bar rather than raising
        clipped = _yerr(np.array([5.0, 5.0]), np.array([np.nan, 6.0]), np.array([np.nan, 4.0]))
        assert clipped.tolist() == [[0.0, 0.0], [0.0, 0.0]]
        assert _yerr(np.array([1.0, 2.0, 3.0]), np.array([0.5, 1.0, 2.5]), np.array([4.0, 2.5, 3.0])).shape == (2, 3)

    @pytest.mark.parametrize("figure", ["fig1", "fig2"])
    def test_drawn_error_bars_match_csv_p25_p75(self, figure: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[tuple[np.ndarray, np.ndarray, np.ndarray]] = []
        original = matplotlib.axes.Axes.errorbar

        def recorder(self: matplotlib.axes.Axes, x: Any, y: Any, *args: Any, **kwargs: Any) -> Any:
            calls.append((np.asarray(x, dtype=float), np.asarray(y, dtype=float), np.asarray(kwargs["yerr"], dtype=float)))
            return original(self, x, y, *args, **kwargs)

        monkeypatch.setattr(matplotlib.axes.Axes, "errorbar", recorder)
        plotter = Plotter(StandInRepository(skewed_dataset()), tmp_path / "skewed")
        if figure == "fig1":
            output = plotter.handshake_time_vs_latency(RUN_ID)
            series_fields, x_field = ("kex_group", "cert_profile", "chain_depth", "loss_pct"), "latency_ms"
        else:
            output = plotter.handshake_time_vs_loss(RUN_ID)
            series_fields, x_field = ("kex_group", "cert_profile", "chain_depth", "latency_ms"), "loss_pct"
        rows = read_csv(output.csv)
        assert rows
        # hand-computed skew: the CSV itself must carry asymmetric quartiles
        for r in rows:
            base = base_handshake_ms(float(r["latency_ms"]), float(r["loss_pct"]), r["kex_group"])
            assert float(r["value"]) == pytest.approx(base + {"p25": 0.0, "p50": 2.0, "p75": 8.0}[r["statistic"]])
        # one CSV series per drawn line: sorted x -> (p25, p50, p75)
        series: dict[tuple[str, ...], dict[float, dict[str, float]]] = {}
        for r in rows:
            key = tuple(r[f] for f in series_fields)
            series.setdefault(key, {}).setdefault(float(r[x_field]), {})[r["statistic"]] = float(r["value"])
        assert len(calls) == len(series)
        matched = 0
        for xs, p50, yerr in calls:
            assert yerr.shape == (2, xs.size)
            for points in series.values():
                if sorted(points) != xs.tolist():
                    continue
                csv_p50 = np.array([points[x]["p50"] for x in xs])
                if not np.allclose(csv_p50, p50):
                    continue
                csv_p25 = np.array([points[x]["p25"] for x in xs])
                csv_p75 = np.array([points[x]["p75"] for x in xs])
                assert yerr[0] == pytest.approx(p50 - csv_p25)  # down to p25 (2 ms here)
                assert yerr[1] == pytest.approx(csv_p75 - p50)  # up to p75 (6 ms here)
                assert not np.allclose(yerr[0], yerr[1]), "bars must be asymmetric on skewed data"
                matched += 1
                break
        assert matched == len(calls)


# --------------------------------------------------------------------------------------------
# Plotter: cell selection, empty-figure diagnostics and layout bounds
# --------------------------------------------------------------------------------------------


class TestCellSelectionAndLayout:
    def test_fig1_falls_back_to_smallest_loss_when_no_lossless_cell(
        self, tmp_path: Path, captured_figures: dict[str, Figure], caplog: pytest.LogCaptureFixture
    ) -> None:
        lossy = StandInRepository(build_dataset(losses=(0.5, 1.0)))
        plotter = Plotter(lossy, tmp_path / "lossy")
        with caplog.at_level(logging.WARNING, logger="pqbench.analysis.plots"):
            output = plotter.handshake_time_vs_latency(RUN_ID)
        rows = read_csv(output.csv)
        assert len(rows) == len(LATENCIES) * len(KEXES) * 3
        assert {r["loss_pct"] for r in rows} == {"0.5"}
        assert "0.5% per-direction loss" in captured_figures[FIGURES[0]].get_suptitle()
        assert caplog.records == []
        # the default also prefers 0 % whenever it is present (the regular dataset)
        regular = Plotter(StandInRepository(build_dataset()), tmp_path / "regular").handshake_time_vs_latency(RUN_ID)
        assert {r["loss_pct"] for r in read_csv(regular.csv)} == {"0"}

    def test_fig1_explicit_loss_never_falls_back_and_names_the_missing_cell(
        self, tmp_path: Path, captured_figures: dict[str, Figure], caplog: pytest.LogCaptureFixture
    ) -> None:
        lossy = StandInRepository(build_dataset(losses=(0.5, 1.0)))
        plotter = Plotter(lossy, tmp_path / "lossy")
        with caplog.at_level(logging.WARNING, logger="pqbench.analysis.plots"):
            output = plotter.handshake_time_vs_latency(RUN_ID, loss_pct=0.0)
        assert output.rows == 0 and read_csv(output.csv) == []
        assert f"no trials at 0% per-direction loss in run {RUN_ID}" in axes_texts(captured_figures[FIGURES[0]])
        assert [r.getMessage().split(" ")[0] for r in caplog.records] == [FIGURES[0]]
        # an empty run says so instead of naming a cell
        captured_figures.clear()
        Plotter(lossy, tmp_path / "empty").handshake_time_vs_latency(999)
        assert "no data for run 999" in axes_texts(captured_figures[FIGURES[0]])

    def test_fig4_stays_at_zero_loss_and_explains_the_empty_panel(
        self, tmp_path: Path, captured_figures: dict[str, Figure], caplog: pytest.LogCaptureFixture
    ) -> None:
        lossy = StandInRepository(build_dataset(losses=(0.5, 1.0)))
        plotter = Plotter(lossy, tmp_path / "lossy")
        with caplog.at_level(logging.WARNING, logger="pqbench.analysis.plots"):
            outputs = plotter.render_all(RUN_ID)
        by_name = {o.name: o for o in outputs}
        assert by_name[FIGURES[0]].rows > 0  # fig1 fell back to 0.5 %
        assert by_name[FIGURES[3]].rows == 0  # fig4 did not: a lossy cell would count retransmissions as segments
        texts = axes_texts(captured_figures[FIGURES[3]])
        assert any(
            t == f"no trials at 0% per-direction loss in run {RUN_ID} (fig4 requires a lossless cell)" for t in texts
        ), texts
        assert "caution" not in captured_figures[FIGURES[3]].get_suptitle()
        assert [r.getMessage().split(" ")[0] for r in caplog.records] == [FIGURES[3]]

    def test_fig4_explicit_lossy_cell_is_honoured_with_a_caveat(
        self, tmp_path: Path, captured_figures: dict[str, Figure]
    ) -> None:
        lossy = StandInRepository(build_dataset(losses=(0.5, 1.0)))
        output = Plotter(lossy, tmp_path / "lossy").packet_count_distribution(RUN_ID, loss_pct=0.5)
        rows = read_csv(output.csv)
        assert rows and {r["loss_pct"] for r in rows} == {"0.5"}
        title = captured_figures[FIGURES[3]].get_suptitle()
        assert "0.5% per-direction loss" in title and "caution" in title and "retransmission" in title
        # and render_all threads the selector through to both loss-selected figures
        captured_figures.clear()
        outputs = Plotter(lossy, tmp_path / "all").render_all(RUN_ID, loss_pct=1.0)
        assert {r["loss_pct"] for r in read_csv(outputs[0].csv)} == {"1"}
        assert {r["loss_pct"] for r in read_csv(outputs[3].csv)} == {"1"}

    def test_fig4_without_any_capture_data_says_so(self, tmp_path: Path, captured_figures: dict[str, Figure]) -> None:
        no_capture = [
            dataclasses.replace(t, values={**t.values, "capture_ok": 0}) for t in build_dataset()
        ]
        output = Plotter(StandInRepository(no_capture), tmp_path / "nocap").packet_count_distribution(RUN_ID)
        assert output.rows == 0
        texts = axes_texts(captured_figures[FIGURES[3]])
        expected = (
            f"no packet-capture data for run {RUN_ID} "
            "(pcap: false in the sweep YAML, or capture_ok = 0 on every trial)"
        )
        assert expected in texts, texts
        # the message must point at the knob that actually controls the counts fig4 reads
        assert not any("capture_packets" in t for t in texts), texts

    @pytest.mark.parametrize("depths", [(1,), (1, 2)])
    def test_fig4_panel_xlabels_do_not_overlap(
        self, depths: tuple[int, ...], tmp_path: Path, captured_figures: dict[str, Figure]
    ) -> None:
        two_certs = StandInRepository(build_dataset(certs=tuple(CERT_LINESTYLE), depths=depths))
        output = Plotter(two_certs, tmp_path / "certs").packet_count_distribution(RUN_ID)
        assert output.rows > 0
        fig = captured_figures[FIGURES[3]]
        assert len(fig.axes) == 2 * len(depths)
        renderer = draw(fig)
        labels = [ax.xaxis.get_label() for ax in fig.axes]
        assert all(label.get_text() for label in labels)
        boxes = [label.get_window_extent(renderer) for label in labels]
        for left, right in zip(boxes, boxes[1:], strict=False):
            assert left.x1 < right.x0, f"x labels overlap: {left} vs {right}"
        assert boxes[-1].x1 <= fig.bbox.width and boxes[0].x0 >= 0.0
        assert fig.get_suptitle().count("per handshake") == 1  # the unit context moved to the title

    def test_fig5_default_grid_fits_a_page(self, tmp_path: Path, captured_figures: dict[str, Figure]) -> None:
        grid = StandInRepository(
            build_dataset(
                latencies=(0.0, 20.0, 50.0, 100.0, 200.0),
                losses=(0.0, 0.5, 1.0, 2.0, 5.0),
                kexes=("classical", "hybrid", "pq_only"),
                certs=tuple(CERT_LINESTYLE),
                depths=(1, 2, 3),
            )
        )
        output = Plotter(grid, tmp_path / "grid").tail_latency(RUN_ID)
        assert output.rows == 5 * 5 * 3 * 2 * 3 * 3  # every condition x variant, p50/p95/p99
        fig = captured_figures[FIGURES[4]]
        width_in, height_in = fig.get_size_inches()
        assert width_in <= MAX_FIGURE_WIDTH_IN
        assert height_in <= width_in  # landscape, not a 40 in strip
        width_px, height_px = png_size_px(output.png)
        assert width_px <= MAX_FIGURE_WIDTH_IN * 300 and height_px <= width_px
        assert len(fig.axes) == 3 * 5  # kex rows x RTT columns
        renderer = draw(fig)
        for ax in fig.axes:
            for tick in ax.get_xticklabels():
                assert tick.get_rotation() == 0.0
                assert tick.get_window_extent(renderer).width < fig.bbox.width / 5 / len(ax.get_xticks())
        titles = [ax.get_title() for ax in fig.axes[:5]]
        assert titles == [f"RTT {rtt:g} ms" for rtt in (0, 20, 50, 100, 200)]

    def test_fig5_small_grid_matches_conditions(self, plotter: Plotter, captured_figures: dict[str, Figure]) -> None:
        plotter.tail_latency(RUN_ID)
        fig = captured_figures[FIGURES[4]]
        assert len(fig.axes) == len(KEXES) * len(LATENCIES)
        first_row = fig.axes[: len(LATENCIES)]
        assert [ax.get_title() for ax in first_row] == [f"RTT {rtt:g} ms" for rtt in LATENCIES]
        assert [t.get_text() for t in fig.axes[-1].get_xticklabels()] == [f"{loss:g}" for loss in LOSSES]


# --------------------------------------------------------------------------------------------
# codenames: figures name a config to a human by its codename, data columns stay canonical
# --------------------------------------------------------------------------------------------

SPARROW: Final[str] = "Sparrow (X25519)"
OSPREY: Final[str] = "Osprey (X25519MLKEM768)"


class TestCodenameLabels:
    """DASHBOARD-DESIGN section 1.1: codenames in every human-facing string, config names in the data."""

    def test_kex_style_colours_are_the_fixed_codename_palette_slots(self) -> None:
        assert list(KEX_STYLE) == list(ordered_configs()) == ["classical", "hybrid", "pq_only", "pq_only_1024", "pq_only_512", "hybrid_p256"]
        colours = [colour for colour, _ in KEX_STYLE.values()]
        assert colours == [CODENAMES[kex].color_light for kex in KEX_STYLE]
        # slots 1, 2, 3, 4, never cycled and never re-ranked when a config is added
        assert colours == ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#8a5cd8", "#d6337f"]
        assert [marker for _, marker in KEX_STYLE.values()] == ["o", "s", "^", "D", "v", "P"]
        assert FALLBACK_STYLE[0] not in colours, "the unknown-config grey is not a palette slot"

    def test_fig1_and_fig2_legend_entries_are_codename_slash_cert(
        self, plotter: Plotter, captured_figures: dict[str, Figure]
    ) -> None:
        plotter.handshake_time_vs_latency(RUN_ID)
        plotter.handshake_time_vs_loss(RUN_ID)
        for name in (FIGURES[0], FIGURES[1]):
            assert legend_labels(captured_figures[name]) == [f"{SPARROW} / {CERT}", f"{OSPREY} / {CERT}"]

    def test_fig3_and_fig4_legend_entries_are_codenames(
        self, plotter: Plotter, captured_figures: dict[str, Figure]
    ) -> None:
        plotter.bytes_on_wire(RUN_ID)
        plotter.packet_count_distribution(RUN_ID)
        for name in (FIGURES[2], FIGURES[3]):
            assert legend_labels(captured_figures[name]) == [SPARROW, OSPREY]
        legend = captured_figures[FIGURES[2]].axes[0].get_legend()
        assert legend is not None and legend.get_title().get_text() == "key exchange"

    def test_fig3_bar_colours_are_the_series_slots(
        self, plotter: Plotter, captured_figures: dict[str, Figure]
    ) -> None:
        plotter.bytes_on_wire(RUN_ID)
        ax = captured_figures[FIGURES[2]].axes[0]
        drawn = {
            container.get_label(): {matplotlib.colors.to_hex(bar.get_facecolor()) for bar in container.patches}
            for container in ax.containers
        }
        assert drawn == {
            SPARROW: {CODENAMES["classical"].color_light},
            OSPREY: {CODENAMES["hybrid"].color_light},
        }

    def test_fig5_row_labels_are_codenames(
        self, plotter: Plotter, captured_figures: dict[str, Figure]
    ) -> None:
        plotter.tail_latency(RUN_ID)
        fig = captured_figures[FIGURES[4]]
        first_column = fig.axes[:: len(LATENCIES)]
        assert [ax.get_ylabel() for ax in first_column] == [
            f"{SPARROW}\nhandshake time (ms)",
            f"{OSPREY}\nhandshake time (ms)",
        ]
        assert legend_labels(fig) == ["p50", "p95", "p99"], "fig 5 encodes kex by row, not by legend"

    def test_no_figure_prints_a_canonical_config_name(
        self, plotter: Plotter, captured_figures: dict[str, Figure]
    ) -> None:
        plotter.render_all(RUN_ID)
        assert set(captured_figures) == set(FIGURES)
        for name, fig in captured_figures.items():
            visible = " | ".join(rendered_strings(fig))
            for kex in ordered_configs():
                assert kex not in visible, f"{name} shows the canonical name {kex!r} to a reader"
            assert SPARROW in visible and OSPREY in visible

    def test_csv_keeps_the_canonical_config_names(self, plotter: Plotter) -> None:
        for output in plotter.render_all(RUN_ID):
            assert {row["kex_group"] for row in read_csv(output.csv)} == set(KEXES)
            body = output.csv.read_text(encoding="utf-8")
            for label in (c.label for c in CODENAMES.values()):
                assert label not in body, f"{output.name}.csv leaked the codename {label!r}"

    def test_unknown_config_falls_back_to_the_raw_name(
        self, tmp_path: Path, captured_figures: dict[str, Figure]
    ) -> None:
        assert _kex_label("hybrid") == figure_label("hybrid") == OSPREY
        assert _kex_label("experimental") == "experimental"  # ValueError is swallowed, never raised
        repo = StandInRepository(build_dataset(kexes=("classical", "experimental")))
        Plotter(repo, tmp_path / "unknown").handshake_time_vs_latency(RUN_ID)
        assert legend_labels(captured_figures[FIGURES[0]]) == [f"{SPARROW} / {CERT}", f"experimental / {CERT}"]


# --------------------------------------------------------------------------------------------
# module hygiene
# --------------------------------------------------------------------------------------------


def test_module_tables_are_read_only() -> None:
    """Module-level lookup tables are MappingProxyType / tuple, so they cannot be mutated by accident."""
    for table in (KEX_STYLE, CERT_LINESTYLE, RC, QUANTILES, NS_TO_MS_METRICS, PACKET_COUNT_METRICS):
        assert isinstance(table, Mapping)
        with pytest.raises(TypeError):
            table["x"] = "y"  # type: ignore[index]
    assert isinstance(CSV_HEADER, tuple)
    assert list(QUANTILES) == ["p25", "p50", "p75", "p95", "p99"]


def test_import_has_no_backend_side_effect() -> None:
    """Importing the plotting module must not call ``matplotlib.use`` or import pyplot."""
    package = Path(__file__).resolve().parents[1] / "pqbench" / "analysis"
    assert "matplotlib.use(" not in (package / "plots.py").read_text(encoding="utf-8")
    probe = (
        "import sys, matplotlib\n"
        "raw = lambda: dict.__getitem__(matplotlib.rcParams, 'backend')\n"
        "before = raw()\n"
        "import pqbench.analysis.plots\n"
        "print(before == raw(), 'matplotlib.pyplot' in sys.modules)\n"
    )
    result = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, check=True, timeout=120)
    assert result.stdout.split() == ["True", "False"], result.stdout


def test_analysis_sources_never_mention_an_average() -> None:
    """SPEC section 4.5: medians and percentiles only.  Guard the source itself."""
    package = Path(__file__).resolve().parents[1] / "pqbench" / "analysis"
    for source in ("queries.py", "plots.py", "__init__.py"):
        text = (package / source).read_text(encoding="utf-8").lower()
        assert "mean" not in text, f"{source} mentions an average"
        assert ".average(" not in text and "np.avg" not in text


# --------------------------------------------------------------------------------------------
# real storage (skipped until pqbench.storage / conftest are available)
# --------------------------------------------------------------------------------------------


def _placeholder(annotation: str) -> Any:
    text = str(annotation)
    if text.startswith("str"):
        return "x"
    if text.startswith("bool"):
        return False
    if text.startswith("int"):
        return 0
    if text.startswith("float"):
        return 0.0
    if text.startswith("tuple"):
        return ()
    return None


def _construct(cls: type, **overrides: Any) -> Any:
    """Build a storage dataclass filling every required field with a typed placeholder."""
    kwargs: dict[str, Any] = {}
    for field in dataclasses.fields(cls):
        if field.name in overrides:
            kwargs[field.name] = overrides[field.name]
        elif field.default is dataclasses.MISSING and field.default_factory is dataclasses.MISSING:
            kwargs[field.name] = _placeholder(field.type)
    return cls(**kwargs)


def _real_repository_from_dataset(tmp_path: Path) -> tuple[Any, int]:
    repository_module = importlib.import_module("pqbench.storage.repository")
    models = importlib.import_module("pqbench.storage.models")
    repo = repository_module.ResultRepository(tmp_path / "analysis.db")
    repo.init_schema()
    run = _construct(
        models.Run,
        run_id=None,
        started_at="2026-09-19T00:00:00Z",
        git_commit="test",
        rustls_version="0.23.45",
        provider_version="1.18.1",
        kernel_version="test",
        cpu_model="test",
        notes="analysis test",
        status="finished",
        warmup_count=WARMUP,
        repetitions=REPS,
        sweep_config_json="{}",
        environment_json="{}",
    )
    run_id = repo.create_run(run)
    for t in build_dataset(run_id):
        trial = _construct(
            models.Trial,
            trial_id=None,
            run_id=run_id,
            profile_id=f"{t.latency_ms:g}-{t.loss_pct:g}",
            latency_ms=t.latency_ms,
            jitter_ms=t.jitter_ms,
            loss_pct=t.loss_pct,
            mtu=1500,
            configured_rtt_ms=t.latency_ms,
            kex_group=t.kex_group,
            cert_profile=t.cert_profile,
            chain_depth=t.chain_depth,
            repetition_index=t.repetition_index,
            is_warmup=t.is_warmup,
            success=t.success,
            started_at="2026-09-19T00:00:00Z",
            capture_issues=(),
            offered_groups=(),
            **{k: v for k, v in t.values.items()},
        )
        repo.insert_trial(trial)
    return repo, run_id


class TestRealStorage:
    def test_hand_computed_values_through_sqlite(self, tmp_path: Path) -> None:
        repo, run_id = _real_repository_from_dataset(tmp_path)
        try:
            queries = ConditionQueries(repo)
            table = queries.metric_table(run_id, "handshake_ns")
            assert len(table) == len(LATENCIES) * len(LOSSES) * len(KEXES)
            for key, s in table.rows:
                base = base_handshake_ms(key.latency_ms, key.loss_pct, key.kex_group)
                assert s.n == VALID_PER_CELL
                assert s.p50 == pytest.approx(base + 4.0)
                assert s.p99 == pytest.approx(base + 7.92)
            assert queries.packet_count_histogram(run_id)[ConditionKey(0.0, 0.0, 0.0, "hybrid", CERT, DEPTH)] == {4: 0.5, 5: 0.5}
            outputs = Plotter(repo, tmp_path / "figures").render_all(run_id)
            assert len(list((tmp_path / "figures").iterdir())) == 15
            assert outputs[0].rows == len(LATENCIES) * len(KEXES) * 3
        finally:
            repo.close()

    def test_render_all_on_shared_synthetic_db(self, request: pytest.FixtureRequest, tmp_path: Path) -> None:
        db_path = request.getfixturevalue("synthetic_populated_db")
        repository_module = importlib.import_module("pqbench.storage.repository")
        repo = repository_module.ResultRepository(Path(db_path))
        try:
            runs = repo.list_runs()
            assert runs, "synthetic_populated_db must contain one run"
            run_id = runs[0].run_id
            outputs = Plotter(repo, tmp_path / "shared").render_all(run_id)
            assert [o.name for o in outputs] == list(FIGURES)
            assert len(list((tmp_path / "shared").iterdir())) == 15
            fig1 = read_csv(outputs[0].csv)
            assert fig1, "fig1 must have data for the shared synthetic run"
            assert {r["statistic"] for r in fig1} == {"p25", "p50", "p75"}
            # 12 reps incl. 2 warm-ups and 1 failure per cell -> 9 trials behind every row
            assert {r["n"] for r in fig1} == {"9"}
        finally:
            repo.close()


# --------------------------------------------------------------------------------------------
# recovery-arm comparison (schema v3): the arm split of the queries and its one figure
# --------------------------------------------------------------------------------------------

ARM_LATENCIES: Final[tuple[float, ...]] = (0.0, 20.0, 100.0)
ARM_LOSSES: Final[tuple[float, ...]] = (0.0, 1.0)
ARM_CERTS: Final[tuple[str, ...]] = ("ecdsa_p256", "mldsa44")
ARM_REPS: Final[int] = 10
#: floor each arm's sockets report back, in microseconds (kernel TCP_RTO_MIN vs two jiffies)
ARM_FLOOR_US: Final[dict[str, int]] = {"base": 200_000, "rto_low": 8_000}


def _arm_database(tmp_path: Path) -> tuple[Any, int]:
    """A two-arm run through the REAL repository, with hand-computable per-cell values.

    Every cell has ``ARM_REPS`` successful non-warm-up trials plus one warm-up and one failure
    that must never reach a statistic.  In the lossy cells exactly 4 of 10 ``base`` trials and 1
    of 10 ``rto_low`` trials retransmit; exactly one ``rto_low`` trial in the 0 ms/1 % cells is
    given a D-SACK duplicate so the spurious path is exercised with a known number.
    """
    repository_mod = importlib.import_module("pqbench.storage.repository")
    models = importlib.import_module("pqbench.storage.models")
    profiles_mod = importlib.import_module("pqbench.profiles")

    repo = repository_mod.ResultRepository(tmp_path / "arms.db")
    repo.init_schema()
    run = models.Run(
        run_id=None, started_at="2026-09-21T00:00:00Z", finished_at=None, git_commit="arms",
        rustls_version="0.23.45", provider_version="1.18.1", kernel_version="6.18", cpu_model="c",
        notes="", status="running", provider_name="aws-lc-rs", wsl_version=None, python_version=None,
        tcpdump_version=None, ac_power=None, initcwnd=10, capture_point="none",
        timestamp_precision="nano", loss_model="per_direction",
        delay_model="rtt_split_half_per_direction", plan_seed=1, warmup_count=1,
        repetitions=ARM_REPS + 2, sweep_config_json="{}", environment_json="{}",
        cert_profiles_json="{}", pqbench_version="0.1.0",
    )
    run_id = repo.create_run(run)
    for latency in ARM_LATENCIES:
        for loss in ARM_LOSSES:
            profile = profiles_mod.NetworkProfile(latency_ms=latency, loss_pct=loss)
            for cert in ARM_CERTS:
                for arm, floor in ARM_FLOOR_US.items():
                    hits = 0 if loss == 0 else (4 if arm == "base" else 1)
                    for rep in range(ARM_REPS + 2):
                        is_warmup = rep == 0
                        success = rep != 1
                        measured = not is_warmup and success
                        index = rep - 2  # 0-based index among the measured trials
                        retrans = int(measured and 0 <= index < hits)
                        dsack = int(measured and arm == "rto_low" and loss > 0 and latency == 0.0 and index == 0)
                        repo.insert_trial(models.Trial(
                            run_id=run_id, profile_id=profile.profile_id, latency_ms=latency,
                            jitter_ms=0.0, loss_pct=loss, mtu=1500, configured_rtt_ms=latency,
                            kex_group="hybrid", cert_profile=cert, chain_depth=1, recovery_arm=arm,
                            repetition_index=rep, is_warmup=is_warmup, success=success,
                            handshake_ns=int((latency + 1 + retrans * floor / 1000.0) * 1e6),
                            started_at="2026-09-21T00:00:01Z",
                            client_rto_min_us=floor, server_rto_min_us=floor,
                            client_tcpi_total_retrans=retrans, server_tcpi_total_retrans=0,
                            client_tcpi_total_rto=retrans, server_tcpi_total_rto=0,
                            client_tcpi_total_rto_time_ms=retrans * (floor // 1000),
                            server_tcpi_total_rto_time_ms=0,
                            client_tcpi_dsack_dups=dsack, server_tcpi_dsack_dups=0,
                            client_tcpi_rto_us=floor + 4_000, server_tcpi_rto_us=floor + 4_000,
                            recovery_late_set=False,
                        ))
    repo.finish_run(run_id, status="finished", finished_at="2026-09-21T01:00:00Z")
    return repo, run_id


def read_arm_csv(path: Path) -> list[dict[str, str]]:
    """``read_csv`` for the arm figure, whose header is :data:`ARM_CSV_HEADER`."""
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == list(ARM_CSV_HEADER)
        return [dict(row) for row in reader]


class TestRecoveryArms:
    def test_repository_splits_rows_by_arm(self, tmp_path: Path) -> None:
        repo, run_id = _arm_database(tmp_path)
        try:
            assert repo.recovery_arms(run_id) == ["base", "rto_low"]  # control first
            rows = repo.fetch_arm_rows(run_id, ["handshake_ns", "client_rto_min_us"])
            # warm-ups and failures are excluded, exactly as fetch_metric_rows does
            expected = len(ARM_LATENCIES) * len(ARM_LOSSES) * len(ARM_CERTS) * 2 * ARM_REPS
            assert len(rows) == expected
            assert {r.recovery_arm for r in rows} == {"base", "rto_low"}
            assert {r.values["client_rto_min_us"] for r in rows if r.recovery_arm == "base"} == {200_000}
            assert {r.values["client_rto_min_us"] for r in rows if r.recovery_arm == "rto_low"} == {8_000}
            # the effective RTO is what proves the arm changed TCP, and the floor must have been in
            # place before the SYN exchange on every rto_low trial
            effective = repo.fetch_arm_rows(run_id, ["client_tcpi_rto_us", "recovery_late_set"])
            by_arm = {a: {r.values["client_tcpi_rto_us"] for r in effective if r.recovery_arm == a}
                      for a in ("base", "rto_low")}
            assert by_arm == {"base": {204_000}, "rto_low": {12_000}}
            assert {r.values["recovery_late_set"] for r in effective} == {0}
            with pytest.raises(ValueError):
                repo.fetch_arm_rows(run_id, ["definitely_not_a_column"])
        finally:
            repo.close()

    def test_arm_queries_percentiles_incidences_and_floors(self, tmp_path: Path) -> None:
        repo, run_id = _arm_database(tmp_path)
        try:
            arms = ArmQueries(repo)
            assert arms.available
            assert arms.arms(run_id) == ["base", "rto_low"]
            # the dataset's own proof of what each arm did to the sockets
            assert arms.applied_floors_us(run_id) == {"base": {200_000}, "rto_low": {8_000}}

            table = arms.table(run_id, "handshake_ns")
            assert len(table) == len(ARM_LATENCIES) * len(ARM_LOSSES) * len(ARM_CERTS) * 2
            lossless = ArmKey("base", 20.0, 0.0, "mldsa44")
            assert table[lossless].n == ARM_REPS
            assert table[lossless].p50 == pytest.approx(21.0)  # no retransmission anywhere
            assert table[lossless.paired_with("rto_low")].p50 == pytest.approx(21.0)
            # under loss, 4/10 base trials pay 200 ms and 1/10 rto_low trials pay 8 ms
            lossy = ArmKey("base", 20.0, 1.0, "mldsa44")
            # p99 of 10 values interpolates between the 9th and 10th (numpy 'linear'):
            # base is [21 x 6, 221 x 4] -> 221; rto_low is [21 x 9, 29] -> 21 + 0.91 * 8 = 28.28
            assert table[lossy].p99 == pytest.approx(221.0)
            assert table[lossy.paired_with("rto_low")].p99 == pytest.approx(28.28)
            assert table[lossy.paired_with("rto_low")].p50 == pytest.approx(21.0)

            retrans = arms.incidence(run_id, "retransmitted")
            assert retrans[lossy] == Incidence(n=ARM_REPS, hits=4)
            assert retrans[lossy].percent == pytest.approx(40.0)
            assert retrans[lossy.paired_with("rto_low")].percent == pytest.approx(10.0)
            assert retrans[ArmKey("base", 20.0, 0.0, "mldsa44")].hits == 0
            assert arms.incidence(run_id, "rto_fired")[lossy].hits == 4

            # the safety check: exactly one seeded spurious retransmission, and none at 0 % loss
            spurious = arms.incidence(run_id, "spurious")
            assert spurious[ArmKey("rto_low", 0.0, 1.0, "mldsa44")] == Incidence(n=ARM_REPS, hits=1)
            assert all(cell.hits == 0 for key, cell in spurious.items() if key.loss_pct == 0.0), (
                "a 0 %-loss spurious retransmission is pure harm and must be visible as zero here"
            )
            with pytest.raises(ValueError, match="unknown incidence"):
                arms.incidence(run_id, "nonsense")
        finally:
            repo.close()

    def test_arm_figure_writes_three_files_and_a_tidy_csv(self, tmp_path: Path) -> None:
        repo, run_id = _arm_database(tmp_path)
        try:
            out = tmp_path / "arms"
            output = Plotter(repo, out).recovery_arm_comparison(run_id)
            assert output.name == ARM_FIGURE
            assert_output_files(output, out)
            rows = read_arm_csv(output.csv)
            assert len(rows) == output.rows
            assert {r["recovery_arm"] for r in rows} == {"base", "rto_low"}
            assert {r["metric"] for r in rows} == {
                "handshake_ms", "retransmitted_pct", "spurious_pct", "rto_fired_pct",
            }
            # the spurious rate is in the CSV with the number the fixture seeded
            seeded = [
                r for r in rows
                if r["metric"] == "spurious_pct" and r["recovery_arm"] == "rto_low"
                and r["latency_ms"] == "0" and r["loss_pct"] == "1" and r["cert_profile"] == "mldsa44"
            ]
            assert len(seeded) == 1 and seeded[0]["value"] == "10" and seeded[0]["n"] == "10"
            # and the figure names the floors it read back, so a reader cannot mistake the arms
            assert output.png.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

            # one cert profile only
            single = Plotter(repo, tmp_path / "one").recovery_arm_comparison(run_id, cert_profile="mldsa44")
            assert {r["cert_profile"] for r in read_arm_csv(single.csv)} == {"mldsa44"}
        finally:
            repo.close()

    def test_arm_figure_is_empty_and_says_so_without_arm_rows(
        self, stand_in: StandInRepository, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A source that cannot serve arm rows (an older repository, a stand-in) must not raise."""
        plotter = Plotter(stand_in, tmp_path / "none")
        with caplog.at_level(logging.WARNING, logger="pqbench.analysis.plots"):
            output = plotter.recovery_arm_comparison(RUN_ID)
        assert output.rows == 0 and read_arm_csv(output.csv) == []
        assert_output_files(output, tmp_path / "none")
        assert [r.getMessage().split(" ")[0] for r in caplog.records] == [ARM_FIGURE]

    def test_render_all_does_not_include_the_arm_figure(self, plotter: Plotter) -> None:
        """The five SPEC figures are untouched: the arm comparison is opt-in (``analyse --arms``)."""
        assert ARM_FIGURE not in FIGURES
        outputs = plotter.render_all(RUN_ID)
        assert [o.name for o in outputs] == list(FIGURES)
        assert not (plotter.out_dir / f"{ARM_FIGURE}.png").exists()


# --------------------------------------------------------------------------------------------
# the packet-boundary (MTU cliff) experiment
# --------------------------------------------------------------------------------------------

#: Measured ClientHello sizes on this machine (pqbench-core, MTU 1500, one key share, one suite).
CLIFF_HELLO_BYTES: Final[dict[str, int]] = {"classical": 220, "pq_only": 1372, "hybrid": 1404}
CLIFF_MTUS: Final[tuple[int, ...]] = (1500, 1450, 1400, 1360, 1280)
CLIFF_LOSSES: Final[tuple[float, ...]] = (0.0, 5.0)
CLIFF_REPS: Final[int] = 8


def _cliff_database(tmp_path: Path) -> tuple[Any, int]:
    """A synthetic cliff run: the MTU moves the threshold under a FIXED ClientHello per config.

    Segment counts follow ``ceil(client_hello_bytes / (mtu - 52))`` exactly, and a trial
    retransmits (always by TIMER, never by fast retransmit) with a probability proportional to the
    segment count -- i.e. the dataset encodes the hypothesis, so the queries can be checked against
    a known answer rather than against a real run's noise.
    """
    repository_mod = pytest.importorskip("pqbench.storage.repository")
    models = pytest.importorskip("pqbench.storage.models")
    profiles_mod = pytest.importorskip("pqbench.profiles")
    repo = repository_mod.ResultRepository(tmp_path / "cliff.db")
    repo.init_schema()
    run_id = repo.create_run(models.Run(
        run_id=None, started_at="2026-09-21T00:00:00Z", finished_at=None, git_commit="cliff",
        rustls_version="0.23.45", provider_version="1.18.1", kernel_version="6.18", cpu_model="c",
        notes="", status="running", provider_name="aws-lc-rs", wsl_version=None, python_version=None,
        tcpdump_version=None, ac_power=None, initcwnd=10, capture_point="veth-c-post-qdisc",
        timestamp_precision="nano", loss_model="per_direction",
        delay_model="rtt_split_half_per_direction", plan_seed=1, warmup_count=1,
        repetitions=CLIFF_REPS + 1, sweep_config_json="{}", environment_json="{}",
        cert_profiles_json="{}", pqbench_version="0.1.0",
    ))
    for mtu in CLIFF_MTUS:
        for loss in CLIFF_LOSSES:
            profile = profiles_mod.NetworkProfile(latency_ms=20.0, loss_pct=loss, mtu=mtu)
            for kex, hello in CLIFF_HELLO_BYTES.items():
                segments = profiles_mod.segments_for(hello, mtu)
                # the hypothesis, encoded: exposure scales with the number of ClientHello segments
                hits = 0 if loss == 0 else 2 * segments
                for rep in range(CLIFF_REPS + 1):
                    is_warmup = rep == 0
                    measured_index = rep - 1
                    retrans = int(not is_warmup and 0 <= measured_index < hits)
                    repo.insert_trial(models.Trial(
                        run_id=run_id, profile_id=profile.profile_id, latency_ms=20.0, jitter_ms=0.0,
                        loss_pct=loss, mtu=mtu, configured_rtt_ms=20.0, kex_group=kex,
                        cert_profile="ecdsa_p256", chain_depth=1, recovery_arm="base",
                        repetition_index=rep, is_warmup=is_warmup, success=True,
                        started_at="2026-09-21T00:00:01Z",
                        handshake_ns=int((20.0 + retrans * 200.0) * 1e6),
                        client_hello_bytes=hello,
                        client_tcpi_snd_mss=profiles_mod.effective_mss(mtu),
                        syn_mss=profiles_mod.advertised_mss(mtu),
                        # the ClientHello segments plus the fixed CCS+Finished segment
                        data_packet_count_c2s=segments + 1,
                        retransmit_count=retrans,
                        client_tcpi_total_retrans=retrans, server_tcpi_total_retrans=0,
                        # ALWAYS timer-driven: a 1-2 segment flight cannot raise three duplicate ACKs
                        client_tcpi_total_rto=retrans, server_tcpi_total_rto=0,
                        capture_ok=True,
                    ))
    repo.finish_run(run_id, status="finished", finished_at="2026-09-21T01:00:00Z")
    return repo, run_id


class TestPacketBoundary:
    def test_repository_splits_rows_by_mtu_and_kex(self, tmp_path: Path) -> None:
        repo, run_id = _cliff_database(tmp_path)
        try:
            assert repo.mtus(run_id) == [1280, 1360, 1400, 1450, 1500]
            rows = repo.fetch_boundary_rows(run_id, ["client_hello_bytes", "data_packet_count_c2s"])
            expected = len(CLIFF_MTUS) * len(CLIFF_LOSSES) * len(CLIFF_HELLO_BYTES) * CLIFF_REPS
            assert len(rows) == expected, "warm-ups excluded, exactly as fetch_metric_rows does"
            assert {r.mtu for r in rows} == set(CLIFF_MTUS)
            assert {r.kex_group for r in rows} == set(CLIFF_HELLO_BYTES)
            # the ClientHello is FIXED per config: that is what makes the MTU the only variable
            for kex, hello in CLIFF_HELLO_BYTES.items():
                assert {r.values["client_hello_bytes"] for r in rows if r.kex_group == kex} == {hello}
            with pytest.raises(ValueError):
                repo.fetch_boundary_rows(run_id, ["definitely_not_a_column"])
            # control arm only by default: a guard arm adds a c2s data frame per trial and must
            # never be pooled into packet-boundary quantities (DESIGN §13.42)
            assert repo.fetch_boundary_rows(run_id, ["data_packet_count_c2s"], recovery_arm="tail_guard") == []
            assert len(repo.fetch_boundary_rows(run_id, ["data_packet_count_c2s"], recovery_arm=None)) == expected
        finally:
            repo.close()

    def test_client_hello_segments_reports_the_measured_crossings(self, tmp_path: Path) -> None:
        repo, run_id = _cliff_database(tmp_path)
        try:
            boundary = BoundaryQueries(repo)
            assert boundary.available
            assert boundary.mtus(run_id) == [1500, 1450, 1400, 1360, 1280], "1500 (unsplit) first"
            table = boundary.client_hello_segments(run_id)
            got = {
                (key.mtu, key.kex_group): int(values["segments_predicted"])
                for key, values in table.items()
                if key.loss_pct == 0.0
            }
            # the predicted crossing points: Osprey between 1500 and 1450, Falcon between 1450 and 1400
            assert [got[(m, "hybrid")] for m in CLIFF_MTUS] == [1, 2, 2, 2, 2]
            assert [got[(m, "pq_only")] for m in CLIFF_MTUS] == [1, 1, 2, 2, 2]
            assert [got[(m, "classical")] for m in CLIFF_MTUS] == [1, 1, 1, 1, 1], "negative control"
            for key, values in table.items():
                # predicted vs measured disagreeing is the signal that the emulation is lying
                assert values["segments_measured"] == values["segments_predicted"] + 1, key.label()
                assert values["snd_mss"] == values["effective_mss"] == key.mtu - 52
        finally:
            repo.close()

    def test_incidence_and_timer_driven_split_per_mtu(self, tmp_path: Path) -> None:
        repo, run_id = _cliff_database(tmp_path)
        try:
            boundary = BoundaryQueries(repo)
            retrans = boundary.incidence(run_id, "retransmitted")
            lossy = {(k.mtu, k.kex_group): v for k, v in retrans.items() if k.loss_pct == 5.0}
            # exposure doubles with the segment count, and the step lands at the crossing
            assert lossy[(1500, "hybrid")].hits == 2 and lossy[(1450, "hybrid")].hits == 4
            assert lossy[(1450, "pq_only")].hits == 2 and lossy[(1400, "pq_only")].hits == 4
            assert {lossy[(m, "classical")].hits for m in CLIFF_MTUS} == {2}, "the control never steps"
            assert all(v.n == CLIFF_REPS for v in lossy.values())
            # the no-loss control is a real zero, not a missing cell
            assert {v.hits for k, v in retrans.items() if k.loss_pct == 0.0} == {0}
            # every recovery is timer-driven: n counts only trials that retransmitted at all
            timer = boundary.timer_driven(run_id)
            assert all(v.n == v.hits for v in timer.values()), "fast retransmit must be absent"
            assert {k.loss_pct for k in timer} == {5.0}, "a no-loss cell has nothing to classify (NaN, not 0)"
            assert timer[BoundaryKey(1450, "hybrid", 20.0, 5.0)].fraction == 1.0
            with pytest.raises(ValueError, match="unknown incidence"):
                boundary.incidence(run_id, "not_a_thing")
        finally:
            repo.close()

    def test_boundary_queries_degrade_on_a_source_without_the_method(self) -> None:
        boundary = BoundaryQueries(object())
        assert not boundary.available
        assert boundary.rows(1) == [] and boundary.mtus(1) == []
        assert boundary.table(1) == {} and boundary.incidence(1) == {} and boundary.timer_driven(1) == {}
