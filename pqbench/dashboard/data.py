"""Snapshot of a results database for the live dashboard (``pqbench watch``).

This module contains **no SQL**: every read goes through
:class:`pqbench.storage.repository.ResultRepository` (``DASHBOARD-DESIGN.md`` §2.3) and every
percentile through :mod:`pqbench.analysis.queries`, so the dashboard reports exactly the
statistics the figures report — medians and percentiles computed with
``numpy.percentile(..., method="linear")``, never an arithmetic average.

:class:`StateBuilder` turns one short-lived read-only repository into an immutable
:class:`DashboardState` tree whose :meth:`DashboardState.to_json` is the wire format of
``GET /api/state`` (the exact schema is ``DASHBOARD-DESIGN.md`` §4.3).  Database conditions are
never raised out of :meth:`StateBuilder.build`; they become ``server.db_state``
(``ok | missing | busy | error``) so the page can keep its last render.

Display labels and colours come from :mod:`pqbench.codenames`; the canonical config names
``classical | hybrid | pq_only`` stay in every JSON key and value.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import math
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from pqbench.analysis.queries import ConditionKey, Summary, adapt_row, summarize
from pqbench.codenames import as_json as codename_as_json
from pqbench.codenames import codename_for, ordered_configs
from pqbench.profiles import NetworkProfile
from pqbench.storage.models import ProfileCount, ProfileVerification, RunCounts, Trial
from pqbench.storage.repository import DatabaseBusyError, DatabaseMissingError, StorageError
from pqbench.sweep import SweepConfig, SweepPlanner

if TYPE_CHECKING:  # pragma: no cover - typing only
    from pqbench.storage.models import Run
    from pqbench.storage.repository import ResultRepository

LOG = logging.getLogger(__name__)

CELL_METRICS: Final[tuple[str, ...]] = (
    "handshake_ns",
    "bytes_c2s",
    "bytes_s2c",
    "bytes_c2s_wire",
    "bytes_s2c_wire",
    "data_packet_count_c2s",
    "data_packet_count_s2c",
    "capture_ok",
    "client_tcpi_total_retrans",
    "server_tcpi_total_retrans",
    "client_hello_bytes",
    "server_flight_bytes",
    "client_tcpi_snd_mss",
    "mtu",
)
"""Trial columns one build fetches per measured trial (every name is in ``METRIC_COLUMNS``)."""

FEED_LIMIT: Final[int] = 40
"""Default number of trials in the activity feed."""

RATE_WINDOW_S: Final[float] = 300.0
"""Length of the trailing window the throughput rate is measured over."""

RATE_MIN_SPAN_S: Final[float] = 30.0
"""Shortest window that yields a rate at all (below it the figure is noise)."""

ERROR_MESSAGE_CHARS: Final[int] = 120
"""Maximum length of a feed row's ``error_message`` before it is cut."""

ELLIPSIS: Final[str] = "…"
"""Appended to a truncated ``error_message`` (U+2026)."""

DB_STATES: Final[tuple[str, ...]] = ("ok", "missing", "busy", "error")
"""The values ``server.db_state`` can take, in order of severity."""

RunSelector = Callable[["ResultRepository"], "int | None"]
"""Chooses the run a state is built for; ``None`` means "no run to show"."""


# ----------------------------------------------------------------------------- run selection


@dataclass(frozen=True, slots=True)
class LatestRunSelector:
    """Run selector that follows the newest run in the database (``MAX(run_id)``)."""

    def __call__(self, repository: ResultRepository) -> int | None:
        """Return ``repository.latest_run_id()`` (``None`` for an empty or schema-less file)."""
        return repository.latest_run_id()

    @property
    def requested_run_id(self) -> int | None:
        """``None``: no particular run was asked for."""
        return None


@dataclass(frozen=True, slots=True)
class FixedRunSelector:
    """Run selector pinned to one run id (``pqbench watch --run-id N``)."""

    run_id: int

    def __call__(self, repository: ResultRepository) -> int | None:
        """Return :attr:`run_id` when it exists, else ``None`` (the run may appear later)."""
        return self.run_id if repository.has_run(self.run_id) else None

    @property
    def requested_run_id(self) -> int:
        """The run id the user asked for (reported as ``server.requested_run_id``)."""
        return self.run_id


def select_latest() -> RunSelector:
    """Selector for the newest run in the database."""
    return LatestRunSelector()


def select_run(run_id: int) -> RunSelector:
    """Selector pinned to ``run_id``; a run that does not exist (yet) yields the run-less state."""
    return FixedRunSelector(int(run_id))


# ----------------------------------------------------------------------------- value objects


@dataclass(frozen=True, slots=True)
class Quartiles:
    """Percentile summary of one metric (medians and percentiles only, never an average)."""

    p25: float | None
    p50: float | None
    p75: float | None
    p95: float | None

    @classmethod
    def from_summary(cls, summary: Summary) -> Quartiles:
        """Take p25/p50/p75/p95 from a :class:`pqbench.analysis.queries.Summary` (NaN -> ``None``)."""
        return cls(_finite(summary.p25), _finite(summary.p50), _finite(summary.p75), _finite(summary.p95))

    def to_json(self) -> dict[str, Any]:
        """JSON object with the four percentile keys in order."""
        return {"p25": self.p25, "p50": self.p50, "p75": self.p75, "p95": self.p95}


@dataclass(frozen=True, slots=True)
class PacketBin:
    """One bar of a packet-count histogram: ``trials`` handshakes used ``count`` data segments."""

    count: int
    trials: int

    def to_json(self) -> dict[str, Any]:
        """JSON object ``{"count": int, "trials": int}``."""
        return {"count": self.count, "trials": self.trials}


@dataclass(frozen=True, slots=True)
class RunInfo:
    """Identity, status and grid of the run being watched, plus the codename table."""

    id: int
    status: str
    started_at: str
    finished_at: str | None
    notes: str
    plan_seed: int | None
    config: Mapping[str, Any]
    codenames: Mapping[str, Mapping[str, Any]]

    def to_json(self) -> dict[str, Any]:
        """JSON object of ``DASHBOARD-DESIGN.md`` §4.3 ``run``."""
        return {
            "id": self.id,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "notes": self.notes,
            "plan_seed": self.plan_seed,
            "config": dict(self.config),
            "codenames": {name: dict(entry) for name, entry in self.codenames.items()},
        }


@dataclass(frozen=True, slots=True)
class CurrentBlock:
    """The profile block the sweep is executing right now (``None`` unless the run is running)."""

    profile_id: str
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    done: int
    total: int

    def to_json(self) -> dict[str, Any]:
        """JSON object of ``progress.current_block``."""
        return {
            "profile_id": self.profile_id,
            "latency_ms": self.latency_ms,
            "loss_pct": self.loss_pct,
            "jitter_ms": self.jitter_ms,
            "done": self.done,
            "total": self.total,
        }


@dataclass(frozen=True, slots=True)
class Progress:
    """How far the sweep has come: plan size, counts, throughput and ETA."""

    planned_total: int
    done: int
    warmup_done: int
    measured_done: int
    failed: int
    percent: float | None
    rate_per_min: float | None
    eta_seconds: int | None
    elapsed_seconds: float | None
    current_block: CurrentBlock | None

    def to_json(self) -> dict[str, Any]:
        """JSON object of ``DASHBOARD-DESIGN.md`` §4.3 ``progress``."""
        return {
            "planned_total": self.planned_total,
            "done": self.done,
            "warmup_done": self.warmup_done,
            "measured_done": self.measured_done,
            "failed": self.failed,
            "percent": self.percent,
            "rate_per_min": self.rate_per_min,
            "eta_seconds": self.eta_seconds,
            "elapsed_seconds": self.elapsed_seconds,
            "current_block": None if self.current_block is None else self.current_block.to_json(),
        }


@dataclass(frozen=True, slots=True)
class EmulationRow:
    """One network profile: what was configured, what ping measured and what has run.

    ``measured_rtt_ms`` is the verification's ping median, an order statistic of ping's reply lines
    whose print resolution is ``rtt_quantum_ms`` (1.0 / 0.1 / 0.01 / 0.001 ms, ``None`` when the row
    predates the column or carries no median): the figure is only exact to ±that, which the page
    shows rather than implying full precision.
    """

    profile_id: str
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    configured_rtt_ms: float
    measured_rtt_ms: float | None
    rtt_quantum_ms: float | None
    delta_ms: float | None
    tolerance_ms: float | None
    verdict: str
    reason: str | None
    verified_at: str | None
    ping_loss_pct: float | None
    loss_probe_loss_pct: float | None
    expected_e2e_loss_pct: float | None
    trials_done: int
    capture_ok_pct: float | None
    netem_drops: int | None

    def to_json(self) -> dict[str, Any]:
        """JSON object of one ``emulation[]`` entry."""
        return {
            "profile_id": self.profile_id,
            "latency_ms": self.latency_ms,
            "loss_pct": self.loss_pct,
            "jitter_ms": self.jitter_ms,
            "configured_rtt_ms": self.configured_rtt_ms,
            "measured_rtt_ms": self.measured_rtt_ms,
            "rtt_quantum_ms": self.rtt_quantum_ms,
            "delta_ms": self.delta_ms,
            "tolerance_ms": self.tolerance_ms,
            "verdict": self.verdict,
            "reason": self.reason,
            "verified_at": self.verified_at,
            "ping_loss_pct": self.ping_loss_pct,
            "loss_probe_loss_pct": self.loss_probe_loss_pct,
            "expected_e2e_loss_pct": self.expected_e2e_loss_pct,
            "trials_done": self.trials_done,
            "capture_ok_pct": self.capture_ok_pct,
            "netem_drops": self.netem_drops,
        }


@dataclass(frozen=True, slots=True)
class CellStat:
    """Percentiles of one measurement cell (network condition x kex x cert x depth)."""

    latency_ms: float
    loss_pct: float
    jitter_ms: float
    kex: str
    codename: str
    cert_profile: str
    chain_depth: int
    n: int
    handshake_ms: Quartiles
    bytes_c2s_p50: float | None
    bytes_s2c_p50: float | None
    wire_bytes_p50: float | None
    data_packets_p50: float | None
    n_captured: int
    packet_hist: tuple[PacketBin, ...]
    retrans_n: int = 0
    retrans_trials: int = 0

    def to_json(self) -> dict[str, Any]:
        """JSON object of one ``cells[]`` entry."""
        return {
            "latency_ms": self.latency_ms,
            "loss_pct": self.loss_pct,
            "jitter_ms": self.jitter_ms,
            "kex": self.kex,
            "codename": self.codename,
            "cert_profile": self.cert_profile,
            "chain_depth": self.chain_depth,
            "n": self.n,
            "handshake_ms": self.handshake_ms.to_json(),
            "bytes_c2s_p50": self.bytes_c2s_p50,
            "bytes_s2c_p50": self.bytes_s2c_p50,
            "wire_bytes_p50": self.wire_bytes_p50,
            "data_packets_p50": self.data_packets_p50,
            "n_captured": self.n_captured,
            "packet_hist": [entry.to_json() for entry in self.packet_hist],
            "retrans_n": self.retrans_n,
            "retrans_trials": self.retrans_trials,
            "retrans_pct": (100.0 * self.retrans_trials / self.retrans_n) if self.retrans_n else None,
        }


@dataclass(frozen=True, slots=True)
class ByteStat:
    """Handshake sizes of one protocol cell pooled over every network condition (chart B)."""

    kex: str
    codename: str
    cert_profile: str
    chain_depth: int
    n: int
    bytes_c2s_p50: float | None
    bytes_s2c_p50: float | None
    bytes_total_p50: float | None
    wire_bytes_p50: float | None
    n_captured: int
    client_hello_bytes_p50: float | None = None
    server_flight_bytes_p50: float | None = None
    mss_p50: float | None = None

    def to_json(self) -> dict[str, Any]:
        """JSON object of one ``bytes[]`` entry."""
        return {
            "kex": self.kex,
            "codename": self.codename,
            "cert_profile": self.cert_profile,
            "chain_depth": self.chain_depth,
            "n": self.n,
            "bytes_c2s_p50": self.bytes_c2s_p50,
            "bytes_s2c_p50": self.bytes_s2c_p50,
            "bytes_total_p50": self.bytes_total_p50,
            "wire_bytes_p50": self.wire_bytes_p50,
            "n_captured": self.n_captured,
            "client_hello_bytes_p50": self.client_hello_bytes_p50,
            "server_flight_bytes_p50": self.server_flight_bytes_p50,
            "mss_p50": self.mss_p50,
        }


@dataclass(frozen=True, slots=True)
class FeedRow:
    """One trial in the activity feed (warm-ups and failures included)."""

    trial_id: int
    ts: str
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    kex: str
    codename: str
    cert_profile: str
    chain_depth: int
    repetition_index: int
    is_warmup: bool
    success: bool
    handshake_ms: float | None
    bytes_total: int | None
    packets: int | None
    capture_ok: bool | None
    error_kind: str | None
    error_message: str | None

    def to_json(self) -> dict[str, Any]:
        """JSON object of one ``feed[]`` entry."""
        return {
            "trial_id": self.trial_id,
            "ts": self.ts,
            "latency_ms": self.latency_ms,
            "loss_pct": self.loss_pct,
            "jitter_ms": self.jitter_ms,
            "kex": self.kex,
            "codename": self.codename,
            "cert_profile": self.cert_profile,
            "chain_depth": self.chain_depth,
            "repetition_index": self.repetition_index,
            "is_warmup": self.is_warmup,
            "success": self.success,
            "handshake_ms": self.handshake_ms,
            "bytes_total": self.bytes_total,
            "packets": self.packets,
            "capture_ok": self.capture_ok,
            "error_kind": self.error_kind,
            "error_message": self.error_message,
        }


@dataclass(frozen=True, slots=True)
class ServerInfo:
    """What the dashboard process itself reports: freshness, database path and database state."""

    generated_at: str
    refresh_seconds: float
    db_path: str
    db_state: str
    message: str | None
    requested_run_id: int | None

    def __post_init__(self) -> None:
        if self.db_state not in DB_STATES:
            raise ValueError(f"db_state must be one of {DB_STATES}, got {self.db_state!r}")

    def to_json(self) -> dict[str, Any]:
        """JSON object of ``DASHBOARD-DESIGN.md`` §4.3 ``server``."""
        return {
            "generated_at": self.generated_at,
            "refresh_seconds": self.refresh_seconds,
            "db_path": self.db_path,
            "db_state": self.db_state,
            "message": self.message,
            "requested_run_id": self.requested_run_id,
        }


@dataclass(frozen=True, slots=True)
class BoundaryStat:
    """One protocol cell at one link MTU, pooled over RTT: the ClientHello segment boundary view.

    ``cells`` are keyed without the MTU (``ConditionKey`` has none), so a multi-MTU run needs this
    section to show where the ClientHello stops fitting one segment and what that did to recovery.
    Retransmission counts are over **lossy** cells only (``loss_pct > 0``): at 0 % loss the rate
    is the harness's clean-link null, reported separately as ``clean_n``/``clean_retrans``.
    """

    kex: str
    codename: str
    cert_profile: str
    chain_depth: int
    mtu: int
    n: int
    lossy_n: int
    lossy_retrans: int
    clean_n: int
    clean_retrans: int
    client_hello_bytes_p50: float | None
    mss_p50: float | None
    c2s_data_packets_p50: float | None

    def to_json(self) -> dict[str, Any]:
        """JSON object of one ``boundary[]`` entry."""
        return {
            "kex": self.kex,
            "codename": self.codename,
            "cert_profile": self.cert_profile,
            "chain_depth": self.chain_depth,
            "mtu": self.mtu,
            "n": self.n,
            "lossy_n": self.lossy_n,
            "lossy_retrans": self.lossy_retrans,
            "lossy_retrans_pct": (100.0 * self.lossy_retrans / self.lossy_n) if self.lossy_n else None,
            "clean_n": self.clean_n,
            "clean_retrans": self.clean_retrans,
            "client_hello_bytes_p50": self.client_hello_bytes_p50,
            "mss_p50": self.mss_p50,
            "c2s_data_packets_p50": self.c2s_data_packets_p50,
        }


@dataclass(frozen=True, slots=True)
class DashboardState:
    """One immutable snapshot of a results database, the whole payload of ``GET /api/state``."""

    run: RunInfo | None
    progress: Progress | None
    emulation: tuple[EmulationRow, ...]
    cells: tuple[CellStat, ...]
    byte_stats: tuple[ByteStat, ...]
    feed: tuple[FeedRow, ...]
    server: ServerInfo
    boundary: tuple[BoundaryStat, ...] = ()

    @classmethod
    def unavailable(
        cls,
        *,
        generated_at: str,
        refresh_seconds: float,
        db_path: str,
        db_state: str,
        message: str | None,
        requested_run_id: int | None = None,
    ) -> DashboardState:
        """A run-less state: no run, no progress, empty lists and the given ``server`` section."""
        return cls(
            run=None,
            progress=None,
            emulation=(),
            cells=(),
            byte_stats=(),
            feed=(),
            server=ServerInfo(
                generated_at=generated_at,
                refresh_seconds=refresh_seconds,
                db_path=db_path,
                db_state=db_state,
                message=message,
                requested_run_id=requested_run_id,
            ),
        )

    def with_server(self, server: ServerInfo) -> DashboardState:
        """This state with a fresh ``server`` section (the page holds its last render)."""
        return dataclasses.replace(self, server=server)

    def to_json(self) -> dict[str, Any]:
        """The complete §4.3 payload; ``bytes`` is the JSON name of :attr:`byte_stats`."""
        return {
            "run": None if self.run is None else self.run.to_json(),
            "progress": None if self.progress is None else self.progress.to_json(),
            "emulation": [row.to_json() for row in self.emulation],
            "cells": [cell.to_json() for cell in self.cells],
            "bytes": [entry.to_json() for entry in self.byte_stats],
            "feed": [row.to_json() for row in self.feed],
            "server": self.server.to_json(),
            "boundary": [entry.to_json() for entry in self.boundary],
        }


# ----------------------------------------------------------------------------- the builder


class StateBuilder:
    """Builds :class:`DashboardState` snapshots from a results database.

    The repository is created by ``repository_factory`` per build and closed again, so the
    sqlite connection lives entirely inside :meth:`build` and in the calling thread
    (``DASHBOARD-DESIGN.md`` §2.1).  Database conditions never propagate: a missing file, a
    busy writer or a storage error become ``server.db_state`` and, for busy/error, the last
    good sections are returned again so the page does not blank out.
    """

    def __init__(
        self,
        repository_factory: Callable[[], ResultRepository],
        run_selector: RunSelector,
        *,
        db_path: Path | str,
        refresh_seconds: float,
        clock: Callable[[], float] = time.time,
        feed_limit: int = FEED_LIMIT,
    ) -> None:
        if feed_limit < 1:
            raise ValueError(f"feed_limit must be >= 1, got {feed_limit!r}")
        if refresh_seconds <= 0:
            raise ValueError(f"refresh_seconds must be > 0, got {refresh_seconds!r}")
        self._factory = repository_factory
        self._selector = run_selector
        self._db_path = Path(db_path)
        self._refresh_seconds = float(refresh_seconds)
        self._clock = clock
        self._feed_limit = int(feed_limit)
        self._last: DashboardState | None = None
        self._planner_cache: tuple[tuple[int, str, str, str], SweepPlanner] | None = None

    @property
    def db_path(self) -> Path:
        """Database the states are built from (reported as ``server.db_path``)."""
        return self._db_path

    @property
    def refresh_seconds(self) -> float:
        """Poll interval the page is told to use."""
        return self._refresh_seconds

    @property
    def last_state(self) -> DashboardState | None:
        """The last successfully built state, or ``None`` before the first success."""
        return self._last

    def build(self) -> DashboardState:
        """Read the database once and return a fresh snapshot.

        Never raises: a missing, busy, unreadable or foreign database becomes a
        ``server.db_state`` with the previous sections held (``DASHBOARD-DESIGN.md`` §4.1).
        """
        now = float(self._clock())
        requested = getattr(self._selector, "requested_run_id", None)
        try:
            with self._factory() as repository:
                state = self._build_from(repository, now=now, requested_run_id=requested)
        except DatabaseMissingError:
            LOG.debug("database %s does not exist yet", self._db_path)
            return DashboardState.unavailable(
                generated_at=_iso(now),
                refresh_seconds=self._refresh_seconds,
                db_path=str(self._db_path),
                db_state="missing",
                message=f"waiting for sweep to start: {self._db_path} does not exist yet",
                requested_run_id=requested,
            )
        except DatabaseBusyError as exc:
            LOG.debug("database %s is busy: %s", self._db_path, exc)
            return self._held("busy", f"database is busy: {exc}", now, requested)
        except (StorageError, ValueError) as exc:
            LOG.warning("dashboard state build failed: %s: %s", type(exc).__name__, exc)
            return self._held("error", str(exc), now, requested)
        except Exception as exc:  # noqa: BLE001 - a DB condition must never raise out of build()
            # A foreign or hand-edited ``runs.sweep_config_json`` reaches ``SweepConfig(**data)``
            # as TypeError (unknown key, missing field) or AttributeError (wrong shape), and other
            # informational columns can fail in ways not worth enumerating; the page must keep its
            # last render either way (``DASHBOARD-DESIGN.md`` §4.1).
            LOG.exception("dashboard state build failed unexpectedly: %s", type(exc).__name__)
            return self._held("error", f"{type(exc).__name__}: {exc}", now, requested)
        self._last = state
        return state

    # -- assembly ---------------------------------------------------------------------------

    def _server(self, now: float, db_state: str, message: str | None, requested: int | None) -> ServerInfo:
        return ServerInfo(
            generated_at=_iso(now),
            refresh_seconds=self._refresh_seconds,
            db_path=str(self._db_path),
            db_state=db_state,
            message=message,
            requested_run_id=requested,
        )

    def _held(self, db_state: str, message: str, now: float, requested: int | None) -> DashboardState:
        """The previous sections with a fresh ``server`` section (run-less when there is none)."""
        server = self._server(now, db_state, message, requested)
        previous = self._last
        if previous is None:
            return DashboardState.unavailable(
                generated_at=server.generated_at,
                refresh_seconds=server.refresh_seconds,
                db_path=server.db_path,
                db_state=db_state,
                message=message,
                requested_run_id=requested,
            )
        return previous.with_server(server)

    def _build_from(self, repository: ResultRepository, *, now: float, requested_run_id: int | None) -> DashboardState:
        run_id = self._selector(repository)
        if run_id is None:
            message = (
                f"run {requested_run_id} not found"
                if requested_run_id is not None
                else "database has no runs yet"
            )
            return DashboardState.unavailable(
                generated_at=_iso(now),
                refresh_seconds=self._refresh_seconds,
                db_path=str(self._db_path),
                db_state="ok",
                message=message,
                requested_run_id=requested_run_id,
            )
        # One deferred read transaction, so the sections cannot count different points in time
        # while the sweep commits a trial between two of these reads (DASHBOARD-DESIGN.md §2.1).
        # Only the reads belong inside it: the writer's commits wait on the reader's SHARED lock,
        # so the pure-Python work below stays outside.
        with repository.read_snapshot():
            run = repository.get_run(run_id)
            counts = repository.run_counts(run_id)
            verifications = repository.fetch_profile_verifications(run_id)
            feed_trials = repository.recent_trials(run_id, limit=self._feed_limit)
            metric_rows = repository.fetch_metric_rows(run_id, CELL_METRICS)
            rate = self._rate(repository, run_id, counts)
        config = SweepConfig.from_json(run.sweep_config_json)
        planner = self._planner(run_id, run, config)
        return DashboardState(
            run=_run_info(run_id, run, config, planner),
            progress=_progress(run, config, planner, counts, rate=rate, now=now),
            emulation=_emulation(config, counts, verifications),
            cells=_cells(metric_rows),
            byte_stats=_byte_stats(metric_rows, config),
            feed=_feed(feed_trials),
            server=self._server(now, "ok", None, requested_run_id),
            boundary=_boundary(metric_rows),
        )

    def _planner(self, run_id: int, run: Run, config: SweepConfig) -> SweepPlanner:
        """The planner for this run, built once per (run, config, availability).

        A planner is a pure function of config plus availability and the dashboard never calls
        :meth:`~pqbench.sweep.SweepPlanner.plan`, so one instance can serve every refresh — and
        must: its constructor logs one WARNING per dropped kex config and cert profile, which at
        the CLI's default level would otherwise be printed again on every poll, forever
        (``DASHBOARD-DESIGN.md`` §4.2 expects them once per run).  The key carries the three JSON
        columns, so switching runs or a config/availability rewrite rebuilds and warns again.
        """
        key = (int(run_id), run.sweep_config_json, run.environment_json, run.cert_profiles_json)
        cached = self._planner_cache
        if cached is not None and cached[0] == key:
            return cached[1]
        planner = SweepPlanner(config, *_availability(run, config))
        self._planner_cache = (key, planner)
        return planner

    @staticmethod
    def _rate(repository: ResultRepository, run_id: int, counts: RunCounts) -> float | None:
        """Trials per minute over the trailing :data:`RATE_WINDOW_S`, or ``None`` when too short."""
        first, last = _epoch(counts.first_ts), _epoch(counts.last_ts)
        if first is None or last is None or counts.total < 2:
            return None
        span = min(RATE_WINDOW_S, last - first)
        if span < RATE_MIN_SPAN_S:
            return None
        started = repository.trials_started_since(run_id, _iso(last - span))
        if started < 1:
            return None
        return round(started * 60.0 / span, 2)


# ----------------------------------------------------------------------------- section builders


def _availability(run: Run, config: SweepConfig) -> tuple[list[str], list[str]]:
    """Kex configs and cert profiles that were available for this run (with the §4.2 fallbacks)."""
    environment = _json_object(run.environment_json, "environment_json")
    kex_flags = environment.get("kex_available")
    available_kex: list[str] = []
    if isinstance(kex_flags, Mapping) and kex_flags:
        available_kex = [str(name) for name, ok in kex_flags.items() if ok]
    if not available_kex:
        available_kex = [kex.value for kex in config.kex_configs]

    cert_entries = _json_object(run.cert_profiles_json, "cert_profiles_json")
    available_certs = [
        str(name)
        for name, entry in cert_entries.items()
        if isinstance(entry, Mapping) and entry.get("available")
    ]
    if not available_certs:
        cert_flags = environment.get("cert_profiles_available")
        if isinstance(cert_flags, Mapping):
            available_certs = [str(name) for name, ok in cert_flags.items() if ok]
    if not available_certs:
        available_certs = [cert.value for cert in config.cert_profiles]
    return available_kex, available_certs


def _run_info(run_id: int, run: Run, config: SweepConfig, planner: SweepPlanner) -> RunInfo:
    """The ``run`` section: status, the grid as executed and the codename table."""
    grid = {kex.value for kex in config.kex_configs}
    codenames = {
        name: MappingProxyType({**codename_as_json(name), "in_grid": name in grid})
        for name in ordered_configs()
    }
    return RunInfo(
        id=int(run_id),
        status=str(run.status),
        started_at=str(run.started_at),
        finished_at=None if run.finished_at is None else str(run.finished_at),
        notes="" if run.notes is None else str(run.notes),
        plan_seed=None if run.plan_seed is None else int(run.plan_seed),
        config=MappingProxyType(
            {
                "latencies_ms": [float(v) for v in config.latencies_ms],
                "losses_pct": [float(v) for v in config.losses_pct],
                "jitter_ms": [float(v) for v in config.jitter_ms],
                "kex_configs": [kex.value for kex in config.kex_configs],
                "cert_profiles": [cert.value for cert in config.cert_profiles],
                "chain_depths": [int(d) for d in config.chain_depths],
                "repetitions": int(config.repetitions),
                "warmup": int(config.warmup),
                "pcap": bool(config.pcap),
                "capture_packets": bool(config.capture_packets),
                "dropped_kex": [kex.value for kex in planner.dropped_kex],
                "dropped_certs": [cert.value for cert in planner.dropped_certs],
            }
        ),
        codenames=MappingProxyType(codenames),
    )


def _progress(
    run: Run,
    config: SweepConfig,
    planner: SweepPlanner,
    counts: RunCounts,
    *,
    rate: float | None,
    now: float,
) -> Progress:
    """The ``progress`` section: plan size, counts, percent, rate, ETA, elapsed, current block."""
    planned_total = len(planner.cells()) * config.repetitions
    block_total = (
        len(planner.kex_configs) * len(planner.cert_profiles) * len(config.chain_depths) * config.repetitions
    )
    done = counts.total
    percent = round(100.0 * done / planned_total, 1) if planned_total else None
    running = str(run.status) == "running"
    eta: int | None = None
    if running and rate and done < planned_total:
        eta = round((planned_total - done) * 60.0 / rate)
    return Progress(
        planned_total=planned_total,
        done=done,
        warmup_done=counts.warmup,
        measured_done=counts.measured,
        failed=counts.failed,
        percent=percent,
        rate_per_min=rate,
        eta_seconds=eta,
        elapsed_seconds=_elapsed(run, now),
        current_block=_current_block(counts, block_total) if running else None,
    )


def _elapsed(run: Run, now: float) -> float | None:
    """Wall-clock seconds the run has been going (its full duration once finished)."""
    started = _epoch(run.started_at)
    if started is None:
        return None
    finished = _epoch(run.finished_at)
    if finished is not None:
        return round(finished - started, 1)
    return round(max(0.0, now - started), 1)


def _current_block(counts: RunCounts, block_total: int) -> CurrentBlock | None:
    """The profile block with the most recent trial (ties: the one with more trials)."""
    if not counts.per_profile:
        return None
    latest = max(counts.per_profile, key=lambda pc: (pc.last_ts or "", pc.total))
    return CurrentBlock(
        profile_id=latest.profile_id,
        latency_ms=latest.latency_ms,
        loss_pct=latest.loss_pct,
        jitter_ms=latest.jitter_ms,
        done=latest.total,
        total=block_total,
    )


def _emulation(
    config: SweepConfig,
    counts: RunCounts,
    verifications: Sequence[ProfileVerification],
) -> tuple[EmulationRow, ...]:
    """One row per configured profile (config order), then any profile only present in ``trials``."""
    by_profile = {pc.profile_id: pc for pc in counts.per_profile}
    last_verification: dict[str, ProfileVerification] = {}
    for verification in verifications:  # insertion order: a resume re-verifies, the last wins
        last_verification[verification.profile_id] = verification
    rows: list[EmulationRow] = []
    seen: set[str] = set()
    for profile in config.profiles():
        profile_id = profile.profile_id
        seen.add(profile_id)
        rows.append(
            _emulation_row(
                profile_id=profile_id,
                latency_ms=profile.latency_ms,
                loss_pct=profile.loss_pct,
                jitter_ms=profile.jitter_ms,
                configured_rtt_ms=profile.configured_rtt_ms,
                count=by_profile.get(profile_id),
                verification=last_verification.get(profile_id),
            )
        )
    for count in counts.per_profile:
        if count.profile_id in seen:
            continue
        LOG.debug("profile %s has trials but is not in the stored grid", count.profile_id)
        rows.append(
            _emulation_row(
                profile_id=count.profile_id,
                latency_ms=count.latency_ms,
                loss_pct=count.loss_pct,
                jitter_ms=count.jitter_ms,
                configured_rtt_ms=count.latency_ms,
                count=count,
                verification=last_verification.get(count.profile_id),
            )
        )
    return tuple(rows)


def _emulation_row(
    *,
    profile_id: str,
    latency_ms: float,
    loss_pct: float,
    jitter_ms: float,
    configured_rtt_ms: float,
    count: ProfileCount | None,
    verification: ProfileVerification | None,
) -> EmulationRow:
    """Assemble one emulation row from its profile, trial counts and last verification."""
    measured: float | None = None
    quantum: float | None = None
    delta: float | None = None
    tolerance: float | None = None
    verdict = "pending"
    reason: str | None = None
    verified_at: str | None = None
    ping_loss: float | None = None
    probe_loss: float | None = None
    expected_loss: float | None = None
    configured = float(configured_rtt_ms)
    if verification is not None:
        verdict = "pass" if verification.ok else "fail"
        configured = float(verification.configured_rtt_ms)
        tolerance = _finite(verification.tolerance_ms)
        measured = _finite(verification.rtt_median_ms)
        quantum = _finite(verification.rtt_quantum_ms)
        if measured is not None:
            delta = round(measured - configured, 3)
        reason = verification.reason
        verified_at = verification.verified_at
        ping_loss = _finite(verification.ping_loss_pct)
        probe_loss = _finite(verification.loss_probe_loss_pct)
        expected_loss = _finite(verification.expected_e2e_loss_pct)
    capture_pct: float | None = None
    drops: int | None = None
    trials_done = 0
    if count is not None:
        trials_done = count.total
        if count.capture_attempted:
            capture_pct = round(100.0 * count.capture_ok / count.capture_attempted, 1)
        parts = [value for value in (count.netem_drops_c2s, count.netem_drops_s2c) if value is not None]
        drops = sum(parts) if parts else None
    return EmulationRow(
        profile_id=profile_id,
        latency_ms=float(latency_ms),
        loss_pct=float(loss_pct),
        jitter_ms=float(jitter_ms),
        configured_rtt_ms=configured,
        measured_rtt_ms=measured,
        rtt_quantum_ms=quantum,
        delta_ms=delta,
        tolerance_ms=tolerance,
        verdict=verdict,
        reason=reason,
        verified_at=verified_at,
        ping_loss_pct=ping_loss,
        loss_probe_loss_pct=probe_loss,
        expected_e2e_loss_pct=expected_loss,
        trials_done=trials_done,
        capture_ok_pct=capture_pct,
        netem_drops=drops,
    )


def _cells(metric_rows: Iterable[Any]) -> tuple[CellStat, ...]:
    """Percentiles per measurement cell, sorted by :meth:`ConditionKey.sort_key`."""
    groups: dict[ConditionKey, list[Mapping[str, Any]]] = {}
    for raw in metric_rows:
        key, values = adapt_row(raw)
        groups.setdefault(key, []).append(values)
    cells: list[CellStat] = []
    for key in sorted(groups, key=ConditionKey.sort_key):
        rows = groups[key]
        handshake = summarize(_column(rows, "handshake_ns", scale=1e-6))
        captured = [row for row in rows if _truthy(row.get("capture_ok"))]
        packets = _pair_sums(captured, "data_packet_count_c2s", "data_packet_count_s2c")
        histogram = Counter(int(round(value)) for value in packets)
        retrans_n, retrans_trials = _retransmitting(rows)
        cells.append(
            CellStat(
                latency_ms=key.latency_ms,
                loss_pct=key.loss_pct,
                jitter_ms=key.jitter_ms,
                kex=key.kex_group,
                codename=_codename(key.kex_group),
                cert_profile=key.cert_profile,
                chain_depth=key.chain_depth,
                n=handshake.n,
                handshake_ms=Quartiles.from_summary(handshake),
                bytes_c2s_p50=_finite(summarize(_column(rows, "bytes_c2s")).p50),
                bytes_s2c_p50=_finite(summarize(_column(rows, "bytes_s2c")).p50),
                wire_bytes_p50=_finite(
                    summarize(_pair_sums(captured, "bytes_c2s_wire", "bytes_s2c_wire")).p50
                ),
                data_packets_p50=_finite(summarize(packets).p50),
                n_captured=len(captured),
                packet_hist=tuple(
                    PacketBin(count=count, trials=histogram[count]) for count in sorted(histogram)
                ),
                retrans_n=retrans_n,
                retrans_trials=retrans_trials,
            )
        )
    return tuple(cells)


def _boundary(metric_rows: Iterable[Any]) -> tuple[BoundaryStat, ...]:
    """Per ``kex x cert x depth x MTU``, pooled over RTT; sorted by config order then MTU descending."""
    groups: dict[tuple[str, str, int, int], list[tuple[float, Mapping[str, Any]]]] = {}
    for raw in metric_rows:
        key, values = adapt_row(raw)
        mtu = values.get("mtu")
        if mtu is None:
            continue
        group = (key.kex_group, key.cert_profile, key.chain_depth, int(mtu))
        groups.setdefault(group, []).append((key.loss_pct, values))
    kex_order = {name: index for index, name in enumerate(ordered_configs())}

    def sort_key(group: tuple[str, str, int, int]) -> tuple[int, str, str, int, int]:
        kex, cert, depth, mtu = group
        return (kex_order.get(kex, len(kex_order)), kex, cert, depth, -mtu)

    stats: list[BoundaryStat] = []
    for group in sorted(groups, key=sort_key):
        kex, cert, depth, mtu = group
        entries = groups[group]
        rows = [values for _, values in entries]
        lossy_n, lossy_k = _retransmitting([values for loss, values in entries if loss > 0])
        clean_n, clean_k = _retransmitting([values for loss, values in entries if loss <= 0])
        captured = [row for row in rows if _truthy(row.get("capture_ok"))]
        stats.append(
            BoundaryStat(
                kex=kex,
                codename=_codename(kex),
                cert_profile=cert,
                chain_depth=depth,
                mtu=mtu,
                n=len(rows),
                lossy_n=lossy_n,
                lossy_retrans=lossy_k,
                clean_n=clean_n,
                clean_retrans=clean_k,
                client_hello_bytes_p50=_finite(summarize(_column(rows, "client_hello_bytes")).p50),
                mss_p50=_finite(summarize(_column(rows, "client_tcpi_snd_mss")).p50),
                c2s_data_packets_p50=_finite(summarize(_column(captured, "data_packet_count_c2s")).p50),
            )
        )
    return tuple(stats)


def _retransmitting(rows: Sequence[Mapping[str, Any]]) -> tuple[int, int]:
    """``(n, k)``: trials whose kernel reported a retransmission counter, and how many retransmitted.

    A trial counts as retransmitting when either end's ``tcpi_total_retrans`` is above zero
    (DESIGN.md §13.4: the kernel counter is authoritative, the pcap tap is a lower bound).  A trial
    where neither end reported the counter — a non-Linux core — is excluded, never counted as zero.
    """
    n = k = 0
    for row in rows:
        client = row.get("client_tcpi_total_retrans")
        server = row.get("server_tcpi_total_retrans")
        if client is None and server is None:
            continue
        n += 1
        if (client or 0) > 0 or (server or 0) > 0:
            k += 1
    return n, k


def _byte_stats(metric_rows: Iterable[Any], config: SweepConfig) -> tuple[ByteStat, ...]:
    """Handshake sizes per ``kex x cert x depth``, pooled over every network condition."""
    groups: dict[tuple[str, str, int], list[Mapping[str, Any]]] = {}
    for raw in metric_rows:
        key, values = adapt_row(raw)
        groups.setdefault((key.kex_group, key.cert_profile, key.chain_depth), []).append(values)
    kex_order = {name: index for index, name in enumerate(ordered_configs())}
    cert_order = {cert.value: index for index, cert in enumerate(config.cert_profiles)}

    def sort_key(group: tuple[str, str, int]) -> tuple[int, str, int, str, int]:
        kex, cert, depth = group
        return (kex_order.get(kex, len(kex_order)), kex, cert_order.get(cert, len(cert_order)), cert, depth)

    stats: list[ByteStat] = []
    for group in sorted(groups, key=sort_key):
        kex, cert, depth = group
        rows = groups[group]
        captured = [row for row in rows if _truthy(row.get("capture_ok"))]
        total = summarize(_pair_sums(rows, "bytes_c2s", "bytes_s2c"))
        stats.append(
            ByteStat(
                kex=kex,
                codename=_codename(kex),
                cert_profile=cert,
                chain_depth=depth,
                n=total.n,
                bytes_c2s_p50=_finite(summarize(_column(rows, "bytes_c2s")).p50),
                bytes_s2c_p50=_finite(summarize(_column(rows, "bytes_s2c")).p50),
                bytes_total_p50=_finite(total.p50),
                wire_bytes_p50=_finite(
                    summarize(_pair_sums(captured, "bytes_c2s_wire", "bytes_s2c_wire")).p50
                ),
                n_captured=len(captured),
                client_hello_bytes_p50=_finite(summarize(_column(rows, "client_hello_bytes")).p50),
                server_flight_bytes_p50=_finite(summarize(_column(rows, "server_flight_bytes")).p50),
                mss_p50=_finite(summarize(_column(rows, "client_tcpi_snd_mss")).p50),
            )
        )
    return tuple(stats)


def _feed(trials: Sequence[Trial]) -> tuple[FeedRow, ...]:
    """The activity feed: newest trial first (``recent_trials`` returns ascending ids)."""
    rows: list[FeedRow] = []
    for trial in reversed(list(trials)):
        rows.append(
            FeedRow(
                trial_id=int(trial.trial_id or 0),
                ts=str(trial.started_at),
                latency_ms=float(trial.latency_ms),
                loss_pct=float(trial.loss_pct),
                jitter_ms=float(trial.jitter_ms),
                kex=str(trial.kex_group),
                codename=_codename(str(trial.kex_group)),
                cert_profile=str(trial.cert_profile),
                chain_depth=int(trial.chain_depth),
                repetition_index=int(trial.repetition_index),
                is_warmup=bool(trial.is_warmup),
                success=bool(trial.success),
                handshake_ms=None if trial.handshake_ns is None else round(trial.handshake_ns / 1e6, 3),
                bytes_total=_int_sum(trial.bytes_c2s, trial.bytes_s2c),
                packets=_int_sum(trial.data_packet_count_c2s, trial.data_packet_count_s2c),
                capture_ok=None if trial.capture_ok is None else bool(trial.capture_ok),
                error_kind=trial.error_kind,
                error_message=_truncate(trial.error_message),
            )
        )
    return tuple(rows)


# ----------------------------------------------------------------------------- small helpers


def _codename(config: str) -> str:
    """Display label of a kex config, or the raw name for an unknown one (never expected)."""
    try:
        return codename_for(config).label
    except ValueError:
        LOG.debug("no codename for kex config %r; showing the raw name", config)
        return config


def _column(rows: Sequence[Mapping[str, Any]], name: str, *, scale: float = 1.0) -> list[float]:
    """Non-null values of one metric column, optionally scaled (``handshake_ns`` -> ms)."""
    return [float(row[name]) * scale for row in rows if row.get(name) is not None]


def _pair_sums(rows: Sequence[Mapping[str, Any]], left: str, right: str) -> list[float]:
    """``left + right`` for every row where both columns are present."""
    sums: list[float] = []
    for row in rows:
        first, second = row.get(left), row.get(right)
        if first is None or second is None:
            continue
        sums.append(float(first) + float(second))
    return sums


def _int_sum(left: int | None, right: int | None) -> int | None:
    """``left + right`` as an int, or ``None`` when either side is missing."""
    if left is None or right is None:
        return None
    return int(left) + int(right)


def _truncate(message: str | None) -> str | None:
    """Cut an error message to :data:`ERROR_MESSAGE_CHARS` characters plus an ellipsis."""
    if message is None:
        return None
    text = str(message)
    if len(text) <= ERROR_MESSAGE_CHARS:
        return text
    return text[:ERROR_MESSAGE_CHARS] + ELLIPSIS


def _truthy(value: Any) -> bool:
    """SQLite-style truth of a nullable integer flag."""
    return value is not None and bool(int(value))


def _finite(value: float | None) -> float | None:
    """``None`` for ``None``, NaN and infinities (they must never reach ``json.dumps``)."""
    if value is None:
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _json_object(text: str | None, what: str) -> Mapping[str, Any]:
    """Parse a stored JSON object, tolerating junk (an informational column must not break a build)."""
    if not text:
        return {}
    try:
        parsed = json.loads(text)
    except ValueError as exc:
        LOG.debug("%s is not valid JSON (%s); ignoring it", what, exc)
        return {}
    return parsed if isinstance(parsed, Mapping) else {}


def _iso(epoch: float) -> str:
    """Epoch seconds -> ``YYYY-MM-DDTHH:MM:SSZ`` (the format of every stored timestamp)."""
    return datetime.fromtimestamp(float(epoch), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(stamp: str | None) -> float | None:
    """``YYYY-MM-DDTHH:MM:SSZ`` -> epoch seconds; ``None`` for a missing or unparsable stamp."""
    if not stamp:
        return None
    try:
        parsed = datetime.fromisoformat(str(stamp))
    except ValueError:
        LOG.debug("unparsable timestamp %r", stamp)
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


__all__ = [
    "CELL_METRICS",
    "DB_STATES",
    "ELLIPSIS",
    "ERROR_MESSAGE_CHARS",
    "FEED_LIMIT",
    "RATE_MIN_SPAN_S",
    "RATE_WINDOW_S",
    "ByteStat",
    "CellStat",
    "CurrentBlock",
    "DashboardState",
    "EmulationRow",
    "FeedRow",
    "FixedRunSelector",
    "LatestRunSelector",
    "PacketBin",
    "Progress",
    "Quartiles",
    "RunInfo",
    "RunSelector",
    "ServerInfo",
    "StateBuilder",
    "select_latest",
    "select_run",
]
