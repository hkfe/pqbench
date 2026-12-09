"""SQLite persistence for pqbench.

``models`` holds the value objects (one frozen dataclass per table, plus the
``ProfileCount`` / ``RunCounts`` aggregates the live dashboard reads) and
``repository`` holds ``ResultRepository`` — the only code in the package that
contains SQL. Everything public is re-exported here.
"""

from __future__ import annotations

from pqbench.storage.models import (
    PACKET_DIRECTIONS,
    CellKey,
    PacketRecord,
    ProfileCount,
    ProfileVerification,
    Run,
    RunCounts,
    Trial,
    TrialKey,
    column_names,
    iso_utc_now,
    trial_keys,
)
from pqbench.storage.repository import (
    METRIC_COLUMNS,
    MIGRATIONS,
    RUN_STATUSES,
    SCHEMA_VERSION,
    Condition,
    DatabaseBusyError,
    DatabaseMissingError,
    FirstFlightRow,
    MetricRow,
    ResultRepository,
    StorageError,
)

__all__ = [
    "METRIC_COLUMNS",
    "MIGRATIONS",
    "PACKET_DIRECTIONS",
    "RUN_STATUSES",
    "SCHEMA_VERSION",
    "CellKey",
    "Condition",
    "DatabaseBusyError",
    "DatabaseMissingError",
    "FirstFlightRow",
    "MetricRow",
    "PacketRecord",
    "ProfileCount",
    "ProfileVerification",
    "ResultRepository",
    "Run",
    "RunCounts",
    "StorageError",
    "Trial",
    "TrialKey",
    "column_names",
    "iso_utc_now",
    "trial_keys",
]
