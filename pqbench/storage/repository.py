"""``ResultRepository`` — the ONLY module in the pqbench package that contains SQL.

Design (DESIGN.md §9.4):

* ``sqlite3`` with ``journal_mode=DELETE`` (deliberately **not** WAL: the sweep
  runs as root and WAL would leave root-owned ``-wal``/``-shm`` sidecars next to
  the user's database), ``foreign_keys=ON`` on every connection, and explicit
  commits — ``insert_trial`` commits immediately so a crash three hours into a
  sweep loses at most the trial in flight, ``insert_packets`` writes one batch
  per trial in a single transaction.
* Row <-> dataclass conversion is by column name through the models'
  ``to_row``/``from_row``; the INSERT statements are generated once, at import
  time, from ``dataclasses.fields`` so a new column is added in exactly two
  places (``schema.sql`` and the model).
* :meth:`ResultRepository.read_snapshot` groups a set of reads into one
  ``BEGIN DEFERRED`` / rollback-only transaction, so a live reader (the dashboard)
  never assembles one payload out of several points in time.
* The one place a caller-supplied column list becomes SQL is
  :meth:`ResultRepository.fetch_metric_rows`; it is validated against the
  :data:`METRIC_COLUMNS` allow-list and rejects anything else with ``ValueError``.
* Schema compatibility is checked up front (:meth:`ResultRepository.check_schema`):
  on first open every table that already exists must have every column its model
  has, and ``PRAGMA user_version`` must be 0 (never stamped) or exactly :data:`SCHEMA_VERSION`;
  ``init_schema`` re-checks after creating the tables and stamps the version.  The one exception
  is a database one registered migration behind (:data:`MIGRATIONS`): it opens for READING, with
  the columns it lacks reading as NULL, and refuses every write until :meth:`ResultRepository.migrate`
  (``pqbench migrate-db``) has upgraded it explicitly -- a migration is never run implicitly.
  The raw ``sqlite3.Connection`` is private — nothing outside this module can run SQL.
"""

from __future__ import annotations

import contextlib
import json
import logging
import sqlite3
import time
from collections.abc import Iterator, Mapping, Sequence
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, NamedTuple, Self, TypeAlias

from pqbench import PqbenchError
from pqbench.storage.models import (
    PacketRecord,
    ProfileCount,
    ProfileVerification,
    Run,
    RunCounts,
    Trial,
    TrialKey,
    column_names,
    iso_utc_now,
)

_LOG = logging.getLogger("pqbench.storage")


class StorageError(PqbenchError):
    """Raised for every database-level failure (constraint violation, missing row, unusable file)."""


class DatabaseMissingError(StorageError):
    """The database file does not exist (yet). The dashboard shows 'waiting for sweep to start'."""


class DatabaseBusyError(StorageError):
    """SQLITE_BUSY persisted through every retry (the sweep held the file in its commit phase)."""


_MEMORY_PATH: Final[str] = ":memory:"
"""The ``sqlite3`` spelling of an in-memory database; never valid together with ``read_only``."""

_BUSY_MARKERS: Final[tuple[str, ...]] = ("locked", "busy")
"""Substrings of the ``sqlite3.OperationalError`` messages that mean SQLITE_BUSY / SQLITE_LOCKED
(``"database is locked"`` is what SQLITE_BUSY reads as once the connection's own ``timeout`` expired)."""


def _is_busy(exc: sqlite3.OperationalError) -> bool:
    """Whether an operational error is a transient lock conflict worth retrying."""
    message = str(exc).lower()
    return any(marker in message for marker in _BUSY_MARKERS)


class MetricRow(NamedTuple):
    """One measured, non-warm-up, successful trial reduced to its condition and the requested metrics.

    It is a plain 7-tuple ``(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile,
    chain_depth, values)`` exactly as DESIGN.md §9.4 specifies; the names are a
    convenience. ``values`` maps each requested metric to its raw column value
    (``None`` when that column is NULL for the trial) — no statistics are computed
    in SQL, ``analysis/queries.py`` does that with numpy.
    """

    latency_ms: float
    loss_pct: float
    jitter_ms: float
    kex_group: str
    cert_profile: str
    chain_depth: int
    values: dict[str, float | int | None]


Condition: TypeAlias = tuple[float, float, float, str, str, int]
"""``(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth)``."""


class ArmMetricRow(NamedTuple):
    """One measured trial reduced to (recovery arm, network, certificate) plus the requested metrics.

    The arm comparison deliberately does NOT reuse :class:`MetricRow` / ``ConditionKey``: the
    arms experiment fixes the key exchange and the chain depth, so the only dimensions that vary
    are the arm, the loss / RTT cell and the certificate profile.  Keeping a separate, narrower
    row shape leaves the five SPEC figures byte-identical.
    """

    recovery_arm: str
    latency_ms: float
    loss_pct: float
    cert_profile: str
    values: dict[str, float | int | None]

FORCED_DROP_NONE: Final[str] = "none"
"""``trials.drop_target`` of an ordinary (not forced-drop) trial."""


class FirstFlightRow(NamedTuple):
    """One measured trial's first-flight loss attribution (schema v4, DESIGN §13.38) with its condition.

    ``attribution`` maps every attribution column (``ch_*``, ``sf_*``, ``syn_*``) to its raw value:
    ``None`` when the trial had no capture.  ``handshake_ns`` / ``tcp_connect_ns`` are carried so a
    caller can split the outcome by mechanism without a second query.
    """

    trial_id: int
    profile_id: str
    latency_ms: float
    loss_pct: float
    mtu: int
    kex_group: str
    cert_profile: str
    recovery_arm: str
    tcp_connect_ns: int | None
    handshake_ns: int | None
    attribution: dict[str, Any]
    #: the trial's forced drop (schema v6; ``"none"`` on an ordinary trial and on older databases)
    drop_target: str = FORCED_DROP_NONE


class BoundaryMetricRow(NamedTuple):
    """One measured trial reduced to (MTU, kex config, network) plus the requested metrics.

    The shape of the packet-boundary experiment, where the MTU is the primary variable: it moves
    the one-segment threshold underneath a FIXED ClientHello, so the key exchange -- and therefore
    the crypto -- is held constant while the segment count changes.  Deliberately NOT a
    :class:`MetricRow` / ``ConditionKey``: ``ConditionKey`` has no MTU, and adding one would change
    the shape every existing figure and CSV depends on.
    """

    mtu: int
    kex_group: str
    latency_ms: float
    loss_pct: float
    values: dict[str, float | int | None]


RUN_STATUSES: Final[frozenset[str]] = frozenset({"running", "finished", "aborted"})
"""Every value the ``runs.status`` CHECK constraint admits (mirrors ``schema.sql``)."""

_FINAL_STATUSES: Final[frozenset[str]] = frozenset({"finished", "aborted"})
"""The statuses :meth:`ResultRepository.finish_run` may set; only :meth:`ResultRepository.reopen_run`
returns a run to ``running`` (otherwise a row could carry ``finished_at`` while still ``running``)."""

SCHEMA_VERSION: Final[int] = 13
"""Stamped into ``PRAGMA user_version`` by :meth:`ResultRepository.init_schema`.

History: 1 = initial schema; 2 = ``profile_verifications.rtt_quantum_ms`` (the print resolution of
ping's reply lines, without which the stored median/p95 cannot be read honestly -- see DESIGN §13);
3 = the comparative recovery arm.  v3 is a JUSTIFIED bump, not a convenience: ``trials.recovery_arm``
joins the UNIQUE key, because the two arms are separate measurements of the same condition and each
carries its own repetition indices -- without the key change the ``rto_low`` rows of a cell would
collide with its ``base`` rows and the second arm could not be stored at all.  It also adds the
per-trial evidence the comparison rests on (``client_/server_rto_min_us``: the floor READ BACK off
each socket; ``*_tcpi_dsack_dups``: the spurious-retransmission safety signal; ``*_tcpi_rto_us``: the
EFFECTIVE timeout each socket ended the handshake with, which is what proves the arm changed TCP's
behaviour; ``*_tcpi_total_rto`` and ``*_tcpi_total_rto_time_ms``: the mechanism outcome).  There is no migration: a v1/v2 database
must be regenerated, which is expected -- the arms experiment writes a new database.
4 = per-trial first-flight loss attribution (DESIGN §13.38: ``ch_*`` / ``sf_*`` / ``syn_*``), all
nullable columns APPENDED to ``trials``, so -- unlike v3 -- this bump has a migration
(:data:`MIGRATIONS`): ``ALTER TABLE trials ADD COLUMN`` for each, run only by an explicit
:meth:`ResultRepository.migrate`.  Migrated rows carry NULL in the new columns (their pcaps were
analysed before the attribution existed); a v3 file opens read-only-compatible without migrating.
5 = the TLP-only floor (DESIGN §13.39): the ``trials.recovery_arm`` CHECK admits ``tlp_floor_c`` and
``tlp_floor_cs``, and the :data:`V5_TRIAL_COLUMNS` (APPENDED after the v4 ones) record the late
floor's read-backs, the kernel timer state at set and restore, and the per-namespace sysctl overrides
of the block.  SQLite cannot alter a CHECK constraint, so the v4 -> v5 step REBUILDS ``trials`` from
its live definition (every row copied with its ``trial_id``; ``packets`` keeps pointing at the same
ids) in the same single transaction as every other step.  A v3 or v4 file opens read-only-compatible
without migrating.
6 = the ack_hold arm and the forced-drop cells (DESIGN §13.40): the ``trials.recovery_arm`` CHECK
also admits ``ack_hold`` and ``delack_srv``, and the :data:`V6_TRIAL_COLUMNS` (APPENDED after the v5
ones) record each trial's forced drop and the tc programs' counters.  Like v4 -> v5, the v5 -> v6 step
REBUILDS ``trials`` from its live definition with the widened CHECK, in the same single transaction.
7 = the tail guard (DESIGN §13.42): the ``trials.recovery_arm`` CHECK also admits ``tail_guard`` and
the combined ``tail_guard_<arm>`` arms (``rto_low``, ``tlp_floor_c``, ``tlp_floor_cs``, ``ack_hold``,
``delack_srv``), and the :data:`V7_TRIAL_COLUMNS` evidence columns (APPENDED after the v6 ones) record
what the client's guard wrote, what the capture saw, and the arm-agnostic tail-loss timestamps.  Like
v5 -> v6, the v6 -> v7 step REBUILDS ``trials`` from its live definition with the widened CHECK.  (The
tail-guard branch drafted this as v5 / §13.39; it was renumbered when #6 and #7 took v5 and v6 first.)
8 = the ack_hold x tlp_floor_cs combination (DESIGN §13.44): the ``trials.recovery_arm`` CHECK also
admits ``ack_hold_tlp_floor_cs`` and ``tail_guard_ack_hold_tlp_floor_cs``.  No column is added, so the
v7 -> v8 step is a CHECK-only REBUILD; a v7 file is readable as is and refuses writes until migrated
(it could not store the new arms).
9 = the repaired hold (DESIGN §13.45): the CHECK also admits ``ack_hold2`` and ``tail_guard_ack_hold2``.
CHECK-only, like v7 -> v8.
10 = the server-flight trailer (DESIGN §13.47): the CHECK also admits ``srv_trailer``, and the
:data:`V10_TRIAL_COLUMNS` (APPENDED after the v7 ones) record what the server's trailer wrote and
what the capture saw of it.  The v9 -> v10 step adds the columns and REBUILDS the CHECK, like v6 -> v7.
11 = the PQ-sized server initial window (DESIGN §13.48): the CHECK also admits ``iw_fit``, ``iw_fit_ack_hold2`` and
``iw_fit_srv_trailer``, and ``trials.server_initcwnd`` (CHECKed to 1..1000, NULL when the sweep has no ``iw_fit``
arm) records the server route's initcwnd as read back before the trial.  v10 -> v11 adds the column and REBUILDS the CHECK.
12 = the combined server profile (DESIGN §13.49): the CHECK also admits ``profile`` (``iw_fit`` + ``ack_hold2`` +
``srv_trailer``).  CHECK-only, like v8 and v9.
13 = the bottleneck condition (DESIGN §13.50): ``trials.competing_bytes`` / ``competing_ns`` record the competing bulk
flow's goodput window around each trial.  Additive columns only.

The column comparison in :meth:`ResultRepository.check_schema` is the primary compatibility
guard: databases created before this stamp existed carry ``user_version`` 0, which is
indistinguishable from a current, never-stamped one. Any other value that differs from
:data:`SCHEMA_VERSION` is refused, naming both versions, so a file written by a newer pqbench
(or, once this number is bumped, by an older one) never reaches the generated INSERT/SELECT.
"""

_V5_TRIAL_DECLS: Final[tuple[tuple[str, str], ...]] = (
    ("client_rto_min_restored_us", "INTEGER"), ("server_rto_min_restored_us", "INTEGER"),
    ("client_floor_restore_trigger", "TEXT"), ("server_floor_restore_trigger", "TEXT"),
    ("client_floor_window_ns", "INTEGER"),
    ("client_tcpi_rto_at_set_us", "INTEGER"), ("client_tcpi_rto_at_restore_us", "INTEGER"),
    ("client_tcpi_rttvar_at_restore_us", "INTEGER"),
    ("server_tcpi_rto_at_restore_us", "INTEGER"), ("server_tcpi_unacked_at_restore", "INTEGER"),
    ("client_floor_before_restore_us", "INTEGER"), ("server_floor_before_restore_us", "INTEGER"),
    ("client_tcpi_backoff_at_restore", "INTEGER"), ("server_tcpi_rto_at_set_us", "INTEGER"),
    ("server_tcpi_backoff_at_restore", "INTEGER"),
    ("client_sysctls", "TEXT"), ("server_sysctls", "TEXT"),
)
"""The schema-v5 ``trials`` columns exactly as ``schema.sql`` declares them, in table order."""

V5_TRIAL_COLUMNS: Final[tuple[str, ...]] = tuple(name for name, _ in _V5_TRIAL_DECLS)
"""The ``trials`` columns schema v5 (the TLP-only floor) added, in table order.  A v4 database lacks exactly these."""

V6_TRIAL_COLUMNS: Final[tuple[str, ...]] = (
    "drop_target", "drop_done", "server_acks_withheld", "server_partial_acks_passed", "ack_hold_expired",
    "tc_ch_record_len", "server_delack", "server_delack_inherited", "server_partial_acks_seen",
    "server_first_partial_ack_us", "drop_seq_rel", "tc_gso_skipped",
)
"""The ``trials`` columns schema v6 (ack_hold, forced drops) added, in table order.  A v5 database lacks exactly these."""

V7_TRIAL_COLUMNS: Final[tuple[str, ...]] = (
    "tail_guard_variant", "guard_records_sent", "guard_bytes_sent", "guard_eor_writes",
    "guard_compat_ccs_suppressed", "guard_error", "pre_reply_ccs_records", "pre_reply_ccs_frames",
    "hello_head_ns", "hello_tail_ns",
)
"""The ``trials`` columns schema v7 (the tail guard) added, in table order.  A v6 database lacks exactly these."""

V10_TRIAL_COLUMNS: Final[tuple[str, ...]] = (
    "srv_trailer_records", "srv_trailer_bytes", "srv_trailer_eor_writes",
    "srv_trailer_wire_records", "srv_trailer_wire_frames",
)
"""The ``trials`` columns schema v10 (the server-flight trailer) added, in table order.  A v9 database lacks exactly these."""


V11_TRIAL_COLUMNS: Final[tuple[str, ...]] = ("server_initcwnd",)
"""The ``trials`` column schema v11 (the server initcwnd) added.  A v10 database lacks exactly this."""


V13_TRIAL_COLUMNS: Final[tuple[str, ...]] = ("competing_bytes", "competing_ns")
"""The ``trials`` columns schema v13 (the bottleneck condition's competing flow) added.  A v12 database lacks exactly these."""


METRIC_COLUMNS: Final[frozenset[str]] = frozenset({
    # condition / configuration (numeric)
    "latency_ms", "jitter_ms", "loss_pct", "mtu", "bandwidth_mbit", "configured_rtt_ms",
    "chain_depth", "repetition_index", "kex_codepoint",
    # emulation verification
    "measured_rtt_ms", "measured_rtt_p95_ms", "measured_rtt_min_ms", "measured_rtt_mdev_ms",
    "ping_replies", "ping_sent",
    # client-side timing and bytes (Rust CountingStream / Instant)
    "tcp_connect_ns", "handshake_ns", "total_ns", "server_handshake_ns", "server_total_ns",
    "bytes_c2s", "bytes_s2c", "client_hello_bytes", "server_flight_bytes",
    "server_bytes_c2s", "server_bytes_s2c", "server_client_hello_bytes", "server_server_flight_bytes",
    "peer_cert_chain_bytes", "cert_chain_len",
    # pcap-derived
    "packet_count_c2s", "packet_count_s2c", "max_packet_size", "retransmit_count",
    "data_packet_count_c2s", "data_packet_count_s2c", "direction_changes",
    "dup_ack_count", "out_of_order_count", "foreign_frames", "bytes_c2s_wire", "bytes_s2c_wire",
    "client_hello_record_bytes", "server_flight_payload_bytes", "server_flight_wire_bytes",
    "server_flight_aligned", "hello_retry_request", "selected_group", "syn_mss", "syn_to_synack_ns",
    "capture_ok", "tcpdump_captured", "tcpdump_received_by_filter", "tcpdump_dropped_by_kernel",
    # kernel / netem counters
    "client_tcpi_total_retrans", "server_tcpi_total_retrans", "client_tcpi_snd_mss",
    "client_tcpi_snd_cwnd", "client_tcpi_rtt_us",
    # recovery arm (schema v3): the floor read back off each socket, the spurious-retransmission
    # safety signal, and the RTO mechanism outcome
    "client_rto_min_us", "server_rto_min_us", "recovery_late_set",
    "client_tcpi_rto_us", "server_tcpi_rto_us",
    "client_tcpi_dsack_dups", "server_tcpi_dsack_dups",
    "client_tcpi_total_rto", "server_tcpi_total_rto",
    "client_tcpi_total_rto_time_ms", "server_tcpi_total_rto_time_ms",
    "netem_pkts_c2s", "netem_drops_c2s", "netem_pkts_s2c", "netem_drops_s2c",
    # first-flight loss attribution (schema v4, pcap-derived)
    "ch_segments", "ch_lost_count", "ch_head_lost", "ch_tail_lost", "ch_recovery_delay_us",
    "sf_segments", "sf_lost_count", "sf_head_lost", "sf_tail_lost", "sf_recovery_delay_us",
    "syn_retransmits", "synack_retransmits", "syn_phase_loss", "syn_rtt_us",
    # TLP-only floor (schema v5): the late floor's read-backs and the kernel timer state
    "client_rto_min_restored_us", "server_rto_min_restored_us", "client_floor_window_ns",
    "client_tcpi_rto_at_set_us", "client_tcpi_rto_at_restore_us", "client_tcpi_rttvar_at_restore_us",
    "server_tcpi_rto_at_restore_us", "server_tcpi_unacked_at_restore",
    "client_floor_before_restore_us", "server_floor_before_restore_us",
    "client_tcpi_backoff_at_restore", "server_tcpi_rto_at_set_us", "server_tcpi_backoff_at_restore",
    # ack_hold arm and forced drops (schema v6): the tc programs' per-trial counters
    "drop_done", "server_acks_withheld", "server_partial_acks_passed", "ack_hold_expired", "tc_ch_record_len",
    "server_delack", "server_delack_inherited", "server_partial_acks_seen", "server_first_partial_ack_us",
    "drop_seq_rel", "tc_gso_skipped",
    # tail guard (schema v7): what the client's guard wrote, and the capture's wire proof
    "guard_records_sent", "guard_bytes_sent", "guard_eor_writes", "guard_compat_ccs_suppressed",
    "pre_reply_ccs_records", "pre_reply_ccs_frames", "hello_head_ns", "hello_tail_ns",
    # server-flight trailer (schema v10): what the server wrote, and the capture's wire proof
    "srv_trailer_records", "srv_trailer_bytes", "srv_trailer_eor_writes",
    "srv_trailer_wire_records", "srv_trailer_wire_frames",
    # server route initcwnd read back before the trial (schema v11)
    "server_initcwnd",
    # competing bulk flow of the bottleneck condition (schema v13)
    "competing_bytes", "competing_ns",
    # bookkeeping
    "server_port", "client_port", "wall_clock_ns", "client_exit_code", "server_exit_code",
})
"""Every numeric ``trials`` column that :meth:`ResultRepository.fetch_metric_rows` may select.

Identifiers (``trial_id``, ``run_id``) and the two filter flags (``is_warmup``,
``success``) are excluded on purpose; ``tests/test_storage.py`` checks this set
against ``PRAGMA table_info(trials)``.
"""

_V4_TRIAL_COLUMNS: Final[tuple[tuple[str, str], ...]] = (
    ("ch_segments", "INTEGER"), ("ch_lost_segments", "TEXT"), ("ch_lost_count", "INTEGER"),
    ("ch_head_lost", "INTEGER"), ("ch_tail_lost", "INTEGER"),
    ("ch_recovery_mode", "TEXT CHECK (ch_recovery_mode IN ('fast','tlp','rto','unknown'))"),
    ("ch_recovery_delay_us", "INTEGER"),
    ("sf_segments", "INTEGER"), ("sf_lost_segments", "TEXT"), ("sf_lost_count", "INTEGER"),
    ("sf_head_lost", "INTEGER"), ("sf_tail_lost", "INTEGER"),
    ("sf_recovery_mode", "TEXT CHECK (sf_recovery_mode IN ('fast','tlp','rto','unknown'))"),
    ("sf_recovery_delay_us", "INTEGER"),
    ("syn_retransmits", "INTEGER"), ("synack_retransmits", "INTEGER"), ("syn_phase_loss", "INTEGER"),
    ("syn_rtt_us", "INTEGER"),
)
"""The schema-v4 ``trials`` columns exactly as ``schema.sql`` declares them (a test compares a fresh
v4 database with a migrated v3 one column by column)."""


class Migration(NamedTuple):
    """One registered upgrade step: from ``from_version`` to ``from_version + 1``."""

    from_version: int
    added_columns: Mapping[str, frozenset[str]]
    """Table -> columns the step adds (what a database at ``from_version`` legitimately lacks)."""
    statements: tuple[str, ...]
    check_rewrite: tuple[str, str] | None = None
    """``(old, new)`` CHECK text for ``trials``, applied AFTER ``statements``.  SQLite cannot alter a
    CHECK in place, so :meth:`ResultRepository.migrate` rebuilds the table from its LIVE definition
    (``sqlite_master``, i.e. whatever earlier steps left) with exactly this text substituted, copies
    every row with its ``trial_id``, and requires a clean ``PRAGMA foreign_key_check`` before stamping.
    Working from the live definition (not ``schema.sql``) keeps the step valid when later versions add
    columns of their own."""


_RECOVERY_ARM_CHECK_V3: Final[str] = "CHECK (recovery_arm IN ('base','rto_low'))"
_RECOVERY_ARM_CHECK_V5: Final[str] = "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs'))"


_V6_TRIAL_DECLS: Final[tuple[tuple[str, str], ...]] = (
    ("drop_target", "TEXT"), ("drop_done", "INTEGER"), ("server_acks_withheld", "INTEGER"),
    ("server_partial_acks_passed", "INTEGER"), ("ack_hold_expired", "INTEGER"), ("tc_ch_record_len", "INTEGER"),
    ("server_delack", "INTEGER"), ("server_delack_inherited", "INTEGER"),
    ("server_partial_acks_seen", "INTEGER"), ("server_first_partial_ack_us", "INTEGER"),
    ("drop_seq_rel", "INTEGER"), ("tc_gso_skipped", "INTEGER"),
)
assert tuple(name for name, _ in _V6_TRIAL_DECLS) == V6_TRIAL_COLUMNS

_RECOVERY_ARM_CHECK_V6: Final[str] = (
    "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv'))"
)


_V7_TRIAL_DECLS: Final[tuple[tuple[str, str], ...]] = (
    ("tail_guard_variant", "TEXT"), ("guard_records_sent", "INTEGER"), ("guard_bytes_sent", "INTEGER"),
    ("guard_eor_writes", "INTEGER"), ("guard_compat_ccs_suppressed", "INTEGER"), ("guard_error", "TEXT"),
    ("pre_reply_ccs_records", "INTEGER"), ("pre_reply_ccs_frames", "INTEGER"),
    ("hello_head_ns", "INTEGER"), ("hello_tail_ns", "INTEGER"),
)
assert tuple(name for name, _ in _V7_TRIAL_DECLS) == V7_TRIAL_COLUMNS

_RECOVERY_ARM_CHECK_V7: Final[str] = (
    "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv',"
    "'tail_guard','tail_guard_rto_low','tail_guard_tlp_floor_c','tail_guard_tlp_floor_cs',"
    "'tail_guard_ack_hold','tail_guard_delack_srv'))"
)

_RECOVERY_ARM_CHECK_V8: Final[str] = (
    "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv',"
    "'ack_hold_tlp_floor_cs','tail_guard','tail_guard_rto_low','tail_guard_tlp_floor_c','tail_guard_tlp_floor_cs',"
    "'tail_guard_ack_hold','tail_guard_delack_srv','tail_guard_ack_hold_tlp_floor_cs'))"
)

_RECOVERY_ARM_CHECK_V9: Final[str] = (
    "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv',"
    "'ack_hold_tlp_floor_cs','tail_guard','tail_guard_rto_low','tail_guard_tlp_floor_c','tail_guard_tlp_floor_cs',"
    "'tail_guard_ack_hold','tail_guard_delack_srv','tail_guard_ack_hold_tlp_floor_cs','ack_hold2','tail_guard_ack_hold2'))"
)

_RECOVERY_ARM_CHECK_V10: Final[str] = _RECOVERY_ARM_CHECK_V9[:-2] + ",'srv_trailer'))"

_RECOVERY_ARM_CHECK_V11: Final[str] = _RECOVERY_ARM_CHECK_V10[:-2] + ",'iw_fit','iw_fit_ack_hold2','iw_fit_srv_trailer'))"

_RECOVERY_ARM_CHECK_V12: Final[str] = _RECOVERY_ARM_CHECK_V11[:-2] + ",'profile'))"

_V13_TRIAL_DECLS: Final[tuple[tuple[str, str], ...]] = tuple((name, "INTEGER") for name in V13_TRIAL_COLUMNS)

_V11_TRIAL_DECLS: Final[tuple[tuple[str, str], ...]] = (
    ("server_initcwnd", "INTEGER CHECK (server_initcwnd IS NULL OR server_initcwnd BETWEEN 1 AND 1000)"),
)

_V10_TRIAL_DECLS: Final[tuple[tuple[str, str], ...]] = tuple((name, "INTEGER") for name in V10_TRIAL_COLUMNS)

MIGRATIONS: Final[Mapping[int, Migration]] = MappingProxyType({
    3: Migration(
        from_version=3,
        added_columns=MappingProxyType({"trials": frozenset(name for name, _ in _V4_TRIAL_COLUMNS)}),
        statements=tuple(f"ALTER TABLE trials ADD COLUMN {name} {decl}" for name, decl in _V4_TRIAL_COLUMNS),
    ),
    4: Migration(
        from_version=4,
        added_columns=MappingProxyType({"trials": frozenset(V5_TRIAL_COLUMNS)}),
        statements=tuple(f"ALTER TABLE trials ADD COLUMN {name} {decl}" for name, decl in _V5_TRIAL_DECLS),
        check_rewrite=(_RECOVERY_ARM_CHECK_V3, _RECOVERY_ARM_CHECK_V5),
    ),
    5: Migration(
        from_version=5,
        added_columns=MappingProxyType({"trials": frozenset(V6_TRIAL_COLUMNS)}),
        statements=tuple(f"ALTER TABLE trials ADD COLUMN {name} {decl}" for name, decl in _V6_TRIAL_DECLS),
        check_rewrite=(_RECOVERY_ARM_CHECK_V5, _RECOVERY_ARM_CHECK_V6),
    ),
    6: Migration(
        from_version=6,
        added_columns=MappingProxyType({"trials": frozenset(V7_TRIAL_COLUMNS)}),
        statements=tuple(f"ALTER TABLE trials ADD COLUMN {name} {decl}" for name, decl in _V7_TRIAL_DECLS),
        check_rewrite=(_RECOVERY_ARM_CHECK_V6, _RECOVERY_ARM_CHECK_V7),
    ),
    7: Migration(
        from_version=7,
        added_columns=MappingProxyType({}),
        statements=(),
        check_rewrite=(_RECOVERY_ARM_CHECK_V7, _RECOVERY_ARM_CHECK_V8),
    ),
    8: Migration(
        from_version=8,
        added_columns=MappingProxyType({}),
        statements=(),
        check_rewrite=(_RECOVERY_ARM_CHECK_V8, _RECOVERY_ARM_CHECK_V9),
    ),
    9: Migration(
        from_version=9,
        added_columns=MappingProxyType({"trials": frozenset(V10_TRIAL_COLUMNS)}),
        statements=tuple(f"ALTER TABLE trials ADD COLUMN {name} {decl}" for name, decl in _V10_TRIAL_DECLS),
        check_rewrite=(_RECOVERY_ARM_CHECK_V9, _RECOVERY_ARM_CHECK_V10),
    ),
    10: Migration(
        from_version=10,
        added_columns=MappingProxyType({"trials": frozenset(V11_TRIAL_COLUMNS)}),
        statements=tuple(f"ALTER TABLE trials ADD COLUMN {name} {decl}" for name, decl in _V11_TRIAL_DECLS),
        check_rewrite=(_RECOVERY_ARM_CHECK_V10, _RECOVERY_ARM_CHECK_V11),
    ),
    11: Migration(
        from_version=11,
        added_columns=MappingProxyType({}),
        statements=(),
        check_rewrite=(_RECOVERY_ARM_CHECK_V11, _RECOVERY_ARM_CHECK_V12),
    ),
    12: Migration(
        from_version=12,
        added_columns=MappingProxyType({"trials": frozenset(V13_TRIAL_COLUMNS)}),
        statements=tuple(f"ALTER TABLE trials ADD COLUMN {name} {decl}" for name, decl in _V13_TRIAL_DECLS),
    ),
})
"""Registered schema migrations keyed by the version they upgrade FROM.  Only additive, nullable
columns (plus, v4 -> v5, a WIDENED CHECK) qualify; v1 -> v2 -> v3 changed a UNIQUE key and have none
(regenerate those databases)."""


def _chain_added_columns(chain: Sequence[Migration] | None) -> dict[str, frozenset[str]] | None:
    """Table -> every column the steps of ``chain`` add together (``None`` for no chain)."""
    if chain is None:
        return None
    added: dict[str, set[str]] = {}
    for step in chain:
        for table, columns in step.added_columns.items():
            added.setdefault(table, set()).update(columns)
    return {table: frozenset(columns) for table, columns in added.items()}


def _migration_chain(version: int) -> list[Migration] | None:
    """The steps that take ``version`` to :data:`SCHEMA_VERSION`, or ``None`` when there is no path."""
    chain: list[Migration] = []
    while version < SCHEMA_VERSION:
        step = MIGRATIONS.get(version)
        if step is None:
            return None
        chain.append(step)
        version += 1
    return chain


# --- prepared statement text, generated once from the models -----------------------------------

_RUN_COLUMNS: Final[tuple[str, ...]] = column_names(Run)
_TRIAL_COLUMNS: Final[tuple[str, ...]] = column_names(Trial)
_PACKET_COLUMNS: Final[tuple[str, ...]] = column_names(PacketRecord)
_VERIFICATION_COLUMNS: Final[tuple[str, ...]] = column_names(ProfileVerification)
_TABLE_COLUMNS: Final[Mapping[str, tuple[str, ...]]] = MappingProxyType(
    {
        "runs": _RUN_COLUMNS,
        "trials": _TRIAL_COLUMNS,
        "packets": _PACKET_COLUMNS,
        "profile_verifications": _VERIFICATION_COLUMNS,
    }
)
"""Table -> columns the models expect; :meth:`ResultRepository.check_schema` compares this to ``PRAGMA table_info``."""


def _insert_sql(table: str, columns: Sequence[str]) -> str:
    """``INSERT INTO table (c1, c2, …) VALUES (:c1, :c2, …)`` with named parameters."""
    return (
        f"INSERT INTO {table} ({', '.join(columns)}) "
        f"VALUES ({', '.join(':' + c for c in columns)})"
    )


def _select_sql(table: str, columns: Sequence[str]) -> str:
    return f"SELECT {', '.join(columns)} FROM {table}"


_INSERT_RUN: Final[str] = _insert_sql("runs", _RUN_COLUMNS)
_INSERT_TRIAL: Final[str] = _insert_sql("trials", _TRIAL_COLUMNS)
_INSERT_PACKET: Final[str] = _insert_sql("packets", _PACKET_COLUMNS)
_INSERT_VERIFICATION: Final[str] = _insert_sql("profile_verifications", _VERIFICATION_COLUMNS)
_SELECT_RUNS: Final[str] = _select_sql("runs", _RUN_COLUMNS)
_SELECT_TRIALS: Final[str] = _select_sql("trials", _TRIAL_COLUMNS)
_SELECT_PACKETS: Final[str] = _select_sql("packets", _PACKET_COLUMNS)
_SELECT_VERIFICATIONS: Final[str] = _select_sql("profile_verifications", _VERIFICATION_COLUMNS)

_STATIC_SELECTS: Final[Mapping[str, str]] = MappingProxyType({
    "runs": _SELECT_RUNS, "trials": _SELECT_TRIALS, "packets": _SELECT_PACKETS,
    "profile_verifications": _SELECT_VERIFICATIONS,
})

_TRIAL_KEY_WHERE: Final[str] = (
    "run_id = ? AND profile_id = ? AND kex_group = ? AND cert_profile = ? "
    "AND chain_depth = ? AND recovery_arm = ? AND repetition_index = ?"
)


class ResultRepository:
    """All database access for pqbench (SPEC §4.4: *no raw SQL anywhere else*).

    The connection is opened lazily on first use, configured with
    ``PRAGMA foreign_keys = ON`` and ``PRAGMA journal_mode = DELETE`` and checked with
    :meth:`check_schema` (an older or foreign database is refused on open, not on the
    first INSERT/SELECT). Use it as a context manager or call :meth:`close`. ``path``
    may be ``":memory:"``. The ``sqlite3.Connection`` itself is never exposed.
    Not thread-safe: one repository per thread (the sweep writes from its main thread).

    A repository opened with ``read_only=True`` (see :meth:`open_read_only`) connects through
    the ``file:...?mode=ro`` URI, never issues a write request (not even the ``journal_mode``
    PRAGMA), raises :class:`DatabaseMissingError` while the file does not exist, retries reads
    that hit a lock held by the sweep (``busy_retries`` times, sleeping ``backoff_s * 2**attempt``
    between attempts) before raising :class:`DatabaseBusyError`, and refuses every write method
    with ``StorageError`` before touching the connection.
    """

    def __init__(self, path: Path | str, *, timeout_s: float = 30.0,
                 read_only: bool = False, busy_retries: int = 0, backoff_s: float = 0.1) -> None:
        if busy_retries < 0:
            raise ValueError(f"busy_retries must be >= 0, got {busy_retries!r}")
        if backoff_s < 0:
            raise ValueError(f"backoff_s must be >= 0, got {backoff_s!r}")
        self._path = Path(path)
        self._timeout_s = float(timeout_s)
        self._read_only = bool(read_only)
        self._busy_retries = int(busy_retries)
        self._backoff_s = float(backoff_s)
        self._conn: sqlite3.Connection | None = None
        self._snapshot_depth = 0
        self._absent: dict[str, frozenset[str]] = {}
        """Model columns an older, migratable database lacks (set by :meth:`check_schema`)."""
        self._absent_from_version: int | None = None
        """The schema version that older layout corresponds to (inferred when ``user_version`` is 0)."""
        self._stale_from: int | None = None
        """A STAMPED older version whose pending steps add no column (CHECK-only, e.g. v7 -> v8): the
        layout reads as current, but the file must still be migrated before any write."""

    @classmethod
    def open_read_only(cls, path: Path | str, *, timeout_s: float = 2.0,
                       busy_retries: int = 3, backoff_s: float = 0.1) -> Self:
        """A read-only repository for the live dashboard (``file:...?mode=ro``).

        Nothing is opened here (the connection stays lazy) so a not-yet-existing file is fine
        until the first query, which raises :class:`DatabaseMissingError`; the connection is
        re-attempted on the next query once the file appears. ``timeout_s`` is the sqlite busy
        timeout of each attempt; a read still failing with SQLITE_BUSY is retried ``busy_retries``
        times with exponential back-off (``backoff_s``, 2x per attempt) before
        :class:`DatabaseBusyError`.
        """
        return cls(path, timeout_s=timeout_s, read_only=True, busy_retries=busy_retries, backoff_s=backoff_s)

    # ---- lifecycle -----------------------------------------------------------------------------

    @property
    def path(self) -> Path:
        """Database file path (``Path(":memory:")`` for an in-memory database)."""
        return self._path

    @property
    def is_read_only(self) -> bool:
        """Whether this repository was opened read-only (every write method raises ``StorageError``)."""
        return self._read_only

    @property
    def is_open(self) -> bool:
        """Whether a connection is currently held."""
        return self._conn is not None

    @property
    def in_transaction(self) -> bool:
        """Whether the held connection has an uncommitted transaction (``False`` when closed).

        Never opens a connection, so asking a closed repository creates no database file.
        """
        return self._conn is not None and self._conn.in_transaction

    @property
    def _connection(self) -> sqlite3.Connection:
        """The underlying connection, opened, configured and schema-checked on first access.

        Private on purpose (SPEC §4.4: no SQL outside this module). :meth:`pragmas`,
        :meth:`table_columns`, :meth:`index_columns` and friends are the sanctioned
        introspection surface. If :meth:`check_schema` rejects the file (or, read-only, the
        file is locked through every retry) the connection is closed again and the
        ``StorageError`` propagates, so the next access starts over.
        """
        if self._conn is None:
            self._conn = self._open()
            try:
                self.check_schema()
            except BaseException:
                self.close()
                raise
        return self._conn

    def _open(self) -> sqlite3.Connection:
        """Connect and configure a new connection (writable by default, ``mode=ro`` when read-only).

        Read-only: ``:memory:`` is a ``ValueError`` (there is nothing to read), a missing file is
        :class:`DatabaseMissingError` (checked before connecting so sqlite never creates it),
        and ``PRAGMA journal_mode = DELETE`` is skipped — it is a write request with no business
        on a read-only connection (the sweep's DELETE journal is a sibling file the reader only
        ever reads). ``mode=ro`` is also what lets a root-owned ``0644`` file be read without
        "attempt to write a readonly database".
        """
        try:
            if self._read_only:
                if str(self._path) == _MEMORY_PATH:
                    raise ValueError("an in-memory database cannot be opened read-only (nothing to read)")
                if not self._path.is_file():
                    raise DatabaseMissingError(f"database {self._path} does not exist")
                uri = f"{self._path.resolve().as_uri()}?mode=ro"
                conn = sqlite3.connect(uri, uri=True, timeout=self._timeout_s, isolation_level="DEFERRED")
            else:
                conn = sqlite3.connect(str(self._path), timeout=self._timeout_s, isolation_level="DEFERRED")
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            if not self._read_only:
                conn.execute("PRAGMA journal_mode = DELETE")
        except sqlite3.Error as exc:
            raise StorageError(f"cannot open database {self._path}: {exc}") from exc
        return conn

    @staticmethod
    def schema_sql() -> str:
        """The packaged ``schema.sql`` text."""
        return resources.files("pqbench.storage").joinpath("schema.sql").read_text(encoding="utf-8")

    def init_schema(self) -> None:
        """Create tables and indexes (idempotent: every statement uses ``IF NOT EXISTS``), then stamp the version.

        :meth:`check_schema` runs before (on open) and after the script, so a pre-existing
        database whose tables lack columns the models have raises ``StorageError`` naming the
        table and columns here instead of failing later with an opaque ``no such column``.
        A never-stamped database (``PRAGMA user_version`` 0) is stamped with :data:`SCHEMA_VERSION`.
        ``StorageError`` before anything is opened when the repository is read-only.
        """
        self._require_writable("init_schema")
        conn = self._connection  # opened and schema-checked
        self._require_current("init_schema")
        try:
            conn.executescript(self.schema_sql())
        except sqlite3.Error as exc:
            raise StorageError(f"init_schema failed: {exc}") from exc
        self.check_schema()
        if self.schema_version() == 0:
            with self._transaction("init_schema") as conn:
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION:d}")

    @property
    def needs_migration(self) -> bool:
        """Whether the open database is an older, migratable schema (readable; writes refused)."""
        _ = self._connection
        return bool(self._absent) or self._stale_from is not None

    def migrate(self) -> list[int]:
        """Upgrade an older database IN PLACE to :data:`SCHEMA_VERSION`; returns the versions reached.

        Never called implicitly: ``pqbench migrate-db`` is the one caller, so a frozen dataset is
        only ever changed on purpose.  Every step and the new ``user_version`` stamp run in ONE
        transaction (SQLite DDL is transactional), so a failure leaves the file as it was.  A
        current database returns ``[]``; a database with no migration path raises on open.
        """
        self._require_writable("migrate")
        conn = self._connection
        if not self._absent and self._stale_from is None:
            return []
        version = self.schema_version()
        from_version = self._absent_from_version if self._absent_from_version is not None else version
        chain = _migration_chain(from_version)
        if chain is None:  # pragma: no cover - check_schema only admits a migratable file
            raise StorageError(f"database {self._path}: no migration from schema version {from_version}")
        rebuilds = any(step.check_rewrite is not None for step in chain)
        if rebuilds:
            # a table rebuild DROPs trials while packets still reference it: foreign-key enforcement
            # must be off (it cannot change inside a transaction), and foreign_key_check proves the
            # rebuilt table still satisfies every reference before anything is committed
            conn.execute("PRAGMA foreign_keys = OFF")
        try:
            with self._transaction("migrate") as tx:
                tx.execute("BEGIN IMMEDIATE")
                for step in chain:
                    for statement in step.statements:
                        tx.execute(statement)
                    if step.check_rewrite is not None:
                        self._rebuild_trials(tx, *step.check_rewrite)
                if rebuilds:
                    broken = tx.execute("PRAGMA foreign_key_check").fetchall()
                    if broken:
                        raise StorageError(f"migrate: foreign key check failed after the rebuild ({len(broken)} rows)")
                tx.execute(f"PRAGMA user_version = {SCHEMA_VERSION:d}")
        finally:
            if rebuilds:
                conn.execute("PRAGMA foreign_keys = ON")
        _LOG.info("migrated %s from schema v%d to v%d", self._path, from_version, SCHEMA_VERSION)
        self._absent = {}
        self._absent_from_version = None
        self._stale_from = None
        self.check_schema()
        return [step.from_version + 1 for step in chain]

    def _rebuild_trials(self, tx: sqlite3.Connection, old_check: str, new_check: str) -> None:
        """Rebuild ``trials`` from its LIVE definition with ``old_check`` replaced by ``new_check``.

        Every row is copied with its ``trial_id`` (so ``packets`` keeps pointing at the same ids), the
        old table is dropped, the new one renamed into place, and every index the old table carried
        is recreated from its own stored definition.  Runs inside :meth:`migrate`'s transaction.
        """
        row = tx.execute("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'trials'").fetchone()
        ddl = str(row[0]) if row is not None else ""
        if ddl.count(old_check) != 1:
            raise StorageError(
                f"migrate: database {self._path}: trials does not carry the expected constraint {old_check!r} "
                "exactly once; refusing to rebuild it"
            )
        head = ddl.index("(")
        new_ddl = "CREATE TABLE trials_rebuild " + ddl[head:].replace(old_check, new_check)
        indexes = [
            str(r[0]) for r in tx.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'trials' AND sql IS NOT NULL"
            ).fetchall()
        ]
        columns = ", ".join(str(r[1]) for r in tx.execute("PRAGMA table_info(trials)").fetchall())
        tx.execute(new_ddl)
        tx.execute(f"INSERT INTO trials_rebuild ({columns}) SELECT {columns} FROM trials")
        tx.execute("DROP TABLE trials")
        tx.execute("ALTER TABLE trials_rebuild RENAME TO trials")
        for index in indexes:
            tx.execute(index)

    def _require_current(self, what: str) -> None:
        """``StorageError`` when the database is an older schema that must be migrated before any write."""
        if self._stale_from is not None:
            raise StorageError(
                f"{what}: database {self._path} has schema version {self._stale_from}, this pqbench writes "
                f"{SCHEMA_VERSION}; it can be read but not written -- run `pqbench migrate-db --db {self._path}` first"
            )
        if self._absent:
            missing = sorted(c for cols in self._absent.values() for c in cols)
            raise StorageError(
                f"{what}: database {self._path} has schema version {self.schema_version()} and lacks "
                f"{len(missing)} column(s) of version {SCHEMA_VERSION} ({', '.join(missing[:3])}, ...); "
                f"it can be read but not written -- run `pqbench migrate-db --db {self._path}` first"
            )

    def _select(self, table: str) -> str:
        """``SELECT <model columns present> FROM table``: an un-migrated database's absent columns read as NULL."""
        _ = self._connection
        absent = self._absent.get(table)
        if not absent:
            return _STATIC_SELECTS[table]
        return _select_sql(table, [c for c in _TABLE_COLUMNS[table] if c not in absent])

    def close(self) -> None:
        """Close the connection (safe to call twice)."""
        self._snapshot_depth = 0
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---- internals -----------------------------------------------------------------------------

    def _require_writable(self, what: str) -> None:
        """``StorageError`` when the repository is read-only; called before any connection is touched."""
        if self._read_only:
            raise StorageError(f"{what}: repository {self._path} is opened read-only")

    @contextlib.contextmanager
    def _transaction(self, what: str) -> Iterator[sqlite3.Connection]:
        """Run a write; commit on success, roll back and raise ``StorageError`` on any failure.

        A read-only repository raises before the connection is opened, so no journal file is
        ever created next to a database it only watches.
        """
        self._require_writable(what)
        conn = self._connection
        if what != "migrate":
            self._require_current(what)
        try:
            yield conn
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise StorageError(f"{what}: constraint violated: {exc}") from exc
        except sqlite3.Error as exc:
            conn.rollback()
            raise StorageError(f"{what}: {exc}") from exc
        except BaseException:
            conn.rollback()
            raise
        else:
            conn.commit()

    @contextlib.contextmanager
    def read_snapshot(self) -> Iterator[None]:
        """Group several reads into ONE deferred read transaction so they see one committed state.

        ``sqlite3`` starts no transaction for a bare SELECT, so a group of reads normally
        interleaves with the sweep's per-trial commits and the caller assembles a mixture of
        points in time (``DASHBOARD-DESIGN.md`` §2.1).  Inside this block every read sees the
        state committed when the first of them ran.

        ``BEGIN DEFERRED`` takes no lock until that first read, so opening the snapshot itself
        cannot fail with SQLITE_BUSY; the busy retries of :meth:`_execute_read` still apply to
        the reads inside it.  The block is re-entrant (only the outermost ``with`` begins and
        ends the transaction) and **rollback-only** — it never commits, so a read-only
        repository stays read-only and leaves no journal behind.  ``StorageError`` when a write
        transaction is already open on the connection.
        """
        if self._snapshot_depth == 0 and self.in_transaction:
            raise StorageError("read_snapshot: a transaction is already open on this repository")
        if self._snapshot_depth > 0:
            self._snapshot_depth += 1
            try:
                yield
            finally:
                self._snapshot_depth -= 1
            return
        conn = self._connection  # opened and schema-checked *before* the transaction starts
        try:
            conn.execute("BEGIN DEFERRED")
        except sqlite3.Error as exc:
            raise StorageError(f"read_snapshot: {exc}") from exc
        self._snapshot_depth = 1
        try:
            yield
        finally:
            self._snapshot_depth = 0
            if self._conn is not None and self._conn.in_transaction:
                self._conn.rollback()  # a read transaction wrote nothing; never commit

    def _execute_read(self, sql: str, params: Sequence[Any] | dict[str, Any], *, fetch_all: bool) -> Any:
        """Run one SELECT/PRAGMA, retrying lock conflicts ``busy_retries`` times with exponential back-off.

        Every attempt first waits the connection's own ``timeout``; when sqlite still reports
        SQLITE_BUSY (``"database is locked"``) the call sleeps ``backoff_s * 2**attempt`` and
        tries again, then raises :class:`DatabaseBusyError`. With ``busy_retries == 0`` (the
        default of a writable repository) there is exactly one attempt and a lock conflict
        raises :class:`DatabaseBusyError` at once — still a ``StorageError``, as before. Any
        other ``sqlite3`` error is a plain ``StorageError``. Errors raised while *opening* the
        connection (missing file, refused schema, busy during ``check_schema``) propagate as
        they are: they carry their own type and have already been retried where applicable.
        """
        attempts = self._busy_retries + 1
        for attempt in range(attempts):
            try:
                cursor = self._connection.execute(sql, params)
                return cursor.fetchall() if fetch_all else cursor.fetchone()
            except sqlite3.OperationalError as exc:
                if not _is_busy(exc):
                    raise StorageError(f"query failed: {exc}") from exc
                if attempt + 1 >= attempts:
                    raise DatabaseBusyError(
                        f"database {self._path} is busy after {attempts} attempt(s): {exc}"
                    ) from exc
                delay = self._backoff_s * 2 ** attempt
                _LOG.debug("database %s is busy (%s); retry %d/%d in %.3f s",
                           self._path, exc, attempt + 1, self._busy_retries, delay)
                time.sleep(delay)
            except sqlite3.Error as exc:
                raise StorageError(f"query failed: {exc}") from exc
        raise AssertionError("unreachable: the retry loop always returns or raises")  # pragma: no cover

    def _query(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> list[sqlite3.Row]:
        rows: list[sqlite3.Row] = self._execute_read(sql, params, fetch_all=True)
        return rows

    def _query_one(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> sqlite3.Row | None:
        row: sqlite3.Row | None = self._execute_read(sql, params, fetch_all=False)
        return row

    # ---- introspection (used by check-env and the tests; keeps PRAGMA text in this module) -----

    def pragmas(self) -> dict[str, Any]:
        """Current ``journal_mode`` and ``foreign_keys`` settings of this connection."""
        journal = self._query_one("PRAGMA journal_mode")
        fkeys = self._query_one("PRAGMA foreign_keys")
        return {
            "journal_mode": None if journal is None else str(journal[0]).lower(),
            "foreign_keys": None if fkeys is None else bool(fkeys[0]),
        }

    def schema_version(self) -> int:
        """``PRAGMA user_version``: 0 until :meth:`init_schema` stamps :data:`SCHEMA_VERSION`."""
        row = self._query_one("PRAGMA user_version")
        return 0 if row is None else int(row[0])

    def check_schema(self) -> None:
        """Refuse a database this code cannot use safely; the ``StorageError`` names what is wrong.

        Two guards, run on first open and again at the end of :meth:`init_schema`:

        * ``PRAGMA user_version`` must be 0 (never stamped) or :data:`SCHEMA_VERSION`: above it a
          newer pqbench wrote the file, any other non-zero value an older one, refused unless a
          chain of :data:`MIGRATIONS` leads from it to :data:`SCHEMA_VERSION`;
        * every table that exists must have every column its model has. Tables that do not
          exist are skipped (:meth:`init_schema` creates them; a read on one still fails as
          ``no such table``). Missing columns mean an older or foreign schema whose generated
          INSERT/SELECT would otherwise fail later with an opaque ``no such column``.

        Extra columns are tolerated (``from_row`` ignores columns the model does not know).  So are
        the columns a migratable older version legitimately lacks (exactly those its migrations add):
        they are recorded, read as NULL, and every write is refused until :meth:`migrate`.
        """
        version = self.schema_version()
        if version > SCHEMA_VERSION:
            raise StorageError(
                f"database {self._path} has schema version {version}, newer than this pqbench supports "
                f"({SCHEMA_VERSION}); upgrade pqbench or use a different database file"
            )
        chain = _migration_chain(version) if version else None
        if version != 0 and version != SCHEMA_VERSION and chain is None:
            raise StorageError(
                f"database {self._path} has schema version {version}, this pqbench expects {SCHEMA_VERSION}; "
                "there is no automatic migration, use a fresh database file"
            )
        existing = set(self.table_names())
        missing_by_table: dict[str, frozenset[str]] = {}
        for table, expected in _TABLE_COLUMNS.items():
            if table not in existing:
                continue
            present = set(self.table_columns(table))
            missing = frozenset(column for column in expected if column not in present)
            if missing:
                missing_by_table[table] = missing
        # never stamped: it may still be laid out like ANY migratable older version -- the one whose
        # chain adds exactly the missing columns
        starts = [version] if version else sorted(MIGRATIONS)
        from_version: int | None = None
        for start in starts:
            if start == SCHEMA_VERSION:
                break
            if missing_by_table == _chain_added_columns(_migration_chain(start)):
                from_version = start
                break
        if missing_by_table and from_version is not None:
            self._absent = missing_by_table  # an older, migratable layout: readable, not writable
            self._absent_from_version = from_version
            self._stale_from = None
            return
        self._absent = {}
        self._absent_from_version = None
        self._stale_from = version if (version and version < SCHEMA_VERSION and not missing_by_table) else None
        problems = [
            f"table {table!r} is missing columns {', '.join(c for c in _TABLE_COLUMNS[table] if c in missing)}"
            for table, missing in missing_by_table.items()
        ]
        if problems:
            raise StorageError(
                f"database {self._path} has an incompatible schema ({'; '.join(problems)}); "
                "it was created by an older or foreign pqbench schema, use a fresh database file"
            )

    def table_names(self) -> list[str]:
        """User tables present in the database, sorted."""
        rows = self._query("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        return [str(r["name"]) for r in rows]

    def index_names(self, table: str | None = None) -> list[str]:
        """Named indexes (optionally restricted to one table), sorted."""
        if table is None:
            rows = self._query("SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        else:
            rows = self._query(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND name NOT LIKE 'sqlite_%' ORDER BY name",
                (table,),
            )
        return [str(r["name"]) for r in rows]

    def index_columns(self, index: str) -> list[str]:
        """Columns of an index in index order (``PRAGMA index_info``)."""
        self._check_identifier(index)
        rows = self._query(f"PRAGMA index_info({index})")
        return [str(r["name"]) for r in sorted(rows, key=lambda r: int(r["seqno"]))]

    def table_columns(self, table: str) -> list[str]:
        """Column names of a table in declaration order (``PRAGMA table_info``)."""
        self._check_identifier(table)
        rows = self._query(f"PRAGMA table_info({table})")
        return [str(r["name"]) for r in sorted(rows, key=lambda r: int(r["cid"]))]

    def table_column_types(self, table: str) -> dict[str, str]:
        """Column name -> declared type (upper-cased) for a table."""
        self._check_identifier(table)
        rows = self._query(f"PRAGMA table_info({table})")
        return {str(r["name"]): str(r["type"]).upper() for r in rows}

    @staticmethod
    def _check_identifier(name: str) -> None:
        if not name or not name.replace("_", "").isalnum() or not (name[0].isalpha() or name[0] == "_"):
            raise ValueError(f"not a valid SQL identifier: {name!r}")

    # ---- runs ----------------------------------------------------------------------------------

    def create_run(self, run: Run) -> int:
        """Insert a run and return its ``run_id`` (``run.run_id`` ``None`` -> AUTOINCREMENT)."""
        with self._transaction("create_run") as conn:
            cursor = conn.execute(_INSERT_RUN, run.to_row())
            run_id = cursor.lastrowid
        if run_id is None:  # pragma: no cover - sqlite always reports lastrowid for INSERT
            raise StorageError("create_run: no run_id assigned")
        return int(run_id)

    def finish_run(self, run_id: int, *, status: str, finished_at: str | None = None,
                   notes_append: str | None = None) -> None:
        """Set ``status`` (``finished``/``aborted``) and ``finished_at`` (now, UTC, if omitted).

        ``notes_append`` is appended to ``notes`` on its own line. ``StorageError`` if the run is missing.
        """
        if status not in _FINAL_STATUSES:
            raise StorageError(
                f"finish_run: invalid status {status!r}; expected one of {sorted(_FINAL_STATUSES)} "
                "(only reopen_run returns a run to 'running')"
            )
        stamp = iso_utc_now() if finished_at is None else finished_at
        with self._transaction("finish_run") as conn:
            if notes_append is None:
                cursor = conn.execute(
                    "UPDATE runs SET status = ?, finished_at = ? WHERE run_id = ?", (status, stamp, run_id)
                )
            else:
                cursor = conn.execute(
                    "UPDATE runs SET status = ?, finished_at = ?, "
                    "notes = CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END WHERE run_id = ?",
                    (status, stamp, notes_append, notes_append, run_id),
                )
            if cursor.rowcount == 0:
                raise StorageError(f"finish_run: run {run_id} does not exist")

    def reopen_run(self, run_id: int) -> None:
        """Resume support: ``status -> 'running'``, ``finished_at -> NULL``. ``StorageError`` if missing."""
        with self._transaction("reopen_run") as conn:
            cursor = conn.execute(
                "UPDATE runs SET status = 'running', finished_at = NULL WHERE run_id = ?", (run_id,)
            )
            if cursor.rowcount == 0:
                raise StorageError(f"reopen_run: run {run_id} does not exist")

    def get_run(self, run_id: int) -> Run:
        """Fetch one run; ``StorageError`` if it does not exist."""
        row = self._query_one(f"{_SELECT_RUNS} WHERE run_id = ?", (run_id,))
        if row is None:
            raise StorageError(f"run {run_id} does not exist")
        return Run.from_row(row)

    def has_run(self, run_id: int) -> bool:
        """Whether a run with this id exists."""
        return self._query_one("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)) is not None

    def list_runs(self) -> list[Run]:
        """All runs, newest (highest ``run_id``) first."""
        return [Run.from_row(r) for r in self._query(f"{_SELECT_RUNS} ORDER BY run_id DESC")]

    def latest_run_id(self) -> int | None:
        """``MAX(run_id)`` over ``runs``; ``None`` when there are no runs or no ``runs`` table yet.

        The sweep may have created the file before ``init_schema`` ran, so the table's presence
        is checked through :meth:`table_names` rather than by catching ``no such table``.
        """
        if "runs" not in self.table_names():
            return None
        row = self._query_one("SELECT MAX(run_id) AS run_id FROM runs")
        if row is None or row["run_id"] is None:
            return None
        return int(row["run_id"])

    def update_run_notes(self, run_id: int, notes: str) -> None:
        """Replace ``notes`` wholesale. ``StorageError`` if the run is missing."""
        with self._transaction("update_run_notes") as conn:
            cursor = conn.execute("UPDATE runs SET notes = ? WHERE run_id = ?", (notes, run_id))
            if cursor.rowcount == 0:
                raise StorageError(f"update_run_notes: run {run_id} does not exist")

    # ---- trials --------------------------------------------------------------------------------

    def insert_trial(self, trial: Trial) -> int:
        """INSERT one trial and commit immediately; returns ``trial_id``.

        A duplicate ``(run_id, profile_id, kex_group, cert_profile, chain_depth,
        repetition_index)`` or an unknown ``run_id`` raises ``StorageError`` and leaves
        the connection usable.
        """
        try:
            with self._transaction("insert_trial") as conn:
                cursor = conn.execute(_INSERT_TRIAL, trial.to_row())
                trial_id = cursor.lastrowid
        except StorageError as exc:
            raise StorageError(f"{exc} (run_id={trial.run_id}, key={trial.trial_key})") from exc.__cause__
        if trial_id is None:  # pragma: no cover
            raise StorageError("insert_trial: no trial_id assigned")
        return int(trial_id)

    def fetch_trial(self, trial_id: int) -> Trial:
        """Fetch one trial by id; ``StorageError`` if missing."""
        row = self._query_one(f"{self._select('trials')} WHERE trial_id = ?", (trial_id,))
        if row is None:
            raise StorageError(f"trial {trial_id} does not exist")
        return Trial.from_row(row)

    def has_trial(self, run_id: int, key: TrialKey) -> bool:
        """Whether a trial with this key is stored for the run (success or failure alike)."""
        profile_id, kex_group, cert_profile, chain_depth, recovery_arm, repetition_index = key
        row = self._query_one(
            f"SELECT 1 FROM trials WHERE {_TRIAL_KEY_WHERE} LIMIT 1",
            (run_id, profile_id, str(kex_group), str(cert_profile), chain_depth,
             str(recovery_arm), repetition_index),
        )
        return row is not None

    def completed_trial_keys(self, run_id: int) -> set[TrialKey]:
        """Keys of every stored trial of the run. Failures count as completed (they are data)."""
        rows = self._query(
            "SELECT profile_id, kex_group, cert_profile, chain_depth, recovery_arm, repetition_index "
            "FROM trials WHERE run_id = ?",
            (run_id,),
        )
        return {
            (str(r["profile_id"]), str(r["kex_group"]), str(r["cert_profile"]),
             int(r["chain_depth"]), str(r["recovery_arm"]), int(r["repetition_index"]))
            for r in rows
        }

    def fetch_trials(self, run_id: int, *, include_warmup: bool = False, only_success: bool = False,
                     kex_group: str | None = None, cert_profile: str | None = None) -> list[Trial]:
        """Trials of a run in insertion order; warm-ups excluded unless ``include_warmup``."""
        clauses = ["run_id = :run_id"]
        params: dict[str, Any] = {"run_id": run_id}
        if not include_warmup:
            clauses.append("is_warmup = 0")
        if only_success:
            clauses.append("success = 1")
        if kex_group is not None:
            clauses.append("kex_group = :kex_group")
            params["kex_group"] = str(kex_group)
        if cert_profile is not None:
            clauses.append("cert_profile = :cert_profile")
            params["cert_profile"] = str(cert_profile)
        sql = f"{self._select('trials')} WHERE {' AND '.join(clauses)} ORDER BY trial_id"
        return [Trial.from_row(r) for r in self._query(sql, params)]

    def count_trials(self, run_id: int) -> int:
        """Number of stored trials (all of them: warm-ups and failures included)."""
        row = self._query_one("SELECT COUNT(*) AS n FROM trials WHERE run_id = ?", (run_id,))
        return 0 if row is None else int(row["n"])

    def trial_failure_summary(self, run_id: int) -> dict[str, int]:
        """``error_kind -> count`` over failed trials (``'unknown'`` when ``error_kind`` is NULL)."""
        rows = self._query(
            "SELECT COALESCE(error_kind, 'unknown') AS kind, COUNT(*) AS n "
            "FROM trials WHERE run_id = ? AND success = 0 GROUP BY kind ORDER BY kind",
            (run_id,),
        )
        return {str(r["kind"]): int(r["n"]) for r in rows}

    # ---- live-monitor reads (pqbench watch; DASHBOARD-DESIGN.md §2.3) --------------------------

    def run_counts(self, run_id: int) -> RunCounts:
        """Trial counts of a run and its per-profile breakdown, in two aggregate queries.

        ``total`` is every stored row, ``warmup`` those with ``is_warmup = 1`` (whatever their
        outcome), ``measured`` ``is_warmup = 0 AND success = 1``, ``failed`` ``is_warmup = 0 AND
        success = 0`` (so ``total == warmup + measured + failed``), ``capture_attempted`` the rows
        with a non-NULL ``capture_ok`` and ``capture_ok`` those where it is 1; ``first_ts`` /
        ``last_ts`` are ``MIN`` / ``MAX`` of ``started_at``. ``per_profile`` groups by
        ``profile_id`` (network fields via ``MIN``, identical within a profile; ``netem_drops_*``
        summed, ``None`` when every row is NULL) ordered by first ``started_at`` then
        ``profile_id`` — block execution order. Both queries use ``idx_trials_condition``.
        A run without trials returns zero counts, ``None`` stamps and an empty tuple;
        ``StorageError`` if the run does not exist.
        """
        if not self.has_run(run_id):
            raise StorageError(f"run_counts: run {run_id} does not exist")
        totals = self._query_one(
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(is_warmup), 0) AS warmup, "
            "COALESCE(SUM(is_warmup = 0 AND success = 1), 0) AS measured, "
            "COALESCE(SUM(is_warmup = 0 AND success = 0), 0) AS failed, "
            "COUNT(capture_ok) AS capture_attempted, "
            "COALESCE(SUM(capture_ok = 1), 0) AS capture_ok, "
            "MIN(started_at) AS first_ts, MAX(started_at) AS last_ts "
            "FROM trials WHERE run_id = ?",
            (run_id,),
        )
        per_profile = self._query(
            "SELECT profile_id, MIN(latency_ms) AS latency_ms, MIN(loss_pct) AS loss_pct, "
            "MIN(jitter_ms) AS jitter_ms, COUNT(*) AS total, "
            "COALESCE(SUM(is_warmup), 0) AS warmup, "
            "COALESCE(SUM(is_warmup = 0 AND success = 1), 0) AS measured, "
            "COALESCE(SUM(is_warmup = 0 AND success = 0), 0) AS failed, "
            "COUNT(capture_ok) AS capture_attempted, "
            "COALESCE(SUM(capture_ok = 1), 0) AS capture_ok, "
            "MIN(started_at) AS first_ts, MAX(started_at) AS last_ts, "
            "SUM(netem_drops_c2s) AS netem_drops_c2s, SUM(netem_drops_s2c) AS netem_drops_s2c "
            "FROM trials WHERE run_id = ? GROUP BY profile_id ORDER BY MIN(started_at), profile_id",
            (run_id,),
        )
        profiles = tuple(
            ProfileCount(
                profile_id=str(r["profile_id"]),
                latency_ms=float(r["latency_ms"]),
                loss_pct=float(r["loss_pct"]),
                jitter_ms=float(r["jitter_ms"]),
                total=int(r["total"]),
                warmup=int(r["warmup"]),
                measured=int(r["measured"]),
                failed=int(r["failed"]),
                capture_attempted=int(r["capture_attempted"]),
                capture_ok=int(r["capture_ok"]),
                first_ts=None if r["first_ts"] is None else str(r["first_ts"]),
                last_ts=None if r["last_ts"] is None else str(r["last_ts"]),
                netem_drops_c2s=None if r["netem_drops_c2s"] is None else int(r["netem_drops_c2s"]),
                netem_drops_s2c=None if r["netem_drops_s2c"] is None else int(r["netem_drops_s2c"]),
            )
            for r in per_profile
        )
        if totals is None:  # pragma: no cover - an aggregate without GROUP BY always yields one row
            raise StorageError(f"run_counts: no aggregate row for run {run_id}")
        return RunCounts(
            total=int(totals["total"]),
            warmup=int(totals["warmup"]),
            measured=int(totals["measured"]),
            failed=int(totals["failed"]),
            capture_attempted=int(totals["capture_attempted"]),
            capture_ok=int(totals["capture_ok"]),
            first_ts=None if totals["first_ts"] is None else str(totals["first_ts"]),
            last_ts=None if totals["last_ts"] is None else str(totals["last_ts"]),
            per_profile=profiles,
        )

    def trials_started_since(self, run_id: int, since_iso: str) -> int:
        """``COUNT(*)`` of the run's trials with ``started_at >= since_iso``.

        Every ``started_at`` is an ISO-8601 UTC string of the fixed form
        ``YYYY-MM-DDTHH:MM:SSZ`` (:func:`iso_utc_now`), so text comparison orders correctly.
        """
        row = self._query_one(
            "SELECT COUNT(*) AS n FROM trials WHERE run_id = ? AND started_at >= ?", (run_id, since_iso)
        )
        return 0 if row is None else int(row["n"])

    def recent_trials(self, run_id: int, *, after_trial_id: int | None = None,
                      limit: int = 40) -> tuple[Trial, ...]:
        """Trials of a run ordered by **ascending** ``trial_id``, at most ``limit`` rows.

        ``after_trial_id=None`` returns the ``limit`` newest rows (fetched ``DESC`` and reversed,
        so the result is still ascending); an integer returns the rows with
        ``trial_id > after_trial_id`` in ascending order — the feed's incremental poll.
        ``limit < 1`` is a ``ValueError``. Full :class:`Trial` objects (all columns).
        """
        if limit < 1:
            raise ValueError(f"recent_trials: limit must be >= 1, got {limit!r}")
        if after_trial_id is None:
            rows = self._query(
                f"{self._select('trials')} WHERE run_id = ? ORDER BY trial_id DESC LIMIT ?", (run_id, limit)
            )
            rows.reverse()
        else:
            rows = self._query(
                f"{self._select('trials')} WHERE run_id = ? AND trial_id > ? ORDER BY trial_id LIMIT ?",
                (run_id, after_trial_id, limit),
            )
        return tuple(Trial.from_row(r) for r in rows)

    # ---- packets -------------------------------------------------------------------------------

    def insert_packets(self, trial_id: int, packets: Sequence[PacketRecord]) -> int:
        """Store a trial's packets in ONE transaction (``executemany`` + commit); returns the count.

        Every record is re-parented onto ``trial_id`` (records are usually built before
        the trial row exists). A single bad record rolls the whole batch back.
        """
        rows = [{**p.to_row(), "trial_id": trial_id} for p in packets]
        if not rows:
            return 0
        with self._transaction("insert_packets") as conn:
            conn.executemany(_INSERT_PACKET, rows)
        return len(rows)

    def fetch_packets(self, trial_id: int) -> list[PacketRecord]:
        """Packets of a trial ordered by ``sequence``."""
        rows = self._query(f"{_SELECT_PACKETS} WHERE trial_id = ? ORDER BY sequence, packet_id", (trial_id,))
        return [PacketRecord.from_row(r) for r in rows]

    def count_packets(self, trial_id: int) -> int:
        """Number of stored packets for a trial."""
        row = self._query_one("SELECT COUNT(*) AS n FROM packets WHERE trial_id = ?", (trial_id,))
        return 0 if row is None else int(row["n"])

    # ---- profile verifications -----------------------------------------------------------------

    def merge_verification_json(self, verification_id: int, key: str, value: Mapping[str, Any]) -> None:
        """Add ``key: value`` to the ``netem_json`` of one verification row (the bottleneck block's competing-flow
        result is only known when the block ends, after the row was written).  Nothing else in the row changes."""
        with self._transaction("merge_verification_json") as conn:
            row = conn.execute("SELECT netem_json FROM profile_verifications WHERE verification_id = ?",
                               (verification_id,)).fetchone()
            if row is None:
                raise StorageError(f"merge_verification_json: verification {verification_id} does not exist")
            doc = json.loads(row[0])
            doc[key] = dict(value)
            conn.execute("UPDATE profile_verifications SET netem_json = ? WHERE verification_id = ?",
                         (json.dumps(doc, sort_keys=True, default=str), verification_id))

    def insert_profile_verification(self, v: ProfileVerification) -> int:
        """Insert one RTT/loss verification row and commit; returns ``verification_id``."""
        with self._transaction("insert_profile_verification") as conn:
            cursor = conn.execute(_INSERT_VERIFICATION, v.to_row())
            verification_id = cursor.lastrowid
        if verification_id is None:  # pragma: no cover
            raise StorageError("insert_profile_verification: no id assigned")
        return int(verification_id)

    def fetch_profile_verifications(self, run_id: int) -> list[ProfileVerification]:
        """Verifications of a run in insertion order."""
        rows = self._query(f"{_SELECT_VERIFICATIONS} WHERE run_id = ? ORDER BY verification_id", (run_id,))
        return [ProfileVerification.from_row(r) for r in rows]

    # ---- aggregation inputs for pqbench.analysis -----------------------------------------------

    @staticmethod
    def validate_metrics(metrics: Sequence[str]) -> tuple[str, ...]:
        """Check ``metrics`` against :data:`METRIC_COLUMNS`; returns them de-duplicated, order kept.

        ``ValueError`` for a bare string, a non-string entry, or any name outside the allow-list.
        """
        if isinstance(metrics, str):
            raise ValueError("metrics must be a sequence of column names, not a bare string")
        seen: list[str] = []
        for metric in metrics:
            if not isinstance(metric, str):
                raise ValueError(f"metric names must be strings, got {metric!r}")
            if metric not in METRIC_COLUMNS:
                raise ValueError(f"unknown or non-numeric trials column {metric!r}; allowed: {sorted(METRIC_COLUMNS)}")
            if metric not in seen:
                seen.append(metric)
        return tuple(seen)

    def _metric_select(self, selected: Sequence[str]) -> str:
        """The ``, col ...`` tail of a metric SELECT.  On a database not yet migrated to v4 the
        first-flight columns do not exist: they read as ``NULL`` (as every v4 column does on a v3
        trial), so an old dataset stays analysable instead of failing with "no such column"."""
        _ = self._connection
        missing = self._absent.get("trials", frozenset())
        return "".join(f", NULL AS {m}" if m in missing else f", {m}" for m in selected)

    def _ordinary_trials(self) -> str:
        """`` AND <not a forced-drop trial>`` -- or nothing on a database without ``drop_target``.

        Forced-drop cells (DESIGN §13.40) are 0 %-loss profiles whose condition key (latency, loss,
        ...) is the same as the ordinary 0 % cell's; pooled, one deliberate drop per trial would
        land in the clean-link distribution.  Every condition-keyed reader excludes them; the
        mechanism analysis reads them through :meth:`fetch_trials`.
        """
        _ = self._connection
        if "drop_target" in self._absent.get("trials", frozenset()):
            return ""
        return f" AND (drop_target IS NULL OR drop_target = '{FORCED_DROP_NONE}')"

    def fetch_metric_rows(self, run_id: int, metrics: Sequence[str]) -> list[MetricRow]:
        """Per-trial rows for the analysis layer, **excluding warm-ups and failures**.

        Each row is ``(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth,
        {metric: value | None})``. ``metrics`` must be a subset of :data:`METRIC_COLUMNS`
        (``ValueError`` otherwise) — this is the single place a column list becomes SQL.
        """
        selected = self.validate_metrics(metrics)
        extra = self._metric_select(selected)
        sql = (
            "SELECT latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth" + extra +
            " FROM trials WHERE run_id = ? AND is_warmup = 0 AND success = 1" + self._ordinary_trials() +
            " ORDER BY trial_id"
        )
        rows = self._query(sql, (run_id,))
        return [
            MetricRow(
                latency_ms=float(r["latency_ms"]),
                loss_pct=float(r["loss_pct"]),
                jitter_ms=float(r["jitter_ms"]),
                kex_group=str(r["kex_group"]),
                cert_profile=str(r["cert_profile"]),
                chain_depth=int(r["chain_depth"]),
                values={m: r[m] for m in selected},
            )
            for r in rows
        ]

    def fetch_arm_rows(self, run_id: int, metrics: Sequence[str]) -> list[ArmMetricRow]:
        """Per-trial rows keyed by RECOVERY ARM, excluding warm-ups and failures.

        The arm split of :meth:`fetch_metric_rows`: each row is
        ``(recovery_arm, latency_ms, loss_pct, cert_profile, {metric: value | None})``.
        ``metrics`` must be a subset of :data:`METRIC_COLUMNS` (``ValueError`` otherwise).
        """
        selected = self.validate_metrics(metrics)
        extra = self._metric_select(selected)
        sql = (
            "SELECT recovery_arm, latency_ms, loss_pct, cert_profile" + extra +
            " FROM trials WHERE run_id = ? AND is_warmup = 0 AND success = 1" + self._ordinary_trials() +
            " ORDER BY trial_id"
        )
        rows = self._query(sql, (run_id,))
        return [
            ArmMetricRow(
                recovery_arm=str(r["recovery_arm"]),
                latency_ms=float(r["latency_ms"]),
                loss_pct=float(r["loss_pct"]),
                cert_profile=str(r["cert_profile"]),
                values={m: r[m] for m in selected},
            )
            for r in rows
        ]

    def fetch_boundary_rows(
        self, run_id: int, metrics: Sequence[str], *, recovery_arm: str | None = "base"
    ) -> list[BoundaryMetricRow]:
        """Per-trial rows keyed by MTU and kex config, excluding warm-ups and failures.

        The packet-boundary split of :meth:`fetch_metric_rows`: each row is
        ``(mtu, kex_group, latency_ms, loss_pct, {metric: value | None})``.  ``metrics`` must be a
        subset of :data:`METRIC_COLUMNS` (``ValueError`` otherwise).

        Only ``recovery_arm`` rows are returned (default ``base``; ``None`` = every arm): the row
        carries no arm key, and the arms are NOT interchangeable for packet-boundary quantities --
        a tail-guard arm adds one c2s data frame per trial, which would shift
        ``data_packet_count_c2s`` if its rows were pooled with the control (DESIGN §13.42).
        """
        selected = self.validate_metrics(metrics)
        extra = self._metric_select(selected)
        arm_filter = "" if recovery_arm is None else " AND recovery_arm = ?"
        params: tuple[Any, ...] = (run_id,) if recovery_arm is None else (run_id, recovery_arm)
        sql = (
            "SELECT mtu, kex_group, latency_ms, loss_pct" + extra +
            " FROM trials WHERE run_id = ? AND is_warmup = 0 AND success = 1" + arm_filter +
            self._ordinary_trials() + " ORDER BY trial_id"
        )
        rows = self._query(sql, params)
        return [
            BoundaryMetricRow(
                mtu=int(r["mtu"]),
                kex_group=str(r["kex_group"]),
                latency_ms=float(r["latency_ms"]),
                loss_pct=float(r["loss_pct"]),
                values={m: r[m] for m in selected},
            )
            for r in rows
        ]

    def fetch_first_flight_rows(self, run_id: int, *, include_forced_drops: bool = False) -> list[FirstFlightRow]:
        """Per-trial first-flight loss attribution, **excluding warm-ups and failures**, in trial order.

        Forced-drop trials (DESIGN §13.40) are excluded like in every condition-keyed reader, unless
        ``include_forced_drops`` (the mechanism analysis of those cells); each row carries its
        ``drop_target`` either way.

        Every schema-v4 attribution column is returned (``*_lost_segments`` as its JSON text,
        ``*_head_lost`` / ``*_tail_lost`` / ``syn_phase_loss`` as ``bool``).  A database that has not
        been migrated to v4 has no attribution at all and returns ``[]`` rather than a row of NULLs (a v4
        file not yet migrated to v5 has it, and returns its rows);
        a migrated one returns a row per trial, whose attribution is all ``None`` for trials recorded
        before the migration (or without a capture).  Callers telling "no data" from "not migrated"
        should check :attr:`needs_migration`.
        """
        columns = [name for name, _ in _V4_TRIAL_COLUMNS]
        if self.needs_migration and not self._absent.get("trials", frozenset()).isdisjoint(columns):
            return []  # older than v4: no attribution at all (a v4 file lacking only v5 columns has it)
        sql = (
            "SELECT trial_id, profile_id, latency_ms, loss_pct, mtu, kex_group, cert_profile, recovery_arm, "
            "tcp_connect_ns, handshake_ns" + self._metric_select(("drop_target",)) + ", " + ", ".join(columns) +
            " FROM trials WHERE run_id = ? AND is_warmup = 0 AND success = 1" +
            ("" if include_forced_drops else self._ordinary_trials()) + " ORDER BY trial_id"
        )
        bools = Trial._BOOL_FIELDS  # noqa: SLF001 - the model owns which columns are 0/1 flags
        out: list[FirstFlightRow] = []
        for r in self._query(sql, (run_id,)):
            attribution = {c: (None if r[c] is None else bool(r[c])) if c in bools else r[c] for c in columns}
            out.append(FirstFlightRow(
                trial_id=int(r["trial_id"]), profile_id=str(r["profile_id"]),
                latency_ms=float(r["latency_ms"]), loss_pct=float(r["loss_pct"]), mtu=int(r["mtu"]),
                kex_group=str(r["kex_group"]), cert_profile=str(r["cert_profile"]),
                recovery_arm=str(r["recovery_arm"]),
                tcp_connect_ns=r["tcp_connect_ns"], handshake_ns=r["handshake_ns"],
                attribution=attribution,
                drop_target=str(r["drop_target"] or FORCED_DROP_NONE),
            ))
        return out

    def mtus(self, run_id: int) -> list[int]:
        """Distinct ``trials.mtu`` values of a run, ascending (the MTU axis actually executed)."""
        rows = self._query("SELECT DISTINCT mtu FROM trials WHERE run_id = ? ORDER BY mtu", (run_id,))
        return [int(r["mtu"]) for r in rows]

    def recovery_arms(self, run_id: int) -> list[str]:
        """Distinct ``trials.recovery_arm`` values of a run, control first, then sorted."""
        rows = self._query(
            "SELECT DISTINCT recovery_arm FROM trials WHERE run_id = ? ORDER BY recovery_arm",
            (run_id,),
        )
        arms = [str(r["recovery_arm"]) for r in rows]
        return sorted(arms, key=lambda a: (a != "base", a))

    def conditions(self, run_id: int) -> list[Condition]:
        """Distinct ``(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth)`` of a run, sorted.

        Every stored trial contributes (warm-ups and failures included) so the list equals
        the executed grid; :meth:`fetch_metric_rows` is what excludes them.  Forced-drop trials
        (DESIGN §13.40) do not: their key equals the clean 0 % cell's, and no condition-keyed reader
        returns them.
        """
        rows = self._query(
            "SELECT DISTINCT latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth "
            "FROM trials WHERE run_id = ?" + self._ordinary_trials() + " ORDER BY latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth",
            (run_id,),
        )
        return [
            (float(r["latency_ms"]), float(r["loss_pct"]), float(r["jitter_ms"]),
             str(r["kex_group"]), str(r["cert_profile"]), int(r["chain_depth"]))
            for r in rows
        ]


__all__ = [
    "METRIC_COLUMNS",
    "RUN_STATUSES",
    "SCHEMA_VERSION",
    "FORCED_DROP_NONE",
    "V5_TRIAL_COLUMNS",
    "V6_TRIAL_COLUMNS",
    "V7_TRIAL_COLUMNS",
    "ArmMetricRow",
    "BoundaryMetricRow",
    "Condition",
    "DatabaseBusyError",
    "DatabaseMissingError",
    "MIGRATIONS",
    "Migration",
    "FirstFlightRow",
    "MetricRow",
    "ResultRepository",
    "StorageError",
]
