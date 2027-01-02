"""Value objects mirroring the four SQLite tables of ``schema.sql``.

Each dataclass has exactly one field per column, with the column's name, in the
column's order (``tests/test_storage.py`` asserts this against ``PRAGMA
table_info``). ``to_row()`` produces the ``{column: value}`` mapping that
``ResultRepository`` binds into its prepared statements and ``from_row()`` is
the inverse, so the row <-> object conversion rules live here and nowhere else:

* ``bool`` fields are stored as ``INTEGER`` 0/1 (``None`` stays ``NULL``);
* tuple fields (``Trial.capture_issues``, ``Trial.offered_groups``) are stored
  as compact JSON lists and read back as tuples (``NULL`` reads as ``()``); any
  non-string sequence is accepted and coerced to a tuple, a bare ``str``/``bytes``
  is a ``TypeError`` (it would otherwise be exploded into one item per character);
* every other value is passed through unchanged (``NaN`` floats become ``NULL``
  inside SQLite, so unmeasured ping statistics read back as ``None``).

``Run``, ``Trial`` and ``ProfileVerification`` are keyword-only: they have many
fields, several ``NOT NULL`` columns follow columns with defaults, and every
caller in the design builds them from named values. ``PacketRecord`` keeps the
positional order of DESIGN.md §9.3 so ``sweep.py`` may build it either way.

:class:`ProfileCount` and :class:`RunCounts` are the two exceptions to "one dataclass
per table": they are aggregate value objects (no ``to_row``/``from_row``) returned by
``ResultRepository.run_counts`` for the live dashboard.

This module contains no SQL; the only SQL in the package lives in
``pqbench.storage.repository``.
"""

from __future__ import annotations

import enum
import json
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, fields, replace
from datetime import UTC, datetime
from pathlib import PurePath
from typing import Any, ClassVar, Self, TypeAlias

TrialKey: TypeAlias = tuple[str, str, str, int, str, int]
"""``(profile_id, kex_group, cert_profile, chain_depth, recovery_arm, repetition_index)`` — the
UNIQUE key of ``trials`` within one run, used by the resume logic.  ``recovery_arm`` joined the
key in schema v3: the arms are separate measurements of the same condition, each with its own
repetition indices, so without it the two arms of a cell would collide."""

CellKey: TypeAlias = tuple[str, str, str, int, str]
"""``(profile_id, kex_group, cert_profile, chain_depth, recovery_arm)`` — one grid cell."""

RowLike: TypeAlias = sqlite3.Row | Mapping[str, Any]

PACKET_DIRECTIONS: frozenset[str] = frozenset({"c2s", "s2c"})


def iso_utc_now() -> str:
    """Return the current UTC time as ``YYYY-MM-DDTHH:MM:SSZ`` (the format used in every *_at column)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _row_items(row: RowLike) -> dict[str, Any]:
    """Turn a ``sqlite3.Row`` or any mapping into a plain ``dict``."""
    if isinstance(row, sqlite3.Row):
        return {key: row[key] for key in row.keys()}
    return dict(row)


def _to_db(value: Any, *, is_bool: bool, is_json: bool) -> Any:
    """Convert one dataclass attribute into its SQLite-bindable representation."""
    if is_json:
        return json.dumps(list(value), separators=(",", ":"))
    if value is None:
        return None
    if is_bool:
        return int(bool(value))
    if isinstance(value, enum.Enum):
        return value.value
    if isinstance(value, PurePath):
        return str(value)
    return value


def _from_db(value: Any, *, is_bool: bool, is_json: bool) -> Any:
    """Inverse of :func:`_to_db`."""
    if is_json:
        return () if value is None else tuple(json.loads(value))
    if value is None:
        return None
    if is_bool:
        return bool(value)
    return value


def _coerce_fields(obj: Any, *, bool_fields: frozenset[str], json_fields: frozenset[str],
                   str_fields: frozenset[str]) -> None:
    """Normalise convenience inputs on a frozen instance (called from ``__post_init__``).

    ``0``/``1`` become ``bool``, lists become tuples, enums and paths become their
    string form, so equality after a database round trip holds for every field.
    A bare ``str``/``bytes``/``bytearray`` for a tuple field raises ``TypeError``
    rather than being split into characters (``"CAP_EMPTY"`` -> ``('C','A',...)``);
    wrapping it would silently accept ``offered_groups="29"`` as ``("29",)``.
    """
    for name in bool_fields:
        value = getattr(obj, name)
        if value is not None and not isinstance(value, bool):
            object.__setattr__(obj, name, bool(value))
    for name in json_fields:
        value = getattr(obj, name)
        if value is None:
            object.__setattr__(obj, name, ())
        elif isinstance(value, (str, bytes, bytearray)):
            raise TypeError(
                f"{type(obj).__name__}.{name} must be a sequence of items, not a bare {type(value).__name__}"
            )
        elif not isinstance(value, tuple):
            object.__setattr__(obj, name, tuple(value))
    for name in str_fields:
        value = getattr(obj, name)
        if isinstance(value, enum.Enum):
            object.__setattr__(obj, name, str(value.value))
        elif isinstance(value, PurePath):
            object.__setattr__(obj, name, str(value))


def _to_row(obj: Any, *, bool_fields: frozenset[str], json_fields: frozenset[str]) -> dict[str, Any]:
    return {
        f.name: _to_db(getattr(obj, f.name), is_bool=f.name in bool_fields, is_json=f.name in json_fields)
        for f in fields(obj)
    }


def _from_row(cls: type[Any], row: RowLike, *, bool_fields: frozenset[str],
              json_fields: frozenset[str]) -> dict[str, Any]:
    """Build constructor kwargs from a row, ignoring columns the model does not know."""
    items = _row_items(row)
    kwargs: dict[str, Any] = {}
    for f in fields(cls):
        if f.name in items:
            kwargs[f.name] = _from_db(items[f.name], is_bool=f.name in bool_fields, is_json=f.name in json_fields)
    return kwargs


def column_names(cls: type[Any]) -> tuple[str, ...]:
    """Column names of the table a model mirrors, in table order (= dataclass field order)."""
    return tuple(f.name for f in fields(cls))


@dataclass(frozen=True, slots=True, kw_only=True)
class Run:
    """One row of ``runs``: a single sweep invocation and its environment snapshot.

    ``run_id`` is ``None`` before :meth:`ResultRepository.create_run` assigns it.
    Timestamps are ISO 8601 UTC strings (see :func:`iso_utc_now`); the ``*_json``
    columns hold canonical JSON produced by ``SweepConfig.to_json()`` /
    ``EnvironmentInfo.to_json()`` / the gen-certs manifest availability map.
    """

    _BOOL_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _JSON_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _STR_FIELDS: ClassVar[frozenset[str]] = frozenset({"status"})

    run_id: int | None = None
    started_at: str
    finished_at: str | None = None
    git_commit: str
    rustls_version: str
    provider_version: str
    kernel_version: str
    cpu_model: str
    notes: str = ""
    status: str = "running"
    provider_name: str = "aws-lc-rs"
    wsl_version: str | None = None
    python_version: str | None = None
    tcpdump_version: str | None = None
    ac_power: str | None = None
    initcwnd: int | None = None
    capture_point: str = "veth-c-post-qdisc"
    timestamp_precision: str = "nano"
    loss_model: str = "per_direction"
    delay_model: str = "rtt_split_half_per_direction"
    plan_seed: int | None = None
    warmup_count: int
    repetitions: int
    sweep_config_json: str
    environment_json: str
    cert_profiles_json: str = "{}"
    pqbench_version: str = ""

    def __post_init__(self) -> None:
        _coerce_fields(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS,
                       str_fields=self._STR_FIELDS)

    def to_row(self) -> dict[str, Any]:
        """Column -> SQLite value mapping (``run_id`` ``None`` lets AUTOINCREMENT assign it)."""
        return _to_row(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS)

    @classmethod
    def from_row(cls, row: RowLike) -> Self:
        """Build a ``Run`` from a ``sqlite3.Row`` (or mapping) keyed by column name."""
        return cls(**_from_row(cls, row, bool_fields=cls._BOOL_FIELDS, json_fields=cls._JSON_FIELDS))

    def with_id(self, run_id: int) -> Self:
        """Copy with ``run_id`` set (the repository returns the id separately)."""
        return replace(self, run_id=run_id)


@dataclass(frozen=True, slots=True, kw_only=True)
class Trial:
    """One row of ``trials``: a single TLS handshake and everything measured around it.

    Required fields are exactly the ``NOT NULL`` columns without a database
    default; every measurement column is optional (``None`` = not measured, e.g.
    a failed trial or a trial without packet capture). ``kex_group`` holds the
    CONFIG name (``classical|hybrid|pq_only``); the negotiated IANA name and
    codepoint go in ``kex_group_name`` / ``kex_codepoint`` (DESIGN.md decision 13).
    ``capture_issues`` and ``offered_groups`` are tuples persisted as JSON lists.
    """

    _BOOL_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"is_warmup", "success", "capture_ok", "server_flight_aligned", "hello_retry_request",
         "recovery_late_set", "ch_head_lost", "ch_tail_lost", "sf_head_lost", "sf_tail_lost",
         "syn_phase_loss", "server_delack", "server_delack_inherited"}
    )
    _JSON_FIELDS: ClassVar[frozenset[str]] = frozenset({"capture_issues", "offered_groups"})
    _STR_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"profile_id", "kex_group", "cert_profile", "recovery_arm", "pcap_path",
         "client_floor_restore_trigger", "server_floor_restore_trigger", "client_sysctls", "server_sysctls",
         "tail_guard_variant"}
    )

    trial_id: int | None = None
    run_id: int
    profile_id: str
    latency_ms: float
    jitter_ms: float
    loss_pct: float
    mtu: int
    bandwidth_mbit: float | None = None
    configured_rtt_ms: float
    measured_rtt_ms: float | None = None
    measured_rtt_p95_ms: float | None = None
    measured_rtt_min_ms: float | None = None
    measured_rtt_mdev_ms: float | None = None
    ping_replies: int | None = None
    ping_sent: int | None = None
    kex_group: str
    kex_group_name: str | None = None
    kex_codepoint: int | None = None
    cert_profile: str
    chain_depth: int
    recovery_arm: str = "base"
    repetition_index: int
    is_warmup: bool
    tcp_connect_ns: int | None = None
    handshake_ns: int | None = None
    total_ns: int | None = None
    server_handshake_ns: int | None = None
    server_total_ns: int | None = None
    bytes_c2s: int | None = None
    bytes_s2c: int | None = None
    client_hello_bytes: int | None = None
    server_flight_bytes: int | None = None
    server_bytes_c2s: int | None = None
    server_bytes_s2c: int | None = None
    server_client_hello_bytes: int | None = None
    server_server_flight_bytes: int | None = None
    peer_cert_chain_bytes: int | None = None
    cert_chain_len: int | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    handshake_kind: str | None = None
    sni: str | None = None
    packet_count_c2s: int | None = None
    packet_count_s2c: int | None = None
    max_packet_size: int | None = None
    retransmit_count: int | None = None
    data_packet_count_c2s: int | None = None
    data_packet_count_s2c: int | None = None
    direction_changes: int | None = None
    dup_ack_count: int | None = None
    out_of_order_count: int | None = None
    foreign_frames: int | None = None
    bytes_c2s_wire: int | None = None
    bytes_s2c_wire: int | None = None
    client_hello_record_bytes: int | None = None
    server_flight_payload_bytes: int | None = None
    server_flight_wire_bytes: int | None = None
    server_flight_aligned: bool | None = None
    hello_retry_request: bool | None = None
    offered_groups: tuple[int, ...] = ()
    selected_group: int | None = None
    syn_mss: int | None = None
    syn_to_synack_ns: int | None = None
    capture_ok: bool | None = None
    capture_issues: tuple[str, ...] = ()
    pcap_path: str | None = None
    tcpdump_captured: int | None = None
    tcpdump_received_by_filter: int | None = None
    tcpdump_dropped_by_kernel: int | None = None
    client_tcpi_total_retrans: int | None = None
    server_tcpi_total_retrans: int | None = None
    client_tcpi_snd_mss: int | None = None
    client_tcpi_snd_cwnd: int | None = None
    client_tcpi_rtt_us: int | None = None
    client_rto_min_us: int | None = None
    server_rto_min_us: int | None = None
    recovery_error: str | None = None
    recovery_late_set: bool | None = None
    client_tcpi_rto_us: int | None = None
    server_tcpi_rto_us: int | None = None
    client_tcpi_dsack_dups: int | None = None
    server_tcpi_dsack_dups: int | None = None
    client_tcpi_total_rto: int | None = None
    server_tcpi_total_rto: int | None = None
    client_tcpi_total_rto_time_ms: int | None = None
    server_tcpi_total_rto_time_ms: int | None = None
    netem_pkts_c2s: int | None = None
    netem_drops_c2s: int | None = None
    netem_pkts_s2c: int | None = None
    netem_drops_s2c: int | None = None
    server_port: int | None = None
    client_port: int | None = None
    started_at: str
    wall_clock_ns: int | None = None
    client_exit_code: int | None = None
    server_exit_code: int | None = None
    error_kind: str | None = None
    client_json: str | None = None
    server_json: str | None = None
    success: bool
    error_message: str | None = None
    # schema v4: first-flight loss attribution (DESIGN.md §13.38); see schema.sql for the semantics.
    # *_lost_segments is the JSON text itself (not a tuple field) so that NULL ("not determined")
    # stays distinct from "[]" ("determined: nothing lost").
    ch_segments: int | None = None
    ch_lost_segments: str | None = None
    ch_lost_count: int | None = None
    ch_head_lost: bool | None = None
    ch_tail_lost: bool | None = None
    ch_recovery_mode: str | None = None
    ch_recovery_delay_us: int | None = None
    sf_segments: int | None = None
    sf_lost_segments: str | None = None
    sf_lost_count: int | None = None
    sf_head_lost: bool | None = None
    sf_tail_lost: bool | None = None
    sf_recovery_mode: str | None = None
    sf_recovery_delay_us: int | None = None
    syn_retransmits: int | None = None
    synack_retransmits: int | None = None
    syn_phase_loss: bool | None = None
    syn_rtt_us: int | None = None
    # schema v5: the TLP-only floor (DESIGN.md §13.39); NULL where no late floor was installed
    client_rto_min_restored_us: int | None = None
    server_rto_min_restored_us: int | None = None
    client_floor_restore_trigger: str | None = None
    server_floor_restore_trigger: str | None = None
    client_floor_window_ns: int | None = None
    client_tcpi_rto_at_set_us: int | None = None
    client_tcpi_rto_at_restore_us: int | None = None
    client_tcpi_rttvar_at_restore_us: int | None = None
    server_tcpi_rto_at_restore_us: int | None = None
    server_tcpi_unacked_at_restore: int | None = None
    client_floor_before_restore_us: int | None = None
    server_floor_before_restore_us: int | None = None
    client_tcpi_backoff_at_restore: int | None = None
    server_tcpi_rto_at_set_us: int | None = None
    server_tcpi_backoff_at_restore: int | None = None
    #: per-namespace sysctl overrides read back for the block (JSON object text); NULL = none set
    client_sysctls: str | None = None
    server_sysctls: str | None = None
    # schema v6: the ack_hold arm and the forced-drop cells (DESIGN.md §13.40); see schema.sql.
    drop_target: str | None = None
    drop_done: int | None = None
    server_acks_withheld: int | None = None
    server_partial_acks_passed: int | None = None
    ack_hold_expired: int | None = None
    tc_ch_record_len: int | None = None
    server_delack: bool | None = None
    server_delack_inherited: bool | None = None
    server_partial_acks_seen: int | None = None
    server_first_partial_ack_us: int | None = None
    drop_seq_rel: int | None = None
    tc_gso_skipped: int | None = None
    # schema v7: the tail guard (DESIGN.md §13.42); NULL on every arm without a guard
    tail_guard_variant: str | None = None
    guard_records_sent: int | None = None
    guard_bytes_sent: int | None = None
    guard_eor_writes: int | None = None
    guard_compat_ccs_suppressed: int | None = None
    guard_error: str | None = None
    pre_reply_ccs_records: int | None = None
    pre_reply_ccs_frames: int | None = None
    hello_head_ns: int | None = None
    hello_tail_ns: int | None = None
    # schema v10: the server-flight trailer (DESIGN.md §13.47); the first three NULL off srv_trailer
    srv_trailer_records: int | None = None
    srv_trailer_bytes: int | None = None
    srv_trailer_eor_writes: int | None = None
    srv_trailer_wire_records: int | None = None
    srv_trailer_wire_frames: int | None = None
    # schema v11: the server route's initcwnd read back before the trial (NULL: no iw_fit arm in the sweep)
    server_initcwnd: int | None = None
    # schema v13: the competing bulk flow's bytes / sample-time window around this trial (NULL: no competing flow)
    competing_bytes: int | None = None
    competing_ns: int | None = None

    def __post_init__(self) -> None:
        _coerce_fields(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS,
                       str_fields=self._STR_FIELDS)

    @property
    def cell_key(self) -> CellKey:
        """``(profile_id, kex_group, cert_profile, chain_depth, recovery_arm)``."""
        return (self.profile_id, self.kex_group, self.cert_profile, self.chain_depth, self.recovery_arm)

    @property
    def trial_key(self) -> TrialKey:
        """The UNIQUE key within a run; matches ``TrialConfig.trial_key`` in ``profiles.py``."""
        return (*self.cell_key, self.repetition_index)

    def to_row(self) -> dict[str, Any]:
        """Column -> SQLite value mapping (bools as 0/1, tuples as JSON text)."""
        return _to_row(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS)

    @classmethod
    def from_row(cls, row: RowLike) -> Self:
        """Build a ``Trial`` from a ``sqlite3.Row`` (or mapping) keyed by column name."""
        return cls(**_from_row(cls, row, bool_fields=cls._BOOL_FIELDS, json_fields=cls._JSON_FIELDS))

    def with_id(self, trial_id: int) -> Self:
        """Copy with ``trial_id`` set."""
        return replace(self, trial_id=trial_id)


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """One row of ``packets``: a captured in-flow frame (opt-in per sweep; see SPEC §4.4).

    Distinct from ``capture.CapturedPacket`` (the analyzer's value object);
    ``sweep.py`` converts one into the other. ``direction`` must be ``c2s`` or
    ``s2c``; ``timestamp_ns`` is absolute epoch nanoseconds.
    """

    _BOOL_FIELDS: ClassVar[frozenset[str]] = frozenset({"is_retransmit", "is_out_of_order", "is_dup_ack"})
    _JSON_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _STR_FIELDS: ClassVar[frozenset[str]] = frozenset({"direction"})

    packet_id: int | None
    trial_id: int
    sequence: int
    direction: str
    size_bytes: int
    timestamp_ns: int
    is_retransmit: bool
    payload_len: int | None = None
    tcp_flags: int | None = None
    rel_seq: int | None = None
    is_out_of_order: bool | None = None
    is_dup_ack: bool | None = None

    def __post_init__(self) -> None:
        _coerce_fields(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS,
                       str_fields=self._STR_FIELDS)
        if self.direction not in PACKET_DIRECTIONS:
            raise ValueError(f"PacketRecord.direction must be one of {sorted(PACKET_DIRECTIONS)}, got {self.direction!r}")

    def to_row(self) -> dict[str, Any]:
        """Column -> SQLite value mapping."""
        return _to_row(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS)

    @classmethod
    def from_row(cls, row: RowLike) -> Self:
        """Build a ``PacketRecord`` from a ``sqlite3.Row`` (or mapping)."""
        return cls(**_from_row(cls, row, bool_fields=cls._BOOL_FIELDS, json_fields=cls._JSON_FIELDS))

    def with_id(self, packet_id: int) -> Self:
        """Copy with ``packet_id`` set."""
        return replace(self, packet_id=packet_id)

    def with_trial_id(self, trial_id: int) -> Self:
        """Copy re-parented onto ``trial_id`` (records are often built before the trial is stored)."""
        return replace(self, trial_id=trial_id)


@dataclass(frozen=True, slots=True, kw_only=True)
class ProfileVerification:
    """One row of ``profile_verifications``: the ping/netem check run before a profile block.

    ``ok`` is the RttVerifier verdict; ``netem_json`` is ``NetemController.describe()``
    serialised; the ``loss_probe_*`` columns are ``None`` when no loss probe ran.

    ``rtt_min/avg/max/mdev_ms`` come from ping's summary line (always 3 dp), ``rtt_median_ms`` /
    ``rtt_p95_ms`` from its per-reply lines, whose print resolution ``rtt_quantum_ms`` records
    (1.0 / 0.1 / 0.01 / 0.001 ms; ``None`` when ping printed no reply lines and there is therefore
    no median).  ``RttVerifier.parse`` keeps the two sources consistent, so a reader may rely on
    ``rtt_min_ms <= rtt_median_ms <= rtt_p95_ms <= rtt_max_ms`` and must read the order statistics
    as +/- one quantum.
    """

    _BOOL_FIELDS: ClassVar[frozenset[str]] = frozenset({"ok"})
    _JSON_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _STR_FIELDS: ClassVar[frozenset[str]] = frozenset({"profile_id"})

    verification_id: int | None = None
    run_id: int
    profile_id: str
    verified_at: str
    configured_rtt_ms: float
    tolerance_ms: float
    ok: bool
    reason: str | None = None
    ping_sent: int | None = None
    ping_received: int | None = None
    ping_loss_pct: float | None = None
    rtt_min_ms: float | None = None
    rtt_avg_ms: float | None = None
    rtt_max_ms: float | None = None
    rtt_mdev_ms: float | None = None
    rtt_median_ms: float | None = None
    rtt_p95_ms: float | None = None
    rtt_quantum_ms: float | None = None
    loss_probe_sent: int | None = None
    loss_probe_received: int | None = None
    loss_probe_loss_pct: float | None = None
    expected_e2e_loss_pct: float | None = None
    netem_json: str
    ping_output: str | None = None

    def __post_init__(self) -> None:
        _coerce_fields(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS,
                       str_fields=self._STR_FIELDS)

    def to_row(self) -> dict[str, Any]:
        """Column -> SQLite value mapping."""
        return _to_row(self, bool_fields=self._BOOL_FIELDS, json_fields=self._JSON_FIELDS)

    @classmethod
    def from_row(cls, row: RowLike) -> Self:
        """Build a ``ProfileVerification`` from a ``sqlite3.Row`` (or mapping)."""
        return cls(**_from_row(cls, row, bool_fields=cls._BOOL_FIELDS, json_fields=cls._JSON_FIELDS))

    def with_id(self, verification_id: int) -> Self:
        """Copy with ``verification_id`` set."""
        return replace(self, verification_id=verification_id)


@dataclass(frozen=True, slots=True)
class ProfileCount:
    """Trial counts of one profile block (rows of ``trials`` sharing ``profile_id``).

    Counting semantics (shared with the dashboard's progress section): ``total`` is every
    row of the profile, ``warmup`` every row with ``is_warmup = 1`` (successful or not),
    ``measured`` the rows with ``is_warmup = 0 AND success = 1`` and ``failed`` those with
    ``is_warmup = 0 AND success = 0``, so ``total == warmup + measured + failed`` always holds.
    ``capture_attempted`` counts rows whose ``capture_ok`` is not NULL, ``capture_ok`` those
    where it is 1. The ``netem_drops_*`` sums are ``None`` when every row has NULL there.
    """

    profile_id: str
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    total: int
    warmup: int
    measured: int
    failed: int
    capture_attempted: int
    capture_ok: int
    first_ts: str | None
    last_ts: str | None
    netem_drops_c2s: int | None
    netem_drops_s2c: int | None


@dataclass(frozen=True, slots=True)
class RunCounts:
    """Trial counts of a whole run plus the per-profile breakdown (same column semantics as
    :class:`ProfileCount`).

    ``per_profile`` is ordered by ``first_ts`` then ``profile_id``, i.e. block execution
    order. A run without trials has all-zero counts, ``None`` timestamps and an empty tuple.
    """

    total: int
    warmup: int
    measured: int
    failed: int
    capture_attempted: int
    capture_ok: int
    first_ts: str | None
    last_ts: str | None
    per_profile: tuple[ProfileCount, ...]


def trial_keys(trials: Iterable[Trial]) -> set[TrialKey]:
    """Collect the :data:`TrialKey` of every trial (convenience for resume bookkeeping)."""
    return {t.trial_key for t in trials}


__all__ = [
    "PACKET_DIRECTIONS",
    "CellKey",
    "PacketRecord",
    "ProfileCount",
    "ProfileVerification",
    "RowLike",
    "Run",
    "RunCounts",
    "Trial",
    "TrialKey",
    "column_names",
    "iso_utc_now",
    "trial_keys",
]
