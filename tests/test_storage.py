"""Tests for ``pqbench.storage`` (I4): schema, models and ``ResultRepository``.

Everything runs against a fresh SQLite file under ``tmp_path``; no root, no network.
Schema introspection goes through the repository's own helpers so this file, like
the package, contains no SQL of its own; the only statements it executes directly are
the package's own ``schema.sql`` text (edited to simulate a database written by an older
pqbench), a ``PRAGMA user_version`` to simulate one written by a newer pqbench, a
``BEGIN EXCLUSIVE`` / ``COMMIT`` pair to simulate the sweep holding the file while the
live monitor reads it (DASHBOARD-DESIGN.md §2.4) and one ``UPDATE`` left in flight inside
``_transaction`` to simulate a pending write when ``read_snapshot`` is asked for (§2.1).
"""

from __future__ import annotations

import math
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import fields
from pathlib import Path
from typing import Any

import pytest

import pqbench.storage as storage_package
import pqbench.storage.repository as repository_module
from pqbench import PqbenchError
from pqbench.storage import (
    METRIC_COLUMNS,
    MIGRATIONS,
    SCHEMA_VERSION,
    DatabaseBusyError,
    DatabaseMissingError,
    MetricRow,
    PacketRecord,
    ProfileCount,
    ProfileVerification,
    ResultRepository,
    Run,
    RunCounts,
    StorageError,
    Trial,
    column_names,
    iso_utc_now,
    trial_keys,
)
from pqbench.storage.repository import V5_TRIAL_COLUMNS, V6_TRIAL_COLUMNS, V7_TRIAL_COLUMNS, V10_TRIAL_COLUMNS, V11_TRIAL_COLUMNS, V13_TRIAL_COLUMNS

# SPEC.md §4.4 column names, verbatim. The schema must contain every one of them.
SPEC_RUNS_COLUMNS = (
    "run_id", "started_at", "finished_at", "git_commit", "rustls_version",
    "provider_version", "kernel_version", "cpu_model", "notes",
)
SPEC_TRIALS_COLUMNS = (
    "trial_id", "run_id", "profile_id", "latency_ms", "jitter_ms", "loss_pct", "mtu",
    "measured_rtt_ms", "kex_group", "cert_profile", "chain_depth", "repetition_index",
    "is_warmup", "tcp_connect_ns", "handshake_ns", "total_ns", "bytes_c2s", "bytes_s2c",
    "client_hello_bytes", "server_flight_bytes", "packet_count_c2s", "packet_count_s2c",
    "max_packet_size", "retransmit_count", "success", "error_message",
)
SPEC_PACKETS_COLUMNS = (
    "packet_id", "trial_id", "sequence", "direction", "size_bytes", "timestamp_ns", "is_retransmit",
)

PROFILE_A = "a1b2c3d4e5f6"
PROFILE_B = "0f0e0d0c0b0a"


# --- factories ----------------------------------------------------------------------------------

def make_run(**overrides: Any) -> Run:
    """A fully specified run (every NOT NULL column supplied)."""
    values: dict[str, Any] = {
        "started_at": "2026-09-19T17:00:00Z",
        "git_commit": "abc123",
        "rustls_version": "0.23.45",
        "provider_version": "1.18.1",
        "kernel_version": "6.18.33.2-microsoft-standard-WSL2",
        "cpu_model": "13th Gen Intel(R) Core(TM) i9-13900F",
        "warmup_count": 10,
        "repetitions": 100,
        "sweep_config_json": '{"latencies_ms":[0,20]}',
        "environment_json": '{"hostname":"wsl"}',
    }
    values.update(overrides)
    return Run(**values)


def make_trial(run_id: int, **overrides: Any) -> Trial:
    """A minimal trial (only the required columns) with sensible defaults."""
    values: dict[str, Any] = {
        "run_id": run_id,
        "profile_id": PROFILE_A,
        "latency_ms": 20.0,
        "jitter_ms": 0.0,
        "loss_pct": 0.0,
        "mtu": 1500,
        "configured_rtt_ms": 20.0,
        "kex_group": "hybrid",
        "cert_profile": "ecdsa_p256",
        "chain_depth": 1,
        "repetition_index": 0,
        "is_warmup": False,
        "started_at": "2026-09-19T17:01:00Z",
        "success": True,
    }
    values.update(overrides)
    return Trial(**values)


def full_trial(run_id: int) -> Trial:
    """A trial with EVERY column populated by a distinct, type-appropriate value."""
    values: dict[str, Any] = {}
    for i, f in enumerate(fields(Trial)):
        annotation = str(f.type)
        if f.name == "trial_id":
            continue
        if annotation.startswith("tuple[int"):
            values[f.name] = (4588, 29)
        elif annotation.startswith("tuple[str"):
            values[f.name] = ("CAP_FOREIGN_FRAMES", "NO_CLOSE")
        elif "bool" in annotation:
            values[f.name] = bool(i % 2)
        elif "float" in annotation:
            values[f.name] = i + 0.25
        elif "int" in annotation:
            values[f.name] = 1000 + i
        else:
            values[f.name] = f"{f.name}_v"
    values.update(
        run_id=run_id, profile_id=PROFILE_B, kex_group="pq_only", cert_profile="mldsa44",
        chain_depth=3, recovery_arm="rto_low", repetition_index=42, is_warmup=False, success=True,
        mtu=1500, pcap_path="runs/1/pcaps/trial-000042.pcap",
        ch_recovery_mode="rto", sf_recovery_mode="fast",  # CHECK-constrained (schema v4)
        ch_lost_segments="[1]", sf_lost_segments="[]",
        server_initcwnd=14,  # CHECK-constrained 1..1000 (schema v11)
    )
    return Trial(**values)


def make_packet(trial_id: int, sequence: int, **overrides: Any) -> PacketRecord:
    values: dict[str, Any] = {
        "packet_id": None,
        "trial_id": trial_id,
        "sequence": sequence,
        "direction": "c2s" if sequence % 2 == 0 else "s2c",
        "size_bytes": 1514 if sequence else 74,
        "timestamp_ns": 1_758_300_000_000_000_000 + sequence * 1_000_000,
        "is_retransmit": False,
    }
    values.update(overrides)
    return PacketRecord(**values)


def make_verification(run_id: int, **overrides: Any) -> ProfileVerification:
    values: dict[str, Any] = {
        "run_id": run_id,
        "profile_id": PROFILE_A,
        "verified_at": "2026-09-19T17:00:30Z",
        "configured_rtt_ms": 50.0,
        "tolerance_ms": 5.0,
        "ok": True,
        "netem_json": '{"argv": ["tc"]}',
    }
    values.update(overrides)
    return ProfileVerification(**values)


# --- fixtures -----------------------------------------------------------------------------------

V7_CHECK = (
    "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv',"
    "'tail_guard','tail_guard_rto_low','tail_guard_tlp_floor_c','tail_guard_tlp_floor_cs',"
    "'tail_guard_ack_hold','tail_guard_delack_srv'))"
)
V8_CHECK = (
    "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv',"
    "'ack_hold_tlp_floor_cs','tail_guard','tail_guard_rto_low','tail_guard_tlp_floor_c','tail_guard_tlp_floor_cs',"
    "'tail_guard_ack_hold','tail_guard_delack_srv','tail_guard_ack_hold_tlp_floor_cs'))"
)
V9_CHECK = V8_CHECK[:-2] + ",'ack_hold2','tail_guard_ack_hold2'))"
V10_CHECK = V9_CHECK[:-2] + ",'srv_trailer'))"
V11_CHECK = V10_CHECK[:-2] + ",'iw_fit','iw_fit_ack_hold2','iw_fit_srv_trailer'))"
V12_CHECK = V11_CHECK[:-2] + ",'profile'))"
V6_CHECK = "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv'))"
V5_CHECK = "CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs'))"
V3_CHECK = "CHECK (recovery_arm IN ('base','rto_low'))"


def v12_schema_sql() -> str:
    """The packaged schema as it was at version 12: the schema-v13 competing-flow columns removed."""
    current = ResultRepository.schema_sql()
    start = current.index("  -- + schema v13: the COMPETING bulk flow")
    marker = "competing_bytes INTEGER, competing_ns INTEGER,\n"
    end = current.index(marker, start) + len(marker)
    older = current[:start] + current[end:]
    assert "competing_bytes" not in older and "server_initcwnd" in older
    return older


def v11_schema_sql() -> str:
    """The packaged schema as it was at version 11: the schema-v12 arm (``profile``) removed from the CHECK."""
    current = v12_schema_sql()
    assert current.count(V12_CHECK) == 1
    return current.replace(V12_CHECK, V11_CHECK)


def v10_schema_sql() -> str:
    """The packaged schema as it was at version 10: the schema-v11 column removed, the v10 arm CHECK back."""
    current = v11_schema_sql()
    assert current.count(V11_CHECK) == 1
    current = current.replace(V11_CHECK, V10_CHECK)
    start = current.index("  -- + schema v11: the SERVER route's initcwnd")
    marker = "BETWEEN 1 AND 1000),\n"
    end = current.index(marker, start) + len(marker)
    older = current[:start] + current[end:]
    assert "server_initcwnd" not in older and "srv_trailer_wire_frames" in older
    return older


def v9_schema_sql() -> str:
    """The packaged schema as it was at version 9: the schema-v10 trailer block removed, the v9 arm CHECK back."""
    current = v10_schema_sql()
    assert current.count(V10_CHECK) == 1
    current = current.replace(V10_CHECK, V9_CHECK)
    start = current.index("  -- + schema v10: the server-flight trailer's audit trail")
    marker = "srv_trailer_wire_records INTEGER, srv_trailer_wire_frames INTEGER,\n"
    end = current.index(marker, start) + len(marker)
    older = current[:start] + current[end:]
    assert "srv_trailer_records" not in older and "hello_tail_ns" in older
    return older


def v6_schema_sql() -> str:
    """The packaged schema as it was at version 6: the schema-v7 tail-guard block removed, the v6 arm CHECK back."""
    current = v9_schema_sql()
    assert current.count(V9_CHECK) == 1
    current = current.replace(V9_CHECK, V6_CHECK)
    start = current.index("  -- + schema v7: the tail guard's audit trail")
    marker = "so a migrated v6 file and a fresh v7 file agree.)\n"
    end = current.index(marker, start) + len(marker)
    older = current[:start] + current[end:]
    assert "guard_records_sent" not in older and "pre_reply_ccs_frames" not in older and "drop_target" in older
    return older


def write_v6_database(path: Path, *, stamp: int = 6, with_trial: bool = True) -> Path:
    """A database exactly as pqbench schema v6 wrote it (one run and, optionally, one trial)."""
    conn = sqlite3.connect(path)
    try:
        conn.executescript(v6_schema_sql())
        if with_trial:
            run = make_run().to_row()
            run.pop("run_id")
            conn.execute(f"INSERT INTO runs ({', '.join(run)}) VALUES ({', '.join('?' * len(run))})", list(run.values()))
            trial = {k: v for k, v in make_trial(1).to_row().items()
                     if k != "trial_id" and k not in V7_TRIAL_COLUMNS and k not in V10_TRIAL_COLUMNS and k not in V11_TRIAL_COLUMNS and k not in V13_TRIAL_COLUMNS}
            conn.execute(f"INSERT INTO trials ({', '.join(trial)}) VALUES ({', '.join('?' * len(trial))})",
                         list(trial.values()))
        conn.execute(f"PRAGMA user_version = {stamp:d}")
        conn.commit()
    finally:
        conn.close()
    return path


def v5_schema_sql() -> str:
    """The packaged schema as it was at version 5: the schema-v6 ack_hold block removed, the v5 arm CHECK back."""
    current = v6_schema_sql()
    assert current.count(V6_CHECK) == 1
    current = current.replace(V6_CHECK, V5_CHECK)
    start = current.index("  -- + schema v6: the ack_hold arm")
    marker = "tc_gso_skipped INTEGER,\n"
    end = current.index(marker, start) + len(marker)
    older = current[:start] + current[end:]
    assert "drop_target" not in older and "client_sysctls" in older and "UNIQUE (run_id" in older
    return older


def write_v5_database(path: Path, *, stamp: int = 5, with_trial: bool = True) -> Path:
    """A database exactly as pqbench schema v5 wrote it (one run and, optionally, one trial)."""
    conn = sqlite3.connect(path)
    try:
        conn.executescript(v5_schema_sql())
        if with_trial:
            run = make_run().to_row()
            run.pop("run_id")
            conn.execute(f"INSERT INTO runs ({', '.join(run)}) VALUES ({', '.join('?' * len(run))})", list(run.values()))
            trial = {k: v for k, v in make_trial(1).to_row().items()
                     if k != "trial_id" and k not in V6_TRIAL_COLUMNS and k not in V7_TRIAL_COLUMNS
                     and k not in V10_TRIAL_COLUMNS and k not in V11_TRIAL_COLUMNS and k not in V13_TRIAL_COLUMNS}
            conn.execute(f"INSERT INTO trials ({', '.join(trial)}) VALUES ({', '.join('?' * len(trial))})",
                         list(trial.values()))
        conn.execute(f"PRAGMA user_version = {stamp:d}")
        conn.commit()
    finally:
        conn.close()
    return path


def v4_schema_sql() -> str:
    """The packaged schema as it was at version 4: the schema-v5 tlp-floor block and CHECK values removed."""
    current = v5_schema_sql()
    assert current.count(V5_CHECK) == 1
    current = current.replace(V5_CHECK, V3_CHECK)
    start = current.index("  -- + schema v5: the TLP-only floor's audit trail")
    marker = "client_sysctls TEXT, server_sysctls TEXT,\n"
    end = current.index(marker, start) + len(marker)
    older = current[:start] + current[end:]
    assert "client_floor_restore_trigger" not in older and "server_sysctls" not in older and "UNIQUE (run_id" in older
    return older


def v3_schema_sql() -> str:
    """The packaged schema as it was at version 3: the v7, v6, v5 and v4 blocks removed."""
    current = v4_schema_sql()
    start = current.index("  -- + schema v4: per-trial FIRST-FLIGHT")
    end = current.index("syn_rtt_us INTEGER,\n", start) + len("syn_rtt_us INTEGER,\n")
    older = current[:start] + current[end:]
    assert "ch_segments" not in older and "UNIQUE (run_id" in older
    return older


def write_v3_database(path: Path, *, stamp: int = 3, with_trial: bool = True) -> Path:
    """A database exactly as pqbench schema v3 wrote it (one run and, optionally, one trial)."""
    conn = sqlite3.connect(path)
    try:
        conn.executescript(v3_schema_sql())
        if with_trial:
            run = make_run().to_row()
            run.pop("run_id")
            conn.execute(f"INSERT INTO runs ({', '.join(run)}) VALUES ({', '.join('?' * len(run))})", list(run.values()))
            trial = {k: v for k, v in make_trial(1).to_row().items()
                     if k != "trial_id" and k not in V5_TRIAL_COLUMNS and k not in V6_TRIAL_COLUMNS
                     and k not in V7_TRIAL_COLUMNS and k not in V10_TRIAL_COLUMNS and k not in V11_TRIAL_COLUMNS and k not in V13_TRIAL_COLUMNS
                     and not k.startswith(("ch_", "sf_", "syn_ret", "synack_", "syn_phase", "syn_rtt"))}
            conn.execute(f"INSERT INTO trials ({', '.join(trial)}) VALUES ({', '.join('?' * len(trial))})",
                         list(trial.values()))
        conn.execute(f"PRAGMA user_version = {stamp:d}")
        conn.commit()
    finally:
        conn.close()
    return path


@pytest.fixture
def db_path(tmp_path: Path) -> Path:
    return tmp_path / "results.db"


@pytest.fixture
def repo(db_path: Path):
    repository = ResultRepository(db_path)
    repository.init_schema()
    yield repository
    repository.close()


@pytest.fixture
def run_id(repo: ResultRepository) -> int:
    return repo.create_run(make_run())


# --- schema -------------------------------------------------------------------------------------

class TestSchema:
    def test_init_schema_creates_all_tables(self, repo: ResultRepository) -> None:
        assert repo.table_names() == ["packets", "profile_verifications", "runs", "trials"]

    def test_module_tables_are_read_only(self) -> None:
        """SPEC §4.1 (no module-level mutable state): the table -> columns map is a MappingProxyType, not a dict."""
        table = repository_module._TABLE_COLUMNS
        assert isinstance(table, Mapping) and not isinstance(table, dict)
        with pytest.raises(TypeError):
            table["extra"] = ("x",)  # type: ignore[index]
        with pytest.raises(AttributeError):
            table.clear()  # type: ignore[attr-defined]
        assert set(table) == {"runs", "trials", "packets", "profile_verifications"}
        for columns in table.values():
            assert isinstance(columns, tuple)
        assert table["runs"] == column_names(Run) and table["trials"] == column_names(Trial)
        assert isinstance(METRIC_COLUMNS, frozenset)

    def test_init_schema_is_idempotent_and_keeps_data(self, repo: ResultRepository) -> None:
        rid = repo.create_run(make_run())
        repo.init_schema()
        repo.init_schema()
        assert repo.get_run(rid).git_commit == "abc123"
        assert repo.table_names() == ["packets", "profile_verifications", "runs", "trials"]

    def test_init_schema_stamps_schema_version(self, repo: ResultRepository, db_path: Path) -> None:
        assert SCHEMA_VERSION == 13  # 2 rtt_quantum_ms; 3 the recovery arm; 4 first-flight attribution; 5 the tlp floor; 6 ack_hold + forced drops; 7 the tail guard; 8 ack_hold_tlp_floor_cs; 9 ack_hold2; 10 srv_trailer; 11 iw_fit; 12 profile; 13 competing flow
        assert repo.schema_version() == SCHEMA_VERSION
        repo.init_schema()  # idempotent: the stamp stays
        assert repo.schema_version() == SCHEMA_VERSION
        with ResultRepository(db_path) as other:
            assert other.schema_version() == SCHEMA_VERSION
            other.check_schema()  # the current schema passes

    def test_missing_tables_are_not_a_schema_error(self, db_path: Path) -> None:
        with ResultRepository(db_path) as repo:
            repo.check_schema()  # nothing to compare yet; init_schema creates the tables
            assert repo.schema_version() == 0
            repo.init_schema()
            assert repo.schema_version() == SCHEMA_VERSION
            assert repo.table_names() == ["packets", "profile_verifications", "runs", "trials"]

    def test_older_schema_missing_column_is_refused(self, tmp_path: Path) -> None:
        # A database written by an earlier pqbench: the packaged schema with one trials column removed.
        current = ResultRepository.schema_sql()
        older = current.replace("client_json TEXT, ", "")
        assert older != current
        path = tmp_path / "older.db"
        conn = sqlite3.connect(path)
        conn.executescript(older)
        conn.close()
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError) as excinfo:
                repo.init_schema()
            message = str(excinfo.value)
            assert "trials" in message and "client_json" in message
            assert not repo.is_open  # the rejected connection was closed again
            # read paths (analyse / list-runs open without init_schema) are guarded on open too
            with pytest.raises(StorageError, match="client_json"):
                repo.list_runs()
        # the refused file was left untouched: no version stamp was written
        conn = sqlite3.connect(path)
        try:
            assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        finally:
            conn.close()

    def test_v1_verifications_without_the_quantum_column_are_refused(self, tmp_path: Path) -> None:
        """Schema 2 added ``profile_verifications.rtt_quantum_ms``; a v1 file is refused, naming it."""
        current = ResultRepository.schema_sql()
        older = current.replace("  rtt_quantum_ms REAL,", "")
        assert older != current
        path = tmp_path / "v1.db"
        conn = sqlite3.connect(path)
        conn.executescript(older)
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
        conn.close()
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError) as excinfo:
                repo.init_schema()
            assert "schema version 1" in str(excinfo.value)
        # and, stamp aside, the missing column alone is enough to refuse it
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA user_version = 0")
        conn.commit()
        conn.close()
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="rtt_quantum_ms"):
                repo.list_runs()

    def test_newer_schema_version_is_refused(self, repo: ResultRepository, db_path: Path) -> None:
        repo.close()
        conn = sqlite3.connect(db_path)
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
        conn.commit()
        conn.close()
        with ResultRepository(db_path) as other:
            with pytest.raises(StorageError, match="newer"):
                other.list_runs()
            with pytest.raises(StorageError, match="newer"):
                other.init_schema()
            assert not other.is_open

    def test_older_schema_version_is_refused(self, repo: ResultRepository, db_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
        """A file stamped by an earlier pqbench is refused by a later one even when every column is present."""
        repo.close()
        newer = SCHEMA_VERSION + 1
        monkeypatch.setattr(repository_module, "SCHEMA_VERSION", newer)  # simulate a later pqbench
        with ResultRepository(db_path) as other:
            with pytest.raises(StorageError) as excinfo:
                other.init_schema()
            message = str(excinfo.value)
            assert f"schema version {SCHEMA_VERSION}" in message and f"expects {newer}" in message
            assert "newer" not in message
            assert not other.is_open
        monkeypatch.undo()
        # the refused file was left untouched and the matching pqbench still opens it
        with ResultRepository(db_path) as same:
            assert same.schema_version() == SCHEMA_VERSION
            same.init_schema()

    def test_in_transaction_does_not_open_the_database(self, db_path: Path) -> None:
        repo = ResultRepository(db_path)
        assert repo.in_transaction is False
        assert not repo.is_open and not db_path.exists()
        assert not hasattr(repo, "connection")  # SPEC §4.4: the raw sqlite3 connection never leaves storage/

    def test_spec_column_names_present_verbatim(self, repo: ResultRepository) -> None:
        assert set(SPEC_RUNS_COLUMNS) <= set(repo.table_columns("runs"))
        assert set(SPEC_TRIALS_COLUMNS) <= set(repo.table_columns("trials"))
        assert set(SPEC_PACKETS_COLUMNS) <= set(repo.table_columns("packets"))

    def test_composite_index_exists_with_spec_columns(self, repo: ResultRepository) -> None:
        assert "idx_trials_condition" in repo.index_names("trials")
        assert repo.index_columns("idx_trials_condition") == [
            "run_id", "profile_id", "kex_group", "cert_profile", "recovery_arm",
        ]
        assert "idx_packets_trial" in repo.index_names("packets")
        assert repo.index_columns("idx_packets_trial") == ["trial_id", "sequence"]

    def test_journal_mode_delete_and_foreign_keys_on(self, repo: ResultRepository, db_path: Path, run_id: int) -> None:
        assert repo.pragmas() == {"journal_mode": "delete", "foreign_keys": True}
        repo.insert_trial(make_trial(run_id))
        assert not (db_path.parent / "results.db-wal").exists()
        assert not (db_path.parent / "results.db-shm").exists()
        # a second connection to the same file is configured the same way
        with ResultRepository(db_path) as other:
            assert other.pragmas() == {"journal_mode": "delete", "foreign_keys": True}

    def test_foreign_keys_enforced(self, repo: ResultRepository, run_id: int) -> None:
        with pytest.raises(StorageError):
            repo.insert_trial(make_trial(run_id=999))
        with pytest.raises(StorageError):
            repo.insert_packets(999, [make_packet(999, 0)])
        with pytest.raises(StorageError):
            repo.insert_profile_verification(make_verification(run_id=999))

    def test_models_mirror_table_columns_in_order(self, repo: ResultRepository) -> None:
        assert list(column_names(Run)) == repo.table_columns("runs")
        assert list(column_names(Trial)) == repo.table_columns("trials")
        assert list(column_names(PacketRecord)) == repo.table_columns("packets")
        assert list(column_names(ProfileVerification)) == repo.table_columns("profile_verifications")

    def test_metric_allowlist_matches_numeric_trials_columns(self, repo: ResultRepository) -> None:
        types = repo.table_column_types("trials")
        numeric = {name for name, decl in types.items() if decl in {"INTEGER", "REAL"}}
        assert METRIC_COLUMNS == numeric - {"trial_id", "run_id", "is_warmup", "success"}
        assert "capture_ok" in METRIC_COLUMNS  # queries.py fetches it alongside packet metrics

    def test_memory_database(self) -> None:
        with ResultRepository(":memory:") as repo:
            repo.init_schema()
            rid = repo.create_run(make_run())
            assert repo.get_run(rid).run_id == rid

    def test_storage_error_is_pqbench_error(self) -> None:
        assert issubclass(StorageError, PqbenchError)

    def test_context_manager_closes_and_close_is_idempotent(self, db_path: Path) -> None:
        with ResultRepository(db_path) as repo:
            repo.init_schema()
            assert repo.is_open
        assert not repo.is_open
        repo.close()
        assert repo.path == db_path

    def test_missing_schema_raises_storage_error(self, db_path: Path) -> None:
        with ResultRepository(db_path) as repo:
            with pytest.raises(StorageError):
                repo.count_trials(1)


# --- runs ---------------------------------------------------------------------------------------

class TestMigration:
    """Schema v4 (DESIGN §13.38) is the first bump with a migration: additive, explicit, atomic.

    A v3 file migrates through every later step (v5 the TLP-only floor, v6 ack_hold, v7 the tail guard)
    in one transaction; ``tests/test_storage_migration.py`` covers the CHECK-widening rebuilds."""

    V4 = frozenset({
        "ch_segments", "ch_lost_segments", "ch_lost_count", "ch_head_lost", "ch_tail_lost", "ch_recovery_mode",
        "ch_recovery_delay_us", "sf_segments", "sf_lost_segments", "sf_lost_count", "sf_head_lost",
        "sf_tail_lost", "sf_recovery_mode", "sf_recovery_delay_us", "syn_retransmits", "synack_retransmits",
        "syn_phase_loss", "syn_rtt_us",
    })

    def test_registered_migration_adds_exactly_the_v4_columns(self) -> None:
        assert set(MIGRATIONS) == {3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
        assert MIGRATIONS[3].added_columns["trials"] == self.V4
        assert MIGRATIONS[4].added_columns["trials"] == frozenset(V5_TRIAL_COLUMNS)
        assert MIGRATIONS[5].added_columns["trials"] == frozenset(V6_TRIAL_COLUMNS)
        assert MIGRATIONS[6].added_columns["trials"] == frozenset(V7_TRIAL_COLUMNS)
        assert dict(MIGRATIONS[7].added_columns) == {} and MIGRATIONS[7].check_rewrite is not None  # CHECK-only
        assert self.V4 <= set(column_names(Trial))
        from pqbench.capture import FIRST_FLIGHT_COLUMNS
        assert set(FIRST_FLIGHT_COLUMNS) == self.V4  # the capture emits exactly the migrated columns

    def test_v3_database_is_readable_without_migrating(self, tmp_path: Path) -> None:
        path = write_v3_database(tmp_path / "v3.db")
        before = path.read_bytes()
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 3 and repo.needs_migration
            [trial] = repo.fetch_trials(1)
            assert trial.ch_segments is None and trial.syn_phase_loss is None  # absent columns read as NULL
            assert repo.fetch_first_flight_rows(1) == []
            assert len(repo.list_runs()) == 1
            # metric reads of a v4 column on a v3 file give NULL, not "no such column"
            metrics = ("ch_lost_count", "sf_recovery_delay_us", "handshake_ns")
            for fetch in (repo.fetch_metric_rows, repo.fetch_arm_rows, repo.fetch_boundary_rows):
                rows = fetch(1, metrics)
                assert rows, fetch.__name__
                assert all(r.values["ch_lost_count"] is None and r.values["sf_recovery_delay_us"] is None
                           for r in rows)
                assert all("handshake_ns" in r.values for r in rows)  # existing columns still selected
        assert path.read_bytes() == before  # reading never touched it

    def test_v3_database_refuses_writes_until_migrated(self, tmp_path: Path) -> None:
        path = write_v3_database(tmp_path / "v3.db")
        before = path.read_bytes()
        with ResultRepository(path) as repo:
            assert repo.needs_migration
            assert [t.run_id for t in repo.fetch_trials(1)] == [1]  # writable handle still reads
            with pytest.raises(StorageError, match="migrate-db"):
                repo.insert_trial(make_trial(1, repetition_index=7))
            with pytest.raises(StorageError, match="migrate-db"):
                repo.create_run(make_run())
            with pytest.raises(StorageError, match="migrate-db"):
                repo.init_schema()  # a sweep against an old file stops here, before touching it
        assert path.read_bytes() == before

    def test_migrate_upgrades_in_place_and_matches_a_fresh_schema(self, tmp_path: Path) -> None:
        path = write_v3_database(tmp_path / "v3.db")
        with ResultRepository(path) as repo:
            assert repo.migrate() == [4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
            assert repo.schema_version() == SCHEMA_VERSION == 13 and not repo.needs_migration
            migrated_types = repo.table_column_types("trials")
            migrated_order = repo.table_columns("trials")
            [old] = repo.fetch_trials(1)
            assert old.ch_segments is None  # pre-existing rows: NULL, never a fabricated value
            tid = repo.insert_trial(make_trial(1, repetition_index=7, ch_segments=2, ch_lost_segments="[1]",
                                               ch_tail_lost=True, ch_recovery_mode="rto"))
            assert repo.fetch_trial(tid).ch_tail_lost is True
            [row] = [r for r in repo.fetch_first_flight_rows(1) if r.trial_id == tid]
            assert row.attribution["ch_lost_segments"] == "[1]" and row.attribution["ch_tail_lost"] is True
            assert repo.migrate() == []  # idempotent
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            assert fresh.table_column_types("trials") == migrated_types
            assert fresh.table_columns("trials") == migrated_order  # appended columns: same order too
            assert fresh.index_columns("idx_trials_condition") == ResultRepository(path).index_columns("idx_trials_condition")

    def test_migrated_database_enforces_the_recovery_mode_check(self, tmp_path: Path) -> None:
        path = write_v3_database(tmp_path / "v3.db")
        with ResultRepository(path) as repo:
            repo.migrate()
            with pytest.raises(StorageError, match="CHECK"):
                repo.insert_trial(make_trial(1, repetition_index=8, sf_recovery_mode="sometimes"))

    def test_never_stamped_v3_layout_is_migratable(self, tmp_path: Path) -> None:
        path = write_v3_database(tmp_path / "v0.db", stamp=0)
        with ResultRepository(path) as repo:
            assert repo.schema_version() == 0 and repo.needs_migration
            assert repo.migrate() == [4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
            assert repo.schema_version() == 13

    def test_failed_migration_leaves_the_file_unchanged(self, tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
        path = write_v3_database(tmp_path / "v3.db")
        broken = MIGRATIONS[3]._replace(statements=(*MIGRATIONS[3].statements[:3], "ALTER TABLE nope ADD COLUMN x"))
        monkeypatch.setattr(repository_module, "MIGRATIONS", {3: broken, 4: MIGRATIONS[4]})
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError):
                repo.migrate()
        monkeypatch.undo()
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 3 and "ch_segments" not in repo.table_columns("trials")

    def test_a_partial_v4_layout_is_refused_not_tolerated(self, tmp_path: Path) -> None:
        current = ResultRepository.schema_sql()
        partial = current.replace("syn_rtt_us INTEGER,", "")
        assert partial != current
        path = tmp_path / "partial.db"
        conn = sqlite3.connect(path)
        conn.executescript(partial)
        conn.close()
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="syn_rtt_us"):
                repo.list_runs()

    def test_read_only_repository_cannot_migrate(self, tmp_path: Path) -> None:
        path = write_v3_database(tmp_path / "v3.db")
        with ResultRepository.open_read_only(path) as repo:
            with pytest.raises(StorageError, match="read-only"):
                repo.migrate()


class TestMigrationV6:
    """Schema v6 (DESIGN §13.40): ack_hold / forced-drop columns and a widened arm CHECK (table rebuild)."""

    def test_v5_database_migrates_rebuilding_the_check(self, tmp_path: Path) -> None:
        path = write_v5_database(tmp_path / "v5.db")
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 5 and repo.needs_migration
            [trial] = repo.fetch_trials(1)
            assert trial.drop_target is None and trial.server_acks_withheld is None
            assert len(repo.fetch_first_flight_rows(1)) == 1  # a v5 file still has its attribution
            assert repo.fetch_metric_rows(1, ("handshake_ns", "server_acks_withheld"))
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="migrate-db"):
                repo.insert_trial(make_trial(1, repetition_index=7))
            assert repo.migrate() == [6, 7, 8, 9, 10, 11, 12, 13]
            assert repo.schema_version() == 13 and not repo.needs_migration
            [old] = repo.fetch_trials(1)
            assert old.trial_id == 1 and old.drop_target is None
            # the v5 arms survive the second rebuild
            repo.insert_trial(make_trial(1, repetition_index=6, recovery_arm="tlp_floor_cs"))
            tid = repo.insert_trial(make_trial(1, repetition_index=7, recovery_arm="ack_hold", drop_target="ch_seg2",
                                               drop_done=1, server_acks_withheld=1))
            got = repo.fetch_trial(tid)
            assert got.recovery_arm == "ack_hold" and got.server_acks_withheld == 1
            repo.insert_trial(make_trial(1, repetition_index=8, recovery_arm="delack_srv", server_delack=True))
            with pytest.raises(StorageError, match="CHECK"):
                repo.insert_trial(make_trial(1, repetition_index=9, recovery_arm="bogus"))
            migrated = repo.table_columns("trials")
            migrated_idx = repo.index_columns("idx_trials_condition")
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            assert fresh.table_columns("trials") == migrated
            assert fresh.index_columns("idx_trials_condition") == migrated_idx

    def test_v4_database_migrates_through_both_rebuilds(self, tmp_path: Path) -> None:
        path = tmp_path / "v4.db"
        conn = sqlite3.connect(path)
        try:
            conn.executescript(v4_schema_sql())
            conn.execute("PRAGMA user_version = 4")
            conn.commit()
        finally:
            conn.close()
        with ResultRepository(path) as repo:
            assert repo.migrate() == [5, 6, 7, 8, 9, 10, 11, 12, 13]
            assert repo.schema_version() == 13
            run_id = repo.create_run(make_run())
            for i, arm in enumerate(("base", "rto_low", "tlp_floor_c", "tlp_floor_cs", "ack_hold", "delack_srv")):
                repo.insert_trial(make_trial(run_id, repetition_index=i, recovery_arm=arm))
            migrated = repo.table_columns("trials")
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            assert fresh.table_columns("trials") == migrated

    def test_forced_drop_trials_are_excluded_from_condition_readers(self, repo: ResultRepository,
                                                                    run_id: int) -> None:
        repo.insert_trial(make_trial(run_id, repetition_index=0, drop_target="none", handshake_ns=1))
        repo.insert_trial(make_trial(run_id, repetition_index=1, drop_target="ch_seg2", handshake_ns=2,
                                     profile_id="dropprofile1"))
        for fetch in (repo.fetch_metric_rows, repo.fetch_arm_rows, repo.fetch_boundary_rows):
            assert [r.values["handshake_ns"] for r in fetch(run_id, ("handshake_ns",))] == [1], fetch.__name__
        assert len(repo.fetch_trials(run_id)) == 2
        assert [(r.handshake_ns, r.drop_target) for r in repo.fetch_first_flight_rows(run_id)] == [(1, "none")]
        every = repo.fetch_first_flight_rows(run_id, include_forced_drops=True)
        assert [(r.handshake_ns, r.drop_target) for r in every] == [(1, "none"), (2, "ch_seg2")]
        assert len(repo.conditions(run_id)) == 1

    def test_conditions_omit_a_cell_that_only_has_forced_drops(self, repo: ResultRepository, run_id: int) -> None:
        repo.insert_trial(make_trial(run_id, repetition_index=0, drop_target="srv_tail", profile_id="dropprofile2"))
        assert repo.conditions(run_id) == []


class TestMigrationV7:
    """Schema v7 (DESIGN §13.42): the tail-guard columns and the guard arms, alone and combined (rebuild)."""

    GUARD_ARMS = ("tail_guard", "tail_guard_rto_low", "tail_guard_tlp_floor_c", "tail_guard_tlp_floor_cs",
                  "tail_guard_ack_hold", "tail_guard_delack_srv")

    def test_the_v10_check_admits_exactly_the_profiles_arms(self) -> None:
        from pqbench.profiles import RecoveryArm
        assert V12_CHECK in ResultRepository.schema_sql()
        assert V12_CHECK == "CHECK (recovery_arm IN (" + ",".join(f"'{a.value}'" for a in RecoveryArm) + "))"

    def test_v6_database_migrates_rebuilding_the_check(self, tmp_path: Path) -> None:
        path = write_v6_database(tmp_path / "v6.db")
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 6 and repo.needs_migration
            [trial] = repo.fetch_trials(1)
            assert trial.guard_records_sent is None and trial.drop_target == make_trial(1).drop_target
            assert repo.fetch_metric_rows(1, ("handshake_ns", "guard_records_sent"))
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="migrate-db"):
                repo.insert_trial(make_trial(1, repetition_index=7))
            assert repo.migrate() == [7, 8, 9, 10, 11, 12, 13]
            assert repo.schema_version() == 13 and not repo.needs_migration
            [old] = repo.fetch_trials(1)
            assert old.trial_id == 1 and old.tail_guard_variant is None
            # the v5 and v6 arms survive the third rebuild; every guard arm is admitted
            repo.insert_trial(make_trial(1, repetition_index=5, recovery_arm="ack_hold", server_acks_withheld=1))
            for i, arm in enumerate(self.GUARD_ARMS, start=10):
                tid = repo.insert_trial(make_trial(1, repetition_index=i, recovery_arm=arm,
                                                   tail_guard_variant="guard_ccs", guard_records_sent=1))
                got = repo.fetch_trial(tid)
                assert got.recovery_arm == arm and got.guard_records_sent == 1
            with pytest.raises(StorageError, match="CHECK"):
                repo.insert_trial(make_trial(1, repetition_index=99, recovery_arm="tail_guard+ack_hold"))
            migrated = repo.table_columns("trials")
            migrated_idx = repo.index_columns("idx_trials_condition")
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            assert fresh.table_columns("trials") == migrated
            assert fresh.index_columns("idx_trials_condition") == migrated_idx


class TestMigrationV8:
    """Schema v8 (DESIGN §13.44): a CHECK-only step admitting ack_hold_tlp_floor_cs (alone and guarded)."""

    @staticmethod
    def write_v7(path: Path) -> Path:
        conn = sqlite3.connect(path)
        try:
            current = v9_schema_sql()
            assert current.count(V9_CHECK) == 1
            conn.executescript(current.replace(V9_CHECK, V7_CHECK))
            conn.execute("PRAGMA user_version = 7")
            conn.commit()
        finally:
            conn.close()
        return path

    def test_v7_database_is_readable_refuses_writes_and_migrates(self, tmp_path: Path) -> None:
        path = self.write_v7(tmp_path / "v7.db")
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 7 and repo.needs_migration
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="migrate-db"):
                repo.create_run(make_run())
            assert repo.migrate() == [8, 9, 10, 11, 12, 13]
            assert repo.schema_version() == 13 and not repo.needs_migration
            assert repo.migrate() == []
            run_id = repo.create_run(make_run())
            for i, arm in enumerate(("ack_hold_tlp_floor_cs", "tail_guard_ack_hold_tlp_floor_cs", "tail_guard_ack_hold")):
                tid = repo.insert_trial(make_trial(run_id, repetition_index=i, recovery_arm=arm))
                assert repo.fetch_trial(tid).recovery_arm == arm
            migrated = repo.table_columns("trials")
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            assert fresh.table_columns("trials") == migrated


class TestMigrationV9:
    """Schema v9 (DESIGN §13.45): a CHECK-only step admitting ack_hold2 (alone and guarded)."""

    def test_v8_database_migrates_and_admits_ack_hold2(self, tmp_path: Path) -> None:
        path = tmp_path / "v8.db"
        conn = sqlite3.connect(path)
        try:
            current = v9_schema_sql()
            assert current.count(V9_CHECK) == 1
            conn.executescript(current.replace(V9_CHECK, V8_CHECK))
            conn.execute("PRAGMA user_version = 8")
            conn.commit()
        finally:
            conn.close()
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 8 and repo.needs_migration
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="migrate-db"):
                repo.create_run(make_run())
            assert repo.migrate() == [9, 10, 11, 12, 13]
            run_id = repo.create_run(make_run())
            for i, arm in enumerate(("ack_hold2", "tail_guard_ack_hold2", "ack_hold_tlp_floor_cs")):
                tid = repo.insert_trial(make_trial(run_id, repetition_index=i, recovery_arm=arm))
                assert repo.fetch_trial(tid).recovery_arm == arm


class TestMigrationV10:
    """Schema v10 (DESIGN §13.47): the srv_trailer arm and its five evidence columns."""

    def test_v9_database_migrates_adds_the_trailer_columns_and_admits_srv_trailer(self, tmp_path: Path) -> None:
        from pqbench.storage.repository import V10_TRIAL_COLUMNS
        assert MIGRATIONS[9].added_columns["trials"] == frozenset(V10_TRIAL_COLUMNS)
        path = tmp_path / "v9.db"
        conn = sqlite3.connect(path)
        try:
            conn.executescript(v9_schema_sql())
            conn.execute("PRAGMA user_version = 9")
            conn.commit()
        finally:
            conn.close()
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 9 and repo.needs_migration
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="migrate-db"):
                repo.create_run(make_run())
            assert repo.migrate() == [10, 11, 12, 13]
            run_id = repo.create_run(make_run())
            tid = repo.insert_trial(make_trial(run_id, repetition_index=0, recovery_arm="srv_trailer",
                                               srv_trailer_records=1, srv_trailer_bytes=23,
                                               srv_trailer_eor_writes=2, srv_trailer_wire_records=1,
                                               srv_trailer_wire_frames=1))
            got = repo.fetch_trial(tid)
            assert got.recovery_arm == "srv_trailer"
            assert (got.srv_trailer_records, got.srv_trailer_bytes, got.srv_trailer_eor_writes,
                    got.srv_trailer_wire_records, got.srv_trailer_wire_frames) == (1, 23, 2, 1, 1)
            migrated = repo.table_columns("trials")
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            assert fresh.table_columns("trials") == migrated


class TestMigrationV11:
    """Schema v11 (DESIGN §13.48): the iw_fit arms and ``trials.server_initcwnd``."""

    def _v10_db(self, path: Path) -> None:
        conn = sqlite3.connect(path)
        try:
            conn.executescript(v10_schema_sql())
            conn.execute("PRAGMA user_version = 10")
            conn.commit()
        finally:
            conn.close()

    def test_v10_database_migrates_adds_the_column_and_admits_the_iw_fit_arms(self, tmp_path: Path) -> None:
        from pqbench.storage.repository import V11_TRIAL_COLUMNS
        assert MIGRATIONS[10].added_columns["trials"] == frozenset(V11_TRIAL_COLUMNS) == {"server_initcwnd"}
        path = tmp_path / "v10.db"
        self._v10_db(path)
        with ResultRepository.open_read_only(path) as repo:
            assert repo.schema_version() == 10 and repo.needs_migration
        with ResultRepository(path) as repo:
            with pytest.raises(StorageError, match="migrate-db"):
                repo.create_run(make_run())
            assert repo.migrate() == [11, 12, 13]
            run_id = repo.create_run(make_run())
            for i, (arm, iw) in enumerate((("iw_fit", 14), ("iw_fit_ack_hold2", 15), ("iw_fit_srv_trailer", 16), ("base", 10))):
                tid = repo.insert_trial(make_trial(run_id, repetition_index=i, recovery_arm=arm, server_initcwnd=iw))
                got = repo.fetch_trial(tid)
                assert (got.recovery_arm, got.server_initcwnd) == (arm, iw)
            tid = repo.insert_trial(make_trial(run_id, repetition_index=9))
            assert repo.fetch_trial(tid).server_initcwnd is None
            migrated = repo.table_columns("trials")
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            assert fresh.table_columns("trials") == migrated

    @pytest.mark.parametrize("bad", [0, -3, 1001])
    def test_server_initcwnd_is_checked_in_a_fresh_and_a_migrated_database(self, tmp_path: Path, bad: int) -> None:
        with ResultRepository(tmp_path / "fresh.db") as fresh:
            fresh.init_schema()
            run_id = fresh.create_run(make_run())
            with pytest.raises(StorageError, match="CHECK constraint"):
                fresh.insert_trial(make_trial(run_id, repetition_index=0, server_initcwnd=bad))
        path = tmp_path / "v10.db"
        self._v10_db(path)
        with ResultRepository(path) as repo:
            repo.migrate()
            run_id = repo.create_run(make_run())
            with pytest.raises(StorageError, match="CHECK constraint"):
                repo.insert_trial(make_trial(run_id, repetition_index=0, server_initcwnd=bad))


class TestRuns:
    def test_round_trip_every_column(self, repo: ResultRepository) -> None:
        run = make_run(
            finished_at="2026-09-19T18:00:00Z", notes="hello", status="finished", provider_name="aws-lc-rs",
            wsl_version="2.5", python_version="3.14.4", tcpdump_version="4.99.6", ac_power="unknown",
            initcwnd=10, capture_point="veth-c-post-qdisc", timestamp_precision="nano",
            loss_model="per_direction", delay_model="rtt_split_half_per_direction", plan_seed=12345,
            cert_profiles_json='{"mldsa44": {"available": true, "reason": null}}', pqbench_version="0.1.0",
        )
        for f in fields(Run):
            if f.name != "run_id":
                assert getattr(run, f.name) is not None, f"factory left {f.name} unset"
        rid = repo.create_run(run)
        fetched = repo.get_run(rid)
        assert fetched == run.with_id(rid)
        assert fetched.run_id == rid

    def test_defaults_match_schema_defaults(self, repo: ResultRepository) -> None:
        rid = repo.create_run(make_run())
        run = repo.get_run(rid)
        assert run.status == "running"
        assert run.notes == ""
        assert run.provider_name == "aws-lc-rs"
        assert run.capture_point == "veth-c-post-qdisc"
        assert run.timestamp_precision == "nano"
        assert run.loss_model == "per_direction"
        assert run.delay_model == "rtt_split_half_per_direction"
        assert run.cert_profiles_json == "{}"
        assert run.finished_at is None

    def test_list_runs_newest_first(self, repo: ResultRepository) -> None:
        ids = [repo.create_run(make_run(git_commit=f"c{i}")) for i in range(3)]
        assert [r.run_id for r in repo.list_runs()] == ids[::-1]
        assert repo.has_run(ids[0]) and not repo.has_run(999)

    def test_get_run_missing(self, repo: ResultRepository) -> None:
        with pytest.raises(StorageError):
            repo.get_run(999)

    def test_finish_reopen_and_notes(self, repo: ResultRepository, run_id: int) -> None:
        repo.finish_run(run_id, status="aborted", notes_append="RTT_OUT_OF_TOLERANCE")
        run = repo.get_run(run_id)
        assert run.status == "aborted"
        assert run.notes == "RTT_OUT_OF_TOLERANCE"
        assert run.finished_at is not None and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", run.finished_at)

        repo.reopen_run(run_id)
        run = repo.get_run(run_id)
        assert run.status == "running" and run.finished_at is None

        repo.finish_run(run_id, status="finished", finished_at="2026-09-19T19:00:00Z", notes_append="done")
        run = repo.get_run(run_id)
        assert run.finished_at == "2026-09-19T19:00:00Z"
        assert run.notes == "RTT_OUT_OF_TOLERANCE\ndone"

        repo.update_run_notes(run_id, "replaced")
        assert repo.get_run(run_id).notes == "replaced"

    def test_run_mutations_on_missing_run_raise(self, repo: ResultRepository) -> None:
        with pytest.raises(StorageError):
            repo.finish_run(999, status="finished")
        with pytest.raises(StorageError):
            repo.reopen_run(999)
        with pytest.raises(StorageError):
            repo.update_run_notes(999, "x")

    def test_invalid_status_rejected(self, repo: ResultRepository, run_id: int) -> None:
        with pytest.raises(StorageError):
            repo.finish_run(run_id, status="done")
        with pytest.raises(StorageError, match="reopen_run"):
            repo.finish_run(run_id, status="running")  # would stamp finished_at on a running row
        run = repo.get_run(run_id)
        assert run.status == "running" and run.finished_at is None
        with pytest.raises(StorageError):
            repo.create_run(make_run(status="weird"))
        assert not repo.in_transaction


# --- trials -------------------------------------------------------------------------------------

class TestTrials:
    def test_round_trip_every_column(self, repo: ResultRepository, run_id: int) -> None:
        trial = full_trial(run_id)
        for f in fields(Trial):
            if f.name != "trial_id":
                assert getattr(trial, f.name) is not None, f"factory left {f.name} unset"
        tid = repo.insert_trial(trial)
        fetched = repo.fetch_trial(tid)
        assert fetched == trial.with_id(tid)
        assert fetched.trial_id == tid
        assert fetched.offered_groups == (4588, 29)
        assert fetched.capture_issues == ("CAP_FOREIGN_FRAMES", "NO_CLOSE")
        assert isinstance(fetched.capture_ok, bool) and isinstance(fetched.is_warmup, bool)
        assert [t.trial_id for t in repo.fetch_trials(run_id)] == [tid]

    def test_minimal_round_trip_nulls(self, repo: ResultRepository, run_id: int) -> None:
        trial = make_trial(run_id)
        tid = repo.insert_trial(trial)
        fetched = repo.fetch_trial(tid)
        assert fetched == trial.with_id(tid)
        assert fetched.handshake_ns is None and fetched.capture_ok is None
        assert fetched.capture_issues == () and fetched.offered_groups == ()
        assert fetched.pcap_path is None

    def test_to_row_encodes_bools_and_json(self, run_id: int) -> None:
        row = make_trial(run_id, is_warmup=True, success=False, capture_ok=False,
                         capture_issues=["HRR", "CAP_EMPTY"], offered_groups=[4588]).to_row()
        assert row["is_warmup"] == 1 and row["success"] == 0 and row["capture_ok"] == 0
        assert row["capture_issues"] == '["HRR","CAP_EMPTY"]'
        assert row["offered_groups"] == "[4588]"
        assert row["trial_id"] is None
        assert set(row) == set(column_names(Trial))

    def test_model_coercions(self, run_id: int) -> None:
        trial = make_trial(run_id, is_warmup=1, success=0, capture_issues=["X"], pcap_path=Path("a/b.pcap"))
        assert trial.is_warmup is True and trial.success is False
        assert trial.capture_issues == ("X",)
        assert trial.pcap_path == "a/b.pcap"
        assert trial.cell_key == (PROFILE_A, "hybrid", "ecdsa_p256", 1, "base")
        assert trial.trial_key == (PROFILE_A, "hybrid", "ecdsa_p256", 1, "base", 0)

    def test_json_fields_reject_bare_strings(self, run_id: int) -> None:
        # a bare str must neither explode into one item per character nor be accepted as a 1-tuple
        with pytest.raises(TypeError, match="capture_issues"):
            make_trial(run_id, capture_issues="CAP_EMPTY")
        with pytest.raises(TypeError, match="offered_groups"):
            make_trial(run_id, offered_groups="29")
        with pytest.raises(TypeError):
            make_trial(run_id, capture_issues=b"CAP_EMPTY")
        with pytest.raises(TypeError):
            make_trial(run_id, offered_groups=bytearray(b"29"))
        # other sequences still coerce to tuples
        assert make_trial(run_id, capture_issues=["CAP_EMPTY"]).capture_issues == ("CAP_EMPTY",)
        assert make_trial(run_id, offered_groups=iter([29])).offered_groups == (29,)
        assert make_trial(run_id, offered_groups=None).offered_groups == ()

    def test_insert_commits_immediately(self, repo: ResultRepository, run_id: int, db_path: Path) -> None:
        repo.insert_trial(make_trial(run_id))
        assert not repo.in_transaction
        with ResultRepository(db_path) as other:
            assert other.count_trials(run_id) == 1
            assert other.completed_trial_keys(run_id) == {(PROFILE_A, "hybrid", "ecdsa_p256", 1, "base", 0)}

    def test_unique_violation_raises_and_connection_stays_usable(self, repo: ResultRepository, run_id: int) -> None:
        repo.insert_trial(make_trial(run_id))
        with pytest.raises(StorageError) as excinfo:
            repo.insert_trial(make_trial(run_id, success=False))
        assert "hybrid" in str(excinfo.value)
        assert not repo.in_transaction
        repo.insert_trial(make_trial(run_id, repetition_index=1))
        assert repo.count_trials(run_id) == 2

    def test_fetch_trial_missing(self, repo: ResultRepository) -> None:
        with pytest.raises(StorageError):
            repo.fetch_trial(12345)

    def test_resume_keys_count_failures_as_completed(self, repo: ResultRepository, run_id: int) -> None:
        ok = make_trial(run_id, repetition_index=0)
        failed = make_trial(run_id, repetition_index=1, success=False, error_kind="timeout", error_message="boom")
        warm = make_trial(run_id, repetition_index=2, is_warmup=True)
        for t in (ok, failed, warm):
            repo.insert_trial(t)
        expected = {ok.trial_key, failed.trial_key, warm.trial_key}
        assert repo.completed_trial_keys(run_id) == expected
        assert repo.completed_trial_keys(run_id) == trial_keys([ok, failed, warm])
        assert repo.has_trial(run_id, failed.trial_key)
        assert repo.has_trial(run_id, warm.trial_key)
        assert not repo.has_trial(run_id, (PROFILE_A, "hybrid", "ecdsa_p256", 1, "base", 3))
        # the same cell in the OTHER arm is a DIFFERENT trial: without recovery_arm in the key the
        # two arms of a cell would collide on the UNIQUE constraint (schema v3)
        assert not repo.has_trial(run_id, (PROFILE_A, "hybrid", "ecdsa_p256", 1, "rto_low", 0))
        assert not repo.has_trial(run_id, (PROFILE_A, "classical", "ecdsa_p256", 1, "base", 0))
        other_run = repo.create_run(make_run())
        assert repo.completed_trial_keys(other_run) == set()
        assert not repo.has_trial(other_run, ok.trial_key)

    def test_fetch_trials_filters(self, repo: ResultRepository, run_id: int) -> None:
        rows = [
            make_trial(run_id, repetition_index=0, is_warmup=True),
            make_trial(run_id, repetition_index=1),
            make_trial(run_id, repetition_index=2, success=False, error_kind="tls"),
            make_trial(run_id, repetition_index=3),
            make_trial(run_id, repetition_index=0, kex_group="classical"),
            make_trial(run_id, repetition_index=0, kex_group="classical", cert_profile="mldsa44"),
        ]
        ids = [repo.insert_trial(t) for t in rows]

        default = repo.fetch_trials(run_id)
        assert [t.trial_id for t in default] == ids[1:]  # warm-up excluded, insertion order kept
        assert all(not t.is_warmup for t in default)
        assert len(repo.fetch_trials(run_id, include_warmup=True)) == 6
        assert [t.trial_id for t in repo.fetch_trials(run_id, only_success=True)] == [ids[1], ids[3], ids[4], ids[5]]
        assert [t.trial_id for t in repo.fetch_trials(run_id, kex_group="classical")] == [ids[4], ids[5]]
        assert [t.trial_id for t in repo.fetch_trials(run_id, kex_group="classical", cert_profile="mldsa44")] == [ids[5]]
        assert [t.trial_id for t in repo.fetch_trials(run_id, include_warmup=True, kex_group="hybrid")] == ids[:4]
        assert repo.fetch_trials(run_id + 100) == []

    def test_count_and_failure_summary(self, repo: ResultRepository, run_id: int) -> None:
        repo.insert_trial(make_trial(run_id, repetition_index=0))
        repo.insert_trial(make_trial(run_id, repetition_index=1, success=False, error_kind="timeout"))
        repo.insert_trial(make_trial(run_id, repetition_index=2, success=False, error_kind="timeout"))
        repo.insert_trial(make_trial(run_id, repetition_index=3, success=False, error_kind="config"))
        repo.insert_trial(make_trial(run_id, repetition_index=4, success=False))
        assert repo.count_trials(run_id) == 5
        assert repo.trial_failure_summary(run_id) == {"config": 1, "timeout": 2, "unknown": 1}
        assert repo.trial_failure_summary(run_id + 1) == {}


# --- packets ------------------------------------------------------------------------------------

class TestPackets:
    def test_round_trip_and_ordering(self, repo: ResultRepository, run_id: int) -> None:
        tid = repo.insert_trial(make_trial(run_id))
        packets = [
            make_packet(0, 2, payload_len=1448, tcp_flags=0x18, rel_seq=1, is_out_of_order=True, is_dup_ack=False),
            make_packet(0, 0, is_retransmit=True),
            make_packet(0, 1),
        ]
        assert repo.insert_packets(tid, packets) == 3
        assert not repo.in_transaction
        fetched = repo.fetch_packets(tid)
        assert [p.sequence for p in fetched] == [0, 1, 2]
        assert all(p.trial_id == tid for p in fetched)  # re-parented onto the stored trial
        assert all(isinstance(p.packet_id, int) for p in fetched)
        by_seq = {p.sequence: p for p in fetched}
        assert by_seq[0] == packets[1].with_trial_id(tid).with_id(by_seq[0].packet_id)
        assert by_seq[2] == packets[0].with_trial_id(tid).with_id(by_seq[2].packet_id)
        assert by_seq[2].is_out_of_order is True and by_seq[2].is_dup_ack is False
        assert by_seq[1].is_out_of_order is None and by_seq[1].payload_len is None
        assert by_seq[0].is_retransmit is True
        assert repo.count_packets(tid) == 3
        assert repo.fetch_packets(tid + 1) == []

    def test_empty_batch(self, repo: ResultRepository, run_id: int) -> None:
        tid = repo.insert_trial(make_trial(run_id))
        assert repo.insert_packets(tid, []) == 0
        assert repo.count_packets(tid) == 0

    def test_batch_is_one_transaction(self, repo: ResultRepository, run_id: int) -> None:
        tid = repo.insert_trial(make_trial(run_id))
        bad = [make_packet(tid, 0), make_packet(tid, 1, size_bytes=None), make_packet(tid, 2)]
        with pytest.raises(StorageError):
            repo.insert_packets(tid, bad)
        assert repo.count_packets(tid) == 0
        assert not repo.in_transaction
        assert repo.insert_packets(tid, [make_packet(tid, 0)]) == 1

    def test_direction_validated(self) -> None:
        with pytest.raises(ValueError):
            make_packet(1, 0, direction="both")

    def test_positional_construction(self) -> None:
        p = PacketRecord(None, 7, 3, "s2c", 1514, 123, True)
        assert p.trial_id == 7 and p.is_retransmit is True and p.payload_len is None
        row = p.to_row()
        assert row["is_retransmit"] == 1 and row["is_out_of_order"] is None


# --- profile verifications ----------------------------------------------------------------------

class TestProfileVerifications:
    def test_round_trip_every_column(self, repo: ResultRepository, run_id: int) -> None:
        v = make_verification(
            run_id, ok=False, reason="median 25.0 ms vs configured 50 ms", ping_sent=20, ping_received=20,
            ping_loss_pct=0.0, rtt_min_ms=24.8, rtt_avg_ms=25.0, rtt_max_ms=25.4, rtt_mdev_ms=0.1,
            rtt_median_ms=25.0, rtt_p95_ms=25.3, rtt_quantum_ms=0.1, loss_probe_sent=1000, loss_probe_received=980,
            loss_probe_loss_pct=2.0, expected_e2e_loss_pct=1.99, ping_output="PING ...",
        )
        for f in fields(ProfileVerification):
            if f.name != "verification_id":
                assert getattr(v, f.name) is not None, f"factory left {f.name} unset"
        vid = repo.insert_profile_verification(v)
        fetched = repo.fetch_profile_verifications(run_id)
        assert fetched == [v.with_id(vid)]
        assert fetched[0].ok is False

    def test_ordering_and_nan_reads_back_as_none(self, repo: ResultRepository, run_id: int) -> None:
        first = repo.insert_profile_verification(make_verification(run_id, profile_id=PROFILE_A))
        second = repo.insert_profile_verification(
            make_verification(run_id, profile_id=PROFILE_B, rtt_median_ms=math.nan, ping_received=0)
        )
        rows = repo.fetch_profile_verifications(run_id)
        assert [r.verification_id for r in rows] == [first, second]
        assert rows[1].rtt_median_ms is None  # SQLite stores NaN as NULL
        assert repo.fetch_profile_verifications(run_id + 1) == []


# --- aggregation inputs -------------------------------------------------------------------------

def _populate_grid(repo: ResultRepository, run_id: int) -> None:
    """2 profiles x 2 kex; per cell: 1 warm-up, 2 successes, 1 failure."""
    for latency, profile in ((0.0, PROFILE_A), (50.0, PROFILE_B)):
        for kex in ("classical", "hybrid"):
            base = {"profile_id": profile, "latency_ms": latency, "configured_rtt_ms": latency, "kex_group": kex}
            repo.insert_trial(make_trial(run_id, repetition_index=0, is_warmup=True, handshake_ns=1, **base))
            repo.insert_trial(make_trial(run_id, repetition_index=1, handshake_ns=10_000_000, packet_count_c2s=4, **base))
            repo.insert_trial(make_trial(run_id, repetition_index=2, handshake_ns=12_000_000, **base))
            repo.insert_trial(make_trial(run_id, repetition_index=3, success=False, error_kind="timeout", **base))


class TestAggregation:
    def test_fetch_metric_rows_shape_and_exclusions(self, repo: ResultRepository, run_id: int) -> None:
        _populate_grid(repo, run_id)
        rows = repo.fetch_metric_rows(run_id, ["handshake_ns", "packet_count_c2s"])
        assert len(rows) == 8  # 4 cells x 2 measured successes; warm-ups and failures excluded
        for row in rows:
            assert isinstance(row, MetricRow) and isinstance(row, tuple) and len(row) == 7
            latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth, values = row
            assert latency_ms in (0.0, 50.0) and loss_pct == 0.0 and jitter_ms == 0.0
            assert kex_group in ("classical", "hybrid") and cert_profile == "ecdsa_p256" and chain_depth == 1
            assert set(values) == {"handshake_ns", "packet_count_c2s"}
            assert values["handshake_ns"] in (10_000_000, 12_000_000)
            assert row.values is values and row.kex_group == kex_group
        assert sorted(r.values["packet_count_c2s"] for r in rows if r.values["packet_count_c2s"] is not None) == [4, 4, 4, 4]
        assert sum(1 for r in rows if r.values["packet_count_c2s"] is None) == 4
        assert repo.fetch_metric_rows(run_id + 1, ["handshake_ns"]) == []

    def test_fetch_metric_rows_dedupes_and_accepts_empty(self, repo: ResultRepository, run_id: int) -> None:
        _populate_grid(repo, run_id)
        rows = repo.fetch_metric_rows(run_id, ["total_ns", "total_ns", "capture_ok"])
        assert list(rows[0].values) == ["total_ns", "capture_ok"]
        assert all(r.values == {} for r in repo.fetch_metric_rows(run_id, []))

    @pytest.mark.parametrize(
        "bad",
        [
            ["drop table trials"],
            ["handshake_ns; DROP TABLE trials; --"],
            ["handshake_ns, success"],
            ["trial_id"],
            ["run_id"],
            ["is_warmup"],
            ["success"],
            ["kex_group"],
            ["nonexistent"],
            [42],
            "handshake_ns",
        ],
    )
    def test_fetch_metric_rows_rejects_non_allowlisted(self, repo: ResultRepository, run_id: int, bad: Any) -> None:
        with pytest.raises(ValueError):
            repo.fetch_metric_rows(run_id, bad)
        assert repo.table_names() == ["packets", "profile_verifications", "runs", "trials"]

    def test_validate_metrics_static(self) -> None:
        assert ResultRepository.validate_metrics(["handshake_ns", "bytes_c2s", "handshake_ns"]) == ("handshake_ns", "bytes_c2s")
        with pytest.raises(ValueError):
            ResultRepository.validate_metrics(["error_message"])

    def test_conditions_sorted_distinct(self, repo: ResultRepository, run_id: int) -> None:
        _populate_grid(repo, run_id)
        repo.insert_trial(make_trial(run_id, profile_id="ffffffffffff", latency_ms=20.0, loss_pct=1.0,
                                     configured_rtt_ms=20.0, kex_group="pq_only", cert_profile="mldsa44",
                                     chain_depth=2, is_warmup=True))
        assert repo.conditions(run_id) == [
            (0.0, 0.0, 0.0, "classical", "ecdsa_p256", 1),
            (0.0, 0.0, 0.0, "hybrid", "ecdsa_p256", 1),
            (20.0, 1.0, 0.0, "pq_only", "mldsa44", 2),
            (50.0, 0.0, 0.0, "classical", "ecdsa_p256", 1),
            (50.0, 0.0, 0.0, "hybrid", "ecdsa_p256", 1),
        ]
        assert repo.conditions(run_id + 1) == []


# --- helpers ------------------------------------------------------------------------------------

def test_iso_utc_now_format() -> None:
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", iso_utc_now())


def test_run_with_id_and_row_symmetry() -> None:
    run = make_run()
    assert run.run_id is None
    assert run.with_id(5).run_id == 5
    assert Run.from_row(run.to_row()) == run
    trial = full_trial(1)
    assert Trial.from_row(trial.to_row()) == trial


# --- live monitor: read-only opening (DASHBOARD-DESIGN.md §2.1) ----------------------------------

#: Every write method, as ``(name, call)``, that a read-only repository must refuse.
READ_ONLY_REFUSED_WRITES: tuple[tuple[str, Callable[[ResultRepository], object]], ...] = (
    ("init_schema", lambda r: r.init_schema()),
    ("create_run", lambda r: r.create_run(make_run())),
    ("finish_run", lambda r: r.finish_run(1, status="finished")),
    ("reopen_run", lambda r: r.reopen_run(1)),
    ("update_run_notes", lambda r: r.update_run_notes(1, "note")),
    ("insert_trial", lambda r: r.insert_trial(make_trial(1))),
    ("insert_packets", lambda r: r.insert_packets(1, [make_packet(1, 0)])),
    ("insert_profile_verification", lambda r: r.insert_profile_verification(make_verification(1))),
)


def _sidecars(path: Path) -> list[str]:
    """Names of every file sqlite may have left next to the database (journal, WAL, SHM)."""
    return sorted(p.name for p in path.parent.iterdir() if p.name != path.name)


@pytest.fixture
def populated_ro(synthetic_populated_db: Path) -> Iterator[ResultRepository]:
    """A read-only repository over the ``synthetic_populated_db`` fixture (72 trials, one finished run)."""
    repository = ResultRepository.open_read_only(synthetic_populated_db)
    try:
        yield repository
    finally:
        repository.close()


class TestReadOnlyOpening:
    def test_reads_the_fixture_without_changing_it(self, synthetic_populated_db: Path,
                                                   populated_ro: ResultRepository) -> None:
        assert populated_ro.is_read_only is True
        assert populated_ro.pragmas() == {"journal_mode": "delete", "foreign_keys": True}
        runs = populated_ro.list_runs()
        assert [r.run_id for r in runs] == [1]
        assert runs[0].status == "finished"
        assert populated_ro.count_trials(1) == 72
        assert _sidecars(synthetic_populated_db) == []

    def test_a_writable_repository_is_not_read_only(self, repo: ResultRepository) -> None:
        assert repo.is_read_only is False

    @pytest.mark.parametrize(("name", "call"), READ_ONLY_REFUSED_WRITES, ids=[n for n, _ in READ_ONLY_REFUSED_WRITES])
    def test_write_methods_are_refused_before_the_connection_is_touched(
        self, synthetic_populated_db: Path, name: str,
        call: Callable[[ResultRepository], object],
    ) -> None:
        with ResultRepository.open_read_only(synthetic_populated_db) as repository:
            with pytest.raises(StorageError) as excinfo:
                call(repository)
            assert "read-only" in str(excinfo.value)
            assert name in str(excinfo.value)
            assert repository.is_open is False
        assert _sidecars(synthetic_populated_db) == []

    def test_missing_file_raises_the_typed_error_and_creates_nothing(self, tmp_path: Path) -> None:
        missing = tmp_path / "nope.db"
        repository = ResultRepository.open_read_only(missing)
        with pytest.raises(DatabaseMissingError) as excinfo:
            repository.latest_run_id()
        assert str(missing) in str(excinfo.value)
        assert not missing.exists()
        assert repository.is_open is False

    def test_a_database_appearing_later_is_picked_up_by_the_same_repository(self, tmp_path: Path) -> None:
        path = tmp_path / "late.db"
        reader = ResultRepository.open_read_only(path)
        with pytest.raises(DatabaseMissingError):
            reader.latest_run_id()
        with ResultRepository(path) as writer:
            writer.init_schema()
            assert reader.latest_run_id() is None
            run_id = writer.create_run(make_run())
        assert reader.latest_run_id() == run_id
        reader.close()

    def test_memory_database_cannot_be_opened_read_only(self) -> None:
        with pytest.raises(ValueError, match="in-memory"):
            ResultRepository.open_read_only(":memory:").latest_run_id()

    def test_retry_configuration_is_validated(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="busy_retries"):
            ResultRepository(tmp_path / "x.db", busy_retries=-1)
        with pytest.raises(ValueError, match="backoff_s"):
            ResultRepository(tmp_path / "x.db", backoff_s=-0.1)

    def test_typed_errors_are_storage_errors(self) -> None:
        for error in (DatabaseMissingError, DatabaseBusyError):
            assert issubclass(error, StorageError)
            assert issubclass(error, PqbenchError)

    def test_new_names_are_exported(self) -> None:
        for name in ("DatabaseBusyError", "DatabaseMissingError", "ProfileCount", "RunCounts"):
            assert name in storage_package.__all__
            assert getattr(storage_package, name) is not None

    def test_a_locked_database_raises_database_busy_after_the_retries(self, tmp_path: Path) -> None:
        path = tmp_path / "locked.db"
        with ResultRepository(path) as writer:
            writer.init_schema()
            writer.create_run(make_run())
        holder = sqlite3.connect(str(path), timeout=0.05, isolation_level=None)
        reader = ResultRepository.open_read_only(path, timeout_s=0.05, busy_retries=2, backoff_s=0.01)
        try:
            holder.execute("BEGIN EXCLUSIVE")
            started = time.monotonic()
            with pytest.raises(DatabaseBusyError) as excinfo:
                reader.latest_run_id()
            elapsed = time.monotonic() - started
            assert "3 attempt(s)" in str(excinfo.value)
            assert elapsed < 2.0
            holder.execute("COMMIT")
            assert reader.latest_run_id() == 1
        finally:
            holder.close()
            reader.close()

    def test_a_busy_read_retries_until_the_writer_commits(self, tmp_path: Path) -> None:
        path = tmp_path / "busy.db"
        with ResultRepository(path) as writer:
            writer.init_schema()
            writer.create_run(make_run())
        locked = threading.Event()
        failed: list[BaseException] = []

        def hold_and_release() -> None:
            """Hold an EXCLUSIVE write transaction for 200 ms, as the sweep does while committing."""
            connection = sqlite3.connect(str(path), timeout=5.0, isolation_level=None)
            try:
                connection.execute("BEGIN EXCLUSIVE")
                locked.set()
                time.sleep(0.2)
                connection.execute("COMMIT")
            except BaseException as exc:  # noqa: BLE001 - reported in the main thread
                failed.append(exc)
                locked.set()
            finally:
                connection.close()

        thread = threading.Thread(target=hold_and_release, name="pqbench-test-writer", daemon=True)
        thread.start()
        try:
            assert locked.wait(5.0)
            reader = ResultRepository.open_read_only(path, timeout_s=0.02, busy_retries=6, backoff_s=0.05)
            started = time.monotonic()
            try:
                assert reader.latest_run_id() == 1
            finally:
                reader.close()
            assert time.monotonic() - started < 5.0
        finally:
            thread.join(timeout=5.0)
        assert not thread.is_alive()
        assert failed == []


class TestReadSnapshot:
    """``read_snapshot`` groups reads into one deferred, rollback-only transaction (§2.1)."""

    def test_a_concurrent_commit_cannot_land_inside_the_block(self, tmp_path: Path) -> None:
        """A writer's commit waits for the snapshot, so two reads inside it cannot disagree.

        The journal mode is ``DELETE``, so the reader's SHARED lock holds off the writer's
        EXCLUSIVE commit; the point of the block is exactly that no commit can slip between two
        of its reads.  The writer runs in its own thread with its own repository (a repository is
        not shared between threads) and a 10 s busy timeout, so it waits rather than fails.
        """
        path = tmp_path / "snapshot.db"
        with ResultRepository(path) as setup:
            setup.init_schema()
            run_id = setup.create_run(make_run())
            setup.insert_trial(make_trial(run_id))
        committed = threading.Event()
        failed: list[BaseException] = []

        def write_second_trial() -> None:
            try:
                with ResultRepository(path, timeout_s=10.0) as writer:
                    writer.insert_trial(make_trial(run_id, repetition_index=1))
            except BaseException as exc:  # noqa: BLE001 - reported in the main thread
                failed.append(exc)
            finally:
                committed.set()

        thread = threading.Thread(target=write_second_trial, name="pqbench-test-writer", daemon=True)
        with ResultRepository.open_read_only(path) as reader:
            with reader.read_snapshot():
                assert reader.count_trials(run_id) == 1  # the first read takes the SHARED lock
                thread.start()
                assert not committed.wait(0.3)  # the writer's commit is held off by the snapshot
                assert reader.count_trials(run_id) == 1  # so the second read agrees with the first
            assert committed.wait(10.0)  # the block released the lock and the writer went through
            assert failed == []
            assert reader.count_trials(run_id) == 2  # visible again outside the block
        thread.join(timeout=5.0)
        assert not thread.is_alive()

    def test_the_block_leaves_no_transaction_and_no_sidecar(self, synthetic_populated_db: Path,
                                                            populated_ro: ResultRepository) -> None:
        with populated_ro.read_snapshot():
            assert populated_ro.latest_run_id() == 1
            assert populated_ro.in_transaction is True
        assert populated_ro.in_transaction is False
        assert _sidecars(synthetic_populated_db) == []

    def test_nesting_is_a_no_op_and_only_the_outer_block_ends_it(self, populated_ro: ResultRepository) -> None:
        with populated_ro.read_snapshot():
            with populated_ro.read_snapshot():
                assert populated_ro.count_trials(1) == 72
            assert populated_ro.in_transaction is True  # the inner block did not roll back
        assert populated_ro.in_transaction is False

    def test_an_exception_inside_the_block_still_rolls_back(self, populated_ro: ResultRepository) -> None:
        with pytest.raises(RuntimeError):
            with populated_ro.read_snapshot():
                populated_ro.latest_run_id()
                raise RuntimeError("boom")
        assert populated_ro.in_transaction is False

    def test_a_pending_write_transaction_is_refused(self, repo: ResultRepository) -> None:
        repo.init_schema()
        run_id = repo.create_run(make_run())
        # A write in flight: the UPDATE opens the implicit transaction, the block commits it.
        with repo._transaction("test-write") as conn:  # noqa: SLF001 - simulating a write in flight
            conn.execute("UPDATE runs SET notes = ? WHERE run_id = ?", ("in flight", run_id))
            assert repo.in_transaction is True
            with pytest.raises(StorageError) as excinfo:
                with repo.read_snapshot():
                    pass  # pragma: no cover - the block is never entered
            assert "transaction" in str(excinfo.value)
        assert repo.get_run(run_id).notes == "in flight"

    def test_a_missing_database_still_raises_the_typed_error(self, tmp_path: Path) -> None:
        reader = ResultRepository.open_read_only(tmp_path / "nope.db")
        with pytest.raises(DatabaseMissingError):
            with reader.read_snapshot():
                pass  # pragma: no cover - the block is never entered
        assert reader.in_transaction is False


# --- live monitor: read methods (DASHBOARD-DESIGN.md §2.3) --------------------------------------

class TestLatestRunId:
    def test_fresh_empty_file_has_no_runs_table(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.db"
        path.touch()
        with ResultRepository.open_read_only(path) as reader:
            assert reader.table_names() == []
            assert reader.latest_run_id() is None

    def test_none_without_runs_and_the_highest_id_with_them(self, repo: ResultRepository) -> None:
        assert repo.latest_run_id() is None
        first = repo.create_run(make_run())
        assert repo.latest_run_id() == first
        second = repo.create_run(make_run(notes="second"))
        assert repo.latest_run_id() == max(first, second)

    def test_fixture_run(self, populated_ro: ResultRepository) -> None:
        assert populated_ro.latest_run_id() == 1


class TestRunCounts:
    def test_fixture_totals_equal_the_trials_themselves(self, populated_ro: ResultRepository) -> None:
        counts = populated_ro.run_counts(1)
        trials = populated_ro.fetch_trials(1, include_warmup=True)
        assert isinstance(counts, RunCounts)
        assert counts.total == len(trials) == 72
        assert counts.warmup == sum(1 for t in trials if t.is_warmup) == 12
        assert counts.measured == sum(1 for t in trials if not t.is_warmup and t.success) == 54
        assert counts.failed == sum(1 for t in trials if not t.is_warmup and not t.success) == 6
        assert counts.total == counts.warmup + counts.measured + counts.failed
        assert counts.capture_attempted == sum(1 for t in trials if t.capture_ok is not None) == 72
        assert counts.capture_ok == sum(1 for t in trials if t.capture_ok) == 72
        assert counts.first_ts == min(t.started_at for t in trials)
        assert counts.last_ts == max(t.started_at for t in trials)

    def test_fixture_per_profile_breakdown(self, populated_ro: ResultRepository) -> None:
        counts = populated_ro.run_counts(1)
        assert len(counts.per_profile) == 3
        assert all(isinstance(pc, ProfileCount) for pc in counts.per_profile)
        assert sum(pc.total for pc in counts.per_profile) == counts.total
        assert sum(pc.measured for pc in counts.per_profile) == counts.measured
        for pc in counts.per_profile:
            assert pc.total == 24
            assert pc.warmup == 4
            assert pc.failed == 2
            assert pc.measured == 18
            assert pc.capture_attempted == pc.capture_ok == 24
            assert pc.total == pc.warmup + pc.measured + pc.failed
        assert {(pc.latency_ms, pc.loss_pct, pc.jitter_ms) for pc in counts.per_profile} == {
            (20.0, 0.0, 0.0), (100.0, 0.0, 0.0), (100.0, 1.0, 0.0),
        }

    def test_profiles_are_ordered_by_their_first_trial(self, repo: ResultRepository, run_id: int) -> None:
        # PROFILE_A sorts after PROFILE_B, but its block ran first: execution order wins.
        repo.insert_trial(make_trial(run_id, profile_id=PROFILE_A, started_at="2026-09-19T17:01:00Z"))
        repo.insert_trial(make_trial(run_id, profile_id=PROFILE_B, repetition_index=1,
                                     latency_ms=50.0, started_at="2026-09-19T17:09:00Z"))
        assert PROFILE_B < PROFILE_A
        counts = repo.run_counts(run_id)
        assert [pc.profile_id for pc in counts.per_profile] == [PROFILE_A, PROFILE_B]
        assert [pc.first_ts for pc in counts.per_profile] == ["2026-09-19T17:01:00Z", "2026-09-19T17:09:00Z"]
        assert counts.first_ts == "2026-09-19T17:01:00Z"
        assert counts.last_ts == "2026-09-19T17:09:00Z"

    def test_netem_drops_are_summed_and_none_when_never_recorded(self, repo: ResultRepository,
                                                                 run_id: int) -> None:
        repo.insert_trial(make_trial(run_id, netem_drops_c2s=2, netem_pkts_c2s=40))
        repo.insert_trial(make_trial(run_id, repetition_index=1, netem_drops_c2s=3, netem_pkts_c2s=40))
        repo.insert_trial(make_trial(run_id, profile_id=PROFILE_B, repetition_index=2))
        by_profile = {pc.profile_id: pc for pc in repo.run_counts(run_id).per_profile}
        assert by_profile[PROFILE_A].netem_drops_c2s == 5
        assert by_profile[PROFILE_A].netem_drops_s2c is None
        assert by_profile[PROFILE_B].netem_drops_c2s is None
        assert by_profile[PROFILE_B].netem_drops_s2c is None

    def test_warmup_failures_count_as_warmups_only(self, repo: ResultRepository, run_id: int) -> None:
        repo.insert_trial(make_trial(run_id, is_warmup=True, success=False, error_kind="timeout"))
        repo.insert_trial(make_trial(run_id, repetition_index=1, is_warmup=True))
        repo.insert_trial(make_trial(run_id, repetition_index=2))
        counts = repo.run_counts(run_id)
        assert (counts.total, counts.warmup, counts.measured, counts.failed) == (3, 2, 1, 0)
        assert counts.capture_attempted == counts.capture_ok == 0

    def test_run_without_trials_is_all_zero(self, repo: ResultRepository, run_id: int) -> None:
        counts = repo.run_counts(run_id)
        assert counts == RunCounts(total=0, warmup=0, measured=0, failed=0, capture_attempted=0,
                                   capture_ok=0, first_ts=None, last_ts=None, per_profile=())

    def test_missing_run_raises(self, repo: ResultRepository, run_id: int) -> None:
        with pytest.raises(StorageError, match=f"run {run_id + 1} does not exist"):
            repo.run_counts(run_id + 1)

    def test_counts_are_scoped_to_one_run(self, repo: ResultRepository, run_id: int) -> None:
        other = repo.create_run(make_run(notes="other"))
        repo.insert_trial(make_trial(run_id))
        repo.insert_trial(make_trial(other))
        repo.insert_trial(make_trial(other, repetition_index=1))
        assert repo.run_counts(run_id).total == 1
        assert repo.run_counts(other).total == 2


class TestTrialsStartedSince:
    def test_fixture_stamp_counts_every_trial_and_a_later_one_none(self,
                                                                   populated_ro: ResultRepository) -> None:
        assert populated_ro.trials_started_since(1, "2026-09-19T12:00:00Z") == 72
        assert populated_ro.trials_started_since(1, "2026-09-19T13:00:00Z") == 0

    def test_the_bound_is_inclusive_and_text_ordering_holds(self, repo: ResultRepository,
                                                            run_id: int) -> None:
        stamps = ("2026-09-19T17:01:00Z", "2026-09-19T17:02:00Z", "2026-09-19T17:03:00Z")
        for index, stamp in enumerate(stamps):
            repo.insert_trial(make_trial(run_id, repetition_index=index, started_at=stamp))
        assert repo.trials_started_since(run_id, stamps[0]) == 3
        assert repo.trials_started_since(run_id, stamps[1]) == 2
        assert repo.trials_started_since(run_id, stamps[2]) == 1
        assert repo.trials_started_since(run_id, "2026-09-19T17:03:01Z") == 0
        assert repo.trials_started_since(run_id + 1, stamps[0]) == 0


class TestRecentTrials:
    def test_newest_rows_returned_in_ascending_order(self, populated_ro: ResultRepository) -> None:
        every_id = [t.trial_id for t in populated_ro.fetch_trials(1, include_warmup=True)]
        recent = populated_ro.recent_trials(1, limit=5)
        assert [t.trial_id for t in recent] == sorted(every_id)[-5:]
        assert isinstance(recent, tuple)

    def test_limit_above_the_row_count_returns_everything(self, populated_ro: ResultRepository) -> None:
        assert len(populated_ro.recent_trials(1, limit=1000)) == 72

    def test_after_trial_id_returns_only_newer_rows(self, populated_ro: ResultRepository) -> None:
        highest = max(t.trial_id or 0 for t in populated_ro.fetch_trials(1, include_warmup=True))
        newer = populated_ro.recent_trials(1, after_trial_id=highest - 3)
        assert [t.trial_id for t in newer] == [highest - 2, highest - 1, highest]
        assert populated_ro.recent_trials(1, after_trial_id=highest) == ()

    def test_after_trial_id_respects_the_limit(self, populated_ro: ResultRepository) -> None:
        ids = [t.trial_id for t in populated_ro.recent_trials(1, after_trial_id=0, limit=3)]
        assert ids == sorted(ids)
        assert len(ids) == 3

    def test_limit_below_one_is_rejected(self, populated_ro: ResultRepository) -> None:
        for bad in (0, -1):
            with pytest.raises(ValueError, match="limit must be >= 1"):
                populated_ro.recent_trials(1, limit=bad)

    def test_warmups_and_failures_are_included_with_every_column(self, repo: ResultRepository,
                                                                 run_id: int) -> None:
        repo.insert_trial(make_trial(run_id, is_warmup=True))
        repo.insert_trial(make_trial(run_id, repetition_index=1, success=False, error_kind="timeout",
                                     error_message="client: handshake did not complete"))
        stored = repo.insert_trial(full_trial(run_id))
        recent = repo.recent_trials(run_id, limit=3)
        assert [t.is_warmup for t in recent] == [True, False, full_trial(run_id).is_warmup]
        assert recent[1].error_kind == "timeout"
        assert recent[2] == repo.fetch_trial(stored)

    def test_unknown_run_is_empty(self, repo: ResultRepository, run_id: int) -> None:
        assert repo.recent_trials(run_id + 1) == ()
