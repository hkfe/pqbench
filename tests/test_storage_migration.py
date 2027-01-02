"""Schema v5 (the TLP-only floor, DESIGN.md §13.39): the explicit v4 -> v5 migration and read-only v4 access.

A v4 database is synthesised from the packaged schema by removing exactly what v5 added (the seventeen
tlp-floor columns and the two new ``recovery_arm`` CHECK values), so the test tracks the real
schema rather than a hand-copied one.  v5 widens a CHECK, which SQLite cannot alter in place, so the
step rebuilds ``trials``; these tests pin that the rebuild keeps every row, id, packet reference and
index, and that a failure leaves the file untouched.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

import pqbench.storage.repository as repository_module
from pqbench.storage import MIGRATIONS, ResultRepository, StorageError
from pqbench.storage.repository import SCHEMA_VERSION, V5_TRIAL_COLUMNS, V6_TRIAL_COLUMNS, V7_TRIAL_COLUMNS, V10_TRIAL_COLUMNS, V11_TRIAL_COLUMNS, V13_TRIAL_COLUMNS
from tests.test_storage import V3_CHECK, V5_CHECK, make_packet, make_run, make_trial, v4_schema_sql


def make_v4_db(path: Path) -> tuple[int, int]:
    """A populated v4 file: one run, two trials (base, rto_low), one packet. Returns (run_id, trial_id)."""
    conn = sqlite3.connect(path)
    conn.executescript(v4_schema_sql())
    conn.execute("PRAGMA user_version = 4")
    conn.commit()
    conn.close()
    # populate through raw SQL mirroring what a v4 pqbench wrote (the v5 code refuses to write v4)
    run = make_run().to_row()
    run.pop("run_id")
    conn = sqlite3.connect(path)
    cur = conn.execute(f"INSERT INTO runs ({', '.join(run)}) VALUES ({', '.join('?' * len(run))})", list(run.values()))
    run_id = int(cur.lastrowid)
    trial_ids = []
    for arm in ("base", "rto_low"):
        row = make_trial(run_id, recovery_arm=arm, client_rto_min_us=8000 if arm == "rto_low" else 200000).to_row()
        row.pop("trial_id")
        for column in (*V5_TRIAL_COLUMNS, *V6_TRIAL_COLUMNS, *V7_TRIAL_COLUMNS, *V10_TRIAL_COLUMNS, *V11_TRIAL_COLUMNS, *V13_TRIAL_COLUMNS):
            row.pop(column)
        cur = conn.execute(
            f"INSERT INTO trials ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values())
        )
        trial_ids.append(int(cur.lastrowid))
    pkt = make_packet(trial_ids[1], 0).to_row()
    pkt.pop("packet_id")
    conn.execute(f"INSERT INTO packets ({', '.join(pkt)}) VALUES ({', '.join('?' * len(pkt))})", list(pkt.values()))
    conn.commit()
    conn.close()
    return run_id, trial_ids[1]


def user_version(path: Path) -> int:
    conn = sqlite3.connect(path)
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()


def test_v4_to_v5_is_registered() -> None:
    assert SCHEMA_VERSION == 13  # v6 (ack_hold), v7 (tail guard), v8 (ack_hold_tlp_floor_cs) sit on top; tests/test_storage.py
    assert set(MIGRATIONS) == {3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
    assert MIGRATIONS[4].added_columns["trials"] == frozenset(V5_TRIAL_COLUMNS)
    assert MIGRATIONS[4].check_rewrite == (V3_CHECK, V5_CHECK)
    assert len(V5_TRIAL_COLUMNS) == 17
    assert MIGRATIONS[5].check_rewrite[0] == V5_CHECK  # v6 rebuilds from exactly the v5 text


def test_a_v4_file_is_refused_for_writing_and_names_the_migration(tmp_path: Path) -> None:
    path = tmp_path / "v4.db"
    run_id, _ = make_v4_db(path)
    before = path.read_bytes()
    with ResultRepository(path) as repo:
        assert repo.needs_migration
        with pytest.raises(StorageError, match=r"schema version 4.*migrate-db"):
            repo.insert_trial(make_trial(run_id, repetition_index=9))
    assert path.read_bytes() == before, "opening must never rewrite an existing database"


def test_a_v4_file_opens_read_only_without_migrating(tmp_path: Path) -> None:
    path = tmp_path / "v4.db"
    run_id, _ = make_v4_db(path)
    before = path.read_bytes()
    with ResultRepository.open_read_only(path) as repo:
        trials = repo.fetch_trials(run_id, include_warmup=True)
        assert [t.recovery_arm for t in trials] == ["base", "rto_low"]
        assert all(getattr(t, c) is None for t in trials for c in V5_TRIAL_COLUMNS)
        assert repo.fetch_trial(trials[1].trial_id).client_rto_min_us == 8000
        assert repo.recovery_arms(run_id) == ["base", "rto_low"]
        assert repo.schema_version() == 4
        # a v4 file HAS the first-flight attribution: it is still served before migrating to v5
        assert len(repo.fetch_first_flight_rows(run_id)) == 2
        rows = repo.fetch_metric_rows(run_id, ("client_tcpi_rto_at_restore_us", "ch_segments"))
        assert rows and all(r.values["client_tcpi_rto_at_restore_us"] is None for r in rows)
    assert path.read_bytes() == before


def test_migrate_v4_to_v5_keeps_every_row_and_admits_the_tlp_floor_arms(tmp_path: Path) -> None:
    path = tmp_path / "v4-copy.db"
    run_id, packet_trial = make_v4_db(path)
    with ResultRepository(path) as repo:
        assert repo.migrate() == [5, 6, 7, 8, 9, 10, 11, 12, 13]
        assert repo.schema_version() == SCHEMA_VERSION and not repo.needs_migration
        trials = repo.fetch_trials(run_id, include_warmup=True)
        assert [t.recovery_arm for t in trials] == ["base", "rto_low"]
        assert [t.client_rto_min_us for t in trials] == [200000, 8000]
        assert all(getattr(t, c) is None for t in trials for c in V5_TRIAL_COLUMNS)
        # trial ids and the packets that reference them survive the rebuild
        assert trials[1].trial_id == packet_trial
        assert repo.count_packets(packet_trial) == 1
        assert repo.index_columns("idx_trials_condition") == [
            "run_id", "profile_id", "kex_group", "cert_profile", "recovery_arm",
        ]
        assert repo.pragmas()["foreign_keys"] is True  # re-enabled after the rebuild
        # the widened CHECK and the new columns are usable, and AUTOINCREMENT continues
        new_id = repo.insert_trial(
            make_trial(
                run_id, recovery_arm="tlp_floor_c", client_rto_min_us=8000, client_rto_min_restored_us=200000,
                client_floor_restore_trigger="first_server_bytes", client_tcpi_rto_at_restore_us=224000,
                client_sysctls='{"net.ipv4.tcp_early_retrans":"0"}',
            )
        )
        assert new_id > packet_trial
        stored = repo.fetch_trial(new_id)
        assert stored.recovery_arm == "tlp_floor_c" and stored.client_tcpi_rto_at_restore_us == 224000
        assert stored.client_sysctls == '{"net.ipv4.tcp_early_retrans":"0"}'
        # the CHECK still refuses an unknown arm, and foreign keys are still enforced
        with pytest.raises(StorageError, match="CHECK"):
            repo.insert_trial(make_trial(run_id, recovery_arm="nonsense", repetition_index=5))
        with pytest.raises(StorageError):
            repo.insert_packets(10_000, [make_packet(10_000, 0)])
        # a second migrate is a no-op
        assert repo.migrate() == []
    # and the columns now match a freshly created v5 database exactly, in order and type
    fresh = tmp_path / "fresh.db"
    with ResultRepository(fresh) as repo:
        repo.init_schema()
        fresh_columns = repo.table_columns("trials")
        fresh_types = repo.table_column_types("trials")
    with ResultRepository(path) as repo:
        assert repo.table_columns("trials") == fresh_columns
        assert repo.table_column_types("trials") == fresh_types
    assert user_version(path) == SCHEMA_VERSION


def test_never_stamped_v4_layout_is_migratable(tmp_path: Path) -> None:
    path = tmp_path / "v0.db"
    conn = sqlite3.connect(path)
    conn.executescript(v4_schema_sql())  # never stamped: user_version stays 0
    conn.close()
    with ResultRepository(path) as repo:
        assert repo.schema_version() == 0 and repo.needs_migration
        assert repo.migrate() == [5, 6, 7, 8, 9, 10, 11, 12, 13]
        assert repo.schema_version() == SCHEMA_VERSION


def test_migrate_refuses_read_only_and_leaves_current_files_alone(tmp_path: Path) -> None:
    path = tmp_path / "v4.db"
    make_v4_db(path)
    with ResultRepository.open_read_only(path) as repo:
        with pytest.raises(StorageError, match="read-only"):
            repo.migrate()
    assert user_version(path) == 4
    current = tmp_path / "v5.db"
    with ResultRepository(current) as repo:
        repo.init_schema()
        assert repo.migrate() == []


def test_a_failed_rebuild_leaves_the_v4_file_intact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "v4.db"
    run_id, _ = make_v4_db(path)
    before = path.read_bytes()
    broken = MIGRATIONS[4]._replace(check_rewrite=("CHECK (no such constraint)", V5_CHECK))
    monkeypatch.setattr(repository_module, "MIGRATIONS", {3: MIGRATIONS[3], 4: broken, 5: MIGRATIONS[5], 6: MIGRATIONS[6], 7: MIGRATIONS[7], 8: MIGRATIONS[8], 9: MIGRATIONS[9], 10: MIGRATIONS[10], 11: MIGRATIONS[11], 12: MIGRATIONS[12]})
    with ResultRepository(path) as repo:
        with pytest.raises(StorageError, match="expected constraint"):
            repo.migrate()
        assert repo.pragmas()["foreign_keys"] is True
    monkeypatch.undo()
    assert path.read_bytes() == before
    with ResultRepository.open_read_only(path) as repo:
        assert len(repo.fetch_trials(run_id, include_warmup=True)) == 2
        assert "trials_rebuild" not in repo.table_names()
        assert "client_tcpi_rto_at_restore_us" not in repo.table_columns("trials")


def test_cli_migrate_db(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from pqbench import cli

    path = tmp_path / "copy.db"
    make_v4_db(path)
    assert cli.main(["migrate-db", "--db", str(path)]) == 0
    assert f"schema version 4 -> {SCHEMA_VERSION}" in capsys.readouterr().out
    assert user_version(path) == SCHEMA_VERSION
    assert cli.main(["migrate-db", "--db", str(path)]) == 0
    assert "nothing to do" in capsys.readouterr().out
