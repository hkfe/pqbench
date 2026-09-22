"""Tests for :mod:`pqbench.dashboard.data` (``docs/DASHBOARD-DESIGN.md`` §4.4).

The JSON key tuples below are the §4.3 schema written out; a rename or a dropped key fails
here.  Nothing in this module imports ``pqbench.dashboard.demo`` (a sibling worker's file):
every database is built through ``ResultRepository`` or comes from the ``synthetic_populated_db``
fixture, and the clock is always a fixed lambda so the arithmetic is exact.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from pqbench.analysis.queries import PERCENTILE_METHOD
from pqbench.codenames import ordered_configs
from pqbench.dashboard.data import (
    FEED_LIMIT,
    DashboardState,
    StateBuilder,
    select_latest,
    select_run,
)
from pqbench.profiles import CertProfile, KexConfig, NetworkProfile
from pqbench.storage.models import ProfileVerification, Run, Trial
from pqbench.storage.repository import DatabaseBusyError, ResultRepository, StorageError
from pqbench.sweep import SweepConfig

# ---------------------------------------------------------------- the §4.3 schema, written out

TOP_KEYS = ("run", "progress", "emulation", "cells", "bytes", "feed", "server", "boundary")
RUN_KEYS = ("id", "status", "started_at", "finished_at", "notes", "plan_seed", "config", "codenames")
CONFIG_KEYS = (
    "latencies_ms", "losses_pct", "jitter_ms", "kex_configs", "cert_profiles", "chain_depths",
    "repetitions", "warmup", "pcap", "capture_packets", "dropped_kex", "dropped_certs",
)
CODENAME_KEYS = (
    "label", "group", "codepoint", "codepoint_hex", "slot", "color_light", "color_dark",
    "description", "in_grid",
)
PROGRESS_KEYS = (
    "planned_total", "done", "warmup_done", "measured_done", "failed", "percent", "rate_per_min",
    "eta_seconds", "elapsed_seconds", "current_block",
)
BLOCK_KEYS = ("profile_id", "latency_ms", "loss_pct", "jitter_ms", "done", "total")
EMULATION_KEYS = (
    "profile_id", "latency_ms", "loss_pct", "jitter_ms", "configured_rtt_ms", "measured_rtt_ms",
    "rtt_quantum_ms", "delta_ms", "tolerance_ms", "verdict", "reason", "verified_at", "ping_loss_pct",
    "loss_probe_loss_pct", "expected_e2e_loss_pct", "trials_done", "capture_ok_pct", "netem_drops",
)
CELL_KEYS = (
    "latency_ms", "loss_pct", "jitter_ms", "kex", "codename", "cert_profile", "chain_depth", "n",
    "handshake_ms", "bytes_c2s_p50", "bytes_s2c_p50", "wire_bytes_p50", "data_packets_p50",
    "n_captured", "packet_hist", "retrans_n", "retrans_trials", "retrans_pct",
)
QUARTILE_KEYS = ("p25", "p50", "p75", "p95")
HIST_KEYS = ("count", "trials")
BYTE_KEYS = (
    "kex", "codename", "cert_profile", "chain_depth", "n", "bytes_c2s_p50", "bytes_s2c_p50",
    "bytes_total_p50", "wire_bytes_p50", "n_captured", "client_hello_bytes_p50",
    "server_flight_bytes_p50", "mss_p50",
)
FEED_KEYS = (
    "trial_id", "ts", "latency_ms", "loss_pct", "jitter_ms", "kex", "codename", "cert_profile",
    "chain_depth", "repetition_index", "is_warmup", "success", "handshake_ms", "bytes_total",
    "packets", "capture_ok", "error_kind", "error_message",
)
SERVER_KEYS = ("generated_at", "refresh_seconds", "db_path", "db_state", "message", "requested_run_id")

FIXED_NOW = 1_789_000_000.0
"""Epoch the fixed test clock returns (2026-09-06T..., irrelevant for finished runs)."""


# ---------------------------------------------------------------------------------- helpers


def _epoch(stamp: str) -> float:
    return datetime.fromisoformat(stamp).timestamp()


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _builder(path: Path, *, selector: Any = None, now: float = FIXED_NOW,
             refresh_seconds: float = 2.0, feed_limit: int = FEED_LIMIT,
             factory: Any = None) -> StateBuilder:
    """A ``StateBuilder`` over ``path`` with a frozen clock (read-only repository per build)."""
    return StateBuilder(
        factory if factory is not None else (lambda: ResultRepository.open_read_only(path)),
        selector if selector is not None else select_latest(),
        db_path=path,
        refresh_seconds=refresh_seconds,
        clock=lambda: now,
        feed_limit=feed_limit,
    )


def _state(path: Path, **kwargs: Any) -> DashboardState:
    return _builder(path, **kwargs).build()


def _run_row(config: SweepConfig, *, started_at: str, status: str = "running",
             finished_at: str | None = None, notes: str = "dashboard test") -> Run:
    return Run(
        started_at=started_at,
        finished_at=finished_at,
        git_commit="test",
        rustls_version="0.23.45",
        provider_version="1.18.1",
        kernel_version="test-kernel",
        cpu_model="test-cpu",
        notes=notes,
        status=status,
        plan_seed=11,
        warmup_count=config.warmup,
        repetitions=config.repetitions,
        sweep_config_json=config.to_json(),
        environment_json=json.dumps(
            {
                "kex_available": {kex.value: True for kex in config.kex_configs},
                "cert_profiles_available": {cert.value: True for cert in config.cert_profiles},
            },
            sort_keys=True,
        ),
        cert_profiles_json=json.dumps(
            {cert.value: {"available": True, "reason": None} for cert in config.cert_profiles},
            sort_keys=True,
        ),
        pqbench_version="0.1.0",
    )


def _trial(**overrides: Any) -> Trial:
    values: dict[str, Any] = {
        "run_id": 1,
        "profile_id": "p",
        "latency_ms": 20.0,
        "jitter_ms": 0.0,
        "loss_pct": 0.0,
        "mtu": 1500,
        "configured_rtt_ms": 20.0,
        "kex_group": "classical",
        "cert_profile": "ecdsa_p256",
        "chain_depth": 1,
        "repetition_index": 0,
        "is_warmup": False,
        "started_at": "2026-09-20T13:00:00Z",
        "success": True,
    }
    values.update(overrides)
    return Trial(**values)


SPACED_CONFIG = SweepConfig(
    latencies_ms=(20.0,),
    losses_pct=(0.0,),
    kex_configs=(KexConfig.CLASSICAL,),
    cert_profiles=(CertProfile.ECDSA_P256,),
    chain_depths=(1,),
    repetitions=20,
    warmup=1,
)
SPACED_START = "2026-09-20T13:00:00Z"


@pytest.fixture
def spaced_db(tmp_path: Path) -> Path:
    """A running run with 10 trials spaced 30 s apart (span 270 s, plan 20 trials)."""
    path = tmp_path / "spaced.db"
    profile = NetworkProfile(latency_ms=20.0, jitter_ms=0.0, loss_pct=0.0)
    with ResultRepository(path) as repo:
        repo.init_schema()
        run_id = repo.create_run(_run_row(SPACED_CONFIG, started_at=SPACED_START))
        for index in range(10):
            repo.insert_trial(
                _trial(
                    run_id=run_id,
                    profile_id=profile.profile_id,
                    repetition_index=index,
                    is_warmup=index < SPACED_CONFIG.warmup,
                    started_at=_iso(_epoch(SPACED_START) + 30.0 * index),
                    handshake_ns=40_000_000 + index,
                    bytes_c2s=310,
                    bytes_s2c=760,
                    data_packet_count_c2s=3,
                    data_packet_count_s2c=4,
                    bytes_c2s_wire=772,
                    bytes_s2c_wire=1222,
                    capture_ok=True,
                )
            )
    return path


@pytest.fixture
def fixture_payload(synthetic_populated_db: Path) -> dict[str, Any]:
    """``to_json()`` of the synthetic fixture's state (one finished run, 72 trials)."""
    return _state(synthetic_populated_db).to_json()


# ------------------------------------------------------------------------------- run section


def test_top_level_and_run_section(fixture_payload: dict[str, Any]) -> None:
    assert tuple(fixture_payload) == TOP_KEYS
    run = fixture_payload["run"]
    assert tuple(run) == RUN_KEYS
    assert run["id"] == 1
    assert run["status"] == "finished"
    assert run["started_at"] == "2026-09-19T12:00:00Z"
    assert run["finished_at"] == "2026-09-19T12:30:00Z"
    assert run["plan_seed"] == 20260919
    config = run["config"]
    assert tuple(config) == CONFIG_KEYS
    assert config["latencies_ms"] == [20.0, 100.0]
    assert config["losses_pct"] == [0.0, 1.0]
    assert config["jitter_ms"] == [0.0]
    assert config["kex_configs"] == ["classical", "hybrid"]
    assert config["cert_profiles"] == ["ecdsa_p256"]
    assert config["chain_depths"] == [1]
    assert config["repetitions"] == 12
    assert config["warmup"] == 2
    assert config["dropped_kex"] == []
    assert config["dropped_certs"] == []


def test_codenames_are_complete_and_flag_the_grid(fixture_payload: dict[str, Any]) -> None:
    codenames = fixture_payload["run"]["codenames"]
    assert tuple(codenames) == ordered_configs()
    for entry in codenames.values():
        assert tuple(entry) == CODENAME_KEYS
    assert codenames["classical"]["label"] == "Sparrow"
    assert codenames["hybrid"]["label"] == "Osprey"
    assert codenames["pq_only"]["label"] == "Falcon"
    assert codenames["hybrid"]["codepoint"] == 0x11EC
    assert codenames["hybrid"]["codepoint_hex"] == "0x11ec"
    assert codenames["hybrid"]["color_light"] == "#eb6834"
    assert [codenames[name]["slot"] for name in ordered_configs()] == [1, 2, 3, 4, 5, 6]
    assert codenames["classical"]["in_grid"] is True
    assert codenames["hybrid"]["in_grid"] is True
    assert codenames["pq_only"]["in_grid"] is False  # the fixture grid has two kex configs


# -------------------------------------------------------------------------- progress section


def test_progress_counts_and_percent(fixture_payload: dict[str, Any]) -> None:
    progress = fixture_payload["progress"]
    assert tuple(progress) == PROGRESS_KEYS
    assert progress["planned_total"] == 96  # 4 grid profiles x 2 kex x 1 cert x 1 depth x 12 reps
    assert progress["done"] == 72
    assert progress["warmup_done"] == 12
    assert progress["measured_done"] == 54
    assert progress["failed"] == 6
    assert progress["done"] == progress["warmup_done"] + progress["measured_done"] + progress["failed"]
    assert progress["percent"] == 75.0
    assert progress["elapsed_seconds"] == 1800.0
    assert progress["eta_seconds"] is None  # the run is finished
    assert progress["rate_per_min"] is None  # every fixture trial shares one started_at
    assert progress["current_block"] is None  # only a running run has a current block


def test_current_block_uses_the_block_total(synthetic_populated_db: Path) -> None:
    with ResultRepository(synthetic_populated_db) as repo:
        repo.reopen_run(1)
    block = _state(synthetic_populated_db).to_json()["progress"]["current_block"]
    assert tuple(block) == BLOCK_KEYS
    assert block["total"] == 24  # 2 kex x 1 cert x 1 depth x 12 reps
    assert block["done"] == 24
    assert block["profile_id"]


def test_rate_and_eta_of_a_running_run(spaced_db: Path) -> None:
    now = _epoch(SPACED_START) + 600.0
    progress = _state(spaced_db, now=now).to_json()["progress"]
    assert progress["planned_total"] == 20
    assert progress["done"] == 10
    assert progress["percent"] == 50.0
    assert progress["rate_per_min"] == 2.22  # 10 trials over a 270 s window
    assert progress["eta_seconds"] == 270
    assert progress["elapsed_seconds"] == 600.0
    assert progress["current_block"]["done"] == 10
    assert progress["current_block"]["total"] == 20


def test_rate_is_none_for_a_window_below_thirty_seconds(tmp_path: Path) -> None:
    path = tmp_path / "quick.db"
    profile = NetworkProfile(latency_ms=20.0, jitter_ms=0.0, loss_pct=0.0)
    with ResultRepository(path) as repo:
        repo.init_schema()
        run_id = repo.create_run(_run_row(SPACED_CONFIG, started_at=SPACED_START))
        for index in range(3):
            repo.insert_trial(
                _trial(
                    run_id=run_id,
                    profile_id=profile.profile_id,
                    repetition_index=index,
                    started_at=_iso(_epoch(SPACED_START) + 5.0 * index),
                    handshake_ns=40_000_000,
                )
            )
    assert _state(path).to_json()["progress"]["rate_per_min"] is None


# ------------------------------------------------------------------------- emulation section


def test_emulation_rows_follow_the_configured_grid(fixture_payload: dict[str, Any]) -> None:
    rows = fixture_payload["emulation"]
    assert len(rows) == 4
    for row in rows:
        assert tuple(row) == EMULATION_KEYS
    assert [(row["latency_ms"], row["loss_pct"]) for row in rows] == [
        (20.0, 0.0), (20.0, 1.0), (100.0, 0.0), (100.0, 1.0),
    ]
    assert {row["verdict"] for row in rows} == {"pending"}  # the fixture stores no verifications
    never_executed = rows[1]
    assert never_executed["trials_done"] == 0
    assert never_executed["capture_ok_pct"] is None
    assert never_executed["netem_drops"] is None
    assert never_executed["measured_rtt_ms"] is None
    assert never_executed["delta_ms"] is None
    assert never_executed["tolerance_ms"] is None
    assert never_executed["reason"] is None
    assert never_executed["verified_at"] is None
    executed = rows[0]
    assert executed["trials_done"] == 24
    assert executed["capture_ok_pct"] == 100.0
    assert executed["configured_rtt_ms"] == 20.0
    assert isinstance(executed["netem_drops"], int)


def test_emulation_verdicts_pass_and_fail(synthetic_populated_db: Path) -> None:
    profiles = [
        NetworkProfile(latency_ms=20.0, jitter_ms=0.0, loss_pct=0.0),
        NetworkProfile(latency_ms=100.0, jitter_ms=0.0, loss_pct=0.0),
    ]
    with ResultRepository(synthetic_populated_db) as repo:
        repo.insert_profile_verification(
            ProfileVerification(
                run_id=1, profile_id=profiles[0].profile_id, verified_at="2026-09-19T11:59:00Z",
                configured_rtt_ms=20.0, tolerance_ms=2.0, ok=True, reason="within tolerance",
                rtt_median_ms=20.21, ping_loss_pct=0.0, netem_json='{"delay_ms":10.0}',
            )
        )
        repo.insert_profile_verification(
            ProfileVerification(
                run_id=1, profile_id=profiles[1].profile_id, verified_at="2026-09-19T12:05:00Z",
                configured_rtt_ms=100.0, tolerance_ms=10.0, ok=False,
                reason="median RTT off by 11.5 ms (tolerance 10.0 ms)", rtt_median_ms=111.5,
                netem_json='{"delay_ms":50.0}',
            )
        )
    rows = _state(synthetic_populated_db).to_json()["emulation"]
    assert [row["verdict"] for row in rows] == ["pass", "pending", "fail", "pending"]
    assert rows[0]["measured_rtt_ms"] == 20.21
    assert rows[0]["delta_ms"] == 0.21
    assert rows[0]["tolerance_ms"] == 2.0
    assert rows[0]["verified_at"] == "2026-09-19T11:59:00Z"
    assert rows[2]["delta_ms"] == 11.5
    assert "tolerance" in rows[2]["reason"]


def test_emulation_row_carries_the_reply_line_resolution(synthetic_populated_db: Path) -> None:
    """The median is quantised, so the page needs its resolution; a row without one reports None."""
    profiles = [
        NetworkProfile(latency_ms=20.0, jitter_ms=0.0, loss_pct=0.0),
        NetworkProfile(latency_ms=100.0, jitter_ms=0.0, loss_pct=0.0),
    ]
    with ResultRepository(synthetic_populated_db) as repo:
        repo.insert_profile_verification(  # smoke run 1's 100 ms block: whole-millisecond reply lines
            ProfileVerification(
                run_id=1, profile_id=profiles[1].profile_id, verified_at="2026-09-20T12:05:00Z",
                configured_rtt_ms=100.0, tolerance_ms=10.0, ok=True, reason="within tolerance",
                rtt_min_ms=100.057, rtt_avg_ms=100.126, rtt_max_ms=100.228, rtt_median_ms=100.057,
                rtt_p95_ms=100.057, rtt_quantum_ms=1.0, netem_json="{}",
            )
        )
        repo.insert_profile_verification(  # no reply lines parsed: no median, no resolution
            ProfileVerification(
                run_id=1, profile_id=profiles[0].profile_id, verified_at="2026-09-20T12:00:00Z",
                configured_rtt_ms=20.0, tolerance_ms=2.0, ok=True, rtt_min_ms=20.061, rtt_avg_ms=20.138,
                netem_json="{}",
            )
        )
    rows = _state(synthetic_populated_db).to_json()["emulation"]
    coarse = next(row for row in rows if row["configured_rtt_ms"] == 100.0 and row["verdict"] == "pass")
    assert coarse["rtt_quantum_ms"] == 1.0
    assert coarse["measured_rtt_ms"] == 100.057 >= 100.057  # never below the stored minimum
    assert coarse["delta_ms"] == 0.057
    fine = next(row for row in rows if row["configured_rtt_ms"] == 20.0 and row["verdict"] == "pass")
    assert fine["rtt_quantum_ms"] is None and fine["measured_rtt_ms"] is None


def test_the_last_verification_of_a_profile_wins(synthetic_populated_db: Path) -> None:
    profile = NetworkProfile(latency_ms=20.0, jitter_ms=0.0, loss_pct=0.0)
    with ResultRepository(synthetic_populated_db) as repo:
        for ok, stamp in ((False, "2026-09-19T11:58:00Z"), (True, "2026-09-19T11:59:00Z")):
            repo.insert_profile_verification(
                ProfileVerification(
                    run_id=1, profile_id=profile.profile_id, verified_at=stamp,
                    configured_rtt_ms=20.0, tolerance_ms=2.0, ok=ok, rtt_median_ms=20.1,
                    netem_json="{}",
                )
            )
    rows = _state(synthetic_populated_db).to_json()["emulation"]
    assert rows[0]["verdict"] == "pass"
    assert rows[0]["verified_at"] == "2026-09-19T11:59:00Z"


# ------------------------------------------------------------------------------ cells section


def test_cell_retransmission_counts_match_the_kernel_counters(synthetic_populated_db: Path) -> None:
    """``retrans_*`` counts measured, successful trials with either end's counter above zero."""
    payload = _state(synthetic_populated_db).to_json()
    with ResultRepository(synthetic_populated_db) as repo:
        trials = repo.fetch_trials(1, include_warmup=False, only_success=True)
    expected: dict[tuple[Any, ...], list[int]] = {}
    for trial in trials:
        key = (trial.latency_ms, trial.loss_pct, trial.kex_group, trial.cert_profile, trial.chain_depth)
        client, server = trial.client_tcpi_total_retrans, trial.server_tcpi_total_retrans
        if client is None and server is None:
            continue
        counts = expected.setdefault(key, [0, 0])
        counts[0] += 1
        counts[1] += int((client or 0) > 0 or (server or 0) > 0)
    for cell in payload["cells"]:
        key = (cell["latency_ms"], cell["loss_pct"], cell["kex"], cell["cert_profile"], cell["chain_depth"])
        n, k = expected.get(key, [0, 0])
        assert (cell["retrans_n"], cell["retrans_trials"]) == (n, k)
        assert cell["retrans_pct"] == (pytest.approx(100.0 * k / n) if n else None)


def test_cell_percentiles_equal_numpy_over_measured_trials(synthetic_populated_db: Path) -> None:
    payload = _state(synthetic_populated_db).to_json()
    cells = payload["cells"]
    assert len(cells) == 6  # 3 executed profiles x 2 kex x 1 cert x 1 depth
    with ResultRepository(synthetic_populated_db) as repo:
        trials = repo.fetch_trials(1, include_warmup=False, only_success=True)
    samples: dict[tuple[Any, ...], list[float]] = {}
    for trial in trials:
        key = (trial.latency_ms, trial.loss_pct, trial.jitter_ms, trial.kex_group,
               trial.cert_profile, trial.chain_depth)
        samples.setdefault(key, []).append(trial.handshake_ns / 1e6)
    labels = {"classical": "Sparrow", "hybrid": "Osprey"}
    for cell in cells:
        assert tuple(cell) == CELL_KEYS
        key = (cell["latency_ms"], cell["loss_pct"], cell["jitter_ms"], cell["kex"],
               cell["cert_profile"], cell["chain_depth"])
        sample = samples[key]
        assert len(sample) == 9  # 12 reps - 2 warm-ups - 1 failure
        assert cell["n"] == 9
        expected = np.percentile(sample, [25.0, 50.0, 75.0, 95.0], method=PERCENTILE_METHOD)
        assert tuple(cell["handshake_ms"]) == QUARTILE_KEYS
        got = [cell["handshake_ms"][name] for name in QUARTILE_KEYS]
        assert got == pytest.approx([float(v) for v in expected])
        assert cell["codename"] == labels[cell["kex"]]
        assert cell["n_captured"] == 9
        for entry in cell["packet_hist"]:
            assert tuple(entry) == HIST_KEYS
        assert sum(entry["trials"] for entry in cell["packet_hist"]) == cell["n_captured"]
        counts = [entry["count"] for entry in cell["packet_hist"]]
        assert counts == sorted(counts)
        assert cell["wire_bytes_p50"] is not None
        assert cell["data_packets_p50"] is not None


def test_cells_are_sorted_by_condition(fixture_payload: dict[str, Any]) -> None:
    order = [
        (cell["latency_ms"], cell["loss_pct"], cell["jitter_ms"], cell["kex"],
         cell["cert_profile"], cell["chain_depth"])
        for cell in fixture_payload["cells"]
    ]
    assert order == sorted(order)


def test_cell_without_handshake_values_is_null(tmp_path: Path) -> None:
    path = tmp_path / "no-handshake.db"
    profile = NetworkProfile(latency_ms=20.0, jitter_ms=0.0, loss_pct=0.0)
    with ResultRepository(path) as repo:
        repo.init_schema()
        run_id = repo.create_run(_run_row(SPACED_CONFIG, started_at=SPACED_START))
        for index in range(2):
            repo.insert_trial(
                _trial(run_id=run_id, profile_id=profile.profile_id, repetition_index=index,
                       handshake_ns=None, bytes_c2s=300, bytes_s2c=700)
            )
    cell = _state(path).to_json()["cells"][0]
    assert cell["n"] == 0
    assert all(cell["handshake_ms"][name] is None for name in QUARTILE_KEYS)
    assert cell["bytes_c2s_p50"] == 300.0
    assert cell["wire_bytes_p50"] is None
    assert cell["n_captured"] == 0
    assert cell["packet_hist"] == []


# ------------------------------------------------------------------------------ bytes section


def test_bytes_section_is_pooled_per_protocol_cell(fixture_payload: dict[str, Any]) -> None:
    rows = fixture_payload["bytes"]
    assert len(rows) == 2
    assert [row["kex"] for row in rows] == ["classical", "hybrid"]
    assert [row["codename"] for row in rows] == ["Sparrow", "Osprey"]
    for row in rows:
        assert tuple(row) == BYTE_KEYS
        assert row["n"] == 27  # 3 executed profiles x 9 measured trials
        assert row["n_captured"] == 27
        assert row["bytes_total_p50"] == row["bytes_c2s_p50"] + row["bytes_s2c_p50"]
        assert row["chain_depth"] == 1
        assert row["cert_profile"] == "ecdsa_p256"
    assert rows[1]["bytes_total_p50"] > rows[0]["bytes_total_p50"]  # hybrid carries an ML-KEM share


# ------------------------------------------------------------------------------- feed section


def test_feed_is_newest_first_and_includes_warmups(fixture_payload: dict[str, Any]) -> None:
    feed = fixture_payload["feed"]
    assert len(feed) == FEED_LIMIT
    ids = [row["trial_id"] for row in feed]
    assert ids == sorted(ids, reverse=True)
    assert len(set(ids)) == FEED_LIMIT
    for row in feed:
        assert tuple(row) == FEED_KEYS
        assert row["kex"] in {"classical", "hybrid"}
        assert row["codename"] in {"Sparrow", "Osprey"}
        assert isinstance(row["is_warmup"], bool)
        assert isinstance(row["success"], bool)
        if row["error_message"] is not None:
            assert len(row["error_message"]) <= 121
    assert any(row["is_warmup"] for row in feed)
    failures = [row for row in feed if not row["success"]]
    assert failures and all(row["handshake_ms"] is None for row in failures)
    assert all(row["error_kind"] == "tls" for row in failures)
    successes = [row for row in feed if row["success"]]
    assert all(row["bytes_total"] is not None and row["packets"] is not None for row in successes)


def test_feed_limit_and_error_message_truncation(tmp_path: Path) -> None:
    path = tmp_path / "long-error.db"
    profile = NetworkProfile(latency_ms=20.0, jitter_ms=0.0, loss_pct=0.0)
    long_message = "x" * 300
    with ResultRepository(path) as repo:
        repo.init_schema()
        run_id = repo.create_run(_run_row(SPACED_CONFIG, started_at=SPACED_START))
        for index in range(3):
            repo.insert_trial(
                _trial(run_id=run_id, profile_id=profile.profile_id, repetition_index=index,
                       success=False, error_kind="timeout", error_message=long_message)
            )
    feed = _state(path, feed_limit=2).to_json()["feed"]
    assert len(feed) == 2
    assert feed[0]["trial_id"] > feed[1]["trial_id"]
    assert len(feed[0]["error_message"]) == 121
    assert feed[0]["error_message"].endswith("…")
    assert feed[0]["handshake_ms"] is None
    assert feed[0]["bytes_total"] is None
    assert feed[0]["packets"] is None


# ---------------------------------------------------------------------------- server section


def test_server_section_of_a_healthy_build(synthetic_populated_db: Path) -> None:
    server = _state(synthetic_populated_db).to_json()["server"]
    assert tuple(server) == SERVER_KEYS
    assert server["db_state"] == "ok"
    assert server["message"] is None
    assert server["refresh_seconds"] == 2.0
    assert server["db_path"] == str(synthetic_populated_db)
    assert server["requested_run_id"] is None
    assert server["generated_at"] == _iso(FIXED_NOW)


def test_missing_database_is_a_waiting_state(tmp_path: Path) -> None:
    path = tmp_path / "not-yet.db"
    payload = _state(path).to_json()
    assert payload["run"] is None
    assert payload["progress"] is None
    assert payload["emulation"] == []
    assert payload["cells"] == []
    assert payload["bytes"] == []
    assert payload["feed"] == []
    assert payload["server"]["db_state"] == "missing"
    assert str(path) in payload["server"]["message"]
    assert "waiting for sweep to start" in payload["server"]["message"]
    assert not path.exists()  # a reader never creates the file


def test_database_without_runs_and_unknown_run_id(tmp_path: Path) -> None:
    path = tmp_path / "empty.db"
    with ResultRepository(path) as repo:
        repo.init_schema()
    payload = _state(path).to_json()
    assert payload["run"] is None
    assert payload["server"]["db_state"] == "ok"
    assert payload["server"]["message"] == "database has no runs yet"
    assert payload["server"]["requested_run_id"] is None
    pinned = _state(path, selector=select_run(7)).to_json()
    assert pinned["run"] is None
    assert pinned["server"]["message"] == "run 7 not found"
    assert pinned["server"]["requested_run_id"] == 7


def test_selecting_an_existing_run_reports_it(synthetic_populated_db: Path) -> None:
    payload = _state(synthetic_populated_db, selector=select_run(1)).to_json()
    assert payload["run"]["id"] == 1
    assert payload["server"]["requested_run_id"] == 1
    assert payload["server"]["db_state"] == "ok"


def test_storage_error_holds_the_previous_sections(synthetic_populated_db: Path) -> None:
    calls: list[int] = []

    def factory() -> ResultRepository:
        calls.append(1)
        if len(calls) > 1:
            raise StorageError("boom")
        return ResultRepository.open_read_only(synthetic_populated_db)

    builder = _builder(synthetic_populated_db, factory=factory)
    first = builder.build().to_json()
    second = builder.build().to_json()
    assert second["run"] == first["run"]
    assert second["cells"] == first["cells"]
    assert second["server"]["db_state"] == "error"
    assert second["server"]["message"] == "boom"


def test_busy_database_without_a_previous_state_is_run_less(tmp_path: Path) -> None:
    def factory() -> ResultRepository:
        raise DatabaseBusyError("database is locked")

    payload = _builder(tmp_path / "busy.db", factory=factory).build().to_json()
    assert payload["run"] is None
    assert payload["cells"] == []
    assert payload["server"]["db_state"] == "busy"
    assert "locked" in payload["server"]["message"]


# --------------------------------------------------------------------------- serialisation


def test_payload_serialises_without_nan_and_round_trips(fixture_payload: dict[str, Any]) -> None:
    text = json.dumps(fixture_payload, allow_nan=False, separators=(",", ":"))
    assert json.loads(text) == fixture_payload
    assert "NaN" not in text
    assert "Infinity" not in text


def test_no_average_leaks_into_the_payload(fixture_payload: dict[str, Any]) -> None:
    text = json.dumps(fixture_payload)
    assert "avg" not in text
    assert "mean" not in text


def test_builder_rejects_bad_arguments(tmp_path: Path) -> None:
    path = tmp_path / "x.db"
    with pytest.raises(ValueError):
        StateBuilder(lambda: ResultRepository.open_read_only(path), select_latest(),
                     db_path=path, refresh_seconds=2.0, feed_limit=0)
    with pytest.raises(ValueError):
        StateBuilder(lambda: ResultRepository.open_read_only(path), select_latest(),
                     db_path=path, refresh_seconds=0.0)


# ------------------------------------------------------- one build: one planner, one snapshot

DROPPED_CONFIG = SweepConfig(
    latencies_ms=(20.0,),
    losses_pct=(0.0,),
    kex_configs=(KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY),
    cert_profiles=(CertProfile.ECDSA_P256,),
    chain_depths=(1,),
    repetitions=4,
    warmup=1,
)
"""A grid asking for all three kex configs, so an environment without ``pq_only`` drops one."""

PQ_UNAVAILABLE_ENV = json.dumps(
    {"kex_available": {"classical": True, "hybrid": True, "pq_only": False}}, sort_keys=True
)


def _write_run(repository: ResultRepository, run: Run, *, trials: int = 3) -> int:
    """Create ``run`` and a few spaced trials for it; returns the run id."""
    run_id = repository.create_run(run)
    for index in range(trials):
        repository.insert_trial(
            _trial(
                run_id=run_id,
                repetition_index=index,
                is_warmup=index < 1,
                started_at=_iso(_epoch(SPACED_START) + 60.0 * index),
                handshake_ns=40_000_000 + index,
                bytes_c2s=310,
                bytes_s2c=760,
                bytes_c2s_wire=772,
                bytes_s2c_wire=1222,
                data_packet_count_c2s=3,
                data_packet_count_s2c=4,
                capture_ok=True,
            )
        )
    return run_id


def _db(path: Path, *runs: Run) -> Path:
    """A database holding ``runs`` (in order) with three spaced trials each."""
    with ResultRepository(path) as repository:
        repository.init_schema()
        for run in runs:
            _write_run(repository, run)
    return path


def _dropped_pq_run(**overrides: Any) -> Run:
    """A run of :data:`DROPPED_CONFIG` whose environment reports ``pq_only`` unavailable."""
    row = _run_row(DROPPED_CONFIG, started_at=SPACED_START)
    return dataclasses.replace(row, environment_json=PQ_UNAVAILABLE_ENV, **overrides)


def _foreign_config_json() -> str:
    """``SPACED_CONFIG`` plus a key this ``SweepConfig`` has never heard of (a newer pqbench)."""
    data = json.loads(SPACED_CONFIG.to_json())
    data["new_knob"] = 7
    return json.dumps(data, sort_keys=True)


def _dropped(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if "dropped from the grid" in r.getMessage()]


def test_the_planner_warns_once_per_run_not_once_per_refresh(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The planner is memoised, so its availability WARNINGs do not repeat on every poll."""
    path = _db(tmp_path / "dropped.db", _dropped_pq_run())
    builder = _builder(path)
    with caplog.at_level(logging.WARNING, logger="pqbench.sweep"):
        for _ in range(3):
            payload = builder.build().to_json()
            assert payload["run"]["config"]["dropped_kex"] == ["pq_only"]
            assert payload["run"]["config"]["dropped_certs"] == []
            assert payload["run"]["config"]["kex_configs"] == ["classical", "hybrid", "pq_only"]
            assert payload["server"]["db_state"] == "ok"
    assert len(_dropped(caplog)) == 1


def test_switching_runs_rebuilds_the_planner(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """The memo is keyed by run and its config/availability JSON, so a different run warns again."""
    path = _db(tmp_path / "two.db", _dropped_pq_run(), _dropped_pq_run(notes="second"))
    with ResultRepository.open_read_only(path) as repository:
        run_ids = [run.run_id for run in repository.list_runs()]
    assert len(run_ids) == 2
    wanted = iter([run_ids[0], run_ids[1], run_ids[0]])
    builder = _builder(path, selector=lambda _repository: next(wanted))
    with caplog.at_level(logging.WARNING, logger="pqbench.sweep"):
        seen = [builder.build().to_json()["run"]["id"] for _ in range(3)]
    assert seen == [run_ids[0], run_ids[1], run_ids[0]]
    assert len(_dropped(caplog)) == 3


def test_a_foreign_sweep_config_is_an_error_state_without_a_previous_render(tmp_path: Path) -> None:
    """A stored config this version cannot read is a ``db_state="error"``, never a traceback."""
    run = dataclasses.replace(
        _run_row(SPACED_CONFIG, started_at=SPACED_START), sweep_config_json=_foreign_config_json()
    )
    payload = _state(_db(tmp_path / "foreign.db", run)).to_json()
    assert payload["run"] is None
    assert payload["progress"] is None
    assert payload["cells"] == []
    assert payload["server"]["db_state"] == "error"
    assert "TypeError" in payload["server"]["message"]
    assert "new_knob" in payload["server"]["message"]


def test_a_foreign_sweep_config_holds_the_previous_sections(tmp_path: Path) -> None:
    good = _db(tmp_path / "good.db", _run_row(SPACED_CONFIG, started_at=SPACED_START))
    bad = _db(
        tmp_path / "bad.db",
        dataclasses.replace(
            _run_row(SPACED_CONFIG, started_at=SPACED_START), sweep_config_json=_foreign_config_json()
        ),
    )
    calls: list[int] = []

    def factory() -> ResultRepository:
        calls.append(1)
        return ResultRepository.open_read_only(good if len(calls) == 1 else bad)

    builder = _builder(good, factory=factory)
    first = builder.build().to_json()
    assert first["server"]["db_state"] == "ok"
    second = builder.build().to_json()
    assert second["server"]["db_state"] == "error"
    assert second["run"] == first["run"]
    assert second["progress"] == first["progress"]
    assert second["cells"] == first["cells"]
    assert second["feed"] == first["feed"]


class _SnapshotSpy:
    """A repository wrapper recording whether each call happened inside a ``read_snapshot`` block."""

    def __init__(self, inner: ResultRepository) -> None:
        self._inner = inner
        self._depth = 0
        self.snapshots = 0
        self.calls: list[tuple[str, bool]] = []

    @contextlib.contextmanager
    def read_snapshot(self) -> Iterator[None]:
        self.snapshots += 1
        self._depth += 1
        try:
            with self._inner.read_snapshot():
                yield
        finally:
            self._depth -= 1

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._inner, name)
        if not callable(attribute):
            return attribute

        def recorded(*args: Any, **kwargs: Any) -> Any:
            self.calls.append((name, self._depth > 0))
            return attribute(*args, **kwargs)

        return recorded

    def __enter__(self) -> _SnapshotSpy:
        return self

    def __exit__(self, *exc: object) -> None:
        self._inner.close()


def test_every_read_of_one_build_happens_in_one_snapshot(spaced_db: Path) -> None:
    """All six reads of a build share one deferred transaction, so the sections agree (§2.1)."""
    spies: list[_SnapshotSpy] = []

    def factory() -> _SnapshotSpy:
        spy = _SnapshotSpy(ResultRepository.open_read_only(spaced_db))
        spies.append(spy)
        return spy

    payload = _builder(spaced_db, factory=factory).build().to_json()
    assert payload["server"]["db_state"] == "ok"
    assert payload["progress"]["rate_per_min"] is not None  # the rate read ran too
    assert len(spies) == 1
    spy = spies[0]
    assert spy.snapshots == 1
    inside = {name for name, in_snapshot in spy.calls if in_snapshot}
    assert inside == {
        "get_run",
        "run_counts",
        "fetch_profile_verifications",
        "recent_trials",
        "fetch_metric_rows",
        "trials_started_since",
    }
    assert [name for name, in_snapshot in spy.calls if not in_snapshot] == ["latest_run_id"]


def test_boundary_splits_by_mtu_and_counts_lossy_and_clean_separately() -> None:
    """``_boundary`` keys on MTU (which ``cells`` cannot) and keeps the clean-link null apart."""
    from pqbench.dashboard.data import _boundary

    def row(kex: str, mtu: int, loss: float, retrans: int, hello: int) -> tuple[Any, ...]:
        values = {
            "mtu": mtu, "client_tcpi_total_retrans": retrans, "server_tcpi_total_retrans": 0,
            "client_hello_bytes": hello, "client_tcpi_snd_mss": mtu - 52, "capture_ok": 1,
            "data_packet_count_c2s": 1 if hello <= mtu - 52 else 2,
        }
        return (20.0, loss, 0.0, kex, "ecdsa_p256", 1, values)

    rows = [
        row("pq_only", 1500, 2.0, 0, 1372), row("pq_only", 1500, 2.0, 1, 1372),
        row("pq_only", 1400, 2.0, 1, 1372), row("pq_only", 1400, 0.0, 0, 1372),
        row("classical", 1400, 2.0, 0, 220), row("classical", 1500, 0.0, 0, 220),
        (20.0, 2.0, 0.0, "classical", "ecdsa_p256", 1, {"client_tcpi_total_retrans": 1}),  # no mtu: skipped
    ]
    got = {(b.kex, b.mtu): b.to_json() for b in _boundary(rows)}
    assert [key for key in got] == [("classical", 1500), ("classical", 1400), ("pq_only", 1500), ("pq_only", 1400)]
    falcon_split = got[("pq_only", 1400)]
    assert (falcon_split["lossy_n"], falcon_split["lossy_retrans"], falcon_split["clean_n"]) == (1, 1, 1)
    assert falcon_split["mss_p50"] == 1348 and falcon_split["c2s_data_packets_p50"] == 2
    falcon_whole = got[("pq_only", 1500)]
    assert (falcon_whole["lossy_n"], falcon_whole["lossy_retrans"]) == (2, 1)
    assert falcon_whole["lossy_retrans_pct"] == pytest.approx(50.0)
    assert got[("classical", 1500)]["lossy_retrans_pct"] is None  # only a clean-link trial there
