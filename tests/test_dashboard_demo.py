"""Tests for ``pqbench.dashboard.demo`` (DASHBOARD-DESIGN.md §6.1).

The demo writer is the only part of the dashboard that *writes*, so these tests check both the
determinism of the synthetic data and that the real readers accept it: the analysis queries, the
figure renderer and -- when it is present -- ``StateBuilder``.  Siblings that other workers own
are imported inside the tests (``pytest.importorskip``) so this module also runs alone.
"""

from __future__ import annotations

import json
import math
import time
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pqbench.dashboard.demo import (
    CAPTURE_FAIL_RATE,
    DEMO_CONFIG,
    EXTRA_CERT_BYTES,
    FAILURE_RATE,
    LOOPBACK_BYTES,
    DemoWriter,
    TickingClock,
)
from pqbench.profiles import CertProfile, KexConfig
from pqbench.storage.repository import ResultRepository
from pqbench.sweep import SweepConfig

CLOCK_START = 1_790_000_000.0
CLOCK_STEP_S = 0.25
SEED = 20260920

#: 3 latencies x 1 loss x 3 kex x 1 cert x depth 1 x 4 repetitions = 36 trials in 3 blocks,
#: so the middle block is the one whose RTT verification fails (§6 generator rules).
TEST_CONFIG = SweepConfig(
    latencies_ms=(0.0, 20.0, 100.0),
    losses_pct=(1.0,),
    jitter_ms=(0.0,),
    kex_configs=(KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY),
    cert_profiles=(CertProfile.ECDSA_P256,),
    chain_depths=(1,),
    repetitions=4,
    warmup=1,
    pcap=True,
    capture_packets=False,
    notes="demo writer test",
)
TEST_TRIALS = 36
TEST_CELLS = 9  # 3 profiles x 3 kex x 1 cert x 1 depth


def _writer(db: Path, *, config: SweepConfig = TEST_CONFIG, seed: int = SEED,
            rate_per_s: float = 1000.0, sleep: Any = None) -> DemoWriter:
    """A writer on a fresh repository with a deterministic clock (closed by the caller)."""
    return DemoWriter(
        ResultRepository(db),
        config,
        rate_per_s=rate_per_s,
        seed=seed,
        clock=TickingClock(CLOCK_START, CLOCK_STEP_S),
        sleep=sleep if sleep is not None else (lambda _seconds: None),
    )


@pytest.fixture
def demo_db(tmp_path: Path) -> Iterator[tuple[Path, DemoWriter]]:
    """A fully written demo database plus its (still open) writer."""
    db = tmp_path / "demo.db"
    writer = _writer(db)
    written = writer.run_all()
    assert written == TEST_TRIALS
    try:
        yield db, writer
    finally:
        writer.close()


# --------------------------------------------------------------------------------------------
# TickingClock
# --------------------------------------------------------------------------------------------


def test_ticking_clock_is_deterministic() -> None:
    clock = TickingClock(100.0, 0.5)
    assert [clock(), clock(), clock()] == [100.0, 100.5, 101.0]
    assert clock.calls == 3


# --------------------------------------------------------------------------------------------
# Plan and configuration
# --------------------------------------------------------------------------------------------


def test_default_demo_config_is_the_documented_grid() -> None:
    assert DEMO_CONFIG.latencies_ms == (0.0, 20.0, 50.0, 100.0, 200.0)
    assert DEMO_CONFIG.losses_pct == (0.0, 1.0)
    assert len(DEMO_CONFIG.kex_configs) == 3 and len(DEMO_CONFIG.cert_profiles) == 2
    assert DEMO_CONFIG.repetitions == 20 and DEMO_CONFIG.warmup == 2
    assert DEMO_CONFIG.pcap is True and DEMO_CONFIG.capture_packets is False
    # 10 profiles x 6 cells x 20 repetitions
    assert len(DemoWriter(ResultRepository(":memory:")).plan) == 1200


def test_plan_comes_from_the_planner_and_marks_the_middle_block_as_failing(tmp_path: Path) -> None:
    writer = _writer(tmp_path / "plan.db")
    try:
        plan = writer.plan
        assert len(plan) == TEST_TRIALS
        blocks = list(dict.fromkeys(t.profile.profile_id for t in plan))
        assert len(blocks) == 3
        assert writer.failing_profile_id == blocks[len(blocks) // 2]
        assert writer.remaining == TEST_TRIALS
        assert writer.run_id is None
    finally:
        writer.close()


def test_a_read_only_repository_is_refused(tmp_path: Path) -> None:
    db = tmp_path / "ro.db"
    db.touch()
    with pytest.raises(ValueError, match="writable"):
        DemoWriter(ResultRepository.open_read_only(db))


def test_a_non_positive_rate_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="rate_per_s"):
        DemoWriter(ResultRepository(tmp_path / "x.db"), TEST_CONFIG, rate_per_s=0.0)


# --------------------------------------------------------------------------------------------
# What run_all() writes
# --------------------------------------------------------------------------------------------


def test_run_all_writes_the_plan_and_finishes_the_run(demo_db: tuple[Path, DemoWriter]) -> None:
    db, writer = demo_db
    assert writer.remaining == 0
    assert writer.step() is False  # exhausted, and finishing stays a one-off
    with ResultRepository(db) as repo:
        run = repo.get_run(1)
        assert run.status == "finished"
        assert run.finished_at is not None and run.plan_seed == SEED
        assert run.warmup_count == TEST_CONFIG.warmup and run.repetitions == TEST_CONFIG.repetitions
        assert run.notes == TEST_CONFIG.notes
        assert SweepConfig.from_json(run.sweep_config_json) == TEST_CONFIG
        assert repo.count_trials(1) == TEST_TRIALS
        environment = json.loads(run.environment_json)
        assert environment["kex_available"] == {k.value: True for k in KexConfig}
        assert environment["cert_profiles_available"] == {c.value: True for c in CertProfile}
        assert json.loads(run.cert_profiles_json)["ecdsa_p256"] == {"available": True, "reason": None}


def test_the_same_seed_writes_identical_rows(tmp_path: Path) -> None:
    rows: list[list[dict[str, Any]]] = []
    for name in ("a.db", "b.db"):
        writer = _writer(tmp_path / name)
        try:
            writer.run_all()
            with ResultRepository(tmp_path / name) as repo:
                rows.append([
                    {k: v for k, v in trial.to_row().items() if k != "trial_id"}
                    for trial in repo.fetch_trials(1, include_warmup=True)
                ])
        finally:
            writer.close()
    assert rows[0] == rows[1]
    assert len(rows[0]) == TEST_TRIALS


def test_a_different_seed_writes_different_rows(tmp_path: Path) -> None:
    def handshakes(name: str, seed: int) -> list[int | None]:
        writer = _writer(tmp_path / name, seed=seed)
        try:
            writer.run_all()
            with ResultRepository(tmp_path / name) as repo:
                return [t.handshake_ns for t in repo.fetch_trials(1, include_warmup=True)]
        finally:
            writer.close()

    assert handshakes("s1.db", SEED) != handshakes("s2.db", SEED + 1)


def test_warmups_are_the_first_executions_of_every_cell(demo_db: tuple[Path, DemoWriter]) -> None:
    db, _writer_obj = demo_db
    with ResultRepository(db) as repo:
        trials = repo.fetch_trials(1, include_warmup=True)
    cells: dict[tuple[str, str, str, int], list[Any]] = {}
    for trial in trials:
        cells.setdefault((trial.profile_id, trial.kex_group, trial.cert_profile, trial.chain_depth), []).append(trial)
    assert len(cells) == TEST_CELLS
    for cell in cells.values():
        assert len(cell) == TEST_CONFIG.repetitions
        warmups = sorted(t.repetition_index for t in cell if t.is_warmup)
        assert warmups == list(range(TEST_CONFIG.warmup))
        assert sorted(t.repetition_index for t in cell) == list(range(TEST_CONFIG.repetitions))


def test_one_verification_per_profile_and_exactly_one_failure(demo_db: tuple[Path, DemoWriter]) -> None:
    db, writer = demo_db
    with ResultRepository(db) as repo:
        verifications = repo.fetch_profile_verifications(1)
    assert len(verifications) == 3
    assert len({v.profile_id for v in verifications}) == 3
    failing = [v for v in verifications if not v.ok]
    assert [v.profile_id for v in failing] == [writer.failing_profile_id]
    assert "tolerance" in (failing[0].reason or "")
    assert failing[0].rtt_median_ms is not None
    assert failing[0].rtt_median_ms > failing[0].configured_rtt_ms + failing[0].tolerance_ms
    for good in (v for v in verifications if v.ok):
        assert good.reason == "within tolerance"
        assert abs((good.rtt_median_ms or 0.0) - good.configured_rtt_ms) <= good.tolerance_ms
        assert good.ping_sent == 20 and good.ping_received is not None and good.ping_received <= 20
        assert good.loss_probe_sent == 1000  # every test profile has loss > 0
        assert json.loads(good.netem_json)["demo"] is True


def test_trials_carry_their_blocks_measured_rtt(demo_db: tuple[Path, DemoWriter]) -> None:
    db, _writer_obj = demo_db
    with ResultRepository(db) as repo:
        verifications = {v.profile_id: v for v in repo.fetch_profile_verifications(1)}
        for trial in repo.fetch_trials(1, include_warmup=True):
            verification = verifications[trial.profile_id]
            assert trial.measured_rtt_ms == verification.rtt_median_ms
            assert trial.ping_sent == verification.ping_sent
            assert trial.ping_replies == verification.ping_received


def test_bytes_and_packets_follow_the_loopback_table(demo_db: tuple[Path, DemoWriter]) -> None:
    db, _writer_obj = demo_db
    with ResultRepository(db) as repo:
        trials = repo.fetch_trials(1, include_warmup=True, only_success=True)
    assert trials
    for trial in trials:
        hello, flight = LOOPBACK_BYTES[(trial.kex_group, trial.cert_profile)]
        flight += EXTRA_CERT_BYTES[trial.cert_profile] * (trial.chain_depth - 1)
        assert trial.client_hello_bytes == hello
        assert trial.server_flight_bytes == flight
        assert trial.bytes_c2s == hello + 80
        assert trial.bytes_s2c == flight
        assert trial.kex_group_name is not None and trial.kex_codepoint is not None
        if trial.capture_ok:
            assert trial.data_packet_count_c2s == math.ceil(hello / 1448) + 1
            assert trial.data_packet_count_s2c == math.ceil(flight / 1448)
            assert trial.bytes_c2s_wire is not None and trial.bytes_c2s_wire > trial.bytes_c2s
        else:
            assert trial.data_packet_count_c2s is None
            assert trial.capture_issues == ("CAP_EMPTY",)


def test_handshake_times_scale_with_the_emulated_rtt(demo_db: tuple[Path, DemoWriter]) -> None:
    db, _writer_obj = demo_db
    with ResultRepository(db) as repo:
        trials = [t for t in repo.fetch_trials(1, only_success=True) if not t.is_warmup]
    by_rtt: dict[float, list[float]] = {}
    for trial in trials:
        assert trial.handshake_ns is not None
        by_rtt.setdefault(trial.latency_ms, []).append(trial.handshake_ns / 1e6)
    assert sorted(by_rtt) == [0.0, 20.0, 100.0]
    fastest = min(by_rtt[0.0])
    assert 0.0 < fastest < 5.0  # crypto only on a 0 ms link
    assert min(by_rtt[20.0]) >= 20.0 * 1.5
    assert min(by_rtt[100.0]) >= 100.0 * 1.5


def test_failures_and_capture_failures_stay_rare_and_well_formed(tmp_path: Path) -> None:
    """A bigger run: failure and capture-failure rates are respected and their rows are consistent."""
    db = tmp_path / "big.db"
    writer = _writer(db, config=DEMO_CONFIG)
    try:
        assert writer.run_all() == 1200
        with ResultRepository(db) as repo:
            trials = repo.fetch_trials(1, include_warmup=True)
    finally:
        writer.close()
    failed = [t for t in trials if not t.success]
    uncaptured = [t for t in trials if t.capture_ok is False]
    assert len(failed) <= 4 * FAILURE_RATE * len(trials) + 2
    assert len(uncaptured) <= 4 * CAPTURE_FAIL_RATE * len(trials) + 2
    for trial in failed:
        assert trial.handshake_ns is None and trial.total_ns is None
        assert trial.bytes_c2s is None and trial.bytes_s2c is None
        assert trial.handshake_kind is None
        assert trial.error_kind in ("timeout", "tls", "runner_error")
        assert trial.error_message
    kinds = Counter(t.error_kind for t in failed)
    assert set(kinds) <= {"timeout", "tls", "runner_error"}


# --------------------------------------------------------------------------------------------
# The real readers accept the synthetic data
# --------------------------------------------------------------------------------------------


def test_condition_queries_see_one_cell_per_condition_without_failures(demo_db: tuple[Path, DemoWriter]) -> None:
    db, _writer_obj = demo_db
    queries_mod = pytest.importorskip("pqbench.analysis.queries")
    with ResultRepository(db) as repo:
        table = queries_mod.ConditionQueries(repo).metric_table(1, "handshake_ns")
        measured = [t for t in repo.fetch_trials(1, only_success=True) if not t.is_warmup]
    assert len(table) == TEST_CELLS
    for _key, summary in table.rows:
        # 4 repetitions - 1 warm-up = 3 measured trials, minus any (rare) failure
        assert 2 <= summary.n <= 3
    assert sum(summary.n for _key, summary in table.rows) == len(measured)


def test_the_figure_renderer_accepts_the_demo_database(demo_db: tuple[Path, DemoWriter], tmp_path: Path) -> None:
    db, _writer_obj = demo_db
    plots = pytest.importorskip("pqbench.analysis.plots")
    out_dir = tmp_path / "figures"
    with ResultRepository(db) as repo:
        outputs = plots.Plotter(repo, out_dir).render_all(1)
    assert len(outputs) == 5
    for output in outputs:
        assert Path(output.png).is_file() and Path(output.svg).is_file() and Path(output.csv).is_file()


def test_state_builder_reads_the_demo_database_while_the_writer_is_open(demo_db: tuple[Path, DemoWriter]) -> None:
    db, _writer_obj = demo_db
    data = pytest.importorskip("pqbench.dashboard.data")
    builder = data.StateBuilder(
        lambda: ResultRepository.open_read_only(db),
        data.select_latest(),
        db_path=db,
        refresh_seconds=2.0,
        clock=lambda: CLOCK_START + 600.0,
    )
    payload = builder.build().to_json()
    assert payload["server"]["db_state"] == "ok"
    assert payload["run"]["status"] == "finished"
    assert payload["progress"]["planned_total"] == TEST_TRIALS
    assert payload["progress"]["done"] == TEST_TRIALS
    assert payload["progress"]["percent"] == 100.0
    assert len(payload["emulation"]) == 3
    assert any(row["verdict"] == "fail" for row in payload["emulation"])
    assert payload["cells"] and payload["bytes"] and payload["feed"]
    assert json.dumps(payload, allow_nan=False)


# --------------------------------------------------------------------------------------------
# The thread path
# --------------------------------------------------------------------------------------------


def test_start_then_stop_aborts_the_run(tmp_path: Path) -> None:
    db = tmp_path / "thread.db"
    writer = _writer(db, config=DEMO_CONFIG, rate_per_s=200.0, sleep=time.sleep)
    try:
        writer.start()
        deadline = time.monotonic() + 10.0
        while writer.remaining == len(writer.plan) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert writer.remaining < len(writer.plan), "the demo thread wrote nothing"
        writer.stop()
    finally:
        writer.close()
    with ResultRepository(db) as repo:
        run = repo.get_run(1)
        assert run.status == "aborted"
        assert run.notes.endswith("demo stopped")
        assert run.finished_at is not None
        assert 0 < repo.count_trials(1) < 1200


def test_start_twice_is_refused(tmp_path: Path) -> None:
    writer = _writer(tmp_path / "twice.db", rate_per_s=2.0, sleep=time.sleep)
    try:
        writer.start()
        with pytest.raises(RuntimeError, match="already running"):
            writer.start()
    finally:
        writer.close()
