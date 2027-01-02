"""Tests for pqbench.sweep: config loading, planning, duration model, row building and the executor.

The executor tests wire fake namespace / netem / RTT-verifier / trial-runner factories around a
REAL `ResultRepository` on a temporary SQLite file, so "written immediately" is checked by opening
a second connection while the sweep is still running. One test drives the real
`NamespaceManager` / `NetemController` / `RttVerifier` over a `FakeRunner` (I2's scripted
responses) to prove the executor speaks their real interfaces.
"""
from __future__ import annotations

import dataclasses
import itertools
import json
import logging
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from pqbench.capture import (
    FIRST_FLIGHT_COLUMNS,
    CapturedPacket,
    CaptureProcessStats,
    CaptureSummary,
    FirstFlightSummary,
    FlightAttribution,
    SynPhase,
)
from pqbench.commands import FakeResponse, FakeRunner
from pqbench.environment import EnvironmentInfo
from pqbench.netns import (
    NamespaceManager,
    NetemCommands,
    NetemController,
    NetemCounters,
    PingCommand,
    RttMeasurement,
    RttTolerance,
    RttVerdict,
    RttVerificationError,
    RttVerifier,
)
from pqbench.profiles import (
    DEFAULT_RTO_MIN_US,
    CertProfile,
    KexConfig,
    NetworkProfile,
    RecoveryArm,
    TrialConfig,
)
from pqbench.runner import CoreResult, TrialOutcome
from pqbench.storage.models import PacketRecord, Run
from pqbench.storage.repository import ResultRepository
from pqbench.sweep import (
    DEFAULT_CELL_PROFILES,
    LOSS_PROBE_UNAVAILABLE,
    MIN_TRIALS_FOR_CAPTURE_FRACTION,
    CellProfile,
    DurationEstimate,
    SweepAborted,
    SweepConfig,
    SweepExecutor,
    SweepPlanner,
    SweepResult,
    build_profile_verification,
    build_trial,
    trial_seconds,
)

# --------------------------------------------------------------------------- fixtures
# Same names/semantics as tests/conftest.py (I7); module-level definitions take precedence.


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture
def tmp_db(tmp_path: Path) -> Path:
    path = tmp_path / "pqbench-test.db"
    with ResultRepository(path) as repo:
        repo.init_schema()
    return path


# ---------------------------------------------------------------------------- helpers


def _write_yaml(tmp_path: Path, text: str, name: str = "sweep.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _small_config(**overrides: Any) -> SweepConfig:
    values: dict[str, Any] = {
        "latencies_ms": (0.0, 50.0),
        "kex_configs": ("classical", "hybrid"),
        "cert_profiles": ("ecdsa_p256",),
        "repetitions": 3,
        "warmup": 1,
        "capture_packets": False,
        "pcap": False,  # executor tests that do not care about captures run without tcpdump
        "loss_probe": False,
    }
    values.update(overrides)
    return SweepConfig(**values)


def _env() -> EnvironmentInfo:
    return EnvironmentInfo(
        git_commit="uncommitted", rustls_version="0.23.45", provider_name="aws-lc-rs", provider_version="1.18.1",
        pqbench_core_version="0.1.0", kex_available={"classical": True, "hybrid": True, "pq_only": True},
        cert_profiles_available={"ecdsa_p256": True, "mldsa44": True},
        cert_profiles_reason={"ecdsa_p256": None, "mldsa44": None}, kernel_version="6.18.33.2-microsoft-standard-WSL2",
        wsl_version="2.7.14.0", cpu_model="i9-13900F", cpu_count=32,
        ac_power="unknown", python_version="3.14.4", initcwnd=10, tcpdump_version="tcpdump version 4.99.6",
        iproute2_version="ip utility, iproute2-6.19.0", ethtool_version="ethtool version 6.19", hostname="wsl",
        captured_at="2026-09-19T17:00:00Z",
    )


def _create_run(repo: ResultRepository, config: SweepConfig, *, seed: int = 1) -> int:
    return repo.create_run(
        Run(
            started_at="2026-09-19T17:00:00Z", git_commit="uncommitted", rustls_version="0.23.45",
            provider_version="1.18.1", kernel_version="6.18.33.2-microsoft-standard-WSL2", cpu_model="i9-13900F",
            plan_seed=seed, warmup_count=config.warmup, repetitions=config.repetitions,
            sweep_config_json=config.to_json(), environment_json=_env().to_json(),
        )
    )


def _core_json(role: str, kex: str, *, success: bool = True, error: dict[str, str] | None = None,
               handshake_ns: int | None = 51_000_000, **overrides: Any) -> str:
    groups = {"classical": ("X25519", 0x001D), "hybrid": ("X25519MLKEM768", 0x11EC), "pq_only": ("MLKEM768", 0x0201)}
    name, cp = groups[kex]
    data: dict[str, Any] = {
        "schema_version": 1, "role": role, "success": success, "error": error, "kex_config": kex,
        "kex_groups_offered": [name], "kex_group_negotiated": {"name": name, "codepoint": cp},
        "tls_version": "TLSv1_3", "cipher_suite": "TLS13_AES_128_GCM_SHA256", "handshake_kind": "Full",
        "sni": "pqbench.local", "local_addr": "10.0.0.1:40000" if role == "client" else "10.0.0.2:38121",
        "peer_addr": "10.0.0.2:38121" if role == "client" else "10.0.0.1:40000",
        "tcp_connect_ns": 50_100_000 if role == "client" else None, "handshake_ns": handshake_ns,
        "total_ns": (handshake_ns or 0) + 50_100_000, "bytes_client_to_server": 1514, "bytes_server_to_client": 2450,
        "client_hello_bytes": 1451 if kex == "hybrid" else 235, "server_flight_bytes": 2450 if kex == "hybrid" else 1300,
        "peer_cert_chain_bytes": 512, "cert_chain_len": 1, "read_calls": 3, "write_calls": 2,
        "post_handshake_bytes_read": 24, "post_handshake_bytes_written": 24,
        "tcp_info": {"total_retrans": 1 if role == "client" else 0, "lost": 0, "retrans": 0, "snd_mss": 1448,
                     "snd_cwnd": 10, "rtt_us": 50100, "rttvar_us": 100, "rto_us": 250000,
                     "dsack_dups": 0, "total_rto": 1 if role == "client" else 0,
                     "total_rto_time_ms": 200 if role == "client" else 0, "total_rto_recoveries": 0},
        "recovery": {"arm": "base", "requested_us": None, "default_us": 200_000,
                     "applied_us": 200_000, "restored_us": None, "error": None},
        "timestamps": {"epoch_start_ns": 1_789_838_876_349_356_916, "ready_ns": None, "accept_ns": None,
                       "connect_start_ns": 1000, "connect_end_ns": 50_101_000, "first_write_ns": 50_150_000,
                       "first_read_ns": 100_000_000, "handshake_end_ns": 101_150_000, "close_ns": 102_000_000},
        "transport": "tcp", "rustls_version": "0.23.45", "provider_name": "aws-lc-rs", "provider_version": "1.18.1",
        "pqbench_core_version": "0.1.0", "pid": 4242,
    }
    data.update(overrides)
    return json.dumps(data, separators=(",", ":"))


def _summary(kex: str = "hybrid", **overrides: Any) -> CaptureSummary:
    cp = 0x11EC if kex == "hybrid" else 0x001D
    values: dict[str, Any] = {
        "packet_count_c2s": 7, "packet_count_s2c": 6, "data_packet_count_c2s": 3, "data_packet_count_s2c": 2,
        "max_packet_size": 1514, "retransmit_count": 0, "direction_changes": 3, "bytes_c2s_wire": 1900,
        "bytes_s2c_wire": 2700, "client_hello_record_bytes": 1451 if kex == "hybrid" else 235,
        "server_flight_payload_bytes": 2450 if kex == "hybrid" else 1300, "server_flight_wire_bytes": 2600,
        "server_flight_aligned": True, "hello_retry_request": False, "offered_groups": (cp,), "selected_group": cp,
        "syn_mss": 1460, "syn_to_synack_ns": 25_050_000, "dup_ack_count": 0, "out_of_order_count": 0,
        "foreign_frames": 0, "first_ts_ns": 1, "last_ts_ns": 2, "client_port": 40000, "truncated_tail": False,
        "anomalies": (),
        "packets": (
            CapturedPacket(0, "c2s", 74, 1_000, False, 0, 0x02, 0),
            CapturedPacket(1, "s2c", 74, 26_000_000, False, 0, 0x12, 0),
            CapturedPacket(2, "c2s", 1514, 50_000_000, False, 1448, 0x18, 1),
        ),
    }
    values.update(overrides)
    return CaptureSummary(**values)


def _outcome(config: TrialConfig, *, success: bool = True, error_kind: str | None = None,
             error_message: str | None = None, with_capture: bool = False, capture_anomalies: tuple[str, ...] = (),
             client: CoreResult | None | str = "default", server: CoreResult | None | str = "default",
             client_rc: int | None = 0, server_rc: int | None = 0, pcap_path: Path | None = None,
             handshake_ns: int | None = 51_000_000) -> TrialOutcome:
    kex = config.kex_config.value
    if client == "default":
        client = CoreResult.parse(_core_json("client", kex, handshake_ns=handshake_ns))
    if server == "default":
        server = CoreResult.parse(_core_json("server", kex, handshake_ns=handshake_ns))
    capture = _summary(kex) if with_capture else None
    stats = CaptureProcessStats(13, 13, 0, "13 packets captured", 0) if with_capture else None
    return TrialOutcome(
        config=config, success=success, error_kind=error_kind, error_message=error_message,
        server_port=38121, client_port=40000, client=client, server=server,  # type: ignore[arg-type]
        client_exit_code=client_rc, server_exit_code=server_rc, client_stderr="", server_stderr="READY 10.0.0.2:38121\n",
        capture=capture, capture_stats=stats, capture_anomalies=tuple(sorted(set(capture_anomalies) | set(capture.anomalies if capture else ()))),
        pcap_path=pcap_path, netem_before=None, netem_after=None, started_at="2026-09-19T17:01:00.000000Z",
        wall_clock_ns=450_000_000,
    )


def _measurement(median: float = 50.1, *, received: int = 20, transmitted: int = 20) -> RttMeasurement:
    if received == 0:
        nan = math.nan
        return RttMeasurement(transmitted, 0, 100.0, nan, nan, nan, nan, nan, nan, (), "no replies")
    samples = tuple(median + (i % 3) * 0.05 for i in range(received))
    return RttMeasurement(transmitted, received, 100.0 * (1 - received / transmitted), min(samples),
                          sum(samples) / len(samples), max(samples), 0.05, median, max(samples), samples,
                          "ping output")


def _verdict(configured: float, *, ok: bool = True) -> RttVerdict:
    median = configured + 0.1 if ok else configured / 2
    return RttVerdict(ok, "within tolerance" if ok else "median deviates", configured,
                      _measurement(median), max(2.0, 0.1 * configured))


def _cells_of(plan: Sequence[TrialConfig]) -> dict[tuple[Any, ...], list[TrialConfig]]:
    cells: dict[tuple[Any, ...], list[TrialConfig]] = {}
    for t in plan:
        cells.setdefault(t.cell_key, []).append(t)
    return cells


def _blocks_of(plan: Sequence[TrialConfig]) -> list[str]:
    return [pid for pid, _ in itertools.groupby(plan, key=lambda t: t.profile.profile_id)]


# ----------------------------------------------------------------------- SweepConfig


def test_config_defaults_match_design() -> None:
    cfg = SweepConfig(latencies_ms=(0, 20))
    assert cfg.repetitions == 100 and cfg.warmup == 10
    assert cfg.kex_configs == (KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY)
    assert cfg.cert_profiles == (CertProfile.ECDSA_P256, CertProfile.MLDSA44)
    assert cfg.chain_depths == (1,) and cfg.jitter_ms == (0.0,) and cfg.losses_pct == (0.0,)
    assert cfg.mtu == 1500 and cfg.bandwidth_mbit is None
    assert cfg.capture_packets is False and cfg.loss_probe is True
    assert cfg.pcap is True  # tcpdump + pcap analysis per trial is the default; only the packets TABLE is opt-in
    assert cfg.rtt_tolerance == RttTolerance(abs_ms=2.0, rel=0.10) and cfg.trial_timeout_s == 20.0
    assert cfg.latencies_ms == (0.0, 20.0)  # coerced to float
    assert cfg.notes == ""


def test_load_default_and_smoke_yaml(repo_root: Path) -> None:
    default = SweepConfig.load(repo_root / "sweep.yaml")
    assert default.latencies_ms == (0.0, 20.0, 50.0, 100.0, 200.0)
    assert default.losses_pct == (0.0, 0.5, 1.0, 2.0, 5.0)
    assert len(default.kex_configs) == 3 and len(default.cert_profiles) == 2 and default.chain_depths == (1,)
    assert default.repetitions == 100 and default.warmup == 10 and default.capture_packets is False
    assert default.pcap is True  # the 15,000-trial dataset gets its packet columns and pcap emulation guards
    assert len(default.profiles()) == 25

    smoke = SweepConfig.load(repo_root / "configs/sweeps/sweep-smoke.yaml")
    assert smoke.latencies_ms == (0.0, 20.0, 100.0) and smoke.losses_pct == (0.0,)
    assert smoke.kex_configs == (KexConfig.CLASSICAL, KexConfig.HYBRID)
    assert smoke.cert_profiles == (CertProfile.ECDSA_P256,)
    assert smoke.repetitions == 5 and smoke.warmup == 1 and smoke.capture_packets is True and smoke.pcap is True
    assert smoke.loss_probe is False and smoke.notes == "smoke"


def test_load_parses_strings_and_tolerance_mapping(tmp_path: Path) -> None:
    path = _write_yaml(tmp_path, "latencies_ms: [0, 20]\nkex_configs: [hybrid]\ncert_profiles: [mldsa44]\n"
                                 "chain_depths: [1, 3]\nrepetitions: 12\nwarmup: 2\nrtt_tolerance: {abs_ms: 3, rel: 0.2}\n"
                                 "trial_timeout_s: 7\nnotes: hi\n")
    cfg = SweepConfig.load(path)
    assert cfg.kex_configs == (KexConfig.HYBRID,) and cfg.cert_profiles == (CertProfile.MLDSA44,)
    assert cfg.chain_depths == (1, 3) and cfg.rtt_tolerance == RttTolerance(3.0, 0.2)
    assert cfg.trial_timeout_s == 7.0 and cfg.notes == "hi"


@pytest.mark.parametrize(
    ("yaml_text", "match"),
    [
        ("latencies_ms: [0]\nrepetition: 5\n", "unknown keys"),
        ("losses_pct: [0]\n", "latencies_ms is required"),
        ("latencies_ms: [0]\nrepetitions: 5\nwarmup: 5\n", "warmup"),
        ("latencies_ms: [0]\nkex_configs: [rsa]\n", "rsa"),
        ("latencies_ms: [0]\nmtu: 9000\n", "1500"),
        ("latencies_ms: [0]\nchain_depths: [4]\n", "chain_depths"),
        ("latencies_ms: [0]\nlosses_pct: [100]\n", "losses_pct"),
        ("latencies_ms: [0]\nrepetitions: 0\n", "repetitions"),
        ("latencies_ms: []\n", "latencies_ms"),
        ("latencies_ms: [0]\nrtt_tolerance: {abs: 1}\n", "rtt_tolerance"),
        ("- a\n- b\n", "mapping"),
        # a duplicate grid value would double a cell's repetitions behind runs.repetitions' back
        ("latencies_ms: [20, 20]\n", "latencies_ms contains duplicates"),
        ("latencies_ms: [50]\njitter_ms: [0, 0]\n", "jitter_ms contains duplicates"),
        ("latencies_ms: [50]\nlosses_pct: [1, 1.0]\n", "losses_pct contains duplicates"),
        ("latencies_ms: [0]\ncapture_packets: true\npcap: false\n", "requires pcap"),
    ],
)
def test_load_rejects_bad_configs(tmp_path: Path, yaml_text: str, match: str) -> None:
    path = _write_yaml(tmp_path, yaml_text)
    with pytest.raises(ValueError, match=match):
        SweepConfig.load(path)


def test_duplicate_grid_values_rejected_when_constructed_directly() -> None:
    with pytest.raises(ValueError, match="latencies_ms contains duplicates"):
        SweepConfig(latencies_ms=(20, 20.0), repetitions=12, warmup=2)
    # distinct values are fine and keep exactly one block per profile
    cfg = SweepConfig(latencies_ms=(20, 50), repetitions=12, warmup=2)
    assert len({p.profile_id for p in cfg.profiles()}) == len(cfg.profiles()) == 2


def test_profiles_cross_product_and_impossible_jitter_skipped(caplog: pytest.LogCaptureFixture) -> None:
    cfg = SweepConfig(latencies_ms=(0, 20), jitter_ms=(0, 5), losses_pct=(0, 1))
    with caplog.at_level(logging.WARNING, logger="pqbench.sweep"):
        profiles = cfg.profiles()
    # jitter 5 > latency 0 is invalid for the two loss values -> 8 - 2 = 6 profiles
    assert len(profiles) == 6
    assert all(p.jitter_ms <= p.latency_ms for p in profiles)
    assert sum("skipping profile" in r.message for r in caplog.records) == 2
    assert profiles[0] == NetworkProfile(0.0, 0.0, 0.0) and profiles[-1] == NetworkProfile(20.0, 5.0, 1.0)


def test_to_json_is_canonical_and_round_trips(repo_root: Path) -> None:
    cfg = SweepConfig.load(repo_root / "configs/sweeps/sweep-smoke.yaml")
    text = cfg.to_json()
    data = json.loads(text)
    assert list(data) == sorted(data)
    assert data["kex_configs"] == ["classical", "hybrid"] and data["rtt_tolerance"] == {"abs_ms": 2.0, "rel": 0.1}
    assert data["pcap"] is True and data["capture_packets"] is True
    assert SweepConfig.from_json(text) == cfg
    assert SweepConfig.from_json(text).to_json() == text
    # the resume check compares this string: a different grid must differ
    assert SweepConfig.load(repo_root / "sweep.yaml").to_json() != text


# ---------------------------------------------------------------------- SweepPlanner


def test_default_grid_plans_15000_trials_and_150_cells(repo_root: Path) -> None:
    cfg = SweepConfig.load(repo_root / "sweep.yaml")
    planner = SweepPlanner(cfg, ["classical", "hybrid", "pq_only"], ["ecdsa_p256", "mldsa44"])
    assert len(planner.cells()) == 25 * 3 * 2 * 1
    plan = planner.plan(seed=42)
    assert len(plan) == 15_000
    assert planner.seed_used == 42
    assert planner.dropped_note() == ""


def test_smoke_grid_plans_30_trials(repo_root: Path) -> None:
    cfg = SweepConfig.load(repo_root / "configs/sweeps/sweep-smoke.yaml")
    plan = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"]).plan(seed=1)
    assert len(plan) == 30
    assert all(t.capture_packets for t in plan)
    assert sum(t.is_warmup for t in plan) == 6  # 1 warm-up per cell, 6 cells


def test_repetition_index_is_execution_order_and_warmup_marks_first_executions() -> None:
    cfg = _small_config(repetitions=7, warmup=3, kex_configs=("classical", "hybrid", "pq_only"))
    plan = SweepPlanner(cfg, ["classical", "hybrid", "pq_only"], ["ecdsa_p256"]).plan(seed=3)
    cells = _cells_of(plan)
    assert len(cells) == 2 * 3
    for trials in cells.values():
        # indices appear in execution order 0..reps-1 within each cell
        assert [t.repetition_index for t in trials] == list(range(7))
        assert [t.is_warmup for t in trials] == [True, True, True, False, False, False, False]
        assert sum(t.is_warmup for t in trials) == cfg.warmup
    # the first executed trial of each cell is a warm-up, the last one never is
    for t in plan:
        assert t.is_warmup == (t.repetition_index < cfg.warmup)


def test_plan_is_a_pure_function_of_config_and_seed() -> None:
    cfg = _small_config(repetitions=5)
    a = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"]).plan(seed=11)
    b = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"]).plan(seed=11)
    c = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"]).plan(seed=12)
    assert a == b
    assert a != c
    assert {t.trial_key for t in a} == {t.trial_key for t in c}  # same trials, different order


def test_plan_is_actually_shuffled_within_blocks_and_across_blocks() -> None:
    cfg = SweepConfig(latencies_ms=(0, 20, 50), kex_configs=("classical", "hybrid", "pq_only"),
                      cert_profiles=("ecdsa_p256",), repetitions=10, warmup=2)
    planner = SweepPlanner(cfg, ["classical", "hybrid", "pq_only"], ["ecdsa_p256"])
    unshuffled = [
        (profile.profile_id, kex.value, rep)
        for profile in cfg.profiles()
        for kex in cfg.kex_configs
        for rep in range(cfg.repetitions)
    ]
    block_orders: set[tuple[str, ...]] = set()
    for seed in range(8):
        plan = planner.plan(seed=seed)
        # profile blocks are contiguous: exactly one block per profile
        blocks = _blocks_of(plan)
        assert len(blocks) == 3 and len(set(blocks)) == 3
        block_orders.add(tuple(blocks))
        # within every block the kex sequence is interleaved, never "all classical, then all hybrid, ..."
        for _, group in itertools.groupby(plan, key=lambda t: t.profile.profile_id):
            kexes = [t.kex_config.value for t in group]
            runs = [k for k, _ in itertools.groupby(kexes)]
            assert len(runs) > 3, "cells were not interleaved inside the profile block"
        assert [(t.profile.profile_id, t.kex_config.value, t.repetition_index) for t in plan] != unshuffled
    assert len(block_orders) > 1, "profile block order never changed with the seed"


def test_seed_none_draws_a_seed_and_records_it() -> None:
    cfg = _small_config(repetitions=2, warmup=1)
    planner = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"])
    assert planner.seed_used is None
    plan = planner.plan(seed=None)
    assert planner.seed_used is not None and 0 <= planner.seed_used < 2**31
    again = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"]).plan(seed=planner.seed_used)
    assert again == plan


def test_unavailable_kex_and_cert_are_dropped_with_a_logged_note(caplog: pytest.LogCaptureFixture) -> None:
    cfg = SweepConfig(latencies_ms=(0,), repetitions=2, warmup=1)  # all 3 kex, both certs
    with caplog.at_level(logging.WARNING, logger="pqbench.sweep"):
        planner = SweepPlanner(cfg, available_kex=["classical", "hybrid"], available_certs=["ecdsa_p256"])
    assert planner.kex_configs == (KexConfig.CLASSICAL, KexConfig.HYBRID)
    assert planner.cert_profiles == (CertProfile.ECDSA_P256,)
    assert planner.dropped_kex == (KexConfig.PQ_ONLY,) and planner.dropped_certs == (CertProfile.MLDSA44,)
    note = planner.dropped_note()
    assert "pq_only" in note and "mldsa44" in note
    messages = [r.message for r in caplog.records]
    assert any("pq_only" in m for m in messages) and any("mldsa44" in m for m in messages)
    plan = planner.plan(seed=0)
    assert len(plan) == 1 * 2 * 1 * 2
    assert {t.kex_config for t in plan} == {KexConfig.CLASSICAL, KexConfig.HYBRID}
    assert {t.cert_profile for t in plan} == {CertProfile.ECDSA_P256}


def test_nothing_available_yields_empty_plan(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.ERROR, logger="pqbench.sweep"):
        planner = SweepPlanner(_small_config(), available_kex=[], available_certs=["ecdsa_p256"])
    assert planner.plan(seed=0) == [] and planner.cells() == []
    assert any("no requested kex" in r.message for r in caplog.records)


# ------------------------------------------------------------------ duration model


def test_trial_seconds_components() -> None:
    cell = CellProfile(data_frames=9, server_flight_bytes=2400)
    parts = trial_seconds(50.0, 0.0, cell, fixed_s=0.4)
    assert parts["fixed"] == 0.4
    # rtt + rtt*(1+0) + rtt/2 + crypto = 0.05 + 0.05 + 0.025 + 0.002
    assert parts["network"] == pytest.approx(0.127)
    assert parts["loss"] == 0.0
    lossy = trial_seconds(50.0, 2.0, cell, fixed_s=0.4)
    # p * (2*1.0 + 9 * (0.05 + max(0.025, 0.2)))
    assert lossy["loss"] == pytest.approx(0.02 * (2.0 + 9 * 0.25))
    # a flight bigger than IW10 * MSS costs one more RTT
    big = trial_seconds(100.0, 0.0, CellProfile(16, 20_000), fixed_s=0.0)
    small = trial_seconds(100.0, 0.0, CellProfile(16, 14_000), fixed_s=0.0)
    assert big["network"] - small["network"] == pytest.approx(0.1)


def test_default_cell_profiles_cover_the_grid_and_grow_with_mldsa_and_depth() -> None:
    assert set(DEFAULT_CELL_PROFILES) == {(k.value, c.value, d) for k in KexConfig for c in CertProfile for d in (1, 2, 3)}
    ecdsa1 = DEFAULT_CELL_PROFILES[("hybrid", "ecdsa_p256", 1)]
    mldsa1 = DEFAULT_CELL_PROFILES[("hybrid", "mldsa44", 1)]
    mldsa3 = DEFAULT_CELL_PROFILES[("hybrid", "mldsa44", 3)]
    assert (ecdsa1.data_frames, ecdsa1.server_flight_bytes) == (9, 2400)
    assert DEFAULT_CELL_PROFILES[("classical", "ecdsa_p256", 1)].data_frames == 7
    assert mldsa1.data_frames == 12 and mldsa1.server_flight_bytes == 7900
    assert mldsa3.server_flight_bytes > mldsa1.server_flight_bytes > ecdsa1.server_flight_bytes


def test_default_grid_estimate_is_two_to_five_hours(repo_root: Path) -> None:
    cfg = SweepConfig.load(repo_root / "sweep.yaml")
    planner = SweepPlanner(cfg, ["classical", "hybrid", "pq_only"], ["ecdsa_p256", "mldsa44"])
    plan = planner.plan(seed=1)
    est = planner.estimate_duration(plan)
    assert isinstance(est, DurationEstimate)
    assert est.trials == 15_000
    assert 2 * 3600 <= est.seconds <= 5 * 3600, est.format()
    assert est.low_s == pytest.approx(0.85 * est.seconds) and est.high_s == pytest.approx(1.5 * est.seconds)
    assert est.seconds == pytest.approx(est.fixed_s + est.network_s + est.loss_s + est.setup_s)
    assert est.fixed_s == pytest.approx(0.40 * 15_000)
    assert est.per_trial_overhead_s == 0.40
    text = est.format()
    assert text.startswith("15000 trials, ≈ ") and " h (" in text and "fixed" in text and "setup" in text


def test_smoke_estimate_is_under_two_minutes(repo_root: Path) -> None:
    cfg = SweepConfig.load(repo_root / "configs/sweeps/sweep-smoke.yaml")
    planner = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"])
    est = planner.estimate_duration(planner.plan(seed=1))
    assert est.trials == 30 and 10 < est.seconds < 120
    assert est.loss_s == 0.0
    assert " s (" in est.format() or " min (" in est.format()


def test_estimate_is_monotonic_in_latency_and_loss() -> None:
    def total(latency: float, loss: float) -> float:
        cfg = SweepConfig(latencies_ms=(latency,), losses_pct=(loss,), kex_configs=("hybrid",),
                          cert_profiles=("ecdsa_p256",), repetitions=20, warmup=2)
        planner = SweepPlanner(cfg, ["hybrid"], ["ecdsa_p256"])
        return planner.estimate_duration(planner.plan(seed=0)).seconds

    assert total(0, 0) < total(50, 0) < total(200, 0)
    assert total(50, 0) < total(50, 1) < total(50, 5)
    assert total(200, 5) > total(0, 0)


def test_estimate_uses_calibration_and_overhead(tmp_path: Path) -> None:
    cfg = _small_config(repetitions=4, warmup=1)
    planner = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"])
    plan = planner.plan(seed=0)
    base = planner.estimate_duration(plan)
    slower = planner.estimate_duration(plan, per_trial_overhead_s=0.9)
    assert slower.fixed_s == pytest.approx(0.9 * len(plan)) and slower.network_s == base.network_s
    heavy = {("hybrid", "ecdsa_p256", 1): CellProfile(30, 60_000)}
    assert planner.estimate_duration(plan, cell_profiles=heavy).network_s > base.network_s

    assert SweepPlanner.load_calibration(tmp_path / "missing.json") is None
    bad = tmp_path / "bad.json"
    bad.write_text('{"cells": {}}', encoding="utf-8")
    assert SweepPlanner.load_calibration(bad) is None
    malformed = tmp_path / "malformed.json"
    malformed.write_text('{"fixed_s": 0.3, "cells": {"hybrid|ecdsa_p256|1": {"data_frames": "x"}}}', encoding="utf-8")
    assert SweepPlanner.load_calibration(malformed) is None
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"fixed_s": 0.31, "source_run_id": 3,
                                "cells": {"hybrid|ecdsa_p256|1": {"data_frames": 9, "server_flight_bytes": 2450}}}),
                    encoding="utf-8")
    loaded = SweepPlanner.load_calibration(good)
    assert loaded is not None
    fixed_s, cells = loaded
    assert fixed_s == 0.31 and cells == {("hybrid", "ecdsa_p256", 1): CellProfile(9, 2450, 0.002)}


# -------------------------------------------------------------------- build_trial


def _config(profile: NetworkProfile = NetworkProfile(50.0), kex: str = "hybrid", rep: int = 3, warmup: bool = False,
            capture: bool = True, arm: str = "base") -> TrialConfig:
    return TrialConfig(profile, KexConfig(kex), CertProfile.ECDSA_P256, 1, rep, warmup, capture,
                       recovery_arm=RecoveryArm(arm))


def test_build_trial_maps_a_successful_captured_outcome() -> None:
    config = _config()
    outcome = _outcome(config, with_capture=True, pcap_path=Path("/runs/1/pcaps/trial-000007.pcap"))
    before = (NetemCounters(100, 1, 50_000), NetemCounters(200, 2, 90_000))
    after = (NetemCounters(107, 1, 51_900), NetemCounters(206, 3, 92_700))
    trial = build_trial(9, config, outcome, _verdict(50.0), before, after)

    assert trial.trial_id is None and trial.run_id == 9
    assert trial.profile_id == config.profile.profile_id and trial.latency_ms == 50.0 and trial.configured_rtt_ms == 50.0
    assert trial.kex_group == "hybrid"  # CONFIG name in the spec column ...
    assert trial.kex_group_name == "X25519MLKEM768" and trial.kex_codepoint == 0x11EC  # ... IANA name beside it
    assert trial.cert_profile == "ecdsa_p256" and trial.chain_depth == 1 and trial.repetition_index == 3
    assert trial.is_warmup is False and trial.success is True and trial.error_kind is None
    assert trial.measured_rtt_ms == pytest.approx(50.1) and trial.ping_replies == 20 and trial.ping_sent == 20
    assert trial.tcp_connect_ns == 50_100_000 and trial.handshake_ns == 51_000_000 and trial.total_ns == 101_100_000
    assert trial.server_handshake_ns == 51_000_000 and trial.server_total_ns == 101_100_000
    assert trial.bytes_c2s == 1514 and trial.bytes_s2c == 2450
    assert trial.client_hello_bytes == 1451 and trial.server_flight_bytes == 2450
    assert trial.server_client_hello_bytes == 1451 and trial.server_server_flight_bytes == 2450
    assert trial.peer_cert_chain_bytes == 512 and trial.cert_chain_len == 1
    assert trial.tls_version == "TLSv1_3" and trial.handshake_kind == "Full" and trial.sni == "pqbench.local"
    assert trial.packet_count_c2s == 7 and trial.packet_count_s2c == 6 and trial.max_packet_size == 1514
    assert trial.data_packet_count_c2s == 3 and trial.direction_changes == 3
    assert trial.client_hello_record_bytes == 1451 and trial.server_flight_payload_bytes == 2450
    assert trial.offered_groups == (0x11EC,) and trial.selected_group == 0x11EC and trial.syn_mss == 1460
    assert trial.capture_ok is True and trial.capture_issues == ()
    assert trial.pcap_path == "/runs/1/pcaps/trial-000007.pcap"
    assert (trial.tcpdump_captured, trial.tcpdump_received_by_filter, trial.tcpdump_dropped_by_kernel) == (13, 13, 0)
    assert trial.client_tcpi_total_retrans == 1 and trial.server_tcpi_total_retrans == 0
    assert trial.client_tcpi_snd_mss == 1448 and trial.client_tcpi_snd_cwnd == 10 and trial.client_tcpi_rtt_us == 50100
    assert (trial.netem_pkts_c2s, trial.netem_drops_c2s, trial.netem_pkts_s2c, trial.netem_drops_s2c) == (7, 0, 6, 1)
    assert trial.server_port == 38121 and trial.client_port == 40000
    assert trial.started_at == outcome.started_at and trial.wall_clock_ns == 450_000_000
    assert trial.client_exit_code == 0 and trial.server_exit_code == 0
    assert json.loads(trial.client_json or "")["role"] == "client" and json.loads(trial.server_json or "")["role"] == "server"
    assert trial.trial_key == config.trial_key


def test_build_trial_maps_the_first_flight_attribution_with_each_senders_rto() -> None:
    """Schema v4 (DESIGN §13.38): the pcap says WHICH segments were lost; each sender's tcpi_rto says HOW."""
    config = _config()
    outcome = _outcome(config, with_capture=True)
    assert outcome.capture is not None
    attribution = FirstFlightSummary(
        client=FlightAttribution("c2s", 2, (1,), 200_000_000),     # 200 ms >= 0.75 x 250 ms -> rto
        server=FlightAttribution("s2c", 5, (2,), 30_000_000),      # 30 ms <= 1.6 x 50 ms + 2 ms -> fast
        syn=SynPhase(0, 0, 50_000_000),
        rtt_ns=50_000_000,
    )
    outcome = dataclasses.replace(outcome, capture=dataclasses.replace(outcome.capture, first_flights=attribution))
    # the fixture's server retransmitted nothing, so it cannot have lost a segment: the gate clears it
    assert build_trial(1, config, outcome, _verdict(50.0), None, None).sf_lost_segments == "[]"
    assert outcome.server is not None
    server = dataclasses.replace(outcome.server, tcp_info={**(outcome.server.tcp_info or {}), "total_retrans": 1})
    outcome = dataclasses.replace(outcome, server=server)
    trial = build_trial(1, config, outcome, _verdict(50.0), None, None)
    assert (trial.ch_segments, trial.ch_lost_segments, trial.ch_lost_count) == (2, "[1]", 1)
    assert trial.ch_tail_lost is True and trial.ch_head_lost is False
    assert trial.ch_recovery_mode == "rto" and trial.ch_recovery_delay_us == 200_000
    assert (trial.sf_segments, trial.sf_lost_segments, trial.sf_recovery_mode) == (5, "[2]", "fast")
    assert trial.sf_tail_lost is False and trial.sf_recovery_delay_us == 30_000
    assert trial.syn_retransmits == 0 and trial.synack_retransmits == 0
    assert trial.syn_phase_loss is False  # connect() took 50.1 ms at a 50 ms SYN RTT
    assert trial.syn_rtt_us == 50_000


def test_build_trial_leaves_first_flight_columns_null_without_attribution() -> None:
    config = _config()
    for outcome in (_outcome(config, with_capture=True), _outcome(_config(capture=False))):
        trial = build_trial(1, config, outcome, _verdict(50.0), None, None)
        assert all(getattr(trial, column) is None for column in FIRST_FLIGHT_COLUMNS)


def test_build_trial_maps_a_failed_outcome_without_processes() -> None:
    config = _config(kex="classical", capture=False, warmup=True)
    outcome = _outcome(config, success=False, error_kind="server_not_ready", error_message="no READY",
                       client=None, server=None, client_rc=None, server_rc=-9)
    trial = build_trial(1, config, outcome, None, None, None)
    assert trial.success is False and trial.error_kind == "server_not_ready" and trial.error_message == "no READY"
    assert trial.is_warmup is True and trial.kex_group == "classical" and trial.kex_group_name is None
    assert trial.measured_rtt_ms is None and trial.ping_sent is None
    assert trial.tcp_connect_ns is None and trial.handshake_ns is None and trial.bytes_c2s is None
    assert trial.packet_count_c2s is None and trial.capture_ok is None  # capture not requested -> NULL
    assert trial.capture_issues == () and trial.offered_groups == () and trial.pcap_path is None
    assert trial.netem_pkts_c2s is None and trial.client_json is None
    assert trial.client_exit_code is None and trial.server_exit_code == -9


def test_build_trial_capture_requested_but_unusable_is_capture_ok_false() -> None:
    config = _config()
    outcome = _outcome(config, capture_anomalies=("CAP_START_FAILED",))
    trial = build_trial(1, config, outcome, _verdict(50.0), None, None)
    assert trial.success is True and trial.capture_ok is False and trial.capture_issues == ("CAP_START_FAILED",)
    with_gap = _outcome(config, with_capture=True, capture_anomalies=("TLS_STREAM_GAP", "NO_CLOSE"))
    assert build_trial(1, config, with_gap, _verdict(50.0), None, None).capture_ok is False
    info_only = _outcome(config, with_capture=True, capture_anomalies=("NO_CLOSE",))
    assert build_trial(1, config, info_only, _verdict(50.0), None, None).capture_ok is True


def test_build_trial_warn_tier_foreign_frames_keep_capture_ok_true() -> None:
    """build_trial shares `capture.capture_usable`: a stray frame (excluded from every metric by the 4-tuple
    match) is recorded in capture_issues but does NOT clear capture_ok; any hard CAP_/TLS_ code beside it does."""
    config = _config()
    stray = dataclasses.replace(
        _outcome(config, with_capture=True, capture_anomalies=("CAP_FOREIGN_FRAMES",)),
        capture=_summary(config.kex_config.value, foreign_frames=1, anomalies=("CAP_FOREIGN_FRAMES",)),
    )
    trial = build_trial(1, config, stray, _verdict(50.0), None, None)
    assert trial.capture_ok is True and trial.capture_issues == ("CAP_FOREIGN_FRAMES",)
    assert trial.packet_count_c2s == 7 and trial.foreign_frames == 1  # packet columns stay populated
    assert trial.capture_ok == (stray.capture.capture_ok if stray.capture else None)  # same verdict as the summary

    with_drops = _outcome(config, with_capture=True, capture_anomalies=("CAP_FOREIGN_FRAMES", "CAP_KERNEL_DROPS"))
    assert build_trial(1, config, with_drops, _verdict(50.0), None, None).capture_ok is False
    # the warn code never rescues a missing summary (tcpdump did not start -> no CaptureSummary at all)
    no_summary = _outcome(config, capture_anomalies=("CAP_FOREIGN_FRAMES", "CAP_START_FAILED"))
    assert build_trial(1, config, no_summary, _verdict(50.0), None, None).capture_ok is False


def test_build_trial_and_verification_turn_nan_statistics_into_null() -> None:
    config = _config(capture=False)
    verdict = RttVerdict(False, "no replies", 50.0, _measurement(received=0), 5.0)
    trial = build_trial(1, config, _outcome(config), verdict, None, None)
    assert trial.measured_rtt_ms is None and trial.measured_rtt_min_ms is None and trial.ping_replies == 0
    row = build_profile_verification(1, config.profile, verdict, None, {"netem_args": ["limit", "1000"]})
    assert row.ok is False and row.rtt_median_ms is None and row.ping_received == 0 and row.ping_sent == 20
    assert row.loss_probe_sent is None and row.expected_e2e_loss_pct == 0.0
    assert json.loads(row.netem_json) == {"netem_args": ["limit", "1000"]}
    assert row.ping_output == "no replies"


def test_build_profile_verification_with_loss_probe() -> None:
    profile = NetworkProfile(100.0, loss_pct=2.0)
    verdict = _verdict(100.0)
    probe = _measurement(100.2, received=961, transmitted=1000)
    row = build_profile_verification(4, profile, verdict, probe, {"k": "v"})
    assert row.run_id == 4 and row.profile_id == profile.profile_id and row.configured_rtt_ms == 100.0
    assert row.tolerance_ms == 10.0 and row.ok is True and row.reason == "within tolerance"
    assert row.rtt_median_ms == pytest.approx(100.1) and row.ping_sent == 20 and row.ping_received == 20
    assert (row.loss_probe_sent, row.loss_probe_received) == (1000, 961)
    assert row.loss_probe_loss_pct == pytest.approx(3.9) and row.expected_e2e_loss_pct == pytest.approx(3.96)
    assert row.verified_at.endswith("Z")


# ----------------------------------------------------------------- executor fakes


@dataclass
class FakeNamespaces:
    """Stands in for NamespaceManager: a context manager with the attributes the executor touches."""

    client_ns: str = "ns_client"
    server_ns: str = "ns_server"
    veth_client: str = "veth-c"
    veth_server: str = "veth-s"
    client_ip: str = "10.0.0.1"
    server_ip: str = "10.0.0.2"
    client_exec_prefix: tuple[str, ...] = ("ip", "netns", "exec", "ns_client")
    server_exec_prefix: tuple[str, ...] = ("ip", "netns", "exec", "ns_server")
    entered: int = 0
    exited: int = 0
    active: bool = False
    flush_calls: int = 0
    #: current link MTU; the executor sets it per profile block (the MTU is a sweep axis)
    mtu: int = 1500
    #: every MTU the executor asked for, in order (a block boundary is also an MTU boundary)
    mtu_calls: list[int] = dataclasses.field(default_factory=list)

    def set_mtu(self, mtu: int) -> int:
        assert self.active, "set_mtu outside the namespace context"
        self.mtu_calls.append(int(mtu))
        self.mtu = int(mtu)
        return self.mtu

    def __enter__(self) -> FakeNamespaces:
        self.entered += 1
        self.active = True
        return self

    def __exit__(self, *exc: object) -> None:
        self.exited += 1
        self.active = False

    def flush_tcp_metrics(self) -> None:
        assert self.active, "flush outside the namespace context"
        self.flush_calls += 1

    #: every sysctl override the executor applied: (namespace, settings)
    sysctl_calls: list[tuple[str, tuple[tuple[str, str], ...]]] = dataclasses.field(default_factory=list)
    #: when set, what the namespace READS BACK instead of the written value (a sysctl that did not take)
    sysctl_readback: dict[str, str] | None = None

    def apply_sysctl_overrides(self, ns: str, settings: Sequence[tuple[str, str]]) -> dict[str, str]:
        assert self.active, "sysctl override outside the namespace context"
        self.sysctl_calls.append((ns, tuple(settings)))
        values = dict(settings) if self.sysctl_readback is None else dict(self.sysctl_readback)
        if values != dict(settings):
            from pqbench.netns import NetnsError

            raise NetnsError(f"sysctl override did not take: {values}")
        return values


@dataclass
class FakeNetem:
    """Stands in for NetemController; counts packets so the executor's deltas are checkable."""

    ns: FakeNamespaces
    profile: NetworkProfile
    entered: int = 0
    exited: int = 0
    active: bool = False
    reads: int = 0

    @property
    def configured_rtt_ms(self) -> float:
        return self.profile.latency_ms

    def __enter__(self) -> FakeNetem:
        assert self.ns.active, "netem configured outside the namespace context"
        self.entered += 1
        self.active = True
        return self

    def __exit__(self, *exc: object) -> None:
        self.exited += 1
        self.active = False

    def read_counters(self) -> tuple[NetemCounters, NetemCounters]:
        assert self.active
        self.reads += 1
        n = self.reads
        return NetemCounters(10 * n, n, 1000 * n), NetemCounters(20 * n, 2 * n, 2000 * n)

    def describe(self) -> dict[str, Any]:
        return {"profile_id": self.profile.profile_id, "netem_args": NetemCommands.netem_args(self.profile)}


@dataclass
class FakeVerifier:
    """Stands in for RttVerifier; fails for the profiles whose latency is in ``fail_latencies``.

    ``loss_probe_error`` makes :meth:`measure_loss` raise, as a probe that timed out at the subprocess
    level or printed unparsable output does; ``loss_probe_sent`` models a probe whose ``-w`` deadline
    truncated it, so that what it transmitted is not what was requested.
    """

    ns: FakeNamespaces
    fail_latencies: frozenset[float] = frozenset()
    calls: list[tuple[float, RttTolerance, float, int]] = field(default_factory=list)
    loss_calls: int = 0
    loss_probe_error: str | None = None
    loss_probe_sent: int | None = None
    loss_probe_received: int = 980

    def verify(self, configured_rtt_ms: float, tolerance: RttTolerance = RttTolerance(), *,
               per_direction_jitter_ms: float = 0.0, count: int = 20) -> RttVerdict:
        assert self.ns.active
        self.calls.append((configured_rtt_ms, tolerance, per_direction_jitter_ms, count))
        return _verdict(configured_rtt_ms, ok=configured_rtt_ms not in self.fail_latencies)

    def measure_loss(self, count: int = 1000, interval_s: float = 0.005, *,
                     deadline_s: float | None = None) -> RttMeasurement:
        self.loss_calls += 1
        if self.loss_probe_error is not None:
            raise RttVerificationError(self.loss_probe_error)
        sent = count if self.loss_probe_sent is None else self.loss_probe_sent
        return _measurement(50.2, received=self.loss_probe_received, transmitted=sent)


@dataclass
class FakeTrialRunner:
    """Stands in for TrialRunner; returns canned outcomes and records every call."""

    ns: FakeNamespaces
    outcome_for: Callable[[TrialConfig, int], TrialOutcome]
    on_call: Callable[[int], None] | None = None
    calls: list[tuple[TrialConfig, bool, int, float | None]] = field(default_factory=list)

    def run(self, config: TrialConfig, *, capture_packets: bool, trial_index: int = 0,
            configured_rtt_ms: float | None = None) -> TrialOutcome:
        assert self.ns.active
        if self.on_call is not None:
            self.on_call(len(self.calls))
        self.calls.append((config, capture_packets, trial_index, configured_rtt_ms))
        return self.outcome_for(config, trial_index)


class Harness:
    """Wires the fakes into a SweepExecutor over a real repository and keeps the handles for assertions."""

    def __init__(self, db: Path, config: SweepConfig, *, pcap_dir: Path,
                 outcome_for: Callable[[TrialConfig, int], TrialOutcome] | None = None,
                 fail_latencies: frozenset[float] = frozenset(), on_call: Callable[[int], None] | None = None,
                 verifier_kwargs: Mapping[str, Any] | None = None, **executor_kwargs: Any) -> None:
        verifier_kwargs = dict(verifier_kwargs or {})
        self.db = db
        self.config = config
        self.repo = ResultRepository(db)
        self.namespaces: list[FakeNamespaces] = []
        self.netems: list[FakeNetem] = []
        self.verifiers: list[FakeVerifier] = []
        self.runners: list[FakeTrialRunner] = []
        self.progress: list[str] = []
        self.stored: list[Path] = []
        outcome_for = outcome_for or (lambda cfg, idx: _outcome(cfg, with_capture=cfg.capture_packets))

        def namespace_factory() -> FakeNamespaces:
            ns = FakeNamespaces()
            self.namespaces.append(ns)
            return ns

        def netem_factory(ns: FakeNamespaces, profile: NetworkProfile) -> FakeNetem:
            netem = FakeNetem(ns, profile)
            self.netems.append(netem)
            return netem

        def verifier_factory(ns: FakeNamespaces) -> FakeVerifier:
            verifier = FakeVerifier(ns, fail_latencies, **verifier_kwargs)
            self.verifiers.append(verifier)
            return verifier

        def runner_factory(ns: FakeNamespaces) -> FakeTrialRunner:
            runner = FakeTrialRunner(ns, outcome_for, on_call)
            self.runners.append(runner)
            return runner

        self.executor = SweepExecutor(
            self.repo, runner_factory, namespace_factory, netem_factory, verifier_factory,  # type: ignore[arg-type]
            config=config, environment=_env(), pcap_dir=pcap_dir, progress=self.progress.append,
            on_trial_stored=self.stored.append, **executor_kwargs,
        )

    def plan(self, seed: int = 1) -> list[TrialConfig]:
        return SweepPlanner(self.config, [k.value for k in self.config.kex_configs],
                            [c.value for c in self.config.cert_profiles]).plan(seed=seed)

    def create_run(self, seed: int = 1) -> int:
        return _create_run(self.repo, self.config, seed=seed)

    @property
    def runner_calls(self) -> list[tuple[TrialConfig, bool, int, float | None]]:
        return [call for runner in self.runners for call in runner.calls]


# ---------------------------------------------------------------- executor tests


def test_executor_configures_netem_once_per_profile_and_commits_every_trial(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config()  # 2 profiles x 2 kex x 3 reps = 12 trials
    seen_counts: list[int] = []

    def peek(calls_so_far: int) -> None:
        # a SECOND connection sees every previous trial before the next one starts
        with ResultRepository(tmp_db) as other:
            seen_counts.append(other.count_trials(1))

    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps", on_call=peek)
    plan = harness.plan()
    run_id = harness.create_run()
    result = harness.executor.execute(plan, run_id)

    assert result == SweepResult(run_id=run_id, executed=12, skipped=0, failed=0, aborted_reason=None)
    assert seen_counts == list(range(12))
    # one namespace pair for the whole sweep, one netem per profile block, entered/exited exactly once
    assert len(harness.namespaces) == 1 and harness.namespaces[0].entered == 1 and harness.namespaces[0].exited == 1
    profile_ids = [p.profile_id for p in config.profiles()]
    assert len(harness.netems) == 2 and sorted(n.profile.profile_id for n in harness.netems) == sorted(profile_ids)
    assert all(n.entered == 1 and n.exited == 1 for n in harness.netems)
    assert [n.profile.profile_id for n in harness.netems] == _blocks_of(plan)  # block order of the plan
    # RTT verified once per profile with the configured tolerance and ping count; loss probe off (loss 0)
    assert len(harness.verifiers) == 2
    assert [v.calls for v in harness.verifiers] == [[(n.profile.latency_ms, config.rtt_tolerance, 0.0, 20)] for n in harness.netems]
    assert all(v.loss_calls == 0 for v in harness.verifiers)
    # tcp_metrics flushed before EVERY trial; netem counters read before and after each
    assert harness.namespaces[0].flush_calls == 12
    assert sum(n.reads for n in harness.netems) == 24
    # trials ran in plan order with their global index and the block's configured RTT
    calls = harness.runner_calls
    assert [c[2] for c in calls] == list(range(12))
    assert [c[0] for c in calls] == plan
    assert all(c[3] == c[0].profile.latency_ms for c in calls)
    assert all(c[1] is False for c in calls)

    with ResultRepository(tmp_db) as repo:
        assert repo.get_run(run_id).status == "finished" and repo.get_run(run_id).finished_at is not None
        trials = repo.fetch_trials(run_id, include_warmup=True)
        assert len(trials) == 12 and {t.trial_key for t in trials} == {t.trial_key for t in plan}
        assert sum(t.is_warmup for t in trials) == 4 and all(t.success for t in trials)
        assert all(t.kex_group in {"classical", "hybrid"} for t in trials)
        assert all(t.measured_rtt_ms == pytest.approx(t.configured_rtt_ms + 0.1) for t in trials)
        assert all((t.netem_pkts_c2s, t.netem_drops_c2s, t.netem_pkts_s2c, t.netem_drops_s2c) == (10, 1, 20, 2) for t in trials)
        assert all(t.capture_ok is None and t.pcap_path is None for t in trials)
        verifications = repo.fetch_profile_verifications(run_id)
        assert len(verifications) == 2 and all(v.ok for v in verifications)
        assert {v.profile_id for v in verifications} == set(profile_ids)
        assert all(json.loads(v.netem_json)["netem_args"][:2] == ["limit", "1000"] for v in verifications)
    # progress every trial, with a running counter and an ETA
    assert len(harness.progress) == 12
    assert harness.progress[0].startswith("[1/12] #0 ") and "ETA" in harness.progress[0] and "elapsed" in harness.progress[0]
    assert harness.progress[-1].startswith("[12/12]") and " ok" in harness.progress[-1] and "hs=51.00ms" in harness.progress[-1]
    assert (tmp_path / "pcaps").is_dir()
    # hook: db adopted once, no pcaps (capture off)
    assert harness.stored == [tmp_db]


def test_executor_resume_skips_stored_trials_and_whole_blocks(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config()
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")
    plan = harness.plan()
    run_id = harness.create_run()
    blocks = _blocks_of(plan)
    first_block = [t for t in plan if t.profile.profile_id == blocks[0]]
    second_block = [t for t in plan if t.profile.profile_id == blocks[1]]
    # "previous run": the whole first block plus two trials of the second, one of them a FAILURE
    with ResultRepository(tmp_db) as repo:
        for t in first_block:
            repo.insert_trial(build_trial(run_id, t, _outcome(t), _verdict(t.profile.latency_ms), None, None))
        repo.insert_trial(build_trial(run_id, second_block[0], _outcome(second_block[0]), None, None, None))
        failed = _outcome(second_block[1], success=False, error_kind="timeout", error_message="client hung",
                          client=None, client_rc=None)
        repo.insert_trial(build_trial(run_id, second_block[1], failed, None, None, None))
        repo.finish_run(run_id, status="aborted", notes_append="aborted: KeyboardInterrupt")

    result = harness.executor.execute(plan, run_id, resume=True)
    assert result.skipped == 8 and result.executed == 4 and result.failed == 0 and result.aborted_reason is None
    # the finished block was never touched: netem configured only for the second profile
    assert len(harness.netems) == 1 and harness.netems[0].profile.profile_id == blocks[1]
    assert len(harness.verifiers) == 1
    calls = harness.runner_calls
    # a resumed process is cold: the first `warmup` (= 1) pending trial is re-run once, discarded (capture off,
    # nothing stored), before the measured trials of the block
    assert len(calls) == config.warmup + 4
    prewarm, measured = calls[: config.warmup], calls[config.warmup :]
    assert [c[0].trial_key for c in prewarm] == [t.trial_key for t in second_block[2 : 2 + config.warmup]]
    assert all(c[1] is False and c[0].capture_packets is False for c in prewarm)
    assert [c[2] for c in prewarm] == [plan.index(second_block[2])]
    executed_keys = [c[0].trial_key for c in measured]
    assert executed_keys == [t.trial_key for t in second_block[2:]]
    assert [c[2] for c in measured] == [plan.index(t) for t in second_block[2:]]  # global indices kept
    with ResultRepository(tmp_db) as repo:
        run = repo.get_run(run_id)
        assert run.status == "finished" and run.finished_at is not None
        assert repo.count_trials(run_id) == 12  # the pre-warm handshakes stored nothing
        assert repo.completed_trial_keys(run_id) == {t.trial_key for t in plan}
        # audit trail: the resume point is in the notes, earlier notes are kept
        assert "aborted: KeyboardInterrupt" in run.notes
        assert f"1 discarded warm-up handshake(s) before plan index {plan.index(second_block[2])}" in run.notes
        assert run.notes.count("resumed ") == 1
        # the stored failure counted as completed: still exactly one row for that key, still failed
        rows = [t for t in repo.fetch_trials(run_id, include_warmup=True) if t.trial_key == second_block[1].trial_key]
        assert len(rows) == 1 and rows[0].success is False and rows[0].error_kind == "timeout"
        assert len(repo.fetch_profile_verifications(run_id)) == 1


def test_resume_prewarm_config_failures_abort_before_any_measured_trial(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(latencies_ms=(20.0,), repetitions=6, warmup=3)  # 12 trials, one block

    def always_config(cfg: TrialConfig, idx: int) -> TrialOutcome:
        return _outcome(cfg, success=False, error_kind="config", error_message="no such binary", client=None,
                        server=None, client_rc=None, server_rc=2)

    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps", outcome_for=always_config)
    plan = harness.plan()
    run_id = harness.create_run()
    with ResultRepository(tmp_db) as repo:
        repo.insert_trial(build_trial(run_id, plan[0], _outcome(plan[0]), None, None, None))
        repo.finish_run(run_id, status="aborted", notes_append="aborted: KeyboardInterrupt")
    with pytest.raises(SweepAborted, match="CONFIG_FAILURES") as excinfo:
        harness.executor.execute(plan, run_id, resume=True)
    assert "resume warm-up" in str(excinfo.value) and "no such binary" in str(excinfo.value)
    # the three discarded warm-ups were enough to abort; no measured trial ran, nothing new stored
    assert len(harness.runner_calls) == 3 and all(c[1] is False for c in harness.runner_calls)
    with ResultRepository(tmp_db) as repo:
        assert repo.count_trials(run_id) == 1
        assert repo.get_run(run_id).status == "aborted"


def test_executor_resume_with_everything_done_touches_no_network(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(repetitions=2, warmup=1)
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")
    plan = harness.plan()
    run_id = harness.create_run()
    with ResultRepository(tmp_db) as repo:
        for t in plan:
            repo.insert_trial(build_trial(run_id, t, _outcome(t), None, None, None))
    result = harness.executor.execute(plan, run_id, resume=True)
    assert result == SweepResult(run_id, executed=0, skipped=len(plan), failed=0, aborted_reason=None)
    assert harness.netems == [] and harness.verifiers == [] and harness.runners == []
    assert harness.namespaces[0].entered == 1 and harness.namespaces[0].exited == 1
    with ResultRepository(tmp_db) as repo:
        assert repo.get_run(run_id).status == "finished"


def test_rtt_out_of_tolerance_aborts_after_teardown_and_marks_run_aborted(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config()
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps", fail_latencies=frozenset({50.0}))
    plan = harness.plan()
    run_id = harness.create_run()
    blocks = _blocks_of(plan)
    fifty = NetworkProfile(50.0).profile_id
    with pytest.raises(SweepAborted, match="RTT_OUT_OF_TOLERANCE") as excinfo:
        harness.executor.execute(plan, run_id)
    assert "50ms/0%" in str(excinfo.value) and "median deviates" in str(excinfo.value)
    # context managers unwound before the exception left execute()
    assert all(n.exited == 1 and not n.active for n in harness.netems)
    assert harness.namespaces[0].exited == 1 and not harness.namespaces[0].active
    executed_before_abort = 6 if blocks[0] != fifty else 0
    assert excinfo.value.result is not None and excinfo.value.result.executed == executed_before_abort
    assert excinfo.value.result.aborted_reason is not None and excinfo.value.result.aborted_reason.startswith("RTT_OUT_OF_TOLERANCE")
    assert len(harness.runner_calls) == executed_before_abort
    with ResultRepository(tmp_db) as repo:
        run = repo.get_run(run_id)
        assert run.status == "aborted" and run.finished_at is not None
        assert "aborted: RTT_OUT_OF_TOLERANCE" in run.notes
        assert repo.count_trials(run_id) == executed_before_abort
        # the failing verdict IS stored (it is the evidence)
        verifications = repo.fetch_profile_verifications(run_id)
        failing = [v for v in verifications if v.profile_id == fifty]
        assert len(failing) == 1 and failing[0].ok is False and failing[0].reason == "median deviates"


def test_verifier_exception_becomes_sweep_aborted(tmp_db: Path, tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    from pqbench.netns import RttVerificationError

    config = _small_config(latencies_ms=(20.0,))
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")

    def boom(self: FakeVerifier, *args: Any, **kwargs: Any) -> RttVerdict:
        raise RttVerificationError("ping: exit 2: Network is unreachable")

    monkeypatch.setattr(FakeVerifier, "verify", boom)
    run_id = harness.create_run()
    with pytest.raises(SweepAborted, match="RTT_VERIFICATION_ERROR") as excinfo:
        harness.executor.execute(harness.plan(), run_id)
    assert "Network is unreachable" in str(excinfo.value)
    assert all(n.exited == 1 for n in harness.netems) and harness.namespaces[0].exited == 1
    with ResultRepository(tmp_db) as repo:
        assert repo.get_run(run_id).status == "aborted"
        assert repo.count_trials(run_id) == 0 and repo.fetch_profile_verifications(run_id) == []


def test_three_consecutive_config_failures_abort_but_interleaved_do_not(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(latencies_ms=(20.0,), repetitions=6, warmup=1)  # 12 trials, one block

    def always_config(cfg: TrialConfig, idx: int) -> TrialOutcome:
        return _outcome(cfg, success=False, error_kind="config", error_message="unreadable CA", client_rc=2,
                        client=CoreResult.parse(_core_json("client", cfg.kex_config.value, success=False,
                                                           error={"kind": "config", "message": "unreadable CA"})))

    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps", outcome_for=always_config)
    run_id = harness.create_run()
    with pytest.raises(SweepAborted, match="CONFIG_FAILURES") as excinfo:
        harness.executor.execute(harness.plan(), run_id)
    assert "3 consecutive" in str(excinfo.value) and "unreadable CA" in str(excinfo.value)
    assert len(harness.runner_calls) == 3
    with ResultRepository(tmp_db) as repo:
        assert repo.count_trials(run_id) == 3 and repo.get_run(run_id).status == "aborted"
        assert repo.trial_failure_summary(run_id) == {"config": 3}

    def two_then_ok(cfg: TrialConfig, idx: int) -> TrialOutcome:
        return always_config(cfg, idx) if idx % 3 != 2 else _outcome(cfg)

    db2 = tmp_path / "second.db"
    with ResultRepository(db2) as repo:
        repo.init_schema()
    harness2 = Harness(db2, config, pcap_dir=tmp_path / "pcaps2", outcome_for=two_then_ok)
    run_id2 = harness2.create_run()
    result = harness2.executor.execute(harness2.plan(), run_id2)
    assert result.executed == 12 and result.failed == 8 and result.aborted_reason is None
    with ResultRepository(db2) as repo:
        assert repo.get_run(run_id2).status == "finished"


def test_trial_runner_exception_is_isolated_into_a_failed_row(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(latencies_ms=(20.0,), repetitions=2, warmup=1)  # 4 trials

    def flaky(cfg: TrialConfig, idx: int) -> TrialOutcome:
        if idx == 1:
            raise RuntimeError("runner bug")
        return _outcome(cfg)

    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps", outcome_for=flaky)
    run_id = harness.create_run()
    result = harness.executor.execute(harness.plan(), run_id)
    assert result.executed == 4 and result.failed == 1
    with ResultRepository(tmp_db) as repo:
        trials = repo.fetch_trials(run_id, include_warmup=True)
        bad = [t for t in trials if not t.success]
        assert len(bad) == 1 and bad[0].error_kind == "runner_error" and "RuntimeError: runner bug" in (bad[0].error_message or "")
        assert bad[0].client_json is None and bad[0].wall_clock_ns is not None
        assert repo.get_run(run_id).status == "finished"
    assert "FAIL[runner_error]" in harness.progress[1]


def test_default_split_runs_tcpdump_for_every_trial_but_stores_no_packet_rows(tmp_db: Path, tmp_path: Path) -> None:
    """pcap (default true) fills capture_ok and the packet-level columns; capture_packets (default false)
    keeps the `packets` table empty (SPEC §4.4: only the per-packet rows are opt-in)."""
    config = _small_config(latencies_ms=(20.0,), repetitions=2, warmup=1, pcap=True)  # capture_packets False
    pcap_dir = tmp_path / "pcaps"

    def captured(cfg: TrialConfig, idx: int) -> TrialOutcome:
        return _outcome(cfg, with_capture=True, pcap_path=pcap_dir / f"trial-{idx:06d}.pcap")

    harness = Harness(tmp_db, config, pcap_dir=pcap_dir, outcome_for=captured)
    plan = harness.plan()
    assert all(t.capture_packets for t in plan)  # per-trial "this trial is captured"
    run_id = harness.create_run()
    result = harness.executor.execute(plan, run_id)
    assert result.executed == 4 and result.failed == 0
    assert all(c[1] is True for c in harness.runner_calls)  # tcpdump requested for every trial
    with ResultRepository(tmp_db) as repo:
        trials = repo.fetch_trials(run_id, include_warmup=True)
        assert len(trials) == 4
        for t in trials:
            assert t.capture_ok is True and t.pcap_path is not None
            assert t.packet_count_c2s == 7 and t.packet_count_s2c == 6 and t.max_packet_size == 1514
            assert t.data_packet_count_c2s == 3 and t.retransmit_count == 0
            assert t.trial_id is not None and repo.count_packets(t.trial_id) == 0
    # hook: the db once, then every pcap
    assert harness.stored[0] == tmp_db and len(harness.stored) == 5


def test_captured_trials_store_packets_pcap_path_and_call_the_ownership_hook(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(latencies_ms=(20.0,), repetitions=2, warmup=1, capture_packets=True, pcap=True)
    pcap_dir = tmp_path / "pcaps"

    def captured(cfg: TrialConfig, idx: int) -> TrialOutcome:
        return _outcome(cfg, with_capture=True, pcap_path=pcap_dir / f"trial-{idx:06d}.pcap")

    harness = Harness(tmp_db, config, pcap_dir=pcap_dir, outcome_for=captured)
    run_id = harness.create_run()
    result = harness.executor.execute(harness.plan(), run_id)
    assert result.executed == 4 and result.failed == 0
    assert all(c[1] is True for c in harness.runner_calls)
    with ResultRepository(tmp_db) as repo:
        trials = repo.fetch_trials(run_id, include_warmup=True)
        assert all(t.capture_ok is True and t.pcap_path is not None for t in trials)
        for t in trials:
            assert t.trial_id is not None
            packets = repo.fetch_packets(t.trial_id)
            assert len(packets) == 3
            assert [p.direction for p in packets] == ["c2s", "s2c", "c2s"] and packets[2].payload_len == 1448
            assert all(p.trial_id == t.trial_id for p in packets)
    # hook: the db once, then every pcap
    assert harness.stored[0] == tmp_db
    assert sorted(harness.stored[1:]) == sorted(pcap_dir / f"trial-{i:06d}.pcap" for i in range(4))


def test_resume_warns_about_captured_trials_without_packet_rows(tmp_db: Path, tmp_path: Path,
                                                                 caplog: pytest.LogCaptureFixture) -> None:
    """Trial and packets rows are two consecutive commits; a trial stored without its packets (crash in
    between) is reported on resume so the retained pcap can be re-parsed instead of silently missing."""
    config = _small_config(latencies_ms=(20.0,), repetitions=2, warmup=1, capture_packets=True, pcap=True)
    pcap_dir = tmp_path / "pcaps"

    def captured(cfg: TrialConfig, idx: int) -> TrialOutcome:
        return _outcome(cfg, with_capture=True, pcap_path=pcap_dir / f"trial-{idx:06d}.pcap")

    harness = Harness(tmp_db, config, pcap_dir=pcap_dir, outcome_for=captured)
    plan = harness.plan()
    run_id = harness.create_run()
    with ResultRepository(tmp_db) as repo:
        # committed trial, process died before its packets commit
        orphan_id = repo.insert_trial(build_trial(run_id, plan[0], _outcome(plan[0], with_capture=True), None, None, None))
        # a complete trial: row + packets
        complete = _outcome(plan[1], with_capture=True)
        complete_id = repo.insert_trial(build_trial(run_id, plan[1], complete, None, None, None))
        assert complete.capture is not None
        repo.insert_packets(complete_id, [
            PacketRecord(None, complete_id, p.sequence, p.direction, p.size_bytes, p.timestamp_ns, p.is_retransmit)
            for p in complete.capture.packets
        ])
        # a trial whose capture legitimately held nothing: no packets rows expected, no warning
        empty_capture = dataclasses.replace(
            _outcome(plan[2], with_capture=True),
            capture=_summary(plan[2].kex_config.value, packet_count_c2s=0, packet_count_s2c=0, packets=()),
        )
        empty_id = repo.insert_trial(build_trial(run_id, plan[2], empty_capture, None, None, None))
        repo.finish_run(run_id, status="aborted", notes_append="aborted: KeyboardInterrupt")

    with caplog.at_level(logging.WARNING, logger="pqbench.sweep"):
        result = harness.executor.execute(plan, run_id, resume=True)
    assert result.skipped == 3 and result.executed == 1
    warnings = [r.message for r in caplog.records if "no packets rows" in r.message]
    assert len(warnings) == 1
    assert f"trial_id {orphan_id}" in warnings[0] and str(complete_id) not in warnings[0] and str(empty_id) not in warnings[0]
    with ResultRepository(tmp_db) as repo:
        notes = repo.get_run(run_id).notes
        assert f"1 captured trial(s) without packets rows: {orphan_id}" in notes
        # the trial executed by the resume got its packets rows
        resumed = [t for t in repo.fetch_trials(run_id, include_warmup=True) if t.trial_key == plan[3].trial_key]
        assert len(resumed) == 1 and resumed[0].trial_id is not None and repo.count_packets(resumed[0].trial_id) == 3


def test_capture_failure_fraction_aborts_once_enough_trials_were_captured(tmp_db: Path, tmp_path: Path) -> None:
    reps = MIN_TRIALS_FOR_CAPTURE_FRACTION + 5
    config = _small_config(latencies_ms=(20.0,), kex_configs=("hybrid",), repetitions=reps, warmup=2, pcap=True)

    def no_capture(cfg: TrialConfig, idx: int) -> TrialOutcome:
        return _outcome(cfg, capture_anomalies=("CAP_START_FAILED",))  # handshake fine, tcpdump never started

    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps", outcome_for=no_capture)
    run_id = harness.create_run()
    with pytest.raises(SweepAborted, match="CAPTURE_FAILURES"):
        harness.executor.execute(harness.plan(), run_id)
    assert len(harness.runner_calls) == MIN_TRIALS_FOR_CAPTURE_FRACTION
    with ResultRepository(tmp_db) as repo:
        assert repo.count_trials(run_id) == MIN_TRIALS_FOR_CAPTURE_FRACTION
        assert repo.get_run(run_id).status == "aborted"


def test_foreign_frames_do_not_count_toward_capture_failure_abort(tmp_db: Path, tmp_path: Path) -> None:
    """Every trial's pcap holds one stray frame (warn tier): the sweep runs to completion, stores capture_ok=1
    for all of them and the 5 % CAPTURE_FAILURES threshold is never approached."""
    reps = MIN_TRIALS_FOR_CAPTURE_FRACTION + 5
    config = _small_config(latencies_ms=(20.0,), kex_configs=("hybrid",), repetitions=reps, warmup=2, pcap=True)

    def stray_frame(cfg: TrialConfig, idx: int) -> TrialOutcome:
        outcome = _outcome(cfg, with_capture=True, capture_anomalies=("CAP_FOREIGN_FRAMES",))
        return dataclasses.replace(
            outcome, capture=_summary(cfg.kex_config.value, foreign_frames=1, anomalies=("CAP_FOREIGN_FRAMES",)),
        )

    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps", outcome_for=stray_frame)
    run_id = harness.create_run()
    result = harness.executor.execute(harness.plan(), run_id)
    assert result.aborted_reason is None and result.executed == reps and len(harness.runner_calls) == reps
    with ResultRepository(tmp_db) as repo:
        trials = repo.fetch_trials(run_id, include_warmup=True)
        assert len(trials) == reps
        assert all(t.capture_ok is True and t.capture_issues == ("CAP_FOREIGN_FRAMES",) and t.foreign_frames == 1
                   for t in trials)
        assert repo.get_run(run_id).status == "finished"


def test_loss_probe_runs_only_for_loss_profiles_when_enabled(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(latencies_ms=(50.0,), losses_pct=(0.0, 2.0), repetitions=2, warmup=1, loss_probe=True)
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")
    run_id = harness.create_run()
    harness.executor.execute(harness.plan(), run_id)
    by_loss = {n.profile.loss_pct: v for n, v in zip(harness.netems, harness.verifiers, strict=True)}
    assert by_loss[0.0].loss_calls == 0 and by_loss[2.0].loss_calls == 1
    assert by_loss[2.0].calls[0][3] == RttVerifier.ping_count(2.0) == 21
    with ResultRepository(tmp_db) as repo:
        rows = repo.fetch_profile_verifications(run_id)
        assert len(rows) == 2
        lossy = next(v for v in rows if (v.expected_e2e_loss_pct or 0) > 1)
        clean = next(v for v in rows if not v.expected_e2e_loss_pct)
        assert lossy.expected_e2e_loss_pct == pytest.approx(3.96)
        assert (lossy.loss_probe_sent, lossy.loss_probe_received) == (1000, 980)
        assert lossy.loss_probe_loss_pct == pytest.approx(2.0)
        assert clean.loss_probe_sent is None and clean.expected_e2e_loss_pct == 0.0
        assert LOSS_PROBE_UNAVAILABLE not in (lossy.reason or "")


def test_loss_probe_stores_what_ping_transmitted_not_what_was_requested(tmp_db: Path, tmp_path: Path) -> None:
    """A probe truncated by its deadline is recorded at its real sample size, never at 1000."""
    config = _small_config(latencies_ms=(200.0,), losses_pct=(2.0,), repetitions=2, warmup=1, loss_probe=True)
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps",
                      verifier_kwargs={"loss_probe_sent": 640, "loss_probe_received": 628})
    run_id = harness.create_run()
    result = harness.executor.execute(harness.plan(), run_id)
    assert result.aborted_reason is None
    with ResultRepository(tmp_db) as repo:
        row = repo.fetch_profile_verifications(run_id)[0]
        assert (row.loss_probe_sent, row.loss_probe_received) == (640, 628)
        assert row.loss_probe_loss_pct == pytest.approx(100.0 * 12 / 640)  # (sent - received) / sent
        assert row.ok is True and LOSS_PROBE_UNAVAILABLE not in (row.reason or "")


def test_a_failed_loss_probe_is_downgraded_and_never_aborts_the_sweep(tmp_db: Path, tmp_path: Path,
                                                                     caplog: pytest.LogCaptureFixture) -> None:
    """Losing the loss cross-check on a block must not throw away a three-hour run."""
    config = _small_config(latencies_ms=(200.0,), losses_pct=(2.0,), repetitions=2, warmup=1, loss_probe=True)
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps",
                      verifier_kwargs={"loss_probe_error": "ping did not finish within 15.0 s"})
    plan = harness.plan()
    run_id = harness.create_run()
    with caplog.at_level(logging.WARNING, logger="pqbench.sweep"):
        result = harness.executor.execute(plan, run_id)
    assert result == SweepResult(run_id=run_id, executed=len(plan), skipped=0, failed=0, aborted_reason=None)
    assert harness.verifiers[0].loss_calls == 1
    assert "loss probe unavailable" in caplog.text and "did not finish within 15.0 s" in caplog.text
    assert any(LOSS_PROBE_UNAVAILABLE in line for line in harness.progress)
    with ResultRepository(tmp_db) as repo:
        assert repo.get_run(run_id).status == "finished"
        assert repo.count_trials(run_id) == len(plan)
        row = repo.fetch_profile_verifications(run_id)[0]
        # the probe is NULL with a recorded reason; the RTT verdict itself is untouched
        assert row.loss_probe_sent is None and row.loss_probe_received is None
        assert row.loss_probe_loss_pct is None
        assert row.ok is True and row.expected_e2e_loss_pct == pytest.approx(3.96)
        assert LOSS_PROBE_UNAVAILABLE in (row.reason or "")
        assert "RttVerificationError: ping did not finish within 15.0 s" in (row.reason or "")


def test_the_rtt_check_still_aborts_while_the_loss_probe_degrades(tmp_db: Path, tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    """The two ping checks have separate policies: a bad delay invalidates the block, a bad probe does not."""
    config = _small_config(latencies_ms=(200.0,), losses_pct=(2.0,), repetitions=2, warmup=1, loss_probe=True)
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps",
                      verifier_kwargs={"loss_probe_error": "ping did not finish within 15.0 s"})

    def boom(self: FakeVerifier, *args: Any, **kwargs: Any) -> RttVerdict:
        raise RttVerificationError("ping did not finish within 10.0 s")

    monkeypatch.setattr(FakeVerifier, "verify", boom)
    run_id = harness.create_run()
    with pytest.raises(SweepAborted, match="RTT_VERIFICATION_ERROR") as excinfo:
        harness.executor.execute(harness.plan(), run_id)
    assert "did not finish within 10.0 s" in str(excinfo.value)
    assert harness.verifiers[0].loss_calls == 0  # the probe is never reached: the RTT check aborts first
    with ResultRepository(tmp_db) as repo:
        assert repo.get_run(run_id).status == "aborted" and repo.count_trials(run_id) == 0


def test_build_profile_verification_records_an_unavailable_loss_probe() -> None:
    profile = NetworkProfile(200.0, loss_pct=2.0)
    row = build_profile_verification(
        7, profile, _verdict(200.0), None, {"k": "v"},
        loss_probe_error="RttVerificationError: ping did not finish within 15.0 s",
    )
    assert (row.loss_probe_sent, row.loss_probe_received, row.loss_probe_loss_pct) == (None, None, None)
    assert row.ok is True  # a missing cross-check does not make the emulation wrong
    assert row.reason == (
        f"within tolerance [{LOSS_PROBE_UNAVAILABLE}: RttVerificationError: ping did not finish within 15.0 s]"
    )
    assert row.expected_e2e_loss_pct == pytest.approx(3.96)  # still says what the probe WOULD have measured


def test_unexpected_exception_marks_run_aborted_and_propagates(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(latencies_ms=(20.0,), repetitions=2, warmup=1)
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")
    run_id = harness.create_run()

    class BrokenRepo:
        def __getattr__(self, name: str) -> Any:
            return getattr(harness.repo, name)

        def insert_trial(self, trial: Any) -> int:
            raise KeyboardInterrupt

    harness.executor._repository = BrokenRepo()  # type: ignore[assignment]  # simulate Ctrl-C mid-store
    with pytest.raises(KeyboardInterrupt):
        harness.executor.execute(harness.plan(), run_id)
    assert harness.namespaces[0].exited == 1 and all(n.exited == 1 for n in harness.netems)
    with ResultRepository(tmp_db) as repo:
        run = repo.get_run(run_id)
        assert run.status == "aborted" and "KeyboardInterrupt" in run.notes


# ------------------------------------------- executor over the REAL netns classes + FakeRunner


class _TcSim:
    """Keeps `tc` state so the FakeRunner answers `qdisc show` with what `replace`/`del` installed."""

    def __init__(self, profile: NetworkProfile) -> None:
        self.installed: set[tuple[str, str]] = set()
        self.profile = profile
        self.shows = 0

    @staticmethod
    def _is(argv: tuple[str, ...], verb: str) -> bool:
        return len(argv) > 4 and argv[0] == "tc" and argv[3] == "qdisc" and argv[4] == verb

    def on_replace(self, argv: tuple[str, ...]) -> bool:
        if self._is(argv, "replace"):
            self.installed.add((argv[2], argv[6]))
            return True
        return False

    def on_delete(self, argv: tuple[str, ...]) -> bool:
        if self._is(argv, "del"):
            self.installed.discard((argv[2], argv[6]))
            return True
        return False

    def show_installed(self, argv: tuple[str, ...]) -> bool:
        if len(argv) > 8 and argv[0] == "tc" and argv[6] == "show" and (argv[2], argv[8]) in self.installed:
            self.shows += 1
            return True
        return False

    @staticmethod
    def show_clean(argv: tuple[str, ...]) -> bool:
        return len(argv) > 8 and argv[0] == "tc" and argv[6] == "show"


def test_executor_drives_the_real_netns_classes_over_a_fake_runner(tmp_db: Path, tmp_path: Path) -> None:
    from tests.test_netns import PING_50MS, TC_NOQUEUE_JSON, script_healthy_namespace, tc_netem_json

    profile = NetworkProfile(50.0)
    config = _small_config(latencies_ms=(50.0,), repetitions=2, warmup=1)  # 1 profile x 2 kex x 2 = 4 trials
    runner = FakeRunner()
    script_healthy_namespace(runner)
    sim = _TcSim(profile)
    runner.expect(sim.on_replace, FakeResponse())
    runner.expect(sim.on_delete, FakeResponse())
    runner.expect(sim.show_installed, FakeResponse(stdout=tc_netem_json(delay_s=0.025, packets=97, drops=1)))
    runner.expect(sim.show_clean, FakeResponse(stdout=TC_NOQUEUE_JSON))
    runner.expect(PingCommand.build("ns_client", "10.0.0.2", 20, 0.1), FakeResponse(stdout=PING_50MS))

    trial_runners: list[FakeTrialRunner] = []

    def runner_factory(ns: NamespaceManager) -> FakeTrialRunner:
        # the real NamespaceManager satisfies the runner's ExecEnvironment protocol
        assert ns.client_exec_prefix == ["ip", "netns", "exec", "ns_client"] and ns.server_ip == "10.0.0.2"
        fake = FakeTrialRunner(_ActiveProxy(), lambda cfg, idx: _outcome(cfg))  # type: ignore[arg-type]
        trial_runners.append(fake)
        return fake

    repo = ResultRepository(tmp_db)
    executor = SweepExecutor(
        repo, runner_factory,  # type: ignore[arg-type]
        lambda: NamespaceManager(runner, require_root=False),
        lambda ns, prof: NetemController(runner, ns, prof),
        lambda ns: RttVerifier(runner, ns),
        config=config, environment=_env(), pcap_dir=tmp_path / "pcaps",
    )
    plan = SweepPlanner(config, ["classical", "hybrid"], ["ecdsa_p256"]).plan(seed=5)
    run_id = _create_run(repo, config)
    result = executor.execute(plan, run_id)
    assert result.executed == 4 and result.failed == 0

    calls = runner.calls
    replaces = [c for c in calls if sim._is(c, "replace")]
    deletes = [c for c in calls if sim._is(c, "del")]
    assert len(replaces) == 2 and len(deletes) == 2  # once per veth end, for the single profile
    assert all(c[-2:] == ("delay", "25000us") for c in replaces)  # half the 50 ms RTT on EACH end
    assert {c[2] for c in replaces} == {"ns_client", "ns_server"}
    pings = [c for c in calls if "ping" in c]
    assert len(pings) == 1 and pings[0][:4] == ("ip", "netns", "exec", "ns_client") and "-q" not in pings[0]
    flushes = [c for c in calls if c[-2:] == ("tcp_metrics", "flush")]
    assert len(flushes) == 8  # both namespaces before each of the 4 trials
    # ordering: namespaces created -> netem installed -> ping -> trials -> netem removed -> namespaces deleted
    first_add = calls.index(("ip", "netns", "add", "ns_client"))
    assert first_add < calls.index(replaces[0]) < calls.index(pings[0]) < calls.index(flushes[0])
    assert calls.index(flushes[-1]) < calls.index(deletes[0]) < len(calls) - 1
    assert calls[-4:] == [("ip", "netns", "del", "ns_client"), ("ip", "netns", "del", "ns_server"),
                          ("ip", "link", "del", "veth-c"), ("ip", "link", "del", "veth-s")]
    assert sim.installed == set()  # nothing leaked
    with ResultRepository(tmp_db) as check:
        trials = check.fetch_trials(run_id, include_warmup=True)
        assert len(trials) == 4 and all(t.measured_rtt_ms == pytest.approx(50.1) for t in trials)
        assert all((t.netem_pkts_c2s, t.netem_drops_c2s) == (0, 0) for t in trials)  # static fake counters
        v = check.fetch_profile_verifications(run_id)
        assert len(v) == 1 and v[0].ok and v[0].rtt_median_ms == pytest.approx(50.1)
        described = json.loads(v[0].netem_json)
        assert described["configured_rtt_ms"] == 50.0 and described["per_direction_delay_ms"] == 25.0
        assert described["netem_args"] == ["limit", "1000", "delay", "25000us"]
        assert described["tc"]["client"]["kind"] == "netem"
        assert check.get_run(run_id).status == "finished"
    repo.close()


class _ActiveProxy:
    """Minimal stand-in for the `ns.active` check of FakeTrialRunner when the real NamespaceManager is used."""

    active = True


# ------------------------------------------------------------------ recovery arms (schema v3)


def test_config_defaults_to_the_control_arm_only() -> None:
    """An existing config keeps its exact meaning: one arm, the control."""
    cfg = SweepConfig(latencies_ms=(0, 20))
    assert cfg.recovery_arms == (RecoveryArm.BASE,)
    assert cfg.rto_min_us == DEFAULT_RTO_MIN_US == 8_000
    assert cfg.to_dict()["recovery_arms"] == ["base"]
    assert json.loads(cfg.to_json())["rto_min_us"] == 8_000
    # and the round trip through runs.sweep_config_json is lossless
    assert SweepConfig.from_json(cfg.to_json()) == cfg


def test_config_rejects_duplicate_arms_and_an_unsettable_floor() -> None:
    with pytest.raises(ValueError, match="recovery_arms contains duplicates"):
        SweepConfig(latencies_ms=(0,), recovery_arms=("base", "base"))
    with pytest.raises(ValueError, match="not a valid RecoveryArm"):
        SweepConfig(latencies_ms=(0,), recovery_arms=("base", "nope"))
    # the kernel refuses a floor outside [1, 200000] us; fail at load, not three hours in
    for bad in (0, -1, 200_001):
        with pytest.raises(ValueError, match="rto_min_us"):
            SweepConfig(latencies_ms=(0,), rto_min_us=bad)
    with pytest.raises(ValueError, match="rto_min_us must be an integer"):
        SweepConfig(latencies_ms=(0,), rto_min_us=8000.5)


def test_yaml_accepts_recovery_arms_and_rto_min_us(tmp_path: Path) -> None:
    path = tmp_path / "arms.yaml"
    path.write_text(
        "latencies_ms: [0, 20]\nlosses_pct: [0, 1]\nkex_configs: [hybrid]\n"
        "recovery_arms: [base, rto_low]\nrto_min_us: 12000\nrepetitions: 4\nwarmup: 1\n",
        encoding="utf-8",
    )
    cfg = SweepConfig.load(path)
    assert cfg.recovery_arms == (RecoveryArm.BASE, RecoveryArm.RTO_LOW)
    assert cfg.rto_min_us == 12_000


def test_planner_cross_product_includes_the_arms_and_interleaves_them() -> None:
    cfg = SweepConfig(
        latencies_ms=(0.0, 20.0), losses_pct=(0.0, 1.0), kex_configs=("hybrid",),
        cert_profiles=("ecdsa_p256", "mldsa44"), recovery_arms=("base", "rto_low"),
        repetitions=6, warmup=2,
    )
    planner = SweepPlanner(cfg, ["hybrid"], ["ecdsa_p256", "mldsa44"])
    # 4 profiles x 1 kex x 2 certs x 1 depth x 2 ARMS
    assert len(planner.cells()) == 4 * 1 * 2 * 1 * 2
    assert {c[4] for c in planner.cells()} == {RecoveryArm.BASE, RecoveryArm.RTO_LOW}

    plan = planner.plan(seed=11)
    assert len(plan) == len(planner.cells()) * cfg.repetitions
    arms = [t.recovery_arm for t in plan]
    assert arms.count(RecoveryArm.BASE) == arms.count(RecoveryArm.RTO_LOW) == len(plan) // 2

    # every trial key is unique -- the arm is in the key, so the two arms of a cell do not collide
    assert len({t.trial_key for t in plan}) == len(plan)
    cells = _cells_of(plan)
    assert len(cells) == len(planner.cells())
    for key, trials in cells.items():
        assert key[4] in {"base", "rto_low"}
        # each ARM of each cell gets its own repetition indices and its own warm-ups
        assert sorted(t.repetition_index for t in trials) == list(range(cfg.repetitions))
        assert sum(t.is_warmup for t in trials) == cfg.warmup

    # the arms are INTERLEAVED within a profile block, not run one after the other: machine drift
    # over a block cannot land on one arm and not the other
    assert _blocks_of(plan) == list(dict.fromkeys(_blocks_of(plan))), "one contiguous block per profile"
    switches = sum(1 for a, b in zip(arms, arms[1:], strict=False) if a != b)
    assert switches > len(plan) // 4, f"arms are not interleaved ({switches} switches in {len(plan)} trials)"

    # the plan is still a pure function of (config, seed)
    assert [t.trial_key for t in planner.plan(seed=11)] == [t.trial_key for t in plan]
    assert [t.trial_key for t in SweepPlanner(cfg, ["hybrid"], ["ecdsa_p256", "mldsa44"]).plan(seed=12)] != [
        t.trial_key for t in plan
    ]


def test_build_trial_records_the_arm_and_the_floor_read_back_off_the_socket() -> None:
    config = _config(arm="rto_low", capture=False)
    recovery = {"arm": "rto_low", "requested_us": 8000, "default_us": 200_000,
                "applied_us": 8000, "restored_us": 200_000, "error": None}
    tcp_info = {"total_retrans": 2, "lost": 0, "retrans": 0, "snd_mss": 1448, "snd_cwnd": 10,
                "rtt_us": 50100, "rttvar_us": 100, "rto_us": 58000, "dsack_dups": 1,
                "total_rto": 2, "total_rto_time_ms": 16, "total_rto_recoveries": 1}
    client = CoreResult.parse(_core_json("client", "hybrid", recovery=recovery, tcp_info=tcp_info))
    server = CoreResult.parse(
        _core_json("server", "hybrid", recovery=recovery, tcp_info={**tcp_info, "dsack_dups": 0, "total_rto": 0,
                                                                   "total_rto_time_ms": 0, "total_retrans": 0})
    )
    outcome = _outcome(config, client=client, server=server)
    trial = build_trial(1, config, outcome, None, None, None)

    assert trial.recovery_arm == "rto_low"
    assert trial.cell_key[4] == "rto_low" and trial.trial_key == config.trial_key
    # the READ-BACK floor, not the requested one (the kernel rounds up to a jiffy)
    assert trial.client_rto_min_us == 8000 and trial.server_rto_min_us == 8000
    assert trial.recovery_error is None
    # safety signal and mechanism outcome, per side
    assert trial.client_tcpi_dsack_dups == 1 and trial.server_tcpi_dsack_dups == 0
    assert trial.client_tcpi_total_rto == 2 and trial.server_tcpi_total_rto == 0
    assert trial.client_tcpi_total_rto_time_ms == 16 and trial.server_tcpi_total_rto_time_ms == 0

    # the control arm records the kernel default it read and asked for nothing
    base_recovery = {"arm": "base", "requested_us": None, "default_us": 200_000,
                     "applied_us": 200_000, "restored_us": None, "error": None}
    base_cfg = _config(capture=False)
    base_client = CoreResult.parse(_core_json("client", "hybrid", recovery=base_recovery))
    base = build_trial(1, base_cfg, _outcome(base_cfg, client=base_client), None, None, None)
    assert base.recovery_arm == "base" and base.client_rto_min_us == 200_000

    # a setsockopt failure is surfaced with the role, never dropped
    broken = dict(recovery, applied_us=None, error="setsockopt TCP_RTO_MIN_US=1: [Errno 22] Invalid argument")
    broken_client = CoreResult.parse(_core_json("client", "hybrid", recovery=broken))
    row = build_trial(1, config, _outcome(config, client=broken_client), None, None, None)
    assert row.recovery_error is not None and row.recovery_error.startswith("client: setsockopt")
    assert row.client_rto_min_us is None


def test_build_trial_leaves_arm_columns_null_when_no_process_reported() -> None:
    config = _config(arm="rto_low", capture=False)
    outcome = _outcome(config, success=False, error_kind="server_not_ready", client=None, server=None)
    trial = build_trial(1, config, outcome, None, None, None)
    # the ARM is known from the plan even when nothing ran ...
    assert trial.recovery_arm == "rto_low"
    # ... but nothing was measured, so every measured column stays NULL (never a silent 0)
    assert trial.client_rto_min_us is None and trial.server_rto_min_us is None
    assert trial.client_tcpi_dsack_dups is None and trial.client_tcpi_total_rto is None
    assert trial.recovery_error is None


# ------------------------------------------------------- the MTU axis (packet-boundary experiment)


def test_mtu_axis_multiplies_the_grid_and_keys_a_block_per_mtu() -> None:
    """The MTU is the PRIMARY variable of the cliff experiment: every MTU needs its own block."""
    cfg = _small_config(latencies_ms=(20.0,), losses_pct=(0.0, 1.0), mtus=(1500, 1450, 1400))
    assert cfg.mtus == (1500, 1450, 1400)
    assert cfg.mtu == 1500, "the scalar stays the PRIMARY mtu, so nothing can read a stale 1500"
    profiles = cfg.profiles()
    assert len(profiles) == 6, "2 losses x 3 MTUs"
    assert sorted({p.mtu for p in profiles}) == [1400, 1450, 1500]
    # a distinct profile_id per MTU is what gives each MTU its own netem setup and RTT verification
    assert len({p.profile_id for p in profiles}) == 6
    plan = SweepPlanner(cfg, ["classical", "hybrid"], ["ecdsa_p256"]).plan(seed=5)
    assert len(_blocks_of(plan)) == 6
    assert sorted({t.profile.mtu for t in plan}) == [1400, 1450, 1500]


def test_mtu_scalar_shorthand_is_unchanged_and_serialises_both_forms() -> None:
    cfg = _small_config(latencies_ms=(20.0,))
    assert cfg.mtu == 1500 and cfg.mtus == (1500,)
    assert len(cfg.profiles()) == 1
    assert cfg.to_dict()["mtu"] == 1500 and cfg.to_dict()["mtus"] == [1500]
    assert SweepConfig(latencies_ms=(20.0,), mtu=1400).mtus == (1400,)


@pytest.mark.parametrize(
    ("yaml_body", "match"),
    [
        ("latencies_ms: [20]\nmtus: [1500, 1500]\n", "duplicates"),
        ("latencies_ms: [20]\nmtus: [1500, 1279]\n", r"\[1280, 1500\]"),
        ("latencies_ms: [20]\nmtus: [1500, 1450]\nmtu: 1400\n", "not in mtus"),
        ("latencies_ms: [20]\nmtu: 9000\n", r"\[1280, 1500\]"),
    ],
)
def test_bad_mtu_axis_is_rejected_at_load(tmp_path: Path, yaml_body: str, match: str) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(yaml_body, encoding="utf-8")
    with pytest.raises(ValueError, match=match):
        SweepConfig.load(path)


def test_mtu_axis_loads_from_yaml(tmp_path: Path) -> None:
    path = tmp_path / "cliff.yaml"
    path.write_text("latencies_ms: [20]\nmtus: [1500, 1450, 1400, 1360, 1280]\n", encoding="utf-8")
    cfg = SweepConfig.load(path)
    assert cfg.mtus == (1500, 1450, 1400, 1360, 1280) and cfg.mtu == 1500


def test_the_shipped_cliff_config_is_the_packet_boundary_experiment(repo_root: Path) -> None:
    """configs/sweeps/sweep-cliff.yaml must isolate the ClientHello boundary: MTU swept, certificate held fixed."""
    cfg = SweepConfig.load(repo_root / "configs/sweeps/sweep-cliff.yaml")
    assert cfg.mtus == (1500, 1450, 1400, 1360, 1280), "the crossing points of Osprey and Falcon"
    assert cfg.cert_profiles == (CertProfile.ECDSA_P256,) and cfg.chain_depths == (1,)
    assert cfg.kex_configs == (KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY)
    assert 0.0 in cfg.losses_pct, "the no-loss control"
    assert cfg.pcap is True and cfg.capture_packets is False
    planner = SweepPlanner(cfg, [k.value for k in cfg.kex_configs], ["ecdsa_p256"])
    plan = planner.plan(seed=1)
    assert len(plan) == 4500
    estimate = planner.estimate_duration(plan)
    assert estimate.high_s < 90 * 60, f"must fit the 90-minute budget, got {estimate.high_s / 60:.1f} min"


def test_executor_sets_the_block_mtu_on_both_veth_ends_before_netem(tmp_db: Path, tmp_path: Path) -> None:
    """A wrong MTU silently applied would invalidate the block, so it is set and verified per block."""
    config = _small_config(latencies_ms=(20.0,), mtus=(1500, 1400), repetitions=2, warmup=1)
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")
    plan = harness.plan()
    run_id = harness.create_run()
    harness.executor.execute(plan, run_id)
    ns = harness.namespaces[0]
    # one set_mtu per profile block, each carrying that block's MTU
    expected = [next(t.profile.mtu for t in plan if t.profile.profile_id == pid) for pid in _blocks_of(plan)]
    assert ns.mtu_calls == expected
    assert sorted(set(ns.mtu_calls)) == [1400, 1500]
    # every stored trial records the MTU its block ran at
    rows = harness.repo.fetch_trials(run_id, include_warmup=True)
    assert sorted({row.mtu for row in rows}) == [1400, 1500]


def test_client_hello_extra_bytes_is_validated_and_only_serialised_when_set(tmp_path: Path) -> None:
    """DESIGN.md §13.33: 0 keeps every older config's canonical JSON byte-identical (resume)."""
    path = tmp_path / "browser.yaml"
    path.write_text("latencies_ms: [20]\nclient_hello_extra_bytes: 330\nrepetitions: 4\nwarmup: 1\n", encoding="utf-8")
    cfg = SweepConfig.load(path)
    assert cfg.client_hello_extra_bytes == 330
    assert SweepConfig.from_json(cfg.to_json()).client_hello_extra_bytes == 330
    plain = SweepConfig(latencies_ms=(20.0,), repetitions=4, warmup=1)
    assert "client_hello_extra_bytes" not in plain.to_dict()
    assert SweepConfig.from_json(plain.to_json()).client_hello_extra_bytes == 0
    for bad in (1, 7, 8193, -5, True, 12.5):
        with pytest.raises(ValueError, match="client_hello_extra_bytes"):
            SweepConfig(latencies_ms=(20.0,), repetitions=4, warmup=1, client_hello_extra_bytes=bad)


def test_fallback_and_bursty_loss_settings_validate_and_serialise_only_when_set(tmp_path: Path) -> None:
    """DESIGN §13.37: both default off, and off leaves the canonical JSON byte-identical (resume)."""
    path = tmp_path / "real.yaml"
    path.write_text("latencies_ms: [20]\nclient_fallback_x25519: true\nloss_burst_packets: 2\nrepetitions: 4\nwarmup: 1\n",
                    encoding="utf-8")
    cfg = SweepConfig.load(path)
    assert cfg.client_fallback_x25519 is True and cfg.loss_burst_packets == 2.0
    back = SweepConfig.from_json(cfg.to_json())
    assert back.client_fallback_x25519 is True and back.loss_burst_packets == 2.0
    plain = SweepConfig(latencies_ms=(20.0,), repetitions=4, warmup=1)
    assert "client_fallback_x25519" not in plain.to_dict() and "loss_burst_packets" not in plain.to_dict()
    for bad in ({"loss_burst_packets": 0.5}, {"loss_burst_packets": 51}, {"loss_burst_packets": True},
                {"client_fallback_x25519": "yes"}):
        with pytest.raises(ValueError):
            SweepConfig(latencies_ms=(20.0,), repetitions=4, warmup=1, **bad)
