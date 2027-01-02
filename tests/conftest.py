"""Shared pytest fixtures (DESIGN.md §12). Fixture names are a contract used by every test module.

Sibling modules are imported *inside* the fixtures so that a test module which does not need
them still runs when they are absent or broken; a fixture whose dependency cannot be imported
skips with the import error as the reason.
"""
from __future__ import annotations

import dataclasses
import importlib
import json
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

#: Profiles of the synthetic DB: (latency_ms, loss_pct). Two RTTs at zero loss (figure 1) and two
#: loss values at 100 ms (figure 2).
SYNTHETIC_PROFILES: tuple[tuple[float, float], ...] = ((20.0, 0.0), (100.0, 0.0), (100.0, 1.0))
SYNTHETIC_KEX: tuple[str, ...] = ("classical", "hybrid")
SYNTHETIC_CERT = "ecdsa_p256"
SYNTHETIC_REPS = 12
SYNTHETIC_WARMUP = 2
SYNTHETIC_FAILURES_PER_CELL = 1


def _import_or_skip(module: str) -> Any:
    try:
        return importlib.import_module(module)
    except Exception as exc:  # noqa: BLE001 - report the real reason in the skip message
        pytest.skip(f"{module} not importable: {type(exc).__name__}: {exc}")


def _construct(cls: type, **values: Any) -> Any:
    """Build a dataclass from a superset of values, passing only its own fields; missing ones -> None."""
    names = [f.name for f in dataclasses.fields(cls)]
    kwargs = {name: values.get(name) for name in names}
    return cls(**kwargs)


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Absolute repository root (parent of the ``pqbench`` package)."""
    return REPO_ROOT


@pytest.fixture
def tmp_db(tmp_path: Path) -> Path:
    """Path to a fresh SQLite file under ``tmp_path``; schema initialised when the storage module is importable."""
    path = tmp_path / "pqbench-test.db"
    try:
        repository_mod = importlib.import_module("pqbench.storage.repository")
    except Exception:  # noqa: BLE001 - storage may be absent in isolated runs; init_schema is idempotent anyway
        return path
    repo = repository_mod.ResultRepository(path)
    try:
        repo.init_schema()
    finally:
        repo.close()
    return path


@pytest.fixture
def fake_runner() -> Any:
    """A ``pqbench.commands.FakeRunner`` (default response: rc 0, empty output)."""
    commands = _import_or_skip("pqbench.commands")
    return commands.FakeRunner()


@pytest.fixture
def default_profile() -> Any:
    """``NetworkProfile(latency_ms=50)`` — 50 ms RTT, no loss."""
    profiles = _import_or_skip("pqbench.profiles")
    return profiles.NetworkProfile(latency_ms=50)


@pytest.fixture
def smoke_config(repo_root: Path) -> Any:
    """``SweepConfig`` loaded from ``configs/sweeps/sweep-smoke.yaml``."""
    sweep = _import_or_skip("pqbench.sweep")
    return sweep.SweepConfig.load(repo_root / "configs/sweeps/sweep-smoke.yaml")


@pytest.fixture(scope="session")
def fake_core_path(repo_root: Path) -> Path:
    """``tests/fake_core.py`` — the stdlib stand-in for pqbench-core (run via ``interpreter=(sys.executable,)``)."""
    path = repo_root / "tests" / "fake_core.py"
    if not path.is_file():
        pytest.skip(f"{path} not present")
    return path


@pytest.fixture(scope="session")
def core_binary_or_skip(repo_root: Path) -> Path:
    """The release ``pqbench-core`` binary; skips when it has not been built."""
    path = repo_root / "pqbench-core" / "target" / "release" / "pqbench-core"
    if not path.is_file():
        pytest.skip(f"pqbench-core not built: {path} (make build-core)")
    return path


@pytest.fixture(scope="session")
def certs_or_skip(repo_root: Path) -> Path:
    """``fixtures/certs`` when ``manifest.json`` exists; skips otherwise. Returns the cert root."""
    root = repo_root / "fixtures" / "certs"
    if not (root / "manifest.json").is_file():
        pytest.skip(f"certificates not generated: {root / 'manifest.json'} (pqbench generate-certs)")
    return root


def _synthetic_trial_values(
    rng: random.Random,
    *,
    run_id: int,
    profile: Any,
    kex: str,
    cert: str,
    depth: int,
    rep: int,
    is_warmup: bool,
    success: bool,
    started_at: str,
) -> dict[str, Any]:
    """Plausible values for every ``trials`` column (DESIGN.md §9.2)."""
    rtt_ns = int(profile.latency_ms * 1e6)
    hybrid = kex != "classical"
    client_hello = 1436 if hybrid else 230
    server_flight = 2350 if hybrid else 1250
    data_c2s, data_s2c = (4, 5) if hybrid else (3, 4)
    # ~2 RTT for connect + handshake plus crypto and noise; warm-ups are slower, loss adds tail events.
    base_hs = rtt_ns + (2_500_000 if hybrid else 1_200_000)
    noise = rng.lognormvariate(0.0, 0.25)
    handshake_ns = int(base_hs * noise) + (5_000_000 if is_warmup else 0)
    if profile.loss_pct > 0 and rng.random() < profile.loss_pct / 100 * 8:
        handshake_ns += 200_000_000 + rtt_ns
    tcp_connect_ns = int(rtt_ns * rng.uniform(0.98, 1.08)) + 80_000
    total_ns = tcp_connect_ns + handshake_ns
    measured = profile.latency_ms + rng.uniform(0.02, 0.2) if profile.latency_ms > 0 else rng.uniform(0.05, 0.15)
    retrans = 1 if (profile.loss_pct > 0 and rng.random() < 0.2) else 0
    values: dict[str, Any] = {
        "trial_id": None,
        "run_id": run_id,
        # schema v3: this fixture is a single-arm (control) run; the arm comparison has its own
        # fixtures, so the shared synthetic grid stays exactly the size every assertion assumes.
        "recovery_arm": "base",
        "client_rto_min_us": 200_000,
        "server_rto_min_us": 200_000,
        "client_tcpi_dsack_dups": 0,
        "server_tcpi_dsack_dups": 0,
        "client_tcpi_total_rto": retrans,
        "server_tcpi_total_rto": 0,
        "client_tcpi_total_rto_time_ms": 200 * retrans,
        "server_tcpi_total_rto_time_ms": 0,
        "profile_id": profile.profile_id,
        "latency_ms": profile.latency_ms,
        "jitter_ms": profile.jitter_ms,
        "loss_pct": profile.loss_pct,
        "mtu": profile.mtu,
        "bandwidth_mbit": profile.bandwidth_mbit,
        "configured_rtt_ms": profile.configured_rtt_ms,
        "measured_rtt_ms": round(measured, 3),
        "measured_rtt_p95_ms": round(measured + 0.3, 3),
        "measured_rtt_min_ms": round(max(measured - 0.1, 0.02), 3),
        "measured_rtt_mdev_ms": 0.08,
        "ping_replies": 20,
        "ping_sent": 20,
        "kex_group": kex,
        "kex_group_name": "X25519MLKEM768" if hybrid else "X25519",
        "kex_codepoint": 0x11EC if hybrid else 0x001D,
        "cert_profile": cert,
        "chain_depth": depth,
        "repetition_index": rep,
        "is_warmup": is_warmup,
        "tcp_connect_ns": tcp_connect_ns if success else None,
        "handshake_ns": handshake_ns if success else None,
        "total_ns": total_ns if success else None,
        "server_handshake_ns": int(handshake_ns * 0.55) if success else None,
        "server_total_ns": int(handshake_ns * 0.6) if success else None,
        "bytes_c2s": client_hello + 6 + 74 if success else None,
        "bytes_s2c": server_flight if success else None,
        "client_hello_bytes": client_hello if success else None,
        "server_flight_bytes": server_flight if success else None,
        "server_bytes_c2s": client_hello + 6 + 74 if success else None,
        "server_bytes_s2c": server_flight if success else None,
        "server_client_hello_bytes": client_hello if success else None,
        "server_server_flight_bytes": server_flight if success else None,
        "peer_cert_chain_bytes": 512,
        "cert_chain_len": depth,
        "tls_version": "TLSv1_3",
        "cipher_suite": "TLS13_AES_128_GCM_SHA256",
        "handshake_kind": "Full" if success else None,
        "sni": "pqbench.local",
        "packet_count_c2s": data_c2s + 4 + retrans,
        "packet_count_s2c": data_s2c + 3,
        "max_packet_size": 1514 if hybrid else 1304,
        "retransmit_count": retrans,
        "data_packet_count_c2s": data_c2s,
        "data_packet_count_s2c": data_s2c,
        "direction_changes": 3,
        "dup_ack_count": 0,
        "out_of_order_count": 0,
        "foreign_frames": 0,
        "bytes_c2s_wire": (client_hello + 6 + 74) + 66 * (4 + data_c2s),
        "bytes_s2c_wire": server_flight + 66 * (3 + data_s2c),
        "client_hello_record_bytes": client_hello,
        "server_flight_payload_bytes": server_flight,
        "server_flight_wire_bytes": server_flight + 66 * data_s2c,
        "server_flight_aligned": True,
        "hello_retry_request": False,
        "offered_groups": (0x11EC,) if hybrid else (0x001D,),
        "selected_group": 0x11EC if hybrid else 0x001D,
        "syn_mss": 1460,
        "syn_to_synack_ns": rtt_ns + 60_000,
        "capture_ok": True,
        "capture_issues": (),
        "pcap_path": None,
        "tcpdump_captured": data_c2s + data_s2c + 7,
        "tcpdump_received_by_filter": data_c2s + data_s2c + 7,
        "tcpdump_dropped_by_kernel": 0,
        "client_tcpi_total_retrans": retrans,
        "server_tcpi_total_retrans": 0,
        "client_tcpi_snd_mss": 1448,
        "client_tcpi_snd_cwnd": 10,
        "client_tcpi_rtt_us": int(profile.latency_ms * 1000) + 90,
        "netem_pkts_c2s": data_c2s + 4,
        "netem_drops_c2s": retrans,
        "netem_pkts_s2c": data_s2c + 3,
        "netem_drops_s2c": 0,
        "server_port": 38000 + rep,
        "client_port": 40000 + rep,
        "started_at": started_at,
        "wall_clock_ns": total_ns + 350_000_000,
        "client_exit_code": 0 if success else 1,
        "server_exit_code": 0,
        "error_kind": None if success else "tls",
        "client_json": None,
        "server_json": None,
        "success": success,
        "error_message": None if success else "tls: received fatal alert: HandshakeFailure (synthetic)",
    }
    return values


@pytest.fixture
def synthetic_populated_db(tmp_path: Path) -> Path:
    """A database with one finished run built exclusively through ``ResultRepository``.

    Grid: 3 profiles (20 ms/0 %, 100 ms/0 %, 100 ms/1 %) x 2 kex (classical, hybrid) x 1 cert
    (ecdsa_p256) x depth 1 x 12 repetitions per cell, of which the first 2 executions are warm-ups
    and exactly 1 non-warm-up trial per cell is a failure (``success=0``). Every trial is
    ``capture_ok=1`` with packet-level columns filled; the first trial also gets ``packets`` rows.
    Values are deterministic (seeded) and plausible (RTT-proportional timings, hybrid ClientHello
    ~1.4 KB, classical ~230 B).
    """
    repository_mod = _import_or_skip("pqbench.storage.repository")
    models = _import_or_skip("pqbench.storage.models")
    profiles_mod = _import_or_skip("pqbench.profiles")

    path = tmp_path / "synthetic.db"
    rng = random.Random(20260919)
    started_at = "2026-09-19T12:00:00Z"
    profiles = [profiles_mod.NetworkProfile(latency_ms=lat, loss_pct=loss) for lat, loss in SYNTHETIC_PROFILES]
    sweep_config = {
        "latencies_ms": sorted({p.latency_ms for p in profiles}),
        "losses_pct": sorted({p.loss_pct for p in profiles}),
        "kex_configs": list(SYNTHETIC_KEX),
        "cert_profiles": [SYNTHETIC_CERT],
        "chain_depths": [1],
        "repetitions": SYNTHETIC_REPS,
        "warmup": SYNTHETIC_WARMUP,
    }
    environment = {
        "git_commit": "synthetic",
        "rustls_version": "0.23.45",
        "provider_name": "aws-lc-rs",
        "provider_version": "1.18.1",
        "kernel_version": "6.18.33.2-microsoft-standard-WSL2",
        "cpu_model": "synthetic",
    }
    repo = repository_mod.ResultRepository(path)
    try:
        repo.init_schema()
        run = _construct(
            models.Run,
            run_id=None,
            started_at=started_at,
            finished_at=None,
            git_commit="synthetic",
            rustls_version="0.23.45",
            provider_version="1.18.1",
            kernel_version="6.18.33.2-microsoft-standard-WSL2",
            cpu_model="synthetic i9-13900F",
            notes="synthetic fixture (tests/conftest.py)",
            status="running",
            provider_name="aws-lc-rs",
            wsl_version="synthetic",
            python_version="3.14.4",
            tcpdump_version="tcpdump version 4.99.6",
            ac_power="unknown",
            initcwnd=10,
            capture_point="veth-c-post-qdisc",
            timestamp_precision="nano",
            loss_model="per_direction",
            delay_model="rtt_split_half_per_direction",
            plan_seed=20260919,
            warmup_count=SYNTHETIC_WARMUP,
            repetitions=SYNTHETIC_REPS,
            sweep_config_json=json.dumps(sweep_config, sort_keys=True),
            environment_json=json.dumps(environment, sort_keys=True),
            cert_profiles_json=json.dumps({"ecdsa_p256": {"available": True, "reason": None},
                                           "mldsa44": {"available": True, "reason": None}}, sort_keys=True),
            pqbench_version="0.1.0",
        )
        run_id = repo.create_run(run)
        first_trial_id: int | None = None
        for profile in profiles:
            for kex in SYNTHETIC_KEX:
                # Exactly one non-warm-up failure per cell, at a deterministic position.
                failure_rep = SYNTHETIC_WARMUP + rng.randrange(SYNTHETIC_REPS - SYNTHETIC_WARMUP)
                for rep in range(SYNTHETIC_REPS):
                    is_warmup = rep < SYNTHETIC_WARMUP
                    success = rep != failure_rep
                    values = _synthetic_trial_values(
                        rng, run_id=run_id, profile=profile, kex=kex, cert=SYNTHETIC_CERT, depth=1,
                        rep=rep, is_warmup=is_warmup, success=success, started_at=started_at,
                    )
                    trial_id = repo.insert_trial(_construct(models.Trial, **values))
                    if first_trial_id is None:
                        first_trial_id = trial_id
        if first_trial_id is not None:
            base_ts = 1_758_283_200_000_000_000
            frames = [
                ("c2s", 74, 0, 0x02, False), ("s2c", 74, 0, 0x12, False), ("c2s", 66, 0, 0x10, False),
                ("c2s", 296, 230, 0x18, False), ("s2c", 66, 0, 0x10, False), ("s2c", 1316, 1250, 0x18, False),
                ("c2s", 66, 0, 0x10, False), ("c2s", 146, 80, 0x18, False), ("s2c", 66, 0, 0x10, False),
            ]
            packets = [
                _construct(
                    models.PacketRecord,
                    packet_id=None, trial_id=first_trial_id, sequence=i, direction=direction, size_bytes=size,
                    timestamp_ns=base_ts + i * 10_050_000, is_retransmit=retx, payload_len=payload,
                    tcp_flags=flags, rel_seq=0, is_out_of_order=False, is_dup_ack=False,
                )
                for i, (direction, size, payload, flags, retx) in enumerate(frames)
            ]
            repo.insert_packets(first_trial_id, packets)
        repo.finish_run(run_id, status="finished", finished_at="2026-09-19T12:30:00Z")
    finally:
        repo.close()
    return path


__all__ = [
    "SYNTHETIC_CERT",
    "SYNTHETIC_FAILURES_PER_CELL",
    "SYNTHETIC_KEX",
    "SYNTHETIC_PROFILES",
    "SYNTHETIC_REPS",
    "SYNTHETIC_WARMUP",
]


@pytest.fixture(autouse=True)
def _no_real_timer_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the host's real timers and journal out of every test (DESIGN §13.41).

    ``check-env`` and ``sweep`` measure the idle-timer overshoot (20 x 25 ms sleeps) and read the
    journal for wall-clock steps; a test gets a quiet machine -- 0.01 ms overshoot, a readable
    journal with no step -- unless it patches ``pqbench.timing`` itself.  test_timing.py tests the
    real functions through imports taken before this fixture runs.
    """
    try:
        timing = importlib.import_module("pqbench.timing")
    except Exception:  # noqa: BLE001 - modules that do not need it still run
        return
    monkeypatch.setattr(timing, "measure_timer_overshoot", lambda *a, **k: 0.01)
    monkeypatch.setattr(
        timing, "clock_snapshot", lambda *a, **k: timing.ClockSnapshot(1.0e9, "inactive", True, 0, 0, ())
    )
    monkeypatch.setattr(timing, "guest_agent_state", lambda *a, **k: "inactive")
