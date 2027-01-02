"""Tests for pqbench.runner: argv building, JSON parsing and end-to-end trials against tests/fake_core.py.

The end-to-end tests run the real `SubprocessRunner` over 127.0.0.1 with the
stdlib fake core (no root, no namespaces). Every failure mode the runner must
survive (server never READY, hanging client, crash, garbage stdout, exit 2,
slow server, missing binary) is exercised and must neither raise nor hang.
"""
from __future__ import annotations

import json
import os
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from pqbench.capture import CapturedPacket, CaptureProcessStats, CaptureSummary
from pqbench.commands import CommandError, CommandRunner, SubprocessRunner
from pqbench.profiles import SUPPORTED_MTU, CertProfile, KexConfig, NetworkProfile, RecoveryArm, TrialConfig
from pqbench.runner import (
    READY_RE,
    CoreOutputError,
    CoreResult,
    LoopbackEnvironment,
    TrialOutcome,
    TrialRunner,
)

# --------------------------------------------------------------------------- fixtures
# repo_root / fake_core_path / core_binary_or_skip / certs_or_skip come from tests/conftest.py (DESIGN §12).


# ---------------------------------------------------------------------------- helpers


def _config(kex: str = "classical", *, capture: bool = False, rep: int = 0,
            profile: NetworkProfile | None = None) -> TrialConfig:
    return TrialConfig(
        profile=profile if profile is not None else NetworkProfile(latency_ms=0.0),
        kex_config=KexConfig(kex),
        cert_profile=CertProfile.ECDSA_P256,
        chain_depth=1,
        repetition_index=rep,
        is_warmup=rep < 1,
        capture_packets=capture,
    )


def _runner(
    tmp_path: Path,
    core: Path,
    *,
    timeout_s: float = 10.0,
    runner: CommandRunner | None = None,
    analyzer: Any = None,
) -> TrialRunner:
    return TrialRunner(
        runner or SubprocessRunner(),
        LoopbackEnvironment(),
        core,
        cert_root=tmp_path / "certs",
        pcap_dir=tmp_path / "pcaps",
        timeout_s=timeout_s,
        interpreter=(sys.executable,),
        analyzer=analyzer,
    )


def _core_json(role: str = "client", **overrides: Any) -> str:
    data: dict[str, Any] = {
        "schema_version": 1, "role": role, "success": True, "error": None, "kex_config": "hybrid",
        "kex_groups_offered": ["X25519MLKEM768"], "kex_group_negotiated": {"name": "X25519MLKEM768", "codepoint": 4588},
        "tls_version": "TLSv1_3", "cipher_suite": "TLS13_AES_128_GCM_SHA256", "handshake_kind": "Full",
        "sni": "pqbench.local", "local_addr": "10.0.0.1:40000", "peer_addr": "10.0.0.2:38121",
        "tcp_connect_ns": 50_100_000, "handshake_ns": 51_000_000, "total_ns": 101_100_000,
        "bytes_client_to_server": 1514, "bytes_server_to_client": 2450, "client_hello_bytes": 1451,
        "server_flight_bytes": 2450, "peer_cert_chain_bytes": 512, "cert_chain_len": 1, "read_calls": 3,
        "write_calls": 2, "post_handshake_bytes_read": 24, "post_handshake_bytes_written": 24,
        "tcp_info": {"total_retrans": 0, "lost": 0, "retrans": 0, "snd_mss": 1448, "snd_cwnd": 10, "rtt_us": 50100,
                     "rttvar_us": 100, "rto_us": 250000},
        "timestamps": {"epoch_start_ns": 1_789_838_876_349_356_916, "ready_ns": None, "accept_ns": None,
                       "connect_start_ns": 1000, "connect_end_ns": 50_101_000, "first_write_ns": 50_150_000,
                       "first_read_ns": 100_000_000, "handshake_end_ns": 101_150_000, "close_ns": 102_000_000},
        "transport": "tcp", "rustls_version": "0.23.45", "provider_name": "aws-lc-rs", "provider_version": "1.18.1",
        "pqbench_core_version": "0.1.0", "pid": 4242,
    }
    data.update(overrides)
    return json.dumps(data)


def _summary(**overrides: Any) -> CaptureSummary:
    values: dict[str, Any] = {
        "packet_count_c2s": 7, "packet_count_s2c": 6, "data_packet_count_c2s": 3, "data_packet_count_s2c": 2,
        "max_packet_size": 1514, "retransmit_count": 0, "direction_changes": 3, "bytes_c2s_wire": 900,
        "bytes_s2c_wire": 1500, "client_hello_record_bytes": 235, "server_flight_payload_bytes": 1300,
        "server_flight_wire_bytes": 1400, "server_flight_aligned": True, "hello_retry_request": False,
        "offered_groups": (0x001D,), "selected_group": 0x001D, "syn_mss": 1460, "syn_to_synack_ns": 100_000,
        "dup_ack_count": 0, "out_of_order_count": 0, "foreign_frames": 0, "first_ts_ns": 1, "last_ts_ns": 2,
        "client_port": 40000, "truncated_tail": False, "anomalies": (),
        "packets": (CapturedPacket(0, "c2s", 74, 1, False, 0, 0x02, 0), CapturedPacket(1, "s2c", 74, 2, False, 0, 0x12, 0)),
    }
    values.update(overrides)
    return CaptureSummary(**values)


@dataclass(frozen=True)
class _NamespacedEnv:
    client_exec_prefix: tuple[str, ...] = ("ip", "netns", "exec", "ns_client")
    server_exec_prefix: tuple[str, ...] = ("ip", "netns", "exec", "ns_server")
    client_ip: str = "10.0.0.1"
    server_ip: str = "10.0.0.2"
    client_ns: str = "ns_client"
    veth_client: str = "veth-c"


# ------------------------------------------------------------------- unit: parsing


def test_ready_re_parses_ip_and_port() -> None:
    match = READY_RE.search("some noise\nREADY 10.0.0.2:38121\nmore\n")
    assert match is not None
    assert match.group("ip") == "10.0.0.2"
    assert match.group("port") == "38121"
    assert READY_RE.search("READY pqbench.local:1") is None
    assert READY_RE.search("NOT READY 10.0.0.2:1") is None


def test_core_result_parse_takes_last_non_empty_line() -> None:
    stdout = "warning: something\n\n" + _core_json() + "\n\n"
    result = CoreResult.parse(stdout)
    assert result.role == "client" and result.success is True
    assert result.error_kind is None and result.error_message is None
    assert result.kex_config == "hybrid"
    assert result.kex_group_name == "X25519MLKEM768" and result.kex_codepoint == 4588
    assert result.kex_groups_offered == ("X25519MLKEM768",)
    assert result.local_port == 40000 and result.peer_port == 38121
    assert result.tcp_info == {"total_retrans": 0, "lost": 0, "retrans": 0, "snd_mss": 1448, "snd_cwnd": 10,
                               "rtt_us": 50100, "rttvar_us": 100, "rto_us": 250000}
    assert result.timestamps["ready_ns"] is None and result.timestamps["connect_end_ns"] == 50_101_000
    assert result.raw_json == _core_json()


def test_core_result_parse_failure_fields() -> None:
    result = CoreResult.parse(_core_json(success=False, error={"kind": "kex_mismatch", "message": "got X25519"},
                                         kex_group_negotiated=None, handshake_ns=None, local_addr=None))
    assert result.success is False
    assert result.error_kind == "kex_mismatch" and result.error_message == "got X25519"
    assert result.kex_group_name is None and result.kex_codepoint is None
    assert result.handshake_ns is None and result.local_port is None


@pytest.mark.parametrize("stdout", ["", "   \n\n", "not json at all", "[1, 2, 3]", '{"schema_version": 1}'])
def test_core_result_parse_rejects_bad_output(stdout: str) -> None:
    with pytest.raises(CoreOutputError):
        CoreResult.parse(stdout)


# ---------------------------------------------------------------------- unit: argv


def test_argv_builders_follow_design_order(tmp_path: Path) -> None:
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/pqbench-core"), tmp_path / "certs",
                         tmp_path / "pcaps", timeout_s=20.0)
    cfg = TrialConfig(NetworkProfile(50.0), KexConfig.PQ_ONLY, CertProfile.MLDSA44, 3, 4, False, True)
    server = runner.server_argv(cfg, 0)
    client = runner.client_argv(cfg, 38121)
    cert_dir = tmp_path / "certs" / "mldsa44" / "depth3"
    assert server == ["ip", "netns", "exec", "ns_server", "/abs/pqbench-core", "server", "--bind", "10.0.0.2:0",
                      "--kex", "pq_only", "--cert-dir", str(cert_dir), "--timeout-ms", "20000", "--sni", "pqbench.local",
                      "--recovery-arm", "base", "--rto-min-us", "8000"]
    assert client == ["ip", "netns", "exec", "ns_client", "/abs/pqbench-core", "client", "--connect", "10.0.0.2:38121",
                      "--kex", "pq_only", "--ca", str(cert_dir / "ca.pem"), "--sni", "pqbench.local", "--timeout-ms", "20000",
                      "--recovery-arm", "base", "--rto-min-us", "8000"]
    assert "pq-only" not in " ".join(server)  # clap value name is pq_only, underscore


def test_argv_builders_pass_the_recovery_arm_to_both_processes(tmp_path: Path) -> None:
    """Both peers must run the SAME arm with the SAME floor: a floor on one side measures neither."""
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/pqbench-core"), tmp_path / "certs",
                         tmp_path / "pcaps", timeout_s=20.0, rto_min_us=12_000)
    assert runner.rto_min_us == 12_000
    low = TrialConfig(NetworkProfile(50.0), KexConfig.HYBRID, CertProfile.MLDSA44, 1, 0, False, False,
                      recovery_arm=RecoveryArm.RTO_LOW)
    for argv in (runner.server_argv(low, 0), runner.client_argv(low, 38121)):
        assert argv[argv.index("--recovery-arm") + 1] == "rto_low"
        assert argv[argv.index("--rto-min-us") + 1] == "12000"
        assert "rto-low" not in " ".join(argv)  # the CLI spelling is rto_low, underscore
    base = TrialConfig(NetworkProfile(50.0), KexConfig.HYBRID, CertProfile.MLDSA44, 1, 0, False, False)
    for argv in (runner.server_argv(base, 0), runner.client_argv(base, 38121)):
        assert argv[argv.index("--recovery-arm") + 1] == "base"
    # an unusable floor is rejected at construction, not three hours into a sweep
    for bad in (0, 200_001):
        with pytest.raises(ValueError, match="rto_min_us"):
            TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/core"), tmp_path / "c",
                        tmp_path / "p", rto_min_us=bad)


def test_argv_loopback_with_interpreter(tmp_path: Path, fake_core_path: Path) -> None:
    runner = _runner(tmp_path, fake_core_path, timeout_s=7.5)
    argv = runner.server_argv(_config("hybrid"), 0)
    assert argv[:2] == [sys.executable, str(fake_core_path)]
    assert argv[2:6] == ["server", "--bind", "127.0.0.1:0", "--kex"]
    assert "--timeout-ms" in argv and argv[argv.index("--timeout-ms") + 1] == "7500"
    assert runner.ready_timeout_s == 5.0
    assert runner.pcap_path(7) == tmp_path / "pcaps" / "trial-000007.pcap"
    with pytest.raises(ValueError):
        _runner(tmp_path, fake_core_path, timeout_s=0)


# ------------------------------------------------------------- end to end (fake core)


def test_trial_ok_end_to_end(tmp_path: Path, fake_core_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    outcome = _runner(tmp_path, fake_core_path).run(_config("hybrid"), capture_packets=False, trial_index=3)
    assert isinstance(outcome, TrialOutcome)
    assert outcome.success is True, (outcome.error_kind, outcome.error_message, outcome.server_stderr)
    assert outcome.error_kind is None and outcome.error_message is None
    assert outcome.client_exit_code == 0 and outcome.server_exit_code == 0
    assert outcome.client is not None and outcome.server is not None
    assert outcome.client.role == "client" and outcome.server.role == "server"
    # READY port parsed from stderr and passed to the client
    assert outcome.server_port is not None and outcome.server_port > 0
    assert outcome.client.peer_port == outcome.server_port
    assert outcome.client_port == outcome.client.local_port
    assert outcome.server.peer_port == outcome.client_port
    # both sides agree on the bytes that crossed the wire
    assert outcome.client.client_hello_bytes == outcome.server.client_hello_bytes == 1451
    assert outcome.client.server_flight_bytes == outcome.server.server_flight_bytes == 2450
    assert outcome.client.bytes_client_to_server == outcome.server.bytes_client_to_server
    assert outcome.client.kex_codepoint == 0x11EC
    assert outcome.client.tcp_connect_ns is not None and outcome.client.handshake_ns is not None
    assert outcome.capture is None and outcome.capture_stats is None and outcome.pcap_path is None
    assert outcome.capture_anomalies == () and outcome.emulation_anomalies == ()
    assert outcome.netem_before is None and outcome.netem_after is None
    assert outcome.wall_clock_ns > 0 and outcome.started_at.endswith("Z")
    assert "READY 127.0.0.1:" in outcome.server_stderr


def test_server_never_ready_is_killed(tmp_path: Path, fake_core_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "hang_ready")
    runner = _runner(tmp_path, fake_core_path, timeout_s=1.5)
    t0 = time.monotonic()
    outcome = runner.run(_config(), capture_packets=False)
    elapsed = time.monotonic() - t0
    assert outcome.success is False
    assert outcome.error_kind == "server_not_ready"
    assert outcome.error_message is not None and "READY" in outcome.error_message
    assert outcome.server_port is None and outcome.client is None and outcome.client_exit_code is None
    assert outcome.server_exit_code is not None and outcome.server_exit_code != 0  # killed (negative signal)
    assert elapsed < 1.5 + 4.0


def test_hanging_client_times_out_and_server_is_reaped(tmp_path: Path, fake_core_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_CLIENT_MODE", "hang_client")
    runner = _runner(tmp_path, fake_core_path, timeout_s=1.5)
    t0 = time.monotonic()
    outcome = runner.run(_config(), capture_packets=False)
    elapsed = time.monotonic() - t0
    assert outcome.success is False
    assert outcome.error_kind == "timeout"
    assert outcome.client is None and outcome.client_exit_code is None
    assert outcome.server_port is not None
    assert outcome.server_exit_code is not None  # exited on its own timeout or was killed; never left running
    assert elapsed < 1.5 + 6.0


def test_crash_after_handshake_reports_core_error(tmp_path: Path, fake_core_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_CLIENT_MODE", "crash")
    outcome = _runner(tmp_path, fake_core_path).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.client_exit_code == 1
    assert outcome.client is not None and outcome.client.success is False
    assert outcome.error_kind == "io"
    assert outcome.error_message == "simulated crash after handshake"
    assert outcome.server_exit_code == 0 and outcome.server is not None and outcome.server.success


def test_bad_json_stdout_is_core_output_error(tmp_path: Path, fake_core_path: Path,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_SERVER_MODE", "bad_json")
    outcome = _runner(tmp_path, fake_core_path).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "core_output"
    assert outcome.server is None and outcome.server_exit_code == 0
    assert outcome.client is not None and outcome.client.success is True


def test_client_exit2_is_config_error(tmp_path: Path, fake_core_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_CLIENT_MODE", "exit2")
    outcome = _runner(tmp_path, fake_core_path, timeout_s=1.5).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "config"
    assert outcome.client_exit_code == 2
    assert outcome.client is not None and outcome.client.error_kind == "config"
    assert outcome.server_exit_code is not None  # server reaped (own accept timeout or killed)


def test_server_exit2_before_ready_is_config_error(tmp_path: Path, fake_core_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_SERVER_MODE", "exit2")
    outcome = _runner(tmp_path, fake_core_path).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "config"
    assert outcome.server_exit_code == 2
    assert outcome.server is not None and outcome.server.error_kind == "config"
    assert outcome.client is None and outcome.server_port is None


def test_client_usage_error_without_json_is_config_error(tmp_path: Path, fake_core_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """DESIGN §2.6: a clap parse error exits 2 with only a stderr message — a config failure, not core_output."""
    monkeypatch.setenv("FAKE_CORE_CLIENT_MODE", "usage_error")
    outcome = _runner(tmp_path, fake_core_path, timeout_s=1.5).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "config"
    assert outcome.client_exit_code == 2 and outcome.client is None
    assert outcome.error_message is not None and "unexpected argument" in outcome.error_message
    assert outcome.server_exit_code is not None  # server reaped (own accept timeout or killed)


def test_server_usage_error_before_ready_is_config_error(tmp_path: Path, fake_core_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_SERVER_MODE", "usage_error")
    outcome = _runner(tmp_path, fake_core_path).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "config"
    assert outcome.server_exit_code == 2 and outcome.server is None
    assert outcome.server_port is None and outcome.client is None and outcome.client_exit_code is None
    assert outcome.error_message is not None and "unexpected argument" in outcome.error_message


def test_client_exit2_without_json_after_handshake_is_config_error(tmp_path: Path, fake_core_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_CLIENT_MODE", "exit2_no_json")
    outcome = _runner(tmp_path, fake_core_path).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "config"
    assert outcome.client_exit_code == 2 and outcome.client is None
    assert outcome.server_exit_code == 0 and outcome.server is not None and outcome.server.success
    assert outcome.error_message is not None and "configuration failure" in outcome.error_message


def test_server_exit2_without_json_after_ready_is_config_error(tmp_path: Path, fake_core_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """The post-READY server path: exit 2 with no stdout must classify as config, with the stderr text kept."""
    monkeypatch.setenv("FAKE_CORE_SERVER_MODE", "exit2_no_json")
    outcome = _runner(tmp_path, fake_core_path).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "config"
    assert outcome.server_exit_code == 2 and outcome.server is None
    assert outcome.server_port is not None
    assert outcome.client_exit_code == 0 and outcome.client is not None and outcome.client.success
    assert outcome.error_message is not None and "configuration failure" in outcome.error_message


def test_slow_server_is_killed_after_client_finished(tmp_path: Path, fake_core_path: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_SERVER_MODE", "slow_server")
    runner = _runner(tmp_path, fake_core_path, timeout_s=2.0)
    t0 = time.monotonic()
    outcome = runner.run(_config(), capture_packets=False)
    elapsed = time.monotonic() - t0
    assert outcome.success is False
    assert outcome.error_kind == "server_timeout"
    assert outcome.client_exit_code == 0 and outcome.client is not None and outcome.client.success
    assert outcome.server is None
    assert outcome.server_exit_code is not None and outcome.server_exit_code < 0  # killed by signal
    assert elapsed < 2.0 + 6.0


def test_wrong_group_is_kex_mismatch_emulation_anomaly(tmp_path: Path, fake_core_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "wrong_group")
    outcome = _runner(tmp_path, fake_core_path).run(_config("hybrid"), capture_packets=False)
    assert outcome.client_exit_code == 0 and outcome.server_exit_code == 0
    assert outcome.success is False
    assert outcome.capture_anomalies == ("KEX_MISMATCH",)
    assert outcome.emulation_anomalies == ("KEX_MISMATCH",)
    assert outcome.error_kind == "emulation:KEX_MISMATCH"


def test_handshake_faster_than_configured_rtt_fails_trial(tmp_path: Path, fake_core_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    runner = _runner(tmp_path, fake_core_path)
    outcome = runner.run(_config(), capture_packets=False, configured_rtt_ms=200.0)
    assert outcome.success is False
    assert "HANDSHAKE_FASTER_THAN_RTT" in outcome.capture_anomalies
    assert outcome.error_kind == "emulation:HANDSHAKE_FASTER_THAN_RTT"
    # the zero-RTT profile never triggers the check
    ok = runner.run(_config(), capture_packets=False, configured_rtt_ms=0.0)
    assert ok.success is True and ok.capture_anomalies == ()


def _anomalies(profile: NetworkProfile, configured_rtt_ms: float, *, tcp_connect_ns: int, handshake_ns: int) -> set[str]:
    client = CoreResult.parse(_core_json(tcp_connect_ns=tcp_connect_ns, handshake_ns=handshake_ns))
    found: set[str] = set()
    TrialRunner._runner_anomalies(_config("hybrid", profile=profile), client, None, None, configured_rtt_ms, found)
    return found


def test_handshake_rtt_floor_accounts_for_jitter() -> None:
    """netem delivers RTTs down to latency - jitter; the veto must not truncate that legitimate fast tail."""
    # latency 20, jitter 5: RTT in [15, 25] ms -> 16 ms is a valid draw (jitter-blind 0.9*20 = 18 ms would veto it)
    assert "HANDSHAKE_FASTER_THAN_RTT" not in _anomalies(NetworkProfile(20.0, 5.0), 20.0,
                                                          tcp_connect_ns=16_000_000, handshake_ns=16_000_000)
    # exactly the floor is fine; well below the floor is still netem-missing
    assert "HANDSHAKE_FASTER_THAN_RTT" not in _anomalies(NetworkProfile(50.0, 10.0), 50.0,
                                                          tcp_connect_ns=40_000_000, handshake_ns=40_000_000)
    assert "HANDSHAKE_FASTER_THAN_RTT" in _anomalies(NetworkProfile(50.0, 10.0), 50.0,
                                                      tcp_connect_ns=35_000_000, handshake_ns=45_000_000)
    assert "HANDSHAKE_FASTER_THAN_RTT" in _anomalies(NetworkProfile(20.0, 5.0), 20.0,
                                                      tcp_connect_ns=1_000_000, handshake_ns=1_000_000)
    # jitter == latency is a legal profile with no provable lower bound: the check is disabled
    assert "HANDSHAKE_FASTER_THAN_RTT" not in _anomalies(NetworkProfile(20.0, 20.0), 20.0,
                                                          tcp_connect_ns=50_000, handshake_ns=50_000)
    # jitter 0 keeps the historical 0.9 * rtt threshold
    assert "HANDSHAKE_FASTER_THAN_RTT" in _anomalies(NetworkProfile(50.0), 50.0,
                                                      tcp_connect_ns=44_000_000, handshake_ns=60_000_000)
    assert "HANDSHAKE_FASTER_THAN_RTT" not in _anomalies(NetworkProfile(50.0), 50.0,
                                                          tcp_connect_ns=46_000_000, handshake_ns=60_000_000)


def test_jitter_profile_end_to_end_veto(tmp_path: Path, fake_core_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    runner = _runner(tmp_path, fake_core_path)
    # jitter == latency: no provable floor, a sub-millisecond loopback handshake is not vetoed
    ok = runner.run(_config("hybrid", profile=NetworkProfile(200.0, 200.0)), capture_packets=False, configured_rtt_ms=200.0)
    assert ok.success is True and ok.capture_anomalies == ()
    # jitter 20 on 200 ms: floor 180 ms, threshold 162 ms -> loopback is still (correctly) flagged
    bad = runner.run(_config("hybrid", profile=NetworkProfile(200.0, 20.0)), capture_packets=False, configured_rtt_ms=200.0)
    assert bad.success is False and bad.error_kind == "emulation:HANDSHAKE_FASTER_THAN_RTT"


def test_missing_binary_is_io_failure_not_exception(tmp_path: Path) -> None:
    runner = TrialRunner(SubprocessRunner(), LoopbackEnvironment(), tmp_path / "does-not-exist", tmp_path / "certs",
                         tmp_path / "pcaps", timeout_s=2.0)
    outcome = runner.run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "io"
    assert outcome.error_message is not None and "does-not-exist" in outcome.error_message


# -------------------------------------------------------------------- capture paths


class _TcpdumpRefusingRunner:
    """Delegates to SubprocessRunner but refuses to spawn tcpdump (simulates a non-root capture failure)."""

    def __init__(self) -> None:
        self._inner = SubprocessRunner()
        self.tcpdump_attempts = 0

    def run(self, argv: Any, **kwargs: Any) -> Any:
        return self._inner.run(argv, **kwargs)

    def popen(self, argv: Any, **kwargs: Any) -> Any:
        if "tcpdump" in argv:
            self.tcpdump_attempts += 1
            raise CommandError(tuple(argv), 126, "", "tcpdump: permission denied (simulated)")
        return self._inner.popen(argv, **kwargs)


def test_capture_start_failure_continues_without_capture(tmp_path: Path, fake_core_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    refusing = _TcpdumpRefusingRunner()
    outcome = _runner(tmp_path, fake_core_path, runner=refusing).run(_config(capture=True), capture_packets=True)
    assert refusing.tcpdump_attempts == 1
    assert outcome.success is True
    assert outcome.capture is None and outcome.capture_stats is None and outcome.pcap_path is None
    assert outcome.capture_anomalies == ("CAP_START_FAILED",)


class _StubCapture:
    """Stands in for PacketCapture: records its arguments, never spawns anything."""

    instances: list[_StubCapture] = []
    dropped_by_kernel = 0

    def __init__(self, runner: Any, namespace: str, interface: str, pcap_path: Path, bpf_filter: str,
                 snaplen: int = 0, **kwargs: Any) -> None:
        self.namespace, self.interface, self.pcap_path, self.bpf_filter = namespace, interface, pcap_path, bpf_filter
        self.started = False
        self.stop_calls: list[float | None] = []
        self._stats: CaptureProcessStats | None = None
        _StubCapture.instances.append(self)

    def start(self) -> None:
        self.started = True

    def stop(self, *, grace_s: float | None = None) -> CaptureProcessStats:
        self.stop_calls.append(grace_s)
        if self._stats is None:
            self._stats = CaptureProcessStats(20, 20, type(self).dropped_by_kernel, "tcpdump: 20 packets captured", 0)
        return self._stats


class _StubAnalyzer:
    def __init__(self, summary: CaptureSummary) -> None:
        self.summary = summary
        self.calls: list[tuple[Path, int, int | None]] = []
        self.rtt_hints: list[int | None] = []
        self.guard_bytes: list[int | None] = []

    def analyze(self, pcap_path: Path, server_port: int, *, client_port: int | None = None,
                rtt_hint_ns: int | None = None, guard_bytes: int | None = None) -> CaptureSummary:
        self.calls.append((pcap_path, server_port, client_port))
        self.rtt_hints.append(rtt_hint_ns)  # the first-flight attribution's RTT fallback (DESIGN §13.38)
        self.guard_bytes.append(guard_bytes)  # the tail guard's span, as the client reported it (§13.42)
        return self.summary


def test_capture_path_merges_pcap_and_runner_anomalies(tmp_path: Path, fake_core_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    monkeypatch.setattr("pqbench.runner.PacketCapture", _StubCapture)
    _StubCapture.instances.clear()
    _StubCapture.dropped_by_kernel = 2
    analyzer = _StubAnalyzer(_summary(client_hello_record_bytes=999, anomalies=("NO_CLOSE",)))
    runner = _runner(tmp_path, fake_core_path, analyzer=analyzer)
    outcome = runner.run(_config(capture=True), capture_packets=True, trial_index=7, configured_rtt_ms=50.0)

    # Both processes succeeded, but a loopback handshake is far faster than the 50 ms RTT we
    # claimed to have configured: the runner must veto the trial (emulation anomaly), while still
    # merging the pcap anomalies and the tcpdump kernel-drop count into the same list.
    assert outcome.client_exit_code == 0 and outcome.server_exit_code == 0
    assert outcome.client is not None and outcome.client.success and outcome.server is not None
    assert outcome.success is False
    assert outcome.error_kind == "emulation:HANDSHAKE_FASTER_THAN_RTT"
    assert outcome.pcap_path == tmp_path / "pcaps" / "trial-000007.pcap"
    assert (tmp_path / "pcaps").is_dir()
    assert outcome.capture is analyzer.summary
    assert outcome.capture_stats is not None and outcome.capture_stats.dropped_by_kernel == 2
    assert outcome.capture_anomalies == ("CAP_KERNEL_DROPS", "FLIGHT_MISMATCH", "HANDSHAKE_FASTER_THAN_RTT", "NO_CLOSE")
    assert outcome.emulation_anomalies == ("HANDSHAKE_FASTER_THAN_RTT",)

    stub = _StubCapture.instances[0]
    assert stub.started and stub.namespace == "" and stub.interface == "lo"
    assert stub.pcap_path == outcome.pcap_path
    assert f"port {outcome.server_port}" in stub.bpf_filter and "host 127.0.0.1" in stub.bpf_filter
    assert stub.stop_calls[0] == pytest.approx(0.05 + 0.2)  # rtt_s + 0.2 grace, then the idempotent cleanup stop
    assert len(stub.stop_calls) == 2 and stub.stop_calls[1] is None
    assert analyzer.calls == [(outcome.pcap_path, outcome.server_port, outcome.client_port)]
    assert analyzer.rtt_hints == [50_000_000]  # the configured RTT, in ns, for the first-flight attribution
    assert analyzer.guard_bytes == [None]  # no tail_guard block on the control arm: the analyzer reads the pcap


def test_capture_path_passes_the_client_reported_guard_size(tmp_path: Path, fake_core_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    """The guard's span reaches the first-flight attribution, so a guard repaired after the server
    replied is not taken as the client's second flight (DESIGN §13.42)."""
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    monkeypatch.setenv("FAKE_CORE_CLIENT_TAIL_GUARD", '{"variant": "guard_ccs_x2", "records_sent": 2, "bytes_sent": 12}')
    monkeypatch.setattr("pqbench.runner.PacketCapture", _StubCapture)
    _StubCapture.instances.clear()
    _StubCapture.dropped_by_kernel = 0
    analyzer = _StubAnalyzer(_summary())
    runner = _runner(tmp_path, fake_core_path, analyzer=analyzer)
    outcome = runner.run(_config(capture=True), capture_packets=True, trial_index=1, configured_rtt_ms=None)
    assert outcome.client is not None and outcome.client.guard_bytes_sent == 12
    assert analyzer.guard_bytes == [12]


def test_hanging_client_with_capture_stops_capture(tmp_path: Path, fake_core_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    """Timeouts kill both processes AND the capture (DESIGN §8.2 finally order client -> tcpdump -> server)."""
    monkeypatch.setenv("FAKE_CORE_CLIENT_MODE", "hang_client")
    monkeypatch.setattr("pqbench.runner.PacketCapture", _StubCapture)
    _StubCapture.instances.clear()
    _StubCapture.dropped_by_kernel = 0
    runner = _runner(tmp_path, fake_core_path, timeout_s=1.5, analyzer=_StubAnalyzer(_summary()))
    outcome = runner.run(_config(capture=True), capture_packets=True)
    assert outcome.success is False and outcome.error_kind == "timeout"
    assert len(_StubCapture.instances) == 1
    stub = _StubCapture.instances[0]
    assert stub.started and stub.stop_calls == [None]  # the finally stop, no drain grace
    assert outcome.capture is None  # analysis step was skipped ...
    assert outcome.capture_stats is not None  # ... but the tcpdump stats of the cleanup stop are kept
    assert outcome.pcap_path == tmp_path / "pcaps" / "trial-000000.pcap"
    assert outcome.server_exit_code is not None


def test_capture_path_matching_counters_has_no_anomalies(tmp_path: Path, fake_core_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    monkeypatch.setattr("pqbench.runner.PacketCapture", _StubCapture)
    _StubCapture.instances.clear()
    _StubCapture.dropped_by_kernel = 0
    # classical fake sizes: ClientHello 230 + 5, flight 1295 + 5
    analyzer = _StubAnalyzer(_summary(client_hello_record_bytes=235, server_flight_payload_bytes=1300))
    outcome = _runner(tmp_path, fake_core_path, analyzer=analyzer).run(_config(capture=True), capture_packets=True)
    assert outcome.success is True
    assert outcome.capture_anomalies == ()


def test_pcap_emulation_anomaly_vetoes_success(tmp_path: Path, fake_core_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    monkeypatch.setattr("pqbench.runner.PacketCapture", _StubCapture)
    _StubCapture.instances.clear()
    _StubCapture.dropped_by_kernel = 0
    analyzer = _StubAnalyzer(_summary(client_hello_record_bytes=235, server_flight_payload_bytes=1300,
                                      max_packet_size=65483, anomalies=("MTU_OVERSIZE",)))
    outcome = _runner(tmp_path, fake_core_path, analyzer=analyzer).run(_config(capture=True), capture_packets=True)
    assert outcome.success is False
    assert outcome.error_kind == "emulation:MTU_OVERSIZE"
    assert outcome.emulation_anomalies == ("MTU_OVERSIZE",)


def test_analyzer_failure_is_capture_anomaly(tmp_path: Path, fake_core_path: Path,
                                             monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_MODE", "ok")
    monkeypatch.setattr("pqbench.runner.PacketCapture", _StubCapture)
    _StubCapture.instances.clear()
    _StubCapture.dropped_by_kernel = 0

    class Boom:
        def analyze(self, *args: Any, **kwargs: Any) -> CaptureSummary:
            raise OSError("pcap unreadable")

    outcome = _runner(tmp_path, fake_core_path, analyzer=Boom()).run(_config(capture=True), capture_packets=True)
    assert outcome.success is True  # capture problems never fail the handshake measurement
    assert outcome.capture is None
    assert outcome.capture_anomalies == ("CAP_ANALYZE_FAILED",)


# ------------------------------------------------------------ broken ProcessHandle


class _BrokenWaitHandle:
    """Wraps a real Popen handle; ``wait()`` raises RuntimeError (a broken ProcessHandle implementation)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.signals: list[int] = []

    def wait(self, timeout: float | None = None) -> int:
        raise RuntimeError("wait() is broken")

    def send_signal(self, sig: int) -> None:
        self.signals.append(int(sig))
        self.inner.send_signal(sig)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


class _BrokenWaitRunner:
    def __init__(self) -> None:
        self._inner = SubprocessRunner()
        self.handles: list[_BrokenWaitHandle] = []

    def run(self, argv: Any, **kwargs: Any) -> Any:
        return self._inner.run(argv, **kwargs)

    def popen(self, argv: Any, **kwargs: Any) -> Any:
        handle = _BrokenWaitHandle(self._inner.popen(argv, **kwargs))
        self.handles.append(handle)
        return handle


def test_non_timeout_wait_failure_is_runner_error_and_server_still_killed(tmp_path: Path, fake_core_path: Path,
                                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """Only subprocess.TimeoutExpired means 'still running'; anything else is not mislabelled server_timeout."""
    monkeypatch.setenv("FAKE_CORE_SERVER_MODE", "slow_server")  # server stays alive after the handshake
    broken = _BrokenWaitRunner()
    outcome = _runner(tmp_path, fake_core_path, timeout_s=2.0, runner=broken).run(_config(), capture_packets=False)
    assert outcome.success is False
    assert outcome.error_kind == "runner_error"
    assert outcome.error_message is not None and "RuntimeError" in outcome.error_message and "wait() is broken" in outcome.error_message
    assert outcome.client is not None and outcome.client.success and outcome.client_exit_code == 0
    assert len(broken.handles) == 1
    handle = broken.handles[0]
    # cleanup escalated to SIGKILL although wait() kept failing, and run() did not raise
    assert handle.signals[0] == signal.SIGTERM and signal.SIGKILL in handle.signals
    assert handle.inner.wait(timeout=5.0) < 0  # the real process is dead (killed by signal)


# ------------------------------------------------------------------- real binary


def test_real_binary_loopback_trial(tmp_path: Path, core_binary_or_skip: Path, certs_or_skip: Path) -> None:
    runner = TrialRunner(SubprocessRunner(), LoopbackEnvironment(), core_binary_or_skip, certs_or_skip,
                         tmp_path / "pcaps", timeout_s=15.0)
    outcome = runner.run(_config("classical"), capture_packets=False)
    assert outcome.success is True, (outcome.error_kind, outcome.error_message, outcome.server_stderr)
    assert outcome.client is not None and outcome.server is not None
    assert outcome.client.kex_codepoint == 0x001D and outcome.client.handshake_kind == "Full"
    assert outcome.client.client_hello_bytes == outcome.server.client_hello_bytes
    assert outcome.client.client_hello_bytes is not None and 150 <= outcome.client.client_hello_bytes <= 300
    assert outcome.client.server_flight_bytes == outcome.server.server_flight_bytes
    assert os.path.isabs(str(core_binary_or_skip))


# ------------------------------------------------------------------- the pcap analyzer's MTU


def test_analyzer_is_built_for_the_link_mtu_not_a_hard_coded_1500(tmp_path: Path) -> None:
    """MTU_OVERSIZE (frame > mtu + 14) and MSS_MISMATCH (SYN MSS != mtu - 40) are only correct for
    the MTU the veths actually carry, and the MTU is a sweep axis."""

    @dataclass(frozen=True)
    class _EnvWithMtu(_NamespacedEnv):
        mtu: int = 1400

    # explicit argument wins
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/core"), tmp_path / "c",
                         tmp_path / "p", mtu=1280)
    assert runner._analyzer.mtu == 1280 and runner._mtu == 1280
    # otherwise the namespace's CURRENT MTU (set_mtu ran before the runner factory)
    runner = TrialRunner(SubprocessRunner(), _EnvWithMtu(), Path("/abs/core"), tmp_path / "c", tmp_path / "p")
    assert runner._analyzer.mtu == 1400
    # a stand-in without an MTU falls back to the default rather than crashing
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/core"), tmp_path / "c", tmp_path / "p")
    assert runner._analyzer.mtu == SUPPORTED_MTU == 1500


def test_client_hello_extra_reaches_only_the_client_and_only_when_set(tmp_path: Path) -> None:
    """DESIGN.md §13.33: the padding flag is a client option; 0 leaves the argv exactly as before."""
    cfg = TrialConfig(NetworkProfile(50.0), KexConfig.HYBRID, CertProfile.ECDSA_P256, 1, 0, False, False)
    plain = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/core"), tmp_path / "c", tmp_path / "p")
    padded = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/core"), tmp_path / "c", tmp_path / "p",
                         client_hello_extra=330)
    assert "--client-hello-extra" not in plain.client_argv(cfg, 1)
    assert padded.client_argv(cfg, 1) == [*plain.client_argv(cfg, 1), "--client-hello-extra", "330"]
    assert "--client-hello-extra" not in padded.server_argv(cfg, 0)


def test_fallback_x25519_reaches_only_the_client_and_only_when_set(tmp_path: Path) -> None:
    """DESIGN §13.37: Chrome's key-share layout is a client option; off leaves the argv as before."""
    cfg = TrialConfig(NetworkProfile(50.0), KexConfig.HYBRID, CertProfile.RSA2048, 2, 0, False, False)
    plain = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/core"), tmp_path / "c", tmp_path / "p")
    chrome = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/core"), tmp_path / "c", tmp_path / "p",
                         client_fallback_x25519=True)
    assert chrome.client_argv(cfg, 1) == [*plain.client_argv(cfg, 1), "--fallback-x25519"]
    assert "--fallback-x25519" not in chrome.server_argv(cfg, 0)


def test_srv_trailer_block_is_read_from_the_recovery_block() -> None:
    """DESIGN.md §13.47: the server reports its trailer under ``recovery.srv_trailer``; absent = NULL."""
    import json as _json

    from pqbench.runner import CoreResult

    base = {"role": "server", "success": True, "recovery": {"arm": "base"}}
    on = {"role": "server", "success": True,
          "recovery": {"arm": "srv_trailer",
                       "srv_trailer": {"records_sent": 1, "bytes_sent": 23, "eor_requested_writes": 2,
                                       "eor_writes": 2}}}
    off = CoreResult.parse(_json.dumps(base))
    assert (off.srv_trailer_records, off.srv_trailer_bytes, off.srv_trailer_eor_writes) == (None, None, None)
    got = CoreResult.parse(_json.dumps(on))
    assert (got.srv_trailer_records, got.srv_trailer_bytes, got.srv_trailer_eor_writes) == (1, 23, 2)
