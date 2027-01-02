"""The ``tlp_floor_c`` / ``tlp_floor_cs`` arms and the namespace sysctl overrides through the Python
layer (DESIGN.md §13.39; Spec 2 of docs/swarm/WAVE1-IDEATION.md).

Config load and validation, the argv handed to ``pqbench-core``, the parse of the ``tlp_floor``
block, the ``Trial`` row ``build_trial`` makes of it, the per-block sysctl overrides (applied, read
back, stored on every trial, a mismatch aborts) and the pre-registered sweep files.  The Rust side
(``pqbench-core/src/tlp_floor.rs``, ``tests/loopback.rs``) proves the floor itself.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqbench.cli import CliError, check_rto_min_us_kernel
from pqbench.commands import FakeResponse, FakeRunner, SubprocessRunner
from pqbench.netns import NetnsCommands, NetnsError, SYSCTL_OVERRIDE_KEYS
from pqbench.profiles import (
    RECOVERY_ARM_DESCRIPTIONS,
    CertProfile,
    KexConfig,
    NetworkProfile,
    RecoveryArm,
    TrialConfig,
    kernel_supports_rto_min_us,
)
from pqbench.runner import CoreResult, TrialRunner
from pqbench.storage import ResultRepository
from pqbench.sweep import SweepAborted, SweepConfig, SweepPlanner, build_trial
from tests.test_netns import make_manager
from tests.test_runner import _NamespacedEnv
from tests.test_sweep import Harness, _config, _core_json, _outcome, _small_config

ROOT = Path(__file__).resolve().parent.parent

CLIENT_FLOOR = {
    "at_set": {"rto_us": 220_000, "rttvar_us": 200_000, "srtt_us": 20_100, "backoff": 0, "unacked": 0},
    "floor_before_restore_us": 8_000,
    "at_restore": {"rto_us": 224_000, "rttvar_us": 200_000, "srtt_us": 20_400, "backoff": 0, "unacked": 0},
    "restore_ns": 75_000_000,
    "restore_trigger": "first_server_bytes",
}
SERVER_FLOOR = {
    "at_set": {"rto_us": 220_000, "rttvar_us": 200_000, "srtt_us": 20_000, "backoff": 0, "unacked": 0},
    "floor_before_restore_us": 8_000,
    "at_restore": {"rto_us": 216_000, "rttvar_us": 196_000, "srtt_us": 20_200, "backoff": 0, "unacked": 0},
    "restore_ns": 99_000_000,
    "restore_trigger": "client_flight",
}


def _recovery(arm: str, *, floor: bool) -> dict[str, object]:
    return {
        "arm": arm, "requested_us": 8_000 if floor else None, "default_us": 200_000,
        "applied_us": 8_000 if floor else 200_000, "restored_us": 200_000 if floor else None,
        "late_set": False, "error": None,
    }


def test_the_arm_predicates_mirror_the_rust_enum() -> None:
    late = {a: (a.late_floor_client, a.late_floor_server, a.needs_rto_min_us)
            for a in RecoveryArm if not a.sends_tail_guard and not a.fits_server_iw}
    assert late == {
        RecoveryArm.BASE: (False, False, False),
        RecoveryArm.RTO_LOW: (False, False, True),
        RecoveryArm.TLP_FLOOR_C: (True, False, True),
        RecoveryArm.TLP_FLOOR_CS: (True, True, True),
        RecoveryArm.ACK_HOLD: (False, False, False),
        RecoveryArm.DELACK_SRV: (False, False, False),
        RecoveryArm.ACK_HOLD_TLP_FLOOR_CS: (True, True, True),
        RecoveryArm.ACK_HOLD2: (False, False, False),
        RecoveryArm.SRV_TRAILER: (False, False, False),
    }
    # the late floor is NOT the pre-SYN floor: those arms connect like base
    assert not RecoveryArm.TLP_FLOOR_C.lowers_rto_floor and not RecoveryArm.TLP_FLOOR_CS.lowers_rto_floor
    assert set(RECOVERY_ARM_DESCRIPTIONS) == set(RecoveryArm)


def test_both_peers_get_the_arm_and_the_floor(tmp_path: Path) -> None:
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/pqbench-core"), tmp_path / "certs",
                         tmp_path / "pcaps")
    for arm in (RecoveryArm.TLP_FLOOR_C, RecoveryArm.TLP_FLOOR_CS):
        cfg = TrialConfig(NetworkProfile(20.0), KexConfig.HYBRID, CertProfile.ECDSA_P256, 1, 0, False, False,
                          recovery_arm=arm)
        for argv in (runner.client_argv(cfg, 4433), runner.server_argv(cfg, 0)):
            assert argv[argv.index("--recovery-arm") + 1] == arm.value
            assert argv[argv.index("--rto-min-us") + 1] == "8000"


def test_config_sysctl_overrides_validate_and_keep_old_configs_byte_identical(tmp_path: Path) -> None:
    plain = SweepConfig(latencies_ms=(20,))
    assert plain.client_sysctls == () and plain.server_sysctls == ()
    assert "client_sysctls" not in plain.to_dict() and "server_sysctls" not in plain.to_dict()
    cfg = SweepConfig(latencies_ms=(20,), recovery_arms=("base", "tlp_floor_c"),
                      client_sysctls={"net.ipv4.tcp_early_retrans": 0}, server_sysctls={"net.ipv4.tcp_dsack": "0"})
    assert cfg.client_sysctls == (("net.ipv4.tcp_early_retrans", "0"),)
    assert cfg.to_dict()["client_sysctls"] == {"net.ipv4.tcp_early_retrans": "0"}
    assert cfg.to_dict()["server_sysctls"] == {"net.ipv4.tcp_dsack": "0"}
    assert SweepConfig.from_json(cfg.to_json()) == cfg
    with pytest.raises(ValueError, match="not an allowed override"):
        SweepConfig(latencies_ms=(20,), client_sysctls={"net.ipv4.tcp_min_tso_segs": 2})
    with pytest.raises(ValueError, match="must be an integer"):
        SweepConfig(latencies_ms=(20,), client_sysctls={"net.ipv4.tcp_early_retrans": True})
    with pytest.raises(ValueError, match="mapping"):
        SweepConfig(latencies_ms=(20,), client_sysctls="net.ipv4.tcp_early_retrans=0")
    path = tmp_path / "a.yaml"
    path.write_text(
        "latencies_ms: [20]\nkex_configs: [hybrid]\nrecovery_arms: [base, tlp_floor_c]\n"
        "client_sysctls:\n  net.ipv4.tcp_early_retrans: 0\nrepetitions: 4\nwarmup: 1\n",
        encoding="utf-8",
    )
    assert SweepConfig.load(path).client_sysctls == (("net.ipv4.tcp_early_retrans", "0"),)
    # the guard rail cannot be overridden from a sweep file
    assert "net.ipv4.tcp_min_tso_segs" not in SYSCTL_OVERRIDE_KEYS


def test_core_result_parses_the_floor_block() -> None:
    client = CoreResult.parse(_core_json("client", "hybrid", recovery=_recovery("tlp_floor_c", floor=True),
                                         tlp_floor=CLIENT_FLOOR))
    assert client.rto_min_us == 8_000 and client.rto_min_restored_us == 200_000
    assert client.floor_restore_trigger == "first_server_bytes"
    assert client.tcpi_rto_at_set_us == 220_000 and client.tcpi_rto_at_restore_us == 224_000
    assert client.tcpi_rttvar_at_restore_us == 200_000 and client.tcpi_unacked_at_restore == 0
    first_write = client.timestamps["first_write_ns"]
    assert first_write is not None and client.floor_window_ns == 75_000_000 - first_write
    # an older core (no key) and a process without a late floor (null) parse to an empty block
    for result in (CoreResult.parse(_core_json("client", "hybrid")),
                   CoreResult.parse(_core_json("server", "hybrid", tlp_floor=None))):
        assert result.tlp_floor == {}
        assert result.floor_restore_trigger is None and result.tcpi_rto_at_restore_us is None
        assert result.floor_window_ns is None


def test_build_trial_records_the_floor_evidence_on_both_peers() -> None:
    config = _config(arm="tlp_floor_cs", capture=False)
    client = CoreResult.parse(_core_json("client", "hybrid", recovery=_recovery("tlp_floor_cs", floor=True),
                                         tlp_floor=CLIENT_FLOOR))
    server = CoreResult.parse(_core_json("server", "hybrid", recovery=_recovery("tlp_floor_cs", floor=True),
                                         tlp_floor=SERVER_FLOOR))
    trial = build_trial(1, config, _outcome(config, client=client, server=server), None, None, None,
                        sysctls=('{"net.ipv4.tcp_early_retrans":"0"}', None))
    assert trial.recovery_arm == "tlp_floor_cs"
    assert (trial.client_rto_min_us, trial.client_rto_min_restored_us) == (8_000, 200_000)
    assert (trial.server_rto_min_us, trial.server_rto_min_restored_us) == (8_000, 200_000)
    assert trial.client_floor_restore_trigger == "first_server_bytes"
    assert trial.server_floor_restore_trigger == "client_flight"
    assert trial.client_tcpi_rto_at_set_us == 220_000 and trial.client_tcpi_rto_at_restore_us == 224_000
    assert trial.client_tcpi_rttvar_at_restore_us == 200_000
    assert trial.server_tcpi_rto_at_restore_us == 216_000 and trial.server_tcpi_unacked_at_restore == 0
    assert trial.client_floor_before_restore_us == 8_000 and trial.server_floor_before_restore_us == 8_000
    assert trial.client_tcpi_backoff_at_restore == 0 and trial.server_tcpi_backoff_at_restore == 0
    assert trial.server_tcpi_rto_at_set_us == 220_000
    assert trial.client_floor_window_ns is not None and trial.client_floor_window_ns > 0
    assert trial.recovery_late_set is False, "late by design is not the rto_low fallback flag"
    assert json.loads(trial.client_sysctls or "") == {"net.ipv4.tcp_early_retrans": "0"}
    assert trial.server_sysctls is None


def test_build_trial_leaves_floor_columns_null_off_the_floor_arms() -> None:
    cfg = _config(capture=False)
    trial = build_trial(1, cfg, _outcome(cfg), None, None, None)
    for column in ("client_rto_min_restored_us", "server_rto_min_restored_us", "client_floor_restore_trigger",
                   "server_floor_restore_trigger", "client_floor_window_ns", "client_tcpi_rto_at_set_us",
                   "client_tcpi_rto_at_restore_us", "client_tcpi_rttvar_at_restore_us",
                   "server_tcpi_rto_at_restore_us", "server_tcpi_unacked_at_restore", "client_sysctls",
                   "server_sysctls", "client_floor_before_restore_us", "server_floor_before_restore_us",
                   "client_tcpi_backoff_at_restore", "server_tcpi_rto_at_set_us",
                   "server_tcpi_backoff_at_restore"):
        assert getattr(trial, column) is None, column


def test_namespace_manager_writes_and_reads_back_overrides() -> None:
    runner = FakeRunner(default=None)
    settings = (("net.ipv4.tcp_early_retrans", "0"),)
    runner.expect(NetnsCommands.sysctl_write("ns_client", settings), FakeResponse())
    runner.expect(NetnsCommands.sysctl_read("ns_client", ["net.ipv4.tcp_early_retrans"]), FakeResponse(stdout="0\n"))
    manager = make_manager(runner)
    assert manager.apply_sysctl_overrides("ns_client", settings) == {"net.ipv4.tcp_early_retrans": "0"}
    assert manager.apply_sysctl_overrides("ns_client", ()) == {}, "no override, no command"
    # a value that does not read back as written is an error, never a silently default cell
    bad = FakeRunner(default=None)
    bad.expect(NetnsCommands.sysctl_write("ns_client", settings), FakeResponse())
    bad.expect(NetnsCommands.sysctl_read("ns_client", ["net.ipv4.tcp_early_retrans"]), FakeResponse(stdout="3\n"))
    with pytest.raises(NetnsError, match="did not take"):
        make_manager(bad).apply_sysctl_overrides("ns_client", settings)
    with pytest.raises(NetnsError, match="not allowed"):
        make_manager(FakeRunner(default=None)).apply_sysctl_overrides("ns_client", (("net.ipv4.tcp_ecn", "1"),))


def test_executor_applies_overrides_per_block_and_stores_the_readback(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(client_sysctls={"net.ipv4.tcp_early_retrans": 0})
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")
    run_id = harness.create_run()
    harness.executor.execute(harness.plan(), run_id)
    ns = harness.namespaces[0]
    # once per profile block, client namespace only (the server has no overrides configured)
    assert ns.sysctl_calls == [("ns_client", (("net.ipv4.tcp_early_retrans", "0"),))] * len(config.profiles())
    with ResultRepository(tmp_db) as repo:
        trials = repo.fetch_trials(run_id, include_warmup=True)
    assert trials and all(json.loads(t.client_sysctls or "") == {"net.ipv4.tcp_early_retrans": "0"} for t in trials)
    assert all(t.server_sysctls is None for t in trials)


def test_executor_without_overrides_issues_no_sysctl_command(tmp_db: Path, tmp_path: Path) -> None:
    harness = Harness(tmp_db, _small_config(), pcap_dir=tmp_path / "pcaps")
    harness.executor.execute(harness.plan(), harness.create_run())
    assert harness.namespaces[0].sysctl_calls == []


def test_executor_aborts_when_an_override_does_not_take(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(client_sysctls={"net.ipv4.tcp_early_retrans": 0})
    harness = Harness(tmp_db, config, pcap_dir=tmp_path / "pcaps")
    original = harness.executor._namespace_factory  # noqa: SLF001 - test seam

    def factory():  # type: ignore[no-untyped-def]
        ns = original()
        ns.sysctl_readback = {"net.ipv4.tcp_early_retrans": "3"}
        return ns

    harness.executor._namespace_factory = factory  # noqa: SLF001
    with pytest.raises(SweepAborted, match="SYSCTL_OVERRIDE_FAILED"):
        harness.executor.execute(harness.plan(), harness.create_run())


def test_planner_interleaves_the_floor_arms() -> None:
    cfg = SweepConfig(
        latencies_ms=(20.0,), losses_pct=(0.0, 2.0), kex_configs=("hybrid",), cert_profiles=("ecdsa_p256",),
        recovery_arms=("base", "rto_low", "tlp_floor_c", "tlp_floor_cs"), repetitions=8, warmup=2,
    )
    plan = SweepPlanner(cfg, ["hybrid"], ["ecdsa_p256"]).plan(seed=5)
    assert len(plan) == 2 * 4 * 8 and len({t.trial_key for t in plan}) == len(plan)
    for arm in cfg.recovery_arms:
        mine = [t for t in plan if t.recovery_arm is arm]
        assert len(mine) == 16 and sum(t.is_warmup for t in mine) == 4


PREREG_FILES = (
    "configs/sweeps/sweep-tlpfloor.yaml",
    "configs/sweeps/sweep-tlpfloor-ablation.yaml",
    "configs/sweeps/sweep-tlpfloor-safety-jitter.yaml",
    "configs/sweeps/sweep-tlpfloor-safety-nodsack.yaml",
)


@pytest.mark.parametrize("name", PREREG_FILES)
def test_preregistered_tlpfloor_files_load(name: str) -> None:
    path = ROOT / name
    cfg = SweepConfig.load(path)
    assert cfg.recovery_arms[0] is RecoveryArm.BASE, "the control comes first"
    assert RecoveryArm.TLP_FLOOR_C in cfg.recovery_arms
    assert cfg.rto_min_us == 8_000
    assert cfg.cert_profiles == (CertProfile.RSA2048,) and cfg.chain_depths == (2,)
    assert cfg.client_fallback_x25519 and cfg.client_hello_extra_bytes == 307
    text = path.read_text(encoding="utf-8")
    assert "DO NOT RUN" in text and "PRE-REGISTERED" in text


def test_main_tlpfloor_file_is_the_spec_grid() -> None:
    cfg = SweepConfig.load(ROOT / "configs/sweeps/sweep-tlpfloor.yaml")
    assert cfg.recovery_arms == (
        RecoveryArm.BASE, RecoveryArm.RTO_LOW, RecoveryArm.TLP_FLOOR_C, RecoveryArm.TLP_FLOOR_CS,
    )
    assert cfg.latencies_ms == (20.0, 50.0, 100.0, 200.0)
    assert cfg.losses_pct == (0.0, 2.0, 5.0), "the 0 % cells are the safety cells"
    assert cfg.loss_burst_packets == 2.0
    assert set(cfg.kex_configs) == {KexConfig.CLASSICAL, KexConfig.HYBRID}
    assert cfg.repetitions == 160 and cfg.warmup == 10
    assert cfg.client_sysctls == () and cfg.server_sysctls == ()
    plan = SweepPlanner(cfg, ["classical", "hybrid"], ["rsa2048"]).plan(seed=1)
    assert len(plan) == 12 * 2 * 4 * 160
    text = (ROOT / "configs/sweeps/sweep-tlpfloor.yaml").read_text(encoding="utf-8")
    for needle in ("H1", "H2", "H3", "H4", "FAILURE CRITERIA", "SAFETY", "DURATION"):
        assert needle in text, needle


def test_ablation_file_disables_tlp_in_the_client_namespace() -> None:
    cfg = SweepConfig.load(ROOT / "configs/sweeps/sweep-tlpfloor-ablation.yaml")
    assert cfg.recovery_arms == (RecoveryArm.BASE, RecoveryArm.TLP_FLOOR_C)
    assert cfg.client_sysctls == (("net.ipv4.tcp_early_retrans", "0"),)
    assert cfg.server_sysctls == ()


def test_nodsack_file_disables_dsack_on_the_server() -> None:
    cfg = SweepConfig.load(ROOT / "configs/sweeps/sweep-tlpfloor-safety-nodsack.yaml")
    assert cfg.server_sysctls == (("net.ipv4.tcp_dsack", "0"),)
    assert len(cfg.recovery_arms) == 4


@pytest.mark.parametrize(
    ("release", "expected"),
    [("7.0.0-38-generic", True), ("6.15.0", True), ("6.14.11-300.fc42.aarch64", False),
     ("5.15.167.4-microsoft-standard-WSL2", False), ("6.6", False), ("weird", None), ("", None)],
)
def test_kernel_supports_rto_min_us(release: str, expected: bool | None) -> None:
    assert kernel_supports_rto_min_us(release) is expected


def test_sweep_refuses_tcp_rto_min_us_arms_on_an_old_kernel() -> None:
    old = "6.14.0-generic"
    with pytest.raises(CliError, match="TCP_RTO_MIN_US"):
        check_rto_min_us_kernel(SweepConfig(latencies_ms=(20,), recovery_arms=("base", "tlp_floor_c")), old)
    with pytest.raises(CliError, match="rto_low"):
        check_rto_min_us_kernel(SweepConfig(latencies_ms=(20,), recovery_arms=("rto_low",)), old)
    check_rto_min_us_kernel(SweepConfig(latencies_ms=(20,), recovery_arms=("base",)), old)  # base needs nothing
    check_rto_min_us_kernel(SweepConfig(latencies_ms=(20,), recovery_arms=("base", "tlp_floor_cs")), "7.0.0-38-generic")
    check_rto_min_us_kernel(SweepConfig(latencies_ms=(20,), recovery_arms=("tlp_floor_cs",)), "unparseable")


def test_every_recovery_arm_has_its_own_plot_style() -> None:
    from pqbench.analysis.plots import ARM_STYLE

    assert set(ARM_STYLE) == {arm.value for arm in RecoveryArm}
    assert len(set(ARM_STYLE.values())) == len(ARM_STYLE), "two arms share a style"
