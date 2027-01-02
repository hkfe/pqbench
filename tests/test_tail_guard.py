"""The ``tail_guard`` / ``tail_guard_rto_low`` arms through the Python layer (DESIGN.md §13.42).

Config load and validation, the planner, the argv handed to ``pqbench-core``, the parse of the
``tail_guard`` block, and the ``Trial`` row ``build_trial`` makes of it.  The Rust side
(``pqbench-core/src/tail_guard.rs``, ``tests/loopback.rs``) proves the guard itself.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from pqbench.profiles import (
    RECOVERY_ARM_DESCRIPTIONS,
    TAIL_GUARD_CCS_RECORD_BYTES,
    TC_RECOVERY_ARMS,
    TAIL_GUARD_VARIANT_DESCRIPTIONS,
    CertProfile,
    KexConfig,
    NetworkProfile,
    RecoveryArm,
    TailGuardVariant,
    TrialConfig,
)
from pqbench.runner import CoreResult, TrialRunner
from pqbench.commands import SubprocessRunner
from pqbench.sweep import SweepConfig, SweepPlanner, build_trial
from tests.test_runner import _NamespacedEnv
from tests.test_sweep import _config, _core_json, _outcome, _summary

GUARD_BLOCK = {
    "variant": "guard_ccs_x2", "records_sent": 2, "bytes_sent": 12, "client_hello_bytes": 1749,
    "eor_requested_writes": 3, "eor_writes": 3, "eor": True, "compat_ccs_suppressed": 1, "error": None,
}


def test_the_arms_mirror_the_rust_enum() -> None:
    assert [a.value for a in RecoveryArm if not a.fits_server_iw] == [
        "base", "rto_low", "tlp_floor_c", "tlp_floor_cs", "ack_hold", "delack_srv", "ack_hold_tlp_floor_cs",
        "tail_guard", "tail_guard_rto_low", "tail_guard_tlp_floor_c", "tail_guard_tlp_floor_cs",
        "tail_guard_ack_hold", "tail_guard_delack_srv", "tail_guard_ack_hold_tlp_floor_cs", "ack_hold2",
        "tail_guard_ack_hold2", "srv_trailer",
    ]
    # the iw_fit arms are a Python-side modifier (DESIGN §13.48): not in the Rust enum, the cores run core_arm
    assert [a.value for a in RecoveryArm if a.fits_server_iw] == ["iw_fit", "iw_fit_ack_hold2", "iw_fit_srv_trailer", "profile"]

    def parts(a: RecoveryArm) -> tuple[bool, ...]:
        return (a.lowers_rto_floor, a.late_floor_client, a.late_floor_server, a.delays_server_acks,
                a.holds_server_acks, a.needs_rto_min_us)

    # each combined arm is exactly its component plus the guard (DESIGN §13.42), and only those send one
    for arm in (a for a in RecoveryArm if not a.fits_server_iw):
        inner = arm.without_tail_guard
        assert not inner.sends_tail_guard
        assert parts(arm) == parts(inner), arm
        assert arm.sends_tail_guard == (arm is not inner)
        assert RecoveryArm.combine(inner, tail_guard=arm.sends_tail_guard) is arm
        assert RecoveryArm.combine(arm, tail_guard=False) is inner
    assert RecoveryArm.TAIL_GUARD.without_tail_guard is RecoveryArm.BASE
    assert RecoveryArm.combine("ack_hold", tail_guard=True) is RecoveryArm.TAIL_GUARD_ACK_HOLD
    assert RecoveryArm.combine("tlp_floor_c", tail_guard=True) is RecoveryArm.TAIL_GUARD_TLP_FLOOR_C
    # the tc program is switched on for the ack_hold arms (alone, guarded, with the late floor) and nothing else
    assert TC_RECOVERY_ARMS == {RecoveryArm.ACK_HOLD, RecoveryArm.TAIL_GUARD_ACK_HOLD, RecoveryArm.ACK_HOLD_TLP_FLOOR_CS,
                                RecoveryArm.TAIL_GUARD_ACK_HOLD_TLP_FLOOR_CS, RecoveryArm.ACK_HOLD2,
                                RecoveryArm.TAIL_GUARD_ACK_HOLD2, RecoveryArm.IW_FIT_ACK_HOLD2, RecoveryArm.PROFILE}
    # ack_hold_tlp_floor_cs (DESIGN §13.44) is exactly ack_hold + tlp_floor_cs
    both = RecoveryArm.ACK_HOLD_TLP_FLOOR_CS
    assert parts(both) == tuple(x or y for x, y in zip(parts(RecoveryArm.ACK_HOLD), parts(RecoveryArm.TLP_FLOOR_CS),
                                                       strict=True))
    assert RecoveryArm.combine(both, tail_guard=True) is RecoveryArm.TAIL_GUARD_ACK_HOLD_TLP_FLOOR_CS
    assert set(RECOVERY_ARM_DESCRIPTIONS) == set(RecoveryArm)
    assert [v.value for v in TailGuardVariant] == ["guard_ccs", "guard_ccs_x2"]
    assert [v.records for v in TailGuardVariant] == [1, 2]
    assert set(TAIL_GUARD_VARIANT_DESCRIPTIONS) == set(TailGuardVariant)
    assert TAIL_GUARD_CCS_RECORD_BYTES == len(bytes.fromhex("140303000101"))


def test_config_variant_defaults_and_validation() -> None:
    cfg = SweepConfig(latencies_ms=(20,))
    assert cfg.tail_guard_variant is TailGuardVariant.GUARD_CCS
    # no guard arm -> the canonical JSON does not mention the guard (older configs stay byte-identical)
    assert "tail_guard_variant" not in cfg.to_dict()
    guard = SweepConfig(latencies_ms=(20,), recovery_arms=("base", "tail_guard"), tail_guard_variant="guard_ccs_x2")
    assert guard.recovery_arms == (RecoveryArm.BASE, RecoveryArm.TAIL_GUARD)
    assert guard.to_dict()["tail_guard_variant"] == "guard_ccs_x2"
    assert SweepConfig.from_json(guard.to_json()) == guard
    with pytest.raises(ValueError, match="tail_guard_variant must be one of"):
        SweepConfig(latencies_ms=(20,), tail_guard_variant="guard-ccs")
    with pytest.raises(ValueError, match="not a valid RecoveryArm"):
        SweepConfig(latencies_ms=(20,), recovery_arms=("tail_guard+rto_low",))


def test_yaml_accepts_the_guard_arms(tmp_path: Path) -> None:
    path = tmp_path / "g.yaml"
    path.write_text(
        "latencies_ms: [20]\nlosses_pct: [0, 2]\nkex_configs: [hybrid]\n"
        "recovery_arms: [base, tail_guard, rto_low, tail_guard_rto_low]\n"
        "tail_guard_variant: guard_ccs\nrepetitions: 4\nwarmup: 1\n",
        encoding="utf-8",
    )
    cfg = SweepConfig.load(path)
    assert len(cfg.recovery_arms) == 4
    assert cfg.tail_guard_variant is TailGuardVariant.GUARD_CCS


def test_planner_interleaves_all_four_arms_with_their_own_warmups() -> None:
    cfg = SweepConfig(
        latencies_ms=(20.0,), losses_pct=(0.0, 2.0), kex_configs=("hybrid",), cert_profiles=("ecdsa_p256",),
        recovery_arms=("base", "tail_guard", "rto_low", "tail_guard_rto_low"), repetitions=8, warmup=2,
    )
    plan = SweepPlanner(cfg, ["hybrid"], ["ecdsa_p256"]).plan(seed=3)
    assert len(plan) == 2 * 4 * 8
    assert len({t.trial_key for t in plan}) == len(plan)
    for arm in cfg.recovery_arms:
        mine = [t for t in plan if t.recovery_arm is arm]
        assert len(mine) == 16 and sum(t.is_warmup for t in mine) == 2 * 2
    arms = [t.recovery_arm for t in plan]
    assert sum(1 for a, b in zip(arms, arms[1:], strict=False) if a != b) > len(plan) // 4


def test_client_argv_carries_the_variant_only_on_guard_arms(tmp_path: Path) -> None:
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/pqbench-core"), tmp_path / "certs",
                         tmp_path / "pcaps", tail_guard_variant="guard_ccs_x2")
    assert runner.tail_guard_variant is TailGuardVariant.GUARD_CCS_X2
    for arm in RecoveryArm:
        cfg = TrialConfig(NetworkProfile(20.0), KexConfig.HYBRID, CertProfile.ECDSA_P256, 1, 0, False, False,
                          recovery_arm=arm)
        client = runner.client_argv(cfg, 4433)
        server = runner.server_argv(cfg, 0)
        # both peers always run the same arm
        assert client[client.index("--recovery-arm") + 1] == arm.core_arm.value
        assert server[server.index("--recovery-arm") + 1] == arm.core_arm.value
        assert "--tail-guard-variant" not in server, "the server needs no variant"
        if arm.sends_tail_guard:
            assert client[client.index("--tail-guard-variant") + 1] == "guard_ccs_x2"
        else:
            assert "--tail-guard-variant" not in client, "non-guard argv must be exactly what it was"
    with pytest.raises(ValueError):
        TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/x"), tmp_path, tmp_path, tail_guard_variant="nope")


def test_core_result_parses_the_guard_block() -> None:
    client = CoreResult.parse(_core_json("client", "hybrid", tail_guard=GUARD_BLOCK))
    assert client.guard_variant == "guard_ccs_x2"
    assert (client.guard_records_sent, client.guard_bytes_sent, client.guard_eor_writes) == (2, 12, 3)
    assert client.guard_compat_ccs_suppressed == 1 and client.guard_error is None
    # an older core (no key) and the server (null) parse to an empty block
    for result in (CoreResult.parse(_core_json("client", "hybrid")),
                   CoreResult.parse(_core_json("server", "hybrid", tail_guard=None))):
        assert result.tail_guard == {} and result.guard_variant is None and result.guard_records_sent is None


def test_build_trial_records_the_guard_evidence() -> None:
    config = _config(arm="tail_guard", capture=True)
    recovery = {"arm": "tail_guard", "requested_us": None, "default_us": 200_000, "applied_us": 200_000,
                "restored_us": None, "error": None}
    client = CoreResult.parse(_core_json("client", "hybrid", recovery=recovery, tail_guard=GUARD_BLOCK))
    server = CoreResult.parse(_core_json("server", "hybrid", recovery=recovery, tail_guard=None))
    outcome = _outcome(config, client=client, server=server, with_capture=True)
    outcome = dataclasses.replace(
        outcome, capture=dataclasses.replace(_summary("hybrid"), pre_reply_ccs_records=2, pre_reply_ccs_frames=2)
    )
    trial = build_trial(1, config, outcome, None, None, None)
    assert trial.recovery_arm == "tail_guard"
    assert trial.tail_guard_variant == "guard_ccs_x2"
    assert (trial.guard_records_sent, trial.guard_bytes_sent, trial.guard_eor_writes) == (2, 12, 3)
    assert trial.guard_compat_ccs_suppressed == 1 and trial.guard_error is None
    assert (trial.pre_reply_ccs_records, trial.pre_reply_ccs_frames) == (2, 2)
    # the RTO floor of tail_guard is the control's
    assert trial.client_rto_min_us == 200_000


def test_build_trial_leaves_guard_columns_null_off_the_guard_arms() -> None:
    base_cfg = _config(capture=False)
    trial = build_trial(1, base_cfg, _outcome(base_cfg), None, None, None)
    for column in ("tail_guard_variant", "guard_records_sent", "guard_bytes_sent", "guard_eor_writes",
                   "guard_compat_ccs_suppressed", "guard_error", "pre_reply_ccs_records", "pre_reply_ccs_frames"):
        assert getattr(trial, column) is None, column
    # a guard arm whose client never reported stores NULL, not the configured variant
    guard_cfg = _config(arm="tail_guard_rto_low", capture=False)
    nothing = build_trial(1, guard_cfg, _outcome(guard_cfg, success=False, error_kind="server_not_ready",
                                                 client=None, server=None), None, None, None)
    assert nothing.recovery_arm == "tail_guard_rto_low" and nothing.tail_guard_variant is None


def test_sweep_guard_yaml_is_valid_and_preregistered() -> None:
    """The pre-registered guard sweep loads, runs the four arms interleaved, and keeps its safety cells."""
    root = Path(__file__).resolve().parent.parent
    path = root / "configs/sweeps/sweep-guard.yaml"
    cfg = SweepConfig.load(path)
    assert cfg.recovery_arms == (
        RecoveryArm.BASE, RecoveryArm.TAIL_GUARD, RecoveryArm.RTO_LOW, RecoveryArm.TAIL_GUARD_RTO_LOW,
    )
    assert cfg.recovery_arms[0] is RecoveryArm.BASE, "the control comes first"
    assert set(cfg.kex_configs) == {KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY}
    assert cfg.latencies_ms == (20.0, 100.0)
    assert 0.0 in cfg.losses_pct, "zero-loss safety cells are load-bearing"
    assert cfg.losses_pct == (0.0, 1.0, 2.0, 5.0)
    assert cfg.mtus == (1500,)
    assert cfg.client_fallback_x25519 and cfg.client_hello_extra_bytes > 0
    assert cfg.loss_burst_packets >= 1.0, "Gilbert-Elliott bursty loss"
    assert cfg.pcap, "the wire proof needs the capture"
    header = path.read_text(encoding="utf-8")
    for needle in ("THE CLAIM UNDER TEST", "SUCCESS", "FAILURE", "KILL SWITCH", "IF NULL", "DO NOT RUN"):
        assert needle in header, needle
    assert json.loads(cfg.to_json())["tail_guard_variant"] == "guard_ccs"


# --- combined arms (DESIGN §13.42): the guard composes with every other arm ----------------------------------

FACTORIAL_ARMS = ("base", "tail_guard", "ack_hold", "tail_guard_ack_hold", "delack_srv", "tail_guard_delack_srv",
                  "tlp_floor_c", "tail_guard_tlp_floor_c", "tlp_floor_cs", "tail_guard_tlp_floor_cs",
                  "rto_low", "tail_guard_rto_low", "ack_hold_tlp_floor_cs", "tail_guard_ack_hold_tlp_floor_cs")


def test_yaml_accepts_the_factorial_and_needs_tc_only_for_ack_hold(tmp_path: Path) -> None:
    path = tmp_path / "f.yaml"
    path.write_text(
        "latencies_ms: [20]\nlosses_pct: [0, 5]\nkex_configs: [hybrid]\n"
        f"recovery_arms: [{', '.join(FACTORIAL_ARMS)}]\n"
        "tail_guard_variant: guard_ccs\nrepetitions: 2\nwarmup: 0\n",
        encoding="utf-8",
    )
    cfg = SweepConfig.load(path)
    assert [a.value for a in cfg.recovery_arms] == list(FACTORIAL_ARMS)
    assert cfg.to_dict()["tail_guard_variant"] == "guard_ccs"
    assert cfg.needs_tc_programs
    no_hold = SweepConfig(latencies_ms=(20,), recovery_arms=("base", "tail_guard", "tlp_floor_c",
                                                             "tail_guard_tlp_floor_c"))
    assert not no_hold.needs_tc_programs
    assert SweepConfig(latencies_ms=(20,), recovery_arms=("tail_guard_ack_hold",)).needs_tc_programs
    plan = SweepPlanner(cfg, ["hybrid"], ["ecdsa_p256"]).plan(seed=1)
    assert {t.recovery_arm.value for t in plan} == set(FACTORIAL_ARMS)


def test_combined_arms_get_both_interventions(tmp_path: Path) -> None:
    from pqbench.tcbpf import TcConfig

    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/pqbench-core"), tmp_path / "certs",
                         tmp_path / "pcaps", tail_guard_variant="guard_ccs")
    for arm in RecoveryArm:
        cfg = TrialConfig(NetworkProfile(20.0), KexConfig.HYBRID, CertProfile.ECDSA_P256, 1, 0, False, False,
                          recovery_arm=arm)
        client = runner.client_argv(cfg, 4433)
        server = runner.server_argv(cfg, 0)
        # the core decomposes the arm itself; the orchestrator hands over the one name and the guard variant
        assert client[client.index("--recovery-arm") + 1] == arm.core_arm.value
        assert server[server.index("--recovery-arm") + 1] == arm.core_arm.value
        assert ("--tail-guard-variant" in client) == arm.sends_tail_guard
        # the tc program withholds on both ack_hold arms only; observe-only everywhere
        tc = TcConfig.for_trial(cfg)
        assert tc.ack_hold == (arm is RecoveryArm.PROFILE or arm.core_arm.without_tail_guard in (
            RecoveryArm.ACK_HOLD, RecoveryArm.ACK_HOLD_TLP_FLOOR_CS, RecoveryArm.ACK_HOLD2))
        assert tc.observe


def test_build_trial_records_guard_and_late_floor_together() -> None:
    config = _config(arm="tail_guard_tlp_floor_c", capture=True)
    recovery = {"arm": "tail_guard_tlp_floor_c", "requested_us": 8_000, "default_us": 200_000,
                "applied_us": 8_000, "restored_us": 200_000, "late_set": False, "error": None}
    floor = {"restore_trigger": "first_server_bytes", "restore_ns": 5_000_000, "floor_before_restore_us": 8_000,
             "at_set": {"rto_us": 224_000}, "at_restore": {"rto_us": 224_000, "unacked": 1}}
    client = CoreResult.parse(_core_json("client", "hybrid", recovery=recovery, tail_guard=GUARD_BLOCK,
                                         tlp_floor=floor))
    server = CoreResult.parse(_core_json("server", "hybrid", recovery={**recovery, "requested_us": None},
                                         tail_guard=None))
    outcome = _outcome(config, client=client, server=server, with_capture=True)
    trial = build_trial(1, config, outcome, None, None, None)
    assert trial.recovery_arm == "tail_guard_tlp_floor_c"
    assert trial.tail_guard_variant == "guard_ccs_x2" and trial.guard_records_sent == 2
    assert trial.client_floor_restore_trigger == "first_server_bytes"
    assert trial.client_floor_before_restore_us == 8_000
