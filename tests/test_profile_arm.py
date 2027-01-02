"""The combined ``profile`` arm (DESIGN.md §13.49): iw_fit + ack_hold2 + srv_trailer in one arm."""
from __future__ import annotations

from pathlib import Path

import pytest

from pqbench.commands import SubprocessRunner
from pqbench.profiles import (
    CertProfile, KexConfig, NetworkProfile, RecoveryArm, TC_RECOVERY_ARMS, TrialConfig,
)
from pqbench.runner import TrialRunner
from pqbench.sweep import SweepConfig, SweepPlanner, build_trial, server_initcwnd_for
from pqbench.tcbpf import ACK_HOLD_FRESH_MS, TcConfig, TcTrialStats
from tests.test_runner import _NamespacedEnv
from tests.test_sweep import _config, _core_json, _outcome, _verdict

P = RecoveryArm.PROFILE
COMPONENTS = (RecoveryArm.IW_FIT, RecoveryArm.ACK_HOLD2, RecoveryArm.SRV_TRAILER)


def _trial(arm: str, cert: str = "mldsa44", depth: int = 3, **kw: object) -> TrialConfig:
    return TrialConfig(NetworkProfile(20.0, **kw), KexConfig.HYBRID, CertProfile(cert), depth, 0, False, False,
                       recovery_arm=RecoveryArm(arm))


def test_profile_is_every_component_and_nothing_else() -> None:
    assert P.value == "profile"
    assert P.fits_server_iw and P.holds_server_acks and P.gates_hold_on_fresh_head and P.sends_srv_trailer
    assert P.core_arm is RecoveryArm.SRV_TRAILER  # the only component with a Rust side
    assert not (P.sends_tail_guard or P.needs_rto_min_us or P.delays_server_acks or P.lowers_rto_floor)
    assert P in TC_RECOVERY_ARMS


def test_the_component_arms_are_exactly_as_they_were() -> None:
    # no component gained a second job by the new arm
    assert not RecoveryArm.SRV_TRAILER.holds_server_acks and not RecoveryArm.SRV_TRAILER.fits_server_iw
    assert not RecoveryArm.ACK_HOLD2.sends_srv_trailer and not RecoveryArm.ACK_HOLD2.fits_server_iw
    assert RecoveryArm.ACK_HOLD2.holds_server_acks and RecoveryArm.ACK_HOLD2.gates_hold_on_fresh_head
    assert RecoveryArm.IW_FIT.fits_server_iw and RecoveryArm.IW_FIT.core_arm is RecoveryArm.BASE
    assert not RecoveryArm.IW_FIT.holds_server_acks and not RecoveryArm.IW_FIT.sends_srv_trailer
    assert RecoveryArm.BASE.core_arm is RecoveryArm.BASE and not RecoveryArm.BASE.fits_server_iw


def test_the_cores_are_told_srv_trailer_never_the_profile_name(tmp_path: Path) -> None:
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/pqbench-core"), tmp_path / "certs",
                         tmp_path / "pcaps")
    cfg = _trial("profile")
    for argv in (runner.client_argv(cfg, 4433), runner.server_argv(cfg, 0)):
        assert argv[argv.index("--recovery-arm") + 1] == "srv_trailer"


def test_the_tc_program_withholds_with_the_fresh_head_gate_on_the_profile() -> None:
    tc = TcConfig.for_trial(_trial("profile"))
    assert tc.ack_hold and tc.fresh_ms == ACK_HOLD_FRESH_MS and tc.observe
    same = TcConfig.for_trial(_trial("ack_hold2"))
    assert (tc.ack_hold, tc.fresh_ms) == (same.ack_hold, same.fresh_ms)
    for arm in ("base", "iw_fit", "srv_trailer"):
        assert not TcConfig.for_trial(_trial(arm)).ack_hold


def test_the_profile_gets_the_same_window_as_iw_fit() -> None:
    cfg = SweepConfig(latencies_ms=(20,), recovery_arms=("base", "iw_fit", "profile"),
                      iw_fit_flight_bytes={"hybrid|mldsa44|3": 15_849, "hybrid|mldsa44|2": 11_819})
    assert server_initcwnd_for(_trial("profile"), cfg) == server_initcwnd_for(_trial("iw_fit"), cfg) == 12
    assert server_initcwnd_for(_trial("profile", depth=2), cfg) == 10  # fits IW10: the control's window
    assert server_initcwnd_for(_trial("base"), cfg) is None


def test_a_sweep_with_the_profile_needs_the_tc_programs_and_interleaves_the_arms() -> None:
    cfg = SweepConfig(latencies_ms=(20,), kex_configs=("hybrid",), cert_profiles=("mldsa44",), chain_depths=(3,),
                      recovery_arms=("base", "iw_fit", "ack_hold2", "srv_trailer", "profile"), repetitions=4, warmup=1)
    assert cfg.needs_tc_programs
    assert SweepConfig.from_json(cfg.to_json()) == cfg
    plan = SweepPlanner(cfg, {"hybrid"}, {"mldsa44"}).plan(seed=3)
    assert len(plan) == 20 and len({t.trial_key for t in plan}) == 20
    assert {t.recovery_arm.value for t in plan} == {"base", "iw_fit", "ack_hold2", "srv_trailer", "profile"}


def test_build_trial_records_every_component_of_the_profile() -> None:
    """The manipulation check reads: server_initcwnd (iw_fit), the tc counters (ack_hold2), the trailer columns."""
    config = _config(arm="profile", capture=True)
    server = _core_json("server", "hybrid", recovery={
        "arm": "srv_trailer", "srv_trailer": {"records_sent": 1, "bytes_sent": 23, "eor_requested_writes": 2,
                                                "eor_writes": 2}})
    from pqbench.runner import CoreResult
    outcome = _outcome(config, with_capture=True, server=CoreResult.parse(server))
    tc = TcTrialStats(acks_withheld=1, partial_acks_seen=1, first_partial_ack_ns=1_000_000, ch_records_seen=1,
                      ch_record_len=1749)
    row = build_trial(1, config, outcome, _verdict(50.0), None, None, tc_stats=tc, server_initcwnd=12)
    assert row.recovery_arm == "profile"
    assert row.server_initcwnd == 12                                                   # iw_fit
    assert row.server_acks_withheld == 1 and row.server_partial_acks_seen == 1         # ack_hold2
    assert (row.srv_trailer_records, row.srv_trailer_bytes, row.srv_trailer_eor_writes) == (1, 23, 2)  # trailer


def test_the_database_admits_the_profile_arm(tmp_path: Path) -> None:
    from pqbench.storage.repository import ResultRepository
    from tests.test_storage import make_run, make_trial

    with ResultRepository(tmp_path / "p.db") as repo:
        repo.init_schema()
        run_id = repo.create_run(make_run())
        tid = repo.insert_trial(make_trial(run_id, repetition_index=0, recovery_arm="profile", server_initcwnd=12,
                                           srv_trailer_records=1))
        assert repo.fetch_trial(tid).recovery_arm == "profile"
        with pytest.raises(Exception, match="CHECK"):
            repo.insert_trial(make_trial(run_id, repetition_index=1, recovery_arm="profile_x"))
