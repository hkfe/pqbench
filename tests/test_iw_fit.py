"""The ``iw_fit`` arms (DESIGN.md §13.48, PRELIMINARY): a PQ-sized initial window on the server's route."""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import pytest

from pqbench.commands import CompletedCommand, SubprocessRunner
from pqbench.netns import DEFAULT_INITCWND, NamespaceManager, NetnsCommands, NetnsError
from pqbench.profiles import CertProfile, KexConfig, NetworkProfile, RecoveryArm, TC_RECOVERY_ARMS, TrialConfig
from pqbench.runner import TrialRunner
from pqbench.sweep import SweepConfig, SweepExecutor, SweepPlanner, build_trial, server_initcwnd_for
from tests.test_runner import _NamespacedEnv
from tests.test_sweep import _config, _outcome, _verdict

IW_ARMS = (RecoveryArm.IW_FIT, RecoveryArm.IW_FIT_ACK_HOLD2, RecoveryArm.IW_FIT_SRV_TRAILER)


def _trial(arm: str, cert: str = "mldsa44", depth: int = 3, kex: str = "hybrid", mtu: int = 1500) -> TrialConfig:
    return TrialConfig(NetworkProfile(20.0, mtu=mtu), KexConfig(kex), CertProfile(cert), depth, 0, False, False,
                       recovery_arm=RecoveryArm(arm))


def test_the_arms_decompose_into_the_modifier_and_a_core_arm() -> None:
    assert {a: a.core_arm for a in IW_ARMS} == {
        RecoveryArm.IW_FIT: RecoveryArm.BASE,
        RecoveryArm.IW_FIT_ACK_HOLD2: RecoveryArm.ACK_HOLD2,
        RecoveryArm.IW_FIT_SRV_TRAILER: RecoveryArm.SRV_TRAILER,
    }
    assert all(a.fits_server_iw for a in IW_ARMS)
    assert not any(a.fits_server_iw for a in RecoveryArm if a not in IW_ARMS and a is not RecoveryArm.PROFILE)
    assert all(a.core_arm is a for a in RecoveryArm if not a.fits_server_iw)
    # the component's behaviour is inherited exactly; nothing else switches on
    assert RecoveryArm.IW_FIT_ACK_HOLD2.holds_server_acks and RecoveryArm.IW_FIT_ACK_HOLD2.gates_hold_on_fresh_head
    assert RecoveryArm.IW_FIT_SRV_TRAILER.sends_srv_trailer and not RecoveryArm.IW_FIT_ACK_HOLD2.sends_srv_trailer
    assert not RecoveryArm.IW_FIT.holds_server_acks and not RecoveryArm.IW_FIT.sends_srv_trailer
    assert not any(a.sends_tail_guard or a.needs_rto_min_us or a.delays_server_acks for a in IW_ARMS)
    assert RecoveryArm.IW_FIT_ACK_HOLD2 in TC_RECOVERY_ARMS and RecoveryArm.IW_FIT not in TC_RECOVERY_ARMS


def test_the_cores_are_told_the_core_arm_never_an_iw_name(tmp_path: Path) -> None:
    runner = TrialRunner(SubprocessRunner(), _NamespacedEnv(), Path("/abs/pqbench-core"), tmp_path / "certs",
                         tmp_path / "pcaps")
    for arm in IW_ARMS:
        cfg = _trial(arm.value)
        for argv in (runner.client_argv(cfg, 4433), runner.server_argv(cfg, 0)):
            assert argv[argv.index("--recovery-arm") + 1] == arm.core_arm.value


@pytest.mark.parametrize(
    ("cert", "depth", "flight", "expected"),
    [
        ("mldsa44", 3, 16_100, 13),    # ceil(16100/1448) = 12, +1
        ("mldsa44", 3, 14_480, 11),    # exactly 10 segments: the window must exceed it by one
        ("rsa2048", 2, 5_600, 10),     # fits in the default: never LOWERED below 10
        ("mldsa44", 2, 12_100, 10),    # 9 segments + 1 = 10
    ],
)
def test_server_initcwnd_is_ceil_flight_over_mss_plus_one_and_never_below_ten(
    cert: str, depth: int, flight: int, expected: int
) -> None:
    cfg = SweepConfig(latencies_ms=(20,), recovery_arms=("base", "iw_fit"), cert_profiles=(cert,), chain_depths=(depth,),
                      iw_fit_flight_bytes={f"hybrid|{cert}|{depth}": flight})
    assert server_initcwnd_for(_trial("iw_fit", cert, depth), cfg) == expected
    assert server_initcwnd_for(_trial("iw_fit_ack_hold2", cert, depth), cfg) == expected
    assert server_initcwnd_for(_trial("base", cert, depth), cfg) is None  # the control keeps the kernel default
    assert server_initcwnd_for(_trial("srv_trailer", cert, depth), cfg) is None


def test_server_initcwnd_uses_the_path_mss_and_falls_back_to_the_model_table() -> None:
    cfg = SweepConfig(latencies_ms=(20,), recovery_arms=("iw_fit",))
    # no measured entry: the duration model's guess for (hybrid, mldsa44, 3): 2400 + 3 * 5500 B
    assert server_initcwnd_for(_trial("iw_fit"), cfg) == math.ceil((2400 + 3 * 5500) / 1448) + 1
    cfg2 = SweepConfig(latencies_ms=(20,), recovery_arms=("iw_fit",), iw_fit_flight_bytes={"hybrid|mldsa44|3": 16_100})
    # a smaller MTU means a smaller MSS (1280 - 52 = 1228) and a larger window for the same bytes
    assert server_initcwnd_for(_trial("iw_fit", mtu=1280), cfg2) == math.ceil(16_100 / 1228) + 1


def test_config_validation_and_canonical_json() -> None:
    plain = SweepConfig(latencies_ms=(20,))
    assert "iw_fit_flight_bytes" not in plain.to_dict()  # older configs keep a byte-identical canonical JSON
    cfg = SweepConfig(latencies_ms=(20,), recovery_arms=("base", "iw_fit"), iw_fit_flight_bytes={"hybrid|mldsa44|3": 16_100})
    assert cfg.to_dict()["iw_fit_flight_bytes"] == {"hybrid|mldsa44|3": 16_100}
    assert SweepConfig.from_json(cfg.to_json()) == cfg
    for bad in ({"hybrid|mldsa44": 1}, {"hybrid|nope|2": 1}, {"hybrid|mldsa44|4": 1}, {"hybrid|mldsa44|2": 0},
                {"hybrid|mldsa44|2": True}):
        with pytest.raises(ValueError, match="iw_fit_flight_bytes"):
            SweepConfig(latencies_ms=(20,), iw_fit_flight_bytes=bad)


def test_the_arms_are_interleaved_in_every_block_like_any_other_arm() -> None:
    cfg = SweepConfig(latencies_ms=(20,), kex_configs=("hybrid",), cert_profiles=("mldsa44",), chain_depths=(3,),
                      recovery_arms=("base", "iw_fit", "iw_fit_ack_hold2"), repetitions=4, warmup=1)
    plan = SweepPlanner(cfg, {"hybrid"}, {"mldsa44"}).plan(seed=1)
    assert len(plan) == 12 and {t.recovery_arm.value for t in plan} == {"base", "iw_fit", "iw_fit_ack_hold2"}
    assert len({t.trial_key for t in plan}) == 12  # the arm is part of the unique key, so no collisions


class _RouteRunner:
    """Just enough of ``ip route`` to round-trip ``initcwnd``."""

    def __init__(self, *, ignore: bool = False) -> None:
        self.calls: list[list[str]] = []
        self.metric = ""
        self.ignore = ignore

    def run(self, argv: Any, **_: Any) -> CompletedCommand:
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        out = ""
        if argv[3:5] == ["route", "replace"] and not self.ignore:
            self.metric = f" initcwnd {argv[argv.index('initcwnd') + 1]}" if "initcwnd" in argv else ""
        elif argv[3:5] == ["route", "show"]:
            out = f"10.0.0.0/24 dev veth-s proto kernel scope link src 10.0.0.2{self.metric}\n"
        return CompletedCommand(tuple(argv), 0, out, "", 0.0)


def test_route_commands_and_read_back() -> None:
    assert NetnsCommands.route_replace_initcwnd("ns_server", "10.0.0.0/24", "veth-s", "10.0.0.2", 13) == [
        "ip", "-n", "ns_server", "route", "replace", "10.0.0.0/24", "dev", "veth-s", "proto", "kernel", "scope", "link",
        "src", "10.0.0.2", "initcwnd", "13"]
    assert "initcwnd" not in NetnsCommands.route_replace_initcwnd("ns_server", "10.0.0.0/24", "veth-s", "10.0.0.2", None)
    runner = _RouteRunner()
    ns = NamespaceManager(runner, require_root=False)
    assert ns.set_server_initcwnd(13) == 13
    replace = next(c for c in runner.calls if c[3:5] == ["route", "replace"])
    assert replace[2] == "ns_server" and "10.0.0.0/24" in replace  # the SERVER's namespace, never the client's
    assert ns.set_server_initcwnd(None) == DEFAULT_INITCWND  # the control: metric removed, default 10
    assert "initcwnd" not in next(c for c in reversed(runner.calls) if c[3:5] == ["route", "replace"])


def test_a_route_that_does_not_read_back_aborts_and_bad_values_are_refused() -> None:
    ns = NamespaceManager(_RouteRunner(ignore=True), require_root=False)
    with pytest.raises(NetnsError, match="reads 10, not 13"):
        ns.set_server_initcwnd(13)
    for bad in (0, -1, 1001):
        with pytest.raises(NetnsError, match="initcwnd must be within"):
            ns.set_server_initcwnd(bad)


class _FakeNs:
    def __init__(self) -> None:
        self.set: list[int | None] = []

    def set_server_initcwnd(self, value: int | None) -> int:
        self.set.append(value)
        return DEFAULT_INITCWND if value is None else value


def _executor(arms: tuple[str, ...]) -> SweepExecutor:
    cfg = SweepConfig(latencies_ms=(20,), recovery_arms=arms, iw_fit_flight_bytes={"hybrid|mldsa44|3": 16_100})
    return SweepExecutor(None, None, None, None, None, config=cfg, environment=None, pcap_dir=Path("/tmp/x"))  # type: ignore[arg-type]


def test_every_trial_of_an_iw_sweep_reinstalls_the_route_so_the_control_is_never_left_wide() -> None:
    ex, ns = _executor(("base", "iw_fit")), _FakeNs()
    assert [ex._set_server_iw(ns, _trial(a)) for a in ("iw_fit", "base", "iw_fit", "base")] == [13, 10, 13, 10]  # type: ignore[arg-type]
    assert ns.set == [13, None, 13, None]


def test_a_sweep_without_an_iw_arm_never_touches_the_route() -> None:
    ex, ns = _executor(("base", "srv_trailer")), _FakeNs()
    assert ex._set_server_iw(ns, _trial("base")) is None  # type: ignore[arg-type]
    assert ns.set == []


def test_a_failed_route_change_aborts_the_sweep() -> None:
    from pqbench.sweep import SweepAborted

    class Broken(_FakeNs):
        def set_server_initcwnd(self, value: int | None) -> int:
            raise NetnsError("boom")

    with pytest.raises(SweepAborted, match="SERVER_INITCWND_FAILED"):
        _executor(("base", "iw_fit"))._set_server_iw(Broken(), _trial("iw_fit"))  # type: ignore[arg-type]


def test_build_trial_records_the_read_back_window_and_the_arm() -> None:
    config = _config(arm="iw_fit_srv_trailer")
    trial = build_trial(1, config, _outcome(config, with_capture=True), _verdict(50.0), None, None, server_initcwnd=13)
    assert trial.recovery_arm == "iw_fit_srv_trailer" and trial.server_initcwnd == 13
    base = build_trial(1, _config(), _outcome(_config(), with_capture=True), _verdict(50.0), None, None)
    assert base.server_initcwnd is None  # a sweep without an iw arm stores NULL
