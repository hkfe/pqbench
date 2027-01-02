"""The bottleneck condition (DESIGN.md §13.50): a rate limit with a byte-limited queue on the server-to-client path,
plus competing bulk traffic and its per-trial / per-block accounting."""
from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

from pqbench.commands import CompletedCommand, SubprocessRunner
from pqbench.competing import CompetingError, CompetingFlow, CompetingMark
from pqbench.netns import BOTTLENECK_BURST_BYTES, NamespaceManager, NetemCommands, NetemController, NetemVerificationError
from pqbench.profiles import NetworkProfile
from pqbench.sweep import SweepConfig, SweepExecutor, build_trial
from pqbench.tcbpf import TcPrograms
from tests.test_sweep import _config, _outcome, _verdict

BN = dict(bottleneck_mbit=10.0, competing_flows=1)


def test_profile_without_a_bottleneck_keeps_its_id_and_dict() -> None:
    plain = NetworkProfile(20.0, loss_pct=2.0)
    assert plain.bottleneck_mbit is None and plain.bottleneck_queue_bytes is None
    assert "bottleneck_mbit" not in plain.to_dict()
    assert plain.profile_id == "".join(NetworkProfile.from_dict(plain.to_dict()).profile_id)


def test_the_bottleneck_profile_has_its_own_id_a_bdp_sized_queue_and_round_trips() -> None:
    p20, p100 = NetworkProfile(20.0, **BN), NetworkProfile(100.0, **BN)
    assert NetworkProfile(20.0).profile_id != p20.profile_id
    # 10 mbit = 1,250,000 B/s; queue = 1.5 x rate x RTT
    assert p20.bottleneck_queue_bytes == 37_500 and p100.bottleneck_queue_bytes == 187_500
    assert NetworkProfile(20.0, bottleneck_mbit=10.0, bottleneck_queue_bdp=1.0).bottleneck_queue_bytes == 25_000
    assert NetworkProfile.from_dict(p20.to_dict()) == p20
    assert p20.label() == "20ms/0%/bneck10mbit+1flow"
    # never below three full frames, whatever the RTT
    assert NetworkProfile(0.5, bottleneck_mbit=1.0).bottleneck_queue_bytes == 3 * 1514


@pytest.mark.parametrize("kw", [dict(bottleneck_mbit=0), dict(bottleneck_mbit=10, bottleneck_queue_bdp=0),
                                dict(competing_flows=1), dict(bottleneck_mbit=10, bandwidth_mbit=5),
                                dict(bottleneck_mbit=10, competing_flows=-1)])
def test_profile_validation(kw: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        NetworkProfile(20.0, **kw)


def test_tc_commands_put_the_bottleneck_behind_the_netem_on_the_server_only() -> None:
    p = NetworkProfile(20.0, **BN)
    plain = NetemCommands.replace("ns_s", "veth-s", p)
    named = NetemCommands.replace("ns_s", "veth-s", p, handle=True)
    assert "handle" not in plain and named[named.index("root") + 1:named.index("root") + 3] == ["handle", "1:"]
    assert NetemCommands.bottleneck_add("ns_s", "veth-s", p) == [
        "tc", "-n", "ns_s", "qdisc", "add", "dev", "veth-s", "parent", "1:1", "handle", "10:", "tbf",
        "rate", "10mbit", "burst", str(BOTTLENECK_BURST_BYTES), "limit", "37500"]
    assert NetemCommands.netem_args(p) == NetemCommands.netem_args(NetworkProfile(20.0))  # netem itself unchanged


class _TcFake:
    """A runner that keeps the qdisc state ``NetemController`` asks about."""

    def __init__(self, *, rate: int = 1_250_000, limit: int = 37_500, with_child: bool = True) -> None:
        self.calls: list[list[str]] = []
        self.rate, self.limit, self.with_child = rate, limit, with_child
        self.deleted: set[str] = set()

    def run(self, argv: Any, **_: Any) -> CompletedCommand:
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        out = ""
        if "del" in argv:
            self.deleted.add(argv[2])
        if "show" in argv and argv[2] in self.deleted:
            out = json.dumps([{"kind": "noqueue", "handle": "0:", "root": True}])
        elif "show" in argv:
            ns = argv[2]
            root = {"kind": "netem", "handle": "1:", "root": True, "packets": 10, "drops": 0, "bytes": 1000,
                    "options": {"limit": 1000, "delay": {"delay": 0.01, "jitter": 0, "correlation": 0}}}
            out = [root]
            if ns == "ns_server" and self.with_child:
                out.append({"kind": "tbf", "handle": "10:", "parent": "1:1", "packets": 7, "drops": 2, "bytes": 900,
                            "overlimits": 3, "backlog": 1500,
                            "options": {"rate": self.rate, "burst": 6000, "limit": self.limit}})
            out = json.dumps(out)
        return CompletedCommand(tuple(argv), 0, out, "", 0.0)


def _controller(runner: Any, profile: NetworkProfile) -> NetemController:
    return NetemController(runner, NamespaceManager(runner, require_root=False), profile)


def test_controller_installs_netem_then_the_child_on_the_server_end() -> None:
    runner = _TcFake()
    with _controller(runner, NetworkProfile(20.0, **BN)) as netem:
        tc = [c for c in runner.calls if "show" not in c and "del" not in c]
        assert [c[4:7] for c in tc[:3]] == [["replace", "dev", "veth-c"], ["replace", "dev", "veth-s"],
                                        ["add", "dev", "veth-s"]]
        assert "handle" not in tc[0] and "handle" in tc[1] and tc[2][-2:] == ["limit", "37500"]
        assert netem.bottleneck_stats() == {"packets": 7, "bytes": 900, "drops": 2, "overlimits": 3, "backlog": 1500}
        assert netem.describe()["bottleneck"]["queue_bytes"] == 37_500


@pytest.mark.parametrize("kw", [dict(rate=625_000), dict(limit=1), dict(with_child=False)])
def test_a_wrong_or_missing_bottleneck_fails_verification(kw: dict[str, Any]) -> None:
    with pytest.raises(NetemVerificationError, match="tbf"):
        with _controller(_TcFake(**kw), NetworkProfile(20.0, **BN)):
            pass


def test_a_profile_without_a_bottleneck_runs_no_extra_tc_command() -> None:
    runner = _TcFake()
    with _controller(runner, NetworkProfile(20.0)) as netem:
        assert netem.bottleneck_stats() is None
    assert not any("tbf" in c for c in runner.calls)


# ------------------------------------------------------------------------------------- the competing flow


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_the_competing_sender_and_receiver_move_bytes_and_report_goodput() -> None:
    flow = CompetingFlow(SubprocessRunner(), client_ns="c", server_ns="s", server_ip="127.0.0.1", port=_free_port(),
                         warmup_s=0.0, python=sys.executable, wrap=lambda ns, argv: argv)
    flow.start()
    try:
        m0 = flow.begin_window()
        import time
        time.sleep(0.4)
        m1 = flow.mark()
        assert isinstance(m1, CompetingMark) and m1.bytes > m0.bytes and m1.t_ns > m0.t_ns
    finally:
        result = flow.stop()
    assert result.bytes > 0 and result.goodput_mbit > 0 and result.seconds >= 0.3
    assert not flow.alive()  # both processes are gone
    with pytest.raises(CompetingError):
        flow.mark()


def test_a_flow_that_dies_is_an_error_not_a_silent_zero() -> None:
    flow = CompetingFlow(SubprocessRunner(), client_ns="c", server_ns="s", server_ip="127.0.0.1", port=_free_port(),
                         warmup_s=0.0, python=sys.executable, wrap=lambda ns, argv: argv)
    flow.start()
    flow._sender.kill()
    flow._sender.wait()
    with pytest.raises(CompetingError, match="died"):
        flow.mark()
    flow.kill()


def test_the_flow_is_started_inside_the_right_namespaces_by_default() -> None:
    flow = CompetingFlow(SubprocessRunner(), client_ns="ns_c", server_ns="ns_s", server_ip="10.0.0.2", port=5201,
                         python="py", script=Path("/x/competing.py"))
    s, c = flow._argv("ns_s", "sender"), flow._argv("ns_c", "receiver")
    assert s[:4] == ["ip", "netns", "exec", "ns_s"] and c[:4] == ["ip", "netns", "exec", "ns_c"]
    assert s[4:] == ["py", "-I", "/x/competing.py", "sender", "--host", "10.0.0.2", "--port", "5201"]


# ------------------------------------------------------------------------------ config, executor, storage


def test_sweep_config_without_a_bottleneck_keeps_its_canonical_json() -> None:
    plain = SweepConfig(latencies_ms=(20,))
    assert not ({"bottleneck_mbit", "competing_flows", "server_port"} & set(plain.to_dict()))
    cfg = SweepConfig(latencies_ms=(20, 100), bottleneck_mbit=10, competing_flows=1, server_port=4433)
    assert SweepConfig.from_json(cfg.to_json()) == cfg
    assert {p.bottleneck_mbit for p in cfg.profiles()} == {10.0} and {p.competing_flows for p in cfg.profiles()} == {1}
    for bad in (dict(competing_flows=1), dict(competing_flows=1, bottleneck_mbit=10),  # needs a fixed port
                dict(competing_flows=2, bottleneck_mbit=10, server_port=4433), dict(bottleneck_mbit=-1),
                dict(bottleneck_mbit=10, bandwidth_mbit=5)):
        with pytest.raises(ValueError):
            SweepConfig(latencies_ms=(20,), **bad)


def test_the_tc_programs_key_on_the_fixed_trial_port(tmp_path: Path) -> None:
    from pqbench.profiles import CertProfile, KexConfig, RecoveryArm, TrialConfig

    seen: list[Any] = []
    tc = TcPrograms(SubprocessRunner(), None, tmp_path / "x.o", port=4433)
    tc.reset_stats = lambda: None  # type: ignore[method-assign]
    tc.set_config = seen.append  # type: ignore[method-assign]
    trial = TrialConfig(NetworkProfile(20.0), KexConfig.HYBRID, CertProfile.MLDSA44, 2, 0, False, False,
                        recovery_arm=RecoveryArm.PROFILE)
    cfg = tc.arm(trial)
    assert cfg.port == 4433 and cfg.ack_hold and seen == [cfg]
    assert TcPrograms(SubprocessRunner(), None, tmp_path / "x.o").arm.__self__ is not None  # default port 0 = any


def test_build_trial_stores_the_competing_window() -> None:
    config = _config()
    row = build_trial(1, config, _outcome(config, with_capture=True), _verdict(50.0), None, None,
                      competing=(123_456, 400_000_000))
    assert (row.competing_bytes, row.competing_ns) == (123_456, 400_000_000)
    none = build_trial(1, config, _outcome(config, with_capture=True), _verdict(50.0), None, None)
    assert none.competing_bytes is None and none.competing_ns is None


class _Flow:
    warmup_s = 0.0

    def __init__(self) -> None:
        self.events: list[str] = []
        self.n = 0

    def start(self) -> None:
        self.events.append("start")

    def begin_window(self) -> None:
        self.events.append("window")

    def mark(self) -> CompetingMark:
        self.n += 1
        return CompetingMark(self.n * 100_000_000, self.n * 50_000)

    def stop(self) -> Any:
        from pqbench.competing import CompetingResult
        self.events.append("stop")
        return CompetingResult(1, 1_000_000, 8.0, 1.0, 0.0, 99)


class _Netem:
    configured_rtt_ms = 20.0

    def __init__(self) -> None:
        self.stats = [{"packets": 10, "bytes": 1, "drops": 1, "overlimits": 1, "backlog": 0},
                      {"packets": 110, "bytes": 2, "drops": 6, "overlimits": 4, "backlog": 5}]

    def bottleneck_stats(self) -> dict[str, int]:
        return self.stats.pop(0)


class _Verifier:
    def __init__(self, median: float) -> None:
        self.median = median

    def measure(self, **_: Any) -> Any:
        from tests.test_sweep import _measurement
        return _measurement(self.median)


class _Repo:
    def __init__(self) -> None:
        self.merged: list[Any] = []

    def merge_verification_json(self, vid: int, key: str, value: Any) -> None:
        self.merged.append((vid, key, value))


def _executor(repo: Any, flow: Any) -> SweepExecutor:
    cfg = SweepConfig(latencies_ms=(20,), bottleneck_mbit=10, competing_flows=1, server_port=4433)
    return SweepExecutor(repo, None, None, None, None, config=cfg, environment=None, pcap_dir=Path("/tmp/x"),  # type: ignore[arg-type]
                         competing_factory=lambda ns, profile: flow)


@pytest.mark.parametrize(("median", "filled"), [(45.0, True), (20.4, False)])
def test_the_block_starts_probes_and_on_exit_stores_the_competing_result(median: float, filled: bool) -> None:
    import contextlib
    repo, flow, netem = _Repo(), _Flow(), _Netem()
    ex = _executor(repo, flow)
    profile = NetworkProfile(20.0, **BN)
    with contextlib.ExitStack() as stack:
        got = ex._start_competing(None, profile, _Verifier(median), netem, 7, stack)  # type: ignore[arg-type]
        assert got is flow and flow.events == ["start", "window"] and repo.merged == []
    assert flow.events[-1] == "stop"
    [(vid, key, value)] = repo.merged
    assert (vid, key) == (7, "competing")
    assert value["queue_fill_ok"] is filled and value["goodput_mbit"] == 1.0
    assert value["bottleneck_delta"] == {"packets": 100, "bytes": 1, "drops": 5, "overlimits": 3}
    assert value["full_queue_delay_ms"] == pytest.approx(30.0)  # 37,500 B at 1.25 MB/s


def test_a_profile_without_a_competing_flow_starts_nothing() -> None:
    import contextlib
    ex = _executor(_Repo(), _Flow())
    with contextlib.ExitStack() as stack:
        assert ex._start_competing(None, NetworkProfile(20.0), None, None, 1, stack) is None  # type: ignore[arg-type]


def test_a_dead_competing_flow_aborts_the_sweep() -> None:
    from pqbench.sweep import SweepAborted

    class Dead(_Flow):
        def mark(self) -> Any:
            raise CompetingError("the competing flow died during the block")

    with pytest.raises(SweepAborted, match="COMPETING_FLOW_FAILED"):
        SweepExecutor._competing_mark(Dead())
    assert SweepExecutor._competing_mark(None) is None


def test_the_repository_merges_the_competing_result_into_the_verification_row(tmp_path: Path) -> None:
    from pqbench.storage.repository import ResultRepository
    from tests.test_storage import make_run
    from tests.test_sweep import _measurement  # noqa: F401
    from pqbench.sweep import build_profile_verification

    with ResultRepository(tmp_path / "b.db") as repo:
        repo.init_schema()
        run_id = repo.create_run(make_run())
        vid = repo.insert_profile_verification(build_profile_verification(
            run_id, NetworkProfile(20.0, **BN), _verdict(20.0), None, {"tc": {}}))
        repo.merge_verification_json(vid, "competing", {"goodput_mbit": 9.1})
        [row] = repo.fetch_profile_verifications(run_id)
        doc = json.loads(row.netem_json)
        assert doc["competing"] == {"goodput_mbit": 9.1} and doc["tc"] == {}
        with pytest.raises(Exception, match="does not exist"):
            repo.merge_verification_json(999, "x", {})
