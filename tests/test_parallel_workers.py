"""Parallel workers (``--worker-id``) and ``pcap_retain: false`` (devbox population test)."""
from __future__ import annotations

from pathlib import Path

import pytest

from pqbench import cli
from pqbench.netns import NamespaceManager, NetnsCommands
from pqbench.storage.repository import ResultRepository
from pqbench.sweep import TrialConfig, TrialOutcome
from tests.test_sweep import Harness, _outcome, _small_config


def test_no_worker_keeps_the_classic_fixed_names() -> None:
    assert cli.worker_namespace_kwargs(None) == {}
    ns = NamespaceManager(object(), require_root=False)  # type: ignore[arg-type]
    assert (ns.client_ns, ns.server_ns, ns.client_ip) == ("ns_client", "ns_server", "10.0.0.1")


def test_worker_names_are_distinct_short_and_never_the_classic_ones() -> None:
    seen: set[str] = set()
    for wid in range(cli.WORKER_ID_MAX + 1):
        kw = cli.worker_namespace_kwargs(wid)
        assert len(kw["veth_client"]) <= 15 and len(kw["veth_server"]) <= 15  # IFNAMSIZ - 1
        vals = set(kw.values())
        assert len(vals) == 6 and not vals & seen
        assert not vals & {"ns_client", "ns_server", "veth-c", "veth-s", "10.0.0.1", "10.0.0.2"}
        seen |= vals
    assert cli.worker_namespace_kwargs(7)["client_ip"] == "10.78.7.1"


def test_worker_namespace_manager_builds_its_own_topology() -> None:
    ns = NamespaceManager(object(), require_root=False, **cli.worker_namespace_kwargs(3))  # type: ignore[arg-type]
    argv = NetnsCommands.veth_add_in_ns(ns.spec)
    assert "pqw3-c" in argv and "pqw3-s" in argv and "pqw3_client" in argv and "pqw3_server" in argv
    assert ns.client_exec_prefix == ["ip", "netns", "exec", "pqw3_client"]
    assert "worker_id=3" in cli.worker_note(3) and "pqw3_client" in cli.worker_note(3)


def test_worker_id_survives_the_sudo_reexec_and_is_range_checked(tmp_path: Path) -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["sweep", "--config", "x.yaml", "--worker-id", "12", "--db", str(tmp_path / "w12.db"),
                              "--repo-root", str(tmp_path)])
    inv = cli.SweepInvocation.from_args(args, "sweep")
    argv = inv.to_argv(seed=1)
    assert argv[argv.index("--worker-id") + 1] == "12"
    again = cli.SweepInvocation.from_args(parser.parse_args(argv + ["--repo-root", str(tmp_path)]), "sweep")
    assert again.worker_id == 12
    plain = cli.SweepInvocation.from_args(parser.parse_args(["sweep", "--config", "x.yaml", "--repo-root", str(tmp_path)]),
                                          "sweep")
    assert plain.worker_id is None and "--worker-id" not in plain.to_argv(seed=1)
    bad = parser.parse_args(["sweep", "--config", "x.yaml", "--worker-id", "200", "--repo-root", str(tmp_path)])
    with pytest.raises(cli.CliError, match="worker-id"):
        cli.SweepInvocation.from_args(bad, "sweep")


def test_pcap_retain_config_round_trip_and_validation() -> None:
    assert _small_config().pcap_retain is True and "pcap_retain" not in _small_config().to_dict()
    off = _small_config(pcap=True, pcap_retain=False)
    assert off.to_dict()["pcap_retain"] is False
    with pytest.raises(ValueError, match="pcap_retain"):
        _small_config(pcap=True, capture_packets=True, pcap_retain=False)


def test_pcap_retain_false_deletes_each_analysed_pcap_but_keeps_its_columns(tmp_db: Path, tmp_path: Path) -> None:
    config = _small_config(latencies_ms=(20.0,), repetitions=2, warmup=1, pcap=True, pcap_retain=False)
    pcap_dir = tmp_path / "pcaps"
    pcap_dir.mkdir()

    def captured(cfg: TrialConfig, idx: int) -> TrialOutcome:
        p = pcap_dir / f"trial-{idx:06d}.pcap"
        p.write_bytes(b"\xd4\xc3\xb2\xa1")
        return _outcome(cfg, with_capture=True, pcap_path=p)

    harness = Harness(tmp_db, config, pcap_dir=pcap_dir, outcome_for=captured)
    run_id = harness.create_run()
    result = harness.executor.execute(harness.plan(), run_id)
    assert result.executed == 4 and result.failed == 0
    assert list(pcap_dir.iterdir()) == []  # every file gone
    with ResultRepository(tmp_db) as repo:
        for t in repo.fetch_trials(run_id, include_warmup=True):
            assert t.capture_ok is True and t.packet_count_c2s == 7 and t.max_packet_size == 1514
    assert harness.stored == [tmp_db]  # ownership hook: the db only, no deleted pcap


def test_netem_module_found_in_the_nixos_tree_when_lib_modules_is_absent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    nix_root = tmp_path / "run" / "booted-system" / "kernel-modules" / "lib" / "modules"
    sched = nix_root / "6.12.93" / "kernel" / "net" / "sched"
    sched.mkdir(parents=True)
    (sched / "sch_netem.ko.xz").write_bytes(b"")
    monkeypatch.setattr(cli, "NIXOS_MODULES_ROOTS", (nix_root,))
    checker = cli.EnvChecker.__new__(cli.EnvChecker)
    checker.modules_root, checker.kernel_release = Path("/lib/modules"), "6.12.93"
    assert checker.netem_module_paths() == [sched / "sch_netem.ko.xz"]
    checker.modules_root = tmp_path / "custom"  # an explicit root (tests) does not fall back
    assert checker.netem_module_paths() == []
