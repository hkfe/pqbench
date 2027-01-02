"""Tests for pqbench.cli (I7): parser, check-env report, sudo re-exec plumbing, ownership, dry-run.

Everything that touches sibling modules (sweep/profiles/environment/storage) skips with a reason
when they are not importable, so this module is runnable in isolation.
"""
from __future__ import annotations

import gzip
import importlib
import inspect
import io
import json
import os
import re
import socket
import sys
import tempfile
import time
from argparse import Namespace
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from pqbench import PqbenchError, __version__
from pqbench import cli

SUBCOMMANDS = ("check-env", "init-db", "migrate-db", "generate-certs", "build-core", "sweep", "analyse", "analyze", "smoke",
               "list-runs", "watch")


# --------------------------------------------------------------------------------------------
# Local test doubles (independent of pqbench.commands so this file runs on its own)
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Completed:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    duration_s: float = 0.0

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class _StubRunner:
    """Minimal CommandRunner: scripted responses keyed by argv prefix; records every call."""

    def __init__(self, responses: Mapping[tuple[str, ...], tuple[int, str, str]] | None = None) -> None:
        self.responses = dict(responses or {})
        self.calls: list[tuple[str, ...]] = []

    def run(self, argv: Sequence[str], *, check: bool = False, capture: bool = True, timeout: float | None = None,
            input: str | None = None, env: Mapping[str, str] | None = None) -> _Completed:
        argv_t = tuple(argv)
        self.calls.append(argv_t)
        for prefix, (rc, out, err) in self.responses.items():
            if argv_t[: len(prefix)] == prefix:
                return _Completed(argv_t, rc, out, err)
        return _Completed(argv_t, 0, "", "")

    def popen(self, argv: Sequence[str], *, stdout: bool = True, stderr: bool = True, stdin: bool = False,
              start_new_session: bool = True, env: Mapping[str, str] | None = None) -> Any:
        raise AssertionError(f"unexpected popen: {argv}")


def _which_factory(present: set[str]):
    def which(name: str) -> str | None:
        return f"/usr/bin/{name}" if name in present else None

    return which


def _write_kernel_config(proc_root: Path, options: Mapping[str, str]) -> None:
    proc_root.mkdir(parents=True, exist_ok=True)
    lines = ["# Linux kernel config (synthetic)"]
    for name, value in options.items():
        lines.append(f"# {name} is not set" if value == "n" else f"{name}={value}")
    with gzip.open(proc_root / "config.gz", "wt", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


GOOD_KERNEL = {
    "CONFIG_NET_SCH_NETEM": "m",
    "CONFIG_NET_SCH_TBF": "m",
    "CONFIG_NET_SCH_PRIO": "m",
    "CONFIG_NET_NS": "y",
    "CONFIG_VETH": "y",
}
ALL_TOOLS = set(cli.EnvChecker.REQUIRED_TOOLS) | set(cli.EnvChecker.BUILD_TOOLS)


def _checker(tmp_path: Path, *, tools: set[str] = ALL_TOOLS, kernel: Mapping[str, str] | None = GOOD_KERNEL,
             module_on_disk: bool = True, euid: int = 1000, full: bool = False, runner: Any | None = None,
             core_binary: Path | None = None, cert_root: Path | None = None, loopback: bool = False) -> tuple[cli.EnvChecker, io.StringIO]:
    proc_root = tmp_path / "proc"
    modules_root = tmp_path / "lib" / "modules"
    sys_root = tmp_path / "sys"
    release = "6.18.33.2-test"
    if kernel is not None:
        _write_kernel_config(proc_root, kernel)
    proc_root.mkdir(parents=True, exist_ok=True)
    (proc_root / "modules").write_text("veth 12288 0 - Live 0x0\n")
    if module_on_disk:
        sched = modules_root / release / "kernel" / "net" / "sched"
        sched.mkdir(parents=True)
        (sched / "sch_netem.ko").write_bytes(b"\x7fELF")
    out = io.StringIO()
    checker = cli.EnvChecker(
        repo_root=tmp_path,
        core_binary=core_binary or tmp_path / "missing-core",
        cert_root=cert_root or tmp_path / "certs",
        full=full,
        runner=runner if runner is not None else _StubRunner(),
        which=_which_factory(tools),
        proc_root=proc_root,
        modules_root=modules_root,
        sys_root=sys_root,
        kernel_release=release,
        euid=euid,
        home=tmp_path / "home",
        python="/venv/bin/python",
        loopback=loopback,
        out=out,
    )
    return checker, out


def _status(report: cli.EnvReport, name: str) -> str:
    return next(r.status for r in report.results if r.name == name)


# --------------------------------------------------------------------------------------------
# Parser / --help
# --------------------------------------------------------------------------------------------


def test_top_level_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for name in ("check-env", "init-db", "generate-certs", "build-core", "sweep", "analyse", "smoke", "list-runs"):
        assert name in out


@pytest.mark.parametrize("subcommand", SUBCOMMANDS)
def test_every_subcommand_help_exits_zero(subcommand: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([subcommand, "--help"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: pqbench")
    assert "--repo-root" in out
    assert "--invoker-uid" not in out  # hidden options stay hidden


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_no_subcommand_is_a_usage_error() -> None:
    assert cli.main([]) == 2


def test_unknown_subcommand_is_a_usage_error() -> None:
    assert cli.main(["frobnicate"]) == 2


def test_sweep_requires_config() -> None:
    assert cli.main(["sweep"]) == 2


def test_hidden_reexec_options_parse() -> None:
    parser = cli.build_parser()
    args = parser.parse_args(
        ["sweep", "--config", "x.yaml", "--invoker-uid", "1000", "--invoker-gid", "1000", "--git-commit", "abc",
         "--invoked-via-sudo", "--repo-root", "/tmp/r", "--resume", "--seed", "7", "-vv"]
    )
    assert args.invoker_uid == 1000 and args.invoker_gid == 1000
    assert args.git_commit == "abc" and args.invoked_via_sudo is True
    assert args.repo_root == Path("/tmp/r")
    assert args.resume == cli.RESUME_LATEST  # bare --resume = latest unfinished run
    assert args.seed == 7 and args.verbose == 2


def test_resume_with_run_id() -> None:
    args = cli.build_parser().parse_args(["sweep", "--config", "x.yaml", "--resume", "42"])
    assert args.resume == 42


def test_analyze_alias_dispatches_to_analyse() -> None:
    args = cli.build_parser().parse_args(["analyze", "--run-id", "1"])
    assert args.func is cli.cmd_analyse


def test_root_required_set() -> None:
    assert cli.ROOT_REQUIRED == {"sweep", "smoke"}
    assert "check-env" not in cli.ROOT_REQUIRED


def test_python_dash_m_help_exits_zero() -> None:
    import subprocess  # noqa: PLC0415 - test-only, spawning the real interpreter is the point

    proc = subprocess.run([sys.executable, "-m", "pqbench", "--help"], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0
    assert proc.stdout.startswith("usage: pqbench")


def test_package_init_is_side_effect_free() -> None:
    import pqbench  # noqa: PLC0415

    assert pqbench.__version__ == "0.1.0"
    assert pqbench.__all__ == ["PqbenchError", "__version__"]
    assert issubclass(PqbenchError, Exception)
    assert issubclass(cli.CliError, PqbenchError)


# --------------------------------------------------------------------------------------------
# check-env (deterministic, injected environment)
# --------------------------------------------------------------------------------------------


def test_check_env_non_root_all_good_exits_zero_with_sudo_hint(tmp_path: Path) -> None:
    checker, out = _checker(tmp_path)
    report = checker.run()
    text = out.getvalue()
    assert report.exit_code == 0 and report.ok
    assert _status(report, "kernel config") == cli.PASS
    assert _status(report, "netem module") == cli.PASS
    assert _status(report, "tools") == cli.PASS
    assert _status(report, "python deps") == cli.PASS
    assert _status(report, "pqbench-core") == cli.SKIP
    assert _status(report, "certificates") == cli.SKIP
    assert _status(report, "root checks") == cli.SKIP
    assert "sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root" in text
    assert "sudo /venv/bin/python -m pqbench check-env --full" in text
    assert "check-env: OK" in text
    # nothing root-only was attempted
    assert all(call[:2] != ("tc", "qdisc") for call in checker.runner().calls)


def test_check_env_python_version_is_first_and_fails_below_3_11(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from collections import namedtuple  # noqa: PLC0415

    checker, out = _checker(tmp_path)
    report = checker.run()
    assert report.results[0].name == "python version" and report.results[0].status == cli.PASS  # emitted first
    assert f"python {sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}" in out.getvalue()

    # Ubuntu 22.04: python3 is 3.10 and every sibling import fails on enum.StrEnum / datetime.UTC
    fake = namedtuple("version_info", "major minor micro releaselevel serial")(3, 10, 12, "final", 0)
    monkeypatch.setattr(sys, "version_info", fake)
    checker.check_python_version()  # same checker: the fake interpreter is read at call time
    result = checker._results[-1]
    assert result.status == cli.FAIL
    assert result.detail == "python 3.10.12 < 3.11 required"
    assert "python3.11 -m venv .venv" in "\n".join(result.lines)
    assert cli.EnvReport((result,), euid=1000).exit_code == 1


def test_check_env_missing_netem_config_fails(tmp_path: Path) -> None:
    kernel = dict(GOOD_KERNEL, CONFIG_NET_SCH_NETEM="n")
    checker, out = _checker(tmp_path, kernel=kernel, module_on_disk=False)
    report = checker.run()
    assert report.exit_code == 1
    assert _status(report, "kernel config") == cli.FAIL
    assert _status(report, "netem module") == cli.FAIL
    assert "CONFIG_NET_SCH_NETEM" in out.getvalue()


def test_check_env_missing_required_tool_fails(tmp_path: Path) -> None:
    checker, out = _checker(tmp_path, tools=ALL_TOOLS - {"tcpdump"})
    report = checker.run()
    assert report.exit_code == 1
    assert _status(report, "tools") == cli.FAIL
    assert "tcpdump" in out.getvalue()


def test_check_env_missing_build_tool_is_only_a_warning(tmp_path: Path) -> None:
    checker, _ = _checker(tmp_path, tools=ALL_TOOLS - {"cargo"})
    report = checker.run()
    assert report.exit_code == 0
    assert _status(report, "build tools") == cli.WARN


def test_check_env_cargo_found_in_home_dir(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".cargo" / "bin").mkdir(parents=True)
    (home / ".cargo" / "bin" / "cargo").write_text("#!/bin/sh\n")
    checker, out = _checker(tmp_path, tools=ALL_TOOLS - {"cargo"})
    report = checker.run()
    assert _status(report, "build tools") == cli.PASS
    assert str(home / ".cargo" / "bin" / "cargo") in out.getvalue()


def test_check_env_no_proc_config_is_skipped_not_failed(tmp_path: Path) -> None:
    checker, _ = _checker(tmp_path, kernel=None)
    report = checker.run()
    assert _status(report, "kernel config") == cli.SKIP
    assert _status(report, "netem module") == cli.PASS  # .ko on disk
    assert report.exit_code == 0


def test_check_env_full_as_non_root_fails_with_hint(tmp_path: Path) -> None:
    checker, out = _checker(tmp_path, full=True)
    report = checker.run()
    assert report.exit_code == 1
    assert _status(report, "root checks") == cli.FAIL
    assert "check-env --full" in out.getvalue()


def test_check_env_root_runs_netem_gate(tmp_path: Path) -> None:
    runner = _StubRunner()
    checker, out = _checker(tmp_path, euid=0, runner=runner)
    # skip the netns self-test (needs the real sibling classes and root); test the gate alone
    checker.check_netem_gate()
    assert runner.calls[0] == cli.NETEM_GATE_ADD
    assert runner.calls[1] == cli.NETEM_GATE_DEL
    assert checker._results[-1].status == cli.PASS
    assert "NETEM_OK" in out.getvalue()


def test_check_env_root_netem_gate_failure_is_reported(tmp_path: Path) -> None:
    runner = _StubRunner({cli.NETEM_GATE_ADD: (2, "", 'Error: Specified qdisc kind is unknown.')})
    checker, out = _checker(tmp_path, euid=0, runner=runner)
    checker.check_netem_gate()
    result = checker._results[-1]
    assert result.status == cli.FAIL
    assert "CONFIG_NET_SCH_NETEM" in "\n".join(result.lines)
    assert runner.calls == [cli.NETEM_GATE_ADD]  # no del after a failed add


def test_check_env_lists_groups_when_binary_present(tmp_path: Path) -> None:
    core = tmp_path / "pqbench-core"
    core.write_text("#!/bin/sh\n")
    listing = {
        "schema_version": 1, "pqbench_core_version": "0.1.0", "rustls_version": "0.23.45",
        "provider_name": "aws-lc-rs", "provider_version": "1.18.1",
        "groups": [
            {"name": "X25519MLKEM768", "codepoint": 4588, "codepoint_hex": "0x11ec", "config_name": "hybrid", "available": True},
            {"name": "X25519", "codepoint": 29, "codepoint_hex": "0x001d", "config_name": "classical", "available": True},
            {"name": "MLKEM768", "codepoint": 513, "codepoint_hex": "0x0201", "config_name": "pq_only", "available": True},
        ],
        "configs": [
            {"config_name": "classical", "group": "X25519", "codepoint": 29, "available": True},
            {"config_name": "hybrid", "group": "X25519MLKEM768", "codepoint": 4588, "available": True},
            {"config_name": "pq_only", "group": "MLKEM768", "codepoint": 513, "available": False},
        ],
        "cert_profiles": [
            {"name": "ecdsa_p256", "available": True, "reason": None},
            {"name": "mldsa44", "available": False, "reason": "unsupported algorithm"},
        ],
    }
    runner = _StubRunner({(str(core), "list-groups"): (0, "log line\n" + json.dumps(listing) + "\n", "")})
    cert_root = tmp_path / "certs"
    cert_root.mkdir()
    (cert_root / "manifest.json").write_text(json.dumps({
        "root_in_chain": False,
        "profiles": {
            "ecdsa_p256": {"available": True, "reason": None, "signature_algorithm": "ECDSA_P256_SHA256", "depths": {"1": {}, "2": {}, "3": {}}},
            "mldsa44": {"available": False, "reason": "unsupported algorithm", "depths": {}},
        },
    }))
    checker, out = _checker(tmp_path, runner=runner, core_binary=core, cert_root=cert_root)
    report = checker.run()
    text = out.getvalue()
    assert _status(report, "pqbench-core") == cli.WARN  # pq_only unavailable is data, not failure
    assert "pq_only" in text and "UNAVAILABLE" in text
    assert _status(report, "certificates") == cli.WARN
    assert "ML-DSA certificates unsupported" in text
    assert checker.available_kex() == ["classical", "hybrid"]
    assert checker.available_certs() == ["ecdsa_p256"]
    assert report.exit_code == 0


@pytest.mark.parametrize("missing", ["hybrid", "classical"])
def test_check_env_missing_required_kex_config_fails(tmp_path: Path, missing: str) -> None:
    """SPEC §3.1: X25519 and X25519MLKEM768 are required — their absence is a FAIL (exit 1), not a WARN."""
    core = tmp_path / "pqbench-core"
    core.write_text("#!/bin/sh\n")
    listing = {
        "schema_version": 1, "pqbench_core_version": "0.1.0", "rustls_version": "0.23.40",
        "provider_name": "aws-lc-rs", "provider_version": "1.10.0", "groups": [],
        "configs": [
            {"config_name": name, "group": group, "codepoint": cp, "available": name != missing}
            for name, group, cp in (("classical", "X25519", 29), ("hybrid", "X25519MLKEM768", 4588), ("pq_only", "MLKEM768", 513))
        ],
        "cert_profiles": [{"name": "ecdsa_p256", "available": True, "reason": None}],
    }
    runner = _StubRunner({(str(core), "list-groups"): (0, json.dumps(listing) + "\n", "")})
    checker, out = _checker(tmp_path, runner=runner, core_binary=core)
    report = checker.run()
    text = out.getvalue()
    result = next(r for r in report.results if r.name == "pqbench-core")
    assert result.status == cli.FAIL
    assert missing in result.detail and "REQUIRED" in result.detail
    assert "SPEC §3.1" in text and "only pq_only may be skipped" in text
    assert missing not in checker.available_kex()
    assert report.exit_code == 1


def test_check_env_real_machine_report(capsys: pytest.CaptureFixture[str]) -> None:
    """Non-root check-env on this machine: exit 0/1 deterministically, always with the sudo hint."""
    if os.geteuid() == 0:
        pytest.skip("test assumes a non-root invocation")
    rc = cli.main(["check-env", "--no-loopback"])
    out = capsys.readouterr().out
    assert rc in (0, 1)
    assert "sudo tc qdisc add dev lo root netem delay 10ms" in out
    assert f"sudo {sys.executable} -m pqbench check-env --full" in out
    assert "check-env:" in out
    import shutil  # noqa: PLC0415

    prerequisites = all(shutil.which(t) for t in cli.EnvChecker.REQUIRED_TOOLS)
    if prerequisites and Path("/proc/config.gz").exists():
        with gzip.open("/proc/config.gz", "rt") as fh:
            prerequisites = any(line.startswith("CONFIG_NET_SCH_NETEM=") for line in fh)
    if prerequisites:
        assert rc == 0, out


# --------------------------------------------------------------------------------------------
# OutputOwnership / sudo re-exec
# --------------------------------------------------------------------------------------------


def test_output_ownership_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUDO_UID", "2001")
    monkeypatch.setenv("SUDO_GID", "2002")
    args = Namespace(invoker_uid=1234, invoker_gid=5678, repo_root=tmp_path)
    assert cli.OutputOwnership.from_args_or_env(args) == cli.OutputOwnership(1234, 5678)
    args = Namespace(invoker_uid=None, invoker_gid=None, repo_root=tmp_path)
    assert cli.OutputOwnership.from_args_or_env(args) == cli.OutputOwnership(2001, 2002)
    monkeypatch.delenv("SUDO_UID")
    monkeypatch.delenv("SUDO_GID")
    st = os.stat(tmp_path)
    assert cli.OutputOwnership.from_args_or_env(args) == cli.OutputOwnership(st.st_uid, st.st_gid)


def test_output_ownership_adopt_is_noop_when_not_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if os.geteuid() == 0:
        pytest.skip("runs as non-root only")
    calls: list[tuple[Path, int, int]] = []
    monkeypatch.setattr(os, "chown", lambda p, u, g: calls.append((Path(p), u, g)))
    target = tmp_path / "f"
    target.write_text("x")
    cli.OutputOwnership(1, 1).adopt(target)
    cli.OutputOwnership(1, 1).adopt(tmp_path / "missing")
    cli.OutputOwnership(1, 1).adopt_tree(tmp_path)
    assert calls == []


def test_output_ownership_adopt_as_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int, int]] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda p, u, g: calls.append((str(p), u, g)))
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.pcap").write_text("x")
    me = os.stat(tmp_path).st_uid
    cli.OutputOwnership(me + 1, me + 1).adopt_tree(tmp_path)
    assert {c[0] for c in calls} == {str(tmp_path), str(tmp_path / "sub"), str(tmp_path / "sub" / "a.pcap")}
    calls.clear()
    cli.OutputOwnership(me, os.stat(tmp_path).st_gid).adopt(tmp_path)  # already owned -> no chown
    assert calls == []
    cli.OutputOwnership(me, me).adopt(tmp_path / "does-not-exist")  # never raises


def test_build_sudo_command_shape(tmp_path: Path) -> None:
    cmd = cli.build_sudo_command(["sweep", "--config", "/abs/sweep.yaml"], repo_root=tmp_path, git_commit="deadbeef",
                                 python="/venv/bin/python", uid=1000, gid=1000)
    assert cmd[:6] == ["sudo", "env", "PYTHONUNBUFFERED=1", "/venv/bin/python", "-m", "pqbench"]
    assert cmd[6:9] == ["sweep", "--config", "/abs/sweep.yaml"]
    assert cmd[-9:] == ["--invoker-uid", "1000", "--invoker-gid", "1000", "--repo-root", str(tmp_path),
                        "--git-commit", "deadbeef", "--invoked-via-sudo"]
    # what the root process receives must parse
    args = cli.build_parser().parse_args(cmd[6:])
    assert args.invoked_via_sudo and args.invoker_uid == 1000 and args.git_commit == "deadbeef"


def test_reexec_without_tty_prints_command_and_returns_3(tmp_path: Path) -> None:
    err = io.StringIO()
    args = Namespace(repo_root=tmp_path)
    executed: list[Any] = []
    rc = cli.reexec_with_sudo(args, ["sweep", "--config", "/abs/s.yaml"], git_commit="abc",
                              isatty=lambda fd: False, execvp=lambda f, a: executed.append((f, a)), stderr=err)
    assert rc == cli.EXIT_NO_TTY == 3
    assert executed == []
    text = err.getvalue()
    assert "sudo env PYTHONUNBUFFERED=1" in text and "-m pqbench sweep --config /abs/s.yaml" in text
    assert "--invoked-via-sudo" in text


def test_reexec_with_tty_calls_execvp(tmp_path: Path) -> None:
    err = io.StringIO()
    executed: list[Any] = []
    cli.reexec_with_sudo(Namespace(repo_root=tmp_path), ["smoke"], isatty=lambda fd: True,
                         execvp=lambda f, a: executed.append((f, list(a))), stderr=err)
    assert executed and executed[0][0] == "sudo"
    assert executed[0][1][:3] == ["sudo", "env", "PYTHONUNBUFFERED=1"]


def test_sweep_invocation_argv_roundtrip(tmp_path: Path) -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["sweep", "--config", "configs/sweeps/sweep-smoke.yaml", "--db", "out/x.db", "--seed", "5", "--notes", "hi",
                              "--repo-root", str(tmp_path)])
    inv = cli.SweepInvocation.from_args(args, "sweep")
    assert inv.config_path.is_absolute() and inv.db.is_absolute() and inv.pcap_root.is_absolute()
    assert inv.core_binary == tmp_path / "pqbench-core" / "target" / "release" / "pqbench-core"
    argv = inv.to_argv(seed=99)
    assert argv[0] == "sweep" and "--seed" in argv and argv[argv.index("--seed") + 1] == "99"
    assert "--dry-run" not in argv
    again = cli.SweepInvocation.from_args(parser.parse_args(argv + ["--repo-root", str(tmp_path)]), "sweep")
    assert again.db == inv.db and again.config_path == inv.config_path and again.seed == 99 and again.notes == "hi"


def test_smoke_invocation_defaults(tmp_path: Path) -> None:
    args = cli.build_parser().parse_args(["smoke", "--repo-root", str(tmp_path)])
    inv = cli.SweepInvocation.from_args(args, "smoke")
    assert inv.config_path == tmp_path / "configs/sweeps/sweep-smoke.yaml"
    assert inv.db.name == "smoke.db" and inv.out_dir is not None and inv.out_dir.name == "smoke"
    assert inv.resume is None and inv.dry_run is False
    assert "--out" in inv.to_argv()


def test_repo_paths_and_default_root() -> None:
    root = cli.default_repo_root()
    assert (root / "pqbench" / "cli.py").is_file()
    paths = cli.RepoPaths(root)
    assert paths.core_binary == root / "pqbench-core" / "target" / "release" / "pqbench-core"
    assert paths.cert_root == root / "fixtures" / "certs"
    assert paths.smoke_config == root / "configs/sweeps/sweep-smoke.yaml"


def test_find_cargo_prefers_path(tmp_path: Path) -> None:
    assert cli.find_cargo(lambda n: "/usr/bin/cargo", tmp_path) == "/usr/bin/cargo"
    assert cli.find_cargo(lambda n: None, tmp_path) is None
    (tmp_path / ".cargo" / "bin").mkdir(parents=True)
    (tmp_path / ".cargo" / "bin" / "cargo").write_text("")
    assert cli.find_cargo(lambda n: None, tmp_path) == str(tmp_path / ".cargo" / "bin" / "cargo")


def test_construct_filters_unknown_fields() -> None:
    @dataclass(frozen=True)
    class Point:
        x: int
        y: int = 0

    assert cli._construct(Point, x=1, y=2, z=3) == Point(1, 2)


# --------------------------------------------------------------------------------------------
# Subcommands that need siblings
# --------------------------------------------------------------------------------------------


def _skip_unless_importable(*modules: str) -> None:
    """Every sibling module has landed: an import error here is a real failure, not a reason to skip."""
    for module in modules:
        importlib.import_module(module)


def _fake_core_and_certs(tmp_path: Path, *, rustls_version: str = "0.23.45",
                         unavailable_kex: Sequence[str] = ()) -> tuple[Path, Path]:
    """An executable stand-in answering `list-groups`, plus a manifest with ecdsa_p256 only.

    Calling it again with another ``rustls_version`` rewrites the stand-in in place — the equivalent
    of ``make build-core`` between two invocations of the same run. ``unavailable_kex`` names configs
    the pretend provider does not offer (a build against an older rustls/aws-lc-rs).
    """
    listing = {
        "schema_version": 1, "pqbench_core_version": "0.1.0", "rustls_version": rustls_version,
        "provider_name": "aws-lc-rs", "provider_version": "1.18.1", "groups": [],
        "configs": [
            {"config_name": "classical", "group": "X25519", "codepoint": 29, "available": "classical" not in unavailable_kex},
            {"config_name": "hybrid", "group": "X25519MLKEM768", "codepoint": 4588, "available": "hybrid" not in unavailable_kex},
            {"config_name": "pq_only", "group": "MLKEM768", "codepoint": 513, "available": "pq_only" not in unavailable_kex},
        ],
        "cert_profiles": [{"name": "ecdsa_p256", "available": True, "reason": None},
                          {"name": "mldsa44", "available": True, "reason": None}],
    }
    core = tmp_path / "fake-core"
    core.write_text("#!/bin/sh\ncase \"$1\" in list-groups) printf '%s\\n' '" + json.dumps(listing) + "';; *) exit 2;; esac\n")
    core.chmod(0o755)
    cert_root = tmp_path / "certs"
    cert_root.mkdir(exist_ok=True)
    (cert_root / "manifest.json").write_text(json.dumps({
        "root_in_chain": False,
        "profiles": {"ecdsa_p256": {"available": True, "reason": None, "depths": {"1": {}}},
                     "mldsa44": {"available": False, "reason": "synthetic", "depths": {}}},
    }))
    return core, cert_root


def test_sweep_dry_run_prints_plan_size_and_estimate(repo_root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_unless_importable("pqbench.sweep", "pqbench.environment", "pqbench.commands", "pqbench.profiles")
    rc = cli.main(["sweep", "--config", str(repo_root / "configs/sweeps/sweep-smoke.yaml"), "--dry-run", "--seed", "1",
                   "--db", str(tmp_path / "x.db"), "--cert-root", str(tmp_path / "no-certs"),
                   "--core", str(tmp_path / "no-core")])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "plan: 30 trials" in captured.out
    assert "estimated duration:" in captured.out
    assert "first 10 trials" in captured.out
    assert "dry run: nothing executed" in captured.out
    assert "seed 1" in captured.out


def test_sweep_dry_run_default_grid_is_15000(repo_root: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_unless_importable("pqbench.sweep", "pqbench.environment", "pqbench.commands", "pqbench.profiles")
    rc = cli.main(["sweep", "--config", str(repo_root / "sweep.yaml"), "--dry-run", "--seed", "1",
                   "--cert-root", str(tmp_path / "no-certs"), "--core", str(tmp_path / "no-core")])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "plan: 15000 trials" in captured.out


def test_sweep_missing_config_is_config_error(tmp_path: Path) -> None:
    _skip_unless_importable("pqbench.sweep", "pqbench.environment", "pqbench.commands")
    assert cli.main(["sweep", "--config", str(tmp_path / "nope.yaml"), "--dry-run"]) == 2


def test_sweep_without_tty_returns_3(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                     capsys: pytest.CaptureFixture[str]) -> None:
    _skip_unless_importable("pqbench.sweep", "pqbench.environment", "pqbench.commands", "pqbench.profiles")
    if os.geteuid() == 0:
        pytest.skip("runs as non-root only")
    monkeypatch.setattr(os, "isatty", lambda fd: False)
    monkeypatch.setattr(os, "execvp", lambda f, a: pytest.fail("execvp must not be called without a TTY"))
    core, cert_root = _fake_core_and_certs(tmp_path)
    rc = cli.main(["sweep", "--config", str(repo_root / "configs/sweeps/sweep-smoke.yaml"), "--seed", "3", "--db", str(tmp_path / "d" / "x.db"),
                   "--pcap-dir", str(tmp_path / "runs"), "--cert-root", str(cert_root), "--core", str(core)])
    captured = capsys.readouterr()
    assert rc == 3, captured.err
    assert "sudo env PYTHONUNBUFFERED=1" in captured.err
    assert "--seed 3" in captured.err  # the plan seed is pinned before escalating
    assert (tmp_path / "d").is_dir() and (tmp_path / "runs").is_dir()  # user-owned output dirs created first


def test_init_db_and_list_runs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_unless_importable("pqbench.storage.repository")
    db = tmp_path / "r.db"
    assert cli.main(["init-db", "--db", str(db)]) == 0
    assert db.is_file()
    spec_spelling = tmp_path / "spec.db"
    assert cli.main(["init-db", "--path", str(spec_spelling)]) == 0  # SPEC §5 lists `init-db [--path]`
    assert spec_spelling.is_file()
    assert cli.main(["list-runs", "--db", str(db)]) == 0
    assert "no runs" in capsys.readouterr().out
    assert cli.main(["list-runs", "--db", str(tmp_path / "absent.db")]) == 2


def test_migrate_db_upgrades_a_v3_database_explicitly(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_unless_importable("pqbench.storage.repository")
    from tests.test_storage import write_v3_database

    db = write_v3_database(tmp_path / "old.db")
    assert cli.main(["migrate-db", "--db", str(db), "--dry-run"]) == 0
    assert "schema version 3, would migrate to 13" in capsys.readouterr().out
    assert cli.main(["migrate-db", "--db", str(db)]) == 0
    assert "schema version 3 -> 13" in capsys.readouterr().out
    assert cli.main(["migrate-db", "--db", str(db)]) == 0
    assert "nothing to do" in capsys.readouterr().out
    assert cli.main(["migrate-db", "--db", str(tmp_path / "absent.db")]) == 2
    assert cli.main(["migrate-db"]) == 2  # --db is required: no silent results.db default


def test_analyse_on_synthetic_db(synthetic_populated_db: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_unless_importable("pqbench.analysis.plots")
    out = tmp_path / "figs"
    rc = cli.main(["analyse", "--run-id", "1", "--db", str(synthetic_populated_db), "--out", str(out)])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert (out / "fig1_handshake_vs_latency.png").is_file()
    assert len(list(out.glob("*.csv"))) == 5


def test_list_runs_on_synthetic_db(synthetic_populated_db: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(["list-runs", "--db", str(synthetic_populated_db)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "finished" in out and " 72 " in out  # 3 profiles x 2 kex x 12 reps


def test_write_calibration_from_synthetic_db(synthetic_populated_db: Path, tmp_path: Path) -> None:
    storage = importlib.import_module("pqbench.storage.repository")
    target = tmp_path / "cal.json"
    with storage.ResultRepository(synthetic_populated_db) as repo:
        written = cli.write_calibration(repo, 1, [target], None)
    assert written == [target]
    payload = json.loads(target.read_text())
    assert payload["source_run_id"] == 1
    assert payload["fixed_s"] == pytest.approx(0.35, rel=0.05)
    assert set(payload["cells"]) == {"classical|ecdsa_p256|1", "hybrid|ecdsa_p256|1"}
    assert payload["cells"]["hybrid|ecdsa_p256|1"]["data_frames"] == 9


def test_write_calibration_without_capture_data_stays_loadable(tmp_path: Path) -> None:
    """A cell with no capture_ok trial must not make SweepPlanner.load_calibration reject the whole file."""
    sweep = importlib.import_module("pqbench.sweep")

    @dataclass
    class _Row:
        kex_group: str
        cert_profile: str
        chain_depth: int = 1
        loss_pct: float = 0.0
        wall_clock_ns: int | None = 1_350_000_000
        total_ns: int | None = 1_000_000_000
        server_flight_bytes: int | None = 2400
        capture_ok: bool | None = True
        data_packet_count_c2s: int | None = 4
        data_packet_count_s2c: int | None = 5

    class _Repo:
        def __init__(self, rows: list[_Row]) -> None:
            self.rows = rows

        def fetch_trials(self, run_id: int, *, include_warmup: bool = False, only_success: bool = False) -> list[_Row]:
            return list(self.rows)

    rows = [
        _Row("hybrid", "ecdsa_p256"),
        # tcpdump never started for this cell: no packet counts at all, flight bytes still measured
        _Row("classical", "ecdsa_p256", server_flight_bytes=1300, capture_ok=False,
             data_packet_count_c2s=None, data_packet_count_s2c=None),
    ]
    target = tmp_path / "cal.json"
    assert cli.write_calibration(_Repo(rows), 7, [target], None) == [target]
    payload = json.loads(target.read_text())
    assert all("data_frames" in cell for cell in payload["cells"].values())
    loaded = sweep.SweepPlanner.load_calibration(target)
    assert loaded is not None, "the smoke-derived calibration must be accepted by the sweep planner"
    fixed_s, cells = loaded
    assert fixed_s == pytest.approx(0.35)
    assert cells[("hybrid", "ecdsa_p256", 1)] == sweep.CellProfile(9, 2400, 0.002)
    default = sweep.DEFAULT_CELL_PROFILES[("classical", "ecdsa_p256", 1)]
    assert cells[("classical", "ecdsa_p256", 1)] == sweep.CellProfile(default.data_frames, 1300, 0.002)

    # no loss-free successful trial with a wall-clock timing: nothing is written (a null fixed_s
    # would make load_calibration reject the file, losing the cells too)
    absent = tmp_path / "none.json"
    assert cli.write_calibration(_Repo([_Row("hybrid", "ecdsa_p256", wall_clock_ns=None)]), 8, [absent], None) == []
    assert not absent.exists()


def _env_info(**overrides: Any) -> Any:
    environment = importlib.import_module("pqbench.environment")
    values: dict[str, Any] = dict(
        git_commit="abc123", rustls_version="0.23.45", provider_name="aws-lc-rs", provider_version="1.18.1",
        pqbench_core_version="0.1.0", kex_available={"classical": True, "hybrid": True, "pq_only": True},
        cert_profiles_available={"ecdsa_p256": True, "mldsa44": True},
        cert_profiles_reason={"ecdsa_p256": None, "mldsa44": None}, kernel_version="6.18.33.2-microsoft-standard-WSL2",
        wsl_version="Linux version 6.18.33.2-microsoft-standard-WSL2", cpu_model="13th Gen Intel(R) Core(TM) i9-13900F",
        cpu_count=32, ac_power="unknown", python_version="3.14.4", initcwnd=10, tcpdump_version="tcpdump version 4.99.6",
        iproute2_version="ip utility, iproute2-6.19", ethtool_version="ethtool version 6.19", hostname="wsl",
        captured_at="2026-09-20T00:00:00Z",
    )
    values.update(overrides)
    return environment.EnvironmentInfo(**values)


def test_environment_drift_classifies_fields() -> None:
    stored = _env_info()
    assert cli.environment_drift(stored, _env_info()) == ([], [])
    # never compared: they differ on every resume
    assert cli.environment_drift(stored, _env_info(captured_at="2027-01-01T00:00:00Z", hostname="elsewhere")) == ([], [])
    # hard vs soft
    hard, soft = cli.environment_drift(stored, _env_info(rustls_version="0.23.46", ac_power="ac", python_version="3.14.5"))
    assert hard == ["rustls_version: '0.23.45' -> '0.23.46'"]
    assert soft == ["ac_power: 'unknown' -> 'ac'", "python_version: '3.14.4' -> '3.14.5'"]
    hard, _ = cli.environment_drift(
        stored, _env_info(kex_available={"classical": True, "hybrid": True, "pq_only": False}, initcwnd=20, kernel_version="6.19")
    )
    assert [entry.split(":")[0] for entry in hard] == ["kernel_version", "kex_available", "initcwnd"]
    # git: the SHA is strict, a bare -dirty flip is soft (an unrelated README edit must not block resume)
    hard, soft = cli.environment_drift(stored, _env_info(git_commit="abc123-dirty"))
    assert hard == [] and soft == ["git_commit: 'abc123' -> 'abc123-dirty'"]
    hard, soft = cli.environment_drift(_env_info(git_commit="abc123-dirty"), _env_info(git_commit="abc123"))
    assert hard == [] and len(soft) == 1
    hard, _ = cli.environment_drift(stored, _env_info(git_commit="def456"))
    assert hard == ["git_commit: 'abc123' -> 'def456'"]
    hard, _ = cli.environment_drift(stored, _env_info(git_commit="uncommitted"))
    assert hard == ["git_commit: 'abc123' -> 'uncommitted'"]


def test_sweep_invocation_forwards_allow_env_drift_only_with_resume() -> None:
    parser = cli.build_parser()
    inv = cli.SweepInvocation.from_args(parser.parse_args(["sweep", "--config", "x.yaml", "--resume", "--allow-env-drift"]), "sweep")
    assert inv.allow_env_drift is True
    argv = inv.to_argv()
    assert "--allow-env-drift" in argv and argv.index("--allow-env-drift") == argv.index("--resume") + 2
    inv = cli.SweepInvocation.from_args(parser.parse_args(["sweep", "--config", "x.yaml", "--allow-env-drift"]), "sweep")
    assert "--allow-env-drift" not in inv.to_argv()  # meaningless without --resume
    smoke = cli.SweepInvocation.from_args(parser.parse_args(["smoke"]), "smoke")
    assert smoke.allow_env_drift is False


def test_generate_certs_without_binary_is_config_error(tmp_path: Path) -> None:
    assert cli.main(["generate-certs", "--core", str(tmp_path / "nope"), "--out", str(tmp_path / "certs")]) == 2


def test_build_core_refuses_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["build-core"]) == 2


def test_determine_availability_drops_unavailable(tmp_path: Path) -> None:
    profiles = importlib.import_module("pqbench.profiles") if importlib.util.find_spec("pqbench.profiles") else None
    if profiles is None:
        pytest.skip("pqbench.profiles missing")
    config = Namespace(kex_configs=[profiles.KexConfig.CLASSICAL, profiles.KexConfig.HYBRID, profiles.KexConfig.PQ_ONLY],
                       cert_profiles=[profiles.CertProfile.ECDSA_P256, profiles.CertProfile.MLDSA44])
    env = Namespace(kex_available={"classical": True, "hybrid": True, "pq_only": False})
    manifest = {"profiles": {"ecdsa_p256": {"available": True, "reason": None},
                             "mldsa44": {"available": False, "reason": "probe failed"}}}
    avail = cli.determine_availability(env, manifest, config, dry_run=False)
    assert avail.kex == ("classical", "hybrid")
    assert avail.certs == ("ecdsa_p256",)
    assert json.loads(avail.cert_profiles_json)["mldsa44"] == {"available": False, "reason": "probe failed"}
    assert any("pq_only" in n for n in avail.notes) and any("probe failed" in n for n in avail.notes)
    # without the binary a real sweep is refused, a dry run assumes everything
    with pytest.raises(cli.CliError):
        cli.determine_availability(Namespace(kex_available={}), manifest, config, dry_run=False)
    assumed = cli.determine_availability(Namespace(kex_available={}), None, config, dry_run=True)
    assert assumed.kex == ("classical", "hybrid", "pq_only") and assumed.certs == ("ecdsa_p256", "mldsa44")


def test_determine_availability_required_kex_missing_is_a_config_error() -> None:
    """SPEC §3.1: only pq_only may be recorded-and-skipped; a missing classical/hybrid is fatal (exit 2)."""
    profiles = importlib.import_module("pqbench.profiles")
    manifest = {"profiles": {"ecdsa_p256": {"available": True, "reason": None}}}
    full_grid = Namespace(kex_configs=[profiles.KexConfig.CLASSICAL, profiles.KexConfig.HYBRID, profiles.KexConfig.PQ_ONLY],
                          cert_profiles=[profiles.CertProfile.ECDSA_P256])
    assert cli.REQUIRED_KEX_CONFIGS == {"classical", "hybrid"}
    for missing in ("hybrid", "classical"):
        env = Namespace(kex_available={"classical": True, "hybrid": True, "pq_only": True, missing: False})
        for dry_run in (False, True):  # a dry run of a plan that could never run is refused just as loudly
            with pytest.raises(cli.CliError) as info:
                cli.determine_availability(env, manifest, full_grid, dry_run=dry_run)
            assert info.value.exit_code == cli.EXIT_CONFIG
            assert missing in str(info.value) and "SPEC §3.1" in str(info.value)
    # both required groups missing: both are named
    env = Namespace(kex_available={"classical": False, "hybrid": False, "pq_only": True})
    with pytest.raises(cli.CliError, match="classical, hybrid"):
        cli.determine_availability(env, manifest, full_grid, dry_run=False)
    # a required group that is NOT in the grid is nobody's business: a classical-only study on such a build runs
    classical_only = Namespace(kex_configs=[profiles.KexConfig.CLASSICAL], cert_profiles=[profiles.CertProfile.ECDSA_P256])
    env = Namespace(kex_available={"classical": True, "hybrid": False, "pq_only": False})
    avail = cli.determine_availability(env, manifest, classical_only, dry_run=False)
    assert avail.kex == ("classical",) and avail.notes == ()
    # pq_only keeps the SPEC's record-and-proceed path
    env = Namespace(kex_available={"classical": True, "hybrid": True, "pq_only": False})
    avail = cli.determine_availability(env, manifest, full_grid, dry_run=False)
    assert avail.kex == ("classical", "hybrid") and avail.notes == ("kex dropped (unavailable in provider): pq_only",)


# --------------------------------------------------------------------------------------------
# Root branch of sweep/smoke: euid faked, SweepExecutor stubbed, no namespace/tc/tcpdump touched
# --------------------------------------------------------------------------------------------


class _StubExecutor:
    """Stands in for ``pqbench.sweep.SweepExecutor``: records the wiring and marks the run finished."""

    instances: list[_StubExecutor] = []

    def __init__(self, repository: Any, trial_runner_factory: Any, namespace_factory: Any, netem_factory: Any,
                 rtt_verifier_factory: Any, *, config: Any, environment: Any, pcap_dir: Path, progress: Any = None,
                 max_consecutive_config_failures: int = 3, capture_failure_abort_fraction: float = 0.05,
                 on_trial_stored: Any = None, tc_factory: Any = None,
                 competing_factory: Any = None) -> None:
        self.repository = repository
        self.factories = (trial_runner_factory, namespace_factory, netem_factory, rtt_verifier_factory)
        self.tc_factory = tc_factory
        self.config = config
        self.environment = environment
        self.pcap_dir = Path(pcap_dir)
        self.progress = progress
        self.on_trial_stored = on_trial_stored
        self.calls: list[tuple[int, bool, int]] = []
        _StubExecutor.instances.append(self)

    def execute(self, plan: Sequence[Any], run_id: int, *, resume: bool = False) -> Any:
        sweep = importlib.import_module("pqbench.sweep")
        self.calls.append((run_id, resume, len(plan)))
        if self.progress is not None:
            self.progress(f"stub executor: {len(plan)} trials")
        self.repository.finish_run(run_id, status="finished")
        return sweep.SweepResult(run_id=run_id, executed=len(plan), skipped=0, failed=0, aborted_reason=None)


def _fake_root(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, int, int]]:
    """Pretend to be root without being root: euid 0, ``chown`` recorded instead of performed."""
    _skip_unless_importable("pqbench.sweep", "pqbench.environment", "pqbench.commands", "pqbench.profiles",
                            "pqbench.storage.repository", "pqbench.storage.models", "pqbench.netns", "pqbench.runner")
    chowns: list[tuple[str, int, int]] = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda p, u, g: chowns.append((str(p), u, g)))
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.delenv("SUDO_GID", raising=False)
    monkeypatch.setattr("pqbench.sweep.SweepExecutor", _StubExecutor)
    _StubExecutor.instances.clear()
    return chowns


def _root_argv(command: str, repo_root: Path, tmp_path: Path, core: Path, cert_root: Path, *extra: str,
               config: Path | None = None) -> list[str]:
    """What the root process receives after ``reexec_with_sudo`` (absolute paths, hidden options set)."""
    db = tmp_path / ("smoke.db" if command == "smoke" else "out/r.db")
    return [command, "--config", str(config or repo_root / "configs/sweeps/sweep-smoke.yaml"), "--db", str(db),
            "--pcap-dir", str(tmp_path / "runs"), "--cert-root", str(cert_root), "--core", str(core),
            "--repo-root", str(tmp_path), "--seed", "3", "--invoker-uid", "4321", "--invoker-gid", "4322",
            "--git-commit", "cafebabe", "--invoked-via-sudo", *extra]


def test_sweep_as_root_creates_run_and_wires_executor(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    chowns = _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root))
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "run 1 created in" in captured.out and "run 1 finished" in captured.out
    assert captured.err == ""  # smoke grid asks only for ecdsa_p256, so nothing is dropped and no note is printed
    executor = _StubExecutor.instances[-1]
    assert executor.calls == [(1, False, 30)]
    assert executor.pcap_dir == tmp_path / "runs" / "1" / "pcaps" and executor.pcap_dir.is_dir()
    assert executor.on_trial_stored is not None and executor.progress is not None
    assert all(callable(f) for f in executor.factories)
    sweep = importlib.import_module("pqbench.sweep")
    storage = importlib.import_module("pqbench.storage.repository")
    assert isinstance(executor.config, sweep.SweepConfig)
    with storage.ResultRepository(tmp_path / "out" / "r.db") as repo:
        run = repo.get_run(1)
    assert run.status == "finished" and run.plan_seed == 3
    assert run.sweep_config_json == sweep.SweepConfig.load(repo_root / "configs/sweeps/sweep-smoke.yaml").to_json()
    assert json.loads(run.cert_profiles_json)["mldsa44"] == {"available": False, "reason": "synthetic"}
    assert run.git_commit == "cafebabe"  # forwarded through --git-commit (git refuses to run as root in a user repo)
    assert run.warmup_count == 1 and run.repetitions == 5 and run.pqbench_version == __version__
    assert "tcp_metrics_policy=flush_per_trial" in run.notes and run.notes.startswith("smoke")
    assert json.loads(run.environment_json)["git_commit"] == "cafebabe"
    # the smoke grid captures (pcap: true): the metadata names the tap and says nothing about pcap being off
    assert run.capture_point == "veth-c-post-qdisc" and "pcap=off" not in run.notes
    assert "pcap=True capture_packets=True" in captured.out
    # everything root created is handed back to the invoker named by the hidden options
    assert (str(tmp_path / "out" / "r.db"), 4321, 4322) in chowns
    assert (str(tmp_path / "runs" / "1" / "pcaps"), 4321, 4322) in chowns


def test_sweep_as_root_pcap_off_records_capture_point_none(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
    """DESIGN §13.23: with `pcap: false` no tcpdump runs, so runs.capture_point must say 'none' (and notes why)."""
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    no_pcap = tmp_path / "no-pcap.yaml"
    no_pcap.write_text((repo_root / "configs/sweeps/sweep-smoke.yaml").read_text()
                       .replace("pcap: true", "pcap: false").replace("capture_packets: true", "capture_packets: false"))
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root, config=no_pcap))
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "pcap=False capture_packets=False" in captured.out
    storage = importlib.import_module("pqbench.storage.repository")
    sweep = importlib.import_module("pqbench.sweep")
    with storage.ResultRepository(tmp_path / "out" / "r.db") as repo:
        run = repo.get_run(1)
    assert run.capture_point == "none"
    assert "pcap=off" in run.notes and "packet-level trials columns NULL" in run.notes
    assert run.notes.startswith("smoke") and "tcp_metrics_policy=flush_per_trial" in run.notes
    cfg = sweep.SweepConfig.load(no_pcap)
    assert cfg.pcap is False and cfg.capture_packets is False
    assert run.sweep_config_json == cfg.to_json()  # the stored YAML agrees with the metadata
    assert _StubExecutor.instances[-1].config.pcap is False  # the executor got the same decision


def test_sweep_refuses_when_required_kex_config_is_unavailable(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              capsys: pytest.CaptureFixture[str]) -> None:
    """SPEC §3.1: a provider build without X25519MLKEM768 must not quietly run a classical-only sweep."""
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path, unavailable_kex=("hybrid",))
    db = tmp_path / "out" / "r.db"
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root))
    captured = capsys.readouterr()
    assert rc == 2
    assert "required kex config(s) unavailable in the linked provider: hybrid" in captured.err
    assert "SPEC §3.1" in captured.err and "pq_only may be skipped" in captured.err
    assert "plan:" not in captured.out and not db.exists()  # refused before planning, before any run row
    assert _StubExecutor.instances == []
    # the same refusal as the invoking user on a dry run (no root, no sudo involved)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    rc = cli.main(["sweep", "--config", str(repo_root / "configs/sweeps/sweep-smoke.yaml"), "--dry-run", "--seed", "1", "--db", str(db),
                   "--cert-root", str(cert_root), "--core", str(core), "--repo-root", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 2 and "hybrid" in captured.err and "dry run" not in captured.out
    # pq_only missing stays the SPEC's record-and-proceed case: the smoke grid does not even ask for it
    _fake_core_and_certs(tmp_path, unavailable_kex=("pq_only",))
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root)) == 0
    assert _StubExecutor.instances[-1].calls == [(1, False, 30)]


def test_sweep_resume_as_root_reuses_run_and_validates(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    storage = importlib.import_module("pqbench.storage.repository")
    argv = _root_argv("sweep", repo_root, tmp_path, core, cert_root)
    db = tmp_path / "out" / "r.db"
    assert cli.main(argv) == 0

    def abort_run() -> None:
        with storage.ResultRepository(db) as repo:
            repo.finish_run(1, status="aborted")

    abort_run()
    capsys.readouterr()
    rc = cli.main(argv + ["--resume", "1"])
    assert rc == 0 and "resuming run 1 (seed 3)" in capsys.readouterr().out
    assert _StubExecutor.instances[-1].calls == [(1, True, 30)]
    with storage.ResultRepository(db) as repo:
        assert repo.count_trials(1) == 0 and repo.get_run(1).status == "finished"  # same run_id, no second run
        assert len(repo.list_runs()) == 1
    # bare --resume picks the most recent unfinished run
    abort_run()
    assert cli.main(argv + ["--resume"]) == 0
    assert _StubExecutor.instances[-1].calls == [(1, True, 30)]
    # a different seed or a different YAML is refused
    abort_run()
    capsys.readouterr()
    bad_seed = list(argv)
    bad_seed[bad_seed.index("--seed") + 1] = "4"
    assert cli.main(bad_seed + ["--resume", "1"]) == 2
    assert "differs from the stored plan seed" in capsys.readouterr().err
    altered = tmp_path / "altered.yaml"
    altered.write_text((repo_root / "configs/sweeps/sweep-smoke.yaml").read_text().replace("repetitions: 5", "repetitions: 6"))
    assert cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root, "--resume", "1", config=altered)) == 2
    assert "differs from the stored sweep configuration" in capsys.readouterr().err
    # nothing to resume once every run is finished
    with storage.ResultRepository(db) as repo:
        repo.finish_run(1, status="finished")
    assert cli.main(argv + ["--resume"]) == 2
    assert "no unfinished run" in capsys.readouterr().err
    assert len(_StubExecutor.instances) == 3  # the three refusals never reached the executor


def test_smoke_as_root_runs_sweep_then_renders_figures(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    _skip_unless_importable("pqbench.analysis.plots")
    chowns = _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    figs = tmp_path / "figs"
    rc = cli.main(_root_argv("smoke", repo_root, tmp_path, core, cert_root, "--out", str(figs)))
    captured = capsys.readouterr()
    assert rc == 0, captured.err + captured.out
    assert _StubExecutor.instances[-1].calls == [(1, False, 30)]
    assert (figs / "fig1_handshake_vs_latency.png").is_file()
    assert len(list(figs.glob("*.csv"))) == 5 and len(list(figs.glob("*.svg"))) == 5
    assert "smoke test PASSED" in captured.out
    assert (str(figs / "fig1_handshake_vs_latency.png"), 4321, 4322) in chowns  # figures handed back too
    assert not (tmp_path / "smoke.db.calibration.json").exists()  # no trials -> nothing to calibrate from


def test_sweep_resume_refuses_environment_drift_unless_allowed(repo_root: Path, tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    storage = importlib.import_module("pqbench.storage.repository")
    argv = _root_argv("sweep", repo_root, tmp_path, core, cert_root)
    db = tmp_path / "out" / "r.db"
    assert cli.main(argv) == 0

    def abort_run() -> None:
        with storage.ResultRepository(db) as repo:
            repo.finish_run(1, status="aborted")

    def run_row() -> Any:
        with storage.ResultRepository(db) as repo:
            assert len(repo.list_runs()) == 1  # never a second run
            return repo.get_run(1)

    # `make build-core` in between: list-groups now reports another rustls -> hard drift, refused (exit 2)
    abort_run()
    capsys.readouterr()
    _fake_core_and_certs(tmp_path, rustls_version="0.23.46")
    assert cli.main(argv + ["--resume", "1"]) == 2
    err = capsys.readouterr().err
    assert "environment differs from the one the run was started in" in err
    assert "rustls_version: '0.23.45' -> '0.23.46'" in err and "--allow-env-drift" in err
    assert len(_StubExecutor.instances) == 1  # the refusal never reached the executor
    assert run_row().status == "aborted" and "environment drift" not in run_row().notes

    # the escape hatch continues the same run_id and records the drift in runs.notes
    rc = cli.main(argv + ["--resume", "1", "--allow-env-drift"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "resuming run 1 (seed 3)" in captured.out
    assert "environment drift recorded in runs.notes" in captured.err
    assert _StubExecutor.instances[-1].calls == [(1, True, 30)]
    run = run_row()
    assert run.status == "finished"
    assert run.notes.startswith("smoke") and "\nresumed 20" in run.notes
    assert "with environment drift: rustls_version: '0.23.45' -> '0.23.46'" in run.notes
    assert run.rustls_version == "0.23.45"  # the row keeps the original environment; the note tells the rest
    assert json.loads(run.environment_json)["rustls_version"] == "0.23.45"

    # a bare -dirty flip of the git commit is soft: no flag needed, still noted
    abort_run()
    _fake_core_and_certs(tmp_path)  # original core again, so the only difference is the dirty flag
    dirty = list(argv)
    dirty[dirty.index("--git-commit") + 1] = "cafebabe-dirty"
    capsys.readouterr()
    assert cli.main(dirty + ["--resume", "1"]) == 0
    assert "git_commit: 'cafebabe' -> 'cafebabe-dirty'" in capsys.readouterr().err
    notes = run_row().notes
    assert notes.count("\nresumed ") == 2 and "git_commit: 'cafebabe' -> 'cafebabe-dirty'" in notes


def test_sweep_resume_precheck_as_user_refuses_env_drift_before_sudo(repo_root: Path, tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch,
                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    """The pre-exec check (as the invoking user) applies the same environment rule, before any sudo prompt."""
    real_geteuid = os.geteuid
    if real_geteuid() == 0:
        pytest.skip("runs as non-root only")
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    storage = importlib.import_module("pqbench.storage.repository")
    db = tmp_path / "out" / "r.db"
    assert cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root)) == 0
    with storage.ResultRepository(db) as repo:
        repo.finish_run(1, status="aborted")

    # back to the real (non-root) euid; sudo must never be attempted from here on
    monkeypatch.setattr(os, "geteuid", real_geteuid)
    monkeypatch.setattr(os, "isatty", lambda fd: False)
    monkeypatch.setattr(os, "execvp", lambda f, a: pytest.fail("execvp must not be called"))
    _fake_core_and_certs(tmp_path, rustls_version="0.23.46")
    user_argv = ["sweep", "--config", str(repo_root / "configs/sweeps/sweep-smoke.yaml"), "--db", str(db), "--pcap-dir", str(tmp_path / "runs"),
                 "--cert-root", str(cert_root), "--core", str(core), "--repo-root", str(tmp_path), "--seed", "3",
                 "--git-commit", "cafebabe", "--resume", "1"]
    capsys.readouterr()
    assert cli.main(user_argv) == 2
    err = capsys.readouterr().err
    assert "environment differs" in err and "rustls_version: '0.23.45' -> '0.23.46'" in err
    assert "sudo" not in err
    # with the escape hatch the pre-check passes and the flag travels to the root command (no TTY here -> exit 3)
    assert cli.main(user_argv + ["--allow-env-drift"]) == 3
    err = capsys.readouterr().err
    assert "sudo env PYTHONUNBUFFERED=1" in err and "--resume 1 --allow-env-drift" in err
    assert len(_StubExecutor.instances) == 1  # only the initial (fake-root) run reached the executor


# --------------------------------------------------------------------------------------------
# watch (live read-only dashboard, DESIGN §13.28)
# --------------------------------------------------------------------------------------------


WATCH_URL_RE = re.compile(r"http://127\.0\.0\.1:(\d+)")


def _skip_without_dashboard() -> None:
    pytest.importorskip("pqbench.dashboard", reason="the dashboard package is not importable")


def test_watch_help_mentions_the_demo_and_hides_exit_after(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["watch", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--demo" in out and "--refresh" in out and "--once" in out
    assert "--exit-after" not in out  # hidden test hook


def test_watch_rejects_a_too_small_refresh(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["watch", "--refresh", "0.1"]) == 2
    assert "--refresh must be >= 0.5" in capsys.readouterr().err


def test_watch_rejects_a_non_positive_demo_rate(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["watch", "--demo", "--demo-rate", "0"]) == 2
    assert "--demo-rate must be > 0" in capsys.readouterr().err


@pytest.mark.parametrize("port", ["70000", "-1"])
def test_watch_rejects_a_port_outside_the_tcp_range(port: str, capsys: pytest.CaptureFixture[str]) -> None:
    # Validated with the other usage checks: an out-of-range port must never reach socket.bind()
    # (where it would surface as an OverflowError traceback with exit 1).
    assert cli.main(["watch", "--port", port]) == 2
    err = capsys.readouterr().err
    assert f"--port must be 0-{cli.WATCH_MAX_PORT}" in err and port in err


def test_watch_reports_a_busy_port_as_a_configuration_error(tmp_path: Path,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        port = taken.getsockname()[1]
        assert cli.main(["watch", "--db", str(tmp_path / "none.db"), "--port", str(port),
                         "--exit-after", "0.3"]) == 2
    err = capsys.readouterr().err
    assert f"cannot serve on 127.0.0.1:{port}" in err
    assert "--port 0" in err  # the message says how to get out of it


def test_watch_refuses_to_run_as_root(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cli.main(["watch"]) == 2
    assert "as your normal user" in capsys.readouterr().err
    assert "watch" not in cli.ROOT_REQUIRED


def test_watch_demo_refuses_an_existing_database(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = tmp_path / "results.db"
    db.write_bytes(b"")
    assert cli.main(["watch", "--demo", "--db", str(db)]) == 2
    assert "refuses to write into the existing" in capsys.readouterr().err


def test_watch_demo_once_prints_one_complete_state(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    config = tmp_path / "demo.yaml"
    config.write_text(
        "latencies_ms: [0, 20, 100]\nlosses_pct: [0]\nkex_configs: [classical, hybrid, pq_only]\n"
        "cert_profiles: [ecdsa_p256]\nchain_depths: [1]\nrepetitions: 3\nwarmup: 1\n",
        encoding="utf-8",
    )
    db = tmp_path / "demo.db"
    assert cli.main(["watch", "--demo", "--once", "--db", str(db), "--demo-config", str(config)]) == 0
    out = capsys.readouterr().out
    state = json.loads(out)
    assert set(state) == {"run", "progress", "emulation", "cells", "bytes", "feed", "server", "boundary"}
    assert state["progress"]["done"] == state["progress"]["planned_total"] == 27
    assert state["progress"]["percent"] == 100.0
    assert state["run"]["status"] == "finished"
    assert state["server"]["db_state"] == "ok" and state["server"]["db_path"] == str(db)
    assert db.is_file()  # the demo wrote its own database, nothing else


def test_watch_demo_config_failures_are_configuration_errors(tmp_path: Path,
                                                             capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    missing = tmp_path / "nosuch.yaml"
    assert cli.main(["watch", "--demo", "--once", "--db", str(tmp_path / "a.db"),
                     "--demo-config", str(missing)]) == 2
    assert str(missing) in capsys.readouterr().err
    bad = tmp_path / "bad.yaml"
    bad.write_text("latencies_ms: [0]\nbogus_key: 1\n", encoding="utf-8")
    assert cli.main(["watch", "--demo", "--once", "--db", str(tmp_path / "b.db"),
                     "--demo-config", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "bogus_key" in err and str(bad) in err


def test_watch_once_on_a_missing_database_reports_waiting(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    missing = tmp_path / "nope.db"
    assert cli.main(["watch", "--once", "--db", str(missing)]) == 0
    state = json.loads(capsys.readouterr().out)
    assert state["run"] is None and state["progress"] is None
    assert state["server"]["db_state"] == "missing"
    assert str(missing) in (state["server"]["message"] or "")
    assert not missing.exists()  # a watcher never creates the file it watches


def test_watch_once_with_an_unknown_run_id(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    db = tmp_path / "demo.db"
    assert cli.main(["watch", "--demo", "--once", "--db", str(db), "--demo-rate", "50"]) == 0
    capsys.readouterr()
    assert cli.main(["watch", "--once", "--db", str(db), "--run-id", "99"]) == 0
    state = json.loads(capsys.readouterr().out)
    assert state["run"] is None
    assert state["server"]["requested_run_id"] == 99
    assert "99" in (state["server"]["message"] or "")


def test_watch_serves_a_demo_and_exits_after_the_deadline(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    db = tmp_path / "live.db"
    started = time.monotonic()
    assert cli.main(["watch", "--demo", "--port", "0", "--exit-after", "0.7", "--db", str(db)]) == 0
    elapsed = time.monotonic() - started
    assert elapsed < 10.0
    out = capsys.readouterr().out
    match = WATCH_URL_RE.search(out)
    assert match is not None, out
    assert int(match.group(1)) > 0
    assert "read-only" in out and "WSL2" in out
    assert db.is_file()


def test_watch_serves_the_waiting_state_for_a_missing_database(tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    missing = tmp_path / "later.db"
    assert cli.main(["watch", "--db", str(missing), "--port", "0", "--exit-after", "0.3"]) == 0
    out = capsys.readouterr().out
    assert "waiting for sweep to start" in out
    assert WATCH_URL_RE.search(out) is not None
    assert not missing.exists()


def test_watch_demo_without_db_uses_a_temporary_directory_and_removes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _skip_without_dashboard()
    created: list[Path] = []
    real_mkdtemp = tempfile.mkdtemp

    def recording_mkdtemp(*args: Any, **kwargs: Any) -> str:
        path = real_mkdtemp(*args, **{**kwargs, "dir": str(tmp_path)})
        created.append(Path(path))
        return path

    monkeypatch.setattr(tempfile, "mkdtemp", recording_mkdtemp)
    assert cli.main(["watch", "--demo", "--port", "0", "--exit-after", "0.3", "--demo-rate", "100"]) == 0
    capsys.readouterr()
    assert len(created) == 1
    assert not created[0].exists()


def test_watch_warns_when_bound_to_a_non_local_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    opened: list[str] = []
    monkeypatch.setattr("webbrowser.open", lambda url: opened.append(url) is None)
    assert cli.main(["watch", "--db", str(tmp_path / "none.db"), "--host", "0.0.0.0", "--port", "0",
                     "--exit-after", "0.3", "--open"]) == 0
    captured = capsys.readouterr()
    assert "unauthenticated" in captured.err
    assert opened and opened[0].startswith("http://0.0.0.0:")


def test_watch_banner_names_the_database_state(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _skip_without_dashboard()
    storage = importlib.import_module("pqbench.storage.repository")
    db = tmp_path / "empty.db"
    with storage.ResultRepository(db) as repo:
        repo.init_schema()
    assert cli.main(["watch", "--db", str(db), "--port", "0", "--exit-after", "0.3"]) == 0
    assert "no runs yet" in capsys.readouterr().out
    assert cli.main(["watch", "--db", str(db), "--run-id", "5", "--port", "0", "--exit-after", "0.3"]) == 0
    assert "run 5 not found" in capsys.readouterr().out


def test_rtt_table_shows_the_reply_line_resolution(synthetic_populated_db: Path,
                                                   capsys: pytest.CaptureFixture[str]) -> None:
    """The emulation table prints ±res, so a 1 ms-quantised median is not read as an exact figure."""
    storage = importlib.import_module("pqbench.storage.repository")
    models = importlib.import_module("pqbench.storage.models")
    with storage.ResultRepository(synthetic_populated_db) as repo:
        repo.insert_profile_verification(
            models.ProfileVerification(  # the real smoke-run-1 numbers for the 100 ms block
                run_id=1, profile_id="p100", verified_at="2026-09-20T10:00:00Z", configured_rtt_ms=100.0,
                tolerance_ms=10.0, ok=True, reason="median RTT 100.057 ms within ±10.000 ms of configured 100 ms",
                ping_sent=20, ping_received=20, ping_loss_pct=0.0, rtt_min_ms=100.057, rtt_avg_ms=100.126,
                rtt_max_ms=100.228, rtt_mdev_ms=0.047, rtt_median_ms=100.057, rtt_p95_ms=100.057,
                rtt_quantum_ms=1.0, netem_json="{}",
            )
        )
        repo.insert_profile_verification(
            models.ProfileVerification(
                run_id=1, profile_id="p0", verified_at="2026-09-20T10:00:10Z", configured_rtt_ms=0.0,
                tolerance_ms=2.0, ok=True, ping_sent=20, ping_received=20, rtt_min_ms=0.026,
                rtt_median_ms=0.033, rtt_p95_ms=0.106, rtt_quantum_ms=0.001, netem_json="{}",
            )
        )
        cli._print_rtt_table(repo, 1, {"p100": "100ms/0%", "p0": "0ms/0%"})
    out = capsys.readouterr().out
    assert "±res" in out and "exact to ±res ms" in out
    rows = {line.split()[0]: line for line in out.splitlines() if line.startswith("  100ms") or line.startswith("  0ms")}
    assert rows["100ms/0%"].split()[5] == "1"  # 1 ms resolution beside the 100.06 median
    assert rows["0ms/0%"].split()[5] == "0.001"
    assert "100.06" in rows["100ms/0%"]  # the projected median, never below the 100.06 minimum


def test_rtt_table_dashes_a_missing_resolution(synthetic_populated_db: Path,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    storage = importlib.import_module("pqbench.storage.repository")
    models = importlib.import_module("pqbench.storage.models")
    with storage.ResultRepository(synthetic_populated_db) as repo:
        repo.insert_profile_verification(
            models.ProfileVerification(
                run_id=1, profile_id="pq", verified_at="2026-09-20T10:00:20Z", configured_rtt_ms=20.0,
                tolerance_ms=2.0, ok=False, reason="only 0 of 40 pings answered", ping_sent=40, ping_received=0,
                netem_json="{}",
            )
        )
        cli._print_rtt_table(repo, 1, {})
    line = [row for row in capsys.readouterr().out.splitlines() if row.startswith("  pq")][0]
    assert line.split()[5] == "-" and "NO: only 0 of 40" in line


def test_rtt_table_loss_probe_cell_shows_sample_size_or_unavailable(synthetic_populated_db: Path,
                                                                   capsys: pytest.CaptureFixture[str]) -> None:
    """The probe's sample size is shown (its deadline may truncate it) and a failed probe is named."""
    storage = importlib.import_module("pqbench.storage.repository")
    models = importlib.import_module("pqbench.storage.models")
    sweep = importlib.import_module("pqbench.sweep")
    common: dict[str, Any] = {"run_id": 1, "verified_at": "2026-09-20T10:00:00Z", "tolerance_ms": 20.0,
                              "ok": True, "ping_sent": 21, "ping_received": 21, "netem_json": "{}"}
    with storage.ResultRepository(synthetic_populated_db) as repo:
        repo.insert_profile_verification(models.ProfileVerification(
            profile_id="full", configured_rtt_ms=20.0, reason="median RTT within tolerance",
            loss_probe_sent=1008, loss_probe_received=998, loss_probe_loss_pct=0.99206,
            expected_e2e_loss_pct=1.0, **common,
        ))
        repo.insert_profile_verification(models.ProfileVerification(  # deadline truncated the burst
            profile_id="short", configured_rtt_ms=200.0, reason="median RTT within tolerance",
            loss_probe_sent=640, loss_probe_received=628, loss_probe_loss_pct=1.875,
            expected_e2e_loss_pct=1.99, **common,
        ))
        repo.insert_profile_verification(models.ProfileVerification(  # the probe could not be taken
            profile_id="gone", configured_rtt_ms=200.0, expected_e2e_loss_pct=1.99,
            reason=f"median RTT within tolerance [{sweep.LOSS_PROBE_UNAVAILABLE}: RttVerificationError: boom]",
            **common,
        ))
        repo.insert_profile_verification(models.ProfileVerification(  # no loss on this profile at all
            profile_id="clean", configured_rtt_ms=20.0, expected_e2e_loss_pct=0.0, **common,
        ))
        cli._print_rtt_table(repo, 1, {})
    rows = {line.split()[0]: line for line in capsys.readouterr().out.splitlines() if line.startswith("  ")}
    assert "0.99%/1.00% n=1008" in rows["full"]
    assert "1.88%/1.99% n=640" in rows["short"]  # the honest sample size, not the requested 1000
    assert "unavailable" in rows["gone"] and rows["gone"].rstrip().endswith("yes")  # still a passing verdict
    assert rows["clean"].split()[8] == "-"  # no probe was due, so no complaint either


# --------------------------------------------------------------------------------------------
# drop-granularity gate (check-env --full): the pure gap analysis
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Seg:
    """Minimal CapturedPacket stand-in for the pure classifier."""

    direction: str
    rel_seq: int
    payload_len: int


def _flow_packets(pcap: Path, *, port: int = 9001) -> tuple[Any, ...]:
    """Decode a synthetic pcap exactly the way the gate does (reader -> decoder -> flow analyzer)."""
    capture = importlib.import_module("pqbench.capture")
    frames = []
    with pcap.open("rb") as handle:
        reader = capture.PcapFrameReader(handle)
        decoder = capture.FrameDecoder(reader.linktype)
        for raw in reader:
            decoded = decoder.decode(raw)
            if decoded is not None:
                frames.append(decoded)
    flow = capture.TcpFlowAnalyzer(cli.SELFTEST_CLIENT_IP, cli.SELFTEST_SERVER_IP, port).analyze(frames)
    return tuple(flow.packets)


def test_gap_analysis_calls_one_mss_holes_valid(tmp_path: Path) -> None:
    """Honest per-packet loss: three independent drops -> three 1-MSS holes -> the gate passes."""
    synth = pytest.importorskip("tests.pcap_synth")
    pcap = synth.BulkTransferFixture(drops=(4, 9, 15)).write(tmp_path / "single.pcap")
    packets = _flow_packets(pcap)
    assert cli.observed_mss(packets, "s2c") == 1448
    granularity = cli.first_pass_gaps(packets, "s2c", mss=1448)
    assert granularity.gaps_bytes == (1448, 1448, 1448)
    assert (granularity.single, granularity.paired, granularity.larger, granularity.ragged) == (3, 0, 0, 0)
    assert granularity.ok and granularity.total == 3
    assert "drop unit is 1 MSS" in granularity.reason
    assert granularity.histogram() == "1xMSS=3 2xMSS=0 >=3xMSS=0 ragged=0"


def test_gap_analysis_catches_two_segment_super_packets(tmp_path: Path) -> None:
    """THE bug: netem drops a 2-segment skb, so every hole is 2 MSS although every frame is 1514 B."""
    synth = pytest.importorskip("tests.pcap_synth")
    pcap = synth.BulkTransferFixture(drops=(4, 5, 9, 10, 14, 15)).write(tmp_path / "paired.pcap")
    packets = _flow_packets(pcap)
    assert max(p.size_bytes for p in packets) <= cli.MAX_ETHERNET_FRAME  # the frame-size check still passes
    granularity = cli.first_pass_gaps(packets, "s2c", mss=1448)
    assert granularity.gaps_bytes == (2896, 2896, 2896)
    assert (granularity.single, granularity.paired) == (0, 3)
    assert not granularity.ok
    assert "NO one-segment gap" in granularity.reason and "super-packets" in granularity.reason


def test_gap_analysis_measures_the_client_to_server_direction_too(tmp_path: Path) -> None:
    synth = pytest.importorskip("tests.pcap_synth")
    pcap = synth.BulkTransferFixture(drops=(3, 8, 13, 20), direction="c2s").write(tmp_path / "c2s.pcap")
    packets = _flow_packets(pcap)
    assert cli.first_pass_gaps(packets, "c2s", mss=1448).single == 4
    assert cli.observed_mss(packets, "s2c") == 0  # that direction carried pure ACKs only


def test_gap_analysis_ignores_retransmissions_and_hole_repairs(tmp_path: Path) -> None:
    """Each drop event is counted once, when the receiver first sees the hole — repairs add nothing."""
    synth = pytest.importorskip("tests.pcap_synth")
    with_repair = synth.BulkTransferFixture(drops=(6, 7), retransmit=True).write(tmp_path / "repaired.pcap")
    without = synth.BulkTransferFixture(drops=(6, 7), retransmit=False).write(tmp_path / "bare.pcap")
    assert cli.first_pass_gaps(_flow_packets(with_repair), "s2c", mss=1448).gaps_bytes == (2896,)
    assert cli.first_pass_gaps(_flow_packets(without), "s2c", mss=1448).gaps_bytes == (2896,)


def test_gap_analysis_needs_enough_gaps_before_it_says_anything(tmp_path: Path) -> None:
    synth = pytest.importorskip("tests.pcap_synth")
    pcap = synth.BulkTransferFixture(drops=(4,)).write(tmp_path / "one.pcap")
    granularity = cli.first_pass_gaps(_flow_packets(pcap), "s2c", mss=1448)
    assert granularity.single == 1 and not granularity.ok
    assert f"need >= {cli.SELFTEST_MIN_GAPS}" in granularity.reason


def test_gap_analysis_a_rare_adjacent_pair_does_not_condemn_the_link(tmp_path: Path) -> None:
    """Two independent drops in a row are legal (probability p): one-segment holes must only dominate."""
    synth = pytest.importorskip("tests.pcap_synth")
    pcap = synth.BulkTransferFixture(segments=40, drops=(3, 9, 15, 21, 30, 31)).write(tmp_path / "mixed.pcap")
    granularity = cli.first_pass_gaps(_flow_packets(pcap), "s2c", mss=1448)
    assert (granularity.single, granularity.paired) == (4, 1) and granularity.ok


def test_gap_analysis_classification_of_synthetic_segment_sequences() -> None:
    """The classifier itself: 1 / 2 / >=3 MSS, ragged, overlaps, wrong direction, empty input."""
    mss = 1000
    segs = [
        _Seg("s2c", 1, mss),          # first segment anchors, never a gap
        _Seg("s2c", 1 + mss, mss),
        _Seg("c2s", 900_000, mss),    # other direction: ignored entirely
        _Seg("s2c", 1 + 3 * mss, mss),        # 1 MSS hole
        _Seg("s2c", 1 + 2 * mss, mss),        # the repair: below the high-water mark, not a hole
        _Seg("s2c", 1 + 6 * mss, mss),        # 2 MSS hole
        _Seg("s2c", 1 + 10 * mss, mss),       # 3 MSS hole
        _Seg("s2c", 1 + 11 * mss + 377, mss),  # ragged (not a whole number of segments)
        _Seg("s2c", 0, 5),            # pure overlap below the mark: nothing
    ]
    granularity = cli.first_pass_gaps(segs, "s2c", mss=mss)
    assert granularity.gaps_bytes == (mss, 2 * mss, 3 * mss, 377)
    assert (granularity.single, granularity.paired, granularity.larger, granularity.ragged) == (1, 1, 1, 1)
    assert not granularity.ok and "outnumber one-segment gaps" in granularity.reason
    assert cli.first_pass_gaps([], "s2c", mss=mss).total == 0
    assert cli.observed_mss(segs, "s2c") == mss and cli.observed_mss([], "s2c") == 0
    with pytest.raises(ValueError, match="mss must be positive"):
        cli.first_pass_gaps(segs, "s2c", mss=0)


def test_gap_analysis_tolerates_a_slightly_off_mss_estimate() -> None:
    """GAP_MSS_TOLERANCE keeps a timestamp-option shift from turning every hole into 'ragged'."""
    mss = 1448
    segs = [_Seg("s2c", 1, mss), _Seg("s2c", 1 + 3 * mss + 10, mss)]  # a 2-MSS hole, 10 B off
    assert cli.first_pass_gaps(segs, "s2c", mss=mss).paired == 1  # inside GAP_MSS_TOLERANCE
    far = [_Seg("s2c", 1, mss), _Seg("s2c", 1 + 3 * mss + 200, mss)]  # 200 B off: not a segment count
    assert cli.first_pass_gaps(far, "s2c", mss=mss).ragged == 1


def test_drop_granularity_gate_is_part_of_the_root_selftest() -> None:
    """The gate is wired into `check-env --full` (it cannot be executed without root)."""
    source = inspect.getsource(cli.EnvChecker.check_netns_selftest)
    assert "_selftest_drop_granularity" in source
    gate = inspect.getsource(cli.EnvChecker._selftest_drop_granularity)
    assert "first_pass_gaps" in gate and "observed_mss" in gate
    assert 'for direction in ("s2c", "c2s")' in gate  # both directions are asserted
    assert "PacketCapture" in gate and "NetemController" in gate
    assert cli.SELFTEST_GAP_LOSS_PCT > 0 and cli.SELFTEST_GAP_BYTES >= 1 << 20


def test_pq_only_1024_is_optional_never_required() -> None:
    """ML-KEM-1024 follows the pq_only precedent: recorded and skipped, never a fatal error."""
    profiles = importlib.import_module("pqbench.profiles")
    manifest = {"profiles": {"ecdsa_p256": {"available": True, "reason": None}}}
    full_grid = Namespace(
        kex_configs=[
            profiles.KexConfig.CLASSICAL,
            profiles.KexConfig.HYBRID,
            profiles.KexConfig.PQ_ONLY,
            profiles.KexConfig.PQ_ONLY_1024,
        ],
        cert_profiles=[profiles.CertProfile.ECDSA_P256],
    )
    assert "pq_only_1024" not in cli.REQUIRED_KEX_CONFIGS
    assert "pq_only_1024" in cli.KEX_CONFIG_NAMES
    # a provider without MLKEM1024: dropped and recorded, exit code untouched
    env = Namespace(kex_available={"classical": True, "hybrid": True, "pq_only": True, "pq_only_1024": False})
    avail = cli.determine_availability(env, manifest, full_grid, dry_run=False)
    assert avail.kex == ("classical", "hybrid", "pq_only")
    assert avail.notes == ("kex dropped (unavailable in provider): pq_only_1024",)
    # both optional configs missing: both recorded, still not an error
    env = Namespace(kex_available={"classical": True, "hybrid": True, "pq_only": False, "pq_only_1024": False})
    avail = cli.determine_availability(env, manifest, full_grid, dry_run=False)
    assert avail.kex == ("classical", "hybrid")
    assert avail.notes == ("kex dropped (unavailable in provider): pq_only, pq_only_1024",)
    # available: it stays in the grid, in canonical order
    env = Namespace(kex_available=dict.fromkeys(cli.KEX_CONFIG_NAMES, True))
    avail = cli.determine_availability(env, manifest, full_grid, dry_run=False)
    assert avail.kex == ("classical", "hybrid", "pq_only", "pq_only_1024") and avail.notes == ()


def test_new_run_refuses_a_non_empty_capture_directory(repo_root: Path, tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    """HANDOFF §3.2: a new run must never write into another run's captures; the run row is closed."""
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    stale = tmp_path / "runs" / "1" / "pcaps"
    stale.mkdir(parents=True)
    (stale / "trial-000000.pcap").write_bytes(b"someone else's experiment")
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root))
    assert rc == cli.EXIT_CONFIG
    assert "capture directory" in capsys.readouterr().err
    assert not _StubExecutor.instances or _StubExecutor.instances[-1].calls == []
    storage = importlib.import_module("pqbench.storage.repository")
    with storage.ResultRepository(tmp_path / "out" / "r.db") as repo:
        run = repo.get_run(1)
    assert run.status == "aborted" and "not empty" in (run.notes or "")
    assert (stale / "trial-000000.pcap").read_bytes() == b"someone else's experiment"


def test_default_pcap_root_is_per_database(tmp_path: Path) -> None:
    """``run_id`` restarts at 1 in every database, so the default capture root is keyed on the DB stem."""
    paths = cli.RepoPaths(tmp_path)
    assert paths.pcap_root_for(tmp_path / "kem.db") == tmp_path / "runs" / "kem"
    assert paths.pcap_root_for(Path("results-arms.db")) != paths.pcap_root_for(Path("cliff.db"))


# --------------------------------------------------------------------------------------------
# DESIGN §13.41: clock-step guard and timer keeper in the sweep preflight
# --------------------------------------------------------------------------------------------


def _stepping_snapshot(*_a: Any, **_k: Any) -> Any:
    timing = importlib.import_module("pqbench.timing")
    now = 1.0e9
    return timing.ClockSnapshot(now, "active", True, 9, 9, (timing.ClockStep(now - 40.0, "synctime", 320.0),))


def test_sweep_refuses_to_start_while_the_clock_is_being_stepped(repo_root: Path, tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch,
                                                                  capsys: pytest.CaptureFixture[str]) -> None:
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    monkeypatch.setattr("pqbench.timing.clock_snapshot", _stepping_snapshot)
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root))
    captured = capsys.readouterr()
    assert rc == 2
    assert "refusing to start: 1 wall-clock step(s) in the last 300 s (latest 40 s ago)" in captured.err
    assert _StubExecutor.instances == []
    storage = importlib.import_module("pqbench.storage.repository")
    db = tmp_path / "out" / "r.db"
    if db.exists():  # no run row was created before the refusal
        with storage.ResultRepository(db) as repo:
            assert repo.list_runs() == []


def test_allow_clock_steps_runs_and_records_the_override(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    monkeypatch.setattr("pqbench.timing.clock_snapshot", _stepping_snapshot)
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root, "--allow-clock-steps"))
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    storage = importlib.import_module("pqbench.storage.repository")
    with storage.ResultRepository(tmp_path / "out" / "r.db") as repo:
        notes = repo.get_run(1).notes
    assert "clock_guard start: guest_agent=active journal=yes synctime_total=9" in notes
    assert "overridden by --allow-clock-steps" in notes
    assert "clock_guard end:" in notes
    # conftest: a quiet machine (0.01 ms), but the snapshot says lima-guestagent is active: auto engages it
    assert "timer_keeper=on mode=auto idle_overshoot_median=0.010ms period_us=1000" in notes
    assert "lima-guestagent is active (Lima guest)" in notes


def test_steps_during_the_run_leave_a_warning_in_the_notes(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           capsys: pytest.CaptureFixture[str]) -> None:
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    timing = importlib.import_module("pqbench.timing")
    during = tuple(timing.ClockStep(1.0e9 + t, "synctime", 300.0) for t in (70.0, 140.0))
    snaps = iter([timing.ClockSnapshot(1.0e9, "active", True, 1, 0, ()),
                  timing.ClockSnapshot(1.0e9 + 600, "active", True, 3, 0, (), steps=during)])
    monkeypatch.setattr(timing, "clock_snapshot", lambda *a, **k: next(snaps))
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root))
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "clock_guard WARNING: 2 wall-clock step(s) during the run" in captured.err
    storage = importlib.import_module("pqbench.storage.repository")
    with storage.ResultRepository(tmp_path / "out" / "r.db") as repo:
        assert "clock_guard WARNING: 2 wall-clock step(s)" in repo.get_run(1).notes


def test_timer_keeper_runs_around_the_executor_when_auto_engages(repo_root: Path, tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch,
                                                                 capsys: pytest.CaptureFixture[str]) -> None:
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    timing = importlib.import_module("pqbench.timing")
    monkeypatch.setattr(timing, "measure_timer_overshoot", lambda *a, **k: 2.75)
    events: list[str] = []

    class _Keeper:
        def __init__(self, runner: Any, enabled: bool) -> None:
            self.enabled, self.cpus = enabled, [0, 1, 2, 3]

        def __enter__(self) -> Any:
            events.append(f"enter enabled={self.enabled}")
            return self

        def __exit__(self, *exc: Any) -> None:
            self.stop()

        def stop(self) -> None:
            events.append("exit")

    monkeypatch.setattr(timing, "TimerKeeper", _Keeper)
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root))
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert events == ["enter enabled=True", "exit"]
    assert "timer_keeper=on mode=auto idle_overshoot_median=2.750ms" in captured.out
    storage = importlib.import_module("pqbench.storage.repository")
    with storage.ResultRepository(tmp_path / "out" / "r.db") as repo:
        notes = repo.get_run(1).notes
    assert "timer_keeper=on mode=auto idle_overshoot_median=2.750ms period_us=1000 cpus=4" in notes
    assert "idle_overshoot_with_keeper=2.750ms WARNING host too busy" in notes  # the stub stays late
    assert "timers still wake 2.750 ms late with the timer keeper running" in captured.err


def test_timing_flags_survive_the_sudo_reexec(tmp_path: Path) -> None:
    parser = cli.build_parser()
    args = parser.parse_args(["sweep", "--config", "configs/sweeps/sweep-smoke.yaml", "--timer-keeper", "off", "--allow-clock-steps",
                              "--db", str(tmp_path / "x.db"), "--repo-root", str(tmp_path)])
    inv = cli.SweepInvocation.from_args(args, "sweep")
    argv = inv.to_argv(seed=1)
    assert argv[argv.index("--timer-keeper") + 1] == "off" and "--allow-clock-steps" in argv
    again = cli.SweepInvocation.from_args(parser.parse_args(argv + ["--repo-root", str(tmp_path)]), "sweep")
    assert again.timer_keeper == "off" and again.allow_clock_steps
    default = cli.SweepInvocation.from_args(parser.parse_args(["smoke", "--repo-root", str(tmp_path)]), "smoke")
    assert default.timer_keeper == "auto" and not default.allow_clock_steps
    assert "--allow-clock-steps" not in default.to_argv(seed=1)


def test_check_env_reports_timer_lateness_and_clock_steps_as_warnings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """DESIGN §13.41: both are WARN (the sweep handles them), never FAIL."""
    timing = importlib.import_module("pqbench.timing")
    checker, out = _checker(tmp_path)
    assert _status(checker.run(), "timer lateness") == "PASS"  # conftest: a quiet machine
    monkeypatch.setattr(timing, "measure_timer_overshoot", lambda *a, **k: 2.5)
    monkeypatch.setattr(timing, "clock_snapshot", _stepping_snapshot)
    checker, out = _checker(tmp_path / "again")
    report = checker.run()
    assert _status(report, "timer lateness") == "WARN" and _status(report, "clock steps") == "WARN"
    text = out.getvalue()
    assert "overshoots by 2.500 ms" in text and "--timer-keeper auto" in text
    assert "1 wall-clock step(s) in the last 300 s" in text
    assert not any(r.name in ("timer lateness", "clock steps") for r in report.failed)


def test_a_keeper_that_fails_to_start_aborts_the_run_row(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    """The run row exists when the keeper starts: a failure must close it as 'aborted', not leave it 'running'."""
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    timing = importlib.import_module("pqbench.timing")

    class _Broken:
        def __init__(self, runner: Any, enabled: bool) -> None:
            self.cpus = [0]

        def __enter__(self) -> Any:
            raise RuntimeError("1 of 1 timer keeper process(es) exited at start")

        def stop(self) -> None:  # pragma: no cover - never reached
            raise AssertionError

    monkeypatch.setattr(timing, "TimerKeeper", _Broken)
    rc = cli.main(_root_argv("sweep", repo_root, tmp_path, core, cert_root, "--timer-keeper", "on"))
    captured = capsys.readouterr()
    assert rc == 1 and "timer keeper failed to start" in captured.err and "--timer-keeper off" in captured.err
    storage = importlib.import_module("pqbench.storage.repository")
    with storage.ResultRepository(tmp_path / "out" / "r.db") as repo:
        run = repo.get_run(1)
    assert run.status == "aborted" and "aborted: timer keeper failed to start" in run.notes
    assert _StubExecutor.instances == [] or not getattr(_StubExecutor.instances[-1], "executed", False)


def test_resume_keeps_the_runs_keeper_regime(repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    """DESIGN §13.41: a run started without the keeper must not finish with it (or vice versa)."""
    _fake_root(monkeypatch)
    core, cert_root = _fake_core_and_certs(tmp_path)
    storage = importlib.import_module("pqbench.storage.repository")
    timing = importlib.import_module("pqbench.timing")
    argv = _root_argv("sweep", repo_root, tmp_path, core, cert_root)
    db = tmp_path / "out" / "r.db"
    assert cli.main(argv) == 0  # quiet machine: keeper off

    def abort_run() -> None:
        with storage.ResultRepository(db) as repo:
            repo.finish_run(1, status="aborted")

    abort_run()
    monkeypatch.setattr(timing, "measure_timer_overshoot", lambda *a, **k: 3.0)  # now auto would engage
    capsys.readouterr()
    assert cli.main(argv + ["--resume", "1"]) == 0
    assert "timer_keeper=off mode=auto idle_overshoot_median=3.000ms (resume: kept the run's timer_keeper=off" in capsys.readouterr().out
    abort_run()
    assert cli.main(argv + ["--resume", "1", "--timer-keeper", "on"]) == 2
    assert "refusing to resume: --timer-keeper on contradicts the resumed run" in capsys.readouterr().err


def test_check_env_accepts_timer_keeper_and_defaults_to_auto() -> None:
    """DESIGN §13.41: check-env --full can force the keeper, as sweep can."""
    assert cli.build_parser().parse_args(["check-env"]).timer_keeper == "auto"
    assert cli.build_parser().parse_args(["check-env", "--full", "--timer-keeper", "on"]).timer_keeper == "on"
