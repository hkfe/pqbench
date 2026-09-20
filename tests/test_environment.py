"""Tests for pqbench.environment: real capture on this machine plus FakeRunner-driven parsing."""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import stat
import sys
from pathlib import Path

import pytest

from pqbench.commands import FakeResponse, FakeRunner, SubprocessRunner
from pqbench.environment import EnvironmentCapture, EnvironmentInfo

_SHA_RE = re.compile(r"^[0-9a-f]{40}(-dirty)?$")


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@pytest.fixture
def fake_core_path() -> Path:
    return Path(__file__).resolve().parent / "fake_core.py"


@pytest.fixture
def fake_core_binary(tmp_path: Path, fake_core_path: Path) -> Path:
    """An executable wrapper so `<core_binary> list-groups` runs tests/fake_core.py."""
    wrapper = tmp_path / "pqbench-core"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake_core_path}" "$@"\n', encoding="utf-8")
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    return wrapper


def _fake_proc(tmp_path: Path, *, version: str, cpuinfo: str) -> Path:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "version").write_text(version, encoding="utf-8")
    (proc / "cpuinfo").write_text(cpuinfo, encoding="utf-8")
    return proc


def _fake_sys(tmp_path: Path, supplies: dict[str, dict[str, str]]) -> Path:
    root = tmp_path / "sys"
    base = root / "class" / "power_supply"
    base.mkdir(parents=True)
    for name, files in supplies.items():
        (base / name).mkdir()
        for fname, content in files.items():
            (base / name / fname).write_text(content + "\n", encoding="utf-8")
    return root


# ------------------------------------------------------------------ this machine


def test_capture_on_this_machine(repo_root: Path, fake_core_binary: Path) -> None:
    info = EnvironmentCapture(SubprocessRunner(), core_binary=fake_core_binary, repo_root=repo_root).capture()

    assert info.kernel_version == platform.release()
    assert info.python_version == platform.python_version()
    # SPEC §4.3 "WSL2 version": the WSL package release from wslinfo, never the kernel banner
    if shutil.which("wslinfo") and SubprocessRunner().run(["wslinfo", "--version"]).ok:
        assert re.fullmatch(r"\d+(\.\d+){1,3}", info.wsl_version), info.wsl_version
        assert info.wsl_version == SubprocessRunner().run(["wslinfo", "--version"]).stdout.strip()
    else:
        assert info.wsl_version == "unknown"
    assert "Linux version" not in info.wsl_version
    assert info.cpu_model not in ("", "unknown")
    assert info.cpu_count == (os.cpu_count() or 0) > 0
    assert info.hostname == platform.node()
    assert info.captured_at.endswith("Z") and "T" in info.captured_at
    assert info.ac_power in {"unknown", "ac", "battery"}
    power = Path("/sys/class/power_supply")
    if not power.is_dir() or not any(power.iterdir()):
        assert info.ac_power == "unknown"  # WSL2: no power supplies exposed
    assert info.initcwnd >= 1
    assert info.git_commit == "uncommitted" or _SHA_RE.match(info.git_commit)
    if shutil.which("tcpdump"):
        assert info.tcpdump_version.startswith("tcpdump version")
    if shutil.which("ip"):
        assert "iproute2" in info.iproute2_version
    if shutil.which("ethtool"):
        assert info.ethtool_version.startswith("ethtool version")
    # versions and availability from the (fake) list-groups JSON
    assert info.rustls_version == "0.23.45"
    assert info.provider_name == "aws-lc-rs" and info.provider_version == "1.18.1"
    assert info.pqbench_core_version == "0.1.0-fake"
    assert info.kex_available == {"classical": True, "hybrid": True, "pq_only": True}
    assert info.cert_profiles_available == {"ecdsa_p256": True, "mldsa44": True}
    assert info.cert_profiles_reason == {"ecdsa_p256": None, "mldsa44": None}


def test_git_commit_reflects_repo_state(repo_root: Path, fake_core_binary: Path) -> None:
    capture = EnvironmentCapture(SubprocessRunner(), core_binary=fake_core_binary, repo_root=repo_root)
    commit = capture.git_commit()
    has_head = SubprocessRunner().run(["git", "-C", str(repo_root), "rev-parse", "--verify", "-q", "HEAD"]).ok
    if has_head:
        assert _SHA_RE.match(commit)
    else:
        assert commit == "uncommitted"


def test_missing_binary_gives_unknown_versions(tmp_path: Path, repo_root: Path) -> None:
    info = EnvironmentCapture(SubprocessRunner(), core_binary=tmp_path / "nope", repo_root=repo_root).capture()
    assert info.rustls_version == "unknown" and info.provider_version == "unknown"
    assert info.pqbench_core_version == "unknown" and info.provider_name == "unknown"
    assert info.kex_available == {} and info.cert_profiles_available == {}


def test_unavailable_groups_are_reported(repo_root: Path, fake_core_binary: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_CORE_UNAVAILABLE_KEX", "pq_only")
    monkeypatch.setenv("FAKE_CORE_MLDSA", "0")
    info = EnvironmentCapture(SubprocessRunner(), core_binary=fake_core_binary, repo_root=repo_root).capture()
    assert info.kex_available == {"classical": True, "hybrid": True, "pq_only": False}
    assert info.cert_profiles_available["mldsa44"] is False
    assert info.cert_profiles_reason["mldsa44"] == "simulated: ML-DSA unavailable"


# -------------------------------------------------------------------- fake runner


def _scripted_runner(*, sha: str = "a" * 40, dirty: bool = True, initcwnd_line: str = "") -> FakeRunner:
    runner = FakeRunner()
    runner.expect(lambda argv: argv[0] == "git" and "rev-parse" in argv, FakeResponse(stdout=f"{sha}\n"))
    runner.expect(lambda argv: argv[0] == "git" and "status" in argv, FakeResponse(stdout=" M pqbench/x.py\n" if dirty else ""))
    runner.expect(["ip", "route", "show"], FakeResponse(stdout="default via 172.22.240.1 dev eth0 proto kernel\n" + initcwnd_line))
    runner.expect(["tcpdump", "--version"], FakeResponse(stdout="", stderr="tcpdump version 4.99.6\nlibpcap version 1.10.6\n"))
    runner.expect(["ip", "-V"], FakeResponse(stdout="ip utility, iproute2-6.19.0, libbpf 1.6.3\n"))
    runner.expect(["ethtool", "--version"], FakeResponse(stdout="ethtool version 6.19\n"))
    runner.expect(["wslinfo", "--version"], FakeResponse(stdout="2.7.14.0\n"))
    return runner


def test_fake_runner_parsing(tmp_path: Path) -> None:
    runner = _scripted_runner(initcwnd_line="10.0.0.0/24 dev veth0 proto kernel scope link initcwnd 20 initrwnd 40\n")
    proc = _fake_proc(
        tmp_path,
        version="Linux version 6.18.33.2-microsoft-standard-WSL2 (root@x) (gcc 13) #1 SMP Thu Jun 18 2026\n",
        cpuinfo="processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: 13th Gen Intel(R) Core(TM) i9-13900F\n"
                "processor\t: 1\nmodel name\t: other\n",
    )
    sysfs = _fake_sys(tmp_path, {"AC": {"type": "Mains", "online": "1"}, "BAT0": {"type": "Battery", "status": "Charging"}})
    capture = EnvironmentCapture(runner, core_binary=tmp_path / "missing-core", repo_root=tmp_path / "repo",
                                 proc_root=proc, sys_root=sysfs)
    info = capture.capture()
    assert info.git_commit == "a" * 40 + "-dirty"
    assert info.initcwnd == 20
    assert info.tcpdump_version == "tcpdump version 4.99.6"  # first line of stderr when stdout is empty
    assert info.iproute2_version == "ip utility, iproute2-6.19.0, libbpf 1.6.3"
    assert info.ethtool_version == "ethtool version 6.19"
    assert info.cpu_model == "13th Gen Intel(R) Core(TM) i9-13900F"
    assert info.wsl_version == "2.7.14.0"  # wslinfo, not the /proc/version banner
    assert info.ac_power == "ac"
    assert info.rustls_version == "unknown"  # binary missing -> list-groups never run
    assert not [c for c in runner.calls if c[-1] == "list-groups"]
    git_calls = [c for c in runner.calls if c[0] == "git"]
    assert all(f"safe.directory={tmp_path / 'repo'}" in c for c in git_calls)


def test_git_commit_clean_override_and_failure(tmp_path: Path) -> None:
    clean = EnvironmentCapture(_scripted_runner(dirty=False), core_binary=tmp_path / "x", repo_root=tmp_path)
    assert clean.git_commit() == "a" * 40

    override = EnvironmentCapture(FakeRunner(), core_binary=tmp_path / "x", repo_root=tmp_path,
                                  git_commit_override="deadbeef" * 5)
    assert override.git_commit() == "deadbeef" * 5

    failing = FakeRunner()
    failing.expect(["git"], FakeResponse(returncode=128, stderr="fatal: ambiguous argument 'HEAD'"))
    assert EnvironmentCapture(failing, core_binary=tmp_path / "x", repo_root=tmp_path).git_commit() == "uncommitted"


def test_tool_missing_is_reported_as_missing(tmp_path: Path) -> None:
    runner = FakeRunner()
    runner.expect(["tcpdump"], FakeResponse(returncode=127, stderr=""))
    runner.expect(["wslinfo"], FakeResponse(returncode=127, stderr="wslinfo: not found"))
    capture = EnvironmentCapture(runner, core_binary=tmp_path / "x", repo_root=tmp_path)
    assert capture.tool_version(["tcpdump", "--version"]) == "missing"
    assert capture.initcwnd() == 10  # default response has no initcwnd
    assert capture.wsl_version() == "unknown"  # not WSL (or wslinfo absent): never the kernel banner
    assert [c for c in runner.calls if c[0] == "wslinfo"] == [("wslinfo", "--version"), ("wslinfo", "--wsl-version")]


@pytest.mark.parametrize(
    ("responses", "expected"),
    [
        ({"--version": FakeResponse(stdout="2.7.14.0\n")}, "2.7.14.0"),
        # older wslinfo: only the legacy spelling answers
        ({"--version": FakeResponse(returncode=1, stdout="Invalid command line argument\n"),
          "--wsl-version": FakeResponse(stdout="2.3.26.0\n")}, "2.3.26.0"),
        # rc 0 but not a version string (usage text) -> unknown
        ({"--version": FakeResponse(stdout="Usage:\n    --version\n"), "--wsl-version": FakeResponse(stdout="Usage:\n")}, "unknown"),
        ({"--version": FakeResponse(raise_timeout=True), "--wsl-version": FakeResponse(raise_timeout=True)}, "unknown"),
    ],
)
def test_wsl_version_parsing(tmp_path: Path, responses: dict[str, FakeResponse], expected: str) -> None:
    runner = FakeRunner()
    for flag, response in responses.items():
        runner.expect(["wslinfo", flag], response)
    capture = EnvironmentCapture(runner, core_binary=tmp_path / "x", repo_root=tmp_path)
    assert capture.wsl_version() == expected


@pytest.mark.parametrize(
    ("supplies", "expected"),
    [
        ({"AC": {"type": "Mains", "online": "0"}}, "battery"),
        ({"AC": {"type": "Mains", "online": "1"}}, "ac"),
        ({"BAT0": {"type": "Battery", "status": "Discharging"}}, "battery"),
        ({"BAT0": {"type": "Battery", "status": "Full"}}, "ac"),
        ({}, "unknown"),
    ],
)
def test_ac_power_states(tmp_path: Path, supplies: dict[str, dict[str, str]], expected: str) -> None:
    sysfs = _fake_sys(tmp_path, supplies)
    capture = EnvironmentCapture(FakeRunner(), core_binary=tmp_path / "x", repo_root=tmp_path, sys_root=sysfs)
    assert capture.ac_power() == expected


def test_ac_power_without_sysfs_is_unknown(tmp_path: Path) -> None:
    capture = EnvironmentCapture(FakeRunner(), core_binary=tmp_path / "x", repo_root=tmp_path,
                                 sys_root=tmp_path / "no-sys", proc_root=tmp_path / "no-proc")
    assert capture.ac_power() == "unknown"
    assert capture.wsl_version() == "unknown"
    assert isinstance(capture.cpu_model(), str)


def test_list_groups_bad_json_or_failure_is_empty(tmp_path: Path) -> None:
    core = tmp_path / "core"
    core.write_text("#!/bin/sh\n", encoding="utf-8")
    garbage = FakeRunner()
    garbage.expect([str(core), "list-groups"], FakeResponse(stdout="not json\n"))
    assert EnvironmentCapture(garbage, core_binary=core, repo_root=tmp_path).list_groups() == {}
    failing = FakeRunner()
    failing.expect([str(core), "list-groups"], FakeResponse(returncode=2, stderr="boom"))
    assert EnvironmentCapture(failing, core_binary=core, repo_root=tmp_path).list_groups() == {}
    ok = FakeRunner()
    ok.expect([str(core), "list-groups"], FakeResponse(stdout='{"rustls_version":"0.23.45","configs":[]}\n'))
    assert EnvironmentCapture(ok, core_binary=core, repo_root=tmp_path).list_groups()["rustls_version"] == "0.23.45"


# --------------------------------------------------------------------- serialisation


def test_json_round_trip(tmp_path: Path) -> None:
    runner = _scripted_runner()
    info = EnvironmentCapture(runner, core_binary=tmp_path / "x", repo_root=tmp_path).capture()
    text = info.to_json()
    assert json.loads(text)["git_commit"] == info.git_commit
    assert EnvironmentInfo.from_json(text) == info
    assert list(json.loads(text)) == sorted(json.loads(text))  # canonical key order
    with pytest.raises(ValueError):
        EnvironmentInfo.from_json('{"git_commit": "x"}')
    with pytest.raises(ValueError):
        EnvironmentInfo.from_json("[]")
