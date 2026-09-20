"""Environment capture for every sweep run (DESIGN.md §8.1).

`EnvironmentCapture` gathers everything SPEC §4.3 asks to record per run — git
commit, rustls / provider versions, kernel, WSL, CPU, AC power state — plus a
few extras that the analysis needs to interpret packet data (initcwnd,
tcpdump/iproute2/ethtool versions).  Every system command goes through the
injected `CommandRunner`, so the whole capture is unit-testable with a
`FakeRunner`, and `capture()` never raises: anything that cannot be determined
is reported as ``"unknown"`` / ``"missing"``.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import os
import platform
import re
import socket
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pqbench.commands import CommandRunner

_LOG = logging.getLogger("pqbench.environment")

_UNKNOWN = "unknown"
_MISSING = "missing"
_DEFAULT_INITCWND = 10
_INITCWND_RE = re.compile(r"\binitcwnd (\d+)")
_CPU_MODEL_RE = re.compile(r"^model name\s*:\s*(.+)$", re.M)
#: ``wslinfo --version`` prints the WSL package release, e.g. ``2.7.14.0``; anything else is not a version.
_WSL_VERSION_RE = re.compile(r"\d+(\.\d+){1,3}")
#: ``--version`` is the flag this build's ``wslinfo --help`` documents; ``--wsl-version`` is the older spelling.
_WSLINFO_ARGVS: tuple[tuple[str, ...], ...] = (("wslinfo", "--version"), ("wslinfo", "--wsl-version"))


@dataclass(frozen=True, slots=True)
class EnvironmentInfo:
    """Immutable snapshot of the machine and toolchain a run was produced on.

    Stored verbatim (``to_json``) in ``runs.environment_json``; the individual
    version columns of ``runs`` are copied from it by the CLI.
    """

    git_commit: str
    rustls_version: str
    provider_name: str
    provider_version: str
    pqbench_core_version: str
    kex_available: dict[str, bool]
    cert_profiles_available: dict[str, bool]
    cert_profiles_reason: dict[str, str | None]
    kernel_version: str
    wsl_version: str
    cpu_model: str
    cpu_count: int
    ac_power: str
    python_version: str
    initcwnd: int
    tcpdump_version: str
    iproute2_version: str
    ethtool_version: str
    hostname: str
    captured_at: str

    def to_json(self) -> str:
        """Serialise to canonical JSON (sorted keys, compact separators)."""
        return json.dumps(dataclasses.asdict(self), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, s: str) -> EnvironmentInfo:
        """Inverse of :meth:`to_json`; unknown keys are ignored, missing ones raise."""
        data = json.loads(s)
        if not isinstance(data, dict):
            raise ValueError("EnvironmentInfo JSON must be an object")
        names = {f.name for f in dataclasses.fields(cls)}
        missing = names - set(data)
        if missing:
            raise ValueError(f"EnvironmentInfo JSON is missing keys: {sorted(missing)}")
        return cls(**{k: v for k, v in data.items() if k in names})


class EnvironmentCapture:
    """Collects an :class:`EnvironmentInfo` through an injectable command runner.

    ``proc_root`` / ``sys_root`` exist so tests can point the capture at a fake
    ``/proc`` and ``/sys`` tree; ``git_commit_override`` is what the CLI passes
    after a sudo re-exec (git refuses to run inside a user-owned repo as root).
    """

    def __init__(
        self,
        runner: CommandRunner,
        *,
        core_binary: Path,
        repo_root: Path,
        git_commit_override: str | None = None,
        proc_root: Path = Path("/proc"),
        sys_root: Path = Path("/sys"),
    ) -> None:
        self._runner = runner
        self._core_binary = Path(core_binary)
        self._repo_root = Path(repo_root)
        self._git_commit_override = git_commit_override
        self._proc_root = Path(proc_root)
        self._sys_root = Path(sys_root)

    # ------------------------------------------------------------------ public

    def capture(self) -> EnvironmentInfo:
        """Gather every field; never raises (unknown values become "unknown"/"missing")."""
        listing = self.list_groups()
        kex_available: dict[str, bool] = {}
        for entry in listing.get("configs", []) or []:
            if isinstance(entry, dict) and "config_name" in entry:
                kex_available[str(entry["config_name"])] = bool(entry.get("available", False))
        cert_available: dict[str, bool] = {}
        cert_reason: dict[str, str | None] = {}
        for entry in listing.get("cert_profiles", []) or []:
            if isinstance(entry, dict) and "name" in entry:
                name = str(entry["name"])
                cert_available[name] = bool(entry.get("available", False))
                reason = entry.get("reason")
                cert_reason[name] = None if reason is None else str(reason)

        return EnvironmentInfo(
            git_commit=self.git_commit(),
            rustls_version=str(listing.get("rustls_version") or _UNKNOWN),
            provider_name=str(listing.get("provider_name") or _UNKNOWN),
            provider_version=str(listing.get("provider_version") or _UNKNOWN),
            pqbench_core_version=str(listing.get("pqbench_core_version") or _UNKNOWN),
            kex_available=kex_available,
            cert_profiles_available=cert_available,
            cert_profiles_reason=cert_reason,
            kernel_version=self._safe(platform.release) or _UNKNOWN,
            wsl_version=self.wsl_version(),
            cpu_model=self.cpu_model(),
            cpu_count=os.cpu_count() or 0,
            ac_power=self.ac_power(),
            python_version=self._safe(platform.python_version) or _UNKNOWN,
            initcwnd=self.initcwnd(),
            tcpdump_version=self.tool_version(["tcpdump", "--version"]),
            iproute2_version=self.tool_version(["ip", "-V"]),
            ethtool_version=self.tool_version(["ethtool", "--version"]),
            hostname=self._safe(socket.gethostname) or _UNKNOWN,
            captured_at=datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        )

    def git_commit(self) -> str:
        """``<sha>`` / ``<sha>-dirty`` of the harness, or ``"uncommitted"`` when git cannot tell."""
        if self._git_commit_override:
            return self._git_commit_override
        repo = str(self._repo_root)
        try:
            head = self._runner.run(["git", "-c", f"safe.directory={repo}", "-C", repo, "rev-parse", "HEAD"], timeout=10.0)
        except Exception as exc:  # noqa: BLE001 - never raise out of environment capture
            _LOG.debug("git rev-parse failed: %s", exc)
            return "uncommitted"
        sha = head.stdout.strip()
        if head.returncode != 0 or not re.fullmatch(r"[0-9a-f]{7,64}", sha):
            return "uncommitted"
        try:
            status = self._runner.run(["git", "-c", f"safe.directory={repo}", "-C", repo, "status", "--porcelain"], timeout=10.0)
            if status.returncode == 0 and status.stdout.strip():
                return f"{sha}-dirty"
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("git status failed: %s", exc)
        return sha

    def list_groups(self) -> dict[str, Any]:
        """Run ``<core_binary> list-groups`` and return its JSON object (``{}`` on any failure)."""
        if not self._core_binary.is_file():
            _LOG.debug("core binary %s not found; versions unknown", self._core_binary)
            return {}
        try:
            completed = self._runner.run([str(self._core_binary), "list-groups"], timeout=30.0)
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("list-groups failed to run: %s", exc)
            return {}
        if completed.returncode != 0:
            _LOG.warning("list-groups exited %d: %s", completed.returncode, completed.stderr.strip()[:200])
            return {}
        lines = [line for line in completed.stdout.splitlines() if line.strip()]
        if not lines:
            return {}
        try:
            data = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            _LOG.warning("list-groups produced invalid JSON: %s", exc)
            return {}
        return data if isinstance(data, dict) else {}

    # --------------------------------------------------------------- per-field

    def wsl_version(self) -> str:
        """WSL package release from ``wslinfo`` (e.g. ``"2.7.14.0"``), or "unknown".

        SPEC §4.3 asks for the WSL2 version; the kernel banner (``/proc/version``) only restates
        ``kernel_version`` and is deliberately NOT used as a fallback so the column stays
        homogeneous. ``wslinfo`` needs no root and survives sudo's ``env_reset``; a missing
        binary comes back as rc 127 from the runner, a non-WSL Linux as no match.
        """
        for argv in _WSLINFO_ARGVS:
            try:
                completed = self._runner.run(list(argv), timeout=10.0)
            except Exception as exc:  # noqa: BLE001 - never raise out of environment capture
                _LOG.debug("%s failed: %s", argv, exc)
                continue
            text = completed.stdout.strip()
            if completed.ok and _WSL_VERSION_RE.fullmatch(text):
                return text
        return _UNKNOWN

    def cpu_model(self) -> str:
        """First ``model name`` of ``/proc/cpuinfo``; falls back to ``platform.processor()``."""
        text = self._read_text(self._proc_root / "cpuinfo")
        if text:
            match = _CPU_MODEL_RE.search(text)
            if match:
                return match.group(1).strip()
        return self._safe(platform.processor) or _UNKNOWN

    def ac_power(self) -> str:
        """``"ac"`` / ``"battery"`` from sysfs power supplies; ``"unknown"`` when sysfs has none (WSL2)."""
        supplies = self._sys_root / "class" / "power_supply"
        try:
            entries = sorted(p for p in supplies.iterdir())
        except OSError:
            return _UNKNOWN
        mains_states: list[str] = []
        battery_states: list[str] = []
        for entry in entries:
            kind = (self._read_text(entry / "type") or "").strip().lower()
            if kind == "mains":
                online = (self._read_text(entry / "online") or "").strip()
                if online in {"0", "1"}:
                    mains_states.append(online)
            elif kind == "battery":
                status = (self._read_text(entry / "status") or "").strip().lower()
                if status:
                    battery_states.append(status)
        if "1" in mains_states:
            return "ac"
        if mains_states:
            return "battery"
        if any(s in {"discharging"} for s in battery_states):
            return "battery"
        if any(s in {"charging", "full"} for s in battery_states):
            return "ac"
        return _UNKNOWN

    def initcwnd(self) -> int:
        """Largest ``initcwnd N`` found in ``ip route show`` (root namespace); default 10."""
        try:
            completed = self._runner.run(["ip", "route", "show"], timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("ip route show failed: %s", exc)
            return _DEFAULT_INITCWND
        if completed.returncode != 0:
            return _DEFAULT_INITCWND
        values = [int(m.group(1)) for m in _INITCWND_RE.finditer(completed.stdout)]
        return max(values) if values else _DEFAULT_INITCWND

    def tool_version(self, argv: list[str]) -> str:
        """First non-empty line of a tool's version output (stdout, then stderr) or "missing"."""
        try:
            completed = self._runner.run(argv, timeout=10.0)
        except Exception as exc:  # noqa: BLE001
            _LOG.debug("%s failed: %s", argv, exc)
            return _MISSING
        for stream in (completed.stdout, completed.stderr):
            for line in stream.splitlines():
                if line.strip():
                    return line.strip()
        return _MISSING

    # ---------------------------------------------------------------- helpers

    @staticmethod
    def _read_text(path: Path) -> str | None:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    @staticmethod
    def _safe(fn: Any) -> str | None:
        try:
            value = fn()
        except Exception:  # noqa: BLE001
            return None
        return str(value) if value else None


__all__ = ["EnvironmentCapture", "EnvironmentInfo"]
