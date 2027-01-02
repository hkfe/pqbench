"""Command-line entry point for pqbench (``pqbench`` / ``python -m pqbench``).

Subcommands (DESIGN.md §11): ``check-env``, ``init-db``, ``migrate-db`` (DESIGN.md §13.38),
``generate-certs``, ``build-core``, ``sweep``, ``analyse`` (alias ``analyze``), ``smoke``,
``list-runs`` and ``watch`` (the live read-only dashboard of DESIGN.md §13.28).

Design rules honoured here:

* Every sibling module is imported *lazily inside the subcommand function* so that ``--help``
  (and argument parsing in general) keeps working even when another module is broken or not
  yet present.
* ``sweep`` and ``smoke`` need root for namespaces/tc/tcpdump. They plan and print the duration
  estimate as the invoking user, then re-exec themselves through
  ``sudo env PYTHONUNBUFFERED=1 <venv python> -m pqbench …`` with the invoker's uid/gid, the
  repo root and the git commit passed on the command line (sudo-rs ``HOME``/``--preserve-env``
  semantics are not relied upon). Everything the root process creates (SQLite db, pcaps,
  figures) is ``chown``ed back to the invoker through :class:`OutputOwnership`.
  ``check-env`` never escalates; it prints the exact ``sudo`` commands instead.
* ``print`` is allowed only in this module; every other module logs.
* No ``subprocess`` here: system commands go through :class:`pqbench.commands.SubprocessRunner`
  so that root-requiring code paths stay unit-testable with a fake runner.
"""
from __future__ import annotations

import argparse
import dataclasses
import gzip
import importlib
import importlib.metadata
import importlib.util
import json
import logging
import os
import platform
import shlex
import shutil
import statistics
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

from pqbench import PqbenchError, __version__

if TYPE_CHECKING:  # pragma: no cover - typing only; runtime imports stay lazy through _import()
    from types import ModuleType

    from pqbench.analysis.plots import FigureOutput
    from pqbench.commands import CommandRunner
    from pqbench.environment import EnvironmentInfo
    from pqbench.netns import NamespaceManager, NetemController, RttVerifier
    from pqbench.profiles import NetworkProfile, TrialConfig
    from pqbench.runner import TrialRunner
    from pqbench.storage.models import Trial
    from pqbench.storage.repository import ResultRepository
    from pqbench.sweep import CellProfile, DurationEstimate, SweepConfig, SweepExecutor, SweepPlanner, SweepResult

LOG = logging.getLogger("pqbench.cli")

#: SPEC §1: Python 3.11+. The package uses ``enum.StrEnum``, ``typing.Self`` and ``datetime.UTC``;
#: on Ubuntu 22.04's 3.10 the editable install fails and the sibling imports raise ``ImportError``.
MIN_PYTHON: tuple[int, int] = (3, 11)

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIG = 2
EXIT_NO_TTY = 3

#: Subcommands that re-exec themselves under sudo when not already root.
ROOT_REQUIRED: frozenset[str] = frozenset({"sweep", "smoke"})

#: ``--resume`` without a run id resumes the most recent unfinished run.
RESUME_LATEST = 0

#: SPEC §1.1 — the definitive netem kernel gate, printed verbatim by ``check-env``.
NETEM_GATE_ADD: tuple[str, ...] = ("tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", "10ms")
NETEM_GATE_DEL: tuple[str, ...] = ("tc", "qdisc", "del", "dev", "lo", "root")
NETEM_GATE_SHELL = (
    "sudo tc qdisc add dev lo root netem delay 10ms && sudo tc qdisc del dev lo root && echo NETEM_OK"
)

#: Throwaway names for the root self-test (never collide with a running sweep).
SELFTEST_CLIENT_NS = "pqb_st_c"
SELFTEST_SERVER_NS = "pqb_st_s"
SELFTEST_VETH_CLIENT = "stc"
SELFTEST_VETH_SERVER = "sts"
SELFTEST_CLIENT_IP = "10.99.0.1"
SELFTEST_SERVER_IP = "10.99.0.2"
SELFTEST_BULK_PORT = 9000
SELFTEST_RTT_MS = 50.0
SELFTEST_LOSS_PCT = 20.0
MAX_ETHERNET_FRAME = 1514

# -- drop-granularity gate (the check the 2-MSS super-packet bug slipped past) -----------------
#: Port of the gate's bulk transfer (distinct from ``SELFTEST_BULK_PORT``).
SELFTEST_GAP_PORT = 9001
#: Per-direction loss while the gate runs: high enough that ~1 MiB produces dozens of drops, low
#: enough that TCP still finishes the transfer in seconds.
SELFTEST_GAP_LOSS_PCT = 5.0
#: Bytes pushed in EACH direction (~724 MSS-sized segments per direction at MSS 1448).
SELFTEST_GAP_BYTES = 1 << 20
#: Wall-clock budget for the two transfers (loss recovery at RTO_min 200 ms dominates).
SELFTEST_GAP_TIMEOUT_S = 120.0
#: Fewest first-pass gaps a direction needs before its granularity histogram means anything.
SELFTEST_MIN_GAPS = 3
#: A gap counts as "a whole number of segments" when it is within this fraction of a multiple of
#: the MSS; anything else is reported as ragged rather than silently rounded.
GAP_MSS_TOLERANCE = 0.02

KEX_CONFIG_NAMES: tuple[str, ...] = ("classical", "hybrid", "pq_only", "pq_only_1024", "pq_only_512", "hybrid_p256")
CERT_PROFILE_NAMES: tuple[str, ...] = ("ecdsa_p256", "mldsa44", "rsa2048")

#: SPEC §3.1: the linked provider MUST offer X25519 (``classical``) and X25519MLKEM768 (``hybrid``);
#: "fail loudly if the required ones are missing". Only the pure post-quantum configs -- ``pq_only``
#: (MLKEM768) and ``pq_only_1024`` (MLKEM1024) -- may be recorded as unavailable and skipped. Enforced at ``check-env`` (FAIL) and ``sweep``/``smoke`` (exit 2), the
#: two places the linked provider is actually interrogated (DESIGN §13.27).
REQUIRED_KEX_CONFIGS: frozenset[str] = frozenset({"classical", "hybrid"})

#: ``runs.capture_point`` values: where tcpdump sits (DESIGN §13.4) or that it never ran (§13.23).
CAPTURE_POINT_VETH_C = "veth-c-post-qdisc"
CAPTURE_POINT_NONE = "none"

# ``watch`` (the live read-only dashboard, DESIGN §13.28). Defaults live here, not in argparse
# strings, so the help text and the validation cannot drift apart.
WATCH_DEFAULT_HOST = "127.0.0.1"
WATCH_DEFAULT_PORT = 8787
#: Highest TCP port number: anything above is a usage error, not an ``OverflowError`` from ``bind``.
WATCH_MAX_PORT = 65535
WATCH_DEFAULT_REFRESH_S = 2.0
#: Rebuilding the JSON state costs one sqlite open + a handful of queries; below this the
#: dashboard would spend more time polling than the sweep spends writing.
WATCH_MIN_REFRESH_S = 0.5
WATCH_DEFAULT_DEMO_RATE = 4.0
#: Loopback-only bind addresses: anything else exposes the (unauthenticated) read-only API.
WATCH_LOCAL_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
#: How long the banner waits for ``--demo``'s writer thread to create its run.
WATCH_DEMO_START_TIMEOUT_S = 2.0
#: Poll interval of the idle wait loop (Ctrl-C is what normally ends it).
WATCH_TICK_S = 0.5

# --------------------------------------------------------------------------------------------
# Errors and small helpers
# --------------------------------------------------------------------------------------------


class CliError(PqbenchError):
    """A user-facing CLI error carrying the process exit code to use."""

    def __init__(self, message: str, exit_code: int = EXIT_FAILURE) -> None:
        super().__init__(message)
        self.exit_code = exit_code


def default_repo_root() -> Path:
    """Repository root: the parent of the ``pqbench`` package directory."""
    return Path(__file__).resolve().parent.parent


def _abs(path: Path | str | None, default: Path) -> Path:
    """Return ``path`` (or ``default``) as an absolute path without resolving symlinks."""
    chosen = Path(path) if path is not None else default
    return Path(os.path.abspath(os.path.expanduser(str(chosen))))


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _err(message: str) -> None:
    print(f"pqbench: {message}", file=sys.stderr, flush=True)


def _out(message: str = "") -> None:
    print(message, flush=True)


def _exit_code(code: object) -> int:
    if code is None:
        return EXIT_OK
    if isinstance(code, int):
        return code
    return EXIT_FAILURE


def configure_logging(verbosity: int) -> None:
    """WARNING by default, INFO with ``-v``, DEBUG with ``-vv``; always to stderr."""
    level = logging.WARNING if verbosity <= 0 else logging.INFO if verbosity == 1 else logging.DEBUG
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=level,
            stream=sys.stderr,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )
    root.setLevel(level)
    logging.getLogger("pqbench").setLevel(level)


def _import(module: str) -> Any:
    """Import a sibling module lazily; a missing/broken module is a configuration error."""
    try:
        return importlib.import_module(module)
    except Exception as exc:  # noqa: BLE001 - a broken sibling must surface as a clear CLI error
        raise CliError(f"cannot import {module}: {type(exc).__name__}: {exc}", EXIT_CONFIG) from exc


def _subprocess_runner() -> CommandRunner:
    commands = _import("pqbench.commands")
    return commands.SubprocessRunner()


def _construct(cls: type, **values: Any) -> Any:
    """Instantiate a dataclass from a superset of keyword values.

    Only names that are fields of ``cls`` are passed on, so this module tolerates additive
    schema changes in the storage models; a *missing* required field still raises ``TypeError``
    (that is a genuine integration mismatch and must be visible).
    """
    names = {f.name for f in dataclasses.fields(cls)}
    return cls(**{k: v for k, v in values.items() if k in names})


def find_cargo(which: Callable[[str], str | None] = shutil.which, home: Path | None = None) -> str | None:
    """Locate ``cargo`` on PATH or in ``~/.cargo/bin`` (rustup's default, not on sudo's secure_path)."""
    found = which("cargo")
    if found:
        return found
    candidate = (home or Path.home()) / ".cargo" / "bin" / "cargo"
    return str(candidate) if candidate.is_file() else None


# --------------------------------------------------------------------------------------------
# Repository paths
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RepoPaths:
    """Well-known locations inside the repository (all absolute)."""

    repo_root: Path

    @property
    def core_binary(self) -> Path:
        """``pqbench-core/target/release/pqbench-core`` — the Rust handshake binary."""
        return self.repo_root / "pqbench-core" / "target" / "release" / "pqbench-core"

    @property
    def bpf_object(self) -> Path:
        """``bpf/build/pqtc.bpf.o`` — the tc programs of the ack_hold arm and forced drops (``make bpf``)."""
        return self.repo_root / "bpf" / "build" / "pqtc.bpf.o"

    @property
    def core_manifest(self) -> Path:
        return self.repo_root / "pqbench-core" / "Cargo.toml"

    @property
    def cert_root(self) -> Path:
        """``fixtures/certs`` — written by ``generate-certs``."""
        return self.repo_root / "fixtures" / "certs"

    @property
    def pcap_root(self) -> Path:
        """``runs/`` — the parent of every database's pcap root (see :meth:`pcap_root_for`)."""
        return self.repo_root / "runs"

    def pcap_root_for(self, db: Path) -> Path:
        """``runs/<db stem>/`` — pcaps land in ``runs/<db stem>/<run_id>/pcaps/trial-<n>.pcap``.

        Per database, because ``run_id`` restarts at 1 in every database: a shared ``runs/<run_id>``
        let one experiment overwrite another's captures (RESULTS-CLIFF §5.1, HANDOFF §3.2).
        """
        return self.pcap_root / Path(db).stem

    @property
    def smoke_config(self) -> Path:
        return self.repo_root / "configs/sweeps/sweep-smoke.yaml"

    @property
    def default_config(self) -> Path:
        return self.repo_root / "sweep.yaml"

    @property
    def calibration(self) -> Path:
        """Repo-level calibration file written by ``smoke`` and read by ``sweep``."""
        return self.repo_root / "calibration.json"


# --------------------------------------------------------------------------------------------
# Output ownership (root re-exec support)
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OutputOwnership:
    """uid/gid of the invoking user; used to ``chown`` root-created outputs back to them."""

    uid: int
    gid: int

    def adopt(self, path: Path) -> None:
        """``os.chown`` ``path`` when running as root and the owner differs; never raises."""
        if os.geteuid() != 0:
            return
        try:
            st = os.stat(path)
        except OSError:
            return
        if (st.st_uid, st.st_gid) == (self.uid, self.gid):
            return
        try:
            os.chown(path, self.uid, self.gid)
        except OSError as exc:
            LOG.debug("chown %s failed: %s", path, exc)

    def adopt_tree(self, path: Path) -> None:
        """``adopt`` a directory and everything below it (figures, pcaps)."""
        self.adopt(path)
        if not path.is_dir():
            return
        for dirpath, dirnames, filenames in os.walk(path):
            base = Path(dirpath)
            for name in dirnames:
                self.adopt(base / name)
            for name in filenames:
                self.adopt(base / name)

    @classmethod
    def from_args_or_env(cls, args: argparse.Namespace) -> OutputOwnership:
        """Precedence: ``--invoker-uid/--invoker-gid`` → ``SUDO_UID/SUDO_GID`` → ``stat(repo_root)``."""
        uid = getattr(args, "invoker_uid", None)
        gid = getattr(args, "invoker_gid", None)
        if uid is not None and gid is not None:
            return cls(int(uid), int(gid))
        env_uid = os.environ.get("SUDO_UID")
        env_gid = os.environ.get("SUDO_GID")
        if env_uid is not None and env_gid is not None:
            try:
                return cls(int(env_uid), int(env_gid))
            except ValueError:
                LOG.debug("ignoring malformed SUDO_UID/SUDO_GID %r/%r", env_uid, env_gid)
        repo_root = Path(getattr(args, "repo_root", None) or default_repo_root())
        try:
            st = os.stat(repo_root)
        except OSError:
            return cls(os.getuid(), os.getgid())
        return cls(st.st_uid, st.st_gid)


def build_sudo_command(
    argv: Sequence[str],
    *,
    repo_root: Path,
    git_commit: str | None,
    python: str = sys.executable,
    uid: int | None = None,
    gid: int | None = None,
) -> list[str]:
    """The exact command a root re-exec runs (also printed when no TTY is available)."""
    cmd = ["sudo", "env", "PYTHONUNBUFFERED=1", python, "-m", "pqbench", *argv]
    cmd += ["--invoker-uid", str(os.getuid() if uid is None else uid)]
    cmd += ["--invoker-gid", str(os.getgid() if gid is None else gid)]
    cmd += ["--repo-root", str(repo_root)]
    if git_commit:
        cmd += ["--git-commit", git_commit]
    cmd.append("--invoked-via-sudo")
    return cmd


def reexec_with_sudo(
    args: argparse.Namespace,
    argv: Sequence[str],
    *,
    git_commit: str | None = None,
    isatty: Callable[[int], bool] = os.isatty,
    execvp: Callable[[str, Sequence[str]], Any] = os.execvp,
    stderr: IO[str] | None = None,
) -> int:
    """Re-exec the current invocation as root.

    Preconditions (checked by the caller): ``os.geteuid() != 0``, the subcommand is in
    :data:`ROOT_REQUIRED` and ``--dry-run`` was not given. ``argv`` is the subcommand argv with
    every path already absolute. Never returns on success (``execvp``). Without a TTY sudo
    cannot prompt, so the exact command is printed and :data:`EXIT_NO_TTY` is returned.
    """
    repo_root = _abs(getattr(args, "repo_root", None), default_repo_root())
    cmd = build_sudo_command(argv, repo_root=repo_root, git_commit=git_commit)
    err = stderr or sys.stderr
    if not isatty(0):
        print(
            "pqbench: this subcommand needs root (network namespaces, tc, tcpdump) and sudo needs a\n"
            "terminal to ask for your password, but stdin is not a TTY. Run it from an interactive\n"
            "shell, or run exactly:\n\n  " + shlex.join(cmd) + "\n",
            file=err,
            flush=True,
        )
        return EXIT_NO_TTY
    print(f"pqbench: re-executing as root: {shlex.join(cmd)}", file=err, flush=True)
    sys.stdout.flush()
    sys.stderr.flush()
    execvp("sudo", cmd)
    return EXIT_FAILURE  # pragma: no cover - execvp does not return


# --------------------------------------------------------------------------------------------
# check-env
# --------------------------------------------------------------------------------------------

PASS = "PASS"
FAIL = "FAIL"
WARN = "WARN"
SKIP = "SKIP"


@dataclass(frozen=True, slots=True)
class CheckResult:
    """One line of the ``check-env`` report."""

    name: str
    status: str
    detail: str
    lines: tuple[str, ...] = ()

    def render(self) -> str:
        head = f"[{self.status}] {self.name:<20} {self.detail}"
        if not self.lines:
            return head
        return head + "\n" + "\n".join(f"{'':8}{line}" for line in self.lines)


@dataclass(frozen=True, slots=True)
class EnvReport:
    """The complete ``check-env`` outcome."""

    results: tuple[CheckResult, ...]
    euid: int

    @property
    def failed(self) -> tuple[CheckResult, ...]:
        return tuple(r for r in self.results if r.status == FAIL)

    @property
    def skipped(self) -> tuple[CheckResult, ...]:
        return tuple(r for r in self.results if r.status == SKIP)

    @property
    def ok(self) -> bool:
        """True iff nothing that was actually checked failed (skips and warnings do not count)."""
        return not self.failed

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.ok else EXIT_FAILURE

    def summary(self) -> str:
        n_fail = len(self.failed)
        n_skip = len(self.skipped)
        n_warn = sum(1 for r in self.results if r.status == WARN)
        n_pass = sum(1 for r in self.results if r.status == PASS)
        verdict = "OK" if self.ok else "FAILED"
        return f"check-env: {verdict} ({n_pass} passed, {n_warn} warnings, {n_skip} skipped, {n_fail} failed)"


@dataclass(frozen=True, slots=True)
class KernelConfig:
    """Parsed ``/proc/config.gz`` values for the options we care about."""

    values: Mapping[str, str]  # option -> "y" | "m" | "n" ; missing key = unknown
    source: str

    def state(self, option: str) -> str:
        return self.values.get(option, "?")

    def enabled(self, option: str) -> bool:
        return self.values.get(option) in {"y", "m"}


@dataclass(frozen=True, slots=True)
class DropGranularity:
    """How many MSS each netem drop removed from one direction of a stream.

    THE measurement the 2-MSS super-packet bug hid from every other check.  netem
    enqueues whole skbs, so if TCP builds a two-segment skb (kernel default
    ``tcp_min_tso_segs=2``, or a ``gso_max_segs`` above 1) one configured
    "per-packet" drop deletes **two** segments from the wire — while the pcap
    still shows correct 1514-byte frames, because segmentation happens after the
    qdisc.  The only visible symptom is the size of the holes the first pass
    leaves behind: under honest per-packet loss almost every hole is one MSS and
    two-MSS holes are ``p`` times rarer; with super-packets every hole is a
    multiple.

    ``gaps_bytes`` are the first-pass holes in capture order (a retransmission
    filling a hole is not a new hole).  Purely derived data: no I/O.
    """

    direction: str
    mss: int
    gaps_bytes: tuple[int, ...]
    single: int
    paired: int
    larger: int
    ragged: int

    @property
    def total(self) -> int:
        """Number of first-pass holes measured."""
        return len(self.gaps_bytes)

    @property
    def multi(self) -> int:
        """Holes of two or more segments."""
        return self.paired + self.larger

    @property
    def ok(self) -> bool:
        """True when enough holes were seen AND one-segment holes dominate them."""
        return self.total >= SELFTEST_MIN_GAPS and self.single >= 1 and self.single > self.multi + self.ragged

    @property
    def reason(self) -> str:
        """Why :attr:`ok` is what it is, in one sentence."""
        if self.total < SELFTEST_MIN_GAPS:
            return (
                f"only {self.total} first-pass gap(s) in {self.direction} (need >= {SELFTEST_MIN_GAPS}): the "
                "transfer produced too few drops to say anything — raise the loss or the transfer size"
            )
        if self.single == 0:
            return (
                f"NO one-segment gap in {self.direction}: every drop removed several segments, so netem is "
                "dropping multi-segment super-packets and the configured per-packet loss is not what the link "
                "applies"
            )
        if not self.ok:
            return (
                f"multi-segment gaps ({self.multi} of {self.total}) outnumber one-segment gaps ({self.single}) in "
                f"{self.direction}: under independent per-packet loss they should be ~p times RARER, so the drop "
                "unit is bigger than one segment"
            )
        return f"one-segment gaps dominate in {self.direction} ({self.single} of {self.total}): drop unit is 1 MSS"

    def histogram(self) -> str:
        """``1xMSS=34 2xMSS=1 >=3xMSS=0 ragged=0`` — the evidence line for the report."""
        return f"1xMSS={self.single} 2xMSS={self.paired} >=3xMSS={self.larger} ragged={self.ragged}"


def observed_mss(packets: Iterable[Any], direction: str) -> int:
    """Largest TCP payload seen in ``direction`` (the segment size the sender really used); 0 if none."""
    return max((int(p.payload_len) for p in packets if p.direction == direction and p.payload_len > 0), default=0)


def first_pass_gaps(packets: Iterable[Any], direction: str, *, mss: int) -> DropGranularity:
    """Classify the first-pass sequence holes of one direction as 1 / 2 / >=3 MSS (pure).

    ``packets`` are ``pqbench.capture.CapturedPacket``-shaped objects in capture
    order (``direction``, ``rel_seq``, ``payload_len``).  A hole is counted when a
    payload-bearing segment starts **above** the highest contiguous byte seen so
    far; the hole's size is that distance.  Data at or below the high-water mark
    (retransmissions, the later repair of the hole, partial overlaps) never
    creates a hole, so each drop event is counted exactly once, at the moment the
    receiver first sees it.
    """
    if mss <= 0:
        raise ValueError(f"mss must be positive, got {mss}")
    expected: int | None = None
    gaps: list[int] = []
    for packet in packets:
        if packet.direction != direction or int(packet.payload_len) <= 0:
            continue
        start = int(packet.rel_seq)
        end = start + int(packet.payload_len)
        if expected is None:  # anchor on the first data segment: nothing before it is a hole
            expected = end
            continue
        if start > expected:
            gaps.append(start - expected)
            expected = end
        elif end > expected:
            expected = end
    single = paired = larger = ragged = 0
    for gap in gaps:
        segments = round(gap / mss)
        if segments < 1 or abs(gap - segments * mss) > GAP_MSS_TOLERANCE * mss:
            ragged += 1
        elif segments == 1:
            single += 1
        elif segments == 2:
            paired += 1
        else:
            larger += 1
    return DropGranularity(direction, int(mss), tuple(gaps), single, paired, larger, ragged)


#: The gate's server side: send ``SELFTEST_GAP_BYTES``, then drain what the client sends back.
SELFTEST_GAP_SERVER_SRC = (
    "import socket\n"
    "s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    f"s.bind(('{SELFTEST_SERVER_IP}',{SELFTEST_GAP_PORT}));s.listen(1)\n"
    "c,_=s.accept()\n"
    f"c.settimeout({SELFTEST_GAP_TIMEOUT_S!r})\n"
    f"c.sendall(b'x'*{SELFTEST_GAP_BYTES})\n"
    "n=0\n"
    "while True:\n"
    "    b=c.recv(65536)\n"
    "    if not b: break\n"
    "    n+=len(b)\n"
    "c.close();print('server received',n)\n"
)

#: The gate's client side: drain the server's bytes, then send the same volume back (so the
#: CLIENT->SERVER direction is measured too), then half-close.  The connect loop polls instead of
#: sleeping a fixed time (DESIGN forbids fixed readiness waits).
SELFTEST_GAP_CLIENT_SRC = (
    "import socket,time\n"
    "deadline=time.monotonic()+10.0\n"
    "while True:\n"
    "    try:\n"
    f"        s=socket.create_connection(('{SELFTEST_SERVER_IP}',{SELFTEST_GAP_PORT}),timeout=1.0)\n"
    "        break\n"
    "    except OSError:\n"
    "        if time.monotonic()>deadline: raise\n"
    "        time.sleep(0.02)\n"
    f"s.settimeout({SELFTEST_GAP_TIMEOUT_S!r})\n"
    "got=0\n"
    f"while got<{SELFTEST_GAP_BYTES}:\n"
    "    b=s.recv(65536)\n"
    "    if not b: break\n"
    "    got+=len(b)\n"
    f"s.sendall(b'y'*{SELFTEST_GAP_BYTES})\n"
    "s.shutdown(socket.SHUT_WR)\n"
    "print('client received',got)\n"
)


#: Where NixOS keeps the running kernel's modules (``/lib/modules`` does not exist there).
NIXOS_MODULES_ROOTS: tuple[Path, ...] = (
    Path("/run/booted-system/kernel-modules/lib/modules"),
    Path("/run/current-system/kernel-modules/lib/modules"),
)


class EnvChecker:
    """Implements ``pqbench check-env``.

    Every external dependency (tool lookup, ``/proc``, ``/lib/modules``, the command runner,
    the effective uid) is injectable so the report can be unit-tested on any machine and the
    root-only paths can be driven with a fake runner.
    """

    REQUIRED_TOOLS: tuple[str, ...] = ("ip", "tc", "tcpdump", "ethtool", "ping")
    BUILD_TOOLS: tuple[str, ...] = ("cargo", "cc", "cmake", "pkg-config", "git")
    REQUIRED_PY: tuple[tuple[str, str], ...] = (
        ("scapy", "scapy"),
        ("dpkt", "dpkt"),
        ("matplotlib", "matplotlib"),
        ("numpy", "numpy"),
        ("yaml", "PyYAML"),
    )
    OPTIONAL_PY: tuple[tuple[str, str], ...] = (("pytest", "pytest"),)
    KERNEL_REQUIRED: tuple[str, ...] = (
        "CONFIG_NET_SCH_NETEM",
        "CONFIG_NET_SCH_TBF",
        "CONFIG_NET_SCH_PRIO",
        "CONFIG_NET_NS",
        "CONFIG_VETH",
    )

    def __init__(
        self,
        *,
        repo_root: Path,
        core_binary: Path,
        cert_root: Path,
        full: bool = False,
        runner: CommandRunner | None = None,
        which: Callable[[str], str | None] = shutil.which,
        proc_root: Path = Path("/proc"),
        modules_root: Path = Path("/lib/modules"),
        sys_root: Path = Path("/sys"),
        kernel_release: str | None = None,
        euid: int | None = None,
        home: Path | None = None,
        python: str = sys.executable,
        loopback: bool = True,
        timer_keeper: str = "auto",
        out: IO[str] | None = None,
    ) -> None:
        self.repo_root = repo_root
        self.core_binary = core_binary
        self.cert_root = cert_root
        self.full = full
        self._runner = runner
        self._which = which
        self.proc_root = proc_root
        self.modules_root = modules_root
        self.sys_root = sys_root
        self.kernel_release = kernel_release or platform.release()
        self.euid = os.geteuid() if euid is None else euid
        self.home = home or Path.home()
        self.python = python
        self.loopback = loopback
        self.timer_keeper = timer_keeper
        self._out = out or sys.stdout
        self._results: list[CheckResult] = []
        self._listing: dict[str, Any] | None = None
        self._manifest: dict[str, Any] | None = None
        self._runner_error: str = ""
        self._kernel_config: KernelConfig | None = None
        self._kernel_config_read = False

    # -- infrastructure ------------------------------------------------------------------

    def _emit(self, result: CheckResult) -> None:
        self._results.append(result)
        print(result.render(), file=self._out, flush=True)

    def runner(self) -> CommandRunner | None:
        """The command runner, importing :mod:`pqbench.commands` on first use (None if broken)."""
        if self._runner is None:
            try:
                commands = importlib.import_module("pqbench.commands")
            except Exception as exc:  # noqa: BLE001
                self._runner_error = f"{type(exc).__name__}: {exc}"
                return None
            self._runner = commands.SubprocessRunner()
        return self._runner

    def run(self) -> EnvReport:
        """Run every check, printing progressively, and return the report."""
        is_root = self.euid == 0
        print(
            f"pqbench check-env v{__version__} — kernel {self.kernel_release}, "
            f"python {platform.python_version()} ({self.python}), euid {self.euid}"
            + (" (root)" if is_root else " (not root)"),
            file=self._out,
            flush=True,
        )
        self.check_python_version()
        self.check_kernel_config()
        self.check_netem_module()
        self.check_tools()
        self.check_build_tools()
        self.check_python_deps()
        self.check_core_binary()
        self.check_cert_fixtures()
        if self.loopback:
            self.check_loopback_handshakes()
        else:
            self._emit(CheckResult("loopback handshake", SKIP, "disabled"))
        self.check_timing()
        if is_root:
            self.check_netem_gate()
            self.check_netns_selftest()
        else:
            self.print_root_hint()
        report = EnvReport(tuple(self._results), self.euid)
        print(report.summary(), file=self._out, flush=True)
        return report

    # -- individual checks ---------------------------------------------------------------

    def check_python_version(self) -> None:
        """SPEC §1 asks for Python 3.11+; Ubuntu 22.04 ships 3.10, where every sibling import fails.

        Emitted first so that on an old interpreter the report explains the cause instead of a
        cascade of ``pqbench.commands not importable: ImportError: cannot import name 'UTC'`` SKIPs.
        ``sys.version_info`` is read at call time so tests can monkeypatch it.
        """
        info = sys.version_info
        running = f"{info[0]}.{info[1]}.{info[2]}"
        required = ".".join(str(part) for part in MIN_PYTHON)
        if tuple(info[:2]) < MIN_PYTHON:
            self._emit(
                CheckResult(
                    "python version",
                    FAIL,
                    f"python {running} < {required} required",
                    (
                        "Ubuntu 24.04 ships 3.12; on 22.04 install python3.11 python3.11-venv (deadsnakes PPA) and",
                        "recreate the venv: python3.11 -m venv .venv && .venv/bin/python -m pip install -e '.[test]'",
                    ),
                )
            )
            return
        self._emit(CheckResult("python version", PASS, f"python {running} (>= {required})"))

    def read_kernel_config(self) -> KernelConfig | None:
        """Parse ``/proc/config.gz`` once; None when it is absent/unreadable."""
        if not self._kernel_config_read:
            self._kernel_config = self._parse_kernel_config()
            self._kernel_config_read = True
        return self._kernel_config

    def _parse_kernel_config(self) -> KernelConfig | None:
        path = self.proc_root / "config.gz"
        wanted = set(self.KERNEL_REQUIRED)
        values: dict[str, str] = {}
        try:
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("# CONFIG_") and line.endswith(" is not set"):
                        name = line[2 : -len(" is not set")]
                        if name in wanted:
                            values[name] = "n"
                    elif line.startswith("CONFIG_") and "=" in line:
                        name, _, value = line.partition("=")
                        if name in wanted:
                            values[name] = value.strip().strip('"')
        except (OSError, EOFError) as exc:
            LOG.debug("kernel config unreadable: %s", exc)
            return None
        return KernelConfig(values, str(path))

    def check_kernel_config(self) -> None:
        cfg = self.read_kernel_config()
        if cfg is None:
            self._emit(
                CheckResult(
                    "kernel config",
                    SKIP,
                    f"{self.proc_root / 'config.gz'} not readable; rely on the tc gate below",
                )
            )
            return
        parts = [f"{opt.removeprefix('CONFIG_')}={cfg.state(opt)}" for opt in self.KERNEL_REQUIRED]
        missing = [opt for opt in self.KERNEL_REQUIRED if not cfg.enabled(opt)]
        detail = " ".join(parts) + f"  ({cfg.source})"
        if missing:
            self._emit(
                CheckResult(
                    "kernel config",
                    FAIL,
                    detail,
                    (
                        "missing: " + ", ".join(missing),
                        "The WSL2 kernel lacks netem/tbf/prio support. Build a custom WSL2 kernel with "
                        "CONFIG_NET_SCH_NETEM=y CONFIG_NET_SCH_TBF=y CONFIG_NET_SCH_PRIO=y (see README).",
                    ),
                )
            )
        else:
            self._emit(CheckResult("kernel config", PASS, detail))

    def _module_roots(self) -> list[Path]:
        """``modules_root``, plus NixOS's module trees when it is the FHS default (NixOS has no ``/lib/modules``)."""
        roots = [self.modules_root]
        if self.modules_root == Path("/lib/modules"):
            roots += list(NIXOS_MODULES_ROOTS)
        return roots

    def netem_module_paths(self) -> list[Path]:
        for root in self._module_roots():
            sched = root / self.kernel_release / "kernel" / "net" / "sched"
            try:
                found = sorted(sched.glob("sch_netem.ko*"))
            except OSError:
                found = []
            if found:
                return found
        return []

    def netem_loaded(self) -> bool:
        """True when ``sch_netem`` is loaded or built in (``/sys/module/sch_netem`` exists)."""
        try:
            text = (self.proc_root / "modules").read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        if any(line.split(" ", 1)[0] == "sch_netem" for line in text.splitlines()):
            return True
        return (self.sys_root / "module" / "sch_netem").is_dir()

    def check_netem_module(self) -> None:
        cfg = self.read_kernel_config()
        builtin = cfg is not None and cfg.state("CONFIG_NET_SCH_NETEM") == "y"
        paths = self.netem_module_paths()
        loaded = self.netem_loaded()
        if builtin:
            self._emit(CheckResult("netem module", PASS, "sch_netem built into the kernel (=y)"))
        elif paths:
            state = "loaded" if loaded else "on disk, autoloaded by tc on first use"
            self._emit(CheckResult("netem module", PASS, f"{paths[0]} ({state})"))
        elif loaded:
            self._emit(CheckResult("netem module", PASS, "sch_netem is loaded (no .ko on disk needed)"))
        else:
            sched = self.modules_root / self.kernel_release / "kernel" / "net" / "sched"
            self._emit(
                CheckResult(
                    "netem module",
                    FAIL,
                    f"sch_netem.ko not found under {sched} and not loaded",
                    ("`tc qdisc add ... netem` will fail with 'Specified qdisc kind is unknown'.",),
                )
            )

    def check_tools(self) -> None:
        found: list[str] = []
        missing: list[str] = []
        for tool in self.REQUIRED_TOOLS:
            path = self._which(tool)
            (found if path else missing).append(f"{tool}={path}" if path else tool)
        if missing:
            self._emit(
                CheckResult(
                    "tools",
                    FAIL,
                    "missing: " + ", ".join(missing),
                    ("sudo apt install iproute2 tcpdump ethtool iputils-ping", *found),
                )
            )
        else:
            self._emit(CheckResult("tools", PASS, " ".join(found)))

    def check_build_tools(self) -> None:
        found: list[str] = []
        missing: list[str] = []
        for tool in self.BUILD_TOOLS:
            path = find_cargo(self._which, self.home) if tool == "cargo" else self._which(tool)
            (found if path else missing).append(f"{tool}={path}" if path else tool)
        if missing:
            hints = []
            if "cargo" in missing:
                hints.append("rustup: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh")
            if {"cc", "cmake", "pkg-config"} & set(missing):
                hints.append("sudo apt install build-essential cmake pkg-config")
            self._emit(
                CheckResult(
                    "build tools",
                    WARN,
                    "missing: " + ", ".join(missing) + " (needed only to build pqbench-core)",
                    (*hints, *found),
                )
            )
        else:
            self._emit(CheckResult("build tools", PASS, " ".join(found)))

    def check_python_deps(self) -> None:
        found: list[str] = []
        missing: list[str] = []
        for module, dist in self.REQUIRED_PY:
            if importlib.util.find_spec(module) is None:
                missing.append(dist)
                continue
            try:
                version = importlib.metadata.version(dist)
            except importlib.metadata.PackageNotFoundError:
                version = "?"
            found.append(f"{dist} {version}")
        optional_missing = [dist for module, dist in self.OPTIONAL_PY if importlib.util.find_spec(module) is None]
        if missing:
            self._emit(
                CheckResult(
                    "python deps",
                    FAIL,
                    "missing: " + ", ".join(missing),
                    (f"{self.python} -m pip install -e '.[test]'", *found),
                )
            )
            return
        detail = ", ".join(found)
        if optional_missing:
            detail += "; optional missing: " + ", ".join(optional_missing)
        self._emit(CheckResult("python deps", PASS, detail))

    def check_core_binary(self) -> None:
        if not self.core_binary.is_file():
            self._emit(
                CheckResult(
                    "pqbench-core",
                    SKIP,
                    f"not built: {self.core_binary}",
                    ("run `make build-core` (or `pqbench build-core`) as your user, never as root",),
                )
            )
            return
        runner = self.runner()
        if runner is None:
            self._emit(CheckResult("pqbench-core", SKIP, f"pqbench.commands not importable: {self._runner_error}"))
            return
        try:
            result = runner.run([str(self.core_binary), "list-groups"], timeout=30)
        except PqbenchError as exc:
            self._emit(CheckResult("pqbench-core", FAIL, f"list-groups failed: {exc}"))
            return
        if result.returncode != 0:
            self._emit(
                CheckResult(
                    "pqbench-core",
                    FAIL,
                    f"list-groups exit {result.returncode}",
                    tuple(result.stderr.strip().splitlines()[-5:]),
                )
            )
            return
        try:
            listing = json.loads(result.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError) as exc:
            self._emit(CheckResult("pqbench-core", FAIL, f"list-groups printed no JSON: {exc}"))
            return
        self._listing = listing
        lines = [
            f"pqbench-core {listing.get('pqbench_core_version', '?')}, rustls {listing.get('rustls_version', '?')}, "
            f"{listing.get('provider_name', '?')} {listing.get('provider_version', '?')}",
            "named groups offered by the provider:",
        ]
        for group in listing.get("groups", []):
            cfg = group.get("config_name") or "-"
            lines.append(
                f"  {group.get('name', '?'):<22} {group.get('codepoint_hex', '?'):<8} config={cfg:<13} "
                f"available={group.get('available')}"
            )
        lines.append("target key-exchange configurations:")
        unavailable = []
        for cfg in listing.get("configs", []):
            mark = "available" if cfg.get("available") else "UNAVAILABLE"
            lines.append(f"  {cfg.get('config_name', '?'):<13} -> {cfg.get('group', '?'):<18} {mark}")
            if not cfg.get("available"):
                unavailable.append(str(cfg.get("config_name")))
        for prof in listing.get("cert_profiles", []):
            reason = f" ({prof.get('reason')})" if prof.get("reason") else ""
            lines.append(
                f"  cert profile {prof.get('name', '?'):<11} "
                f"{'available' if prof.get('available') else 'UNAVAILABLE'}{reason}"
            )
        required_missing = [c for c in unavailable if c in REQUIRED_KEX_CONFIGS]
        if required_missing:
            # SPEC §3.1: a provider without X25519 / X25519MLKEM768 is a loud failure, not a footnote.
            status = FAIL
            detail = "REQUIRED kex configs unavailable in the linked provider: " + ", ".join(required_missing)
            lines.append(
                "SPEC §3.1: classical (X25519) and hybrid (X25519MLKEM768) must be offered; only pq_only may be "
                "skipped. Rebuild pqbench-core against a rustls/aws-lc-rs that offers them (docs/DEPENDENCIES.md); "
                "`pqbench sweep` refuses to run (exit 2) until they are available."
            )
        elif unavailable:
            status = WARN
            detail = "optional configs unavailable (recorded and skipped): " + ", ".join(unavailable)
        else:
            status = PASS
            detail = "list-groups OK"
        self._emit(CheckResult("pqbench-core", status, detail, tuple(lines)))

    def check_cert_fixtures(self) -> None:
        manifest_path = self.cert_root / "manifest.json"
        if not manifest_path.is_file():
            self._emit(
                CheckResult(
                    "certificates",
                    SKIP,
                    f"{manifest_path} missing",
                    ("run `pqbench generate-certs` (needs the built pqbench-core)",),
                )
            )
            return
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self._emit(CheckResult("certificates", FAIL, f"unreadable manifest {manifest_path}: {exc}"))
            return
        self._manifest = manifest
        lines = []
        status = PASS
        profiles = manifest.get("profiles", {})
        for name in CERT_PROFILE_NAMES:
            entry = profiles.get(name)
            if entry is None:
                lines.append(f"  {name:<11} not generated")
                continue
            if entry.get("available"):
                depths = ", ".join(sorted(entry.get("depths", {}).keys()))
                lines.append(f"  {name:<11} available  ({entry.get('signature_algorithm', '?')}; depths {depths})")
            else:
                lines.append(f"  {name:<11} UNAVAILABLE: {entry.get('reason')}")
                if name == "mldsa44":
                    status = WARN
                    lines.append("  -> ML-DSA certificates unsupported; sweeps fall back to ECDSA only (recorded in run metadata)")
        detail = f"{manifest_path} (root_in_chain={manifest.get('root_in_chain')})"
        if not profiles.get("ecdsa_p256", {}).get("available"):
            status = FAIL
            detail = "ecdsa_p256 profile unavailable — " + detail
        self._emit(CheckResult("certificates", status, detail, tuple(lines)))

    def available_kex(self) -> list[str]:
        if not self._listing:
            return []
        return [str(c["config_name"]) for c in self._listing.get("configs", []) if c.get("available")]

    def available_certs(self) -> list[str]:
        if not self._manifest:
            return []
        return [name for name, p in self._manifest.get("profiles", {}).items() if p.get("available")]

    def check_loopback_handshakes(self) -> None:
        """Functional check, not a benchmark: one real handshake per (kex, cert) over 127.0.0.1."""
        if not self.core_binary.is_file() or self._listing is None or self._manifest is None:
            self._emit(CheckResult("loopback handshake", SKIP, "needs the built pqbench-core and generated certificates"))
            return
        runner = self.runner()
        if runner is None:
            self._emit(CheckResult("loopback handshake", SKIP, f"pqbench.commands not importable: {self._runner_error}"))
            return
        try:
            runner_mod = importlib.import_module("pqbench.runner")
            profiles_mod = importlib.import_module("pqbench.profiles")
        except Exception as exc:  # noqa: BLE001
            self._emit(CheckResult("loopback handshake", SKIP, f"runner modules not importable: {type(exc).__name__}: {exc}"))
            return
        lines: list[str] = ["functional check over 127.0.0.1 — NOT a benchmark (loopback MTU is unrealistic)"]
        failures = 0
        attempted = 0
        with tempfile.TemporaryDirectory(prefix="pqbench-checkenv-") as tmp:
            trial_runner = runner_mod.TrialRunner(
                runner,
                runner_mod.LoopbackEnvironment(),
                self.core_binary,
                self.cert_root,
                Path(tmp),
                timeout_s=15.0,
            )
            for kex in self.available_kex():
                for cert in self.available_certs():
                    attempted += 1
                    config = profiles_mod.TrialConfig(
                        profile=profiles_mod.NetworkProfile(latency_ms=0.0),
                        kex_config=profiles_mod.KexConfig(kex),
                        cert_profile=profiles_mod.CertProfile(cert),
                        chain_depth=1,
                        repetition_index=0,
                        is_warmup=False,
                        capture_packets=False,
                    )
                    try:
                        outcome = trial_runner.run(config, capture_packets=False, trial_index=attempted)
                    except Exception as exc:  # noqa: BLE001 - the runner should never raise; report if it does
                        failures += 1
                        lines.append(f"  {kex:<10} {cert:<11} EXCEPTION {type(exc).__name__}: {exc}")
                        continue
                    client = outcome.client
                    if outcome.success and client is not None:
                        hs_ms = (client.handshake_ns or 0) / 1e6
                        lines.append(
                            f"  {kex:<10} {cert:<11} OK  group={client.kex_group_name} kind={client.handshake_kind} "
                            f"handshake={hs_ms:.2f} ms client_hello={client.client_hello_bytes} B "
                            f"server_flight={client.server_flight_bytes} B chain={client.peer_cert_chain_bytes} B"
                        )
                    else:
                        failures += 1
                        lines.append(f"  {kex:<10} {cert:<11} FAILED {outcome.error_kind}: {outcome.error_message}")
        if attempted == 0:
            self._emit(CheckResult("loopback handshake", SKIP, "no (kex, cert) combination available", tuple(lines)))
        elif failures:
            self._emit(CheckResult("loopback handshake", FAIL, f"{failures}/{attempted} handshakes failed", tuple(lines)))
        else:
            self._emit(CheckResult("loopback handshake", PASS, f"{attempted}/{attempted} handshakes succeeded", tuple(lines)))

    def root_hint_lines(self) -> tuple[str, ...]:
        """The exact commands for the definitive root-only checks."""
        return (
            "Root-only checks skipped. Run the definitive checks with:",
            f"  {NETEM_GATE_SHELL}",
            f"  sudo {shlex.quote(self.python)} -m pqbench check-env --full",
        )

    def print_root_hint(self) -> None:
        status = FAIL if self.full else SKIP
        detail = "--full requires root" if self.full else f"euid {self.euid} is not root"
        self._emit(CheckResult("root checks", status, detail, self.root_hint_lines()))

    def check_netem_gate(self) -> None:
        """SPEC §1.1: ``tc qdisc add dev lo root netem delay 10ms`` then delete it."""
        runner = self.runner()
        if runner is None:
            self._emit(CheckResult("netem gate", SKIP, f"pqbench.commands not importable: {self._runner_error}"))
            return
        try:
            add = runner.run(list(NETEM_GATE_ADD), timeout=15)
            if add.returncode != 0:
                stderr = add.stderr.strip()
                hint = ""
                if "unknown" in stderr.lower() or "not found" in stderr.lower():
                    hint = "kernel lacks sch_netem: build a custom WSL2 kernel with CONFIG_NET_SCH_NETEM (see README)"
                self._emit(CheckResult("netem gate", FAIL, f"tc add failed ({add.returncode}): {stderr}", (hint,) if hint else ()))
                return
            delete = runner.run(list(NETEM_GATE_DEL), timeout=15)
        except PqbenchError as exc:
            self._emit(CheckResult("netem gate", FAIL, f"{exc}"))
            return
        if delete.returncode != 0:
            self._emit(
                CheckResult(
                    "netem gate",
                    FAIL,
                    f"netem installed on lo but `tc qdisc del dev lo root` failed: {delete.stderr.strip()}",
                    ("remove it manually: sudo tc qdisc del dev lo root",),
                )
            )
            return
        self._emit(CheckResult("netem gate", PASS, "NETEM_OK — " + shlex.join(NETEM_GATE_ADD) + " && " + shlex.join(NETEM_GATE_DEL)))

    def check_timing(self) -> None:
        """Idle-vCPU timer lateness and wall-clock steps (DESIGN §13.41); neither needs root.

        Both are WARN, never FAIL: the sweep handles each itself (the keeper engages under
        ``--timer-keeper auto``; the clock guard refuses a start while steps occur).
        """
        try:
            timing = importlib.import_module("pqbench.timing")
        except Exception as exc:  # noqa: BLE001
            self._emit(CheckResult("timing", SKIP, f"pqbench.timing not importable: {type(exc).__name__}: {exc}"))
            return
        try:
            overshoot = timing.measure_timer_overshoot()
        except Exception as exc:  # noqa: BLE001
            self._emit(CheckResult("timer lateness", SKIP, f"not measurable: {type(exc).__name__}: {exc}"))
        else:
            runner = self.runner()
            lima = runner is not None and timing.guest_agent_state(runner) == "active"
            decision = timing.decide_keeper("auto", overshoot, lima_guest=lima)
            self._emit(
                CheckResult(
                    "timer lateness",
                    WARN if decision.enabled else PASS,
                    f"idle {timing.OVERSHOOT_SLEEP_MS:g} ms sleep overshoots by {overshoot:.3f} ms (median of "
                    f"{timing.OVERSHOOT_SAMPLES})"
                    + (
                        f": {decision.reason}; netem delays will run late unless the timer keeper runs, and "
                        "sweep --timer-keeper auto (the default) engages it"
                        if decision.enabled else ""
                    ),
                )
            )
        runner = self.runner()
        if runner is None:
            self._emit(CheckResult("clock steps", SKIP, f"pqbench.commands not importable: {self._runner_error}"))
            return
        try:
            snap = timing.clock_snapshot(runner)
        except Exception as exc:  # noqa: BLE001
            self._emit(CheckResult("clock steps", SKIP, f"{type(exc).__name__}: {exc}"))
            return
        ok, reason = timing.clock_guard_verdict(snap)
        status = SKIP if not snap.journal_readable else (PASS if ok else WARN)
        self._emit(CheckResult("clock steps", status, reason, (timing.clock_note("now", snap),)))

    def check_netns_selftest(self) -> None:
        """netns-netem.md §11 through the real classes with throwaway names (root only)."""
        runner = self.runner()
        if runner is None:
            self._emit(CheckResult("netns self-test", SKIP, f"pqbench.commands not importable: {self._runner_error}"))
            return
        try:
            netns = importlib.import_module("pqbench.netns")
            profiles = importlib.import_module("pqbench.profiles")
            capture = importlib.import_module("pqbench.capture")
        except Exception as exc:  # noqa: BLE001
            self._emit(CheckResult("netns self-test", SKIP, f"modules not importable: {type(exc).__name__}: {exc}"))
            return
        lines: list[str] = []
        failed = False

        def step(name: str, ok: bool, detail: str) -> None:
            nonlocal failed
            failed = failed or not ok
            lines.append(f"  {'ok  ' if ok else 'FAIL'} {name}: {detail}")

        try:
            with netns.NamespaceManager(
                runner,
                client_ns=SELFTEST_CLIENT_NS,
                server_ns=SELFTEST_SERVER_NS,
                veth_client=SELFTEST_VETH_CLIENT,
                veth_server=SELFTEST_VETH_SERVER,
                client_ip=SELFTEST_CLIENT_IP,
                server_ip=SELFTEST_SERVER_IP,
            ) as ns:
                step("namespaces", True, f"{SELFTEST_CLIENT_NS}/{SELFTEST_SERVER_NS}, veth MTU 1500, offloads off, static ARP")
                guard = ns.segmentation_metadata()
                readback = ", ".join(
                    f"{dev} gso_max_segs={info.get('gso_max_segs')} gso_max_size={info.get('gso_max_size')}"
                    for dev, info in sorted(dict(guard.get("link_readback") or {}).items())
                )
                sysctls = ", ".join(
                    f"{ns_name} {key}={value}"
                    for ns_name, values in sorted(dict(guard.get("sysctl_readback") or {}).items())
                    for key, value in sorted(values.items())
                )
                step(
                    "segmentation guard",
                    bool(guard.get("verified")),
                    f"{guard.get('guard')}: read back {sysctls}, {readback} "
                    "— one segment per skb, so one netem drop is one segment",
                )
                verifier = netns.RttVerifier(runner, ns)
                base = verifier.measure(count=10, interval_s=0.1)
                step("baseline RTT", base.received > 0 and base.median_ms < 5.0, f"median {base.median_ms:.3f} ms over {base.received} replies")

                # The RTT step runs as a sweep would: with the timer keeper as `--timer-keeper` decides
                # (DESIGN §13.41), so a pass here means what a sweep's per-block verification sees.
                timing = importlib.import_module("pqbench.timing")
                keeper_decision = timing.decide_keeper(
                    self.timer_keeper,
                    timing.measure_timer_overshoot() if self.timer_keeper == "auto" else None,
                    lima_guest=timing.guest_agent_state(runner) == "active",
                )
                with (
                    timing.TimerKeeper(runner, keeper_decision.enabled),
                    netns.NetemController(runner, ns, profiles.NetworkProfile(latency_ms=SELFTEST_RTT_MS)) as netem,
                ):
                    verdict = verifier.verify(netem.configured_rtt_ms)
                    step(
                        f"netem {SELFTEST_RTT_MS:g} ms RTT",
                        bool(verdict.ok),
                        f"{netem.per_direction_delay_ms:g} ms per direction -> measured median "
                        f"{verdict.measured.median_ms:.2f} ms (tolerance ±{verdict.tolerance_ms:.2f} ms) {verdict.reason}"
                        f" [{keeper_decision.note()}]",
                    )
                step("netem removed", True, "qdisc back to noqueue (assert_clean passed)")

                with netns.NetemController(
                    runner, ns, profiles.NetworkProfile(latency_ms=SELFTEST_RTT_MS, loss_pct=SELFTEST_LOSS_PCT)
                ) as netem:
                    measurement = verifier.measure(count=50, interval_s=0.02, expected_rtt_ms=SELFTEST_RTT_MS)
                    c2s, s2c = netem.read_counters()
                    drops = c2s.drops + s2c.drops
                    step(
                        f"netem {SELFTEST_LOSS_PCT:g}% loss",
                        drops > 0,
                        f"ping loss {measurement.loss_pct:.1f}% ({measurement.received}/{measurement.transmitted}), "
                        f"netem drops c2s={c2s.drops} s2c={s2c.drops}",
                    )
                step("netem removed", True, "qdisc back to noqueue (assert_clean passed)")

                self._selftest_capture(ns, runner, capture, profiles, step)
                self._selftest_drop_granularity(ns, runner, capture, netns, profiles, step)
        except Exception as exc:  # noqa: BLE001 - report anything, teardown already happened in the context managers
            failed = True
            lines.append(f"  FAIL exception: {type(exc).__name__}: {exc}")
        self._emit(
            CheckResult(
                "netns self-test",
                FAIL if failed else PASS,
                "namespaces + veth + netem + ping + tcpdump + drop granularity"
                + (" — see steps" if failed else " all passed"),
                tuple(lines),
            )
        )

    def _selftest_capture(
        self,
        ns: NamespaceManager,
        runner: CommandRunner,
        capture: ModuleType,
        profiles: ModuleType,
        step: Callable[[str, bool, str], None],
    ) -> None:
        """tcpdump readiness + max-frame ≤ 1514 check, via a real trial when possible."""
        with tempfile.TemporaryDirectory(prefix="pqbench-selftest-") as tmp:
            tmp_path = Path(tmp)
            kex = self.available_kex()
            certs = self.available_certs()
            if self.core_binary.is_file() and kex and "ecdsa_p256" in certs:
                runner_mod = importlib.import_module("pqbench.runner")
                chosen = "hybrid" if "hybrid" in kex else kex[0]
                trial_runner = runner_mod.TrialRunner(runner, ns, self.core_binary, self.cert_root, tmp_path, timeout_s=15.0)
                config = profiles.TrialConfig(
                    profile=profiles.NetworkProfile(latency_ms=0.0),
                    kex_config=profiles.KexConfig(chosen),
                    cert_profile=profiles.CertProfile("ecdsa_p256"),
                    chain_depth=1,
                    repetition_index=0,
                    is_warmup=False,
                    capture_packets=True,
                )
                outcome = trial_runner.run(config, capture_packets=True, trial_index=0, configured_rtt_ms=0.0)
                summary = outcome.capture
                if summary is None:
                    step("tcpdump capture", False, f"no capture: {outcome.error_kind}: {outcome.error_message} {outcome.capture_anomalies}")
                    return
                step(
                    f"real {chosen} handshake in namespaces",
                    bool(outcome.success),
                    f"success={outcome.success} error={outcome.error_kind} anomalies={list(outcome.capture_anomalies)}",
                )
                step(
                    "frame size",
                    summary.max_packet_size <= MAX_ETHERNET_FRAME,
                    f"max frame {summary.max_packet_size} B (≤ {MAX_ETHERNET_FRAME} means offloads are really off), "
                    f"{summary.packet_count_c2s + summary.packet_count_s2c} frames, "
                    f"client_hello={summary.client_hello_record_bytes} B server_flight={summary.server_flight_payload_bytes} B",
                )
                return
            # Fallback without the Rust binary: a plain 1 MiB TCP transfer between the namespaces.
            pcap = tmp_path / "selftest.pcap"
            bpf = capture.TcpdumpCommand.bpf_filter(SELFTEST_CLIENT_IP, SELFTEST_SERVER_IP, SELFTEST_BULK_PORT)
            server_src = (
                "import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);"
                f"s.bind(('{SELFTEST_SERVER_IP}',{SELFTEST_BULK_PORT}));s.listen(1);c,_=s.accept();"
                "c.sendall(b'x'*1048576);c.close()"
            )
            # The client polls connect() until the throwaway server listens (deadline 10 s) instead of a
            # fixed sleep: DESIGN forbids fixed readiness waits, and a slow namespace exec would race one.
            client_src = (
                "import socket,time\n"
                "deadline=time.monotonic()+10.0\n"
                "while True:\n"
                "    try:\n"
                f"        s=socket.create_connection(('{SELFTEST_SERVER_IP}',{SELFTEST_BULK_PORT}),timeout=1.0)\n"
                "        break\n"
                "    except OSError:\n"
                "        if time.monotonic()>deadline: raise\n"
                "        time.sleep(0.02)\n"
                "s.settimeout(30.0)\n"
                "n=0\n"
                "while True:\n    b=s.recv(65536)\n    if not b: break\n    n+=len(b)\nprint('received',n)"
            )
            with capture.PacketCapture(runner, ns.client_ns, ns.veth_client, pcap, bpf) as cap:
                step("tcpdump readiness", True, " ".join(cap.argv[-6:]))
                server = runner.popen(ns.exec_in_server([self.python, "-c", server_src]))
                try:
                    result = runner.run(ns.exec_in_client([self.python, "-c", client_src]), timeout=30)
                    server.wait(timeout=10)
                finally:
                    if server.poll() is None:
                        server.kill()
                # PacketCapture.stop() applies its own drain grace (stop_grace_s) before SIGINT.
            step("bulk transfer", result.returncode == 0, result.stdout.strip() or result.stderr.strip())
            summary = capture.PcapAnalyzer(SELFTEST_CLIENT_IP, SELFTEST_SERVER_IP).analyze(pcap, SELFTEST_BULK_PORT)
            total = summary.packet_count_c2s + summary.packet_count_s2c
            step(
                "frame size",
                total > 0 and summary.max_packet_size <= MAX_ETHERNET_FRAME,
                f"max frame {summary.max_packet_size} B over {total} frames (≤ {MAX_ETHERNET_FRAME} means offloads are really off)",
            )

    def _selftest_drop_granularity(
        self,
        ns: NamespaceManager,
        runner: CommandRunner,
        capture: ModuleType,
        netns: ModuleType,
        profiles: ModuleType,
        step: Callable[[str, bool, str], None],
    ) -> None:
        """THE validity gate: prove that ONE netem drop removes ONE segment, not a super-packet.

        A frame-size check cannot see this and never could: netem sits BEFORE
        ``validate_xmit_skb()`` segments a GSO skb, so a dropped two-segment skb
        leaves the surviving frames at a perfectly legal 1514 bytes.  The only
        witness is the size of the holes the first pass leaves in the sequence
        space, so the gate drives ~1 MiB **in each direction** through a
        ``SELFTEST_GAP_LOSS_PCT`` link, captures on ``veth-c`` (post-qdisc for
        client->server, post-drop for server->client — both directions' holes are
        therefore visible in this one capture) and asserts that one-MSS holes
        dominate in BOTH directions.

        With the bug present (``tcp_min_tso_segs=2``) every hole is 2 MSS and this
        step FAILS; that is exactly the signal that was missing.
        """
        with tempfile.TemporaryDirectory(prefix="pqbench-granularity-") as tmp:
            pcap = Path(tmp) / "granularity.pcap"
            bpf = capture.TcpdumpCommand.bpf_filter(SELFTEST_CLIENT_IP, SELFTEST_SERVER_IP, SELFTEST_GAP_PORT)
            profile = profiles.NetworkProfile(latency_ms=0.0, loss_pct=SELFTEST_GAP_LOSS_PCT)
            with netns.NetemController(runner, ns, profile) as netem:
                with capture.PacketCapture(runner, ns.client_ns, ns.veth_client, pcap, bpf):
                    server = runner.popen(ns.exec_in_server([self.python, "-c", SELFTEST_GAP_SERVER_SRC]))
                    try:
                        result = runner.run(
                            ns.exec_in_client([self.python, "-c", SELFTEST_GAP_CLIENT_SRC]),
                            timeout=SELFTEST_GAP_TIMEOUT_S,
                        )
                        server.wait(timeout=30)
                    finally:
                        if server.poll() is None:
                            server.kill()
                c2s, s2c = netem.read_counters()
            transferred = result.stdout.strip() or result.stderr.strip()
            step(
                f"lossy bulk transfer ({SELFTEST_GAP_LOSS_PCT:g}% per direction)",
                result.returncode == 0 and c2s.drops + s2c.drops > 0,
                f"{SELFTEST_GAP_BYTES} B each way, netem drops c2s={c2s.drops} s2c={s2c.drops} "
                f"(packets c2s={c2s.packets} s2c={s2c.packets}); {transferred}",
            )
            try:
                packets = self._decode_flow(capture, pcap, SELFTEST_GAP_PORT)
            except Exception as exc:  # noqa: BLE001 - an unreadable capture is a gate failure, not a crash
                step("drop granularity", False, f"cannot read {pcap.name}: {type(exc).__name__}: {exc}")
                return
            if not packets:
                step("drop granularity", False, f"no frames decoded from {pcap.name}: cannot measure the drop unit")
                return
            for direction in ("s2c", "c2s"):
                mss = observed_mss(packets, direction)
                if mss <= 0:
                    step(f"drop granularity {direction}", False, f"no payload-bearing {direction} frame in the capture")
                    continue
                granularity = first_pass_gaps(packets, direction, mss=mss)
                step(
                    f"drop granularity {direction}",
                    granularity.ok,
                    f"MSS {mss} B, {granularity.total} first-pass gaps, {granularity.histogram()} — {granularity.reason}",
                )

    @staticmethod
    def _decode_flow(capture: ModuleType, pcap: Path, server_port: int) -> tuple[Any, ...]:
        """Decode ``pcap`` into the flow's ``CapturedPacket`` tuple (no TLS scanning: this is raw bulk data)."""
        frames: list[Any] = []
        with pcap.open("rb") as handle:
            reader = capture.PcapFrameReader(handle)
            decoder = capture.FrameDecoder(reader.linktype)
            for raw in reader:
                decoded = decoder.decode(raw)
                if decoded is not None:
                    frames.append(decoded)
        flow = capture.TcpFlowAnalyzer(SELFTEST_CLIENT_IP, SELFTEST_SERVER_IP, server_port).analyze(frames)
        return tuple(flow.packets)


# --------------------------------------------------------------------------------------------
# Sweep / smoke
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SweepInvocation:
    """Everything ``sweep``/``smoke`` need, with every path absolute (safe to re-exec under sudo)."""

    command: str
    config_path: Path
    db: Path
    pcap_root: Path
    cert_root: Path
    core_binary: Path
    repo_root: Path
    resume: int | None = None
    seed: int | None = None
    dry_run: bool = False
    notes: str = ""
    calibration: Path | None = None
    out_dir: Path | None = None
    verbose: int = 0
    git_commit: str | None = None
    invoked_via_sudo: bool = False
    allow_env_drift: bool = False
    timer_keeper: str = "auto"
    allow_clock_steps: bool = False
    worker_id: int | None = None

    def to_argv(self, *, seed: int | None = None) -> list[str]:
        """Subcommand argv for the root re-exec (absolute paths, explicit seed)."""
        argv = [self.command, "--config", str(self.config_path), "--db", str(self.db), "--pcap-dir", str(self.pcap_root),
                "--cert-root", str(self.cert_root), "--core", str(self.core_binary)]
        if self.resume is not None:
            argv += ["--resume", str(self.resume)]
            if self.allow_env_drift:
                argv.append("--allow-env-drift")
        chosen_seed = self.seed if seed is None else seed
        if chosen_seed is not None:
            argv += ["--seed", str(chosen_seed)]
        if self.notes:
            argv += ["--notes", self.notes]
        if self.calibration is not None:
            argv += ["--calibration", str(self.calibration)]
        if self.out_dir is not None:
            argv += ["--out", str(self.out_dir)]
        argv += ["--timer-keeper", self.timer_keeper]
        if self.allow_clock_steps:
            argv.append("--allow-clock-steps")
        if self.worker_id is not None:
            argv += ["--worker-id", str(self.worker_id)]
        argv += ["--verbose"] * self.verbose
        return argv

    @classmethod
    def from_args(cls, args: argparse.Namespace, command: str) -> SweepInvocation:
        paths = RepoPaths(_abs(args.repo_root, default_repo_root()))
        default_config = paths.smoke_config if command == "smoke" else paths.default_config
        default_db = Path("smoke.db") if command == "smoke" else Path("results.db")
        out_dir = _abs(args.out, Path("figures") / "smoke") if command == "smoke" else None
        db = _abs(args.db, default_db)
        return cls(
            command=command,
            config_path=_abs(getattr(args, "config", None), default_config),
            db=db,
            pcap_root=_abs(args.pcap_dir, paths.pcap_root_for(db)),
            cert_root=_abs(args.cert_root, paths.cert_root),
            core_binary=_abs(args.core, paths.core_binary),
            repo_root=paths.repo_root,
            resume=getattr(args, "resume", None),
            seed=args.seed,
            dry_run=bool(getattr(args, "dry_run", False)),
            notes=getattr(args, "notes", "") or "",
            calibration=_abs(args.calibration, Path(".")) if getattr(args, "calibration", None) else None,
            out_dir=out_dir,
            verbose=int(args.verbose or 0),
            git_commit=getattr(args, "git_commit", None),
            invoked_via_sudo=bool(getattr(args, "invoked_via_sudo", False)),
            allow_env_drift=bool(getattr(args, "allow_env_drift", False)),
            timer_keeper=str(getattr(args, "timer_keeper", None) or "auto"),
            allow_clock_steps=bool(getattr(args, "allow_clock_steps", False)),
            worker_id=_worker_id(getattr(args, "worker_id", None)),
        )


#: ``--worker-id`` range: the id is the third octet of the worker's /24 and part of the
#: (15-character-limited) interface names, so it must stay small.
WORKER_ID_MAX = 199


def _worker_id(value: Any) -> int | None:
    if value is None:
        return None
    wid = int(value)
    if not 0 <= wid <= WORKER_ID_MAX:
        raise CliError(f"--worker-id must be within [0, {WORKER_ID_MAX}] (got {wid})", EXIT_CONFIG)
    return wid


def worker_namespace_kwargs(worker_id: int | None) -> dict[str, str]:
    """``NamespaceManager`` names/addresses of one parallel worker (``{}``: the classic fixed names).

    Each worker gets its own namespace pair, veth pair and /24 (``10.78.<id>.0/24``), so N sweeps can run
    at once without touching each other's state: the stale-state cleanup of ``NamespaceManager`` removes
    only these names.  The server port is already ephemeral (announced by the core) and the tc/BPF pin
    directory is per PID.  The classic ``ns_client``/``ns_server`` and ``10.0.0.0/24`` are never used by a
    worker, so a worker cannot collide with an unprefixed sweep or ``check-env --full`` either.
    """
    if worker_id is None:
        return {}
    wid = int(worker_id)
    return {
        "client_ns": f"pqw{wid}_client",
        "server_ns": f"pqw{wid}_server",
        "veth_client": f"pqw{wid}-c",
        "veth_server": f"pqw{wid}-s",
        "client_ip": f"10.78.{wid}.1",
        "server_ip": f"10.78.{wid}.2",
    }


def worker_note(worker_id: int) -> str:
    """The ``runs.notes`` entry identifying a parallel worker (parsed by the merge/analysis scripts)."""
    kw = worker_namespace_kwargs(worker_id)
    return f"worker_id={worker_id} (netns {kw['client_ns']}/{kw['server_ns']}, {kw['client_ip']}/{kw['server_ip']})"


@dataclass(frozen=True, slots=True)
class Availability:
    """Which kex configs / cert profiles the planner may use, and where that came from."""

    kex: tuple[str, ...]
    certs: tuple[str, ...]
    cert_profiles_json: str
    notes: tuple[str, ...] = ()


def read_cert_manifest(cert_root: Path) -> dict[str, Any] | None:
    """Load ``<cert_root>/manifest.json`` (None when absent)."""
    path = cert_root / "manifest.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CliError(f"unreadable certificate manifest {path}: {exc}", EXIT_CONFIG) from exc


def determine_availability(
    env: EnvironmentInfo, manifest: dict[str, Any] | None, config: SweepConfig, *, dry_run: bool
) -> Availability:
    """Intersect the configured grid with what list-groups and the certificate manifest offer.

    Only ``env.kex_available`` and ``config.kex_configs`` / ``config.cert_profiles`` are read, so
    tests may pass lightweight stand-ins; the annotations name the real producers.

    SPEC §3.1 distinguishes the required groups from the optional one: a configured ``classical`` or
    ``hybrid`` that the linked provider does not offer is a configuration error (exit 2, also on
    ``--dry-run`` — the plan could never run), whereas an unavailable ``pq_only`` is dropped from the
    grid and recorded in ``runs.notes``. Certificate profiles follow SPEC §3.2: ``mldsa44`` may be
    dropped (recorded), ``ecdsa_p256`` is the baseline.
    """
    configured_kex = [str(getattr(k, "value", k)) for k in config.kex_configs]
    configured_certs = [str(getattr(c, "value", c)) for c in config.cert_profiles]
    notes: list[str] = []
    kex_available: dict[str, bool] = dict(getattr(env, "kex_available", {}) or {})
    if kex_available:
        kex = tuple(k for k in configured_kex if kex_available.get(k, False))
        dropped = [k for k in configured_kex if k not in kex]
        required_missing = [k for k in dropped if k in REQUIRED_KEX_CONFIGS]
        if required_missing:
            raise CliError(
                "required kex config(s) unavailable in the linked provider: " + ", ".join(required_missing)
                + " (SPEC §3.1: classical = X25519 and hybrid = X25519MLKEM768 must be offered; only pq_only may be "
                "skipped). Rebuild pqbench-core against a rustls/aws-lc-rs that offers them and re-run `pqbench check-env`",
                EXIT_CONFIG,
            )
        if dropped:
            notes.append("kex dropped (unavailable in provider): " + ", ".join(dropped))
    elif dry_run:
        kex = tuple(configured_kex)
        notes.append("core binary not available: assuming every configured kex config is available (dry-run)")
    else:
        raise CliError("pqbench-core list-groups produced nothing; build the binary first (make build-core)", EXIT_CONFIG)

    if manifest is not None:
        profiles = manifest.get("profiles", {})
        certs = tuple(c for c in configured_certs if profiles.get(c, {}).get("available"))
        dropped = [c for c in configured_certs if c not in certs]
        if dropped:
            reasons = "; ".join(f"{c}: {profiles.get(c, {}).get('reason') or 'not generated'}" for c in dropped)
            notes.append("cert profiles dropped: " + reasons)
        cert_json = json.dumps(
            {name: {"available": bool(p.get("available")), "reason": p.get("reason")} for name, p in profiles.items()},
            sort_keys=True,
        )
    elif dry_run:
        certs = tuple(configured_certs)
        cert_json = "{}"
        notes.append("certificate manifest missing: assuming every configured cert profile is available (dry-run)")
    else:
        raise CliError("certificate manifest missing; run `pqbench generate-certs` first", EXIT_CONFIG)
    return Availability(kex, certs, cert_json, tuple(notes))


def resolve_calibration(
    planner_cls: type[SweepPlanner], candidates: Iterable[Path]
) -> tuple[Path | None, float | None, dict[tuple[str, str, int], CellProfile] | None]:
    """First readable calibration file among ``candidates`` → (path, fixed_s, cells); defaults otherwise."""
    for path in candidates:
        if not path.is_file():
            continue
        try:
            loaded = planner_cls.load_calibration(path)
        except Exception as exc:  # noqa: BLE001 - calibration is an optimisation, never fatal
            LOG.warning("ignoring calibration %s: %s", path, exc)
            continue
        if loaded is None:
            continue
        fixed_s, cells = loaded
        return path, float(fixed_s), cells
    return None, None, None


def _median(values: Sequence[float]) -> float | None:
    return statistics.median(values) if values else None


def write_calibration(
    repository: ResultRepository, run_id: int, paths: Sequence[Path], ownership: OutputOwnership | None
) -> list[Path]:
    """Derive ``<db>.calibration.json`` from a finished run (pcap-analysis.md §7.3). Best effort.

    The file must stay loadable by ``SweepPlanner.load_calibration``, which rejects the whole file
    when ``fixed_s`` is not a number or any cell lacks ``data_frames``. Hence nothing is written when
    no loss-free successful trial carries a wall-clock timing, and a cell without a single
    ``capture_ok`` trial (tcpdump failed to start, CAP_/TLS_ anomalies on every trial) gets the
    default profile's ``data_frames`` next to its measured flight size — or is skipped when no default
    exists for that (kex, cert, depth).
    """
    sweep_mod = _import("pqbench.sweep")
    trials: Sequence[Trial] = repository.fetch_trials(run_id, include_warmup=False, only_success=True)
    fixed_samples = [
        (t.wall_clock_ns - t.total_ns) / 1e9
        for t in trials
        if getattr(t, "wall_clock_ns", None) is not None and getattr(t, "total_ns", None) is not None and t.loss_pct == 0
    ]
    fixed_s = _median([s for s in fixed_samples if s > 0])
    if fixed_s is None:
        LOG.warning("calibration for run %d not written: no loss-free successful trial with a wall-clock timing", run_id)
        return []
    cells: dict[str, dict[str, float | int]] = {}
    grouped: dict[str, list[Trial]] = {}
    for t in trials:
        grouped.setdefault(f"{t.kex_group}|{t.cert_profile}|{t.chain_depth}", []).append(t)
    for key, rows in sorted(grouped.items()):
        frames = [
            (r.data_packet_count_c2s or 0) + (r.data_packet_count_s2c or 0)
            for r in rows
            if getattr(r, "capture_ok", None) and r.data_packet_count_c2s is not None and r.data_packet_count_s2c is not None
        ]
        flights = [r.server_flight_bytes for r in rows if r.server_flight_bytes is not None]
        if not flights:
            continue
        if frames:
            data_frames = int(round(_median(frames) or 0))
        else:
            kex, cert, depth = key.split("|")
            default = sweep_mod.DEFAULT_CELL_PROFILES.get((kex, cert, int(depth)))
            if default is None:
                LOG.warning("calibration cell %s skipped: no capture_ok trial and no default profile", key)
                continue
            LOG.info("calibration cell %s: no capture_ok trial, keeping the default data_frames=%d", key, default.data_frames)
            data_frames = int(default.data_frames)
        cells[key] = {"server_flight_bytes": int(_median(flights) or 0), "crypto_s": 0.002, "data_frames": data_frames}
    payload = {
        "schema_version": 1,
        "fixed_s": fixed_s,
        "cells": cells,
        "source_run_id": run_id,
        "generated_at": _utc_now_iso(),
    }
    written: list[Path] = []
    for path in paths:
        try:
            path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except OSError as exc:
            LOG.warning("could not write calibration %s: %s", path, exc)
            continue
        if ownership is not None:
            ownership.adopt(path)
        written.append(path)
    return written


def resolve_resume_run_id(repository: ResultRepository, requested: int) -> int:
    """``--resume`` without an id → the most recent run that is not finished."""
    if requested != RESUME_LATEST:
        return requested
    for run in repository.list_runs():
        if getattr(run, "status", "finished") != "finished":
            return int(run.run_id)
    raise CliError("--resume: no unfinished run found in the database", EXIT_CONFIG)


# -- resume validation -------------------------------------------------------------------------

#: ``EnvironmentInfo`` fields whose change makes a resumed run heterogeneous (SPEC §4.3 records them
#: per run): a different TLS stack or core, kernel, machine, or anything the plan / packet behaviour
#: depends on. Refused on ``--resume`` unless ``--allow-env-drift`` is given.
ENV_DRIFT_HARD_FIELDS: tuple[str, ...] = (
    "rustls_version",
    "provider_name",
    "provider_version",
    "pqbench_core_version",
    "kernel_version",
    "wsl_version",
    "cpu_model",
    "kex_available",
    "cert_profiles_available",
    "initcwnd",
)
#: Fields that only affect bookkeeping: a change is recorded in ``runs.notes`` and the resume proceeds.
#: ``captured_at`` and ``hostname`` are never compared; ``cert_profiles_reason`` follows ``cert_profiles_available``.
ENV_DRIFT_SOFT_FIELDS: tuple[str, ...] = (
    "ac_power",
    "cpu_count",
    "tcpdump_version",
    "iproute2_version",
    "ethtool_version",
    "python_version",
)
_GIT_DIRTY_SUFFIX = "-dirty"


def _split_git_commit(value: str) -> tuple[str, bool]:
    """``"<sha>-dirty"`` → ``(sha, True)``; ``"<sha>"`` / ``"uncommitted"`` → ``(value, False)``."""
    if value.endswith(_GIT_DIRTY_SUFFIX):
        return value[: -len(_GIT_DIRTY_SUFFIX)], True
    return value, False


def environment_drift(stored: EnvironmentInfo, current: EnvironmentInfo) -> tuple[list[str], list[str]]:
    """Differences between a run's stored environment and the one about to resume it.

    Returns ``(hard, soft)`` lists of ``"field: old -> new"`` entries (see
    :data:`ENV_DRIFT_HARD_FIELDS` / :data:`ENV_DRIFT_SOFT_FIELDS`). The git SHA is compared strictly,
    but a bare ``-dirty`` flip is soft: in a working tree any unrelated edit (README, calibration
    file) would otherwise make resume unusable.
    """
    hard: list[str] = []
    soft: list[str] = []
    old_sha, old_dirty = _split_git_commit(stored.git_commit)
    new_sha, new_dirty = _split_git_commit(current.git_commit)
    if old_sha != new_sha:
        hard.append(f"git_commit: {stored.git_commit!r} -> {current.git_commit!r}")
    elif old_dirty != new_dirty:
        soft.append(f"git_commit: {stored.git_commit!r} -> {current.git_commit!r}")
    for names, bucket in ((ENV_DRIFT_HARD_FIELDS, hard), (ENV_DRIFT_SOFT_FIELDS, soft)):
        for name in names:
            old, new = getattr(stored, name), getattr(current, name)
            if old != new:
                bucket.append(f"{name}: {old!r} -> {new!r}")
    return hard, soft


@dataclass(frozen=True, slots=True)
class ResumeDecision:
    """Outcome of :func:`validate_resume`: the run to continue, its seed, and what to record about it."""

    run_id: int
    seed: int | None
    note: str | None = None
    """Appended to ``runs.notes`` by the root process when the environment drifted."""
    warnings: tuple[str, ...] = ()


def validate_resume(
    repository: ResultRepository,
    config: SweepConfig,
    requested: int,
    seed: int | None,
    env: EnvironmentInfo,
    *,
    allow_env_drift: bool = False,
) -> ResumeDecision:
    """Check that ``--resume`` really continues the run it names (DESIGN §13.12).

    The YAML must equal the stored ``sweep_config_json``, ``--seed`` (when given) the stored
    ``plan_seed``, and the freshly captured environment the stored ``environment_json``: hard
    differences are refused with exit 2 unless ``allow_env_drift``, in which case they are — like
    soft differences always are — returned as a dated note for ``runs.notes`` so the dataset stays
    self-describing. A stored environment that cannot be parsed (older or foreign database) degrades
    to a warning instead of blocking the resume.
    """
    run_id = resolve_resume_run_id(repository, requested)
    run = repository.get_run(run_id)
    if run.sweep_config_json != config.to_json():
        raise CliError(f"--resume {run_id}: the YAML differs from the stored sweep configuration of that run", EXIT_CONFIG)
    stored_seed = run.plan_seed
    if seed is not None and stored_seed is not None and seed != stored_seed:
        raise CliError(f"--resume {run_id}: --seed {seed} differs from the stored plan seed {stored_seed}", EXIT_CONFIG)
    chosen_seed = stored_seed if stored_seed is not None else seed

    warnings: list[str] = []
    note: str | None = None
    environment_mod = _import("pqbench.environment")
    try:
        stored_env = environment_mod.EnvironmentInfo.from_json(run.environment_json)
    except (ValueError, TypeError) as exc:
        warnings.append(f"--resume {run_id}: stored environment not comparable ({exc}); environment drift not checked")
    else:
        hard, soft = environment_drift(stored_env, env)
        if hard and not allow_env_drift:
            raise CliError(
                f"--resume {run_id}: the environment differs from the one the run was started in: " + "; ".join(hard)
                + ". Start a new run, or pass --allow-env-drift to continue and record the difference in runs.notes",
                EXIT_CONFIG,
            )
        drift = hard + soft
        if drift:
            note = f"resumed {_utc_now_iso()} with environment drift: " + "; ".join(drift)
            warnings.append(f"--resume {run_id}: environment drift recorded in runs.notes: " + "; ".join(drift))
    return ResumeDecision(run_id, chosen_seed, note, tuple(warnings))


def append_run_note(repository: ResultRepository, run_id: int, note: str) -> None:
    """Append ``note`` to ``runs.notes`` on its own line (the layout ``finish_run(notes_append=)`` uses)."""
    current = repository.get_run(run_id).notes or ""
    repository.update_run_notes(run_id, f"{current}\n{note}" if current else note)


def _resume_precheck(
    inv: SweepInvocation, config: SweepConfig, env: EnvironmentInfo, seed: int | None, *, is_root: bool
) -> tuple[ResultRepository | None, ResumeDecision | None]:
    """Run :func:`validate_resume` once, before anything is planned or escalated.

    As the invoking user (before the sudo re-exec) the database may be unreadable — root-owned after
    a hard kill — so only a validation failure is fatal here; anything else logs a warning and the
    root process validates. As root the check is authoritative and the open repository handle is
    returned so :func:`execute_sweep` reuses it instead of opening a second connection.
    """
    storage_mod = _import("pqbench.storage.repository")
    repository: ResultRepository | None = None
    try:
        repository = storage_mod.ResultRepository(inv.db)
        decision = validate_resume(
            repository, config, int(inv.resume or RESUME_LATEST), seed, env, allow_env_drift=inv.allow_env_drift
        )
    except CliError:
        if repository is not None:
            repository.close()
        raise
    except Exception as exc:  # noqa: BLE001 - e.g. root-owned db before re-exec
        if repository is not None:
            repository.close()
        if is_root:
            raise CliError(f"--resume: cannot read run from {inv.db}: {exc}", EXIT_CONFIG) from exc
        LOG.warning("resume pre-check skipped (%s); the root process will validate", exc)
        return None, None
    if not is_root:
        repository.close()
        return None, decision
    for warning in decision.warnings:  # printed once, by the process that acts on them
        _err("warning: " + warning)
    return repository, decision


# -- planning, run creation, execution, reporting ---------------------------------------------


def load_sweep_config(sweep_mod: ModuleType, path: Path) -> SweepConfig:
    """``SweepConfig.load`` with every failure mapped to a configuration error (exit 2)."""
    try:
        return sweep_mod.SweepConfig.load(path)
    except FileNotFoundError as exc:
        raise CliError(f"sweep config not found: {path}", EXIT_CONFIG) from exc
    except (ValueError, TypeError, KeyError, OSError, PqbenchError) as exc:
        raise CliError(f"invalid sweep config {path}: {exc}", EXIT_CONFIG) from exc


@dataclass(frozen=True, slots=True)
class PlannedSweep:
    """The plan and its duration estimate, exactly as printed before anything runs."""

    planner: SweepPlanner
    plan: Sequence[TrialConfig]
    seed_used: int | None
    calibration_path: Path | None
    estimate: DurationEstimate


def plan_sweep(
    sweep_mod: ModuleType, inv: SweepInvocation, config: SweepConfig, availability: Availability, seed: int | None
) -> PlannedSweep:
    """Build the shuffled plan and estimate its duration (calibrated when a calibration file exists)."""
    planner = sweep_mod.SweepPlanner(config, availability.kex, availability.certs)
    plan = planner.plan(seed)
    seed_used = planner.seed_used if planner.seed_used is not None else seed
    candidates = [
        p for p in (inv.calibration, Path(f"{inv.db}.calibration.json"), RepoPaths(inv.repo_root).calibration) if p
    ]
    calib_path, fixed_s, cells = resolve_calibration(sweep_mod.SweepPlanner, candidates)
    if fixed_s is not None:
        estimate = planner.estimate_duration(plan, per_trial_overhead_s=fixed_s, cell_profiles=cells)
    else:
        estimate = planner.estimate_duration(plan)
    return PlannedSweep(planner, plan, seed_used, calib_path, estimate)


def check_rto_min_us_kernel(config: SweepConfig, kernel_release: str) -> None:
    """Refuse, before any namespace or trial, a grid whose arms need ``TCP_RTO_MIN_US`` on an older kernel.

    Without this the first ``rto_low`` / ``tlp_floor_*`` trial fails as ``config`` (``ENOPROTOOPT``)
    and the sweep aborts after three -- correct, but only after the run row and the first blocks exist.
    An unparseable release is let through: the per-trial read-back still fails such a run loudly.
    """
    needing = [a.value for a in config.recovery_arms if a.needs_rto_min_us]
    if not needing:
        return
    profiles_mod = _import("pqbench.profiles")
    if profiles_mod.kernel_supports_rto_min_us(kernel_release) is False:
        need = ".".join(map(str, profiles_mod.RTO_MIN_US_MIN_KERNEL))
        raise CliError(
            f"recovery arm(s) {', '.join(needing)} need the TCP_RTO_MIN_US socket option (Linux >= {need}); "
            f"this kernel is {kernel_release}",
            EXIT_CONFIG,
        )


def print_plan_summary(inv: SweepInvocation, config: SweepConfig, availability: Availability, planned: PlannedSweep) -> None:
    profiles = config.profiles()
    arms = [a.value for a in config.recovery_arms]
    _out(
        f"plan: {len(planned.plan)} trials = {len(profiles)} profiles x {len(availability.kex)} kex x "
        f"{len(availability.certs)} certs x {len(config.chain_depths)} depths x {len(arms)} arms x "
        f"{config.repetitions} repetitions "
        f"({len(planned.planner.cells())} cells, warmup {config.warmup} per cell), seed {planned.seed_used}, "
        f"pcap={config.pcap} capture_packets={config.capture_packets}"
    )
    _out(f"kex: {', '.join(availability.kex)}; certs: {', '.join(availability.certs)}; config {inv.config_path}")
    _out(f"recovery arms: {', '.join(arms)} (rto_low floor: --rto-min-us {config.rto_min_us})")
    if any(a.late_floor_client for a in config.recovery_arms):
        _out(
            f"tlp floor: --rto-min-us {config.rto_min_us} installed after connect() and restored on the first "
            f"server bytes on the tlp_floor arms (DESIGN §13.39)"
        )
    for side, overrides in (("client", config.client_sysctls), ("server", config.server_sysctls)):
        if overrides:
            _out(
                f"{side} namespace sysctl overrides (every block, read back, stored per trial): "
                + ", ".join(f"{k}={v}" for k, v in overrides)
            )
    if any(a.sends_tail_guard for a in config.recovery_arms):
        _out(
            f"tail guard: --tail-guard-variant {config.tail_guard_variant.value} on the tail_guard* arms "
            f"(DESIGN §13.42; the duration estimate assumes control-arm timings)"
        )
    if config.client_hello_extra_bytes:
        _out(f"client hello: browser-size, +{config.client_hello_extra_bytes} B ALPN filler on every kex (DESIGN §13.33)")
    if config.client_fallback_x25519:
        _out("client key shares: Chrome layout, X25519 offered after the config's group (DESIGN §13.37)")
    if config.loss_burst_packets:
        _out(f"loss model: Gilbert-Elliott bursts, mean {config.loss_burst_packets:g} packets (DESIGN §13.37)")
    if config.needs_tc_programs:
        drops = [d.value for d in config.drop_targets]
        _out(f"tc programs: attached ({RepoPaths(inv.repo_root).bpf_object}); forced drops {', '.join(drops)} "
             "(non-none at 0 % loss only; DESIGN §13.40)")
    _out(f"estimated duration: {planned.estimate.format()}")
    _out(f"calibration: {planned.calibration_path if planned.calibration_path else 'defaults (uncalibrated)'}")


def _print_plan_head(plan: Sequence[TrialConfig], limit: int = 10) -> None:
    _out(f"first {min(limit, len(plan))} trials in execution order:")
    for index, trial in enumerate(plan[:limit]):
        warm = " warmup" if trial.is_warmup else ""
        _out(
            f"  #{index:<5} {trial.profile.label():<16} {trial.kex_config.value:<10} {trial.cert_profile.value:<11} "
            f"depth{trial.chain_depth} {trial.recovery_arm.value:<7} rep{trial.repetition_index:<3}{warm}"
        )


def create_run(
    repository: ResultRepository,
    inv: SweepInvocation,
    config: SweepConfig,
    env: EnvironmentInfo,
    availability: Availability,
    seed_used: int | None,
    calibration_path: Path | None,
) -> int:
    """Insert the ``runs`` row (SPEC §4.3 environment columns + the additive DESIGN §9.2 ones).

    ``capture_point`` describes where tcpdump actually sat: ``veth-c-post-qdisc`` (DESIGN §13.4) when
    ``pcap`` is on, ``none`` when the YAML opted out (§13.23) — then no tcpdump ran, every packet-level
    ``trials`` column is NULL and the row says so itself (``pcap=off`` in ``notes``).

    ``segmentation_guard=<id>`` records that this run's namespaces pin TCP to one segment per skb,
    so a dataset can be told apart from one produced before that guard existed (before it, netem
    dropped 2-MSS super-packets).  The per-profile read-back evidence is in
    ``profile_verifications.netem_json`` under ``segmentation``; no schema change either way.
    """
    models_mod = _import("pqbench.storage.models")
    profiles_mod = _import("pqbench.profiles")
    netns_mod = _import("pqbench.netns")
    notes = "; ".join(
        n
        for n in (
            config.notes,
            inv.notes,
            *availability.notes,
            "tcp_metrics_policy=flush_per_trial",
            f"segmentation_guard={netns_mod.SEGMENTATION_GUARD_ID}",
            f"calibration={calibration_path or 'defaults'}",
            "" if config.pcap else "pcap=off (no tcpdump; packet-level trials columns NULL, pcap emulation guards off)",
            "" if (not config.pcap or config.pcap_retain)
            else "pcap_retain=false (each pcap analysed, its columns stored, then the file deleted)",
            "" if inv.worker_id is None else worker_note(inv.worker_id),
        )
        if n
    )
    run = _construct(
        models_mod.Run,
        run_id=None,
        started_at=_utc_now_iso(),
        finished_at=None,
        git_commit=env.git_commit,
        rustls_version=env.rustls_version,
        provider_version=env.provider_version,
        kernel_version=env.kernel_version,
        cpu_model=env.cpu_model,
        notes=notes,
        status="running",
        provider_name=env.provider_name,
        wsl_version=env.wsl_version,
        python_version=env.python_version,
        tcpdump_version=env.tcpdump_version,
        ac_power=env.ac_power,
        initcwnd=env.initcwnd,
        capture_point=CAPTURE_POINT_VETH_C if config.pcap else CAPTURE_POINT_NONE,
        timestamp_precision="nano",
        loss_model=profiles_mod.loss_model_name(config.loss_burst_packets),
        delay_model=profiles_mod.DELAY_MODEL,
        plan_seed=seed_used,
        warmup_count=config.warmup,
        repetitions=config.repetitions,
        sweep_config_json=config.to_json(),
        environment_json=env.to_json(),
        cert_profiles_json=availability.cert_profiles_json,
        pqbench_version=__version__,
    )
    return int(repository.create_run(run))


def build_executor(
    sweep_mod: ModuleType,
    netns_mod: ModuleType,
    runner_mod: ModuleType,
    repository: ResultRepository,
    runner: CommandRunner,
    inv: SweepInvocation,
    config: SweepConfig,
    env: EnvironmentInfo,
    pcap_dir: Path,
    ownership: OutputOwnership,
) -> SweepExecutor:
    """Wire the real netns/runner classes into ``SweepExecutor`` (factories mirror its ``__init__``)."""

    def namespace_factory() -> NamespaceManager:
        # The first MTU of the axis; SweepExecutor calls ns.set_mtu() per profile block for the rest.
        return netns_mod.NamespaceManager(runner, mtu=int(config.mtu), **worker_namespace_kwargs(inv.worker_id))

    def netem_factory(ns: NamespaceManager, profile: NetworkProfile) -> NetemController:
        return netns_mod.NetemController(runner, ns, profile, float(config.loss_burst_packets))

    def rtt_verifier_factory(ns: NamespaceManager) -> RttVerifier:
        return netns_mod.RttVerifier(runner, ns)

    def trial_runner_factory(ns: NamespaceManager) -> TrialRunner:
        return runner_mod.TrialRunner(
            runner,
            ns,
            inv.core_binary,
            inv.cert_root,
            pcap_dir,
            timeout_s=float(config.trial_timeout_s),
            rto_min_us=int(config.rto_min_us),
            client_hello_extra=int(config.client_hello_extra_bytes),
            client_fallback_x25519=bool(config.client_fallback_x25519),
            tail_guard_variant=config.tail_guard_variant,
            # the block's CURRENT MTU (set_mtu ran before this factory): the pcap guards need it
            mtu=int(getattr(ns, "mtu", config.mtu)),
            server_bind_port=int(config.server_port),
        )

    def tc_factory(ns: NamespaceManager) -> Any:
        # attached only when the config needs it (SweepExecutor decides; DESIGN §13.40)
        tcbpf_mod = _import("pqbench.tcbpf")
        return tcbpf_mod.TcPrograms(runner, ns, RepoPaths(inv.repo_root).bpf_object, port=int(config.server_port))

    def competing_factory(ns: NamespaceManager, profile: NetworkProfile) -> Any:
        # only called for a profile with a competing flow (DESIGN §13.50)
        competing_mod = _import("pqbench.competing")
        return competing_mod.CompetingFlow(runner, client_ns=ns.client_ns, server_ns=ns.server_ns,
                                           server_ip=ns.server_ip, warmup_s=float(config.competing_warmup_s),
                                           flows=int(profile.competing_flows))

    return sweep_mod.SweepExecutor(
        repository,
        trial_runner_factory,
        namespace_factory,
        netem_factory,
        rtt_verifier_factory,
        config=config,
        environment=env,
        pcap_dir=pcap_dir,
        progress=_out,
        on_trial_stored=ownership.adopt,
        tc_factory=tc_factory,
        competing_factory=competing_factory,
    )


def _print_rtt_table(repository: ResultRepository, run_id: int, labels: Mapping[str, str]) -> None:
    """Measured-vs-configured RTT for every profile block (SPEC §8)."""
    verifications = repository.fetch_profile_verifications(run_id)
    if not verifications:
        return
    _out("emulation verification (ping median vs configured RTT, per profile block):")
    _out("  median/p95 are order statistics of ping's reply lines, exact to ±res ms")
    _out("  (ping prints fewer decimals as the RTT grows); min is from its 3-dp summary line")
    _out(
        f"  {'profile':<16} {'configured':>10} {'median':>9} {'p95':>9} {'min':>9} {'±res':>6} {'tol':>7} "
        f"{'replies':>9}  {'loss probe':<20} ok"
    )
    for v in verifications:
        label = labels.get(v.profile_id, v.profile_id)
        median = getattr(v, "rtt_median_ms", None)
        p95 = getattr(v, "rtt_p95_ms", None)
        rmin = getattr(v, "rtt_min_ms", None)
        quantum = getattr(v, "rtt_quantum_ms", None)
        fmt = lambda x: f"{x:9.2f}" if isinstance(x, (int, float)) else f"{'-':>9}"  # noqa: E731
        res_txt = f"{quantum:g}" if isinstance(quantum, (int, float)) else "-"
        _out(
            f"  {label:<16} {v.configured_rtt_ms:10.2f} {fmt(median)} {fmt(p95)} {fmt(rmin)} {res_txt:>6} "
            f"{v.tolerance_ms:7.2f} "
            f"{(getattr(v, 'ping_received', None) or 0):>4}/{(getattr(v, 'ping_sent', None) or 0):<4}  "
            f"{_loss_probe_cell(v):<20} "
            f"{'yes' if v.ok else 'NO: ' + str(getattr(v, 'reason', ''))}"
        )


def _loss_probe_cell(v: Any) -> str:
    """``measured/expected n=<sent>`` for the loss probe, ``unavailable`` when it could not be taken.

    ``loss_probe_*`` is NULL both for a profile without loss (no probe was due) and for a probe that
    failed, so the two are told apart by the note :data:`~pqbench.sweep.LOSS_PROBE_UNAVAILABLE` leaves
    on ``reason``.  ``n`` is what ping actually transmitted, which is *not* the requested 1000 when
    the probe's hard deadline truncated it (or when loss made ping send more) — the sample size is
    shown because it is what the percentage's precision rests on.
    """
    loss = getattr(v, "loss_probe_loss_pct", None)
    expected = getattr(v, "expected_e2e_loss_pct", None)
    sent = getattr(v, "loss_probe_sent", None)
    if loss is not None and expected is not None:
        n_txt = f" n={int(sent)}" if isinstance(sent, (int, float)) else ""
        return f"{loss:.2f}%/{expected:.2f}%{n_txt}"
    if _import("pqbench.sweep").LOSS_PROBE_UNAVAILABLE in str(getattr(v, "reason", "") or ""):
        return "unavailable"
    return "-"


def report_sweep(
    repository: ResultRepository,
    inv: SweepInvocation,
    run_id: int,
    result: SweepResult | None,
    elapsed_s: float,
    profiles: Sequence[NetworkProfile],
) -> int:
    """Print the outcome, the failure summary and the RTT table; return the exit code."""
    exit_code = EXIT_OK
    if result is None:
        exit_code = EXIT_FAILURE
    else:
        _out(
            f"run {run_id} finished in {elapsed_s / 60:.1f} min: executed {result.executed}, skipped {result.skipped}, "
            f"failed {result.failed}" + (f", aborted: {result.aborted_reason}" if result.aborted_reason else "")
        )
        if result.aborted_reason:
            exit_code = EXIT_FAILURE
    failures = repository.trial_failure_summary(run_id)
    if failures:
        _out("failures by kind: " + ", ".join(f"{k}={v}" for k, v in sorted(failures.items())))
    _print_rtt_table(repository, run_id, {p.profile_id: p.label() for p in profiles})
    if result is not None and result.failed and inv.command == "smoke":
        exit_code = max(exit_code, EXIT_FAILURE)  # the smoke test must complete cleanly (SPEC §7.5)
    return exit_code


def _record_clock_end(
    timing_mod: ModuleType, repository: ResultRepository, runner: Any, run_id: int, clock_start: Any
) -> None:
    """Append the end-of-run clock-guard line, and a warning line if the clock was stepped meanwhile."""
    try:
        clock_end = timing_mod.clock_snapshot(runner)
        append_run_note(repository, run_id, timing_mod.clock_note("end", clock_end))
        steps = timing_mod.clock_steps_between(clock_start, clock_end)
        if steps:
            line = (
                f"clock_guard WARNING: {steps} wall-clock step(s) during the run; ping and pcap timestamps "
                "near them are suspect"
            )
            append_run_note(repository, run_id, line)
            _err(line)
    except Exception as exc:  # noqa: BLE001 - never lose the sweep's result over its epilogue
        LOG.warning("clock guard end-of-run record failed: %s", exc)


def execute_sweep(inv: SweepInvocation, args: argparse.Namespace) -> tuple[int, int | None]:
    """Plan, estimate, (re-exec,) run. Returns ``(exit_code, run_id)``; ``run_id`` is None on dry-run.

    Orchestration only; each step is a function above: :func:`load_sweep_config` →
    ``EnvironmentCapture`` → :func:`determine_availability` → :func:`_resume_precheck` (the single
    resume validation, authoritative as root) → :func:`plan_sweep` / :func:`print_plan_summary` →
    dry-run exit → sudo re-exec → :func:`create_run` or resume → :func:`build_executor` →
    :func:`report_sweep`, with the database and pcaps ``chown``ed back in ``finally``.
    """
    sweep_mod = _import("pqbench.sweep")
    environment_mod = _import("pqbench.environment")
    commands_mod = _import("pqbench.commands")

    config = load_sweep_config(sweep_mod, inv.config_path)
    runner = commands_mod.SubprocessRunner()
    env_capture = environment_mod.EnvironmentCapture(
        runner, core_binary=inv.core_binary, repo_root=inv.repo_root, git_commit_override=inv.git_commit
    )
    env = env_capture.capture()
    manifest = read_cert_manifest(inv.cert_root)
    availability = determine_availability(env, manifest, config, dry_run=inv.dry_run)
    for note in availability.notes:
        _err("note: " + note)
    if not availability.kex or not availability.certs:
        raise CliError("nothing to run: no available kex config or cert profile in the grid", EXIT_CONFIG)
    if not inv.dry_run:
        check_rto_min_us_kernel(config, env.kernel_version)

    is_root = os.geteuid() == 0
    seed = inv.seed
    repository: ResultRepository | None = None
    resume: ResumeDecision | None = None
    if inv.resume is not None and not inv.dry_run:
        repository, resume = _resume_precheck(inv, config, env, seed, is_root=is_root)
        if resume is not None:
            seed = resume.seed  # the stored plan seed: the plan below is the one the run was started with

    planned = plan_sweep(sweep_mod, inv, config, availability, seed)
    print_plan_summary(inv, config, availability, planned)
    if inv.dry_run:
        _print_plan_head(planned.plan)
        _out("dry run: nothing executed")
        return EXIT_OK, None

    if not is_root:
        # Create user-owned output locations before escalating.
        inv.db.parent.mkdir(parents=True, exist_ok=True)
        inv.pcap_root.mkdir(parents=True, exist_ok=True)
        if inv.out_dir is not None:
            inv.out_dir.mkdir(parents=True, exist_ok=True)
        return reexec_with_sudo(args, inv.to_argv(seed=planned.seed_used), git_commit=env.git_commit), None

    if not inv.core_binary.is_file():
        raise CliError(f"pqbench-core binary not found: {inv.core_binary} (make build-core)", EXIT_CONFIG)

    storage_mod = _import("pqbench.storage.repository")
    netns_mod = _import("pqbench.netns")
    runner_mod = _import("pqbench.runner")
    timing_mod = _import("pqbench.timing")
    ownership = OutputOwnership.from_args_or_env(args)

    # Timing preflight (DESIGN §13.41), before any run row exists: a clock that is being stepped
    # refuses the start; the keeper decision is measured on an idle machine.
    clock_start = timing_mod.clock_snapshot(runner)
    clock_ok, clock_reason = timing_mod.clock_guard_verdict(clock_start, allow=inv.allow_clock_steps)
    overshoot = timing_mod.measure_timer_overshoot() if clock_ok and inv.timer_keeper == "auto" else None
    keeper_decision = timing_mod.decide_keeper(
        inv.timer_keeper, overshoot, lima_guest=clock_start.guest_agent == "active"
    )
    refusal: str | None = None if clock_ok else f"refusing to start: {clock_reason}"
    if refusal is None and resume is not None and repository is not None:
        # A resumed run keeps its keeper regime (DESIGN §13.41): mixing them under one run_id
        # would pool the +5..7 ms offset with the corrected RTTs.
        try:
            keeper_decision = timing_mod.resume_keeper(
                timing_mod.stored_keeper(repository.get_run(resume.run_id).notes),
                keeper_decision,
                allow_drift=inv.allow_env_drift,
            )
        except ValueError as exc:
            refusal = f"refusing to resume: {exc}"
    if refusal is not None:
        if repository is not None:  # the resume pre-check's handle; nothing was written
            repository.close()
            ownership.adopt(inv.db)
        raise CliError(refusal, EXIT_CONFIG)
    _out(keeper_decision.note())

    inv.db.parent.mkdir(parents=True, exist_ok=True)
    if repository is None:  # as root the resume pre-check left its handle open; reuse it
        repository = storage_mod.ResultRepository(inv.db)
    exit_code = EXIT_OK
    run_id: int | None = None
    try:
        repository.init_schema()
        ownership.adopt(inv.db)
        if resume is not None:  # validated by _resume_precheck; as root a mismatch already raised
            run_id = resume.run_id
            if resume.note:
                append_run_note(repository, run_id, resume.note)
            _out(
                f"resuming run {run_id} (seed {planned.seed_used}); "
                f"{len(repository.completed_trial_keys(run_id))} trials already stored"
            )
        else:
            run_id = create_run(repository, inv, config, env, availability, planned.seed_used, planned.calibration_path)
            _out(f"run {run_id} created in {inv.db}")

        pcap_dir = inv.pcap_root / str(run_id) / "pcaps"
        if resume is None and pcap_dir.is_dir() and any(pcap_dir.iterdir()):
            # A NEW run must never write into another run's captures (HANDOFF §3.2): refuse before
            # any trial, and close the just-created run row so it is not left 'running'.
            reason = f"capture directory {pcap_dir} is not empty; pass a fresh --pcap-dir"
            repository.finish_run(run_id, status="aborted", notes_append=f"aborted: {reason}")
            raise CliError(reason, EXIT_CONFIG)
        pcap_dir.mkdir(parents=True, exist_ok=True)
        ownership.adopt(inv.pcap_root)
        ownership.adopt(inv.pcap_root / str(run_id))
        ownership.adopt(pcap_dir)

        executor = build_executor(sweep_mod, netns_mod, runner_mod, repository, runner, inv, config, env, pcap_dir, ownership)
        append_run_note(repository, run_id, timing_mod.clock_note("start", clock_start) + f" ({clock_reason})")
        started = time.monotonic()
        result: SweepResult | None
        keeper = timing_mod.TimerKeeper(runner, keeper_decision.enabled)
        try:
            keeper.__enter__()
        except Exception as exc:  # noqa: BLE001 - the run row exists: close it, never leave it 'running'
            reason = f"timer keeper failed to start: {type(exc).__name__}: {exc}"
            repository.finish_run(run_id, status="aborted", notes_append=f"aborted: {reason}")
            raise CliError(f"{reason} (pass --timer-keeper off to run without it; DESIGN §13.41)", EXIT_FAILURE) from exc
        try:
            with_keeper = ""
            if keeper_decision.enabled:
                residual = timing_mod.measure_timer_overshoot()
                with_keeper = f" idle_overshoot_with_keeper={residual:.3f}ms"
                if residual > timing_mod.KEEPER_RESIDUAL_WARN_MS:
                    # Host-side starvation, not idle lateness: the keeper cannot fix it, and the
                    # per-block RTT verification is what will stop the run (DESIGN §13.41).
                    with_keeper += " WARNING host too busy: timers still late with the keeper running"
                    _err(f"warning: timers still wake {residual:.3f} ms late with the timer keeper running; "
                         "the host is busy (DESIGN §13.41) and block RTT verification may abort the run")
            append_run_note(repository, run_id, keeper_decision.note(len(keeper.cpus)) + with_keeper)
            result = executor.execute(planned.plan, run_id, resume=resume is not None)
        except sweep_mod.SweepAborted as exc:
            _err(f"sweep aborted: {exc}")
            result = None
        finally:
            keeper.stop()
            _record_clock_end(timing_mod, repository, runner, run_id, clock_start)
        exit_code = report_sweep(repository, inv, run_id, result, time.monotonic() - started, config.profiles())
    finally:
        repository.close()
        ownership.adopt(inv.db)
        ownership.adopt(Path(f"{inv.db}-journal"))
        if run_id is not None:
            ownership.adopt_tree(inv.pcap_root / str(run_id))
    return exit_code, run_id


def run_analysis(
    db: Path,
    run_id: int,
    out_dir: Path,
    ownership: OutputOwnership | None = None,
    *,
    arms: bool = False,
) -> list[FigureOutput]:
    """Render all five figures for ``run_id`` into ``out_dir``; returns the ``FigureOutput`` list.

    ``arms=True`` additionally renders the recovery-arm comparison (``fig6_recovery_arms``); it is
    opt-in because it is only meaningful for a run that executed more than one ``recovery_arm``.
    """
    storage_mod = _import("pqbench.storage.repository")
    plots_mod = _import("pqbench.analysis.plots")
    if not db.is_file():
        raise CliError(f"database not found: {db}", EXIT_CONFIG)
    out_dir.mkdir(parents=True, exist_ok=True)
    with storage_mod.ResultRepository(db) as repository:
        repository.get_run(run_id)  # StorageError if unknown
        plotter = plots_mod.Plotter(repository, out_dir)
        outputs = list(plotter.render_all(run_id))
        if arms:
            outputs.append(plotter.recovery_arm_comparison(run_id))
    for output in outputs:
        _out(f"  {output.name:<32} {output.rows:>6} rows  {output.png.name} {output.svg.name} {output.csv.name}")
    if ownership is not None:
        ownership.adopt_tree(out_dir)
    return outputs


# --------------------------------------------------------------------------------------------
# Subcommand handlers
# --------------------------------------------------------------------------------------------


def cmd_check_env(args: argparse.Namespace) -> int:
    paths = RepoPaths(_abs(args.repo_root, default_repo_root()))
    checker = EnvChecker(
        repo_root=paths.repo_root,
        core_binary=_abs(args.core, paths.core_binary),
        cert_root=_abs(args.cert_root, paths.cert_root),
        full=bool(args.full),
        loopback=not args.no_loopback,
        timer_keeper=str(getattr(args, "timer_keeper", None) or "auto"),
    )
    return checker.run().exit_code


def cmd_init_db(args: argparse.Namespace) -> int:
    storage_mod = _import("pqbench.storage.repository")
    db = _abs(args.db, Path("results.db"))
    db.parent.mkdir(parents=True, exist_ok=True)
    with storage_mod.ResultRepository(db) as repository:
        repository.init_schema()
    _out(f"initialised {db}")
    return EXIT_OK


def cmd_migrate_db(args: argparse.Namespace) -> int:
    """Upgrade an older database in place to the current schema (the only caller of ``migrate``).

    ``--db`` is required (no ``results.db`` default): changing a frozen dataset must be deliberate.
    ``--dry-run`` opens the file read-only and only reports what would happen.
    """
    storage_mod = _import("pqbench.storage.repository")
    db = _abs(args.db, Path("results.db"))
    if not db.is_file():
        raise CliError(f"database not found: {db}", EXIT_CONFIG)
    if args.dry_run:
        with storage_mod.ResultRepository.open_read_only(db) as repository:
            version = repository.schema_version()
            if repository.needs_migration:
                _out(f"{db}: schema version {version}, would migrate to {storage_mod.SCHEMA_VERSION}")
            else:
                _out(f"{db}: schema version {version}, already current ({storage_mod.SCHEMA_VERSION})")
        return EXIT_OK
    with storage_mod.ResultRepository(db) as repository:
        before = repository.schema_version()
        applied = repository.migrate()
    if applied:
        _out(f"migrated {db}: schema version {before} -> {applied[-1]} (existing rows read NULL in the new columns)")
    else:
        _out(f"{db}: already at schema version {storage_mod.SCHEMA_VERSION}; nothing to do")
    return EXIT_OK


def cmd_generate_certs(args: argparse.Namespace) -> int:
    paths = RepoPaths(_abs(args.repo_root, default_repo_root()))
    core = _abs(args.core, paths.core_binary)
    if not core.is_file():
        raise CliError(f"pqbench-core binary not found: {core}; run `make build-core` first", EXIT_CONFIG)
    out = _abs(args.out, paths.cert_root)
    out.mkdir(parents=True, exist_ok=True)
    argv = [str(core), "gen-certs", "--out", str(out)]
    if args.profiles:
        argv += ["--profiles", args.profiles]
    if args.depths:
        argv += ["--depths", args.depths]
    if args.force:
        argv.append("--force")
    runner = _subprocess_runner()
    result = runner.run(argv, timeout=600)
    if result.stderr.strip():
        print(result.stderr.rstrip(), file=sys.stderr, flush=True)
    if result.returncode != 0:
        _err(f"gen-certs failed with exit {result.returncode}")
        return result.returncode
    try:
        manifest = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        manifest = read_cert_manifest(out) or {}
    _out(f"certificates written to {out} (root_in_chain={manifest.get('root_in_chain')})")
    for name, entry in manifest.get("profiles", {}).items():
        if entry.get("available"):
            depths = ", ".join(f"depth{d}={info.get('chain_der_bytes')}B" for d, info in sorted(entry.get("depths", {}).items()))
            _out(f"  {name:<11} available  {entry.get('signature_algorithm', '')}  {depths}")
        else:
            _out(f"  {name:<11} UNAVAILABLE: {entry.get('reason')}  (recorded; sweeps will drop this profile)")
    return EXIT_OK


def cmd_build_core(args: argparse.Namespace) -> int:
    if os.geteuid() == 0:
        raise CliError("refusing to build Rust as root: run `pqbench build-core` as your normal user", EXIT_CONFIG)
    paths = RepoPaths(_abs(args.repo_root, default_repo_root()))
    if not paths.core_manifest.is_file():
        raise CliError(f"Cargo manifest not found: {paths.core_manifest}", EXIT_CONFIG)
    cargo = find_cargo()
    if cargo is None:
        raise CliError("cargo not found on PATH or in ~/.cargo/bin; install rustup inside WSL2 (see README)", EXIT_CONFIG)
    env = dict(os.environ)
    env["PATH"] = f"{Path.home() / '.cargo' / 'bin'}{os.pathsep}{env.get('PATH', '')}"
    argv = [cargo, "build", "--manifest-path", str(paths.core_manifest)]
    release = not args.debug
    if release:
        argv.append("--release")
    _out(f"$ {shlex.join(argv)}   (first build compiles aws-lc-sys: several minutes)")
    runner = _subprocess_runner()
    result = runner.run(argv, capture=False, timeout=None, env=env)
    if result.returncode != 0:
        _err(f"cargo build failed with exit {result.returncode}")
        return EXIT_FAILURE
    binary = paths.core_binary if release else paths.repo_root / "pqbench-core" / "target" / "debug" / "pqbench-core"
    _out(f"built {binary}")
    return EXIT_OK


def cmd_sweep(args: argparse.Namespace) -> int:
    inv = SweepInvocation.from_args(args, "sweep")
    code, _run_id = execute_sweep(inv, args)
    return code


def cmd_smoke(args: argparse.Namespace) -> int:
    inv = SweepInvocation.from_args(args, "smoke")
    code, run_id = execute_sweep(inv, args)
    if run_id is None or code == EXIT_NO_TTY:
        return code
    ownership = OutputOwnership.from_args_or_env(args)
    out_dir = inv.out_dir or _abs(None, Path("figures") / "smoke")
    _out(f"rendering figures for run {run_id} into {out_dir}")
    outputs = run_analysis(inv.db, run_id, out_dir, ownership)
    fig1 = next((o for o in outputs if o.name.startswith("fig1")), None)
    if fig1 is None or not Path(fig1.png).is_file():
        _err("smoke: figure 1 was not produced")
        code = max(code, EXIT_FAILURE)
    storage_mod = _import("pqbench.storage.repository")
    try:
        with storage_mod.ResultRepository(inv.db) as repository:
            written = write_calibration(
                repository, run_id, [Path(f"{inv.db}.calibration.json"), RepoPaths(inv.repo_root).calibration], ownership
            )
    except Exception as exc:  # noqa: BLE001 - calibration is optional
        LOG.warning("calibration not written: %s", exc)
        written = []
    if written:
        _out("calibration written: " + ", ".join(str(p) for p in written))
    _out("smoke test " + ("PASSED" if code == EXIT_OK else "FAILED") + f" (db {inv.db}, figures {out_dir})")
    return code


def cmd_analyse(args: argparse.Namespace) -> int:
    db = _abs(args.db, Path("results.db"))
    out_dir = _abs(args.out, Path("figures"))
    ownership = OutputOwnership.from_args_or_env(args) if os.geteuid() == 0 else None
    _out(f"rendering figures for run {args.run_id} from {db} into {out_dir}")
    outputs = run_analysis(db, int(args.run_id), out_dir, ownership, arms=bool(getattr(args, "arms", False)))
    return EXIT_OK if outputs else EXIT_FAILURE


def cmd_list_runs(args: argparse.Namespace) -> int:
    storage_mod = _import("pqbench.storage.repository")
    db = _abs(args.db, Path("results.db"))
    if not db.is_file():
        raise CliError(f"database not found: {db}", EXIT_CONFIG)
    with storage_mod.ResultRepository(db) as repository:
        runs = repository.list_runs()
        if not runs:
            _out("no runs")
            return EXIT_OK
        _out(f"{'run':>4} {'status':<9} {'started_at':<20} {'finished_at':<20} {'trials':>7} {'reps':>5} {'warm':>5} notes")
        for run in runs:
            count = repository.count_trials(run.run_id)
            notes = (run.notes or "").replace("\n", " ")
            if len(notes) > 60:
                notes = notes[:57] + "..."
            _out(
                f"{run.run_id:>4} {run.status:<9} {run.started_at:<20} {(run.finished_at or '-'):<20} {count:>7} "
                f"{run.repetitions:>5} {run.warmup_count:>5} {notes}"
            )
    return EXIT_OK


# --------------------------------------------------------------------------------------------
# watch (live read-only dashboard, DESIGN §13.28)
# --------------------------------------------------------------------------------------------


def _watch_database(args: argparse.Namespace) -> tuple[Path, Path | None]:
    """The database ``watch`` reads and, for ``--demo`` without ``--db``, the temp dir to delete.

    A missing file is deliberately not an error: the dashboard serves "waiting for sweep to
    start" until the sweep creates it. ``--demo`` refuses an existing file so a real dataset
    can never be mixed with synthetic trials.
    """
    if args.demo and args.db is None:
        temp_dir = Path(tempfile.mkdtemp(prefix="pqbench-demo-"))
        return temp_dir / "demo.db", temp_dir
    db = _abs(args.db, Path("results.db"))
    if args.demo:
        if db.exists():
            raise CliError(
                f"--demo refuses to write into the existing {db}; pass another --db or omit it "
                "(a temporary database is then used and deleted on exit)",
                EXIT_CONFIG,
            )
        db.parent.mkdir(parents=True, exist_ok=True)
    return db, None


def _watch_db_summary(builder: Any) -> str:
    """One bracketed phrase describing what the database currently holds (for the banner)."""
    try:
        payload = builder.build().to_json()
    except Exception as exc:  # noqa: BLE001 - the banner must never break the server
        LOG.debug("initial state build failed: %s", exc)
        return "state unavailable"
    server = payload.get("server") or {}
    db_state = str(server.get("db_state", "error"))
    if db_state == "missing":
        return "waiting for sweep to start"
    if db_state != "ok":
        message = server.get("message") or ""
        return f"{db_state}: {message}".strip().rstrip(":")
    run = payload.get("run")
    if isinstance(run, Mapping) and run:
        return f"run {run.get('id')} ({run.get('status')})"
    message = server.get("message")
    return str(message) if message else "no runs yet"


def _watch_banner(url: str, db: Path, refresh: float, builder: Any, *, host: str) -> None:
    """Print the three lines a user needs: URL, database state, and the WSL2/Ctrl-C hint."""
    _out(f"pqbench watch: serving {url}  (read-only; polls every {refresh:.1f} s)")
    _out(f"  database: {db}  [{_watch_db_summary(builder)}]")
    _out("  WSL2: the same URL works in a Windows browser (localhost forwarding); Ctrl-C stops.")
    if host not in WATCH_LOCAL_HOSTS:
        _err(
            f"warning: bound to {host}, not {WATCH_DEFAULT_HOST}: the JSON API is unauthenticated "
            "(read-only, but it exposes the run's configuration and results)"
        )


def _watch_open_browser(url: str) -> None:
    """Best-effort ``webbrowser.open``: a WSL2 shell often has no handler at all."""
    import webbrowser

    try:
        opened = webbrowser.open(url)
    except Exception as exc:  # noqa: BLE001 - any browser launcher may fail here
        LOG.debug("webbrowser.open(%s) failed: %s", url, exc)
        opened = False
    if not opened:
        _out("  (no browser could be opened here; paste the URL into your Windows browser)")


def _watch_await_demo_run(writer: Any, timeout_s: float = WATCH_DEMO_START_TIMEOUT_S) -> None:
    """Wait (bounded) until the demo thread has created its run, so the banner can name it."""
    deadline = time.monotonic() + timeout_s
    while writer.run_id is None and time.monotonic() < deadline:
        time.sleep(0.02)


def _watch_wait(exit_after: float | None) -> None:
    """Idle until Ctrl-C (or ``--exit-after`` seconds), keeping the server thread alive."""
    idle = threading.Event()
    deadline = None if exit_after is None else time.monotonic() + float(exit_after)
    try:
        while True:
            timeout = WATCH_TICK_S
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                timeout = min(WATCH_TICK_S, remaining)
            if idle.wait(timeout):  # pragma: no cover - nothing sets this event today
                return
    except KeyboardInterrupt:
        _out("stopped")


def cmd_watch(args: argparse.Namespace) -> int:
    """Serve the live read-only dashboard (DASHBOARD-DESIGN.md §7); never writes to ``--db``."""
    if os.geteuid() == 0:
        raise CliError("run pqbench watch as your normal user; it only reads the database", EXIT_CONFIG)
    refresh = float(args.refresh)
    if refresh < WATCH_MIN_REFRESH_S:
        raise CliError(f"--refresh must be >= {WATCH_MIN_REFRESH_S:g} seconds (got {refresh:g})", EXIT_CONFIG)
    if args.demo and float(args.demo_rate) <= 0:
        raise CliError(f"--demo-rate must be > 0 (got {float(args.demo_rate):g})", EXIT_CONFIG)
    port = int(args.port)
    if not 0 <= port <= WATCH_MAX_PORT:
        raise CliError(
            f"--port must be 0-{WATCH_MAX_PORT} (got {port}); 0 lets the kernel choose", EXIT_CONFIG
        )

    dashboard = _import("pqbench.dashboard")
    storage_mod = _import("pqbench.storage.repository")
    db, temp_dir = _watch_database(args)
    selector = dashboard.select_latest() if args.run_id is None else dashboard.select_run(int(args.run_id))
    builder = dashboard.StateBuilder(
        lambda: storage_mod.ResultRepository.open_read_only(db),
        selector,
        db_path=db,
        refresh_seconds=refresh,
    )

    writer: Any | None = None
    server: Any | None = None
    try:
        if args.demo:
            demo_mod = _import("pqbench.dashboard.demo")
            config = demo_mod.DEMO_CONFIG
            if args.demo_config is not None:
                sweep_mod = _import("pqbench.sweep")
                config = load_sweep_config(sweep_mod, _abs(args.demo_config, Path("sweep.yaml")))
            writer = demo_mod.DemoWriter(
                storage_mod.ResultRepository(db), config, rate_per_s=float(args.demo_rate)
            )
        if args.once:
            if writer is not None:
                writer.run_all()
            _out(json.dumps(builder.build().to_json(), indent=2, allow_nan=False))
            return EXIT_OK
        if writer is not None:
            writer.start()
            _watch_await_demo_run(writer)
        server = dashboard.DashboardServer(
            args.host, port, builder, dashboard.page_path(), refresh
        )
        try:
            server.start()
        except OSError as exc:  # port busy, privileged, or an unresolvable --host
            raise CliError(
                f"cannot serve on {args.host}:{port}: {exc}"
                " (another pqbench watch already running? pass --port 0 or another port)",
                EXIT_CONFIG,
            ) from exc
        _watch_banner(server.url, db, refresh, builder, host=str(args.host))
        if args.open_browser:
            _watch_open_browser(server.url)
        _watch_wait(args.exit_after)
    finally:
        if server is not None:
            server.stop()
        if writer is not None:
            writer.close()
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)
    return EXIT_OK


# --------------------------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------------------------


def _common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--repo-root", type=Path, default=None, metavar="PATH",
        help="repository root (default: the directory containing the pqbench package)",
    )
    common.add_argument("-v", "--verbose", action="count", default=0, help="-v: INFO logs, -vv: DEBUG logs (stderr)")
    # Hidden: written by the sudo re-exec only.
    common.add_argument("--invoker-uid", type=int, default=None, help=argparse.SUPPRESS)
    common.add_argument("--invoker-gid", type=int, default=None, help=argparse.SUPPRESS)
    common.add_argument("--git-commit", default=None, help=argparse.SUPPRESS)
    common.add_argument("--invoked-via-sudo", action="store_true", default=False, help=argparse.SUPPRESS)
    return common


def _add_sweep_options(parser: argparse.ArgumentParser, *, smoke: bool) -> None:
    parser.add_argument(
        "--config", type=Path, default=None, metavar="PATH", required=not smoke,
        help="sweep YAML" + (" (default: configs/sweeps/sweep-smoke.yaml)" if smoke else ""),
    )
    parser.add_argument("--db", type=Path, default=None, metavar="PATH",
                        help=f"SQLite database (default: {'smoke.db' if smoke else 'results.db'})")
    parser.add_argument("--seed", type=int, default=None, metavar="N", help="plan shuffle seed (default: random, recorded)")
    parser.add_argument("--pcap-dir", type=Path, default=None, metavar="PATH",
                        help="pcap root; pcaps land in <PATH>/<run_id>/pcaps/ (default: <repo>/runs/<db stem>)")
    parser.add_argument("--cert-root", type=Path, default=None, metavar="PATH", help="certificate fixtures (default: <repo>/fixtures/certs)")
    parser.add_argument("--core", type=Path, default=None, metavar="PATH", help="pqbench-core binary")
    parser.add_argument("--notes", default="", metavar="TEXT", help="free text stored in runs.notes")
    parser.add_argument("--calibration", type=Path, default=None, metavar="PATH",
                        help="duration-model calibration JSON (default: <db>.calibration.json, then <repo>/calibration.json)")
    parser.add_argument(
        "--timer-keeper", choices=("auto", "on", "off"), default="auto",
        help="pinned 1 ms sleeper per CPU so idle vCPUs do not wake netem's timers late (DESIGN §13.41); "
             "auto = if a 25 ms sleep overshoots by > 0.5 ms or lima-guestagent is active (recorded in runs.notes)",
    )
    parser.add_argument(
        "--allow-clock-steps", action="store_true",
        help="start although the wall clock was stepped within the last 300 s (e.g. Lima SyncTime); recorded in runs.notes",
    )
    parser.add_argument(
        "--worker-id", type=int, default=None, metavar="N",
        help=f"parallel worker 0..{WORKER_ID_MAX}: private netns pqw<N>_client/pqw<N>_server, veth pqw<N>-c/-s and "
             "10.78.<N>.0/24, so several sweeps (each with its own --db) can run at once; recorded in runs.notes",
    )
    if smoke:
        parser.add_argument("--out", type=Path, default=None, metavar="DIR", help="figure directory (default: figures/smoke)")
        parser.set_defaults(resume=None, dry_run=False, allow_env_drift=False)
    else:
        parser.add_argument(
            "--resume", type=int, nargs="?", const=RESUME_LATEST, default=None, metavar="RUN_ID",
            help="resume an unfinished run (same YAML, seed and environment); without RUN_ID the most recent unfinished run",
        )
        parser.add_argument(
            "--allow-env-drift", action="store_true",
            help="with --resume: continue although rustls/provider/core version, kernel, CPU, available kex/certs or initcwnd "
                 "differ from the stored run; the difference is recorded in runs.notes",
        )
        parser.add_argument("--dry-run", action="store_true", help="print the plan size, the first trials and the duration estimate; no root needed")


def build_parser() -> argparse.ArgumentParser:
    """The argparse parser for every subcommand (no sibling imports happen here)."""
    parser = argparse.ArgumentParser(
        prog="pqbench",
        description="Post-quantum TLS 1.3 handshake benchmark harness (WSL2, netns + netem + tcpdump).",
        epilog="Root is needed only by `sweep` and `smoke`; they re-exec themselves through sudo. Run `check-env` first.",
    )
    parser.add_argument("--version", action="version", version=f"pqbench {__version__}")
    common = _common_parser()
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)

    p = sub.add_parser("check-env", parents=[common], help="check kernel/tools/deps, list-groups, certs, loopback handshakes; root: netem gate + netns self-test")
    p.add_argument("--core", type=Path, default=None, metavar="PATH", help="pqbench-core binary")
    p.add_argument("--cert-root", type=Path, default=None, metavar="PATH", help="certificate fixtures directory")
    p.add_argument("--full", action="store_true", help="run the root-only netem gate and netns self-test (requires sudo)")
    p.add_argument("--no-loopback", action="store_true", help="skip the loopback functional handshakes")
    p.add_argument("--timer-keeper", choices=("auto", "on", "off"), default="auto",
                   help="timer keeper for the --full netem RTT self-test, as for sweep (DESIGN §13.41)")
    p.set_defaults(func=cmd_check_env)

    p = sub.add_parser("init-db", parents=[common], help="create the SQLite schema")
    p.add_argument(
        "--db", "--path", dest="db", type=Path, default=None, metavar="PATH",
        help="database path (default: results.db); --path is the SPEC §5 spelling, --db the name every other subcommand uses",
    )
    p.set_defaults(func=cmd_init_db)

    p = sub.add_parser("migrate-db", parents=[common],
                       help="upgrade an older database in place to the current schema (explicit, never automatic)")
    p.add_argument("--db", type=Path, required=True, metavar="PATH", help="database to upgrade (required: no default)")
    p.add_argument("--dry-run", action="store_true", help="open read-only and report what would happen")
    p.set_defaults(func=cmd_migrate_db)

    p = sub.add_parser("generate-certs", parents=[common], help="run `pqbench-core gen-certs` into fixtures/certs")
    p.add_argument("--out", type=Path, default=None, metavar="PATH", help="output directory (default: <repo>/fixtures/certs)")
    p.add_argument("--core", type=Path, default=None, metavar="PATH", help="pqbench-core binary")
    p.add_argument("--profiles", default=None, metavar="P,...", help="comma-separated profiles (default: ecdsa_p256,mldsa44)")
    p.add_argument("--depths", default=None, metavar="N,...", help="comma-separated chain depths (default: 1,2,3)")
    p.add_argument("--force", action="store_true", help="overwrite existing certificates")
    p.set_defaults(func=cmd_generate_certs)

    p = sub.add_parser("build-core", parents=[common], help="cargo build --release the Rust core (as your user, never root)")
    p.add_argument("--release", action="store_true", default=True, help="release build (default)")
    p.add_argument("--debug", action="store_true", help="debug build instead")
    p.set_defaults(func=cmd_build_core)

    p = sub.add_parser("sweep", parents=[common], help="run a sweep from a YAML grid (re-execs under sudo)")
    _add_sweep_options(p, smoke=False)
    p.set_defaults(func=cmd_sweep)

    p = sub.add_parser("analyse", parents=[common], aliases=["analyze"], help="render the five figures (+ tidy CSVs) for a run")
    p.add_argument("--run-id", type=int, required=True, metavar="N")
    p.add_argument("--out", type=Path, default=None, metavar="DIR", help="output directory (default: figures/)")
    p.add_argument("--db", type=Path, default=None, metavar="PATH", help="database path (default: results.db)")
    p.add_argument(
        "--arms",
        action="store_true",
        help="also render fig6_recovery_arms (the base-vs-rto_low comparison); only meaningful "
             "for a run with more than one recovery_arm",
    )
    p.set_defaults(func=cmd_analyse, arms=False)

    p = sub.add_parser("smoke", parents=[common], help="configs/sweeps/sweep-smoke.yaml end to end, then analyse (re-execs under sudo)")
    _add_sweep_options(p, smoke=True)
    p.set_defaults(func=cmd_smoke)

    p = sub.add_parser("list-runs", parents=[common], help="list the runs stored in a database")
    p.add_argument("--db", type=Path, default=None, metavar="PATH", help="database path (default: results.db)")
    p.set_defaults(func=cmd_list_runs)

    p = sub.add_parser("watch", parents=[common],
                       help="live read-only dashboard of a running sweep (http://127.0.0.1:8787)")
    p.add_argument("--db", type=Path, default=None, metavar="PATH",
                   help="database to watch (default: results.db); a file that does not exist yet is not an error")
    p.add_argument("--run-id", type=int, default=None, metavar="N", help="run to show (default: the latest)")
    p.add_argument("--host", default=WATCH_DEFAULT_HOST, metavar="ADDR",
                   help=f"bind address (default: {WATCH_DEFAULT_HOST}; any other address exposes an unauthenticated API)")
    p.add_argument("--port", type=int, default=WATCH_DEFAULT_PORT, metavar="N",
                   help=f"TCP port (default: {WATCH_DEFAULT_PORT}; 0 lets the kernel choose)")
    p.add_argument("--refresh", type=float, default=WATCH_DEFAULT_REFRESH_S, metavar="SECONDS",
                   help=f"state rebuild and page poll interval (default: {WATCH_DEFAULT_REFRESH_S:g}, minimum {WATCH_MIN_REFRESH_S:g})")
    p.add_argument("--demo", action="store_true",
                   help="write a synthetic run into a temporary database (or --db PATH) and watch it; no root, no sweep")
    p.add_argument("--demo-rate", type=float, default=WATCH_DEFAULT_DEMO_RATE, metavar="N",
                   help=f"--demo trials per second (default: {WATCH_DEFAULT_DEMO_RATE:g})")
    p.add_argument("--demo-config", type=Path, default=None, metavar="PATH",
                   help="sweep YAML for --demo (default: the built-in 10-profile grid)")
    p.add_argument("--open", dest="open_browser", action="store_true",
                   help="open the URL in a browser after starting (best effort; WSL2 often has no handler)")
    p.add_argument("--once", action="store_true",
                   help="print one JSON state snapshot to stdout and exit; no server")
    p.add_argument("--exit-after", type=float, default=None, metavar="SECONDS", help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_watch)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: parse, dispatch, map errors to exit codes. Returns the exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:  # --help / --version / usage errors
        return _exit_code(exc.code)
    configure_logging(int(args.verbose or 0))
    handler: Callable[[argparse.Namespace], int] = args.func
    try:
        return int(handler(args))
    except CliError as exc:
        _err(str(exc))
        return exc.exit_code
    except PqbenchError as exc:
        _err(f"{type(exc).__name__}: {exc}")
        return EXIT_FAILURE
    except KeyboardInterrupt:
        _err("interrupted")
        return 130


__all__ = [
    "CheckResult",
    "CliError",
    "EnvChecker",
    "EnvReport",
    "OutputOwnership",
    "RepoPaths",
    "ResumeDecision",
    "ROOT_REQUIRED",
    "SweepInvocation",
    "build_parser",
    "build_sudo_command",
    "environment_drift",
    "main",
    "reexec_with_sudo",
    "validate_resume",
]
