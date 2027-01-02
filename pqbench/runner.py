"""One TLS-handshake trial end to end (DESIGN.md §8.2).

`TrialRunner.run` starts the `pqbench-core server` in the server namespace,
waits for its ``READY ip:port`` line (polled with a deadline, never a fixed
sleep), optionally starts `tcpdump`, runs the `pqbench-core client` in the
client namespace, collects both JSON `TrialResult`s, stops the capture,
analyses the pcap and returns a `TrialOutcome`.

Two properties are load-bearing for the sweep:

* it **never raises** for a failed trial — every timeout, non-zero exit,
  unparsable stdout or capture problem becomes ``success=False`` with an
  ``error_kind`` — and it never hangs (every wait has a deadline and every
  child is killed in ``finally``);
* the process layer is injectable: every command goes through the
  `CommandRunner`, the namespace prefixes come from an `ExecEnvironment`
  (`NamespaceManager` in production, `LoopbackEnvironment` for root-free
  functional tests) and ``interpreter=(sys.executable,)`` lets the tests run
  ``tests/fake_core.py`` in place of the Rust binary.
"""
from __future__ import annotations

import json
import logging
import os
import re
import signal
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Protocol

from pqbench import PqbenchError
from pqbench.capture import (
    CaptureProcessStats,
    CaptureSummary,
    PacketCapture,
    PcapAnalyzer,
    TcpdumpCommand,
)
from pqbench.commands import CommandRunner, CommandTimeout, ProcessHandle
from pqbench.netns import NetemCounters
from pqbench.profiles import (
    DEFAULT_RTO_MIN_US,
    KEX_CODEPOINTS,
    RTO_MIN_US_RANGE,
    SUPPORTED_MTU,
    TailGuardVariant,
    TrialConfig,
)

_LOG = logging.getLogger("pqbench.runner")

READY_RE = re.compile(r"^READY (?P<ip>[\d.]+):(?P<port>\d+)\s*$", re.M)

#: Anomaly codes that mean "the emulated network is not what the DB says":
#: they make a trial unsuccessful even when both processes reported success.
EMULATION_ANOMALY_CODES: frozenset[str] = frozenset(
    {"HANDSHAKE_FASTER_THAN_RTT", "MSS_MISMATCH", "MTU_OVERSIZE", "IP_FRAGMENTS", "HRR", "KEX_MISMATCH"}
)

#: How long we give a child to die after SIGTERM before escalating to SIGKILL.
_KILL_GRACE_S = 2.0
#: Poll interval for the READY wait (an Event.wait timeout, not a sleep).
_POLL_S = 0.02
#: How many trailing stderr characters go into an error message.
_STDERR_TAIL = 400


class RunnerError(PqbenchError):
    """Base class for runner-level errors (only raised internally; `run` converts them)."""


class CoreOutputError(RunnerError):
    """`pqbench-core` stdout did not contain a JSON `TrialResult` as its last line."""


class ServerNotReadyError(RunnerError):
    """The server never printed ``READY ip:port`` before the deadline / exited early."""


class ExecEnvironment(Protocol):
    """Where the two processes run; satisfied by `NamespaceManager` and `LoopbackEnvironment`."""

    client_exec_prefix: Sequence[str]
    server_exec_prefix: Sequence[str]
    client_ip: str
    server_ip: str
    client_ns: str
    veth_client: str


@dataclass(frozen=True, slots=True)
class LoopbackEnvironment:
    """Root-free functional environment over 127.0.0.1.

    Never for benchmarking (SPEC §2: loopback hides fragmentation); used by
    `check-env` and the tests to exercise the real binary and the runner.
    """

    client_exec_prefix: tuple[str, ...] = ()
    server_exec_prefix: tuple[str, ...] = ()
    client_ip: str = "127.0.0.1"
    server_ip: str = "127.0.0.1"
    client_ns: str = ""
    veth_client: str = "lo"


def _opt_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None if value is None else int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def _opt_str(value: Any) -> str | None:
    return None if value is None else str(value)


@dataclass(frozen=True, slots=True)
class CoreResult:
    """Parsed `TrialResult` JSON of one `pqbench-core` process (DESIGN.md §2.5, 1:1)."""

    role: str
    success: bool
    error_kind: str | None
    error_message: str | None
    kex_config: str
    kex_groups_offered: tuple[str, ...]
    kex_group_name: str | None
    kex_codepoint: int | None
    tls_version: str | None
    cipher_suite: str | None
    handshake_kind: str | None
    sni: str
    local_addr: str | None
    peer_addr: str | None
    tcp_connect_ns: int | None
    handshake_ns: int | None
    total_ns: int | None
    bytes_client_to_server: int | None
    bytes_server_to_client: int | None
    client_hello_bytes: int | None
    server_flight_bytes: int | None
    peer_cert_chain_bytes: int | None
    cert_chain_len: int | None
    read_calls: int
    write_calls: int
    post_handshake_bytes_read: int
    post_handshake_bytes_written: int
    tcp_info: dict[str, int] | None
    #: the ``recovery`` block of the TrialResult (schema v2): the arm the process ran and every
    #: ``TCP_RTO_MIN_US`` value it read back off the socket.  ``{}`` for a core too old to emit it.
    recovery: dict[str, Any]
    #: the ``tlp_floor`` block of the TrialResult (schema v3, DESIGN.md §13.39): the late floor's
    #: kernel timer state at set and at restore.  ``{}`` on every process that installed none.
    tlp_floor: dict[str, Any]
    #: the ``tail_guard`` block of the TrialResult (schema v4, DESIGN.md §13.42): what the client's tail guard wrote.
    #: ``{}`` on the server, on arms without a guard, and for a core too old to emit it.
    tail_guard: dict[str, Any]
    timestamps: dict[str, int | None]
    transport: str
    rustls_version: str
    provider_name: str
    provider_version: str
    pqbench_core_version: str
    pid: int
    raw_json: str

    @classmethod
    def parse(cls, stdout: str) -> CoreResult:
        """Parse the LAST non-empty stdout line as the TrialResult JSON.

        Raises `CoreOutputError` when there is no such line, it is not a JSON
        object, or the mandatory ``role`` / ``success`` keys are missing.
        """
        lines = [line for line in stdout.splitlines() if line.strip()]
        if not lines:
            raise CoreOutputError("pqbench-core printed nothing on stdout")
        raw = lines[-1].strip()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CoreOutputError(f"pqbench-core stdout is not JSON: {exc}: {raw[:200]!r}") from exc
        if not isinstance(data, dict):
            raise CoreOutputError(f"pqbench-core JSON is not an object: {raw[:200]!r}")
        if "role" not in data or "success" not in data:
            raise CoreOutputError(f"pqbench-core JSON lacks role/success: {raw[:200]!r}")

        error = data.get("error")
        error_kind = error_message = None
        if isinstance(error, dict):
            error_kind = _opt_str(error.get("kind"))
            error_message = _opt_str(error.get("message"))
        negotiated = data.get("kex_group_negotiated")
        kex_group_name = kex_codepoint = None
        if isinstance(negotiated, dict):
            kex_group_name = _opt_str(negotiated.get("name"))
            kex_codepoint = _opt_int(negotiated.get("codepoint"))
        offered = data.get("kex_groups_offered") or []
        tcp_info_raw = data.get("tcp_info")
        tcp_info: dict[str, int] | None = None
        if isinstance(tcp_info_raw, dict):
            tcp_info = {str(k): v for k, v in ((k, _opt_int(v)) for k, v in tcp_info_raw.items()) if v is not None}
        recovery_raw = data.get("recovery")
        recovery: dict[str, Any] = dict(recovery_raw) if isinstance(recovery_raw, dict) else {}
        floor_raw = data.get("tlp_floor")
        tlp_floor: dict[str, Any] = dict(floor_raw) if isinstance(floor_raw, dict) else {}
        guard_raw = data.get("tail_guard")
        tail_guard: dict[str, Any] = dict(guard_raw) if isinstance(guard_raw, dict) else {}
        timestamps_raw = data.get("timestamps") or {}
        timestamps: dict[str, int | None] = {}
        if isinstance(timestamps_raw, dict):
            timestamps = {str(k): _opt_int(v) for k, v in timestamps_raw.items()}

        return cls(
            role=str(data["role"]),
            success=bool(data["success"]),
            error_kind=error_kind,
            error_message=error_message,
            kex_config=str(data.get("kex_config", "")),
            kex_groups_offered=tuple(str(g) for g in offered) if isinstance(offered, list) else (),
            kex_group_name=kex_group_name,
            kex_codepoint=kex_codepoint,
            tls_version=_opt_str(data.get("tls_version")),
            cipher_suite=_opt_str(data.get("cipher_suite")),
            handshake_kind=_opt_str(data.get("handshake_kind")),
            sni=str(data.get("sni", "")),
            local_addr=_opt_str(data.get("local_addr")),
            peer_addr=_opt_str(data.get("peer_addr")),
            tcp_connect_ns=_opt_int(data.get("tcp_connect_ns")),
            handshake_ns=_opt_int(data.get("handshake_ns")),
            total_ns=_opt_int(data.get("total_ns")),
            bytes_client_to_server=_opt_int(data.get("bytes_client_to_server")),
            bytes_server_to_client=_opt_int(data.get("bytes_server_to_client")),
            client_hello_bytes=_opt_int(data.get("client_hello_bytes")),
            server_flight_bytes=_opt_int(data.get("server_flight_bytes")),
            peer_cert_chain_bytes=_opt_int(data.get("peer_cert_chain_bytes")),
            cert_chain_len=_opt_int(data.get("cert_chain_len")),
            read_calls=_opt_int(data.get("read_calls")) or 0,
            write_calls=_opt_int(data.get("write_calls")) or 0,
            post_handshake_bytes_read=_opt_int(data.get("post_handshake_bytes_read")) or 0,
            post_handshake_bytes_written=_opt_int(data.get("post_handshake_bytes_written")) or 0,
            tcp_info=tcp_info,
            recovery=recovery,
            tlp_floor=tlp_floor,
            tail_guard=tail_guard,
            timestamps=timestamps,
            transport=str(data.get("transport", "")),
            rustls_version=str(data.get("rustls_version", "")),
            provider_name=str(data.get("provider_name", "")),
            provider_version=str(data.get("provider_version", "")),
            pqbench_core_version=str(data.get("pqbench_core_version", "")),
            pid=_opt_int(data.get("pid")) or 0,
            raw_json=raw,
        )

    @property
    def recovery_arm(self) -> str | None:
        """The arm this process ran (``base`` | ``rto_low``), or ``None`` if it did not say."""
        return _opt_str(self.recovery.get("arm"))

    @property
    def rto_min_us(self) -> int | None:
        """``TCP_RTO_MIN_US`` as READ BACK off the socket the handshake ran on (not what was asked).

        This — not ``requested_us`` — is what the dataset must record: the kernel rounds the
        requested floor up to a whole jiffy, so the two can differ.
        """
        return _opt_int(self.recovery.get("applied_us"))

    @property
    def recovery_error(self) -> str | None:
        """The ``setsockopt`` / ``getsockopt`` failure the arm hit, if any."""
        return _opt_str(self.recovery.get("error"))

    @property
    def rto_min_restored_us(self) -> int | None:
        """``TCP_RTO_MIN_US`` read back AFTER the floor was put back (``None``: nothing was restored)."""
        return _opt_int(self.recovery.get("restored_us"))

    def _floor_state(self, when: str, key: str) -> int | None:
        state = self.tlp_floor.get(when)
        return _opt_int(state.get(key)) if isinstance(state, dict) else None

    @property
    def floor_restore_trigger(self) -> str | None:
        """Why the late floor was restored: ``first_server_bytes`` | ``client_flight`` | ``handshake_end``."""
        return _opt_str(self.tlp_floor.get("restore_trigger"))

    @property
    def floor_restore_ns(self) -> int | None:
        """When the late floor was restored, ns since the process anchor (same base as ``timestamps``)."""
        return _opt_int(self.tlp_floor.get("restore_ns"))

    @property
    def floor_window_ns(self) -> int | None:
        """How long the late floor covered the flight: restore time minus the first write."""
        restore = self.floor_restore_ns
        first_write = self.timestamps.get("first_write_ns")
        if restore is None or first_write is None:
            return None
        return max(0, restore - first_write)

    @property
    def tcpi_rto_at_set_us(self) -> int | None:
        """``tcpi_rto`` right after the late floor was installed."""
        return self._floor_state("at_set", "rto_us")

    @property
    def tcpi_rto_at_restore_us(self) -> int | None:
        """``tcpi_rto`` right before the late floor was restored (the decoupling signature)."""
        return self._floor_state("at_restore", "rto_us")

    @property
    def tcpi_rttvar_at_restore_us(self) -> int | None:
        """``tcpi_rttvar`` right before the late floor was restored."""
        return self._floor_state("at_restore", "rttvar_us")

    @property
    def tcpi_backoff_at_restore(self) -> int | None:
        """``tcpi_backoff`` right before the late floor was restored (non-zero: an RTO fired and doubled)."""
        return self._floor_state("at_restore", "backoff")

    @property
    def floor_before_restore_us(self) -> int | None:
        """``TCP_RTO_MIN_US`` read back immediately BEFORE the restore (proves the floor was still low)."""
        return _opt_int(self.tlp_floor.get("floor_before_restore_us"))

    @property
    def tcpi_unacked_at_restore(self) -> int | None:
        """``tcpi_unacked`` right before the late floor was restored (server: must be 0)."""
        return self._floor_state("at_restore", "unacked")

    @property
    def guard_variant(self) -> str | None:
        """The tail-guard variant this client ran, or ``None`` when it sent no guard."""
        return _opt_str(self.tail_guard.get("variant"))

    @property
    def guard_records_sent(self) -> int | None:
        """Guard records the client actually wrote (``None``: no guard block)."""
        return _opt_int(self.tail_guard.get("records_sent"))

    @property
    def guard_bytes_sent(self) -> int | None:
        """Guard bytes the client actually wrote (6 per record)."""
        return _opt_int(self.tail_guard.get("bytes_sent"))

    @property
    def guard_eor_writes(self) -> int | None:
        """ClientHello + guard writes the kernel accepted ``MSG_EOR`` on (the separation guarantee)."""
        return _opt_int(self.tail_guard.get("eor_writes"))

    @property
    def guard_compat_ccs_suppressed(self) -> int | None:
        """rustls compatibility-mode CCS records the guard layer dropped (1 on a completed handshake)."""
        return _opt_int(self.tail_guard.get("compat_ccs_suppressed"))

    @property
    def _srv_trailer(self) -> dict[str, Any]:
        raw = self.recovery.get("srv_trailer")
        return raw if isinstance(raw, dict) else {}

    @property
    def srv_trailer_records(self) -> int | None:
        """Trailer records the server wrote (``srv_trailer`` arm; ``None``: no trailer block)."""
        return _opt_int(self._srv_trailer.get("records_sent"))

    @property
    def srv_trailer_bytes(self) -> int | None:
        """TLS bytes of the trailer record(s) the server wrote (23 for one 1-byte record)."""
        return _opt_int(self._srv_trailer.get("bytes_sent"))

    @property
    def srv_trailer_eor_writes(self) -> int | None:
        """Flight + trailer writes the kernel accepted ``MSG_EOR`` on (the separation guarantee)."""
        return _opt_int(self._srv_trailer.get("eor_writes"))

    @property
    def guard_error(self) -> str | None:
        """The tail guard's failure, if any (the core fails such a trial as ``config``)."""
        return _opt_str(self.tail_guard.get("error"))

    @property
    def local_port(self) -> int | None:
        """TCP port of ``local_addr`` (the client's ephemeral port on the client side)."""
        return _port_of(self.local_addr)

    @property
    def peer_port(self) -> int | None:
        """TCP port of ``peer_addr``."""
        return _port_of(self.peer_addr)


def _port_of(addr: str | None) -> int | None:
    if not addr or ":" not in addr:
        return None
    port = addr.rsplit(":", 1)[1]
    return int(port) if port.isdigit() else None


@dataclass(frozen=True, slots=True)
class TrialOutcome:
    """Everything one trial produced; `sweep.build_trial` maps it onto the DB row."""

    config: TrialConfig
    success: bool
    error_kind: str | None
    error_message: str | None
    server_port: int | None
    client_port: int | None
    client: CoreResult | None
    server: CoreResult | None
    client_exit_code: int | None
    server_exit_code: int | None
    client_stderr: str
    server_stderr: str
    capture: CaptureSummary | None
    capture_stats: CaptureProcessStats | None
    capture_anomalies: tuple[str, ...]
    pcap_path: Path | None
    netem_before: tuple[NetemCounters, NetemCounters] | None
    netem_after: tuple[NetemCounters, NetemCounters] | None
    started_at: str
    wall_clock_ns: int

    @property
    def emulation_anomalies(self) -> tuple[str, ...]:
        """Anomaly codes proving the emulation was wrong (subset of `capture_anomalies`)."""
        return tuple(code for code in self.capture_anomalies if code in EMULATION_ANOMALY_CODES)


class _StreamReader:
    """Drains a child's text pipe on a thread so the child can never block on it.

    Lines are accumulated; ``ready`` is set as soon as `pattern` matches the
    accumulated text (used for the server's READY line).
    """

    def __init__(self, stream: IO[str] | None, pattern: re.Pattern[str] | None = None) -> None:
        self._stream = stream
        self._pattern = pattern
        self._lock = threading.Lock()
        self._chunks: list[str] = []
        self.ready = threading.Event()
        self.match: re.Match[str] | None = None
        self.eof = threading.Event()
        self._thread = threading.Thread(target=self._pump, name="pqbench-stream-reader", daemon=True)
        if stream is None:
            self.eof.set()
        else:
            self._thread.start()

    def _pump(self) -> None:
        assert self._stream is not None
        try:
            for line in self._stream:
                with self._lock:
                    self._chunks.append(line)
                    text = "".join(self._chunks) if self._pattern is not None else ""
                if self._pattern is not None and not self.ready.is_set():
                    match = self._pattern.search(text)
                    if match:
                        self.match = match
                        self.ready.set()
        except (OSError, ValueError):  # pipe closed underneath us
            pass
        finally:
            self.eof.set()

    def text(self) -> str:
        """Everything read so far."""
        with self._lock:
            return "".join(self._chunks)

    def join(self, timeout: float) -> None:
        """Wait (bounded) for EOF."""
        if self._thread.is_alive():
            self._thread.join(timeout)


class TrialRunner:
    """Runs exactly one handshake trial: server → READY → capture → client → collect → analyse."""

    def __init__(
        self,
        runner: CommandRunner,
        namespaces: ExecEnvironment,
        core_binary: Path,
        cert_root: Path,
        pcap_dir: Path,
        timeout_s: float = 20.0,
        *,
        interpreter: Sequence[str] = (),
        sni: str = "pqbench.local",
        server_bind_port: int = 0,
        analyzer: PcapAnalyzer | None = None,
        mtu: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        rto_min_us: int = DEFAULT_RTO_MIN_US,
        client_hello_extra: int = 0,
        client_fallback_x25519: bool = False,
        tail_guard_variant: TailGuardVariant | str = TailGuardVariant.GUARD_CCS,
    ) -> None:
        if timeout_s <= 0:
            raise ValueError("timeout_s must be > 0")
        low, high = RTO_MIN_US_RANGE
        if not low <= int(rto_min_us) <= high:
            raise ValueError(f"rto_min_us must be within [{low}, {high}] us (got {rto_min_us})")
        self._runner = runner
        self._env = namespaces
        self._core = Path(core_binary)
        self._cert_root = Path(cert_root)
        self._pcap_dir = Path(pcap_dir)
        self._timeout_s = float(timeout_s)
        self._interpreter = tuple(interpreter)
        self._sni = sni
        self._server_bind_port = int(server_bind_port)
        # The pcap guards (MTU_OVERSIZE: frame > mtu + 14; MSS_MISMATCH: SYN MSS != mtu - 40) are
        # only correct for the MTU the veths actually carry, and the MTU is a sweep axis -- so the
        # analyzer is told the link MTU rather than assuming Ethernet.  `mtu` wins, then the
        # namespace's current MTU, then the default.
        link_mtu = int(mtu) if mtu is not None else int(getattr(namespaces, "mtu", SUPPORTED_MTU))
        self._analyzer = analyzer or PcapAnalyzer(namespaces.client_ip, namespaces.server_ip, mtu=link_mtu)
        self._mtu = link_mtu
        self._clock = clock
        self._rto_min_us = int(rto_min_us)
        self._client_hello_extra = int(client_hello_extra)
        self._client_fallback_x25519 = bool(client_fallback_x25519)
        self._tail_guard_variant = TailGuardVariant(tail_guard_variant)

    # ------------------------------------------------------------ argv builders

    @property
    def timeout_s(self) -> float:
        """Per-trial budget for the client run (also the core's ``--timeout-ms``)."""
        return self._timeout_s

    @property
    def rto_min_us(self) -> int:
        """The ``--rto-min-us`` floor passed to both processes (only the ``rto_low`` arm uses it)."""
        return self._rto_min_us

    @property
    def tail_guard_variant(self) -> TailGuardVariant:
        """The ``--tail-guard-variant`` handed to the client on the ``tail_guard*`` arms."""
        return self._tail_guard_variant

    @property
    def ready_timeout_s(self) -> float:
        """How long we wait for the server's READY line: ``min(5, timeout_s)``."""
        return min(5.0, self._timeout_s)

    def server_argv(self, config: TrialConfig, port: int) -> list[str]:
        """Command line of the server process (with namespace prefix and optional interpreter)."""
        return [
            *self._env.server_exec_prefix,
            *self._interpreter,
            str(self._core),
            "server",
            "--bind",
            f"{self._env.server_ip}:{port}",
            "--kex",
            config.kex_config.value,
            "--cert-dir",
            str(config.cert_dir(self._cert_root)),
            "--timeout-ms",
            str(int(self._timeout_s * 1000)),
            "--sni",
            self._sni,
            # Both peers must run the SAME arm: the server sends the certificate flight and the
            # client waits for it, so a floor on only one side measures neither arm.
            "--recovery-arm",
            config.recovery_arm.core_arm.value,
            "--rto-min-us",
            str(self._rto_min_us),
        ]

    def client_argv(self, config: TrialConfig, port: int) -> list[str]:
        """Command line of the client process."""
        return [
            *self._env.client_exec_prefix,
            *self._interpreter,
            str(self._core),
            "client",
            "--connect",
            f"{self._env.server_ip}:{port}",
            "--kex",
            config.kex_config.value,
            "--ca",
            str(config.cert_dir(self._cert_root) / "ca.pem"),
            "--sni",
            self._sni,
            "--timeout-ms",
            str(int(self._timeout_s * 1000)),
            "--recovery-arm",
            config.recovery_arm.core_arm.value,
            "--rto-min-us",
            str(self._rto_min_us),
            # Browser-size padding (DESIGN.md §13.33): omitted when 0 so the minimal-hello argv
            # is exactly what it always was.
            *(["--client-hello-extra", str(self._client_hello_extra)] if self._client_hello_extra else []),
            # Chrome's key-share layout (DESIGN.md §13.37); omitted when off
            *(["--fallback-x25519"] if self._client_fallback_x25519 else []),
            # The tail guard's variant (DESIGN.md §13.42): only on the arms that send a guard, so
            # every other arm's argv is exactly what it always was.
            *(
                ["--tail-guard-variant", self._tail_guard_variant.value]
                if config.recovery_arm.sends_tail_guard
                else []
            ),
        ]

    def pcap_path(self, trial_index: int) -> Path:
        """Where trial ``trial_index`` writes its pcap."""
        return self._pcap_dir / f"trial-{trial_index:06d}.pcap"

    # ------------------------------------------------------------------- run

    def run(
        self,
        config: TrialConfig,
        *,
        capture_packets: bool,
        trial_index: int = 0,
        configured_rtt_ms: float | None = None,
    ) -> TrialOutcome:
        """Run one trial. Never raises for a failed trial; never hangs.

        ``capture_packets`` means "run tcpdump + `PcapAnalyzer` for this trial" (pcap file,
        packet-level ``trials`` columns and the pcap emulation checks). Whether the per-packet
        rows also reach the ``packets`` table is the executor's decision
        (``SweepConfig.capture_packets``), not the runner's.
        """
        t_start = self._clock()
        started_at = datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")

        server: ProcessHandle | None = None
        server_out: _StreamReader | None = None
        server_err: _StreamReader | None = None
        capture: PacketCapture | None = None
        pcap_path: Path | None = None

        error_kind: str | None = None
        error_message: str | None = None
        server_port: int | None = None
        client_result: CoreResult | None = None
        server_result: CoreResult | None = None
        client_rc: int | None = None
        server_rc: int | None = None
        client_stderr = ""
        server_stderr = ""
        capture_stats: CaptureProcessStats | None = None
        summary: CaptureSummary | None = None
        anomalies: set[str] = set()

        def fail(kind: str, message: str) -> None:
            nonlocal error_kind, error_message
            if error_kind is None:
                error_kind, error_message = kind, message

        try:
            # 1. server -------------------------------------------------------
            try:
                server = self._runner.popen(self.server_argv(config, self._server_bind_port), stdout=True, stderr=True)
            except Exception as exc:  # noqa: BLE001 - e.g. binary missing
                fail("io", f"could not start server: {exc}")
                raise _Abort from exc
            server_err = _StreamReader(server.stderr, READY_RE)
            server_out = _StreamReader(server.stdout)

            ready = self._wait_ready(server, server_err)
            if ready is None:
                server_stderr = server_err.text()
                rc = server.poll()
                if rc is None:
                    # never printed READY: kill it, report not-ready
                    server_rc = self._terminate(server)
                    fail("server_not_ready", f"server printed no READY line within {self.ready_timeout_s:.1f}s; "
                         f"stderr: {_tail(server_stderr)}")
                else:
                    server_rc = rc
                    server_out.join(1.0)
                    server_result = self._parse_quietly(server_out.text(), "server")
                    kind = "config" if rc == 2 else (server_result.error_kind if server_result and server_result.error_kind else "server_exit")
                    msg = server_result.error_message if server_result and server_result.error_message else _tail(server_stderr)
                    fail(kind, f"server exited {rc} before READY: {msg}")
                raise _Abort
            server_port = int(ready.group("port"))

            # 2. capture ------------------------------------------------------
            if capture_packets:
                pcap_path = self.pcap_path(trial_index)
                try:
                    self._pcap_dir.mkdir(parents=True, exist_ok=True)
                    capture = PacketCapture(
                        self._runner,
                        self._env.client_ns,
                        self._env.veth_client,
                        pcap_path,
                        TcpdumpCommand.bpf_filter(self._env.client_ip, self._env.server_ip, server_port),
                    )
                    capture.start()
                except Exception as exc:  # noqa: BLE001 - continue without capture
                    _LOG.warning("trial %d: packet capture failed to start: %s", trial_index, exc)
                    anomalies.add("CAP_START_FAILED")
                    capture = None
                    pcap_path = None

            # 3. client -------------------------------------------------------
            client_argv = self.client_argv(config, server_port)
            try:
                completed = self._runner.run(client_argv, timeout=self._timeout_s)
            except CommandTimeout as exc:
                client_stderr = exc.stderr
                fail("timeout", f"client did not finish within {self._timeout_s:.1f}s")
                server_rc = self._terminate(server)
                raise _Abort from exc
            except Exception as exc:  # noqa: BLE001
                fail("io", f"could not run client: {exc}")
                server_rc = self._terminate(server)
                raise _Abort from exc
            client_rc = completed.returncode
            client_stderr = completed.stderr
            try:
                client_result = CoreResult.parse(completed.stdout)
            except CoreOutputError as exc:
                # Exit 2 without JSON is clap refusing the argv (DESIGN §2.6): a configuration problem
                # (the sweep aborts after three), not a broken core; its only diagnostic is on stderr.
                fail("config" if client_rc == 2 else "core_output",
                     f"client (exit {client_rc}): {exc}; stderr: {_tail(client_stderr)}")

            # 4. server exit --------------------------------------------------
            server_rc = self._wait(server, min(5.0, self._timeout_s))
            if server_rc is None:
                server_rc = self._terminate(server)
                fail("server_timeout", "server did not exit within 5s after the client finished")
            server_out.join(1.0)
            server_err.join(1.0)
            server_stderr = server_err.text()
            try:
                server_result = CoreResult.parse(server_out.text())
            except CoreOutputError as exc:
                fail("config" if server_rc == 2 else "core_output",
                     f"server (exit {server_rc}): {exc}; stderr: {_tail(server_stderr)}")

            # 5. capture stop + analysis --------------------------------------
            if capture is not None:
                grace = (configured_rtt_ms or 0.0) / 1000.0 + 0.2
                try:
                    capture_stats = capture.stop(grace_s=grace)
                except Exception as exc:  # noqa: BLE001
                    _LOG.warning("trial %d: capture stop failed: %s", trial_index, exc)
                    anomalies.add("CAP_STOP_FAILED")
                try:
                    assert pcap_path is not None
                    client_port = client_result.local_port if client_result else None
                    rtt_hint_ns = int(configured_rtt_ms * 1_000_000) if configured_rtt_ms is not None else None
                    # the tail guard's span (DESIGN §13.42) as the client reported it; None on every
                    # non-guard arm (the analyzer also reads the CCS run after the hello off the pcap)
                    guard_bytes = client_result.guard_bytes_sent if client_result else None
                    summary = self._analyzer.analyze(
                        pcap_path, server_port, client_port=client_port, rtt_hint_ns=rtt_hint_ns,
                        guard_bytes=guard_bytes)
                    anomalies.update(summary.anomalies)
                except Exception as exc:  # noqa: BLE001
                    _LOG.warning("trial %d: pcap analysis failed: %s", trial_index, exc)
                    anomalies.add("CAP_ANALYZE_FAILED")
                    summary = None

            # 6./7. verdict --------------------------------------------------
            self._runner_anomalies(config, client_result, summary, capture_stats, configured_rtt_ms, anomalies)
            if client_result is not None and (client_rc != 0 or not client_result.success):
                kind = "config" if client_rc == 2 else (client_result.error_kind or "client_exit")
                fail(kind, client_result.error_message or f"client exited {client_rc}: {_tail(client_stderr)}")
            elif client_result is None and client_rc not in (0, None):
                fail("config" if client_rc == 2 else "client_exit", f"client exited {client_rc}: {_tail(client_stderr)}")
            if server_result is not None and (server_rc != 0 or not server_result.success):
                kind = "config" if server_rc == 2 else (server_result.error_kind or "server_exit")
                fail(kind, server_result.error_message or f"server exited {server_rc}: {_tail(server_stderr)}")
            elif server_result is None and server_rc not in (0, None):
                fail("config" if server_rc == 2 else "server_exit", f"server exited {server_rc}: {_tail(server_stderr)}")
        except _Abort:
            pass
        except Exception as exc:  # noqa: BLE001 - last line of defence: never raise out of run()
            _LOG.exception("trial %d: unexpected runner error", trial_index)
            fail("runner_error", f"{type(exc).__name__}: {exc}")
        finally:
            # cleanup order: client (already a synchronous run) -> tcpdump -> server
            if capture is not None:
                try:
                    stats = capture.stop()
                    if capture_stats is None:
                        capture_stats = stats
                except Exception:  # noqa: BLE001
                    _LOG.debug("trial %d: capture cleanup failed", trial_index, exc_info=True)
            if server is not None and server.poll() is None:
                try:
                    server_rc = self._terminate(server)
                except Exception:  # noqa: BLE001 - cleanup must never raise out of run()
                    _LOG.exception("trial %d: server cleanup failed", trial_index)
                    server_rc = server.poll()
            if server_err is not None and not server_stderr:
                server_err.join(0.5)
                server_stderr = server_err.text()

        # runner-computed anomalies are known now; emulation anomalies veto success
        emulation = tuple(sorted(code for code in anomalies if code in EMULATION_ANOMALY_CODES))
        if error_kind is None and emulation:
            error_kind = f"emulation:{emulation[0]}"
            error_message = f"emulation anomalies: {', '.join(emulation)}"
        success = (
            error_kind is None
            and client_result is not None
            and server_result is not None
            and client_result.success
            and server_result.success
            and client_rc == 0
            and server_rc == 0
        )
        if not success and error_kind is None:
            error_kind = "unknown"
            error_message = "trial did not complete"

        wall_clock_ns = max(0, int(round((self._clock() - t_start) * 1e9)))
        outcome = TrialOutcome(
            config=config,
            success=success,
            error_kind=error_kind,
            error_message=error_message,
            server_port=server_port,
            client_port=client_result.local_port if client_result else None,
            client=client_result,
            server=server_result,
            client_exit_code=client_rc,
            server_exit_code=server_rc,
            client_stderr=client_stderr,
            server_stderr=server_stderr,
            capture=summary,
            capture_stats=capture_stats,
            capture_anomalies=tuple(sorted(anomalies)),
            pcap_path=pcap_path,
            netem_before=None,
            netem_after=None,
            started_at=started_at,
            wall_clock_ns=wall_clock_ns,
        )
        if success:
            _LOG.debug("trial %d ok in %.1f ms", trial_index, wall_clock_ns / 1e6)
        else:
            _LOG.info("trial %d failed: %s: %s", trial_index, error_kind, error_message)
        return outcome

    # --------------------------------------------------------------- internals

    def _wait_ready(self, server: ProcessHandle, reader: _StreamReader) -> re.Match[str] | None:
        """Poll (with a deadline, no fixed sleep) until READY matched; None on timeout/exit."""
        deadline = self._clock() + self.ready_timeout_s
        while True:
            if reader.ready.wait(_POLL_S):
                return reader.match
            if server.poll() is not None:
                # exited: give the reader a moment to deliver a READY that raced the exit
                reader.join(0.5)
                return reader.match if reader.ready.is_set() else None
            if self._clock() >= deadline:
                return reader.match if reader.ready.is_set() else None

    @staticmethod
    def _wait(proc: ProcessHandle, timeout: float) -> int | None:
        """``proc.wait(timeout)`` that returns None instead of raising when the timeout elapses.

        `ProcessHandle.wait` raises exactly ``subprocess.TimeoutExpired`` on timeout (DESIGN §4);
        any other exception is a broken handle or an OS error and propagates, so `run` records it
        as ``runner_error`` instead of mislabelling it ``server_timeout``.
        """
        try:
            return proc.wait(timeout=timeout)
        except Exception as exc:
            if _is_process_timeout(exc):
                return proc.poll()  # the child may have exited just as the timeout fired
            raise

    def _signal(self, proc: ProcessHandle, sig: int) -> None:
        """Signal the child's whole process group when it leads one, else the child itself.

        ``killpg`` is only attempted for real ``subprocess.Popen`` handles
        (``start_new_session=True`` makes the child a group leader); a fake
        handle's pid could collide with an unrelated process, so those only
        ever get ``send_signal`` on the handle itself.
        """
        if type(proc).__module__ == "subprocess":
            try:
                if os.getpgid(proc.pid) == proc.pid:
                    os.killpg(proc.pid, sig)
                    return
            except OSError:
                pass
        try:
            proc.send_signal(sig)
        except OSError:
            pass

    def _terminate(self, proc: ProcessHandle) -> int | None:
        """SIGTERM, bounded wait, SIGKILL, bounded wait; returns the exit code if known.

        If ``wait()`` fails for a non-timeout reason the child is still SIGKILLed before the
        error propagates, so a broken handle can never leave a server process behind.
        """
        if proc.poll() is not None:
            return proc.poll()
        try:
            self._signal(proc, signal.SIGTERM)
            rc = self._wait(proc, _KILL_GRACE_S)
            if rc is None:
                self._signal(proc, signal.SIGKILL)
                rc = self._wait(proc, _KILL_GRACE_S)
            return rc
        except Exception:
            self._signal(proc, signal.SIGKILL)
            raise

    @staticmethod
    def _parse_quietly(stdout: str, role: str) -> CoreResult | None:
        try:
            return CoreResult.parse(stdout)
        except CoreOutputError:
            _LOG.debug("%s stdout not parseable: %r", role, stdout[:200])
            return None

    @staticmethod
    def _runner_anomalies(
        config: TrialConfig,
        client: CoreResult | None,
        summary: CaptureSummary | None,
        stats: CaptureProcessStats | None,
        configured_rtt_ms: float | None,
        anomalies: set[str],
    ) -> None:
        """Codes only the runner can compute (it has the JSON, the RTT and the tcpdump stats).

        ``HANDSHAKE_FASTER_THAN_RTT`` uses the *provable* RTT floor. netem draws each direction's
        delay uniformly from ``[D-J, D+J)`` with ``D = latency_ms/2`` and ``J = jitter_ms/2``, so a
        legitimate handshake can complete in as little as ``latency_ms - jitter_ms`` (the same floor
        `RttVerifier` uses, ``configured - 2*J_dir``). The threshold is ``0.9 * (rtt - jitter)`` and
        the check is disabled when that floor is not positive (``jitter_ms == latency_ms`` is a legal
        profile); a jitter-blind ``0.9 * rtt`` would veto the fastest valid trials of every jitter
        cell and bias its medians upward.
        """
        expected_cp = KEX_CODEPOINTS[config.kex_config]
        if client is not None and client.kex_codepoint is not None and client.kex_codepoint != expected_cp:
            anomalies.add("KEX_MISMATCH")
        if summary is not None and summary.selected_group is not None and summary.selected_group != expected_cp:
            anomalies.add("KEX_MISMATCH")
        if client is not None and summary is not None:
            if (
                client.client_hello_bytes is not None
                and summary.client_hello_record_bytes is not None
                and client.client_hello_bytes != summary.client_hello_record_bytes
            ) or (
                client.server_flight_bytes is not None
                and summary.server_flight_payload_bytes is not None
                and client.server_flight_bytes != summary.server_flight_payload_bytes
            ):
                anomalies.add("FLIGHT_MISMATCH")
        if client is not None and configured_rtt_ms is not None:
            floor_ms = configured_rtt_ms - config.profile.jitter_ms  # RTT-level jitter == 2 * per-direction J
            if floor_ms > 0:
                threshold_ns = 0.9 * floor_ms * 1e6
                for value in (client.tcp_connect_ns, client.handshake_ns):
                    if value is not None and value < threshold_ns:
                        anomalies.add("HANDSHAKE_FASTER_THAN_RTT")
                        break
        if stats is not None and stats.dropped_by_kernel is not None and stats.dropped_by_kernel > 0:
            anomalies.add("CAP_KERNEL_DROPS")


class _Abort(Exception):
    """Internal control flow: stop the trial sequence early (already recorded as a failure)."""


def _is_process_timeout(exc: BaseException) -> bool:
    """True for ``subprocess.TimeoutExpired``, the one exception `ProcessHandle.wait` may raise.

    Matched by class identity (module + name) because this module honours DESIGN §4's rule that
    only ``pqbench.commands`` imports :mod:`subprocess`; once ``pqbench.commands`` exports a
    ``ProcessTimeout`` alias this becomes a plain ``isinstance`` check.
    """
    cls = type(exc)
    return cls.__module__ == "subprocess" and cls.__name__ == "TimeoutExpired"


def _tail(text: str, n: int = _STDERR_TAIL) -> str:
    text = text.strip()
    return text if len(text) <= n else "…" + text[-n:]


__all__ = [
    "EMULATION_ANOMALY_CODES",
    "READY_RE",
    "CoreOutputError",
    "CoreResult",
    "ExecEnvironment",
    "LoopbackEnvironment",
    "RunnerError",
    "ServerNotReadyError",
    "TrialOutcome",
    "TrialRunner",
]
