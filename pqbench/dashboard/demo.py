"""Synthetic sweep writer: ``pqbench watch --demo`` (DASHBOARD-DESIGN.md §6).

The dashboard reads a results database; a real sweep needs root (namespaces, netem,
tcpdump).  :class:`DemoWriter` fills a *separate, user-chosen* database with a plausible
run so the page (and its tests) can be exercised without root and without touching
``results.db``.  Everything is written through :class:`~pqbench.storage.repository.ResultRepository`
-- there is no SQL here -- and every *measured* value is a deterministic function of ``seed``.
The ``*_at`` columns (``runs.started_at`` / ``finished_at``, ``profile_verifications.verified_at``,
``trials.started_at``, and the ``captured_at`` inside ``runs.environment_json``) are read from
``clock``, which defaults to :func:`time.time`: inject a clock (:class:`TickingClock`) to get
rows that are byte-identical apart from the auto-increment ``trial_id`` -- as the tests do.

The plan comes from :class:`~pqbench.sweep.SweepPlanner`, so blocks are shuffled and the
warm-ups really are the first executions of each cell, exactly like the real executor.  One
deliberate difference: the block in the middle of the plan's block order fails its RTT
verification and the demo *keeps going* (a real sweep aborts), so the page always has a red
emulation row to show.

Threading contract: ``ResultRepository`` holds one sqlite connection and is not thread-safe,
so every repository call happens in the thread that drives the stepping.  :meth:`DemoWriter.start`
therefore creates the run, steps and closes the connection inside its own daemon thread;
:meth:`DemoWriter.stop` only sets an event and joins.  Drive the writer either with
:meth:`DemoWriter.run_all` / :meth:`DemoWriter.step` from the calling thread *or* with
:meth:`DemoWriter.start`, never both.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import math
import os
import platform
import random
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Final

from pqbench import __version__
from pqbench.codenames import CODENAMES
from pqbench.environment import EnvironmentInfo
from pqbench.profiles import CertProfile, KexConfig, NetworkProfile, TrialConfig
from pqbench.storage.models import ProfileVerification, Run, Trial
from pqbench.storage.repository import ResultRepository, StorageError
from pqbench.sweep import SweepConfig, SweepPlanner

LOG = logging.getLogger("pqbench.dashboard.demo")

__all__ = ["DEMO_CONFIG", "DemoWriter", "TickingClock"]

#: The default demo grid: 10 profiles x 6 cells x 20 repetitions = 1200 trials
#: (~5 minutes at the default 4 trials/s).
DEMO_CONFIG: Final[SweepConfig] = SweepConfig(
    latencies_ms=(0.0, 20.0, 50.0, 100.0, 200.0),
    losses_pct=(0.0, 1.0),
    jitter_ms=(0.0,),
    kex_configs=(KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY),
    cert_profiles=(CertProfile.ECDSA_P256, CertProfile.MLDSA44),
    chain_depths=(1,),
    repetitions=20,
    warmup=2,
    pcap=True,
    capture_packets=False,
    notes="pqbench watch --demo",
)

#: ``(kex, cert)`` -> ``(client_hello_bytes, server_flight_bytes)`` at chain depth 1,
#: the loopback figures of the real harness.
LOOPBACK_BYTES: Final[Mapping[tuple[str, str], tuple[int, int]]] = MappingProxyType(
    {
        ("classical", "ecdsa_p256"): (220, 756),
        ("classical", "mldsa44"): (220, 6701),
        ("hybrid", "ecdsa_p256"): (1404, 1842),
        ("hybrid", "mldsa44"): (1404, 7789),
        ("pq_only", "ecdsa_p256"): (1372, 1811),
        ("pq_only", "mldsa44"): (1372, 7757),
    }
)

#: Server-flight bytes added per certificate beyond depth 1 (``sweep.DEFAULT_CELL_PROFILES``).
EXTRA_CERT_BYTES: Final[Mapping[str, int]] = MappingProxyType({"ecdsa_p256": 600, "mldsa44": 5500})

#: TCP maximum segment size on the emulated link (``== pqbench.sweep.MSS``).
MSS: Final[int] = 1448
#: Initial congestion window in bytes (10 x :data:`MSS`).
IW_BYTES: Final[int] = 14480
#: Ethernet 14 + IPv4 20 + TCP 32 (timestamps), as in ``tests/conftest.py``.
FRAME_OVERHEAD: Final[int] = 66
#: Probability that a synthetic trial fails.
FAILURE_RATE: Final[float] = 0.01
#: Probability that a synthetic trial's capture is unusable.
CAPTURE_FAIL_RATE: Final[float] = 0.005

#: Crypto cost added per key-exchange config, milliseconds (on top of a 0.4 ms floor).
CRYPTO_MS_BY_KEX: Final[Mapping[str, float]] = MappingProxyType(
    {"classical": 0.0, "hybrid": 0.08, "pq_only": 0.03}
)
#: Extra crypto cost of the ML-DSA certificate profile, milliseconds.
MLDSA_CRYPTO_MS: Final[float] = 0.1
#: Base crypto cost of any handshake, milliseconds.
BASE_CRYPTO_MS: Final[float] = 0.4

#: ``error_kind`` values a failing trial may carry, with their relative weights.
ERROR_KINDS: Final[tuple[str, ...]] = ("timeout", "tls", "runner_error")
ERROR_WEIGHTS: Final[tuple[int, ...]] = (6, 3, 1)
#: One fixed sentence per ``error_kind`` (the demo never invents free text).
ERROR_MESSAGES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "timeout": "client: handshake did not complete within 20 s",
        "tls": "tls: received fatal alert: HandshakeFailure",
        "runner_error": "runner: pqbench-core client exited without writing JSON",
    }
)
#: ``client_exit_code`` per ``error_kind`` (``None``: the process never reported one).
ERROR_EXIT_CODES: Final[Mapping[str, int | None]] = MappingProxyType(
    {"timeout": 3, "tls": 1, "runner_error": None}
)

#: Pings the synthetic RTT verification claims to have sent.
PING_COUNT: Final[int] = 20
#: Packets the synthetic loss probe claims to have sent (``sweep.LOSS_PROBE_COUNT``).
LOSS_PROBE_COUNT: Final[int] = 1000
#: Largest Ethernet frame on a 1500-byte-MTU link.
MAX_ETHERNET_FRAME: Final[int] = 1514
#: Wall-clock overhead of one trial beyond the measured handshake (process start-up, tcpdump).
TRIAL_OVERHEAD_NS: Final[int] = 350_000_000
#: Retransmission timeout floor in milliseconds (a lost frame costs at least this much).
RTO_MIN_MS: Final[float] = 200.0

#: Constant ``trials`` columns of every demo row.
TLS_VERSION: Final[str] = "TLSv1_3"
CIPHER_SUITE: Final[str] = "TLS13_AES_128_GCM_SHA256"
HANDSHAKE_KIND: Final[str] = "Full"
SNI: Final[str] = "pqbench.local"
#: Versions recorded in ``runs`` (the demo links no provider; these name the shipped one).
RUSTLS_VERSION: Final[str] = "0.23.45"
PROVIDER_VERSION: Final[str] = "1.18.1"
PROVIDER_NAME: Final[str] = "aws-lc-rs"
#: ``runs.git_commit`` / ``cpu_model`` marker so a demo database is never mistaken for data.
DEMO_MARKER: Final[str] = "demo"
#: Appended to ``runs.notes`` when the demo is stopped before the plan is exhausted.
STOPPED_NOTE: Final[str] = "demo stopped"


def _iso(epoch_s: float) -> str:
    """Format epoch seconds as ``YYYY-MM-DDTHH:MM:SSZ`` (the format of every ``*_at`` column)."""
    return datetime.fromtimestamp(float(epoch_s), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _construct(cls: type, values: Mapping[str, Any]) -> Any:
    """Instantiate a storage dataclass from a column dict, dropping (and warning about) unknown names.

    The ``sweep.py`` helper pattern: the demo keeps working when a model gains a field.
    """
    names = {f.name for f in dataclasses.fields(cls)}
    unknown = set(values) - names
    if unknown:
        LOG.warning("%s has no fields %s; values dropped", cls.__name__, sorted(unknown))
    return cls(**{k: v for k, v in values.items() if k in names})


class TickingClock:
    """Deterministic clock for tests: ``start + n * step_s`` on the n-th call (n from 0)."""

    def __init__(self, start: float, step_s: float) -> None:
        self._start = float(start)
        self._step_s = float(step_s)
        self._calls = 0

    @property
    def calls(self) -> int:
        """How often the clock has been read."""
        return self._calls

    def __call__(self) -> float:
        """Return the next timestamp (epoch seconds) and advance."""
        value = self._start + self._calls * self._step_s
        self._calls += 1
        return value


class DemoWriter:
    """Writes a realistic synthetic run into a *writable* repository, one trial per :meth:`step`.

    ``config`` is a normal :class:`~pqbench.sweep.SweepConfig` (every kex config and certificate
    profile is treated as available), ``rate_per_s`` paces :meth:`start`'s thread, ``seed`` fixes
    both the plan shuffle and every synthetic value, and ``clock`` / ``sleep`` are injectable so
    tests need no wall-clock time.
    """

    def __init__(
        self,
        repository: ResultRepository,
        config: SweepConfig = DEMO_CONFIG,
        *,
        rate_per_s: float = 4.0,
        seed: int = 1,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if repository.is_read_only:
            raise ValueError("DemoWriter needs a writable repository (it creates a run and inserts trials)")
        if rate_per_s <= 0:
            raise ValueError(f"rate_per_s must be > 0 (got {rate_per_s!r})")
        self._repository = repository
        self._config = config
        self._rate_per_s = float(rate_per_s)
        self._seed = int(seed)
        self._clock = clock
        self._sleep = sleep
        self._rng = random.Random(self._seed)
        planner = SweepPlanner(config, [k.value for k in KexConfig], [c.value for c in CertProfile])
        self._plan: tuple[TrialConfig, ...] = tuple(planner.plan(self._seed))
        self._block_order: tuple[str, ...] = self._distinct_blocks(self._plan)
        self._failing_block: str | None = self._pick_failing_block(self._block_order)
        self._verifications: dict[str, ProfileVerification] = {}
        self._index = 0
        self._run_id: int | None = None
        self._finished = False
        self._current_block: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- introspection ---------------------------------------------------------------------

    @property
    def config(self) -> SweepConfig:
        """The grid this writer plays back."""
        return self._config

    @property
    def run_id(self) -> int | None:
        """The created run's id, or ``None`` before :meth:`create_run`."""
        return self._run_id

    @property
    def plan(self) -> tuple[TrialConfig, ...]:
        """The execution-ordered plan (``SweepPlanner(config, …).plan(seed)``)."""
        return self._plan

    @property
    def remaining(self) -> int:
        """Planned trials not yet written."""
        return len(self._plan) - self._index

    @property
    def failing_profile_id(self) -> str | None:
        """``profile_id`` of the block whose RTT verification fails (``None`` below 3 blocks)."""
        return self._failing_block

    # ---- driving ---------------------------------------------------------------------------

    def create_run(self) -> int:
        """Create the schema and the ``runs`` row (idempotent: returns the existing id)."""
        if self._run_id is not None:
            return self._run_id
        self._repository.init_schema()
        started_at = _iso(self._clock())
        run = _construct(
            Run,
            {
                "run_id": None,
                "started_at": started_at,
                "finished_at": None,
                "git_commit": DEMO_MARKER,
                "rustls_version": RUSTLS_VERSION,
                "provider_name": PROVIDER_NAME,
                "provider_version": PROVIDER_VERSION,
                "kernel_version": platform.release(),
                "cpu_model": DEMO_MARKER,
                "notes": self._config.notes,
                "status": "running",
                "wsl_version": DEMO_MARKER,
                "python_version": platform.python_version(),
                "tcpdump_version": DEMO_MARKER,
                "ac_power": "unknown",
                "initcwnd": IW_BYTES // MSS,
                "plan_seed": self._seed,
                "warmup_count": self._config.warmup,
                "repetitions": self._config.repetitions,
                "sweep_config_json": self._config.to_json(),
                "environment_json": self._environment_json(started_at),
                "cert_profiles_json": self._cert_profiles_json(),
                "pqbench_version": __version__,
            },
        )
        self._run_id = self._repository.create_run(run)
        LOG.info("demo run %d created in %s (%d planned trials)", self._run_id, self._repository.path, len(self._plan))
        return self._run_id

    def step(self) -> bool:
        """Write the next planned trial; ``False`` once the plan is exhausted.

        The first trial of a block also writes that block's ``profile_verifications`` row, and
        the trial that exhausts the plan also marks the run ``finished``.
        """
        run_id = self.create_run()
        if self._index >= len(self._plan):
            self._finish("finished")
            return False
        trial_config = self._plan[self._index]
        profile_id = trial_config.profile.profile_id
        if profile_id != self._current_block:
            self._current_block = profile_id
            self._write_verification(run_id, trial_config.profile)
        self._repository.insert_trial(self._build_trial(run_id, trial_config, self._index))
        self._index += 1
        if self._index >= len(self._plan):
            self._finish("finished")
        return True

    def run_all(self) -> int:
        """Write the whole plan in the calling thread (no sleeping); returns the trial count."""
        written = 0
        while self.step():
            written += 1
        return written

    def start(self) -> None:
        """Run the plan in a daemon thread at ``rate_per_s`` trials per second."""
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("the demo writer is already running")
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="pqbench-demo-writer", daemon=True)
        self._thread.start()

    def stop(self, timeout_s: float = 5.0) -> None:
        """Stop the thread and join it; a run stopped before its end becomes ``aborted``."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=timeout_s)
            if thread.is_alive():  # pragma: no cover - only on a wedged sqlite write
                self._thread = thread
                LOG.warning("demo writer thread did not stop within %.1f s", timeout_s)
                return
            return  # the thread finished (or aborted) the run and closed its connection
        self._abort_if_unfinished()

    def close(self) -> None:
        """:meth:`stop` and close the repository (a no-op when the thread already closed it)."""
        self.stop()
        if self._thread is not None and self._thread.is_alive():  # pragma: no cover - see stop()
            LOG.warning("leaving the demo repository open: its thread is still running")
            return
        self._repository.close()

    def __enter__(self) -> DemoWriter:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---- thread body -----------------------------------------------------------------------

    def _loop(self) -> None:
        """Thread body: create the run, step at the configured rate, clean up on the way out."""
        delay = 1.0 / self._rate_per_s
        try:
            self.create_run()
            while not self._stop.is_set():
                if not self.step():
                    break
                self._sleep(delay)
        except Exception:  # noqa: BLE001 - a background thread must not die silently
            LOG.exception("demo writer stopped after an unexpected error")
        finally:
            self._abort_if_unfinished()
            self._repository.close()

    # ---- rows ------------------------------------------------------------------------------

    def _finish(self, status: str, notes_append: str | None = None) -> None:
        """Mark the run final exactly once."""
        if self._run_id is None or self._finished:
            return
        self._repository.finish_run(
            self._run_id, status=status, finished_at=_iso(self._clock()), notes_append=notes_append
        )
        self._finished = True

    def _abort_if_unfinished(self) -> None:
        """Best-effort ``aborted`` for a run that never reached the end of its plan."""
        if self._run_id is None or self._finished:
            return
        try:
            self._finish("aborted", STOPPED_NOTE)
        except StorageError as exc:  # pragma: no cover - the database went away under us
            LOG.warning("could not mark demo run %s aborted: %s", self._run_id, exc)

    def _write_verification(self, run_id: int, profile: NetworkProfile) -> None:
        """Insert the RTT/loss verification of one profile block and remember it for its trials."""
        rtt = profile.configured_rtt_ms
        tolerance_ms = max(2.0, 0.10 * rtt)
        fails = profile.profile_id == self._failing_block
        if fails:
            median = rtt + tolerance_ms + 1.5
            reason = (
                f"median RTT off by {median - rtt:.3f} ms (tolerance {tolerance_ms:.3f} ms)"
            )
        else:
            median = rtt + self._rng.uniform(0.05, 0.4) if rtt > 0 else self._rng.uniform(0.04, 0.12)
            reason = "within tolerance"
        replies = PING_COUNT - self._losses(PING_COUNT, profile.loss_pct_e2e_roundtrip)
        loss_pct = round(100.0 * (PING_COUNT - replies) / PING_COUNT, 3)
        probe_sent: int | None = None
        probe_received: int | None = None
        probe_loss: float | None = None
        if profile.loss_pct > 0:
            probe_sent = LOSS_PROBE_COUNT
            probe_received = LOSS_PROBE_COUNT - self._losses(LOSS_PROBE_COUNT, profile.loss_pct_e2e_roundtrip)
            probe_loss = round(100.0 * (probe_sent - probe_received) / probe_sent, 3)
        verification = _construct(
            ProfileVerification,
            {
                "verification_id": None,
                "run_id": run_id,
                "profile_id": profile.profile_id,
                "verified_at": _iso(self._clock()),
                "configured_rtt_ms": rtt,
                "tolerance_ms": round(tolerance_ms, 3),
                "ok": not fails,
                "reason": reason,
                "ping_sent": PING_COUNT,
                "ping_received": replies,
                "ping_loss_pct": loss_pct,
                "rtt_min_ms": round(max(median - 0.05, 0.01), 3),
                "rtt_avg_ms": round(median + 0.02, 3),
                "rtt_max_ms": round(median + 0.6, 3),
                "rtt_mdev_ms": 0.08,
                "rtt_median_ms": round(median, 3),
                "rtt_p95_ms": round(median + 0.3, 3),
                # what iputils would have printed on the reply lines at this RTT (see DESIGN §13.29)
                "rtt_quantum_ms": 1.0 if rtt >= 100 else 0.1 if rtt >= 10 else 0.001,
                "loss_probe_sent": probe_sent,
                "loss_probe_received": probe_received,
                "loss_probe_loss_pct": probe_loss,
                "expected_e2e_loss_pct": round(profile.loss_pct_e2e_roundtrip, 4),
                "netem_json": json.dumps(
                    {"demo": True, "delay_ms": profile.per_direction_delay_ms, "loss_pct": profile.loss_pct},
                    separators=(",", ":"),
                ),
                "ping_output": None,
            },
        )
        self._repository.insert_profile_verification(verification)
        self._verifications[profile.profile_id] = verification

    def _build_trial(self, run_id: int, config: TrialConfig, index: int) -> Trial:
        """Synthesise one ``trials`` row from the cell, the block's verification and the rng."""
        profile = config.profile
        kex = config.kex_config.value
        cert = config.cert_profile.value
        depth = config.chain_depth
        rtt = profile.configured_rtt_ms
        codename = CODENAMES[kex]
        hello_bytes, flight_bytes = LOOPBACK_BYTES[(kex, cert)]
        flight_bytes += EXTRA_CERT_BYTES[cert] * (depth - 1)
        bytes_c2s = hello_bytes + 80  # ChangeCipherSpec + Finished
        bytes_s2c = flight_bytes

        data_c2s = math.ceil(hello_bytes / MSS) + 1
        data_s2c = math.ceil(flight_bytes / MSS)
        packet_count_c2s = data_c2s + 3  # SYN, ACK, FIN
        packet_count_s2c = data_s2c + 2  # SYN/ACK, ACK
        full_segment = hello_bytes >= MSS or flight_bytes >= MSS
        max_packet_size = MAX_ETHERNET_FRAME if full_segment else FRAME_OVERHEAD + max(hello_bytes, flight_bytes)

        crypto_ms = BASE_CRYPTO_MS + CRYPTO_MS_BY_KEX[kex] + (MLDSA_CRYPTO_MS if cert == "mldsa44" else 0.0)
        extra_rtts = max(0, math.ceil(flight_bytes / IW_BYTES) - 1)
        handshake_ms = (
            rtt * (1.6 + self._rng.gauss(0.0, 0.02))
            + rtt * extra_rtts
            + crypto_ms * self._rng.lognormvariate(0.0, 0.15)
        )
        drops_c2s = self._losses(data_c2s, profile.loss_pct)
        drops_s2c = self._losses(data_s2c, profile.loss_pct)
        retransmits = drops_c2s + drops_s2c
        handshake_ms += retransmits * (rtt + max(rtt / 2, RTO_MIN_MS))
        if config.is_warmup:
            handshake_ms += 3.0
        connect_ms = rtt + self._rng.uniform(0.05, 0.15)
        handshake_ns = int(handshake_ms * 1e6)
        connect_ns = int(connect_ms * 1e6)
        total_ns = connect_ns + handshake_ns

        success = self._rng.random() >= FAILURE_RATE
        error_kind = None if success else self._rng.choices(ERROR_KINDS, weights=ERROR_WEIGHTS, k=1)[0]
        captured = self._rng.random() >= CAPTURE_FAIL_RATE

        def measured(value: Any) -> Any:
            """The value of a successful handshake, ``None`` for a failed one."""
            return value if success else None

        def from_pcap(value: Any) -> Any:
            """The value the capture provides, ``None`` when the capture was unusable."""
            return value if captured else None

        verification = self._verifications.get(profile.profile_id)
        values: dict[str, Any] = {
            "trial_id": None,
            "run_id": run_id,
            "profile_id": profile.profile_id,
            "latency_ms": profile.latency_ms,
            "jitter_ms": profile.jitter_ms,
            "loss_pct": profile.loss_pct,
            "mtu": profile.mtu,
            "bandwidth_mbit": profile.bandwidth_mbit,
            "configured_rtt_ms": rtt,
            "measured_rtt_ms": verification.rtt_median_ms if verification else None,
            "measured_rtt_p95_ms": verification.rtt_p95_ms if verification else None,
            "measured_rtt_min_ms": verification.rtt_min_ms if verification else None,
            "measured_rtt_mdev_ms": verification.rtt_mdev_ms if verification else None,
            "ping_replies": verification.ping_received if verification else None,
            "ping_sent": verification.ping_sent if verification else None,
            "kex_group": kex,
            "kex_group_name": codename.group_name,
            "kex_codepoint": codename.codepoint,
            "cert_profile": cert,
            "chain_depth": depth,
            "recovery_arm": config.recovery_arm.value,
            "repetition_index": config.repetition_index,
            "is_warmup": config.is_warmup,
            "tcp_connect_ns": measured(connect_ns),
            "handshake_ns": measured(handshake_ns),
            "total_ns": measured(total_ns),
            "server_handshake_ns": measured(int(0.55 * handshake_ns)),
            "server_total_ns": measured(int(0.60 * handshake_ns)),
            "bytes_c2s": measured(bytes_c2s),
            "bytes_s2c": measured(bytes_s2c),
            "client_hello_bytes": measured(hello_bytes),
            "server_flight_bytes": measured(flight_bytes),
            "server_bytes_c2s": measured(bytes_c2s),
            "server_bytes_s2c": measured(bytes_s2c),
            "server_client_hello_bytes": measured(hello_bytes),
            "server_server_flight_bytes": measured(flight_bytes),
            "peer_cert_chain_bytes": measured(flight_bytes - 400),
            "cert_chain_len": measured(depth),
            "tls_version": measured(TLS_VERSION),
            "cipher_suite": measured(CIPHER_SUITE),
            "handshake_kind": measured(HANDSHAKE_KIND),
            "sni": SNI,
            "packet_count_c2s": from_pcap(packet_count_c2s),
            "packet_count_s2c": from_pcap(packet_count_s2c),
            "max_packet_size": from_pcap(max_packet_size),
            "retransmit_count": from_pcap(retransmits),
            "data_packet_count_c2s": from_pcap(data_c2s),
            "data_packet_count_s2c": from_pcap(data_s2c),
            "direction_changes": from_pcap(3),
            "dup_ack_count": from_pcap(0),
            "out_of_order_count": from_pcap(0),
            "foreign_frames": from_pcap(0),
            "bytes_c2s_wire": from_pcap(bytes_c2s + FRAME_OVERHEAD * packet_count_c2s),
            "bytes_s2c_wire": from_pcap(bytes_s2c + FRAME_OVERHEAD * packet_count_s2c),
            "client_hello_record_bytes": from_pcap(hello_bytes),
            "server_flight_payload_bytes": from_pcap(flight_bytes),
            "server_flight_wire_bytes": from_pcap(flight_bytes + FRAME_OVERHEAD * data_s2c),
            "server_flight_aligned": from_pcap(True),
            "hello_retry_request": from_pcap(False),
            "offered_groups": (codename.codepoint,) if captured else (),
            "selected_group": from_pcap(codename.codepoint),
            "syn_mss": from_pcap(1460),
            "syn_to_synack_ns": from_pcap(connect_ns),
            "capture_ok": captured,
            "capture_issues": () if captured else ("CAP_EMPTY",),
            "pcap_path": None,
            "tcpdump_captured": from_pcap(packet_count_c2s + packet_count_s2c),
            "tcpdump_received_by_filter": from_pcap(packet_count_c2s + packet_count_s2c),
            "tcpdump_dropped_by_kernel": from_pcap(0),
            "client_tcpi_total_retrans": retransmits,
            "server_tcpi_total_retrans": 0,
            "client_tcpi_snd_mss": MSS,
            "client_tcpi_snd_cwnd": IW_BYTES // MSS,
            "client_tcpi_rtt_us": int(rtt * 1000) + 90,
            "netem_pkts_c2s": packet_count_c2s,
            "netem_drops_c2s": drops_c2s,
            "netem_pkts_s2c": packet_count_s2c,
            "netem_drops_s2c": drops_s2c,
            "server_port": 38000 + index % 1000,
            "client_port": 40000 + index % 1000,
            "started_at": _iso(self._clock()),
            "wall_clock_ns": total_ns + TRIAL_OVERHEAD_NS,
            "client_exit_code": 0 if success else ERROR_EXIT_CODES[str(error_kind)],
            "server_exit_code": 0,
            "error_kind": error_kind,
            "client_json": None,
            "server_json": None,
            "success": success,
            "error_message": None if success else ERROR_MESSAGES[str(error_kind)],
        }
        return _construct(Trial, values)

    # ---- helpers ---------------------------------------------------------------------------

    def _losses(self, count: int, loss_pct: float) -> int:
        """Bernoulli draws: how many of ``count`` frames are lost at ``loss_pct`` percent."""
        if loss_pct <= 0 or count <= 0:
            return 0
        probability = loss_pct / 100.0
        return sum(1 for _ in range(count) if self._rng.random() < probability)

    def _environment_json(self, captured_at: str) -> str:
        """A synthetic :class:`~pqbench.environment.EnvironmentInfo` with everything available."""
        environment = _construct(
            EnvironmentInfo,
            {
                "git_commit": DEMO_MARKER,
                "rustls_version": RUSTLS_VERSION,
                "provider_name": PROVIDER_NAME,
                "provider_version": PROVIDER_VERSION,
                "pqbench_core_version": __version__,
                "kex_available": {k.value: True for k in KexConfig},
                "cert_profiles_available": {c.value: True for c in CertProfile},
                "cert_profiles_reason": {c.value: None for c in CertProfile},
                "kernel_version": platform.release(),
                "wsl_version": DEMO_MARKER,
                "cpu_model": DEMO_MARKER,
                "cpu_count": os.cpu_count() or 1,
                "ac_power": "unknown",
                "python_version": platform.python_version(),
                "initcwnd": IW_BYTES // MSS,
                "tcpdump_version": DEMO_MARKER,
                "iproute2_version": DEMO_MARKER,
                "ethtool_version": DEMO_MARKER,
                "hostname": DEMO_MARKER,
                "captured_at": captured_at,
            },
        )
        return str(environment.to_json())

    @staticmethod
    def _cert_profiles_json() -> str:
        """``cert_profiles_json`` claiming every certificate profile is present."""
        return json.dumps(
            {c.value: {"available": True, "reason": None} for c in CertProfile}, separators=(",", ":")
        )

    @staticmethod
    def _distinct_blocks(plan: tuple[TrialConfig, ...]) -> tuple[str, ...]:
        """``profile_id``s in plan order, one entry per block (the plan is grouped by profile)."""
        blocks: list[str] = []
        for trial in plan:
            profile_id = trial.profile.profile_id
            if not blocks or blocks[-1] != profile_id:
                blocks.append(profile_id)
        return tuple(blocks)

    @staticmethod
    def _pick_failing_block(blocks: tuple[str, ...]) -> str | None:
        """The block whose verification fails: the middle one, and only with >= 3 blocks."""
        if len(blocks) < 3:
            return None
        return blocks[len(blocks) // 2]
