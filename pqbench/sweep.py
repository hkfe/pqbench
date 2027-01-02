"""Sweep configuration, planning and execution (DESIGN.md §8.3).

* `SweepConfig` — the YAML grid (SPEC §5) with validation and defaults.
* `SweepPlanner` — cross product × repetitions, shuffled deterministically by
  seed, ``repetition_index`` assigned **after** shuffling in execution order
  so ``is_warmup`` marks the trials that really ran first (decision log #2);
  plus the wall-clock model of pcap-analysis.md §7.
* `SweepExecutor` — walks the plan grouped by network profile (netem is
  configured once per block), verifies the emulated RTT before each block,
  writes every trial to the repository the moment it completes and skips
  trials already stored when resuming (re-running ``warmup`` discarded
  handshakes first, because a resumed process is cold again).
* `build_trial` — the pure mapping from a `TrialOutcome` to a `Trial` row.

Two YAML flags govern packet data. ``pcap`` (default true) runs tcpdump +
`PcapAnalyzer` for every trial: it fills the packet-level ``trials`` columns
(``packet_count_*``, ``max_packet_size``, ``retransmit_count`` ...) and arms the
pcap emulation guards (``MTU_OVERSIZE``, ``MSS_MISMATCH``, ``IP_FRAGMENTS``,
``HRR``, ``KEX_MISMATCH`` via ``selected_group``) — the checks DESIGN §13.16
calls "always on". ``capture_packets`` (default false, SPEC §4.4 opt-in) only
decides whether the per-packet rows are also written to the ``packets`` table.
``TrialConfig.capture_packets`` carries the ``pcap`` decision per trial ("this
trial is captured"); the ``packets``-table decision stays a sweep-level flag.
"""
from __future__ import annotations

import contextlib
import dataclasses
import itertools
import json
import logging
import math
import random
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

import yaml

from pqbench import PqbenchError
from pqbench.capture import FIRST_FLIGHT_COLUMNS, capture_usable
from pqbench.environment import EnvironmentInfo
from pqbench.netns import (
    DEFAULT_INITCWND,
    NamespaceManager,
    NetemController,
    NetemCounters,
    RttMeasurement,
    RttTolerance,
    RttVerdict,
    RttVerifier,
    SYSCTL_OVERRIDE_KEYS,
)
from pqbench.profiles import (
    CLIENT_HELLO_EXTRA_RANGE,
    MAX_LOSS_BURST_PACKETS,
    DEFAULT_RTO_MIN_US,
    RTO_MIN_US_RANGE,
    SUPPORTED_MTU,
    CertProfile,
    DropTarget,
    KexConfig,
    NetworkProfile,
    RecoveryArm,
    TailGuardVariant,
    TrialConfig,
    effective_mss,
)
from pqbench.runner import TrialOutcome, TrialRunner
from pqbench.storage.models import PacketRecord, ProfileVerification, Trial
from pqbench.storage.repository import ResultRepository
from pqbench.tcbpf import TcPrograms, TcTrialStats, sweep_needs_tc

_LOG = logging.getLogger("pqbench.sweep")

# TCP constants of the duration model (pcap-analysis.md §7.1, Linux defaults).
IW_SEGMENTS = 10
MSS = 1448
RTO_MIN_S = 0.200
SYN_RTO_S = 1.0
NETEM_SETUP_S = 0.5
PING_INTERVAL_S = 0.1
LOSS_PROBE_COUNT = 1000
LOSS_PROBE_INTERVAL_S = 0.005
#: Marker that opens the note appended to ``profile_verifications.reason`` when the loss probe could
#: not be taken.  The ``loss_probe_*`` columns are NULL either way — for a profile without loss and
#: for a failed probe — so this phrase is what distinguishes "no probe was due" from "the probe
#: failed, here is why"; the CLI table and the dashboard both key off it, which is why it is one
#: shared constant and not a literal in three files.
LOSS_PROBE_UNAVAILABLE: Final[str] = "loss probe unavailable"
#: Minimum number of captured trials in the run before the capture failure
#: fraction is judged (1/1 = 100 % would otherwise abort immediately).
MIN_TRIALS_FOR_CAPTURE_FRACTION = 20
#: A ping under the competing flow must see at least this fraction of the bottleneck queue's full drain time as extra
#: RTT for the block to count as "queue visibly filled" (a Cubic flow keeps the queue between about half and full).
QUEUE_FILL_MIN_FRACTION = 0.2

_YAML_KEYS: frozenset[str] = frozenset(
    {
        "latencies_ms", "jitter_ms", "losses_pct", "mtu", "mtus", "bandwidth_mbit", "kex_configs", "cert_profiles",
        "chain_depths", "repetitions", "warmup", "capture_packets", "pcap", "rtt_tolerance", "trial_timeout_s",
        "loss_probe", "notes", "recovery_arms", "rto_min_us", "client_hello_extra_bytes",
        "client_fallback_x25519", "loss_burst_packets", "client_sysctls", "server_sysctls", "drop_targets",
        "tail_guard_variant", "waves", "pcap_retain", "iw_fit_flight_bytes",
        "bottleneck_mbit", "bottleneck_queue_bdp", "competing_flows", "competing_warmup_s", "server_port",
    }
)


class SweepAborted(PqbenchError):
    """The sweep stopped early; ``result`` carries the counts up to that point."""

    def __init__(self, reason: str, result: SweepResult | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.result = result


# --------------------------------------------------------------------------- config


def _float_tuple(name: str, value: Any) -> tuple[float, ...]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise ValueError(f"{name} must be a non-empty list of numbers")
    out: list[float] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError(f"{name} contains a non-number: {item!r}")
        out.append(float(item))
    return tuple(out)


def _int_tuple(name: str, value: Any) -> tuple[int, ...]:
    if isinstance(value, int) and not isinstance(value, bool):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise ValueError(f"{name} must be a non-empty list of integers")
    out: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError(f"{name} contains a non-integer: {item!r}")
        out.append(int(item))
    return tuple(out)


def _sysctl_pairs(name: str, value: Any) -> tuple[tuple[str, str], ...]:
    """A ``{key: value}`` mapping (or ``(key, value)`` pairs) of namespace sysctl overrides, validated and sorted."""
    if not value:
        return ()
    if isinstance(value, Mapping):
        items = list(value.items())
    elif isinstance(value, (list, tuple)) and all(isinstance(p, (list, tuple)) and len(p) == 2 for p in value):
        items = [tuple(p) for p in value]
    else:
        raise ValueError(f"{name} must be a mapping of sysctl name -> value")
    out: dict[str, str] = {}
    for key, val in items:
        if str(key) not in SYSCTL_OVERRIDE_KEYS:
            raise ValueError(f"{name}: {key!r} is not an allowed override; allowed: {sorted(SYSCTL_OVERRIDE_KEYS)}")
        if isinstance(val, bool) or not isinstance(val, (int, str)) or not str(val).strip():
            raise ValueError(f"{name}: {key} must be an integer or a non-empty string, got {val!r}")
        out[str(key)] = str(val).strip()
    return tuple(sorted(out.items()))


def _flight_pairs(value: Any) -> tuple[tuple[str, int], ...]:
    """Validate ``iw_fit_flight_bytes``: a mapping (or pair list) ``"kex|cert|depth" -> bytes``, sorted."""
    if not value:
        return ()
    items = list(value.items()) if isinstance(value, Mapping) else [tuple(p) for p in value]
    out: list[tuple[str, int]] = []
    for key, size in items:
        parts = str(key).split("|")
        if len(parts) != 3 or parts[0] not in {k.value for k in KexConfig} or parts[1] not in {c.value for c in CertProfile}:
            raise ValueError(f"iw_fit_flight_bytes key must be 'kex|cert|depth', got {key!r}")
        if not parts[2].isdigit() or int(parts[2]) not in (1, 2, 3):
            raise ValueError(f"iw_fit_flight_bytes depth must be 1, 2 or 3, got {key!r}")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ValueError(f"iw_fit_flight_bytes[{key!r}] must be a positive integer")
        out.append((str(key), int(size)))
    return tuple(sorted(out))


def _str_tuple(name: str, value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise ValueError(f"{name} must be a non-empty list of strings")
    return tuple(str(v) for v in value)


@dataclass(frozen=True, slots=True)
class SweepConfig:
    """The sweep grid; a pure value object serialised into ``runs.sweep_config_json``."""

    latencies_ms: tuple[float, ...]
    jitter_ms: tuple[float, ...] = (0.0,)
    losses_pct: tuple[float, ...] = (0.0,)
    #: Single-MTU shorthand and the PRIMARY MTU of the run.  Derived from :attr:`mtus` when that is
    #: given, so the two can never disagree.
    mtu: int = SUPPORTED_MTU
    #: The MTU axis of the grid.  Empty means "just :attr:`mtu`", so every existing config keeps its
    #: exact meaning.  More than one value makes the MTU a swept variable: each MTU gets its own
    #: ``profile_id`` and therefore its own profile blocks, netem setup and RTT verification.
    mtus: tuple[int, ...] = ()
    bandwidth_mbit: float | None = None
    kex_configs: tuple[KexConfig, ...] = (KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY)
    cert_profiles: tuple[CertProfile, ...] = (CertProfile.ECDSA_P256, CertProfile.MLDSA44)
    chain_depths: tuple[int, ...] = (1,)
    #: comparative recovery arms; the default is the single control arm, so every existing config
    #: keeps its exact meaning.  Arms are part of the cross product AND of the per-profile shuffle.
    recovery_arms: tuple[RecoveryArm, ...] = (RecoveryArm.BASE,)
    #: ``--rto-min-us`` handed to both ``pqbench-core`` processes (the ``rto_low`` arm's floor)
    rto_min_us: int = DEFAULT_RTO_MIN_US
    #: ``--tail-guard-variant`` handed to the client on the ``tail_guard*`` arms (DESIGN.md §13.42);
    #: a run-level constant like ``rto_min_us``, recorded per trial in ``trials.tail_guard_variant``
    tail_guard_variant: TailGuardVariant = TailGuardVariant.GUARD_CCS
    #: bytes added to every ClientHello to reach browser size (``--client-hello-extra``,
    #: DESIGN.md §13.33); 0 = the minimal hello.  The SAME constant for every kex config, so the
    #: ClientHello still differs between configs only by the key share (§13.6).
    client_hello_extra_bytes: int = 0
    #: offer X25519 after the config's group, as Chrome does (DESIGN.md §13.37): the hybrid then
    #: carries Chrome's second key share
    client_fallback_x25519: bool = False
    #: 0 = independent (``loss random``); >= 1 = the same mean loss in Gilbert-Elliott bursts of
    #: this mean length in packets (DESIGN.md §13.37)
    loss_burst_packets: float = 0.0
    #: per-namespace sysctl overrides applied (and read back) at the start of every profile block,
    #: e.g. ``{net.ipv4.tcp_early_retrans: 0}`` for the TLP-off ablation (DESIGN.md §13.39).  Only
    #: ``netns.SYSCTL_OVERRIDE_KEYS``; stored per trial in ``trials.client_sysctls`` / ``server_sysctls``.
    client_sysctls: tuple[tuple[str, str], ...] = ()
    server_sysctls: tuple[tuple[str, str], ...] = ()
    #: deterministic forced-drop cells (DESIGN.md §13.40).  ``none`` is the ordinary cell; every
    #: other target adds one profile per latency x jitter x MTU at 0 % loss ONLY (a forced drop
    #: under random loss would confound the mechanism it exists to isolate).  The default keeps
    #: every existing config's exact meaning.
    drop_targets: tuple[DropTarget, ...] = (DropTarget.NONE,)
    #: measured first-flight sizes for the ``iw_fit`` arms (DESIGN.md §13.48): ``{"kex|cert|depth": bytes}``.
    #: A cell without an entry falls back to the duration model's rough ``DEFAULT_CELL_PROFILES`` guess.
    iw_fit_flight_bytes: tuple[tuple[str, int], ...] = ()
    #: the bottleneck condition (DESIGN.md §13.50): a rate limit with a byte-limited queue on the server-to-client
    #: path, ``competing_flows`` bulk TCP flows through it (started before each block's trials, kept running through
    #: them, stopped at the block's end), and a FIXED trial server port (the tc programs and the capture key on it so
    #: the competing flow is invisible to them).  All default to "off", and then the canonical JSON is unchanged.
    bottleneck_mbit: float | None = None
    bottleneck_queue_bdp: float = 1.5
    competing_flows: int = 0
    competing_warmup_s: float = 4.0
    server_port: int = 0
    repetitions: int = 100
    warmup: int = 10
    #: time-balanced waves (DESIGN.md §13.44): the plan runs ``waves`` passes over every profile, each
    #: pass holding ``repetitions // waves`` of every cell, arms interleaved inside each block.  A run
    #: stopped after k waves (a time-based rule fixed in advance) holds a balanced k/waves of every
    #: cell.  ``1`` (the default) is the original one-block-per-profile plan, RNG stream unchanged.
    waves: int = 1
    capture_packets: bool = False  # store per-packet rows in `packets` (SPEC §4.4 opt-in); requires pcap
    pcap: bool = True  # run tcpdump + PcapAnalyzer per trial (packet-level trials columns + pcap emulation checks)
    #: keep each trial's pcap file after it was analysed (default).  ``false`` deletes the file once its
    #: columns are stored: the packet-level columns and emulation guards stay, the disk cost goes.
    pcap_retain: bool = True
    rtt_tolerance: RttTolerance = RttTolerance()
    trial_timeout_s: float = 20.0
    loss_probe: bool = True
    notes: str = ""

    def __post_init__(self) -> None:
        set_ = object.__setattr__
        set_(self, "latencies_ms", _float_tuple("latencies_ms", self.latencies_ms))
        set_(self, "jitter_ms", _float_tuple("jitter_ms", self.jitter_ms))
        set_(self, "losses_pct", _float_tuple("losses_pct", self.losses_pct))
        set_(self, "chain_depths", _int_tuple("chain_depths", self.chain_depths))
        set_(self, "kex_configs", tuple(KexConfig(k) for k in _str_tuple("kex_configs", self.kex_configs)))
        set_(self, "cert_profiles", tuple(CertProfile(c) for c in _str_tuple("cert_profiles", self.cert_profiles)))
        set_(self, "recovery_arms", tuple(RecoveryArm(a) for a in _str_tuple("recovery_arms", self.recovery_arms)))
        set_(self, "drop_targets", tuple(DropTarget(d) for d in _str_tuple("drop_targets", self.drop_targets)))
        if not self.drop_targets or len(set(self.drop_targets)) != len(self.drop_targets):
            raise ValueError(f"drop_targets must be non-empty and free of duplicates: {[d.value for d in self.drop_targets]}")
        if any(d is not DropTarget.NONE for d in self.drop_targets) and 0.0 not in [float(v) for v in self.losses_pct]:
            raise ValueError("forced-drop cells run at 0 % loss only: drop_targets other than none need 0 in losses_pct")
        if isinstance(self.mtu, bool) or not isinstance(self.mtu, int):
            raise ValueError("mtu must be an integer")
        set_(self, "mtus", _int_tuple("mtus", self.mtus) if self.mtus else (self.mtu,))
        if len(set(self.mtus)) != len(self.mtus):
            raise ValueError(f"mtus contains duplicates: {list(self.mtus)}")
        # `mtus` wins so `mtu` is always one of the MTUs actually swept; `load` rejects a YAML that
        # sets both to conflicting values rather than silently preferring one.
        set_(self, "mtu", self.mtus[0])
        if self.bandwidth_mbit is not None:
            if isinstance(self.bandwidth_mbit, bool) or not isinstance(self.bandwidth_mbit, (int, float)):
                raise ValueError("bandwidth_mbit must be a number or null")
            set_(self, "bandwidth_mbit", float(self.bandwidth_mbit))
            if self.bandwidth_mbit <= 0:
                raise ValueError("bandwidth_mbit must be > 0")
        if self.bottleneck_mbit is not None:
            if isinstance(self.bottleneck_mbit, bool) or not isinstance(self.bottleneck_mbit, (int, float)) or self.bottleneck_mbit <= 0:
                raise ValueError("bottleneck_mbit must be a number > 0 or null")
            set_(self, "bottleneck_mbit", float(self.bottleneck_mbit))
            if self.bandwidth_mbit is not None:
                raise ValueError("bottleneck_mbit and bandwidth_mbit are mutually exclusive")
        if isinstance(self.competing_flows, bool) or not isinstance(self.competing_flows, int) or self.competing_flows not in (0, 1):
            raise ValueError("competing_flows must be 0 or 1")
        if self.competing_flows and self.bottleneck_mbit is None:
            raise ValueError("competing_flows needs a bottleneck_mbit")
        if not isinstance(self.bottleneck_queue_bdp, (int, float)) or isinstance(self.bottleneck_queue_bdp, bool) or self.bottleneck_queue_bdp <= 0:
            raise ValueError("bottleneck_queue_bdp must be a number > 0")
        set_(self, "bottleneck_queue_bdp", float(self.bottleneck_queue_bdp))
        if not isinstance(self.competing_warmup_s, (int, float)) or isinstance(self.competing_warmup_s, bool) or self.competing_warmup_s < 0:
            raise ValueError("competing_warmup_s must be a number >= 0")
        set_(self, "competing_warmup_s", float(self.competing_warmup_s))
        if isinstance(self.server_port, bool) or not isinstance(self.server_port, int) or not 0 <= self.server_port <= 65535:
            raise ValueError("server_port must be an integer in 0..65535 (0 = the server picks one per trial)")
        if self.competing_flows and self.server_port == 0:
            raise ValueError("a competing flow needs a fixed server_port (the tc programs key on it)")
        if isinstance(self.repetitions, bool) or not isinstance(self.repetitions, int) or self.repetitions < 1:
            raise ValueError("repetitions must be an integer >= 1")
        if isinstance(self.warmup, bool) or not isinstance(self.warmup, int) or self.warmup < 0:
            raise ValueError("warmup must be an integer >= 0")
        if self.warmup >= self.repetitions:
            raise ValueError(f"warmup ({self.warmup}) must be smaller than repetitions ({self.repetitions})")
        if isinstance(self.waves, bool) or not isinstance(self.waves, int) or self.waves < 1:
            raise ValueError("waves must be an integer >= 1")
        if self.repetitions % self.waves:
            raise ValueError(f"repetitions ({self.repetitions}) must be a multiple of waves ({self.waves})")
        if any(d not in (1, 2, 3) for d in self.chain_depths):
            raise ValueError(f"chain_depths must be within {{1, 2, 3}}: {self.chain_depths}")
        if len(set(self.chain_depths)) != len(self.chain_depths):
            raise ValueError("chain_depths contains duplicates")
        if len(set(self.kex_configs)) != len(self.kex_configs):
            raise ValueError("kex_configs contains duplicates")
        if len(set(self.cert_profiles)) != len(self.cert_profiles):
            raise ValueError("cert_profiles contains duplicates")
        if len(set(self.recovery_arms)) != len(self.recovery_arms):
            raise ValueError("recovery_arms contains duplicates")
        try:
            set_(self, "tail_guard_variant", TailGuardVariant(self.tail_guard_variant))
        except ValueError:
            raise ValueError(
                f"tail_guard_variant must be one of {[v.value for v in TailGuardVariant]} "
                f"(got {self.tail_guard_variant!r})"
            ) from None
        if isinstance(self.rto_min_us, bool) or not isinstance(self.rto_min_us, int):
            raise ValueError("rto_min_us must be an integer")
        low, high = RTO_MIN_US_RANGE
        if not low <= self.rto_min_us <= high:
            # Outside this range setsockopt(TCP_RTO_MIN_US) returns EINVAL, which FAILS every
            # rto_low trial: catch it at config load, not three hours into the sweep.
            raise ValueError(
                f"rto_min_us must be within [{low}, {high}] us -- the kernel refuses anything "
                f"below two jiffies or above net.ipv4.tcp_rto_min_us (got {self.rto_min_us})"
            )
        extra = self.client_hello_extra_bytes
        if isinstance(extra, bool) or not isinstance(extra, int):
            raise ValueError("client_hello_extra_bytes must be an integer")
        if extra != 0 and not CLIENT_HELLO_EXTRA_RANGE[0] <= extra <= CLIENT_HELLO_EXTRA_RANGE[1]:
            raise ValueError(
                f"client_hello_extra_bytes must be 0 or within {list(CLIENT_HELLO_EXTRA_RANGE)} "
                f"(an ALPN filler entry cannot be smaller), got {extra}"
            )
        if not isinstance(self.client_fallback_x25519, bool):
            raise ValueError("client_fallback_x25519 must be true or false")
        burst = self.loss_burst_packets
        if isinstance(burst, bool) or not isinstance(burst, (int, float)):
            raise ValueError("loss_burst_packets must be a number")
        if burst != 0 and not 1.0 <= float(burst) <= MAX_LOSS_BURST_PACKETS:
            raise ValueError(f"loss_burst_packets must be 0 (independent loss) or within [1, {MAX_LOSS_BURST_PACKETS:g}], got {burst}")
        object.__setattr__(self, "loss_burst_packets", float(burst))
        set_(self, "client_sysctls", _sysctl_pairs("client_sysctls", self.client_sysctls))
        set_(self, "server_sysctls", _sysctl_pairs("server_sysctls", self.server_sysctls))
        set_(self, "iw_fit_flight_bytes", _flight_pairs(self.iw_fit_flight_bytes))
        if any(v < 0 for v in self.latencies_ms):
            raise ValueError("latencies_ms must be >= 0")
        if any(v < 0 for v in self.jitter_ms):
            raise ValueError("jitter_ms must be >= 0")
        if any(not (0 <= v < 100) for v in self.losses_pct):
            raise ValueError("losses_pct must be within [0, 100)")
        # a repeated grid value would yield two blocks with the same profile_id, i.e. a cell silently
        # running 2x repetitions (warm-up applied once) while runs.repetitions claims otherwise
        for name in ("latencies_ms", "jitter_ms", "losses_pct"):
            values = getattr(self, name)
            if len(set(values)) != len(values):
                raise ValueError(f"{name} contains duplicates: {list(values)}")
        if isinstance(self.rtt_tolerance, Mapping):
            set_(self, "rtt_tolerance", RttTolerance(**{str(k): float(v) for k, v in self.rtt_tolerance.items()}))
        if not isinstance(self.rtt_tolerance, RttTolerance):
            raise ValueError("rtt_tolerance must be {abs_ms, rel}")
        if isinstance(self.trial_timeout_s, bool) or not isinstance(self.trial_timeout_s, (int, float)):
            raise ValueError("trial_timeout_s must be a number")
        set_(self, "trial_timeout_s", float(self.trial_timeout_s))
        if self.trial_timeout_s <= 0:
            raise ValueError("trial_timeout_s must be > 0")
        set_(self, "capture_packets", bool(self.capture_packets))
        set_(self, "pcap", bool(self.pcap))
        set_(self, "pcap_retain", bool(self.pcap_retain))
        if self.capture_packets and not self.pcap_retain:
            raise ValueError("capture_packets: true requires pcap_retain: true")
        if self.capture_packets and not self.pcap:
            raise ValueError("capture_packets: true requires pcap: true (per-packet rows come from the pcap)")
        set_(self, "loss_probe", bool(self.loss_probe))
        set_(self, "notes", "" if self.notes is None else str(self.notes))
        # the profile validation (MTU range, bandwidth) must fail at load time, not mid-sweep --
        # for EVERY MTU on the axis, not just the first
        for mtu in self.mtus:
            NetworkProfile(self.latencies_ms[0], 0.0, 0.0, mtu, self.bandwidth_mbit)

    @classmethod
    def load(cls, path: Path) -> SweepConfig:
        """Load and validate a sweep YAML; unknown keys are an error (typos must not silently pass)."""
        with Path(path).open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError(f"{path}: sweep config must be a mapping")
        unknown = set(data) - _YAML_KEYS
        if unknown:
            raise ValueError(f"{path}: unknown keys {sorted(unknown)}; allowed: {sorted(_YAML_KEYS)}")
        if "latencies_ms" not in data:
            raise ValueError(f"{path}: latencies_ms is required")
        if "mtus" in data and "mtu" in data and data["mtu"] not in (data["mtus"] or []):
            raise ValueError(
                f"{path}: mtu ({data['mtu']!r}) is not in mtus ({data['mtus']!r}); set one or the other, "
                "or make mtu the first element of mtus"
            )
        kwargs: dict[str, Any] = dict(data)
        if "rtt_tolerance" in kwargs and kwargs["rtt_tolerance"] is not None:
            tol = kwargs["rtt_tolerance"]
            if not isinstance(tol, Mapping) or set(tol) - {"abs_ms", "rel"}:
                raise ValueError(f"{path}: rtt_tolerance must be a mapping with keys abs_ms, rel")
            kwargs["rtt_tolerance"] = RttTolerance(
                abs_ms=float(tol.get("abs_ms", RttTolerance().abs_ms)), rel=float(tol.get("rel", RttTolerance().rel))
            )
        elif "rtt_tolerance" in kwargs:
            kwargs["rtt_tolerance"] = RttTolerance()
        try:
            return cls(**kwargs)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{path}: {exc}") from exc

    def profiles(self) -> list[NetworkProfile]:
        """``product(latencies, jitter, losses, mtus, drop_targets)`` as profiles; impossible combinations
        are skipped with a warning.  A forced drop other than ``none`` is only combined with 0 % loss."""
        out: list[NetworkProfile] = []
        for latency, jitter, loss, mtu, drop in itertools.product(
            self.latencies_ms, self.jitter_ms, self.losses_pct, self.mtus, self.drop_targets
        ):
            if drop is not DropTarget.NONE and loss != 0:
                continue
            try:
                out.append(NetworkProfile(latency, jitter, loss, mtu, self.bandwidth_mbit, drop,
                                          self.bottleneck_mbit, self.bottleneck_queue_bdp, self.competing_flows))
            except ValueError as exc:
                _LOG.warning(
                    "skipping profile latency=%g jitter=%g loss=%g mtu=%d: %s", latency, jitter, loss, mtu, exc
                )
        return out

    def to_dict(self) -> dict[str, Any]:
        """Plain-JSON representation (enums as their string values)."""
        return {
            "latencies_ms": list(self.latencies_ms),
            "jitter_ms": list(self.jitter_ms),
            "losses_pct": list(self.losses_pct),
            "mtu": self.mtu,
            "mtus": list(self.mtus),
            "bandwidth_mbit": self.bandwidth_mbit,
            "kex_configs": [k.value for k in self.kex_configs],
            "cert_profiles": [c.value for c in self.cert_profiles],
            "chain_depths": list(self.chain_depths),
            "recovery_arms": [a.value for a in self.recovery_arms],
            "rto_min_us": self.rto_min_us,
            "repetitions": self.repetitions,
            "warmup": self.warmup,
            "capture_packets": self.capture_packets,
            "pcap": self.pcap,
            "rtt_tolerance": {"abs_ms": self.rtt_tolerance.abs_ms, "rel": self.rtt_tolerance.rel},
            "trial_timeout_s": self.trial_timeout_s,
            "loss_probe": self.loss_probe,
            "notes": self.notes,
            # Only when set: every pre-§13.33 config keeps a byte-identical canonical JSON, so
            # `--resume` of an older run is unaffected.
            **({"client_hello_extra_bytes": self.client_hello_extra_bytes} if self.client_hello_extra_bytes else {}),
            **({} if self.pcap_retain else {"pcap_retain": False}),
            **({"client_fallback_x25519": True} if self.client_fallback_x25519 else {}),
            # Only when a guard arm runs: configs without one keep a byte-identical canonical JSON.
            **(
                {"tail_guard_variant": self.tail_guard_variant.value}
                if any(a.sends_tail_guard for a in self.recovery_arms)
                else {}
            ),
            **({"loss_burst_packets": self.loss_burst_packets} if self.loss_burst_packets else {}),
            # Only when set: configs without overrides keep a byte-identical canonical JSON.
            **({"client_sysctls": dict(self.client_sysctls)} if self.client_sysctls else {}),
            **({"server_sysctls": dict(self.server_sysctls)} if self.server_sysctls else {}),
            **({"iw_fit_flight_bytes": dict(self.iw_fit_flight_bytes)} if self.iw_fit_flight_bytes else {}),
            **({"drop_targets": [d.value for d in self.drop_targets]}
               if self.drop_targets != (DropTarget.NONE,) else {}),
            # Only when set: configs without a bottleneck keep a byte-identical canonical JSON.
            **({"bottleneck_mbit": self.bottleneck_mbit, "bottleneck_queue_bdp": self.bottleneck_queue_bdp,
                "competing_flows": self.competing_flows, "competing_warmup_s": self.competing_warmup_s}
               if self.bottleneck_mbit is not None else {}),
            **({"server_port": self.server_port} if self.server_port else {}),
            # Only when > 1: single-wave configs keep a byte-identical canonical JSON.
            **({"waves": self.waves} if self.waves != 1 else {}),
        }

    @property
    def needs_tc_programs(self) -> bool:
        """Whether the sweep must attach the tc programs (an ``ack_hold`` arm or a forced-drop cell)."""
        return sweep_needs_tc(self.recovery_arms, self.drop_targets)

    def to_json(self) -> str:
        """Canonical JSON (sorted keys) — stored in ``runs.sweep_config_json`` and compared on ``--resume``."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, s: str) -> SweepConfig:
        """Inverse of :meth:`to_json`."""
        data = json.loads(s)
        if not isinstance(data, dict):
            raise ValueError("sweep config JSON must be an object")
        tol = data.get("rtt_tolerance") or {}
        data["rtt_tolerance"] = RttTolerance(abs_ms=float(tol.get("abs_ms", 2.0)), rel=float(tol.get("rel", 0.10)))
        return cls(**data)


# ------------------------------------------------------------------ duration model


@dataclass(frozen=True, slots=True)
class DurationEstimate:
    """Wall-clock estimate of a plan with its components (all seconds)."""

    trials: int
    seconds: float
    low_s: float
    high_s: float
    fixed_s: float
    network_s: float
    loss_s: float
    setup_s: float
    per_trial_overhead_s: float

    def format(self) -> str:
        """Human string, e.g. ``15000 trials, ≈ 2.8 h (2.4–4.2 h): fixed 1.67 h, network 0.78 h, …``."""
        unit, div = _duration_unit(self.seconds)
        total = f"{self.seconds / div:.1f} {unit}"
        low = f"{self.low_s / div:.1f}"
        high = f"{self.high_s / div:.1f} {unit}"
        parts = ", ".join(
            f"{name} {value / div:.2f} {unit}"
            for name, value in (
                ("fixed", self.fixed_s),
                ("network", self.network_s),
                ("loss", self.loss_s),
                ("setup", self.setup_s),
            )
        )
        return f"{self.trials} trials, ≈ {total} ({low}–{high}): {parts}"


def _duration_unit(seconds: float) -> tuple[str, float]:
    if seconds >= 3600:
        return "h", 3600.0
    if seconds >= 90:
        return "min", 60.0
    return "s", 1.0


@dataclass(frozen=True, slots=True)
class CellProfile:
    """Per-(kex, cert, depth) shape of a loss-free handshake used by the duration model."""

    data_frames: int
    server_flight_bytes: int
    crypto_s: float = 0.002


def _default_cell(kex: str, cert: str, depth: int) -> CellProfile:
    base_frames = {"classical": 7, "hybrid": 9, "pq_only": 9, "pq_only_1024": 10, "pq_only_512": 9, "hybrid_p256": 9}.get(kex, 9)
    base_flight = {"classical": 1300, "hybrid": 2400, "pq_only": 2400, "pq_only_1024": 2900, "pq_only_512": 2100,
                   "hybrid_p256": 2450}.get(kex, 2400)
    if cert == "mldsa44":
        # ML-DSA-44: ~5.5 KB and ~3 payload segments more per certificate (signature + public key)
        return CellProfile(base_frames + 3 * depth, base_flight + 5500 * depth, 0.003)
    extra_bytes = 600 * (depth - 1)  # one ECDSA P-256 certificate ≈ 0.6 KB
    return CellProfile(base_frames + math.ceil(extra_bytes / MSS), base_flight + extra_bytes)


DEFAULT_CELL_PROFILES: Final[Mapping[tuple[str, str, int], CellProfile]] = MappingProxyType(
    {
        (kex.value, cert.value, depth): _default_cell(kex.value, cert.value, depth)
        for kex in KexConfig
        for cert in CertProfile
        for depth in (1, 2, 3)
    }
)


def trial_seconds(
    rtt_ms: float, loss_pct: float, cell: CellProfile, fixed_s: float, mtu: int = SUPPORTED_MTU
) -> dict[str, float]:
    """pcap-analysis.md §7.2: ``fixed + network + loss`` seconds for one trial.

    ``mtu`` sizes the MSS: a smaller MTU means more segments per flight, hence a larger initial
    window cost and more frames exposed to loss, so the estimate must not assume Ethernet.
    """
    rtt, p = rtt_ms / 1000.0, loss_pct / 100.0
    mss = effective_mss(mtu)
    extra_rtts = max(0, math.ceil(cell.server_flight_bytes / (IW_SEGMENTS * mss)) - 1)
    # frames scale with the MSS: a flight that needed `data_frames` at MSS 1448 needs more below it
    cell = CellProfile(
        max(cell.data_frames, math.ceil(cell.data_frames * MSS / mss)), cell.server_flight_bytes, cell.crypto_s
    )
    t_net = rtt + rtt * (1 + extra_rtts) + rtt / 2 + cell.crypto_s
    t_rec = rtt + max(rtt / 2, RTO_MIN_S)
    t_loss = p * (2 * SYN_RTO_S + cell.data_frames * t_rec)
    return {"fixed": fixed_s, "network": t_net, "loss": t_loss}


def server_initcwnd_for(trial: TrialConfig, config: SweepConfig) -> int | None:
    """The route ``initcwnd`` the orchestrator installs on the server for ``trial`` (DESIGN.md §13.48).

    ``None`` on every arm that is not an ``iw_fit`` arm (the route keeps the kernel default, 10).  On
    an ``iw_fit`` arm: ``max(10, ceil(first_flight_bytes / MSS) + 1)``, so the whole flight leaves in
    one burst, and the window is never LOWERED below the default (a flight that already fits in 10
    segments gets exactly the control's window).
    """
    if not trial.recovery_arm.fits_server_iw:
        return None
    key = f"{trial.kex_config.value}|{trial.cert_profile.value}|{trial.chain_depth}"
    flight = dict(config.iw_fit_flight_bytes).get(key)
    if flight is None:
        cell = DEFAULT_CELL_PROFILES.get((trial.kex_config.value, trial.cert_profile.value, trial.chain_depth))
        flight = (cell or _default_cell(trial.kex_config.value, trial.cert_profile.value, trial.chain_depth)).server_flight_bytes
    return max(DEFAULT_INITCWND, math.ceil(flight / effective_mss(trial.profile.mtu)) + 1)


# ------------------------------------------------------------------------ planner


class SweepPlanner:
    """Builds the shuffled trial list and estimates its duration (pure functions of config + seed)."""

    def __init__(self, config: SweepConfig, available_kex: Collection[str], available_certs: Collection[str]) -> None:
        self._config = config
        avail_kex = {str(k) for k in available_kex}
        avail_cert = {str(c) for c in available_certs}
        self.dropped_kex: tuple[KexConfig, ...] = tuple(k for k in config.kex_configs if k.value not in avail_kex)
        self.dropped_certs: tuple[CertProfile, ...] = tuple(c for c in config.cert_profiles if c.value not in avail_cert)
        self._kex: tuple[KexConfig, ...] = tuple(k for k in config.kex_configs if k.value in avail_kex)
        self._certs: tuple[CertProfile, ...] = tuple(c for c in config.cert_profiles if c.value in avail_cert)
        for kex in self.dropped_kex:
            _LOG.warning("kex config %r is not available in this provider build; dropped from the grid", kex.value)
        for cert in self.dropped_certs:
            _LOG.warning("certificate profile %r is not available; dropped from the grid", cert.value)
        if not self._kex:
            _LOG.error("no requested kex config is available: %s", [k.value for k in config.kex_configs])
        if not self._certs:
            _LOG.error("no requested cert profile is available: %s", [c.value for c in config.cert_profiles])
        self.seed_used: int | None = None

    @property
    def config(self) -> SweepConfig:
        """The configuration this planner was built from."""
        return self._config

    @property
    def kex_configs(self) -> tuple[KexConfig, ...]:
        """Kex configs that survived the availability filter (config order)."""
        return self._kex

    @property
    def cert_profiles(self) -> tuple[CertProfile, ...]:
        """Cert profiles that survived the availability filter (config order)."""
        return self._certs

    def dropped_note(self) -> str:
        """One line describing what the availability filter removed ('' when nothing)."""
        parts: list[str] = []
        if self.dropped_kex:
            parts.append("unavailable kex dropped: " + ", ".join(k.value for k in self.dropped_kex))
        if self.dropped_certs:
            parts.append("unavailable cert profiles dropped: " + ", ".join(c.value for c in self.dropped_certs))
        return "; ".join(parts)

    def cells(self) -> list[tuple[NetworkProfile, KexConfig, CertProfile, int, RecoveryArm]]:
        """Cross product profile × kex × cert × depth × recovery arm in config order (no repetitions)."""
        return [
            (profile, kex, cert, depth, arm)
            for profile in self._config.profiles()
            for kex in self._kex
            for cert in self._certs
            for depth in self._config.chain_depths
            for arm in self._config.recovery_arms
        ]

    def plan(self, seed: int | None) -> list[TrialConfig]:
        """The execution-ordered trial list (fixed algorithm, DESIGN.md §8.3).

        ``rng = Random(seed)``; every profile's ``cells × repetitions`` list is
        shuffled (profiles in config order), then the profile block order is
        ``rng.sample``d; ``repetition_index`` is assigned per cell in execution
        order and ``is_warmup = repetition_index < warmup``.
        """
        if seed is None:
            seed = random.SystemRandom().randrange(2**31)
        self.seed_used = int(seed)
        rng = random.Random(self.seed_used)
        cfg = self._config
        profiles = cfg.profiles()

        # With ``waves`` > 1 every wave is a complete pass (one block per profile, each holding
        # repetitions // waves of every cell), so stopping between waves leaves balanced data.  For
        # waves == 1 the RNG calls below are exactly the original single-pass sequence.
        per_wave = cfg.repetitions // cfg.waves
        blocks: list[list[tuple[NetworkProfile, KexConfig, CertProfile, int, RecoveryArm]]] = []
        order: list[int] = []
        for _wave in range(cfg.waves):
            first = len(blocks)
            for profile in profiles:
                # The arms are INTERLEAVED inside a profile block, not run one after the other: the
                # block is shuffled as a whole, so machine drift over the block's wall-clock cannot
                # land on one arm and not the other.  That interleaving is the point of the design.
                block = [
                    (profile, kex, cert, depth, arm)
                    for kex in self._kex
                    for cert in self._certs
                    for depth in cfg.chain_depths
                    for arm in cfg.recovery_arms
                    for _ in range(per_wave)
                ]
                rng.shuffle(block)
                blocks.append(block)
            order.extend(first + i for i in rng.sample(range(len(profiles)), len(profiles)))

        counters: dict[tuple[str, str, str, int, str], int] = {}
        plan: list[TrialConfig] = []
        for block_index in order:
            for profile, kex, cert, depth, arm in blocks[block_index]:
                key = (profile.profile_id, kex.value, cert.value, depth, arm.value)
                idx = counters.get(key, 0)
                counters[key] = idx + 1
                plan.append(
                    TrialConfig(
                        profile=profile,
                        kex_config=kex,
                        cert_profile=cert,
                        chain_depth=depth,
                        recovery_arm=arm,
                        repetition_index=idx,
                        is_warmup=idx < cfg.warmup,
                        # per-trial "run tcpdump" decision; the packets-table opt-in stays on SweepConfig
                        capture_packets=cfg.pcap,
                    )
                )
        return plan

    def estimate_duration(
        self,
        plan: Sequence[TrialConfig],
        per_trial_overhead_s: float = 0.40,
        cell_profiles: Mapping[tuple[str, str, int], CellProfile] | None = None,
    ) -> DurationEstimate:
        """Wall-clock model of pcap-analysis.md §7.1 over the given plan."""
        cells = dict(DEFAULT_CELL_PROFILES)
        if cell_profiles:
            cells.update(cell_profiles)
        fixed = network = loss = 0.0
        block_profiles: list[NetworkProfile] = []  # one entry per netem block (consecutive profile run)
        for trial in plan:
            key = (trial.kex_config.value, trial.cert_profile.value, trial.chain_depth)
            cell = cells.get(key) or _default_cell(*key)
            parts = trial_seconds(
                trial.profile.latency_ms, trial.profile.loss_pct, cell, per_trial_overhead_s, trial.profile.mtu
            )
            fixed += parts["fixed"]
            network += parts["network"]
            loss += parts["loss"]
            if not block_profiles or block_profiles[-1].profile_id != trial.profile.profile_id:
                block_profiles.append(trial.profile)
        setup = 0.0
        for profile in block_profiles:
            rtt_s = profile.latency_ms / 1000.0
            n_ping = RttVerifier.ping_count(profile.loss_pct)
            setup += NETEM_SETUP_S + n_ping * PING_INTERVAL_S + rtt_s + 0.2
            if self._config.loss_probe and profile.loss_pct > 0:
                # NOT count * interval: ping does not honour -i once replies are in flight (see
                # netns._PING_SEND_OVERHEAD_S), so the probe runs to its hard -w deadline, which is
                # both the honest estimate and the worst case.
                setup += RttVerifier.LOSS_PROBE_DEADLINE_S + 0.2
        total = fixed + network + loss + setup
        return DurationEstimate(
            trials=len(plan),
            seconds=total,
            low_s=0.85 * total,
            high_s=1.5 * total,
            fixed_s=fixed,
            network_s=network,
            loss_s=loss,
            setup_s=setup,
            per_trial_overhead_s=per_trial_overhead_s,
        )

    @staticmethod
    def load_calibration(path: Path) -> tuple[float, dict[tuple[str, str, int], CellProfile]] | None:
        """Read ``<db>.calibration.json`` (``{"fixed_s", "cells": {"kex|cert|depth": {...}}}``); None if absent/invalid."""
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _LOG.debug("no calibration at %s: %s", path, exc)
            return None
        if not isinstance(data, dict) or "fixed_s" not in data:
            return None
        try:
            fixed_s = float(data["fixed_s"])
            cells: dict[tuple[str, str, int], CellProfile] = {}
            for key, value in (data.get("cells") or {}).items():
                kex, cert, depth = str(key).split("|")
                cells[(kex, cert, int(depth))] = CellProfile(
                    data_frames=int(value["data_frames"]),
                    server_flight_bytes=int(value["server_flight_bytes"]),
                    crypto_s=float(value.get("crypto_s", 0.002)),
                )
        except (KeyError, TypeError, ValueError) as exc:
            _LOG.warning("calibration file %s is malformed: %s", path, exc)
            return None
        return fixed_s, cells


# ----------------------------------------------------------------------- executor


@dataclass(frozen=True, slots=True)
class SweepResult:
    """Counts of one `SweepExecutor.execute` call."""

    run_id: int
    executed: int
    skipped: int
    failed: int
    aborted_reason: str | None


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _fmt_eta(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 90:
        return f"{seconds:.0f} s"
    if seconds < 5400:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.2f} h"


class SweepExecutor:
    """Executes a plan inside one namespace pair, one netem configuration per profile block."""

    def __init__(
        self,
        repository: ResultRepository,
        trial_runner_factory: Callable[[NamespaceManager], TrialRunner],
        namespace_factory: Callable[[], NamespaceManager],
        netem_factory: Callable[[NamespaceManager, NetworkProfile], NetemController],
        rtt_verifier_factory: Callable[[NamespaceManager], RttVerifier],
        *,
        config: SweepConfig,
        environment: EnvironmentInfo,
        pcap_dir: Path,
        progress: Callable[[str], None] | None = None,
        max_consecutive_config_failures: int = 3,
        capture_failure_abort_fraction: float = 0.05,
        on_trial_stored: Callable[[Path], None] | None = None,
        tc_factory: Callable[[NamespaceManager], TcPrograms] | None = None,
        competing_factory: Callable[[NamespaceManager, NetworkProfile], Any] | None = None,
    ) -> None:
        self._repository = repository
        self._trial_runner_factory = trial_runner_factory
        self._namespace_factory = namespace_factory
        self._netem_factory = netem_factory
        self._rtt_verifier_factory = rtt_verifier_factory
        self._config = config
        self._environment = environment
        self._pcap_dir = Path(pcap_dir)
        self._progress = progress if progress is not None else (lambda msg: _LOG.info("%s", msg))
        self._max_config_failures = int(max_consecutive_config_failures)
        self._capture_abort_fraction = float(capture_failure_abort_fraction)
        self._on_trial_stored = on_trial_stored
        self._tc_factory = tc_factory
        self._competing_factory = competing_factory
        self._competing_pre: dict[str, Any] = {}
        self._clock = time.monotonic

    def execute(self, plan: Sequence[TrialConfig], run_id: int, *, resume: bool = False) -> SweepResult:
        """Run (or resume) the plan for ``run_id``; raises `SweepAborted` after teardown + ``finish_run('aborted')``."""
        done = set(self._repository.completed_trial_keys(run_id)) if resume else set()
        if resume:
            self._repository.reopen_run(run_id)
            _LOG.info("resuming run %d: %d trials already stored", run_id, len(done))
            if self._config.capture_packets:
                self._warn_packet_orphans(run_id)
        state = _ExecState(total=len(plan), started=self._clock())
        self._pcap_dir.mkdir(parents=True, exist_ok=True)
        # A resumed process is cold again (page cache, certificate files, binary): the first block
        # with pending trials re-runs `warmup` discarded handshakes before its measured trials.
        prewarm = resume
        try:
            with self._namespace_factory() as ns, self._tc_programs(ns) as tc:
                for profile, block in self._blocks(plan):
                    pending = [(index, trial) for index, trial in block if trial.trial_key not in done]
                    state.skipped += len(block) - len(pending)
                    if not pending:
                        _LOG.info("profile %s: all %d trials already stored, skipping", profile.label(), len(block))
                        continue
                    self._run_block(ns, profile, pending, run_id, state, prewarm=prewarm, tc=tc)
                    prewarm = False
        except SweepAborted as exc:
            reason = exc.reason
            _LOG.error("sweep aborted: %s", reason)
            self._repository.finish_run(run_id, status="aborted", notes_append=f"aborted: {reason}")
            exc.result = SweepResult(run_id, state.executed, state.skipped, state.failed, reason)
            raise
        except BaseException as exc:
            reason = f"{type(exc).__name__}: {exc}"
            _LOG.error("sweep interrupted: %s", reason)
            try:
                self._repository.finish_run(run_id, status="aborted", notes_append=f"aborted: {reason}")
            except Exception:  # noqa: BLE001 - do not mask the original failure
                _LOG.exception("could not mark run %d aborted", run_id)
            raise
        self._repository.finish_run(run_id, status="finished")
        return SweepResult(run_id, state.executed, state.skipped, state.failed, None)

    # ---------------------------------------------------------------- internals

    def _tc_programs(self, ns: NamespaceManager) -> contextlib.AbstractContextManager[TcPrograms | None]:
        """The tc programs for this namespace pair, attached once for the whole sweep -- or nothing.

        Only a sweep with an ``ack_hold`` arm or a forced-drop cell attaches them; any other sweep
        runs exactly the qdisc path it always ran (DESIGN.md §13.40).
        """
        if not self._config.needs_tc_programs:
            return contextlib.nullcontext(None)
        if self._tc_factory is None:
            raise SweepAborted("TC_PROGRAMS_UNAVAILABLE: the config needs the tc programs (ack_hold arm or "
                               "drop_targets) but the executor was built without a tc factory")
        return self._tc_factory(ns)

    @staticmethod
    def _blocks(plan: Sequence[TrialConfig]) -> Iterable[tuple[NetworkProfile, list[tuple[int, TrialConfig]]]]:
        """Consecutive runs of the same profile, each with the trials' global plan indices."""
        indexed = list(enumerate(plan))
        for _, group in itertools.groupby(indexed, key=lambda item: item[1].profile.profile_id):
            items = list(group)
            yield items[0][1].profile, items

    def _run_block(
        self,
        ns: NamespaceManager,
        profile: NetworkProfile,
        pending: list[tuple[int, TrialConfig]],
        run_id: int,
        state: _ExecState,
        *,
        prewarm: bool = False,
        tc: TcPrograms | None = None,
    ) -> None:
        cfg = self._config
        # The MTU is a sweep axis, and `profile_id` includes it, so a block boundary is also an MTU
        # boundary.  Apply it BEFORE netem is attached: `set_mtu` verifies the read-back with
        # `NamespaceManager.verify()`, which insists on `qdisc == noqueue`.
        applied_mtu = ns.set_mtu(profile.mtu)
        if applied_mtu != profile.mtu:  # pragma: no cover - set_mtu raises rather than returning wrong
            raise SweepAborted(f"MTU_NOT_APPLIED {profile.label()}: veths carry {applied_mtu}, want {profile.mtu}")
        # Namespace sysctl overrides (ablation / safety cells, DESIGN.md §13.39): re-applied and READ
        # BACK at every block boundary, so each block proves its own setting; the read-back is what
        # every trial of the block stores.  No command at all when the sweep sets none.
        sysctls = self._apply_sysctl_overrides(ns, profile)
        with self._netem_factory(ns, profile) as netem, contextlib.ExitStack() as stack:
            verifier = self._rtt_verifier_factory(ns)
            # Two ping-based checks with deliberately different failure policies.  The RTT check is
            # load-bearing: a wrong delay invalidates every number in the block, so it still aborts.
            # The loss probe is a cross-check of netem's own (exact) drop counters, so losing it on
            # one block is not worth throwing away a three-hour run — it degrades to NULL + a reason.
            try:
                verdict = verifier.verify(
                    netem.configured_rtt_ms,
                    cfg.rtt_tolerance,
                    per_direction_jitter_ms=profile.per_direction_jitter_ms,
                    count=RttVerifier.ping_count(profile.loss_pct),
                )
            except PqbenchError as exc:
                # ping could not even run (exit 2, timeout, not root): the emulation cannot be trusted
                raise SweepAborted(f"RTT_VERIFICATION_ERROR {profile.label()}: {exc}") from exc
            loss_probe, loss_probe_error = self._loss_probe(verifier, profile)
            verification_id = self._repository.insert_profile_verification(
                build_profile_verification(
                    run_id, profile, verdict, loss_probe, netem.describe(), loss_probe_error=loss_probe_error
                )
            )
            _LOG.info(
                "profile %s: configured RTT %.1f ms, measured median %.2f ms p95 %.2f max %.2f (%d/%d replies) -> %s",
                profile.label(), verdict.configured_rtt_ms, verdict.measured.median_ms,
                verdict.measured.p95_ms, verdict.measured.max_ms, verdict.measured.received, verdict.measured.transmitted, "ok" if verdict.ok else "OUT OF TOLERANCE",
            )
            if not verdict.ok:
                raise SweepAborted(f"RTT_OUT_OF_TOLERANCE {profile.label()}: {verdict.reason}")

            # The bottleneck condition (DESIGN.md §13.50): the RTT check above ran on the IDLE bottleneck (it
            # must still measure the configured RTT); only now does the competing flow start, and the queue
            # is checked to really fill.  It is stopped (and its goodput stored) before netem is removed.
            flow = self._start_competing(ns, profile, verifier, netem, verification_id, stack)

            runner = self._trial_runner_factory(ns)
            if prewarm:
                self._prewarm(ns, runner, pending, run_id, state, netem.configured_rtt_ms, tc=tc)
            for index, trial in pending:
                self._flush_metrics(ns)
                server_iw = self._set_server_iw(ns, trial)
                self._tc_arm(tc, trial)
                before = self._counters(netem)
                mark0 = self._competing_mark(flow)
                outcome = self._run_one(runner, trial, index, netem.configured_rtt_ms)
                mark1 = self._competing_mark(flow)
                after = self._counters(netem)
                tc_stats = self._tc_collect(tc)
                row = build_trial(run_id, trial, outcome, verdict, before, after, sysctls=sysctls,
                                  tc_stats=tc_stats, server_initcwnd=server_iw,
                                  competing=(mark1.bytes - mark0.bytes, mark1.t_ns - mark0.t_ns)
                                  if flow is not None else None)
                records = self._packet_records(outcome, trial)
                self._store(row, records)
                state.executed += 1
                if not outcome.success:
                    state.failed += 1
                if not self._config.pcap_retain and outcome.pcap_path is not None:
                    self._discard_pcap(outcome.pcap_path)
                    outcome = dataclasses.replace(outcome, pcap_path=None)
                self._adopt_outputs(outcome, state)

                if trial.capture_packets:  # a capture was attempted for this trial
                    state.captured += 1
                    if not (row.capture_ok or False):
                        state.capture_failures += 1
                if outcome.error_kind == "config":
                    state.consecutive_config_failures += 1
                else:
                    state.consecutive_config_failures = 0
                self._report(state, index, trial, outcome, verdict)
                if state.consecutive_config_failures >= self._max_config_failures:
                    raise SweepAborted(
                        f"CONFIG_FAILURES: {state.consecutive_config_failures} consecutive configuration errors "
                        f"(last: {outcome.error_message})"
                    )
                if (
                    state.captured >= MIN_TRIALS_FOR_CAPTURE_FRACTION
                    and state.capture_failures / state.captured > self._capture_abort_fraction
                ):
                    raise SweepAborted(
                        f"CAPTURE_FAILURES: {state.capture_failures}/{state.captured} captures unusable "
                        f"(> {self._capture_abort_fraction:.0%}; last profile {profile.label()})"
                    )

    @staticmethod
    def _competing_mark(flow: Any) -> Any:
        if flow is None:
            return None
        try:
            return flow.mark()
        except Exception as exc:  # noqa: BLE001
            raise SweepAborted(f"COMPETING_FLOW_FAILED: {type(exc).__name__}: {exc}") from exc

    def _start_competing(self, ns: NamespaceManager, profile: NetworkProfile, verifier: RttVerifier,
                         netem: NetemController, verification_id: int, stack: contextlib.ExitStack) -> Any:
        """Start the block's competing flow (``None`` for a profile without one) and register its teardown.

        After the warm-up the queue is probed: a ping under load, whose median RTT must exceed the idle RTT by a
        fraction of the queue's full drain time, or the block records ``queue_fill_ok = false``.  The stop callback
        stores goodput, the bottleneck's counters (start to end) and the probe under ``netem_json["competing"]``.
        """
        if profile.competing_flows <= 0:
            return None
        if self._competing_factory is None:
            raise SweepAborted("COMPETING_UNAVAILABLE: the profile has a competing flow but the executor was "
                               "built without a competing_factory")
        flow = self._competing_factory(ns, profile)
        try:
            flow.start()
        except Exception as exc:  # noqa: BLE001
            raise SweepAborted(f"COMPETING_FLOW_FAILED: {type(exc).__name__}: {exc}") from exc
        stack.callback(self._stop_competing, flow, profile, netem, verification_id)
        time.sleep(flow.warmup_s)
        stats0 = netem.bottleneck_stats()
        probe: dict[str, Any] = {}
        try:
            full_drain_ms = 1000.0 * (profile.bottleneck_queue_bytes or 0) / ((profile.bottleneck_mbit or 1.0) * 125_000.0)
            loaded = verifier.measure(count=12, interval_s=0.25,
                                      expected_rtt_ms=netem.configured_rtt_ms + full_drain_ms)
            inflation = loaded.median_ms - netem.configured_rtt_ms
            probe = {"loaded_rtt_median_ms": _nan_none(loaded.median_ms), "loaded_rtt_p95_ms": _nan_none(loaded.p95_ms),
                     "loaded_rtt_max_ms": _nan_none(loaded.max_ms), "loaded_replies": loaded.received,
                     "loaded_sent": loaded.transmitted, "inflation_ms": _nan_none(inflation),
                     "full_queue_delay_ms": full_drain_ms,
                     "queue_fill_ok": bool(inflation >= QUEUE_FILL_MIN_FRACTION * full_drain_ms)}
        except PqbenchError as exc:
            probe = {"probe_error": f"{type(exc).__name__}: {exc}", "queue_fill_ok": False}
        if not probe.get("queue_fill_ok"):
            _LOG.warning("profile %s: the bottleneck queue did not visibly fill under the competing flow (%s)",
                         profile.label(), probe)
        self._competing_pre = {"stats_start": stats0, "probe": probe}
        flow.begin_window()
        return flow

    def _stop_competing(self, flow: Any, profile: NetworkProfile, netem: NetemController,
                        verification_id: int) -> None:
        pre = self._competing_pre
        try:
            stats1 = netem.bottleneck_stats()
        except Exception:  # noqa: BLE001
            stats1 = None
        try:
            result = flow.stop().to_dict()
        except Exception as exc:  # noqa: BLE001 - the block is over; record, do not mask a running error
            result = {"error": f"{type(exc).__name__}: {exc}"}
        stats0 = pre.get("stats_start")
        delta = ({k: stats1[k] - stats0[k] for k in ("packets", "bytes", "drops", "overlimits")}
                 if stats0 and stats1 else None)
        try:
            self._repository.merge_verification_json(
                verification_id, "competing", {**result, **pre.get("probe", {}), "bottleneck_delta": delta,
                                               "bottleneck_end": stats1})
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("could not store the competing-flow result of %s: %s", profile.label(), exc)

    def _apply_sysctl_overrides(self, ns: NamespaceManager, profile: NetworkProfile) -> tuple[str | None, str | None]:
        """Apply the configured client/server sysctl overrides; the read-backs as canonical JSON (or ``None``)."""
        out: list[str | None] = []
        for ns_name, settings in ((ns.client_ns, self._config.client_sysctls), (ns.server_ns, self._config.server_sysctls)):
            if not settings:
                out.append(None)
                continue
            try:
                values = ns.apply_sysctl_overrides(ns_name, settings)
            except PqbenchError as exc:
                raise SweepAborted(f"SYSCTL_OVERRIDE_FAILED {profile.label()}: {exc}") from exc
            out.append(json.dumps(values, sort_keys=True, separators=(",", ":")))
        return out[0], out[1]

    def _loss_probe(self, verifier: RttVerifier, profile: NetworkProfile) -> tuple[RttMeasurement | None, str | None]:
        """``(measurement, None)``, ``(None, None)`` when no probe is due, or ``(None, reason)`` when it failed.

        Never raises.  The probe only cross-checks netem's loss (whose own ``tc -s`` drop counters are
        exact and already stored per trial as ``netem_drops_c2s`` / ``netem_drops_s2c``), so a probe
        that times out at the subprocess level or prints unparsable output must not abort the sweep
        the way it did before DESIGN §13 decision #30: the row keeps NULL ``loss_probe_*`` columns and
        the reason is recorded on the verification row, a warning is logged, and the block proceeds.
        """
        if not (self._config.loss_probe and profile.loss_pct > 0):
            return None, None
        try:
            return verifier.measure_loss(), None
        except PqbenchError as exc:
            reason = f"{type(exc).__name__}: {exc}"
            _LOG.warning(
                "profile %s: %s (%s) — the block continues without the loss cross-check; netem's own "
                "drop counters are unaffected",
                profile.label(), LOSS_PROBE_UNAVAILABLE, reason,
            )
            self._progress(f"profile {profile.label()}: {LOSS_PROBE_UNAVAILABLE} ({reason}); continuing")
            return None, reason

    def _run_one(self, runner: TrialRunner, trial: TrialConfig, index: int, rtt_ms: float) -> TrialOutcome:
        """Per-trial failure isolation: a runner bug becomes a failed row, not a dead sweep."""
        started = _now_iso()
        t0 = self._clock()
        try:
            return runner.run(trial, capture_packets=trial.capture_packets, trial_index=index, configured_rtt_ms=rtt_ms)
        except Exception as exc:  # noqa: BLE001
            _LOG.exception("trial %d: TrialRunner raised", index)
            return TrialOutcome(
                config=trial, success=False, error_kind="runner_error", error_message=f"{type(exc).__name__}: {exc}",
                server_port=None, client_port=None, client=None, server=None, client_exit_code=None,
                server_exit_code=None, client_stderr="", server_stderr="", capture=None, capture_stats=None,
                capture_anomalies=(), pcap_path=None, netem_before=None, netem_after=None, started_at=started,
                wall_clock_ns=int((self._clock() - t0) * 1e9),
            )

    def _prewarm(
        self,
        ns: NamespaceManager,
        runner: TrialRunner,
        pending: list[tuple[int, TrialConfig]],
        run_id: int,
        state: _ExecState,
        rtt_ms: float,
        *,
        tc: TcPrograms | None = None,
    ) -> None:
        """Resume only: run the first ``warmup`` pending trials once more, discarded.

        The plan's ``is_warmup`` flags were consumed by the original process; after a crash or
        ``wsl --shutdown`` the page cache, certificate files and binary are cold again and the first
        handshakes would otherwise land in the analysed set (SPEC §4.3). The exact configs about to
        be measured are warmed (same kex / cert / depth code paths), nothing is stored and the
        counters are untouched; only a ``config`` failure still counts towards the CONFIG_FAILURES
        abort so a broken binary is caught before any measured trial.
        """
        n = min(self._config.warmup, len(pending))
        if n == 0:
            return
        first_index = pending[0][0]
        _LOG.info("resume: %d discarded warm-up handshake(s) before plan index %d", n, first_index)
        for index, trial in pending[:n]:
            self._flush_metrics(ns)
            self._set_server_iw(ns, trial)
            self._tc_arm(tc, trial)
            outcome = self._run_one(runner, dataclasses.replace(trial, capture_packets=False), index, rtt_ms)
            self._tc_collect(tc)
            if outcome.error_kind == "config":
                state.consecutive_config_failures += 1
                if state.consecutive_config_failures >= self._max_config_failures:
                    raise SweepAborted(
                        f"CONFIG_FAILURES: {state.consecutive_config_failures} consecutive configuration errors "
                        f"during the resume warm-up (last: {outcome.error_message})"
                    )
            else:
                state.consecutive_config_failures = 0
        self._append_run_note(run_id, f"resumed {_now_iso()}: {n} discarded warm-up handshake(s) before plan index {first_index}")

    def _packet_records(self, outcome: TrialOutcome, trial: TrialConfig) -> list[PacketRecord]:
        """Rows for the ``packets`` table — only for the SPEC §4.4 opt-in (``SweepConfig.capture_packets``).

        ``trial_id`` is a placeholder: the row does not exist yet and `ResultRepository.insert_packets`
        re-parents every record onto the id it is given.
        """
        if not (self._config.capture_packets and trial.capture_packets and outcome.capture is not None):
            return []
        return [
            PacketRecord(
                packet_id=None, trial_id=0, sequence=p.sequence, direction=p.direction,
                size_bytes=p.size_bytes, timestamp_ns=p.timestamp_ns, is_retransmit=p.is_retransmit,
                payload_len=p.payload_len, tcp_flags=p.tcp_flags, rel_seq=p.rel_seq,
                is_out_of_order=p.is_out_of_order, is_dup_ack=p.is_dup_ack,
            )
            for p in outcome.capture.packets
        ]

    def _store(self, row: Trial, records: Sequence[PacketRecord]) -> int:
        """Commit the trial row and, immediately after, its packets rows (nothing runs in between).

        These are two consecutive commits: a crash exactly between them leaves a stored trial
        (treated as complete by ``--resume``) without its packets rows; `_warn_packet_orphans`
        reports such trials on resume so the retained pcap can be re-parsed. Collapsing both into
        one transaction needs a repository method (``insert_trial_with_packets``, see
        IMPLEMENTATION-NOTES) — this is the only call site to change once it exists.
        """
        trial_id = self._repository.insert_trial(row)
        if records:
            self._repository.insert_packets(trial_id, records)
        return trial_id

    @staticmethod
    def _discard_pcap(path: Path) -> None:
        """``pcap_retain: false``: delete an analysed pcap (its columns are already committed)."""
        try:
            Path(path).unlink(missing_ok=True)
        except OSError as exc:
            _LOG.warning("could not delete pcap %s: %s", path, exc)

    def _adopt_outputs(self, outcome: TrialOutcome, state: _ExecState) -> None:
        """Ownership hook: the database once, then every pcap file (order relative to the commit is irrelevant)."""
        if self._on_trial_stored is None:
            return
        if not state.db_adopted:
            db_path = getattr(self._repository, "path", None)
            if isinstance(db_path, (str, Path)) and str(db_path) != ":memory:":
                self._safe_hook(Path(db_path))
            state.db_adopted = True
        if outcome.pcap_path is not None:
            self._safe_hook(outcome.pcap_path)

    def _warn_packet_orphans(self, run_id: int) -> None:
        """Resume: report captured trials whose ``packets`` rows never got committed (crash between the two commits)."""
        orphans: list[int] = []
        for trial in self._repository.fetch_trials(run_id, include_warmup=True):
            if trial.trial_id is None or not trial.capture_ok:
                continue
            if (trial.packet_count_c2s or 0) + (trial.packet_count_s2c or 0) == 0:
                continue  # a legitimately empty capture stores no packets rows
            if self._repository.count_packets(trial.trial_id) == 0:
                orphans.append(trial.trial_id)
        if not orphans:
            return
        shown = ", ".join(str(i) for i in orphans[:20]) + (" ..." if len(orphans) > 20 else "")
        _LOG.warning(
            "resume: %d captured trial(s) have no packets rows (interrupted before the packets commit): trial_id %s; "
            "their pcaps are retained (trials.pcap_path) and can be re-parsed",
            len(orphans), shown,
        )
        self._append_run_note(run_id, f"resumed {_now_iso()}: {len(orphans)} captured trial(s) without packets rows: {shown}")

    def _append_run_note(self, run_id: int, line: str) -> None:
        try:
            notes = self._repository.get_run(run_id).notes
            self._repository.update_run_notes(run_id, f"{notes}\n{line}" if notes else line)
        except PqbenchError as exc:
            _LOG.warning("could not append to run %d notes (%r): %s", run_id, line, exc)

    def _safe_hook(self, path: Path) -> None:
        assert self._on_trial_stored is not None
        try:
            self._on_trial_stored(path)
        except Exception:  # noqa: BLE001
            _LOG.warning("on_trial_stored hook failed for %s", path, exc_info=True)

    @staticmethod
    def _flush_metrics(ns: NamespaceManager) -> None:
        try:
            ns.flush_tcp_metrics()
        except Exception as exc:  # noqa: BLE001 - best effort state reset
            _LOG.warning("tcp_metrics flush failed: %s", exc)

    def _set_server_iw(self, ns: NamespaceManager, trial: TrialConfig) -> int | None:
        """Install ``trial``'s server route initcwnd and return the READ-BACK (``None``: sweep has no iw arm).

        In a sweep that contains an ``iw_fit`` arm EVERY trial re-installs the route (the non-iw arms
        with no metric, so they run the kernel default of 10): the setting is per trial, never left
        over from the previous one.  A failure ABORTS -- a trial that silently ran with the wrong
        window would be stored as if it had not.
        """
        if not any(a.fits_server_iw for a in self._config.recovery_arms):
            return None
        want = server_initcwnd_for(trial, self._config)
        try:
            return ns.set_server_initcwnd(want)
        except Exception as exc:  # noqa: BLE001
            raise SweepAborted(f"SERVER_INITCWND_FAILED: {type(exc).__name__}: {exc}") from exc

    @staticmethod
    def _tc_arm(tc: TcPrograms | None, trial: TrialConfig) -> None:
        """Switch the tc programs to ``trial``'s config.  A failure ABORTS: a trial whose forced drop
        or withholding silently did not run would be stored as if it had."""
        if tc is None:
            return
        try:
            tc.arm(trial)
        except Exception as exc:  # noqa: BLE001
            raise SweepAborted(f"TC_PROGRAMS_ARM_FAILED: {type(exc).__name__}: {exc}") from exc

    @staticmethod
    def _tc_collect(tc: TcPrograms | None) -> TcTrialStats | None:
        if tc is None:
            return None
        try:
            return tc.collect()
        except Exception as exc:  # noqa: BLE001
            raise SweepAborted(f"TC_PROGRAMS_READ_FAILED: {type(exc).__name__}: {exc}") from exc

    @staticmethod
    def _counters(netem: NetemController) -> tuple[NetemCounters, NetemCounters] | None:
        try:
            return netem.read_counters()
        except Exception as exc:  # noqa: BLE001
            _LOG.warning("netem counters unreadable: %s", exc)
            return None

    def _report(self, state: _ExecState, index: int, trial: TrialConfig, outcome: TrialOutcome, verdict: RttVerdict) -> None:
        elapsed = self._clock() - state.started
        done = state.executed + state.skipped
        remaining = max(0, state.total - done)
        per_trial = elapsed / state.executed if state.executed else 0.0
        eta = per_trial * remaining
        status = "ok" if outcome.success else f"FAIL[{outcome.error_kind}]"
        handshake = ""
        if outcome.client is not None and outcome.client.handshake_ns is not None:
            handshake = f" hs={outcome.client.handshake_ns / 1e6:.2f}ms"
        self._progress(
            f"[{done}/{state.total}] #{index} {trial.profile.label()} {trial.kex_config.value}/{trial.cert_profile.value}"
            f"/d{trial.chain_depth} rep {trial.repetition_index}{' warmup' if trial.is_warmup else ''} {status}{handshake}"
            f" | rtt {verdict.measured.median_ms:.1f}ms | {outcome.wall_clock_ns / 1e9:.2f}s"
            f" | elapsed {_fmt_eta(elapsed)} | ETA {_fmt_eta(eta)}"
        )


@dataclass(slots=True)
class _ExecState:
    """Mutable bookkeeping of one `execute` call (private; never leaves the executor)."""

    total: int
    started: float
    executed: int = 0
    skipped: int = 0
    failed: int = 0
    consecutive_config_failures: int = 0
    captured: int = 0
    capture_failures: int = 0
    db_adopted: bool = False


# --------------------------------------------------------------- row builders


def _nan_none(value: float | None) -> float | None:
    if value is None:
        return None
    return None if isinstance(value, float) and math.isnan(value) else float(value)


def _delta(after: tuple[NetemCounters, NetemCounters] | None, before: tuple[NetemCounters, NetemCounters] | None,
           side: int, attr: str) -> int | None:
    if after is None or before is None:
        return None
    return int(getattr(after[side], attr)) - int(getattr(before[side], attr))


def _construct(cls: type, values: dict[str, Any]) -> Any:
    """Instantiate a storage dataclass from a column dict, warning about (and dropping) unknown names."""
    names = {f.name for f in dataclasses.fields(cls)}
    unknown = set(values) - names
    if unknown:
        _LOG.warning("%s has no fields %s; values dropped", cls.__name__, sorted(unknown))
    return cls(**{k: v for k, v in values.items() if k in names})


def _first_recovery_error(client: Any, server: Any) -> str | None:
    """The first recovery-arm ``setsockopt`` failure either peer reported, tagged with the role.

    A non-NULL value means the arm did NOT run as configured: ``pqbench-core`` fails such a trial
    outright (exit 2, ``config``) rather than silently measuring the control, so this column
    should be NULL for every stored trial and is a query away from proving it.
    """
    for role, result in (("client", client), ("server", server)):
        error = result.recovery_error if result is not None else None
        if error:
            return f"{role}: {error}"
    return None


def _recovery_late_set(client: Any, server: Any) -> bool | None:
    """Whether EITHER peer had to install its floor after the SYN exchange (``None``: neither ran).

    Linux seeds the RTT-variance term the floor bounds from the SYN/SYN-ACK sample, so a floor
    installed only afterwards barely moves the RTO.  ``pqbench-core`` installs it before that
    (listener-side on the server, pre-connect on the client) and sets this flag if it ever had to
    fall back; it must be 0 for every ``rto_low`` trial of a clean run.
    """
    flags = [r.recovery.get("late_set") for r in (client, server) if r is not None]
    present = [bool(f) for f in flags if f is not None]
    return any(present) if present else None


def _guard_variant(config: TrialConfig, client: Any) -> str | None:
    """``trials.tail_guard_variant``: the variant the client REPORTED running, ``None`` off the guard arms.

    Read back from the client's ``tail_guard`` block rather than copied from the sweep config, so a
    guard arm whose client never reached the handshake (no block) stores NULL, not a claim.
    """
    if not config.recovery_arm.sends_tail_guard or client is None:
        return None
    return client.guard_variant


def build_trial(
    run_id: int,
    config: TrialConfig,
    outcome: TrialOutcome,
    verdict: RttVerdict | None,
    netem_before: tuple[NetemCounters, NetemCounters] | None,
    netem_after: tuple[NetemCounters, NetemCounters] | None,
    *,
    sysctls: tuple[str | None, str | None] = (None, None),
    tc_stats: TcTrialStats | None = None,
    server_initcwnd: int | None = None,
    competing: tuple[int, int] | None = None,
) -> Trial:
    """Pure mapping ``TrialOutcome`` → ``Trial`` row (one field per ``trials`` column).

    ``sysctls`` is the block's (client, server) sysctl-override read-back as JSON text (``None``:
    no override configured for that namespace).  ``tc_stats`` is the tc programs' per-trial
    counters, ``None`` when the sweep attached none (the ack_hold / forced-drop columns are then
    NULL, except ``drop_target``, a property of the profile).
    """
    profile = config.profile
    client = outcome.client
    server = outcome.server
    capture = outcome.capture
    stats = outcome.capture_stats
    measured: RttMeasurement | None = verdict.measured if verdict is not None else None

    if config.capture_packets:
        # A capture was attempted (tcpdump + analysis): usable iff a summary exists and the shared
        # `capture_usable` predicate accepts the merged analyzer + runner codes -- the same rule as
        # `CaptureSummary.capture_ok`, so warn-tier CAP_FOREIGN_FRAMES (stray frames are excluded from
        # every metric by the 4-tuple match) keeps capture_ok=1 and stays out of the CAPTURE_FAILURES count.
        capture_ok: bool | None = capture is not None and capture_usable(outcome.capture_anomalies)
    else:
        capture_ok = None  # pcap disabled for this trial: NULL, never 0

    values: dict[str, Any] = {
        "trial_id": None,
        "run_id": run_id,
        "profile_id": profile.profile_id,
        "latency_ms": profile.latency_ms,
        "jitter_ms": profile.jitter_ms,
        "loss_pct": profile.loss_pct,
        "mtu": profile.mtu,
        "bandwidth_mbit": profile.bandwidth_mbit,
        "configured_rtt_ms": profile.configured_rtt_ms,
        "measured_rtt_ms": _nan_none(measured.median_ms) if measured else None,
        "measured_rtt_p95_ms": _nan_none(measured.p95_ms) if measured else None,
        "measured_rtt_min_ms": _nan_none(measured.min_ms) if measured else None,
        "measured_rtt_mdev_ms": _nan_none(measured.mdev_ms) if measured else None,
        "ping_replies": measured.received if measured else None,
        "ping_sent": measured.transmitted if measured else None,
        "kex_group": config.kex_config.value,
        "kex_group_name": client.kex_group_name if client else None,
        "kex_codepoint": client.kex_codepoint if client else None,
        "cert_profile": config.cert_profile.value,
        "chain_depth": config.chain_depth,
        "recovery_arm": config.recovery_arm.value,
        # schema v11: the server route's initcwnd read back before the trial (NULL: no iw_fit arm in the sweep)
        "server_initcwnd": server_initcwnd,
        # schema v13: the competing bulk flow's bytes and sample-time window around this trial (NULL: none)
        "competing_bytes": competing[0] if competing else None,
        "competing_ns": competing[1] if competing else None,
        "repetition_index": config.repetition_index,
        "is_warmup": config.is_warmup,
        "tcp_connect_ns": client.tcp_connect_ns if client else None,
        "handshake_ns": client.handshake_ns if client else None,
        "total_ns": client.total_ns if client else None,
        "server_handshake_ns": server.handshake_ns if server else None,
        "server_total_ns": server.total_ns if server else None,
        "bytes_c2s": client.bytes_client_to_server if client else None,
        "bytes_s2c": client.bytes_server_to_client if client else None,
        "client_hello_bytes": client.client_hello_bytes if client else None,
        "server_flight_bytes": client.server_flight_bytes if client else None,
        "server_bytes_c2s": server.bytes_client_to_server if server else None,
        "server_bytes_s2c": server.bytes_server_to_client if server else None,
        "server_client_hello_bytes": server.client_hello_bytes if server else None,
        "server_server_flight_bytes": server.server_flight_bytes if server else None,
        "peer_cert_chain_bytes": client.peer_cert_chain_bytes if client else (server.peer_cert_chain_bytes if server else None),
        "cert_chain_len": client.cert_chain_len if client else (server.cert_chain_len if server else None),
        "tls_version": client.tls_version if client else None,
        "cipher_suite": client.cipher_suite if client else None,
        "handshake_kind": client.handshake_kind if client else None,
        "sni": client.sni if client else (server.sni if server else None),
        "packet_count_c2s": capture.packet_count_c2s if capture else None,
        "packet_count_s2c": capture.packet_count_s2c if capture else None,
        "max_packet_size": capture.max_packet_size if capture else None,
        "retransmit_count": capture.retransmit_count if capture else None,
        "data_packet_count_c2s": capture.data_packet_count_c2s if capture else None,
        "data_packet_count_s2c": capture.data_packet_count_s2c if capture else None,
        "direction_changes": capture.direction_changes if capture else None,
        "dup_ack_count": capture.dup_ack_count if capture else None,
        "out_of_order_count": capture.out_of_order_count if capture else None,
        "foreign_frames": capture.foreign_frames if capture else None,
        "bytes_c2s_wire": capture.bytes_c2s_wire if capture else None,
        "bytes_s2c_wire": capture.bytes_s2c_wire if capture else None,
        "client_hello_record_bytes": capture.client_hello_record_bytes if capture else None,
        "server_flight_payload_bytes": capture.server_flight_payload_bytes if capture else None,
        "server_flight_wire_bytes": capture.server_flight_wire_bytes if capture else None,
        "server_flight_aligned": capture.server_flight_aligned if capture else None,
        "hello_retry_request": capture.hello_retry_request if capture else None,
        "offered_groups": tuple(capture.offered_groups) if capture else (),
        "selected_group": capture.selected_group if capture else None,
        "syn_mss": capture.syn_mss if capture else None,
        "syn_to_synack_ns": capture.syn_to_synack_ns if capture else None,
        "capture_ok": capture_ok,
        "capture_issues": tuple(outcome.capture_anomalies),
        "pcap_path": str(outcome.pcap_path) if outcome.pcap_path is not None else None,
        "tcpdump_captured": stats.captured if stats else None,
        "tcpdump_received_by_filter": stats.received_by_filter if stats else None,
        "tcpdump_dropped_by_kernel": stats.dropped_by_kernel if stats else None,
        "client_tcpi_total_retrans": (client.tcp_info or {}).get("total_retrans") if client else None,
        "server_tcpi_total_retrans": (server.tcp_info or {}).get("total_retrans") if server else None,
        "client_tcpi_snd_mss": (client.tcp_info or {}).get("snd_mss") if client else None,
        "client_tcpi_snd_cwnd": (client.tcp_info or {}).get("snd_cwnd") if client else None,
        "client_tcpi_rtt_us": (client.tcp_info or {}).get("rtt_us") if client else None,
        # The recovery arm's evidence.  `*_rto_min_us` is the floor READ BACK off each socket, so a
        # row proves the floor its handshake actually ran with instead of what the CLI asked for.
        "client_rto_min_us": client.rto_min_us if client else None,
        "server_rto_min_us": server.rto_min_us if server else None,
        "recovery_error": _first_recovery_error(client, server),
        "recovery_late_set": _recovery_late_set(client, server),
        # The TLP-only floor's evidence (schema v5, DESIGN.md §13.39): the floor read back after each
        # restore, why/when the late floor went back, and the kernel timer state at set and restore
        # (tcpi_rto at restore is the decoupling signature).  NULL wherever no late floor ran.
        "client_rto_min_restored_us": client.rto_min_restored_us if client else None,
        "server_rto_min_restored_us": server.rto_min_restored_us if server else None,
        "client_floor_restore_trigger": client.floor_restore_trigger if client else None,
        "server_floor_restore_trigger": server.floor_restore_trigger if server else None,
        "client_floor_window_ns": client.floor_window_ns if client else None,
        "client_tcpi_rto_at_set_us": client.tcpi_rto_at_set_us if client else None,
        "client_tcpi_rto_at_restore_us": client.tcpi_rto_at_restore_us if client else None,
        "client_tcpi_rttvar_at_restore_us": client.tcpi_rttvar_at_restore_us if client else None,
        "server_tcpi_rto_at_restore_us": server.tcpi_rto_at_restore_us if server else None,
        "server_tcpi_unacked_at_restore": server.tcpi_unacked_at_restore if server else None,
        "client_floor_before_restore_us": client.floor_before_restore_us if client else None,
        "server_floor_before_restore_us": server.floor_before_restore_us if server else None,
        "client_tcpi_backoff_at_restore": client.tcpi_backoff_at_restore if client else None,
        "server_tcpi_rto_at_set_us": server.tcpi_rto_at_set_us if server else None,
        "server_tcpi_backoff_at_restore": server.tcpi_backoff_at_restore if server else None,
        "client_sysctls": sysctls[0],
        "server_sysctls": sysctls[1],
        # The tail guard's evidence (schema v7, DESIGN.md §13.42): what the CLIENT wrote, read off
        # its own result -- NULL on every arm without a guard -- and, from the capture, how many CCS
        # records left before the server's first data frame and how many of them rode ALONE in a
        # frame (the on-the-wire proof that the guard was its own segment; 0 / 0 on `base`).
        "tail_guard_variant": _guard_variant(config, client),
        "guard_records_sent": client.guard_records_sent if client else None,
        "guard_bytes_sent": client.guard_bytes_sent if client else None,
        "guard_eor_writes": client.guard_eor_writes if client else None,
        "guard_compat_ccs_suppressed": client.guard_compat_ccs_suppressed if client else None,
        "guard_error": client.guard_error if client else None,
        "pre_reply_ccs_records": capture.pre_reply_ccs_records if capture else None,
        "pre_reply_ccs_frames": capture.pre_reply_ccs_frames if capture else None,
        # The arm-agnostic tail-loss classifier (configs/sweeps/sweep-guard.yaml S1): when the hello's first / last
        # byte first left the client, from the SYN-ACK, read off the capture.
        "hello_head_ns": capture.hello_head_ns if capture else None,
        "hello_tail_ns": capture.hello_tail_ns if capture else None,
        # The server-flight trailer's evidence (schema v10, DESIGN.md §13.47): what the SERVER wrote
        # (NULL off srv_trailer) and, from the capture on every arm, how many 23-byte application-data
        # records left and how many rode alone in a frame (0 / 0 on base).
        "srv_trailer_records": server.srv_trailer_records if server else None,
        "srv_trailer_bytes": server.srv_trailer_bytes if server else None,
        "srv_trailer_eor_writes": server.srv_trailer_eor_writes if server else None,
        "srv_trailer_wire_records": capture.srv_trailer_wire_records if capture else None,
        "srv_trailer_wire_frames": capture.srv_trailer_wire_frames if capture else None,
        # tcpi_rto: the EFFECTIVE timeout at the end of the handshake -- the proof the arm changed
        # TCP's behaviour, not merely a socket option (~204000 us base vs ~12000 us rto_low).
        "client_tcpi_rto_us": (client.tcp_info or {}).get("rto_us") if client else None,
        "server_tcpi_rto_us": (server.tcp_info or {}).get("rto_us") if server else None,
        # Safety: retransmissions the peer D-SACKed as duplicates, i.e. SPURIOUS ones.
        "client_tcpi_dsack_dups": (client.tcp_info or {}).get("dsack_dups") if client else None,
        "server_tcpi_dsack_dups": (server.tcp_info or {}).get("dsack_dups") if server else None,
        # Mechanism: how many retransmission TIMEOUTS fired, and how long was spent waiting in them.
        "client_tcpi_total_rto": (client.tcp_info or {}).get("total_rto") if client else None,
        "server_tcpi_total_rto": (server.tcp_info or {}).get("total_rto") if server else None,
        "client_tcpi_total_rto_time_ms": (client.tcp_info or {}).get("total_rto_time_ms") if client else None,
        "server_tcpi_total_rto_time_ms": (server.tcp_info or {}).get("total_rto_time_ms") if server else None,
        "netem_pkts_c2s": _delta(netem_after, netem_before, 0, "packets"),
        "netem_drops_c2s": _delta(netem_after, netem_before, 0, "drops"),
        "netem_pkts_s2c": _delta(netem_after, netem_before, 1, "packets"),
        "netem_drops_s2c": _delta(netem_after, netem_before, 1, "drops"),
        "server_port": outcome.server_port,
        "client_port": outcome.client_port,
        "started_at": outcome.started_at,
        "wall_clock_ns": outcome.wall_clock_ns,
        "client_exit_code": outcome.client_exit_code,
        "server_exit_code": outcome.server_exit_code,
        "error_kind": outcome.error_kind,
        "client_json": client.raw_json if client else None,
        "server_json": server.raw_json if server else None,
        "success": outcome.success,
        "error_message": outcome.error_message,
    }
    values.update(_first_flight_columns(capture, client, server))
    values.update(_ack_hold_columns(config, server, tc_stats))
    return _construct(Trial, values)


def _ack_hold_columns(config: TrialConfig, server: Any, tc: TcTrialStats | None) -> dict[str, Any]:
    """The schema-v6 ack_hold / forced-drop columns (DESIGN.md §13.40)."""
    delack = (server.recovery.get("delack") if server is not None else None) or None
    return {
        "drop_target": config.profile.drop_target.value,
        "drop_done": tc.drops_done if tc is not None else None,
        "server_acks_withheld": tc.acks_withheld if tc is not None else None,
        "server_partial_acks_passed": tc.acks_passed_partial if tc is not None else None,
        "ack_hold_expired": tc.hold_expired if tc is not None else None,
        "tc_ch_record_len": (tc.ch_record_len if tc.ch_records_seen else None) if tc is not None else None,
        # observe-only, every arm: what the server's partial ACK did (H3 compares the arms on this)
        "server_partial_acks_seen": tc.partial_acks_seen if tc is not None else None,
        "server_first_partial_ack_us": tc.first_partial_ack_us if tc is not None else None,
        "drop_seq_rel": (tc.drop_seq_rel if tc.drops_done else None) if tc is not None else None,
        "tc_gso_skipped": tc.gso_skipped if tc is not None else None,
        "server_delack": (bool(delack.get("accepted_delack")) if isinstance(delack, dict) else None),
        "server_delack_inherited": (
            None if not isinstance(delack, dict) or delack.get("inherited") is None else bool(delack["inherited"])
        ),
    }


def _first_flight_columns(capture: Any, client: Any, server: Any) -> dict[str, Any]:
    """The schema-v4 first-flight attribution columns (DESIGN.md §13.38); all NULL without a capture.

    The pcap fixes WHICH segments were lost; classifying HOW the first repair came needs each
    sender's own retransmission timeout (the client repairs the ClientHello, the server its flight),
    and a client SYN dropped before the tap is visible only in the client's connect() time.  Each
    sender's ``tcpi_total_retrans`` decides whether a late flight head was lost or only sent late.
    """
    attribution = getattr(capture, "first_flights", None) if capture is not None else None
    if attribution is None:
        return dict.fromkeys(FIRST_FLIGHT_COLUMNS)
    return attribution.row_dict(
        client_rto_us=(client.tcp_info or {}).get("rto_us") if client else None,
        server_rto_us=(server.tcp_info or {}).get("rto_us") if server else None,
        tcp_connect_ns=client.tcp_connect_ns if client else None,
        client_total_retrans=(client.tcp_info or {}).get("total_retrans") if client else None,
        server_total_retrans=(server.tcp_info or {}).get("total_retrans") if server else None,
    )


def build_profile_verification(
    run_id: int,
    profile: NetworkProfile,
    verdict: RttVerdict,
    loss_probe: RttMeasurement | None,
    netem_description: Mapping[str, Any],
    *,
    loss_probe_error: str | None = None,
) -> ProfileVerification:
    """Pure mapping of one profile block's RTT / loss verification onto its row.

    ``loss_probe_sent`` is always what ping *transmitted*, never the requested count: under its ``-w``
    deadline ping may send fewer (truncated) or more (``-c`` counts replies once a deadline is set),
    and ``loss_probe_loss_pct`` is ping's own ``(transmitted - received) / transmitted``.

    ``loss_probe_error`` records a probe that could not be taken: the ``loss_probe_*`` columns stay
    NULL and the reason is appended to ``reason`` behind :data:`LOSS_PROBE_UNAVAILABLE` (no schema
    change — ``reason`` is exactly the free-text "why this row says what it says" column).  ``ok``
    stays the *RTT* verdict: a missing loss cross-check does not make the emulation wrong.
    """
    m = verdict.measured
    reason = verdict.reason
    if loss_probe_error:
        reason = f"{reason} [{LOSS_PROBE_UNAVAILABLE}: {loss_probe_error}]"
    values: dict[str, Any] = {
        "verification_id": None,
        "run_id": run_id,
        "profile_id": profile.profile_id,
        "verified_at": _now_iso(),
        "configured_rtt_ms": verdict.configured_rtt_ms,
        "tolerance_ms": verdict.tolerance_ms,
        "ok": verdict.ok,
        "reason": reason,
        "ping_sent": m.transmitted,
        "ping_received": m.received,
        "ping_loss_pct": _nan_none(m.loss_pct),
        "rtt_min_ms": _nan_none(m.min_ms),
        "rtt_avg_ms": _nan_none(m.avg_ms),
        "rtt_max_ms": _nan_none(m.max_ms),
        "rtt_mdev_ms": _nan_none(m.mdev_ms),
        "rtt_median_ms": _nan_none(m.median_ms),
        "rtt_p95_ms": _nan_none(m.p95_ms),
        "rtt_quantum_ms": _nan_none(m.quantum_ms),
        "loss_probe_sent": loss_probe.transmitted if loss_probe else None,
        "loss_probe_received": loss_probe.received if loss_probe else None,
        "loss_probe_loss_pct": _nan_none(loss_probe.loss_pct) if loss_probe else None,
        "expected_e2e_loss_pct": profile.loss_pct_e2e_roundtrip,
        "netem_json": json.dumps(dict(netem_description), sort_keys=True, default=str),
        "ping_output": m.raw_output,
    }
    return _construct(ProfileVerification, values)


__all__ = [
    "DEFAULT_CELL_PROFILES",
    "LOSS_PROBE_UNAVAILABLE",
    "CellProfile",
    "DurationEstimate",
    "SweepAborted",
    "SweepConfig",
    "SweepExecutor",
    "SweepPlanner",
    "SweepResult",
    "build_profile_verification",
    "build_trial",
    "trial_seconds",
]
