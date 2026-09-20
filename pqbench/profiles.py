"""Value objects describing what a trial measures: network profile and trial cell.

``NetworkProfile.latency_ms`` is the **target round-trip time**.  The
emulation layer (:mod:`pqbench.netns`) installs ``latency_ms / 2`` of netem
delay on the egress of *each* veth end, so a request/response pair pays exactly
``latency_ms`` and ``configured_rtt_ms == latency_ms``.  Putting ``latency_ms``
on each side would silently double every RTT in the dataset; putting it on one
side only would break the symmetric per-direction loss/jitter model.
"""

from __future__ import annotations

import enum
import hashlib
import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

__all__ = [
    "CertProfile",
    "DELAY_MODEL",
    "JITTER_MODEL",
    "KEX_CODEPOINTS",
    "KEX_GROUP_NAMES",
    "KexConfig",
    "LOSS_MODEL",
    "NetworkProfile",
    "SUPPORTED_MTU",
    "TrialConfig",
    "VALID_CHAIN_DEPTHS",
]


class KexConfig(enum.StrEnum):
    """Key-exchange configuration names (the CLI spelling of ``pqbench-core --kex``)."""

    CLASSICAL = "classical"
    HYBRID = "hybrid"
    PQ_ONLY = "pq_only"


class CertProfile(enum.StrEnum):
    """Certificate profile names (directory names under the certificate fixture root)."""

    ECDSA_P256 = "ecdsa_p256"
    MLDSA44 = "mldsa44"


#: Config name -> IANA/rustls named-group string.
KEX_GROUP_NAMES: Final[Mapping[KexConfig, str]] = MappingProxyType(
    {KexConfig.CLASSICAL: "X25519", KexConfig.HYBRID: "X25519MLKEM768", KexConfig.PQ_ONLY: "MLKEM768"}
)
#: Config name -> TLS NamedGroup codepoint.
KEX_CODEPOINTS: Final[Mapping[KexConfig, int]] = MappingProxyType(
    {KexConfig.CLASSICAL: 0x001D, KexConfig.HYBRID: 0x11EC, KexConfig.PQ_ONLY: 0x0201}
)

DELAY_MODEL: Final[str] = "rtt_split_half_per_direction"
LOSS_MODEL: Final[str] = "per_direction"
JITTER_MODEL: Final[str] = "rtt_split_half_per_direction"

#: The only MTU this build supports (the packet-boundary analysis assumes it).
SUPPORTED_MTU: Final[int] = 1500
#: Chain depths gen-certs produces (N = number of certificates the server sends).
VALID_CHAIN_DEPTHS: Final[tuple[int, ...]] = (1, 2, 3)

# Standard deviation of the RTT-level jitter relative to ``jitter_ms``: two independent
# uniform per-direction jitters of half-width J = jitter_ms/2 compose into a triangular
# RTT jitter with sigma = sqrt(2) * J / sqrt(3) = jitter_ms * sqrt(2) / (2 * sqrt(3)) ~= 0.408 * jitter_ms.
_RTT_JITTER_STD_FACTOR: Final[float] = math.sqrt(2.0) / math.sqrt(3.0) / 2.0


def _finite_float(name: str, value: Any) -> float:
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number (got {value!r})") from exc
    if not math.isfinite(result):
        raise ValueError(f"{name} must be finite (got {value!r})")
    return result


@dataclass(frozen=True, slots=True)
class NetworkProfile:
    """One emulated network condition (a point of the sweep grid).

    ``latency_ms`` is the TARGET ROUND-TRIP TIME.  ``NetemController`` installs
    ``latency_ms / 2`` of delay on the egress of EACH veth end, so
    ``configured_rtt_ms == latency_ms``.  ``jitter_ms`` is likewise an RTT-level
    figure (per-direction jitter = ``jitter_ms / 2``, uniform).  ``loss_pct`` is
    the PER-DIRECTION independent drop probability in percent (end-to-end
    round-trip loss = ``100 * (1 - (1 - p)**2)``).
    """

    latency_ms: float
    jitter_ms: float = 0.0
    loss_pct: float = 0.0
    mtu: int = SUPPORTED_MTU
    bandwidth_mbit: float | None = None

    def __post_init__(self) -> None:
        latency = _finite_float("latency_ms", self.latency_ms)
        jitter = _finite_float("jitter_ms", self.jitter_ms)
        loss = _finite_float("loss_pct", self.loss_pct)
        if isinstance(self.mtu, bool) or isinstance(self.mtu, float) and not float(self.mtu).is_integer():
            raise ValueError(f"mtu must be an integer (got {self.mtu!r})")
        try:
            mtu = int(self.mtu)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"mtu must be an integer (got {self.mtu!r})") from exc
        bandwidth: float | None = None if self.bandwidth_mbit is None else _finite_float("bandwidth_mbit", self.bandwidth_mbit)

        if latency < 0:
            raise ValueError(f"latency_ms must be >= 0 (got {latency:g})")
        if jitter < 0:
            raise ValueError(f"jitter_ms must be >= 0 (got {jitter:g})")
        if jitter > latency:
            # netem draws delay uniformly from [D-J, D+J); J > D yields negative delays,
            # i.e. instant delivery plus reordering.
            raise ValueError(f"jitter_ms ({jitter:g}) must not exceed latency_ms ({latency:g})")
        if not 0 <= loss < 100:
            raise ValueError(f"loss_pct must satisfy 0 <= loss_pct < 100 (got {loss:g})")
        if mtu != SUPPORTED_MTU:
            raise ValueError(
                f"mtu must be {SUPPORTED_MTU} in this build (got {mtu}); the veth pair and the packet-size "
                f"analysis assume a {SUPPORTED_MTU}-byte MTU"
            )
        if bandwidth is not None and bandwidth <= 0:
            raise ValueError(f"bandwidth_mbit must be None or > 0 (got {bandwidth:g})")

        object.__setattr__(self, "latency_ms", latency)
        object.__setattr__(self, "jitter_ms", jitter)
        object.__setattr__(self, "loss_pct", loss)
        object.__setattr__(self, "mtu", mtu)
        object.__setattr__(self, "bandwidth_mbit", bandwidth)

    @property
    def profile_id(self) -> str:
        """Stable 12-hex-digit key derived from the canonical field values (the DB key)."""
        canonical = json.dumps(
            {
                "bandwidth_mbit": self.bandwidth_mbit,
                "jitter_ms": self.jitter_ms,
                "latency_ms": self.latency_ms,
                "loss_pct": self.loss_pct,
                "mtu": self.mtu,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:12]  # noqa: S324 - key, not security

    @property
    def per_direction_delay_ms(self) -> float:
        """netem delay installed on EACH veth egress (half the target RTT)."""
        return self.latency_ms / 2

    @property
    def per_direction_jitter_ms(self) -> float:
        """netem jitter half-width installed on EACH veth egress."""
        return self.jitter_ms / 2

    @property
    def configured_rtt_ms(self) -> float:
        """The round-trip time the emulation is configured to produce (== ``latency_ms``)."""
        return self.latency_ms

    @property
    def loss_pct_e2e_roundtrip(self) -> float:
        """Probability (percent) that a request/response pair loses at least one packet."""
        p = self.loss_pct / 100.0
        return 100.0 * (1.0 - (1.0 - p) ** 2)

    @property
    def rtt_jitter_std_ms(self) -> float:
        """Standard deviation of the resulting RTT jitter (~0.408 * jitter_ms)."""
        return self.jitter_ms * _RTT_JITTER_STD_FACTOR

    def label(self) -> str:
        """Short human label, e.g. ``50ms/1%``, ``50ms/0%/j4``, ``50ms/0%/10mbit``."""
        text = f"{self.latency_ms:g}ms/{self.loss_pct:g}%"
        if self.jitter_ms > 0:
            text += f"/j{self.jitter_ms:g}"
        if self.bandwidth_mbit is not None:
            text += f"/{self.bandwidth_mbit:g}mbit"
        return text

    def to_dict(self) -> dict[str, float | int | None]:
        """Plain-JSON representation (inverse of :meth:`from_dict`)."""
        return {
            "latency_ms": self.latency_ms,
            "jitter_ms": self.jitter_ms,
            "loss_pct": self.loss_pct,
            "mtu": self.mtu,
            "bandwidth_mbit": self.bandwidth_mbit,
        }

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> NetworkProfile:
        """Build a profile from a mapping produced by :meth:`to_dict` (unknown keys are an error)."""
        allowed = {"latency_ms", "jitter_ms", "loss_pct", "mtu", "bandwidth_mbit"}
        unknown = set(d) - allowed
        if unknown:
            raise ValueError(f"unknown NetworkProfile keys: {sorted(unknown)}")
        if "latency_ms" not in d:
            raise ValueError("NetworkProfile requires latency_ms")
        return cls(
            latency_ms=d["latency_ms"],
            jitter_ms=d.get("jitter_ms", 0.0),
            loss_pct=d.get("loss_pct", 0.0),
            mtu=d.get("mtu", SUPPORTED_MTU),
            bandwidth_mbit=d.get("bandwidth_mbit"),
        )


@dataclass(frozen=True, slots=True)
class TrialConfig:
    """One planned handshake: a grid cell plus its execution-order repetition index."""

    profile: NetworkProfile
    kex_config: KexConfig
    cert_profile: CertProfile
    chain_depth: int  # 1 | 2 | 3
    repetition_index: int  # 0-based, per cell, EXECUTION order
    is_warmup: bool
    capture_packets: bool

    def __post_init__(self) -> None:
        if not isinstance(self.profile, NetworkProfile):
            raise ValueError(f"profile must be a NetworkProfile (got {type(self.profile).__name__})")
        object.__setattr__(self, "kex_config", KexConfig(self.kex_config))
        object.__setattr__(self, "cert_profile", CertProfile(self.cert_profile))
        if isinstance(self.chain_depth, bool) or int(self.chain_depth) != self.chain_depth:
            raise ValueError(f"chain_depth must be an integer in {VALID_CHAIN_DEPTHS} (got {self.chain_depth!r})")
        depth = int(self.chain_depth)
        if depth not in VALID_CHAIN_DEPTHS:
            raise ValueError(f"chain_depth must be one of {VALID_CHAIN_DEPTHS} (got {depth})")
        if isinstance(self.repetition_index, bool) or int(self.repetition_index) != self.repetition_index:
            raise ValueError(f"repetition_index must be an integer (got {self.repetition_index!r})")
        rep = int(self.repetition_index)
        if rep < 0:
            raise ValueError(f"repetition_index must be >= 0 (got {rep})")
        object.__setattr__(self, "chain_depth", depth)
        object.__setattr__(self, "repetition_index", rep)
        object.__setattr__(self, "is_warmup", bool(self.is_warmup))
        object.__setattr__(self, "capture_packets", bool(self.capture_packets))

    @property
    def cell_key(self) -> tuple[str, str, str, int]:
        """(profile_id, kex config name, cert profile name, chain depth)."""
        return (self.profile.profile_id, self.kex_config.value, self.cert_profile.value, self.chain_depth)

    @property
    def trial_key(self) -> tuple[str, str, str, int, int]:
        """:attr:`cell_key` plus the repetition index (matches the trials UNIQUE constraint)."""
        return (*self.cell_key, self.repetition_index)

    def cert_dir(self, cert_root: Path) -> Path:
        """``cert_root/<cert_profile>/depth<N>`` — what ``pqbench-core server --cert-dir`` expects."""
        return Path(cert_root) / self.cert_profile.value / f"depth{self.chain_depth}"
