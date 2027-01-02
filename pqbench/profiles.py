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
    "IP_TCP_HEADER_BYTES",
    "TCP_TIMESTAMP_OPTION_BYTES",
    "advertised_mss",
    "effective_mss",
    "segments_for",
    "DEFAULT_RTO_MIN_US",
    "DELAY_MODEL",
    "DROP_TARGET_DESCRIPTIONS",
    "DropTarget",
    "JITTER_MODEL",
    "KEX_CODEPOINTS",
    "KEX_GROUP_NAMES",
    "KexConfig",
    "LOSS_MODEL",
    "MAX_LOSS_BURST_PACKETS",
    "gemodel_params",
    "loss_model_name",
    "CLIENT_HELLO_EXTRA_RANGE",
    "MTU_RANGE",
    "NetworkProfile",
    "RECOVERY_ARM_DESCRIPTIONS",
    "RTO_MIN_US_RANGE",
    "RecoveryArm",
    "TAIL_GUARD_CCS_RECORD_BYTES",
    "TAIL_GUARD_VARIANT_DESCRIPTIONS",
    "TailGuardVariant",
    "SUPPORTED_MTU",
    "TC_RECOVERY_ARMS",
    "TrialConfig",
    "VALID_CHAIN_DEPTHS",
]


class KexConfig(enum.StrEnum):
    """Key-exchange configuration names (the CLI spelling of ``pqbench-core --kex``).

    ``PQ_ONLY_1024`` (ML-KEM-1024) is the largest ClientHello of the set: its 1568-byte
    encapsulation key (FIPS 203, against ML-KEM-768's 1184) puts the ClientHello at 1756 B, past
    one MSS even at a 1500-byte MTU.  Like ``PQ_ONLY`` it is OPTIONAL -- a provider that does not
    offer MLKEM1024 has it recorded and dropped, never substituted.
    """

    CLASSICAL = "classical"
    HYBRID = "hybrid"
    PQ_ONLY = "pq_only"
    PQ_ONLY_1024 = "pq_only_1024"
    #: ML-KEM-512 (0x0200, 800 B key): the smallest ML-KEM parameter set (DESIGN §13.36)
    PQ_ONLY_512 = "pq_only_512"
    #: SecP256r1MLKEM768 (0x11eb): the other standardised ML-KEM-768 hybrid (DESIGN §13.36)
    HYBRID_P256 = "hybrid_p256"


class CertProfile(enum.StrEnum):
    """Certificate profile names (directory names under the certificate fixture root)."""

    ECDSA_P256 = "ecdsa_p256"
    MLDSA44 = "mldsa44"
    #: RSA-2048 / SHA-256, what most web chains still use (DESIGN §13.37)
    RSA2048 = "rsa2048"


class RecoveryArm(enum.StrEnum):
    """Comparative recovery arms (the CLI spelling of ``pqbench-core --recovery-arm``).

    ``BASE`` is the control: ``pqbench-core`` performs no ``setsockopt`` at all, so its TCP
    behaviour is bit-identical to a build without the arms.  ``RTO_LOW`` lowers the socket's
    ``TCP_RTO_MIN_US`` floor on BOTH peers for the duration of the handshake and restores the
    kernel default before the connection is used for anything else.
    """

    BASE = "base"
    RTO_LOW = "rto_low"
    #: the CLIENT lowers TCP_RTO_MIN_US after connect() (the RTO estimator already latched the
    #: default from the SYN sample) and restores it on the first server bytes, so only the tail loss
    #: probe sees the low floor (DESIGN.md §13.39)
    TLP_FLOOR_C = "tlp_floor_c"
    #: ``TLP_FLOOR_C`` plus the same late floor on the server until the client's Finished is read
    TLP_FLOOR_CS = "tlp_floor_cs"
    #: server-side record-aware ACK withholding: a tc/BPF program on veth-s drops the server's
    #: pure, SACK-free ACK that falls strictly inside the ClientHello record (DESIGN.md §13.40).
    #: Both ``pqbench-core`` processes run the control's socket path; the orchestrator switches
    #: the program on per trial.
    ACK_HOLD = "ack_hold"
    #: the stock delayed-ACK baseline ``ack_hold`` must beat: the server socket in delayed-ACK
    #: mode (``TCP_QUICKACK = 0``, set on the listener before accept; DESIGN.md §13.40)
    DELACK_SRV = "delack_srv"
    #: ``ACK_HOLD`` and ``TLP_FLOOR_CS`` together (DESIGN.md §13.44): the server withholds its partial
    #: ClientHello ACK (tc) AND both peers install the late floor.  The two cover disjoint losses: the
    #: hold repairs a lost multi-segment ClientHello tail, the floor a lost one-segment hello and a
    #: lost server-flight tail.
    ACK_HOLD_TLP_FLOOR_CS = "ack_hold_tlp_floor_cs"
    #: the client follows its ClientHello with a dummy TLS 1.3 change_cipher_spec record in its
    #: OWN TCP segment (DESIGN.md §13.42); every socket option is left as on ``BASE``
    TAIL_GUARD = "tail_guard"
    #: Combined arms (DESIGN.md §13.42): ``tail_guard_<X>`` is arm ``X`` plus the tail guard, one
    #: enum value (and one ``trials.recovery_arm`` string) each; the properties below decompose it.
    TAIL_GUARD_RTO_LOW = "tail_guard_rto_low"
    TAIL_GUARD_TLP_FLOOR_C = "tail_guard_tlp_floor_c"
    TAIL_GUARD_TLP_FLOOR_CS = "tail_guard_tlp_floor_cs"
    TAIL_GUARD_ACK_HOLD = "tail_guard_ack_hold"
    TAIL_GUARD_DELACK_SRV = "tail_guard_delack_srv"
    TAIL_GUARD_ACK_HOLD_TLP_FLOOR_CS = "tail_guard_ack_hold_tlp_floor_cs"
    #: the repaired ``ACK_HOLD`` (DESIGN.md §13.45, exploratory, post hoc): the same tc program with
    #: its fresh-head gate on -- the partial ACK is withheld only when the ClientHello head reached
    #: the server within ``ACK_HOLD_FRESH_MS`` of the handshake-completing ACK, never for a head the
    #: client re-sent by RTO (the double-loss regression, docs/swarm/ACKHOLD-REGRESSION.md)
    ACK_HOLD2 = "ack_hold2"
    TAIL_GUARD_ACK_HOLD2 = "tail_guard_ack_hold2"
    #: the server-flight trailer (DESIGN.md §13.47, SIDE-PROPOSAL Tier 1 #2): right after its first
    #: flight the SERVER writes one 1-byte 0.5-RTT application-data record (23 B of TLS) in its OWN
    #: segment (MSG_EOR on the flight), so a lost flight tail is a SACK hole RACK repairs in ~1 RTT.
    #: The client runs the control's code path.  It has no tail-guard partner.
    SRV_TRAILER = "srv_trailer"
    #: PQ-sized server initial window ("iw_fit", DESIGN.md §13.48, PRELIMINARY): the orchestrator sets the
    #: SERVER's route to the client to ``initcwnd = ceil(flight_bytes / MSS) + 1`` before the trial, so the
    #: whole first flight leaves in one burst.  A Python-side modifier like the tail guard: the cores run
    #: :attr:`core_arm` (the same arm minus ``iw_fit``), so no Rust change is needed.
    IW_FIT = "iw_fit"
    IW_FIT_ACK_HOLD2 = "iw_fit_ack_hold2"
    IW_FIT_SRV_TRAILER = "iw_fit_srv_trailer"
    #: the student's complete server-side solution, the "PQ server handshake profile" (DESIGN.md §13.49):
    #: ``iw_fit`` + ``ack_hold2`` + ``srv_trailer`` in ONE arm.  The cores run ``srv_trailer`` (the only
    #: component with a Rust side; ``ack_hold2`` is a tc tag the orchestrator acts on, ``iw_fit`` a route
    #: metric), so no Rust change is needed and every component's per-trial columns are recorded.
    PROFILE = "profile"

    @property
    def fits_server_iw(self) -> bool:
        """Whether the orchestrator sizes the server's route initcwnd to the first flight."""
        return self.value == "iw_fit" or self.value.startswith("iw_fit_") or self is RecoveryArm.PROFILE

    @property
    def core_arm(self) -> RecoveryArm:
        """The arm the ``pqbench-core`` processes are told to run: ``iw_fit_X`` -> ``X``, ``iw_fit`` -> ``base``."""
        if self is RecoveryArm.IW_FIT:
            return RecoveryArm.BASE
        if self is RecoveryArm.PROFILE:
            return RecoveryArm.SRV_TRAILER
        if self.fits_server_iw:
            return RecoveryArm(self.value.removeprefix("iw_fit_"))
        return self

    @property
    def sends_tail_guard(self) -> bool:
        """Whether the client sends the tail guard (mirrors ``RecoveryArm::sends_tail_guard``)."""
        return self.value.startswith("tail_guard")

    @property
    def without_tail_guard(self) -> RecoveryArm:
        """The arm minus its guard: ``tail_guard_X`` -> ``X``, ``tail_guard`` -> ``base``, else itself.

        Mirrors ``RecoveryArm::without_tail_guard``.  Every other property is a property of this
        inner arm, so a combined arm runs exactly its component's code plus the client's guard.
        """
        if self is RecoveryArm.TAIL_GUARD:
            return RecoveryArm.BASE
        if self.sends_tail_guard:
            return RecoveryArm(self.value.removeprefix("tail_guard_"))
        return self

    @classmethod
    def combine(cls, inner: RecoveryArm | str, *, tail_guard: bool) -> RecoveryArm:
        """``inner`` with (or without) the tail guard: the inverse of :attr:`without_tail_guard`."""
        arm = cls(inner).without_tail_guard
        if not tail_guard:
            return arm
        return cls.TAIL_GUARD if arm is cls.BASE else cls(f"tail_guard_{arm.value}")

    @property
    def lowers_rto_floor(self) -> bool:
        """Whether this arm lowers ``TCP_RTO_MIN_US`` before the SYN (mirrors ``RecoveryArm::lowers_rto_floor``)."""
        return self.without_tail_guard is RecoveryArm.RTO_LOW

    @property
    def late_floor_client(self) -> bool:
        """Whether the client installs the late, flight-scoped floor (mirrors ``RecoveryArm::late_floor_client``)."""
        return self.without_tail_guard in (
            RecoveryArm.TLP_FLOOR_C, RecoveryArm.TLP_FLOOR_CS, RecoveryArm.ACK_HOLD_TLP_FLOOR_CS
        )

    @property
    def late_floor_server(self) -> bool:
        """Whether the server installs the late floor too (mirrors ``RecoveryArm::late_floor_server``)."""
        return self.without_tail_guard in (RecoveryArm.TLP_FLOOR_CS, RecoveryArm.ACK_HOLD_TLP_FLOOR_CS)

    @property
    def holds_server_acks(self) -> bool:
        """Whether the orchestrator switches the tc ACK-withholding program on (``ack_hold`` arms)."""
        return self is RecoveryArm.PROFILE or self.core_arm.without_tail_guard in (
            RecoveryArm.ACK_HOLD, RecoveryArm.ACK_HOLD_TLP_FLOOR_CS, RecoveryArm.ACK_HOLD2
        )

    @property
    def gates_hold_on_fresh_head(self) -> bool:
        """Whether the tc hold runs with its fresh-head gate (``ack_hold2``, DESIGN.md §13.45)."""
        return self is RecoveryArm.PROFILE or self.core_arm.without_tail_guard is RecoveryArm.ACK_HOLD2

    @property
    def sends_srv_trailer(self) -> bool:
        """Whether the server sends the one-record trailer after its flight (mirrors ``RecoveryArm::sends_srv_trailer``)."""
        return self.core_arm is RecoveryArm.SRV_TRAILER

    @property
    def delays_server_acks(self) -> bool:
        """Whether the server runs in delayed-ACK mode (mirrors ``RecoveryArm::delays_server_acks``)."""
        return self.without_tail_guard is RecoveryArm.DELACK_SRV

    @property
    def needs_rto_min_us(self) -> bool:
        """Whether the arm needs the kernel's ``TCP_RTO_MIN_US`` socket option (Linux >= 6.15)."""
        return self.lowers_rto_floor or self.late_floor_client


#: The first upstream kernel with the ``TCP_RTO_MIN_US`` socket option (upstream f38805c5d26f, v6.15).
RTO_MIN_US_MIN_KERNEL: Final[tuple[int, int]] = (6, 15)


def kernel_supports_rto_min_us(release: str) -> bool | None:
    """Whether a kernel ``release`` string (``platform.release()``) is >= v6.15.

    ``None`` when the release cannot be parsed (the per-trial read-back still fails such a run loudly).
    Distribution backports are not detected; a backported kernel below 6.15 is refused here.
    """
    parts = release.split(".", 2)
    try:
        major = int(parts[0])
        minor = int("".join(ch for ch in parts[1].split("-", 1)[0] if ch.isdigit()) or "x")
    except (IndexError, ValueError):
        return None
    return (major, minor) >= RTO_MIN_US_MIN_KERNEL


#: What each arm does, for ``pqbench sweep`` output and the analysis legends.
RECOVERY_ARM_DESCRIPTIONS: Final[Mapping[RecoveryArm, str]] = MappingProxyType(
    {
        RecoveryArm.BASE: "control: the kernel's TCP_RTO_MIN (200 ms) is left in place",
        RecoveryArm.RTO_LOW: "TCP_RTO_MIN_US lowered on both sockets for the handshake only",
        RecoveryArm.TLP_FLOOR_C: "client TCP_RTO_MIN_US lowered after connect(), restored on the first server bytes",
        RecoveryArm.TLP_FLOOR_CS: "tlp_floor_c + server TCP_RTO_MIN_US lowered until the client's Finished",
        RecoveryArm.ACK_HOLD: "server withholds its partial ACK of the ClientHello (tc/BPF on veth-s)",
        RecoveryArm.DELACK_SRV: "server socket in delayed-ACK mode (TCP_QUICKACK=0 on the listener)",
        RecoveryArm.ACK_HOLD_TLP_FLOOR_CS: "ack_hold + tlp_floor_cs (server withholds; both peers' late floor)",
        RecoveryArm.TAIL_GUARD: "dummy TLS 1.3 CCS sent as its own segment right after the ClientHello",
        RecoveryArm.TAIL_GUARD_RTO_LOW: "tail guard + rto_low",
        RecoveryArm.TAIL_GUARD_TLP_FLOOR_C: "tail guard + tlp_floor_c",
        RecoveryArm.TAIL_GUARD_TLP_FLOOR_CS: "tail guard + tlp_floor_cs",
        RecoveryArm.TAIL_GUARD_ACK_HOLD: "tail guard + ack_hold",
        RecoveryArm.TAIL_GUARD_DELACK_SRV: "tail guard + delack_srv",
        RecoveryArm.TAIL_GUARD_ACK_HOLD_TLP_FLOOR_CS: "tail guard + ack_hold + tlp_floor_cs",
        RecoveryArm.ACK_HOLD2: "ack_hold, withheld only for a fresh ClientHello head (never after an RTO)",
        RecoveryArm.TAIL_GUARD_ACK_HOLD2: "tail guard + ack_hold2",
        RecoveryArm.SRV_TRAILER: "server sends a 1-byte 0.5-RTT record in its own segment after its first flight",
        RecoveryArm.IW_FIT: "server route initcwnd = ceil(first flight / MSS) + 1 (the flight leaves in one burst)",
        RecoveryArm.IW_FIT_ACK_HOLD2: "iw_fit + ack_hold2",
        RecoveryArm.IW_FIT_SRV_TRAILER: "iw_fit + srv_trailer",
        RecoveryArm.PROFILE: "the PQ server handshake profile: iw_fit + ack_hold2 + srv_trailer",
    }
)

#: Arms whose intervention includes a tc program the orchestrator installs (not a socket option).
TC_RECOVERY_ARMS: Final[frozenset[RecoveryArm]] = frozenset(a for a in RecoveryArm if a.holds_server_acks)


class TailGuardVariant(enum.StrEnum):
    """Which guard the ``tail_guard*`` arms send (``pqbench-core client --tail-guard-variant``).

    Mirrors ``tail_guard.rs::GuardVariant``.  Every variant SUPPRESSES rustls's own compatibility
    CCS (a rustls server accepts at most two CCS records per handshake), so ``GUARD_CCS`` puts the
    same bytes on the wire as ``base`` -- the one CCS only moves -- and ``GUARD_CCS_X2`` adds 6.
    """

    GUARD_CCS = "guard_ccs"
    GUARD_CCS_X2 = "guard_ccs_x2"

    @property
    def records(self) -> int:
        """Guard records (= intended separate TCP segments) the variant sends."""
        return 2 if self is TailGuardVariant.GUARD_CCS_X2 else 1


#: Size of one guard record on the wire: ``14 03 03 00 01 01`` (mirrors ``tail_guard.rs::CCS_RECORD``).
TAIL_GUARD_CCS_RECORD_BYTES: Final[int] = 6

TAIL_GUARD_VARIANT_DESCRIPTIONS: Final[Mapping[TailGuardVariant, str]] = MappingProxyType(
    {
        TailGuardVariant.GUARD_CCS: "one 6-byte CCS segment after the ClientHello (net +0 B: rustls's CCS is dropped)",
        TailGuardVariant.GUARD_CCS_X2: "two separate 6-byte CCS segments after the ClientHello (net +6 B)",
    }
)


class DropTarget(enum.StrEnum):
    """Deterministic FORCED-DROP cells (DESIGN.md §13.40): exactly one chosen packet of the
    handshake is dropped, once, by a tc/BPF program, in place of random loss.

    The drop is a property of the emulated PATH, so it lives on :class:`NetworkProfile` (and in
    its ``profile_id``), never on the arm: a forced-drop cell is its own profile block, and every
    arm of the sweep runs inside it.  Client-to-server drops happen on veth-c's clsact egress and
    server-to-client drops on veth-s's, i.e. before netem and before the capture tap, with
    ``TC_ACT_STOLEN`` so the sender's stack believes the segment left -- path loss, exactly as a
    netem drop looks to TCP and to the pcap.
    """

    NONE = "none"
    #: the first ClientHello data segment (the one at the client's ISN + 1)
    CH_SEG1 = "ch_seg1"
    #: the ClientHello TAIL: the segment that completes the ClientHello record (from its 5-byte
    #: header), when that is not also the first segment.  A one-segment ClientHello has no tail
    #: and nothing is dropped (``drop_done = 0``: the classical safety cell).
    CH_SEG2 = "ch_seg2"
    #: the last data segment of the server's first flight (its first PSH data segment: the end of
    #: the flight's single write)
    SRV_TAIL = "srv_tail"
    #: the double-loss cell (DESIGN.md §13.46): the head's FIRST transmission and the ClientHello
    #: tail's first TWO transmissions (the original and the client's tail-loss probe), so the
    #: client has to RTO-resend the head and the server's partial ACK of that re-sent head is the
    #: only way forward -- the ``ack_hold`` regression mechanism of ACKHOLD-REGRESSION.md, made
    #: deterministic.  Up to three drops per connection (``drop_done = 3``); segments between head
    #: and tail are never dropped, and a one-segment hello loses only its head.
    CH_ALL_PROBE = "ch_all_probe"


DROP_TARGET_DESCRIPTIONS: Final[Mapping[DropTarget, str]] = MappingProxyType(
    {
        DropTarget.NONE: "no forced drop",
        DropTarget.CH_SEG1: "drop the first ClientHello segment once (c2s)",
        DropTarget.CH_SEG2: "drop the ClientHello tail segment once (c2s)",
        DropTarget.SRV_TAIL: "drop the last segment of the server's first flight once (s2c)",
        DropTarget.CH_ALL_PROBE: "drop the ClientHello head once and its tail twice (original + TLP probe) (c2s)",
    }
)

#: Default ``--rto-min-us`` of the ``rto_low`` arm, in microseconds.  8 ms is the lowest floor
#: Linux can express at ``CONFIG_HZ=250`` (two jiffies; 4 000 us and below are ``EINVAL`` and
#: 4 001..8 000 us all round up to 8 000), and it is the static baseline
#: ``docs/RESEARCH-DIRECTION.md`` names.  Mirrors ``rto.rs::DEFAULT_RTO_MIN_US``.
DEFAULT_RTO_MIN_US: Final[int] = 8_000
#: The kernel refuses a floor outside this range: below two jiffies, or above
#: ``net.ipv4.tcp_rto_min_us`` (200 000 us by default), ``setsockopt`` returns ``EINVAL`` -- so
#: the option can only ever LOWER the floor, never raise it.
RTO_MIN_US_RANGE: Final[tuple[int, int]] = (1, 200_000)

#: ``pqbench-core client --client-hello-extra`` accepts 0 or this range (DESIGN.md §13.33): the
#: padding is ALPN filler, and the smallest ALPN extension (one 1-byte name) is 8 bytes.
CLIENT_HELLO_EXTRA_RANGE: Final[tuple[int, int]] = (8, 8192)


#: Config name -> IANA/rustls named-group string.
KEX_GROUP_NAMES: Final[Mapping[KexConfig, str]] = MappingProxyType(
    {
        KexConfig.CLASSICAL: "X25519",
        KexConfig.HYBRID: "X25519MLKEM768",
        KexConfig.PQ_ONLY: "MLKEM768",
        KexConfig.PQ_ONLY_1024: "MLKEM1024",
        KexConfig.PQ_ONLY_512: "MLKEM512",
        KexConfig.HYBRID_P256: "secp256r1MLKEM768",  # rustls's spelling of IANA SecP256r1MLKEM768
    }
)
#: Config name -> TLS NamedGroup codepoint.
KEX_CODEPOINTS: Final[Mapping[KexConfig, int]] = MappingProxyType(
    {
        KexConfig.CLASSICAL: 0x001D,
        KexConfig.HYBRID: 0x11EC,
        KexConfig.PQ_ONLY: 0x0201,
        KexConfig.PQ_ONLY_1024: 0x0202,
        KexConfig.PQ_ONLY_512: 0x0200,
        KexConfig.HYBRID_P256: 0x11EB,
    }
)

DELAY_MODEL: Final[str] = "rtt_split_half_per_direction"
LOSS_MODEL: Final[str] = "per_direction"

#: Longest mean loss burst accepted for the Gilbert-Elliott model (DESIGN §13.37).
MAX_LOSS_BURST_PACKETS: Final[float] = 50.0


def loss_model_name(loss_burst_packets: float) -> str:
    """``runs.loss_model``: ``per_direction`` (independent) or the bursty Gilbert-Elliott variant."""
    if not loss_burst_packets:
        return LOSS_MODEL
    return f"gilbert_elliott_burst{loss_burst_packets:g}_per_direction"


def gemodel_params(loss_pct: float, loss_burst_packets: float) -> tuple[float, float]:
    """netem ``loss gemodel p r`` (both in %) for a mean loss ``loss_pct`` in bursts of mean length
    ``loss_burst_packets`` (DESIGN §13.37).

    Simple Gilbert model: every packet is lost in the Bad state (1-h = 100 %), none in Good
    (1-k = 0 %). Stationary loss = p / (p + r); mean burst (sojourn in Bad) = 1 / r. So
    r = 1 / b and p = L * r / (1 - L).
    """
    if not 0 < loss_pct < 100:
        raise ValueError(f"loss_pct must be within (0, 100) for a Gilbert-Elliott model, got {loss_pct}")
    if not 1.0 <= loss_burst_packets <= MAX_LOSS_BURST_PACKETS:
        raise ValueError(f"loss_burst_packets must be within [1, {MAX_LOSS_BURST_PACKETS:g}], got {loss_burst_packets}")
    loss = loss_pct / 100.0
    r = 1.0 / loss_burst_packets
    p = loss * r / (1.0 - loss)
    return 100.0 * p, 100.0 * r
JITTER_MODEL: Final[str] = "rtt_split_half_per_direction"

#: Default MTU of both veth ends, and the ceiling of :data:`MTU_RANGE` (Ethernet).
SUPPORTED_MTU: Final[int] = 1500
#: Inclusive ``(low, high)`` MTU range this build supports as a *sweep axis*.
#:
#: The MTU is the primary variable of the packet-boundary experiment: it moves the one-segment
#: threshold underneath a FIXED ClientHello, so the crypto is held perfectly constant while the
#: number of client-to-server segments changes.  1280 is the IPv6 minimum link MTU (RFC 8200 §5)
#: and therefore the smallest MTU any real path may present; 1500 is Ethernet, the ceiling.  Values
#: in between are deployment-realistic (VPN ~1400, PPPoE 1492).  Nothing below 1280 is allowed:
#: the frame-size and segmentation guards, and the MSS arithmetic below, are only meaningful for a
#: link that can carry a minimum-sized IPv6 packet.
MTU_RANGE: Final[tuple[int, int]] = (1280, SUPPORTED_MTU)
#: Bytes of IPv4 + TCP header without options: the MSS a SYN *advertises* is ``mtu - 40``.
IP_TCP_HEADER_BYTES: Final[int] = 40
#: Bytes the RFC 7323 timestamp option adds (10 + 2 padding): the MSS the sender *uses* on an
#: established, timestamped connection is ``mtu - 52``.
TCP_TIMESTAMP_OPTION_BYTES: Final[int] = 12


def advertised_mss(mtu: int) -> int:
    """The MSS value a SYN / SYN-ACK carries on a link of ``mtu`` bytes (``mtu - 40``)."""
    return int(mtu) - IP_TCP_HEADER_BYTES


def effective_mss(mtu: int) -> int:
    """The payload per segment once RFC 7323 timestamps are on (``mtu - 52``).

    This -- not :func:`advertised_mss` -- is the number a ClientHello is divided by to predict how
    many client-to-server segments it occupies, because every segment of an established connection
    carries the timestamp option.
    """
    return int(mtu) - IP_TCP_HEADER_BYTES - TCP_TIMESTAMP_OPTION_BYTES


def segments_for(payload_bytes: int, mtu: int) -> int:
    """How many :func:`effective_mss`-sized segments ``payload_bytes`` needs (0 for 0 bytes)."""
    mss = effective_mss(mtu)
    if mss <= 0:
        raise ValueError(f"mtu {mtu} leaves no room for payload (effective MSS {mss})")
    return -(-int(payload_bytes) // mss)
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
    #: a deterministic forced drop (DESIGN.md §13.40); ``none`` keeps the profile -- and its
    #: ``profile_id`` -- exactly what it was before forced drops existed
    drop_target: DropTarget = DropTarget.NONE
    #: a BOTTLENECK on the server-to-client path only (DESIGN.md §13.50): a token-bucket rate limit with a
    #: byte-limited FIFO of ``bottleneck_queue_bdp`` x (rate x RTT) behind the netem delay of the server's
    #: veth, so a bigger initial burst can overflow a real queue.  ``None`` (the default) = no bottleneck and
    #: a ``profile_id`` exactly as before.
    bottleneck_mbit: float | None = None
    bottleneck_queue_bdp: float = 1.5
    #: long-running bulk TCP flows (server to client, same namespace pair) competing for the bottleneck
    competing_flows: int = 0

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "drop_target", DropTarget(self.drop_target))
        except ValueError as exc:
            raise ValueError(
                f"drop_target must be one of {[d.value for d in DropTarget]} (got {self.drop_target!r})"
            ) from exc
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
        low, high = MTU_RANGE
        if not low <= mtu <= high:
            raise ValueError(
                f"mtu must be within [{low}, {high}] in this build (got {mtu}); {low} is the IPv6 minimum "
                f"link MTU and {high} is Ethernet -- the frame-size guards and the MSS arithmetic are only "
                f"defined on that range"
            )
        if bandwidth is not None and bandwidth <= 0:
            raise ValueError(f"bandwidth_mbit must be None or > 0 (got {bandwidth:g})")
        bneck: float | None = None if self.bottleneck_mbit is None else _finite_float("bottleneck_mbit", self.bottleneck_mbit)
        if bneck is not None and bneck <= 0:
            raise ValueError(f"bottleneck_mbit must be None or > 0 (got {bneck:g})")
        qbdp = _finite_float("bottleneck_queue_bdp", self.bottleneck_queue_bdp)
        if qbdp <= 0:
            raise ValueError(f"bottleneck_queue_bdp must be > 0 (got {qbdp:g})")
        if isinstance(self.competing_flows, bool) or int(self.competing_flows) != self.competing_flows or self.competing_flows < 0:
            raise ValueError(f"competing_flows must be an integer >= 0 (got {self.competing_flows!r})")
        if self.competing_flows and bneck is None:
            raise ValueError("competing_flows needs a bottleneck_mbit (nothing to compete for)")
        if bneck is not None and bandwidth is not None:
            raise ValueError("bottleneck_mbit and bandwidth_mbit (the symmetric netem rate) are mutually exclusive")
        object.__setattr__(self, "bottleneck_mbit", bneck)
        object.__setattr__(self, "bottleneck_queue_bdp", qbdp)
        object.__setattr__(self, "competing_flows", int(self.competing_flows))

        object.__setattr__(self, "latency_ms", latency)
        object.__setattr__(self, "jitter_ms", jitter)
        object.__setattr__(self, "loss_pct", loss)
        object.__setattr__(self, "mtu", mtu)
        object.__setattr__(self, "bandwidth_mbit", bandwidth)

    @property
    def profile_id(self) -> str:
        """Stable 12-hex-digit key derived from the canonical field values (the DB key).

        ``drop_target`` joins the canonical form only when it is not ``none``, so every profile
        that existed before forced drops keeps its exact ``profile_id``.
        """
        fields: dict[str, Any] = {
            "bandwidth_mbit": self.bandwidth_mbit,
            "jitter_ms": self.jitter_ms,
            "latency_ms": self.latency_ms,
            "loss_pct": self.loss_pct,
            "mtu": self.mtu,
        }
        if self.drop_target is not DropTarget.NONE:
            fields["drop_target"] = self.drop_target.value
        if self.bottleneck_mbit is not None:
            fields["bottleneck_mbit"] = self.bottleneck_mbit
            fields["bottleneck_queue_bdp"] = self.bottleneck_queue_bdp
            fields["competing_flows"] = self.competing_flows
        canonical = json.dumps(
            fields,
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
        if self.drop_target is not DropTarget.NONE:
            text += f"/drop:{self.drop_target.value}"
        if self.bottleneck_mbit is not None:
            text += f"/bneck{self.bottleneck_mbit:g}mbit"
            if self.competing_flows:
                text += f"+{self.competing_flows}flow"
        return text

    @property
    def bottleneck_queue_bytes(self) -> int | None:
        """The bottleneck FIFO's byte limit: ``queue_bdp`` x (rate x RTT), never below three full frames."""
        if self.bottleneck_mbit is None:
            return None
        bdp = self.bottleneck_mbit * 125_000.0 * self.latency_ms / 1000.0
        return max(3 * (self.mtu + 14), int(round(self.bottleneck_queue_bdp * bdp)))

    def to_dict(self) -> dict[str, float | int | str | None]:
        """Plain-JSON representation (inverse of :meth:`from_dict`); ``drop_target`` only when set."""
        out: dict[str, float | int | str | None] = {
            "latency_ms": self.latency_ms,
            "jitter_ms": self.jitter_ms,
            "loss_pct": self.loss_pct,
            "mtu": self.mtu,
            "bandwidth_mbit": self.bandwidth_mbit,
        }
        if self.drop_target is not DropTarget.NONE:
            out["drop_target"] = self.drop_target.value
        if self.bottleneck_mbit is not None:
            out["bottleneck_mbit"] = self.bottleneck_mbit
            out["bottleneck_queue_bdp"] = self.bottleneck_queue_bdp
            out["competing_flows"] = self.competing_flows
        return out

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> NetworkProfile:
        """Build a profile from a mapping produced by :meth:`to_dict` (unknown keys are an error)."""
        allowed = {"latency_ms", "jitter_ms", "loss_pct", "mtu", "bandwidth_mbit", "drop_target",
                   "bottleneck_mbit", "bottleneck_queue_bdp", "competing_flows"}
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
            drop_target=d.get("drop_target", DropTarget.NONE),
            bottleneck_mbit=d.get("bottleneck_mbit"),
            bottleneck_queue_bdp=d.get("bottleneck_queue_bdp", 1.5),
            competing_flows=d.get("competing_flows", 0),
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
    #: which comparative recovery arm the two ``pqbench-core`` processes run (part of the cell
    #: key, so each arm gets its own repetitions and its own warm-ups)
    recovery_arm: RecoveryArm = RecoveryArm.BASE

    def __post_init__(self) -> None:
        if not isinstance(self.profile, NetworkProfile):
            raise ValueError(f"profile must be a NetworkProfile (got {type(self.profile).__name__})")
        object.__setattr__(self, "kex_config", KexConfig(self.kex_config))
        object.__setattr__(self, "cert_profile", CertProfile(self.cert_profile))
        object.__setattr__(self, "recovery_arm", RecoveryArm(self.recovery_arm))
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
    def cell_key(self) -> tuple[str, str, str, int, str]:
        """(profile_id, kex config name, cert profile name, chain depth, recovery arm).

        The arm is part of the cell key because the two arms are *separate* measurements of the
        same condition: each needs its own repetition indices and its own warm-ups, and the
        ``trials`` UNIQUE constraint would otherwise collide between them (schema v3).
        """
        return (
            self.profile.profile_id,
            self.kex_config.value,
            self.cert_profile.value,
            self.chain_depth,
            self.recovery_arm.value,
        )

    @property
    def trial_key(self) -> tuple[str, str, str, int, str, int]:
        """:attr:`cell_key` plus the repetition index (matches the trials UNIQUE constraint)."""
        return (*self.cell_key, self.repetition_index)

    def cert_dir(self, cert_root: Path) -> Path:
        """``cert_root/<cert_profile>/depth<N>`` — what ``pqbench-core server --cert-dir`` expects."""
        return Path(cert_root) / self.cert_profile.value / f"depth{self.chain_depth}"
