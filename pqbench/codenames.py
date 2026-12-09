"""Display codenames, colours and descriptions of the four key-exchange configs.

The canonical config names ``classical | hybrid | pq_only`` stay in YAML, CLI
arguments, ``trials.kex_group``, CSV columns and every JSON key; a codename is a
*label only*.  This module is the single source of truth for label, colour and
description: the figures (:mod:`pqbench.analysis.plots`), the dashboard JSON and
the dashboard page all read :data:`CODENAMES` and never carry a copy.

Colours are categorical slots 1-4 of the data-viz reference palette (validated
all-pairs on light and dark surfaces), assigned in the FIXED order
classical = slot 1, hybrid = slot 2, pq_only = slot 3, pq_only_1024 = slot 4 --
never cycled or re-ranked, so the same config wears the same hue in every chart,
and a config added later takes the NEXT free slot rather than re-ranking the
ones already published.  ``group_name``
and ``codepoint`` are derived from :mod:`pqbench.profiles` (``KEX_GROUP_NAMES`` /
``KEX_CODEPOINTS``), so the two modules cannot disagree; :mod:`pqbench.profiles`
imports only the standard library, so there is no import cycle.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from pqbench.profiles import KEX_CODEPOINTS, KEX_GROUP_NAMES, KexConfig

__all__ = [
    "CODENAMES",
    "Codename",
    "as_json",
    "codename_for",
    "figure_label",
    "label_for",
    "ordered_configs",
]

#: Categorical palette slots 1..4 as ``(light, dark)`` hex pairs; index ``slot - 1``.
PALETTE_SLOTS: Final[tuple[tuple[str, str], ...]] = (
    ("#2a78d6", "#3987e5"),  # slot 1, blue
    ("#eb6834", "#d95926"),  # slot 2, orange
    ("#1baf7a", "#199e70"),  # slot 3, aqua
    ("#eda100", "#c98500"),  # slot 4, amber
    # slots 5-6 were added with the two §13.36 configs; unlike 1-4 they were NOT run through the
    # all-pairs contrast validation of the data-viz reference palette -- check before publishing.
    ("#8a5cd8", "#9b6ee6"),  # slot 5, violet
    ("#d6337f", "#e04a8f"),  # slot 6, magenta
)

#: Middle dot (U+00B7) between label and group in :func:`label_for`.
LABEL_SEPARATOR: Final[str] = " · "

_HEX_COLOUR: Final[re.Pattern[str]] = re.compile(r"#[0-9a-f]{6}")

#: ``(config, label, slot, description tail)`` in the fixed slot order.  The description
#: is assembled as ``"<group_name> (<codepoint_hex>): <tail>"`` so the group and codepoint
#: in the sentence always agree with :mod:`pqbench.profiles`.
_SPEC: Final[tuple[tuple[KexConfig, str, int, str], ...]] = (
    (
        KexConfig.CLASSICAL,
        "Sparrow",
        1,
        "the small pre-quantum baseline; the whole ClientHello fits in one packet.",
    ),
    (
        KexConfig.HYBRID,
        "Osprey",
        2,
        "the hybrid browsers ship today, carrying both a classical and an ML-KEM key share.",
    ),
    (
        KexConfig.PQ_ONLY,
        "Falcon",
        3,
        "pure post-quantum key exchange; this codename is unrelated to the FN-DSA/Falcon signature scheme.",
    ),
    (
        KexConfig.PQ_ONLY_1024,
        "Condor",
        4,
        "pure post-quantum key exchange at the largest ML-KEM parameter set; its 1568-byte "
        "encapsulation key makes it the only config whose ClientHello needs two segments at a "
        "1500-byte MTU.",
    ),
    (
        KexConfig.PQ_ONLY_512,
        "Kestrel",
        5,
        "pure post-quantum key exchange at the smallest ML-KEM parameter set; its 800-byte "
        "encapsulation key keeps a browser-size ClientHello inside one packet at a 1500-byte MTU.",
    ),
    (
        KexConfig.HYBRID_P256,
        "Harrier",
        6,
        "the other standardised ML-KEM-768 hybrid, pairing it with a 65-byte P-256 share instead of X25519.",
    ),
)


@dataclass(frozen=True, slots=True)
class Codename:
    """Display identity of one key-exchange config (field order is part of the contract)."""

    config: str
    """``"classical" | "hybrid" | "pq_only" | "pq_only_1024"`` (== ``trials.kex_group``)."""
    label: str
    """``"Sparrow" | "Osprey" | "Falcon" | "Condor"``."""
    group_name: str
    """IANA named-group string, from :data:`pqbench.profiles.KEX_GROUP_NAMES`."""
    codepoint: int
    """TLS NamedGroup codepoint, from :data:`pqbench.profiles.KEX_CODEPOINTS`."""
    slot: int
    """Categorical palette slot 1..4, FIXED per config, never re-ranked."""
    color_light: str
    """``#rrggbb`` for light surfaces."""
    color_dark: str
    """``#rrggbb`` for dark surfaces."""
    description: str
    """One sentence, plain text, no HTML."""

    def __post_init__(self) -> None:
        if not self.config or not self.label or not self.group_name:
            raise ValueError("config, label and group_name must be non-empty")
        if isinstance(self.codepoint, bool) or not isinstance(self.codepoint, int) or not 0 <= self.codepoint <= 0xFFFF:
            raise ValueError(f"codepoint must be an int in 0..0xffff (got {self.codepoint!r})")
        if isinstance(self.slot, bool) or not isinstance(self.slot, int) or not 1 <= self.slot <= len(PALETTE_SLOTS):
            raise ValueError(f"slot must be an int in 1..{len(PALETTE_SLOTS)} (got {self.slot!r})")
        for name in ("color_light", "color_dark"):
            value = getattr(self, name)
            if not isinstance(value, str) or _HEX_COLOUR.fullmatch(value) is None:
                raise ValueError(f"{name} must be a lowercase '#rrggbb' hex colour (got {value!r})")
        if "<" in self.description or ">" in self.description or not self.description.strip():
            raise ValueError("description must be one plain-text sentence without HTML")

    @property
    def codepoint_hex(self) -> str:
        """``0x%04x`` rendering of :attr:`codepoint` (``"0x11ec"``)."""
        return f"0x{self.codepoint:04x}"


def _validate_slot_order(codenames: Mapping[str, Codename]) -> None:
    """Reject a mapping whose slots are not exactly ``1, 2, 3, ...`` in iteration order.

    The order is the contract that keeps colours fixed per config across every chart;
    a table that cycles, skips or re-ranks a slot is a programming error.  A config added later
    therefore takes the next free slot and leaves every published colour alone.
    """
    slots = [codename.slot for codename in codenames.values()]
    if slots != list(range(1, len(slots) + 1)):
        raise ValueError(f"codename slots must be 1..{len(slots)} in fixed order (got {slots})")
    for config, codename in codenames.items():
        if codename.config != config:
            raise ValueError(f"codename keyed {config!r} describes {codename.config!r}")
        light, dark = PALETTE_SLOTS[codename.slot - 1]
        if (codename.color_light, codename.color_dark) != (light, dark):
            raise ValueError(
                f"{config!r} must wear palette slot {codename.slot} ({light}, {dark}); "
                f"got ({codename.color_light}, {codename.color_dark})"
            )


def _build_codenames() -> Mapping[str, Codename]:
    """Assemble :data:`CODENAMES` from :data:`_SPEC` and the profile constants, validated."""
    entries: dict[str, Codename] = {}
    for config, label, slot, tail in _SPEC:
        light, dark = PALETTE_SLOTS[slot - 1]
        group_name = KEX_GROUP_NAMES[config]
        codepoint = KEX_CODEPOINTS[config]
        entries[config.value] = Codename(
            config=config.value,
            label=label,
            group_name=group_name,
            codepoint=codepoint,
            slot=slot,
            color_light=light,
            color_dark=dark,
            description=f"{group_name} (0x{codepoint:04x}): {tail}",
        )
    if list(entries) != [k.value for k in KexConfig]:
        raise ValueError(f"codenames must cover every KexConfig in enum order (got {list(entries)})")
    _validate_slot_order(entries)
    return MappingProxyType(entries)


CODENAMES: Final[Mapping[str, Codename]] = _build_codenames()
"""config name -> :class:`Codename`, in the fixed slot order ``classical, hybrid, pq_only, pq_only_1024``."""


def ordered_configs() -> tuple[str, ...]:
    """``("classical", "hybrid", "pq_only", "pq_only_1024")`` -- the fixed slot order."""
    return tuple(CODENAMES)


def codename_for(config: str) -> Codename:
    """Lookup by config name (a :class:`~pqbench.profiles.KexConfig` is accepted via ``str()``).

    Raises ``ValueError`` -- not ``KeyError`` -- for anything else.
    """
    try:
        return CODENAMES[str(config)]
    except KeyError:
        raise ValueError(f"unknown key-exchange config {config!r}; expected one of {ordered_configs()}") from None


def label_for(config: str, *, with_group: bool = False) -> str:
    """``"Osprey"``, or ``"Osprey · X25519MLKEM768"`` with ``with_group=True`` (U+00B7 middle dot)."""
    codename = codename_for(config)
    if with_group:
        return f"{codename.label}{LABEL_SEPARATOR}{codename.group_name}"
    return codename.label


def figure_label(config: str) -> str:
    """``"Osprey (X25519MLKEM768)"`` -- the form used in matplotlib legends and titles."""
    codename = codename_for(config)
    return f"{codename.label} ({codename.group_name})"


def as_json(config: str) -> dict[str, Any]:
    """The dashboard's JSON shape of one codename (``run.codenames`` without ``in_grid``).

    Keys, in order: ``label, group, codepoint, codepoint_hex, slot, color_light,
    color_dark, description``; ``codepoint`` is an int, ``codepoint_hex`` its ``0x%04x`` string.
    """
    codename = codename_for(config)
    return {
        "label": codename.label,
        "group": codename.group_name,
        "codepoint": codename.codepoint,
        "codepoint_hex": codename.codepoint_hex,
        "slot": codename.slot,
        "color_light": codename.color_light,
        "color_dark": codename.color_dark,
        "description": codename.description,
    }
