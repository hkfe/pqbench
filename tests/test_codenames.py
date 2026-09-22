"""Tests for pqbench.codenames: the single source of truth for kex display labels and colours.

DASHBOARD-DESIGN.md section 1 is the contract: field order, the fixed content table, the
derivation of group name / codepoint from ``pqbench.profiles``, the fixed slot order and
the helper signatures are all asserted here so a drift anywhere fails loudly.
"""

from __future__ import annotations

import dataclasses
import inspect
import re
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

import pytest

import pqbench.codenames as codenames_module
from pqbench.codenames import (
    CODENAMES,
    Codename,
    as_json,
    codename_for,
    figure_label,
    label_for,
    ordered_configs,
)
from pqbench.profiles import KEX_CODEPOINTS, KEX_GROUP_NAMES, KexConfig

#: The normative table of DASHBOARD-DESIGN.md section 1 (exact strings).
EXPECTED: tuple[Codename, ...] = (
    Codename(
        "classical",
        "Sparrow",
        "X25519",
        0x001D,
        1,
        "#2a78d6",
        "#3987e5",
        "X25519 (0x001d): the small pre-quantum baseline; the whole ClientHello fits in one packet.",
    ),
    Codename(
        "hybrid",
        "Osprey",
        "X25519MLKEM768",
        0x11EC,
        2,
        "#eb6834",
        "#d95926",
        "X25519MLKEM768 (0x11ec): the hybrid browsers ship today, carrying both a classical and an ML-KEM key share.",
    ),
    Codename(
        "pq_only",
        "Falcon",
        "MLKEM768",
        0x0201,
        3,
        "#1baf7a",
        "#199e70",
        "MLKEM768 (0x0201): pure post-quantum key exchange; this codename is unrelated to the FN-DSA/Falcon signature scheme.",
    ),
    Codename(
        "pq_only_1024",
        "Condor",
        "MLKEM1024",
        0x0202,
        4,
        "#eda100",
        "#c98500",
        "MLKEM1024 (0x0202): pure post-quantum key exchange at the largest ML-KEM parameter set; its "
        "1568-byte encapsulation key makes it the only config whose ClientHello needs two segments at "
        "a 1500-byte MTU.",
    ),
    Codename(
        "pq_only_512",
        "Kestrel",
        "MLKEM512",
        0x0200,
        5,
        "#8a5cd8",
        "#9b6ee6",
        "MLKEM512 (0x0200): pure post-quantum key exchange at the smallest ML-KEM parameter set; its "
        "800-byte encapsulation key keeps a browser-size ClientHello inside one packet at a 1500-byte MTU.",
    ),
    Codename(
        "hybrid_p256",
        "Harrier",
        "secp256r1MLKEM768",
        0x11EB,
        6,
        "#d6337f",
        "#e04a8f",
        "secp256r1MLKEM768 (0x11eb): the other standardised ML-KEM-768 hybrid, pairing it with a 65-byte "
        "P-256 share instead of X25519.",
    ),
)

LIGHT_HEXES = ("#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#8a5cd8", "#d6337f")
DARK_HEXES = ("#3987e5", "#d95926", "#199e70", "#c98500", "#9b6ee6", "#e04a8f")


# --------------------------------------------------------------------------------------
# the mapping
# --------------------------------------------------------------------------------------


def test_codename_field_order_is_the_contract() -> None:
    assert [f.name for f in dataclasses.fields(Codename)] == [
        "config", "label", "group_name", "codepoint", "slot", "color_light", "color_dark", "description",
    ]
    params = dataclasses.fields(Codename)
    assert all(f.default is dataclasses.MISSING for f in params), "every field is required and positional"


def test_codenames_match_the_fixed_table_exactly() -> None:
    assert tuple(CODENAMES.values()) == EXPECTED
    assert list(CODENAMES) == ["classical", "hybrid", "pq_only", "pq_only_1024", "pq_only_512", "hybrid_p256"]
    for codename in CODENAMES.values():
        assert CODENAMES[codename.config] is codename


def test_group_name_and_codepoint_are_derived_from_profiles() -> None:
    for config in KexConfig:
        codename = CODENAMES[config.value]
        assert codename.group_name == KEX_GROUP_NAMES[config]
        assert codename.codepoint == KEX_CODEPOINTS[config]
        # the sentence itself names the same group and codepoint
        assert codename.description.startswith(f"{codename.group_name} ({codename.codepoint_hex}): ")
    assert [c.value for c in KexConfig] == list(CODENAMES), "every KexConfig has a codename, in enum order"


def test_slots_and_colours_are_fixed_in_order() -> None:
    assert [c.slot for c in CODENAMES.values()] == [1, 2, 3, 4, 5, 6]
    assert tuple(c.color_light for c in CODENAMES.values()) == LIGHT_HEXES
    assert tuple(c.color_dark for c in CODENAMES.values()) == DARK_HEXES
    assert len(set(LIGHT_HEXES) | set(DARK_HEXES)) == 2 * len(CODENAMES), "two distinct hexes per config"
    hex_re = re.compile(r"#[0-9a-f]{6}")
    for c in CODENAMES.values():
        assert hex_re.fullmatch(c.color_light) and hex_re.fullmatch(c.color_dark)


def test_codepoint_hex_rendering() -> None:
    assert [c.codepoint_hex for c in CODENAMES.values()] == ["0x001d", "0x11ec", "0x0201", "0x0202", "0x0200", "0x11eb"]
    assert CODENAMES["classical"].codepoint == 29
    assert CODENAMES["hybrid"].codepoint == 4588
    assert CODENAMES["pq_only"].codepoint == 513
    assert CODENAMES["pq_only_1024"].codepoint == 514


def test_labels_and_descriptions_are_plain_text() -> None:
    for c in CODENAMES.values():
        assert c.label.isalpha() and c.label[0].isupper()
        assert "<" not in c.description and ">" not in c.description
        assert c.description.endswith(".") and c.description.count(". ") == 0, "one sentence"
        assert re.search(r"\bmeans?\b", c.description) is None
    assert "FN-DSA/Falcon signature scheme" in CODENAMES["pq_only"].description
    assert "unrelated" in CODENAMES["pq_only"].description


# --------------------------------------------------------------------------------------
# immutability and module hygiene
# --------------------------------------------------------------------------------------


def test_mapping_and_value_objects_are_read_only() -> None:
    assert isinstance(CODENAMES, MappingProxyType)
    assert isinstance(CODENAMES, Mapping)
    with pytest.raises(TypeError):
        CODENAMES["x"] = CODENAMES["hybrid"]  # type: ignore[index]
    with pytest.raises(dataclasses.FrozenInstanceError):
        CODENAMES["hybrid"].label = "Eagle"  # type: ignore[misc]
    assert Codename.__slots__ is not None  # slots=True
    assert not hasattr(CODENAMES["hybrid"], "__dict__")


def test_module_has_no_mutable_state_no_sql_and_only_stdlib_plus_profiles() -> None:
    source = Path(inspect.getfile(codenames_module)).read_text(encoding="utf-8")
    assert re.search(r"\b(SELECT|PRAGMA|INSERT|UPDATE|DELETE)\b", source) is None
    imports = [line.strip() for line in source.splitlines() if line.startswith(("import ", "from "))]
    for line in imports:
        assert line.startswith(("import re", "from __future__", "from collections", "from dataclasses",
                                "from types", "from typing", "from pqbench.profiles")), line
    for name, value in vars(codenames_module).items():
        if name.startswith("__") or inspect.ismodule(value) or inspect.isclass(value) or inspect.isfunction(value):
            continue
        assert not isinstance(value, (list, dict, set)), f"{name} is module-level mutable state"
    assert codenames_module.__all__ == [
        "CODENAMES", "Codename", "as_json", "codename_for", "figure_label", "label_for", "ordered_configs",
    ]


def test_codename_validation_rejects_bad_fields() -> None:
    good = CODENAMES["classical"]
    with pytest.raises(ValueError):
        dataclasses.replace(good, color_light="2a78d6")
    with pytest.raises(ValueError):
        dataclasses.replace(good, color_dark="#2A78D6")  # uppercase is not the palette spelling
    with pytest.raises(ValueError):
        dataclasses.replace(good, slot=0)
    with pytest.raises(ValueError):
        dataclasses.replace(good, slot=len(codenames_module.PALETTE_SLOTS) + 1)
    with pytest.raises(ValueError):
        dataclasses.replace(good, codepoint=0x1_0000)
    with pytest.raises(ValueError):
        dataclasses.replace(good, description="<b>html</b>")
    with pytest.raises(ValueError):
        dataclasses.replace(good, label="")


def test_slot_order_validation_rejects_cycling_and_reranking() -> None:
    validate = codenames_module._validate_slot_order
    validate(CODENAMES)  # the shipped table passes
    classical, hybrid, pq_only, pq_only_1024, *_ = CODENAMES.values()
    with pytest.raises(ValueError, match="fixed order"):
        validate({"hybrid": hybrid, "classical": classical, "pq_only": pq_only, "pq_only_1024": pq_only_1024})
    with pytest.raises(ValueError, match="fixed order"):
        validate({"classical": classical, "hybrid": dataclasses.replace(hybrid, slot=3)})
    with pytest.raises(ValueError, match="palette slot"):
        swapped = dataclasses.replace(hybrid, color_light=pq_only.color_light, color_dark=pq_only.color_dark)
        validate({"classical": classical, "hybrid": swapped, "pq_only": pq_only})
    with pytest.raises(ValueError, match="describes"):
        validate({"classical": classical, "hybrid": dataclasses.replace(pq_only, slot=2, **_slot_colours(2))})


def _slot_colours(slot: int) -> dict[str, str]:
    light, dark = codenames_module.PALETTE_SLOTS[slot - 1]
    return {"color_light": light, "color_dark": dark}


# --------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------


def test_ordered_configs() -> None:
    assert ordered_configs() == ("classical", "hybrid", "pq_only", "pq_only_1024", "pq_only_512", "hybrid_p256")
    assert ordered_configs() == tuple(CODENAMES)
    assert isinstance(ordered_configs(), tuple)


def test_codename_for_accepts_str_and_kexconfig() -> None:
    assert codename_for("hybrid") is CODENAMES["hybrid"]
    assert codename_for(KexConfig.PQ_ONLY) is CODENAMES["pq_only"]
    assert codename_for(KexConfig.CLASSICAL).label == "Sparrow"


@pytest.mark.parametrize("bad", ["", "Hybrid", "x25519", "classic", "pq-only", "Osprey"])
def test_codename_for_raises_value_error_never_key_error(bad: str) -> None:
    with pytest.raises(ValueError) as excinfo:
        codename_for(bad)
    assert not isinstance(excinfo.value, KeyError)
    assert str(excinfo.value) == (
        f"unknown key-exchange config {bad!r}; expected one of {ordered_configs()}"
    )
    assert excinfo.value.__cause__ is None  # not chained from the KeyError


def test_label_for() -> None:
    assert label_for("classical") == "Sparrow"
    assert label_for("hybrid") == "Osprey"
    assert label_for("pq_only") == "Falcon"
    assert label_for("hybrid", with_group=True) == "Osprey · X25519MLKEM768"
    assert label_for(KexConfig.CLASSICAL, with_group=True) == "Sparrow · X25519"
    with pytest.raises(TypeError):
        label_for("hybrid", True)  # type: ignore[misc]  # keyword-only
    with pytest.raises(ValueError):
        label_for("nope")


def test_figure_label() -> None:
    assert figure_label("classical") == "Sparrow (X25519)"
    assert figure_label("hybrid") == "Osprey (X25519MLKEM768)"
    assert figure_label("pq_only") == "Falcon (MLKEM768)"
    assert figure_label(KexConfig.HYBRID) == "Osprey (X25519MLKEM768)"
    with pytest.raises(ValueError):
        figure_label("nope")


def test_as_json_shape() -> None:
    doc = as_json("hybrid")
    assert list(doc) == [
        "label", "group", "codepoint", "codepoint_hex", "slot", "color_light", "color_dark", "description",
    ]
    assert doc == {
        "label": "Osprey",
        "group": "X25519MLKEM768",
        "codepoint": 4588,
        "codepoint_hex": "0x11ec",
        "slot": 2,
        "color_light": "#eb6834",
        "color_dark": "#d95926",
        "description": (
            "X25519MLKEM768 (0x11ec): the hybrid browsers ship today, carrying both a classical "
            "and an ML-KEM key share."
        ),
    }
    assert isinstance(doc["codepoint"], int) and not isinstance(doc["codepoint"], bool)
    assert "in_grid" not in doc, "in_grid is added by the dashboard, not here"
    assert as_json(KexConfig.CLASSICAL)["codepoint_hex"] == "0x001d"
    with pytest.raises(ValueError):
        as_json("nope")


def test_as_json_round_trips_through_json_module() -> None:
    import json

    for config in ordered_configs():
        text = json.dumps(as_json(config), allow_nan=False)
        assert json.loads(text) == as_json(config)
