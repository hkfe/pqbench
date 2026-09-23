"""Tests for pqbench.profiles: NetworkProfile, TrialConfig, enums and constants."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pqbench.profiles import (
    DELAY_MODEL,
    JITTER_MODEL,
    KEX_CODEPOINTS,
    KEX_GROUP_NAMES,
    LOSS_MODEL,
    CertProfile,
    KexConfig,
    NetworkProfile,
    RecoveryArm,
    TrialConfig,
)

# --------------------------------------------------------------------------------------
# enums / constants
# --------------------------------------------------------------------------------------


def test_kex_config_values_match_core_cli_spelling() -> None:
    assert [k.value for k in KexConfig] == ["classical", "hybrid", "pq_only", "pq_only_1024", "pq_only_512", "hybrid_p256"]
    assert KexConfig("pq_only") is KexConfig.PQ_ONLY
    assert str(KexConfig.PQ_ONLY) == "pq_only"  # StrEnum: usable directly as argv
    # pq_only_1024 follows the same underscore spelling; clap would otherwise say `pq-only-1024`
    assert KexConfig("pq_only_1024") is KexConfig.PQ_ONLY_1024
    assert str(KexConfig.PQ_ONLY_1024) == "pq_only_1024"


def test_cert_profile_values() -> None:
    assert [c.value for c in CertProfile] == ["ecdsa_p256", "mldsa44", "rsa2048"]


def test_group_names_and_codepoints() -> None:
    assert KEX_GROUP_NAMES[KexConfig.CLASSICAL] == "X25519"
    assert KEX_GROUP_NAMES[KexConfig.HYBRID] == "X25519MLKEM768"
    assert KEX_GROUP_NAMES[KexConfig.PQ_ONLY] == "MLKEM768"
    assert KEX_GROUP_NAMES[KexConfig.PQ_ONLY_1024] == "MLKEM1024"
    assert KEX_CODEPOINTS[KexConfig.CLASSICAL] == 0x001D == 29
    assert KEX_CODEPOINTS[KexConfig.HYBRID] == 0x11EC == 4588
    assert KEX_CODEPOINTS[KexConfig.PQ_ONLY] == 0x0201 == 513
    assert KEX_CODEPOINTS[KexConfig.PQ_ONLY_1024] == 0x0202 == 514
    with pytest.raises(TypeError):
        KEX_CODEPOINTS[KexConfig.CLASSICAL] = 1  # type: ignore[index]  # read-only mapping


def test_model_constants() -> None:
    assert DELAY_MODEL == "rtt_split_half_per_direction"
    assert LOSS_MODEL == "per_direction"
    assert JITTER_MODEL == "rtt_split_half_per_direction"


# --------------------------------------------------------------------------------------
# NetworkProfile construction / coercion
# --------------------------------------------------------------------------------------


def test_defaults_and_float_coercion() -> None:
    p = NetworkProfile(20)
    assert p.latency_ms == 20.0 and isinstance(p.latency_ms, float)
    assert p.jitter_ms == 0.0 and isinstance(p.jitter_ms, float)
    assert p.loss_pct == 0.0 and isinstance(p.loss_pct, float)
    assert p.mtu == 1500 and isinstance(p.mtu, int)
    assert p.bandwidth_mbit is None


def test_coercion_from_strings_and_ints() -> None:
    p = NetworkProfile("50", jitter_ms="4", loss_pct=1, mtu="1500", bandwidth_mbit="10")  # type: ignore[arg-type]
    assert (p.latency_ms, p.jitter_ms, p.loss_pct, p.mtu, p.bandwidth_mbit) == (50.0, 4.0, 1.0, 1500, 10.0)
    assert isinstance(p.bandwidth_mbit, float)


def test_profile_is_frozen_and_hashable() -> None:
    p = NetworkProfile(20)
    with pytest.raises(AttributeError):
        p.latency_ms = 30  # type: ignore[misc]
    assert hash(p) == hash(NetworkProfile(20.0))
    assert p == NetworkProfile(20.0)
    assert {p, NetworkProfile(20.0)} == {p}


# --------------------------------------------------------------------------------------
# profile_id
# --------------------------------------------------------------------------------------


def test_profile_id_stable_across_int_and_float_construction() -> None:
    assert NetworkProfile(20).profile_id == NetworkProfile(20.0).profile_id
    assert NetworkProfile(20, loss_pct=1).profile_id == NetworkProfile(20.0, loss_pct=1.0).profile_id
    assert NetworkProfile(latency_ms="20").profile_id == NetworkProfile(20).profile_id  # type: ignore[arg-type]


def test_profile_id_is_12_hex_chars_and_matches_documented_formula() -> None:
    p = NetworkProfile(20, jitter_ms=0, loss_pct=0.5, mtu=1500, bandwidth_mbit=None)
    canonical = json.dumps(
        {"bandwidth_mbit": None, "jitter_ms": 0.0, "latency_ms": 20.0, "loss_pct": 0.5, "mtu": 1500},
        sort_keys=True,
        separators=(",", ":"),
    )
    assert canonical == '{"bandwidth_mbit":null,"jitter_ms":0.0,"latency_ms":20.0,"loss_pct":0.5,"mtu":1500}'
    expected = hashlib.sha1(canonical.encode()).hexdigest()[:12]
    assert p.profile_id == expected
    assert len(p.profile_id) == 12
    int(p.profile_id, 16)


def test_profile_id_distinguishes_every_field() -> None:
    base = NetworkProfile(20)
    variants = [
        NetworkProfile(50),
        NetworkProfile(20, jitter_ms=2),
        NetworkProfile(20, loss_pct=0.5),
        NetworkProfile(20, bandwidth_mbit=10),
    ]
    ids = {base.profile_id, *(v.profile_id for v in variants)}
    assert len(ids) == 1 + len(variants)


def test_profile_id_is_stable_across_processes_constant() -> None:
    # Regression guard: the DB key for the default 50 ms / 0 % cell must never change.
    assert NetworkProfile(50).profile_id == hashlib.sha1(
        b'{"bandwidth_mbit":null,"jitter_ms":0.0,"latency_ms":50.0,"loss_pct":0.0,"mtu":1500}'
    ).hexdigest()[:12]


# --------------------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"latency_ms": -1}, "latency_ms"),
        ({"latency_ms": 10, "jitter_ms": 11}, "jitter_ms"),
        ({"latency_ms": 10, "jitter_ms": -1}, "jitter_ms"),
        ({"latency_ms": 10, "loss_pct": 100}, "loss_pct"),
        ({"latency_ms": 10, "loss_pct": -0.1}, "loss_pct"),
        ({"latency_ms": 10, "bandwidth_mbit": 0}, "bandwidth_mbit"),
        ({"latency_ms": 10, "bandwidth_mbit": -5}, "bandwidth_mbit"),
        ({"latency_ms": float("nan")}, "latency_ms"),
        ({"latency_ms": float("inf")}, "latency_ms"),
        ({"latency_ms": "fast"}, "latency_ms"),
    ],
)
def test_invalid_profiles_raise_value_error(kwargs: dict, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        NetworkProfile(**kwargs)


@pytest.mark.parametrize("mtu", [1279, 1501, 9000, 0, -1])
def test_mtu_outside_the_supported_range_is_rejected_with_explanation(mtu: int) -> None:
    """1280 (IPv6 minimum link MTU) .. 1500 (Ethernet) is the supported axis; outside it is an error."""
    with pytest.raises(ValueError, match=r"\[1280, 1500\]"):
        NetworkProfile(20, mtu=mtu)


@pytest.mark.parametrize("mtu", [1500.5, 1399.5])
def test_non_integer_mtu_is_rejected(mtu: float) -> None:
    with pytest.raises(ValueError, match="mtu must be an integer"):
        NetworkProfile(20, mtu=mtu)  # type: ignore[arg-type]


@pytest.mark.parametrize("mtu", [1280, 1360, 1400, 1450, 1500])
def test_every_mtu_on_the_supported_axis_is_accepted_and_keys_a_distinct_profile(mtu: int) -> None:
    """The MTU is the primary variable of the packet-boundary experiment, so it must key its own block."""
    profile = NetworkProfile(20, loss_pct=1.0, mtu=mtu)
    assert profile.mtu == mtu and isinstance(profile.mtu, int)
    assert profile.profile_id != NetworkProfile(20, loss_pct=1.0, mtu=1500).profile_id or mtu == 1500


def test_mss_arithmetic_and_segment_prediction() -> None:
    """``advertised_mss = mtu - 40`` (the SYN option), ``effective_mss = mtu - 52`` (timestamps on)."""
    from pqbench.profiles import advertised_mss, effective_mss, segments_for

    assert advertised_mss(1500) == 1460 and effective_mss(1500) == 1448
    assert advertised_mss(1280) == 1240 and effective_mss(1280) == 1228
    # the measured ClientHello sizes on this machine, against the predicted crossing points
    sparrow, falcon, osprey, condor = 220, 1372, 1404, 1756
    assert [segments_for(sparrow, m) for m in (1500, 1450, 1400, 1360, 1280)] == [1, 1, 1, 1, 1]
    assert [segments_for(osprey, m) for m in (1500, 1450, 1400, 1360, 1280)] == [1, 2, 2, 2, 2]
    assert [segments_for(falcon, m) for m in (1500, 1450, 1400, 1360, 1280)] == [1, 1, 2, 2, 2]
    assert segments_for(condor, 1500) == 2, "ML-KEM-1024 splits even at Ethernet MTU"
    assert segments_for(0, 1500) == 0


def test_jitter_equal_to_latency_allowed_and_zero_profile_allowed() -> None:
    NetworkProfile(10, jitter_ms=10)
    NetworkProfile(0)


# --------------------------------------------------------------------------------------
# derived quantities (the half-delay arithmetic)
# --------------------------------------------------------------------------------------


def test_half_delay_arithmetic() -> None:
    p = NetworkProfile(50, jitter_ms=4)
    assert p.per_direction_delay_ms == 25.0
    assert p.per_direction_jitter_ms == 2.0
    assert p.configured_rtt_ms == 50.0  # 2 * 25 ms == the target RTT, NOT 100 ms
    assert 2 * p.per_direction_delay_ms == p.configured_rtt_ms
    assert NetworkProfile(5).per_direction_delay_ms == 2.5
    assert NetworkProfile(0).per_direction_delay_ms == 0.0


def test_loss_e2e_roundtrip() -> None:
    assert NetworkProfile(0).loss_pct_e2e_roundtrip == 0.0
    assert NetworkProfile(0, loss_pct=1).loss_pct_e2e_roundtrip == pytest.approx(1.99)
    assert NetworkProfile(0, loss_pct=0.5).loss_pct_e2e_roundtrip == pytest.approx(0.9975)
    assert NetworkProfile(0, loss_pct=5).loss_pct_e2e_roundtrip == pytest.approx(9.75)


def test_rtt_jitter_std() -> None:
    assert NetworkProfile(50).rtt_jitter_std_ms == 0.0
    assert NetworkProfile(50, jitter_ms=10).rtt_jitter_std_ms == pytest.approx(4.08, abs=0.01)


def test_label_variants() -> None:
    assert NetworkProfile(50).label() == "50ms/0%"
    assert NetworkProfile(20, loss_pct=0.5).label() == "20ms/0.5%"
    assert NetworkProfile(20, jitter_ms=4).label() == "20ms/0%/j4"
    assert NetworkProfile(20, bandwidth_mbit=10).label() == "20ms/0%/10mbit"
    assert NetworkProfile(100, jitter_ms=2.5, loss_pct=1, bandwidth_mbit=1.5).label() == "100ms/1%/j2.5/1.5mbit"


def test_to_dict_from_dict_roundtrip() -> None:
    p = NetworkProfile(100, jitter_ms=2, loss_pct=1, bandwidth_mbit=10)
    d = p.to_dict()
    assert d == {"latency_ms": 100.0, "jitter_ms": 2.0, "loss_pct": 1.0, "mtu": 1500, "bandwidth_mbit": 10.0}
    assert NetworkProfile.from_dict(d) == p
    assert NetworkProfile.from_dict(json.loads(json.dumps(d))) == p
    assert NetworkProfile.from_dict({"latency_ms": 20}) == NetworkProfile(20)


def test_from_dict_rejects_unknown_or_missing_keys() -> None:
    with pytest.raises(ValueError, match="unknown"):
        NetworkProfile.from_dict({"latency_ms": 20, "latency": 20})
    with pytest.raises(ValueError, match="latency_ms"):
        NetworkProfile.from_dict({"loss_pct": 1})


# --------------------------------------------------------------------------------------
# TrialConfig
# --------------------------------------------------------------------------------------


def _config(**overrides: object) -> TrialConfig:
    kwargs: dict = {
        "profile": NetworkProfile(50, loss_pct=1),
        "kex_config": KexConfig.HYBRID,
        "cert_profile": CertProfile.ECDSA_P256,
        "chain_depth": 2,
        "repetition_index": 7,
        "is_warmup": False,
        "capture_packets": True,
    }
    kwargs.update(overrides)
    return TrialConfig(**kwargs)


def test_trial_config_keys_and_cert_dir() -> None:
    cfg = _config()
    pid = cfg.profile.profile_id
    # the recovery arm is part of the cell key (schema v3); the default is the control
    assert cfg.cell_key == (pid, "hybrid", "ecdsa_p256", 2, "base")
    assert cfg.trial_key == (pid, "hybrid", "ecdsa_p256", 2, "base", 7)
    low = _config(recovery_arm="rto_low")
    assert low.recovery_arm is RecoveryArm.RTO_LOW
    assert low.cell_key == (pid, "hybrid", "ecdsa_p256", 2, "rto_low")
    assert low.trial_key != cfg.trial_key, "the two arms of a cell are different trials"
    assert cfg.cert_dir(Path("/fixtures/certs")) == Path("/fixtures/certs/ecdsa_p256/depth2")
    assert cfg.cert_dir(Path("/fixtures/certs")) / "ca.pem" == Path("/fixtures/certs/ecdsa_p256/depth2/ca.pem")


def test_trial_config_coerces_enum_strings() -> None:
    cfg = _config(kex_config="pq_only", cert_profile="mldsa44")
    assert cfg.kex_config is KexConfig.PQ_ONLY
    assert cfg.cert_profile is CertProfile.MLDSA44
    assert cfg.cell_key[1:3] == ("pq_only", "mldsa44")


@pytest.mark.parametrize("depth", [0, 4, -1, 1.5])
def test_trial_config_rejects_invalid_depth(depth: object) -> None:
    with pytest.raises(ValueError, match="chain_depth"):
        _config(chain_depth=depth)


def test_trial_config_rejects_negative_repetition_and_bad_enum() -> None:
    with pytest.raises(ValueError, match="repetition_index"):
        _config(repetition_index=-1)
    with pytest.raises(ValueError):
        _config(kex_config="pq-only")  # kebab-case is the wrong spelling
    with pytest.raises(ValueError, match="profile"):
        _config(profile={"latency_ms": 5})


def test_trial_config_is_frozen_and_hashable() -> None:
    cfg = _config()
    with pytest.raises(AttributeError):
        cfg.repetition_index = 1  # type: ignore[misc]
    assert cfg == _config()
    assert len({cfg, _config(), _config(repetition_index=8)}) == 2


def test_gemodel_params_give_the_requested_mean_loss_and_burst() -> None:
    """DESIGN §13.37: simple Gilbert model, stationary loss p/(p+r) and mean burst 1/r."""
    from pqbench.profiles import gemodel_params, loss_model_name

    for loss, burst in ((1.0, 2.0), (5.0, 2.0), (0.5, 1.0), (2.0, 3.5)):
        p, r = gemodel_params(loss, burst)
        assert 100.0 * p / (p + r) == pytest.approx(loss)
        assert 100.0 / r == pytest.approx(burst)
    assert loss_model_name(0.0) == "per_direction"
    assert loss_model_name(2.0) == "gilbert_elliott_burst2_per_direction"
    for bad in ((0.0, 2.0), (1.0, 0.5), (1.0, 51.0)):
        with pytest.raises(ValueError):
            gemodel_params(*bad)
