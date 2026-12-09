"""Time-balanced waves (DESIGN.md §13.44): every wave is a complete, balanced pass over the grid."""

from __future__ import annotations

from collections import Counter

import pytest

from pqbench.sweep import SweepConfig, SweepPlanner


def _cfg(**kw: object) -> SweepConfig:
    base: dict[str, object] = dict(latencies_ms=(20, 100), losses_pct=(0, 5), kex_configs=("hybrid",),
                                   recovery_arms=("base", "ack_hold"), repetitions=8, warmup=1)
    base.update(kw)
    return SweepConfig(**base)  # type: ignore[arg-type]


def test_single_wave_plan_is_unchanged() -> None:
    one = SweepPlanner(_cfg(), ["hybrid"], ["ecdsa_p256"]).plan(seed=7)
    explicit = SweepPlanner(_cfg(waves=1), ["hybrid"], ["ecdsa_p256"]).plan(seed=7)
    assert one == explicit
    assert "waves" not in _cfg().to_dict() and _cfg(waves=4).to_dict()["waves"] == 4


def test_every_wave_holds_an_equal_share_of_every_cell() -> None:
    plan = SweepPlanner(_cfg(waves=4), ["hybrid"], ["ecdsa_p256"]).plan(seed=3)
    assert len(plan) == 4 * 2 * 8  # profiles x arms x repetitions
    per_wave = len(plan) // 4
    for w in range(4):
        chunk = plan[w * per_wave:(w + 1) * per_wave]
        cells = Counter((t.profile.profile_id, t.recovery_arm.value) for t in chunk)
        assert len(cells) == 8 and set(cells.values()) == {2}
    # repetition indices stay unique per cell; warm-up only at the start of wave 1
    keys = Counter(t.trial_key for t in plan)
    assert set(keys.values()) == {1}
    assert all(t.is_warmup == (t.repetition_index < 1) for t in plan)
    assert not any(t.is_warmup for t in plan[per_wave:])


def test_waves_must_divide_repetitions() -> None:
    with pytest.raises(ValueError, match="multiple of waves"):
        _cfg(waves=3)
    with pytest.raises(ValueError, match="waves must be"):
        _cfg(waves=0)


def test_estimate_counts_one_netem_setup_per_block() -> None:
    one = SweepPlanner(_cfg(), ["hybrid"], ["ecdsa_p256"])
    four = SweepPlanner(_cfg(waves=4), ["hybrid"], ["ecdsa_p256"])
    e1 = one.estimate_duration(one.plan(seed=1))
    e4 = four.estimate_duration(four.plan(seed=1))
    assert e4.trials == e1.trials and e4.setup_s > e1.setup_s
