"""DESIGN §13.39: the idle-vCPU timer keeper decision and the wall-clock step guard (pure logic)."""
from __future__ import annotations

import pytest

from pqbench import timing
from pqbench.commands import FakeResponse, FakeRunner
from pqbench.timing import clock_snapshot as real_clock_snapshot
from pqbench.timing import measure_timer_overshoot as real_measure_timer_overshoot

# Real journal lines from the Lima VM (journalctl -o short-unix), plus noise that must be ignored.
JOURNAL = """\
1765311578.123456 lima-pqbench lima-guestagent[942]: time="2026-12-09T20:19:38Z" level=info msg="SyncTime: system time synchronized with host (drift was 326.08602ms)"
1765311578.200000 lima-pqbench systemd-resolved[534]: Clock change detected. Flushing caches.
1765311600.000000 lima-pqbench systemd[1]: snapd.service: Consumed 210ms CPU time over 8.292s wall clock time
1765311670.500000 lima-pqbench lima-guestagent[942]: time="2026-12-09T20:21:10Z" level=info msg="SyncTime: system time synchronized with host (drift was 1.2s)"
-- No entries --
garbage line without a timestamp SyncTime: system time synchronized with host
"""


# -- keeper decision ----------------------------------------------------------------------------


def test_auto_engages_the_keeper_only_above_the_threshold() -> None:
    on = timing.decide_keeper("auto", 2.6)
    assert on.enabled and "2.600 ms late" in on.reason
    off = timing.decide_keeper("auto", 0.03)
    assert not off.enabled
    assert not timing.decide_keeper("auto", timing.KEEPER_THRESHOLD_MS).enabled  # strictly above


def test_auto_without_a_measurement_never_runs_on_a_guess() -> None:
    for value in (None, float("nan")):
        d = timing.decide_keeper("auto", value)
        assert not d.enabled and d.overshoot_ms is None and "not measurable" in d.reason


def test_forced_modes_ignore_the_measurement() -> None:
    assert timing.decide_keeper("on", 0.0).enabled
    assert not timing.decide_keeper("off", 9.0).enabled
    with pytest.raises(ValueError):
        timing.decide_keeper("sometimes", 1.0)


def test_keeper_note_carries_the_evidence() -> None:
    note = timing.decide_keeper("auto", 2.5).note(cpus=8)
    assert note.startswith("timer_keeper=on mode=auto idle_overshoot_median=2.500ms period_us=1000 cpus=8")
    assert timing.decide_keeper("off", None).note() == "timer_keeper=off mode=off idle_overshoot_median=n/a (forced off)"


def test_overshoot_is_the_median_lateness_in_ms() -> None:
    late_ns = iter([0, 26_000_000, 0, 25_500_000, 0, 30_000_000])  # 1.0, 0.5, 5.0 ms late
    sleeps: list[float] = []
    got = real_measure_timer_overshoot(25.0, 3, sleep=sleeps.append, clock_ns=lambda: next(late_ns))
    assert got == pytest.approx(1.0)
    assert sleeps == [0.025] * 3
    with pytest.raises(ValueError):
        real_measure_timer_overshoot(25.0, 0)


def test_keeper_argv_runs_this_package() -> None:
    assert timing.keeper_argv(3, 1000, python="/py") == ["/py", "-m", "pqbench.timing", "keep", "--cpu", "3", "--period-us", "1000"]


def test_timer_keeper_spawns_one_child_per_cpu_and_reaps_them() -> None:
    runner = FakeRunner()
    runner.expect(lambda argv: "keep" in argv, FakeResponse(exit_after_s=None))  # runs until signalled
    with timing.TimerKeeper(runner, True, cpus=[0, 1, 2], settle_s=0) as keeper:
        assert keeper.running == 3
    spawned = [c for c in runner.calls if "keep" in c]
    assert [c[c.index("--cpu") + 1] for c in spawned] == ["0", "1", "2"]
    assert keeper.running == 0


def test_disabled_timer_keeper_spawns_nothing() -> None:
    runner = FakeRunner()
    with timing.TimerKeeper(runner, False, cpus=[0, 1]):
        pass
    assert runner.calls == []


def test_timer_keeper_refuses_when_a_child_dies_at_start() -> None:
    runner = FakeRunner()
    runner.expect(lambda argv: "keep" in argv, FakeResponse(returncode=1))
    with pytest.raises(RuntimeError, match="exited at start"):
        with timing.TimerKeeper(runner, True, cpus=[0, 1], settle_s=0.01):
            pass


# -- clock-step guard ---------------------------------------------------------------------------


def test_parse_clock_steps_reads_synctime_with_drift_and_clock_change() -> None:
    steps = timing.parse_clock_steps(JOURNAL.splitlines())
    assert [(s.kind, s.drift_ms) for s in steps] == [
        ("synctime", pytest.approx(326.08602)),
        ("clock_change", None),
        ("synctime", pytest.approx(1200.0)),
    ]
    assert steps[0].ts == pytest.approx(1765311578.123456)


def test_summarise_counts_totals_and_the_window() -> None:
    steps = timing.parse_clock_steps(JOURNAL.splitlines())
    sync, change, recent = timing.summarise_steps(steps, now=1765311700.0, window_s=100.0)
    assert (sync, change) == (2, 1)
    assert [s.ts for s in recent] == [pytest.approx(1765311670.5)]


def _snap(recent_ages: list[float], *, readable: bool = True, now: float = 10_000.0) -> timing.ClockSnapshot:
    recent = tuple(timing.ClockStep(now - a, "synctime", 50.0) for a in recent_ages)
    return timing.ClockSnapshot(now, "active", readable, 5 if readable else None, 1 if readable else None, recent)


def test_guard_passes_a_quiet_clock() -> None:
    ok, reason = timing.clock_guard_verdict(_snap([]))
    assert ok and "no wall-clock step in the last 300 s" in reason


def test_guard_refuses_while_steps_are_occurring() -> None:
    ok, reason = timing.clock_guard_verdict(_snap([10.0, 80.0, 150.0]))
    assert not ok
    assert "3 wall-clock step(s) in the last 300 s (latest 10 s ago)" in reason
    assert "--allow-clock-steps" in reason and "guest agent: active" in reason


def test_guard_override_records_that_it_was_overridden() -> None:
    ok, reason = timing.clock_guard_verdict(_snap([10.0]), allow=True)
    assert ok and "overridden by --allow-clock-steps" in reason


def test_guard_cannot_refuse_on_evidence_it_cannot_read() -> None:
    ok, reason = timing.clock_guard_verdict(_snap([], readable=False))
    assert ok and "not readable" in reason


def test_clock_note_and_steps_between() -> None:
    start = timing.ClockSnapshot(0.0, "active", True, 1, 1, ())
    end = _snap([30.0])
    assert timing.clock_note("start", start) == (
        "clock_guard start: guest_agent=active journal=yes synctime_total=1 clock_change_total=1 steps_last_300s=0"
    )
    assert timing.clock_note("end", end).endswith("steps_last_300s=1 max_drift_ms=50.0")
    assert timing.clock_steps_between(start, end) == 4
    unreadable = _snap([], readable=False)
    assert timing.clock_steps_between(start, unreadable) is None
    assert "synctime_total=? clock_change_total=? steps_last_300s=?" in timing.clock_note("end", unreadable)


def test_clock_snapshot_reads_systemctl_and_journal() -> None:
    runner = FakeRunner()
    runner.expect(["systemctl", "is-active"], FakeResponse(stdout="active\n"))
    runner.expect(["journalctl"], FakeResponse(stdout=JOURNAL))
    snap = real_clock_snapshot(runner, window_s=100.0, now=lambda: 1765311700.0)
    assert snap.guest_agent == "active" and snap.journal_readable
    assert (snap.synctime_total, snap.clock_change_total, len(snap.recent)) == (2, 1, 1)


def test_clock_snapshot_without_systemd_is_unreadable_not_an_error() -> None:
    runner = FakeRunner()
    runner.expect(["systemctl"], FakeResponse(returncode=127, stderr="systemctl: not found"))
    runner.expect(["journalctl"], FakeResponse(returncode=127, stderr="journalctl: not found"))
    snap = real_clock_snapshot(runner, now=lambda: 5.0)
    assert snap.guest_agent is None and not snap.journal_readable and snap.total is None


def test_clock_snapshot_no_match_is_a_quiet_readable_journal() -> None:
    runner = FakeRunner()
    runner.expect(["systemctl"], FakeResponse(returncode=4, stdout="inactive\n", stderr="Unit lima-guestagent.service could not be found."))
    runner.expect(["journalctl"], FakeResponse(returncode=1, stdout=""))
    snap = real_clock_snapshot(runner, now=lambda: 5.0)
    assert snap.guest_agent == "not-installed" and snap.journal_readable and snap.total == 0
