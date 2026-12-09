"""DESIGN §13.41: the idle-vCPU timer keeper decision and the wall-clock step guard (pure logic)."""
from __future__ import annotations

import pytest

from pqbench import commands as timing_commands
from pqbench import timing
from pqbench.commands import FakeResponse, FakeRunner
from pqbench.timing import clock_snapshot as real_clock_snapshot
from pqbench.timing import guest_agent_state as real_guest_agent_state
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


def test_auto_engages_on_a_lima_guest_whatever_it_measures() -> None:
    """A busy guest idles less and measures a low overshoot; on Lima the keeper runs anyway."""
    for value in (0.03, None, float("nan")):
        d = timing.decide_keeper("auto", value, lima_guest=True)
        assert d.enabled and "lima-guestagent is active" in d.reason
    assert not timing.decide_keeper("off", 9.0, lima_guest=True).enabled
    assert timing.decide_keeper("auto", 2.6, lima_guest=True).reason.startswith("idle timers wake 2.600 ms late")


def test_guest_agent_state_reads_systemctl() -> None:
    runner = FakeRunner()
    runner.expect(["systemctl", "is-active"], FakeResponse(stdout="active\n"))
    assert real_guest_agent_state(runner) == "active"
    runner = FakeRunner()
    runner.expect(["systemctl"], FakeResponse(returncode=127, stderr="systemctl: not found"))
    assert real_guest_agent_state(runner) is None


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
    assert (sync, change) == (2, 0)  # the Clock change 0.08 s after the first SyncTime is the same step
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
    end = timing.ClockSnapshot(end.taken_at, end.guest_agent, True, 5, 1, end.recent, steps=(
        timing.ClockStep(-5.0, "synctime"), *end.recent, timing.ClockStep(500.0, "clock_change")))
    assert timing.clock_note("start", start) == (
        "clock_guard start: guest_agent=active journal=yes synctime_total=1 clock_change_total=1 steps_last_300s=0"
    )
    assert timing.clock_note("end", end).endswith("steps_last_300s=1 max_drift_ms=50.0")
    assert timing.clock_steps_between(start, end) == 2  # by timestamp: the step before `start` is not counted
    unreadable = _snap([], readable=False)
    assert timing.clock_steps_between(start, unreadable) is None
    assert "synctime_total=? clock_change_total=? steps_last_300s=?" in timing.clock_note("end", unreadable)


def test_clock_snapshot_reads_systemctl_and_journal() -> None:
    runner = FakeRunner()
    runner.expect(["systemctl", "is-active"], FakeResponse(stdout="active\n"))
    runner.expect(["journalctl"], FakeResponse(stdout=JOURNAL))
    snap = real_clock_snapshot(runner, window_s=100.0, now=lambda: 1765311700.0)
    assert snap.guest_agent == "active" and snap.journal_readable
    assert (snap.synctime_total, snap.clock_change_total, len(snap.recent)) == (2, 0, 1)
    assert len(snap.steps) == 2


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


def test_merge_keeps_a_clock_change_that_no_synctime_explains() -> None:
    steps = [timing.ClockStep(100.0, "synctime", 5.0), timing.ClockStep(101.5, "clock_change"),
             timing.ClockStep(400.0, "clock_change")]
    assert [(s.ts, s.kind) for s in timing.merge_witnesses(steps)] == [(100.0, "synctime"), (400.0, "clock_change")]


def test_steps_between_survives_journal_rotation() -> None:
    """Totals can drop when journald vacuums; counting by timestamp still sees the new steps."""
    start = timing.ClockSnapshot(1000.0, "active", True, 10, 0, ())
    new = tuple(timing.ClockStep(1000.0 + 70 * k, "synctime") for k in (1, 2, 3))
    end = timing.ClockSnapshot(2000.0, "active", True, 8, 0, (), steps=new)
    assert timing.clock_steps_between(start, end) == 3


def test_clock_snapshot_never_raises() -> None:
    class _Hung:
        def run(self, argv: object, **_k: object) -> object:
            raise timing_commands.CommandTimeout(list(argv), 30.0, "", "")  # type: ignore[arg-type]

    snap = real_clock_snapshot(_Hung(), now=lambda: 1.0)  # type: ignore[arg-type]
    assert not snap.journal_readable and snap.guest_agent is None
    assert timing.clock_guard_verdict(snap)[0]


def test_an_unprivileged_journal_is_unreadable_not_quiet() -> None:
    runner = FakeRunner()
    runner.expect(["systemctl"], FakeResponse(stdout="active\n"))
    runner.expect(["journalctl"], FakeResponse(returncode=1, stderr=(
        "Hint: You are currently not seeing messages from other users and the system.\n")))
    snap = real_clock_snapshot(runner, now=lambda: 5.0)
    assert not snap.journal_readable
    assert timing.clock_guard_verdict(snap)[1] == "clock guard: journal not readable, steps unknown"


def test_a_journalctl_without_pcre2_is_unreadable_not_quiet() -> None:
    runner = FakeRunner()
    runner.expect(["systemctl"], FakeResponse(stdout="active\n"))
    runner.expect(["journalctl"], FakeResponse(returncode=1, stderr="Compiled without pattern matching support\n"))
    assert not real_clock_snapshot(runner, now=lambda: 5.0).journal_readable


def test_stored_keeper_reads_the_last_record_and_defaults_off() -> None:
    assert timing.stored_keeper("x\ntimer_keeper=on mode=auto idle_overshoot_median=2.5ms")
    assert not timing.stored_keeper("timer_keeper=on mode=on\ntimer_keeper=off mode=off")
    assert not timing.stored_keeper("smoke; tcp_metrics_policy=flush_per_trial")  # predates the keeper
    assert not timing.stored_keeper(None)


def test_a_resumed_run_keeps_its_keeper_regime() -> None:
    auto_on = timing.decide_keeper("auto", 2.6)
    kept = timing.resume_keeper(False, auto_on)
    assert not kept.enabled and "kept the run's timer_keeper=off" in kept.reason
    assert timing.resume_keeper(True, auto_on) is auto_on
    with pytest.raises(ValueError, match="contradicts the resumed run"):
        timing.resume_keeper(False, timing.decide_keeper("on", None))
    drift = timing.resume_keeper(False, timing.decide_keeper("on", None), allow_drift=True)
    assert drift.enabled and "ENV DRIFT on resume: timer_keeper off -> on" in drift.reason


def test_timer_keeper_reaps_children_when_interrupted_during_settle(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = FakeRunner()
    runner.expect(lambda argv: "keep" in argv, FakeResponse(exit_after_s=None))
    keeper = timing.TimerKeeper(runner, True, cpus=[0, 1], settle_s=0.01)

    def interrupt(_s: float) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(timing.time, "sleep", interrupt)
    with pytest.raises(KeyboardInterrupt):
        with keeper:
            pass
    assert keeper.running == 0
