"""Timing fidelity of the host: the idle-vCPU timer keeper and the wall-clock step guard.

Two problems seen in the Lima (Apple Virtualization.framework) VM, both DESIGN §13.41:

1. **Idle-vCPU timer lateness.**  A vCPU that has gone idle (WFI) is woken by its programmed timer
   0 .. ~5.3 ms late (about 20 % of the timeout, capped; ``scripts/timer_overshoot.py``).  netem's
   delay is a kernel hrtimer, so every emulated direction arrives late by that amount and a 50 ms
   RTT measures ~+5..7 ms high with a 0..10 ms spread (``docs/measurements/rtt-offset-2026-12-09.tsv``).
   A *keeper* -- one pinned process per online CPU that sleeps for 1 ms in a loop -- bounds the
   lateness: a CPU that wakes runs every hrtimer that has already expired.  Measured: +0.2 ms at
   50 ms, ~3 % guest CPU.  It also shortens the handshake's own wake-ups (see DESIGN §13.41), so
   keeper and non-keeper runs are different environments and are never pooled.  :class:`TimerKeeper` runs it; the decision
   of whether to run it is :func:`decide_keeper`, from an in-process overshoot measurement.

2. **Wall-clock steps.**  Lima's guest agent steps ``CLOCK_REALTIME`` when it drifts from the host
   (journal ``SyncTime: system time synchronized with host``), at times about every 70 s.  ping and
   pcap timestamps are wall-clock, so a step corrupts them.  :func:`clock_snapshot` reads the
   evidence (guest-agent state, SyncTime and ``Clock change detected`` journal lines);
   :func:`clock_guard_verdict` refuses a sweep while steps are occurring.

Everything that decides is a pure function of its inputs and is unit-tested; the impure parts are
thin and go through the :class:`~pqbench.commands.CommandRunner` seam.
"""

from __future__ import annotations

import argparse
import ctypes
import logging
import os
import re
import signal
import statistics
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from types import TracebackType

from pqbench.commands import CommandRunner, ProcessHandle

__all__ = [
    "CLOCK_GUARD_WINDOW_S",
    "KEEPER_MODES",
    "KEEPER_PERIOD_US",
    "KEEPER_RESIDUAL_WARN_MS",
    "KEEPER_THRESHOLD_MS",
    "ClockSnapshot",
    "ClockStep",
    "KeeperDecision",
    "TimerKeeper",
    "clock_guard_verdict",
    "clock_note",
    "clock_snapshot",
    "clock_steps_between",
    "decide_keeper",
    "guest_agent_state",
    "measure_timer_overshoot",
    "merge_witnesses",
    "parse_clock_steps",
    "resume_keeper",
    "stored_keeper",
]

log = logging.getLogger("pqbench.timing")

#: ``--timer-keeper`` values: ``auto`` runs the keeper iff the measured idle overshoot exceeds
#: :data:`KEEPER_THRESHOLD_MS`; ``on``/``off`` force it.
KEEPER_MODES = ("auto", "on", "off")
#: The keeper's sleep period.  2 ms left +0.4 ms at 50 ms RTT and outliers; 1 ms gave +0.2 ms at
#: ~3 % guest CPU; 0.5 ms gave the same offset at ~7 % (rtt-offset-2026-12-09.tsv, section G).
KEEPER_PERIOD_US = 1000
#: Median idle overshoot of a 25 ms sleep above which ``auto`` engages the keeper.  The Lima VM
#: measured ~2..3 ms.  A bare-metal or WSL2 kernel is *expected* to overshoot by tens of
#: microseconds (not yet measured here: a run's ``idle_overshoot_median`` note will show it).
KEEPER_THRESHOLD_MS = 0.5
#: Median overshoot *with the keeper running* above which the sweep warns that the host itself is
#: starving the VM (seen with a CPU-heavy foreground app on the Mac: 25 ms sleeps 10 ms late idle,
#: still 4 ms late with the keeper).  Quiet host with the keeper: ~0.1 ms.
KEEPER_RESIDUAL_WARN_MS = 1.0
#: Sleep length and sample count of the overshoot probe (25 ms = the per-direction delay at 50 ms RTT).
OVERSHOOT_SLEEP_MS = 25.0
OVERSHOOT_SAMPLES = 20
_PR_SET_TIMERSLACK = 29
_PR_GET_TIMERSLACK = 30


# --------------------------------------------------------------------------------------------
# Timer keeper
# --------------------------------------------------------------------------------------------


def _set_timer_slack_ns(ns: int) -> bool:
    """prctl(PR_SET_TIMERSLACK) for this thread (Linux only); False when unavailable."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        return int(ctypes.CDLL(None, use_errno=True).prctl(_PR_SET_TIMERSLACK, ns, 0, 0, 0)) == 0
    except (OSError, AttributeError):
        return False


def _get_timer_slack_ns() -> int | None:
    """prctl(PR_GET_TIMERSLACK) for this thread (Linux only); None when unavailable."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        value = int(ctypes.CDLL(None, use_errno=True).prctl(_PR_GET_TIMERSLACK, 0, 0, 0, 0))
    except (OSError, AttributeError):
        return None
    return value if value > 0 else None


def measure_timer_overshoot(
    sleep_ms: float = OVERSHOOT_SLEEP_MS,
    samples: int = OVERSHOOT_SAMPLES,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock_ns: Callable[[], int] = time.monotonic_ns,
) -> float:
    """Median lateness (ms) of ``samples`` sleeps of ``sleep_ms``, with 1 ns timer slack.

    The only lateness left is the kernel's and the hypervisor's: the quantity that makes netem late.
    """
    if samples < 1:
        raise ValueError("samples must be >= 1")
    previous = _get_timer_slack_ns()
    _set_timer_slack_ns(1)
    late: list[float] = []
    try:
        for _ in range(samples):
            t0 = clock_ns()
            sleep(sleep_ms / 1000.0)
            late.append((clock_ns() - t0) / 1e6 - sleep_ms)
    finally:
        if previous is not None:
            _set_timer_slack_ns(previous)  # the caller's thread keeps its own slack
    return float(statistics.median(late))


@dataclass(frozen=True, slots=True)
class KeeperDecision:
    """Whether to run the keeper, and the evidence (recorded in ``runs.notes``)."""

    enabled: bool
    mode: str
    overshoot_ms: float | None
    reason: str

    def note(self, cpus: int | None = None) -> str:
        over = "n/a" if self.overshoot_ms is None else f"{self.overshoot_ms:.3f}ms"
        parts = [
            f"timer_keeper={'on' if self.enabled else 'off'}",
            f"mode={self.mode}",
            f"idle_overshoot_median={over}",
        ]
        if self.enabled:
            parts.append(f"period_us={KEEPER_PERIOD_US}")
            if cpus is not None:
                parts.append(f"cpus={cpus}")
        return " ".join(parts) + f" ({self.reason})"


def decide_keeper(
    mode: str,
    overshoot_ms: float | None,
    threshold_ms: float = KEEPER_THRESHOLD_MS,
    *,
    lima_guest: bool = False,
) -> KeeperDecision:
    """Pure: ``on``/``off`` force; ``auto`` engages iff the measured overshoot exceeds the threshold
    or the host is a Lima guest (``lima_guest``: ``lima-guestagent`` is active).

    The Lima rule exists because ``auto`` decides once, at start, and a guest that another workload
    keeps busy idles less and so measures a low overshoot; the keeper would then stay off for the
    whole run although the guest is the one that needs it.  An unmeasurable overshoot
    (``None``/NaN) on a non-Lima host leaves the keeper off: it never runs on a guess there, and the
    per-block RTT verification still catches a late link.
    """
    if mode not in KEEPER_MODES:
        raise ValueError(f"timer keeper mode must be one of {KEEPER_MODES}, not {mode!r}")
    measured = overshoot_ms is not None and overshoot_ms == overshoot_ms  # not NaN
    if mode == "on":
        return KeeperDecision(True, mode, overshoot_ms, "forced on")
    if mode == "off":
        return KeeperDecision(False, mode, overshoot_ms, "forced off")
    if measured:
        assert overshoot_ms is not None
        if overshoot_ms > threshold_ms:
            return KeeperDecision(
                True, mode, overshoot_ms, f"idle timers wake {overshoot_ms:.3f} ms late > {threshold_ms:g} ms threshold"
            )
        below = f"idle timer lateness {overshoot_ms:.3f} ms <= {threshold_ms:g} ms"
    else:
        overshoot_ms = None
        below = "overshoot not measurable"
    if lima_guest:
        return KeeperDecision(True, mode, overshoot_ms, f"{below}, but {GUEST_AGENT_UNIT} is active (Lima guest)")
    return KeeperDecision(False, mode, overshoot_ms, below)


_KEEPER_NOTE = re.compile(r"\btimer_keeper=(on|off)\b")


def stored_keeper(notes: str | None) -> bool:
    """Pure: was the keeper on in a run, from its ``runs.notes``?  The last record wins.

    A run with no record predates the keeper (DESIGN §13.41) and so ran without one: False.
    """
    found = _KEEPER_NOTE.findall(notes or "")
    return bool(found) and found[-1] == "on"


def resume_keeper(stored_on: bool, wanted: KeeperDecision, *, allow_drift: bool = False) -> KeeperDecision:
    """Pure: the keeper decision for a resumed run, which must not change regime part-way.

    ``auto`` follows the stored run whatever it measures now.  An explicit ``on``/``off`` that
    contradicts the stored run raises ``ValueError`` unless ``allow_drift`` (``--allow-env-drift``),
    in which case the reason says so and goes into ``runs.notes``.
    """
    if wanted.enabled == stored_on:
        return wanted
    stored_txt = "on" if stored_on else "off"
    if wanted.mode == "auto":
        return KeeperDecision(
            stored_on, wanted.mode, wanted.overshoot_ms,
            f"resume: kept the run's timer_keeper={stored_txt} (auto alone would have chosen "
            f"{'on' if wanted.enabled else 'off'}: {wanted.reason})",
        )
    if not allow_drift:
        raise ValueError(
            f"--timer-keeper {wanted.mode} contradicts the resumed run (timer_keeper={stored_txt}); mixing "
            "keeper regimes in one run confounds its RTTs (DESIGN §13.41). Use --timer-keeper auto, or "
            "--allow-env-drift to record the change"
        )
    return KeeperDecision(
        wanted.enabled, wanted.mode, wanted.overshoot_ms,
        f"ENV DRIFT on resume: timer_keeper {stored_txt} -> {'on' if wanted.enabled else 'off'} (--allow-env-drift)",
    )


def keeper_argv(cpu: int, period_us: int = KEEPER_PERIOD_US, python: str = sys.executable) -> list[str]:
    """argv of one keeper child (``python -m pqbench.timing keep``)."""
    return [python, "-m", "pqbench.timing", "keep", "--cpu", str(cpu), "--period-us", str(period_us)]


def online_cpus() -> list[int]:
    """CPUs this process may run on (Linux ``sched_getaffinity``; ``[0..cpu_count)`` elsewhere)."""
    getaff = getattr(os, "sched_getaffinity", None)
    if getaff is not None:
        return sorted(getaff(0))
    return list(range(os.cpu_count() or 1))


@dataclass
class TimerKeeper:
    """Context manager: one keeper child per CPU while active (no-op when ``enabled`` is False).

    The children are started through the runner (``start_new_session``) and are terminated, then
    killed, on exit -- including on an exception.  If the sweep dies without exiting the context
    (SIGKILL), each child gets SIGTERM from ``PR_SET_PDEATHSIG`` and also exits once re-parented.
    Enter it on the main thread: ``PR_SET_PDEATHSIG`` follows the *thread* that started the child.
    """

    runner: CommandRunner
    enabled: bool
    cpus: Sequence[int] = field(default_factory=online_cpus)
    period_us: int = KEEPER_PERIOD_US
    settle_s: float = 0.3
    _procs: list[ProcessHandle] = field(default_factory=list, init=False, repr=False)

    def __enter__(self) -> TimerKeeper:
        if not self.enabled:
            return self
        # __exit__ never runs if __enter__ raises, so any exit from here -- a failed spawn, a dead
        # child, or a Ctrl-C during the settle sleep -- must reap the children itself.
        try:
            for cpu in self.cpus:
                self._procs.append(
                    self.runner.popen(keeper_argv(cpu, self.period_us), stdout=False, stderr=False)
                )
            if self.settle_s > 0:
                time.sleep(self.settle_s)
            dead = [p for p in self._procs if p.poll() is not None]
            if dead:
                raise RuntimeError(f"{len(dead)} of {len(self.cpus)} timer keeper process(es) exited at start")
        except BaseException:
            self.stop()
            raise
        log.info("timer keeper running on %d CPU(s), period %d us", len(self._procs), self.period_us)
        return self

    @property
    def running(self) -> int:
        return sum(1 for p in self._procs if p.poll() is None)

    def stop(self) -> None:
        for p in self._procs:
            if p.poll() is None:
                p.terminate()
        for p in self._procs:
            try:
                p.wait(timeout=2.0)
            except Exception:  # noqa: BLE001 - escalate to SIGKILL whatever the wait raised
                p.kill()
                try:
                    p.wait(timeout=2.0)
                except Exception:  # noqa: BLE001
                    log.warning("timer keeper child did not exit after SIGKILL")
        self._procs.clear()

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.stop()


def _keep(cpu: int, period_us: int) -> int:  # pragma: no cover - exercised in the VM, not in unit tests
    setaff = getattr(os, "sched_setaffinity", None)
    if setaff is not None:
        setaff(0, {cpu})
    _set_timer_slack_ns(1)
    parent = os.getppid()
    if sys.platform.startswith("linux"):
        # PR_SET_PDEATHSIG: SIGTERM when the sweep dies, even by SIGKILL (the child has its own session).
        # Caveat: the signal fires when the parent *thread* that forked the child exits, not the
        # parent process.  That is right while TimerKeeper is entered on the sweep's main thread;
        # if it ever moves into a worker thread, that thread's exit would kill the keeper early.
        ctypes.CDLL(None, use_errno=True).prctl(1, int(signal.SIGTERM), 0, 0, 0)
    period = period_us / 1e6
    try:
        n = 0
        while True:
            time.sleep(period)
            n += 1
            if n % 1000 == 0 and os.getppid() != parent:  # belt and braces: re-parented = orphaned
                return 0
    except KeyboardInterrupt:
        return 0


# --------------------------------------------------------------------------------------------
# Clock-step guard
# --------------------------------------------------------------------------------------------

#: Look-back window of the guard.  Lima stepped about every 70 s, so 300 s sees several steps; a
#: single step at boot stops blocking five minutes later.
CLOCK_GUARD_WINDOW_S = 300.0
GUEST_AGENT_UNIT = "lima-guestagent"

_STEP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("synctime", re.compile(r"SyncTime: system time synchronized with host(?: \(drift was (?P<drift>[-0-9.]+)(?P<unit>ms|s|µs|us|ns)\))?")),
    ("clock_change", re.compile(r"Clock change detected")),
)
_UNIX_TS = re.compile(r"^(?P<ts>\d+(?:\.\d+)?)\s")
_DRIFT_SCALE_MS = {"ms": 1.0, "s": 1000.0, "µs": 1e-3, "us": 1e-3, "ns": 1e-6}


@dataclass(frozen=True, slots=True)
class ClockStep:
    """One wall-clock step seen in the journal (``ts`` = unix seconds of the journal entry)."""

    ts: float
    kind: str  # "synctime" | "clock_change"
    drift_ms: float | None = None


def parse_clock_steps(lines: Iterable[str]) -> list[ClockStep]:
    """Pure: parse ``journalctl -o short-unix`` lines into steps (other lines are ignored).

    systemd-resolved's ``Clock change detected`` fires on any ``settimeofday`` -- it is the generic
    witness; SyncTime is Lima's own and carries the drift it corrected.
    """
    steps: list[ClockStep] = []
    for line in lines:
        m_ts = _UNIX_TS.match(line)
        if not m_ts:
            continue
        for kind, pattern in _STEP_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            drift: float | None = None
            if kind == "synctime" and m.group("drift") is not None:
                try:
                    drift = float(m.group("drift")) * _DRIFT_SCALE_MS[m.group("unit")]
                except ValueError:
                    drift = None
            steps.append(ClockStep(float(m_ts.group("ts")), kind, drift))
            break
    return steps


#: A ``Clock change detected`` this close to a SyncTime is the same step seen by a second witness.
WITNESS_MERGE_S = 2.0


def merge_witnesses(steps: Sequence[ClockStep], within_s: float = WITNESS_MERGE_S) -> list[ClockStep]:
    """Pure: one step per ``settimeofday``.

    A Lima SyncTime also makes systemd-resolved log ``Clock change detected``; counting both would
    double every number in ``runs.notes``.  A ``clock_change`` within ``within_s`` of a ``synctime``
    is dropped; one with no SyncTime nearby is a step by someone else and is kept.
    """
    sync_ts = [s.ts for s in steps if s.kind == "synctime"]
    kept = [
        s for s in steps
        if s.kind == "synctime" or not any(abs(s.ts - t) <= within_s for t in sync_ts)
    ]
    return sorted(kept, key=lambda s: s.ts)


@dataclass(frozen=True, slots=True)
class ClockSnapshot:
    """The guard's evidence at one instant.  ``None`` fields mean 'could not be read'.

    ``steps`` are this boot's steps after :func:`merge_witnesses`; ``synctime_total`` counts the
    Lima ones and ``clock_change_total`` the others (a ``Clock change detected`` with no SyncTime).
    """

    taken_at: float
    guest_agent: str | None  # systemctl is-active output ("active", "inactive", ...) or None
    journal_readable: bool
    synctime_total: int | None
    clock_change_total: int | None
    recent: tuple[ClockStep, ...] = ()  # steps within the window before taken_at
    window_s: float = CLOCK_GUARD_WINDOW_S
    steps: tuple[ClockStep, ...] = ()

    @property
    def total(self) -> int | None:
        if self.synctime_total is None or self.clock_change_total is None:
            return None
        return self.synctime_total + self.clock_change_total


def summarise_steps(steps: Sequence[ClockStep], now: float, window_s: float = CLOCK_GUARD_WINDOW_S) -> tuple[int, int, tuple[ClockStep, ...]]:
    """Pure: (synctime_total, clock_change_total, steps in ``(now - window_s, now]``), after merging."""
    merged = merge_witnesses(steps)
    sync = sum(1 for s in merged if s.kind == "synctime")
    change = sum(1 for s in merged if s.kind == "clock_change")
    recent = tuple(s for s in merged if now - window_s < s.ts <= now + 1.0)
    return sync, change, recent


def clock_guard_verdict(snap: ClockSnapshot, *, allow: bool = False) -> tuple[bool, str]:
    """Pure: may a sweep start?  Refused iff a step happened within the window and not ``allow``.

    Unreadable evidence (no journal, no systemd: WSL2, a container; a journal this user may not
    read) does not refuse -- the guard can only act on what it can see, and says so in the reason
    that goes into ``runs.notes``.
    """
    if not snap.journal_readable:
        return True, "clock guard: journal not readable, steps unknown"
    n = len(snap.recent)
    if n == 0:
        return True, f"clock guard: no wall-clock step in the last {snap.window_s:g} s"
    age = snap.taken_at - max(s.ts for s in snap.recent)
    what = f"{n} wall-clock step(s) in the last {snap.window_s:g} s (latest {age:.0f} s ago)"
    if allow:
        return True, f"clock guard: {what}; overridden by --allow-clock-steps"
    return False, (
        f"{what}: ping and pcap timestamps would be corrupted. Wait until the clock is quiet "
        f"(guest agent: {snap.guest_agent or 'unknown'}), or pass --allow-clock-steps to run anyway "
        "(recorded in runs.notes)"
    )


def clock_note(phase: str, snap: ClockSnapshot) -> str:
    """Pure: one ``runs.notes`` line for a snapshot (``phase`` = start | end)."""
    def fmt(v: int | None) -> str:
        return "?" if v is None else str(v)

    drift = [s.drift_ms for s in snap.recent if s.drift_ms is not None]
    parts = [
        f"clock_guard {phase}:",
        f"guest_agent={snap.guest_agent or 'none'}",
        f"journal={'yes' if snap.journal_readable else 'no'}",
        f"synctime_total={fmt(snap.synctime_total)}",
        f"clock_change_total={fmt(snap.clock_change_total)}",
        f"steps_last_{snap.window_s:g}s={len(snap.recent) if snap.journal_readable else '?'}",
    ]
    if drift:
        parts.append(f"max_drift_ms={max(abs(d) for d in drift):.1f}")
    return " ".join(parts)


def clock_steps_between(start: ClockSnapshot, end: ClockSnapshot) -> int | None:
    """Pure: steps the end snapshot saw between the two instants (None if either was unreadable).

    Counted by timestamp, not as a difference of totals, so journal rotation during a long sweep
    (which lowers the totals) cannot hide a step.
    """
    if not (start.journal_readable and end.journal_readable):
        return None
    return sum(1 for s in end.steps if start.taken_at < s.ts <= end.taken_at + 1.0)


#: journalctl stderr hints that it ran but could not see the system journal (an unprivileged user).
#: "pattern matching": a journalctl built without PCRE2 rejects ``--grep`` ("Compiled without
#: pattern matching support") and may exit 1, which would otherwise read as "no steps".
_JOURNAL_BLIND_HINTS = (
    "No journal files", "insufficient permissions", "not seeing messages", "Permission denied", "pattern matching",
)


def _guest_agent_state(runner: CommandRunner) -> str | None:
    """``systemctl is-active lima-guestagent``: ``active``, ``inactive``, ``not-installed`` or None.

    Never raises (None = unknown: no systemd, a timeout, a missing binary).
    """
    try:
        res = runner.run(["systemctl", "is-active", GUEST_AGENT_UNIT], timeout=10)
    except Exception as exc:  # noqa: BLE001 - the guard records 'unknown' rather than crash a preflight
        log.warning("systemctl is-active %s failed: %s", GUEST_AGENT_UNIT, exc)
        return None
    out = res.stdout.strip()
    if out and res.returncode in (0, 3, 4):  # 3 = inactive, 4 = no such unit
        return "not-installed" if res.returncode == 4 or "could not be found" in res.stderr else out
    return None


#: Public name (the sweep's keeper decision and check-env); clock_snapshot uses the private one, so a
#: test that stubs this one still exercises the snapshot's own systemctl read.
guest_agent_state = _guest_agent_state


def clock_snapshot(
    runner: CommandRunner, *, window_s: float = CLOCK_GUARD_WINDOW_S, now: Callable[[], float] = time.time
) -> ClockSnapshot:
    """Read the guard's evidence (read-only: ``systemctl is-active`` and ``journalctl``).

    Never raises: a command that times out or cannot start makes the evidence unreadable.
    """
    taken = now()
    agent = _guest_agent_state(runner)
    try:
        journal = runner.run(
            ["journalctl", "-b", "-o", "short-unix", "--no-pager", "-q",
             "--grep", "SyncTime: system time synchronized|Clock change detected"],
            timeout=30,
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("journalctl failed: %s", exc)
        return ClockSnapshot(taken, agent, False, None, None, (), window_s)
    # journalctl exits 1 when --grep matches nothing; anything else non-zero (or not found) = unreadable
    readable = journal.returncode in (0, 1) and not any(h in journal.stderr for h in _JOURNAL_BLIND_HINTS)
    if not readable:
        return ClockSnapshot(taken, agent, False, None, None, (), window_s)
    steps = merge_witnesses(parse_clock_steps(journal.stdout.splitlines()))
    sync, change, recent = summarise_steps(steps, taken, window_s)
    return ClockSnapshot(taken, agent, True, sync, change, recent, window_s, tuple(steps))


# --------------------------------------------------------------------------------------------
# python -m pqbench.timing
# --------------------------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:  # pragma: no cover - thin CLI
    parser = argparse.ArgumentParser(prog="python -m pqbench.timing")
    sub = parser.add_subparsers(dest="cmd", required=True)
    keep = sub.add_parser("keep", help="pinned 1 ms sleeper (one timer keeper child)")
    keep.add_argument("--cpu", type=int, required=True)
    keep.add_argument("--period-us", type=int, default=KEEPER_PERIOD_US)
    over = sub.add_parser("overshoot", help="print the median idle timer overshoot (ms)")
    over.add_argument("--sleep-ms", type=float, default=OVERSHOOT_SLEEP_MS)
    over.add_argument("--samples", type=int, default=OVERSHOOT_SAMPLES)
    args = parser.parse_args(argv)
    if args.cmd == "keep":
        return _keep(args.cpu, args.period_us)
    print(f"{measure_timer_overshoot(args.sleep_ms, args.samples):.3f}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
