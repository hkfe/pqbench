"""Command execution seam for pqbench.

Every system command the harness issues (``ip``, ``tc``, ``ethtool``, ``ping``,
``tcpdump``, ``pqbench-core`` ...) goes through a :class:`CommandRunner`.  The
real implementation is :class:`SubprocessRunner`; :class:`FakeRunner` scripts
canned responses and records every argv so that root-only code paths
(namespaces, qdiscs, captures) are unit-testable without privileges; and
:class:`RecordingRunner` wraps a real runner while recording what it ran (used
by ``check-env --verbose``).

This is the only module in the package (besides ``tests/fake_core.py``) that
imports :mod:`subprocess`.
"""

from __future__ import annotations

import io
import logging
import signal
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import IO, Protocol, runtime_checkable

from pqbench import PqbenchError

__all__ = [
    "CommandError",
    "CommandRunner",
    "CommandTimeout",
    "CompletedCommand",
    "FakeProcess",
    "FakeResponse",
    "FakeRunner",
    "Matcher",
    "ProcessHandle",
    "RecordingRunner",
    "SubprocessRunner",
]

#: Exit code reported when the executable itself could not be started
#: (``FileNotFoundError``), mirroring the shell convention.
EXIT_COMMAND_NOT_FOUND = 127
#: Exit code reported when the executable exists but may not be executed.
EXIT_COMMAND_NOT_EXECUTABLE = 126


class CommandError(PqbenchError):
    """A command exited non-zero while ``check=True`` was requested."""

    def __init__(self, argv: Sequence[str], returncode: int, stdout: str, stderr: str) -> None:
        self.argv: tuple[str, ...] = tuple(argv)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        detail = stderr.strip() or stdout.strip()
        message = f"command {list(self.argv)!r} exited with code {returncode}"
        if detail:
            message = f"{message}: {detail}"
        super().__init__(message)


class CommandTimeout(PqbenchError):
    """A command did not finish within its timeout (the process was killed first)."""

    def __init__(self, argv: Sequence[str], timeout: float, stdout: str, stderr: str) -> None:
        self.argv: tuple[str, ...] = tuple(argv)
        self.timeout = timeout
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(f"command {list(self.argv)!r} timed out after {timeout:g} s")


@dataclass(frozen=True, slots=True)
class CompletedCommand:
    """Outcome of a finished command (text mode, utf-8, ``errors="replace"``)."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str  # "" when capture=False
    stderr: str
    duration_s: float

    @property
    def ok(self) -> bool:
        """True iff the command exited with status 0."""
        return self.returncode == 0


@runtime_checkable
class ProcessHandle(Protocol):
    """The subset of :class:`subprocess.Popen` (text mode) the harness relies on."""

    pid: int
    args: Sequence[str]
    stdout: IO[str] | None
    stderr: IO[str] | None

    def poll(self) -> int | None:
        """Return the exit status if the process has exited, else ``None``."""
        ...

    def wait(self, timeout: float | None = None) -> int:
        """Wait for exit; raises :class:`subprocess.TimeoutExpired` when ``timeout`` elapses."""
        ...

    def send_signal(self, sig: int) -> None:
        """Deliver ``sig`` to the process."""
        ...

    def terminate(self) -> None:
        """Send SIGTERM."""
        ...

    def kill(self) -> None:
        """Send SIGKILL."""
        ...

    @property
    def returncode(self) -> int | None:
        """Exit status as last observed, ``None`` while running."""
        ...


@runtime_checkable
class CommandRunner(Protocol):
    """Runs system commands; injected into every class that needs privileges."""

    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = False,
        capture: bool = True,
        timeout: float | None = None,
        input: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CompletedCommand:
        """Run ``argv`` to completion.

        ``check=True`` turns a non-zero exit into :class:`CommandError`; a
        timeout kills the process and raises :class:`CommandTimeout`.  Text mode
        (utf-8, ``errors="replace"``); never ``shell=True``.
        """
        ...

    def popen(
        self,
        argv: Sequence[str],
        *,
        stdout: bool = True,
        stderr: bool = True,
        stdin: bool = False,
        start_new_session: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> ProcessHandle:
        """Start ``argv`` and return a handle.

        ``stdout``/``stderr`` True -> PIPE (text, line-buffered), False -> DEVNULL.
        ``stdin`` True -> PIPE, False -> DEVNULL.
        """
        ...


class SubprocessRunner:
    """The real :class:`CommandRunner`, backed by :mod:`subprocess`.

    A missing or non-executable binary is reported like a failed command
    (exit code 127 / 126 with the OS error text on stderr) rather than as a raw
    ``OSError``, so callers have a single failure path to inspect.
    """

    def __init__(self, *, logger: logging.Logger | None = None) -> None:
        self._log = logger or logging.getLogger("pqbench.commands")

    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = False,
        capture: bool = True,
        timeout: float | None = None,
        input: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CompletedCommand:
        """Run ``argv`` to completion (see :meth:`CommandRunner.run`)."""
        argv_t = tuple(str(a) for a in argv)
        self._log.debug("run %s", list(argv_t))
        started = time.perf_counter()
        try:
            proc = subprocess.run(  # noqa: S603 - argv list, never a shell string
                list(argv_t),
                capture_output=capture,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                input=input,
                env=dict(env) if env is not None else None,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            duration = time.perf_counter() - started
            out = _coerce_text(exc.stdout)
            err = _coerce_text(exc.stderr)
            self._log.warning("timeout after %.2fs: %s", duration, list(argv_t))
            raise CommandTimeout(argv_t, float(timeout or 0.0), out, err) from exc
        except (FileNotFoundError, PermissionError) as exc:
            duration = time.perf_counter() - started
            code = EXIT_COMMAND_NOT_FOUND if isinstance(exc, FileNotFoundError) else EXIT_COMMAND_NOT_EXECUTABLE
            err = f"{argv_t[0] if argv_t else '<empty argv>'}: {exc}"
            self._log.error("cannot start %s: %s", list(argv_t), exc)
            if check:
                raise CommandError(argv_t, code, "", err) from exc
            return CompletedCommand(argv_t, code, "", err, duration)
        duration = time.perf_counter() - started
        completed = CompletedCommand(
            argv_t,
            int(proc.returncode),
            proc.stdout if (capture and proc.stdout is not None) else "",
            proc.stderr if (capture and proc.stderr is not None) else "",
            duration,
        )
        if check and not completed.ok:
            raise CommandError(argv_t, completed.returncode, completed.stdout, completed.stderr)
        return completed

    def popen(
        self,
        argv: Sequence[str],
        *,
        stdout: bool = True,
        stderr: bool = True,
        stdin: bool = False,
        start_new_session: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> ProcessHandle:
        """Start ``argv`` (see :meth:`CommandRunner.popen`)."""
        argv_t = tuple(str(a) for a in argv)
        self._log.debug("popen %s", list(argv_t))
        try:
            proc: subprocess.Popen[str] = subprocess.Popen(  # noqa: S603
                list(argv_t),
                stdout=subprocess.PIPE if stdout else subprocess.DEVNULL,
                stderr=subprocess.PIPE if stderr else subprocess.DEVNULL,
                stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                start_new_session=start_new_session,
                env=dict(env) if env is not None else None,
            )
        except (FileNotFoundError, PermissionError) as exc:
            code = EXIT_COMMAND_NOT_FOUND if isinstance(exc, FileNotFoundError) else EXIT_COMMAND_NOT_EXECUTABLE
            raise CommandError(argv_t, code, "", f"{argv_t[0] if argv_t else '<empty argv>'}: {exc}") from exc
        return proc


def _coerce_text(value: object) -> str:
    """Normalise the ``stdout``/``stderr`` attribute of ``TimeoutExpired`` to ``str``."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


@dataclass(frozen=True, slots=True)
class FakeResponse:
    """Canned behaviour for one expectation of :class:`FakeRunner`.

    ``returncode``/``stdout``/``stderr``/``raise_timeout``/``delay_s`` shape
    :meth:`FakeRunner.run`; ``stderr_lines``/``stdout_text``/``exit_after_s``/
    ``signal_returncode`` shape the :class:`FakeProcess` returned by
    :meth:`FakeRunner.popen`.
    """

    returncode: int = 0
    stdout: str = ""
    stderr: str = ""
    raise_timeout: bool = False  # run(): raise CommandTimeout instead of returning
    stderr_lines: tuple[str, ...] = ()  # popen(): lines made available on the fake process's stderr
    stdout_text: str = ""  # popen(): full stdout text
    exit_after_s: float | None = 0.0  # popen(): None = never exits until signalled
    delay_s: float = 0.0  # run(): simulated duration (not slept)
    signal_returncode: int | None = None  # popen(): exit status after a signal; None -> -signal (or returncode if non-zero)


Matcher = Callable[[tuple[str, ...]], bool]


class FakeProcess:
    """In-memory stand-in for a started process; satisfies :class:`ProcessHandle`.

    Exit semantics: ``exit_after_s == 0.0`` exits immediately with
    ``returncode``; a positive value exits that many wall-clock seconds after
    creation; ``None`` never exits until a signal arrives.  Any signal makes the
    process "exit" with ``-signal`` (like :class:`subprocess.Popen`) unless the
    response gave a non-zero ``returncode`` or an explicit
    ``signal_returncode``.  ``wait()`` never blocks on a never-exiting process:
    it raises :class:`subprocess.TimeoutExpired` immediately so tests stay fast.
    """

    def __init__(
        self,
        pid: int,
        args: Sequence[str],
        *,
        stdout_text: str | None = "",
        stderr_lines: Sequence[str] | None = (),
        returncode: int = 0,
        exit_after_s: float | None = 0.0,
        signal_returncode: int | None = None,
        stdin: bool = False,
    ) -> None:
        self.pid = pid
        self.args: tuple[str, ...] = tuple(args)
        self.stdout: IO[str] | None = io.StringIO(stdout_text) if stdout_text is not None else None
        self.stderr: IO[str] | None = (
            io.StringIO("".join(f"{line}\n" for line in stderr_lines)) if stderr_lines is not None else None
        )
        self.stdin: IO[str] | None = io.StringIO() if stdin else None
        self.signals: list[int] = []
        self._natural_returncode = returncode
        self._signal_returncode = signal_returncode
        self._exit_after_s = exit_after_s
        self._created = time.monotonic()
        self._returncode: int | None = returncode if exit_after_s == 0.0 else None

    def _elapsed(self) -> float:
        return time.monotonic() - self._created

    def poll(self) -> int | None:
        """Return the exit status once the fake process has 'exited'."""
        if self._returncode is None and self._exit_after_s is not None and self._elapsed() >= self._exit_after_s:
            self._returncode = self._natural_returncode
        return self._returncode

    def wait(self, timeout: float | None = None) -> int:
        """Wait for exit; raises :class:`subprocess.TimeoutExpired` when it would not happen in time."""
        rc = self.poll()
        if rc is not None:
            return rc
        if self._exit_after_s is None:
            # Never exits without a signal: report the timeout immediately instead of sleeping.
            raise subprocess.TimeoutExpired(list(self.args), timeout if timeout is not None else float("inf"))
        remaining = max(0.0, self._exit_after_s - self._elapsed())
        if timeout is not None and remaining > timeout:
            time.sleep(timeout)
            raise subprocess.TimeoutExpired(list(self.args), timeout)
        time.sleep(remaining)
        self._returncode = self._natural_returncode
        return self._returncode

    def send_signal(self, sig: int) -> None:
        """Record ``sig``; a running process 'exits' with the signal-derived status."""
        self.signals.append(int(sig))
        if self.poll() is None:
            if self._signal_returncode is not None:
                self._returncode = self._signal_returncode
            elif self._natural_returncode != 0:
                self._returncode = self._natural_returncode
            else:
                self._returncode = -int(sig)

    def terminate(self) -> None:
        """Send SIGTERM."""
        self.send_signal(signal.SIGTERM)

    def kill(self) -> None:
        """Send SIGKILL."""
        self.send_signal(signal.SIGKILL)

    @property
    def returncode(self) -> int | None:
        """Exit status, ``None`` while 'running'."""
        return self.poll()


class _Expectation:
    """One scripted response of :class:`FakeRunner` (internal)."""

    __slots__ = ("matcher", "remaining", "response")

    def __init__(self, matcher: Matcher, response: FakeResponse, times: int | None) -> None:
        self.matcher = matcher
        self.response = response
        self.remaining = times

    def matches(self, argv: tuple[str, ...]) -> bool:
        if self.remaining is not None and self.remaining <= 0:
            return False
        return bool(self.matcher(argv))

    def consume(self) -> FakeResponse:
        if self.remaining is not None:
            self.remaining -= 1
        return self.response


def _prefix_matcher(prefix: Sequence[str]) -> Matcher:
    wanted = tuple(str(p) for p in prefix)

    def match(argv: tuple[str, ...]) -> bool:
        return argv[: len(wanted)] == wanted

    return match


class FakeRunner:
    """A scripted :class:`CommandRunner` for tests that also records every call.

    Expectations are matched in registration order (first match wins); an
    exhausted ``times`` budget makes an expectation invisible so a later one
    for the same argv can take over.  Unmatched argv fall back to ``default``,
    or raise ``AssertionError`` when ``default=None``.
    """

    _FIRST_PID = 40000

    def __init__(self, *, default: FakeResponse | None = FakeResponse()) -> None:
        self._default = default
        self._expectations: list[_Expectation] = []
        self._next_pid = self._FIRST_PID
        self.calls: list[tuple[str, ...]] = []
        self.run_calls: list[tuple[str, ...]] = []
        self.popen_calls: list[tuple[str, ...]] = []
        self.processes: list[FakeProcess] = []

    # -- scripting -----------------------------------------------------------------
    def expect(self, prefix: Sequence[str] | Matcher, response: FakeResponse, *, times: int | None = None) -> None:
        """Script ``response`` for argv whose head equals ``prefix`` (or for which a callable matcher returns True)."""
        matcher: Matcher = prefix if callable(prefix) else _prefix_matcher(prefix)
        self._expectations.append(_Expectation(matcher, response, times))

    def expect_contains(self, *tokens: str, response: FakeResponse) -> None:
        """Script ``response`` for any argv that contains every one of ``tokens``."""
        wanted = tuple(tokens)

        def match(argv: tuple[str, ...]) -> bool:
            return all(tok in argv for tok in wanted)

        self._expectations.append(_Expectation(match, response, None))

    def _resolve(self, argv: tuple[str, ...]) -> FakeResponse:
        for expectation in self._expectations:
            if expectation.matches(argv):
                return expectation.consume()
        if self._default is None:
            raise AssertionError(f"unexpected command: {argv}")
        return self._default

    # -- CommandRunner -------------------------------------------------------------
    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = False,
        capture: bool = True,
        timeout: float | None = None,
        input: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CompletedCommand:
        """Return the scripted :class:`CompletedCommand` for ``argv`` (see :meth:`CommandRunner.run`)."""
        argv_t = tuple(str(a) for a in argv)
        self.calls.append(argv_t)
        self.run_calls.append(argv_t)
        response = self._resolve(argv_t)
        if response.raise_timeout:
            raise CommandTimeout(argv_t, float(timeout or 0.0), response.stdout, response.stderr)
        completed = CompletedCommand(
            argv_t,
            response.returncode,
            response.stdout if capture else "",
            response.stderr if capture else "",
            response.delay_s,
        )
        if check and not completed.ok:
            raise CommandError(argv_t, completed.returncode, completed.stdout, completed.stderr)
        return completed

    def popen(
        self,
        argv: Sequence[str],
        *,
        stdout: bool = True,
        stderr: bool = True,
        stdin: bool = False,
        start_new_session: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> FakeProcess:
        """Return a :class:`FakeProcess` shaped by the scripted response (see :meth:`CommandRunner.popen`)."""
        argv_t = tuple(str(a) for a in argv)
        self.calls.append(argv_t)
        self.popen_calls.append(argv_t)
        response = self._resolve(argv_t)
        process = FakeProcess(
            self._next_pid,
            argv_t,
            stdout_text=response.stdout_text if stdout else None,
            stderr_lines=response.stderr_lines if stderr else None,
            returncode=response.returncode,
            exit_after_s=response.exit_after_s,
            signal_returncode=response.signal_returncode,
            stdin=stdin,
        )
        self._next_pid += 1
        self.processes.append(process)
        return process

    # -- assertions ----------------------------------------------------------------
    def calls_matching(self, prefix: Sequence[str]) -> list[tuple[str, ...]]:
        """Every recorded argv (run and popen) starting with ``prefix``."""
        match = _prefix_matcher(prefix)
        return [c for c in self.calls if match(c)]

    def assert_called(self, prefix: Sequence[str]) -> tuple[str, ...]:
        """Return the first recorded argv starting with ``prefix``; ``AssertionError`` if none."""
        matches = self.calls_matching(prefix)
        if not matches:
            raise AssertionError(f"expected a command starting with {list(prefix)!r}; recorded: {self.calls!r}")
        return matches[0]

    def assert_not_called(self, prefix: Sequence[str]) -> None:
        """``AssertionError`` if any recorded argv starts with ``prefix``."""
        matches = self.calls_matching(prefix)
        if matches:
            raise AssertionError(f"unexpected command(s) starting with {list(prefix)!r}: {matches!r}")


class RecordingRunner:
    """Wraps a real :class:`CommandRunner`, recording every argv it forwards."""

    def __init__(self, inner: CommandRunner) -> None:
        self._inner = inner
        self.calls: list[tuple[str, ...]] = []
        self.run_calls: list[tuple[str, ...]] = []
        self.popen_calls: list[tuple[str, ...]] = []

    @property
    def inner(self) -> CommandRunner:
        """The wrapped runner."""
        return self._inner

    def run(
        self,
        argv: Sequence[str],
        *,
        check: bool = False,
        capture: bool = True,
        timeout: float | None = None,
        input: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> CompletedCommand:
        """Record ``argv`` then delegate to the wrapped runner."""
        argv_t = tuple(str(a) for a in argv)
        self.calls.append(argv_t)
        self.run_calls.append(argv_t)
        return self._inner.run(argv_t, check=check, capture=capture, timeout=timeout, input=input, env=env)

    def popen(
        self,
        argv: Sequence[str],
        *,
        stdout: bool = True,
        stderr: bool = True,
        stdin: bool = False,
        start_new_session: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> ProcessHandle:
        """Record ``argv`` then delegate to the wrapped runner."""
        argv_t = tuple(str(a) for a in argv)
        self.calls.append(argv_t)
        self.popen_calls.append(argv_t)
        return self._inner.popen(
            argv_t, stdout=stdout, stderr=stderr, stdin=stdin, start_new_session=start_new_session, env=env
        )
