"""Competing bulk traffic for the bottleneck condition (DESIGN.md §13.50).

A tiny stdlib-only sender / receiver pair, so the safety experiment needs no installed tool (no iperf3).  The SENDER
runs in the server namespace and writes to one connection as fast as TCP allows; the RECEIVER runs in the client
namespace, reads it and prints ``<wall-clock seconds> <cumulative bytes>`` about every 50 ms.  Both use the kernel's
default congestion control, like any other flow through the bottleneck.

:class:`CompetingFlow` is the orchestrator side: it starts both processes, waits for the flow to run, hands out
``mark()`` samples (so each trial's goodput of the competing flow can be recorded), and ``stop()`` returns the
block's :class:`CompetingResult`.  The script modes are run as ``python -I competing.py sender|receiver ...`` by path.
"""
from __future__ import annotations

import argparse
import socket
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Sequence

    from pqbench.commands import CommandRunner

__all__ = ["COMPETING_PORT", "CompetingFlow", "CompetingError", "CompetingMark", "CompetingResult", "main"]

#: TCP port of the competing flow.  The trial's own server uses a DIFFERENT, fixed port (``server_port``), which
#: the tc programs and the capture filter key on, so this flow is invisible to both.
COMPETING_PORT: Final[int] = 5201
_SAMPLE_INTERVAL_S: Final[float] = 0.05
_CHUNK: Final[int] = 65536


class CompetingError(RuntimeError):
    """The competing flow could not be started, or died while the block ran."""


# ----------------------------------------------------------------------------- the two programs


def run_sender(bind: str, port: int) -> int:
    """Listen, accept ONE connection, then send until the peer goes away."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(1)
    print("READY", flush=True)
    conn, _ = srv.accept()
    payload = b"x" * _CHUNK
    try:
        while True:
            conn.sendall(payload)
    except (BrokenPipeError, ConnectionResetError):
        return 0
    finally:
        conn.close()


def run_receiver(connect: str, port: int) -> int:
    """Connect, read forever, print ``<time.time()> <cumulative bytes>`` at most every 50 ms."""
    sock = socket.create_connection((connect, port), timeout=10)
    sock.settimeout(None)
    total, last = 0, 0.0
    print(f"{time.time():.6f} 0", flush=True)
    while True:
        data = sock.recv(262144)
        if not data:
            return 0
        total += len(data)
        now = time.time()
        if now - last >= _SAMPLE_INTERVAL_S:
            print(f"{now:.6f} {total}", flush=True)
            last = now


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pqbench.competing")
    ap.add_argument("mode", choices=("sender", "receiver"))
    ap.add_argument("--host", required=True, help="sender: address to bind; receiver: address to connect to")
    ap.add_argument("--port", type=int, default=COMPETING_PORT)
    args = ap.parse_args(argv)
    return run_sender(args.host, args.port) if args.mode == "sender" else run_receiver(args.host, args.port)


# ----------------------------------------------------------------------------- the orchestrator side


@dataclass(frozen=True, slots=True)
class CompetingMark:
    """One receiver sample: wall-clock nanoseconds and cumulative bytes received."""

    t_ns: int
    bytes: int


@dataclass(frozen=True, slots=True)
class CompetingResult:
    """What one block's competing flow did, measured from after its warm-up to the block's end."""

    flows: int
    bytes: int
    seconds: float
    goodput_mbit: float
    warmup_s: float
    samples: int

    def to_dict(self) -> dict[str, Any]:
        return {"flows": self.flows, "bytes": self.bytes, "seconds": self.seconds,
                "goodput_mbit": self.goodput_mbit, "warmup_s": self.warmup_s, "samples": self.samples}


class CompetingFlow:
    """One bulk flow from the server namespace to the client namespace (``flows`` = 1 in this build)."""

    def __init__(self, runner: CommandRunner, *, client_ns: str, server_ns: str, server_ip: str,
                 port: int = COMPETING_PORT, warmup_s: float = 4.0, ready_timeout_s: float = 10.0,
                 script: Path | None = None, python: str | None = None, flows: int = 1,
                 wrap: Any = None) -> None:
        if flows != 1:
            raise CompetingError("only one competing flow is implemented")
        self._runner, self._cns, self._sns, self._ip, self._port = runner, client_ns, server_ns, server_ip, port
        self.warmup_s, self._ready_timeout_s, self._flows = float(warmup_s), float(ready_timeout_s), flows
        self._script = str(script or Path(__file__).resolve())
        self._python = python or sys.executable
        self._sender: Any = None
        self._receiver: Any = None
        self._lock = threading.Lock()
        self._samples: list[CompetingMark] = []
        self._reader: threading.Thread | None = None
        self._wrap = wrap  # (namespace, argv) -> argv; the default runs the program inside the namespace
        self._t0: CompetingMark | None = None

    # -- argv ----------------------------------------------------------------------------------
    def _argv(self, ns: str, mode: str) -> list[str]:
        argv = [self._python, "-I", self._script, mode, "--host", self._ip, "--port", str(self._port)]
        return self._wrap(ns, argv) if self._wrap else ["ip", "netns", "exec", ns, *argv]

    # -- lifecycle -----------------------------------------------------------------------------
    def start(self) -> None:
        """Start sender then receiver and wait until bytes flow.  Raises :class:`CompetingError` otherwise."""
        try:
            self._sender = self._runner.popen(self._argv(self._sns, "sender"), stdout=True, stderr=True)
            line = self._sender.stdout.readline()
            if line.strip() != "READY":
                raise CompetingError(f"competing sender did not print READY (got {line!r}, rc={self._sender.poll()})")
            self._receiver = self._runner.popen(self._argv(self._cns, "receiver"), stdout=True, stderr=True)
        except CompetingError:
            self.kill()
            raise
        except Exception as exc:  # noqa: BLE001
            self.kill()
            raise CompetingError(f"could not start the competing flow: {exc}") from exc
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        deadline = time.monotonic() + self._ready_timeout_s
        while time.monotonic() < deadline:
            with self._lock:
                if self._samples and self._samples[-1].bytes > 0:
                    return
            time.sleep(0.05)
        self.kill()
        raise CompetingError("the competing flow moved no bytes within the ready timeout")

    def _read(self) -> None:
        for line in self._receiver.stdout:
            parts = line.split()
            if len(parts) != 2:
                continue
            try:
                mark = CompetingMark(int(float(parts[0]) * 1e9), int(parts[1]))
            except ValueError:
                continue
            with self._lock:
                self._samples.append(mark)

    def alive(self) -> bool:
        return (self._sender is not None and self._receiver is not None
                and self._sender.poll() is None and self._receiver.poll() is None)

    def mark(self) -> CompetingMark:
        """The latest receiver sample (at most ~50 ms old, and stamped with its own time).  Raises if the flow died."""
        if not self.alive():
            raise CompetingError("the competing flow died during the block")
        with self._lock:
            if not self._samples:
                raise CompetingError("no competing-flow sample yet")
            return self._samples[-1]

    def begin_window(self) -> CompetingMark:
        """Mark the end of the warm-up: goodput is averaged from here."""
        self._t0 = self.mark()
        return self._t0

    def stop(self) -> CompetingResult:
        """Final mark, terminate both processes, and the block's goodput over the measured window."""
        try:
            end = self.mark()
        finally:
            self.kill()
        t0 = self._t0 or (self._samples[0] if self._samples else end)
        seconds = max((end.t_ns - t0.t_ns) / 1e9, 1e-9)
        nbytes = end.bytes - t0.bytes
        with self._lock:
            n = len(self._samples)
        return CompetingResult(self._flows, nbytes, seconds, nbytes * 8 / seconds / 1e6, self.warmup_s, n)

    def kill(self) -> None:
        for proc in (self._receiver, self._sender):
            if proc is None:
                continue
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2.0)
                    except Exception:  # noqa: BLE001
                        proc.kill()
                        proc.wait(timeout=2.0)
            except Exception:  # noqa: BLE001 - best effort; never mask the block's own error
                pass
        if self._reader is not None:
            self._reader.join(timeout=1.0)


if __name__ == "__main__":  # pragma: no cover - exercised through subprocess in the tests
    raise SystemExit(main())
