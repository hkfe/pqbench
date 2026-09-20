"""Standard-library HTTP server for the live dashboard (``pqbench watch``).

Three routes, no dependencies, no writes: ``/`` serves the self-contained page,
``/api/state`` serves :meth:`pqbench.dashboard.data.DashboardState.to_json` as JSON and
``/healthz`` answers without touching the database (``DASHBOARD-DESIGN.md`` §5).

Threading contract: :class:`DashboardServer` runs a :class:`http.server.ThreadingHTTPServer`
in one daemon thread, and request threads are the only threads that reach SQLite — one at a
time, inside :meth:`StateCache.get`'s lock, through a connection that
:meth:`pqbench.dashboard.data.StateBuilder.build` opens and closes in that same thread.  No
connection is ever shared, so ``check_same_thread`` stays at its default.
"""

from __future__ import annotations

import functools
import json
import logging
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from pqbench.dashboard.data import DashboardState, StateBuilder

LOG = logging.getLogger(__name__)

JSON_CONTENT_TYPE: Final[str] = "application/json; charset=utf-8"
HTML_CONTENT_TYPE: Final[str] = "text/html; charset=utf-8"
TEXT_CONTENT_TYPE: Final[str] = "text/plain; charset=utf-8"

PAGE_ROUTES: Final[tuple[str, ...]] = ("/", "/index.html")
STATE_ROUTE: Final[str] = "/api/state"
HEALTH_ROUTE: Final[str] = "/healthz"

HEALTH_BODY: Final[bytes] = b'{"ok":true}'
NOT_FOUND_BODY: Final[bytes] = b'{"error":"not found"}'
NOT_ALLOWED_BODY: Final[bytes] = b'{"error":"method not allowed"}'
BUILD_FAILED_MESSAGE: Final[str] = "internal error while reading the database (see the log)"

ALLOWED_METHODS: Final[str] = "GET, HEAD"

SHUTDOWN_POLL_S: Final[float] = 0.1
"""How often the serving loop checks for :meth:`DashboardServer.stop` (bounds Ctrl-C latency)."""


def serialise_state(state: DashboardState) -> bytes:
    """Compact UTF-8 JSON of a state; ``allow_nan=False`` so a NaN is a loud bug, not ``NaN``."""
    return json.dumps(state.to_json(), allow_nan=False, separators=(",", ":")).encode("utf-8")


def _now_iso() -> str:
    """Current UTC time as ``YYYY-MM-DDTHH:MM:SSZ``."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class StateCache:
    """Serialises state building: one build per ``refresh_seconds`` however many tabs poll.

    The interval is measured from the moment a build *finished*, not from when it started, so a
    build that takes longer than ``refresh_seconds`` (a database locked by the sweep costs the
    reader its whole retry budget) is not immediately repeated by the threads that queued behind
    it on the lock: the worst case stays one build. The deliberate consequence is that a payload
    can be up to ``refresh_seconds`` plus one build duration old — immaterial for the normal
    millisecond build.
    """

    def __init__(
        self,
        builder: StateBuilder,
        *,
        refresh_seconds: float,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if refresh_seconds <= 0:
            raise ValueError(f"refresh_seconds must be > 0, got {refresh_seconds!r}")
        self._builder = builder
        self._refresh_seconds = float(refresh_seconds)
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._payload: bytes | None = None
        self._built_at: float | None = None
        self._builds = 0

    @property
    def refresh_seconds(self) -> float:
        """Minimum age of the cached payload before a rebuild."""
        return self._refresh_seconds

    @property
    def builds(self) -> int:
        """How many times the builder has been called (diagnostics and tests)."""
        return self._builds

    def get(self) -> bytes:
        """Return the cached JSON bytes, rebuilding them when they are older than the interval.

        Age is measured from the end of the build, so one slow build is never repeated by the
        threads that queued behind it: they find the fresh payload and return at once.
        """
        with self._lock:
            now = float(self._monotonic())
            if (
                self._payload is not None
                and self._built_at is not None
                and now - self._built_at < self._refresh_seconds
            ):
                return self._payload
            self._builds += 1
            try:
                payload = serialise_state(self._builder.build())
            except Exception:  # noqa: BLE001 - the endpoint must never answer 500 for a build
                LOG.exception("building the dashboard state failed")
                payload = serialise_state(self._fallback_state())
            self._payload = payload
            self._built_at = float(self._monotonic())  # after the build: the interval starts now
            return payload

    def invalidate(self) -> None:
        """Forget the cached payload so the next :meth:`get` rebuilds."""
        with self._lock:
            self._payload = None
            self._built_at = None

    def _fallback_state(self) -> DashboardState:
        """The run-less ``db_state="error"`` state used when a build raises unexpectedly."""
        return DashboardState.unavailable(
            generated_at=_now_iso(),
            refresh_seconds=self._builder.refresh_seconds,
            db_path=str(self._builder.db_path),
            db_state="error",
            message=BUILD_FAILED_MESSAGE,
        )


class _DashboardHTTPServer(ThreadingHTTPServer):
    """``ThreadingHTTPServer`` carrying the state cache and the page file for its handlers."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        cache: StateCache,
        page_file: Path,
    ) -> None:
        self.cache = cache
        self.page_file = page_file
        super().__init__(address, handler_class)


class _Handler(BaseHTTPRequestHandler):
    """Routes of the dashboard; every response carries ``Content-Length`` and ``no-store``."""

    protocol_version = "HTTP/1.1"
    server_version = "pqbench-watch"
    sys_version = ""
    timeout: float = 10.0

    # -- routing ----------------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler naming
        """Serve the page, the state JSON or the health probe."""
        self._route(with_body=True)

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler naming
        """Same status and headers as ``GET``, without the body."""
        self._route(with_body=False)

    def do_POST(self) -> None:  # noqa: N802
        """The dashboard is read-only: 405."""
        self._method_not_allowed()

    def do_PUT(self) -> None:  # noqa: N802
        """The dashboard is read-only: 405."""
        self._method_not_allowed()

    def do_PATCH(self) -> None:  # noqa: N802
        """The dashboard is read-only: 405."""
        self._method_not_allowed()

    def do_DELETE(self) -> None:  # noqa: N802
        """The dashboard is read-only: 405."""
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:  # noqa: N802
        """The dashboard is read-only: 405."""
        self._method_not_allowed()

    def do_TRACE(self) -> None:  # noqa: N802
        """The dashboard is read-only: 405."""
        self._method_not_allowed()

    def _route(self, *, with_body: bool) -> None:
        path = urlsplit(self.path).path
        if path in PAGE_ROUTES:
            self._send_page(with_body=with_body)
        elif path == STATE_ROUTE:
            self._send_state(with_body=with_body)
        elif path == HEALTH_ROUTE:
            self._send(HTTPStatus.OK, JSON_CONTENT_TYPE, HEALTH_BODY, with_body=with_body)
        else:
            self._send(HTTPStatus.NOT_FOUND, JSON_CONTENT_TYPE, NOT_FOUND_BODY, with_body=with_body)

    def _send_page(self, *, with_body: bool) -> None:
        page_file: Path = self.server.page_file  # type: ignore[attr-defined]
        try:
            body = page_file.read_bytes()
        except OSError as exc:  # a packaging bug, not a runtime state
            LOG.error("cannot read the dashboard page %s: %s", page_file, exc)
            message = f"dashboard page not available: {page_file}\n".encode()
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, TEXT_CONTENT_TYPE, message, with_body=with_body)
            return
        self._send(HTTPStatus.OK, HTML_CONTENT_TYPE, body, with_body=with_body)

    def _send_state(self, *, with_body: bool) -> None:
        cache: StateCache = self.server.cache  # type: ignore[attr-defined]
        try:
            body = cache.get()
        except Exception:  # noqa: BLE001 - never let a reader exception kill the request thread
            LOG.exception("serving %s failed", STATE_ROUTE)
            self._send(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                JSON_CONTENT_TYPE,
                b'{"error":"state unavailable"}',
                with_body=with_body,
            )
            return
        self._send(HTTPStatus.OK, JSON_CONTENT_TYPE, body, with_body=with_body)

    def _method_not_allowed(self) -> None:
        self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
        self.send_header("Content-Type", JSON_CONTENT_TYPE)
        self.send_header("Content-Length", str(len(NOT_ALLOWED_BODY)))
        self.send_header("Allow", ALLOWED_METHODS)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self._write(NOT_ALLOWED_BODY)

    # -- plumbing ---------------------------------------------------------------------------

    def _send(self, status: HTTPStatus, content_type: str, body: bytes, *, with_body: bool) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if with_body:
            self._write(body)

    def _write(self, body: bytes) -> None:
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError) as exc:  # the tab was closed mid-response
            LOG.debug("client went away: %s", exc)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - signature is fixed
        """Send the access log to :data:`LOG` at DEBUG level instead of stderr."""
        LOG.debug("%s %s", self.address_string(), format % args)


class DashboardServer:
    """Serves the page and the JSON API from a background thread (``127.0.0.1`` by default)."""

    def __init__(
        self,
        host: str,
        port: int,
        state_builder: StateBuilder,
        page_path: Path | str,
        refresh_seconds: float,
        *,
        request_timeout_s: float = 10.0,
    ) -> None:
        if request_timeout_s <= 0:
            raise ValueError(f"request_timeout_s must be > 0, got {request_timeout_s!r}")
        self._host = str(host)
        self._port = int(port)
        self._page_path = Path(page_path)
        self._cache = StateCache(state_builder, refresh_seconds=refresh_seconds)
        self._request_timeout_s = float(request_timeout_s)
        self._httpd: _DashboardHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        """Bind address."""
        return self._host

    @property
    def port(self) -> int:
        """The bound port once started (``--port 0`` resolves to the kernel's choice)."""
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._port

    @property
    def url(self) -> str:
        """``http://host:port`` of the running server (usable in a browser)."""
        return f"http://{self._host}:{self.port}"

    @property
    def cache(self) -> StateCache:
        """The shared state cache (one build per refresh interval)."""
        return self._cache

    @property
    def is_running(self) -> bool:
        """Whether the serving thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Bind the socket and serve in a daemon thread; a second call is a no-op."""
        if self._httpd is not None:
            LOG.debug("dashboard server already started on %s", self.url)
            return
        handler = type("_BoundHandler", (_Handler,), {"timeout": self._request_timeout_s})
        self._httpd = _DashboardHTTPServer(
            (self._host, self._port), handler, cache=self._cache, page_file=self._page_path
        )
        self._thread = threading.Thread(
            target=functools.partial(self._httpd.serve_forever, SHUTDOWN_POLL_S),
            name="pqbench-watch-http",
            daemon=True,
        )
        self._thread.start()
        LOG.info("dashboard serving %s (read-only)", self.url)

    def stop(self) -> None:
        """Stop serving and release the port; idempotent."""
        httpd, thread = self._httpd, self._thread
        self._httpd, self._thread = None, None
        if httpd is None:
            return
        try:
            httpd.shutdown()
        finally:
            httpd.server_close()
        if thread is not None:
            thread.join(timeout=5.0)
            if thread.is_alive():  # pragma: no cover - serve_forever always returns after shutdown
                LOG.warning("dashboard serving thread did not stop within 5 s")

    def __enter__(self) -> DashboardServer:
        """Start the server and return it."""
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        """Stop the server."""
        self.stop()


__all__ = [
    "BUILD_FAILED_MESSAGE",
    "HEALTH_ROUTE",
    "PAGE_ROUTES",
    "SHUTDOWN_POLL_S",
    "STATE_ROUTE",
    "DashboardServer",
    "StateCache",
    "serialise_state",
]
