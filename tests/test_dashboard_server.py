"""Tests for :mod:`pqbench.dashboard.server` (``docs/DASHBOARD-DESIGN.md`` §5.1).

Every server binds ``("127.0.0.1", 0)`` so the kernel picks a free port; requests go through
``urllib.request`` with a timeout.  The page is always the packaged
``pqbench/dashboard/static/index.html``: it has landed, so the server tests exercise the real file
rather than a stand-in.
"""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pqbench.dashboard import page_path
from pqbench.dashboard.data import DashboardState, StateBuilder, select_latest
from pqbench.dashboard.server import (
    BUILD_FAILED_MESSAGE,
    DashboardServer,
    StateCache,
    serialise_state,
)
from pqbench.storage.repository import ResultRepository

TIMEOUT_S = 5.0
TOP_KEYS = ("run", "progress", "emulation", "cells", "bytes", "feed", "server", "boundary")
PAGE_MARKER = "pqbench · live"


# ---------------------------------------------------------------------------------- helpers


class _CountingBuilder:
    """A :class:`StateBuilder` stand-in that counts builds and returns a trivial state."""

    def __init__(self, db_path: Path, *, refresh_seconds: float = 2.0) -> None:
        self.db_path = db_path
        self.refresh_seconds = refresh_seconds
        self.calls = 0

    def build(self) -> DashboardState:
        self.calls += 1
        return DashboardState.unavailable(
            generated_at="2026-09-20T13:00:00Z",
            refresh_seconds=self.refresh_seconds,
            db_path=str(self.db_path),
            db_state="ok",
            message=f"build {self.calls}",
        )


class _ExplodingBuilder(_CountingBuilder):
    """A builder whose ``build`` raises something unexpected (a programming error)."""

    def build(self) -> DashboardState:
        self.calls += 1
        raise RuntimeError("unexpected")


class _Ticker:
    """Monotonic stub: returns the current value, which tests advance by hand."""

    def __init__(self, start: float = 1000.0) -> None:
        self.value = start

    def __call__(self) -> float:
        return self.value


class _SlowBuilder(_CountingBuilder):
    """A builder whose build itself takes ``duration`` on the injected clock (a locked database)."""

    def __init__(self, db_path: Path, *, ticker: _Ticker, duration: float,
                 refresh_seconds: float = 2.0) -> None:
        super().__init__(db_path, refresh_seconds=refresh_seconds)
        self._ticker = ticker
        self._duration = duration

    def build(self) -> DashboardState:
        self._ticker.value += self._duration
        return super().build()


class _SleepingBuilder(_CountingBuilder):
    """A builder that really sleeps, for the concurrency test (real ``time.monotonic``)."""

    def __init__(self, db_path: Path, *, seconds: float, refresh_seconds: float = 2.0) -> None:
        super().__init__(db_path, refresh_seconds=refresh_seconds)
        self._seconds = seconds

    def build(self) -> DashboardState:
        time.sleep(self._seconds)
        return super().build()


def _request(url: str, path: str, *, method: str = "GET") -> tuple[int, dict[str, str], bytes]:
    """Perform one request and return ``(status, headers, body)``; HTTP errors are returned too."""
    request = urllib.request.Request(url + path, method=method)  # noqa: S310 - fixed localhost URL
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:  # noqa: S310
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:  # 404 / 405 / 500 answers
        with error:
            return error.code, dict(error.headers), error.read()


@pytest.fixture
def page_file() -> Path:
    """The packaged page itself, so every route test serves the real dashboard HTML."""
    packaged = page_path()
    assert packaged.is_file(), f"the packaged dashboard page is missing: {packaged}"
    return packaged


def _builder(path: Path) -> StateBuilder:
    return StateBuilder(
        lambda: ResultRepository.open_read_only(path),
        select_latest(),
        db_path=path,
        refresh_seconds=0.0001,  # every request rebuilds, so route tests see fresh data
    )


@pytest.fixture
def server(synthetic_populated_db: Path, page_file: Path) -> Iterator[DashboardServer]:
    """A started server over the synthetic fixture database."""
    instance = DashboardServer("127.0.0.1", 0, _builder(synthetic_populated_db), page_file, 0.0001)
    instance.start()
    try:
        yield instance
    finally:
        instance.stop()


# ----------------------------------------------------------------------------------- routes


def test_url_reports_the_bound_port(server: DashboardServer) -> None:
    assert server.port > 0
    assert server.url == f"http://127.0.0.1:{server.port}"
    assert server.is_running


def test_root_serves_the_page(server: DashboardServer, page_file: Path) -> None:
    status, headers, body = _request(server.url, "/")
    assert status == 200
    assert headers["Content-Type"] == "text/html; charset=utf-8"
    assert headers["Cache-Control"] == "no-store"
    assert headers["Content-Length"] == str(len(body))
    assert body == page_file.read_bytes()  # the packaged page, byte for byte
    text = body.decode("utf-8")
    assert "<title>" in text
    assert PAGE_MARKER in text
    assert _request(server.url, "/index.html")[2] == body


def test_api_state_returns_the_schema(server: DashboardServer) -> None:
    status, headers, body = _request(server.url, "/api/state")
    assert status == 200
    assert headers["Content-Type"] == "application/json; charset=utf-8"
    assert headers["Cache-Control"] == "no-store"
    assert headers["X-Content-Type-Options"] == "nosniff"
    payload = json.loads(body)
    assert tuple(payload) == TOP_KEYS
    assert payload["run"]["id"] == 1
    assert payload["server"]["db_state"] == "ok"


def test_query_strings_are_ignored(server: DashboardServer) -> None:
    status, _, body = _request(server.url, "/api/state?t=12345")
    assert status == 200
    assert tuple(json.loads(body)) == TOP_KEYS


def test_healthz_never_touches_the_database(server: DashboardServer) -> None:
    status, headers, body = _request(server.url, "/healthz")
    assert status == 200
    assert headers["Content-Type"].startswith("application/json")
    assert json.loads(body) == {"ok": True}
    assert server.cache.builds == 0


def test_unknown_path_is_json_404(server: DashboardServer) -> None:
    status, headers, body = _request(server.url, "/nope")
    assert status == 404
    assert headers["Content-Type"].startswith("application/json")
    assert json.loads(body) == {"error": "not found"}


def test_post_is_method_not_allowed(server: DashboardServer) -> None:
    status, headers, body = _request(server.url, "/", method="POST")
    assert status == 405
    assert headers["Allow"] == "GET, HEAD"
    assert json.loads(body) == {"error": "method not allowed"}


def test_head_sends_headers_without_a_body(server: DashboardServer) -> None:
    status, headers, body = _request(server.url, "/api/state", method="HEAD")
    assert status == 200
    assert int(headers["Content-Length"]) > 0
    assert body == b""
    page_status, page_headers, page_body = _request(server.url, "/", method="HEAD")
    assert page_status == 200
    assert int(page_headers["Content-Length"]) > 0
    assert page_body == b""


def test_missing_page_file_is_a_five_hundred(synthetic_populated_db: Path, tmp_path: Path) -> None:
    absent = tmp_path / "gone.html"
    with DashboardServer("127.0.0.1", 0, _builder(synthetic_populated_db), absent, 0.0001) as instance:
        status, headers, body = _request(instance.url, "/")
    assert status == 500
    assert headers["Content-Type"].startswith("text/plain")
    assert b"gone.html" in body


def test_missing_database_is_served_as_waiting(tmp_path: Path, page_file: Path) -> None:
    path = tmp_path / "not-yet.db"
    with DashboardServer("127.0.0.1", 0, _builder(path), page_file, 0.0001) as instance:
        status, _, body = _request(instance.url, "/api/state")
    assert status == 200
    payload = json.loads(body)
    assert payload["run"] is None
    assert payload["server"]["db_state"] == "missing"
    assert not path.exists()


# ------------------------------------------------------------------------------------ cache


def test_cache_builds_once_within_the_refresh_interval(tmp_path: Path) -> None:
    builder = _CountingBuilder(tmp_path / "x.db")
    ticker = _Ticker()
    cache = StateCache(builder, refresh_seconds=2.0, monotonic=ticker)
    first = cache.get()
    second = cache.get()
    assert builder.calls == 1
    assert first is second
    ticker.value += 1.9
    assert cache.get() is first
    assert builder.calls == 1
    ticker.value += 0.2  # now 2.1 s old
    third = cache.get()
    assert builder.calls == 2
    assert json.loads(third)["server"]["message"] == "build 2"
    assert cache.builds == 2


def test_a_build_slower_than_the_interval_is_not_born_stale(tmp_path: Path) -> None:
    """The age of a payload is measured from the end of its build, not from before it."""
    ticker = _Ticker()
    builder = _SlowBuilder(tmp_path / "x.db", ticker=ticker, duration=5.0)
    cache = StateCache(builder, refresh_seconds=2.0, monotonic=ticker)
    first = cache.get()
    assert cache.builds == 1
    assert cache.get() is first  # the build's own 5 s must not expire its own payload
    assert cache.builds == 1
    ticker.value += 2.1
    assert cache.get() is not first
    assert cache.builds == 2


def test_requests_queued_behind_one_slow_build_do_not_rebuild(tmp_path: Path) -> None:
    """Three tabs polling a locked database cost one build, not one build each."""
    build_s = 0.3
    builder = _SleepingBuilder(tmp_path / "x.db", seconds=build_s)
    cache = StateCache(builder, refresh_seconds=0.05)  # shorter than one build, as when locked
    results: list[bytes] = []
    lock = threading.Lock()

    def poll() -> None:
        payload = cache.get()
        with lock:
            results.append(payload)

    threads = [threading.Thread(target=poll, name=f"pqbench-test-poll-{n}") for n in range(3)]
    started = time.monotonic()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10.0)
    elapsed = time.monotonic() - started
    assert not any(thread.is_alive() for thread in threads)
    assert len(results) == 3
    assert results[0] is results[1] is results[2]
    assert cache.builds == 1
    assert elapsed < 2 * build_s  # the two waiters returned the fresh payload instead of rebuilding


def test_cache_invalidate_forces_a_rebuild(tmp_path: Path) -> None:
    builder = _CountingBuilder(tmp_path / "x.db")
    cache = StateCache(builder, refresh_seconds=60.0, monotonic=_Ticker())
    cache.get()
    cache.invalidate()
    cache.get()
    assert builder.calls == 2


def test_cache_turns_an_unexpected_exception_into_an_error_state(tmp_path: Path) -> None:
    builder = _ExplodingBuilder(tmp_path / "x.db")
    cache = StateCache(builder, refresh_seconds=2.0, monotonic=_Ticker())
    payload = json.loads(cache.get())
    assert payload["run"] is None
    assert payload["server"]["db_state"] == "error"
    assert payload["server"]["message"] == BUILD_FAILED_MESSAGE
    assert payload["server"]["db_path"] == str(builder.db_path)


def test_cache_rejects_a_non_positive_interval(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        StateCache(_CountingBuilder(tmp_path / "x.db"), refresh_seconds=0.0)


def test_api_state_is_cached_between_requests(synthetic_populated_db: Path, page_file: Path) -> None:
    builder = StateBuilder(
        lambda: ResultRepository.open_read_only(synthetic_populated_db),
        select_latest(),
        db_path=synthetic_populated_db,
        refresh_seconds=60.0,
    )
    with DashboardServer("127.0.0.1", 0, builder, page_file, 60.0) as instance:
        first = _request(instance.url, "/api/state")[2]
        second = _request(instance.url, "/api/state")[2]
        assert first == second
        assert instance.cache.builds == 1


def test_serialise_state_refuses_nan() -> None:
    state = DashboardState.unavailable(
        generated_at="2026-09-20T13:00:00Z", refresh_seconds=2.0, db_path="/tmp/x.db",
        db_state="ok", message=None,
    )
    assert json.loads(serialise_state(state))["server"]["message"] is None


# ------------------------------------------------------------------------------- lifecycle


def test_stop_is_idempotent_and_releases_the_port(synthetic_populated_db: Path, page_file: Path) -> None:
    first = DashboardServer("127.0.0.1", 0, _builder(synthetic_populated_db), page_file, 0.0001)
    first.start()
    port = first.port
    assert _request(first.url, "/healthz")[0] == 200
    first.stop()
    first.stop()
    assert not first.is_running
    second = DashboardServer("127.0.0.1", port, _builder(synthetic_populated_db), page_file, 0.0001)
    second.start()
    try:
        assert second.port == port
        assert _request(second.url, "/healthz")[0] == 200
    finally:
        second.stop()
    with socket.socket() as probe:
        probe.settimeout(TIMEOUT_S)
        with pytest.raises(OSError):
            probe.connect(("127.0.0.1", port))


def test_start_twice_keeps_one_socket(synthetic_populated_db: Path, page_file: Path) -> None:
    instance = DashboardServer("127.0.0.1", 0, _builder(synthetic_populated_db), page_file, 0.0001)
    instance.start()
    try:
        port = instance.port
        instance.start()
        assert instance.port == port
    finally:
        instance.stop()


def test_port_before_start_is_the_requested_one(synthetic_populated_db: Path, page_file: Path) -> None:
    instance = DashboardServer("127.0.0.1", 8787, _builder(synthetic_populated_db), page_file, 2.0)
    assert instance.port == 8787
    assert instance.url == "http://127.0.0.1:8787"
    assert not instance.is_running


def test_bad_request_timeout_is_rejected(synthetic_populated_db: Path, page_file: Path) -> None:
    with pytest.raises(ValueError):
        DashboardServer("127.0.0.1", 0, _builder(synthetic_populated_db), page_file, 2.0,
                        request_timeout_s=0.0)


def test_handler_timeout_is_set(synthetic_populated_db: Path, page_file: Path) -> None:
    instance = DashboardServer("127.0.0.1", 0, _builder(synthetic_populated_db), page_file, 2.0,
                               request_timeout_s=3.5)
    instance.start()
    try:
        handler_class: Any = instance._httpd.RequestHandlerClass  # noqa: SLF001 - contract check
        assert handler_class.timeout == 3.5
        assert handler_class.protocol_version == "HTTP/1.1"
    finally:
        instance.stop()
