"""Read-only live dashboard for a running sweep (``pqbench watch``).

The package is standard library only (``http.server``, ``sqlite3`` through
:class:`pqbench.storage.repository.ResultRepository`, ``json``, ``threading``) and contains no
SQL: :mod:`pqbench.dashboard.data` builds an immutable snapshot of the results database and
:mod:`pqbench.dashboard.server` serves it together with one self-contained HTML page.

The demo generator lives in :mod:`pqbench.dashboard.demo` and is imported on demand (it is the
only part that writes anything, and only to a database the user chose for the demo).
"""

from __future__ import annotations

import importlib.resources
from pathlib import Path
from typing import Final

from pqbench.dashboard.data import (
    CELL_METRICS,
    FEED_LIMIT,
    DashboardState,
    StateBuilder,
    select_latest,
    select_run,
)
from pqbench.dashboard.server import DashboardServer, StateCache

PAGE_RESOURCE: Final[str] = "static/index.html"
"""Location of the page inside this package (declared as package data in ``pyproject.toml``)."""


def page_path() -> Path:
    """Filesystem path of the dashboard page shipped with the package."""
    return Path(str(importlib.resources.files("pqbench.dashboard").joinpath(PAGE_RESOURCE)))


__all__ = [
    "CELL_METRICS",
    "FEED_LIMIT",
    "PAGE_RESOURCE",
    "DashboardServer",
    "DashboardState",
    "StateBuilder",
    "StateCache",
    "page_path",
    "select_latest",
    "select_run",
]
