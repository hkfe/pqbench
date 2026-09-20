# pqbench dashboard design: codenames and `pqbench watch`

Status: contract for five parallel implementers (W1..W5, ownership in §12). Every name, signature,
JSON key and file path in this document is normative; if something here contradicts your intuition,
follow the document and note the disagreement in `docs/IMPLEMENTATION-NOTES.md`. Additive changes
(extra optional keyword arguments, extra JSON keys) are allowed; renames and removals are not.

Ground rules carried over from `docs/SPEC.md` §4.1 and `docs/DESIGN.md`:

* OOP with single-responsibility classes; value objects are `@dataclass(frozen=True, slots=True)`;
  full type annotations; docstrings on every public name; no module-level mutable state (constants
  are `Final[...]` tuples or `MappingProxyType`, the convention of `pqbench/capture.py`); `logging`
  only (`print` stays inside `pqbench/cli.py`); every socket / sqlite operation has a timeout.
* **SQL lives only in `pqbench/storage/repository.py` and `schema.sql`.** The dashboard adds read
  methods to `ResultRepository`; nothing in `pqbench/dashboard/` contains SQL, not even a PRAGMA.
* Standard library only for the dashboard (`http.server`, `sqlite3`, `json`, `threading`); numpy is
  already a dependency and is used through `pqbench.analysis.queries`. No Flask, no websockets, no
  npm, no CDN. `pqbench/dashboard/static/index.html` is one self-contained file: inline CSS, inline
  vanilla JS, zero external resources.
* Medians and percentiles only. The word "mean" (as a word) must not appear in the page.
* Python >= 3.11 syntax (`datetime.UTC`, `typing.Self`, `StrEnum` are fine; nothing newer).
* The dashboard is **read-only** with respect to the results database. `DemoWriter` writes only to a
  database the user chose for the demo (a temp file by default).
* Schema: `schema.sql` is **not** changed. No new tables, columns or indexes; the existing
  `idx_trials_condition (run_id, profile_id, kex_group, cert_profile)` and the `trial_id` primary
  key cover every new query.

---

## 1. Codenames: `pqbench/codenames.py` (W5)

The three key-exchange configurations get display codenames. The canonical config names
`classical | hybrid | pq_only` stay in YAML, CLI arguments, `trials.kex_group`, CSV columns and
every JSON key. Codenames are **labels only**, and this module is the single source of truth for
label, colour and description. Everything else (figures, dashboard JSON, page) reads this mapping.

```python
"""Display codenames, colours and descriptions of the three key-exchange configs."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from pqbench.profiles import KEX_CODEPOINTS, KEX_GROUP_NAMES, KexConfig


@dataclass(frozen=True, slots=True)
class Codename:
    """Display identity of one key-exchange config (field order is part of the contract)."""

    config: str          # "classical" | "hybrid" | "pq_only" (== trials.kex_group)
    label: str           # "Sparrow" | "Osprey" | "Falcon"
    group_name: str      # IANA name, from profiles.KEX_GROUP_NAMES
    codepoint: int       # TLS NamedGroup codepoint, from profiles.KEX_CODEPOINTS
    slot: int            # categorical palette slot 1..3, FIXED per config, never re-ranked
    color_light: str     # "#rrggbb" for light surfaces
    color_dark: str      # "#rrggbb" for dark surfaces
    description: str     # one sentence, plain text, no HTML

    @property
    def codepoint_hex(self) -> str:
        """``0x%04x`` rendering of :attr:`codepoint` (``"0x11ec"``)."""


CODENAMES: Final[Mapping[str, Codename]] = MappingProxyType({...})   # keys in this exact order:
# "classical" -> Codename("classical", "Sparrow", "X25519",          0x001D, 1, "#2a78d6", "#3987e5", ...)
# "hybrid"    -> Codename("hybrid",    "Osprey",  "X25519MLKEM768",  0x11EC, 2, "#eb6834", "#d95926", ...)
# "pq_only"   -> Codename("pq_only",   "Falcon",  "MLKEM768",        0x0201, 3, "#1baf7a", "#199e70", ...)

def ordered_configs() -> tuple[str, ...]:
    """``("classical", "hybrid", "pq_only")`` — the fixed slot order (== tuple(CODENAMES))."""

def codename_for(config: str) -> Codename:
    """Lookup by config name (a ``KexConfig`` is accepted via ``str()``).

    ``ValueError`` — not ``KeyError`` — for anything else, with the message
    ``f"unknown key-exchange config {config!r}; expected one of {ordered_configs()}"``.
    """

def label_for(config: str, *, with_group: bool = False) -> str:
    """``"Osprey"``, or ``"Osprey · X25519MLKEM768"`` with ``with_group=True`` (U+00B7 middle dot)."""

def figure_label(config: str) -> str:
    """``"Osprey (X25519MLKEM768)"`` — the form used in matplotlib legends and titles."""

def as_json(config: str) -> dict[str, object]:
    """The dashboard's JSON shape of one codename (see §4.3 ``run.codenames``): keys
    ``label, group, codepoint, codepoint_hex, slot, color_light, color_dark, description``."""

__all__ = ["CODENAMES", "Codename", "as_json", "codename_for", "figure_label", "label_for", "ordered_configs"]
```

Fixed content:

| config | label | group_name | codepoint | slot | light | dark | description (exact) |
|---|---|---|---|---|---|---|---|
| classical | Sparrow | X25519 | 0x001d | 1 | `#2a78d6` | `#3987e5` | X25519 (0x001d): the small pre-quantum baseline; the whole ClientHello fits in one packet. |
| hybrid | Osprey | X25519MLKEM768 | 0x11ec | 2 | `#eb6834` | `#d95926` | X25519MLKEM768 (0x11ec): the hybrid browsers ship today, carrying both a classical and an ML-KEM key share. |
| pq_only | Falcon | MLKEM768 | 0x0201 | 3 | `#1baf7a` | `#199e70` | MLKEM768 (0x0201): pure post-quantum key exchange; this codename is unrelated to the FN-DSA/Falcon signature scheme. |

Colours are categorical slots 1-3 of the data-viz reference palette (validated all-pairs in both
modes). `group_name` and `codepoint` are **derived from** `pqbench.profiles.KEX_GROUP_NAMES` /
`KEX_CODEPOINTS` (the module builds the mapping from them), so the two modules cannot disagree;
`tests/test_codenames.py` asserts equality anyway. `pqbench.profiles` imports only the standard
library, so there is no import cycle; `pqbench.analysis.plots` and `pqbench.dashboard.data` import
`pqbench.codenames`, never the other way round.

### 1.1 `pqbench/analysis/plots.py` changes (W5, labels and colours only)

* `KEX_STYLE` keeps its type `Final[Mapping[str, tuple[str, str]]]` (colour, marker) and its key
  order, but the colour is `CODENAMES[cfg].color_light`; markers stay `o`, `s`, `^`.
  `tests/test_analysis.py::test_kex_colours_are_fixed_per_group` (3 keys, 3 distinct colours) stays valid.
* Every legend entry, panel title, y-label or annotation that currently prints a config name to a
  human prints `figure_label(kex)` instead: `_series_label(kex, cert)` becomes
  `f"{figure_label(kex)} / {cert}"`, fig3's `label=kex` becomes `label=figure_label(kex)`, etc. An
  unknown config name (never expected) falls back to the raw name (`try codename_for except ValueError`).
* **Data columns do not change**: CSV `kex_group` stays `classical|hybrid|pq_only`; `CSV_HEADER`,
  `FIGURES`, `CsvRow`, `FigureOutput`, `Plotter` signatures are untouched.
* `tests/test_analysis.py` assertions on legend / title text must be updated by W5 (search for
  `get_legend_handles_labels`, `get_title`, `axes_texts`, `"classical"` / `"hybrid"` string
  comparisons against rendered text). CSV assertions stay as they are.

---

## 2. Storage read additions: `pqbench/storage/repository.py`, `models.py` (W1)

### 2.1 Read-only opening

Decision: **one short-lived connection per state build, opened and closed in the same thread, under
the dashboard's cache lock**. `check_same_thread` is therefore left at its default (`True`) and no
connection is ever shared between threads. Opening costs ~1 ms including `check_schema`; a build
happens at most once per `refresh_seconds`.

```python
class DatabaseMissingError(StorageError):
    """The database file does not exist (yet). The dashboard shows 'waiting for sweep to start'."""

class DatabaseBusyError(StorageError):
    """SQLITE_BUSY persisted through every retry (the sweep held the file in its commit phase)."""


class ResultRepository:
    def __init__(self, path: Path | str, *, timeout_s: float = 30.0,
                 read_only: bool = False, busy_retries: int = 0, backoff_s: float = 0.1) -> None: ...

    @classmethod
    def open_read_only(cls, path: Path | str, *, timeout_s: float = 2.0,
                       busy_retries: int = 3, backoff_s: float = 0.1) -> Self:
        """``cls(path, timeout_s=timeout_s, read_only=True, busy_retries=..., backoff_s=...)``.

        Nothing is opened here (the connection stays lazy) so a not-yet-existing file is fine
        until the first query, which raises :class:`DatabaseMissingError`.
        """

    @property
    def is_read_only(self) -> bool: ...
```

Behaviour of a read-only repository (`_read_only is True`):

* `_connection`: if `not self._path.is_file()` -> `DatabaseMissingError(f"database {path} does not exist")`
  (`":memory:"` with `read_only=True` -> `ValueError`). Connect with
  `sqlite3.connect(f"{self._path.resolve().as_uri()}?mode=ro", uri=True, timeout=self._timeout_s,
  isolation_level="DEFERRED")`, `row_factory = sqlite3.Row`, `PRAGMA foreign_keys = ON`, and
  **skip** `PRAGMA journal_mode = DELETE` (harmless on an already-DELETE file, but it is a write
  request and has no business on a read-only connection). `check_schema()` runs as usual.
  `mode=ro` is what makes a root-owned `0644` file readable by the user without "attempt to write a
  readonly database"; the sweep's `DELETE` journal is a sibling file the reader only ever reads.
* `_query` / `_query_one`: on `sqlite3.OperationalError` whose message contains `"locked"` or
  `"busy"` (`"database is locked"` is what SQLITE_BUSY reads as after the connection's own `timeout` expired), retry up to
  `busy_retries` times sleeping `backoff_s * 2**attempt` (0.1, 0.2, 0.4 s), then raise
  `DatabaseBusyError`. Other errors -> `StorageError` as today. Non-read-only repositories keep the
  current behaviour (no retry loop when `busy_retries == 0`).
* `_transaction`, `init_schema`, and therefore every write method raise
  `StorageError(f"{what}: repository {path} is opened read-only")` **before** touching the connection.
* `read_snapshot()` (a `contextlib.contextmanager` on `ResultRepository`) groups a set of reads into
  **one `BEGIN DEFERRED` transaction that is only ever rolled back**, so one state build sees one
  committed state instead of interleaving with the sweep's per-trial commits. `BEGIN DEFERRED` takes
  no lock until the first read inside the block, so opening a snapshot cannot itself hit SQLITE_BUSY
  and the `_execute_read` retry ladder still applies to the reads within it. The block is re-entrant
  (only the outermost `with` begins and ends the transaction), never commits — a read-only
  repository stays read-only and leaves no journal — and raises `StorageError` when a write
  transaction is already open. Because the journal mode is `DELETE`, a reader's SHARED lock blocks
  the writer's commit while the snapshot is held, so a caller keeps the block to the reads alone.

The sweep's `insert_trial` commits per trial, so the writer's EXCLUSIVE lock lasts milliseconds;
`timeout_s=2.0` plus three retries (worst case ~8.7 s) is far beyond anything observed. A hot
journal (writer crashed mid-commit) cannot be rolled back by a read-only connection; SQLite then
raises `OperationalError` with "readonly" in the message -> `StorageError`, surfaced by the
dashboard as `db_state: "error"` with the message. The sweep's own restart repairs it.

### 2.2 New value objects in `pqbench/storage/models.py`

Both are plain frozen dataclasses (not table mirrors; no `to_row/from_row`). Counting semantics are
**exact** and shared with §4:

```python
@dataclass(frozen=True, slots=True)
class ProfileCount:
    """Trial counts of one profile block (rows of ``trials`` sharing ``profile_id``)."""
    profile_id: str
    latency_ms: float
    loss_pct: float
    jitter_ms: float
    total: int              # every row of the profile
    warmup: int             # is_warmup = 1 (successful or not)
    measured: int           # is_warmup = 0 AND success = 1
    failed: int             # is_warmup = 0 AND success = 0        (total == warmup + measured + failed)
    capture_attempted: int  # capture_ok IS NOT NULL
    capture_ok: int         # capture_ok = 1
    first_ts: str | None    # MIN(started_at)
    last_ts: str | None     # MAX(started_at)
    netem_drops_c2s: int | None   # SUM(netem_drops_c2s); None when every row is NULL
    netem_drops_s2c: int | None   # SUM(netem_drops_s2c); None when every row is NULL


@dataclass(frozen=True, slots=True)
class RunCounts:
    """Trial counts of a whole run plus the per-profile breakdown (same column semantics)."""
    total: int
    warmup: int
    measured: int
    failed: int
    capture_attempted: int
    capture_ok: int
    first_ts: str | None
    last_ts: str | None
    per_profile: tuple[ProfileCount, ...]   # ordered by first_ts, then profile_id (block execution order)
```

Add both to `pqbench/storage/__init__.py` `__all__` together with `DatabaseMissingError`,
`DatabaseBusyError`.

### 2.3 New `ResultRepository` read methods

```python
def latest_run_id(self) -> int | None:
    """``MAX(run_id)`` over ``runs``; ``None`` when there are no runs **or the ``runs`` table does not
    exist yet** (the sweep created the file but ``init_schema`` has not run — checked via
    ``table_names()``, never by catching 'no such table')."""

def run_counts(self, run_id: int) -> RunCounts:
    """One aggregate query over ``trials WHERE run_id = ?`` (COUNT(*), SUM(is_warmup),
    SUM(is_warmup = 0 AND success = 1), SUM(is_warmup = 0 AND success = 0),
    COUNT(capture_ok), SUM(capture_ok = 1), MIN/MAX(started_at)) plus one
    ``GROUP BY profile_id`` query with the same expressions and MIN(latency_ms) / MIN(loss_pct) /
    MIN(jitter_ms) / SUM(netem_drops_*), ordered by MIN(started_at), profile_id.
    Both use ``idx_trials_condition`` (leading ``run_id``, then ``profile_id``).
    A run without trials returns all-zero counts, ``None`` timestamps and an empty tuple.
    ``StorageError`` if the run does not exist (check with ``has_run``)."""

def trials_started_since(self, run_id: int, since_iso: str) -> int:
    """``COUNT(*) FROM trials WHERE run_id = ? AND started_at >= ?`` — ISO-8601 UTC strings of the
    fixed format ``YYYY-MM-DDTHH:MM:SSZ`` compare correctly as text."""

def recent_trials(self, run_id: int, *, after_trial_id: int | None = None, limit: int = 40) -> tuple[Trial, ...]:
    """Trials of a run **ordered by ascending ``trial_id``**, at most ``limit`` rows.

    ``after_trial_id=None`` -> the ``limit`` newest rows (``ORDER BY trial_id DESC LIMIT ?``,
    reversed before returning so the result is still ascending); an integer -> the rows with
    ``trial_id > after_trial_id`` (``ORDER BY trial_id LIMIT ?``). ``limit < 1`` -> ``ValueError``.
    Full ``Trial`` objects via ``Trial.from_row`` (all columns; 40 rows is small)."""
```

Existing methods the dashboard reuses (**do not add duplicates**):

| brief name | actual method |
|---|---|
| `run_row(run_id)` | `get_run(run_id) -> Run` |
| `profile_verifications(run_id)` | `fetch_profile_verifications(run_id) -> list[ProfileVerification]` (has `configured_rtt_ms`, `tolerance_ms`, `ok`, `reason`, `rtt_median_ms`, `ping_loss_pct`, `loss_probe_loss_pct`, `expected_e2e_loss_pct`, `verified_at`) |
| `cell_rows(run_id)` | `fetch_metric_rows(run_id, CELL_METRICS)` with `CELL_METRICS` defined in `dashboard/data.py` (§4.1); it already excludes warm-ups and failures |
| netem drops | aggregated per profile in `RunCounts.per_profile` (`netem_drops_*` are per-trial deltas) |

### 2.4 `tests/test_storage.py` additions (W1, additions only)

* `open_read_only` on the `synthetic_populated_db` fixture: `is_read_only`, `pragmas()["journal_mode"]`
  is `"delete"` (unchanged by the reader), `list_runs()` works, every write method raises
  `StorageError` mentioning "read-only" without creating a journal file.
* Missing file: `open_read_only(tmp_path / "nope.db").latest_run_id()` raises `DatabaseMissingError`
  (a `StorageError`, a `PqbenchError`) and **does not create the file**.
* File appears later: same repository object, create the DB with a second `ResultRepository`, the
  read-only one now answers (the lazy connection is re-attempted after the error).
* Busy: hold `BEGIN EXCLUSIVE` on a raw `sqlite3` connection to the same file (test-only SQL, like
  the existing `PRAGMA user_version` simulation), then `open_read_only(path, timeout_s=0.05,
  busy_retries=2, backoff_s=0.01).latest_run_id()` raises `DatabaseBusyError`; after `COMMIT`
  the same repository answers. Assert the elapsed time is below 2 s.
* `latest_run_id` on a fresh empty file (`path.touch()`) is `None`; on the fixture it is `1`.
* `run_counts` on the fixture: `total == 72`, `warmup == 12`, `measured == 54`, `failed == 6`,
  `capture_attempted == capture_ok == 72`, three `per_profile` entries whose totals sum to 72,
  each `warmup == 4`, `failed == 2`.
* `recent_trials`: `limit=5` returns the five highest ids ascending; `after_trial_id=<max-3>`
  returns exactly three rows; `limit=0` -> `ValueError`.
* `trials_started_since` with the fixture's `started_at` returns 72; with a later stamp 0.

---

## 3. Package layout (W2, W3, W4)

```
pqbench/dashboard/__init__.py         # re-exports: DashboardServer, StateBuilder, StateCache, DashboardState,
                                      #   select_latest, select_run, page_path (no import of .demo)
pqbench/dashboard/data.py             # StateBuilder, DashboardState (+ nested frozen dataclasses), CELL_METRICS
pqbench/dashboard/server.py           # DashboardServer, StateCache, _Handler
pqbench/dashboard/demo.py             # DemoWriter, DEMO_CONFIG, TickingClock
pqbench/dashboard/static/index.html   # the page (no __init__.py in static/)
```

`pyproject.toml` (W4): `[tool.setuptools.package-data]` gains `"pqbench.dashboard" = ["static/index.html"]`.
`page_path()` in `__init__.py` returns `Path(str(importlib.resources.files("pqbench.dashboard").joinpath("static/index.html")))`.

---

## 4. `pqbench/dashboard/data.py`: `StateBuilder` and the JSON contract (W2)

### 4.1 Inputs

```python
CELL_METRICS: Final[tuple[str, ...]] = (
    "handshake_ns", "bytes_c2s", "bytes_s2c", "bytes_c2s_wire", "bytes_s2c_wire",
    "data_packet_count_c2s", "data_packet_count_s2c", "capture_ok",
)   # every name is in repository.METRIC_COLUMNS

FEED_LIMIT: Final[int] = 40
RATE_WINDOW_S: Final[float] = 300.0
ERROR_MESSAGE_CHARS: Final[int] = 120

RunSelector = Callable[["ResultRepository"], int | None]

def select_latest() -> RunSelector:   # returns repo.latest_run_id()
def select_run(run_id: int) -> RunSelector:   # returns run_id if repo.has_run(run_id) else None


class StateBuilder:
    """Builds a :class:`DashboardState` snapshot from a results database; never raises for
    database conditions (missing / busy / error become ``server.db_state``)."""

    def __init__(
        self,
        repository_factory: Callable[[], ResultRepository],   # e.g. lambda: ResultRepository.open_read_only(db)
        run_selector: RunSelector,
        *,
        db_path: Path,
        refresh_seconds: float,
        clock: Callable[[], float] = time.time,               # epoch seconds (UTC)
        feed_limit: int = FEED_LIMIT,
    ) -> None: ...

    def build(self) -> DashboardState:
        """Open a repository via the factory, read everything, close it (``with`` block), return the state.

        ``DatabaseMissingError`` -> ``db_state="missing"``; ``DatabaseBusyError`` -> ``"busy"``;
        any other ``StorageError``/``ValueError`` -> ``"error"`` with ``message=str(exc)``, and any
        *other* exception (a foreign ``sweep_config_json`` reaches ``SweepConfig(**data)`` as a
        ``TypeError``) -> ``"error"`` with ``message=f"{type(exc).__name__}: {exc}"``, logged with
        its traceback: nothing raises out of ``build()``.
        For busy/error the previous successfully built state's ``run/progress/emulation/cells/bytes/feed``
        are returned unchanged (the page holds its last render) with a fresh ``server`` section;
        without a previous state those sections are ``None``/empty.
        """
```

Reads performed per build, in order (one connection): `run_id = selector(repo)`; if `None` ->
run-less state (`db_state="ok"`, `message="database has no runs yet"` or `"run N not found"`).
Else `get_run`, `run_counts`, `fetch_profile_verifications`, `recent_trials(limit=feed_limit)`,
`fetch_metric_rows(run_id, CELL_METRICS)`, and `trials_started_since` for the rate window — all six
inside one `with repository.read_snapshot():` block (§2.1), so the sections of one payload cannot
count different points in time while the sweep commits trials between two reads. Only the reads are
inside it; `SweepConfig.from_json` and the planner run after the snapshot is released.

### 4.2 Derived quantities (exact definitions)

* **Config and availability**: `cfg = SweepConfig.from_json(run.sweep_config_json)`;
  `env = json.loads(run.environment_json)`; `available_kex = [k for k, ok in env.get("kex_available", {}).items() if ok]`
  or, when the key is absent/empty, `[k.value for k in cfg.kex_configs]`; `available_certs` from
  `json.loads(run.cert_profiles_json)` entries with `"available": true`, falling back to
  `env.get("cert_profiles_available")` (a `{name: bool}` map), then to `[c.value for c in cfg.cert_profiles]`.
  `planner = SweepPlanner(cfg, available_kex, available_certs)` — its "dropped from the grid"
  warnings go to the `pqbench.sweep` logger at WARNING, which is the CLI's default level, so the
  planner is **built once per run and memoised on the builder** (keyed by run id plus the
  `sweep_config_json` / `environment_json` / `cert_profiles_json` texts): the warnings surface once
  per run on stderr instead of once per refresh, and a config or availability rewrite (or a
  different run) rebuilds and warns again for the new grid.
* **planned_total** `= len(planner.cells()) * cfg.repetitions` — exactly what `SweepPlanner.plan()`
  produces (`cells()` is profiles x surviving kex x surviving certs x depths; `plan()` repeats each
  cell `repetitions` times). `dropped_kex = [k.value for k in planner.dropped_kex]`, likewise certs.
* **block_total** `= len(planner.kex_configs) * len(planner.cert_profiles) * len(cfg.chain_depths) * cfg.repetitions`.
* **done** `= counts.total`, **warmup_done** `= counts.warmup`, **measured_done** `= counts.measured`,
  **failed** `= counts.failed`; **percent** `= round(100 * done / planned_total, 1)` or `None` when
  `planned_total == 0`.
* **Timestamps**: parse with `datetime.fromisoformat(s)` (3.11 accepts the trailing `Z`) -> aware
  UTC -> `.timestamp()`. `now = clock()`.
* **elapsed_seconds**: `finished_at - started_at` when `finished_at` is set, else `max(0, now - started_at)`;
  rounded to 1 decimal.
* **rate_per_min**: with `last = counts.last_ts`, `first = counts.first_ts`:
  `span = min(RATE_WINDOW_S, last - first)`; if `done < 2 or span < 30` -> `None`; else
  `n = repo.trials_started_since(run_id, iso(last - span))` and `rate = round(n * 60 / span, 2)`.
  Same formula for finished runs (the final five minutes).
* **eta_seconds**: `round((planned_total - done) * 60 / rate)` when `status == "running"` and
  `rate` is truthy and `done < planned_total`; else `None`.
* **current_block**: `None` when there are no trials or the run is not `running`; otherwise the
  `ProfileCount` whose `last_ts` is the maximum (ties: the one with the larger `total`), rendered
  as `{profile_id, latency_ms, loss_pct, jitter_ms, done: pc.total, total: block_total}`.
* **emulation rows**: one per `NetworkProfile` in `cfg.profiles()` order, keyed by `profile_id`.
  Verification = the **last** `ProfileVerification` with that `profile_id` (a resume re-verifies);
  `verdict = "pass" if v.ok else "fail"`, `"pending"` when there is none (then `measured_rtt_ms`,
  `delta_ms`, `tolerance_ms`, `reason`, `verified_at`, ping fields are `None`).
  `measured_rtt_ms = v.rtt_median_ms`, `delta_ms = round(measured - configured, 3)`.
  `trials_done = pc.total`, `capture_ok_pct = round(100 * pc.capture_ok / pc.capture_attempted, 1)`
  (`None` when nothing was captured), `netem_drops = drops_c2s + drops_s2c` (None when both None),
  all `0`/`None` when the profile has no trials yet. Profiles that exist in `trials` but not in the
  config (never expected) are appended after the config ones.
* **cells**: group `fetch_metric_rows` output by `ConditionKey.from_tuple(row[:6])`
  (`pqbench.analysis.queries`); per cell `handshake = summarize([v["handshake_ns"] * 1e-6 ...])`
  (`summarize` uses `numpy.percentile(..., method="linear")` and drops None/NaN; **never compute an
  average**), `n = handshake.n`; `bytes_c2s_p50`, `bytes_s2c_p50` are `summarize(...).p50` of the
  respective columns; `wire_bytes_p50 = summarize([c2s_wire + s2c_wire for rows with capture_ok
  truthy and both non-null]).p50`; `data_packets_p50` likewise from `data_packet_count_c2s + _s2c`
  on captured rows; `n_captured` = number of such rows; `packet_hist` = `histogram(...)` from
  `queries.histogram` converted to **integer trial counts** (`round(fraction * n_captured)`; or
  count directly with `collections.Counter`, which is preferred because it is exact) sorted by
  `count` ascending. NaN percentiles serialise as `null`. Cells are sorted by `ConditionKey.sort_key()`.
* **bytes** (chart B input; pooled over every network condition, like figure 3): group the same
  rows by `(kex_group, cert_profile, chain_depth)`, `bytes_total_p50 = summarize([c2s + s2c]).p50`,
  plus `bytes_c2s_p50`, `bytes_s2c_p50`, `wire_bytes_p50` (captured rows), `n`, `n_captured`.
  Order: `ordered_configs()` order for kex, then cert (config order), then depth ascending.
* **feed**: `recent_trials(run_id, limit=feed_limit)` reversed (newest first). `handshake_ms =
  handshake_ns / 1e6` rounded to 3 decimals or `None`; `bytes_total = bytes_c2s + bytes_s2c` (None
  if either is None); `packets = data_packet_count_c2s + data_packet_count_s2c` (None if either
  None); `error_message` truncated to 120 characters with a trailing `…` (U+2026) when cut.
* **codename** in cells/bytes/feed = `codename_for(kex).label`, or the raw config name when unknown.

### 4.3 `DashboardState` and `to_json()` — the exact schema

`DashboardState` is a frozen dataclass tree (`RunInfo`, `Progress`, `CurrentBlock`, `EmulationRow`,
`CellStat`, `Quartiles`, `ByteStat`, `FeedRow`, `ServerInfo`; all `frozen=True, slots=True`) with
`to_json(self) -> dict[str, Any]` producing **exactly** this shape (key order as shown, no extra
keys without updating this section; NaN/inf never appear, they become `null`):

```json
{
  "run": {
    "id": 1,
    "status": "running",
    "started_at": "2026-09-20T13:00:00Z",
    "finished_at": null,
    "notes": "default grid",
    "plan_seed": 20260920,
    "config": {
      "latencies_ms": [0.0, 20.0, 50.0, 100.0, 200.0],
      "losses_pct": [0.0, 0.5, 1.0, 2.0, 5.0],
      "jitter_ms": [0.0],
      "kex_configs": ["classical", "hybrid", "pq_only"],
      "cert_profiles": ["ecdsa_p256", "mldsa44"],
      "chain_depths": [1],
      "repetitions": 100,
      "warmup": 10,
      "pcap": true,
      "capture_packets": false,
      "dropped_kex": [],
      "dropped_certs": []
    },
    "codenames": {
      "classical": {"label": "Sparrow", "group": "X25519", "codepoint": 29, "codepoint_hex": "0x001d",
                    "slot": 1, "color_light": "#2a78d6", "color_dark": "#3987e5",
                    "description": "X25519 (0x001d): the small pre-quantum baseline; the whole ClientHello fits in one packet.",
                    "in_grid": true},
      "hybrid":    {"label": "Osprey", "group": "X25519MLKEM768", "codepoint": 4588, "codepoint_hex": "0x11ec",
                    "slot": 2, "color_light": "#eb6834", "color_dark": "#d95926",
                    "description": "X25519MLKEM768 (0x11ec): the hybrid browsers ship today, carrying both a classical and an ML-KEM key share.",
                    "in_grid": true},
      "pq_only":   {"label": "Falcon", "group": "MLKEM768", "codepoint": 513, "codepoint_hex": "0x0201",
                    "slot": 3, "color_light": "#1baf7a", "color_dark": "#199e70",
                    "description": "MLKEM768 (0x0201): pure post-quantum key exchange; this codename is unrelated to the FN-DSA/Falcon signature scheme.",
                    "in_grid": true}
    }
  },
  "progress": {
    "planned_total": 15000,
    "done": 1234,
    "warmup_done": 130,
    "measured_done": 1090,
    "failed": 14,
    "percent": 8.2,
    "rate_per_min": 61.5,
    "eta_seconds": 13430,
    "elapsed_seconds": 1210.0,
    "current_block": {"profile_id": "3f9c2a1b7e4d", "latency_ms": 50.0, "loss_pct": 1.0, "jitter_ms": 0.0,
                      "done": 34, "total": 600}
  },
  "emulation": [
    {"profile_id": "3f9c2a1b7e4d", "latency_ms": 50.0, "loss_pct": 1.0, "jitter_ms": 0.0,
     "configured_rtt_ms": 50.0, "measured_rtt_ms": 50.21, "delta_ms": 0.21, "tolerance_ms": 5.0,
     "verdict": "pass", "reason": "within tolerance", "verified_at": "2026-09-20T13:12:04Z",
     "ping_loss_pct": 2.0, "loss_probe_loss_pct": 1.9, "expected_e2e_loss_pct": 1.99,
     "trials_done": 34, "capture_ok_pct": 100.0, "netem_drops": 3}
  ],
  "cells": [
    {"latency_ms": 50.0, "loss_pct": 1.0, "jitter_ms": 0.0, "kex": "hybrid", "codename": "Osprey",
     "cert_profile": "ecdsa_p256", "chain_depth": 1, "n": 88,
     "handshake_ms": {"p25": 80.9, "p50": 81.4, "p75": 82.6, "p95": 331.7},
     "bytes_c2s_p50": 1484.0, "bytes_s2c_p50": 1842.0, "wire_bytes_p50": 4118.0,
     "data_packets_p50": 4.0, "n_captured": 88,
     "packet_hist": [{"count": 4, "trials": 85}, {"count": 5, "trials": 3}]}
  ],
  "bytes": [
    {"kex": "classical", "codename": "Sparrow", "cert_profile": "ecdsa_p256", "chain_depth": 1,
     "n": 440, "bytes_c2s_p50": 300.0, "bytes_s2c_p50": 756.0, "bytes_total_p50": 1056.0,
     "wire_bytes_p50": 1980.0, "n_captured": 440}
  ],
  "feed": [
    {"trial_id": 1234, "ts": "2026-09-20T13:20:10Z", "latency_ms": 50.0, "loss_pct": 1.0, "jitter_ms": 0.0,
     "kex": "pq_only", "codename": "Falcon", "cert_profile": "mldsa44", "chain_depth": 1,
     "repetition_index": 17, "is_warmup": false, "success": false, "handshake_ms": null,
     "bytes_total": null, "packets": null, "capture_ok": true,
     "error_kind": "timeout", "error_message": "client: handshake did not complete within 20 s"}
  ],
  "server": {
    "generated_at": "2026-09-20T13:20:12Z",
    "refresh_seconds": 2.0,
    "db_path": "/home/heliosfr/pqbench/results.db",
    "db_state": "ok",
    "message": null,
    "requested_run_id": null
  }
}
```

Rules: `run` and `progress` are `null` (JSON) when no run is selected or the database is missing;
`emulation`, `cells`, `bytes`, `feed` are then `[]`. `server.db_state` is one of
`"ok" | "missing" | "busy" | "error"`; `server.message` is a human sentence or `null`
(`"waiting for sweep to start: /path/results.db does not exist yet"` for missing). `codenames`
always lists all three configs; `in_grid` says whether the config is in `run.config.kex_configs`.
Numbers: floats stay floats (`50.0`), counts are ints. The server serialises with
`json.dumps(state.to_json(), allow_nan=False, separators=(",", ":"))` — a NaN slipping through is a bug, and `tests/test_dashboard_data.py` asserts the round trip with `allow_nan=False`.

### 4.4 `tests/test_dashboard_data.py` (W2)

Must not import `pqbench.dashboard.demo` (W4's file; parallel development). Use the
`synthetic_populated_db` fixture (3 profiles x 2 kex x 12 reps, warm-up 2, exactly one failure per
cell, `capture_ok=1` everywhere, `finished`) plus small databases built through `ResultRepository`
with hand-chosen `started_at` stamps for the rate/eta arithmetic, and a `clock` lambda returning a
fixed epoch. Assertions: `planned_total == 96` (the stored grid is latencies [20, 100] x losses
[0, 1] = 4 profiles x 2 kex x 12 reps; the fixture executed only 3 of the 4 profiles) and
`block_total == 24`; `done == 72`, `warmup_done == 12`, `measured_done == 54`, `failed == 6`,
`percent == 75.0`;
`status == "finished"` -> `eta_seconds is None`, `elapsed_seconds == 1800.0`; every fixture trial
shares one `started_at`, so `rate_per_min is None` there — build a 10-trial DB spaced 30 s apart
(span 270 s, n 10 -> `rate == 2.22`) and a running run whose ETA follows; cell percentiles equal
`numpy.percentile(handshake_ns_of_measured_successful_trials / 1e6, [25, 50, 75, 95], method="linear")`
computed in the test from `fetch_trials(only_success=True)`, and cells contain no warm-up or failed
trial (`n == 9` per cell); `packet_hist` trial counts sum to `n_captured`; `bytes` has 2 entries
(classical, hybrid) with `bytes_total_p50 == bytes_c2s_p50 + bytes_s2c_p50` for the constant
synthetic sizes; `feed` has 40 rows, newest first (`trial_id` strictly decreasing), warm-ups
included, `len(error_message) <= 121`; emulation rows: 4 profiles (config order 20/0, 20/1, 100/0, 100/1) all `"pending"` on the
fixture (it stores no verifications), the never-executed 20 ms/1 % row with `trials_done == 0`;
then insert two `ProfileVerification` rows (one `ok=False`) and assert `pass`/`fail`/`pending`
and `delta_ms`; missing DB -> `run is None`, `db_state == "missing"`,
message contains the path; JSON key sets equal the §4.3 example at every level (write the expected
key tuples in the test); `json.dumps(..., allow_nan=False)` succeeds and `json.loads` round-trips;
a cell whose rows lack `handshake_ns` gets `handshake_ms` values `null`.

---

## 5. `pqbench/dashboard/server.py` (W2)

```python
class StateCache:
    """Serialises state building: one build per ``refresh_seconds`` however many tabs poll."""

    def __init__(self, builder: StateBuilder, *, refresh_seconds: float,
                 monotonic: Callable[[], float] = time.monotonic) -> None: ...

    def get(self) -> bytes:
        """UTF-8 JSON bytes. Under ``self._lock``: if ``monotonic() - built_at < refresh_seconds``
        return the cached bytes, else call ``builder.build()`` (the sqlite connection is opened and
        closed inside, in this thread), serialise with ``allow_nan=False``, cache, return.
        A build that raises an unexpected exception is logged (``LOG.exception``) and turned into
        the run-less state with ``db_state="error"`` — the endpoint never returns 500 for it."""

    def invalidate(self) -> None: ...


class DashboardServer:
    """``ThreadingHTTPServer`` wrapper serving the page and the JSON API from a background thread."""

    def __init__(self, host: str, port: int, state_builder: StateBuilder, page_path: Path,
                 refresh_seconds: float, *, request_timeout_s: float = 10.0) -> None: ...
    @property
    def url(self) -> str: ...          # f"http://{host}:{bound_port}" (bound_port from server_address after bind, so --port 0 works)
    @property
    def port(self) -> int: ...
    def start(self) -> None: ...       # binds (allow_reuse_address=True, daemon_threads=True), threading.Thread(target=serve_forever, daemon=True).start()
    def stop(self) -> None: ...        # shutdown(); server_close(); join(timeout=5); idempotent
    def __enter__/__exit__            # start/stop
```

Routes (`_Handler(BaseHTTPRequestHandler)`, `protocol_version = "HTTP/1.1"`, class attribute
`timeout = request_timeout_s` so every socket read has a timeout):

| method | path | response |
|---|---|---|
| GET | `/` or `/index.html` | 200 `text/html; charset=utf-8`, `Cache-Control: no-store`, body = `page_path.read_bytes()` read per request (a missing file is 500 with a plain-text message; a bug, not a runtime state) |
| GET | `/api/state` | 200 `application/json; charset=utf-8`, `Cache-Control: no-store`, body = `cache.get()` |
| GET | `/healthz` | 200 `application/json`, body `{"ok":true}`; no database access |
| HEAD | any of the above | same status and headers, `Content-Length` of what GET would send, no body |
| anything else | 404 `application/json` `{"error":"not found"}`; methods other than GET/HEAD -> 405 |

Query strings are ignored (`urllib.parse.urlsplit(path).path`). Every response carries
`Content-Length` (no chunking) and `X-Content-Type-Options: nosniff`. The page and API are served
from the same origin, so no CORS header is needed and none is sent. `log_message` is overridden to
`LOG.debug("%s %s %s", client, requestline, code)` — quiet unless `-vv`. Only `127.0.0.1` is bound
by default; the CLI warns when the user binds another host (the API is unauthenticated, read-only).

Threading contract: request threads are the only threads that touch SQLite, one at a time, inside
`StateCache.get()`'s lock, through a connection created and closed inside `StateBuilder.build()`.
No `check_same_thread=False`, no shared connection.

### 5.1 `tests/test_dashboard_server.py` (W2)

Start on `("127.0.0.1", 0)` with `StateBuilder` over the fixture DB; `url` contains the bound port;
`urllib.request.urlopen` (timeout 5): `/` is HTML containing `<title>` and the string
`pqbench · live`, `/api/state` parses and has the §4.3 top-level keys, `/healthz` returns
`{"ok": true}`, `/nope` is 404 JSON, `POST /` is 405, HEAD `/api/state` has `Content-Length`
and an empty body; cache: a `StateBuilder` stub with a counter shows two immediate GETs build
once, and a `monotonic` stub advanced by `refresh_seconds` builds again; missing DB ->
`db_state == "missing"`; `stop()` twice is fine and the port is released (a new server binds it).

---

## 6. `pqbench/dashboard/demo.py`: `DemoWriter` (W4)

Synthetic sweep so the dashboard can be exercised (and tested) without root.

```python
DEMO_CONFIG: Final[SweepConfig] = SweepConfig(
    latencies_ms=(0.0, 20.0, 50.0, 100.0, 200.0), losses_pct=(0.0, 1.0), jitter_ms=(0.0,),
    kex_configs=(KexConfig.CLASSICAL, KexConfig.HYBRID, KexConfig.PQ_ONLY),
    cert_profiles=(CertProfile.ECDSA_P256, CertProfile.MLDSA44), chain_depths=(1,),
    repetitions=20, warmup=2, pcap=True, capture_packets=False, notes="pqbench watch --demo",
)   # 10 profiles x 6 cells x 20 = 1200 trials; ~5 min at the default 4 trials/s

LOOPBACK_BYTES: Final[Mapping[tuple[str, str], tuple[int, int]]]  # (kex, cert) -> (client_hello_bytes, server_flight_bytes at depth 1)
#  ("classical","ecdsa_p256"): (220, 756)    ("classical","mldsa44"): (220, 6701)
#  ("hybrid",   "ecdsa_p256"): (1404, 1842)  ("hybrid",   "mldsa44"): (1404, 7789)
#  ("pq_only",  "ecdsa_p256"): (1372, 1811)  ("pq_only",  "mldsa44"): (1372, 7757)
EXTRA_CERT_BYTES: Final[Mapping[str, int]] = {"ecdsa_p256": 600, "mldsa44": 5500}   # per certificate beyond depth 1 (sweep.DEFAULT_CELL_PROFILES)
MSS: Final[int] = 1448          # == sweep.MSS
IW_BYTES: Final[int] = 14480    # 10 x MSS
FRAME_OVERHEAD: Final[int] = 66 # Ethernet 14 + IPv4 20 + TCP 32 (timestamps), as in tests/conftest.py
FAILURE_RATE: Final[float] = 0.01
CAPTURE_FAIL_RATE: Final[float] = 0.005


class TickingClock:
    """Deterministic clock for tests: ``start + n * step_s`` on the n-th call."""
    def __init__(self, start: float, step_s: float) -> None: ...
    def __call__(self) -> float: ...


class DemoWriter:
    """Writes a realistic synthetic run into a *writable* repository, one trial per :meth:`step`."""

    def __init__(self, repository: ResultRepository, config: SweepConfig = DEMO_CONFIG, *,
                 rate_per_s: float = 4.0, seed: int = 1,
                 clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep) -> None: ...
    @property
    def run_id(self) -> int | None: ...
    @property
    def plan(self) -> tuple[TrialConfig, ...]: ...      # SweepPlanner(config, all kex, all certs).plan(seed)
    @property
    def remaining(self) -> int: ...
    def create_run(self) -> int: ...      # init_schema(); Run(status="running", started_at=iso(clock()), plan_seed=seed, warmup_count, repetitions, sweep_config_json=config.to_json(), environment_json=<synthetic EnvironmentInfo JSON with kex_available/cert_profiles_available all True>, cert_profiles_json='{"ecdsa_p256":{"available":true,"reason":null},"mldsa44":{...}}', notes=config.notes, git_commit="demo", rustls_version="0.23.45", provider_version="1.18.1", kernel_version=platform.release(), cpu_model="demo", pqbench_version=__version__)
    def step(self) -> bool: ...           # insert the next planned trial (and, on a block's first trial, its ProfileVerification); False when the plan is exhausted (finish_run("finished") is called once at that point)
    def run_all(self) -> int: ...         # create_run() if needed, then step() until False; returns trial count. No sleeping.
    def start(self) -> None: ...          # daemon thread: create_run(); while not stopped and step(): sleep(1 / rate_per_s)
    def stop(self, timeout_s: float = 5.0) -> None: ...   # set the event, join; a stopped-early run is finish_run("aborted", notes_append="demo stopped")
    def close(self) -> None: ...          # stop() + repository.close()
```

Generator rules (`rng = random.Random(seed)` created in `__init__`; the plan itself comes from
`SweepPlanner.plan(seed)`, so blocks are shuffled and warm-ups are the first executions per cell
exactly like the real executor):

* **Profile verification** before the first trial of each block: `tolerance_ms = max(2.0, 0.10 * rtt)`,
  measured median `= rtt + rng.uniform(0.05, 0.4)` (`rtt == 0` -> `rng.uniform(0.04, 0.12)`),
  `ok=True`, `reason="within tolerance"`, `ping_sent=20`, `ping_received=20 - binomial(loss)`,
  `rtt_min/avg/max/mdev/p95` consistent with the median, `loss_probe_*` when `loss_pct > 0`
  (`expected_e2e_loss_pct = profile.loss_pct_e2e_roundtrip`), `netem_json =
  '{"demo":true,"delay_ms":<rtt/2>,"loss_pct":<loss>}'`. **The block at index `len(blocks) // 2`
  of the plan's block order** (when there are >= 3 blocks) is the deliberately failing one:
  measured `= rtt + tolerance_ms + 1.5`, `ok=False`, `reason="median RTT off by … ms (tolerance …
  ms)"`. Unlike the real executor, the demo keeps going so the page can show a red row.
* **Bytes**: `ch, flight = LOOPBACK_BYTES[(kex, cert)]`; `flight += EXTRA_CERT_BYTES[cert] * (depth - 1)`;
  `bytes_c2s = ch + 80` (CCS + Finished), `bytes_s2c = flight`, `client_hello_bytes = ch`,
  `server_flight_bytes = flight`, server-side mirrors identical; `peer_cert_chain_bytes = flight - 400`,
  `cert_chain_len = depth`.
* **Packets** (MSS 1448): `data_c2s = ceil(ch / MSS) + 1`, `data_s2c = ceil(flight / MSS)`;
  `packet_count_c2s = data_c2s + 3`, `packet_count_s2c = data_s2c + 2`; `bytes_*_wire = bytes_* +
  FRAME_OVERHEAD * packet_count_*`; `max_packet_size = 1514 if any segment is full else 66 + largest`;
  `syn_mss = 1460`, `client_tcpi_snd_mss = 1448`, `client_tcpi_snd_cwnd = 10`; `retransmit_count =
  number of lost frames` (below); `direction_changes = 3`; `capture_ok = True` except with
  `CAPTURE_FAIL_RATE` probability `capture_ok = False`, `capture_issues = ("CAP_EMPTY",)` and every
  pcap-derived column `None`.
* **Timing** (ns): `crypto_ms = 0.4 + {"classical": 0, "hybrid": 0.08, "pq_only": 0.03}[kex] +
  (0.1 if cert == "mldsa44" else 0)`; `extra_rtts = max(0, ceil(flight / IW_BYTES) - 1)`;
  `handshake_ms = rtt * (1.6 + rng.gauss(0, 0.02)) + rtt * extra_rtts + crypto_ms * rng.lognormvariate(0, 0.15)`;
  for each of `data_c2s + data_s2c` frames, with probability `loss_pct / 100` add
  `rtt + max(rtt / 2, 200.0)` and count a retransmit; warm-ups add `3.0`. `tcp_connect_ms = rtt +
  rng.uniform(0.05, 0.15)`; `total = connect + handshake`; `server_handshake_ns = 0.55 * handshake_ns`;
  `wall_clock_ns = total_ns + 350_000_000`; `client_tcpi_rtt_us = rtt * 1000 + 90`; `measured_rtt_*`
  copied from the block's verification; `netem_pkts_* = packet_count_*`, `netem_drops_* = lost frames per direction`.
* **Failures** (`FAILURE_RATE`): `success=False`, `error_kind` drawn from
  `("timeout", "tls", "runner_error")` with weights `(6, 3, 1)`, `error_message` a fixed sentence
  per kind, `client_exit_code` 3 / 1 / None, every measurement column (`*_ns`, `bytes_*`,
  `handshake_kind`) `None`; the capture columns may still be filled (a failed handshake can still be captured).
* **Constant columns**: `kex_group_name` / `kex_codepoint` from `CODENAMES`, `tls_version="TLSv1_3"`,
  `cipher_suite="TLS13_AES_128_GCM_SHA256"`, `handshake_kind="Full"`, `sni="pqbench.local"`,
  `offered_groups=(codepoint,)`, `selected_group=codepoint`, `hello_retry_request=False`,
  `server_flight_aligned=True`, `mtu=1500`, `started_at=iso(clock())`, `server_port=38000 + i % 1000`,
  `client_port=40000 + i % 1000`, `pcap_path=None`, `client_json=server_json=None`.
* Rows are built with `_construct(Trial, values)` (the `sweep.py` helper pattern: only known field
  names are passed) so the demo tolerates additive schema changes.

### 6.1 `tests/test_dashboard_demo.py` (W4)

Fixed seed, `TickingClock(1_790_000_000.0, 0.25)`, a small config (3 latencies x 1 loss x 3 kex x
1 cert x 4 reps, warm-up 1 = 3 blocks, so the middle block fails verification): `run_all()`
returns 36 and two runs with the same seed produce
identical `fetch_trials(include_warmup=True)` rows except `trial_id`; every cell has exactly
`warmup` rows with `is_warmup=1` and they are the first `repetition_index` values;
`fetch_profile_verifications` has one row per profile, the failing one has `ok=False`; the real
analysis reads it: `ConditionQueries(repo).metric_table(run_id, "handshake_ns")` has one row per
cell with `n == 3` (no failure in 36 trials is not guaranteed — assert `n >= 2` and that failed
rows are excluded), `Plotter(repo, tmp_path).render_all(run_id)` writes five figures; `StateBuilder`
over the demo DB (read-only repository, DemoWriter's writer still open) yields
`progress.done == 36`, `planned_total == 36`, `percent == 100.0`, `status == "finished"`; the
thread path: `start()`, wait until `remaining` drops, `stop()` -> run status is `aborted` and
`notes` end with `demo stopped`.

---

## 7. CLI: `pqbench watch` (W4, `pqbench/cli.py`)

```
pqbench watch [--db PATH] [--run-id N] [--host 127.0.0.1] [--port 8787] [--refresh 2.0]
              [--demo [--demo-rate N] [--demo-config PATH]] [--open] [--once]
hidden: --exit-after SECONDS (tests)
```

| option | default | meaning |
|---|---|---|
| `--db PATH` | `results.db` (`_abs`) | database to watch. **Missing is not an error**: the server starts and serves the "waiting for sweep to start" state until the file appears. With `--demo` and no `--db`, a temp file `tempfile.mkdtemp(prefix="pqbench-demo-")/demo.db` is used and deleted on exit; `--demo --db PATH` writes the demo into PATH (refuses to reuse an existing file: exit 2) |
| `--run-id N` | latest | `select_run(N)`; a run that does not exist (yet) shows the run-less state with `message="run N not found"` |
| `--host` | `127.0.0.1` | bind address; anything else prints a warning that the API is unauthenticated |
| `--port` | `8787` | `0` = kernel-assigned (tests); outside `0..65535` -> exit 2, and a port that cannot be bound (already serving — a second `pqbench watch` — privileged, or an unresolvable `--host`) is also a configuration error: exit 2 with `cannot serve on HOST:PORT: …`, never a traceback |
| `--refresh` | `2.0` | seconds between rebuilds of `/api/state` and the page's poll interval; `< 0.5` -> exit 2 |
| `--demo` | off | start a `DemoWriter` (rate `--demo-rate`, default `4.0`; config `--demo-config` YAML via `load_sweep_config` — a missing or invalid file is exit 2, like `sweep --config` — default `DEMO_CONFIG`, seed fixed `1`) writing to the demo DB while the server reads it read-only |
| `--open` | off | `webbrowser.open(url)` after start, best effort (WSL2 may or may not have a handler) |
| `--once` | off | build one state (`StateBuilder.build()`), print `json.dumps(..., indent=2, allow_nan=False)` to stdout, exit 0 — no server; with `--demo`, `run_all()` first |
| `--exit-after S` | — | hidden (`argparse.SUPPRESS`): stop after S seconds instead of waiting for Ctrl-C |

`cmd_watch(args) -> int` flow: lazy `_import("pqbench.dashboard")` (and `.demo` only when
`--demo`); validate; build `StateBuilder(lambda: ResultRepository.open_read_only(db),
select_latest() | select_run(N), db_path=db, refresh_seconds=r)`; `DashboardServer(host, port,
builder, page_path(), r).start()`; print

```
pqbench watch: serving http://127.0.0.1:8787  (read-only; polls every 2.0 s)
  database: /home/heliosfr/pqbench/results.db  [waiting for sweep to start]   <- or "run 3 (running)" / "no runs yet"
  WSL2: the same URL works in a Windows browser (localhost forwarding); Ctrl-C stops.
```

then `while not stop.wait(0.5)` (or until `--exit-after`), `except KeyboardInterrupt` -> print
`stopped`; `finally` `server.stop()`, `demo.close()`, temp dir removal. Return `EXIT_OK`; usage
errors are `CliError(..., EXIT_CONFIG)`. `watch` is not in `ROOT_REQUIRED` and refuses to run as
root (`CliError`, exit 2: "run pqbench watch as your normal user; it only reads the database").
Parser wiring in `build_parser()` after `list-runs`; update the module docstring's subcommand list
and `tests/test_cli.py::SUBCOMMANDS`.

Also W4: `Makefile` targets `watch` (`$(PYTHON) -m pqbench watch --db $(DB) --port $(PORT)`,
`PORT ?= 8787`) and `watch-demo` (`--demo`), both listed in `help`; `README.md` new section
"Watching a run live" placed after §3.1 Resume (renumber nothing: make it §3.2) plus a row in the
§7 Makefile-targets sentence and the codename table in §6 "What is measured"; `docs/DESIGN.md` §13
decision 28 (text in §11 below).

### 7.1 `tests/test_cli.py` additions (W4)

`watch --help` exits 0 and mentions `--demo`; `watch --refresh 0.1` -> 2; `watch` as fake root
(`monkeypatch os.geteuid -> 0`) -> 2; `watch --demo --once --db tmp/demo.db` exits 0 and stdout
parses as JSON with `progress.done == planned_total`; `watch --demo --port 0 --exit-after 0.7
--db tmp/x.db` exits 0 within 10 s and stdout has a `http://127.0.0.1:` URL (regex the port,
GET `/healthz` is optional because the server may already be gone); `watch --db missing.db --port 0
--exit-after 0.3` exits 0 and prints `waiting for sweep to start`.

---

## 8. The page: `pqbench/dashboard/static/index.html` (W3)

One file, `<!doctype html>`, `<html lang="en">`, `<title>pqbench · live</title>`, `<meta name="viewport" ...>`,
one `<style>`, the markup, one `<script>` at the end. No `<link>`, no `<script src>`, no `@import`,
no `url(` in CSS, no `http://` or `https://` anywhere in an attribute. The page learns everything
from `GET /api/state` (including `server.refresh_seconds`); it embeds **no** configuration block.

### 8.1 Design tokens (light on `:root`, dark in the media query; both complete)

```css
:root {
  color-scheme: light;
  --page: #f9f9f7; --surface: #fcfcfb; --ink: #0b0b0b; --ink-2: #52514e; --muted: #898781;
  --grid: #e1e0d9; --axis: #c3c2b7; --ring: rgba(11,11,11,0.10);
  --s1: #2a78d6; --s2: #eb6834; --s3: #1baf7a;                 /* categorical slots 1-3 == CODENAMES color_light */
  --good: #0ca30c; --warning: #fab219; --serious: #ec835a; --critical: #d03b3b;   /* status, never themed */
  --band-alpha: 0.18;
}
@media (prefers-color-scheme: dark) {
  :root { color-scheme: dark;
    --page: #0d0d0d; --surface: #1a1a19; --ink: #ffffff; --ink-2: #c3c2b7; --muted: #898781;
    --grid: #2c2c2a; --axis: #383835; --ring: rgba(255,255,255,0.10);
    --s1: #3987e5; --s2: #d95926; --s3: #199e70; }                /* == CODENAMES color_dark */
}
```

Series colour for config `k` in JS: `dark ? codenames[k].color_dark : codenames[k].color_light`
(`dark = matchMedia("(prefers-color-scheme: dark)").matches`, re-rendered on `change`). The CSS
tokens exist so the six hex codes are literally present and used for the legend swatches; the API
values are identical by construction (both come from `pqbench.codenames`). Text never wears a
series colour: labels, values, legends and axis text use `--ink`, `--ink-2`, `--muted`.
Font: `system-ui, -apple-system, "Segoe UI", sans-serif`; `font-variant-numeric: tabular-nums`
only on table cells and axis ticks; stat-tile values are proportional. Status colours appear only
for pass/fail state and always beside an icon or word (`✓ pass`, `✗ fail`, `… pending`, `✗ error`).

### 8.2 Layout, in DOM order (ids are a contract for `tests/test_dashboard_page.py`)

| # | element id | content |
|---|---|---|
| 1 | `header` (`<header id="header">`) | left: `pqbench · live`; middle: `run #N` + `<span id="status-pill" data-status="running|finished|aborted|waiting">`; right: `<code id="db-path">`, `<span id="last-refresh">` (`HH:MM:SS`, plus `retrying in Ns` after errors). Dark/light follows the OS; no toggle. |
| 2 | `hero` | six stat tiles (`.tile`, `label` above `value`, optional `.sub`): `done / planned` with `percent %` and a 4px meter track (fill `--s1`, track a lighter step `#cde2fb` / dark `#184f95`); `rate` (`/min`); `ETA` (`h:mm` or `—`); `elapsed`; `failures` (value in `--critical` **only if > 0**, prefixed `✗`; otherwise ink with `✓`); `current block` (`RTT 50 ms · loss 1 % · jitter 0` and `34 / 600`). |
| 3 | `legend` | three `.chip` in `ordered_configs` order: 12px swatch (series colour, 2px surface ring), `<b>Sparrow</b>`, `X25519`, `<code>0x001d</code>`, description in `--ink-2`; a chip whose config is not `in_grid` gets `opacity: .5` and the tag `not in this run`. |
| 4 | `emulation` | `<table>`: RTT (configured), measured (median), Δ, tolerance, verdict (`✓ pass` / `✗ fail` / `… pending`, coloured `--good` / `--critical` / `--muted`), loss %, capture ok %, drops, trials. One row per `emulation[]` entry; a `fail` row gets `background: color-mix(in srgb, var(--critical) 8%, transparent)`. |
| 5 | `filters` | one left-aligned row of `<label><select>`: `loss` (`#f-loss`), `cert` (`#f-cert`), `depth` (`#f-depth`), plus `jitter` (`#f-jitter`) rendered only when >1 distinct jitter is present. Options come from `cells[]`; defaults: smallest loss, first cert in `run.config.cert_profiles`, depth `1` (or smallest present). Selections persist across polls (keep the value if still present). Applies to charts A and C. |
| 6 | `chart-a` (`<figure>`) | `<figcaption>` naming the plotted metric (`median handshake time vs configured RTT` / `95th-percentile handshake time vs configured RTT`), then `<div class="fig-tools">` holding the figure's own metric control (`<label for="chart-a-metric">metric<select id="chart-a-metric">`, options `median (p50)` — the default — and `tail (p95)`) and the toggle button `.table-toggle`; `<svg>` + `<div class="table-view" hidden>`. The metric is a **view** control, not a filter (the filter row still scopes every chart to one slice; charts B and C have no percentile to choose), it is held in `ui.metrics.a` so it survives the 2 s re-render, and `?metric=p50|p95` seeds it on load the way `?theme=` seeds the palette. x = `latency_ms` (linear, ticks at the present values), y from 0 over **what is drawn** (nice ticks), hairline grid, 2px lines per codename in slot colour (round joins) through the selected percentile, p25-p75 band at `--band-alpha` opacity **in median mode only** (a p25-p75 wash around a p95 line would state a spread the line is not in; no substitute band is invented), 8px markers (r 4, 2px surface ring) at every point, direct label at the right end (`Osprey`, in `--ink-2`, leader line if labels collide within 12px), legend below (line keys). A cell whose selected percentile is null is skipped exactly as a null `p50` is, and a series left with no point drops out rather than drawing a break. Hover: vertical crosshair snapped to the nearest x; tooltip headed `RTT 200 ms · median handshake` / `· 95th percentile handshake`, listing all three codenames' selected percentile (value first, then label, with a short line key) and `n`; the y-axis title and the svg `aria-label` follow the metric too. In tail mode one muted `.fig-hint` line under the figure says why: the tail is where a lost packet turns into a retransmission timeout, so the configurations that put more packets on the wire diverge there even when their medians agree. The table twin carries `p25/p50/p75/p95/n` per codename in **both** modes, units in the header (`Sparrow p95 (ms, plotted)` marks the plotted one). |
| 7 | `chart-b` | `median handshake bytes per group (c2s + s2c)`: grouped columns, groups = `cert × depth` present in `bytes[]` (x labels `ecdsa_p256 · d1`), one column per codename, `<= 24px` wide, 2px surface gaps, 4px rounded top anchored at the baseline, direct value labels on the cap (`1.1 KB`) when `<= 12` columns, per-column tooltip (`bytes_c2s_p50`, `bytes_s2c_p50`, `wire_bytes_p50` when present, `n`), hovered column lightens. Not affected by filters (pooled across all network conditions). |
| 8 | `chart-c` | `data packets per handshake` as three small multiples (one `<svg>` per codename in slot order, shared x = packet count, **same y scale** = share of trials 0-100 %), columns per count with 2px gaps and rounded caps, tooltip `count · share % · trials`. Input: the filtered cells' `packet_hist` summed over RTT (integer counts add exactly), share = `trials / Σtrials`. |
| 9 | `feed` | `<table>` last 40 trials newest first: ts (`HH:MM:SS`), RTT, loss, codename (swatch + label), cert, depth, warm-up (`w` or blank), handshake ms, bytes, packets, status (`✓ ok` / `✗ timeout`). Error rows: `background: color-mix(in srgb, var(--critical) 8%, transparent)`; rows with `trial_id` above the previously seen maximum get class `new` (a 1.5 s background transition to the surface colour). |
| 10 | `footer` | `read-only · polls every 2 s · /home/…/results.db` |
| — | `empty-state` | a full-width card shown instead of 2-9 when `run` is `null`: `waiting for sweep to start` (missing) or the `server.message`; when `run` exists but `cells` is empty: `no measured trials yet (warm-ups only)` inside each chart; when the filter selects nothing: `no data for this filter` inside that chart. |

Each chart's `.table-toggle` swaps `<svg>` for a `<table>` with the same numbers (chart A: RTT ×
codename p25/p50/p75/p95/n; chart B: group × codename c2s/s2c/total/wire/n; chart C: count ×
codename share/trials). Tooltips never gate anything the table does not show.

Responsive: `#hero` is a 6-column grid collapsing to 3 then 2 columns; charts A and B sit side by
side above 1200px and stack below 900px; chart C's three multiples become one column below 900px;
tables scroll horizontally in their own container. Body gutter 16px minimum.

### 8.3 JS module structure (one IIFE, no frameworks, `"use strict"`)

```
const fmt = { ms(v), bytes(v), pct(v), int(v), clock(iso), eta(seconds), num(v, digits) }   // "—" for null
const scale = { linear(domain, range) -> fn with .ticks(n) .invert(px) }
const svg = { el(tag, attrs, children), path(points), text(...) }                            // createElementNS; text via textContent only
const Poller = { intervalMs, failures, timer, async tick() { fetch("/api/state", {cache:"no-store"}) -> render(state); intervalMs = state.server.refresh_seconds*1000; failures=0 } catch -> failures++, intervalMs = min(30000, 2000 * 2**failures), header shows "retrying in Ns"; schedule next }
const ui = { filters:{loss, cert, depth, jitter}, tables:{a:false,b:false,c:false}, maxTrialId:0, dark:bool }
function render(state)          -> renderHeader, renderHero, renderLegend, renderEmulation, renderFilters, renderChartA, renderChartB, renderChartC, renderFeed, renderFooter; empty-state switch
function renderChartA(cells, codenames), renderChartB(bytes, codenames), renderChartC(cells, codenames)
function tableView(figureEl, columns, rows)   // builds the <table> twin
function tooltip(anchorEl)                     // single shared tooltip element, positioned within the viewport
```

Behaviour rules: while a fetch is in flight nothing changes (no skeleton; on error the last render
stays and the header says so); `document.hidden` pauses polling (resume on `visibilitychange`);
all text insertion via `textContent` (labels are data); numbers formatted with
`Intl.NumberFormat("en-US")`; no `innerHTML` with interpolated data.

### 8.4 `tests/test_dashboard_page.py` (W3, no browser)

Parse `page_path()` with `html.parser.HTMLParser`: exactly one `<title>` = `pqbench · live`;
required ids present exactly once each: `header status-pill db-path last-refresh hero legend
emulation filters f-loss f-cert f-depth chart-a chart-b chart-c feed footer empty-state`; no
`<link>`, no `<script src>`, no `src`/`href` attribute containing `http://` or `https://`, no
`@import` or `url(` in the style text; `re.search(r"\bmeans?\b", text, re.I)` is `None` over the
whole file; the six hex codes `#2a78d6 #eb6834 #1baf7a #3987e5 #d95926 #199e70` and the four status
codes appear in the style text; `prefers-color-scheme: dark` appears exactly once; every
`<script type="application/json">` block (if any) is valid JSON; the three status words
`pass`, `fail`, `pending` appear in the script text; `textContent` appears and `innerHTML` does
not; if `pqbench.codenames` is importable, its `color_light/color_dark` values equal the six hexes.

---

## 9. Data-viz rules applied (summary of the dataviz skill, for W3 and W5)

One y-axis per chart, never dual; 2px lines with round joins; markers >= 8px with a 2px surface
ring; bars <= 24px, 4px rounded data-end, square at the baseline, 2px surface gaps between adjacent
bars; area/band fills as a wash (18 % here); hairline solid grid one step off the surface; legend
present whenever >= 2 series, plus sparing direct labels (line ends, column caps when <= 12);
text in ink tokens, never series colours; tooltips enhance (crosshair on lines, per-mark on bars),
table view twin for every chart; status colours only for state and always with icon + word;
medians and percentiles only; system sans, tabular figures only in tables and axes; dark mode from
the palette's "Chart chrome & ink" table via `prefers-color-scheme`; hold the previous render on
refetch, no skeleton flash.

---

## 10. Sequence at runtime

```
browser --GET /--------------> _Handler -> page bytes
browser --GET /api/state-----> _Handler -> StateCache.get()  [lock] -> fresh? bytes : StateBuilder.build()
                                                                          |-> open_read_only(db)  (per build, closed after)
                                                                          |-> latest_run_id / get_run / run_counts / fetch_profile_verifications
                                                                          |-> recent_trials / fetch_metric_rows(CELL_METRICS) / trials_started_since
                                                                          '-> DashboardState.to_json() -> json.dumps(allow_nan=False)
sweep (root) --insert_trial--> results.db (DELETE journal; reader sees committed rows, retries on BUSY)
demo (user)  --insert_trial--> demo.db     (same path, no root)
```

---

## 11. Documentation changes (W4)

`docs/DESIGN.md` §13, appended verbatim:

> 28. **A read-only live monitor (`pqbench watch`) is added although SPEC §6 lists "No web UI".**
>     The user explicitly requested it on 2026-09-20 ("can we also make a interactive server to
>     watch when i do this run"). Scope is deliberately narrow: the harness stays CLI-driven; the dashboard is a
>     standard-library `http.server` on `127.0.0.1` serving one self-contained HTML page and a JSON
>     snapshot of the results database, opened `mode=ro`; it never writes to the results DB (the
>     `--demo` generator writes to a separate, user-chosen file). The three key-exchange configs got
>     display codenames (`pqbench/codenames.py`: Sparrow = classical/X25519, Osprey =
>     hybrid/X25519MLKEM768, Falcon = pq_only/MLKEM768); the canonical names are unchanged in YAML,
>     CLI, database and CSV. Only medians/percentiles are shown, as everywhere else.

`README.md`: §3.2 "Watching a run live" — the `make watch` / `pqbench watch --db results.db`
command, the Windows-browser note, `--demo`, what each section shows, and that it is read-only;
the codename table (label, group, codepoint, colour) in §6 with the sentence that the DB keeps the
config names.

---

## 12. File ownership map (disjoint; every new or touched file appears exactly once)

| worker | owns |
|---|---|
| **W1 storage** | `pqbench/storage/repository.py`, `pqbench/storage/models.py`, `pqbench/storage/__init__.py` (exports), `tests/test_storage.py` (additions only) |
| **W2 dashboard core** | `pqbench/dashboard/__init__.py`, `pqbench/dashboard/data.py`, `pqbench/dashboard/server.py`, `tests/test_dashboard_data.py`, `tests/test_dashboard_server.py` |
| **W3 page** | `pqbench/dashboard/static/index.html`, `tests/test_dashboard_page.py` |
| **W4 demo + cli + docs** | `pqbench/dashboard/demo.py`, `pqbench/cli.py` (watch subcommand + docstring), `tests/test_dashboard_demo.py`, `tests/test_cli.py` (additions), `README.md`, `Makefile`, `pyproject.toml`, `docs/DESIGN.md` §13.28 |
| **W5 codenames + plots** | `pqbench/codenames.py`, `tests/test_codenames.py`, `pqbench/analysis/plots.py` (labels/colours only), `tests/test_analysis.py` (assertion updates) |

Cross-worker imports (all one-directional, defined by this document): W2 imports W1's new
repository methods and W5's `pqbench.codenames`; W4 imports W2 (`StateBuilder`, `DashboardServer`,
`page_path`, `select_*`), W1 (`open_read_only`) and W5; W3 imports nothing at runtime (its test may
import `pqbench.codenames`). While the siblings are not yet present, W2 and W4 develop against the
signatures above and may use local stubs that are deleted before integration; tests that need a
sibling import it inside the test (`pytest.importorskip`) so each test module also runs alone.

### 12.1 Integration checklist

1. `.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/` — 537 existing tests still pass
   (W5's `test_analysis.py` label updates included), new modules green.
2. `.venv/bin/python -m pqbench watch --demo --once | python -m json.tool` prints the §4.3 shape.
3. `.venv/bin/python -m pqbench watch --demo` -> open `http://127.0.0.1:8787` in a Windows browser:
   header, tiles, legend, emulation table (one `✗ fail` row), charts A/B/C with data after ~30 s,
   feed scrolling, dark mode follows the OS.
4. `.venv/bin/python -m pqbench watch --db results.db` with no such file -> "waiting for sweep to
   start"; create it with `init-db` -> "no runs yet"; start a sweep -> live.
5. `grep -rn "SELECT\|PRAGMA\|INSERT" pqbench/dashboard pqbench/codenames.py` prints nothing.
