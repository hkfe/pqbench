"""Statistics helpers for the pre-registered overnight analysis (docs/swarm/PREREG-OVERNIGHT.md).

Pure functions, no I/O, numpy only (no scipy dependency).  ``scripts/analyse_overnight.py`` wires
them to the databases; ``tests/test_overnight_stats.py`` checks them on synthetic data.

What lives here, and the exact rule each one implements:

* :func:`wave_of` / :func:`complete_waves` -- the stopping rule.  ``SweepPlanner.plan`` gives every
  cell ``repetitions // waves`` trials per wave and assigns ``repetition_index`` per cell in execution
  order, so a trial's wave is ``repetition_index // per_wave``.  A wave is COMPLETE when every planned
  cell holds exactly ``per_wave`` stored trials in it (warm-ups and failures count: they were executed).
* :func:`stratified_bootstrap_diff` -- bootstrap of ``stat(X) - stat(Y)``, resampling with replacement
  WITHIN each stratum of each arm separately (the arms are independent samples), fixed seed.
* :func:`one_sided_less` / :func:`tost` -- decisions read off the bootstrap distribution: one-sided
  "X < Y + margin" passes when the upper (1 - alpha) percentile is below ``margin``; TOST passes when the
  (alpha, 1 - alpha) percentile interval lies inside (-lo, +hi).  p-values (for Holm) are the bootstrap
  tail fractions with the +1 correction.
* :func:`iut` -- intersection-union: every component must pass at alpha; p = max component p.
* :func:`gatekeep` -- fixed-sequence: evaluate in order, stop at the first test that does not pass;
  every later test is "not reached" (its estimate is still reported, as exploratory).
* :func:`holm` -- Holm step-down at alpha over the whole pre-registered family (a test that cannot be
  evaluated enters with p = 1, so the family size never shrinks).
* :func:`clopper_pearson` -- exact binomial bounds.
* :func:`hodges_lehmann` -- the two-sample HL shift estimator (median of pairwise differences).
"""

from __future__ import annotations

import math
import zlib
from collections import Counter
from collections.abc import Callable, Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np

DEFAULT_SEED = 20261209
DEFAULT_B = 10_000

PASS = "pass"
FAIL = "fail"
NOT_EVALUABLE = "not evaluable"
NOT_REACHED = "not reached"


# ---- waves (the stopping rule) -----------------------------------------------------------------


def per_wave(repetitions: int, waves: int) -> int:
    if waves < 1 or repetitions % waves:
        raise ValueError(f"repetitions ({repetitions}) must be a positive multiple of waves ({waves})")
    return repetitions // waves


def wave_of(repetition_index: int, repetitions: int, waves: int) -> int:
    """The wave a trial belongs to (0-based)."""
    return int(repetition_index) // per_wave(repetitions, waves)


def complete_waves(observed: Iterable[tuple[Hashable, int]], planned_cells: Iterable[Hashable],
                   repetitions: int, waves: int) -> list[int]:
    """Indices of the complete waves.

    ``observed`` yields one ``(cell, repetition_index)`` per STORED trial (warm-ups and failed trials
    included: they were executed).  A wave is complete iff every planned cell has exactly
    ``per_wave`` trials in it.  A cell with MORE than ``per_wave`` (a duplicated key) also makes the
    wave not complete: the planner never produces that, so it means the data are not what was planned.
    """
    pw = per_wave(repetitions, waves)
    planned = list(dict.fromkeys(planned_cells))
    counts: Counter[tuple[Hashable, int]] = Counter()
    for cell, rep in observed:
        counts[(cell, int(rep) // pw)] += 1
    return [w for w in range(waves) if planned and all(counts[(c, w)] == pw for c in planned)]


# ---- binomial bounds ---------------------------------------------------------------------------


def _binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p), summed in log space."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    lp, lq = math.log(p), math.log1p(-p)
    lg = math.lgamma
    terms = [lg(n + 1) - lg(i + 1) - lg(n - i + 1) + i * lp + (n - i) * lq for i in range(k + 1)]
    m = max(terms)
    return min(1.0, math.exp(m) * sum(math.exp(t - m) for t in terms))


def _bisect(f: Callable[[float], float], target: float, lo: float = 0.0, hi: float = 1.0) -> float:
    """Root of the DECREASING function f(p) = target on [lo, hi]."""
    for _ in range(200):
        mid = (lo + hi) / 2
        if f(mid) > target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def clopper_pearson(k: int, n: int, conf: float = 0.95, *, sided: str = "two") -> tuple[float, float]:
    """Exact (Clopper-Pearson) bounds for k successes in n.

    ``sided="two"``: the central interval with alpha/2 in each tail.  ``sided="upper"``: lower bound 0
    and the one-sided upper bound at ``conf`` (0/400 -> 0.746 %, the pre-registration's 0.75 %).
    """
    if n <= 0:
        return (0.0, 1.0)
    if not 0 <= k <= n:
        raise ValueError("need 0 <= k <= n")
    alpha = 1.0 - conf
    a_tail = alpha if sided == "upper" else alpha / 2
    upper = 1.0 if k == n else _bisect(lambda p: _binom_cdf(k, n, p), a_tail)
    if sided == "upper":
        return (0.0, upper)
    # lower: P(X >= k; p) = a_tail  <=>  1 - cdf(k - 1) = a_tail; cdf(k-1, p) is decreasing in p
    lower = 0.0 if k == 0 else _bisect(lambda p: _binom_cdf(k - 1, n, p), 1.0 - a_tail)
    return (lower, upper)


# ---- estimators --------------------------------------------------------------------------------


def hodges_lehmann(x: Sequence[float], y: Sequence[float], *, max_pairs: int = 4_000_000,
                   seed: int = DEFAULT_SEED) -> float | None:
    """Median of all pairwise differences x_i - y_j (subsampled past ``max_pairs``, fixed seed)."""
    xa, ya = np.asarray(x, dtype=float), np.asarray(y, dtype=float)
    if xa.size == 0 or ya.size == 0:
        return None
    if xa.size * ya.size <= max_pairs:
        return float(np.median(np.subtract.outer(xa, ya)))
    rng = np.random.default_rng(seed)
    return float(np.median(rng.choice(xa, max_pairs) - rng.choice(ya, max_pairs)))


def quantile(xs: Sequence[float], q: float) -> float | None:
    a = np.asarray(xs, dtype=float)
    return None if a.size == 0 else float(np.quantile(a, q))


def median(xs: Sequence[float]) -> float | None:
    return quantile(xs, 0.5)


# ---- stratified bootstrap ----------------------------------------------------------------------


STATS = ("median", "mean", "group_median_mean")


def _objarr(labels: Iterable[Hashable]) -> np.ndarray:
    """1-D object array of labels (tuples stay single elements, unlike np.asarray)."""
    items = list(labels)
    out = np.empty(len(items), dtype=object)
    out[:] = items
    return out


def seed_for(base_seed: int, name: str) -> int:
    """Stable per-test seed: results do not depend on the order the tests run in."""
    return (int(base_seed) * 1_000_003 + zlib.crc32(name.encode())) % (2**32)


def _index_by(labels: np.ndarray) -> tuple[list[Hashable], list[np.ndarray]]:
    """Distinct labels (sorted by str) and the index array of each."""
    pos: dict[Hashable, list[int]] = {}
    for i, k in enumerate(labels.tolist()):
        pos.setdefault(k, []).append(i)
    keys = sorted(pos, key=str)
    return keys, [np.asarray(pos[k], dtype=np.intp) for k in keys]


def _resample(values: np.ndarray, strata: np.ndarray, groups: np.ndarray | None, stat: str,
              rng: np.random.Generator, B: int, chunk: int) -> np.ndarray:
    """B bootstrap replicates of ``stat`` for one arm, resampling within strata."""
    keys, idx_by = _index_by(strata)
    out = np.empty(B, dtype=float)
    if stat == "group_median_mean":
        if groups is None:
            raise ValueError("group_median_mean needs groups")
        # every stratum must sit inside a single group (strata are nested in groups)
        col_group: list[Any] = []
        for k, idx in zip(keys, idx_by, strict=True):
            g = set(groups[idx].tolist())
            if len(g) != 1:
                raise ValueError(f"stratum {k!r} spans several groups {g}")
            col_group.extend([next(iter(g))] * idx.size)
        _, gcols = _index_by(_objarr(col_group))
    done = 0
    while done < B:
        b = min(chunk, B - done)
        parts = [values[idx[rng.integers(0, idx.size, size=(b, idx.size))]] for idx in idx_by]
        mat = np.concatenate(parts, axis=1)
        if stat == "median":
            out[done:done + b] = np.median(mat, axis=1)
        elif stat == "mean":
            out[done:done + b] = mat.mean(axis=1)
        else:
            out[done:done + b] = np.mean([np.median(mat[:, c], axis=1) for c in gcols], axis=0)
        done += b
    return out


def point_stat(values: Sequence[float], stat: str, groups: Sequence[Hashable] | None = None) -> float | None:
    v = np.asarray(values, dtype=float)
    if v.size == 0:
        return None
    if stat == "median":
        return float(np.median(v))
    if stat == "mean":
        return float(v.mean())
    if stat == "group_median_mean":
        if groups is None:
            raise ValueError("group_median_mean needs groups")
        _, idx = _index_by(_objarr(groups))
        return float(np.mean([np.median(v[i]) for i in idx]))
    raise ValueError(f"unknown stat {stat!r}")


def stratified_bootstrap_diff(x: Sequence[float], x_strata: Sequence[Hashable],
                              y: Sequence[float], y_strata: Sequence[Hashable], *, stat: str = "median",
                              x_groups: Sequence[Hashable] | None = None,
                              y_groups: Sequence[Hashable] | None = None,
                              B: int = DEFAULT_B, seed: int = DEFAULT_SEED, chunk: int = 500) -> np.ndarray:
    """``B`` replicates of stat(X*) - stat(Y*), each arm resampled within its own strata."""
    if stat not in STATS:
        raise ValueError(f"unknown stat {stat!r}")
    xa, ya = np.asarray(x, dtype=float), np.asarray(y, dtype=float)
    xs, ys = _objarr(x_strata), _objarr(y_strata)
    if xa.size == 0 or ya.size == 0:
        raise ValueError("empty sample")
    if xs.size != xa.size or ys.size != ya.size:
        raise ValueError("strata must match values")
    xg = None if x_groups is None else _objarr(x_groups)
    yg = None if y_groups is None else _objarr(y_groups)
    rng = np.random.default_rng(seed)
    bx = _resample(xa, xs, xg, stat, rng, B, chunk)
    by = _resample(ya, ys, yg, stat, rng, B, chunk)
    return bx - by


# ---- decisions ---------------------------------------------------------------------------------


@dataclass
class ComponentResult:
    """One (component) test: estimate, bootstrap bounds, p-value and verdict."""

    name: str
    kind: str  # "less" | "tost" | "noninferior"
    status: str  # PASS | FAIL | NOT_EVALUABLE
    estimate: float | None = None
    ci_low: float | None = None
    ci_high: float | None = None
    p: float = 1.0
    alpha: float = 0.05
    margin: float | tuple[float, float] | None = None
    n_x: int = 0
    n_y: int = 0
    extra: dict[str, Any] = field(default_factory=dict)
    note: str = ""

    def to_json(self) -> dict[str, Any]:
        d = {k: getattr(self, k) for k in ("name", "kind", "status", "estimate", "ci_low", "ci_high", "p",
                                           "alpha", "margin", "n_x", "n_y", "note")}
        d.update(self.extra)
        return d


def _boot_p(diffs: np.ndarray, cond: np.ndarray) -> float:
    return float((1 + int(np.count_nonzero(cond))) / (diffs.size + 1))


def one_sided_less(name: str, diffs: np.ndarray, estimate: float, *, margin: float = 0.0,
                   alpha: float = 0.05, n_x: int = 0, n_y: int = 0, kind: str = "less") -> ComponentResult:
    """H1: diff < margin.  Pass iff the upper (1 - alpha) bootstrap percentile is below ``margin``."""
    hi = float(np.quantile(diffs, 1 - alpha))
    p = _boot_p(diffs, diffs >= margin)
    return ComponentResult(name=name, kind=kind, status=PASS if hi < margin else FAIL, estimate=estimate,
                      ci_low=None, ci_high=hi, p=p, alpha=alpha, margin=margin, n_x=n_x, n_y=n_y)


def tost(name: str, diffs: np.ndarray, estimate: float, *, lo: float, hi: float, alpha: float = 0.05,
         n_x: int = 0, n_y: int = 0) -> ComponentResult:
    """Equivalence within (-lo, +hi): both one-sided tests at alpha (the 1 - 2 alpha percentile CI)."""
    ql, qh = float(np.quantile(diffs, alpha)), float(np.quantile(diffs, 1 - alpha))
    p = max(_boot_p(diffs, diffs <= -lo), _boot_p(diffs, diffs >= hi))
    ok = ql > -lo and qh < hi
    return ComponentResult(name=name, kind="tost", status=PASS if ok else FAIL, estimate=estimate, ci_low=ql,
                      ci_high=qh, p=p, alpha=alpha, margin=(-lo, hi), n_x=n_x, n_y=n_y)


def not_evaluable(name: str, kind: str, reason: str, *, estimate: float | None = None) -> ComponentResult:
    return ComponentResult(name=name, kind=kind, status=NOT_EVALUABLE, estimate=estimate, p=1.0, note=reason)


@dataclass
class CompositeResult:
    """A hypothesis made of one or more components, combined by intersection-union."""

    name: str
    components: list[ComponentResult]
    status: str
    p: float
    note: str = ""

    def to_json(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "p": self.p, "note": self.note,
                "components": [c.to_json() for c in self.components]}


def iut(name: str, components: list[ComponentResult]) -> CompositeResult:
    """Intersection-union: PASS iff every component passes; NOT_EVALUABLE if any cannot be evaluated
    (and none failed); p = max component p."""
    if not components:
        return CompositeResult(name, [], NOT_EVALUABLE, 1.0, "no components")
    statuses = {c.status for c in components}
    if FAIL in statuses:
        status = FAIL
    elif NOT_EVALUABLE in statuses:
        status = NOT_EVALUABLE
    else:
        status = PASS
    return CompositeResult(name, components, status, max(c.p for c in components))


def gatekeep(sequence: Sequence[tuple[str, str]]) -> list[dict[str, str]]:
    """Fixed-sequence gatekeeping.

    ``sequence`` is ``[(name, raw_status), ...]`` in the pre-registered order.  The first test whose
    raw status is not PASS is the last one evaluated (its verdict is its raw status); every later test
    gets the verdict NOT_REACHED, whatever its raw status (which is kept as ``exploratory``).
    """
    out: list[dict[str, str]] = []
    open_gate = True
    for name, raw in sequence:
        if open_gate:
            out.append({"name": name, "verdict": raw, "exploratory": ""})
            if raw != PASS:
                open_gate = False
        else:
            out.append({"name": name, "verdict": NOT_REACHED, "exploratory": raw})
    return out


def holm(pvalues: Mapping[str, float], alpha: float = 0.05) -> dict[str, dict[str, Any]]:
    """Holm step-down.  Returns name -> {p, p_adj, reject}.  Adjusted p-values are monotone."""
    items = sorted(pvalues.items(), key=lambda kv: (kv[1], kv[0]))
    m = len(items)
    out: dict[str, dict[str, Any]] = {}
    running = 0.0
    still = True
    for i, (name, p) in enumerate(items):
        adj = min(1.0, (m - i) * p)
        running = max(running, adj)
        reject = still and p <= alpha / (m - i)
        if not reject:
            still = False
        out[name] = {"p": p, "p_adj": running, "reject": reject}
    return out


def band_share(excess_ms: Sequence[float], rtt_ms: float, *, shift_ms: float = 0.0,
               upper_ms: float = 900.0) -> tuple[int, int]:
    """(k, n): trials with 2*RTT + 150 + shift < excess < upper (the pre-registered timer band)."""
    lo = 2 * rtt_ms + 150 + shift_ms
    k = sum(1 for e in excess_ms if lo < e < upper_ms)
    return k, len(excess_ms)
