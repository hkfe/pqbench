"""Pre-registered analysis of the overnight combined-interventions sweep (read-only).

Implements docs/swarm/PREREG-OVERNIGHT.md exactly as frozen: primary P1-P4 (fixed-sequence
gatekeeping, one-sided alpha 0.05, stop at the first failure), secondary S1-S9 (one Holm family at
0.05), safety Q1-Q6, failure criteria F1-F6, and the descriptive metrics (median excess, tail-only
conditional excess, timer-band share with +-50 ms sensitivity, recovery-mode distributions).

Usage:
  python -I scripts/analyse_overnight.py --M overnight-M.db --clean overnight-clean.db --N overnight-N.db \
      [--run-id-M ID] [--run-id-clean ID] [--run-id-N ID] [--synctime M=0 --synctime clean=0 --synctime N=0] \
      [--json out.json] [--B 10000] [--seed 20261209] [--include-partial-waves]

--run-id-*: analyse that run of the file (default: the latest run).  Pass it explicitly for the final report so
a relaunched or stray run in the same file cannot be analysed by mistake; the run id is printed under Inputs.
--synctime LABEL=K: the operator's SyncTime count for that file's window (`journalctl | grep -c SyncTime`
after minus before).  It is the authoritative half of Q6's wall-clock check; when omitted the check is
reported as PENDING (not supplied) and the report says so.

Any of --M/--clean/--N may be omitted or point at a missing file: the tests that need it are reported
as "not evaluable" and the report says why.  Markdown goes to stdout; every number goes to the JSON file.

Fixed analysis choices (stated here because the pre-registration leaves them open; none is data-driven):
  * Trials analysed: measured (not warm-up), successful, in COMPLETE waves only (the stopping rule).
    A wave is complete when every planned cell holds all its repetitions//waves trials in that wave.
    --include-partial-waves is a development switch: it is printed as NOT CONFIRMATORY in the header.
  * DEVIATION (labelled in the report): the pre-registration defines P4 (and S5-S7, "P4's statistic") over
    "ALL measured trials (unconditional, no post-treatment selection)".  A failed trial has no handshake
    time, so the test runs on the successful ones.  Because a failure can only be caused by the arm, the
    report prints failed/measured per arm in every N 2 % / 5 % cell next to P4-S7, and a sensitivity line
    that imputes every failed measured trial at trial_timeout_s (excess = timeout - baseline).  The
    sensitivity is not part of the gatekeeping or the Holm family.
  * Excess baseline: the median handshake of the same RTT x kex x arm in the 0 % no-drop cell, from the
    analysed trials (M: its own `none` cell; N: the clean run's cell).  The baseline is a FIXED constant in
    the bootstrap, so the sampling error of the none-cell median is ignored.  That is mildly anti-conservative
    where the CIs are narrow (the S3/S4 TOSTs); the report co-prints, for every M comparison, the bootstrap
    SE of the two baseline medians combined (sqrt(se_x^2 + se_y^2)) so the reader can widen the interval.
  * Timer band sensitivity: the pre-registration says "+-50 ms threshold sensitivity" without naming the
    threshold, so BOTH cuts are varied, one at a time: lower 2*RTT + 150 -+ 50 ms, and upper 900 -+ 50 ms.
  * Median comparisons: estimate = difference of medians (Hodges-Lehmann shift co-reported); decision =
    percentile bootstrap (B resamples, each arm resampled independently WITHIN wave strata; N also within
    loss strata, P4 within RTT x loss x wave), one-sided at alpha: pass iff the upper 95 % bound < 0.
  * TOST (S3, S4, Q2): pass iff the 90 % percentile bootstrap interval lies inside the margins.
  * S7 non-inferiority: pass iff the upper 95 % bound of mean(AF) - mean(R) < +5 ms.
  * S9 "RTT 20 and 100 pooled (stratified)": statistic = mean over RTT of the per-RTT median difference.
  * Holm: S1-S9 always form a family of 9; a test that cannot be evaluated enters with p = 1.
  * P3 pools GE 2 % and 5 % within RTT as pre-registered; each arm's mix of the two differs, so the per-loss
    n of each arm is printed in the P3 note column (and in the JSON).
  * Q4 "restored to the default": compared with the default_us each process recorded in its recovery JSON
    (getsockopt before the floor was set); 200000 us only where the JSON does not carry it (counted).
  * Invariant checks Q3-Q6 run on EVERY measured trial of a file (partial waves included: an executed trial
    that breaks an invariant is a harness fact whatever its wave); Q1/Q2 are comparisons and use complete waves.
  * Clopper-Pearson (Q1): one-sided 95 % upper bound (0/400 -> 0.75 %, as the pre-registration states).
  * Bootstrap seed: --seed (default 20261209), combined with a CRC of the test name, so every test's
    resamples are reproducible and independent of execution order.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np

from pqbench.analysis import overnight_stats as st
from pqbench.storage import ResultRepository

ALPHA = 0.05
DEFAULT_RTO_MIN_US = 200_000
FLOOR_US = 8000

ARMS: dict[str, str] = {
    "B": "base", "A": "ack_hold", "F": "tlp_floor_cs", "Fc": "tlp_floor_c", "AF": "ack_hold_tlp_floor_cs",
    "R": "rto_low", "D": "delack_srv", "G": "tail_guard", "GA": "tail_guard_ack_hold",
    "GF": "tail_guard_tlp_floor_cs", "GAF": "tail_guard_ack_hold_tlp_floor_cs", "GR": "tail_guard_rto_low",
    "GFc": "tail_guard_tlp_floor_c", "GD": "tail_guard_delack_srv",
}
CODE = {v: k for k, v in ARMS.items()}
ARM_ORDER = list(ARMS)
HEADLINE = ["B", "A", "F", "AF", "G", "GA", "R"]
ACK_HOLD_ARMS = {"A", "AF", "GA", "GAF"}
FLOOR_ARMS_PREREG = {"F", "Fc", "AF"}  # Q4 as written
FLOOR_ARMS_ALL = {"F", "Fc", "AF", "GF", "GFc", "GAF"}
FLOOR_CS = {"F", "AF", "GF", "GAF"}  # server floor installed too
GUARD_PAIRS = [("G", "B"), ("GA", "A"), ("GF", "F"), ("GAF", "AF"), ("GR", "R"), ("GFc", "Fc"), ("GD", "D")]
FORCED_CELLS = [("classical", "ch_seg1"), ("classical", "ch_seg2"), ("classical", "srv_tail"),
                ("hybrid", "ch_seg1"), ("hybrid", "ch_seg2"), ("hybrid", "srv_tail")]
RTTS = (20, 100)

F_TEXT = {
    "F1": 'The combination claim fails if P2 fails: "ack_hold and tlp_floor_cs are not complementary on <cell>".',
    "F2": "AF fails as a contribution if P1 fails, or AF's forced hybrid ch_seg2 median excess at RTT 20 exceeds "
          "0.5 x B's, or any safety criterion Q1-Q4 fails for AF.",
    "F3": "The population claim fails if P4 fails: report the per-event effect (P3) only, and say the population "
          "effect is not distinguishable from zero at these loss rates.",
    "F4": "Interference: if S3's TOST fails with AF > A, the floor interferes with the hold; report it.",
    "F5": "If S7 fails, the prior-art rto_low is better on the population metric; say so in the write-up.",
    "F6": "A run whose Q5/Q6 checks fail is a harness failure, not a result: no hypothesis is evaluated on it.",
}


# ---- data --------------------------------------------------------------------------------------


@dataclass
class Row:
    arm: str  # code (B, A, ...) or the raw arm name when it has no code
    kex: str
    rtt: int
    loss: float
    drop: str
    wave: int
    warm: bool
    success: bool
    hs_ms: float | None
    t: Any  # the Trial
    excess: float | None = None


@dataclass
class FileData:
    label: str
    path: str
    run_id: int
    run: Any
    cfg: dict[str, Any]
    waves: int
    repetitions: int
    all_rows: list[Row]
    verifications: list[Any]
    complete: list[int]
    analysed: list[Row] = field(default_factory=list)
    partial_measured: int = 0
    include_partial: bool = False
    run_id_explicit: bool = False

    @property
    def measured(self) -> list[Row]:
        return [r for r in self.all_rows if not r.warm]

    @property
    def kept_waves(self) -> set[int]:
        return set(range(self.waves)) if self.include_partial else set(self.complete)

    @property
    def measured_kept(self) -> list[Row]:
        """Measured trials in the analysed waves, failures INCLUDED (the pre-registered P4 population)."""
        keep = self.kept_waves
        return [r for r in self.all_rows if not r.warm and r.wave in keep]


def cell_key(t: Any) -> tuple:
    return (int(round(t.latency_ms)), float(t.loss_pct), t.drop_target or "none", t.kex_group, t.recovery_arm)


def planned_cells(cfg: dict[str, Any]) -> list[tuple]:
    return [(int(round(lat)), float(loss), drop, kex, arm)
            for lat in cfg.get("latencies_ms", [])
            for loss in cfg.get("losses_pct", [0])
            for drop in (cfg.get("drop_targets") or ["none"])
            for kex in cfg.get("kex_configs", [])
            for arm in cfg.get("recovery_arms", ["base"])]


def load_file(label: str, path: str | None, *, include_partial: bool = False,
              run_id: int | None = None) -> FileData | None:
    if not path or not Path(path).exists():
        return None
    with ResultRepository.open_read_only(path) as repo:
        rid = run_id if run_id is not None else repo.latest_run_id()
        if rid is None:
            return None
        run = repo.get_run(rid)
        trials = repo.fetch_trials(rid, include_warmup=True)
        verifs = repo.fetch_profile_verifications(rid)
    cfg = json.loads(run.sweep_config_json)
    waves = int(cfg.get("waves", 1) or 1)
    reps = int(run.repetitions)
    rows = [Row(arm=CODE.get(t.recovery_arm, t.recovery_arm), kex=t.kex_group, rtt=int(round(t.latency_ms)),
                loss=float(t.loss_pct), drop=t.drop_target or "none",
                wave=st.wave_of(t.repetition_index, reps, waves), warm=bool(t.is_warmup), success=bool(t.success),
                hs_ms=(t.handshake_ns / 1e6) if (t.success and t.handshake_ns) else None, t=t)
            for t in trials]
    complete = st.complete_waves(((cell_key(t), t.repetition_index) for t in trials), planned_cells(cfg), reps, waves)
    fd = FileData(label, path, rid, run, cfg, waves, reps, rows, verifs, complete, include_partial=include_partial,
                  run_id_explicit=run_id is not None)
    keep = fd.kept_waves
    fd.analysed = [r for r in rows if not r.warm and r.success and r.hs_ms is not None and r.wave in keep]
    fd.partial_measured = sum(1 for r in rows if not r.warm and r.wave not in complete)
    return fd


def recorded_default_us(raw_json: str | None) -> int | None:
    """The TCP_RTO_MIN_US default the process read before setting a floor (recovery.default_us), if recorded."""
    if not raw_json:
        return None
    try:
        rec = json.loads(raw_json).get("recovery") or {}
    except (ValueError, AttributeError):
        return None
    v = rec.get("default_us") if isinstance(rec, dict) else None
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def baseline_se(fd: FileData, B: int = 1000, seed: int = st.DEFAULT_SEED) -> dict[tuple[int, str, str], float]:
    """Bootstrap SE (ms) of each 0 % no-drop baseline median (reported, not propagated)."""
    acc: dict[tuple[int, str, str], list[float]] = defaultdict(list)
    for r in fd.analysed:
        if r.drop == "none" and r.loss == 0:
            acc[(r.rtt, r.kex, r.arm)].append(r.hs_ms)  # type: ignore[arg-type]
    out = {}
    for k, v in acc.items():
        a = np.asarray(v, dtype=float)
        if a.size < 2:
            continue
        rng = np.random.default_rng(st.seed_for(seed, "baseline-se/" + "/".join(map(str, k))))
        out[k] = float(np.std(np.median(a[rng.integers(0, a.size, size=(B, a.size))], axis=1), ddof=1))
    return out


def baselines(fd: FileData) -> dict[tuple[int, str, str], float]:
    """Median handshake (ms) of the 0 % no-drop cell, per RTT x kex x arm."""
    acc: dict[tuple[int, str, str], list[float]] = defaultdict(list)
    for r in fd.analysed:
        if r.drop == "none" and r.loss == 0:
            acc[(r.rtt, r.kex, r.arm)].append(r.hs_ms)  # type: ignore[arg-type]
    return {k: float(np.median(v)) for k, v in acc.items()}


def attach_excess(fd: FileData, base: dict[tuple[int, str, str], float]) -> None:
    for r in fd.analysed:
        b = base.get((r.rtt, r.kex, r.arm))
        r.excess = None if b is None else r.hs_ms - b  # type: ignore[operator]


def tail_only(r: Row) -> bool | None:
    """Pre-registered N conditional; None when the attribution is undetermined."""
    t = r.t
    vals = (t.ch_tail_lost, t.ch_lost_count, t.sf_lost_count, t.syn_phase_loss)
    if any(v is None for v in vals):
        return None
    return bool(t.ch_tail_lost) and t.ch_lost_count == 1 and t.sf_lost_count == 0 and not t.syn_phase_loss


def server_tail_only(r: Row) -> bool | None:
    t = r.t
    vals = (t.sf_tail_lost, t.sf_lost_count, t.ch_lost_count)
    if any(v is None for v in vals):
        return None
    return bool(t.sf_tail_lost) and t.sf_lost_count == 1 and t.ch_lost_count == 0


def co_loss(r: Row) -> bool:
    t = r.t
    return (t.ch_lost_count or 0) >= 2 or ((t.ch_lost_count or 0) >= 1 and (t.sf_lost_count or 0) >= 1)


# ---- small formatting helpers ------------------------------------------------------------------


def f(x: float | None, nd: int = 1) -> str:
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "-"
    return f"{x:.{nd}f}"


def pct(k: int, n: int, nd: int = 2) -> str:
    return "-" if n == 0 else f"{100 * k / n:.{nd}f}"


def table(header: list[str], rows: Iterable[list[Any]]) -> str:
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


def q(xs: list[float], p: float) -> float | None:
    return st.quantile(xs, p)


# ---- the analysis ------------------------------------------------------------------------------


class Analysis:
    def __init__(self, M: FileData | None, C: FileData | None, N: FileData | None, *, B: int, seed: int,
                 synctime: dict[str, int] | None = None) -> None:
        self.M, self.C, self.N = M, C, N
        self.B, self.seed = B, seed
        self.synctime = dict(synctime or {})
        self.base_M: dict[tuple[int, str, str], float] = {}
        self.base_C: dict[tuple[int, str, str], float] = {}
        self.se_M: dict[tuple[int, str, str], float] = {}
        self.J: dict[str, Any] = {"prereg": "docs/swarm/PREREG-OVERNIGHT.md", "alpha": ALPHA, "bootstrap_B": B,
                                  "seed": seed}
        self.md: list[str] = []
        self.harness_ok: dict[str, bool] = {}
        self.safety_arm_fail: dict[str, set[str]] = defaultdict(set)  # arm code -> failed Q ids
        self.q3_non_head: Counter[str] = Counter()  # Q3 violations NOT explained by ch_head_lost

    def p(self, s: str = "") -> None:
        self.md.append(s)

    # --- provenance ---
    def provenance(self) -> None:
        self.p("## Inputs\n")
        rows, jj = [], {}
        for name, fd in (("M", self.M), ("clean", self.C), ("N", self.N)):
            if fd is None:
                rows.append([name, "MISSING", "-", "-", "-", "-", "-", "-", "-"])
                jj[name] = None
                continue
            run = fd.run
            measured = fd.measured
            rows.append([name, f"`{fd.path}`", f"{fd.run_id}" + ("" if fd.run_id_explicit else " (latest)"), run.status, run.git_commit[:10], run.plan_seed,
                         f"{len(fd.all_rows)} ({len(measured)} measured)",
                         f"{len(fd.complete)}/{fd.waves} {fd.complete}", fd.partial_measured])
            jj[name] = {"path": fd.path, "run_id": fd.run_id, "run_id_explicit": fd.run_id_explicit, "status": run.status, "git_commit": run.git_commit,
                        "plan_seed": run.plan_seed, "started_at": run.started_at, "finished_at": run.finished_at,
                        "trials": len(fd.all_rows), "measured": len(measured), "waves_planned": fd.waves,
                        "complete_waves": fd.complete, "measured_in_partial_waves_excluded": fd.partial_measured,
                        "analysed": len(fd.analysed), "include_partial_waves": fd.include_partial}
        self.p(table(["file", "path", "run", "status", "git", "plan seed", "trials", "complete waves",
                      "measured trials in partial waves (excluded)"], rows))
        self.p()
        if any(fd is not None and fd.include_partial for fd in (self.M, self.C, self.N)):
            self.p("> **DEVELOPMENT MODE (--include-partial-waves): trials of incomplete waves are included. "
                   "NOTHING BELOW IS CONFIRMATORY.**\n")
        self.J["inputs"] = jj

    # --- harness Q5/Q6 and safety Q1-Q4 ---
    def harness(self) -> None:
        self.p("## Harness checks (Q5, Q6) and F6\n")
        out: dict[str, Any] = {}
        rows = []
        for name, fd in (("M", self.M), ("clean", self.C), ("N", self.N)):
            if fd is None:
                continue
            checks: dict[str, Any] = {}
            meas = fd.measured
            failed = [r for r in meas if not r.success]
            share = len(failed) / len(meas) if meas else 0.0
            checks["Q6_failed_share"] = {"failed": len(failed), "measured": len(meas), "share": share,
                                         "pass": share < 0.005,
                                         "kinds": dict(Counter(r.t.error_kind for r in failed))}
            rec = Counter(r.t.recovery_error for r in fd.all_rows if r.t.recovery_error)
            checks["Q6_recovery_error"] = {"counts": dict(rec), "pass": not rec}
            gso = sum(r.t.tc_gso_skipped or 0 for r in fd.all_rows)
            checks["Q6_tc_gso_skipped"] = {"total": gso, "pass": gso == 0}
            guard = [r for r in fd.all_rows if r.success and r.t.recovery_arm.startswith("tail_guard")]
            bad_g = [r for r in guard if r.t.guard_records_sent != 1]
            checks["Q6_guard_records_sent"] = {"guard_trials": len(guard), "violations": len(bad_g),
                                               "values": dict(Counter(str(r.t.guard_records_sent) for r in bad_g)),
                                               "pass": not bad_g}
            vids = {v.profile_id for v in fd.verifications}
            bad_v = [v.profile_id for v in fd.verifications if not v.ok]
            unverified = sorted({r.t.profile_id for r in fd.all_rows} - vids)
            checks["Q6_rtt_verification"] = {"blocks_verified": len(fd.verifications), "failed": bad_v,
                                             "profiles_without_verification": unverified,
                                             "pass": not bad_v and not unverified}
            stamps = [datetime.fromisoformat(r.t.started_at.replace("Z", "+00:00")) for r in
                      sorted(fd.all_rows, key=lambda r: r.t.trial_id)]
            back = [(a - b).total_seconds() for a, b in zip(stamps, stamps[1:], strict=False) if b < a]
            checks["Q6_wall_clock"] = {"backward_steps": len(back), "max_backward_s": max(back) if back else 0.0,
                                       "pass": not back,
                                       "note": "started_at is monotone in trial order; the authoritative check is "
                                               "the operator's `journalctl | grep -c SyncTime` before/after"}
            if name in self.synctime:
                k = self.synctime[name]
                checks["Q6_synctime_operator"] = {"synctime_steps_in_window": k, "pass": k == 0}
            else:
                checks["Q6_synctime_operator"] = {"synctime_steps_in_window": None, "pass": None,
                                                  "note": "PENDING: operator SyncTime count not supplied (--synctime)"}
            if name == "M":
                bad5: Counter[str] = Counter()
                n5 = 0
                for r in meas:
                    if not r.success or r.drop == "none":
                        continue
                    n5 += 1
                    want = 0 if (r.kex == "classical" and r.drop == "ch_seg2") else 1
                    if r.t.drop_done != want:
                        bad5[f"{r.kex}/{r.drop}/{r.arm}: drop_done={r.t.drop_done} (want {want})"] += 1
                checks["Q5_drop_done"] = {"forced_trials": n5, "violations": dict(bad5), "pass": not bad5}
            # a PENDING check (pass None: operator input not supplied) does not fail the file, but is shown
            ok = all(c["pass"] is not False for c in checks.values())
            pending = [cid for cid, c in checks.items() if c["pass"] is None]
            self.harness_ok[name] = ok
            out[name] = {"checks": checks, "pass": ok, "pending": pending}
            for cid, c in checks.items():
                detail = {k: v for k, v in c.items() if k not in ("pass", "note")}
                verdict = "PENDING (not supplied)" if c["pass"] is None else ("PASS" if c["pass"] else "**FAIL**")
                rows.append([name, cid, verdict, json.dumps(detail, default=str)[:160]])
        self.p(table(["file", "check", "verdict", "detail"], rows))
        self.p()
        for name, ok in self.harness_ok.items():
            if not ok:
                self.p(f"- **F6 applies to {name}**: {F_TEXT['F6']}")
        if self.harness_ok and all(self.harness_ok.values()):
            self.p("- F6 does not apply: every present file passes Q5/Q6.")
        pend = [n for n, o in out.items() if o["pending"]]
        if pend:
            self.p(f"- **Q6 incomplete for {', '.join(pend)}**: the operator's SyncTime count (journalctl | grep -c "
                   "SyncTime, after minus before the file's window) was not supplied; pass it with --synctime "
                   "LABEL=K. The started_at monotonicity check alone cannot see a forward step.")
        self.p()
        self.J["harness"] = out

    def safety(self) -> None:
        self.p("## Safety / non-inferiority (Q1-Q4)\n")
        out: dict[str, Any] = {}
        # Q1 (clean)
        if self.C is None:
            self.p("- Q1, Q2: **not evaluable** (clean file missing).\n")
            out["Q1"] = out["Q2"] = {"status": st.NOT_EVALUABLE, "reason": "clean file missing"}
        else:
            rows, q1 = [], {}
            for code in ARM_ORDER:
                rs = [r for r in self.C.analysed if r.arm == code]
                if not rs:
                    continue
                k = sum(1 for r in rs if (r.t.client_tcpi_total_retrans or 0) > 0 or
                        (r.t.server_tcpi_total_retrans or 0) > 0 or (r.t.client_tcpi_dsack_dups or 0) > 0 or
                        (r.t.server_tcpi_dsack_dups or 0) > 0)
                ub = st.clopper_pearson(k, len(rs), 0.95, sided="upper")[1]
                ok = ub <= 0.01
                if not ok:
                    self.safety_arm_fail[code].add("Q1")
                q1[code] = {"k": k, "n": len(rs), "cp_upper_95": ub, "pass": ok}
                rows.append([code, len(rs), k, f"{100 * ub:.2f} %", "PASS" if ok else "**FAIL**"])
            out["Q1"] = {"per_arm": q1, "pass": all(v["pass"] for v in q1.values()) if q1 else None}
            self.p("**Q1 spurious retransmission at 0 % loss** (client/server total_retrans > 0 or D-SACK > 0; "
                   "one-sided 95 % Clopper-Pearson upper bound; FAIL above 1 %)\n")
            self.p(table(["arm", "n", "trials with retrans/DSACK", "upper bound", "verdict"], rows))
            self.p()
            # Q2
            rows, q2 = [], {}
            for rtt in RTTS:
                b = [r for r in self.C.analysed if r.arm == "B" and r.rtt == rtt]
                for code in ARM_ORDER:
                    if code == "B":
                        continue
                    x = [r for r in self.C.analysed if r.arm == code and r.rtt == rtt]
                    name = f"Q2 {code}-B RTT {rtt}"
                    if len(x) < 2 or len(b) < 2:
                        continue
                    res = self._tost(name, x, b, "hs_ms", 1.0, 1.0, lambda r: r.wave)
                    if res.status != st.PASS:
                        self.safety_arm_fail[code].add("Q2")
                    q2[name] = res.to_json()
                    rows.append([code, rtt, len(x), len(b), f(res.estimate, 2), f"[{f(res.ci_low, 2)}, {f(res.ci_high, 2)}]",
                                 res.status.upper() if res.status != st.PASS else "PASS"])
            out["Q2"] = {"tests": q2, "pass": all(v["status"] == st.PASS for v in q2.values()) if q2 else None}
            self.p("**Q2 clean median shift vs B** (TOST +-1 ms on the median handshake, 90 % bootstrap CI)\n")
            self.p(table(["arm", "RTT", "n", "n(B)", "median diff (ms)", "90 % CI", "verdict"], rows))
            self.p()
        # Q3
        q3_rows, q3 = [], {}
        for name, fd in (("M", self.M), ("clean", self.C), ("N", self.N)):
            if fd is None:
                continue
            rules: dict[str, list[Row]] = {"classical trials: withheld = 0": [], "non-ack_hold arms: withheld = 0": [],
                                           "hybrid A/AF/GA/GAF: withheld = 1": []}
            counts = Counter()
            for r in fd.measured:
                if not r.success:
                    continue
                w = r.t.server_acks_withheld
                if name == "M" and r.kex == "classical":
                    counts["classical trials: withheld = 0"] += 1
                    if w != 0:
                        rules["classical trials: withheld = 0"].append(r)
                if r.arm not in ACK_HOLD_ARMS:
                    counts["non-ack_hold arms: withheld = 0"] += 1
                    if w != 0:
                        rules["non-ack_hold arms: withheld = 0"].append(r)
                elif r.kex == "hybrid":
                    counts["hybrid A/AF/GA/GAF: withheld = 1"] += 1
                    if w != 1:
                        rules["hybrid A/AF/GA/GAF: withheld = 1"].append(r)
            for rule, bad in rules.items():
                if not counts[rule]:
                    continue
                for r in bad:
                    self.safety_arm_fail[r.arm].add("Q3")
                    # the no-partial-ACK exclusion explains only a MISSING withhold (the withheld = 1 rule); a
                    # withhold on a withheld = 0 rule is never explained by it
                    if not rule.endswith("withheld = 1") or not self._no_partial(r):
                        self.q3_non_head[r.arm] += 1
                byarm = dict(Counter(r.arm for r in bad))
                vals = dict(Counter(str(r.t.server_acks_withheld) for r in bad))
                head = sum(1 for r in bad if r.t.ch_head_lost)
                nopa = sum(1 for r in bad if not r.t.ch_head_lost and r.t.server_partial_acks_seen == 0)
                unexplained = [r.t.trial_id for r in bad if not rule.endswith("withheld = 1") or not self._no_partial(r)]
                q3[f"{name}: {rule}"] = {"n": counts[rule], "violations": len(bad), "by_arm": byarm, "values": vals,
                                         "violations_with_ch_head_lost": head,
                                         "violations_without_partial_ack_seen": nopa,
                                         "unexplained_trial_ids": unexplained[:50], "pass": not bad}
                q3_rows.append([name, rule, counts[rule], len(bad), json.dumps(byarm), json.dumps(vals), head, nopa,
                                "PASS" if not bad else "**FAIL**"])
        out["Q3"] = {"rules": q3, "pass": all(v["pass"] for v in q3.values()) if q3 else None}
        sens = {k: len(v["unexplained_trial_ids"]) for k, v in q3.items() if k.endswith("withheld = 1")}
        out["Q3"]["sensitivity_excluding_no_partial_ack_NOT_PREREGISTERED"] = sens
        self.p("**Q3 withheld-ACK invariants** (successful measured trials)\n")
        self.p(table(["file", "rule", "n", "violations", "by arm", "values", "of which ch_head_lost",
                      "of which no partial ACK seen", "verdict"], q3_rows))
        self.p()
        if any(q3[k]["violations"] for k in sens):
            self.p("> Note (not pre-registered, does not change the verdict above): when the FIRST ClientHello segment "
                   "is lost (ch_head_lost = 1, e.g. every forced ch_seg1 trial), or both segments reach the server "
                   "before it ACKs (server_partial_acks_seen = 0), the server never ACKs a partial ClientHello, so "
                   "there is no ACK to withhold and withheld = 0 is the expected mechanism. "
                   "Violations remaining after excluding those trials: "
                   + ", ".join(f"{k}: {v}" for k, v in sens.items()) + ". The pre-registered rule is applied as "
                   "written; the coordinator should read F2's Q3 clause with this in mind.\n")
        # Q4
        q4_rows, q4 = [], {}
        for name, fd in (("M", self.M), ("clean", self.C), ("N", self.N)):
            if fd is None:
                continue
            for code in sorted(FLOOR_ARMS_ALL, key=ARM_ORDER.index):
                rs = [r for r in fd.measured if r.success and r.arm == code]
                if not rs:
                    continue
                bad: Counter[str] = Counter()
                fallback = 0
                for r in rs:
                    t = r.t
                    c_def, s_def = recorded_default_us(t.client_json), recorded_default_us(t.server_json)
                    if c_def is None:
                        fallback += 1
                    if t.client_floor_before_restore_us != FLOOR_US:
                        bad["client floor != 8000"] += 1
                    if t.client_rto_min_restored_us != (c_def if c_def is not None else DEFAULT_RTO_MIN_US):
                        bad["client not restored to its recorded default"] += 1
                    if code in FLOOR_CS:
                        if s_def is None:
                            fallback += 1
                        if t.server_floor_before_restore_us != FLOOR_US:
                            bad["server floor != 8000"] += 1
                        if t.server_rto_min_restored_us != (s_def if s_def is not None else DEFAULT_RTO_MIN_US):
                            bad["server not restored to its recorded default"] += 1
                        if t.server_tcpi_unacked_at_restore != 0:
                            bad["server_tcpi_unacked_at_restore != 0"] += 1
                prereg = code in FLOOR_ARMS_PREREG
                if bad and prereg:
                    self.safety_arm_fail[code].add("Q4")
                q4[f"{name}/{code}"] = {"n": len(rs), "violations": dict(bad), "pass": not bad,
                                        "pre_registered_arm": prereg,
                                        "default_not_recorded_compared_with_200000": fallback}
                q4_rows.append([name, code + ("" if prereg else " (not pre-registered)"), len(rs),
                                json.dumps(dict(bad)) if bad else "-", fallback, "PASS" if not bad else "**FAIL**"])
        out["Q4"] = {"arms": q4, "pass": all(v["pass"] for v in q4.values() if v["pre_registered_arm"]) if q4 else None}
        self.p("**Q4 floor read-back and restore** (restored value compared with the default_us each process recorded "
               "before setting the floor; verdict counts F/Fc/AF only; guard floor arms shown for information)\n")
        self.p(table(["file", "arm", "n", "violations", "sockets with no recorded default (vs 200000)", "verdict"],
                     q4_rows))
        self.p()
        self.J["safety"] = out

    # --- test machinery ---
    @staticmethod
    def _no_partial(r: Row) -> bool:
        """True when the server had no partial-ClientHello ACK to withhold (head lost, or no partial ACK seen)."""
        return bool(r.t.ch_head_lost) or r.t.server_partial_acks_seen == 0

    def _vals(self, rows: list[Row], attr: str) -> list[float]:
        return [getattr(r, attr) for r in rows]

    def _boot(self, name: str, x: list[Row], y: list[Row], attr: str, strat: Callable[[Row], Any], stat: str,
              group: Callable[[Row], Any] | None = None) -> tuple[np.ndarray, float]:
        xv, yv = self._vals(x, attr), self._vals(y, attr)
        diffs = st.stratified_bootstrap_diff(
            xv, [strat(r) for r in x], yv, [strat(r) for r in y], stat=stat,
            x_groups=None if group is None else [group(r) for r in x],
            y_groups=None if group is None else [group(r) for r in y],
            B=self.B, seed=st.seed_for(self.seed, name))
        est = st.point_stat(xv, stat, None if group is None else [group(r) for r in x]) - \
            st.point_stat(yv, stat, None if group is None else [group(r) for r in y])  # type: ignore[operator]
        return diffs, est

    def _extra(self, res: st.ComponentResult, x: list[Row], y: list[Row], attr: str, stat: str) -> st.ComponentResult:
        xv, yv = self._vals(x, attr), self._vals(y, attr)
        if stat == "mean":
            res.extra.update(mean_x=float(np.mean(xv)), mean_y=float(np.mean(yv)))
        else:
            res.extra.update(median_x=st.median(xv), median_y=st.median(yv),
                             hodges_lehmann=st.hodges_lehmann(xv, yv, seed=self.seed))
        return res

    def _less(self, name: str, x: list[Row], y: list[Row], attr: str, strat: Callable[[Row], Any],
              stat: str = "median", margin: float = 0.0, group: Callable[[Row], Any] | None = None,
              kind: str = "less") -> st.ComponentResult:
        if len(x) < 2 or len(y) < 2:
            r = st.not_evaluable(name, kind, f"too few trials (n_x={len(x)}, n_y={len(y)})")
            r.n_x, r.n_y = len(x), len(y)
            return r
        diffs, est = self._boot(name, x, y, attr, strat, stat, group)
        res = st.one_sided_less(name, diffs, est, margin=margin, alpha=ALPHA, n_x=len(x), n_y=len(y), kind=kind)
        res.extra["stat"] = stat
        return self._extra(res, x, y, attr, stat)

    def _tost(self, name: str, x: list[Row], y: list[Row], attr: str, lo: float, hi: float,
              strat: Callable[[Row], Any]) -> st.ComponentResult:
        if len(x) < 2 or len(y) < 2:
            r = st.not_evaluable(name, "tost", f"too few trials (n_x={len(x)}, n_y={len(y)})")
            r.n_x, r.n_y = len(x), len(y)
            return r
        diffs, est = self._boot(name, x, y, attr, strat, "median")
        res = st.tost(name, diffs, est, lo=lo, hi=hi, alpha=ALPHA, n_x=len(x), n_y=len(y))
        return self._extra(res, x, y, attr, "median")

    # --- data selectors ---
    def m_cell(self, kex: str, drop: str, rtt: int, arm: str) -> list[Row]:
        assert self.M is not None
        return [r for r in self.M.analysed if r.kex == kex and r.drop == drop and r.rtt == rtt and r.arm == arm
                and r.excess is not None]

    def n_rows(self, arm: str, rtt: int | None = None, cond: Callable[[Row], bool | None] | None = None) -> list[Row]:
        assert self.N is not None
        return [r for r in self.N.analysed if r.arm == arm and (rtt is None or r.rtt == rtt) and r.loss > 0
                and r.excess is not None and (cond is None or cond(r) is True)]

    def m_unavailable(self) -> str | None:
        if self.M is None:
            return "M file missing"
        if not self.harness_ok.get("M", False):
            return "F6: M failed Q5/Q6 (harness failure)"
        if not self.M.analysed:
            return "no complete wave in M (stopping rule: complete waves only)"
        return None

    def n_unavailable(self) -> str | None:
        if self.N is None:
            return "N file missing"
        if self.C is None:
            return "clean file missing (N's excess baseline is the clean run's cell)"
        if not self.harness_ok.get("N", False):
            return "F6: N failed Q5/Q6 (harness failure)"
        if not self.harness_ok.get("clean", False):
            return "F6: clean failed Q5/Q6 (it supplies N's excess baseline)"
        if not self.N.analysed:
            return "no complete wave in N (stopping rule: complete waves only)"
        if not self.C.analysed:
            return "no complete wave in clean (N's excess baseline)"
        return None

    def _base_se(self, res: st.ComponentResult, kex: str, rtt: int, x: str, y: str) -> st.ComponentResult:
        """Co-report the baseline-median SE the fixed-baseline bootstrap ignores (sqrt(se_x^2 + se_y^2))."""
        sx, sy = self.se_M.get((rtt, kex, x)), self.se_M.get((rtt, kex, y))
        if sx is not None and sy is not None:
            res.extra["baseline_se_combined_ms"] = math.hypot(sx, sy)
            res.note = (res.note + " " if res.note else "") + f"baseline SE {math.hypot(sx, sy):.1f} ms (not in CI)"
        return res

    def m_less(self, name: str, kex: str, drop: str, rtt: int, x: str, y: str) -> st.ComponentResult:
        why = self.m_unavailable()
        if why:
            return st.not_evaluable(name, "less", why)
        return self._base_se(self._less(name, self.m_cell(kex, drop, rtt, x), self.m_cell(kex, drop, rtt, y),
                                        "excess", lambda r: r.wave), kex, rtt, x, y)

    def m_tost(self, name: str, kex: str, drop: str, rtt: int, x: str, y: str, margin: float) -> st.ComponentResult:
        why = self.m_unavailable()
        if why:
            return st.not_evaluable(name, "tost", why)
        return self._base_se(self._tost(name, self.m_cell(kex, drop, rtt, x), self.m_cell(kex, drop, rtt, y),
                                        "excess", margin, margin, lambda r: r.wave), kex, rtt, x, y)

    def n_tail(self, name: str, rtt: int, x: str, y: str) -> st.ComponentResult:
        why = self.n_unavailable()
        if why:
            return st.not_evaluable(name, "less", why)
        xs, ys = self.n_rows(x, rtt, tail_only), self.n_rows(y, rtt, tail_only)
        res = self._less(name, xs, ys, "excess", lambda r: (r.loss, r.wave))
        per = {a: {f"{lo:g}": sum(1 for r in rows if r.loss == lo) for lo in sorted({r.loss for r in xs + ys})}
               for a, rows in ((x, xs), (y, ys))}
        res.extra["n_per_loss"] = per
        res.note = (res.note + " " if res.note else "") + "n per loss %: " + "; ".join(
            f"{a} " + ", ".join(f"{k}: {v}" for k, v in d.items()) for a, d in per.items())
        return res

    def n_failures(self, arm: str) -> dict[str, list[int]]:
        """Per RTT/loss cell of N (loss > 0): [failed, measured] in the analysed waves."""
        assert self.N is not None
        out: dict[str, list[int]] = {}
        for r in self.N.measured_kept:
            if r.arm != arm or r.loss <= 0:
                continue
            c = out.setdefault(f"{r.rtt}/{r.loss:g}", [0, 0])
            c[1] += 1
            if not (r.success and r.hs_ms is not None):
                c[0] += 1
        return dict(sorted(out.items()))

    def n_imputed(self, arm: str) -> list[Row]:
        """Failed measured N trials of ``arm`` (loss > 0, analysed waves) with excess imputed at trial_timeout_s."""
        assert self.N is not None
        timeout_ms = 1000.0 * float(self.N.cfg.get("trial_timeout_s", 20.0) or 20.0)
        out = []
        for r in self.N.measured_kept:
            if r.arm != arm or r.loss <= 0 or (r.success and r.hs_ms is not None):
                continue
            b = self.base_C.get((r.rtt, r.kex, r.arm))
            if b is None:
                continue
            out.append(Row(arm=r.arm, kex=r.kex, rtt=r.rtt, loss=r.loss, drop=r.drop, wave=r.wave, warm=r.warm,
                           success=False, hs_ms=timeout_ms, t=r.t, excess=timeout_ms - b))
        return out

    def n_pop(self, name: str, x: str, y: str, margin: float = 0.0, kind: str = "less") -> st.ComponentResult:
        why = self.n_unavailable()
        if why:
            return st.not_evaluable(name, kind, why)
        strat = lambda r: (r.rtt, r.loss, r.wave)  # noqa: E731
        res = self._less(name, self.n_rows(x), self.n_rows(y), "excess", strat, stat="mean", margin=margin,
                         kind=kind)
        fx, fy = self.n_failures(x), self.n_failures(y)
        res.extra["failed_measured_per_cell"] = {x: fx, y: fy}
        kx, ky = sum(v[0] for v in fx.values()), sum(v[0] for v in fy.values())
        nx, ny = sum(v[1] for v in fx.values()), sum(v[1] for v in fy.values())
        res.note = (res.note + " " if res.note else "") + (
            f"DEVIATION: successful trials only (failed/measured {x} {kx}/{nx}, {y} {ky}/{ny})")
        ix, iy = self.n_imputed(x), self.n_imputed(y)
        if ix or iy:
            sens = self._less(name + " [sensitivity: failures imputed at trial_timeout_s]", self.n_rows(x) + ix,
                              self.n_rows(y) + iy, "excess", strat, stat="mean", margin=margin, kind=kind)
            res.extra["sensitivity_failures_imputed_at_timeout"] = {
                "estimate": sens.estimate, "ci_high_95": sens.ci_high, "p": sens.p, "status": sens.status,
                "imputed_x": len(ix), "imputed_y": len(iy)}
            res.note += (f"; sensitivity with failures at timeout: diff {f(sens.estimate)} ms, "
                         f"upper {f(sens.ci_high)}, {sens.status}")
        else:
            res.extra["sensitivity_failures_imputed_at_timeout"] = {"note": "no failed measured trial: identical"}
        return res

    # --- hypotheses ---
    def primary(self) -> dict[str, st.CompositeResult]:
        P: dict[str, st.CompositeResult] = {}
        P["P1"] = st.iut("P1", [self.m_less(f"P1 AF<B hybrid ch_seg2 RTT {r}", "hybrid", "ch_seg2", r, "AF", "B")
                                for r in RTTS])
        comps = []
        for kex, drop, other in (("classical", "ch_seg1", "A"), ("hybrid", "srv_tail", "A"), ("hybrid", "ch_seg2", "F")):
            for r in RTTS:
                comps.append(self.m_less(f"P2 AF<{other} {kex} {drop} RTT {r}", kex, drop, r, "AF", other))
        P["P2"] = st.iut("P2", comps)
        P["P3"] = st.iut("P3", [self.n_tail(f"P3 AF<B N tail-only RTT {r} (GE 2+5 % pooled)", r, "AF", "B")
                                for r in RTTS])
        P["P4"] = st.iut("P4", [self.n_pop("P4 AF<B N mean excess, all measured trials (stratified RTT x loss x wave)",
                                           "AF", "B")])
        return P

    def secondary(self) -> dict[str, st.CompositeResult]:
        S: dict[str, st.CompositeResult] = {}
        S["S1"] = st.iut("S1", [self.m_less(f"S1 A<B hybrid ch_seg2 RTT {r}", "hybrid", "ch_seg2", r, "A", "B")
                                for r in RTTS])
        S["S2"] = st.iut("S2", [self.m_less("S2 A<F hybrid ch_seg2 RTT 100", "hybrid", "ch_seg2", 100, "A", "F")])
        S["S3"] = st.iut("S3", [self.m_tost(f"S3 AF==A hybrid ch_seg2 RTT {r} (+-{m} ms)", "hybrid", "ch_seg2", r,
                                            "AF", "A", m) for r, m in ((20, 15.0), (100, 25.0))])
        S["S4"] = st.iut("S4", [self.m_tost(f"S4 AF==F {kex} {drop} RTT {r} (+-{m} ms)", kex, drop, r, "AF", "F", m)
                                for kex, drop in (("classical", "ch_seg1"), ("hybrid", "srv_tail"))
                                for r, m in ((20, 15.0), (100, 25.0))])
        S["S5"] = st.iut("S5", [self.n_pop("S5 AF<A N mean excess (P4 statistic)", "AF", "A")])
        S["S6"] = st.iut("S6", [self.n_pop("S6 AF<F N mean excess (P4 statistic)", "AF", "F")])
        S["S7"] = st.iut("S7", [self.n_pop("S7 AF non-inferior to R, N mean excess, margin +5 ms", "AF", "R",
                                           margin=5.0, kind="noninferior")])
        S["S8"] = st.iut("S8", [self.m_less("S8 A<D hybrid ch_seg2 RTT 100", "hybrid", "ch_seg2", 100, "A", "D")])
        why = self.n_unavailable()
        name = "S9 GA<G N tail-only, RTT 20+100 pooled (mean of per-RTT median differences)"
        if why:
            s9 = st.not_evaluable(name, "less", why)
        else:
            s9 = self._less(name, self.n_rows("GA", None, tail_only), self.n_rows("G", None, tail_only), "excess",
                            lambda r: (r.rtt, r.loss, r.wave), stat="group_median_mean", group=lambda r: r.rtt)
        S["S9"] = st.iut("S9", [s9])
        return S

    def _comp_rows(self, comps: list[st.ComponentResult]) -> list[list[Any]]:
        rows = []
        for c in comps:
            ex = c.extra
            if c.kind == "tost":
                ci = f"[{f(c.ci_low)}, {f(c.ci_high)}] (90 %)"
            else:
                ci = f"< {f(c.ci_high)} (95 % upper)"
            xs = ex.get("median_x", ex.get("mean_x"))
            ys = ex.get("median_y", ex.get("mean_y"))
            verdict = "pass" if c.status == st.PASS else f"**{c.status.upper()}**"
            rows.append([c.name, f"{c.n_x}/{c.n_y}", f(xs), f(ys), f(c.estimate), f(ex.get("hodges_lehmann")), ci,
                         f"{c.p:.4f}", verdict, c.note])
        return rows

    HDR = ["component", "n (x/y)", "x (ms)", "y (ms)", "diff (ms)", "HL shift", "bootstrap bound", "p (boot)",
           "verdict", "note"]

    def report_hypotheses(self) -> None:
        P = self.primary()
        gate = st.gatekeep([(k, v.status) for k, v in P.items()])
        self.p("## Primary hypotheses (fixed-sequence gatekeeping, one-sided alpha = 0.05 each)\n")
        self.p("Order P1 -> P2 -> P3 -> P4; the sequence stops at the first test that does not pass. Tests after "
               "the stop are **not reached**: their estimates are shown as exploratory only. M/N medians are of "
               "excess (ms); P4 is the pre-registered stratified-bootstrap **MEAN** excess (not a median).\n")
        self.p(table(["test", "raw result", "gatekept verdict"],
                     [[g["name"], P[g["name"]].status, ("**" + g["verdict"].upper() + "**") if g["verdict"] != st.NOT_REACHED
                       else f"not reached (exploratory: {g['exploratory']})"] for g in gate]))
        self.p()
        for k, v in P.items():
            self.p(f"**{k}**\n")
            self.p(table(self.HDR, self._comp_rows(v.components)))
            self.p()
        self.J["primary"] = {k: v.to_json() for k, v in P.items()}
        self.J["gatekeeping"] = gate
        self.p4_deviation()

        S = self.secondary()
        h = st.holm({k: v.p for k, v in S.items()}, ALPHA)
        self.p("## Secondary hypotheses (one Holm family of 9 at alpha = 0.05)\n")
        self.p("A hypothesis spanning cells is an intersection-union (p = max of its components). A test that cannot "
               "be evaluated enters the family with p = 1. 'Holm: reject H0' means the claim is supported.\n")
        rows = []
        for k, v in S.items():
            rej = h[k]["reject"]
            rows.append([k, v.status, f"{v.p:.4f}", f"{h[k]['p_adj']:.4f}",
                         "**supported**" if rej else ("not evaluable" if v.status == st.NOT_EVALUABLE else "not supported")])
        self.p(table(["test", "raw (alpha 0.05, unadjusted)", "p", "Holm-adjusted p", "Holm verdict"], rows))
        self.p()
        for k, v in S.items():
            self.p(f"**{k}**\n")
            self.p(table(self.HDR, self._comp_rows(v.components)))
            self.p()
        self.J["secondary"] = {k: {**v.to_json(), "holm": h[k]} for k, v in S.items()}
        self.failure_criteria(P, gate, S, h)

    def p4_deviation(self) -> None:
        """The labelled P4/S5-S7 trial-selection deviation: failed/measured per arm per N 2 % / 5 % cell."""
        if self.N is None:
            return
        self.p("**DEVIATION from the pre-registration (P4, S5, S6, S7).** The pre-registered population is ALL "
               "measured trials of the 2 % and 5 % cells (unconditional). A failed trial has no handshake time, so "
               "the tests above use the successful ones; since only the arm can cause a failure, this can drop "
               "an arm's worst outcomes. Failed / measured per arm and cell (analysed waves), and the sensitivity "
               "that imputes each failure at trial_timeout_s "
               f"({float(self.N.cfg.get('trial_timeout_s', 20.0) or 20.0):g} s), are in the component notes above "
               "and here:\n")
        cells = sorted({f"{r.rtt}/{r.loss:g}" for r in self.N.measured_kept if r.loss > 0},
                       key=lambda c: tuple(float(x) for x in c.split("/")))
        rows, jj = [], {}
        for a in ("B", "A", "F", "AF", "R"):
            fc = self.n_failures(a)
            if not fc:
                continue
            jj[a] = fc
            rows.append([a] + [f"{fc[c][0]}/{fc[c][1]}" if c in fc else "-" for c in cells])
        self.p(table(["arm"] + [f"RTT/loss {c} %: failed/measured" for c in cells], rows))
        self.p()
        self.J["p4_selection_deviation"] = jj

    def failure_criteria(self, P: dict[str, st.CompositeResult], gate: list[dict[str, str]],
                         S: dict[str, st.CompositeResult], h: dict[str, dict[str, Any]]) -> None:
        self.p("## Failure criteria (pre-registered text, then the verdict)\n")
        verdict: dict[str, Any] = {}
        g = {x["name"]: x["verdict"] for x in gate}

        def line(fid: str, applies: bool | None, detail: str) -> None:
            tag = {True: "**APPLIES**", False: "does not apply", None: "undetermined"}[applies]
            self.p(f"- **{fid}** {F_TEXT[fid]}  \n  Verdict: {tag}. {detail}")
            verdict[fid] = {"applies": applies, "detail": detail}

        # F1
        if g["P2"] == st.FAIL:
            cells = [c.name for c in P["P2"].components if c.status == st.FAIL]
            line("F1", True, "; ".join(f'"ack_hold and tlp_floor_cs are not complementary on {c}"' for c in cells))
        elif g["P2"] == st.PASS:
            line("F1", False, "P2 passed.")
        else:
            line("F1", None, f"P2 verdict: {g['P2']} (the combination claim is not established either way).")
        # F2
        reasons, undetermined, ok_notes = [], [], []
        if g["P1"] == st.FAIL:
            reasons.append("P1 failed")
        elif g["P1"] != st.PASS:
            undetermined.append(f"P1 {g['P1']}")
        if self.M is not None and self.m_unavailable() is None:
            af, b = self.m_cell("hybrid", "ch_seg2", 20, "AF"), self.m_cell("hybrid", "ch_seg2", 20, "B")
            if af and b:
                maf, mb = st.median([r.excess for r in af]), st.median([r.excess for r in b])
                ratio_txt = f"AF/B median excess at RTT 20 = {f(maf)}/{f(mb)} ms"
                verdict["F2_ratio"] = {"af_median_excess": maf, "b_median_excess": mb}
                if maf > 0.5 * mb:  # type: ignore[operator]
                    reasons.append(ratio_txt + " > 0.5 x B")
                else:
                    ok_notes.append(ratio_txt + " <= 0.5 x B")
            else:
                undetermined.append("ratio not computable")
        else:
            undetermined.append("M unavailable")
        af_safety = sorted(self.safety_arm_fail.get("AF", set()))
        if af_safety:
            msg = f"AF fails {', '.join(af_safety)}"
            if "Q3" in af_safety and self.q3_non_head["AF"] == 0:
                msg += (" (every AF Q3 violation has ch_head_lost = 1 or server_partial_acks_seen = 0: there was no "
                        "partial-ClientHello ACK to withhold, "
                        "see the note under Q3; the pre-registered rule is applied as written)")
            reasons.append(msg)
        if self.C is None:
            undetermined.append("Q1/Q2 not evaluable (clean missing)")
        if reasons:
            line("F2", True, "; ".join(reasons) + ".")
        elif undetermined:
            line("F2", None, "; ".join(undetermined) + ".")
        else:
            line("F2", False, "P1 passed; " + "; ".join(ok_notes) + "; AF passes Q1-Q4.")
        # F3
        if g["P4"] == st.FAIL:
            line("F3", True, "Report the per-event effect (P3) only; the population effect is not distinguishable "
                             "from zero at these loss rates.")
        elif g["P4"] == st.PASS:
            line("F3", False, "P4 passed.")
        else:
            line("F3", None, f"P4 verdict: {g['P4']}.")
        # F4
        s3 = S["S3"]
        if s3.status == st.FAIL:
            worse = [c for c in s3.components if c.status == st.FAIL and (c.estimate or 0) > 0]
            line("F4", bool(worse), ("the floor interferes with the hold on: " + ", ".join(
                f"{c.name} (AF - A = {f(c.estimate)} ms)" for c in worse)) if worse else
                 "S3's TOST failed but not with AF > A.")
        elif s3.status == st.PASS:
            line("F4", False, "S3's TOST passed.")
        else:
            line("F4", None, "S3 not evaluable.")
        # F5
        s7 = S["S7"]
        if s7.status == st.FAIL or (s7.status == st.PASS and not h["S7"]["reject"]):
            line("F5", True, "The prior-art rto_low is better on the population metric (S7 not supported"
                             + (" after Holm" if s7.status == st.PASS else "") + ").")
        elif s7.status == st.PASS:
            line("F5", False, "S7 supported after Holm.")
        else:
            line("F5", None, "S7 not evaluable.")
        # F6
        bad = [k for k, ok in self.harness_ok.items() if not ok]
        line("F6", bool(bad), ("harness failure in: " + ", ".join(bad)) if bad else "every present file passes Q5/Q6.")
        self.p()
        self.J["failure_criteria"] = verdict

    # --- descriptive metrics ---
    def metrics_M(self) -> None:
        if self.M is None:
            return
        self.p("## M: forced-drop cells, median excess (ms) by arm\n")
        self.p("Excess = handshake minus the median of the same RTT x kex x arm `none` cell. "
               "classical ch_seg2 has no second segment (drop_done = 0): a no-op safety cell.\n")
        present = [a for a in ARM_ORDER if any(r.arm == a for r in self.M.analysed)]
        jm: dict[str, Any] = {}
        rows, rows90 = [], []
        for kex, drop in FORCED_CELLS:
            for rtt in RTTS:
                row, row90 = [f"{kex} {drop}", rtt], [f"{kex} {drop}", rtt]
                for a in present:
                    xs = [r.excess for r in self.m_cell(kex, drop, rtt, a)]
                    row.append(f(st.median(xs)))
                    row90.append(f(q(xs, 0.9)))
                    if xs:
                        cell = [r for r in self.m_cell(kex, drop, rtt, a)]
                        modes = Counter((r.t.sf_recovery_mode if drop == "srv_tail" else r.t.ch_recovery_mode) or "-"
                                        for r in cell)
                        k, n = st.band_share(xs, rtt)
                        jm[f"{kex}/{drop}/{rtt}/{a}"] = {
                            "n": len(xs), "median": st.median(xs), "p90": q(xs, 0.9), "p95": q(xs, 0.95),
                            "p99": q(xs, 0.99), "min": min(xs), "max": max(xs),
                            "hl_vs_B": st.hodges_lehmann(xs, [r.excess for r in self.m_cell(kex, drop, rtt, "B")]),
                            "recovery_mode": dict(modes), "timer_band": {"k": k, "n": n},
                            "per_wave_median": {w: st.median([r.excess for r in cell if r.wave == w])
                                                for w in sorted({r.wave for r in cell})}}
                rows.append(row)
                rows90.append(row90)
        ns = Counter((r.kex, r.drop, r.rtt, r.arm) for r in self.M.analysed)
        self.p(f"n per cell: {min(ns.values()) if ns else 0}-{max(ns.values()) if ns else 0}\n")
        self.p(table(["cell", "RTT"] + present, rows))
        self.p("\n**p90 excess (ms)**\n")
        self.p(table(["cell", "RTT"] + present, rows90))
        self.p()
        self.p("**Recovery mode (heuristic labels, never counters): most common label (count)**\n")
        rrows = []
        for kex, drop in FORCED_CELLS:
            if (kex, drop) == ("classical", "ch_seg2"):
                continue
            for rtt in RTTS:
                rr = [f"{kex} {drop}", rtt]
                for a in present:
                    m = jm.get(f"{kex}/{drop}/{rtt}/{a}")
                    if not m:
                        rr.append("-")
                        continue
                    lab, c = Counter(m["recovery_mode"]).most_common(1)[0]
                    rr.append(f"{lab} ({c})")
                rrows.append(rr)
        self.p(table(["cell", "RTT"] + present, rrows))
        self.p()
        # exploratory guard factorial
        self.p("### Exploratory: guard factorial in M (median excess difference, guard arm minus partner, ms)\n")
        grows = []
        pairs = [(g, p) for g, p in GUARD_PAIRS if g in present and p in present]
        jg = {}
        for kex, drop in FORCED_CELLS:
            for rtt in RTTS:
                row = [f"{kex} {drop}", rtt]
                for g_, p_ in pairs:
                    gx = [r.excess for r in self.m_cell(kex, drop, rtt, g_)]
                    px = [r.excess for r in self.m_cell(kex, drop, rtt, p_)]
                    d = None if not gx or not px else st.median(gx) - st.median(px)  # type: ignore[operator]
                    row.append(f(d))
                    jg[f"{kex}/{drop}/{rtt}/{g_}-{p_}"] = d
                grows.append(row)
        if pairs:
            self.p(table(["cell", "RTT"] + [f"{g}-{p}" for g, p in pairs], grows))
        else:
            self.p("No guard arms in this file.")
        self.p()
        self.J["metrics_M"] = {"cells": jm, "guard_factorial": jg}

    def metrics_N(self) -> None:
        if self.N is None:
            return
        why = self.n_unavailable()
        self.p("## N: natural loss (GE burst-2), descriptive metrics\n")
        if self.C is None:
            self.p("Clean file missing: N's excess is undefined (its baseline is the clean run's cell). Skipped.\n")
            return
        if why:
            self.p(f"> {why}. Descriptive only.\n")
        self.p("Excess = handshake minus the clean run's median for the same RTT x arm. Timer band: "
               "2*RTT + 150 < excess < 900 ms; sensitivity (the pre-registration does not name the threshold, so "
               "both are varied, one at a time): lower cut -50 / +50 ms, upper cut 850 / 950 ms; 95 % "
               "Clopper-Pearson interval. Tail-only: ch_tail_lost = 1, ch_lost_count = 1, sf_lost_count = 0, "
               "syn_phase_loss = 0. Server-tail-only: sf_tail_lost = 1, sf_lost_count = 1, ch_lost_count = 0. "
               "The **mean** column is the P4 statistic (a mean by design).\n")
        present = [a for a in ARM_ORDER if any(r.arm == a for r in self.N.analysed)]
        losses = sorted({r.loss for r in self.N.analysed if r.loss > 0})
        rows, jn = [], {}
        for rtt in RTTS:
            for loss in losses:
                for a in present:
                    rs = [r for r in self.n_rows(a, rtt) if r.loss == loss]
                    if not rs:
                        continue
                    xs = [r.excess for r in rs]
                    k, n = st.band_share(xs, rtt)
                    km, _ = st.band_share(xs, rtt, shift_ms=-50)
                    kp, _ = st.band_share(xs, rtt, shift_ms=+50)
                    ku_lo, _ = st.band_share(xs, rtt, upper_ms=850.0)
                    ku_hi, _ = st.band_share(xs, rtt, upper_ms=950.0)
                    lo, hi = st.clopper_pearson(k, n)
                    to = [r for r in rs if tail_only(r)]
                    so = [r for r in rs if server_tail_only(r)]
                    und = sum(1 for r in rs if tail_only(r) is None)
                    jn[f"{rtt}/{loss}/{a}"] = {
                        "n": n, "median": st.median(xs), "p90": q(xs, 0.9), "p95": q(xs, 0.95), "p99": q(xs, 0.99),
                        "mean": float(np.mean(xs)), "band": {"k": k, "n": n, "share": k / n, "cp95": [lo, hi]},
                        "band_minus50": {"k": km, "share": km / n}, "band_plus50": {"k": kp, "share": kp / n},
                        "band_upper850": {"k": ku_lo, "share": ku_lo / n},
                        "band_upper950": {"k": ku_hi, "share": ku_hi / n},
                        "tail_only": {"n": len(to), "median": st.median([r.excess for r in to]),
                                      "pi": len(to) / n, "undetermined": und},
                        "server_tail_only": {"n": len(so), "median": st.median([r.excess for r in so])}}
                    rows.append([rtt, f"{loss:g}", a, n, f(st.median(xs)), f(q(xs, 0.9)), f(q(xs, 0.95)), f(q(xs, 0.99)),
                                 f(float(np.mean(xs)), 2), f"{pct(k, n)} [{100 * lo:.2f}, {100 * hi:.2f}]",
                                 f"{pct(km, n)} / {pct(kp, n)}", f"{pct(ku_lo, n)} / {pct(ku_hi, n)}",
                                 f"{len(to)} ({pct(len(to), n, 1)} %)",
                                 f(st.median([r.excess for r in to])), len(so), f(st.median([r.excess for r in so]))])
        self.p(table(["RTT", "loss %", "arm", "n", "median", "p90", "p95", "p99", "mean (P4 stat)",
                      "band % [95 % CI]", "band % lower -50 / +50", "band % upper 850 / 950", "tail-only n (pi)", "tail-only median",
                      "srv-tail-only n", "srv-tail-only median"], rows))
        self.p()
        self.p("Single-segment-hello analogue: absent (N is hybrid only).\n")
        self.p("### Exploratory\n")
        self.p("- GAF vs AF in N: GAF is not in N's arm list (sweep-overnight-N.yaml), so there is nothing to compare.")
        # per-wave drift (all measured, incl. partial waves, labelled)
        self.p("\n**Per-wave drift: median excess (ms) per arm per wave, both losses pooled** "
               "(complete waves only, as analysed)\n")
        waves = sorted({r.wave for r in self.N.analysed})
        drows, jd = [], {}
        for rtt in RTTS:
            for a in present:
                row = [rtt, a]
                for w in waves:
                    xs = [r.excess for r in self.n_rows(a, rtt) if r.wave == w]
                    row.append(f(st.median(xs)))
                    jd[f"{rtt}/{a}/{w}"] = st.median(xs)
                drows.append(row)
        self.p(table(["RTT", "arm"] + [f"wave {w}" for w in waves], drows))
        # co-loss clusters
        self.p("\n**Double-loss / co-loss trials (ch_lost_count >= 2, or CH and server flight both lost), reported as "
               "two clusters split at the timer-band lower cut 2*RTT + 150 ms (never pooled into one median)**\n")
        crows, jc = [], {}
        for rtt in RTTS:
            cut = 2 * rtt + 150
            for a in present:
                rs = [r for r in self.n_rows(a, rtt) if co_loss(r)]
                fast = [r.excess for r in rs if r.excess <= cut]
                slow = [r.excess for r in rs if r.excess > cut]
                jc[f"{rtt}/{a}"] = {"n": len(rs), "fast_n": len(fast), "fast_median": st.median(fast),
                                    "slow_n": len(slow), "slow_median": st.median(slow)}
                crows.append([rtt, a, len(rs), len(fast), f(st.median(fast)), len(slow), f(st.median(slow))])
        self.p(table(["RTT", "arm", "n", "fast n", "fast median", "slow n", "slow median"], crows))
        # decomposition
        self.p("\n**Model-based decomposition Delta = pi_tail x Delta_tail (AF vs B; means, both losses pooled)**\n")
        dec_rows, jdec = [], {}
        for rtt in RTTS:
            allr = [r for a in present for r in self.n_rows(a, rtt)]
            det = [r for r in allr if tail_only(r) is not None]
            pi = (sum(1 for r in det if tail_only(r)) / len(det)) if det else None
            af_t, b_t = self.n_rows("AF", rtt, tail_only), self.n_rows("B", rtt, tail_only)
            af_a, b_a = self.n_rows("AF", rtt), self.n_rows("B", rtt)
            dt = (np.mean([r.excess for r in af_t]) - np.mean([r.excess for r in b_t])) if af_t and b_t else None
            direct = (np.mean([r.excess for r in af_a]) - np.mean([r.excess for r in b_a])) if af_a and b_a else None
            model = None if pi is None or dt is None else pi * dt
            jdec[str(rtt)] = {"pi_tail": pi, "delta_tail_mean": None if dt is None else float(dt),
                              "model": None if model is None else float(model),
                              "direct_mean_diff": None if direct is None else float(direct)}
            dec_rows.append([rtt, f(None if pi is None else 100 * pi, 2), f(dt), f(model, 2), f(direct, 2)])
        self.p(table(["RTT", "pi_tail (%)", "Delta_tail (ms)", "model Delta (ms)", "direct mean diff (ms)"], dec_rows))
        self.p()
        self.J["metrics_N"] = {"cells": jn, "per_wave_median": jd, "co_loss_clusters": jc, "decomposition": jdec}

    def run(self) -> tuple[str, dict[str, Any]]:
        self.p("# Overnight combined-interventions sweep: pre-registered analysis\n")
        self.p("Implements docs/swarm/PREREG-OVERNIGHT.md as frozen. Lima/vz VM data: never pooled with data/*.db. "
               f"Bootstrap B = {self.B}, seed {self.seed}.\n")
        self.p("Arm codes: " + ", ".join(f"{k} = {v}" for k, v in ARMS.items()) + ".\n")
        self.provenance()
        for name, fd in (("M", self.M), ("clean", self.C), ("N", self.N)):
            if fd is None:
                self.p(f"- **{name} missing**: every test that needs it is reported as not evaluable.")
        self.p()
        if self.M is not None:
            self.base_M = baselines(self.M)
            self.se_M = baseline_se(self.M, seed=self.seed)
            attach_excess(self.M, self.base_M)
            self.J["M_baseline_se_ms"] = {f"{k[0]}/{k[1]}/{k[2]}": v for k, v in self.se_M.items()}
        if self.C is not None:
            cb = self.base_C = baselines(self.C)
            attach_excess(self.C, cb)
            self.J["clean_baselines_ms"] = {f"{k[0]}/{k[1]}/{k[2]}": v for k, v in cb.items()}
            if self.N is not None:
                attach_excess(self.N, cb)
        self.harness()
        self.safety()
        self.report_hypotheses()
        self.metrics_M()
        self.metrics_N()
        return "\n".join(self.md), self.J


def _jsonable(o: Any) -> Any:
    if isinstance(o, (np.floating, np.integer)):
        return o.item()
    if isinstance(o, (set, tuple)):
        return list(o)
    return str(o)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--M", dest="m")
    ap.add_argument("--clean")
    ap.add_argument("--N", dest="n")
    ap.add_argument("--json", default="overnight-analysis.json", help="where to write the JSON blob")
    ap.add_argument("--B", type=int, default=st.DEFAULT_B)
    ap.add_argument("--seed", type=int, default=st.DEFAULT_SEED)
    ap.add_argument("--run-id-M", type=int, default=None, help="run id in the M file (default: latest)")
    ap.add_argument("--run-id-clean", type=int, default=None, help="run id in the clean file (default: latest)")
    ap.add_argument("--run-id-N", type=int, default=None, help="run id in the N file (default: latest)")
    ap.add_argument("--synctime", action="append", default=[], metavar="LABEL=K",
                    help="operator SyncTime count in the file's window (LABEL is M, clean or N); repeatable")
    ap.add_argument("--include-partial-waves", action="store_true",
                    help="DEVELOPMENT ONLY: include trials of incomplete waves (not confirmatory)")
    a = ap.parse_args(argv)
    sync: dict[str, int] = {}
    for item in a.synctime:
        label, sep, val = item.partition("=")
        if not sep or label not in ("M", "clean", "N"):
            ap.error(f"--synctime expects M=K, clean=K or N=K (got {item!r})")
        try:
            sync[label] = int(val)
        except ValueError:
            ap.error(f"--synctime count must be an integer (got {item!r})")
    ip = a.include_partial_waves
    M = load_file("M", a.m, include_partial=ip, run_id=a.run_id_M)
    C = load_file("clean", a.clean, include_partial=ip, run_id=a.run_id_clean)
    N = load_file("N", a.n, include_partial=ip, run_id=a.run_id_N)
    md, J = Analysis(M, C, N, B=a.B, seed=a.seed, synctime=sync).run()
    print(md)
    Path(a.json).write_text(json.dumps(J, indent=1, default=_jsonable, allow_nan=True))
    print(f"\n_JSON with every number: `{a.json}`_")
    return 0


if __name__ == "__main__":
    sys.exit(main())
