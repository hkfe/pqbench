"""Statistics helpers of the pre-registered overnight analysis, on synthetic data.

Covers pqbench/analysis/overnight_stats.py (gatekeeping, Holm, TOST, the stratified bootstrap, the
complete-wave filter, Clopper-Pearson, Hodges-Lehmann) and one end-to-end run of
scripts/analyse_overnight.py over tiny synthetic M / clean / N databases written to tmp_path.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from pqbench.analysis import overnight_stats as st
from pqbench.storage import ResultRepository
from pqbench.storage.models import ProfileVerification, Run, Trial

ROOT = Path(__file__).resolve().parents[1]


# ---- complete-wave filter ----------------------------------------------------------------------


def test_wave_of_follows_the_planner() -> None:
    # 800 reps in 8 waves -> 100 per wave; warm-ups (rep < 10) sit in wave 0
    assert st.wave_of(0, 800, 8) == 0 and st.wave_of(99, 800, 8) == 0
    assert st.wave_of(100, 800, 8) == 1 and st.wave_of(799, 800, 8) == 7
    assert st.wave_of(25, 26, 1) == 0
    with pytest.raises(ValueError):
        st.wave_of(0, 10, 3)


def test_complete_waves_drops_a_truncated_wave() -> None:
    cells = ["a", "b", "c"]
    obs = [(c, rep) for c in cells for rep in range(6)]  # reps 6 in 3 waves of 2 -> all complete
    assert st.complete_waves(obs, cells, 6, 3) == [0, 1, 2]
    # wave 2 interrupted: cell "c" has only one of its two trials
    trunc = [o for o in obs if o != ("c", 5)]
    assert st.complete_waves(trunc, cells, 6, 3) == [0, 1]
    # a planned cell that never ran makes every wave incomplete
    assert st.complete_waves(obs, cells + ["d"], 6, 3) == []
    # a duplicated key (more than per_wave) is not "complete" either
    assert st.complete_waves(obs + [("a", 0)], cells, 6, 3) == [1, 2]
    # waves can complete out of order only if the data say so (wave 1 missing, wave 2 present)
    gap = [o for o in obs if not (o[0] == "b" and o[1] in (2, 3))]
    assert st.complete_waves(gap, cells, 6, 3) == [0, 2]


# ---- Holm ----------------------------------------------------------------------------------------


def test_holm_step_down_and_adjusted_p() -> None:
    p = {"S1": 0.01, "S2": 0.04, "S3": 0.03, "S4": 0.005}
    h = st.holm(p, 0.05)
    # sorted: S4 .005 (x4 = .02 <= .0125 ok), S1 .01 (<= .05/3 = .0167 ok), S3 .03 (> .025: stop), S2
    assert [k for k, v in h.items() if v["reject"]] == ["S4", "S1"]
    assert h["S3"]["reject"] is False and h["S2"]["reject"] is False
    assert h["S4"]["p_adj"] == pytest.approx(0.02)
    assert h["S1"]["p_adj"] == pytest.approx(0.03)
    assert h["S3"]["p_adj"] == pytest.approx(0.06)
    assert h["S2"]["p_adj"] == pytest.approx(0.06)  # monotone: max(0.04 x 1, 0.06)


def test_holm_stops_at_first_non_rejection_even_if_later_p_small_relative() -> None:
    h = st.holm({"a": 0.02, "b": 0.02, "c": 0.02}, 0.05)
    # .02 <= .05/3 = .0167? no -> nothing rejected
    assert not any(v["reject"] for v in h.values())
    # an unevaluable test enters with p = 1 and keeps the family size
    h9 = st.holm({**{f"S{i}": 0.001 for i in range(1, 9)}, "S9": 1.0})
    assert sum(v["reject"] for v in h9.values()) == 8 and h9["S9"]["p_adj"] == 1.0


# ---- gatekeeping ---------------------------------------------------------------------------------


def test_gatekeeping_stops_at_first_failure() -> None:
    g = st.gatekeep([("P1", st.PASS), ("P2", st.FAIL), ("P3", st.PASS), ("P4", st.PASS)])
    assert [x["verdict"] for x in g] == [st.PASS, st.FAIL, st.NOT_REACHED, st.NOT_REACHED]
    assert [x["exploratory"] for x in g] == ["", "", st.PASS, st.PASS]


def test_gatekeeping_all_pass_and_not_evaluable_stops() -> None:
    assert all(x["verdict"] == st.PASS for x in st.gatekeep([(f"P{i}", st.PASS) for i in range(1, 5)]))
    g = st.gatekeep([("P1", st.PASS), ("P2", st.PASS), ("P3", st.NOT_EVALUABLE), ("P4", st.PASS)])
    assert [x["verdict"] for x in g] == [st.PASS, st.PASS, st.NOT_EVALUABLE, st.NOT_REACHED]
    g = st.gatekeep([("P1", st.FAIL), ("P2", st.FAIL)])
    assert g[1] == {"name": "P2", "verdict": st.NOT_REACHED, "exploratory": st.FAIL}


def test_iut_needs_every_component() -> None:
    ok = st.ComponentResult("a", "less", st.PASS, p=0.01)
    bad = st.ComponentResult("b", "less", st.FAIL, p=0.3)
    ne = st.not_evaluable("c", "less", "missing")
    assert st.iut("x", [ok, ok]).status == st.PASS
    assert st.iut("x", [ok, bad]).status == st.FAIL and st.iut("x", [ok, bad]).p == 0.3
    assert st.iut("x", [ok, ne]).status == st.NOT_EVALUABLE
    assert st.iut("x", [bad, ne]).status == st.FAIL
    assert st.iut("x", []).status == st.NOT_EVALUABLE


# ---- bootstrap, one-sided and TOST ---------------------------------------------------------------


def test_bootstrap_is_reproducible_and_seed_dependent() -> None:
    rng = np.random.default_rng(1)
    x, y = rng.normal(0, 1, 50), rng.normal(0, 1, 50)
    s = ["w0"] * 25 + ["w1"] * 25
    a = st.stratified_bootstrap_diff(x, s, y, s, B=300, seed=7)
    b = st.stratified_bootstrap_diff(x, s, y, s, B=300, seed=7)
    c = st.stratified_bootstrap_diff(x, s, y, s, B=300, seed=8)
    assert np.array_equal(a, b) and not np.array_equal(a, c)
    assert st.seed_for(1, "P1") == st.seed_for(1, "P1") != st.seed_for(1, "P2")


def test_bootstrap_resamples_within_strata() -> None:
    # stratum A holds only 0s, stratum B only 100s; with 10 of each the resampled MEAN is always 50
    # exactly if (and only if) resampling keeps the stratum sizes.
    x = [0.0] * 10 + [100.0] * 10
    s = ["A"] * 10 + ["B"] * 10
    d = st.stratified_bootstrap_diff(x, s, [0.0, 0.0], ["A", "A"], stat="mean", B=500, seed=3)
    assert np.allclose(d, 50.0)
    # unstratified (one stratum) the mean would wander
    d2 = st.stratified_bootstrap_diff(x, ["all"] * 20, [0.0, 0.0], ["A", "A"], stat="mean", B=500, seed=3)
    assert d2.std() > 5


def test_group_median_mean_statistic() -> None:
    x = [1.0, 2.0, 3.0, 10.0, 20.0, 30.0]
    g = [20, 20, 20, 100, 100, 100]
    assert st.point_stat(x, "group_median_mean", g) == pytest.approx((2 + 20) / 2)
    d = st.stratified_bootstrap_diff(x, [(r, 0) for r in g], [0.0] * 6, [(r, 0) for r in g],
                                     stat="group_median_mean", x_groups=g, y_groups=g, B=200, seed=1)
    assert d.min() >= (1 + 10) / 2 and d.max() <= (3 + 30) / 2
    with pytest.raises(ValueError, match="spans several groups"):
        st.stratified_bootstrap_diff(x, ["s"] * 6, x, ["s"] * 6, stat="group_median_mean", x_groups=g,
                                     y_groups=g, B=10)


def test_one_sided_less_detects_a_clear_shift_and_not_a_null() -> None:
    rng = np.random.default_rng(2)
    x, y = rng.normal(60, 5, 40), rng.normal(270, 5, 40)
    s = [0] * 20 + [1] * 20
    d = st.stratified_bootstrap_diff(x, s, y, s, B=1000, seed=1)
    r = st.one_sided_less("t", d, float(np.median(x) - np.median(y)))
    assert r.status == st.PASS and r.ci_high < -150 and r.p < 0.01
    # the reverse direction (x larger) must fail
    d_rev = st.stratified_bootstrap_diff(y, s, x, s, B=1000, seed=1)
    assert st.one_sided_less("t", d_rev, float(np.median(y) - np.median(x))).status == st.FAIL
    # non-inferiority: shifted by +3 with margin +5 passes, +12 does not
    big = rng.normal(0, 1, 400)
    for shift, want in ((3.0, st.PASS), (12.0, st.FAIL)):
        dd = st.stratified_bootstrap_diff(big + shift, [0] * 400, big, [0] * 400, stat="mean", B=1000, seed=4)
        assert st.one_sided_less("ni", dd, shift, margin=5.0).status == want


def test_tost_equivalence_and_non_equivalence() -> None:
    rng = np.random.default_rng(5)
    a = rng.normal(100, 2, 200)
    s = [0] * 200
    same = st.stratified_bootstrap_diff(a + 1.0, s, a, s, B=1000, seed=2)
    r = st.tost("eq", same, 1.0, lo=15, hi=15)
    assert r.status == st.PASS and -15 < r.ci_low < r.ci_high < 15 and r.p < 0.05
    far = st.stratified_bootstrap_diff(a + 20.0, s, a, s, B=1000, seed=2)
    r2 = st.tost("eq", far, 20.0, lo=15, hi=15)
    assert r2.status == st.FAIL and r2.p > 0.5
    # asymmetric bounds are honoured
    assert st.tost("eq", same, 1.0, lo=15, hi=0.5).status == st.FAIL


# ---- Clopper-Pearson, HL, band -------------------------------------------------------------------


def test_clopper_pearson_matches_known_values() -> None:
    lo, hi = st.clopper_pearson(0, 400, 0.95, sided="upper")
    assert lo == 0 and hi == pytest.approx(1 - 0.05 ** (1 / 400), rel=1e-6)  # 0.746 %
    assert 0.0074 < hi < 0.0075
    lo, hi = st.clopper_pearson(5, 10)  # textbook: (0.1871, 0.8129)
    assert lo == pytest.approx(0.1871, abs=1e-4) and hi == pytest.approx(0.8129, abs=1e-4)
    assert st.clopper_pearson(10, 10)[1] == 1.0
    assert st.clopper_pearson(1, 400, sided="upper")[1] > 0.01  # one event in 400 fails Q1


def test_hodges_lehmann_and_band() -> None:
    assert st.hodges_lehmann([1, 2, 3], [0, 0, 0]) == 2
    assert st.hodges_lehmann([], [1]) is None
    # band at RTT 20: 190 < e < 900
    assert st.band_share([100, 191, 500, 899, 900, 1000], 20) == (3, 6)
    assert st.band_share([191, 239, 241], 20, shift_ms=50) == (1, 3)


# ---- end-to-end on synthetic databases -----------------------------------------------------------


def _load_script() -> Any:
    spec = importlib.util.spec_from_file_location("analyse_overnight", ROOT / "scripts" / "analyse_overnight.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["analyse_overnight"] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_db(path: Path, cfg: dict[str, Any], gen: Any, *, truncate_after: int | None = None) -> None:
    repo = ResultRepository(path)
    repo.init_schema()
    run = Run(started_at="2026-12-09T23:00:00Z", git_commit="deadbeef", rustls_version="x", provider_version="x",
              kernel_version="x", cpu_model="x", warmup_count=cfg["warmup"], repetitions=cfg["repetitions"],
              sweep_config_json=json.dumps(cfg), environment_json="{}", plan_seed=1)
    rid = repo.create_run(run)
    pw = cfg["repetitions"] // cfg.get("waves", 1)
    rng = random.Random(0)
    n = 0
    for wave in range(cfg.get("waves", 1)):
        for lat in cfg["latencies_ms"]:
            for loss in cfg["losses_pct"]:
                for drop in cfg.get("drop_targets", ["none"]):
                    pid = hashlib.sha1(f"{lat}/{loss}/{drop}".encode()).hexdigest()[:12]
                    if wave == 0:
                        repo.insert_profile_verification(ProfileVerification(
                            run_id=rid, profile_id=pid, verified_at="2026-12-09T23:00:00Z",
                            configured_rtt_ms=float(lat), tolerance_ms=15.0, ok=True, netem_json="{}"))
                    for kex in cfg["kex_configs"]:
                        for arm in cfg["recovery_arms"]:
                            for i in range(pw):
                                if truncate_after is not None and n >= truncate_after:
                                    repo.close()
                                    return
                                rep = wave * pw + i
                                kw: dict[str, Any] = dict(
                                    run_id=rid, profile_id=pid, latency_ms=float(lat), jitter_ms=0.0,
                                    loss_pct=float(loss), mtu=1500, configured_rtt_ms=float(lat), kex_group=kex,
                                    cert_profile="rsa2048", chain_depth=2, recovery_arm=arm, repetition_index=rep,
                                    is_warmup=rep < cfg["warmup"], started_at=f"2026-12-09T23:{n // 600:02d}:"
                                    f"{(n // 10) % 60:02d}.{n % 10}Z", success=True,
                                    drop_target=None if drop == "none" else drop, tc_gso_skipped=0)
                                kw.update(gen(lat, loss, drop, kex, arm, rng))
                                repo.insert_trial(Trial(**kw))
                                n += 1
    repo.close()


ACK = {"ack_hold", "ack_hold_tlp_floor_cs", "tail_guard_ack_hold", "tail_guard_ack_hold_tlp_floor_cs"}
FLOOR = {"tlp_floor_cs", "tlp_floor_c", "ack_hold_tlp_floor_cs"}


def _common(lat: float, drop: str, kex: str, arm: str) -> dict[str, Any]:
    d: dict[str, Any] = {
        "server_acks_withheld": 1 if (arm in ACK and kex == "hybrid" and drop != "ch_seg1") else 0,
        "ch_head_lost": drop == "ch_seg1",
        "client_tcpi_total_retrans": 0, "server_tcpi_total_retrans": 0,
        "client_tcpi_dsack_dups": 0, "server_tcpi_dsack_dups": 0,
    }
    if arm.startswith("tail_guard"):
        d["guard_records_sent"] = 1
    if arm in FLOOR:
        d.update(client_floor_before_restore_us=8000, client_rto_min_restored_us=200_000)
        if arm != "tlp_floor_c":
            d.update(server_floor_before_restore_us=8000, server_rto_min_restored_us=200_000,
                     server_tcpi_unacked_at_restore=0)
    return d


# forced-cell excess (ms) per arm, after the pilot (AF = best of both)
_M_EXCESS = {
    ("hybrid", "ch_seg2"): {"base": 270, "ack_hold": 66, "tlp_floor_cs": 104, "ack_hold_tlp_floor_cs": 66},
    ("classical", "ch_seg1"): {"base": 230, "ack_hold": 230, "tlp_floor_cs": 59, "ack_hold_tlp_floor_cs": 59},
    ("hybrid", "srv_tail"): {"base": 259, "ack_hold": 259, "tlp_floor_cs": 85, "ack_hold_tlp_floor_cs": 85},
}


def _gen_m(lat: float, loss: float, drop: str, kex: str, arm: str, rng: random.Random) -> dict[str, Any]:
    exc = 0.0 if drop == "none" else _M_EXCESS.get((kex, drop), {}).get(arm, 30.0) + (lat - 20) * 0.8
    if kex == "classical" and drop == "ch_seg2":
        exc = 0.0
    hs = lat * 1.25 + exc + rng.gauss(0, 2)
    d = _common(lat, drop, kex, arm)
    d["handshake_ns"] = int(hs * 1e6)
    if drop != "none":
        d["drop_done"] = 0 if (kex == "classical" and drop == "ch_seg2") else 1
    return d


def _gen_clean(lat: float, loss: float, drop: str, kex: str, arm: str, rng: random.Random) -> dict[str, Any]:
    d = _common(lat, drop, kex, arm)
    d["handshake_ns"] = int((lat * 1.25 + rng.gauss(0, 0.2)) * 1e6)
    return d


def _gen_n(lat: float, loss: float, drop: str, kex: str, arm: str, rng: random.Random) -> dict[str, Any]:
    d = _common(lat, drop, kex, arm)
    u = rng.random()
    tail = u < 0.25
    d.update(ch_tail_lost=tail, ch_lost_count=1 if tail else 0, sf_lost_count=0, syn_phase_loss=False,
             sf_tail_lost=False)
    exc = 0.0
    if tail:
        exc = {"base": 270.0, "tail_guard": 270.0, "tlp_floor_cs": 104.0, "rto_low": 104.0}.get(arm, 66.0) + lat
    d["handshake_ns"] = int((lat * 1.25 + exc + rng.gauss(0, 1)) * 1e6)
    return d


ARMS7 = ["base", "ack_hold", "tlp_floor_cs", "ack_hold_tlp_floor_cs", "tail_guard", "tail_guard_ack_hold", "rto_low"]


@pytest.fixture(scope="module")
def synthetic(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    d = tmp_path_factory.mktemp("overnight")
    base = {"latencies_ms": [20.0, 100.0], "jitter_ms": [0.0], "kex_configs": ["hybrid"], "warmup": 1}
    _write_db(d / "M.db", {**base, "losses_pct": [0.0], "kex_configs": ["classical", "hybrid"],
                           "drop_targets": ["none", "ch_seg1", "ch_seg2", "srv_tail"],
                           "recovery_arms": ["base", "ack_hold", "tlp_floor_cs", "ack_hold_tlp_floor_cs"],
                           "repetitions": 12, "waves": 2}, _gen_m)
    _write_db(d / "C.db", {**base, "losses_pct": [0.0], "recovery_arms": ARMS7, "repetitions": 160, "waves": 2},
              _gen_clean)
    ncfg = {**base, "losses_pct": [2.0, 5.0], "recovery_arms": ARMS7, "repetitions": 60, "waves": 3}
    _write_db(d / "N.db", ncfg, _gen_n, truncate_after=2 * 2 * 2 * 7 * 20 + 50)  # 2 full waves + 50 trials
    return {"M": d / "M.db", "C": d / "C.db", "N": d / "N.db", "dir": d}


def test_end_to_end_synthetic(synthetic: dict[str, Path]) -> None:
    mod = _load_script()
    M = mod.load_file("M", str(synthetic["M"]))
    C = mod.load_file("clean", str(synthetic["C"]))
    N = mod.load_file("N", str(synthetic["N"]))
    assert M.complete == [0, 1] and C.complete == [0, 1]
    assert N.complete == [0, 1] and N.partial_measured == 50
    assert all(r.wave in (0, 1) for r in N.analysed)
    md, J = mod.Analysis(M, C, N, B=300, seed=1).run()
    assert J["harness"]["M"]["pass"] and J["harness"]["N"]["pass"]
    assert [g["verdict"] for g in J["gatekeeping"]] == ["pass"] * 4
    assert J["safety"]["Q1"]["pass"] and J["safety"]["Q2"]["pass"]  # 0/318 per arm: upper bound 0.94 %
    assert J["safety"]["Q4"]["pass"]
    # Q3 as written ("withheld = 1 on every hybrid trial of A/AF/...") fails on forced ch_seg1, where the
    # first segment never arrives; the rule is applied verbatim and the head-loss sensitivity says why.
    q3 = J["safety"]["Q3"]
    assert q3["pass"] is False
    assert q3["rules"]["M: hybrid A/AF/GA/GAF: withheld = 1"]["violations_with_ch_head_lost"] == \
        q3["rules"]["M: hybrid A/AF/GA/GAF: withheld = 1"]["violations"] == 2 * 2 * 11
    assert set(q3["sensitivity_excluding_no_partial_ack_NOT_PREREGISTERED"].values()) == {0}
    assert J["failure_criteria"]["F2"]["applies"] is True
    assert "ch_head_lost = 1" in J["failure_criteria"]["F2"]["detail"]
    # S3 (AF == A on the PQ tail) holds by construction; S1 too
    assert J["secondary"]["S3"]["status"] == "pass" and J["secondary"]["S1"]["holm"]["reject"]
    # S9: GA (66) vs G (270) on tail-only
    assert J["secondary"]["S9"]["status"] == "pass"
    assert J["failure_criteria"]["F6"]["applies"] is False
    assert "P4" in md and "MEAN" in md


def test_end_to_end_missing_files_and_gate_stop(synthetic: dict[str, Path], tmp_path: Path) -> None:
    mod = _load_script()
    M = mod.load_file("M", str(synthetic["M"]))
    assert mod.load_file("N", str(tmp_path / "nope.db")) is None
    md, J = mod.Analysis(M, None, None, B=200, seed=1).run()
    gate = [g["verdict"] for g in J["gatekeeping"]]
    assert gate == ["pass", "pass", "not evaluable", "not reached"]
    assert J["secondary"]["S5"]["status"] == "not evaluable"
    assert J["secondary"]["S5"]["holm"]["p"] == 1.0
    assert "N missing" in md and "clean missing" in md


def test_cli_writes_json(synthetic: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    mod = _load_script()
    out = synthetic["dir"] / "out.json"
    assert mod.main(["--M", str(synthetic["M"]), "--json", str(out), "--B", "100"]) == 0
    J = json.loads(out.read_text())
    assert J["bootstrap_B"] == 100 and "primary" in J
    assert "# Overnight combined-interventions sweep" in capsys.readouterr().out


# ---- review fixes: P4 selection deviation, Q4 recorded default, Q3 rule scope, CLI run id / SyncTime --------


def test_p4_reports_failures_and_timeout_sensitivity(synthetic: dict[str, Path], tmp_path: Path) -> None:
    mod = _load_script()
    calls = {"n": 0}

    def gen(lat: float, loss: float, drop: str, kex: str, arm: str, rng: random.Random) -> dict[str, Any]:
        d = _gen_n(lat, loss, drop, kex, arm, rng)
        if arm == "ack_hold_tlp_floor_cs" and loss == 5.0 and lat == 20.0:
            calls["n"] += 1
            if 2 <= calls["n"] <= 7:  # six measured failures in wave 0 (rep 0 is the warm-up): < 0.5 % of the file
                d.update(success=False, handshake_ns=None, error_kind="timeout")
        return d

    ncfg = {"latencies_ms": [20.0, 100.0], "jitter_ms": [0.0], "kex_configs": ["hybrid"], "warmup": 1,
            "losses_pct": [2.0, 5.0], "recovery_arms": ARMS7, "repetitions": 60, "waves": 3, "trial_timeout_s": 20}
    _write_db(tmp_path / "Nf.db", ncfg, gen)
    C = mod.load_file("clean", str(synthetic["C"]))
    N = mod.load_file("N", str(tmp_path / "Nf.db"))
    md, J = mod.Analysis(None, C, N, B=200, seed=1).run()
    assert J["harness"]["N"]["pass"]
    p4 = J["primary"]["P4"]["components"][0]
    assert p4["failed_measured_per_cell"]["AF"]["20/5"] == [6, 60 * 1 - 1]
    assert p4["failed_measured_per_cell"]["B"]["20/5"][0] == 0
    sens = p4["sensitivity_failures_imputed_at_timeout"]
    assert sens["imputed_x"] == 6 and sens["imputed_y"] == 0
    assert sens["estimate"] > p4["estimate"] + 100  # six 20 s failures dominate the mean
    assert "DEVIATION" in p4["note"] and "DEVIATION from the pre-registration" in md
    assert J["p4_selection_deviation"]["AF"]["20/5"] == [6, 59]
    # S5/S6/S7 carry the same accounting
    assert "failed_measured_per_cell" in J["secondary"]["S7"]["components"][0]
    # P3: per-loss n visible; band: both cuts varied
    assert set(J["primary"]["P3"]["components"][0]["n_per_loss"]["AF"]) == {"2", "5"}
    assert "band_upper850" in J["metrics_N"]["cells"]["20/2.0/B"]


def test_recorded_default_us() -> None:
    mod = _load_script()
    assert mod.recorded_default_us(json.dumps({"recovery": {"default_us": 150000}})) == 150000
    assert mod.recorded_default_us(json.dumps({"recovery": {"default_us": None}})) is None
    assert mod.recorded_default_us(None) is None and mod.recorded_default_us("not json") is None


def test_q4_uses_recorded_default_and_q3_scope(tmp_path: Path) -> None:
    mod = _load_script()

    def gen(lat: float, loss: float, drop: str, kex: str, arm: str, rng: random.Random) -> dict[str, Any]:
        d = _gen_m(lat, loss, drop, kex, arm, rng)
        if arm == "tlp_floor_cs":  # restored to 200000, but the process recorded a 150000 default
            d["client_json"] = json.dumps({"recovery": {"default_us": 150000}})
        if arm == "ack_hold_tlp_floor_cs":  # restored to the recorded (non-200000) default: fine
            d["client_json"] = json.dumps({"recovery": {"default_us": 150000}})
            d["client_rto_min_restored_us"] = 150000
        if arm == "base" and kex == "hybrid" and drop == "ch_seg1":
            d["server_acks_withheld"] = 1  # a withhold where none is allowed; head lost, but that excuses nothing
        return d

    cfg = {"latencies_ms": [20.0, 100.0], "jitter_ms": [0.0], "kex_configs": ["classical", "hybrid"], "warmup": 1,
           "losses_pct": [0.0], "drop_targets": ["none", "ch_seg1", "ch_seg2", "srv_tail"],
           "recovery_arms": ["base", "ack_hold", "tlp_floor_cs", "ack_hold_tlp_floor_cs"], "repetitions": 12,
           "waves": 2}
    _write_db(tmp_path / "M.db", cfg, gen)
    a = mod.Analysis(mod.load_file("M", str(tmp_path / "M.db")), None, None, B=100, seed=1)
    _, J = a.run()
    q4 = J["safety"]["Q4"]["arms"]
    assert q4["M/F"]["violations"] == {"client not restored to its recorded default": 12 * 2 * 4 * 2 - 2 * 4 * 2}
    assert q4["M/AF"]["pass"] and q4["M/AF"]["default_not_recorded_compared_with_200000"] > 0  # server side
    rule = J["safety"]["Q3"]["rules"]["M: non-ack_hold arms: withheld = 0"]
    assert rule["violations"] == len(rule["unexplained_trial_ids"]) > 0
    assert a.q3_non_head["B"] == rule["violations"]


def test_cli_run_id_and_synctime(synthetic: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    mod = _load_script()
    out = synthetic["dir"] / "out2.json"
    assert mod.main(["--M", str(synthetic["M"]), "--run-id-M", "1", "--synctime", "M=0", "--json", str(out),
                     "--B", "50"]) == 0
    J = json.loads(out.read_text())
    assert J["inputs"]["M"]["run_id"] == 1 and J["inputs"]["M"]["run_id_explicit"] is True
    assert J["harness"]["M"]["checks"]["Q6_synctime_operator"]["pass"] is True
    capsys.readouterr()
    assert mod.main(["--M", str(synthetic["M"]), "--json", str(out), "--B", "50"]) == 0
    md = capsys.readouterr().out
    J = json.loads(out.read_text())
    assert J["harness"]["M"]["checks"]["Q6_synctime_operator"]["pass"] is None
    assert J["harness"]["M"]["pass"] and "Q6 incomplete for M" in md and "1 (latest)" in md
    assert mod.main(["--M", str(synthetic["M"]), "--synctime", "M=2", "--json", str(out), "--B", "50"]) == 0
    assert json.loads(out.read_text())["harness"]["M"]["pass"] is False
    with pytest.raises(SystemExit):
        mod.main(["--synctime", "X=1"])
