#!/usr/bin/env python3
"""FROZEN analysis of the real-server test of ack_hold2 (docs/swarm/PREREG-DEVBOX-REALSERVER.md).

Frozen before any data were collected: changing this file after the pre-registration PR is a
deviation, which must be reported as one.

    python3 scripts/realserver/analyse_realserver.py --client-dir CLIENT --server-jsonl server.jsonl --out OUT

CLIENT holds rs_client.py's connections.jsonl and pcap/; server.jsonl is rs_serve.py's log. It writes
OUT/summary.csv (one row per connection), OUT/analysis.md (the pre-registered verdicts and the
descriptives) and OUT/timelines.txt (example packet timelines).
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "realnet"))

import pcapmetrics  # noqa: E402

ARMS = ("base", "ack_hold2")
CONDS = ("D", "C")
BLOCK_SIZE = 20                # 10 D + 10 C per block
SEED = 20270101
B = 10_000                     # bootstrap resamples
ALPHA = 0.05
H2_MARGIN_MS = 50.0            # H2: penalty <= 2 * RTT + 50 ms
H3_MARGIN_MS = 2.0             # H3: |control median difference| < 2 ms (TOST)
M_SHARE = 0.90                 # manipulation checks
IMMEDIATE_NS = 10_000_000      # a server partial ACK <= 10 ms after the head arrived is "immediate"
JOIN_WINDOW_S = 0.3


# ------------------------------------------------------------------ loading and joining

def complete_blocks(recs: list[dict]) -> list[dict]:
    """Per block number keep the LAST run (idx restarting at 0 starts a run) if it is complete."""
    by_block: dict[int, list[list[dict]]] = {}
    for r in recs:
        runs = by_block.setdefault(r["block"], [])
        if not runs or r["idx"] == 0 and runs[-1]:
            runs.append([])
        runs[-1].append(r)
    out = []
    for b in sorted(by_block):
        last = by_block[b][-1]
        if len(last) == BLOCK_SIZE:
            out.extend(last)
    return out


def accept_time(s: dict) -> float:
    """Wall-clock time the server accepted the connection (pqbench-core's epoch is wall-clock ns)."""
    ts = (s.get("server") or {}).get("timestamps") or {}
    if ts.get("epoch_start_ns") and ts.get("accept_ns") is not None:
        return (ts["epoch_start_ns"] + ts["accept_ns"]) / 1e9
    return s["t_exit"]


def join(client: list[dict], server: list[dict]) -> dict[int, dict]:
    """client index -> server record. The Mac NAT rewrites ports, so the join is by time: server
    accept time vs client connect time. Their difference is ~1 RTT plus the clock offset between the
    machines; it is estimated as the mode of all pairwise differences within +-60 s (20 ms bins),
    refined to the median of the differences within 0.1 s of it (robust to client trials that never
    reached the server). Each client connection then takes the nearest unused server record within
    JOIN_WINDOW_S of that offset."""
    if not client or not server:
        return {}
    ct = np.array([c["t_wall"] for c in client])
    st_ = np.array([accept_time(s) for s in server])
    diffs = (st_[None, :] - ct[:, None]).ravel()
    diffs = diffs[np.abs(diffs) <= 60]
    if not len(diffs):
        return {}
    bins = np.round(diffs / 0.02).astype(int)
    vals, counts = np.unique(bins, return_counts=True)
    mode = vals[np.argmax(counts)] * 0.02
    offset = float(np.median(diffs[np.abs(diffs - mode) <= 0.1]))
    used: set[int] = set()
    out: dict[int, dict] = {}
    s_times = st_ - offset
    for i in sorted(range(len(client)), key=lambda i: client[i]["t_wall"]):
        d = np.abs(s_times - client[i]["t_wall"])
        for j in np.argsort(d):
            if d[j] > JOIN_WINDOW_S:
                break
            if int(j) not in used:
                used.add(int(j))
                out[i] = server[int(j)]
                break
    return out


def mechanism(kdelta: dict) -> str:
    if kdelta.get("TCPTimeouts", 0) >= 1:
        return "RTO"
    if kdelta.get("TCPLossProbes", 0) >= 1:
        return "TLP"
    return "none"


def build_rows(client_dir: Path, server_jsonl: Path) -> tuple[list[dict], dict[int, list]]:
    recs = [json.loads(line) for line in (client_dir / "connections.jsonl").read_text().splitlines() if line.strip()]
    n_raw = len(recs)
    recs = complete_blocks(recs)
    server = [json.loads(line) for line in server_jsonl.read_text().splitlines() if line.strip()]
    joined = join(recs, server)
    rows, timelines = [], {}
    for i, r in enumerate(recs):
        m = pcapmetrics.analyse(client_dir / r["pcap"], r["sport"])
        s = joined.get(i)
        st = s["stats"] if s else {}
        row = {
            "block": r["block"], "idx": r["idx"], "arm": r["arm"], "cond": r["cond"], "sport": r["sport"],
            "t_wall": r["t_wall"], "client_ok": r["ok"], "client_error": r["error"] or "",
            "rn_drops": r["bpf"].get("drops_done", 0),
            "rtt_ms": m.rtt_ms, "srv_mss": m.srv_mss, "ch_len": m.ch_len, "seg1_len": m.seg1_len,
            "ch_segments": m.ch_segments, "partial_ack": m.partial_ack, "partial_ack_ms": m.partial_ack_ms,
            "tail_first_seen_ms": m.tail_first_seen_ms, "tail_tx_count": m.tail_tx_count, "sh_ms": m.sh_ms,
            "group": m.group, "pcap_reason": m.reason, "client_retx_segs": m.client_retx_segs,
            "tlp": r["kdelta"].get("TCPLossProbes", 0), "rto": r["kdelta"].get("TCPTimeouts", 0),
            "mechanism": mechanism(r["kdelta"]),
            "joined": s is not None,
            "srv_ack_hold": s["cfg"]["ack_hold"] if s else None,
            "srv_fresh_ms": s["cfg"]["fresh_ms"] if s else None,
            "srv_ch_records_seen": st.get("ch_records_seen"), "srv_partial_acks_seen": st.get("partial_acks_seen"),
            "srv_first_partial_ack_us": (st["first_partial_ack_ns"] / 1e3) if st.get("partial_acks_seen") else None,
            "srv_acks_withheld": st.get("acks_withheld"), "srv_acks_passed_partial": st.get("acks_passed_partial"),
            "srv_hold_expired": st.get("hold_expired"), "srv_ok": (s["server"].get("success") if s else None),
        }
        row["status"] = classify(row)
        row["outcome_ms"] = outcome(row)
        rows.append(row)
        timelines[i] = m.timeline
    rows_meta = {"n_raw": n_raw, "n_complete_blocks": len(recs) // BLOCK_SIZE, "n_server": len(server),
                 "n_joined": len(joined)}
    build_rows.meta = rows_meta  # type: ignore[attr-defined]
    return rows, timelines


def classify(row: dict) -> str:
    """valid, or the pre-registered exclusion reason."""
    if row["pcap_reason"] in ("empty_pcap", "no_syn", "no_synack"):
        return "excl_path"
    if row["joined"] and bool(row["srv_ack_hold"]) != (row["arm"] == "ack_hold2"):
        return "excl_arm_mismatch"
    if row["ch_segments"] != 2:
        return "excl_not_2_segments"
    if (row["cond"] == "D") != (row["rn_drops"] == 1) or row["rn_drops"] > 1:
        return "excl_drop_manipulation"
    return "valid"


def outcome(row: dict) -> float | None:
    """Time from the first ClientHello segment to the ServerHello (ms); a valid trial that never got
    a ServerHello is a failure, ranked worst (+inf)."""
    if row["status"] != "valid":
        return None
    return float(row["sh_ms"]) if row["sh_ms"] is not None else math.inf


# ------------------------------------------------------------------ statistics

def med(x: np.ndarray) -> float:
    return float(np.median(x)) if len(x) else math.nan


def boot_medians(x: np.ndarray, rng: np.random.Generator) -> np.ndarray:
    idx = rng.integers(0, len(x), size=(B, len(x)))
    return np.median(x[idx], axis=1)


def tests(cells: dict[tuple[str, str], np.ndarray], rtt_all: np.ndarray) -> dict:
    rng = np.random.default_rng(SEED)
    bD, aD, bC, aC = cells[("base", "D")], cells[("ack_hold2", "D")], cells[("base", "C")], cells[("ack_hold2", "C")]
    res: dict = {}
    # H1: median drop-case time to ServerHello, ack_hold2 < base (one-sided, alpha 0.05)
    d1 = boot_medians(aD, rng) - boot_medians(bD, rng)
    res["H1"] = {"estimate": med(aD) - med(bD), "upper95": float(np.quantile(d1, 1 - ALPHA))}
    res["H1"]["pass"] = res["H1"]["upper95"] < 0
    # H2: ack_hold2 drop penalty over its own control <= 2 * median RTT + 50 ms
    d2 = boot_medians(aD, rng) - boot_medians(aC, rng) - 2 * boot_medians(rtt_all, rng)
    res["H2"] = {"penalty": med(aD) - med(aC), "rtt": med(rtt_all),
                 "estimate": med(aD) - med(aC) - 2 * med(rtt_all), "upper95": float(np.quantile(d2, 1 - ALPHA))}
    res["H2"]["pass"] = res["H2"]["upper95"] <= H2_MARGIN_MS
    # H3: control medians equivalent within +-2 ms (TOST = the 90 % interval inside the margin)
    d3 = boot_medians(aC, rng) - boot_medians(bC, rng)
    lo, hi = float(np.quantile(d3, ALPHA)), float(np.quantile(d3, 1 - ALPHA))
    res["H3"] = {"estimate": med(aC) - med(bC), "lo90": lo, "hi90": hi,
                 "pass": -H3_MARGIN_MS < lo and hi < H3_MARGIN_MS}
    # fixed sequence: a hypothesis is confirmatory only if every earlier one passed
    gate = True
    for h in ("H1", "H2", "H3"):
        res[h]["tested"] = gate
        res[h]["verdict"] = ("PASS" if res[h]["pass"] else "FAIL") if gate else "NOT TESTED (sequence stopped)"
        gate = gate and res[h]["pass"]
    return res


def manipulation(valid: list[dict]) -> dict:
    aD = [r for r in valid if r["arm"] == "ack_hold2" and r["cond"] == "D"]
    bD = [r for r in valid if r["arm"] == "base" and r["cond"] == "D"]
    m1 = sum(1 for r in aD if r["joined"] and (r["srv_acks_withheld"] or 0) >= 1)
    m2 = sum(1 for r in bD if r["joined"] and r["partial_ack"] and (r["srv_partial_acks_seen"] or 0) >= 1
             and r["srv_first_partial_ack_us"] is not None and r["srv_first_partial_ack_us"] * 1e3 <= IMMEDIATE_NS)
    return {"M1": (m1, len(aD), m1 / len(aD) if aD else math.nan),
            "M2": (m2, len(bD), m2 / len(bD) if bD else math.nan)}


# ------------------------------------------------------------------ report

def q(x: list[float], p: float) -> float:
    return float(np.quantile(np.array(x), p)) if x else math.nan


def fmt(x: float | None, nd: int = 1) -> str:
    if x is None or (isinstance(x, float) and math.isnan(x)):
        return "n/a"
    return "inf" if math.isinf(x) else f"{x:.{nd}f}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--client-dir", type=Path, required=True)
    ap.add_argument("--server-jsonl", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rows, timelines = build_rows(a.client_dir, a.server_jsonl)
    meta = build_rows.meta  # type: ignore[attr-defined]
    with (a.out / "summary.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    valid = [r for r in rows if r["status"] == "valid"]
    cells = {(arm, c): np.array([r["outcome_ms"] for r in valid if r["arm"] == arm and r["cond"] == c])
             for arm in ARMS for c in CONDS}
    rtt_all = np.array([r["rtt_ms"] for r in valid])
    t = tests(cells, rtt_all)
    man = manipulation(valid)
    m_ok = all(v[2] >= M_SHARE for v in man.values())

    L: list[str] = []
    L.append("# Real-server test of ack_hold2: frozen analysis output\n")
    L.append("Real Azure server (NixOS, kernel 6.12), over a Tailscale WireGuard tunnel via a DERP relay, "
             "MTU 1280; one client vantage point (home network, Ireland; Linux 7.0 VM).\n")
    L.append(f"Connections logged {meta['n_raw']}; in complete blocks {len(rows)} ({meta['n_complete_blocks']} "
             f"blocks); server records {meta['n_server']}; joined {meta['n_joined']}.\n")
    st: dict[str, int] = {}
    for r in rows:
        st[r["status"]] = st.get(r["status"], 0) + 1
    L.append("Status counts: " + ", ".join(f"{k} {v}" for k, v in sorted(st.items())) + "\n")
    L.append("## Manipulation checks\n")
    L.append(f"- M1 (server withheld on ack_hold2 drop trials): {man['M1'][0]}/{man['M1'][1]} = "
             f"{man['M1'][2]:.1%} (need >= 90 %): **{'PASS' if man['M1'][2] >= M_SHARE else 'FAIL'}**")
    L.append(f"- M2 (base drop trials with an immediate partial ACK that reached the client): {man['M2'][0]}/"
             f"{man['M2'][1]} = {man['M2'][2]:.1%} (need >= 90 %): **{'PASS' if man['M2'][2] >= M_SHARE else 'FAIL'}**")
    if not m_ok:
        L.append("- A manipulation check failed: the verdicts below are reported as pre-registered but do not test the "
                 "mechanism.")
    L.append("\n## Pre-registered hypotheses (fixed sequence H1 -> H2 -> H3, each at alpha 0.05)\n")
    h1, h2, h3 = t["H1"], t["H2"], t["H3"]
    L.append("| test | claim | estimate | bound | verdict |\n|---|---|---|---|---|")
    L.append(f"| H1 | drop: median time-to-ServerHello ack_hold2 < base | {fmt(h1['estimate'])} ms | one-sided 95 % "
             f"upper {fmt(h1['upper95'])} ms < 0 | **{h1['verdict']}** |")
    L.append(f"| H2 | ack_hold2 drop penalty <= 2 RTT + 50 ms | penalty {fmt(h2['penalty'])} ms, 2 RTT "
             f"{fmt(2 * h2['rtt'])} ms, excess {fmt(h2['estimate'])} ms | one-sided 95 % upper {fmt(h2['upper95'])} "
             f"ms <= 50 | **{h2['verdict']}** |")
    L.append(f"| H3 | control: ack_hold2 within +-2 ms of base (TOST) | {fmt(h3['estimate'], 2)} ms | 90 % "
             f"[{fmt(h3['lo90'], 2)}, {fmt(h3['hi90'], 2)}] inside (-2, 2) | **{h3['verdict']}** |")
    L.append("\n## Descriptives (valid trials)\n")
    L.append("| arm | cond | n | failures | median | p10 | p90 | partial ACK at client | partial ACK - RTT (median) "
             "| server withheld | TLP / RTO / none | tail resend (median, ms after head) | tail resend - 2 RTT "
             "(median) |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for arm in ARMS:
        for c in CONDS:
            rs = [r for r in valid if r["arm"] == arm and r["cond"] == c]
            if not rs:
                continue
            x = [r["outcome_ms"] for r in rs]
            pa = [r for r in rs if r["partial_ack"]]
            pa_lag = [r["partial_ack_ms"] - r["rtt_ms"] for r in pa]
            held = sum(1 for r in rs if (r["srv_acks_withheld"] or 0) >= 1)
            mech = {k: sum(1 for r in rs if r["mechanism"] == k) for k in ("TLP", "RTO", "none")}
            tail = [r["tail_first_seen_ms"] for r in rs if c == "D" and r["tail_first_seen_ms"] is not None]
            tail_x = [r["tail_first_seen_ms"] - 2 * r["rtt_ms"] for r in rs
                      if c == "D" and r["tail_first_seen_ms"] is not None]
            L.append(f"| {arm} | {c} | {len(rs)} | {sum(1 for v in x if math.isinf(v))} | {fmt(q(x, .5))} | "
                     f"{fmt(q(x, .1))} | {fmt(q(x, .9))} | {len(pa)}/{len(rs)} | {fmt(q(pa_lag, .5))} | "
                     f"{held}/{len(rs)} | {mech['TLP']} / {mech['RTO']} / {mech['none']} | "
                     f"{fmt(q(tail, .5)) if tail else '-'} | {fmt(q(tail_x, .5)) if tail_x else '-'} |")
    L.append(f"\nMedian RTT (SYN -> SYN-ACK at the client, all valid trials): {fmt(med(rtt_all))} ms "
             f"(p10 {fmt(q(list(rtt_all), .1))}, p90 {fmt(q(list(rtt_all), .9))}).")
    segs = sorted({(r['ch_len'], r['seg1_len'], r['srv_mss']) for r in valid})
    L.append(f"ClientHello record / first segment / server MSS combinations: {segs}.")
    (a.out / "analysis.md").write_text("\n".join(L) + "\n")

    # example timelines: per arm, the drop trial nearest its cell median, and one control
    T: list[str] = []
    for arm in ARMS:
        for c in CONDS:
            idx = [i for i, r in enumerate(rows) if r["status"] == "valid" and r["arm"] == arm and r["cond"] == c]
            if not idx:
                continue
            m_ = med(cells[(arm, c)])
            i = min(idx, key=lambda k: abs(rows[k]["outcome_ms"] - m_))
            r = rows[i]
            T.append(f"== {arm} {c} block {r['block']} idx {r['idx']} sport {r['sport']}: RTT {fmt(r['rtt_ms'])} ms, "
                     f"ServerHello {fmt(r['sh_ms'])} ms after the first ClientHello segment, server withheld "
                     f"{r['srv_acks_withheld']}, {r['mechanism']}")
            T.extend(f"  {ts:9.2f} ms  {desc}" for ts, desc in timelines[i][:16])
            T.append("")
    (a.out / "timelines.txt").write_text("\n".join(T))
    print((a.out / "analysis.md").read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
