"""Pre-registered analysis of browser.db (sweep-browser.yaml H0-H4). Read-only; numpy only.

Usage: .venv/bin/python scripts/analyse_browser.py <copy of browser.db>
"""
from __future__ import annotations

import math
import sys
from collections import defaultdict

import numpy as np

from pqbench.storage.repository import ResultRepository

DB = sys.argv[1]
KEX = ("classical", "hybrid", "pq_only")
NAME = {"classical": "normal browser (X25519)", "hybrid": "hybrid (X25519MLKEM768)", "pq_only": "pure ML-KEM-768"}
RNG = np.random.default_rng(20260922)
B = 10_000
METRICS = [
    "handshake_ns", "tcp_connect_ns", "client_tcpi_total_retrans", "server_tcpi_total_retrans",
    "netem_drops_c2s", "netem_drops_s2c", "dup_ack_count", "data_packet_count_c2s", "client_hello_bytes",
    "client_tcpi_snd_mss", "capture_ok", "client_tcpi_dsack_dups", "server_tcpi_dsack_dups", "syn_to_synack_ns",
]

with ResultRepository.open_read_only(DB) as repo:
    rows = repo.fetch_metric_rows(1, METRICS)
    verifs = repo.fetch_profile_verifications(1)
    run = repo.get_run(1)
print(f"run: {run.status}, notes: {run.notes[:120]}...")

T = []
for r in rows:
    v = r.values
    T.append(dict(kex=r.kex_group, lat=r.latency_ms, loss=r.loss_pct,
                  retx=int((v["client_tcpi_total_retrans"] or 0) > 0 or (v["server_tcpi_total_retrans"] or 0) > 0),
                  tot=(v["handshake_ns"] + v["tcp_connect_ns"]) / 1e6, conn=v["tcp_connect_ns"] / 1e6,
                  c2s=v["netem_drops_c2s"] or 0, s2c=v["netem_drops_s2c"] or 0, dup=v["dup_ack_count"],
                  segs=v["data_packet_count_c2s"], ch=v["client_hello_bytes"], mss=v["client_tcpi_snd_mss"],
                  cap=v["capture_ok"], dsack=(v["client_tcpi_dsack_dups"] or 0) + (v["server_tcpi_dsack_dups"] or 0)))
print(f"measured trials: {len(T)}")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - h) / d, (c + h) / d


# H0
clean = [t for t in T if t["loss"] == 0]
print(f"\nH0 clean link: {sum(t['retx'] for t in clean)} retransmitting of {len(clean)}; spurious (D-SACK) {sum(t['dsack'] for t in clean)}")

# H1
print("\nH1 ClientHello bytes, MSS and c2s data packets (0 % loss, captured):")
for kex in KEX:
    s = [t for t in clean if t["kex"] == kex and t["cap"]]
    print(f"   {NAME[kex]:26s} CH {sorted({t['ch'] for t in s})} B  MSS {sorted({t['mss'] for t in s})}"
          f"  c2s data pkts {sorted({t['segs'] for t in s})}  -> CH segments {sorted({math.ceil(t['ch']/t['mss']) for t in s})}")

# H2 / H3
lossy = [t for t in T if t["loss"] > 0]
rate = {}
print("\nRetransmitting handshakes, lossy cells pooled (RTT 20+100, loss 1/2/5 %):")
for kex in KEX:
    s = [t for t in lossy if t["kex"] == kex]; k = sum(t["retx"] for t in s); n = len(s); lo, hi = wilson(k, n)
    rate[kex] = (k, n)
    print(f"   {NAME[kex]:26s} {k:3d}/{n} = {100*k/n:5.2f} %  Wilson95 [{100*lo:.2f}, {100*hi:.2f}]")


def contrast(a: str, b: str, one_sided: bool) -> None:
    strata = defaultdict(lambda: defaultdict(list))
    for t in lossy:
        if t["kex"] in (a, b):
            strata[(t["lat"], t["loss"])][t["kex"]].append(t["retx"])
    boot = np.empty(B)
    for i in range(B):
        ka = na = kb = nb = 0
        for cell in strata.values():
            xa = np.asarray(cell[a]); xb = np.asarray(cell[b])
            ka += xa[RNG.integers(0, len(xa), len(xa))].sum(); na += len(xa)
            kb += xb[RNG.integers(0, len(xb), len(xb))].sum(); nb += len(xb)
        boot[i] = ka / na - kb / nb
    (ka, na), (kb, nb) = rate[a], rate[b]
    d = ka / na - kb / nb
    se = math.sqrt((ka / na) * (1 - ka / na) / na + (kb / nb) * (1 - kb / nb) / nb)
    ci = np.percentile(boot, [2.5, 97.5])
    p = float((boot <= 0).mean()) if one_sided else float(2 * min((boot <= 0).mean(), (boot >= 0).mean()))
    print(f"   {a} - {b}: {100*d:+.2f} pp, bootstrap 95% CI [{100*ci[0]:+.2f}, {100*ci[1]:+.2f}], z {d/se:.2f}, "
          f"{'one' if one_sided else 'two'}-sided P = {p:.4f}")


print("\nH2 PRIMARY (one-sided): hybrid > classical")
contrast("hybrid", "classical", True)
print("secondary: pure ML-KEM vs classical (one-sided), H3 hybrid vs pure ML-KEM (two-sided)")
contrast("pq_only", "classical", True)
contrast("hybrid", "pq_only", False)
print("\nBy loss and RTT (exploratory):")
for loss in (1, 2, 5):
    for lat in (20, 100):
        parts = []
        for kex in KEX:
            s = [t for t in lossy if t["kex"] == kex and t["loss"] == loss and t["lat"] == lat]
            parts.append(f"{kex} {100*np.mean([t['retx'] for t in s]):5.1f}%")
        print(f"   loss {loss}% RTT {lat:3d}: " + "  ".join(parts))

# H4
base = defaultdict(list)
for t in T:
    if not t["retx"]:
        base[(t["kex"], t["lat"], t["loss"])].append((t["tot"], t["conn"]))
med = {k: (float(np.median([x[0] for x in v])), float(np.median([x[1] for x in v]))) for k, v in base.items()}
print("\nH4 client->server-only losses, handshake phase: recovery excess modes (fast < 1.6*RTT_measured + 15 ms)")
for lat, rtt in ((20, 24), (100, 105)):
    for kex in KEX:
        sub = [t for t in lossy if t["retx"] and t["kex"] == kex and t["lat"] == lat and t["c2s"] > 0 and t["s2c"] == 0
               and t["conn"] - med[(t["kex"], t["lat"], t["loss"])][1] < 500]
        ex = np.array([t["tot"] - med[(t["kex"], t["lat"], t["loss"])][0] for t in sub])
        if not len(ex):
            print(f"   RTT {lat:3d} {kex:9s} n=0"); continue
        fast = ex < 1.6 * rtt + 15
        dup_fast = sum(1 for t, f in zip(sub, fast) if f and (t["dup"] or 0) > 0)
        dup_slow = sum(1 for t, f in zip(sub, fast) if not f and (t["dup"] or 0) > 0)
        print(f"   RTT {lat:3d} {kex:9s} n={len(ex):3d} fast={int(fast.sum()):3d} (p50 {np.median(ex[fast]) if fast.any() else float('nan'):6.1f} ms, "
              f"dup-ACK seen {dup_fast})  timer={int((~fast).sum()):3d} (p50 {np.median(ex[~fast]) if (~fast).any() else float('nan'):6.1f} ms, dup-ACK seen {dup_slow})")

print("\nHandshake time (connect+handshake), lossy cells, ms:")
for lat in (20, 100):
    for kex in KEX:
        x = np.array([t["tot"] for t in lossy if t["kex"] == kex and t["lat"] == lat])
        print(f"   RTT {lat:3d} {NAME[kex]:26s} n={len(x)} p50 {np.percentile(x,50):7.1f} p90 {np.percentile(x,90):7.1f} "
              f"p95 {np.percentile(x,95):7.1f} p99 {np.percentile(x,99):7.1f}")
d = np.array([v.rtt_median_ms - v.configured_rtt_ms for v in verifs])
print(f"\nEmulation: {len(verifs)} blocks, ok {sum(1 for v in verifs if v.ok)}; RTT delta median {np.median(d):+.2f} ms, range [{d.min():+.2f}, {d.max():+.2f}]")
