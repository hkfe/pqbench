"""Pre-registered analysis of kem.db (sweep-kem.yaml H0-H4). Read-only; numpy only."""
from __future__ import annotations

import json
import math
import sys
from collections import defaultdict

import numpy as np

from pqbench.storage.repository import ResultRepository

DB = sys.argv[1]
SPLIT = {1400, 1360, 1280}          # Falcon's 1372 B ClientHello needs 2 segments (MSS = MTU - 52)
UNSPLIT = {1500, 1450}
RNG = np.random.default_rng(20260922)
B = 10_000

METRICS = [
    "mtu", "handshake_ns", "tcp_connect_ns", "client_tcpi_total_retrans", "server_tcpi_total_retrans",
    "netem_drops_c2s", "netem_drops_s2c", "dup_ack_count", "data_packet_count_c2s", "client_hello_bytes",
    "client_tcpi_rtt_us", "syn_to_synack_ns", "capture_ok", "client_tcpi_dsack_dups", "server_tcpi_dsack_dups",
    "client_tcpi_snd_mss",
]

with ResultRepository.open_read_only(DB) as repo:
    rows = repo.fetch_metric_rows(1, METRICS)
    verifs = repo.fetch_profile_verifications(1)

T = []
for r in rows:
    v = r.values
    retx = int((v["client_tcpi_total_retrans"] or 0) > 0 or (v["server_tcpi_total_retrans"] or 0) > 0)
    T.append(dict(kex=r.kex_group, lat=r.latency_ms, loss=r.loss_pct, mtu=int(v["mtu"]), retx=retx,
                  hs=v["handshake_ns"] / 1e6, conn=v["tcp_connect_ns"] / 1e6,
                  c2s=v["netem_drops_c2s"] or 0, s2c=v["netem_drops_s2c"] or 0, dup=v["dup_ack_count"],
                  segs=v["data_packet_count_c2s"], ch=v["client_hello_bytes"], mss=v["client_tcpi_snd_mss"],
                  rtt=(v["client_tcpi_rtt_us"] or 0) / 1e3, syn=(v["syn_to_synack_ns"] or 0) / 1e6,
                  dsack=(v["client_tcpi_dsack_dups"] or 0) + (v["server_tcpi_dsack_dups"] or 0)))
print(f"measured trials: {len(T)}")
out: dict = {"n_measured": len(T)}

def rate(ts):
    n = len(ts); k = sum(t["retx"] for t in ts)
    return k, n, (k / n if n else float("nan"))

def wilson(k, n, z=1.96):
    if n == 0: return (float("nan"),) * 2
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)

# ---------------------------------------------------------------- H0 clean-link null
clean = defaultdict(lambda: [0, 0])
for t in T:
    if t["loss"] == 0:
        clean[(t["kex"], t["mtu"], t["lat"])][0] += t["retx"]; clean[(t["kex"], t["mtu"], t["lat"])][1] += 1
bad = {k: v for k, v in clean.items() if v[0]}
print("\nH0 clean-link null: cells", len(clean), "| cells with any retransmission:", len(bad), bad)
print("   dsack (spurious) total at 0% loss:", sum(t["dsack"] for t in T if t["loss"] == 0),
      "| all loss levels:", sum(t["dsack"] for t in T))
out["H0"] = {"cells": len(clean), "cells_with_retx": len(bad), "n": sum(v[1] for v in clean.values())}

# ---------------------------------------------------------------- H1 sizes and segments
print("\nH1 ClientHello bytes / c2s data packets (captured, 0% loss) by MTU:")
for mtu in (1500, 1450, 1400, 1360, 1280):
    line = [f"  MTU {mtu}:"]
    for kex in ("classical", "pq_only"):
        s = [t for t in T if t["mtu"] == mtu and t["kex"] == kex and t["loss"] == 0]
        line.append(f"{kex} CH {sorted({t['ch'] for t in s})} MSS {sorted({t['mss'] for t in s})} c2s pkts {sorted({t['segs'] for t in s})}")
    print("  ".join(line))

# ---------------------------------------------------------------- H2 primary: DiD on retransmitting-handshake rate
lossy = [t for t in T if t["loss"] > 0]
def cells(kex, mtus): return [t for t in lossy if t["kex"] == kex and t["mtu"] in mtus]
grp = {(k, s): cells(k, SPLIT if s else UNSPLIT) for k in ("classical", "pq_only") for s in (True, False)}
R = {key: rate(v) for key, v in grp.items()}
d_f = R[("pq_only", True)][2] - R[("pq_only", False)][2]
d_c = R[("classical", True)][2] - R[("classical", False)][2]
did = d_f - d_c
print("\nH2 retransmitting-handshake rate, lossy cells, pooled over RTT and loss:")
for key, (k, n, p) in R.items():
    lo, hi = wilson(k, n)
    print(f"   {key[0]:9s} {'split  ' if key[1] else 'unsplit'}  {k:4d}/{n:5d} = {100*p:6.2f} %  Wilson95 [{100*lo:.2f}, {100*hi:.2f}]")
print(f"   Falcon split-unsplit {100*d_f:+.2f} pp | Sparrow split-unsplit {100*d_c:+.2f} pp | DiD {100*did:+.2f} pp")

# (a) trial bootstrap, stratified by profile x kex (the pre-registered CI)
strata = defaultdict(list)
for t in lossy: strata[(t["kex"], t["mtu"], t["lat"], t["loss"])].append(t["retx"])
keys = list(strata); arrs = [np.array(strata[k]) for k in keys]
boot = np.empty(B)
for b in range(B):
    agg = defaultdict(lambda: [0, 0])
    for key, a in zip(keys, arrs):
        s = a[RNG.integers(0, len(a), len(a))]
        g = (key[0], key[1] in SPLIT); agg[g][0] += s.sum(); agg[g][1] += len(s)
    p = {g: agg[g][0] / agg[g][1] for g in agg}
    boot[b] = (p[("pq_only", True)] - p[("pq_only", False)]) - (p[("classical", True)] - p[("classical", False)])
ci = np.percentile(boot, [2.5, 97.5]); p_one = float((boot <= 0).mean())
print(f"   trial bootstrap (B={B}, stratified by cell): DiD 95% CI [{100*ci[0]:+.2f}, {100*ci[1]:+.2f}] pp, one-sided P(DiD<=0) = {p_one:.4f}")

# analytic unpooled SE
se = math.sqrt(sum(p * (1 - p) / n for (_, n, p) in R.values()))
z = did / se
print(f"   analytic unpooled: SE {100*se:.2f} pp, z = {z:.2f}")

# (b) block-level robustness: per netem block, Falcon rate - Sparrow rate (within-block contrast cancels drift)
blocks = defaultdict(lambda: {"classical": [0, 0], "pq_only": [0, 0]})
for t in lossy:
    b_ = blocks[(t["mtu"], t["lat"], t["loss"])][t["kex"]]; b_[0] += t["retx"]; b_[1] += 1
bd = {True: [], False: []}
for (mtu, lat, loss), v in blocks.items():
    bd[mtu in SPLIT].append(v["pq_only"][0] / v["pq_only"][1] - v["classical"][0] / v["classical"][1])
a_s, a_u = np.array(bd[True]), np.array(bd[False])
bb = np.array([RNG.choice(a_s, len(a_s)).mean() - RNG.choice(a_u, len(a_u)).mean() for _ in range(B)])
bci = np.percentile(bb, [2.5, 97.5])
print(f"   block-level: mean(Falcon-Sparrow) split blocks {100*a_s.mean():+.2f} pp (n={len(a_s)}), unsplit {100*a_u.mean():+.2f} pp (n={len(a_u)});"
      f" difference {100*(a_s.mean()-a_u.mean()):+.2f} pp, block-bootstrap 95% CI [{100*bci[0]:+.2f}, {100*bci[1]:+.2f}], P(<=0) = {(bb<=0).mean():.4f}")
out["H2"] = {"rates": {f"{k[0]}|{'split' if k[1] else 'unsplit'}": {"k": v[0], "n": v[1], "p": v[2]} for k, v in R.items()},
             "did_pp": 100 * did, "boot_ci_pp": [100 * ci[0], 100 * ci[1]], "p_one_sided": p_one, "z_unpooled": z,
             "block_diff_pp": 100 * (a_s.mean() - a_u.mean()), "block_ci_pp": [100 * bci[0], 100 * bci[1]],
             "block_p": float((bb <= 0).mean())}

# ---------------------------------------------------------------- per-MTU walk, per loss, per RTT
print("\nPer-MTU retransmitting-handshake rate (lossy cells):")
for mtu in (1500, 1450, 1400, 1360, 1280):
    parts = []
    for kex in ("classical", "pq_only"):
        k, n, p = rate([t for t in lossy if t["kex"] == kex and t["mtu"] == mtu]); lo, hi = wilson(k, n)
        parts.append(f"{kex} {100*p:5.2f} % [{100*lo:.1f},{100*hi:.1f}] ({k}/{n})")
    print(f"   MTU {mtu}{' (split)' if mtu in SPLIT else '        '}  " + "   ".join(parts))
print("\nDiD by loss level and by RTT (pp):")
for dim, vals in (("loss", (0.5, 1, 2, 5)), ("lat", (20, 100))):
    for val in vals:
        sub = [t for t in lossy if t[dim] == val]
        rr = {(k, s): rate([t for t in sub if t["kex"] == k and (t["mtu"] in SPLIT) == s])[2] for k in ("classical", "pq_only") for s in (True, False)}
        dd = (rr[("pq_only", True)] - rr[("pq_only", False)]) - (rr[("classical", True)] - rr[("classical", False)])
        print(f"   {dim}={val}: Falcon {100*(rr[('pq_only',True)]-rr[('pq_only',False)]):+.2f}  Sparrow {100*(rr[('classical',True)]-rr[('classical',False)]):+.2f}  DiD {100*dd:+.2f}")

# ---------------------------------------------------------------- H3 placebo
k1, n1, p1 = R[("classical", True)]; k0, n0, p0 = R[("classical", False)]
zc = (p1 - p0) / math.sqrt(p1 * (1 - p1) / n1 + p0 * (1 - p0) / n0)
print(f"\nH3 placebo Sparrow split-unsplit {100*(p1-p0):+.2f} pp, z = {zc:.2f} (two-sided)")
out["H3"] = {"diff_pp": 100 * (p1 - p0), "z": zc}

# ---------------------------------------------------------------- H4 mechanism
# excess time over the block x kex median of non-retransmitting trials (connect + handshake)
base = defaultdict(list)
for t in T:
    if not t["retx"]: base[(t["kex"], t["mtu"], t["lat"], t["loss"])].append(t["conn"] + t["hs"])
med = {k: float(np.median(v)) for k, v in base.items()}
for t in T:
    t["excess"] = t["conn"] + t["hs"] - med.get((t["kex"], t["mtu"], t["lat"], t["loss"]), float("nan"))
print("\nH4 mechanism — recovery excess (ms) of retransmitting trials whose ONLY drops were client->server,"
      " excluding SYN-phase (connect excess > 500 ms):")
bins = [0, 0.5, 1.6, 2.6, 5, 1e9]  # in RTT multiples, applied as excess/RTT; plus absolute RTO mode below
for lat in (20, 100):
    for kex in ("classical", "pq_only"):
        for s in (False, True):
            sub = [t for t in lossy if t["retx"] and t["kex"] == kex and t["lat"] == lat and (t["mtu"] in SPLIT) == s
                   and t["c2s"] > 0 and t["s2c"] == 0 and (t["conn"] - med.get((t["kex"], t["mtu"], t["lat"], t["loss"]), 0)) < 500]
            ex = np.array([t["excess"] for t in sub])
            if len(ex) == 0:
                print(f"   RTT {lat:3d} {kex:9s} {'split  ' if s else 'unsplit'}  n=0"); continue
            fast = int((ex < 1.6 * lat + 15).sum()); rto = int(((ex >= 150) & (ex < 600)).sum())
            print(f"   RTT {lat:3d} {kex:9s} {'split  ' if s else 'unsplit'}  n={len(ex):3d}  p25/p50/p75 = "
                  f"{np.percentile(ex,25):6.1f}/{np.percentile(ex,50):6.1f}/{np.percentile(ex,75):6.1f} ms   "
                  f"fast(<1.6 RTT+15ms)={fast}  RTO-mode(150-600ms)={rto}")

print("\nDup-ACK response by drop direction (captured lossy trials with exactly one direction dropped):")
for kex in ("classical", "pq_only"):
    for name, cond in (("c2s-only", lambda t: t["c2s"] > 0 and t["s2c"] == 0), ("s2c-only", lambda t: t["s2c"] > 0 and t["c2s"] == 0)):
        sub = [t for t in lossy if t["kex"] == kex and cond(t) and t["dup"] is not None]
        k = sum(1 for t in sub if t["dup"] > 0)
        print(f"   {kex:9s} {name}: {k}/{len(sub)} saw a dup-ACK")

# ---------------------------------------------------------------- latency percentiles, against measured RTT
print("\nHandshake time (connect+handshake) percentiles, lossy cells, ms — and per-trial measured RTT:")
for lat in (20, 100):
    for kex in ("classical", "pq_only"):
        for s in (False, True):
            sub = [t for t in lossy if t["kex"] == kex and t["lat"] == lat and (t["mtu"] in SPLIT) == s]
            x = np.array([t["conn"] + t["hs"] for t in sub]); r = np.array([t["syn"] for t in sub if t["syn"]])
            print(f"   RTT {lat:3d} {kex:9s} {'split  ' if s else 'unsplit'} n={len(x):4d}  p50 {np.percentile(x,50):7.1f}"
                  f"  p90 {np.percentile(x,90):7.1f}  p95 {np.percentile(x,95):7.1f}  p99 {np.percentile(x,99):7.1f}"
                  f"   SYN->SYNACK p50 {np.median(r):6.1f}")

# ---------------------------------------------------------------- emulation
d = np.array([v.rtt_median_ms - v.configured_rtt_ms for v in verifs])
print(f"\nEmulation: {len(verifs)} blocks, ok {sum(1 for v in verifs if v.ok)}; median delta {np.median(d):+.2f} ms, range [{d.min():+.2f}, {d.max():+.2f}]")
for lat in (20, 100):
    dd = np.array([v.rtt_median_ms - v.configured_rtt_ms for v in verifs if v.configured_rtt_ms == lat])
    print(f"   RTT {lat}: median delta {np.median(dd):+.2f} ms, range [{dd.min():+.2f}, {dd.max():+.2f}]")
print("\nJSON:", json.dumps(out, default=float))
