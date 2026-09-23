"""Pre-registered analysis of real.db (sweep-real.yaml H0-H4). Read-only; numpy only.

Usage: .venv/bin/python scripts/analyse_real.py <read-only copy of real.db>
"""
from __future__ import annotations

import itertools
import math
import sys
from collections import defaultdict

import numpy as np

from pqbench.codenames import codename_for
from pqbench.storage.repository import ResultRepository

DB = sys.argv[1]
ORDER = ("classical", "pq_only_512", "hybrid")
RNG = np.random.default_rng(20260924)
B = 20_000
METRICS = ["handshake_ns", "tcp_connect_ns", "client_tcpi_total_retrans", "server_tcpi_total_retrans",
           "netem_drops_c2s", "netem_drops_s2c", "dup_ack_count", "data_packet_count_c2s",
           "data_packet_count_s2c", "client_hello_bytes", "server_flight_bytes", "client_tcpi_snd_mss",
           "capture_ok", "client_tcpi_dsack_dups", "server_tcpi_dsack_dups"]


def label(k: str) -> str:
    c = codename_for(k)
    return f"{c.label} ({c.group_name})"


with ResultRepository.open_read_only(DB) as repo:
    rows = repo.fetch_metric_rows(1, METRICS)
    verifs = repo.fetch_profile_verifications(1)
T = []
for r in rows:
    v = r.values
    T.append(dict(kex=r.kex_group, lat=r.latency_ms, loss=r.loss_pct,
                  retx=int((v["client_tcpi_total_retrans"] or 0) > 0 or (v["server_tcpi_total_retrans"] or 0) > 0),
                  tot=(v["handshake_ns"] + v["tcp_connect_ns"]) / 1e6, conn=v["tcp_connect_ns"] / 1e6,
                  c2s=v["netem_drops_c2s"] or 0, s2c=v["netem_drops_s2c"] or 0, dup=v["dup_ack_count"],
                  c2s_pkts=v["data_packet_count_c2s"], s2c_pkts=v["data_packet_count_s2c"],
                  ch=v["client_hello_bytes"], sf=v["server_flight_bytes"], mss=v["client_tcpi_snd_mss"],
                  cap=v["capture_ok"], dsack=(v["client_tcpi_dsack_dups"] or 0) + (v["server_tcpi_dsack_dups"] or 0)))
print(f"measured trials: {len(T)}  ({', '.join(f'{k} {sum(1 for t in T if t['kex']==k)}' for k in ORDER)})")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - h) / d, (c + h) / d


clean = [t for t in T if t["loss"] == 0]
print(f"\nH0 clean link: {sum(t['retx'] for t in clean)} retransmitting of {len(clean)}; spurious D-SACK at 0 %: {sum(t['dsack'] for t in clean)}")
print("\nH1 sizes (0 % loss, captured): ClientHello / MSS / CH segments / c2s data pkts / server flight / s2c data pkts")
for k in ORDER:
    s = [t for t in clean if t["kex"] == k and t["cap"]]
    print(f"   {label(k):36s} CH {sorted({t['ch'] for t in s})}  MSS {sorted({t['mss'] for t in s})}  "
          f"seg {sorted({math.ceil(t['ch']/t['mss']) for t in s})}  c2s {sorted({t['c2s_pkts'] for t in s})}  "
          f"SF {sorted({t['sf'] for t in s})}  s2c {sorted({t['s2c_pkts'] for t in s})}")

lossy = [t for t in T if t["loss"] > 0]
strata = sorted({(t["lat"], t["loss"]) for t in lossy})
counts = {k: {s: [0, 0] for s in strata} for k in ORDER}
for t in lossy:
    c = counts[t["kex"]][(t["lat"], t["loss"])]; c[0] += t["retx"]; c[1] += 1
rate = {k: (sum(c[0] for c in counts[k].values()), sum(c[1] for c in counts[k].values())) for k in ORDER}
print("\nRetransmitting handshakes, lossy cells pooled (RTT 20+100 ms, loss 1/2/5 % per direction):")
for k in ORDER:
    kk, n = rate[k]; lo, hi = wilson(kk, n)
    print(f"   {label(k):36s} {kk:5d}/{n} = {100*kk/n:6.2f} %  Wilson95 [{100*lo:.2f}, {100*hi:.2f}]")


def boot_diff(a: str, b: str) -> np.ndarray:
    """Stratified parametric bootstrap of pooled rate(a) - rate(b): binomial resampling within each cell."""
    out = np.zeros(B)
    na = sum(counts[a][s][1] for s in strata); nb = sum(counts[b][s][1] for s in strata)
    ka = np.zeros(B); kb = np.zeros(B)
    for s in strata:
        (xa, ma), (xb, mb) = counts[a][s], counts[b][s]
        ka += RNG.binomial(ma, xa / ma, B); kb += RNG.binomial(mb, xb / mb, B)
    out = ka / na - kb / nb
    return out


def contrast(a: str, b: str, one_sided: bool) -> float:
    bs = boot_diff(a, b)
    (ka, na), (kb, nb) = rate[a], rate[b]
    d = ka / na - kb / nb
    se = math.sqrt((ka/na)*(1-ka/na)/na + (kb/nb)*(1-kb/nb)/nb)
    z = d / se
    p = 0.5 * math.erfc(z / math.sqrt(2)) if one_sided else math.erfc(abs(z) / math.sqrt(2))
    ci = np.percentile(bs, [2.5, 97.5])
    print(f"   {codename_for(a).label} - {codename_for(b).label}: {100*d:+.2f} pp, bootstrap 95% CI [{100*ci[0]:+.2f}, {100*ci[1]:+.2f}], "
          f"z {z:.2f}, {'one' if one_sided else 'two'}-sided P = {p:.2g}, ratio {(ka/na)/(kb/nb):.2f}x")
    return p


print("\nH2 PRIMARY (one-sided): hybrid (Chrome layout, 2-packet hello) > classical")
contrast("hybrid", "classical", True)
print("\nH3 (one-sided): hybrid > Kestrel -- both 3-packet server flights, so this is the ClientHello split")
contrast("hybrid", "pq_only_512", True)
print("\nExploratory: Kestrel - classical (server-side share; suite.db had +3.21 pp)")
contrast("pq_only_512", "classical", False)

with ResultRepository.open_read_only(DB) as repo:
    all_trials = repo.fetch_trials(1, include_warmup=False, only_success=False)
fails = defaultdict(lambda: defaultdict(int))
for t in all_trials:
    if not t.success:
        fails[t.kex_group][(t.latency_ms, t.loss_pct)] += 1
print("\nFailed measured trials (timeouts) by config and cell:")
for k in ORDER:
    print(f"   {codename_for(k).label:8s} {sum(fails[k].values()):3d}  " + ", ".join(f"RTT {a:g}/loss {b:g}%: {n}" for (a, b), n in sorted(fails[k].items())))
print("Sensitivity: rates with every failed lossy trial counted as retransmitting:")
for k in ORDER:
    kk, n = rate[k]; f = sum(v for (a, b), v in fails[k].items() if b > 0)
    print(f"   {codename_for(k).label:8s} {100*(kk+f)/(n+f):6.2f} % (was {100*kk/n:.2f} %, +{f} failures)")
(h, nh), (c, nc), (m, nm) = rate["hybrid"], rate["classical"], rate["pq_only_512"]
fh = sum(v for (a, b), v in fails["hybrid"].items() if b > 0); fc = sum(v for (a, b), v in fails["classical"].items() if b > 0); fm = sum(v for (a, b), v in fails["pq_only_512"].items() if b > 0)
print(f"   hybrid - classical {100*((h+fh)/(nh+fh)-(c+fc)/(nc+fc)):+.2f} pp; hybrid - Kestrel {100*((h+fh)/(nh+fh)-(m+fm)/(nm+fm)):+.2f} pp")

print("\nBy loss and RTT (exploratory; % retransmitting):")
print("   cell            " + "  ".join(f"{codename_for(k).label:>8s}" for k in ORDER))
for s in strata:
    print(f"   RTT {s[0]:3.0f} loss {s[1]:3.1f}%  " + "  ".join(f"{100*counts[k][s][0]/counts[k][s][1]:8.2f}" for k in ORDER))

base = defaultdict(list)
for t in T:
    if not t["retx"]:
        base[(t["kex"], t["lat"], t["loss"])].append((t["tot"], t["conn"]))
med = {key: (float(np.median([x[0] for x in v])), float(np.median([x[1] for x in v]))) for key, v in base.items()}
print("\nH4 client->server-only losses, handshake phase: fast (< 1.6*RTT_measured + 15 ms) vs timer mode")
for lat, rtt in ((20, 24), (100, 105)):
    for k in ORDER:
        sub = [t for t in lossy if t["retx"] and t["kex"] == k and t["lat"] == lat and t["c2s"] > 0 and t["s2c"] == 0
               and t["conn"] - med[(t["kex"], t["lat"], t["loss"])][1] < 500]
        ex = np.array([t["tot"] - med[(t["kex"], t["lat"], t["loss"])][0] for t in sub])
        fast = ex < 1.6 * rtt + 15
        dup_fast = sum(1 for t, f in zip(sub, fast) if f and (t["dup"] or 0) > 0)
        f50 = f"{np.median(ex[fast]):6.1f}" if fast.any() else "   n/a"
        s50 = f"{np.median(ex[~fast]):6.1f}" if (~fast).any() else "   n/a"
        print(f"   RTT {lat:3d} {codename_for(k).label:8s} n={len(ex):4d}  fast {int(fast.sum()):4d} ({100*fast.mean() if len(ex) else 0:4.1f} %, p50 {f50} ms, dup-ACK {dup_fast})"
              f"  timer {int((~fast).sum()):4d} (p50 {s50} ms)")

print("\nHandshake time (connect + handshake), lossy cells, ms:")
for lat in (20, 100):
    for k in ORDER:
        x = np.array([t["tot"] for t in lossy if t["kex"] == k and t["lat"] == lat])
        print(f"   RTT {lat:3d} {label(k):36s} n={len(x)} p50 {np.percentile(x,50):7.1f} p90 {np.percentile(x,90):7.1f} "
              f"p95 {np.percentile(x,95):7.1f} p99 {np.percentile(x,99):7.1f}")
d = np.array([v.rtt_median_ms - v.configured_rtt_ms for v in verifs])
print(f"\nEmulation: {len(verifs)} blocks, ok {sum(1 for v in verifs if v.ok)}; RTT delta median {np.median(d):+.2f} ms, range [{d.min():+.2f}, {d.max():+.2f}]")
