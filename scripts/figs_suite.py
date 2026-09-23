"""Headline figure for suite.db: retransmitting-handshake rate per key exchange (Wilson 95 % CI).

Usage: .venv/bin/python scripts/figs_suite.py <read-only copy of suite.db> <out dir>
"""
import math
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from pqbench.codenames import codename_for
from pqbench.storage.repository import ResultRepository

db, out = sys.argv[1], Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
ORDER = ("classical", "pq_only_512", "pq_only", "pq_only_1024", "hybrid", "hybrid_p256")
SEGS = {"classical": 1, "pq_only_512": 1, "pq_only": 2, "pq_only_1024": 2, "hybrid": 2, "hybrid_p256": 2}
with ResultRepository.open_read_only(db) as r:
    rows = r.fetch_metric_rows(1, ["client_tcpi_total_retrans", "server_tcpi_total_retrans", "client_hello_bytes"])
k = {x: 0 for x in ORDER}; n = {x: 0 for x in ORDER}; ch = {}
for row in rows:
    if row.loss_pct <= 0:
        continue
    v = row.values
    n[row.kex_group] += 1
    k[row.kex_group] += int((v["client_tcpi_total_retrans"] or 0) > 0 or (v["server_tcpi_total_retrans"] or 0) > 0)
    ch[row.kex_group] = v["client_hello_bytes"]


def wilson(kk, nn, z=1.96):
    p = kk / nn; d = 1 + z * z / nn; c = p + z * z / (2 * nn); h = z * math.sqrt(p * (1 - p) / nn + z * z / (4 * nn * nn))
    return (c - h) / d, (c + h) / d


fig, ax = plt.subplots(figsize=(8.5, 4.6))
for i, x in enumerate(ORDER):
    p = k[x] / n[x]; lo, hi = wilson(k[x], n[x]); c = codename_for(x)
    ax.bar(i, 100 * p, color=c.color_light, alpha=0.95 if SEGS[x] == 2 else 0.55, edgecolor="0.2", linewidth=0.6)
    ax.errorbar(i, 100 * p, yerr=[[100 * (p - lo)], [100 * (hi - p)]], color="0.15", capsize=4, lw=1.2)
    ax.text(i, 100 * hi + 0.35, f"{100*p:.1f} %", ha="center", fontsize=9)
ax.set_xticks(range(len(ORDER)))
ax.set_xticklabels([f"{codename_for(x).label}\n{codename_for(x).group_name}\n{ch[x]} B · {SEGS[x]} pkt" for x in ORDER], fontsize=8)
ax.set_ylabel("handshakes that retransmitted (%)")
ax.set_ylim(0, 18.5)
ax.set_title("Key-exchange suite: browser-size ClientHello at MTU 1500, loss 1-5 %/direction, RTT 20+100 ms\n"
             f"(Wilson 95 % CI; {n['classical']:,} lossy handshakes per key exchange; pale = hello fits one packet)", fontsize=9.5)
ax.grid(axis="y", alpha=0.3)
fig.tight_layout()
for ext in ("png", "svg"):
    fig.savefig(out / f"fig9_suite_retransmission.{ext}", dpi=170)
print("ok")
