import sys, math
from collections import defaultdict
import numpy as np
from pqbench.storage.repository import ResultRepository
SPLIT={1400,1360,1280}
M=["mtu","client_tcpi_total_retrans","server_tcpi_total_retrans","netem_drops_c2s","netem_drops_s2c","netem_pkts_c2s","netem_pkts_s2c","data_packet_count_c2s","data_packet_count_s2c","dup_ack_count","retransmit_count"]
with ResultRepository.open_read_only(sys.argv[1]) as repo: rows=repo.fetch_metric_rows(1,M)
T=[dict(kex=r.kex_group,lat=r.latency_ms,loss=r.loss_pct,**r.values) for r in rows]
for t in T: t["retx"]=int((t["client_tcpi_total_retrans"] or 0)>0 or (t["server_tcpi_total_retrans"] or 0)>0)
L=[t for t in T if t["loss"]>0]
def z2(k1,n1,k0,n0):
    p1,p0=k1/n1,k0/n0; return 100*(p1-p0), (p1-p0)/math.sqrt(p1*(1-p1)/n1+p0*(1-p0)/n0)
print("1) level gap Falcon - Sparrow (exploratory, not pre-registered):")
for name,sel in (("unsplit MTUs",lambda t:t["mtu"] not in SPLIT),("split MTUs",lambda t:t["mtu"] in SPLIT),("all MTUs",lambda t:True)):
    f=[t for t in L if t["kex"]=="pq_only" and sel(t)]; c=[t for t in L if t["kex"]=="classical" and sel(t)]
    d,z=z2(sum(t["retx"] for t in f),len(f),sum(t["retx"] for t in c),len(c)); print(f"   {name}: {d:+.2f} pp, z={z:.2f}")
print("   exposure — median netem packets per trial (lossy):")
for kex in ("classical","pq_only"):
    for s in (False,True):
        sub=[t for t in L if t["kex"]==kex and (t["mtu"] in SPLIT)==s]
        print(f"     {kex:9s} {'split  ' if s else 'unsplit'} c2s pkts {np.median([t['netem_pkts_c2s'] for t in sub]):.0f}  s2c pkts {np.median([t['netem_pkts_s2c'] for t in sub]):.0f}"
              f"  P(any c2s drop) {100*np.mean([t['netem_drops_c2s']>0 for t in sub]):.2f}%  P(any s2c drop) {100*np.mean([t['netem_drops_s2c']>0 for t in sub]):.2f}%")
print("2) dup_ack_count vs pcap retransmit_count, Falcon split, c2s-only drops:")
sub=[t for t in L if t["kex"]=="pq_only" and t["mtu"] in SPLIT and t["netem_drops_c2s"]>0 and t["netem_drops_s2c"]==0]
print(f"   n={len(sub)} dup_ack>0: {sum(1 for t in sub if (t['dup_ack_count'] or 0)>0)}  retx(kernel)>0: {sum(t['retx'] for t in sub)}")
print("3) Falcon c2s data packets at 0% loss by MTU:")
for mtu in (1500,1450,1400,1360,1280):
    c=defaultdict(int)
    for t in T:
        if t["kex"]=="pq_only" and t["loss"]==0 and t["mtu"]==mtu: c[t["data_packet_count_c2s"]]+=1
    print(f"   {mtu}: {dict(c)}")
