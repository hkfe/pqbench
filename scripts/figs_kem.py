import sys, math
from collections import defaultdict
import numpy as np, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
from pqbench.storage.repository import ResultRepository
from pqbench.codenames import codename_for
db,out=sys.argv[1],sys.argv[2]; SPLIT={1400,1360,1280}; MTUS=[1500,1450,1400,1360,1280]
M=["mtu","handshake_ns","tcp_connect_ns","client_tcpi_total_retrans","server_tcpi_total_retrans","netem_drops_c2s","netem_drops_s2c"]
with ResultRepository.open_read_only(db) as r: rows=r.fetch_metric_rows(1,M)
T=[]
for x in rows:
    v=x.values; T.append(dict(kex=x.kex_group,lat=x.latency_ms,loss=x.loss_pct,mtu=int(v["mtu"]),
      retx=int((v["client_tcpi_total_retrans"] or 0)>0 or (v["server_tcpi_total_retrans"] or 0)>0),
      tot=(v["handshake_ns"]+v["tcp_connect_ns"])/1e6,conn=v["tcp_connect_ns"]/1e6,c2s=v["netem_drops_c2s"] or 0,s2c=v["netem_drops_s2c"] or 0))
def wilson(k,n,z=1.96):
    p=k/n; d=1+z*z/n; c=p+z*z/(2*n); h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n)); return (c-h)/d,(c+h)/d
col={"classical":"#2a78d6","pq_only":"#1baf7a"}
# Figure A: MTU walk
fig,ax=plt.subplots(figsize=(7,4.2))
for i,kex in enumerate(("classical","pq_only")):
    ps,lo,hi=[],[],[]
    for m in MTUS:
        s=[t for t in T if t["kex"]==kex and t["mtu"]==m and t["loss"]>0]; k=sum(t["retx"] for t in s); n=len(s)
        a,b=wilson(k,n); ps.append(100*k/n); lo.append(100*(k/n-a)); hi.append(100*(b-k/n))
    x=np.arange(len(MTUS))+(i-0.5)*0.12
    ax.errorbar(x,ps,yerr=[lo,hi],marker="o",capsize=3,color=col[kex],label=f"{codename_for(kex).label} ({codename_for(kex).group_name})")
ax.axvspan(1.5,4.5,color="0.92",zorder=0); ax.text(3,ax.get_ylim()[1]*0.97,"ML-KEM ClientHello = 2 segments",ha="center",va="top",fontsize=9,color="0.35")
ax.set_xticks(range(len(MTUS))); ax.set_xticklabels([f"{m}\n(MSS {m-52})" for m in MTUS]); ax.set_xlabel("link MTU")
ax.set_ylabel("handshakes that retransmitted (%)"); ax.set_title("Retransmitting handshakes by MTU — lossy cells, RTT 20+100 ms pooled\n(Wilson 95 % CI; ECDSA cert fixed; 720 trials per point)",fontsize=10)
ax.legend(frameon=False,fontsize=9); ax.grid(axis="y",alpha=0.3); fig.tight_layout()
for ext in ("png","svg"): fig.savefig(f"{out}/fig7_mtu_walk.{ext}",dpi=160)
# Figure B: recovery excess, c2s-only drops, handshake phase
base=defaultdict(list)
for t in T:
    if not t["retx"]: base[(t["kex"],t["mtu"],t["lat"],t["loss"])].append(t["tot"])
med={k:np.median(v) for k,v in base.items()}; cmed={}
cb=defaultdict(list)
for t in T:
    if not t["retx"]: cb[(t["kex"],t["mtu"],t["lat"],t["loss"])].append(t["conn"])
cmed={k:np.median(v) for k,v in cb.items()}
fig,axes=plt.subplots(1,2,figsize=(10,4),sharey=False)
for ax,lat in zip(axes,(20,100)):
    for kex,s,lab,c,ls in (("classical",None,"Sparrow (all MTUs)",col["classical"],"-"),("pq_only",False,"Falcon, 1-segment ClientHello",col["pq_only"],"--"),("pq_only",True,"Falcon, 2-segment ClientHello",col["pq_only"],"-")):
        ex=[t["tot"]-med[(t["kex"],t["mtu"],t["lat"],t["loss"])] for t in T if t["retx"] and t["kex"]==kex and t["lat"]==lat and t["loss"]>0
            and (s is None or (t["mtu"] in SPLIT)==s) and t["c2s"]>0 and t["s2c"]==0 and t["conn"]-cmed[(t["kex"],t["mtu"],t["lat"],t["loss"])]<500]
        ax.hist(ex,bins=np.arange(0,601,12),histtype="step",lw=1.8,color=c,ls=ls,label=f"{lab} (n={len(ex)})")
    ax.set_title(f"RTT {lat} ms (measured ≈{24 if lat==20 else 105} ms)",fontsize=10); ax.set_xlabel("extra handshake time vs non-retransmitting median (ms)")
    ax.grid(alpha=0.3)
axes[0].set_ylabel("trials"); axes[1].legend(frameon=False,fontsize=8)
fig.suptitle("Recovery time when only client→server packets were lost (handshake phase)\nsplitting the ClientHello adds a fast (~1 RTT, RACK) mode beside the SRTT+max(2·RTT,200 ms) timer mode",fontsize=10)
fig.tight_layout()
for ext in ("png","svg"): fig.savefig(f"{out}/fig8_recovery_modes.{ext}",dpi=160)
print("ok")
