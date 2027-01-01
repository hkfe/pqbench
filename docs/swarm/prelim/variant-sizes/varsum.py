import sqlite3, statistics as st, glob, os
D=os.path.expanduser('~/pqbench-data/prelim-var')
rows=[]
for tag in ['T0','T1b','T1','T2','T3']:
    c=sqlite3.connect(f'{D}/var-{tag}.db')
    q=c.execute("select configured_rtt_ms,loss_pct,coalesce(drop_target,'none'),recovery_arm,client_hello_bytes,ch_segments,drop_done,handshake_ns/1e6,ch_tail_lost from trials where is_warmup=0 and success=1").fetchall()
    base={}
    for r in q:
        if r[2]=='none' and r[1]==0: base.setdefault((r[0],r[3]),[]).append(r[7])
    cells={}
    for r in q: cells.setdefault((r[0],r[1],r[2],r[3]),[]).append(r)
    for k,v in sorted(cells.items()):
        hs=[x[7] for x in v]; b=st.median(base[(k[0],k[3])])
        segs=sorted(set(x[5] for x in v)); dd=sum((x[6] or 0) for x in v)
        tail=[x[7]-b for x in v if x[8]]
        rows.append((tag,v[0][4],k[0],k[1],k[2],k[3],len(v),segs,dd,round(st.median(hs)-b,1),round(st.mean(hs)-b,1),len(tail),round(st.median(tail),1) if tail else None))
print("| size | CH B | RTT | loss% | drop | arm | n | CH segs | drops done | median excess | mean excess | tail-lost n | tail-lost median excess |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in rows: print("| "+" | ".join(str(x) for x in r)+" |")
