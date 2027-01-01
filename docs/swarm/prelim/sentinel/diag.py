import sys,glob,re,json,pathlib
sys.path.insert(0,"/home/helios.guest/pqbench/scripts/realnet")
import pcapmetrics as pm
d=sys.argv[1]
from collections import Counter
cnt=Counter()
for l in open(d+"/connections.jsonl"):
    r=json.loads(l)
    if "pcap" not in r or not r.get("ok"): 
        if r.get("cond")!="resolve": cnt[(r["cond"],"fail")]+=1
        continue
    m=pm.analyse(pathlib.Path(d)/r["pcap"],r["sport"])
    # first server pure ack after head
    tl=[x for x in m.timeline if x[1].startswith("S>C") and "SA" not in x[1].split()[1]]
    first=tl[0][1] if tl else ""
    a=re.search(r"ack=(\d+)",first)
    a=int(a.group(1)) if a else -1
    cls="head_missing" if a==0 else ("ok")
    cnt[(r["cond"],cls)]+=1
for k in sorted(cnt): print(k,cnt[k])
