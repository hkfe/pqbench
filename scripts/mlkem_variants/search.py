# Systematic search: k=3 (and k=2) variants, minimise ek subject to log2 fail <= thresholds.
import sys, json, math, itertools
sys.path.insert(0,'/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/toolkit'); import mlkem_calc as M
res=[]; seccache={}
for k in (3,2):
  for q in (3329,2048,1153,1024,769,512,257):
    bits=math.ceil(math.log2(q))
    for e1,e2 in ((2,2),(1,1),(1,2),(3,3) if k==2 else (2,1)):
      for dt in [None]+[d for d in (11,10,9,8,7) if d<bits]:
        for du in sorted({min(bits,11),min(bits,11)-1}):
          for dv in (4,5,6):
            if dv>=bits: continue
            sz=M.sizes(256,k,q,du,dv,dt)
            f=M.failure_prob(256,k,q,e1,e2,du,dv,dt)['log2_fail']
            key=(k,q,e1,e2)
            if key not in seccache:
              c=M.core_svp(256,k,q,e1,attacks=('primal','dual'))
              cp=M.core_svp(256,k,q,e1,attacks=('primal',),sigma_e=math.sqrt(e2/2))
              seccache[key]=min(c['primal']['classical']['cost'],c['dual']['classical']['cost'],cp['primal']['classical']['cost'])
            r=dict(k=k,q=q,eta1=e1,eta2=e2,dt=dt,du=du,dv=dv,ek=sz['ek'],ct=sz['ct'],log2_fail=round(f,2),min_svp_c=round(seccache[key],1))
            res.append(r); print(json.dumps(r),flush=True)
json.dump(res,open('/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/report/search.json','w'))
