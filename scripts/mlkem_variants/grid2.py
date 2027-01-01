import sys,json,math
sys.path.insert(0,'/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/toolkit'); import mlkem_calc as M
import chk
V=[("C-q","k3 q=2048 eta1 dt9 du10 dv5",dict(n=256,k=3,q=2048,eta1=1,eta2=1,du=10,dv=5,dt=9)),
   ("C-q","k3 q=1153 eta1 du11 dv6",dict(n=256,k=3,q=1153,eta1=1,eta2=1,du=11,dv=6,dt=None)),
   ("E-combo","k2 q=1024 eta1 du10 dv4",dict(n=256,k=2,q=1024,eta1=1,eta2=1,du=10,dv=4,dt=None)),
   ("E-combo","k2 q=2048 eta1 dt9 du10 dv4",dict(n=256,k=2,q=2048,eta1=1,eta2=1,du=10,dv=4,dt=9))]
out=[]
for fam,name,p in V:
    n,k,q,e1,e2,du,dv,dt=[p[x] for x in ('n','k','q','eta1','eta2','du','dv','dt')]
    sz=M.sizes(n,k,q,du,dv,dt); f=M.failure_prob(n,k,q,e1,e2,du,dv,dt)['log2_fail']; fe=M.failure_prob(n,k,q,e1,e2,du,dv,dt,convention='exact')['log2_fail']
    c=M.core_svp(n,k,q,e1); cp=M.core_svp(n,k,q,e1,attacks=('primal',),sigma_e=math.sqrt(e2/2))
    fc=chk.fail(n,k,q,e1,e2,du,dv,dt)['log2_fail']; pr=chk.primal(n,k,q,e1)
    r=dict(family=fam,name=name,ek=sz['ek'],ct=sz['ct'],ch=sz['ek']+565,fail=round(f,2),fail_exact=round(fe,2),fail_chk=round(fc,2),
      pc=round(c['primal']['classical']['cost'],1),pq=round(c['primal']['quantum']['cost'],1),dc=round(c['dual']['classical']['cost'],1),dq=round(c['dual']['quantum']['cost'],1),
      ctp=round(cp['primal']['classical']['cost'],1),adps16_chk=pr['classical'])
    print(json.dumps(r))
