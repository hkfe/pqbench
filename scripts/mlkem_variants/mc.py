# Own real-ring Monte Carlo (negacyclic Z_q[X]/(X^n+1)), FIPS Compress/Decompress, CBD, optional dt.
import sys, json, time, math
import numpy as np
sys.path.insert(0,'/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/report'); import chk
n=256
def negmat(a,q):
    M=np.empty((n,n),np.int64); col=a.copy()
    for j in range(n):
        M[:,j]=col; col=np.roll(col,1); col[0]=-col[0]
    return M%q
def cbd(rng,eta,shape):
    b=rng.integers(0,2,size=shape+(2*eta,)); return b[...,:eta].sum(-1)-b[...,eta:].sum(-1)
def comp(x,d,q): return ((2*(x%q)*(1<<d)+q)//(2*q))%(1<<d)
def deco(y,d,q): return ((2*y*q+(1<<d))//(2<<d))%q
def run(k,q,e1,e2,du,dv,dt,keys,encs,seed):
    rng=np.random.default_rng(seed); cf=0; msgf=0; tot=0
    for _ in range(keys):
        A=rng.integers(0,q,(k,k,n)); s=cbd(rng,e1,(k,n)); e=cbd(rng,e1,(k,n))
        AM=[[negmat(A[i][j],q) for j in range(k)] for i in range(k)]
        t=np.stack([sum(AM[i][j]@s[j] for j in range(k))+e[i] for i in range(k)])%q
        if dt: t=deco(comp(t,dt,q),dt,q)
        AT=np.block([[AM[j][i] for j in range(k)] for i in range(k)])  # A^T
        TM=np.hstack([negmat(t[i],q) for i in range(k)])
        SM=np.hstack([negmat(s[i],q) for i in range(k)])
        B=2000
        for st in range(0,encs,B):
            b=min(B,encs-st)
            r=cbd(rng,e1,(b,k*n)); e1v=cbd(rng,e2,(b,k*n)); e2v=cbd(rng,e2,(b,n))
            m=rng.integers(0,2,(b,n))
            u=(r@AT.T+e1v)%q; u=deco(comp(u,du,q),du,q)
            v=(r@TM.T+e2v+m*((q+1)//2))%q; v=deco(comp(v,dv,q),dv,q)
            w=(v-u@SM.T)%q
            mm=comp(w,1,q)
            bad=(mm!=m); cf+=bad.sum(); msgf+=bad.any(1).sum(); tot+=b
    return cf,msgf,tot
if __name__=='__main__':
    out=[]
    for (k,q,e1,e2,du,dv,dt,keys,encs) in [(3,3329,2,2,10,4,7,10,20000),(3,257,1,1,8,4,None,10,3000),(3,769,1,1,9,4,None,10,20000)]:
        t0=time.time(); cf,mf,tot=run(k,q,e1,e2,du,dv,dt,keys,encs,20270101)
        pe=chk.fail(n,k,q,e1,e2,du,dv,dt,thr=None)   # published conv: |w|>=floor(q/4)
        px=chk.fail(n,k,q,e1,e2,du,dv,dt,thr=math.floor(q/4)+1) # strict |w|>q/4 for integer w
        r=dict(k=k,q=q,eta1=e1,eta2=e2,du=du,dv=dv,dt=dt,encs=tot,coef_fails=int(cf),msg_fails=int(mf),
               mc_log2_coef=(math.log2(cf/(tot*n)) if cf else None),mc_log2_msg=(math.log2(mf/tot) if mf else None),
               model_log2_coef_pub=round(pe['log2_coef'],2),model_log2_coef_exact=round(px['log2_coef'],2),
               model_log2_fail_pub=round(pe['log2_fail'],2),secs=round(time.time()-t0))
        print(json.dumps(r),flush=True); out.append(r)
    json.dump(out,open('/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/report/mc.json','w'),indent=1)
