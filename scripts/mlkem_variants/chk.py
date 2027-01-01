# INDEPENDENT checker: own implementation (does not import mlkem_calc).
import sys, json, math
import numpy as np
from scipy.signal import convolve
from math import comb, log2, ceil, log, pi, e, sqrt

def cbd(eta):
    off=-eta; p=np.array([comb(2*eta,i+eta) for i in range(-eta,eta+1)],float)/4**eta
    return off,p
def rhu(a,b):  # round(a/b) half up, a>=0
    return (2*a+b)//(2*b)
def comp_err(q,d):
    if d is None: return 0,np.array([1.0])
    cnt={}
    for x in range(q):
        y=rhu((2**d)*x,q)%(2**d); z=rhu(q*y,2**d)%q
        r=(x-z)%q
        if r>q//2: r-=q
        cnt[r]=cnt.get(r,0)+1
    lo=min(cnt); hi=max(cnt); p=np.zeros(hi-lo+1)
    for r,c in cnt.items(): p[r-lo]=c/q
    return lo,p
def add(a,b): return a[0]+b[0], convolve(a[1],b[1],method='direct')
def prod(a,b):
    d={}
    for i,pa in enumerate(a[1]):
        for j,pb in enumerate(b[1]):
            v=(a[0]+i)*(b[0]+j); d[v]=d.get(v,0)+pa*pb
    lo=min(d); hi=max(d); p=np.zeros(hi-lo+1)
    for v,c in d.items(): p[v-lo]+=c
    return lo,p
def power(a,m):
    res=(0,np.array([1.0])); base=a
    while m:
        if m&1: res=add(res,base)
        m>>=1
        if m: base=add(base,base)
        # trim exact zeros only
    return res
def fail(n,k,q,e1,e2,du,dv,dt=None,thr=None,bits_per_coef=1,union=None):
    S=cbd(e1); E=cbd(e1); R=cbd(e1); E1=cbd(e2); E2=cbd(e2)
    B1=prod(R,add(E,comp_err(q,dt))); B2=prod(S,add(E1,comp_err(q,du)))
    W=add(add(power(B1,k*n),power(B2,k*n)),add(E2,comp_err(q,dv)))
    off,p=W
    vals=np.arange(off,off+len(p))
    t = thr if thr is not None else (q//4)   # fails iff |w| >= floor(q/4) ("published")
    pc=p[np.abs(vals)>=t].sum()
    nb=union if union is not None else n
    return dict(log2_coef=log2(pc) if pc>0 else -math.inf, log2_fail=log2(min(1,nb*pc)) if pc>0 else -math.inf,
                sigma=float(sqrt((p*vals**2).sum()-((p*vals).sum())**2)))
# independent plain-GSA (ADPS16) primal uSVP estimate
def delta(b): return ((pi*b)**(1/b)*b/(2*pi*e))**(1/(2*b-2))
def primal(n,k,q,eta_s,eta_e=None,samples=None):
    ss=sqrt(eta_s/2); se=sqrt((eta_e if eta_e else eta_s)/2)
    N=n*k; M=n*((k+1) if samples is None else samples)
    best=None
    for b in range(50,1500):
        ok=False
        for m in range(max(50,N//4),M+1,8):
            d=N+m+1
            # rescale secret to error size (Bai-Galbraith) if different
            lhs=se*sqrt(b)
            rhs=delta(b)**(2*b-d-1)*(q**(m/d))*((se/ss)**(N/d))
            if lhs<=rhs: ok=True; break
        if ok: best=b; break
    return dict(beta=best,classical=round(0.292*best,1),quantum=round(0.265*best,1))
def sizes(n,k,q,du,dv,dt=None):
    tb=dt if dt else ceil(log2(q))
    return dict(ek=ceil(k*n*tb/8)+32, ct=ceil(k*n*du/8)+ceil(n*dv/8))
if __name__=='__main__':
    rows=json.load(open(sys.argv[1]))
    out=[]
    for r in rows:
        p=r['params']; n,k,q,e1,e2,du,dv,dt=p['n'],p['k'],p['q'],p['eta1'],p['eta2'],p['du'],p['dv'],p['dt']
        s=sizes(n,k,q,du,dv,dt); f=fail(n,k,q,e1,e2,du,dv,dt); pr=primal(n,k,q,e1)
        c=dict(name=r['name'],ek=s['ek'],ct=s['ct'],ek_ok=s['ek']==r['ek'],ct_ok=s['ct']==r['ct'],
               fail_chk=round(f['log2_fail'],2),fail_tool=r['log2_fail_pub'],
               fail_diff=(None if math.isinf(f['log2_fail']) or math.isinf(r['log2_fail_pub']) else round(f['log2_fail']-r['log2_fail_pub'],2)),
               adps16_c=pr['classical'],tool_primal_c=r['key_primal_c'],beta=pr['beta'])
        out.append(c); print(json.dumps(c),flush=True)
    json.dump(out,open(sys.argv[2],'w'),indent=1)
