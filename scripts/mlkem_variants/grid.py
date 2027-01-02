import sys, json, math, time
T='/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/toolkit'
sys.path.insert(0,T); import mlkem_calc as M

# pqbench byte model (DESIGN.md 13.37): hybrid+fallback hello = 1404+38+307 = 1749 B at ek=1184
# -> CH(ek) = ek + 565.  Classical padded emulation: 220 + N.
def ch(ek): return ek + 565
def segs(b, mss): return math.ceil(b/mss)

V = [
 # fam, name, params
 ("FIPS","ML-KEM-512", dict(k=2,eta1=3,eta2=2,du=10,dv=4)),
 ("FIPS","ML-KEM-768", dict(k=3,eta1=2,eta2=2,du=10,dv=4)),
 ("FIPS","ML-KEM-1024",dict(k=4,eta1=2,eta2=2,du=11,dv=5)),
 # A: ciphertext compression only (ek unchanged)
 ("A-ct","768 du9 dv4", dict(k=3,eta1=2,eta2=2,du=9,dv=4)),
 ("A-ct","768 du10 dv3",dict(k=3,eta1=2,eta2=2,du=10,dv=3)),
 ("A-ct","768 du9 dv3 eta 1/1",dict(k=3,eta1=1,eta2=1,du=9,dv=3)),
 # B: public-key compression dt (k=3)
 ("B-dt","768 dt11", dict(k=3,eta1=2,eta2=2,du=10,dv=4,dt=11)),
 ("B-dt","768 dt10", dict(k=3,eta1=2,eta2=2,du=10,dv=4,dt=10)),
 ("B-dt","768 dt10 dv5", dict(k=3,eta1=2,eta2=2,du=10,dv=5,dt=10)),
 ("B-dt","768 dt9 eta1/1 dv5", dict(k=3,eta1=1,eta2=1,du=9,dv=5,dt=9)),
 ("B-dt","768 dt9 eta1/1 du10 dv4", dict(k=3,eta1=1,eta2=1,du=10,dv=4,dt=9)),
 ("B-dt","768 dt8 eta1/1 du10 dv5", dict(k=3,eta1=1,eta2=1,du=10,dv=5,dt=8)),
 ("B-dt","768 dt8 eta1/1 du11 dv5", dict(k=3,eta1=1,eta2=1,du=11,dv=5,dt=8)),
 ("B-dt","768 dt7 eta1/1 du11 dv5", dict(k=3,eta1=1,eta2=1,du=11,dv=5,dt=7)),
 # C: smaller modulus q (k=3)
 ("C-q","k3 q=2048 eta1 du10 dv4", dict(k=3,q=2048,eta1=1,eta2=1,du=10,dv=4)),
 ("C-q","k3 q=1153 eta1 du9 dv4", dict(k=3,q=1153,eta1=1,eta2=1,du=9,dv=4)),
 ("C-q","k3 q=769 eta1 du9 dv4", dict(k=3,q=769,eta1=1,eta2=1,du=9,dv=4)),
 ("C-q","k3 q=769 eta1 du9 dv5", dict(k=3,q=769,eta1=1,eta2=1,du=9,dv=5)),
 ("C-q","k3 q=257 eta1 du8 dv4", dict(k=3,q=257,eta1=1,eta2=1,du=8,dv=4)),
 # D: rank / ring dimension
 ("D-dim","k2 eta2/2 du9 dv4", dict(k=2,eta1=2,eta2=2,du=9,dv=4)),
 ("D-dim","k2 eta3/3 du10 dv5", dict(k=2,eta1=3,eta2=3,du=10,dv=5)),
 ("D-dim","n128 k5 eta1/1 du10 dv5", dict(n=128,k=5,eta1=1,eta2=1,du=10,dv=5)),
 ("D-dim","n128 k5 eta1/1 du10 dv6", dict(n=128,k=5,eta1=1,eta2=1,du=10,dv=6)),
 # E: combinations aimed at 1 segment
 ("E-combo","k2 eta3/3 dt10 du10 dv5", dict(k=2,eta1=3,eta2=3,du=10,dv=5,dt=10)),
 ("E-combo","k2 eta3/3 dt9 du10 dv5", dict(k=2,eta1=3,eta2=3,du=10,dv=5,dt=9)),
 ("E-combo","k2 eta2/2 dt8 du10 dv5", dict(k=2,eta1=2,eta2=2,du=10,dv=5,dt=8)),
 ("E-combo","k3 q=769 eta1 dt8 du9 dv5", dict(k=3,q=769,eta1=1,eta2=1,du=9,dv=5,dt=8)),
 ("E-combo","n128 k5 eta1/1 dt10 du10 dv6", dict(n=128,k=5,eta1=1,eta2=1,du=10,dv=6,dt=10)),
 # calibration of dt handling: Kyber round-1 Kyber768 (q=7681, eta=4, (du,dv,dt)=(11,3,11))
 ("CAL","Kyber768 round-1 (q7681 dt11)", dict(k=3,q=7681,eta1=4,eta2=4,du=11,dv=3,dt=11)),
]
out=[]
for fam,name,p in V:
    t=time.time()
    n=p.get('n',256); k=p['k']; q=p.get('q',3329); e1=p['eta1']; e2=p['eta2']; du=p['du']; dv=p['dv']; dt=p.get('dt')
    sz=M.sizes(n,k,q,du,dv,dt)
    fp=M.failure_prob(n,k,q,e1,e2,du,dv,dt,convention='published')
    fe=M.failure_prob(n,k,q,e1,e2,du,dv,dt,convention='exact')
    key=M.core_svp(n,k,q,e1,attacks=('primal','dual'))
    # ciphertext-side MLWE, NO rounding credit (sigma_e from eta2 only), secret r ~ eta1
    ctp=M.core_svp(n,k,q,e1,attacks=('primal',),sigma_e=math.sqrt(e2/2.0))
    fips = (fam=="FIPS")
    r=dict(family=fam,name=name,params=dict(n=n,k=k,q=q,eta1=e1,eta2=e2,du=du,dv=dv,dt=dt),
           label=("FIPS 203" if fips else "NON-FIPS RESEARCH VARIANT - not deployable"),
           ek=sz['ek'],ct=sz['ct'],ch=ch(sz['ek']),
           seg1448=segs(ch(sz['ek']),1448),seg1228=segs(ch(sz['ek']),1228),
           over1448=ch(sz['ek'])-1448, over1228=ch(sz['ek'])-1228,
           log2_fail_pub=round(fp['log2_fail'],2),log2_fail_exact=round(fe['log2_fail'],2),
           key_primal_c=round(key['primal']['classical']['cost'],1),key_primal_q=round(key['primal']['quantum']['cost'],1),
           key_beta=key['primal']['classical']['beta'],
           key_dual_c=round(key['dual']['classical']['cost'],1),
           ct_primal_c_norounding=round(ctp['primal']['classical']['cost'],1),
           ct_primal_q_norounding=round(ctp['primal']['quantum']['cost'],1),
           secs=round(time.time()-t,1))
    r['min_c']=min(r['key_primal_c'],r['key_dual_c'],r['ct_primal_c_norounding'])
    out.append(r); print(json.dumps(r),flush=True)
json.dump(out,open('/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/report/grid.json','w'),indent=1)
