"""Monte-Carlo validation of failure_prob() on high-failure NON-FIPS toy variants, using real
negacyclic ring arithmetic (Z_q[X]/(X^n+1)), FIPS 203 Compress/Decompress and CBD sampling.
Only the *structure* of K-PKE is reproduced (no NTT domain / hashing: irrelevant to noise).
Usage: python validate_mc.py [du dv eta1 eta2 keys encs_per_key]"""
import sys
import os
import time
import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_calc as M

rng = np.random.default_rng(20270101)


def negacyclic_matrix(a, q):
    n = len(a)
    Mx = np.empty((n, n), dtype=np.int64)
    col = a.copy()
    for j in range(n):
        Mx[:, j] = col
        col = np.roll(col, 1)
        col[0] = -col[0]
    return Mx % q


def cbd(eta, shape):
    b = rng.integers(0, 2, size=shape + (2 * eta,), dtype=np.int64)
    return b[..., :eta].sum(-1) - b[..., eta:].sum(-1)


def compress(x, d, q):
    return ((2 * (x % q) * (1 << d) + q) // (2 * q)) % (1 << d)


def decompress(y, d, q):
    return ((2 * y * q + (1 << d)) // (2 << d)) % q


def run(n=256, k=3, q=3329, eta1=2, eta2=2, du=8, dv=2, keys=20, encs=10000):
    fails = 0
    coef_fails = 0
    tot = 0
    for _ in range(keys):
        A = rng.integers(0, q, size=(k, k, n), dtype=np.int64)
        s = cbd(eta1, (k, n))
        e = cbd(eta1, (k, n))
        # block matrices
        Ablk = np.block([[negacyclic_matrix(A[i, j], q) for j in range(k)] for i in range(k)])
        svec = s.reshape(-1)
        t = (Ablk @ svec + e.reshape(-1)) % q               # t = A s + e
        T = np.hstack([negacyclic_matrix(t[i * n:(i + 1) * n], q) for i in range(k)])   # t^T r
        AT = np.block([[negacyclic_matrix(A[j, i], q) for j in range(k)] for i in range(k)])
        S = np.hstack([negacyclic_matrix(s[i], q) for i in range(k)])                  # s^T u
        done = 0
        while done < encs:
            B = min(2000, encs - done)
            r = cbd(eta1, (B, k * n)).T
            e1 = cbd(eta2, (B, k * n)).T
            e2 = cbd(eta2, (B, n)).T
            m = rng.integers(0, 2, size=(n, B), dtype=np.int64)
            u = (AT @ r + e1) % q
            v = (T @ r + e2 + ((q + 1) // 2) * m) % q
            u2 = decompress(compress(u, du, q), du, q)
            v2 = decompress(compress(v, dv, q), dv, q)
            w = (v2 - S @ u2) % q
            mdec = compress(w, 1, q)
            bad = (mdec != m)
            coef_fails += int(bad.sum())
            fails += int(bad.any(axis=0).sum())
            done += B
            tot += B
    return fails, coef_fails, tot


if __name__ == "__main__":
    a = [int(x) for x in sys.argv[1:]]
    du, dv, eta1, eta2, keys, encs = (a + [8, 2, 2, 2, 20, 10000][len(a):])[:6] if a else (8, 2, 2, 2, 20, 10000)
    t0 = time.time()
    f, cf, tot = run(du=du, dv=dv, eta1=eta1, eta2=eta2, keys=keys, encs=encs)
    import math
    pe = M.failure_prob(256, 3, 3329, eta1, eta2, du, dv, convention="exact")
    pp = M.failure_prob(256, 3, 3329, eta1, eta2, du, dv, convention="published")
    print(dict(variant=dict(k=3, du=du, dv=dv, eta1=eta1, eta2=eta2), trials=tot, msg_fails=f,
               coef_fails=cf,
               mc_log2_msg=(math.log2(f / tot) if f else None),
               mc_log2_coef=(math.log2(cf / tot / 256) if cf else None),
               pred_log2_msg_exact=round(pe["log2_fail"], 3),
               pred_log2_coef_exact=round(pe["log2_coef"], 3),
               pred_log2_msg_published=round(pp["log2_fail"], 3),
               seconds=round(time.time() - t0, 1)))
