"""
mlkem_calc -- shared calculator for ML-KEM (FIPS 203) and NON-FIPS research variants.

Research tool only. Any parameter set other than ML-KEM-512/768/1024 with the FIPS 203
encodings is a NON-STANDARD VARIANT: fine to study, never to deploy without standardisation.

Functions
---------
sizes(n,k,q,du,dv,dt=None,encoding="fips", eta1=None)       -> dict of byte sizes
failure_prob(n,k,q,eta1,eta2,du,dv,dt=None, ...)            -> dict with log2 failure prob
core_svp(n,k,q,eta1, ...)                                   -> dict with primal/dual core-SVP
packets(ch_bytes | components, mss, ...)                    -> dict of TCP segment counts
PARAMS                                                      -> the three FIPS parameter sets
analyze(**params)                                           -> all of the above at once

Methodology (re-implemented from the public pq-crystals/security-estimates scripts,
Kyber.py / Kyber_failure.py / MLWE_security.py / model_BKZ.py, read 2027-01-01):
  * failure: exact distribution of  e^T r - s^T (e1 + Ru) + e2 + Rv  (+ Rt^T r if the public
    key is compressed with dt bits), per-coefficient tail P(|noise| > q/4), union bound x n.
    Convolutions are done on numpy arrays with np.convolve (direct summation of
    non-negative terms => relative precision is preserved deep into the tail; values
    < 2^-300 are trimmed from the edges, exactly like the reference clean_dist).
  * core-SVP: ADPS16 / "2016 estimate" primal uSVP success condition using the BKZ-b
    Gram-Schmidt profile simulation (q-vectors + GSA slope) of model_BKZ.py, and the dual
    attack of MLWE_security.py.  cost = 0.292 b (classical), 0.265 b (quantum),
    0.2075 b ("plausible" lower bound).  By default the secret/error width is
    sigma = sqrt(eta1/2) and the attacker gets (k+1)*n LWE samples, matching the
    reference script.
"""
from __future__ import annotations

import math
from functools import lru_cache
from math import ceil, exp, floor, log, log2, pi, sqrt

import numpy as np

LOG_INF = 9999.0

PARAMS = {
    "ML-KEM-512":  dict(n=256, k=2, q=3329, eta1=3, eta2=2, du=10, dv=4),
    "ML-KEM-768":  dict(n=256, k=3, q=3329, eta1=2, eta2=2, du=10, dv=4),
    "ML-KEM-1024": dict(n=256, k=4, q=3329, eta1=2, eta2=2, du=11, dv=5),
}

# Published reference values (verified 2027-01-01 from primary documents):
#  FIPS 203 Table 1 (failure) and Table 3 (sizes): nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf
#  Kyber round-3 spec (2021-01-31) Table 4 (core-SVP, primal only):
#    pq-crystals.org/kyber/data/kyber-specification-round3-20210131.pdf
PUBLISHED = {
    "ML-KEM-512":  dict(ek=800,  dk=1632, ct=768,  log2_fail=-138.8, beta=403, d=1003,
                        csvp_c=118, csvp_q=107),
    "ML-KEM-768":  dict(ek=1184, dk=2400, ct=1088, log2_fail=-164.8, beta=625, d=1424,
                        csvp_c=182, csvp_q=165),
    "ML-KEM-1024": dict(ek=1568, dk=3168, ct=1568, log2_fail=-174.8, beta=877, d=1885,
                        csvp_c=256, csvp_q=232),
}


def is_fips(n, k, q, eta1, eta2, du, dv, dt=None, encoding="fips"):
    p = dict(n=n, k=k, q=q, eta1=eta1, eta2=eta2, du=du, dv=dv)
    return dt is None and encoding == "fips" and p in PARAMS.values()


# ----------------------------------------------------------------------------- sizes
def _bits(q):
    return int(ceil(log2(q)))


def sizes(n=256, k=3, q=3329, du=10, dv=4, dt=None, encoding="fips", eta1=None,
          seed_bytes=32, hash_bytes=32):
    """Byte sizes of ek, ct, dk.

    encoding:
      "fips"      FIPS 203 ByteEncode: t-hat at ceil(log2 q)=12 bits/coef (or dt bits if the
                  public key is compressed -- non-FIPS), u at du, v at dv bits/coef.
                  dk = s-hat(12 bit) || ek || H(ek) || z.
      "packed_q"  (non-FIPS) t-hat packed as one big base-q integer: ceil(k n log2 q / 8).
                  Ciphertext unchanged (u,v already dense when 2^d <= q).
      "seed_dk"   FIPS encodings for ek/ct, dk stored as the 64-byte seed (d,z) (FIPS 203
                  permits seed storage; it is not a wire-format change).
    Returns dict(ek, ct, dk, ek_poly_bytes, ct_u_bytes, ct_v_bytes).
    """
    qb = _bits(q)
    if dt is None:
        if encoding == "packed_q":
            ek_poly = int(ceil(k * n * log2(q) / 8))
        else:
            ek_poly = k * n * qb // 8 if (k * n * qb) % 8 == 0 else ceil(k * n * qb / 8)
    else:
        ek_poly = ceil(k * n * dt / 8)
    ek = ek_poly + seed_bytes
    u_b = ceil(k * n * du / 8)
    v_b = ceil(n * dv / 8)
    ct = u_b + v_b
    if encoding == "seed_dk":
        dk = 2 * seed_bytes
    else:
        dk = ceil(k * n * qb / 8) + ek + hash_bytes + seed_bytes
    return dict(ek=ek, ct=ct, dk=dk, ek_poly_bytes=ek_poly, ct_u_bytes=u_b, ct_v_bytes=v_b,
                encoding=encoding)


# ----------------------------------------------------------------------- distributions
class Law:
    """Integer-supported probability law: P(X = off + i) = p[i]."""
    __slots__ = ("off", "p")

    def __init__(self, off, p):
        self.off = int(off)
        self.p = np.asarray(p, dtype=np.float64)

    @staticmethod
    def from_dict(d):
        lo, hi = min(d), max(d)
        p = np.zeros(hi - lo + 1)
        for x, v in d.items():
            p[x - lo] += v
        return Law(lo, p)

    def to_dict(self):
        return {self.off + i: v for i, v in enumerate(self.p) if v}

    def trim(self, eps=2.0 ** -300):
        nz = np.nonzero(self.p > eps)[0]
        if len(nz) == 0:
            return Law(0, [1.0])
        a, b = nz[0], nz[-1]
        return Law(self.off + a, self.p[a:b + 1].copy())

    def var(self):
        x = np.arange(len(self.p)) + self.off
        m = float((x * self.p).sum())
        return float(((x - m) ** 2 * self.p).sum())

    def tail(self, t):
        """P(|X| > t)  (strict)."""
        x = np.arange(len(self.p)) + self.off
        mask = np.abs(x) > t
        # sum smallest-first for precision
        return float(np.sort(self.p[mask]).sum())


def conv(A: Law, B: Law) -> Law:
    return Law(A.off + B.off, np.convolve(A.p, B.p)).trim()


def product(A: Law, B: Law) -> Law:
    d = {}
    for i, pa in enumerate(A.p):
        if pa == 0:
            continue
        a = A.off + i
        for j, pb in enumerate(B.p):
            if pb == 0:
                continue
            c = a * (B.off + j)
            d[c] = d.get(c, 0.0) + pa * pb
    return Law.from_dict(d)


def iter_conv(A: Law, m: int) -> Law:
    D = Law(0, [1.0])
    for ch in bin(m)[2:]:
        D = conv(D, D)
        if ch == "1":
            D = conv(D, A)
    return D


def cbd(eta) -> Law:
    """Centered binomial law B_eta (FIPS 203 SamplePolyCBD)."""
    return Law(-eta, [math.comb(2 * eta, i + eta) / 4.0 ** eta for i in range(-eta, eta + 1)])


def uniform_law(a, b) -> Law:
    """Uniform on {a..b} (for non-FIPS variant secrets)."""
    return Law(a, np.full(b - a + 1, 1.0 / (b - a + 1)))


def as_law(x) -> Law:
    if isinstance(x, Law):
        return x
    if isinstance(x, dict):
        return Law.from_dict(x)
    if isinstance(x, (int, np.integer)):
        return cbd(int(x))
    raise TypeError("law must be int (CBD eta), dict or Law")


def _round_half_up_div(num, den):
    # round(num/den) with ties up, integers only (FIPS 203 rounding convention)
    return (2 * num + den) // (2 * den)


def compress_error_law(q, d, rounding="fips") -> Law | None:
    """Law of x - Decompress_d(Compress_d(x)) (centred mod q) for x uniform in Z_q.
    d=None -> no compression (returns None).  rounding="python" reproduces the reference
    script's banker's rounding (differs only on exact ties in Decompress)."""
    if d is None:
        return None
    rq = 2 ** d
    cnt = {}
    for x in range(q):
        if rounding == "fips":
            y = _round_half_up_div(rq * x, q) % rq
            z = _round_half_up_div(q * y, rq) % q
        else:
            y = int(round(1.0 * rq * x / q)) % rq
            z = int(round(1.0 * q * y / rq)) % q
        e = (x - z) % q
        if e > q / 2:
            e -= q
        cnt[e] = cnt.get(e, 0) + 1
    return Law.from_dict({e: c / q for e, c in cnt.items()})


def _add(A: Law, B: Law | None) -> Law:
    return A if B is None else conv(A, B)


# -------------------------------------------------------------------- failure prob
def failure_law(n=256, k=3, q=3329, eta1=2, eta2=2, du=10, dv=4, dt=None,
                secret_law=None, pk_err_law=None, r_law=None, e1_law=None, e2_law=None,
                rounding="fips"):
    """Exact law of one coefficient of the decryption noise
         w = e^T r - s^T e1' + e2'  with e1' = e1 + Ru, e2' = e2 + Rv  (and e -> e + Rt).
    The law of a sum of k*n independent products is used for each inner product
    (standard heuristic: coefficients of ring products treated as independent sums).
    Laws: int -> CBD(eta); or pass dict/Law for non-FIPS variants."""
    S = as_law(secret_law if secret_law is not None else eta1)   # s
    E = as_law(pk_err_law if pk_err_law is not None else eta1)   # e (key)
    R = as_law(r_law if r_law is not None else eta1)             # r (encaps secret)
    E1 = as_law(e1_law if e1_law is not None else eta2)
    E2 = as_law(e2_law if e2_law is not None else eta2)
    Ru = compress_error_law(q, du, rounding)
    Rv = compress_error_law(q, dv, rounding)
    Rt = compress_error_law(q, dt, rounding)
    B1 = product(R, _add(E, Rt))           # r * (e + Rt)
    B2 = product(S, _add(E1, Ru))          # s * (e1 + Ru)
    C = conv(iter_conv(B1, k * n), iter_conv(B2, k * n))
    F = _add(E2, Rv)
    return conv(C, F)


def failure_prob(n=256, k=3, q=3329, eta1=2, eta2=2, du=10, dv=4, dt=None,
                 convention="published", threshold=None, rounding="fips", return_law=False,
                 **laws):
    """log2 of the decryption failure probability (per-coefficient tail, union bound x n).

    convention:
      "published" failure iff |w| >= floor(q/4)  (=832 for q=3329).  This is what the
                  reference tail_probability(F, q/4) computes under Python-2 integer
                  division, and it reproduces FIPS 203 Table 1 to 0.05 bit
                  (-138.8/-164.8/-174.8).  DEFAULT, for comparability with published values.
      "exact"     failure iff |w| > q/4 (Python-3 run of the same script; the m=0 decoding
                  rule of Compress_1).  ~0.35-0.45 bit lower (better) than "published".
    threshold: override with an explicit strict threshold (|w| > threshold fails).
    Returns dict with log2_fail (union bound), log2_coef (per-coefficient tail), sigma
    (std of w), var components."""
    W = failure_law(n, k, q, eta1, eta2, du, dv, dt, rounding=rounding, **laws)
    if threshold is not None:
        t = threshold
    elif convention == "published":
        t = (q // 4) - 0.5          # |w| >= floor(q/4)
    elif convention == "exact":
        t = q / 4
    else:
        raise ValueError(convention)
    pc = W.tail(t)
    pf = min(1.0, n * pc)
    out = dict(log2_fail=(log2(pf) if pf > 0 else -math.inf),
               log2_coef=(log2(pc) if pc > 0 else -math.inf),
               sigma=sqrt(W.var()), threshold=t,
               var_Ru=(compress_error_law(q, du, rounding).var() if du else 0.0),
               var_Rv=(compress_error_law(q, dv, rounding).var() if dv else 0.0),
               var_Rt=(compress_error_law(q, dt, rounding).var() if dt else 0.0))
    if return_law:
        out["law"] = W
    return out


# ------------------------------------------------------------------------ core-SVP
def delta_bkz(b):
    return ((pi * b) ** (1.0 / b) * b / (2 * pi * math.e)) ** (1.0 / (2.0 * b - 2.0))


SVP_COST = {
    "classical": lambda b: b * log(sqrt(3.0 / 2)) / log(2),    # 0.292 b
    "quantum":   lambda b: b * log(sqrt(13.0 / 9)) / log(2),   # 0.265 b
    "plausible": lambda b: b * log(sqrt(4.0 / 3)) / log(2),    # 0.2075 b
}


def nvec_sieve(b):
    return b * log(sqrt(4.0 / 3)) / log(2)


@lru_cache(maxsize=None)
def _gsa_last_block_log(q, nq, n1, b, lc=0.0):
    """log of ||b*_{d-b}|| after BKZ-b on a basis with nq vectors of norm q and n1 vectors of
    norm exp(lc) (lc=0 reproduces model_BKZ.construct_BKZ_shape). Closed form of the
    'sliding window' construction."""
    d = nq + n1
    lq = log(q)
    slope = -2 * log(delta_bkz(b))
    B = int(floor((lq - lc) / -slope))
    L = np.concatenate([np.full(nq, lq), lq + slope * np.arange(1, B + 1), np.full(n1, lc)])
    glv = nq * lq + n1 * lc
    cs = np.concatenate([[0.0], np.cumsum(L)])
    # smallest x with window-volume sum(L[x:x+d]) <= glv
    wins = cs[d:] - cs[:len(cs) - d]
    idx = np.nonzero(wins <= glv + 1e-9)[0]
    x = int(idx[0])
    W = L[x:x + d].copy()
    a = max(0, nq - x)
    Bl = min(B, d - a)
    diff = glv - W.sum()
    if Bl > 0:
        W[a:a + Bl] += diff / Bl
    return float(W[d - b])


def _randomized_first_log(q, nq, n1, b):
    glv = nq * log(q)
    d = nq + n1
    slope = -2 * log(delta_bkz(b))
    li, lv, L = 0.0, 0.0, []
    for _ in range(d):
        li -= slope
        lv += li
        if lv > glv:
            break
        L.insert(0, li)
    B = len(L)
    L += (d - B) * [0.0]
    diff = sum(L) - glv
    L[0] -= diff / B
    return L[0]


def primal_cost(q, n, m, s, b, cost="classical", ratio=1.0, model="gsa_q"):
    """ADPS16-style primal uSVP: succeeds if s*sqrt(b) < ||b*_{d-b}||, d = n+m+1.
    model="gsa_q": BKZ profile with q-vectors (model_BKZ.py port, current reference script)
    model="adps16": plain GSA, ||b*_{d-b}|| = delta^(2b-d-1) q^(m/d) (ADPS16 / Kyber spec
                    Sec. 5.1 formula).
    ratio = sigma_e/sigma_s rescaling of the secret block (1.0 = equal widths)."""
    if model == "adps16":
        d = n + m + 1
        logvol = m * log(q) + n * log(ratio)
        ok = log(s) + 0.5 * log(b) < (2 * b - d - 1) * log(delta_bkz(b)) + logvol / d
        return SVP_COST[cost](b) if ok else LOG_INF
    lc = log(ratio)
    # basis: m q-vectors, n secret coordinates scaled by ratio, 1 embedding coord (norm 1~s)
    if ratio == 1.0:
        ok = s * sqrt(b) < exp(_gsa_last_block_log(q, m, n + 1, b))
    else:
        ok = s * sqrt(b) < exp(_gsa_last_block_log_mixed(q, m, n, b, lc))
    return SVP_COST[cost](b) if ok else LOG_INF


@lru_cache(maxsize=None)
def _gsa_last_block_log_mixed(q, m, n, b, lc):
    # m vectors of norm q, n of norm exp(lc), 1 of norm 1; approximate the single 1 by lc
    return _gsa_last_block_log(q, m, n + 1, b, lc)


def dual_cost(q, n, m, s, b, cost="classical"):
    l = exp(_randomized_first_log(q, n, m, b))
    tau = l * s / q
    log2_eps = -2 * pi * pi * tau ** 2 / log(2)
    log2_R = max(0.0, -2 * log2_eps - nvec_sieve(b))
    return SVP_COST[cost](b) + log2_R


def optimize_attack(q, n, max_m, s, attack="primal", cost="classical", ratio=1.0,
                    model="gsa_q"):
    """Port of MLWE_optimize_attack (block-size bisection, m scanned downward)."""
    f = (lambda m, b: primal_cost(q, n, m, s, b, cost, ratio, model)) if attack == "primal" else \
        (lambda m, b: dual_cost(q, n, m, s, b, cost))
    best = (LOG_INF, None, None)
    b_min, b_max = 50, n + max_m
    b_step = max(1, (b_max - b_min) // 4)
    while b_step > 0:
        for b in range(b_min, b_max + 1, b_step):
            if SVP_COST[cost](b) > best[0]:
                b_max = b - 1
                break
            if True:
                # gsa_q / dual: success is monotone in m (extra samples can be ignored), so the
                # reference downward scan with early break is valid.  Plain-GSA "adps16" is not
                # monotone (it cannot discard samples), so scan every m without breaking.
                nonmono = attack == "primal" and model == "adps16"
                for m in range(max_m, max(0, b - n), -1):
                    c = f(m, b)
                    if c == LOG_INF:
                        if nonmono:
                            continue
                        break
                    if c <= best[0]:
                        best = (c, m, b)
                        b_min = max(b_min, b - b_step + 1)
        b_step //= 2
    c, m, b = best
    return dict(cost=c, m=m, beta=b, d=(n + m + 1 if attack == "primal" else n + m) if m else None)


def _sigma_of(x):
    if isinstance(x, (int, np.integer)):
        return sqrt(x / 2.0)
    return sqrt(as_law(x).var())


def core_svp(n=256, k=3, q=3329, eta1=2, eta_e=None, samples=None, attacks=("primal", "dual"),
             models=("classical", "quantum"), sigma_s=None, sigma_e=None, primal_model="gsa_q",
             target="key", eta2=None, du=None, **_ignored):
    """Core-SVP of the key-recovery MLWE instance (secret s ~ eta1, error e ~ eta_e=eta1).

    samples: number of ring samples available (default k+1, as the reference script;
             k = only the public key).  LWE dimension = k*n, max m = samples*n.
    If sigma_s != sigma_e the primal attack rescales the secret (Bai-Galbraith style);
    the dual attack uses max(sigma_s, sigma_e) (conservative-for-attacker simplification).
    target="key": public-key MLWE (s, e ~ eta1) -- the Kyber spec Table 4 instance.
    target="ct":  ciphertext MLWE, secret r ~ eta1, error e1 + Ru with
                  var = eta2/2 + Var(Ru(du)) (needs eta2, du); NOTE this credits the
                  deterministic rounding noise as if random (the "weak LWR" assumption the
                  Kyber spec applies only to Kyber512).  Without that credit use sigma_e.
    primal_model: "gsa_q" (default, current reference script) or "adps16" (plain GSA).
    Returns dict {attack: {model: {cost, beta, m, d}}}."""
    ss = sigma_s if sigma_s is not None else _sigma_of(eta1)
    if target == "ct" and sigma_e is None:
        vr = compress_error_law(q, du).var() if du else 0.0
        sigma_e = sqrt(_sigma_of(eta2 if eta2 is not None else eta1) ** 2 + vr)
    se = sigma_e if sigma_e is not None else _sigma_of(eta_e if eta_e is not None else eta1)
    samples = (k + 1) if samples is None else samples
    nn, max_m = n * k, n * samples
    out = {}
    for a in attacks:
        out[a] = {}
        for mdl in models:
            if a == "primal":
                out[a][mdl] = optimize_attack(q, nn, max_m, se, "primal", mdl, ratio=se / ss,
                                             model=primal_model)
            else:
                out[a][mdl] = optimize_attack(q, nn, max_m, max(ss, se), "dual", mdl)
    out["sigma_s"], out["sigma_e"] = ss, se
    return out


# ------------------------------------------------------------------------- packets
# TLS 1.3 ClientHello byte model.  The BASE value (everything except key_share entries)
# is an assumption: the lab's hybrid hello is ~1.6-1.75 KB, i.e. base ~ 380-530 B.
TLS_RECORD_HDR = 5
KEYSHARE_ENTRY_HDR = 4           # group(2) + key_exchange length(2)
X25519_LEN = 32
X25519_CT_LEN = 32


def clienthello_bytes(ek_bytes=1184, base=480, hybrid=True, extra_x25519_share=False,
                      extra_shares=()):
    """TCP payload bytes of a ClientHello carrying one PQ key share.
    base: record header + handshake header + all non-key_share content (assumption; default
    480 B puts X25519MLKEM768 at ~1.70 KB, inside the lab's measured 1.6-1.75 KB)."""
    share = ek_bytes + (X25519_LEN if hybrid else 0) + KEYSHARE_ENTRY_HDR
    if extra_x25519_share:
        share += X25519_LEN + KEYSHARE_ENTRY_HDR
    share += sum(int(x) + KEYSHARE_ENTRY_HDR for x in extra_shares)
    return base + share


def packets(ch=None, mss=1448, *, ek_bytes=None, ct_bytes=None, base=480, hybrid=True,
            extra_x25519_share=False, server_base=None, server_rest=0):
    """TCP segments for the ClientHello and (optionally) server flight.

    ch: total ClientHello TCP payload bytes (int), or None to build it from ek_bytes/base.
    mss: 1448 (Ethernet w/ timestamps), 1228 (MTU-1280 tunnel), 1188 (clamped), ...
    Server flight: ServerHello record (server_base, default 128 B) + ct (+32 if hybrid)
    + server_rest (EncryptedExtensions+Certificate+CV+Finished; caller supplies, default 0).
    Returns dict with ch_bytes, ch_segments, headroom (bytes left in last segment or
    negative overflow vs 1 segment), server_bytes, server_segments."""
    if ch is None:
        ch = clienthello_bytes(ek_bytes if ek_bytes is not None else 1184, base, hybrid,
                               extra_x25519_share)
    segs = int(ceil(ch / mss))
    out = dict(ch_bytes=int(ch), mss=mss, ch_segments=segs, one_segment=segs == 1,
               bytes_over_one_segment=int(ch - mss))
    if ct_bytes is not None:
        sb = (128 if server_base is None else server_base) + ct_bytes + \
             (X25519_CT_LEN if hybrid else 0) + KEYSHARE_ENTRY_HDR + server_rest
        out.update(server_bytes=sb, server_segments=int(ceil(sb / mss)))
    return out


def max_ek_one_segment(mss=1448, base=480, hybrid=True):
    """Largest ek (bytes) so the ClientHello fits one segment under the byte model."""
    return mss - base - KEYSHARE_ENTRY_HDR - (X25519_LEN if hybrid else 0)


# ------------------------------------------------------------------------- analyze
def analyze(n=256, k=3, q=3329, eta1=2, eta2=2, du=10, dv=4, dt=None, encoding="fips",
            mss=(1448, 1228, 1188), base=480, svp=True, attacks=("primal",), **kw):
    sz = sizes(n, k, q, du, dv, dt, encoding)
    fp = failure_prob(n, k, q, eta1, eta2, du, dv, dt)
    fpx = failure_prob(n, k, q, eta1, eta2, du, dv, dt, convention="exact")
    res = dict(params=dict(n=n, k=k, q=q, eta1=eta1, eta2=eta2, du=du, dv=dv, dt=dt,
                           encoding=encoding),
               fips=is_fips(n, k, q, eta1, eta2, du, dv, dt, encoding),
               sizes=sz, log2_fail=fp["log2_fail"], log2_fail_exact=fpx["log2_fail"],
               sigma_noise=fp["sigma"],
               packets={m: packets(None, m, ek_bytes=sz["ek"], ct_bytes=sz["ct"], base=base)
                        for m in mss})
    if svp:
        cs = core_svp(n, k, q, eta1, attacks=attacks, **kw)
        res["core_svp"] = {a: {m: cs[a][m] for m in cs[a]} for a in attacks}
    return res
