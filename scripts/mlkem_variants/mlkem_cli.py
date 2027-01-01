#!/usr/bin/env python
"""CLI for mlkem_calc (research calculator; non-FIPS variants are NOT deployable).

Examples
  PY=/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/venv/bin/python
  T=/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/toolkit
  $PY $T/mlkem_cli.py calibrate                       # table vs published values
  $PY $T/mlkem_cli.py analyze --set ML-KEM-768
  $PY $T/mlkem_cli.py analyze --k 3 --du 9 --dv 4     # non-FIPS variant (flags override set)
  $PY $T/mlkem_cli.py fail --k 3 --eta1 2 --eta2 2 --du 10 --dv 3 --convention exact
  $PY $T/mlkem_cli.py svp --k 3 --eta1 2 --attacks primal,dual --target key
  $PY $T/mlkem_cli.py sizes --k 3 --du 10 --dv 4 --dt 10
  $PY $T/mlkem_cli.py packets --ek 1184 --ct 1088 --mss 1448,1228,1188 --base 480
All output is JSON on stdout.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mlkem_calc as M  # noqa: E402


def _params(a):
    p = dict(M.PARAMS[a.set]) if a.set else dict(M.PARAMS["ML-KEM-768"])
    for key in ("n", "k", "q", "eta1", "eta2", "du", "dv"):
        v = getattr(a, key)
        if v is not None:
            p[key] = v
    p["dt"] = a.dt
    return p


def _clean(o):
    if isinstance(o, dict):
        return {str(k): _clean(v) for k, v in o.items() if k != "law"}
    if isinstance(o, (list, tuple)):
        return [_clean(x) for x in o]
    if isinstance(o, float):
        return round(o, 4)
    return o


def calibrate(fast=False):
    rows = []
    for name, p in M.PARAMS.items():
        t0 = time.time()
        pub = M.PUBLISHED[name]
        sz = M.sizes(p["n"], p["k"], p["q"], p["du"], p["dv"])
        fp = M.failure_prob(**p)["log2_fail"]
        fx = M.failure_prob(**p, convention="exact")["log2_fail"]
        cs = M.core_svp(p["n"], p["k"], p["q"], p["eta1"],
                        attacks=("primal",) if fast else ("primal", "dual"))
        ca = M.core_svp(p["n"], p["k"], p["q"], p["eta1"], attacks=("primal",),
                        primal_model="adps16")
        r = dict(set=name,
                 ek=(sz["ek"], pub["ek"]), ct=(sz["ct"], pub["ct"]), dk=(sz["dk"], pub["dk"]),
                 log2_fail_published_conv=(round(fp, 2), pub["log2_fail"]),
                 log2_fail_exact_conv=round(fx, 2),
                 primal_gsa_q=dict(beta=(cs["primal"]["classical"]["beta"], pub["beta"]),
                                   d=(cs["primal"]["classical"]["d"], pub["d"]),
                                   classical=(round(cs["primal"]["classical"]["cost"], 1), pub["csvp_c"]),
                                   quantum=(round(cs["primal"]["quantum"]["cost"], 1), pub["csvp_q"])),
                 primal_adps16=dict(beta=ca["primal"]["classical"]["beta"],
                                    classical=round(ca["primal"]["classical"]["cost"], 1),
                                    quantum=round(ca["primal"]["quantum"]["cost"], 1)),
                 seconds=round(time.time() - t0, 1))
        if not fast:
            r["dual"] = dict(beta=cs["dual"]["classical"]["beta"],
                             classical=round(cs["dual"]["classical"]["cost"], 1),
                             quantum=round(cs["dual"]["quantum"]["cost"], 1))
        r["sizes_ok"] = sz["ek"] == pub["ek"] and sz["ct"] == pub["ct"] and sz["dk"] == pub["dk"]
        r["fail_ok"] = abs(fp - pub["log2_fail"]) <= 3
        r["svp_ok"] = abs(cs["primal"]["classical"]["cost"] - pub["csvp_c"]) <= 3 and \
            abs(cs["primal"]["quantum"]["cost"] - pub["csvp_q"]) <= 3
        rows.append(r)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["sizes", "fail", "svp", "packets", "analyze", "calibrate"])
    ap.add_argument("--set", choices=list(M.PARAMS), default=None)
    for key in ("n", "k", "q", "eta1", "eta2", "du", "dv", "dt"):
        ap.add_argument("--" + key, type=int, default=None)
    ap.add_argument("--encoding", default="fips", choices=["fips", "packed_q", "seed_dk"])
    ap.add_argument("--convention", default="published", choices=["published", "exact"])
    ap.add_argument("--attacks", default="primal")
    ap.add_argument("--target", default="key", choices=["key", "ct"])
    ap.add_argument("--primal-model", default="gsa_q", choices=["gsa_q", "adps16"])
    ap.add_argument("--samples", type=int, default=None, help="ring samples (default k+1)")
    ap.add_argument("--mss", default="1448,1228,1188")
    ap.add_argument("--base", type=int, default=480, help="ClientHello bytes excl. key shares")
    ap.add_argument("--ek", type=int, default=None)
    ap.add_argument("--ct", type=int, default=None)
    ap.add_argument("--ch", type=int, default=None, help="total ClientHello bytes")
    ap.add_argument("--pure", action="store_true", help="pure PQ share (no X25519)")
    ap.add_argument("--fast", action="store_true")
    a = ap.parse_args()
    mss = [int(x) for x in a.mss.split(",")]
    if a.cmd == "calibrate":
        out = calibrate(a.fast)
    elif a.cmd == "packets":
        out = [M.packets(a.ch, m, ek_bytes=a.ek, ct_bytes=a.ct, base=a.base, hybrid=not a.pure)
               for m in mss]
        out = dict(rows=out, max_ek_one_segment={m: M.max_ek_one_segment(m, a.base, not a.pure)
                                                 for m in mss})
    else:
        p = _params(a)
        fips = M.is_fips(**p, encoding=a.encoding)
        if a.cmd == "sizes":
            out = M.sizes(p["n"], p["k"], p["q"], p["du"], p["dv"], p["dt"], a.encoding)
        elif a.cmd == "fail":
            out = M.failure_prob(**p, convention=a.convention)
        elif a.cmd == "svp":
            out = M.core_svp(p["n"], p["k"], p["q"], p["eta1"], attacks=tuple(a.attacks.split(",")),
                             samples=a.samples, primal_model=a.primal_model, target=a.target,
                             eta2=p["eta2"], du=p["du"])
        else:
            out = M.analyze(**p, encoding=a.encoding, mss=tuple(mss), base=a.base,
                            attacks=tuple(a.attacks.split(",")), samples=a.samples,
                            primal_model=a.primal_model)
        out = dict(params=p, fips_standard=fips,
                   label=("FIPS 203" if fips else "NON-FIPS RESEARCH VARIANT - not deployable"),
                   result=out)
    print(json.dumps(_clean(out), indent=1))


if __name__ == "__main__":
    main()
