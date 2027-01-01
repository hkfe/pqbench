#!/usr/bin/env python3
"""PRELIMINARY / exploratory analysis of run_sentinel.py output (docs/swarm/prelim/PRELIM-SENTINEL.md).

    python3 analyse_sentinel.py <outdir>   ->  <outdir>/sentinel-connections.csv, sentinel-sites.csv, sentinel-summary.md

Per connection (from its pcap, pcapmetrics.analyse plus sentinel fields):
  guard_own_frame   a client frame whose payload is exactly the 6-byte CCS at rel seq = ClientHello end
  guard_merged      the CCS bytes left inside a larger client segment (the sentinel failed to be separate)
  sacked_guard      a server ACK whose SACK blocks cover the sentinel's 6 bytes
  sacked_guard_ms   its arrival, from the client's first data segment
  head_retx         the ClientHello head segment (rel 0) was transmitted more than once. No drop program
                    touches the head, so head_retx means the head was lost on the path (or a spurious RTO)
  tail_path_loss    in a no-drop condition, the tail was transmitted more than once
  tail_retx_ms      first tail transmission seen in the pcap, from the head (in D/H the first one is
                    stolen before the capture tap, so this is the retransmission)
Site classes come from the site's control connections (ServerHello group / HRR / TLS 1.2).
"""
from __future__ import annotations

import csv
import gzip
import json
import statistics as st
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pcapmetrics as pm  # noqa: E402

CCS = b"\x14\x03\x03\x00\x01\x01"


def sentinel_fields(path: Path, sport: int, m: pm.ConnMetrics) -> dict:
    out = {"guard_own_frame": False, "guard_merged": False, "sacked_guard": False, "sacked_guard_ms": None,
           "head_retx": False, "tail_path_loss": None, "tail_retx_ms": None}
    linktype, recs = pm._read_pcap(path)
    pk = []
    for ts, fr in recs or []:
        p = pm._parse(linktype, fr)
        if not p:
            continue
        src, dst, sp, dp, seq, ack, flags, opts, payload, ttl, win = p
        if sp == sport:
            pk.append((ts, True, flags, seq, ack, payload, opts))
        elif dp == sport:
            pk.append((ts, False, flags, seq, ack, payload, opts))
    syn = next((p for p in pk if p[1] and p[2] & 2), None)
    if not syn or m.ch_len is None:
        return out
    cisn = syn[3]

    def crel(s):
        return (s - cisn - 1) & 0xffffffff

    ch_end = m.ch_len
    cdata = [p for p in pk if p[1] and p[5]]
    head = [p for p in cdata if crel(p[3]) == 0]
    t1 = head[0][0] if head else None
    out["head_retx"] = len(head) > 1
    for p in cdata:
        r, ln = crel(p[3]), len(p[5])
        if r == ch_end and p[5] == CCS:
            out["guard_own_frame"] = True
        elif r < ch_end < r + ln and r + ln >= ch_end + 6 and p[5][ch_end - r:ch_end - r + 6] == CCS:
            out["guard_merged"] = True
    out["tail_path_loss"] = m.tail_tx_count > 1
    tails = [p for p in cdata if 0 < crel(p[3]) < ch_end <= crel(p[3]) + len(p[5])]
    if tails and t1 is not None:
        out["tail_retx_ms"] = (tails[0][0] - t1) * 1e3
    for p in pk:
        if p[1] or not p[2] & 0x10:
            continue
        o = pm._opts(p[6])
        for blk in o.get(5, []):
            for i in range(0, len(blk) - 7, 8):
                le = crel(int.from_bytes(blk[i:i + 4], "big"))
                re_ = crel(int.from_bytes(blk[i + 4:i + 8], "big"))
                if le <= ch_end and re_ >= ch_end + 6:
                    if not out["sacked_guard"] and t1 is not None:
                        out["sacked_guard_ms"] = (p[0] - t1) * 1e3
                    out["sacked_guard"] = True
    return out


def med(xs):
    xs = [x for x in xs if x is not None]
    return st.median(xs) if xs else None


def q(xs, p):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    lo = int(k)
    hi = min(lo + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def fmt(x, nd=0):
    return "-" if x is None else f"{x:.{nd}f}"


def site_class(ctrl: list[dict]) -> str:
    for c in ctrl:
        if c.get("m_tls_kind") == "HRR":
            return "hrr"
    for c in ctrl:
        v, g = c.get("m_tls_version"), c.get("m_group")
        if v == "TLS1.2":
            return "tls12"
        if v == "TLS1.3":
            return "pq13" if g and "MLKEM" in g else "classical13"
    return "unknown"


def main() -> int:
    out = Path(sys.argv[1])
    rows = []
    for line in (out / "connections.jsonl").read_text().splitlines():
        r = json.loads(line)
        if r.get("cond") == "resolve":
            continue
        row = {k: r.get(k) for k in ("rank", "domain", "host", "ip", "cond", "rep", "sport", "ok", "err_class",
                                     "error", "verify_error", "version", "srv_kind", "srv_version",
                                     "ccs_sent_early", "ccs_stripped", "gap_us")}
        row["hs_ms"] = r["hs_s"] * 1e3 if r.get("hs_s") is not None else None
        row["drops_done"] = (r.get("bpf") or {}).get("drops_done")
        kd = r.get("kdelta") or {}
        for k in ("TCPLossProbes", "TCPSACKRecovery", "TCPTimeouts", "RetransSegs"):
            row["k_" + k] = kd.get(k)
        pc = out / r["pcap"] if r.get("pcap") else None
        if pc and pc.exists():
            m = pm.analyse(pc, r["sport"])
            for k, v in m.row().items():
                row["m_" + k] = v
            row.update(sentinel_fields(pc, r["sport"], m))
        rows.append(row)
    keys = sorted({k for r in rows for k in r})
    with gzip.open(out / "sentinel-connections.csv.gz", "wt", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)

    by_site: dict[int, list[dict]] = defaultdict(list)
    for r in rows:
        by_site[r["rank"]].append(r)

    def valid(r):
        return r.get("ok") and r.get("m_ok")

    sites = []
    for rank, rs in sorted(by_site.items()):
        C = [r for r in rs if r["cond"] == "C" and valid(r)]
        if not C:
            continue
        s = {"rank": rank, "domain": rs[0]["domain"], "cls": site_class(C),
             "rtt_ms": med([r.get("m_rtt_ms") for r in C]), "srv_sack": C[0].get("m_srv_sack")}
        for cond in "CDGH":
            allc = [r for r in rs if r["cond"] == cond]
            v = [r for r in allc if valid(r)]
            s[f"n_{cond}"] = len(allc)
            s[f"fail_{cond}"] = sum(1 for r in allc if not r.get("ok"))
            s[f"errs_{cond}"] = ";".join(sorted({r.get("err_class") or "" for r in allc if not r.get("ok")}))
            s[f"sh_{cond}"] = med([r.get("m_sh_ms") for r in v])
            clean = [r for r in v if not r.get("head_retx") and not (cond in "CG" and r.get("tail_path_loss"))]
            s[f"shclean_{cond}"] = med([r.get("m_sh_ms") for r in clean])
            s[f"nclean_{cond}"] = len(clean)
        s["pen_base"] = (s["sh_D"] - s["sh_C"]) if s["sh_D"] is not None and s["sh_C"] is not None else None
        s["pen_guard_clean"] = ((s["shclean_H"] - s["shclean_G"])
                                if s["shclean_H"] is not None and s["shclean_G"] is not None else None)
        s["pen_guard_all"] = (s["sh_H"] - s["sh_G"]) if s["sh_H"] is not None and s["sh_G"] is not None else None
        s["pen_guard_vs_C"] = ((s["shclean_H"] - s["shclean_C"])
                               if s["shclean_H"] is not None and s["shclean_C"] is not None else None)
        sites.append(s)
    with (out / "sentinel-sites.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(sites[0].keys()))
        w.writeheader()
        w.writerows(sites)

    L = ["# Sentinel prototype: summary (PRELIMINARY, exploratory, not pre-registered)\n"]
    L.append(f"Connections: {len(rows)}; sites with a valid control: {len(sites)}\n")
    # wire checks
    G = [r for r in rows if r["cond"] in "GH" and r.get("m_ok")]
    L.append("## Wire checks (guard conditions, pcap-valid connections)\n")
    L.append(f"- sentinel as its own frame: {sum(1 for r in G if r.get('guard_own_frame'))} / {len(G)}; "
             f"merged into a larger segment: {sum(1 for r in G if r.get('guard_merged'))}")
    L.append(f"- exactly one CCS per connection: early CCS sent {sum(1 for r in G if r.get('ccs_sent_early') == 1)}"
             f" / {len(G)}; OpenSSL's later CCS stripped (TLS 1.3): "
             f"{sum(1 for r in G if (r.get('ccs_stripped') or 0) >= 1)}\n")
    # path artifact
    L.append("## Path artifact: ClientHello head lost on the path (head retransmitted; nothing drops the head)\n")
    L.append("| cond | pcap-valid | head_retx | tail lost on path (no-drop conds) |\n|---|---|---|---|")
    for cond in "CDGH":
        v = [r for r in rows if r["cond"] == cond and r.get("m_ok")]
        tl = sum(1 for r in v if r.get("tail_path_loss")) if cond in "CG" else "-"
        L.append(f"| {cond} | {len(v)} | {sum(1 for r in v if r.get('head_retx'))} | {tl} |")
    L.append("")
    # tolerance
    L.append("## Tolerance: handshake failures per condition, by site class (from the control)\n")
    L.append("| class | sites | C fail/n | D fail/n | G fail/n | H fail/n | guard error classes |\n|---|---|---|---|---|---|---|")
    bycls = defaultdict(list)
    for s in sites:
        bycls[s["cls"]].append(s)
    for cls in ("pq13", "classical13", "hrr", "tls12", "unknown"):
        ss = bycls.get(cls, [])
        if not ss:
            continue
        cells = []
        for cond in "CDGH":
            cells.append(f"{sum(s[f'fail_{cond}'] for s in ss)}/{sum(s[f'n_{cond}'] for s in ss)}")
        errs = Counter()
        for s in ss:
            for cond in "GH":
                for e in filter(None, s[f"errs_{cond}"].split(";")):
                    errs[e] += 1
        L.append(f"| {cls} | {len(ss)} | " + " | ".join(cells) + f" | {dict(errs) or '-'} |")
    L.append("")
    L.append("Sites where a guard condition failed but no control/drop connection did:\n")
    for s in sites:
        if (s["fail_G"] + s["fail_H"]) and not (s["fail_C"] + s["fail_D"]):
            L.append(f"- #{s['rank']} {s['domain']} ({s['cls']}): G {s['fail_G']}/{s['n_G']} H {s['fail_H']}/{s['n_H']}"
                     f" errs {s['errs_G']} {s['errs_H']}")
    L.append("")
    # SACK of sentinel
    H = [r for r in rows if r["cond"] == "H" and r.get("m_ok") and r.get("guard_own_frame")]
    Hc = [r for r in H if not r.get("head_retx")]
    L.append("## Does the server SACK the sentinel? (H = guard + tail dropped)\n")
    L.append(f"- H connections with the sentinel on the wire: {len(H)}; head not lost on the path: {len(Hc)}")
    L.append(f"- sentinel SACKed (any ACK): {sum(1 for r in Hc if r.get('sacked_guard'))} / {len(Hc)} (clean)")
    L.append(f"- server SACK permitted in SYN-ACK: {sum(1 for r in Hc if r.get('m_srv_sack'))} / {len(Hc)}")
    sg = [r["sacked_guard_ms"] - r["m_rtt_ms"] for r in Hc if r.get("sacked_guard_ms") is not None and r.get("m_rtt_ms")]
    L.append(f"- SACK arrival minus RTT, median {fmt(med(sg), 1)} ms (p10 {fmt(q(sg, .1), 1)}, p90 {fmt(q(sg, .9), 1)})\n")
    # recovery mechanism
    L.append("## Recovery mechanism (kernel counters per connection, tail-dropped conditions, head not lost)\n")
    L.append("The runner's counter list has no SACK-recovery counter (its name is TCPSackRecovery), so SACK/RACK "
             "recovery is inferred as: tail retransmitted, no TLP and no RTO counted.\n")
    L.append("| cond | n | TLP fired | neither TLP nor RTO (SACK/RACK) | RTO | tail retx − head, median ms | in RTTs |\n|---|---|---|---|---|---|---|")
    for cond in "DH":
        v = [r for r in rows if r["cond"] == cond and r.get("m_ok") and (r.get("drops_done") or 0) >= 1
             and not r.get("head_retx")]
        tr = [r["tail_retx_ms"] for r in v if r.get("tail_retx_ms") is not None]
        rr = [r["tail_retx_ms"] / r["m_rtt_ms"] for r in v if r.get("tail_retx_ms") is not None and r.get("m_rtt_ms")]
        L.append(f"| {cond} | {len(v)} | {sum(1 for r in v if (r.get('k_TCPLossProbes') or 0) > 0)} | "
                 f"{sum(1 for r in v if not (r.get('k_TCPLossProbes') or 0) and not (r.get('k_TCPTimeouts') or 0))} | "
                 f"{sum(1 for r in v if (r.get('k_TCPTimeouts') or 0) > 0)} | {fmt(med(tr), 1)} | {fmt(med(rr), 2)} |")
    L.append("")
    # penalties
    L.append("## Recovery time: per-site penalty (median ServerHello time, drop minus no-drop)\n")
    L.append("`base` = D − C; `guard` = H − G using only connections whose head was not lost on the path; "
             "`guard_vs_C` = H(clean) − C(clean).\n")
    L.append("| class | sites (base / guard) | base p25 / median / p75 | guard p25 / median / p75 | guard_vs_C median | median RTT |\n|---|---|---|---|---|---|")
    for cls in ("all", "pq13", "classical13", "hrr", "tls12"):
        ss = sites if cls == "all" else bycls.get(cls, [])
        pb = [s["pen_base"] for s in ss if s["pen_base"] is not None]
        pg = [s["pen_guard_clean"] for s in ss if s["pen_guard_clean"] is not None]
        pc = [s["pen_guard_vs_C"] for s in ss if s["pen_guard_vs_C"] is not None]
        if not ss:
            continue
        L.append(f"| {cls} | {len(pb)} / {len(pg)} | {fmt(q(pb, .25))} / **{fmt(med(pb))}** / {fmt(q(pb, .75))} | "
                 f"{fmt(q(pg, .25))} / **{fmt(med(pg))}** / {fmt(q(pg, .75))} | {fmt(med(pc))} | "
                 f"{fmt(med([s['rtt_ms'] for s in ss]), 1)} |")
    paired = [(s["pen_base"], s["pen_guard_clean"]) for s in sites
              if s["pen_base"] is not None and s["pen_guard_clean"] is not None]
    if paired:
        d = [a - b for a, b in paired]
        L.append(f"\nPaired sites: {len(paired)}; per-site saving (base − guard) median {fmt(med(d))} ms "
                 f"(p10 {fmt(q(d, .1))}, p90 {fmt(q(d, .9))}); guard faster at "
                 f"{sum(1 for x in d if x > 0)} / {len(d)} sites.")
        slow = [s for s in sites if s["pen_guard_clean"] is not None and s["pen_guard_clean"] > 2 * (s["rtt_ms"] or 0) + 100]
        L.append(f"Sites whose guard penalty still ≥ 2·RTT + 100 ms: {len(slow)}: "
                 + ", ".join(f"#{s['rank']} {s['domain']} ({fmt(s['pen_guard_clean'])} ms)" for s in slow[:25]))
    (out / "sentinel-summary.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    sys.exit(main())
