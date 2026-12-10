#!/usr/bin/env python3
"""Analyse a realnet run: pcaps -> per-connection and per-site CSVs + a markdown summary.

    analyse_realnet.py RUN_DIR [--asn asn.csv] [--max-rank N]

Definitions are frozen in docs/swarm/REALNET-PREREG.md; this script implements them literally.
Writes RUN_DIR/connections.csv, RUN_DIR/sites.csv, RUN_DIR/summary.md, RUN_DIR/summary.json.
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pcapmetrics import analyse  # noqa: E402

PQ_GROUP = "X25519MLKEM768"
GOOGLE = {15169, 396982, 36040, 19527, 43515, 36384, 36492}
AKAMAI = {16625, 20940, 21342, 32787, 33905, 35994, 12222, 23454, 34164, 31108, 18717, 21357, 21399, 23455,
          24319, 18680, 20189, 16702, 17204, 213120, 393560}
MICROSOFT = {8075, 8068, 8069, 8070, 12076, 3598, 6584}
AMAZON = {16509, 14618, 7224, 8987, 62785}


def provider(asn: int | None, name: str, cloudfront: bool) -> str:
    n = (name or "").upper()
    if asn == 13335:
        return "Cloudflare"
    if asn in GOOGLE or n.startswith("GOOGLE"):
        return "Google"
    if asn in AKAMAI or "AKAMAI" in n:
        return "Akamai"
    if asn == 54113 or "FASTLY" in n:
        return "Fastly"
    if cloudfront:
        return "AWS CloudFront"
    if asn in AMAZON or n.startswith("AMAZON"):
        return "AWS (non-CloudFront)"
    if asn in MICROSOFT or "MICROSOFT" in n:
        return "Microsoft/Azure"
    if asn == 32934 or n.startswith("FACEBOOK"):
        return "Meta"
    if not asn:
        return "unknown"
    return "other"


def q(xs: list[float], p: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def med(xs):
    return statistics.median(xs) if xs else None


def fmt(x, nd=0):
    if x is None:
        return "–"
    return f"{x:.{nd}f}"


def pct(a, b):
    return f"{a}/{b} ({100 * a / b:.1f} %)" if b else f"{a}/0"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run", type=Path)
    ap.add_argument("--asn", type=Path)
    ap.add_argument("--max-rank", type=int, default=10**9)
    ap.add_argument("--tag", default="")
    args = ap.parse_args()
    run = args.run
    recs = [json.loads(l) for l in (run / "connections.jsonl").read_text().splitlines()]
    recs = [r for r in recs if r["rank"] <= args.max_rank]
    asn = {}
    if args.asn and args.asn.exists():
        with args.asn.open() as f:
            for row in csv.DictReader(f):
                asn[row["ip"]] = row

    conns = []
    for r in recs:
        if r["cond"] == "resolve":
            continue
        m = analyse(run / r["pcap"], r["sport"])
        d = {k: r.get(k) for k in ("rank", "domain", "host", "ip", "cond", "rep", "sport", "ok", "error",
                                   "verify_error", "version", "alpn")}
        d["hs_ok"] = d.pop("ok")
        d.update({f"m_{k}": v for k, v in m.row().items()})
        d["drops_done"] = r["bpf"].get("drops_done")
        d["k_lossprobes"] = r["kdelta"].get("TCPLossProbes", 0)
        d["k_timeouts"] = r["kdelta"].get("TCPTimeouts", 0)
        a = asn.get(r["ip"], {})
        d["asn"] = int(a["asn"]) if a.get("asn") else None
        d["as_name"] = a.get("as_name", "")
        d["provider"] = provider(d["asn"], d["as_name"], a.get("cloudfront") == "1")
        rtt = m.rtt_ms
        if r["cond"] == "D":
            d["valid"] = bool(m.ok and d["drops_done"] == 1 and m.syn_retx == 0)
            if m.partial_ack and rtt is not None and m.partial_ack_ms <= 1.5 * rtt + 10:
                d["pack_class"] = "immediate"
            elif m.partial_ack:
                d["pack_class"] = "delayed"
            else:
                d["pack_class"] = "none"
            d["retx_after_pack_ms"] = (m.tail_first_seen_ms - m.partial_ack_ms
                                       if m.partial_ack and m.tail_first_seen_ms is not None else None)
            d["mech"] = ("RTO" if d["k_timeouts"] else "TLP" if d["k_lossprobes"] else "other")
        else:
            d["valid"] = bool(m.ok and m.syn_retx == 0 and m.client_retx_segs == 0 and m.server_retx_segs == 0)
            d["pack_class"] = ("immediate" if m.partial_ack and rtt is not None and m.partial_ack_ms <= 1.5 * rtt + 10
                               else "delayed" if m.partial_ack else "none")
            d["retx_after_pack_ms"] = None
            d["mech"] = None
        d["_timeline"] = m.timeline
        conns.append(d)

    keys = [k for k in conns[0] if not k.startswith("_")] if conns else []
    with (run / f"connections{args.tag}.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader()
        w.writerows(conns)

    by_site: dict[int, list] = defaultdict(list)
    for d in conns:
        by_site[d["rank"]].append(d)
    all_ranks = sorted({r["rank"] for r in recs})
    sites = []
    for rank in all_ranks:
        cs = by_site.get(rank, [])
        ok_c = [d for d in cs if d["cond"] == "C" and d["m_ok"]]
        host = ok_c[-1]["host"] if ok_c else (cs[-1]["host"] if cs else None)
        cs_h = [d for d in cs if d["host"] == host]
        C = [d for d in cs_h if d["cond"] == "C" and d["valid"]]
        D = [d for d in cs_h if d["cond"] == "D" and d["valid"]]
        s = {"rank": rank, "domain": next((r["domain"] for r in recs if r["rank"] == rank), ""), "host": host,
             "reachable": bool(ok_c)}
        ref = ok_c[0] if ok_c else None
        s["ip"] = ref["ip"] if ref else None
        s["provider"] = ref["provider"] if ref else None
        s["asn"] = ref["asn"] if ref else None
        s["as_name"] = ref["as_name"] if ref else None
        s["tls_kind"] = ref["m_tls_kind"] if ref else None
        s["tls_version"] = ref["m_tls_version"] if ref else None
        s["group"] = ref["m_group"] if ref else None
        s["hrr_group"] = ref["m_hrr_group"] if ref else None
        if not ref:
            s["kex"] = "unreachable"
        elif ref["m_tls_kind"] == "HRR":
            s["kex"] = "hrr"
        elif ref["m_tls_version"] != "TLS1.3":
            s["kex"] = "tls12"
        elif ref["m_group"] == PQ_GROUP:
            s["kex"] = "pq"
        elif ref["m_group"]:
            s["kex"] = "classical"
        else:
            s["kex"] = "unknown"
        s["srv_sack"] = ref["m_srv_sack"] if ref else None
        s["srv_ts"] = ref["m_srv_ts"] if ref else None
        s["srv_mss"] = ref["m_srv_mss"] if ref else None
        s["ch_segments"] = ref["m_ch_segments"] if ref else None
        s["ch_len"] = ref["m_ch_len"] if ref else None
        s["n_ctrl"] = len(C)
        s["n_drop"] = len(D)
        s["rtt_ms"] = med([d["m_rtt_ms"] for d in C])
        s["sh_ctrl_ms"] = med([d["m_sh_ms"] for d in C])
        s["sh_drop_ms"] = med([d["m_sh_ms"] for d in D])
        s["penalty_ms"] = (s["sh_drop_ms"] - s["sh_ctrl_ms"]) if C and D else None
        s["penalty_rtt_adj_ms"] = (med([d["m_sh_ms"] - d["m_rtt_ms"] for d in D]) -
                                   med([d["m_sh_ms"] - d["m_rtt_ms"] for d in C])) if C and D else None
        classes = [d["pack_class"] for d in D]
        s["pack_classes"] = "/".join(classes)
        s["quick_ack"] = ("immediate" in classes) if D else None
        s["quick_ack_all"] = (all(c == "immediate" for c in classes)) if D else None
        s["pack_delay_ms"] = med([d["m_partial_ack_ms"] - d["m_rtt_ms"] for d in D if d["m_partial_ack"]])
        s["pack_sack"] = any(d["m_partial_ack_sack"] for d in D) if D else None
        s["ctrl_partial_ack"] = any(d["m_partial_ack"] for d in C) if C else None
        s["retx_ms"] = med([d["m_tail_first_seen_ms"] for d in D if d["m_tail_first_seen_ms"] is not None])
        s["retx_after_pack_ms"] = med([d["retx_after_pack_ms"] for d in D if d["retx_after_pack_ms"] is not None])
        s["mech"] = "/".join(d["mech"] for d in D)
        s["penalty_imposed"] = (s["penalty_ms"] >= 2 * s["rtt_ms"] + 100) if s["penalty_ms"] is not None else None
        sites.append(s)

    with (run / f"sites{args.tag}.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(sites[0].keys()))
        w.writeheader()
        for s in sites:
            w.writerow({k: (round(v, 2) if isinstance(v, float) else v) for k, v in s.items()})

    # ------------------------------------------------------------ summary
    L = []
    n = len(sites)
    reach = [s for s in sites if s["reachable"]]
    kex = Counter(s["kex"] for s in sites)
    L.append(f"# realnet summary{args.tag} ({n} sites attempted, ranks ≤ {max(all_ranks) if all_ranks else 0})\n")
    L.append("## Key exchange chosen by the server (control connections)\n")
    L.append("| outcome | sites | % of reachable |\n|---|---|---|")
    for k in ("pq", "classical", "hrr", "tls12", "unknown"):
        L.append(f"| {k} | {kex.get(k, 0)} | {100 * kex.get(k, 0) / max(1, len(reach)):.1f} |")
    L.append(f"| unreachable | {kex.get('unreachable', 0)} | – |\n")
    L.append("HRR groups: " + ", ".join(f"{g}: {c}" for g, c in Counter(s["hrr_group"] for s in sites
                                                                        if s["kex"] == "hrr").items()))
    L.append("Classical groups: " + ", ".join(f"{g}: {c}" for g, c in Counter(s["group"] for s in sites
                                                                             if s["kex"] == "classical").items()))
    segs = Counter(s["ch_segments"] for s in reach)
    L.append(f"\nClientHello segments (control, first transmission): {dict(segs)}; "
             f"ClientHello record sizes: {dict(Counter(s['ch_len'] for s in reach))}\n")

    an = [s for s in reach if s["n_drop"] and s["n_ctrl"]]
    L.append(f"## Partial-ACK behaviour and penalty ({len(an)} sites with ≥1 valid control and ≥1 valid drop)\n")
    qa = sum(1 for s in an if s["quick_ack"])
    qa_all = sum(1 for s in an if s["quick_ack_all"])
    pen = sum(1 for s in an if s["penalty_imposed"])
    L.append(f"- quick-ACK of the partial ClientHello (immediate in ≥1 drop trial): **{pct(qa, len(an))}**; "
             f"in every drop trial: {pct(qa_all, len(an))}")
    L.append(f"- partial-ACK class per drop trial: {dict(Counter(d['pack_class'] for d in conns if d['cond'] == 'D' and d['valid']))}")
    L.append(f"- penalty imposed (penalty ≥ 2·RTT + 100 ms): **{pct(pen, len(an))}**")
    pq_an = [s for s in an if s["kex"] == "pq"]
    L.append(f"- among PQ-negotiating sites: quick-ACK {pct(sum(1 for s in pq_an if s['quick_ack']), len(pq_an))}, "
             f"penalty {pct(sum(1 for s in pq_an if s['penalty_imposed']), len(pq_an))}")
    L.append(f"- retransmission mechanism (kernel counters, drop trials): {dict(Counter(d['mech'] for d in conns if d['cond'] == 'D' and d['valid']))}")
    vd = [d for d in conns if d["cond"] == "D" and d["valid"]]
    pk = [d["m_partial_ack_ms"] - d["m_rtt_ms"] for d in vd if d["m_partial_ack"]]
    L.append(f"- partial-ACK arrival minus RTT (ms; ≈ server hold time): p10 {fmt(q(pk, .1), 1)}, median "
             f"{fmt(med(pk), 1)}, p90 {fmt(q(pk, .9), 1)}, max {fmt(max(pk) if pk else None, 1)}")
    rx = [d["m_tail_first_seen_ms"] for d in vd if d["m_tail_first_seen_ms"] is not None]
    L.append(f"- tail retransmission after the head (ms): p10 {fmt(q(rx, .1))}, median {fmt(med(rx))}, "
             f"p90 {fmt(q(rx, .9))}")
    rap = [d["retx_after_pack_ms"] - (2 * d["m_rtt_ms"] + 200) for d in vd if d["retx_after_pack_ms"] is not None]
    L.append(f"- retransmission after the partial ACK minus the model 2·RTT + 200 ms (ms): p10 {fmt(q(rap, .1))}, "
             f"median {fmt(med(rap))}, p90 {fmt(q(rap, .9))}")
    vc = [d for d in conns if d["cond"] == "C" and d["valid"]]
    L.append(f"- control trials with a separate ACK of the head before the tail's ACK: "
             f"{pct(sum(1 for d in vc if d['m_partial_ack']), len(vc))}")
    L.append(f"- server SACK-permitted: {pct(sum(1 for s in reach if s['srv_sack']), len(reach))}; "
             f"timestamps: {pct(sum(1 for s in reach if s['srv_ts']), len(reach))}\n")

    def dist_row(label, group):
        p = [s["penalty_ms"] for s in group if s["penalty_ms"] is not None]
        r = [s["rtt_ms"] for s in group if s["rtt_ms"] is not None]
        return (f"| {label} | {len(group)} | {sum(1 for s in group if s['kex'] == 'pq')} | "
                f"{sum(1 for s in group if s['quick_ack'])} | {sum(1 for s in group if s['penalty_imposed'])} | "
                f"{fmt(med(r), 1)} | {fmt(q(p, .25))} | {fmt(med(p))} | {fmt(q(p, .75))} | {fmt(q(p, .9))} |")

    hdr = ("| group | sites | PQ | quick-ACK | penalty imposed | RTT med (ms) | penalty p25 | median | p75 | p90 |\n"
           "|---|---|---|---|---|---|---|---|---|---|")
    L.append("## Penalty distribution (ms, per-site median drop − median control time to ServerHello)\n")
    L.append(hdr)
    L.append(dist_row("all", an))
    for cls in ("immediate", "delayed", "none"):
        L.append(dist_row(f"partial ACK: {cls}", [s for s in an if s["pack_classes"].split("/")[0] == cls]))
    L.append("\n## Per provider\n")
    L.append(hdr)
    provs = Counter(s["provider"] for s in an)
    for prov, _ in provs.most_common():
        L.append(dist_row(prov, [s for s in an if s["provider"] == prov]))
    other = [s for s in an if s["provider"] == "other"]
    L.append("\n## 'other' by AS (≥2 sites)\n")
    L.append(hdr)
    for name, c in Counter(s["as_name"] for s in other).most_common():
        if c >= 2:
            L.append(dist_row(f"AS{next(s['asn'] for s in other if s['as_name'] == name)} {name[:40]}",
                              [s for s in other if s["as_name"] == name]))
    (run / f"summary{args.tag}.md").write_text("\n".join(L) + "\n")
    summ = {"n_sites": n, "reachable": len(reach), "kex": dict(kex), "analysable": len(an), "quick_ack": qa,
            "quick_ack_all": qa_all, "penalty_imposed": pen}
    (run / f"summary{args.tag}.json").write_text(json.dumps(summ, indent=2))
    # example timelines
    with (run / f"timelines{args.tag}.txt").open("w") as f:
        for d in conns:
            f.write(f"## #{d['rank']} {d['host']} {d['ip']} {d['provider']} {d['cond']}{d['rep']} "
                    f"pack={d['pack_class']} sh={fmt(d['m_sh_ms'], 1)} rtt={fmt(d['m_rtt_ms'], 1)}\n")
            for t, desc in d["_timeline"][:30]:
                f.write(f"  {t:9.2f} ms  {desc}\n")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    sys.exit(main())
