#!/usr/bin/env python3
"""Manipulation check of the iw_fit pilot (docs/swarm/prelim/PRELIM-IW-FIT.md): is the server's first flight sent
in ONE burst or split by an ACK wait?  PRELIMINARY, not frozen.

    python -I scripts/analyse_iw_fit_pcap.py --db pilot.db --pcap-root DIR [--json out.json] [--timelines out.txt]

For every successful measured trial whose pcap was retained it reads the capture (taken on the client veth), takes the
server-to-client TCP data segments up to the client's first data segment after the server started sending (that is the
client's Finished, so the segments before it are the server's first flight), and reports per (chain, RTT, arm):

* flight segments and payload bytes;
* bursts: the flight is split at every gap between consecutive server segments longer than 0.5 x the configured RTT
  (an ACK wait: no ACK can reach the server sooner, and the client tap sees the second burst one RTT later);
* the largest such gap (ms), the first burst's segment count, and the client's SYN advertised window.

A flight is "one burst" when it has exactly one burst.  Nothing is written to any database.
"""
from __future__ import annotations

import argparse
import json
import statistics
import struct
from collections import defaultdict
from pathlib import Path
from typing import Any

import dpkt

from pqbench.storage import ResultRepository


def read_flight(path: Path) -> dict[str, Any] | None:
    pkts: list[tuple[float, bool, int, int, int]] = []  # (ts, s2c?, payload, flags, window)
    server_port = None
    with path.open("rb") as fh:
        magic = fh.read(4)
        fh.seek(0)
        reader = dpkt.pcapng.Reader(fh) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
        link = reader.datalink()
        syn_window = None
        client_ip = None
        for ts, buf in reader:
            try:
                eth = dpkt.ethernet.Ethernet(buf) if link == dpkt.pcap.DLT_EN10MB else dpkt.ip.IP(buf)
                ip = eth.data if link == dpkt.pcap.DLT_EN10MB else eth
                tcp = ip.data
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(ip, dpkt.ip.IP) or not isinstance(tcp, dpkt.tcp.TCP):
                continue
            flags = tcp.flags
            if (flags & dpkt.tcp.TH_SYN) and not (flags & dpkt.tcp.TH_ACK):
                client_ip, server_port, syn_window = ip.src, tcp.dport, tcp.win
                continue
            if client_ip is None or server_port not in (tcp.sport, tcp.dport):
                continue
            s2c = ip.src != client_ip
            pkts.append((float(ts), s2c, len(tcp.data), flags, tcp.win))
    data = [(ts, s2c, n) for ts, s2c, n, *_ in pkts if n > 0]
    first_s = next((i for i, (_, s2c, _) in enumerate(data) if s2c), None)
    if first_s is None:
        return None
    # the flight ends at the client's Finished: its first data segment bigger than the 6-byte compatibility CCS, which
    # rustls sends as soon as it has processed the ServerHello (before the rest of a split flight has even arrived)
    end = next((i for i in range(first_s, len(data)) if not data[i][1] and data[i][2] > 6), len(data))
    flight = [d for d in data[first_s:end] if d[1]]
    if not flight:
        return None
    # a retransmission repeats a sequence number; at 0 % loss there are none, so every data segment is distinct
    return {"ts": [d[0] for d in flight], "bytes": [d[2] for d in flight], "syn_window": syn_window}


def bursts(ts: list[float], rtt_ms: float) -> tuple[int, float, int]:
    gaps = [(b - a) * 1000.0 for a, b in zip(ts, ts[1:])]
    thr = 0.5 * rtt_ms
    cuts = [i for i, g in enumerate(gaps) if g > thr]
    first = (cuts[0] + 1) if cuts else len(ts)
    return len(cuts) + 1, (max(gaps) if gaps else 0.0), first


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True, type=Path)
    ap.add_argument("--pcap-root", required=True, type=Path, help="the --pcap-dir the sweep was given")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--timelines", type=Path, help="write one example timeline per (chain, rtt, arm)")
    args = ap.parse_args()

    with ResultRepository.open_read_only(args.db) as repo:
        rid = repo.latest_run_id()
        trials = repo.fetch_trials(rid, include_warmup=False)
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    examples: dict[tuple, str] = {}
    missing = 0
    for t in trials:
        if not t.success or not t.pcap_path:
            continue
        p = Path(t.pcap_path)
        if not p.is_absolute():
            p = args.pcap_root / p.relative_to(p.parts[0]) if not (args.pcap_root / p).exists() else args.pcap_root / p
        if not p.exists():
            cand = list(args.pcap_root.rglob(Path(t.pcap_path).name))
            if not cand:
                missing += 1
                continue
            p = cand[0]
        fl = read_flight(p)
        if fl is None:
            missing += 1
            continue
        nb, maxgap, first = bursts(fl["ts"], t.configured_rtt_ms)
        key = (f"{t.kex_group}|{t.cert_profile}|d{t.chain_depth}", int(round(t.latency_ms)), t.recovery_arm)
        groups[key].append({"segs": len(fl["bytes"]), "bytes": sum(fl["bytes"]), "bursts": nb, "max_gap_ms": maxgap,
                            "first_burst": first, "syn_window": fl["syn_window"], "iw": t.server_initcwnd,
                            "hs_ms": t.handshake_ns / 1e6, "retrans": t.retransmit_count})
        if key not in examples:
            t0 = fl["ts"][0]
            examples[key] = " ".join(f"{(x - t0) * 1000:.1f}ms/{b}B" for x, b in zip(fl["ts"], fl["bytes"]))
    rows = []
    for key in sorted(groups):
        g = groups[key]
        n = len(g)
        one = sum(1 for r in g if r["bursts"] == 1)
        rows.append({
            "chain": key[0], "rtt_ms": key[1], "arm": key[2], "n": n,
            "flight_segments_median": statistics.median(r["segs"] for r in g),
            "flight_bytes_median": statistics.median(r["bytes"] for r in g),
            "one_burst_share": one / n,
            "first_burst_segments_median": statistics.median(r["first_burst"] for r in g),
            "max_gap_ms_median": round(statistics.median(r["max_gap_ms"] for r in g), 2),
            "syn_window_min": min(r["syn_window"] for r in g),
            "server_initcwnd": sorted({r["iw"] for r in g}, key=lambda x: (x is None, x)),
            "retransmits_max": max((r["retrans"] or 0) for r in g),
            "handshake_ms_median": round(statistics.median(r["hs_ms"] for r in g), 2),
        })
    hdr = ("chain", "rtt_ms", "arm", "n", "flight_segments_median", "flight_bytes_median", "one_burst_share",
           "first_burst_segments_median", "max_gap_ms_median", "syn_window_min", "server_initcwnd", "retransmits_max",
           "handshake_ms_median")
    print("\t".join(hdr))
    for r in rows:
        print("\t".join(str(r[h]) for h in hdr))
    print(f"# pcaps unreadable or missing: {missing}")
    if args.json:
        args.json.write_text(json.dumps({"rows": rows, "missing": missing}, indent=1))
    if args.timelines:
        args.timelines.write_text("\n".join(f"{k[0]} rtt={k[1]} arm={k[2]}: {v}" for k, v in sorted(examples.items())) + "\n")


if __name__ == "__main__":
    main()
