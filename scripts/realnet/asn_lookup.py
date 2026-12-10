#!/usr/bin/env python3
"""Map server IPs to origin ASN / AS name (Team Cymru, DNS interface) and tag AWS CloudFront prefixes
(AWS's public ip-ranges.json). Only the server IP addresses are sent; nothing about the user.

    asn_lookup.py connections.jsonl asn.csv [ip2asn-v4.tsv.gz]

With the third argument, the public iptoasn.com dataset (https://iptoasn.com/data/ip2asn-v4.tsv.gz) is
used offline; Team Cymru's DNS interface is only queried for IPs the dataset does not cover.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import subprocess
import sys
import urllib.request
from pathlib import Path


def _dig_txt(names: list[str]) -> dict[str, str]:
    """Batch TXT lookups with dig; returns name -> first TXT string."""
    out: dict[str, str] = {}
    for attempt, size in enumerate((100, 20, 1, 1)):
        todo = [n for n in names if n.lower() not in out]
        for i in range(0, len(todo), size):
            batch = "\n".join(f"{n} TXT" for n in todo[i:i + size]) + "\n"
            r = subprocess.run(["dig", "+noall", "+answer", "+time=3", "+tries=2", "-f", "-"], input=batch,
                               capture_output=True, text=True)
            for line in r.stdout.splitlines():
                parts = line.split(None, 4)
                if len(parts) == 5 and parts[3] == "TXT":
                    out.setdefault(parts[0].rstrip(".").lower(), parts[4].strip().strip('"'))
        if attempt and len(todo) == 0:
            break
    return out


def cymru(ips: list[str]) -> dict[str, dict]:
    """Team Cymru IP-to-ASN over DNS (origin.asn.cymru.com, then ASn.asn.cymru.com for the name).
    The whois port (43) is blocked on this network; the DNS interface carries the same data."""
    rev = {ip: ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com" for ip in ips}
    org = _dig_txt(list(rev.values()))
    res = {}
    for ip, name in rev.items():
        txt = org.get(name)
        if not txt:
            continue
        f = [x.strip() for x in txt.split("|")]
        asn = f[0].split()[0]  # multi-origin prefixes list several ASNs; take the first
        res[ip] = {"asn": int(asn), "prefix": f[1], "cc": f[2]}
    asns = sorted({d["asn"] for d in res.values()})
    names = _dig_txt([f"as{a}.asn.cymru.com" for a in asns])
    for d in res.values():
        txt = names.get(f"as{d['asn']}.asn.cymru.com", "")
        d["as_name"] = txt.split("|")[-1].strip() if txt else ""
    return res


def cloudfront_nets() -> list:
    req = urllib.request.Request("https://ip-ranges.amazonaws.com/ip-ranges.json",
                                 headers={"User-Agent": "research-client"})
    data = json.load(urllib.request.urlopen(req, timeout=60))
    return [ipaddress.ip_network(p["ip_prefix"]) for p in data["prefixes"] if p["service"] == "CLOUDFRONT"]


def iptoasn(ips: list[str], dataset: Path) -> dict[str, dict]:
    """Offline lookup in the public iptoasn.com ip2asn-v4 dataset (range start, end, ASN, cc, name)."""
    import bisect
    import gzip
    starts, rows = [], []
    with gzip.open(dataset, "rt") as f:
        for line in f:
            a, b, asn, cc, name = line.rstrip("\n").split("\t")
            starts.append(int(ipaddress.ip_address(a)))
            rows.append((int(ipaddress.ip_address(b)), int(asn), cc, name, a, b))
    res = {}
    for ip in ips:
        x = int(ipaddress.ip_address(ip))
        i = bisect.bisect_right(starts, x) - 1
        if i >= 0 and x <= rows[i][0] and rows[i][1] != 0:
            end, asn, cc, name, a, b = rows[i]
            res[ip] = {"asn": asn, "prefix": f"{a}-{b}", "cc": cc, "as_name": name}
    return res


def main() -> int:
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    dataset = Path(sys.argv[3]) if len(sys.argv) > 3 else None
    ips = sorted({json.loads(l)["ip"] for l in src.read_text().splitlines() if json.loads(l).get("ip")})
    info = iptoasn(ips, dataset) if dataset else {}
    missing = [ip for ip in ips if ip not in info]
    if missing:
        info.update(cymru(missing))
    cf = cloudfront_nets()
    with dst.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "asn", "prefix", "cc", "as_name", "cloudfront"])
        for ip in ips:
            d = info.get(ip, {})
            a = ipaddress.ip_address(ip)
            w.writerow([ip, d.get("asn", ""), d.get("prefix", ""), d.get("cc", ""), d.get("as_name", ""),
                        int(any(a in n for n in cf))])
    print(f"{len(ips)} IPs, {len(info)} mapped -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
