#!/usr/bin/env python3
"""Map server IPs to origin ASN / AS name (Team Cymru bulk whois) and tag AWS CloudFront prefixes
(AWS's public ip-ranges.json). Only the server IP addresses are sent; nothing about the user.

    asn_lookup.py connections.jsonl asn.csv
"""
from __future__ import annotations

import csv
import ipaddress
import json
import socket
import sys
import urllib.request
from pathlib import Path


def cymru(ips: list[str]) -> dict[str, dict]:
    query = "begin\nverbose\n" + "\n".join(ips) + "\nend\n"
    with socket.create_connection(("whois.cymru.com", 43), timeout=60) as s:
        s.sendall(query.encode())
        chunks = []
        while True:
            b = s.recv(65536)
            if not b:
                break
            chunks.append(b)
    res = {}
    for line in b"".join(chunks).decode(errors="replace").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 7 or not parts[0].isdigit():
            continue
        asn, ip, prefix, cc, _reg, _alloc, name = parts[:7]
        res[ip] = {"asn": int(asn), "prefix": prefix, "cc": cc, "as_name": name}
    return res


def cloudfront_nets() -> list:
    req = urllib.request.Request("https://ip-ranges.amazonaws.com/ip-ranges.json",
                                 headers={"User-Agent": "research-client"})
    data = json.load(urllib.request.urlopen(req, timeout=60))
    return [ipaddress.ip_network(p["ip_prefix"]) for p in data["prefixes"] if p["service"] == "CLOUDFRONT"]


def main() -> int:
    src, dst = Path(sys.argv[1]), Path(sys.argv[2])
    ips = sorted({json.loads(l)["ip"] for l in src.read_text().splitlines() if json.loads(l).get("ip")})
    info = cymru(ips)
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
