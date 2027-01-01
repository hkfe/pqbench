#!/usr/bin/env python3
"""Self-test of a running demo client: N connections per mode, with and without the simulated loss.

Talks to the client backend's local API (http://127.0.0.1:8480), so the numbers are exactly what
the page shows. Prints medians and checks the expected pattern.

    python3 demo/client/selftest.py [--n 20] [--url http://127.0.0.1:8480] [--out results.jsonl]
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import urllib.request

MODES = ["classical", "pq-baseline", "pq-ack2"]


def send(url: str, mode: str, drop: bool, i: int) -> dict:
    body = json.dumps({"text": f"self-test {mode}{' + lost packet' if drop else ''} #{i}", "mode": mode,
                       "drop": drop, "reconnect": True}).encode()
    req = urllib.request.Request(url + "/api/send", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n", type=int, default=20)
    ap.add_argument("--url", default="http://127.0.0.1:8480")
    ap.add_argument("--out")
    a = ap.parse_args()
    res: dict[tuple[str, bool], list[dict]] = {}
    out = open(a.out, "a") if a.out else None
    for i in range(1, a.n + 1):  # interleaved, so a slow minute on the network hits every cell alike
        for mode in MODES:
            for drop in (False, True):
                r = send(a.url, mode, drop, i)
                res.setdefault((mode, drop), []).append(r)
                if out:
                    out.write(json.dumps(r) + "\n")
        print(f"round {i}/{a.n} done", file=sys.stderr)
    med = {k: statistics.median(x["total_ms"] for x in v) for k, v in res.items()}
    rtt = statistics.median(x["rtt_ms"] for v in res.values() for x in v)
    print(f"\nround trip to the server (median): {rtt:.0f} ms\n")
    print(f"{'mode':12s} {'normal':>8s} {'lost pkt':>9s} {'extra':>7s}  ClientHello  drops")
    for m in MODES:
        a0, a1 = med[(m, False)], med[(m, True)]
        segs = sorted({x["ch_segments"] for x in res[(m, False)]})
        drops = sum(bool(x["dropped"]) for x in res[(m, True)])
        print(f"{m:12s} {a0:7.0f}  {a1:8.0f}  {a1 - a0:+6.0f}  {segs} segs   {drops}/{len(res[(m, True)])}")
    ok = True
    extra = {m: med[(m, True)] - med[(m, False)] for m in MODES}
    checks = [
        ("classical: the drop has nothing to hit", extra["classical"] < 30),
        ("PQ baseline: about 2 RTT + 200 ms extra", abs(extra["pq-baseline"] - (2 * rtt + 200)) < 80),
        ("PQ + ack_hold2: about 2 RTT extra", abs(extra["pq-ack2"] - 2 * rtt) < 80),
        ("ack_hold2 saves > 150 ms per loss", extra["pq-baseline"] - extra["pq-ack2"] > 150),
    ]
    print()
    for name, good in checks:
        ok &= good
        print(f"  [{'ok' if good else 'UNEXPECTED'}] {name}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
