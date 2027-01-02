#!/usr/bin/env python3
"""POST HOC (not pre-registered) sensitivity check for the devbox test 1 replication.

This was added after the run started, when a disclosure came in: another agent's cleanup briefly set lima0
gso_max_segs to 65535 at 14:45:58-14:46:03Z (block 56 idx 17-19 and block 57 idx 0-1 by time). This script
re-runs the FROZEN tests and manipulation checks of analyse_realserver.py (imported, unchanged) on the
primary summary.csv, minus the listed blocks. It does not replace the pre-registered verdicts.

    python3 scripts/realserver/sensitivity_replication.py --summary OUT/summary.csv --exclude-blocks 56 57
"""
from __future__ import annotations

import argparse
import csv
import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))

import analyse_realserver as A  # noqa: E402


def num(v: str) -> float | None:
    return None if v in ("", "None") else float(v)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--summary", type=Path, required=True)
    ap.add_argument("--exclude-blocks", type=int, nargs="+", required=True)
    a = ap.parse_args()
    rows = []
    with a.summary.open() as fh:
        for r in csv.DictReader(fh):
            if int(r["block"]) in a.exclude_blocks or r["status"] != "valid":
                continue
            rows.append({"arm": r["arm"], "cond": r["cond"], "outcome_ms": float(r["outcome_ms"]),
                         "rtt_ms": float(r["rtt_ms"]), "joined": r["joined"] == "True",
                         "partial_ack": r["partial_ack"] == "True", "srv_acks_withheld": num(r["srv_acks_withheld"]),
                         "srv_partial_acks_seen": num(r["srv_partial_acks_seen"]),
                         "srv_first_partial_ack_us": num(r["srv_first_partial_ack_us"])})
    cells = {(arm, c): np.array([r["outcome_ms"] for r in rows if r["arm"] == arm and r["cond"] == c])
             for arm in A.ARMS for c in A.CONDS}
    t = A.tests(cells, np.array([r["rtt_ms"] for r in rows]))
    m = A.manipulation(rows)
    print(f"# Post hoc sensitivity: excluding blocks {a.exclude_blocks} (valid trials left: {len(rows)})\n")
    print("n per cell: " + ", ".join(f"{k[0]} {k[1]} {len(v)}" for k, v in cells.items()))
    for k in ("M1", "M2"):
        print(f"- {k}: {m[k][0]}/{m[k][1]} = {m[k][2]:.1%}")
    h1, h2, h3 = t["H1"], t["H2"], t["H3"]
    print(f"- H1: {h1['estimate']:.2f} ms, upper95 {h1['upper95']:.2f}: {h1['verdict']}")
    print(f"- H2: penalty {h2['penalty']:.2f}, 2 RTT {2 * h2['rtt']:.2f}, excess {h2['estimate']:.2f}, upper95 "
          f"{h2['upper95']:.2f}: {h2['verdict']}")
    print(f"- H3: {h3['estimate']:.3f} ms, 90 % [{h3['lo90']:.3f}, {h3['hi90']:.3f}]: {h3['verdict']}")
    return 0 if not math.isnan(h1["estimate"]) else 1


if __name__ == "__main__":
    sys.exit(main())
