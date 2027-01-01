#!/usr/bin/env python3
"""Health/progress snapshot of the running devbox population sweep (NO outcome analysis: blind by design).

    python -I scripts/devbox/snapshot_progress.py DATA_DIR > snapshot.md

Reports only what cannot reveal the arm comparison:
* per-worker trial counts (from each worker's log) and per-worker x network-cell counts;
* failures pooled over both arms (no per-arm split, no handshake times);
* RTT verification rows per worker (read-only through ResultRepository): count, ok, measured-median range;
* the sysmon summary (load average, per-CPU softirq/busy share).
"""
from __future__ import annotations

import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from pqbench.storage import ResultRepository

LINE = re.compile(r"^\[(\d+)/(\d+)\] #\d+ (\d+)ms/(\d+)% \S+ rep \d+ (warmup )?(ok|FAIL)(\[\w+\])?")


def main() -> int:
    d = Path(sys.argv[1])
    start = (d / "driver.log").read_text().splitlines()[0]
    print(f"# Devbox population sweep: progress snapshot {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
    print("Blind health check only (no outcome analysis, no per-arm numbers) — see PREREG-DEVBOX-POPULATION.md.\n")
    print(f"Driver: `{start}`\n")
    rows, cells, tot, fails, kinds = [], defaultdict(Counter), 0, 0, Counter()
    for log in sorted(d.glob("w*.log")):
        w = int(log.stem[1:])
        done = planned = f = 0
        for line in log.read_text(errors="replace").splitlines():
            m = LINE.match(line)
            if not m:
                continue
            done, planned = int(m.group(1)), int(m.group(2))
            cells[w][f"{m.group(3)}/{m.group(4)}"] += 1
            if m.group(6) == "FAIL":
                f += 1
                kinds[(m.group(7) or "[?]").strip("[]")] += 1
        vs = []
        try:
            with ResultRepository.open_read_only(d / f"{log.stem}.db") as repo:
                rid = repo.latest_run_id()
                vs = repo.fetch_profile_verifications(rid) if rid is not None else []
        except Exception as exc:  # noqa: BLE001 - a busy database must not break the snapshot
            vs = []
            print(f"note: {log.stem}.db not readable now ({type(exc).__name__})\n")
        by = defaultdict(list)
        for v in vs:
            if v.rtt_median_ms is not None:
                by[int(round(v.configured_rtt_ms))].append(v.rtt_median_ms)
        rng = "; ".join(f"{r}: {min(x):.2f}-{max(x):.2f}" for r, x in sorted(by.items()))
        rows.append(f"| {w} | {done:,} / {planned:,} ({100*done/max(1, planned):.1f} %) | {f} | "
                    f"{len(vs)} / {sum(1 for v in vs if v.ok)} | {rng} |")
        tot += done
        fails += f
    print(f"**Total trials executed (incl. warm-up): {tot:,}; failures (both arms pooled): {fails:,} "
          f"({100*fails/max(1, tot):.3f} %)**; by kind: {dict(kinds)}\n")
    print("| worker | trials done | failed | RTT checks / ok | measured RTT median range (ms) |\n|---|---|---|---|---|")
    print("\n".join(rows))
    allc = sorted({c for w in cells for c in cells[w]}, key=lambda s: tuple(map(int, s.split("/"))))
    print("\nTrials per worker x network cell (RTT ms / GE loss %, both arms):\n")
    print("| worker | " + " | ".join(allc) + " |\n|---|" + "---|" * len(allc))
    for w in sorted(cells):
        print(f"| {w} | " + " | ".join(f"{cells[w][c]:,}" for c in allc) + " |")
    sm = d / "sysmon.csv"
    if sm.is_file():
        first, last, loads = {}, {}, []
        with open(sm) as fh:
            next(fh)
            for line in fh:
                p = line.strip().split(",")
                if len(p) < 11:
                    continue
                cpu = int(p[3])
                vals = [int(v) for v in p[4:11]]
                first.setdefault(cpu, vals)
                last[cpu] = vals
                loads.append(float(p[1]))
        print(f"\nLoad average (1 min) over the run: min {min(loads):.2f}, mean {sum(loads)/len(loads):.2f}, "
              f"max {max(loads):.2f}\n")
        print("| cpu | softirq % | busy % |\n|---|---|---|")
        for cpu in sorted(last):
            dd = [b - a for a, b in zip(first[cpu], last[cpu])]
            t = sum(dd) or 1
            print(f"| {cpu} | {100*dd[6]/t:.2f} | {100*(t-dd[3]-dd[4])/t:.1f} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
