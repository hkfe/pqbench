#!/usr/bin/env python3
"""timer_overshoot.py -- how late does an idle vCPU wake from a kernel timer?  No network involved.

Sleeps for each requested duration with the thread's timer slack set to 1 ns (prctl
PR_SET_TIMERSLACK), so the only lateness left is the kernel's and the hypervisor's, and prints one
TSV row per duration:

    case  sleep_ms  n  overshoot_min  overshoot_median  overshoot_p90  overshoot_max   (all in ms)

If the netem RTT offset is caused by idle-vCPU timer wakeup latency, the median overshoot of a
``latency/2`` sleep here should be about half the ping offset at that latency (one late timer per
direction).  Usage: timer_overshoot.py LABEL [N] [MS ...]
"""
import ctypes
import statistics
import sys
import time

PR_SET_TIMERSLACK = 29


def main() -> None:
    label = sys.argv[1] if len(sys.argv) > 1 else "overshoot"
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    durations = [float(x) for x in sys.argv[3:]] or [1.0, 5.0, 12.5, 25.0, 50.0, 100.0]
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_TIMERSLACK, 1, 0, 0, 0) != 0:
        print("warning: PR_SET_TIMERSLACK failed", file=sys.stderr)
    for ms in durations:
        over = []
        for _ in range(n):
            t0 = time.monotonic_ns()
            time.sleep(ms / 1000.0)
            over.append((time.monotonic_ns() - t0) / 1e6 - ms)
        over.sort()
        p90 = over[int(0.9 * (len(over) - 1))]
        print(f"{label}\t{ms:g}\t{n}\t{over[0]:.3f}\t{statistics.median(over):.3f}\t{p90:.3f}\t{over[-1]:.3f}", flush=True)


if __name__ == "__main__":
    main()
