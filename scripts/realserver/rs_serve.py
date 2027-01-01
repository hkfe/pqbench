#!/usr/bin/env python3
"""Serve one pqbench-core handshake after another on the real server, with per-connection BPF counters.

``pqbench-core server`` serves exactly ONE handshake per process. This loop, run as root in tmux on
the server (docs/swarm/PREREG-DEVBOX-REALSERVER.md):

    1. zeroes ``pq_stats`` (rs_tc.py's pinned maps) while NO listener exists, so no connection can
       be in flight;
    2. starts ``pqbench-core server`` (hybrid, one cert dir) and waits for its READY line;
    3. waits for it to exit (handshake + close, or its accept timeout);
    4. reads the arm config and the counters, and appends one JSON line: the server's TrialResult,
       the config that was live, the counters, and wall-clock spawn / ready / exit times.

Accept timeouts (no client came) are counted, not logged per line. The arm is switched from
outside with ``rs_tc.py arm`` while the client is paused between blocks; each record carries the
config read after the connection, so a mismatch would be visible.

    sudo BPFTOOL=... python3 rs_serve.py --core .../pqbench-core --cert-dir certs/rsa2048/depth2 \\
        --bind 100.84.122.108:18443 --out server.jsonl

SIGTERM / SIGINT stop it after killing the current server process.
"""
from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rs_tc  # noqa: E402

STOP = False
CURRENT: subprocess.Popen | None = None


def _stop(_sig: int, _frm: object) -> None:
    global STOP
    STOP = True
    if CURRENT is not None and CURRENT.poll() is None:
        CURRENT.kill()


def serve_once(args: argparse.Namespace) -> dict | None:
    rs_tc.reset_stats()
    argv = [args.core, "server", "--bind", args.bind, "--kex", "hybrid", "--cert-dir", args.cert_dir,
            "--timeout-ms", str(args.accept_timeout_ms), "--sni", args.sni]
    t_spawn = time.time()
    global CURRENT
    p = CURRENT = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    t_ready = None
    assert p.stderr is not None
    while True:
        line = p.stderr.readline()
        if not line:
            break
        if line.startswith("READY"):
            t_ready = time.time()
            break
    try:
        out, err = p.communicate(timeout=args.accept_timeout_ms / 1000 + 15)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    t_exit = time.time()
    try:
        result = json.loads(out.strip().splitlines()[-1]) if out.strip() else None
    except (json.JSONDecodeError, IndexError):
        result = None
    rec = {"t_spawn": t_spawn, "t_ready": t_ready, "t_exit": t_exit, "rc": p.returncode,
           "cfg": rs_tc.read_cfg(), "stats": rs_tc.read_stats(), "server": result,
           "stderr_tail": (err or "")[-300:]}
    if result is None or not result.get("peer_addr"):
        return None  # accept timeout: no client
    return rec


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--core", required=True)
    ap.add_argument("--cert-dir", required=True)
    ap.add_argument("--bind", required=True)
    ap.add_argument("--sni", default="pqbench.local")
    ap.add_argument("--accept-timeout-ms", type=int, default=20_000)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    idle = served = 0
    with open(args.out, "a") as fh:
        while not STOP:
            rec = serve_once(args)
            if rec is None:
                idle += 1
                continue
            served += 1
            rec["seq"] = served
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            print(f"[{time.strftime('%H:%M:%S')}] #{served} peer={rec['server'].get('peer_addr')} "
                  f"ok={rec['server'].get('success')} held={rec['stats']['acks_withheld']} "
                  f"hold={rec['cfg']['ack_hold']} (idle timeouts {idle})", flush=True)
    print(f"stopped: served {served}, idle timeouts {idle}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
