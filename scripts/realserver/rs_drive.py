#!/usr/bin/env python3
"""Drive the real-server test from the Mac (docs/swarm/PREREG-DEVBOX-REALSERVER.md).

For each block k (from --start-block, so a stopped run resumes at a block boundary):
    1. switch the server's arm with ``rs_tc.py arm`` over ssh (block k's arm = ARMS[k % 2]: base
       first, then strict alternation), while the client is idle;
    2. check that the server's serve loop (rs_serve.py) is running;
    3. run one client block (rs_client.py) in the Lima VM: n_drop D + n_ctl C connections.

The server side expects, on the devbox in --devbox-dir: env.sh (exports PY = a python with the
pqbench package importable, BPFTOOL = an absolute bpftool path) and code/ (this repository).
The VM side expects --vm-code (this repository's scripts/) and the CA file --vm-ca.
"""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import time

ARMS = ("base", "ack_hold2")
SSH_OPTS = ["-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/rs-ssh-%r@%h-%p", "-o", "ControlPersist=15m",
            "-o", "ServerAliveInterval=15"]


def arm_of(block: int) -> str:
    return ARMS[block % 2]


def ssh(host: str, cmd: str, timeout: float = 60) -> str:
    r = subprocess.run(["ssh", *SSH_OPTS, host, cmd], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"ssh {host} {cmd!r} failed ({r.returncode}): {r.stderr.strip()[:300]}")
    return r.stdout


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--devbox", default="h7-devbox")
    ap.add_argument("--devbox-dir", default="~/work/adam/test1")
    ap.add_argument("--vm", default="pqbench")
    ap.add_argument("--vm-code", default="/home/helios.guest/rs/code")
    ap.add_argument("--vm-ca", default="/home/helios.guest/rs/ca.pem")
    ap.add_argument("--vm-out", required=True)
    ap.add_argument("--server-ip", default="100.84.122.108")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--iface", default="lima0")
    ap.add_argument("--blocks", type=int, default=40)
    ap.add_argument("--start-block", type=int, default=0)
    ap.add_argument("--n-drop", type=int, default=10)
    ap.add_argument("--n-ctl", type=int, default=10)
    ap.add_argument("--gap", type=float, default=1.0)
    args = ap.parse_args()
    d = args.devbox_dir
    for k in range(args.start_block, args.blocks):
        arm = arm_of(k)
        out = ssh(args.devbox, f"cd {d} && . ./env.sh && sudo BPFTOOL=$BPFTOOL $PY "
                               f"code/scripts/realserver/rs_tc.py arm --arm {arm} --port {args.port}")
        cfg = json.loads(out.strip().splitlines()[-1])["cfg"]
        if cfg["ack_hold"] != (arm == "ack_hold2") or cfg["port"] != args.port:
            raise RuntimeError(f"arm switch did not take: {cfg}")
        ssh(args.devbox, "pgrep -f rs_serve.py >/dev/null")
        print(f"[{time.strftime('%H:%M:%S')}] block {k}: server arm {arm} {cfg}", flush=True)
        client = [
            "sudo", "python3", f"{args.vm_code}/scripts/realserver/rs_client.py", "--server-ip", args.server_ip,
            "--port", str(args.port), "--ca", args.vm_ca, "--iface", args.iface, "--out", args.vm_out,
            "--block", str(k), "--arm", arm, "--n-drop", str(args.n_drop), "--n-ctl", str(args.n_ctl),
            "--gap", str(args.gap)]
        r = subprocess.run(["limactl", "shell", args.vm, "bash", "-c", shlex.join(client)], text=True)
        if r.returncode != 0:
            print(f"client block {k} failed ({r.returncode}); stopping. Resume with --start-block {k}",
                  file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
