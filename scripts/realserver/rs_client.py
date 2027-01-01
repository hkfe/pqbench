#!/usr/bin/env python3
"""Client side of the real-server test (docs/swarm/PREREG-DEVBOX-REALSERVER.md): ONE block of connections.

Run as root in the Linux client VM. Reuses scripts/realnet/ (rn_drop.bpf.c and its helpers): every
connection gets its own source port, its own tcpdump on the uplink, a cold start (tcp_metrics for
the server deleted), and the kernel TCP counters before and after. In a drop connection (D) the
FIRST transmission of our own ClientHello tail is stolen on our own egress, once; a control (C) is
untouched. D and C are interleaved in a balanced random order fixed by (seed, block).

The client is Python's ssl module (OpenSSL >= 3.5: default key shares X25519MLKEM768 + X25519),
verifying the server's chain against --ca with SNI --sni. Nothing is sent beyond the handshake and
close_notify. The arm is NOT chosen here: the server side is switched between blocks (rs_drive.py);
--arm is only recorded.

    sudo python3 scripts/realserver/rs_client.py --server-ip 100.84.122.108 --port 18443 \\
        --ca ca.pem --iface lima0 --out ~/rs/run --block 0 --arm base --n-drop 10 --n-ctl 10
"""
from __future__ import annotations

import argparse
import json
import os
import random
import socket
import ssl
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "realnet"))

import run_realnet as rn  # noqa: E402

CONNECT_TIMEOUT_S = 5.0
HANDSHAKE_TIMEOUT_S = 10.0


def condition_order(n_drop: int, n_ctl: int, seed: int, block: int) -> list[str]:
    """The block's balanced D/C order (pre-registered: a shuffle seeded by seed * 1000 + block)."""
    order = ["D"] * n_drop + ["C"] * n_ctl
    random.Random(seed * 1000 + block).shuffle(order)
    return order


def handshake(ip: str, port: int, sport: int, ca: str, sni: str, iface: str) -> dict:
    res: dict = {"ok": False, "error": None, "version": None, "cipher": None, "group": None}
    ctx = ssl.create_default_context(cafile=ca)
    # Python >= 3.13 sets VERIFY_X509_STRICT, which rejects the rcgen test chain (no Authority Key
    # Identifier). Chain and hostname are still verified; only that RFC 5280 strictness is dropped.
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        raw.bind(("0.0.0.0", sport))
        raw.settimeout(CONNECT_TIMEOUT_S)
        raw.connect((ip, port))
        raw.settimeout(HANDSHAKE_TIMEOUT_S)
        t0 = time.monotonic()
        s = ctx.wrap_socket(raw, server_hostname=sni, do_handshake_on_connect=True)
        res.update(ok=True, hs_s=time.monotonic() - t0, k_after=rn.netstat_counters(), version=s.version(),
                   cipher=s.cipher()[0])
        try:
            res["group"] = s.group()  # Python >= 3.13 with OpenSSL >= 3.2
        except AttributeError:
            pass
        try:
            s.settimeout(1.0)
            s.unwrap()
        except (OSError, ssl.SSLError, ValueError):
            pass
        s.close()
    except (OSError, ssl.SSLError) as e:
        res["error"] = f"{type(e).__name__}: {e}"
    finally:
        try:
            raw.close()
        except OSError:
            pass
    return res


def one(args: argparse.Namespace, rng: random.Random, cond: str, idx: int) -> dict:
    sport = rn.pick_port(rng)
    pcap = args.out / "pcap" / f"b{args.block:03d}_{idx:02d}_{args.arm}_{cond}_{sport}.pcap"
    rn.sh(["ip", "tcp_metrics", "delete", args.server_ip], check=False)  # cold start: no cached RTT
    rn.reset_state()
    rn.set_cfg(sport if cond == "D" else 0, dport=args.port)
    cap = rn.start_capture(args.iface, args.server_ip, sport, pcap)
    before = rn.netstat_counters()
    t_wall = time.time()
    hs = handshake(args.server_ip, args.port, sport, args.ca, args.sni, args.iface)
    rn.stop_capture(cap)
    rn.set_cfg(0, dport=args.port)
    after = hs.pop("k_after", None) or rn.netstat_counters()
    return {"block": args.block, "arm": args.arm, "idx": idx, "cond": cond, "sport": sport, "t_wall": t_wall,
            "pcap": str(pcap.relative_to(args.out)), **hs, "bpf": rn.read_stats(),
            "kdelta": {k: after.get(k, 0) - before.get(k, 0) for k in after}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server-ip", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--sni", default="pqbench.local")
    ap.add_argument("--iface", default="lima0")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--block", type=int, required=True)
    ap.add_argument("--arm", required=True)
    ap.add_argument("--n-drop", type=int, default=10)
    ap.add_argument("--n-ctl", type=int, default=10)
    ap.add_argument("--seed", type=int, default=20270101)
    ap.add_argument("--gap", type=float, default=1.0, help="seconds between connection starts (>= 0.5)")
    args = ap.parse_args()
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    args.gap = max(args.gap, 0.5)
    (args.out / "pcap").mkdir(parents=True, exist_ok=True)
    obj = args.out / "rn_drop.bpf.o"
    if not obj.exists():
        rn.build_bpf(obj)
    offload = rn.sh(["ethtool", "-k", args.iface], check=False).stdout
    seg_lines = [ln.strip() for ln in offload.splitlines()
                 if ln.startswith(("tcp-segmentation-offload", "generic-segmentation-offload"))]
    if any(ln.endswith(": on") for ln in seg_lines):
        print(f"segmentation offload is on for {args.iface}: {seg_lines}; turn it off first", file=sys.stderr)
        return 2
    link = rn.sh(["ip", "-d", "link", "show", "dev", args.iface]).stdout.split()
    old_segs = link[link.index("gso_max_segs") + 1] if "gso_max_segs" in link else "65535"
    rn.sh(["ip", "link", "set", "dev", args.iface, "gso_max_segs", "1"])
    meta = {"t": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "block": args.block, "arm": args.arm,
            "kernel": os.uname().release, "openssl": ssl.OPENSSL_VERSION, "python": sys.version.split()[0],
            "sysctl": rn.sysctl_snapshot(), "offload": seg_lines, "route": rn.sh(["ip", "route", "get",
                                                                                   args.server_ip]).stdout.strip()}
    (args.out / f"meta-b{args.block:03d}.json").write_text(json.dumps(meta, indent=2))
    rng = random.Random(args.seed * 7919 + args.block)
    created = rn.attach(args.iface, obj)
    fh = (args.out / "connections.jsonl").open("a")
    try:
        last = 0.0
        for idx, cond in enumerate(condition_order(args.n_drop, args.n_ctl, args.seed, args.block)):
            wait = last + args.gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            last = time.monotonic()
            rec = one(args, rng, cond, idx)
            if rec["error"] and "Refused" in rec["error"]:  # the server was between processes: retry once
                time.sleep(1.0)
                rec = one(args, rng, cond, idx)
                rec["retried"] = True
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            print(f"[{time.strftime('%H:%M:%S')}] b{args.block} {args.arm} {idx:02d} {cond} sport={rec['sport']} "
                  f"ok={rec['ok']} hs={rec.get('hs_s', 0) * 1e3:.0f}ms drops={rec['bpf']['drops_done']} "
                  f"{rec['error'] or ''}", flush=True)
    finally:
        fh.close()
        try:
            rn.set_cfg(0, dport=args.port)
        except Exception:  # noqa: BLE001
            pass
        rn.cleanup(args.iface, remove_clsact=created)
        rn.sh(["ip", "link", "set", "dev", args.iface, "gso_max_segs", old_segs], check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
