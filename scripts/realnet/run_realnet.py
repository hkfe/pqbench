#!/usr/bin/env python3
"""Real-internet measurement of the hybrid-ClientHello tail-loss penalty (scripts/realnet/README.md).

For each site of a top list, one connection at a time and at most one connection per second:

    C1  control: normal TLS 1.3 handshake to <host>:443 with SNI (falls back to www.<domain>)
    D1  drop:    the same, but the FIRST transmission of the ClientHello's tail segment is stolen
                 locally on our own egress (rn_drop.bpf.c, scoped to this connection's source port)
    C2, D2       one repetition of each (--reps 2, the default; never more than 3 per condition)

Every connection is captured by its own tcpdump (filtered to its 4-tuple) on the egress interface;
the timing analysis is done afterwards from the pcaps (analyse_realnet.py). The client is the VM's
stock Linux TCP stack and Python's ssl module (OpenSSL >= 3.5, whose default ClientHello offers
X25519MLKEM768 + X25519 key shares). Nothing is sent beyond the TLS handshake and close_notify.

Must run as root (tc, bpftool, tcpdump, SO_BINDTODEVICE). The tc filter and pinned objects are
removed in a finally block and by `--cleanup`.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = Path("/sys/fs/bpf/pqbench_realnet")
MIN_START_GAP_S = 1.0   # at most one connection per second overall
MIN_IDLE_GAP_S = 0.3    # and a pause after each connection ends
CONNECT_TIMEOUT_S = 5.0
HANDSHAKE_TIMEOUT_S = 10.0


def sh(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


# ---------------------------------------------------------------- tc / BPF lifecycle

def build_bpf(out: Path) -> None:
    arch = os.uname().machine
    sh(["clang", "-O2", "-g", "-Wall", "-Werror", "-target", "bpf", f"-I/usr/include/{arch}-linux-gnu",
        "-c", str(HERE / "rn_drop.bpf.c"), "-o", str(out)])


def attach(iface: str, obj: Path) -> bool:
    """Load + pin the program and maps, attach as clsact egress. Returns True if WE created clsact."""
    cleanup(iface, quiet=True)
    PIN.mkdir(parents=True, exist_ok=True)
    sh(["bpftool", "prog", "loadall", str(obj), str(PIN), "pinmaps", str(PIN / "maps")])
    qd = sh(["tc", "qdisc", "show", "dev", iface]).stdout
    created = "clsact" not in qd
    if created:
        sh(["tc", "qdisc", "add", "dev", iface, "clsact"])
    sh(["tc", "filter", "add", "dev", iface, "egress", "pref", "4917", "bpf", "da", "pinned",
        str(PIN / "rn_egress")])
    return created


def cleanup(iface: str, quiet: bool = False, remove_clsact: bool | None = None) -> None:
    sh(["tc", "filter", "del", "dev", iface, "egress", "pref", "4917"], check=False)
    if remove_clsact:
        sh(["tc", "qdisc", "del", "dev", iface, "clsact"], check=False)
    sh(["rm", "-rf", str(PIN)], check=False)
    if not quiet:
        left = sh(["tc", "filter", "show", "dev", iface, "egress"], check=False).stdout
        print(f"[cleanup] egress filters left on {iface}: {left.strip() or 'none'}", flush=True)


def map_update(name: str, value: bytes) -> None:
    sh(["bpftool", "map", "update", "pinned", str(PIN / "maps" / name), "key", "hex", "00", "00", "00", "00",
        "value", "hex", *[f"{b:02x}" for b in value]])


def set_cfg(cport: int, dport: int = 443) -> None:
    map_update("rn_cfg", struct.pack("<II", cport, dport))


def reset_state() -> None:
    map_update("rn_flow", bytes(16))
    map_update("rn_stats", bytes(8 * 7))


def read_stats() -> dict:
    out = sh(["bpftool", "-j", "map", "dump", "pinned", str(PIN / "maps" / "rn_stats")]).stdout
    entry = json.loads(out)[0]
    if "formatted" in entry:
        return dict(entry["formatted"]["value"])
    raw = bytes(int(x, 16) for x in entry["value"])
    names = ["drops_done", "drop_seq_rel", "drop_len", "ch_record_len", "seg1_len", "gso_skipped", "non_tls_head"]
    return dict(zip(names, struct.unpack("<7Q", raw)))


# ---------------------------------------------------------------- kernel counters

def netstat_counters() -> dict:
    want = {"TCPLossProbes", "TCPLossProbeRecovery", "TCPTimeouts", "TCPSpuriousRTOs", "TCPSACKRecovery"}
    res: dict[str, int] = {}
    for path in ("/proc/net/netstat", "/proc/net/snmp"):
        lines = Path(path).read_text().splitlines()
        for a, b in zip(lines[0::2], lines[1::2]):
            keys, vals = a.split()[1:], b.split()[1:]
            for k, v in zip(keys, vals):
                if k in want or (a.startswith("Tcp:") and k == "RetransSegs"):
                    res[k] = int(v)
    return res


def sysctl_snapshot() -> dict:
    keys = ["net.ipv4.tcp_rto_min_us", "net.ipv4.tcp_sack", "net.ipv4.tcp_timestamps", "net.ipv4.tcp_early_retrans",
            "net.ipv4.tcp_recovery", "net.ipv4.tcp_congestion_control", "net.ipv4.tcp_no_metrics_save",
            "net.ipv4.tcp_thin_linear_timeouts", "net.ipv4.tcp_fastopen", "net.ipv4.tcp_ecn", "net.ipv4.tcp_dsack"]
    out = {}
    for k in keys:
        r = sh(["sysctl", "-n", k], check=False)
        out[k] = r.stdout.strip() if r.returncode == 0 else None
    return out


# ---------------------------------------------------------------- one connection

def pick_port(rng: random.Random) -> int:
    lo, hi = (int(x) for x in Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    while True:
        port = rng.randint(lo, hi)
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("0.0.0.0", port))
            return port
        except OSError:
            continue
        finally:
            probe.close()


def start_capture(iface: str, ip: str, sport: int, path: Path) -> subprocess.Popen:
    flt = f"host {ip} and tcp port {sport}"
    p = subprocess.Popen(["tcpdump", "-i", iface, "-n", "-U", "--immediate-mode", "-s", "0", "-w", str(path), flt],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    # tcpdump prints "listening on ..." once the BPF filter is attached
    t_end = time.monotonic() + 5
    while time.monotonic() < t_end:
        line = p.stderr.readline()
        if "listening on" in line:
            return p
        if p.poll() is not None:
            break
    raise RuntimeError(f"tcpdump did not start: {p.stderr.read() if p.poll() is not None else 'timeout'}")


def stop_capture(p: subprocess.Popen) -> None:
    time.sleep(0.25)
    p.send_signal(signal.SIGINT)
    try:
        p.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p.kill()


def handshake(host: str, ip: str, sport: int, iface: str | None) -> dict:
    res: dict = {"ok": False, "error": None, "verify_error": None, "version": None, "cipher": None, "alpn": None}
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if iface:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        raw.bind(("0.0.0.0", sport))
        raw.settimeout(CONNECT_TIMEOUT_S)
        raw.connect((ip, 443))
        raw.settimeout(HANDSHAKE_TIMEOUT_S)
        t0 = time.monotonic()
        try:
            s = ctx.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=True)
        except ssl.SSLCertVerificationError as e:
            # the ServerHello and certificate arrived; only our verification failed (recorded, harmless)
            res.update(ok=True, verify_error=str(e.verify_message), hs_s=time.monotonic() - t0,
                       k_after=netstat_counters())
            return res
        res.update(ok=True, hs_s=time.monotonic() - t0, k_after=netstat_counters(), version=s.version(), cipher=s.cipher()[0],
                   alpn=s.selected_alpn_protocol())
        try:
            s.settimeout(0.5)
            s.unwrap()  # close_notify, then FIN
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


class Pacer:
    def __init__(self) -> None:
        self.last_start = 0.0
        self.last_end = 0.0

    def wait(self) -> None:
        now = time.monotonic()
        target = max(self.last_start + MIN_START_GAP_S, self.last_end + MIN_IDLE_GAP_S)
        if target > now:
            time.sleep(target - now)
        self.last_start = time.monotonic()

    def done(self) -> None:
        self.last_end = time.monotonic()


def one_connection(args, pacer: Pacer, rng: random.Random, site: dict, host: str, ip: str, cond: str,
                   rep: int) -> dict:
    sport = pick_port(rng)
    pcap = args.out / "pcap" / f"{site['rank']:04d}_{cond}{rep}_{sport}.pcap"
    sh(["ip", "tcp_metrics", "delete", ip], check=False)  # every connection is a cold first contact
    reset_state()
    set_cfg(sport if cond == "D" else 0)
    cap = start_capture(args.iface, ip, sport, pcap)
    before = netstat_counters()
    pacer.wait()
    t_wall = time.time()
    hs = handshake(host, ip, sport, args.iface if args.bind_device else None)
    pacer.done()
    stop_capture(cap)
    set_cfg(0)
    after = hs.pop("k_after", None) or netstat_counters()  # snapshot taken before close, if the handshake finished
    stats = read_stats()
    return {"rank": site["rank"], "domain": site["domain"], "host": host, "ip": ip, "cond": cond, "rep": rep,
            "sport": sport, "t_wall": t_wall, "pcap": str(pcap.relative_to(args.out)), **hs,
            "bpf": stats, "kdelta": {k: after.get(k, 0) - before.get(k, 0) for k in after}}


def resolve(host: str) -> str | None:
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return None
    return infos[0][4][0] if infos else None


def measure_site(args, pacer: Pacer, rng: random.Random, site: dict, log) -> None:
    # host selection: the bare domain first, www.<domain> if it does not resolve or the control fails
    chosen = None
    for host in (site["domain"], "www." + site["domain"]):
        ip = resolve(host)
        if not ip:
            log({"rank": site["rank"], "domain": site["domain"], "host": host, "cond": "resolve", "ok": False})
            continue
        r = one_connection(args, pacer, rng, site, host, ip, "C", 1)
        log(r)
        if r["ok"]:
            chosen = (host, ip)
            break
    if not chosen:
        return
    host, ip = chosen
    order = ["D"] + ["C", "D"] * (args.reps - 1)
    rep = {"C": 1, "D": 0}
    for cond in order:
        rep[cond] += 1
        log(one_connection(args, pacer, rng, site, host, ip, cond, rep[cond]))


def load_sites(path: Path, start: int, stop: int) -> list[dict]:
    sites = []
    with path.open() as f:
        for row in csv.reader(f):
            rank, dom = int(row[0]), row[1].strip()
            if start <= rank <= stop:
                sites.append({"rank": rank, "domain": dom})
    return sites


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", required=True, help="egress interface toward the internet")
    ap.add_argument("--bind-device", action="store_true", help="SO_BINDTODEVICE the client socket to --iface")
    ap.add_argument("--list", type=Path, default=HERE / "tranco-382KL-top1000.csv")
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--stop", type=int, default=1000)
    ap.add_argument("--reps", type=int, default=2, choices=[1, 2, 3])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=20261210)
    ap.add_argument("--cleanup", action="store_true", help="only remove the tc filter and pinned objects")
    args = ap.parse_args()
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    if args.cleanup:
        cleanup(args.iface)
        return 0

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "pcap").mkdir(exist_ok=True)
    obj = args.out / "rn_drop.bpf.o"
    build_bpf(obj)
    offload = sh(["ethtool", "-k", args.iface], check=False).stdout
    seg_lines = [ln.strip() for ln in offload.splitlines()
                 if ln.startswith(("tcp-segmentation-offload", "generic-segmentation-offload"))]
    if any(ln.endswith(": on") for ln in seg_lines):
        print(f"segmentation offload is on for {args.iface}: {seg_lines}; turn it off first", file=sys.stderr)
        return 2
    # Linux TCP always builds GSO skbs (sk_setup_caps forces NETIF_F_GSO), segmented in software AFTER the
    # clsact egress hook, so the ClientHello head and tail would reach the BPF program as ONE skb. With
    # gso_max_segs = 1 every skb carries one MSS; the wire is unchanged (the same back-to-back segments).
    link = sh(["ip", "-d", "link", "show", "dev", args.iface]).stdout.split()
    old_segs = link[link.index("gso_max_segs") + 1] if "gso_max_segs" in link else "65535"
    sh(["ip", "link", "set", "dev", args.iface, "gso_max_segs", "1"])
    meta = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "iface": args.iface,
            "kernel": os.uname().release, "openssl": ssl.OPENSSL_VERSION, "python": sys.version.split()[0],
            "sysctl": sysctl_snapshot(), "offload": seg_lines, "args": {k: str(v) for k, v in vars(args).items()},
            "routes": sh(["ip", "route"]).stdout, "list": args.list.name,
            "gso_max_segs_restored_to": old_segs}
    (args.out / f"meta-{args.start}-{args.stop}.json").write_text(json.dumps(meta, indent=2))

    results = args.out / "connections.jsonl"
    done = set()
    if results.exists():
        for line in results.read_text().splitlines():
            done.add(json.loads(line)["rank"])
    rng = random.Random(args.seed + args.start)
    pacer = Pacer()
    created = attach(args.iface, obj)
    fh = results.open("a")

    def log(rec: dict) -> None:
        fh.write(json.dumps(rec) + "\n")
        fh.flush()

    try:
        for site in load_sites(args.list, args.start, args.stop):
            if site["rank"] in done:
                continue
            t = time.monotonic()
            measure_site(args, pacer, rng, site, log)
            print(f"[{time.strftime('%H:%M:%S')}] #{site['rank']} {site['domain']} {time.monotonic() - t:.1f}s",
                  flush=True)
    except KeyboardInterrupt:
        print("interrupted", flush=True)
    finally:
        fh.close()
        try:
            set_cfg(0)
        except Exception:
            pass
        cleanup(args.iface, remove_clsact=created)
        sh(["ip", "link", "set", "dev", args.iface, "gso_max_segs", old_segs], check=False)
        print(f"[cleanup] gso_max_segs on {args.iface} restored to {old_segs}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
