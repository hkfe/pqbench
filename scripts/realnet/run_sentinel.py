#!/usr/bin/env python3
"""PRELIMINARY / exploratory: the client-only ChangeCipherSpec tail sentinel on real websites.

Not pre-registered. See docs/swarm/prelim/PRELIM-SENTINEL.md and docs/swarm/WILD-IDEAS.md #1.

Per site, one connection at a time and >= 1 s apart (the pacing, drop program, capture and cleanup of
run_realnet.py are reused unchanged), four conditions:

    C  control: TLS handshake, no drop, no sentinel
    D  drop:    the FIRST transmission of our ClientHello tail segment is stolen locally (rn_drop.bpf.c)
    G  guard:   like C, but right after the ClientHello the client writes TLS 1.3's dummy
                change_cipher_spec record (14 03 03 00 01 01) as its OWN TCP segment
                (ClientHello written with MSG_EOR, TCP_NODELAY set, then the 6-byte CCS)
    H  guard + drop

All four use the SAME client code path (ssl.SSLObject over MemoryBIO, TCP_NODELAY), so the only
difference between C and G is the sentinel. With the sentinel, OpenSSL's own compat CCS records are
stripped from every later flight when the server negotiated TLS 1.3 (ServerHello or HRR), so there is
exactly one CCS per connection (RFC 8446 D.4) and the byte total equals the control's. On a TLS 1.2
server nothing is stripped (its CCS is mandatory there).

Nothing is sent beyond the TLS handshake and close_notify. Must run as root.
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
sys.path.insert(0, str(HERE))
import run_realnet as rn  # noqa: E402  (reused: attach/cleanup/set_cfg/reset_state/read_stats/Pacer/...)
from pcapmetrics import _tls_first  # noqa: E402

CCS = b"\x14\x03\x03\x00\x01\x01"
CONDS = ("C", "D", "G", "H")
DROP = {"D", "H"}
GUARD = {"G", "H"}
PORT = 443  # --port (diagnostics against a local test server only)


def strip_ccs(data: bytes) -> tuple[bytes, int]:
    """Remove every complete change_cipher_spec record from a run of TLS records."""
    out, i, n = bytearray(), 0, 0
    while i + 5 <= len(data):
        ln = int.from_bytes(data[i + 3:i + 5], "big")
        rec = data[i:i + 5 + ln]
        if len(rec) < 5 + ln:
            break
        if data[i] == 0x14:
            n += 1
        else:
            out += rec
        i += 5 + ln
    out += data[i:]
    return bytes(out), n


def classify(e: BaseException) -> str:
    if isinstance(e, ssl.SSLError):
        return f"tls:{getattr(e, 'reason', None) or type(e).__name__}"
    if isinstance(e, ConnectionResetError):
        return "rst"
    if isinstance(e, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(e, EOFError):
        return "eof"
    return f"os:{type(e).__name__}"


def handshake_bio(host: str, ip: str, sport: int, iface: str | None, guard: bool, gap_us: int = 0) -> dict:
    res: dict = {"ok": False, "error": None, "err_class": None, "verify_error": None, "version": None,
                 "cipher": None, "alpn": None, "guard": guard, "ccs_sent_early": 0, "ccs_stripped": 0,
                 "srv_kind": None, "srv_version": None, "gap_us": gap_us if guard else 0}
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sbuf = bytearray()
    try:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if iface:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        raw.bind(("0.0.0.0", sport))
        raw.settimeout(rn.CONNECT_TIMEOUT_S)
        raw.connect((ip, PORT))
        raw.settimeout(rn.HANDSHAKE_TIMEOUT_S)
        inc, outg = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inc, outg, server_hostname=host)
        t0 = time.monotonic()
        first = True
        while True:
            done, err = False, None
            try:
                obj.do_handshake()
                done = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError as e:  # includes verification failures; flush what OpenSSL queued (alert)
                err = e
            data = outg.read()
            if data:
                if first:
                    n = raw.sendmsg([data], [], socket.MSG_EOR)
                    if n != len(data):
                        raw.sendall(data[n:])
                    if guard:
                        if gap_us:
                            time.sleep(gap_us / 1e6)
                        raw.sendmsg([CCS])
                        res["ccs_sent_early"] = 1
                    first = False
                else:
                    if guard and res["srv_version"] == "TLS1.3":
                        data, k = strip_ccs(data)
                        res["ccs_stripped"] += k
                    if data:
                        raw.sendall(data)
            if err is not None:
                if isinstance(err, ssl.SSLCertVerificationError):
                    # the server's flight arrived; only our verification failed (harmless, as in run_realnet)
                    res.update(ok=True, verify_error=str(err.verify_message), hs_s=time.monotonic() - t0,
                               k_after=rn.netstat_counters())
                    return res
                raise err
            if done:
                break
            chunk = raw.recv(65536)
            if not chunk:
                raise EOFError("server closed during handshake")
            if res["srv_kind"] is None:
                sbuf += chunk
                info = _tls_first(bytes(sbuf))
                if info.get("kind") in ("ServerHello", "HRR"):
                    res["srv_kind"], res["srv_version"] = info["kind"], info.get("version")
                elif info.get("kind") == "alert" and len(sbuf) >= 7:
                    res["srv_kind"] = f"alert:{sbuf[5]}:{sbuf[6]}"
            inc.write(chunk)
        res.update(ok=True, hs_s=time.monotonic() - t0, k_after=rn.netstat_counters(), version=obj.version(),
                   cipher=obj.cipher()[0] if obj.cipher() else None, alpn=obj.selected_alpn_protocol())
        try:
            obj.unwrap()
        except (ssl.SSLError, ValueError):
            pass
        try:
            tail = outg.read()
            if tail:
                raw.sendall(tail)
        except OSError:
            pass
    except (OSError, ssl.SSLError, EOFError) as e:
        res["error"] = f"{type(e).__name__}: {e}"
        res["err_class"] = classify(e)
        if res["srv_kind"] is None and len(sbuf) >= 7 and sbuf[0] == 0x15:
            res["srv_kind"] = f"alert:{sbuf[5]}:{sbuf[6]}"
    finally:
        try:
            raw.close()
        except OSError:
            pass
    return res


def one_connection(args, pacer: rn.Pacer, rng: random.Random, site: dict, host: str, ip: str, cond: str,
                   rep: int) -> dict:
    sport = rn.pick_port(rng)
    pcap = args.out / "pcap" / f"{site['rank']:04d}_{cond}{rep}_{sport}.pcap"
    rn.sh(["ip", "tcp_metrics", "delete", ip], check=False)
    rn.reset_state()
    rn.set_cfg(sport if cond in DROP else 0, PORT)
    cap = rn.start_capture(args.iface, ip, sport, pcap)
    before = rn.netstat_counters()
    pacer.wait()
    t_wall = time.time()
    hs = handshake_bio(host, ip, sport, args.iface if args.bind_device else None, cond in GUARD, args.gap_us)
    pacer.done()
    rn.stop_capture(cap)
    rn.set_cfg(0)
    after = hs.pop("k_after", None) or rn.netstat_counters()
    stats = rn.read_stats()
    return {"rank": site["rank"], "domain": site["domain"], "host": host, "ip": ip, "cond": cond, "rep": rep,
            "sport": sport, "t_wall": t_wall, "pcap": str(pcap.relative_to(args.out)), **hs,
            "bpf": stats, "kdelta": {k: after.get(k, 0) - before.get(k, 0) for k in after}}


def measure_site(args, pacer, rng, site, log) -> None:
    chosen = None
    for host in (site["domain"], "www." + site["domain"]):
        ip = rn.resolve(host)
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
    conds = args.conds
    # rep 1: the remaining conditions, rotated by rank; later reps: all of them, rotated
    rest = [c for c in conds if c != "C"]
    k = site["rank"] % max(1, len(rest))
    order = rest[k:] + rest[:k]
    for r in range(2, args.reps + 1):
        j = (site["rank"] + r) % len(conds)
        order += conds[j:] + conds[:j]
    rep = {c: 0 for c in conds}
    rep["C"] = 1
    for cond in order:
        rep[cond] += 1
        log(one_connection(args, pacer, rng, site, host, ip, cond, rep[cond]))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", required=True)
    ap.add_argument("--bind-device", action="store_true")
    ap.add_argument("--list", type=Path, default=HERE / "tranco-382KL-top1000.csv")
    ap.add_argument("--start", type=int, default=1)
    ap.add_argument("--stop", type=int, default=300)
    ap.add_argument("--reps", type=int, default=2, choices=[1, 2, 3])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=20270101)
    ap.add_argument("--conds", default="C,D,G,H", help="subset of C,D,G,H (C is always first)")
    ap.add_argument("--gap-us", type=int, default=0, help="sleep between the ClientHello write and the sentinel")
    ap.add_argument("--port", type=int, default=443, help="server port (443; other values only for a local test server)")
    args = ap.parse_args()
    global PORT
    PORT = args.port
    args.conds = [c for c in args.conds.split(",") if c]
    if "C" not in args.conds or any(c not in CONDS for c in args.conds):
        ap.error("--conds must include C and only use C,D,G,H")
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "pcap").mkdir(exist_ok=True)
    obj = args.out / "rn_drop.bpf.o"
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
    meta = {"started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "iface": args.iface,
            "kernel": os.uname().release, "openssl": ssl.OPENSSL_VERSION, "python": sys.version.split()[0],
            "sysctl": rn.sysctl_snapshot(), "offload": seg_lines, "args": {k: str(v) for k, v in vars(args).items()},
            "routes": rn.sh(["ip", "route"]).stdout, "list": args.list.name, "gso_max_segs_restored_to": old_segs,
            "label": "PRELIMINARY / exploratory, not pre-registered"}
    (args.out / f"meta-{args.start}-{args.stop}.json").write_text(json.dumps(meta, indent=2))
    results = args.out / "connections.jsonl"
    done = set()
    if results.exists():
        for line in results.read_text().splitlines():
            done.add(json.loads(line)["rank"])
    rng = random.Random(args.seed + args.start)
    pacer = rn.Pacer()
    created = rn.attach(args.iface, obj)
    fh = results.open("a")

    def log(rec: dict) -> None:
        fh.write(json.dumps(rec) + "\n")
        fh.flush()

    try:
        for site in rn.load_sites(args.list, args.start, args.stop):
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
            rn.set_cfg(0)
        except Exception:
            pass
        rn.cleanup(args.iface, remove_clsact=created)
        rn.sh(["ip", "link", "set", "dev", args.iface, "gso_max_segs", old_segs], check=False)
        print(f"[cleanup] gso_max_segs on {args.iface} restored to {old_segs}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
