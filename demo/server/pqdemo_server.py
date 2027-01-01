#!/usr/bin/env python3
"""pqbench exhibition demo: the chat relay server (Linux). Three TLS 1.3 listeners, all up at once.

    port 18444  classical    X25519 only             (the ClientHello fits in ONE TCP segment)
    port 18445  pq-baseline  X25519MLKEM768, no tc   (the ClientHello needs TWO segments)
    port 18446  pq-ack2      X25519MLKEM768 + ack_hold2 (bpf/pqtc.bpf.c) on THIS port only

Every client connection sends one JSON line per request and gets one JSON line back:

    {"op":"send","name":"Ana","text":"hi","timing":{...}}  -> {"op":"ack","seq":7,"group":...}
    {"op":"listen","name":"Ana"}                           -> history, then pushed {"op":"msg",...}
    {"op":"ca"}                                            -> {"op":"ca","pem":"..."} (trust on first use)
    {"op":"ping"}                                          -> {"op":"pong"}

Messages are relayed to every listener on every port, so two laptops in different modes still chat.

ack_hold2 is attached with scripts/realserver/rs_tc.py's machinery, under its OWN bpffs pin and tc
filter preference, and scoped to the pq-ack2 port by the program's port filter. The object is the
pass-through build (demo/bpf/pqtc_passthru.bpf.c): it runs first and hands every packet it does not
steal to the next filter, so another test's filters on the same interface keep seeing all traffic. A watchdog re-attaches it if it disappears (for
example if someone deletes the clsact qdisc), and it is detached on exit. The clsact qdisc is
removed on exit only if this process created it AND no other filter is left on it.

    sudo python3 pqdemo_server.py --cert-dir certs --tc-iface tailscale0 --bpf-obj pqtc_passthru_l3.bpf.o
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import ssl
import sys
import threading
import time
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "common"))
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts" / "realserver"))

import tlsgroups  # noqa: E402

MODES = {  # default port -> (mode, server group list)
    18444: ("classical", "X25519"),
    18445: ("pq-baseline", "X25519MLKEM768"),
    18446: ("pq-ack2", "X25519MLKEM768"),
}
DEMO_PREF = 4901  # tc preference of OUR two filters: runs BEFORE test 1 (4915); see demo/bpf/pqtc_passthru.bpf.c
HISTORY = 50
MAX_LINE = 8192


def log(*a: object) -> None:
    print(time.strftime("[%H:%M:%S]"), *a, flush=True)


# --------------------------------------------------------------------------- ack_hold2 (tc/eBPF)

class AckHold:
    """ack_hold2 on one interface, scoped to one port, under our own pin/pref (rs_tc.py's helpers)."""

    def __init__(self, iface: str, obj: Path, port: int, pref: int) -> None:
        import rs_tc  # noqa: PLC0415 - needs the repo on sys.path

        self.rs = rs_tc
        self.iface, self.obj, self.port, self.pref = iface, obj, port, pref
        rs_tc.PIN = Path(f"/sys/fs/bpf/pqdemo_{iface}_{port}")
        rs_tc.PREF = pref
        self.created_clsact = False
        self.stats: dict = {}
        self.lock = threading.Lock()

    def _filters(self) -> str:
        sh = self.rs.sh
        return (sh([self.rs.tc(), "filter", "show", "dev", self.iface, "egress"], check=False).stdout
                + sh([self.rs.tc(), "filter", "show", "dev", self.iface, "ingress"], check=False).stdout)

    def attached(self) -> bool:
        return f"pref {self.pref} " in self._filters() and self.rs.PIN.exists()

    def attach(self) -> None:
        rs, sh = self.rs, self.rs.sh
        l3 = rs.is_l3_device(self.iface)
        if l3 != ("l3" in self.obj.name):
            raise SystemExit(f"{self.iface} l3={l3} but object {self.obj.name}: build the matching object")
        self.detach(quiet=True, keep_clsact=True)
        if not os.path.ismount("/sys/fs/bpf"):  # `ip netns exec` remounts /sys without bpffs
            sh(["mount", "-t", "bpf", "bpf", "/sys/fs/bpf"])
        rs.PIN.mkdir(parents=True)
        sh([rs.bpftool(), "prog", "loadall", str(self.obj), str(rs.PIN / "progs"), "pinmaps", str(rs.PIN / "maps"),
            "type", "classifier"])
        if "clsact" not in sh([rs.tc(), "qdisc", "show", "dev", self.iface]).stdout:
            sh([rs.tc(), "qdisc", "add", "dev", self.iface, "clsact"])
            self.created_clsact = True
        rs.map_update("pq_cfg", rs.config_for("ack_hold2", self.port).pack())
        rs.reset_stats()
        for argv in rs.attach_plan(self.iface, rs.PIN, create_clsact=False):
            sh(argv)
        log(f"ack_hold2 attached: dev {self.iface} pref {self.pref} port {self.port} l3={l3} cfg={rs.read_cfg()}")

    def detach(self, quiet: bool = False, keep_clsact: bool = False) -> None:
        rs, sh = self.rs, self.rs.sh
        for argv in rs.detach_plan(self.iface, remove_clsact=False):
            sh(argv, check=False)
        sh(["rm", "-rf", str(rs.PIN)], check=False)
        if self.created_clsact and not keep_clsact and "filter" not in self._filters():
            sh([rs.tc(), "qdisc", "del", "dev", self.iface, "clsact"], check=False)
            self.created_clsact = False
        if not quiet:
            log(f"ack_hold2 detached from {self.iface}; our filters left: {f'pref {self.pref} ' in self._filters()}")

    def watchdog(self, stop: threading.Event) -> None:
        while not stop.wait(3.0):
            try:
                if not self.attached():
                    log("ack_hold2 filter missing: re-attaching")
                    self.attach()
                st = self.rs.read_stats()
                with self.lock:
                    self.stats = {"acks_withheld": st["acks_withheld"], "partial_acks_seen": st["partial_acks_seen"],
                                  "ch_records_seen": st["ch_records_seen"]}
            except (Exception, SystemExit) as e:  # noqa: BLE001 - keep relaying even if tc hiccups
                log(f"watchdog: {e}")

    def snapshot(self) -> dict:
        with self.lock:
            return dict(self.stats)


# --------------------------------------------------------------------------- relay

class Relay:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.seq = 0
        self.history: deque[dict] = deque(maxlen=HISTORY)
        self.listeners: dict[int, tuple[ssl.SSLSocket, threading.Lock]] = {}

    def publish(self, msg: dict) -> dict:
        with self.lock:
            self.seq += 1
            msg = {**msg, "op": "msg", "seq": self.seq, "t": time.time()}
            self.history.append(msg)
            targets = list(self.listeners.items())
        data = (json.dumps(msg) + "\n").encode()
        for key, (s, wl) in targets:
            try:
                with wl:
                    s.settimeout(2.0)
                    s.sendall(data)
            except (OSError, ValueError):
                self.drop(key)
        return msg

    def add(self, s: ssl.SSLSocket) -> tuple[int, threading.Lock]:
        wl = threading.Lock()
        with self.lock:
            self.listeners[id(s)] = (s, wl)
            hist = list(self.history)
        with wl:
            s.sendall("".join(json.dumps(m) + "\n" for m in hist).encode())
        return id(s), wl

    def drop(self, key: int) -> None:
        with self.lock:
            self.listeners.pop(key, None)


def read_line(s: ssl.SSLSocket, buf: bytearray) -> dict | None:
    while b"\n" not in buf:
        if len(buf) > MAX_LINE:
            return None
        chunk = s.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
    i = buf.index(b"\n")
    line = bytes(buf[:i])
    del buf[:i + 1]
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    return obj if isinstance(obj, dict) else None


def handle(conn: socket.socket, peer: tuple, mode: str, ctx: ssl.SSLContext, relay: Relay, args: argparse.Namespace,
           ack: AckHold | None) -> None:
    conn.settimeout(10.0)
    try:
        s = ctx.wrap_socket(conn, server_side=True)
    except (OSError, ssl.SSLError) as e:
        log(f"{mode:11s} {peer[0]}:{peer[1]} handshake failed: {e}")
        conn.close()
        return
    group = tlsgroups.negotiated_group(s)
    buf = bytearray()
    key = None
    try:
        while True:
            s.settimeout(None if key is not None else 30.0)
            req = read_line(s, buf)
            if req is None:
                break
            op = req.get("op")
            if op == "send":
                text = str(req.get("text", ""))[:500]
                name = str(req.get("name", "?"))[:32]
                timing = req.get("timing") if isinstance(req.get("timing"), dict) else {}
                msg = relay.publish({"name": name, "text": text, "mode": mode, "group": group, "timing": timing})
                reply = {"op": "ack", "seq": msg["seq"], "mode": mode, "group": group}
                if ack is not None:
                    reply["ack_hold2"] = ack.snapshot()
                s.sendall((json.dumps(reply) + "\n").encode())
                log(f"{mode:11s} {peer[0]}:{peer[1]} {group} #{msg['seq']} {name}: {text[:40]!r}")
            elif op == "listen":
                if key is None:
                    key, _ = relay.add(s)
                    log(f"{mode:11s} {peer[0]}:{peer[1]} {group} listening as {str(req.get('name'))[:32]!r}")
            elif op == "ca":
                s.sendall((json.dumps({"op": "ca", "pem": args.ca_pem}) + "\n").encode())
            elif op == "ping":
                s.sendall((json.dumps({"op": "pong", "mode": mode, "group": group}) + "\n").encode())
            else:
                break
    except (OSError, ssl.SSLError, ValueError):
        pass
    finally:
        if key is not None:
            relay.drop(key)
        try:
            s.close()
        except OSError:
            pass


def serve_port(lsock: socket.socket, mode: str, ctx: ssl.SSLContext, relay: Relay, args: argparse.Namespace,
               ack: AckHold | None, stop: threading.Event) -> None:
    lsock.settimeout(1.0)
    while not stop.is_set():
        try:
            conn, peer = lsock.accept()
        except TimeoutError:
            continue
        except OSError:
            if stop.is_set():
                break
            raise
        threading.Thread(target=handle, args=(conn, peer, mode, ctx, relay, args, ack), daemon=True).start()


def make_ctx(cert_dir: Path, groups: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert_dir / "server.pem", cert_dir / "server.key")
    tlsgroups.set_groups(ctx, groups)
    return ctx


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--base-port", type=int, default=18444, help="classical; +1 pq-baseline; +2 pq-ack2")
    ap.add_argument("--cert-dir", type=Path, default=HERE / "certs")
    ap.add_argument("--tc-iface", help="interface for ack_hold2 (omit with --no-tc)")
    ap.add_argument("--bpf-obj", type=Path, help="demo/bpf/pqtc_passthru.bpf.c built (-DPQTC_L3, *_l3.bpf.o, for a TUN such as tailscale0)")
    ap.add_argument("--pref", type=int, default=DEMO_PREF)
    ap.add_argument("--no-tc", action="store_true", help="run without ack_hold2 (pq-ack2 then behaves as baseline)")
    ap.add_argument("--pidfile", type=Path)
    args = ap.parse_args()
    if args.pidfile:
        args.pidfile.write_text(f"{os.getpid()}\n")
    tlsgroups.require_pq_openssl()
    args.ca_pem = (args.cert_dir / "ca.pem").read_text()
    ports = {args.base_port + i: MODES[18444 + i] for i in range(3)}
    ack = None
    if not args.no_tc:
        if not args.tc_iface or not args.bpf_obj:
            raise SystemExit("--tc-iface and --bpf-obj are required (or --no-tc)")
        ack = AckHold(args.tc_iface, args.bpf_obj, args.base_port + 2, args.pref)
        ack.attach()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    relay = Relay()
    threads, socks = [], []
    try:
        for port, (mode, groups) in ports.items():
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind((args.bind, port))
            ls.listen(64)
            socks.append(ls)
            t = threading.Thread(target=serve_port, args=(ls, mode, make_ctx(args.cert_dir, groups), relay, args, ack,
                                                          stop), daemon=True)
            t.start()
            threads.append(t)
            log(f"listening {args.bind}:{port} {mode} groups={groups}")
        if ack is not None:
            threading.Thread(target=ack.watchdog, args=(stop,), daemon=True).start()
        log(f"ready ({ssl.OPENSSL_VERSION}, Python {sys.version.split()[0]})")
        while not stop.wait(1.0):
            pass
    finally:
        stop.set()
        for ls in socks:
            ls.close()
        if ack is not None:
            ack.detach()
        log("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
