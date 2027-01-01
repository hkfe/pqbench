#!/usr/bin/env python3
"""pqbench exhibition demo: the chat client backend. Runs as root INSIDE the Linux VM.

The Linux TCP stack is the point: macOS and Windows do not show the penalty, Android (Linux) does.
All TLS connections are made here, bound to one interface (lima0 online, a veth offline). The web
page (static/index.html) is only the display: it is served on 127.0.0.1:8480, which Lima forwards
to the Mac's localhost.

Per message, in "reconnect for every message" mode (the default):
  1. a fresh source port; the kernel's cached metrics for the server are deleted (cold start);
  2. if "simulate a lost packet" is on, rn_drop.bpf.c (scripts/realnet/) is armed for exactly this
     connection: it steals the FIRST transmission of the ClientHello's 2nd segment, once;
  3. TCP connect (SYN -> SYN-ACK), timed;
  4. the TLS handshake, timed from just before the call that WRITES the ClientHello to the moment
     the handshake completes (time.perf_counter_ns around non-blocking SSL_do_handshake calls);
     after that first call, TCP_INFO says how many segments the ClientHello took;
  5. the chat message is sent on the new connection and the server's ack is read.
The times are the client kernel's view as seen by the process, not browser timers.

    sudo python3 pqdemo_client.py --server 100.84.122.108 --iface lima0 --name Ana
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import random
import select
import signal
import socket
import ssl
import struct
import subprocess
import fcntl
import termios
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / "common"))
import tlsgroups  # noqa: E402

DROP_SRC = REPO / "demo" / "bpf" / "rn_drop_passthru.bpf.c"  # scripts/realnet/rn_drop.bpf.c, pass-through build
MODES = ["classical", "pq-baseline", "pq-ack2"]
# The PQ modes keep OpenSSL 3.5's DEFAULT ClientHello (key shares X25519MLKEM768 + X25519, about 1.5 kB),
# exactly what the real-server test measured; classical offers X25519 only (about 0.3 kB).
MODE_GROUPS = {"classical": "X25519", "pq-baseline": None, "pq-ack2": None}
SNI = "pqdemo.local"
TIMEOUT_S = 10.0


def sh(argv: list[str], check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(argv, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"`{' '.join(argv)}` failed: {r.stderr.strip()[:300]}")
    return r


def log(*a: object) -> None:
    print(time.strftime("[%H:%M:%S]"), *a, flush=True)


# --------------------------------------------------------------------------- the deliberate drop

class Dropper:
    """rn_drop.bpf.c on our interface's egress, under our own pin and tc preference.

    The program acts on ONE connection (source port cfg.cport -> cfg.dport); cport 0 = do nothing.
    It is the pass-through build (demo/bpf/rn_drop_passthru.bpf.c) at a lower preference: it runs
    first, and every packet it does not steal goes on to the next filter, so other filters on the
    interface (e.g. another test's rn_drop at pref 4917) see all their traffic and are never touched.
    """

    def __init__(self, iface: str, pref: int, build_dir: Path) -> None:
        self.iface, self.pref = iface, pref
        self.pin = Path(f"/sys/fs/bpf/pqdemo_drop_{iface}_{pref}")
        self.obj = build_dir / "rn_drop_passthru.bpf.o"
        self.created_clsact = False
        self.old_gso_segs: str | None = None
        if not self.obj.exists():
            build_dir.mkdir(parents=True, exist_ok=True)
            sh(["clang", "-O2", "-g", "-Wall", "-Werror", "-target", "bpf", f"-I/usr/include/{os.uname().machine}-linux-gnu",
                "-c", str(DROP_SRC), "-o", str(self.obj)])

    def attached(self) -> bool:
        out = sh(["tc", "filter", "show", "dev", self.iface, "egress"], check=False).stdout
        return f"pref {self.pref} " in out and (self.pin / "rn_egress").exists()

    def attach(self) -> None:
        self.detach(quiet=True)
        self.pin.mkdir(parents=True, exist_ok=True)
        sh(["bpftool", "prog", "loadall", str(self.obj), str(self.pin), "pinmaps", str(self.pin / "maps")])
        if "clsact" not in sh(["tc", "qdisc", "show", "dev", self.iface]).stdout:
            sh(["tc", "qdisc", "add", "dev", self.iface, "clsact"])
            self.created_clsact = True
        sh(["tc", "filter", "add", "dev", self.iface, "egress", "pref", str(self.pref), "bpf", "da", "pinned",
            str(self.pin / "rn_egress")])
        self.set(0, 0)
        self.ensure()
        log(f"rn_drop attached: dev {self.iface} egress pref {self.pref}")

    def gso_segs(self) -> str:
        link = sh(["ip", "-d", "link", "show", "dev", self.iface]).stdout.split()
        return link[link.index("gso_max_segs") + 1] if "gso_max_segs" in link else "65535"

    def ensure(self) -> None:
        """Attached, and one skb = one TCP segment at the tc hook.

        With GSO "off" the stack still hands tc egress multi-segment skbs (they are split later), and
        rn_drop passes those untouched. gso_max_segs 1 makes every skb one segment, as rs_client.py does.
        It is re-checked before every drop connection because another tool may restore it meanwhile.
        """
        if not self.attached():
            self.attach()
        cur = self.gso_segs()
        if cur != "1":
            if self.old_gso_segs is None:
                self.old_gso_segs = cur
            sh(["ip", "link", "set", "dev", self.iface, "gso_max_segs", "1"])

    def detach(self, quiet: bool = False) -> None:
        sh(["tc", "filter", "del", "dev", self.iface, "egress", "pref", str(self.pref)], check=False)
        sh(["rm", "-rf", str(self.pin)], check=False)
        if self.created_clsact:
            left = sh(["tc", "filter", "show", "dev", self.iface, "egress"], check=False).stdout + \
                sh(["tc", "filter", "show", "dev", self.iface, "ingress"], check=False).stdout
            if not left.strip():
                sh(["tc", "qdisc", "del", "dev", self.iface, "clsact"], check=False)
                self.created_clsact = False
        if self.old_gso_segs is not None and not quiet:
            # restore only if no other drop tool (e.g. realnet's rn_drop at pref 4917) still relies on it
            others = sh(["tc", "filter", "show", "dev", self.iface, "egress"], check=False).stdout.strip()
            if not others:
                sh(["ip", "link", "set", "dev", self.iface, "gso_max_segs", self.old_gso_segs], check=False)
                self.old_gso_segs = None
        if not quiet:
            log(f"rn_drop detached from {self.iface}")

    def _update(self, name: str, value: bytes) -> None:
        sh(["bpftool", "map", "update", "pinned", str(self.pin / "maps" / name), "key", "hex", "00", "00", "00", "00",
            "value", "hex", *[f"{b:02x}" for b in value]])

    def set(self, cport: int, dport: int) -> None:
        self._update("rn_cfg", struct.pack("<II", cport, dport))

    def arm(self, cport: int, dport: int) -> None:
        self.ensure()
        self._update("rn_flow", bytes(16))
        self._update("rn_stats", bytes(8 * 7))
        self.set(cport, dport)

    def stats(self) -> dict:
        out = sh(["bpftool", "-j", "map", "dump", "pinned", str(self.pin / "maps" / "rn_stats")]).stdout
        entry = json.loads(out)[0]
        if "formatted" in entry:
            return dict(entry["formatted"]["value"])
        raw = bytes(int(x, 16) for x in entry["value"])
        names = ["drops_done", "drop_seq_rel", "drop_len", "ch_record_len", "seg1_len", "gso_skipped", "non_tls_head"]
        return dict(zip(names, struct.unpack("<7Q", raw)))


# --------------------------------------------------------------------------- one TLS connection

def tcp_info(s: socket.socket) -> dict:
    raw = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
    g = lambda off: struct.unpack_from("<I", raw, off)[0] if len(raw) >= off + 4 else 0  # noqa: E731
    return {"snd_mss": g(16), "rtt_us": g(68), "total_retrans": g(100), "data_segs_out": g(156)}


def unacked_bytes(s: socket.socket) -> int:
    """Bytes in the send queue (written, not yet acknowledged): SIOCOUTQ."""
    buf = fcntl.ioctl(s.fileno(), termios.TIOCOUTQ, b"\0\0\0\0")
    return struct.unpack("<i", buf)[0]


def pick_port() -> int:
    lo, hi = (int(x) for x in Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
    while True:
        port = random.randint(lo, hi)
        probe = socket.socket()
        try:
            probe.bind(("0.0.0.0", port))
            return port
        except OSError:
            continue
        finally:
            probe.close()


class Conn:
    """A TLS connection to one mode's port, with the handshake timed."""

    def __init__(self, cli: "Client", mode: str, drop: bool) -> None:
        self.cli, self.mode, self.drop = cli, mode, drop
        self.port = cli.ports[mode]
        self.buf = bytearray()
        self.s: ssl.SSLSocket | None = None
        self.timing: dict = {}

    def open(self) -> dict:
        cli = self.cli
        sport = pick_port()
        sh(["ip", "tcp_metrics", "delete", cli.server], check=False)  # cold start: no cached RTT
        if self.drop:
            cli.dropper.arm(sport, self.port)
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, cli.iface.encode())
            raw.bind(("0.0.0.0", sport))
            raw.settimeout(TIMEOUT_S)
            t_syn = time.perf_counter_ns()
            raw.connect((cli.server, self.port))
            t_conn = time.perf_counter_ns()
            rtt_us = tcp_info(raw)["rtt_us"]
            raw.setblocking(False)
            s = cli.ctx[self.mode].wrap_socket(raw, server_hostname=SNI, do_handshake_on_connect=False)
            deadline = time.monotonic() + TIMEOUT_S
            t_ch = time.perf_counter_ns()
            ch_segs = ch_bytes = None
            while True:
                try:
                    s.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    want = ([s], [])
                except ssl.SSLWantWriteError:
                    want = ([], [s])
                if ch_segs is None:
                    # the first call wrote the whole ClientHello and nothing can be acknowledged yet
                    # (no round trip has passed): ClientHello bytes / MSS = its number of TCP segments
                    ch_bytes = unacked_bytes(s)
                    mss = tcp_info(s)["snd_mss"] or 1
                    ch_segs = -(-ch_bytes // mss)
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("handshake timed out")
                select.select(*want, [], left)
            t_done = time.perf_counter_ns()
            s.setblocking(True)
            s.settimeout(TIMEOUT_S)
            info = tcp_info(s)
        except BaseException:
            raw.close()
            if self.drop:
                cli.dropper.set(0, 0)
            raise
        dst = cli.dropper.stats() if self.drop else {}
        if self.drop:
            cli.dropper.set(0, 0)
        self.s = s
        self.timing = {
            "mode": self.mode, "drop": self.drop, "reused": False, "sport": sport,
            "connect_ms": (t_conn - t_syn) / 1e6, "handshake_ms": (t_done - t_ch) / 1e6,
            "total_ms": (t_done - t_syn) / 1e6, "rtt_ms": rtt_us / 1000, "group": tlsgroups.negotiated_group(s),
            "ch_segments": ch_segs, "retransmits": info["total_retrans"],
            "dropped": bool(dst.get("drops_done")), "drop_len": dst.get("drop_len"),
            "ch_bytes": ch_bytes, "mss": info["snd_mss"],
        }
        return self.timing

    def request(self, obj: dict) -> dict:
        assert self.s is not None
        self.s.sendall((json.dumps(obj) + "\n").encode())
        return self.read()

    def read(self) -> dict:
        assert self.s is not None
        while b"\n" not in self.buf:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("server closed the connection")
            self.buf.extend(chunk)
        i = self.buf.index(b"\n")
        line = bytes(self.buf[:i])
        del self.buf[:i + 1]
        return json.loads(line)

    def close(self) -> None:
        if self.s is None:
            return
        try:
            self.s.settimeout(0.5)
            self.s.unwrap()
        except (OSError, ssl.SSLError, ValueError):
            pass
        try:
            self.s.close()
        except OSError:
            pass
        self.s = None


# --------------------------------------------------------------------------- client state

class Client:
    def __init__(self, a: argparse.Namespace) -> None:
        self.server, self.iface, self.name = a.server, a.iface, a.name
        self.ports = {m: a.base_port + i for i, m in enumerate(MODES)}
        self.state_dir = a.state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.results_path = self.state_dir / "results.jsonl"
        self.results: list[dict] = []
        if self.results_path.exists():
            for ln in self.results_path.read_text().splitlines():
                try:
                    self.results.append(json.loads(ln))
                except json.JSONDecodeError:
                    pass
        self.messages: list[dict] = []
        self.settings = {"mode": "pq-baseline", "drop": False, "reconnect": True}
        self.net_lock = threading.Lock()  # one handshake at a time (rn_drop tracks one flow)
        self.lock = threading.Lock()
        self.subs: list[queue.Queue] = []
        self.session: Conn | None = None
        self.inbox_mode: str | None = None
        self.inbox_conn: Conn | None = None
        self.status = "starting"
        self.dropper = Dropper(a.iface, a.pref, a.build_dir)
        self.dropper.attach()
        ca = a.ca or self.fetch_ca()
        self.ctx = {}
        for m in MODES:
            ctx = ssl.create_default_context(cafile=str(ca))
            ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.set_alpn_protocols(["h2", "http/1.1"])  # as browsers and apps do (the server ignores it)
            if MODE_GROUPS[m]:
                tlsgroups.set_groups(ctx, MODE_GROUPS[m])
            self.ctx[m] = ctx

    def fetch_ca(self) -> Path:
        """Trust on first use: fetch the demo CA from the server once, keep it for later runs."""
        path = self.state_dir / f"ca-{self.server}.pem"
        if path.exists():
            return path
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((self.server, self.ports["classical"]), timeout=TIMEOUT_S) as raw:
            with ctx.wrap_socket(raw, server_hostname=SNI) as s:
                s.sendall(b'{"op":"ca"}\n')
                buf = b""
                while b"\n" not in buf:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
        pem = json.loads(buf.split(b"\n")[0])["pem"]
        path.write_text(pem)
        log(f"fetched the demo CA from {self.server} (trust on first use) -> {path}")
        return path

    # ---- events to the browser
    def emit(self, ev: dict) -> None:
        with self.lock:
            subs = list(self.subs)
        for q in subs:
            q.put(ev)

    def set_status(self, s: str) -> None:
        self.status = s
        self.emit({"type": "status", "status": s})

    # ---- inbox: one long-lived connection that receives everyone's messages
    def inbox_loop(self) -> None:
        while True:
            mode = self.settings["mode"]
            c = Conn(self, mode, drop=False)
            try:
                with self.net_lock:
                    c.open()
                c.s.sendall((json.dumps({"op": "listen", "name": self.name}) + "\n").encode())
                self.inbox_conn, self.inbox_mode = c, mode
                self.set_status(f"connected to {self.server} ({mode})")
                while self.settings["mode"] == mode:
                    c.s.settimeout(0.5)
                    try:
                        msg = c.read()
                    except (TimeoutError, socket.timeout):
                        continue
                    if msg.get("op") == "msg":
                        with self.lock:
                            if any(m.get("seq") == msg["seq"] for m in self.messages):
                                continue
                            self.messages.append(msg)
                            self.messages[:] = self.messages[-200:]
                        self.emit({"type": "message", "message": msg})
            except Exception as e:  # noqa: BLE001
                self.set_status(f"server unreachable: {e} (retrying)")
                time.sleep(2.0)
            finally:
                c.close()
                self.inbox_conn = None

    # ---- send one message
    def send(self, text: str, mode: str, drop: bool, reconnect: bool) -> dict:
        with self.net_lock:
            if reconnect:
                if self.session:
                    self.session.close()
                    self.session = None
                c = Conn(self, mode, drop)
                timing = c.open()
            else:
                if self.session is None or self.session.mode != mode:
                    if self.session:
                        self.session.close()
                    self.session = Conn(self, mode, drop)
                    timing = self.session.open()
                else:
                    timing = {"mode": mode, "drop": False, "reused": True, "connect_ms": 0.0, "handshake_ms": 0.0,
                              "total_ms": 0.0, "group": self.session.timing.get("group"),
                              "rtt_ms": self.session.timing.get("rtt_ms"), "ch_segments": 0, "dropped": False}
                c = self.session
            timing["t"] = time.time()
            try:
                ack = c.request({"op": "send", "name": self.name, "text": text, "timing": timing})
            finally:
                if reconnect:
                    c.close()
        timing["server_group"] = ack.get("group")
        timing["seq"] = ack.get("seq")
        if "ack_hold2" in ack:
            timing["server_ack_hold2"] = ack["ack_hold2"]
        if not timing.get("reused"):
            with self.lock:
                self.results.append(timing)
            with self.results_path.open("a") as fh:
                fh.write(json.dumps(timing) + "\n")
        self.emit({"type": "result", "result": timing})
        log(f"{mode:11s} drop={int(drop)} reconnect={int(reconnect)} connect {timing['connect_ms']:.1f} ms "
            f"handshake {timing['handshake_ms']:.1f} ms segs={timing.get('ch_segments')} "
            f"dropped={timing.get('dropped')} group={timing.get('group')}")
        return timing

    def state(self) -> dict:
        with self.lock:
            return {"name": self.name, "server": self.server, "iface": self.iface, "ports": self.ports,
                    "settings": self.settings, "status": self.status, "results": self.results[-2000:],
                    "messages": self.messages[-100:], "openssl": ssl.OPENSSL_VERSION, "kernel": os.uname().release}

    def clear(self) -> None:
        with self.lock:
            self.results.clear()
        self.results_path.write_text("")
        self.emit({"type": "cleared"})


# --------------------------------------------------------------------------- HTTP (localhost only)

def make_handler(cli: Client, static: Path):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a: object) -> None:
            pass

        def _json(self, obj: object, code: int = 200) -> None:
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            try:
                obj = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                obj = {}
            return obj if isinstance(obj, dict) else {}

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?")[0]
            if path == "/api/state":
                return self._json(cli.state())
            if path == "/api/events":
                return self._sse()
            name = "index.html" if path == "/" else path.lstrip("/")
            f = (static / name).resolve()
            if f.parent != static.resolve() or not f.is_file():
                return self._json({"error": "not found"}, 404)
            data = f.read_bytes()
            ctype = {"html": "text/html", "js": "text/javascript", "css": "text/css", "png": "image/png",
                     "svg": "image/svg+xml"}.get(f.suffix.lstrip("."), "application/octet-stream")
            self.send_response(200)
            self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text") else ""))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _sse(self) -> None:
            q: queue.Queue = queue.Queue()
            with cli.lock:
                cli.subs.append(q)
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                while True:
                    try:
                        ev = q.get(timeout=15)
                        self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode())
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except OSError:
                pass
            finally:
                with cli.lock:
                    cli.subs.remove(q)

        def do_POST(self) -> None:  # noqa: N802
            path, body = self.path.split("?")[0], self._body()
            try:
                if path == "/api/send":
                    mode = body.get("mode", cli.settings["mode"])
                    if mode not in MODES:
                        return self._json({"error": f"unknown mode {mode}"}, 400)
                    text = str(body.get("text", "")).strip()[:500] or "(test)"
                    return self._json(cli.send(text, mode, bool(body.get("drop")), bool(body.get("reconnect", True))))
                if path == "/api/settings":
                    if body.get("mode") in MODES:
                        cli.settings["mode"] = body["mode"]
                    for k in ("drop", "reconnect"):
                        if k in body:
                            cli.settings[k] = bool(body[k])
                    if body.get("name"):
                        cli.name = str(body["name"])[:32]
                    cli.emit({"type": "settings", "settings": cli.settings, "name": cli.name})
                    return self._json({"settings": cli.settings, "name": cli.name})
                if path == "/api/clear":
                    cli.clear()
                    return self._json({"ok": True})
            except Exception as e:  # noqa: BLE001
                cli.emit({"type": "error", "error": str(e)})
                return self._json({"error": f"{type(e).__name__}: {e}"}, 502)
            return self._json({"error": "not found"}, 404)

    return H


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True, help="server IPv4 address")
    ap.add_argument("--base-port", type=int, default=18444)
    ap.add_argument("--iface", default="lima0")
    ap.add_argument("--name", default=socket.gethostname())
    ap.add_argument("--ca", type=Path, help="demo CA (default: fetched from the server once and kept)")
    ap.add_argument("--http", default="127.0.0.1:8480")
    ap.add_argument("--pref", type=int, default=4903, help="tc preference of our rn_drop filter (runs before realnet's 4917)")
    ap.add_argument("--state-dir", type=Path, default=Path("/var/lib/pqdemo"))
    ap.add_argument("--build-dir", type=Path, default=Path("/var/tmp/pqdemo-build"))
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("must run as root (tc, bpftool, SO_BINDTODEVICE)", file=sys.stderr)
        return 2
    tlsgroups.require_pq_openssl()
    offload = sh(["ethtool", "-k", a.iface], check=False).stdout
    if any(ln.startswith(("tcp-segmentation-offload: on", "generic-segmentation-offload: on"))
           for ln in offload.splitlines()):
        sh(["ethtool", "-K", a.iface, "tso", "off", "gso", "off"])
        log(f"turned TSO/GSO off on {a.iface} (one packet = one TCP segment)")
    def _term(*_: object) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, _term)
    cli = Client(a)
    threading.Thread(target=cli.inbox_loop, daemon=True).start()
    host, port = a.http.rsplit(":", 1)
    httpd = ThreadingHTTPServer((host, int(port)), make_handler(cli, HERE / "static"))
    httpd.daemon_threads = True
    log(f"open http://localhost:{port}  (server {a.server}, iface {a.iface}, {ssl.OPENSSL_VERSION})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        cli.dropper.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())
