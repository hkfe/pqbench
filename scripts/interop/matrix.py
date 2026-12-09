#!/usr/bin/env python3
"""Interop and safety matrix driver (docs/INTEROP.md). Linux only; standard library only.

Subcommands (run from the repository root, after scripts/interop/setup.sh):

``capture``   capture the ClientHellos the probe replays, from the real clients:
              pqbench-core (rustls) in the configurations the sweeps use, and openssl s_client.
``e2e``       complete real handshakes: a pqbench-core client binary (e.g. a tail_guard build)
              per arm and hello configuration against every real server; client JSON plus the
              server's own verdict.
``report``    re-render ``summary.json`` and ``matrix.md`` of a run directory from its
              ``results.jsonl`` (no probing).
``run``       start every server on 127.0.0.1, run every probe case against every
              (server, hello) pair ``--reps`` times, and write ``results.jsonl``,
              ``summary.json`` and ``matrix.md`` into the work directory.

Everything is written under ``--work`` (default ``~/interop-work``), never into the repository.
``--pcap`` additionally captures loopback with tcpdump (needs sudo) and checks that every planned
client write left as exactly one TCP segment.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "pqbench-core" / "target" / "release" / "pqbench-core"
HERE = Path(__file__).resolve().parent
SNI = "pqbench.local"
PORT_BASE = 44300

# --------------------------------------------------------------------------------------------
# ClientHello capture
# --------------------------------------------------------------------------------------------

#: name -> (description, command builder(port, work)) ; the rustls entries match the sweeps.
HELLOS = {
    "rustls_hybrid_chrome": (
        "pqbench-core client, hybrid + Chrome layout (fallback X25519) + 307 B filler: "
        "the 1,749 B hello of sweep-attribution-smoke.yaml / the tail_guard smoke",
        lambda port, work: [str(CORE), "client", "--connect", f"127.0.0.1:{port}", "--kex",
                            "hybrid", "--ca", str(work / "certs/ecdsa_p256/depth1/ca.pem"),
                            "--timeout-ms", "2000", "--client-hello-extra", "307",
                            "--fallback-x25519"],
    ),
    "rustls_classical": (
        "pqbench-core client, classical (X25519 only), minimal hello: one segment",
        lambda port, work: [str(CORE), "client", "--connect", f"127.0.0.1:{port}", "--kex",
                            "classical", "--ca", str(work / "certs/ecdsa_p256/depth1/ca.pem"),
                            "--timeout-ms", "2000"],
    ),
    "openssl_default": (
        "openssl s_client defaults: offers TLS 1.2 and 1.3 (needed to reach a TLS 1.2-only "
        "server's handshake at all)",
        lambda port, work: ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
                            "-servername", SNI],
    ),
    "openssl_hrr": (
        "openssl s_client -tls1_3 -groups P-256:X25519: key share for P-256 only, so a server "
        "without P-256 (openssl-x25519) must answer with a HelloRetryRequest",
        lambda port, work: ["openssl", "s_client", "-connect", f"127.0.0.1:{port}",
                            "-servername", SNI, "-tls1_3", "-groups", "P-256:X25519"],
    ),
}

#: Which pqbench-core server --kex serves each hello (it offers exactly one group).
RUSTLS_KEX_FOR_HELLO = {
    "rustls_hybrid_chrome": "hybrid",
    "rustls_classical": "classical",
    "openssl_default": "hybrid",
    "openssl_hrr": "classical",  # X25519 only: rustls answers the P-256 share with an HRR
}


def capture_one(cmd_for, work: Path) -> bytes:
    """Listen, run the client against us, read exactly one TLS record, close."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    proc = subprocess.Popen(cmd_for(port, work), stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        srv.settimeout(10)
        conn, _ = srv.accept()
        conn.settimeout(10)
        buf = b""
        while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], "big"):
            chunk = conn.recv(65536)
            if not chunk:
                raise RuntimeError(f"client closed after {len(buf)} bytes")
            buf += chunk
        rec_len = 5 + int.from_bytes(buf[3:5], "big")
        record = buf[:rec_len]
        conn.close()
    finally:
        srv.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    probe.check_client_hello(record)
    return record


def cmd_capture(args) -> int:
    work = Path(args.work).expanduser()
    out = work / "hellos"
    out.mkdir(parents=True, exist_ok=True)
    meta = {}
    for name, (desc, cmd_for) in HELLOS.items():
        rec = capture_one(cmd_for, work)
        (out / f"{name}.bin").write_bytes(rec)
        meta[name] = {"description": desc, **probe.hello_summary(rec)}
        print(f"{name}: {len(rec)} B {meta[name]['versions']} key_shares={meta[name]['key_shares']}")
    (out / "hellos.json").write_text(json.dumps(meta, indent=2) + "\n")
    return 0


# --------------------------------------------------------------------------------------------
# Servers
# --------------------------------------------------------------------------------------------


@dataclass
class Server:
    name: str
    port: int
    describe: str
    cmd: list = field(default_factory=list)
    per_connection: bool = False  # pqbench-core serves exactly one handshake per process
    proc: subprocess.Popen | None = None
    log: Path | None = None


#: Column order of the reports (fixed, so `report` needs no environment and has no side effects).
SERVER_ORDER = ["openssl-tls13", "openssl-tls12", "openssl-default", "openssl-x25519", "go",
                "go-tls12", "gnutls", "gnutls-tls12", "nginx", "nginx-stream", "rustls", "oneread",
                "onerecord"]


def server_defs(work: Path, enabled: set[str] | None) -> list[Server]:
    cert = work / "certs/ecdsa_p256/depth1/chain.pem"
    key = work / "certs/ecdsa_p256/depth1/leaf.key"
    py = sys.executable
    defs = [
        Server("openssl-tls13", PORT_BASE + 0, "openssl s_server, TLS 1.3 only, hybrid first",
               ["openssl", "s_server", "-accept", f"127.0.0.1:{PORT_BASE + 0}", "-cert", str(cert),
                "-key", str(key), "-tls1_3", "-groups", "X25519MLKEM768:X25519", "-www",
                "-no_ticket"]),
        Server("openssl-tls12", PORT_BASE + 1, "openssl s_server, TLS 1.2 ONLY",
               ["openssl", "s_server", "-accept", f"127.0.0.1:{PORT_BASE + 1}", "-cert", str(cert),
                "-key", str(key), "-tls1_2", "-www", "-no_ticket"]),
        Server("openssl-default", PORT_BASE + 2, "openssl s_server, library defaults (1.2+1.3)",
               ["openssl", "s_server", "-accept", f"127.0.0.1:{PORT_BASE + 2}", "-cert", str(cert),
                "-key", str(key), "-www", "-no_ticket"]),
        Server("openssl-x25519", PORT_BASE + 9, "openssl s_server, TLS 1.3, X25519 only (HRR)",
               ["openssl", "s_server", "-accept", f"127.0.0.1:{PORT_BASE + 9}", "-cert", str(cert),
                "-key", str(key), "-tls1_3", "-groups", "X25519", "-www", "-no_ticket"]),
        Server("go", PORT_BASE + 3, "Go crypto/tls, defaults",
               [str(work / "bin/goserver"), "-addr", f"127.0.0.1:{PORT_BASE + 3}", "-cert",
                str(cert), "-key", str(key)]),
        Server("go-tls12", PORT_BASE + 11, "Go crypto/tls, TLS 1.2 ONLY (MaxVersion)",
               [str(work / "bin/goserver"), "-addr", f"127.0.0.1:{PORT_BASE + 11}", "-cert",
                str(cert), "-key", str(key), "-tls12"]),
        Server("gnutls", PORT_BASE + 4, "gnutls-serv, default priority",
               ["gnutls-serv", "--port", str(PORT_BASE + 4), "--x509certfile", str(cert),
                "--x509keyfile", str(key), "--noticket"]),
        Server("gnutls-tls12", PORT_BASE + 12, "gnutls-serv, TLS 1.2 ONLY (NORMAL:-VERS-TLS1.3)",
               ["gnutls-serv", "--port", str(PORT_BASE + 12), "--x509certfile", str(cert),
                "--x509keyfile", str(key), "--noticket", "--priority", "NORMAL:-VERS-TLS1.3"]),
        Server("nginx", PORT_BASE + 5, "nginx http (OpenSSL), TLS 1.2+1.3 defaults; enforces ALPN",
               []),
        Server("nginx-stream", PORT_BASE + 10,
               "nginx stream TLS terminator (OpenSSL), no ALPN check", []),
        Server("rustls", PORT_BASE + 6, "pqbench-core server (rustls 0.23), one process per probe",
               [], per_connection=True),
        Server("oneread", PORT_BASE + 7, "MODEL: whole ClientHello must arrive in one read()",
               [py, str(HERE / "oneread_server.py"), "--port", str(PORT_BASE + 7), "--mode",
                "one-read"]),
        Server("onerecord", PORT_BASE + 8, "MODEL: first read() must be exactly one record",
               [py, str(HERE / "oneread_server.py"), "--port", str(PORT_BASE + 8), "--mode",
                "one-record"]),
    ]
    out = []
    for s in defs:
        if enabled and s.name not in enabled:
            continue
        if s.name.startswith("gnutls") and not shutil.which("gnutls-serv"):
            print("skip gnutls: gnutls-serv not installed", file=sys.stderr)
            continue
        if s.name == "nginx":
            if not shutil.which("nginx"):
                print("skip nginx: not installed", file=sys.stderr)
                continue
            s.cmd = nginx_cmd(work, s.port, cert, key)
        if s.name == "nginx-stream":
            if not (shutil.which("nginx") and NGINX_STREAM_MODULE.exists()):
                print("skip nginx-stream: nginx or libnginx-mod-stream missing", file=sys.stderr)
                continue
            s.cmd = nginx_cmd(work, s.port, cert, key, stream=True)
        if s.name.startswith("go") and not (work / "bin/goserver").exists():
            print("skip go: run setup.sh first", file=sys.stderr)
            continue
        out.append(s)
    return out


NGINX_STREAM_MODULE = Path("/usr/lib/nginx/modules/ngx_stream_module.so")


def nginx_cmd(work: Path, port: int, cert: Path, key: Path, stream: bool = False) -> list:
    """An nginx run as the user from a config in the work directory (never the system daemon).

    ``stream=False``: an http server. Its ALPN callback answers a ClientHello whose ALPN list
    has no protocol it serves (h2 / http/1.1) with a fatal no_application_protocol alert, which
    is exactly what the sweep's ALPN filler (DESIGN §13.33) triggers. ``stream=True``: a plain
    TLS terminator (ngx_stream_ssl_module) that does no ALPN selection, so the same hello
    reaches nginx's OpenSSL handshake."""
    prefix = work / ("nginx-stream" if stream else "nginx")
    (prefix / "logs").mkdir(parents=True, exist_ok=True)
    conf = prefix / "nginx.conf"
    common = f"""daemon off;
master_process off;
worker_processes 1;
pid {prefix}/nginx.pid;
error_log {prefix}/logs/error.log info;
events {{ worker_connections 64; }}
"""
    if stream:
        conf.write_text(f"""load_module {NGINX_STREAM_MODULE};
{common}stream {{
    server {{
        listen 127.0.0.1:{port} ssl;
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_session_tickets off;
        return "ok\\n";
    }}
}}
""")
    else:
        conf.write_text(f"""{common}http {{
    access_log off;
    client_body_temp_path {prefix}/tmp_body;
    proxy_temp_path {prefix}/tmp_proxy;
    fastcgi_temp_path {prefix}/tmp_fastcgi;
    uwsgi_temp_path {prefix}/tmp_uwsgi;
    scgi_temp_path {prefix}/tmp_scgi;
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name {SNI};
        ssl_certificate {cert};
        ssl_certificate_key {key};
        ssl_session_tickets off;
        return 200 "ok\\n";
    }}
}}
""")
    return ["nginx", "-p", str(prefix), "-c", str(conf), "-e", str(prefix / "logs/error.log")]


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"nothing listening on {port}")


def start(s: Server, logdir: Path) -> None:
    s.log = logdir / f"{s.name}.log"
    if s.per_connection:
        s.log.write_text("")
        return
    f = open(s.log, "wb")
    s.proc = subprocess.Popen(s.cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                              start_new_session=True)
    # Not wait_port(): a probe connection would be the server's first (logged) connection.
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if s.proc.poll() is not None:
            raise RuntimeError(f"{s.name} exited: {s.log.read_text()[-2000:]}")
        if listening(s.port):
            return
        time.sleep(0.05)
    raise RuntimeError(f"{s.name} did not listen on {s.port}")


def listening(port: int) -> bool:
    """True if a TCP socket listens on port, reachable via 127.0.0.1 (reads /proc, connects to
    nothing). gnutls-serv has no bind-address option and listens on 0.0.0.0 and ::."""
    want = {f"0100007F:{port:04X}", f"00000000:{port:04X}"}
    try:
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            parts = line.split()
            if parts[1] in want and parts[3] == "0A":
                return True
    except OSError:
        pass
    return False


def stop(s: Server) -> None:
    if s.proc and s.proc.poll() is None:
        s.proc.terminate()
        try:
            s.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            s.proc.kill()


def start_rustls_server(cmd: list) -> subprocess.Popen:
    """Start a one-shot pqbench-core server and wait for its READY line. A start that fails
    (seen once: the process exited before printing anything) is retried twice, with the
    server's own output in the error if it never comes up."""
    last = ""
    for attempt in range(3):
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        line = proc.stderr.readline()
        if line.startswith("READY"):
            return proc
        proc.kill()
        out, err = proc.communicate()
        last = f"rc={proc.returncode} stderr={(line + err).strip()[-300:]!r} " \
               f"stdout={out.strip()[-300:]!r}"
        print(f"rustls server start failed (attempt {attempt + 1}): {last}", file=sys.stderr)
        time.sleep(0.5)
    raise RuntimeError(f"rustls server did not start: {last}")


def run_rustls(s: Server, work: Path, hello_name: str, hello: bytes, case) -> dict:
    kex = RUSTLS_KEX_FOR_HELLO[hello_name]
    cmd = [str(CORE), "server", "--bind", f"127.0.0.1:{s.port}", "--kex", kex, "--cert-dir",
           str(work / "certs/ecdsa_p256/depth1"), "--timeout-ms", "4000"]
    proc = start_rustls_server(cmd)
    res = probe.run_case("127.0.0.1", s.port, hello, case)
    try:
        out, err = proc.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    note = ""
    try:
        j = json.loads(out.strip().splitlines()[-1])
        e = j.get("error")
        note = f"{e['kind']}: {e['message']}" if e else "handshake ok"
    except (ValueError, IndexError, KeyError, TypeError):
        note = (out + err).strip()[-300:]
    res["server_log"] = note
    return res


def run_server_cases(s: Server, work: Path, hellos: dict, cases, reps: int, sink, lock) -> None:
    for hello_name, hello in hellos.items():
        for case in cases:
            if not probe.applicable(case, hello):
                continue
            for rep in range(reps):
                if s.per_connection:
                    res = run_rustls(s, work, hello_name, hello, case)
                else:
                    off = s.log.stat().st_size
                    res = probe.run_case("127.0.0.1", s.port, hello, case)
                    time.sleep(0.15)  # let the server log its verdict
                    with open(s.log, "rb") as f:
                        f.seek(off)
                        res["server_log"] = f.read().decode(errors="replace").strip()[-600:]
                    if s.proc and s.proc.poll() is not None:
                        raise RuntimeError(f"{s.name} died during {case.name}")
                res.update(server=s.name, server_port=s.port, hello=hello_name, rep=rep)
                with lock:
                    sink.write(json.dumps(res) + "\n")
                    sink.flush()


# --------------------------------------------------------------------------------------------
# pcap verification (loopback, stdlib parser)
# --------------------------------------------------------------------------------------------


def c2s_connections(pcap: Path, server_ports: set[int]) -> dict[tuple[int, int], list[list[int]]]:
    """(client port, server port) -> one list per TCP connection, in capture order, of the
    payload sizes of the client's data segments (retransmissions dropped).

    Ephemeral ports are reused within a run (thousands of probes), so connections are split at
    every client SYN; the k-th connection on a port pair belongs to the k-th probe that reported
    that pair (one thread per server runs its probes sequentially)."""
    data = pcap.read_bytes()
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    l2 = {1: 14, 113: 16, 276: 20, 0: 4}.get(linktype)
    if l2 is None:
        raise RuntimeError(f"unsupported pcap linktype {linktype}")
    out: dict[tuple[int, int], list[list[int]]] = collections.defaultdict(list)
    seen: dict[tuple[int, int], set[int]] = collections.defaultdict(set)
    p = 24
    while p + 16 <= len(data):
        incl = struct.unpack(endian + "I", data[p + 8 : p + 12])[0]
        pkt = data[p + 16 : p + 16 + incl]
        p += 16 + incl
        ip = pkt[l2:]
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0xF) * 4
        total = int.from_bytes(ip[2:4], "big")
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport = struct.unpack(">HH", tcp[:4])
        if dport not in server_ports:
            continue
        key = (sport, dport)
        seq = int.from_bytes(tcp[4:8], "big")
        flags = tcp[13]
        if flags & 0x02 and not flags & 0x10:  # SYN without ACK: a new connection
            out[key].append([])
            seen[key] = set()
            continue
        payload = total - ihl - (tcp[12] >> 4) * 4
        if payload <= 0 or seq in seen[key]:
            continue  # pure ACK/FIN/RST, or a retransmission
        seen[key].add(seq)
        if not out[key]:
            out[key].append([])  # capture started mid-connection
        out[key][-1].append(payload)
    return out


def attach_wire(rows: list[dict], conns: dict[tuple[int, int], list[list[int]]]) -> None:
    """Set wire_segments / wire_ok on every row (rows in the order each server ran them)."""
    used: dict[tuple[int, int], int] = collections.defaultdict(int)
    for r in rows:
        key = (r["local_port"], r["server_port"])
        k = used[key]
        used[key] += 1
        lst = conns.get(key, [])
        got = lst[k] if k < len(lst) else None
        r["wire_segments"] = got
        r["wire_ok"] = got == r["writes"]


# --------------------------------------------------------------------------------------------
# Summary
# --------------------------------------------------------------------------------------------

CONTROL = {
    "plain": None,
    "junk_after_flight": None,
    "ccs_then_junk_after_flight": "junk_after_flight",
    "ccs_after_flight_then_junk": "junk_after_flight",
}


CUT_SHORT = "; stimulus cut short"


def row_outcome(r: dict) -> str:
    """The outcome string a cell compares. A probe whose later writes were never sent (the
    server had already closed, or a send failed) did not apply the whole case, so its outcome is
    marked and can never equal a control's: otherwise a case killed by its FIRST stimulus could
    match a control killed by a different one (e.g. an early CCS vs junk at a TLS 1.2 server).

    Rows written before ``record_counts`` existed (the 2026-12-09 snapshot) get the same count
    suffix derived from their stored ``records``, so re-rendering them applies the same rule."""
    cut = bool(r.get("send_error")) or ("complete" in r and not r["complete"])
    out = r["outcome"]
    if "record_counts" not in r and "records" in r:
        out += "; " + probe.record_counts(r["records"])
    return out + CUT_SHORT if cut else out


def summarise(rows: list[dict]) -> dict:
    groups: dict[tuple, list[dict]] = collections.defaultdict(list)
    for r in rows:
        groups[(r["hello"], r["server"], r["case"])].append(r)
    cells = {}
    for key, rs in groups.items():
        c = collections.Counter(row_outcome(r) for r in rs)
        cells[key] = {
            "outcomes": dict(c),
            "n": len(rs),
            "modal": c.most_common(1)[0][0],
            "unanimous": len(c) == 1,
            "wire_ok": (all(r.get("wire_ok") for r in rs)
                        if all("wire_ok" in r for r in rs) else None),
        }
    for (hello, server, case), cell in cells.items():
        ctrl = CONTROL.get(case, "plain")
        cell["control"] = ctrl
        if ctrl is None:
            cell["same_as_control"] = None
            cell["verdict"] = "control"
            continue
        cc = cells.get((hello, server, ctrl))
        cell["same_as_control"] = bool(
            cc and cell["unanimous"] and cc["unanimous"] and cell["modal"] == cc["modal"]
        )
        if cc is None:
            cell["verdict"] = "no-control"
        elif any(o.startswith("none") for o in cc["outcomes"]):
            # The server already refused the control (e.g. a TLS 1.3-only hello at a TLS 1.2-only
            # server, or the ALPN filler at nginx http): the case cannot be judged. Differences
            # here are close-vs-reset races (unread client bytes at close make the kernel RST).
            cell["verdict"] = "control-fails"
        elif cell["same_as_control"]:
            cell["verdict"] = "same"
        else:
            cell["verdict"] = "differs"
    return cells


def short(outcome: str) -> str:
    return (outcome.replace(CUT_SHORT, " (cut short)").replace("ServerHello", "SH")
            .replace("; ", " · ")
            .replace(",fatal)", ")").replace("records ", ""))


def render_markdown(cells: dict, servers: list[str], hellos: list[str], cases: list[str]) -> str:
    lines = []
    for h in hellos:
        lines.append(f"\n### Hello `{h}`\n")
        lines.append("| case | " + " | ".join(servers) + " |")
        lines.append("|---|" + "---|" * len(servers))
        for case in cases:
            row = [f"`{case}`"]
            present = False
            for s in servers:
                cell = cells.get((h, s, case))
                if not cell:
                    row.append("n/a")
                    continue
                present = True
                if cell["unanimous"]:
                    txt = short(cell["modal"])
                else:
                    txt = " / ".join(f"{short(o)} ({k}/{cell['n']})"
                                     for o, k in sorted(cell["outcomes"].items(),
                                                        key=lambda kv: -kv[1]))
                if cell["verdict"] == "differs":
                    txt = f"**{txt}** ≠"
                elif cell["verdict"] == "control-fails":
                    txt += " ‡"
                if cell["wire_ok"] is False:
                    txt += " (wire!)"
                row.append(txt)
            if present:
                lines.append("| " + " | ".join(row) + " |")
    lines.append("\n≠ differs from the control on the same (server, hello); ‡ the control itself "
                 "failed, so the cell is not a verdict; (k/n) repetitions split; (cut short) the "
                 "server ended the connection before the case's later writes were sent.")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------------------------
# run
# --------------------------------------------------------------------------------------------


def cmd_run(args) -> int:
    if sys.platform != "linux":
        print("matrix run needs Linux (loopback, /proc, MSG_EOR)", file=sys.stderr)
        return 2
    work = Path(args.work).expanduser()
    hellos = {p.stem: p.read_bytes() for p in sorted((work / "hellos").glob("*.bin"))}
    if args.hello:
        hellos = {k: v for k, v in hellos.items() if k in args.hello}
    if not hellos:
        print("no hellos: run `matrix.py capture` first", file=sys.stderr)
        return 2
    cases = [probe.CASE_BY_NAME[c] for c in args.case] if args.case else list(probe.CASES)
    servers = server_defs(work, set(args.server) if args.server else None)
    if not servers:
        print(f"no runnable server among {args.server or 'all'} (known: {SERVER_ORDER})",
              file=sys.stderr)
        return 2
    out = Path(args.out).expanduser() if args.out else work / time.strftime("run-%Y%m%dT%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    logdir = out / "logs"
    logdir.mkdir(exist_ok=True)
    tcpdump = None
    pcap = out / "lo.pcap"
    if args.pcap:
        ports = " or ".join(f"port {s.port}" for s in servers)
        tcpdump = subprocess.Popen(["sudo", "-n", "tcpdump", "-i", "lo", "-s", "128", "-U", "-w",
                                    str(pcap), f"tcp and ({ports})"],
                                   stderr=subprocess.DEVNULL)
        time.sleep(1.0)
    results = out / "results.jsonl"
    lock = threading.Lock()
    try:
        for s in servers:
            start(s, logdir)
        with open(results, "w") as sink, concurrent.futures.ThreadPoolExecutor(len(servers)) as ex:
            futs = [ex.submit(run_server_cases, s, work, hellos, cases, args.reps, sink, lock)
                    for s in servers]
            for f in futs:
                f.result()
    finally:
        for s in servers:
            stop(s)
        if tcpdump:
            time.sleep(1.0)
            tcpdump.send_signal(signal.SIGINT)  # sudo relays it to tcpdump
            tcpdump.wait(timeout=10)
    rows = [json.loads(line) for line in results.read_text().splitlines()]
    if args.pcap:
        attach_wire(rows, c2s_connections(pcap, {s.port for s in servers}))
        results.write_text("".join(json.dumps(r) + "\n" for r in rows))
        bad = [r for r in rows if not r["wire_ok"]]
        print(f"pcap: {len(rows) - len(bad)}/{len(rows)} probes left exactly one segment per write")
        for r in bad[:10]:
            print(f"  {r['server']} {r['hello']} {r['case']}: writes {r['writes']} wire {r['wire_segments']}")
    write_reports(out, rows, [s.name for s in servers], list(hellos), [c.name for c in cases])
    return 0


def write_reports(out: Path, rows: list[dict], servers: list[str], hellos: list[str],
                  cases: list[str]) -> None:
    cells = summarise(rows)
    (out / "summary.json").write_text(json.dumps(
        {"|".join(k): v for k, v in sorted(cells.items())}, indent=1) + "\n")
    md = render_markdown(cells, servers, hellos, cases)
    (out / "matrix.md").write_text(md)
    print(md)
    print(f"results: {out}")


def cmd_report(args) -> int:
    """Re-render summary.json and matrix.md from an existing results.jsonl (no probing)."""
    out = Path(args.out).expanduser()
    rows = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]

    def order(key: str, ref: list[str]) -> list[str]:
        seen = list(dict.fromkeys(r[key] for r in rows))
        return [x for x in ref if x in seen] + [x for x in seen if x not in ref]

    write_reports(out, rows, order("server", SERVER_ORDER), sorted({r["hello"] for r in rows}),
                  order("case", [c.name for c in probe.CASES]))
    return 0


# --------------------------------------------------------------------------------------------
# e2e: the real client (any pqbench-core build, e.g. the tail_guard branch) against every server
# --------------------------------------------------------------------------------------------

#: name -> extra client argv. The rustls client offers TLS 1.3 only.
E2E_HELLOS = {
    "hybrid_chrome_filler": ["--kex", "hybrid", "--fallback-x25519", "--client-hello-extra", "307"],
    "hybrid_chrome": ["--kex", "hybrid", "--fallback-x25519"],
    "classical": ["--kex", "classical"],
}
#: The pqbench-core server offers exactly one group: the one each client config leads with.
E2E_RUSTLS_KEX = {"hybrid_chrome_filler": "hybrid", "hybrid_chrome": "hybrid",
                  "classical": "classical"}
#: name -> client argv selecting the arm. The client binary must know every arm listed here (a
#: build without the tail_guard arms fails them as `config` errors, not as handshakes); a new
#: intervention arm must be ADDED here before e2e says anything about it.
E2E_ARMS = {
    "base": ["--recovery-arm", "base"],
    "guard_ccs": ["--recovery-arm", "tail_guard", "--tail-guard-variant", "guard_ccs"],
    "guard_ccs_x2": ["--recovery-arm", "tail_guard", "--tail-guard-variant", "guard_ccs_x2"],
}
#: Server log lines that mean the server's side of the handshake failed.
SERVER_FAIL_MARKERS = ("error", "alert", "fail", "unexpected", "bad record")


def server_log_verdict(text: str) -> str:
    low = text.lower()
    if not low.strip():
        return "silent"
    if "handshake ok" in low:  # goserver
        return "ok"
    if "- description: (tls" in low:  # gnutls-serv prints the session only after a handshake
        return "ok"
    return "error" if any(m in low for m in SERVER_FAIL_MARKERS) else "no-error"


def run_e2e_one(s: Server, work: Path, client: Path, server_bin: Path, hello: str, arm: str,
                timeout_ms: int = 3000) -> dict:
    cmd = [str(client), "client", "--connect", f"127.0.0.1:{s.port}", "--ca",
           str(work / "certs/ecdsa_p256/depth1/ca.pem"), "--sni", SNI,
           "--timeout-ms", str(timeout_ms), *E2E_HELLOS[hello], *E2E_ARMS[arm]]
    srv = None
    if s.per_connection:
        srv = start_rustls_server(
            [str(server_bin), "server", "--bind", f"127.0.0.1:{s.port}", "--kex",
             E2E_RUSTLS_KEX[hello], "--cert-dir", str(work / "certs/ecdsa_p256/depth1"),
             "--timeout-ms", str(timeout_ms + 1000)])
    else:
        off = s.log.stat().st_size
    cp = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                        timeout=timeout_ms / 1000 + 10)
    row: dict = {"server": s.name, "hello": hello, "arm": arm, "client_rc": cp.returncode}
    try:
        j = json.loads(cp.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        j = {}
    err = j.get("error") or {}
    tg = j.get("tail_guard") or {}
    row.update(
        client_success=bool(j.get("success")),
        client_error=f"{err.get('kind')}: {err.get('message')}" if err else (
            None if j else (cp.stdout + cp.stderr).strip()[-300:]),
        tls_version=j.get("tls_version"),
        group=(j.get("kex_group_negotiated") or {}).get("name"),
        guard_records=tg.get("records_sent"),
        guard_eor=tg.get("eor"),
        compat_ccs_suppressed=tg.get("compat_ccs_suppressed"),
        post_handshake_bytes_read=j.get("post_handshake_bytes_read"),
    )
    if srv is not None:
        try:
            out, _ = srv.communicate(timeout=timeout_ms / 1000 + 5)
        except subprocess.TimeoutExpired:
            srv.kill()
            out, _ = srv.communicate()
        try:
            sj = json.loads(out.strip().splitlines()[-1])
            se = sj.get("error")
            row["server_log"] = f"{se['kind']}: {se['message']}" if se else "handshake ok"
            row["server_verdict"] = "error" if se else "ok"
        except (ValueError, IndexError, KeyError, TypeError):
            row["server_log"] = out.strip()[-300:]
            row["server_verdict"] = "unparsed"
    else:
        time.sleep(0.2)  # let the server log the connection
        with open(s.log, "rb") as f:
            f.seek(off)
            text = f.read().decode(errors="replace").strip()
        row["server_log"] = text[-600:]
        row["server_verdict"] = server_log_verdict(text)
    return row


def render_e2e(rows: list[dict], servers: list[str]) -> str:
    groups: dict[tuple, list[dict]] = collections.defaultdict(list)
    for r in rows:
        groups[(r["hello"], r["arm"], r["server"])].append(r)
    lines = ["| hello | arm | " + " | ".join(servers) + " |",
             "|---|---|" + "---|" * len(servers)]
    for hello in E2E_HELLOS:
        for arm in E2E_ARMS:
            cells = []
            for sname in servers:
                rs = groups.get((hello, arm, sname))
                if not rs:
                    cells.append("n/a")
                    continue
                ok = sum(r["client_success"] for r in rs)
                sv = collections.Counter(r["server_verdict"] for r in rs)
                txt = f"{ok}/{len(rs)}"
                if ok < len(rs):
                    errs = collections.Counter(
                        (r["client_error"] or "?").split(":")[0] for r in rs if not r["client_success"])
                    txt += " (" + ", ".join(f"{k}" for k in errs) + ")"
                txt += " srv:" + ",".join(f"{k}" + (f"×{v}" if v != len(rs) else "")
                                          for k, v in sv.items())
                ph = collections.Counter(r["post_handshake_bytes_read"] for r in rs)
                txt += " ph:" + ",".join(str(k) for k in ph)
                cells.append(txt)
            lines.append(f"| `{hello}` | `{arm}` | " + " | ".join(cells) + " |")
    lines.append("\nk/n = client handshakes that completed (the client received and verified the "
                 "server Finished and sent its own); srv: the server's own verdict (rustls: its "
                 "JSON; go and gnutls: their log; others: error markers in the log delta, `silent` = "
                 "it logged nothing); ph: bytes the client read after its handshake completed "
                 "(158-207 B = the NewSessionTicket(s) an OpenSSL server sends only after it "
                 "verified the client Finished; 24 B = a close_notify).")
    return "\n".join(lines) + "\n"


def _sha256(path: Path | None) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest() if path else None
    except OSError:
        return None


def _cmd_output(cmd: list[str], cwd: Path | None = None) -> str | None:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=10, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if cp.returncode != 0:
        return None
    return (cp.stdout or cp.stderr).strip() or None


def binary_provenance(path: Path | str | None, version_cmd: list[str] | None = None) -> dict:
    """What exactly ran: resolved path, sha256 and version output of one binary.
    ``version_cmd`` defaults to ``[path, "--version"]``; ``{bin}`` in it is the resolved path."""
    if path is None:
        return {"path": None}
    resolved = shutil.which(str(path)) or str(path)
    cmd = [a.replace("{bin}", resolved) for a in (version_cmd or ["{bin}", "--version"])]
    return {"path": resolved, "sha256": _sha256(Path(resolved)), "version": _cmd_output(cmd)}


def server_provenance(s: Server, server_bin: Path) -> dict:
    """Binary behind one matrix server (nginx and rustls are started without ``s.cmd``)."""
    if s.name.startswith("nginx"):
        prov = binary_provenance("nginx", ["{bin}", "-v"])
    elif s.name == "rustls":
        prov = binary_provenance(server_bin)
    elif s.cmd and s.cmd[0] == "openssl":
        prov = binary_provenance("openssl", ["{bin}", "version"])
    elif s.cmd and s.cmd[0].endswith("goserver"):
        prov = binary_provenance(s.cmd[0], ["go", "version", "{bin}"])
    else:
        prov = binary_provenance(s.cmd[0] if s.cmd else None)
    return {"describe": s.describe, **prov}


def e2e_provenance(client: Path, server_bin: Path, servers: list[Server]) -> dict:
    """Recorded in every e2e row, so a row says which client, harness and server binaries made it
    (versions.txt from setup.sh may predate the run). ``client_git`` is the commit of the
    repository the client binary sits in, when it sits in one; it does not prove the binary was
    rebuilt after that commit, which ``client.sha256`` pins instead."""
    def git(at: Path) -> dict | None:
        head = _cmd_output(["git", "rev-parse", "HEAD"], cwd=at)
        if head is None:
            return None
        dirty = _cmd_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=at)
        return {"commit": head, "dirty": bool(dirty)}
    client_dir = client.resolve().parent if client.exists() else None
    return {
        "harness_git": git(REPO),
        "client": binary_provenance(client),
        "client_git": git(client_dir) if client_dir else None,
        "servers": {s.name: server_provenance(s, server_bin) for s in servers},
    }


def cmd_e2e(args) -> int:
    if sys.platform != "linux":
        print("e2e needs Linux", file=sys.stderr)
        return 2
    work = Path(args.work).expanduser()
    client = Path(args.client).expanduser() if args.client else CORE
    server_bin = Path(args.server_bin).expanduser() if args.server_bin else client
    servers = [s for s in server_defs(work, set(args.server) if args.server else None)
               if s.name not in ("oneread", "onerecord")]  # models answer a fake ServerHello
    if not servers:
        print(f"no runnable server among {args.server or 'all'} (known: {SERVER_ORDER})",
              file=sys.stderr)
        return 2
    out = Path(args.out).expanduser() if args.out else work / time.strftime("e2e-%Y%m%dT%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    logdir = out / "logs"
    logdir.mkdir(exist_ok=True)
    rows: list[dict] = []
    lock = threading.Lock()
    prov = e2e_provenance(client, server_bin, servers)
    (out / "provenance.json").write_text(json.dumps(prov, indent=2) + "\n")

    def per_server(s: Server) -> None:
        for hello in E2E_HELLOS:
            for arm in E2E_ARMS:
                for rep in range(args.reps):
                    r = run_e2e_one(s, work, client, server_bin, hello, arm)
                    r["rep"] = rep
                    r["provenance"] = {"client": prov["client"], "client_git": prov["client_git"],
                                       "harness_git": prov["harness_git"],
                                       "server": prov["servers"][s.name]}
                    with lock:
                        rows.append(r)
            if s.proc and s.proc.poll() is not None:
                raise RuntimeError(f"{s.name} died")

    try:
        for s in servers:
            start(s, logdir)
        with concurrent.futures.ThreadPoolExecutor(len(servers)) as ex:
            for f in [ex.submit(per_server, s) for s in servers]:
                f.result()
    finally:
        for s in servers:
            stop(s)
    (out / "e2e.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    md = render_e2e(rows, [s.name for s in servers])
    (out / "e2e.md").write_text(md)
    print(md)
    print(f"results: {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work", default=os.environ.get("INTEROP_WORK", "~/interop-work"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("capture", help="capture the ClientHellos")
    r = sub.add_parser("run", help="run the matrix")
    r.add_argument("--reps", type=int, default=5)
    r.add_argument("--server", action="append", help="only this server (repeatable)")
    r.add_argument("--hello", action="append", help="only this hello (repeatable)")
    r.add_argument("--case", action="append", choices=sorted(probe.CASE_BY_NAME))
    r.add_argument("--pcap", action="store_true", help="verify segmentation with tcpdump (sudo)")
    r.add_argument("--out", help="output directory (default: WORK/run-<timestamp>)")
    rp = sub.add_parser("report", help="re-render summary.json / matrix.md from results.jsonl")
    rp.add_argument("--out", required=True, help="a run directory")
    e = sub.add_parser("e2e", help="full handshakes of a real pqbench-core client per arm")
    e.add_argument("--client", help="pqbench-core binary for the client (default: this repo's)")
    e.add_argument("--server-bin", help="pqbench-core binary for the rustls server "
                   "(default: --client)")
    e.add_argument("--reps", type=int, default=5)
    e.add_argument("--server", action="append", help="only this server (repeatable)")
    e.add_argument("--out", help="output directory (default: WORK/e2e-<timestamp>)")
    args = ap.parse_args(argv)
    return {"capture": cmd_capture, "run": cmd_run, "report": cmd_report,
            "e2e": cmd_e2e}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
