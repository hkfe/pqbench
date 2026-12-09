#!/usr/bin/env python3
"""Stdlib-only stand-in for ``pqbench-core`` (DESIGN.md §2) used by the Python tests.

It speaks the exact CLI of the Rust binary (``server``, ``client``,
``list-groups``), prints ``READY ip:port`` on stderr, performs a small
length-prefixed "handshake" over a real TCP connection so byte counts and
timings are genuine, and emits a full §2.5 ``TrialResult`` JSON line on stdout.

Behaviour is steered by ``FAKE_CORE_MODE`` (both roles) or the per-role
``FAKE_CORE_SERVER_MODE`` / ``FAKE_CORE_CLIENT_MODE``:

``ok``           normal, exit 0
``hang_ready``   server never prints READY (sleeps until killed)
``hang_client``  client connects and never exits
``crash``        handshake completes, then ``success=false`` (kind ``io``), exit 1
``bad_json``     handshake completes, stdout is not JSON, exit 0
``exit2``        configuration error before READY / connect, exit 2 (with the JSON line)
``usage_error``  clap-style "error: unexpected argument" on stderr, NOTHING on stdout, exit 2
                 (before READY / connect — where a real argv parse error happens)
``exit2_no_json`` handshake completes, then a message on stderr, NOTHING on stdout, exit 2
                 (exercises the post-READY exit-2-without-JSON classification)
``slow_server``  server finishes the handshake, then sleeps 30 s before printing JSON
``wrong_group``  reports secp256r1 (0x0017) as the negotiated group

``FAKE_CORE_CLIENT_TAIL_GUARD`` (a JSON object) is copied into the client's ``tail_guard`` block, so the
runner's guard plumbing can be exercised without the Rust binary.

Only ``subprocess``-free stdlib modules are used; the file has no dependency
on the ``pqbench`` package so it can be exec'd by any Python 3 interpreter.
"""
from __future__ import annotations

import argparse
import json
import os
import select
import socket
import struct
import sys
import time

SCHEMA_VERSION = 2
FAKE_VERSION = "0.1.0-fake"
RUSTLS_VERSION = "0.23.45"
PROVIDER_NAME = "aws-lc-rs"
PROVIDER_VERSION = "1.18.1"

GROUPS = {
    "classical": ("X25519", 0x001D),
    "hybrid": ("X25519MLKEM768", 0x11EC),
    "pq_only": ("MLKEM768", 0x0201),
}
# realistic sizes (DESIGN.md §3.6 known values): ClientHello incl. 5-byte header, server flight
CLIENT_HELLO_BODY = {"classical": 230, "hybrid": 1446, "pq_only": 1415}
SERVER_FLIGHT_BODY = {"classical": 1295, "hybrid": 2445, "pq_only": 2413}
FINISHED_BODY = 58
CLOSE_NOTIFY = b"\x15\x03\x03\x00\x02\x01\x00"


def _mode(role: str) -> str:
    return os.environ.get(f"FAKE_CORE_{role.upper()}_MODE") or os.environ.get("FAKE_CORE_MODE", "ok")


def _now_ns() -> int:
    return time.perf_counter_ns()


class Counting:
    """Byte-counting wrapper mirroring the Rust CountingStream markers."""

    def __init__(self, sock: socket.socket, t0: int) -> None:
        self.sock = sock
        self.t0 = t0
        self.bytes_read = 0
        self.bytes_written = 0
        self.read_calls = 0
        self.write_calls = 0
        self.written_before_first_read: int | None = None
        self.read_before_first_write: int | None = None
        self.first_read_ns: int | None = None
        self.first_write_ns: int | None = None

    def read_exact(self, n: int) -> bytes:
        if self.written_before_first_read is None:
            self.written_before_first_read = self.bytes_written
            self.first_read_ns = _now_ns() - self.t0
        buf = bytearray()
        while len(buf) < n:
            self.read_calls += 1
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("peer closed")
            buf += chunk
            self.bytes_read += len(chunk)
        return bytes(buf)

    def read_record(self) -> bytes:
        header = self.read_exact(5)
        (length,) = struct.unpack("!H", header[3:5])
        return header + self.read_exact(length)

    def write_record(self, content_type: int, body: bytes) -> None:
        if self.read_before_first_write is None:
            self.read_before_first_write = self.bytes_read
            self.first_write_ns = _now_ns() - self.t0
        data = bytes([content_type, 0x03, 0x03]) + struct.pack("!H", len(body)) + body
        self.write_calls += 1
        self.sock.sendall(data)
        self.bytes_written += len(data)


def _result(role: str, kex: str, sni: str, epoch_start_ns: int, transport: str = "tcp") -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "role": role,
        "success": False,
        "error": None,
        "kex_config": kex,
        "kex_groups_offered": [GROUPS[kex][0]],
        "kex_group_negotiated": None,
        "tls_version": None,
        "cipher_suite": None,
        "handshake_kind": None,
        "sni": sni,
        "local_addr": None,
        "peer_addr": None,
        "tcp_connect_ns": None,
        "handshake_ns": None,
        "total_ns": None,
        "bytes_client_to_server": None,
        "bytes_server_to_client": None,
        "client_hello_bytes": None,
        "server_flight_bytes": None,
        "peer_cert_chain_bytes": None,
        "cert_chain_len": None,
        "read_calls": 0,
        "write_calls": 0,
        "post_handshake_bytes_read": 0,
        "post_handshake_bytes_written": 0,
        "tcp_info": None,
        "recovery": {
            "arm": "base", "requested_us": None, "default_us": None,
            "applied_us": None, "restored_us": None, "late_set": False, "error": None,
        },
        "timestamps": {
            "epoch_start_ns": epoch_start_ns,
            "ready_ns": None,
            "accept_ns": None,
            "connect_start_ns": None,
            "connect_end_ns": None,
            "first_write_ns": None,
            "first_read_ns": None,
            "handshake_end_ns": None,
            "close_ns": None,
        },
        "transport": transport,
        "rustls_version": RUSTLS_VERSION,
        "provider_name": PROVIDER_NAME,
        "provider_version": PROVIDER_VERSION,
        "pqbench_core_version": FAKE_VERSION,
        "pid": os.getpid(),
    }


def _usage_error(role: str) -> int:
    """What clap does with a bad argv: usage text on stderr, no stdout, exit 2."""
    sys.stderr.write(
        f"error: unexpected argument '--{role}-bogus' found\n\n"
        f"Usage: pqbench-core {role} [OPTIONS]\n\nFor more information, try '--help'.\n"
    )
    sys.stderr.flush()
    return 2


def _emit(result: dict, mode: str) -> int:
    """Print the JSON line (or garbage) and return the exit code."""
    if mode == "bad_json":
        sys.stdout.write("this is not json\n")
        sys.stdout.flush()
        return 0
    if mode == "exit2_no_json":
        sys.stderr.write(f"error: simulated {result['role']} configuration failure after the handshake\n")
        sys.stderr.flush()
        return 2
    if mode == "crash":
        result["success"] = False
        result["error"] = {"kind": "io", "message": "simulated crash after handshake"}
    guard = os.environ.get("FAKE_CORE_CLIENT_TAIL_GUARD")
    if guard and result["role"] == "client":
        result["tail_guard"] = json.loads(guard)
    code = 0
    if not result["success"]:
        kind = (result.get("error") or {}).get("kind")
        code = 3 if kind == "timeout" else 2 if kind == "config" else 1
    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return code


def _negotiated(kex: str, mode: str) -> dict:
    if mode == "wrong_group":
        return {"name": "secp256r1", "codepoint": 0x0017}
    name, cp = GROUPS[kex]
    return {"name": name, "codepoint": cp}


#: `TCP_RTO_MIN_US` (/usr/include/linux/tcp.h:143). libc / the `socket` module do not name it.
TCP_RTO_MIN_US = 45


def _read_rto_min_us(sock: socket.socket) -> int | None:
    try:
        return int(sock.getsockopt(socket.IPPROTO_TCP, TCP_RTO_MIN_US))
    except OSError:
        return None


def _apply_recovery_arm(sock: socket.socket, args: argparse.Namespace) -> dict:
    """Mirror ``rto.rs::apply``: read the default on both arms, set only on ``rto_low``."""
    arm = getattr(args, "recovery_arm", "base")
    info: dict = {
        "arm": arm,
        "requested_us": None,
        "default_us": _read_rto_min_us(sock),
        "applied_us": None,
        "restored_us": None,
        "late_set": False,
        "error": None,
    }
    if arm == "base":
        info["applied_us"] = info["default_us"]
        return info
    info["requested_us"] = int(args.rto_min_us)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, TCP_RTO_MIN_US, int(args.rto_min_us))
    except OSError as exc:
        info["error"] = f"setsockopt TCP_RTO_MIN_US={args.rto_min_us}: {exc}"
        return info
    info["applied_us"] = _read_rto_min_us(sock)
    return info


def _confirm_recovery_arm(sock: socket.socket, info: dict) -> None:
    """Mirror ``rto.rs::confirm``: record what THIS socket reports; install late if it has to."""
    found = _read_rto_min_us(sock)
    if info.get("default_us") is None:
        info["default_us"] = found
    want = info.get("requested_us")
    if want is None or found == want:
        info["applied_us"] = found
        return
    info["late_set"] = True
    try:
        sock.setsockopt(socket.IPPROTO_TCP, TCP_RTO_MIN_US, int(want))
    except OSError as exc:
        info["applied_us"] = None
        if not info.get("error"):
            info["error"] = f"setsockopt TCP_RTO_MIN_US={want}: {exc}"
        return
    info["applied_us"] = _read_rto_min_us(sock)


def _restore_recovery_arm(sock: socket.socket, info: dict) -> None:
    """Mirror ``rto.rs::restore``: put the kernel default back; a no-op on the control arm."""
    if info.get("arm") == "base" or info.get("default_us") is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, TCP_RTO_MIN_US, int(info["default_us"]))
    except OSError as exc:
        info.setdefault("error", None)
        if not info["error"]:
            info["error"] = f"restore TCP_RTO_MIN_US={info['default_us']}: {exc}"
        return
    info["restored_us"] = _read_rto_min_us(sock)


def _tcp_info(sock: socket.socket) -> dict | None:
    # `socket.TCP_INFO` is Linux-only; off Linux the counters are absent, never invented (tcpinfo.rs).
    if not hasattr(socket, "TCP_INFO"):
        return None
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 232)
    except OSError:
        return None
    # struct tcp_info: 8 x u8, then u32 fields rto, ato, snd_mss, rcv_mss, unacked, sacked, lost, retrans,
    # fackets, last_data_sent, last_ack_sent, last_data_recv, last_ack_recv, pmtu, rcv_ssthresh, rtt, rttvar,
    # snd_ssthresh, snd_cwnd, advmss, reordering, rcv_rtt, rcv_space, total_retrans (byte offset 100).
    if len(raw) < 104:
        return None
    u32 = struct.unpack_from("<24I", raw, 8)
    rto, _ato, snd_mss, _rcv_mss, _unacked, _sacked, lost, retrans = u32[0:8]
    rtt, rttvar, _snd_ssthresh, snd_cwnd = u32[15:19]
    (total_retrans,) = struct.unpack_from("<I", raw, 100)
    info = {
        "total_retrans": total_retrans, "lost": lost, "retrans": retrans, "snd_mss": snd_mss,
        "snd_cwnd": snd_cwnd, "rtt_us": rtt, "rttvar_us": rttvar, "rto_us": rto,
        "dsack_dups": None, "total_rto": None, "total_rto_time_ms": None, "total_rto_recoveries": None,
    }
    # The recovery-arm counters: tcpi_dsack_dups (SAFETY: peer-D-SACKed duplicates, i.e. spurious
    # retransmissions) and tcpi_total_rto* (MECHANISM: timeouts fired / ms spent in RTO).  x86-64
    # byte offsets, cross-checked against the C layout: dsack_dups 216, total_rto 240 (u16),
    # total_rto_recoveries 242 (u16), total_rto_time 244 (u32); this kernel returns 280 bytes.
    if len(raw) >= 220:
        (info["dsack_dups"],) = struct.unpack_from("<I", raw, 216)
    if len(raw) >= 248:
        total_rto, recoveries, rto_time = struct.unpack_from("<HHI", raw, 240)
        info.update(total_rto=total_rto, total_rto_recoveries=recoveries, total_rto_time_ms=rto_time)
    return info


def _addr(sock: socket.socket, peer: bool) -> str:
    host, port = (sock.getpeername() if peer else sock.getsockname())[:2]
    return f"{host}:{port}"


# ----------------------------------------------------------------------- server


def run_server(args: argparse.Namespace) -> int:
    mode = _mode("server")
    t0 = _now_ns()
    epoch = time.time_ns()
    result = _result("server", args.kex, args.sni, epoch)
    if mode == "usage_error":
        return _usage_error("server")
    if mode == "exit2":
        result["error"] = {"kind": "config", "message": f"simulated bind failure for {args.bind}"}
        return _emit(result, mode)
    host, port_s = args.bind.rsplit(":", 1)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, int(port_s)))
    listener.listen(1)
    if getattr(args, "recovery_arm", "base") != "base":
        result["recovery"] = _apply_recovery_arm(listener, args)
    if mode == "hang_ready":
        time.sleep(3600)
        return 1
    lhost, lport = listener.getsockname()[:2]
    sys.stderr.write(f"READY {lhost}:{lport}\n")
    sys.stderr.flush()
    result["timestamps"]["ready_ns"] = _now_ns() - t0
    budget_s = args.timeout_ms / 1000.0
    readable, _, _ = select.select([listener], [], [], budget_s)
    if not readable:
        result["error"] = {"kind": "timeout", "message": f"no connection within {args.timeout_ms} ms"}
        return _emit(result, mode)
    conn, _ = listener.accept()
    listener.close()
    accept_ns = _now_ns()
    result["timestamps"]["accept_ns"] = accept_ns - t0
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    conn.settimeout(max(0.05, budget_s - (accept_ns - t0) / 1e9))
    if getattr(args, "recovery_arm", "base") == "base":
        result["recovery"] = _apply_recovery_arm(conn, args)
    else:
        _confirm_recovery_arm(conn, result["recovery"])
    result["local_addr"] = _addr(conn, peer=False)
    result["peer_addr"] = _addr(conn, peer=True)
    cs = Counting(conn, t0)
    try:
        cs.read_record()  # ClientHello
        cs.write_record(0x16, b"S" * SERVER_FLIGHT_BODY[args.kex])
        cs.read_record()  # client Finished
    except (socket.timeout, TimeoutError):
        result["error"] = {"kind": "timeout", "message": "handshake read timed out"}
        return _emit(result, mode)
    except OSError as exc:
        result["error"] = {"kind": "io", "message": str(exc)}
        return _emit(result, mode)
    end_ns = _now_ns()
    hs_read = cs.bytes_read
    hs_written = cs.bytes_written
    result.update(
        {
            "success": True,
            "kex_group_negotiated": _negotiated(args.kex, mode),
            "tls_version": "TLSv1_3",
            "cipher_suite": "TLS13_AES_128_GCM_SHA256",
            "handshake_kind": "Full",
            "handshake_ns": end_ns - (t0 + (cs.first_read_ns or 0)),
            "total_ns": end_ns - accept_ns,
            "bytes_client_to_server": hs_read,
            "bytes_server_to_client": hs_written,
            "client_hello_bytes": cs.read_before_first_write,
            "server_flight_bytes": hs_written,
            "peer_cert_chain_bytes": 512,
            "cert_chain_len": 1,
            "read_calls": cs.read_calls,
            "write_calls": cs.write_calls,
            "tcp_info": _tcp_info(conn),
        }
    )
    _restore_recovery_arm(conn, result["recovery"])
    result["timestamps"].update(
        {"first_read_ns": cs.first_read_ns, "first_write_ns": cs.first_write_ns, "handshake_end_ns": end_ns - t0}
    )
    # close: wait for the client's close_notify (or EOF), reply, shut down
    try:
        conn.settimeout(2.0)
        try:
            cs.read_exact(len(CLOSE_NOTIFY))
        except (OSError, ConnectionError):
            pass
        try:
            cs.write_record(0x15, CLOSE_NOTIFY[5:])
        except OSError:
            pass
        try:
            conn.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    finally:
        conn.close()
    result["post_handshake_bytes_read"] = cs.bytes_read - hs_read
    result["post_handshake_bytes_written"] = cs.bytes_written - hs_written
    result["timestamps"]["close_ns"] = _now_ns() - t0
    if mode == "slow_server":
        time.sleep(30.0)
    return _emit(result, mode)


# ----------------------------------------------------------------------- client


def run_client(args: argparse.Namespace) -> int:
    mode = _mode("client")
    t0 = _now_ns()
    epoch = time.time_ns()
    result = _result("client", args.kex, args.sni, epoch)
    if mode == "usage_error":
        return _usage_error("client")
    if mode == "exit2":
        result["error"] = {"kind": "config", "message": f"simulated unreadable CA {args.ca}"}
        return _emit(result, mode)
    if "." not in args.sni or args.sni.replace(".", "").isdigit():
        result["error"] = {"kind": "config", "message": f"SNI must be a DNS name, got {args.sni!r}"}
        return _emit(result, mode)
    host, port_s = args.connect.rsplit(":", 1)
    budget_s = args.timeout_ms / 1000.0
    connect_start = _now_ns()
    result["timestamps"]["connect_start_ns"] = connect_start - t0
    try:
        if getattr(args, "recovery_arm", "base") == "base":
            sock = socket.create_connection((host, int(port_s)), timeout=budget_s)
        else:
            # the floor must be in place BEFORE the SYN exchange (see rto.rs)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(budget_s)
            result["recovery"] = _apply_recovery_arm(sock, args)
            sock.connect((host, int(port_s)))
    except (socket.timeout, TimeoutError):
        result["error"] = {"kind": "timeout", "message": f"connect to {args.connect} timed out"}
        return _emit(result, mode)
    except OSError as exc:
        result["error"] = {"kind": "io", "message": f"connect to {args.connect}: {exc}"}
        return _emit(result, mode)
    connect_end = _now_ns()
    result["timestamps"]["connect_end_ns"] = connect_end - t0
    result["tcp_connect_ns"] = connect_end - connect_start
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(max(0.05, budget_s - (connect_end - t0) / 1e9))
    if getattr(args, "recovery_arm", "base") == "base":
        result["recovery"] = _apply_recovery_arm(sock, args)
    else:
        _confirm_recovery_arm(sock, result["recovery"])
    result["local_addr"] = _addr(sock, peer=False)
    result["peer_addr"] = _addr(sock, peer=True)
    if mode == "hang_client":
        time.sleep(3600)
        return 1
    cs = Counting(sock, t0)
    try:
        cs.write_record(0x16, b"C" * CLIENT_HELLO_BODY[args.kex])  # ClientHello
        cs.read_record()  # server flight
        cs.write_record(0x16, b"F" * FINISHED_BODY)  # Finished
    except (socket.timeout, TimeoutError):
        result["error"] = {"kind": "timeout", "message": "handshake timed out"}
        return _emit(result, mode)
    except OSError as exc:
        result["error"] = {"kind": "io", "message": str(exc)}
        return _emit(result, mode)
    end_ns = _now_ns()
    hs_read = cs.bytes_read
    hs_written = cs.bytes_written
    result.update(
        {
            "success": True,
            "kex_group_negotiated": _negotiated(args.kex, mode),
            "tls_version": "TLSv1_3",
            "cipher_suite": "TLS13_AES_128_GCM_SHA256",
            "handshake_kind": "Full",
            "handshake_ns": end_ns - (t0 + (cs.first_write_ns or 0)),
            "total_ns": end_ns - connect_start,
            "bytes_client_to_server": hs_written,
            "bytes_server_to_client": hs_read,
            "client_hello_bytes": cs.written_before_first_read,
            "server_flight_bytes": hs_read,
            "peer_cert_chain_bytes": 512,
            "cert_chain_len": 1,
            "read_calls": cs.read_calls,
            "write_calls": cs.write_calls,
            "tcp_info": _tcp_info(sock),
        }
    )
    _restore_recovery_arm(sock, result["recovery"])
    result["timestamps"].update(
        {"first_read_ns": cs.first_read_ns, "first_write_ns": cs.first_write_ns, "handshake_end_ns": end_ns - t0}
    )
    try:
        cs.write_record(0x15, CLOSE_NOTIFY[5:])
        sock.settimeout(2.0)
        try:
            cs.read_exact(len(CLOSE_NOTIFY))
        except (OSError, ConnectionError):
            pass
    except OSError:
        pass
    finally:
        sock.close()
    result["post_handshake_bytes_read"] = cs.bytes_read - hs_read
    result["post_handshake_bytes_written"] = cs.bytes_written - hs_written
    result["timestamps"]["close_ns"] = _now_ns() - t0
    return _emit(result, mode)


# ------------------------------------------------------------------ list-groups


def run_list_groups(_: argparse.Namespace) -> int:
    unavailable = set(filter(None, os.environ.get("FAKE_CORE_UNAVAILABLE_KEX", "").split(",")))
    mldsa_ok = os.environ.get("FAKE_CORE_MLDSA", "1") == "1"
    groups = [
        {"name": name, "codepoint": cp, "codepoint_hex": f"0x{cp:04x}", "config_name": cfg, "available": cfg not in unavailable}
        for cfg, (name, cp) in GROUPS.items()
    ]
    listing = {
        "schema_version": SCHEMA_VERSION,
        "pqbench_core_version": FAKE_VERSION,
        "rustls_version": RUSTLS_VERSION,
        "provider_name": PROVIDER_NAME,
        "provider_version": PROVIDER_VERSION,
        "groups": groups,
        "configs": [
            {"config_name": cfg, "group": name, "codepoint": cp, "available": cfg not in unavailable}
            for cfg, (name, cp) in GROUPS.items()
        ],
        "cert_profiles": [
            {"name": "ecdsa_p256", "available": True, "reason": None},
            {"name": "mldsa44", "available": mldsa_ok, "reason": None if mldsa_ok else "simulated: ML-DSA unavailable"},
        ],
    }
    sys.stdout.write(json.dumps(listing, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pqbench-core", description="fake pqbench-core for tests")
    sub = parser.add_subparsers(dest="cmd", required=True)
    server = sub.add_parser("server")
    server.add_argument("--bind", required=True)
    server.add_argument("--kex", required=True, choices=sorted(GROUPS))
    server.add_argument("--cert-dir", required=True)
    server.add_argument("--timeout-ms", type=int, default=30000)
    server.add_argument("--sni", default="pqbench.local")
    server.add_argument("--recovery-arm", default="base", choices=("base", "rto_low"))
    server.add_argument("--rto-min-us", type=int, default=8000)
    server.set_defaults(func=run_server)
    client = sub.add_parser("client")
    client.add_argument("--connect", required=True)
    client.add_argument("--kex", required=True, choices=sorted(GROUPS))
    client.add_argument("--ca", required=True)
    client.add_argument("--sni", required=True)
    client.add_argument("--timeout-ms", type=int, default=15000)
    client.add_argument("--recovery-arm", default="base", choices=("base", "rto_low"))
    client.add_argument("--rto-min-us", type=int, default=8000)
    client.set_defaults(func=run_client)
    lg = sub.add_parser("list-groups")
    lg.set_defaults(func=run_list_groups)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
