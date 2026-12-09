#!/usr/bin/env python3
"""Deliberately broken TLS "servers" for the interop matrix (docs/INTEROP.md).

These are MODELS of buggy implementations, not real TLS stacks. They never complete a
handshake; they answer with a syntactically plausible but fake ServerHello record when their
(wrong) assumption holds, and with a fatal decode_error alert when it does not, then they stop
reading. The probe only looks for the ServerHello, so a fake one counts as "progressed".

Modes:

``one-read``
    Assumes the whole ClientHello arrives in the first ``recv()``. Trailing bytes after the
    hello in that read (e.g. a CCS that arrived with it) are ignored.

``one-record``
    Stricter: the first ``recv()`` must hold exactly one complete ClientHello record and nothing
    else. Models a server that treats "one read == one record". A CCS that lands in the same
    read as the hello (coalesced, or simply arriving before the server reads) breaks it.

Usage::

    python3 oneread_server.py --port 4440 --mode one-read
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import threading

DECODE_ERROR_ALERT = bytes.fromhex("15030300020232")


def fake_server_hello(session_id: bytes) -> bytes:
    """A ServerHello record selecting TLS 1.3 / TLS_AES_128_GCM_SHA256 with no key_share."""
    exts = bytes.fromhex("002b00020304")  # supported_versions: TLS 1.3
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + bytes([len(session_id)])
        + session_id
        + b"\x13\x01"
        + b"\x00"
        + len(exts).to_bytes(2, "big")
        + exts
    )
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


def judge_first_read(data: bytes, mode: str) -> tuple[bool, str, bytes]:
    """Return (accept, reason, session_id) for the bytes of the first read."""
    if len(data) < 9:
        return False, f"first read has {len(data)} bytes, need >= 9", b""
    if data[0] != 0x16:
        return False, f"content type {data[0]} is not handshake", b""
    rec_len = int.from_bytes(data[3:5], "big")
    if len(data) < 5 + rec_len:
        return False, f"record incomplete: {len(data) - 5} of {rec_len} body bytes", b""
    if data[5] != 1:
        return False, f"handshake type {data[5]} is not ClientHello", b""
    hs_len = int.from_bytes(data[6:9], "big")
    if hs_len + 4 > rec_len:
        return False, f"ClientHello ({hs_len}) spans records", b""
    if mode == "one-record" and len(data) != 5 + rec_len:
        return False, f"{len(data) - 5 - rec_len} trailing bytes after the record", b""
    body = data[9 : 9 + hs_len]
    sid = b""
    if len(body) >= 35:
        sid_len = body[34]
        sid = body[35 : 35 + sid_len]
    return True, "ok", sid


def handle(conn: socket.socket, addr, mode: str) -> None:
    with conn:
        conn.settimeout(5.0)
        try:
            data = conn.recv(65536)
        except OSError as e:
            print(f"{addr}: recv failed: {e}", file=sys.stderr, flush=True)
            return
        ok, reason, sid = judge_first_read(data, mode)
        print(f"{addr}: first read {len(data)} B -> {'accept' if ok else 'REJECT'} ({reason})",
              file=sys.stderr, flush=True)
        try:
            conn.sendall(fake_server_hello(sid) if ok else DECODE_ERROR_ALERT)
            if not ok:
                return
            # Model a server now waiting for the client's second flight: keep the connection
            # open, read and discard silently until the peer closes or 5 s pass.
            while conn.recv(65536):
                pass
        except OSError:
            return


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--mode", choices=("one-read", "one-record"), default="one-read")
    args = ap.parse_args(argv)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(64)
    print(f"READY {args.host}:{srv.getsockname()[1]} mode={args.mode}", file=sys.stderr, flush=True)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr, args.mode), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
