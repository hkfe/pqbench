#!/usr/bin/env python3
"""TLS ClientHello replay probe for the interop and safety matrix (docs/INTEROP.md).

Standard library only, so it runs on a bare Ubuntu box. It replays one ClientHello record
captured from a real client, optionally followed by extra records (ChangeCipherSpec, junk),
with an explicit TCP segmentation plan, and reports how the server reacted:

* whether the handshake progressed (a ServerHello, or a HelloRetryRequest, came back),
* any plaintext alert, decoded,
* encrypted records the server sent after the stimulus (an encrypted TLS 1.3 alert is a
  19-byte record and cannot be decoded without the keys; it is reported by length),
* and how the connection ended: still open (server waiting), clean close (FIN) or reset.

Segmentation: TCP_NODELAY is always set and every planned write is one ``send()`` with
``MSG_EOR`` (on Linux; macOS rejects it on TCP), so Linux never appends a later write to the same skb.
Whether the *server's* ``read()`` sees one write or several is a matter of timing; the cases that
need a server to see a part on its own put a delay between the writes. ``matrix.py
--pcap`` verifies the client-to-server segment sizes on the wire after the fact.

Usage (one server, one hello, every case)::

    python3 probe.py run --host 127.0.0.1 --port 4433 --hello hello.bin [--case ccs] [--json]

The ClientHello file holds exactly one TLS record (5-byte header + body), as written by
``matrix.py capture``.
"""

from __future__ import annotations

import argparse
import collections
import errno
import json
import select
import socket
import sys
import time
from dataclasses import dataclass, field

# --------------------------------------------------------------------------------------------
# TLS constants
# --------------------------------------------------------------------------------------------

CT_CCS = 20
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPDATA = 23

HS_SERVER_HELLO = 2

CT_SHORT = {CT_CCS: "ccs", CT_ALERT: "alert", CT_HANDSHAKE: "hs", CT_APPDATA: "enc"}

#: The TLS 1.3 middlebox-compatibility dummy ChangeCipherSpec record (RFC 8446 D.4).
CCS = bytes.fromhex("140303000101")

#: A 33-byte application_data record of junk. Where a TLS 1.3 server expects the encrypted
#: client Finished it fails to decrypt (bad_record_mac); a TLS 1.2 server mid-handshake sees an
#: unexpected record type. Used only as a liveness check of the server's record layer.
JUNK = bytes([CT_APPDATA, 0x03, 0x03, 0x00, 0x21]) + bytes([0xAA]) * 0x21

#: ServerHello.random of a HelloRetryRequest (RFC 8446 4.1.3).
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
)

ALERT_NAMES = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    21: "decryption_failed",
    22: "record_overflow",
    30: "decompression_failure",
    40: "handshake_failure",
    41: "no_certificate",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    60: "export_restriction",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    100: "no_renegotiation",
    109: "missing_extension",
    110: "unsupported_extension",
    111: "certificate_unobtainable",
    112: "unrecognized_name",
    113: "bad_certificate_status_response",
    114: "bad_certificate_hash_value",
    115: "unknown_psk_identity",
    116: "certificate_required",
    120: "no_application_protocol",
}

GROUP_NAMES = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "x25519",
    0x001E: "x448",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}

VERSION_NAMES = {0x0301: "1.0", 0x0302: "1.1", 0x0303: "1.2", 0x0304: "1.3"}

#: Realistic first-segment size of the hello: MSS at MTU 1500 with TCP timestamps (1500 - 52).
MSS_1500 = 1448


def alert_label(level: int, desc: int) -> str:
    name = ALERT_NAMES.get(desc, f"unknown_{desc}")
    lvl = {1: "warning", 2: "fatal"}.get(level, f"level{level}")
    return f"{name}({desc},{lvl})"


# --------------------------------------------------------------------------------------------
# ClientHello helpers
# --------------------------------------------------------------------------------------------


def check_client_hello(record: bytes) -> None:
    """Raise ValueError unless ``record`` is exactly one complete TLS ClientHello record."""
    if len(record) < 9:
        raise ValueError(f"hello too short: {len(record)} bytes")
    if record[0] != CT_HANDSHAKE:
        raise ValueError(f"not a handshake record: content type {record[0]}")
    body_len = int.from_bytes(record[3:5], "big")
    if len(record) != 5 + body_len:
        raise ValueError(f"record length {body_len} + 5 != file size {len(record)}")
    if record[5] != 1:
        raise ValueError(f"not a ClientHello: handshake type {record[5]}")
    hs_len = int.from_bytes(record[6:9], "big")
    if hs_len + 4 != body_len:
        raise ValueError(
            f"ClientHello length {hs_len} + 4 != record body {body_len} (fragmented hello)"
        )


def hello_summary(record: bytes) -> dict:
    """Offered versions, groups and key shares of a ClientHello record (for the report)."""
    check_client_hello(record)
    body = record[9:]
    p = 2 + 32  # legacy_version, random
    sid_len = body[p]
    p += 1 + sid_len
    cs_len = int.from_bytes(body[p : p + 2], "big")
    p += 2 + cs_len
    comp_len = body[p]
    p += 1 + comp_len
    out: dict = {
        "bytes": len(record),
        "session_id_len": sid_len,
        "cipher_suites": cs_len // 2,
        "versions": [],
        "groups": [],
        "key_shares": [],
    }
    if p + 2 > len(body):
        return out
    ext_end = p + 2 + int.from_bytes(body[p : p + 2], "big")
    p += 2
    while p + 4 <= ext_end:
        etype = int.from_bytes(body[p : p + 2], "big")
        elen = int.from_bytes(body[p + 2 : p + 4], "big")
        data = body[p + 4 : p + 4 + elen]
        p += 4 + elen
        if etype == 43 and data:  # supported_versions
            vs = data[1 : 1 + data[0]]
            out["versions"] = [
                VERSION_NAMES.get(int.from_bytes(vs[i : i + 2], "big"), vs[i : i + 2].hex())
                for i in range(0, len(vs), 2)
            ]
        elif etype == 10 and len(data) >= 2:  # supported_groups
            gs = data[2:]
            out["groups"] = [
                GROUP_NAMES.get(int.from_bytes(gs[i : i + 2], "big"), f"0x{gs[i:i+2].hex()}")
                for i in range(0, len(gs), 2)
            ]
        elif etype == 51 and len(data) >= 2:  # key_share
            q = 2
            while q + 4 <= len(data):
                g = int.from_bytes(data[q : q + 2], "big")
                klen = int.from_bytes(data[q + 2 : q + 4], "big")
                out["key_shares"].append(GROUP_NAMES.get(g, f"0x{g:04x}"))
                q += 4 + klen
    if not out["versions"]:
        legacy = int.from_bytes(body[0:2], "big")
        out["versions"] = [VERSION_NAMES.get(legacy, hex(legacy))]
    return out


def parse_server_hello(msg: bytes) -> dict:
    """Decode a ServerHello handshake message body (without the 4-byte handshake header)."""
    out: dict = {"hrr": False, "version": None, "group": None, "cipher": None}
    if len(msg) < 38:
        return out
    legacy = int.from_bytes(msg[0:2], "big")
    random = msg[2:34]
    out["hrr"] = random == HRR_RANDOM
    p = 34
    sid_len = msg[p]
    p += 1 + sid_len
    if p + 3 > len(msg):
        return out
    out["cipher"] = f"0x{int.from_bytes(msg[p:p+2], 'big'):04x}"
    p += 3  # cipher suite + compression
    version = legacy
    if p + 2 <= len(msg):
        ext_end = p + 2 + int.from_bytes(msg[p : p + 2], "big")
        p += 2
        while p + 4 <= min(ext_end, len(msg)):
            etype = int.from_bytes(msg[p : p + 2], "big")
            elen = int.from_bytes(msg[p + 2 : p + 4], "big")
            data = msg[p + 4 : p + 4 + elen]
            p += 4 + elen
            if etype == 43 and len(data) == 2:
                version = int.from_bytes(data, "big")
            elif etype == 51 and len(data) >= 2:
                g = int.from_bytes(data[0:2], "big")
                out["group"] = GROUP_NAMES.get(g, f"0x{g:04x}")
    out["version"] = VERSION_NAMES.get(version, f"0x{version:04x}")
    return out


# --------------------------------------------------------------------------------------------
# Server-side record stream
# --------------------------------------------------------------------------------------------


@dataclass
class ServerStream:
    """Incrementally parses what the server sends. Never decrypts anything."""

    buf: bytearray = field(default_factory=bytearray)
    hs_buf: bytearray = field(default_factory=bytearray)
    records: list = field(default_factory=list)  # (t_rel_s, content_type, length)
    server_hello: dict | None = None
    alerts: list = field(default_factory=list)  # (t_rel_s, label)
    garbage: bool = False  # bytes that are not a TLS record header
    _hs_plain: bool = True  # handshake records still parseable as plaintext

    def feed(self, data: bytes, t: float) -> None:
        self.buf += data
        while len(self.buf) >= 5 and not self.garbage:
            ct = self.buf[0]
            if ct not in (CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA) or self.buf[1] != 3:
                self.garbage = True
                break
            ln = int.from_bytes(self.buf[3:5], "big")
            if len(self.buf) < 5 + ln:
                break
            body = bytes(self.buf[5 : 5 + ln])
            del self.buf[: 5 + ln]
            self.records.append((t, ct, ln))
            if ct == CT_ALERT and ln == 2:
                self.alerts.append((t, alert_label(body[0], body[1])))
            elif ct == CT_HANDSHAKE and self._hs_plain:
                self._feed_handshake(body)

    def _feed_handshake(self, body: bytes) -> None:
        self.hs_buf += body
        while len(self.hs_buf) >= 4:
            mtype = self.hs_buf[0]
            mlen = int.from_bytes(self.hs_buf[1:4], "big")
            if len(self.hs_buf) < 4 + mlen:
                return
            msg = bytes(self.hs_buf[4 : 4 + mlen])
            del self.hs_buf[: 4 + mlen]
            if mtype == HS_SERVER_HELLO and self.server_hello is None:
                self.server_hello = parse_server_hello(msg)
                if self.server_hello["version"] == "1.3" and not self.server_hello["hrr"]:
                    # Everything after a TLS 1.3 ServerHello is encrypted.
                    self._hs_plain = False
                    self.hs_buf.clear()
                    return


# --------------------------------------------------------------------------------------------
# Cases
# --------------------------------------------------------------------------------------------

# A step is one of:
#   ("send", [part, ...])  one send() of the concatenated parts
#   ("sleep", seconds)     wait (while collecting server bytes)
#   ("flight",)            wait for the server's first flight: ServerHello, then idle
#   ("mark",)              start of the stimulus whose reaction is reported
# A part is "CCS", "JUNK", "H" (whole hello), or ("H", start, end) (a slice of it).

GAP_S = 0.1  # delay between writes that must reach the server's read() separately


@dataclass(frozen=True)
class Case:
    name: str
    what: str
    steps: tuple
    min_hello: int = 0  # skip if the hello is not longer than this


def _split(at_name: str, at_fn, what: str, min_hello: int = 0) -> Case:
    # The offset is resolved against the hello length at run time.
    return Case(
        f"split_{at_name}",
        what,
        (("send", (("H", 0, at_fn),)), ("sleep", GAP_S), ("send", (("H", at_fn, None),))),
        min_hello,
    )


CASES: tuple[Case, ...] = (
    Case("plain", "ClientHello, one write (control)", (("send", ("H",)),)),
    Case(
        "ccs_coalesced",
        "ClientHello + CCS in one write (one segment; how an early-data client looks)",
        (("send", ("H", "CCS")),),
    ),
    Case(
        "ccs",
        "ClientHello, then CCS as its own segment, no delay (tail_guard guard_ccs)",
        (("send", ("H",)), ("send", ("CCS",))),
    ),
    Case(
        "ccs_x2",
        "ClientHello, then two CCS records, each its own segment (guard_ccs_x2)",
        (("send", ("H",)), ("send", ("CCS",)), ("send", ("CCS",))),
    ),
    Case(
        "ccs_x3",
        "ClientHello, then three CCS segments (beyond any arm: probes the margin)",
        (("send", ("H",)), ("send", ("CCS",)), ("send", ("CCS",)), ("send", ("CCS",))),
    ),
    Case(
        "ccs_delayed",
        f"ClientHello, {int(GAP_S*1000)} ms gap, then CCS (server already replying)",
        (("send", ("H",)), ("sleep", GAP_S), ("send", ("CCS",))),
    ),
    Case(
        "ccs_after_flight",
        "ClientHello, wait for the server's whole first flight, then CCS (what base sends)",
        (("send", ("H",)), ("flight",), ("mark",), ("send", ("CCS",))),
    ),
    Case(
        "ccs_early_and_after_flight",
        "CCS right after the hello AND another after the flight (guard with compat CCS kept)",
        (("send", ("H",)), ("send", ("CCS",)), ("flight",), ("mark",), ("send", ("CCS",))),
    ),
    Case(
        "ccs_x2_and_after_flight",
        "two CCS segments after the hello AND a third after the flight (guard_ccs_x2 if the "
        "client's own compat CCS were NOT suppressed: three per handshake)",
        (
            ("send", ("H",)),
            ("send", ("CCS",)),
            ("send", ("CCS",)),
            ("flight",),
            ("mark",),
            ("send", ("CCS",)),
        ),
    ),
    Case(
        "junk_after_flight",
        "ClientHello, flight, then a junk app-data record (liveness control)",
        (("send", ("H",)), ("flight",), ("mark",), ("send", ("JUNK",))),
    ),
    Case(
        "ccs_then_junk_after_flight",
        "ClientHello, CCS segment, flight, then junk (is the server alive after an early CCS?)",
        (("send", ("H",)), ("send", ("CCS",)), ("flight",), ("mark",), ("send", ("JUNK",))),
    ),
    Case(
        "ccs_after_flight_then_junk",
        "ClientHello, flight, CCS, gap, then junk (is the server alive after a late CCS?)",
        (
            ("send", ("H",)),
            ("flight",),
            ("send", ("CCS",)),
            ("sleep", 0.3),
            ("mark",),
            ("send", ("JUNK",)),
        ),
    ),
    _split("1", 1, "hello split after byte 1 (inside the record header), 100 ms gap"),
    _split("5", 5, "hello split after the 5-byte record header, 100 ms gap"),
    _split("9", 9, "hello split after record + handshake headers, 100 ms gap"),
    _split("mid", "mid", "hello split at half its length, 100 ms gap"),
    _split("last", "last", "hello split before its last byte, 100 ms gap"),
    _split(
        "1448", MSS_1500, "hello split at 1448 B (MSS at MTU 1500), 100 ms gap", MSS_1500
    ),
    Case(
        "split_1448_tail_ccs_coalesced",
        "hello head (1448 B), 100 ms gap, then hello tail + CCS in one write "
        "(tail_guard after the tail is retransmitted)",
        (
            ("send", (("H", 0, MSS_1500),)),
            ("sleep", GAP_S),
            ("send", (("H", MSS_1500, None), "CCS")),
        ),
        MSS_1500,
    ),
    Case(
        "split_1448_tail_then_ccs",
        "hello head (1448 B), gap, hello tail, then CCS as its own segment",
        (
            ("send", (("H", 0, MSS_1500),)),
            ("sleep", GAP_S),
            ("send", (("H", MSS_1500, None),)),
            ("send", ("CCS",)),
        ),
        MSS_1500,
    ),
)

CASE_BY_NAME = {c.name: c for c in CASES}


def _offset(spec, n: int) -> int | None:
    if spec is None:
        return None
    if spec == "mid":
        return n // 2
    if spec == "last":
        return n - 1
    return int(spec)


def resolve_part(part, hello: bytes) -> bytes:
    if part == "H":
        return hello
    if part == "CCS":
        return CCS
    if part == "JUNK":
        return JUNK
    if isinstance(part, tuple) and part[0] == "H":
        n = len(hello)
        return hello[_offset(part[1], n) : _offset(part[2], n)]
    if isinstance(part, tuple) and part[0] == "hex":
        return bytes.fromhex(part[1])
    raise ValueError(f"unknown part {part!r}")


def _parse_offset(tok: str):
    if tok == "":
        return None
    if tok in ("mid", "last"):
        return tok
    v = int(tok)
    if v < 0:
        raise ValueError(f"negative offset {tok}")
    return v


def parse_plan(plan: str, name: str = "custom") -> Case:
    """Build a Case from a command-line plan, so any record sequence and segmentation can be
    tried without editing CASES.

    The plan is a comma-separated list of steps:

    * a write: parts joined by ``+``, sent with ONE ``send()``. A part is ``H`` (the whole
      hello), ``H[a:b]`` (a slice; ``a``/``b`` are byte offsets, ``mid``, ``last`` or empty),
      ``CCS``, ``JUNK`` or ``hex:<bytes>`` (arbitrary raw bytes, e.g. a crafted record);
    * ``sleep:<seconds>``: wait, still reading what the server sends;
    * ``flight``: wait for the server's ServerHello and then for it to go quiet;
    * ``mark``: the reaction after this point is reported in ``records_after_mark``.

    Example: ``H[0:1448],sleep:0.1,H[1448:]+CCS,flight,mark,CCS``.
    """
    steps: list = []
    for raw in plan.split(","):
        tok = raw.strip()
        if not tok:
            raise ValueError(f"empty step in plan {plan!r}")
        if tok == "flight":
            steps.append(("flight",))
        elif tok == "mark":
            steps.append(("mark",))
        elif tok.startswith("sleep:"):
            secs = float(tok[len("sleep:"):])
            if not 0 <= secs <= 30:
                raise ValueError(f"sleep {secs} s out of range [0, 30]")
            steps.append(("sleep", secs))
        else:
            parts: list = []
            for p in tok.split("+"):
                if p in ("H", "CCS", "JUNK"):
                    parts.append(p)
                elif p.startswith("H[") and p.endswith("]") and ":" in p:
                    a, b = p[2:-1].split(":", 1)
                    parts.append(("H", _parse_offset(a), _parse_offset(b)))
                elif p.startswith("hex:"):
                    bytes.fromhex(p[4:])  # validate now, not mid-connection
                    parts.append(("hex", p[4:]))
                else:
                    raise ValueError(f"unknown part {p!r} in plan {plan!r}")
            steps.append(("send", tuple(parts)))
    if not any(s[0] == "send" for s in steps):
        raise ValueError(f"plan {plan!r} sends nothing")
    return Case(name, f"custom plan: {plan}", tuple(steps))


def plan_writes(case: Case, hello: bytes) -> list[bytes]:
    """The exact byte strings each send() of ``case`` writes, in order (for tests and reports)."""
    return [
        b"".join(resolve_part(p, hello) for p in step[1])
        for step in case.steps
        if step[0] == "send"
    ]


def applicable(case: Case, hello: bytes) -> bool:
    return len(hello) > case.min_hello


# --------------------------------------------------------------------------------------------
# Running one case
# --------------------------------------------------------------------------------------------


@dataclass
class Timing:
    connect_timeout: float = 3.0
    flight_idle: float = 0.3  # after a ServerHello, this much silence ends the flight
    flight_max: float = 3.0
    observe: float = 1.0  # reaction window after the last write


def _collect(sock: socket.socket, stream: ServerStream, t0: float, until: float, state: dict,
             idle: float | None = None, need_sh: bool = False) -> None:
    """Read server bytes until ``until`` (monotonic), EOF/RST, or (with ``idle``) a quiet gap.

    The socket is always polled at least once, so ``until = now`` is a genuine non-blocking poll
    (used after every write to notice a close before the next write)."""
    last = time.monotonic()
    while state["end"] is None:
        now = time.monotonic()
        if idle is not None and (not need_sh or stream.server_hello is not None):
            if now - last >= idle:
                return
            wait = min(until - now, idle - (now - last))
        else:
            wait = until - now
        r, _, _ = select.select([sock], [], [], max(wait, 0.0))
        if not r:
            if time.monotonic() >= until:
                return
            continue
        try:
            data = sock.recv(65536)
        except ConnectionResetError:
            state["end"] = ("reset", time.monotonic() - t0)
            return
        except OSError as e:  # pragma: no cover - platform specific
            state["end"] = (f"error:{errno.errorcode.get(e.errno, e.errno)}", time.monotonic() - t0)
            return
        t = time.monotonic() - t0
        if not data:
            state["end"] = ("close", t)
            return
        stream.feed(data, t)
        last = time.monotonic()


def run_case(host: str, port: int, hello: bytes, case: Case, timing: Timing | None = None,
             eor: bool = True, nodelay: bool = True) -> dict:
    """Run one case against one server and return a JSON-able result."""
    timing = timing or Timing()
    check_client_hello(hello)
    # MSG_EOR on TCP is a Linux feature (it stops the kernel appending a later write to this
    # skb); macOS rejects it on a TCP socket with EINVAL, so it is only passed on Linux.
    eor_flag = getattr(socket, "MSG_EOR", 0) if eor and sys.platform.startswith("linux") else 0
    stream = ServerStream()
    state: dict = {"end": None}
    writes: list[int] = []
    send_error = None
    mark_t = None
    sock = socket.create_connection((host, port), timeout=timing.connect_timeout)
    local_port = sock.getsockname()[1]
    try:
        # Without TCP_NODELAY, Nagle holds a small write while earlier data is unacknowledged,
        # so back-to-back writes may coalesce; --no-nodelay exists only to show that effect.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1 if nodelay else 0)
        sock.setblocking(True)
        t0 = time.monotonic()
        for step in case.steps:
            if state["end"] is not None and step[0] != "mark":
                # The server already closed or reset; later writes are not attempted (a write
                # after a RST would only raise EPIPE) and are reported as skipped.
                if step[0] == "send":
                    send_error = send_error or "skipped: connection already ended"
                continue
            kind = step[0]
            if kind == "send":
                data = b"".join(resolve_part(p, hello) for p in step[1])
                try:
                    # ONE send() per planned write (not sendall, which may loop): a short send
                    # would split the write, so it is recorded as an error, not retried.
                    n = sock.send(data, eor_flag)
                    writes.append(n)
                    if n != len(data):
                        send_error = send_error or f"short send: {n} of {len(data)} bytes"
                        state["end"] = state["end"] or ("short-send", time.monotonic() - t0)
                except (BrokenPipeError, ConnectionResetError) as e:
                    send_error = type(e).__name__
                    state["end"] = state["end"] or ("reset", time.monotonic() - t0)
                # Pick up anything already there without blocking.
                _collect(sock, stream, t0, time.monotonic(), state)
            elif kind == "sleep":
                _collect(sock, stream, t0, time.monotonic() + step[1], state)
            elif kind == "flight":
                _collect(sock, stream, t0, time.monotonic() + timing.flight_max, state,
                         idle=timing.flight_idle, need_sh=True)
            elif kind == "mark":
                mark_t = time.monotonic() - t0
        if state["end"] is None:
            _collect(sock, stream, t0, time.monotonic() + timing.observe, state)
    finally:
        sock.close()
    res = summarise(case, stream, state["end"], writes, send_error, mark_t, local_port)
    res["planned_writes"] = [len(w) for w in plan_writes(case, hello)]
    res["complete"] = res["planned_writes"] == writes
    res["eor"] = bool(eor_flag)
    res["nodelay"] = nodelay
    return res


def record_counts(records) -> str:
    """Count of every record the server sent, by content type (e.g. ``recs hs:1 ccs:1 enc:4``).

    Part of the compared outcome string: a pre-flight case has no mark, so without this a server
    that answered a stimulus with an extra encrypted record (e.g. an encrypted alert) and kept the
    socket open past the observation window would read as ``same`` as its control. Counts, not
    lengths: encrypted lengths wobble with the ECDSA signature length. ``records`` is a list of
    ``(t, content_type, length)``."""
    c = collections.Counter(ct for _, ct, _ in records)
    return "recs " + (" ".join(f"{CT_SHORT[ct]}:{c[ct]}" for ct in RECORD_COUNT_ORDER if c[ct])
                      or "none")


RECORD_COUNT_ORDER = (CT_HANDSHAKE, CT_CCS, CT_ALERT, CT_APPDATA)


def summarise(case: Case, stream: ServerStream, end, writes, send_error, mark_t,
              local_port: int) -> dict:
    sh = stream.server_hello
    if sh is None:
        progress = "none"
    elif sh["hrr"]:
        progress = "HRR"
    else:
        progress = "ServerHello"
    end_kind = end[0] if end else "open"
    after = [r for r in stream.records if mark_t is not None and r[0] >= mark_t]
    alerts = [a[1] for a in stream.alerts]
    if alerts:
        terminal = f"alert {alerts[0]}"
    elif mark_t is not None and after:
        kinds = ",".join(f"{CT_SHORT[r[1]]}[{r[2]}]" for r in after)
        terminal = f"records {kinds}"
    else:
        terminal = ""
    if stream.garbage:
        terminal = (terminal + " " if terminal else "") + "non-TLS bytes"
    outcome_bits = [progress]
    if terminal:
        outcome_bits.append(terminal)
    outcome_bits.append(end_kind)
    counts = record_counts(stream.records)
    outcome_bits.append(counts)
    return {
        "case": case.name,
        "outcome": "; ".join(outcome_bits),
        "progress": progress,
        "server_hello": sh,
        "alerts": alerts,
        "records": [[round(t, 4), ct, ln] for t, ct, ln in stream.records],
        # Record types only (encrypted lengths wobble with ECDSA signature length).
        "record_counts": counts,
        "record_types": " ".join(CT_SHORT[ct] for _, ct, _ in stream.records),
        "records_after_mark": [[ct, ln] for _, ct, ln in after] if mark_t is not None else None,
        "end": end_kind,
        "end_t": round(end[1], 4) if end else None,
        "writes": writes,
        "send_error": send_error,
        "local_port": local_port,
    }


# --------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run cases against one server")
    r.add_argument("--host", default="127.0.0.1")
    r.add_argument("--port", type=int, required=True)
    r.add_argument("--hello", required=True, help="file holding one ClientHello record")
    r.add_argument("--case", action="append", choices=sorted(CASE_BY_NAME),
                   help="case to run (repeatable; default: all)")
    r.add_argument("--plan", action="append", default=[],
                   help="custom step plan (repeatable), e.g. 'H,CCS,sleep:0.1,CCS'; see parse_plan")
    r.add_argument("--json", action="store_true", help="one JSON object per line")
    r.add_argument("--no-eor", action="store_true", help="do not pass MSG_EOR")
    r.add_argument("--no-nodelay", action="store_true", help="leave Nagle on (TCP_NODELAY off)")
    r.add_argument("--reps", type=int, default=1, help="repeat every case this many times")
    sub.add_parser("cases", help="list the cases")
    s = sub.add_parser("hello", help="summarise a captured ClientHello")
    s.add_argument("file")
    args = ap.parse_args(argv)
    if args.cmd == "cases":
        for c in CASES:
            print(f"{c.name:32} {c.what}")
        return 0
    if args.cmd == "hello":
        with open(args.file, "rb") as f:
            print(json.dumps(hello_summary(f.read()), indent=2))
        return 0
    with open(args.hello, "rb") as f:
        hello = f.read()
    try:
        custom = [parse_plan(p, f"custom{i}") for i, p in enumerate(args.plan)]
    except ValueError as e:
        ap.error(str(e))
    if args.case:
        cases = [CASE_BY_NAME[n] for n in args.case] + custom
    else:
        cases = custom or list(CASES)
    for c in cases:
        if not applicable(c, hello):
            continue
        for _ in range(args.reps):
            res = run_case(args.host, args.port, hello, c, eor=not args.no_eor,
                           nodelay=not args.no_nodelay)
            if args.json:
                print(json.dumps(res), flush=True)
            else:
                cut = "" if res["complete"] else f"  STIMULUS CUT SHORT ({res['send_error']})"
                print(f"{c.name:32} {res['outcome']}  writes={res['writes']}{cut}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
