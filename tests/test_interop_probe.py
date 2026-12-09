"""Tests for the interop matrix tooling in scripts/interop/ (docs/INTEROP.md).

The matrix itself runs on Linux against real servers; these tests pin the parts whose mistakes
would silently corrupt the evidence: the exact bytes each case writes, the record parser and
alert decoding, the broken-server models, the pcap segment check and the control comparison.
"""

from __future__ import annotations

import socket
import struct
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "interop"))

import matrix  # noqa: E402
import oneread_server  # noqa: E402
import probe  # noqa: E402


def make_hello(body_len: int = 1744) -> bytes:
    """A syntactically valid ClientHello record of 5 + body_len bytes (body_len >= 47)."""
    hs_len = body_len - 4
    fixed = b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + b"\x00\x02\x13\x01" + b"\x01\x00"
    sv = bytes.fromhex("002b0003020304")  # supported_versions: 1.3
    pad_len = hs_len - len(fixed) - 2 - len(sv) - 4
    assert pad_len >= 0
    pad = b"\x00\x15" + pad_len.to_bytes(2, "big") + b"\x00" * pad_len  # padding extension
    exts = sv + pad
    body = fixed + len(exts).to_bytes(2, "big") + exts
    assert len(body) == hs_len
    hs = b"\x01" + hs_len.to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


HELLO = make_hello()  # 1749 B, the size of the Chrome-layout hybrid hello


def test_make_hello_is_valid():
    assert len(HELLO) == 1749
    probe.check_client_hello(HELLO)
    s = probe.hello_summary(HELLO)
    assert s["versions"] == ["1.3"] and s["session_id_len"] == 32


@pytest.mark.parametrize(
    "bad",
    [b"\x16\x03\x01", HELLO[:-1], b"\x17" + HELLO[1:], HELLO + b"\x00"],
)
def test_check_client_hello_rejects(bad):
    with pytest.raises(ValueError):
        probe.check_client_hello(bad)


def test_ccs_is_the_rfc8446_dummy_record():
    assert probe.CCS == bytes([20, 3, 3, 0, 1, 1])
    assert len(probe.JUNK) == 5 + 33 and probe.JUNK[0] == 23


def test_every_case_writes_the_whole_hello_first_and_in_order():
    for case in probe.CASES:
        if not probe.applicable(case, HELLO):
            continue
        writes = probe.plan_writes(case, HELLO)
        stream = b"".join(writes)
        assert stream.startswith(HELLO), case.name
        rest = stream[len(HELLO):]
        # Whatever follows the hello is only whole CCS / junk records.
        while rest:
            if rest.startswith(probe.CCS):
                rest = rest[len(probe.CCS):]
            elif rest.startswith(probe.JUNK):
                rest = rest[len(probe.JUNK):]
            else:
                pytest.fail(f"{case.name}: unexpected trailing bytes {rest[:8].hex()}")


@pytest.mark.parametrize(
    "name,expected",
    [
        ("plain", [1749]),
        ("ccs_coalesced", [1755]),
        ("ccs", [1749, 6]),
        ("ccs_x2", [1749, 6, 6]),
        ("ccs_x3", [1749, 6, 6, 6]),
        ("ccs_after_flight", [1749, 6]),
        ("ccs_early_and_after_flight", [1749, 6, 6]),
        ("ccs_x2_and_after_flight", [1749, 6, 6, 6]),
        ("split_1", [1, 1748]),
        ("split_5", [5, 1744]),
        ("split_9", [9, 1740]),
        ("split_mid", [874, 875]),
        ("split_last", [1748, 1]),
        ("split_1448", [1448, 301]),
        ("split_1448_tail_ccs_coalesced", [1448, 307]),
        ("split_1448_tail_then_ccs", [1448, 301, 6]),
    ],
)
def test_case_write_sizes(name, expected):
    assert [len(w) for w in probe.plan_writes(probe.CASE_BY_NAME[name], HELLO)] == expected


def test_mss_cases_skip_a_one_segment_hello():
    small = make_hello(215)  # 220 B, the minimal classical hello
    names = {c.name for c in probe.CASES if probe.applicable(c, small)}
    assert "split_1448" not in names and "split_1448_tail_then_ccs" not in names
    assert "split_mid" in names


def server_hello_msg(version_ext: int | None = 0x0304, group: int | None = 0x11EC,
                     hrr: bool = False) -> bytes:
    exts = b""
    if version_ext is not None:
        exts += b"\x00\x2b\x00\x02" + version_ext.to_bytes(2, "big")
    if group is not None:
        if hrr:  # an HRR's key_share carries only the selected group (RFC 8446 4.2.8)
            ks = group.to_bytes(2, "big")
        else:  # a ServerHello's carries one KeyShareEntry with a non-empty key_exchange
            ks = group.to_bytes(2, "big") + b"\x00\x20" + b"\x55" * 32
        exts += b"\x00\x33" + len(ks).to_bytes(2, "big") + ks
    random = probe.HRR_RANDOM if hrr else b"\x42" * 32
    # TLS 1.3 suite with supported_versions, a TLS 1.2 ECDHE suite without it.
    cipher = b"\x13\x01" if version_ext is not None else b"\xc0\x2f"
    body = b"\x03\x03" + random + b"\x00" + cipher + b"\x00"
    body += len(exts).to_bytes(2, "big") + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def rec(ct: int, body: bytes) -> bytes:
    return bytes([ct, 3, 3]) + len(body).to_bytes(2, "big") + body


def test_stream_server_hello_then_encrypted_records():
    st = probe.ServerStream()
    data = rec(22, server_hello_msg()) + rec(20, b"\x01") + rec(23, b"\x00" * 19)
    # Feed byte by byte: records split across reads must still parse.
    for i in range(len(data)):
        st.feed(data[i:i + 1], 0.0)
    assert st.server_hello == {"hrr": False, "version": "1.3", "group": "X25519MLKEM768",
                               "cipher": "0x1301"}
    assert [r[1:] for r in st.records] == [(22, len(server_hello_msg())), (20, 1), (23, 19)]
    assert st.alerts == []


def test_stream_hrr_and_tls12():
    st = probe.ServerStream()
    st.feed(rec(22, server_hello_msg(hrr=True)), 0.0)
    assert st.server_hello["hrr"] is True
    st2 = probe.ServerStream()
    st2.feed(rec(22, server_hello_msg(version_ext=None, group=None)), 0.0)
    assert st2.server_hello["version"] == "1.2"


def test_alert_decoding():
    st = probe.ServerStream()
    st.feed(rec(21, b"\x02\x0a") + rec(21, b"\x02\x46"), 0.5)
    assert [a[1] for a in st.alerts] == ["unexpected_message(10,fatal)",
                                        "protocol_version(70,fatal)"]
    assert probe.alert_label(1, 0) == "close_notify(0,warning)"
    assert probe.alert_label(2, 250) == "unknown_250(250,fatal)"


def test_non_tls_bytes_are_flagged():
    st = probe.ServerStream()
    st.feed(b"HTTP/1.1 400 Bad Request\r\n", 0.0)
    assert st.garbage


def test_judge_first_read_models():
    ok, _, sid = oneread_server.judge_first_read(HELLO, "one-read")
    assert ok and sid == b"\x22" * 32
    assert oneread_server.judge_first_read(HELLO + probe.CCS, "one-read")[0]
    assert not oneread_server.judge_first_read(HELLO + probe.CCS, "one-record")[0]
    assert oneread_server.judge_first_read(HELLO, "one-record")[0]
    for cut in (1, 5, 9, 874, 1448, 1748):
        assert not oneread_server.judge_first_read(HELLO[:cut], "one-read")[0], cut
    fake = oneread_server.fake_server_hello(b"\x22" * 32)
    st = probe.ServerStream()
    st.feed(fake, 0.0)
    assert st.server_hello["version"] == "1.3" and not st.server_hello["hrr"]


def serve_once(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        with c:
            handler(c)
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv.getsockname()[1], t


FAST = probe.Timing(flight_idle=0.1, flight_max=1.0, observe=0.3)


def test_run_case_progress_then_open():
    def h(c):
        buf = b""
        while len(buf) < len(HELLO):
            buf += c.recv(65536)
        c.sendall(rec(22, server_hello_msg()) + rec(23, b"\x00" * 40))
        c.settimeout(2)
        try:
            while c.recv(65536):
                pass
        except OSError:
            pass

    port, t = serve_once(h)
    res = probe.run_case("127.0.0.1", port, HELLO, probe.CASE_BY_NAME["ccs"], FAST)
    assert res["outcome"] == "ServerHello; open; recs hs:1 enc:1"
    assert res["record_counts"] == "recs hs:1 enc:1"
    assert res["writes"] == [1749, 6]
    assert res["record_types"] == "hs enc"


def test_run_case_alert_close_and_mark():
    def h(c):
        buf = b""
        while len(buf) < len(HELLO):
            buf += c.recv(65536)
        c.sendall(rec(22, server_hello_msg()))
        buf = c.recv(65536)  # the junk
        c.sendall(rec(23, b"\x00" * 19))

    port, t = serve_once(h)
    res = probe.run_case("127.0.0.1", port, HELLO, probe.CASE_BY_NAME["junk_after_flight"], FAST)
    assert res["outcome"] == "ServerHello; records enc[19]; close; recs hs:1 enc:1"
    assert res["records_after_mark"] == [[23, 19]]


def test_run_case_reports_plaintext_alert():
    def h(c):
        c.recv(65536)
        c.sendall(oneread_server.DECODE_ERROR_ALERT)

    port, t = serve_once(h)
    res = probe.run_case("127.0.0.1", port, HELLO, probe.CASE_BY_NAME["plain"], FAST)
    assert res["outcome"] == "none; alert decode_error(50,fatal); close; recs alert:1"


def write_pcap(path: Path, packets: list[tuple]) -> None:
    """Ethernet/IPv4/TCP pcap; each packet is (sport, dport, seq, payload_len[, tcp_flags])."""
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 128, 1)
    for pkt in packets:
        sport, dport, seq, plen = pkt[:4]
        flags = pkt[4] if len(pkt) > 4 else 0x18
        tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0)
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + 20 + plen, 0, 0, 64, 6, 0,
                         b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01")
        frame = b"\x00" * 12 + b"\x08\x00" + ip + tcp
        out += struct.pack("<IIII", 0, 0, len(frame), len(frame) + plen) + frame
    path.write_bytes(out)


SYN = 0x02


def test_c2s_connections(tmp_path):
    p = tmp_path / "x.pcap"
    write_pcap(p, [(50000, 44300, 0, 0, SYN), (50000, 44300, 1, 1749), (44300, 50000, 1, 90),
                   (50000, 44300, 1750, 6), (50000, 44300, 1750, 6), (50001, 44301, 1, 220),
                   (50000, 44300, 1756, 0),
                   # the same ephemeral port reused for a second connection to the same server,
                   # with a sequence number the first connection already used
                   (50000, 44300, 0, 0, SYN), (50000, 44300, 1750, 1555),
                   # and for a connection to another server
                   (50000, 44301, 0, 0, SYN), (50000, 44301, 1, 1561)])
    conns = matrix.c2s_connections(p, {44300, 44301})
    assert conns == {(50000, 44300): [[1749, 6], [1555]], (50001, 44301): [[220]],
                     (50000, 44301): [[1561]]}  # retransmission and pure ACK dropped
    rows = [{"local_port": 50000, "server_port": 44300, "writes": [1749, 6]},
            {"local_port": 50000, "server_port": 44301, "writes": [1561]},
            {"local_port": 50000, "server_port": 44300, "writes": [1749]},
            {"local_port": 50002, "server_port": 44300, "writes": [6]}]
    matrix.attach_wire(rows, conns)
    assert [r["wire_ok"] for r in rows] == [True, True, False, False]
    assert rows[2]["wire_segments"] == [1555] and rows[3]["wire_segments"] is None


def test_summary_control_comparison():
    def row(server, case, outcome, rep=0):
        return {"hello": "h", "server": server, "case": case, "outcome": outcome, "rep": rep}

    rows = [
        row("a", "plain", "ServerHello; open"),
        row("a", "ccs", "ServerHello; open"),
        row("b", "plain", "ServerHello; open"),
        row("b", "ccs", "ServerHello; alert unexpected_message(10,fatal); close"),
        row("a", "junk_after_flight", "ServerHello; records enc[19]; close"),
        row("a", "ccs_after_flight_then_junk", "ServerHello; records enc[19]; close"),
        row("c", "plain", "ServerHello; open"),
        row("c", "ccs", "ServerHello; open", 0),
        row("c", "ccs", "none; alert decode_error(50,fatal); close", 1),
        row("d", "plain", "none; alert protocol_version(70,fatal); close"),
        row("d", "ccs", "none; alert protocol_version(70,fatal); reset"),
    ]
    cells = matrix.summarise(rows)
    assert cells[("h", "a", "ccs")]["same_as_control"] is True
    assert cells[("h", "b", "ccs")]["same_as_control"] is False
    assert cells[("h", "a", "ccs_after_flight_then_junk")]["control"] == "junk_after_flight"
    assert cells[("h", "a", "ccs_after_flight_then_junk")]["same_as_control"] is True
    assert cells[("h", "a", "plain")]["same_as_control"] is None
    # A split verdict across repetitions is never "same".
    assert cells[("h", "c", "ccs")]["same_as_control"] is False
    assert [cells[("h", x, "ccs")]["verdict"] for x in "abcd"] == [
        "same", "differs", "differs", "control-fails"]
    assert cells[("h", "a", "plain")]["verdict"] == "control"
    md = matrix.render_markdown(cells, ["a", "b", "c", "d"], ["h"], ["plain", "ccs"])
    assert "(1/2)" in md and "≠" in md and "reset ‡" in md


def test_parse_plan_writes_and_steps():
    c = probe.parse_plan("H[0:1448],sleep:0.1,H[1448:]+CCS,flight,mark,CCS")
    assert probe.plan_writes(c, HELLO) == [HELLO[:1448], HELLO[1448:] + probe.CCS, probe.CCS]
    kinds = [s[0] for s in c.steps]
    assert kinds == ["send", "sleep", "send", "flight", "mark", "send"]
    assert c.steps[1] == ("sleep", 0.1)


def test_parse_plan_matches_builtin_ccs_cases():
    for plan, name in [("H,CCS", "ccs"), ("H,CCS,CCS", "ccs_x2"), ("H+CCS", "ccs_coalesced"),
                       ("H[0:mid],sleep:0.1,H[mid:]", "split_mid")]:
        got = probe.plan_writes(probe.parse_plan(plan), HELLO)
        assert got == probe.plan_writes(probe.CASE_BY_NAME[name], HELLO), name


def test_parse_plan_hex_part():
    c = probe.parse_plan("H,hex:1503030002020a")
    assert probe.plan_writes(c, HELLO)[1] == bytes.fromhex("1503030002020a")


@pytest.mark.parametrize("bad", ["", "H,,CCS", "sleep:1", "H,XYZ", "H[1]", "hex:zz",
                                 "H,sleep:99", "H[-1:]"])
def test_parse_plan_rejects(bad):
    with pytest.raises(ValueError):
        probe.parse_plan(bad)


def test_server_log_verdict():
    assert matrix.server_log_verdict("") == "silent"
    assert matrix.server_log_verdict("127.0.0.1:5: handshake ok version=304 group=X25519MLKEM768") == "ok"
    assert matrix.server_log_verdict("x: handshake error: tls: unexpected message") == "error"
    assert matrix.server_log_verdict("Error in handshake: ...") == "error"
    assert matrix.server_log_verdict("ACCEPT") == "no-error"
    assert matrix.server_log_verdict(
        "* Accepted connection\n- Description: (TLS1.3-X.509)-(ECDHE-X25519)") == "ok"


def test_render_e2e_counts():
    def r(ok, verdict, err=None):
        return {"hello": "classical", "arm": "guard_ccs", "server": "go", "client_success": ok,
                "client_error": err, "server_verdict": verdict, "post_handshake_bytes_read": 24}
    md = matrix.render_e2e([r(True, "ok"), r(False, "error", "tls: alert")], ["go"])
    assert "| `classical` | `guard_ccs` | 1/2 (tls) srv:ok×1,error×1 ph:24 |" in md


def test_cut_short_stimulus_never_matches_its_control():
    def row(case, outcome, send_error=None):
        return {"hello": "h", "server": "s", "case": case, "outcome": outcome, "rep": 0,
                "send_error": send_error}
    dead = "ServerHello; alert unexpected_message(10,fatal); close"
    cells = matrix.summarise([
        row("plain", "ServerHello; open"),
        row("junk_after_flight", dead),
        # the early CCS killed it, so the junk was never sent: same string, different cause
        row("ccs_then_junk_after_flight", dead, "skipped: connection already ended"),
    ])
    cell = cells[("h", "s", "ccs_then_junk_after_flight")]
    assert cell["verdict"] == "differs" and cell["modal"].endswith(matrix.CUT_SHORT)
    md = matrix.render_markdown(cells, ["s"], ["h"], ["junk_after_flight",
                                                     "ccs_then_junk_after_flight"])
    assert "(cut short)" in md


def test_report_server_order_lists_every_server():
    import re
    src = Path(matrix.__file__).read_text()
    assert re.findall(r'Server\("([a-z0-9-]+)"', src) == matrix.SERVER_ORDER


def test_run_case_against_a_closing_server_skips_later_writes():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept()
        c.recv(65536)
        c.sendall(bytes.fromhex("15030300020246"))  # protocol_version alert
        c.close()

    th = threading.Thread(target=serve)
    th.start()
    case = probe.Case("t", "t", (("send", ("H",)), ("sleep", 0.3), ("send", ("CCS",))))
    res = probe.run_case("127.0.0.1", port, HELLO, case, probe.Timing(observe=0.3))
    th.join()
    srv.close()
    assert res["writes"] == [len(HELLO)] and res["planned_writes"] == [len(HELLO), 6]
    assert res["complete"] is False and res["send_error"].startswith("skipped")
    assert res["alerts"] == ["protocol_version(70,fatal)"]


def test_record_counts_by_type():
    assert probe.record_counts([]) == "recs none"
    recs = [(0.0, 22, 90), (0.0, 20, 1), (0.1, 23, 900), (0.1, 23, 19)]
    assert probe.record_counts(recs) == "recs hs:1 ccs:1 enc:2"


def test_row_outcome_counts_records_so_an_extra_encrypted_record_differs():
    """A pre-flight case has no mark: a server that answers the stimulus with one more encrypted
    record (an encrypted alert) and keeps the socket open must not read as 'same'."""
    def row(case, records):
        return {"hello": "h", "server": "s", "case": case, "outcome": "ServerHello; open",
                "rep": 0, "records": records}
    flight = [[0.0, 22, 90], [0.0, 20, 1], [0.0, 23, 900]]
    cells = matrix.summarise([row("plain", flight), row("ccs", flight + [[0.2, 23, 19]]),
                              row("ccs_x2", flight)])
    assert cells[("h", "s", "ccs")]["verdict"] == "differs"
    assert cells[("h", "s", "ccs_x2")]["verdict"] == "same"
    # New rows carry record_counts inside "outcome" already: no second suffix.
    r = {"outcome": "ServerHello; open; recs hs:1", "record_counts": "recs hs:1",
         "records": [[0.0, 22, 90]]}
    assert matrix.row_outcome(r) == "ServerHello; open; recs hs:1"


def test_e2e_provenance_pins_binaries(tmp_path):
    fake = tmp_path / "pqbench-core"
    fake.write_bytes(b"#!/bin/sh\necho pqbench-core 9.9\n")
    fake.chmod(0o755)
    prov = matrix.binary_provenance(fake)
    assert prov["path"] == str(fake)
    assert prov["version"] == "pqbench-core 9.9"
    assert len(prov["sha256"]) == 64
    missing = matrix.binary_provenance(tmp_path / "nope")
    assert missing["sha256"] is None and missing["version"] is None
    full = matrix.e2e_provenance(fake, fake, [])
    assert full["client"]["sha256"] == prov["sha256"]
    assert full["client_git"] is None  # tmp_path is not inside a repository
