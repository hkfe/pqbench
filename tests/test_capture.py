"""Tests for pqbench.capture: tcpdump argv/lifecycle and the pcap analyzer on synthetic captures."""

from __future__ import annotations

import importlib
import io
import os
import re
import signal
import stat
import struct
import sys
from dataclasses import replace
from pathlib import Path
from subprocess import TimeoutExpired  # what a real Popen.wait raises; swap for commands.ProcessTimeout once exported
from typing import Any, Mapping, Sequence

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter

import pqbench.capture
from pqbench.capture import (
    ANOMALY_CODES,
    ByteRangeSet,
    CAPTURED_RE,
    CAPTURE_WARN_CODES,
    CaptureError,
    CaptureFormatError,
    CaptureProcessStats,
    CaptureSummary,
    CapturedPacket,
    DROPPED_RE,
    NAMED_GROUPS,
    PacketCapture,
    PcapAnalyzer,
    PcapFrameReader,
    READY_RE,
    RECEIVED_RE,
    SUMMARY_RE,
    TcpdumpCommand,
    capture_usable,
    parse_client_hello,
    parse_server_hello,
    parse_tcpdump_summary,
    reassemble,
    scan_records,
)
from tests.pcap_synth import (
    CLIENT_MAC,
    SERVER_MAC,
    HandshakeFixture,
    X25519,
    X25519MLKEM768,
    build_client_hello,
    build_server_hello,
    oversized_data_frame,
    tls_record,
    truncate_file,
    truncate_frames,
    write_empty_pcap,
)

READY_LINE = "tcpdump: listening on veth-c, link-type EN10MB (Ethernet), snapshot length 262144 bytes"
# What tcpdump 4.99.6 really prints on the SIGINT stop path of a live capture (info(1) in tcpdump.c):
# three separate lines, no "tcpdump: " prefix. The comma-joined one-line form is SIGINFO/SIGUSR1 only.
SUMMARY_LINES = ("23 packets captured", "23 packets received by filter", "0 packets dropped by kernel")
SUMMARY_TEXT = "".join(f"{line}\n" for line in SUMMARY_LINES)
SIGINFO_LINE = "tcpdump: 1 packet captured, 1 packet received by filter, 2 packets dropped by kernel, 1 packet dropped by interface"
T0_NS = 1_758_300_000_000_000_000
TRIALS_CAPTURE_COLUMNS = {
    "packet_count_c2s", "packet_count_s2c", "data_packet_count_c2s", "data_packet_count_s2c",
    "max_packet_size", "retransmit_count", "direction_changes", "dup_ack_count", "out_of_order_count",
    "foreign_frames", "bytes_c2s_wire", "bytes_s2c_wire", "client_hello_record_bytes",
    "server_flight_payload_bytes", "server_flight_wire_bytes", "server_flight_aligned",
    "hello_retry_request", "offered_groups", "selected_group", "syn_mss", "syn_to_synack_ns",
    "client_port", "capture_ok", "capture_issues", "pre_reply_ccs_records", "pre_reply_ccs_frames", "hello_head_ns", "hello_tail_ns",
    "srv_trailer_wire_records", "srv_trailer_wire_frames",
}


# --------------------------------------------------------------------------- local fakes


class _FakeProcess:
    """Minimal ProcessHandle: never exits until signalled (tcpdump exits 0 on SIGINT)."""

    def __init__(self, args: Sequence[str], *, stderr_lines: Sequence[str] = (), exited: bool = False,
                 ignore_sigint: bool = False) -> None:
        self.pid = 4242
        self.args = tuple(args)
        self.stdout = None
        self.stderr = io.StringIO("".join(f"{line}\n" for line in stderr_lines))
        self.signals: list[int] = []
        self.wait_calls: list[float | None] = []
        self._rc: int | None = 0 if exited else None
        self._ignore_sigint = ignore_sigint

    def poll(self) -> int | None:
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        self.wait_calls.append(timeout)
        if self._rc is None:
            raise TimeoutExpired(list(self.args), timeout if timeout is not None else 0.0)
        return self._rc

    def send_signal(self, sig: int) -> None:
        self.signals.append(int(sig))
        if self._rc is not None or (sig == signal.SIGINT and self._ignore_sigint):
            return
        self._rc = 0 if sig == signal.SIGINT else -int(sig)

    def terminate(self) -> None:
        self.send_signal(signal.SIGTERM)

    def kill(self) -> None:
        self.send_signal(signal.SIGKILL)

    @property
    def returncode(self) -> int | None:
        return self._rc


class _FakeRunner:
    """CommandRunner stand-in that hands out one prepared process and records popen kwargs."""

    def __init__(self, process: _FakeProcess) -> None:
        self.process = process
        self.popen_calls: list[tuple[tuple[str, ...], dict[str, Any]]] = []

    def run(self, argv: Sequence[str], **kwargs: Any) -> Any:
        raise AssertionError(f"PacketCapture must not use run(): {argv}")

    def popen(self, argv: Sequence[str], *, stdout: bool = True, stderr: bool = True, stdin: bool = False,
              start_new_session: bool = True, env: Mapping[str, str] | None = None) -> _FakeProcess:
        self.popen_calls.append((tuple(argv), {"stdout": stdout, "stderr": stderr, "stdin": stdin,
                                               "start_new_session": start_new_session, "env": env}))
        return self.process


def _capture(runner: Any, tmp_path: Path, **kw: Any) -> PacketCapture:
    return PacketCapture(runner, "ns_client", "veth-c", tmp_path / "trial-000001.pcap",
                         TcpdumpCommand.bpf_filter("10.0.0.1", "10.0.0.2", 4433), stop_grace_s=0.0, **kw)


# --------------------------------------------------------------------------- tcpdump command


def test_tcpdump_argv_in_namespace(tmp_path: Path) -> None:
    pcap = tmp_path / "trial-000007.pcap"
    argv = TcpdumpCommand.build("ns_client", "veth-c", pcap, "tcp and port 4433")
    assert argv == [
        "ip", "netns", "exec", "ns_client", "tcpdump", "-i", "veth-c", "-s", "0", "-n", "-U", "--immediate-mode",
        "-B", "4096", "-Z", "root", "--time-stamp-precision=nano", "-w", str(pcap), "tcp and port 4433",
    ]


def test_tcpdump_argv_loopback_without_nano(tmp_path: Path) -> None:
    pcap = tmp_path / "t.pcap"
    argv = TcpdumpCommand.build("", "lo", pcap, "tcp", snaplen=96, nano=False, buffer_kib=512)
    assert argv == ["tcpdump", "-i", "lo", "-s", "96", "-n", "-U", "--immediate-mode", "-B", "512", "-Z", "root",
                    "-w", str(pcap), "tcp"]
    assert "--time-stamp-precision=nano" not in argv


def test_bpf_filter() -> None:
    assert TcpdumpCommand.bpf_filter("10.0.0.1", "10.0.0.2", 38121) == (
        "arp or icmp or (tcp and host 10.0.0.1 and host 10.0.0.2 and port 38121)"
    )


def test_ready_regex() -> None:
    m = READY_RE.search(READY_LINE)
    assert m is not None and m.group("iface") == "veth-c" and m.group("lt") == "EN10MB"
    assert READY_RE.search("tcpdump: verbose output suppressed") is None


def test_summary_parsing_three_line_sigint_form() -> None:
    """The real stop path: three unprefixed lines (this input would have caught the one-line-only regex)."""
    assert parse_tcpdump_summary(f"{READY_LINE}\n{SUMMARY_TEXT}") == (23, 23, 0)
    dropped = f"{READY_LINE}\n41 packets captured\n48 packets received by filter\n7 packets dropped by kernel\n"
    assert parse_tcpdump_summary(dropped) == (41, 48, 7)
    m = SUMMARY_RE.search(dropped)
    assert m is not None and m.groups() == ("41", "48", "7")
    assert CAPTURED_RE.search(dropped) is not None and RECEIVED_RE.search(dropped) is not None
    assert DROPPED_RE.search(dropped) is not None
    assert parse_tcpdump_summary("1 packet captured\n1 packet received by filter\n1 packet dropped by kernel\n") == (1, 1, 1)


def test_summary_parsing_four_line_form_with_interface_drops() -> None:
    """In the multi-line form ``dropped by kernel`` is followed by a newline, not a comma, before the interface line."""
    text = "5 packets captured\n5 packets received by filter\n1 packet dropped by kernel\n1 packet dropped by interface\n"
    assert parse_tcpdump_summary(text) == (5, 5, 1)
    m = SUMMARY_RE.search(text)
    assert m is not None and m.groups() == ("5", "5", "1")


def test_summary_parsing_one_line_siginfo_form_still_works() -> None:
    assert parse_tcpdump_summary(SIGINFO_LINE) == (1, 1, 2)
    m = SUMMARY_RE.search(SIGINFO_LINE)
    assert m is not None and m.groups() == ("1", "1", "2")


def test_summary_parsing_partial_or_missing() -> None:
    assert parse_tcpdump_summary(f"{READY_LINE}\n") == (None, None, None)
    assert parse_tcpdump_summary("pcap_stats: Socket operation on non-socket\n") == (None, None, None)  # pcap_stats failed
    assert parse_tcpdump_summary("12 packets captured\n") == (12, None, None)  # counters are independent
    assert SUMMARY_RE.search("12 packets captured\n") is None


# --------------------------------------------------------------------------- PacketCapture lifecycle


def test_packet_capture_start_stop_sigint_then_wait(tmp_path: Path) -> None:
    proc = _FakeProcess([], stderr_lines=(READY_LINE, *SUMMARY_LINES))
    runner = _FakeRunner(proc)
    cap = _capture(runner, tmp_path, ready_timeout_s=2.0)
    assert cap.stats is None
    with cap as started:
        assert started is cap
        assert cap.pid == 4242
        argv, kwargs = runner.popen_calls[0]
        assert argv == tuple(cap.argv)
        assert argv[:5] == ("ip", "netns", "exec", "ns_client", "tcpdump")
        assert kwargs == {"stdout": False, "stderr": True, "stdin": False, "start_new_session": True, "env": None}
        assert proc.signals == []
    assert proc.signals == [signal.SIGINT]
    assert proc.wait_calls == [5.0]
    stats = cap.stats
    assert stats == CaptureProcessStats(captured=23, received_by_filter=23, dropped_by_kernel=0,
                                        stderr=f"{READY_LINE}\n{SUMMARY_TEXT}", returncode=0)
    # idempotent: a second stop returns the cached stats and sends nothing
    assert cap.stop() is stats
    assert proc.signals == [signal.SIGINT]
    assert (tmp_path / "trial-000001.pcap").parent.is_dir()


def test_packet_capture_kill_fallback_when_sigint_ignored(tmp_path: Path) -> None:
    proc = _FakeProcess([], stderr_lines=(READY_LINE,), ignore_sigint=True)
    cap = _capture(_FakeRunner(proc), tmp_path)
    cap.start()
    stats = cap.stop(grace_s=0.0)
    assert proc.signals == [signal.SIGINT, signal.SIGKILL]
    assert proc.wait_calls == [5.0, 2.0]
    assert stats.returncode == -signal.SIGKILL
    assert stats.captured is None and stats.received_by_filter is None and stats.dropped_by_kernel is None
    assert READY_LINE in stats.stderr


def test_packet_capture_not_ready_times_out_and_kills(tmp_path: Path) -> None:
    proc = _FakeProcess([], stderr_lines=("tcpdump: data link type LINUX_SLL2",))
    cap = _capture(_FakeRunner(proc), tmp_path, ready_timeout_s=0.1)
    with pytest.raises(CaptureError, match="tcpdump not ready after 0.1s"):
        cap.start()
    assert proc.signals == [signal.SIGKILL]
    assert cap.stats is not None and cap.stats.returncode == -signal.SIGKILL
    assert cap.stop() is cap.stats  # nothing further is sent
    assert proc.signals == [signal.SIGKILL]


def test_packet_capture_process_exits_early(tmp_path: Path) -> None:
    proc = _FakeProcess([], stderr_lines=("tcpdump: veth-c: No such device exists",), exited=True)
    cap = _capture(_FakeRunner(proc), tmp_path)
    with pytest.raises(CaptureError, match="exited early") as info:
        cap.start()
    assert "No such device exists" in str(info.value)
    assert proc.signals == []
    assert cap.stats is not None and cap.stats.returncode == 0


def test_packet_capture_stop_before_start_and_double_start(tmp_path: Path) -> None:
    proc = _FakeProcess([], stderr_lines=(READY_LINE, *SUMMARY_LINES))
    cap = _capture(_FakeRunner(proc), tmp_path)
    with pytest.raises(CaptureError, match="never started"):
        cap.stop()
    cap.start()
    with pytest.raises(CaptureError, match="already started"):
        cap.start()
    cap.stop()


def test_packet_capture_exit_never_raises(tmp_path: Path) -> None:
    class _Exploding(_FakeProcess):
        def send_signal(self, sig: int) -> None:
            raise OSError("boom")

    proc = _Exploding([], stderr_lines=(READY_LINE,))
    cap = _capture(_FakeRunner(proc), tmp_path)
    with cap:
        pass  # __exit__ swallows the OSError from stop()
    assert cap.stats is None


def test_packet_capture_missing_summary_gives_none_counts(tmp_path: Path) -> None:
    proc = _FakeProcess([], stderr_lines=(READY_LINE,))
    cap = _capture(_FakeRunner(proc), tmp_path)
    with cap:
        pass
    assert cap.stats == CaptureProcessStats(None, None, None, f"{READY_LINE}\n", 0)


def test_packet_capture_reports_kernel_drops_from_the_real_stop_summary(tmp_path: Path) -> None:
    """The CAP_KERNEL_DROPS data path: dropped_by_kernel > 0 in the three-line SIGINT form is parsed."""
    proc = _FakeProcess([], stderr_lines=(READY_LINE, "41 packets captured", "48 packets received by filter",
                                          "7 packets dropped by kernel"))
    cap = _capture(_FakeRunner(proc), tmp_path)
    with cap:
        pass
    assert cap.stats is not None
    assert (cap.stats.captured, cap.stats.received_by_filter, cap.stats.dropped_by_kernel) == (41, 48, 7)


def test_packet_capture_partial_summary_when_pcap_stats_fails(tmp_path: Path) -> None:
    proc = _FakeProcess([], stderr_lines=(READY_LINE, "pcap_stats: Socket operation on non-socket"))
    cap = _capture(_FakeRunner(proc), tmp_path)
    with cap:
        pass
    assert cap.stats is not None
    assert (cap.stats.captured, cap.stats.received_by_filter, cap.stats.dropped_by_kernel) == (None, None, None)
    assert "pcap_stats" in cap.stats.stderr


def test_packet_capture_with_design_fake_runner(tmp_path: Path) -> None:
    """The shared FakeRunner from pqbench.commands drives the same path (I2's shared fake)."""
    commands = importlib.import_module("pqbench.commands")
    runner = commands.FakeRunner(default=None)
    runner.expect(["ip", "netns", "exec", "ns_client", "tcpdump"],
                  commands.FakeResponse(stderr_lines=(READY_LINE, *SUMMARY_LINES), exit_after_s=None))
    cap = _capture(runner, tmp_path)
    with cap:
        assert runner.popen_calls[0][:5] == ("ip", "netns", "exec", "ns_client", "tcpdump")
    proc = runner.processes[0]
    assert proc.signals == [signal.SIGINT]
    assert cap.stats is not None
    assert (cap.stats.captured, cap.stats.received_by_filter, cap.stats.dropped_by_kernel) == (23, 23, 0)
    assert cap.stats.returncode == -signal.SIGINT  # FakeProcess reports -signal


def test_packet_capture_with_design_fake_runner_not_ready(tmp_path: Path) -> None:
    commands = importlib.import_module("pqbench.commands")
    runner = commands.FakeRunner(default=None)
    runner.expect_contains("tcpdump", response=commands.FakeResponse(stderr_lines=(), exit_after_s=None))
    with pytest.raises(CaptureError, match="not ready"):
        _capture(runner, tmp_path, ready_timeout_s=0.05).start()
    assert runner.processes[0].signals == [signal.SIGKILL]


_FAKE_TCPDUMP = """#!{python}
import os, signal, struct, sys, time
mode = os.environ.get("FAKE_TCPDUMP_MODE", "ok")
stop = False
def _stop(sig, frame):
    global stop
    stop = True
signal.signal(signal.SIGINT, signal.SIG_IGN if mode == "ignore_sigint" else _stop)
args = sys.argv[1:]
path = args[args.index("-w") + 1]
with open(path, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 262144, 1))
if mode != "never_ready":
    sys.stderr.write("tcpdump: listening on lo, link-type EN10MB (Ethernet), snapshot length 262144 bytes\\n")
    sys.stderr.flush()
while not stop:
    time.sleep(0.01)
# info(1): three separate unprefixed lines, exactly like tcpdump's SIGINT stop path
sys.stderr.write("0 packets captured\\n")
sys.stderr.write("0 packets received by filter\\n")
sys.stderr.write("0 packets dropped by kernel\\n")
sys.stderr.flush()
"""


@pytest.fixture
def fake_tcpdump_on_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    script = bindir / "tcpdump"
    script.write_text(_FAKE_TCPDUMP.format(python=sys.executable))
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    return script


def test_packet_capture_real_process_roundtrip(tmp_path: Path, fake_tcpdump_on_path: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """Real pipes, threads and signals against a stand-in tcpdump on PATH (loopback mode, no root)."""
    commands = importlib.import_module("pqbench.commands")
    monkeypatch.setenv("FAKE_TCPDUMP_MODE", "ok")
    pcap = tmp_path / "trial-000001.pcap"
    cap = PacketCapture(commands.SubprocessRunner(), "", "lo", pcap, "tcp", stop_grace_s=0.0, ready_timeout_s=10.0)
    with cap:
        assert cap.argv[0] == "tcpdump"
        assert cap.pid is not None
    stats = cap.stats
    assert stats is not None
    assert (stats.captured, stats.received_by_filter, stats.dropped_by_kernel, stats.returncode) == (0, 0, 0, 0)
    summary = PcapAnalyzer("127.0.0.1", "127.0.0.1").analyze(pcap, 4433)
    assert summary.anomalies == ("CAP_EMPTY",)


def test_packet_capture_real_process_kill_fallback(tmp_path: Path, fake_tcpdump_on_path: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    commands = importlib.import_module("pqbench.commands")
    monkeypatch.setenv("FAKE_TCPDUMP_MODE", "ignore_sigint")
    cap = PacketCapture(commands.SubprocessRunner(), "", "lo", tmp_path / "t.pcap", "tcp",
                        stop_grace_s=0.0, ready_timeout_s=10.0)
    cap.start()
    proc = cap._proc  # noqa: SLF001 - verify the fallback really reached the process
    assert proc is not None
    original_wait = proc.wait

    def quick_wait(timeout: float | None = None) -> int:
        return original_wait(timeout=0.3 if timeout == 5.0 else timeout)

    monkeypatch.setattr(proc, "wait", quick_wait)
    stats = cap.stop()
    assert stats.returncode == -signal.SIGKILL
    assert stats.captured is None


def test_packet_capture_real_process_never_ready(tmp_path: Path, fake_tcpdump_on_path: Path,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    commands = importlib.import_module("pqbench.commands")
    monkeypatch.setenv("FAKE_TCPDUMP_MODE", "never_ready")
    cap = PacketCapture(commands.SubprocessRunner(), "", "lo", tmp_path / "t.pcap", "tcp",
                        stop_grace_s=0.0, ready_timeout_s=0.3)
    with pytest.raises(CaptureError, match="not ready"):
        cap.start()
    assert cap.stats is not None and cap.stats.returncode == -signal.SIGKILL


# --------------------------------------------------------------------------- analyzer: helpers


def _analyze(fixture: HandshakeFixture, tmp_path: Path, *, nano: bool = True, name: str = "t.pcap",
             client_port: int | None = None) -> CaptureSummary:
    path = fixture.write(tmp_path / name, nano=nano)
    return PcapAnalyzer(fixture.client_ip, fixture.server_ip).analyze(path, fixture.server_port, client_port=client_port)


def _packets(summary: CaptureSummary, direction: str, *, data_only: bool = False) -> list[CapturedPacket]:
    return [p for p in summary.packets if p.direction == direction and (p.payload_len > 0 or not data_only)]


# --------------------------------------------------------------------------- analyzer: clean capture


def test_clean_capture_every_field(tmp_path: Path) -> None:
    fx = HandshakeFixture()
    s = _analyze(fx, tmp_path)
    assert s.packet_count_c2s == 11 and s.packet_count_s2c == 10
    assert s.data_packet_count_c2s == 3 and s.data_packet_count_s2c == 6  # CH, Finished, close_notify | 5 flight + close_notify
    assert s.max_packet_size == 1514
    assert s.retransmit_count == 0
    assert s.direction_changes == 3  # CH | server flight | Finished+close_notify | server close_notify
    # wire bytes: SYN 74 + CH 1466 + 5 ACKs 330 + Finished 135 + close_notify 90 + FIN 66 + ACK 66
    assert s.bytes_c2s_wire == 74 + 1466 + 5 * 66 + 135 + 90 + 66 + 66 == 2227
    # SYN/ACK 74 + 5 data frames (7226 + 5*66) + ACK 66 + ACK 66 + close_notify 90 + FIN 66
    assert s.bytes_s2c_wire == 74 + 7226 + 5 * 66 + 66 + 66 + 90 + 66 == 7918
    assert s.bytes_c2s_wire == sum(p.size_bytes for p in _packets(s, "c2s"))
    assert s.bytes_s2c_wire == sum(p.size_bytes for p in _packets(s, "s2c"))
    assert s.client_hello_record_bytes == len(fx.client_hello_record()) == 1400
    assert s.server_flight_payload_bytes == len(fx.server_flight()) == 7226  # SH 1215 + CCS 6 + appdata 6005
    assert s.server_flight_wire_bytes == 7226 + 5 * 66 == 7556
    assert s.server_flight_aligned is True
    assert s.hello_retry_request is False
    assert s.offered_groups == (X25519MLKEM768, X25519)
    assert s.selected_group == X25519MLKEM768
    assert s.syn_mss == 1460
    assert s.syn_to_synack_ns == 10_050_000  # RTT/2 + 0.05 ms at the post-qdisc tap, never the RTT
    assert s.dup_ack_count == 0 and s.out_of_order_count == 0 and s.foreign_frames == 0
    assert s.first_ts_ns == T0_NS + 10_000_000  # SYN stamped after the client's 10 ms netem delay
    assert s.last_ts_ns is not None and s.last_ts_ns - s.first_ts_ns == 60_560_000
    assert s.client_port == 40000
    assert s.truncated_tail is False
    assert s.anomalies == ()
    assert s.capture_ok is True
    assert len(s.packets) == 21
    assert [p.sequence for p in s.packets] == list(range(21))
    assert all(isinstance(p, CapturedPacket) for p in s.packets)
    assert not any(p.is_retransmit or p.is_out_of_order or p.is_dup_ack for p in s.packets)
    first = s.packets[0]
    assert (first.direction, first.size_bytes, first.rel_seq, first.payload_len, first.tcp_flags & 0x02) == ("c2s", 74, 0, 0, 2)
    ch = _packets(s, "c2s", data_only=True)[0]
    assert (ch.rel_seq, ch.payload_len, ch.size_bytes) == (1, 1400, 1466)
    timestamps = [p.timestamp_ns for p in s.packets]
    assert timestamps == sorted(timestamps)


def test_micro_and_nano_files_give_identical_results(tmp_path: Path) -> None:
    fx = HandshakeFixture()
    nano = _analyze(fx, tmp_path, nano=True, name="nano.pcap")
    micro = _analyze(fx, tmp_path, nano=False, name="micro.pcap")
    assert nano == micro
    with (tmp_path / "nano.pcap").open("rb") as f:
        assert PcapFrameReader(f).ns_per_tick == 1
    with (tmp_path / "micro.pcap").open("rb") as f:
        assert PcapFrameReader(f).ns_per_tick == 1000
    assert micro.packets[0].timestamp_ns == T0_NS + 10_000_000


def test_to_row_dict_matches_trials_columns(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(), tmp_path)
    row = s.to_row_dict()
    assert set(row) == TRIALS_CAPTURE_COLUMNS
    assert "packets" not in row and "anomalies" not in row
    assert row["capture_ok"] is True and row["capture_issues"] == ()
    assert row["offered_groups"] == (X25519MLKEM768, X25519)
    assert row["packet_count_c2s"] == 11 and row["client_hello_record_bytes"] == 1400
    # a base handshake carries no 23-byte application-data record (DESIGN.md §13.47)
    assert row["srv_trailer_wire_records"] == 0 and row["srv_trailer_wire_frames"] == 0


def test_srv_trailer_wire_counts_the_23_byte_record_and_whether_it_rode_alone() -> None:
    from types import SimpleNamespace

    from pqbench.capture import S2C, C2S, TlsRecord, srv_trailer_wire

    def pkt(direction: str, rel_seq: int, payload_len: int) -> SimpleNamespace:
        return SimpleNamespace(direction=direction, rel_seq=rel_seq, payload_len=payload_len)

    flight = TlsRecord(offset=0, content_type=22, legacy_version=0x0303, body_len=3251, complete=True,
                       handshake_type=2)
    trailer = TlsRecord(offset=3256, content_type=23, legacy_version=0x0303, body_len=18, complete=True,
                        handshake_type=None)
    other = TlsRecord(offset=3279, content_type=23, legacy_version=0x0303, body_len=19, complete=True,
                      handshake_type=None)  # a 24-byte close_notify is not a trailer
    records = (flight, trailer, other)
    alone = SimpleNamespace(packets=(pkt(S2C, 1, 1448), pkt(S2C, 1449, 1448), pkt(S2C, 2897, 360),
                                     pkt(S2C, 3257, 23), pkt(S2C, 3280, 24), pkt(C2S, 1, 100)))
    assert srv_trailer_wire(alone, records) == (1, 1)
    coalesced = SimpleNamespace(packets=(pkt(S2C, 1, 1448), pkt(S2C, 1449, 1448), pkt(S2C, 2897, 383)))
    assert srv_trailer_wire(coalesced, records) == (1, 0)
    assert srv_trailer_wire(alone, (flight, other)) == (0, 0)


def test_explicit_client_port_pins_the_flow(tmp_path: Path) -> None:
    fx = HandshakeFixture()
    learned = _analyze(fx, tmp_path, name="a.pcap")
    pinned = _analyze(fx, tmp_path, name="b.pcap", client_port=40000)
    assert pinned == learned
    wrong = _analyze(fx, tmp_path, name="c.pcap", client_port=12345)
    assert wrong.anomalies == ("CAP_EMPTY", "CAP_FOREIGN_FRAMES")
    assert wrong.foreign_frames == 21 and wrong.packets == () and wrong.client_port == 12345


# --------------------------------------------------------------------------- analyzer: scenarios


def test_server_segment_duplicate_is_one_retransmit(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(scenario="server_seg_dup"), tmp_path)
    assert s.retransmit_count == 1
    assert s.packet_count_s2c == 11 and s.data_packet_count_s2c == 6  # the duplicate is not a data frame
    retx = [p for p in s.packets if p.is_retransmit]
    assert len(retx) == 1
    assert (retx[0].direction, retx[0].rel_seq, retx[0].payload_len) == ("s2c", 1449, 1448)
    assert retx[0].sequence == len(s.packets) - 1  # the spurious RTO retransmit (+220 ms) is the last frame
    assert s.direction_changes == 3  # a duplicate never manufactures a flight boundary
    assert s.server_flight_payload_bytes == 7226 and s.server_flight_aligned is True
    assert s.anomalies == ()


def test_syn_retransmit(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(scenario="syn_retx"), tmp_path)
    assert s.retransmit_count == 1
    assert s.packet_count_c2s == 12 and s.data_packet_count_c2s == 3
    assert s.syn_to_synack_ns == 1_010_050_000  # measured from the first SYN
    # every frame counted in retransmit_count carries is_retransmit: here the second c2s SYN
    flagged = [p for p in s.packets if p.is_retransmit]
    assert len(flagged) == 1
    assert (flagged[0].sequence, flagged[0].direction, flagged[0].payload_len, flagged[0].rel_seq) == (1, "c2s", 0, 0)
    assert flagged[0].tcp_flags & 0x02 and not flagged[0].tcp_flags & 0x10  # SYN, not SYN/ACK
    assert s.packets[0].is_retransmit is False  # the first SYN is the original
    assert s.anomalies == ()


def test_reordered_segments_are_out_of_order_not_retransmits(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(scenario="reorder"), tmp_path)
    assert s.out_of_order_count == 1 and s.retransmit_count == 0
    assert s.dup_ack_count == 1  # the ACK after the early (out-of-order) segment repeats the previous ACK number
    ooo = [p for p in s.packets if p.is_out_of_order]
    assert len(ooo) == 1 and ooo[0].direction == "s2c" and ooo[0].rel_seq == 1449
    assert [p.direction for p in s.packets if p.is_dup_ack] == ["c2s"]
    # cumulative ACK stops at the hole: ack(seg0), ack(seg0) again after seg2 arrived early (the dup),
    # then the ACK after the hole-filling seg1 jumps to seg3 -- so the dup is the SECOND flight ACK
    flight_acks = [p for p in _packets(s, "c2s") if p.payload_len == 0 and p.tcp_flags == 0x10][:5]
    assert [p.is_dup_ack for p in flight_acks] == [False, True, False, False, False]
    assert s.server_flight_payload_bytes == 7226 and s.server_flight_aligned is True
    assert s.data_packet_count_s2c == 6 and s.direction_changes == 3
    assert s.anomalies == ()


def test_duplicated_client_hello_segment(tmp_path: Path) -> None:
    fx = HandshakeFixture(scenario="ch_seg_dup", client_hello_target=1900)
    s = _analyze(fx, tmp_path)
    assert s.client_hello_record_bytes == 1900 == len(fx.client_hello_record())
    assert s.retransmit_count == 1 and s.packet_count_c2s == 13 and s.data_packet_count_c2s == 4
    retx = [p for p in s.packets if p.is_retransmit]
    assert [(p.direction, p.rel_seq, p.payload_len) for p in retx] == [("c2s", 1449, 452)]
    assert s.max_packet_size == 1514 and s.direction_changes == 3
    assert s.anomalies == ()


def test_hello_retry_request(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(hrr=True, include_close=False), tmp_path)
    assert s.hello_retry_request is True
    assert s.selected_group == X25519MLKEM768
    assert s.direction_changes == 2  # CH | HRR | CH2
    assert s.packet_count_c2s == 4 and s.packet_count_s2c == 2
    assert s.server_flight_payload_bytes == 93 and s.server_flight_aligned is True
    assert s.anomalies == ("HRR", "NO_CLOSE")
    assert s.capture_ok is True  # emulation/info codes do not invalidate the capture itself


def test_mldsa_depth3_flight_exceeds_initial_window(tmp_path: Path) -> None:
    fx = HandshakeFixture(encrypted_flight_len=15500)
    s = _analyze(fx, tmp_path)
    assert s.server_flight_payload_bytes == 16726 == len(fx.server_flight())
    assert s.data_packet_count_s2c == 13 and s.packet_count_s2c == 17
    assert s.server_flight_wire_bytes == 16726 + 12 * 66
    assert s.server_flight_aligned is True and s.direction_changes == 3
    assert s.anomalies == ()


def test_pq_only_group_is_reported(tmp_path: Path) -> None:
    from tests.pcap_synth import MLKEM768

    s = _analyze(HandshakeFixture(kex_group=MLKEM768, client_share_len=1184 + 32, server_ct_len=1088), tmp_path)
    assert s.offered_groups == (MLKEM768, X25519) and s.selected_group == MLKEM768
    assert s.anomalies == ()


def test_sender_mirror_tap_sees_the_full_rtt(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(tap="sender_mirror"), tmp_path)
    assert s.syn_to_synack_ns == 20_050_000
    assert s.first_ts_ns == T0_NS


# --------------------------------------------------------------------------- analyzer: anomalies


def test_oversized_gso_frame(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(server_gso=True), tmp_path)
    assert s.max_packet_size == 7226 + 66
    assert "MTU_OVERSIZE" in s.anomalies
    assert s.capture_ok is True  # emulation problem, not a capture problem: the runner fails the trial
    assert s.data_packet_count_s2c == 2  # whole flight in one super-segment + close_notify
    assert s.server_flight_payload_bytes == 7226


def test_oversized_extra_frame(tmp_path: Path) -> None:
    fx = HandshakeFixture()
    fx = replace(fx, extra_packets=(oversized_data_frame(fx, 3000),))
    s = _analyze(fx, tmp_path)
    assert s.max_packet_size == 3000 + 54  # 14 + 20 + 20 (no TCP options on that frame)
    assert "MTU_OVERSIZE" in s.anomalies


def test_mss_mismatch_on_syn_and_on_synack(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(syn_mss=65483), tmp_path, name="a.pcap")
    assert s.syn_mss == 65483 and s.anomalies == ("MSS_MISMATCH",)
    s2 = _analyze(HandshakeFixture(synack_mss=1400), tmp_path, name="b.pcap")
    assert s2.syn_mss == 1460 and s2.anomalies == ("MSS_MISMATCH",)
    s3 = PcapAnalyzer("10.0.0.1", "10.0.0.2", mtu=1400).analyze(HandshakeFixture().write(tmp_path / "c.pcap"), 4433)
    assert s3.anomalies == ("MSS_MISMATCH", "MTU_OVERSIZE")  # 1460 != 1360 and 1514 > 1414


def test_missing_syn(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(drop_syn=True), tmp_path)
    assert s.anomalies == ("CAP_NO_SYN",)
    assert s.client_port == 40000  # learned from the SYN/ACK's destination port
    assert s.syn_mss is None and s.syn_to_synack_ns is None
    assert s.packet_count_c2s == 10 and s.client_hello_record_bytes == 1400
    assert s.capture_ok is False


def test_missing_synack(tmp_path: Path) -> None:
    fx = HandshakeFixture()
    pkts = [p for p in fx.packets() if not (p.haslayer("TCP") and p["TCP"].flags == "SA")]
    from scapy.utils import PcapWriter

    path = tmp_path / "t.pcap"
    w = PcapWriter(str(path), linktype=1, nano=True)
    w.write(pkts)
    w.close()
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert "CAP_NO_SYNACK" in s.anomalies and s.syn_to_synack_ns is None
    # without the SYN/ACK the server ISN is anchored on its first data frame: the SH still parses
    assert s.selected_group == X25519MLKEM768


def test_foreign_rst_counted_and_excluded(tmp_path: Path) -> None:
    clean = _analyze(HandshakeFixture(), tmp_path, name="clean.pcap")
    s = _analyze(HandshakeFixture(foreign_rst=True), tmp_path, name="foreign.pcap")
    assert s.foreign_frames == 1 and s.anomalies == ("CAP_FOREIGN_FRAMES",)
    assert s.capture_ok is True  # warn tier: the stray frame is excluded from every metric (proved below)
    assert s.to_row_dict()["capture_ok"] is True
    ignore = {"foreign_frames", "capture_issues"}
    assert {k: v for k, v in s.to_row_dict().items() if k not in ignore} == {
        k: v for k, v in clean.to_row_dict().items() if k not in ignore
    }
    assert s.packets == clean.packets


def test_arp_and_icmp_frames_are_flagged_but_not_foreign(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(arp_frames=1, icmp_frames=2), tmp_path)
    assert s.anomalies == ("ARP_SEEN", "ICMP_SEEN")
    assert s.foreign_frames == 0 and s.capture_ok is True
    assert s.packet_count_c2s == 11 and s.first_ts_ns == T0_NS + 10_000_000  # stray frames are not in-flow


def test_truncated_file(tmp_path: Path) -> None:
    path = HandshakeFixture().write(tmp_path / "t.pcap")
    truncate_file(path, 7)
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert s.truncated_tail is True and "CAP_TRUNCATED" in s.anomalies
    assert s.packet_count_c2s == 10  # the client's final ACK was the cut record
    assert s.capture_ok is False


def test_truncated_frame_caplen_below_wire_len(tmp_path: Path) -> None:
    path = HandshakeFixture().write(tmp_path / "snap.pcap")
    truncate_frames(path, caplen=200)  # what a small -s snaplen produces: caplen < len in the record header
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert "CAP_TRUNCATED" in s.anomalies and s.truncated_tail is False
    assert s.max_packet_size == 1514  # wire length, not caplen
    assert s.packet_count_c2s == 11 and s.packet_count_s2c == 10  # every record is still read
    assert "TLS_STREAM_GAP" in s.anomalies  # the cut payloads no longer form a contiguous stream


@pytest.mark.parametrize("caplen", [42, 20])  # cut inside the TCP header / inside the IP header
def test_truncated_header_is_a_capture_defect_not_a_fragment_or_foreign_frame(tmp_path: Path, caplen: int) -> None:
    from pqbench.runner import EMULATION_ANOMALY_CODES

    path = HandshakeFixture().write(tmp_path / f"cut{caplen}.pcap")
    truncate_frames(path, caplen=caplen)
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert "IP_FRAGMENTS" not in s.anomalies and "CAP_FOREIGN_FRAMES" not in s.anomalies
    assert "CAP_TRUNCATED" in s.anomalies and "CAP_EMPTY" in s.anomalies
    assert s.foreign_frames == 0 and s.packets == () and s.capture_ok is False
    assert not set(s.anomalies) & EMULATION_ANOMALY_CODES  # a capture problem must never fail the trial as emulation


def test_undecodable_full_length_tcp_frame_is_foreign(tmp_path: Path) -> None:
    """A full-length frame whose TCP header dpkt cannot decode is genuinely malformed -> stray -> foreign."""
    fx = HandshakeFixture()
    bad = (Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=fx.client_ip, dst=fx.server_ip, proto=6, flags="DF")
           / Raw(bytes(8)))  # 8 payload bytes: too short for a TCP header, but caplen == wire_len
    s = _analyze(replace(fx, extra_packets=(bad,)), tmp_path)
    assert s.foreign_frames == 1 and s.anomalies == ("CAP_FOREIGN_FRAMES",)
    assert s.packet_count_c2s == 11 and s.packet_count_s2c == 10


def _write(pkts: list[Any], path: Path) -> Path:
    """Write ``pkts`` in timestamp order (stable, like tcpdump) as a nano-precision classic pcap."""
    w = PcapWriter(str(path), linktype=1, nano=True)
    try:
        w.write(sorted(pkts, key=lambda p: p.time))
    finally:
        w.close()
    return path


def test_fin_on_data_segment_counts_as_close(tmp_path: Path) -> None:
    """Linux tacks the FIN onto the last data skb (flags FPA): no standalone FIN, still a closed connection."""
    s = _analyze(HandshakeFixture(fin_on_data=True), tmp_path)
    assert s.anomalies == () and s.capture_ok is True
    assert s.packet_count_c2s == 10 and s.packet_count_s2c == 9  # one FIN frame fewer per side
    assert s.data_packet_count_c2s == 3 and s.data_packet_count_s2c == 6 and s.direction_changes == 3
    assert s.retransmit_count == 0
    fins = [p for p in s.packets if p.tcp_flags & 0x01]
    assert [(p.direction, p.payload_len) for p in fins] == [("c2s", 24), ("s2c", 24)]


def test_bare_fin_after_fin_on_data_is_a_fin_retransmit(tmp_path: Path) -> None:
    fx = HandshakeFixture(fin_on_data=True)
    pkts = fx.packets()
    fpa = next(p for p in pkts if p.haslayer("TCP") and p["TCP"].sport == 40000 and p["TCP"].flags & 0x01)
    bare = (Ether(src=CLIENT_MAC, dst=SERVER_MAC) / IP(src=fx.client_ip, dst=fx.server_ip, flags="DF")
            / TCP(sport=40000, dport=4433, seq=fpa["TCP"].seq + 24, ack=fpa["TCP"].ack, flags="FA", window=65535))
    bare.time = pkts[-1].time + 0.0002  # the FIN alone, retransmitted after the FPA
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(_write([*pkts, bare], tmp_path / "finretx.pcap"), 4433)
    assert s.retransmit_count == 1 and s.anomalies == ()
    flagged = [p for p in s.packets if p.is_retransmit]
    assert len(flagged) == 1
    assert (flagged[0].direction, flagged[0].payload_len, flagged[0].rel_seq) == ("c2s", 0, 1 + 1400 + 69 + 24)
    assert flagged[0].tcp_flags & 0x01 and flagged[0].sequence == len(s.packets) - 1
    assert s.data_packet_count_c2s == 3  # the bare FIN is not data


def test_repeated_fin_on_data_segment_is_counted_once(tmp_path: Path) -> None:
    """An FPA repeat is a data retransmission; it must not also be counted as a FIN retransmission."""
    fx = HandshakeFixture(fin_on_data=True)
    pkts = fx.packets()
    fpa = next(p for p in pkts if p.haslayer("TCP") and p["TCP"].sport == 40000 and p["TCP"].flags & 0x01)
    dup = fpa.copy()
    dup.time = pkts[-1].time + 0.0002
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(_write([*pkts, dup], tmp_path / "fpadup.pcap"), 4433)
    assert s.retransmit_count == 1 and s.anomalies == ()
    flagged = [p for p in s.packets if p.is_retransmit]
    assert len(flagged) == 1 and (flagged[0].direction, flagged[0].payload_len) == ("c2s", 24)
    assert flagged[0].tcp_flags & 0x01 and flagged[0].sequence == len(s.packets) - 1


@pytest.mark.parametrize(("window", "expected"), [(65535, 1), (65000, 0), (0, 0)])
def test_duplicate_ack_requires_unchanged_non_zero_window(tmp_path: Path, window: int, expected: int) -> None:
    """RFC 5681 / Wireshark: same ACK number AND same window; a window update or zero-window ACK is not a dup ACK."""
    pkts = HandshakeFixture().packets()
    acks = [p for p in pkts if p.haslayer("TCP") and p["TCP"].sport == 40000 and p["TCP"].flags == 0x10
            and not p.haslayer("Raw")]
    original = acks[2]  # a client ACK during the server flight
    copy = original.copy()
    copy["TCP"].window = window
    del copy["IP"].chksum
    del copy["TCP"].chksum
    copy.time = original.time + 0.000001
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(_write([*pkts, copy], tmp_path / f"win{window}.pcap"), 4433)
    assert s.dup_ack_count == expected
    assert s.anomalies == () and s.retransmit_count == 0 and s.out_of_order_count == 0
    assert s.packet_count_c2s == 12
    dups = [p for p in s.packets if p.is_dup_ack]
    assert len(dups) == expected
    if expected:
        assert dups[0].direction == "c2s" and dups[0].payload_len == 0
        assert dups[0].sequence == s.packets.index(dups[0]) and s.packets[dups[0].sequence - 1].is_dup_ack is False


@pytest.mark.parametrize("nano", [True, False])
def test_empty_capture(tmp_path: Path, nano: bool) -> None:
    path = write_empty_pcap(tmp_path / "empty.pcap", nano=nano)
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert s.anomalies == ("CAP_EMPTY",) and s.capture_ok is False
    assert (s.packet_count_c2s, s.packet_count_s2c, s.max_packet_size, s.retransmit_count, s.direction_changes) == (0, 0, 0, 0, 0)
    assert s.bytes_c2s_wire == 0 and s.bytes_s2c_wire == 0
    assert s.client_hello_record_bytes is None and s.server_flight_payload_bytes is None
    assert s.server_flight_wire_bytes is None and s.server_flight_aligned is None and s.hello_retry_request is None
    assert s.offered_groups == () and s.selected_group is None and s.syn_mss is None
    assert s.first_ts_ns is None and s.last_ts_ns is None and s.client_port is None
    assert s.packets == ()


def test_tls_stream_gap(tmp_path: Path) -> None:
    fx = HandshakeFixture()
    pkts = fx.packets()
    # drop the second server data segment (rel seq 1449..2896): lost and never retransmitted inside the capture
    victim = next(i for i, p in enumerate(pkts)
                  if p.haslayer("TCP") and p["TCP"].sport == 4433 and p["TCP"].seq == 2_000_000 + 1 + 1448)
    del pkts[victim]
    from scapy.utils import PcapWriter

    path = tmp_path / "gap.pcap"
    w = PcapWriter(str(path), linktype=1, nano=True)
    w.write(pkts)
    w.close()
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert "TLS_STREAM_GAP" in s.anomalies and s.capture_ok is False
    assert s.out_of_order_count == 0 and s.retransmit_count == 0
    assert s.data_packet_count_s2c == 5


def test_tls_parse_fail_on_garbage_client_hello(tmp_path: Path) -> None:
    fx = HandshakeFixture()
    pkts = fx.packets()
    from scapy.packet import Raw

    ch = next(p for p in pkts if p.haslayer("Raw") and p["TCP"].sport == 40000)
    ch[Raw].load = b"\x99" * len(ch[Raw].load)
    del ch["IP"].chksum
    del ch["TCP"].chksum
    from scapy.utils import PcapWriter

    path = tmp_path / "garbage.pcap"
    w = PcapWriter(str(path), linktype=1, nano=True)
    w.write(pkts)
    w.close()
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert "TLS_PARSE_FAIL" in s.anomalies and s.capture_ok is False
    assert s.client_hello_record_bytes is None and s.offered_groups == ()
    assert s.selected_group == X25519MLKEM768  # the server side still parses
    assert s.packet_count_c2s == 11  # packet metrics are unaffected by the TLS layer


def test_capture_usable_predicate_and_warn_codes() -> None:
    assert CAPTURE_WARN_CODES == {"CAP_FOREIGN_FRAMES"} and CAPTURE_WARN_CODES <= ANOMALY_CODES
    assert capture_usable(()) is True
    assert capture_usable(("CAP_FOREIGN_FRAMES",)) is True
    assert capture_usable(("NO_CLOSE", "HRR", "ARP_SEEN", "MTU_OVERSIZE")) is True
    assert capture_usable(("CAP_FOREIGN_FRAMES", "CAP_KERNEL_DROPS")) is False  # runner-appended code
    assert capture_usable(("CAP_START_FAILED",)) is False
    assert capture_usable(("TLS_STREAM_GAP", "NO_CLOSE")) is False
    assert capture_usable(iter(["CAP_EMPTY"])) is False


def test_capture_module_does_not_import_subprocess() -> None:
    """DESIGN §4: no ``subprocess`` import outside ``commands.py`` (and ``tests/fake_core.py``)."""
    source = Path(pqbench.capture.__file__).read_text()
    assert re.search(r"^\s*(import subprocess|from subprocess)", source, re.M) is None


def test_anomaly_codes_are_the_documented_set() -> None:
    assert ANOMALY_CODES == {
        "CAP_EMPTY", "CAP_NO_SYN", "CAP_NO_SYNACK", "CAP_TRUNCATED", "CAP_FOREIGN_FRAMES", "TLS_PARSE_FAIL",
        "TLS_STREAM_GAP", "MTU_OVERSIZE", "IP_FRAGMENTS", "MSS_MISMATCH", "HRR", "ARP_SEEN", "ICMP_SEEN", "NO_CLOSE",
    }


def test_module_tables_are_read_only() -> None:
    """SPEC §4.1 (no module-level mutable state): the lookup tables are MappingProxyType / frozenset, not dicts."""
    for table in (NAMED_GROUPS, pqbench.capture._PCAP_MAGICS):
        assert isinstance(table, Mapping) and not isinstance(table, dict)
        with pytest.raises(TypeError):
            table[0xFFFF] = "x"  # type: ignore[index]
        with pytest.raises(AttributeError):
            table.clear()  # type: ignore[attr-defined]
    assert NAMED_GROUPS[0x11EC] == "X25519MLKEM768" and NAMED_GROUPS[0x001D] == "X25519"
    assert set(pqbench.capture._PCAP_MAGICS) == {0xA1B2C3D4, 0xA1B23C4D, 0xD4C3B2A1, 0x4D3CB2A1}
    for table in (ANOMALY_CODES, CAPTURE_WARN_CODES, pqbench.capture._SUPPORTED_LINKTYPES):
        assert isinstance(table, frozenset)


# --------------------------------------------------------------------------- analyzer: format errors


def test_format_errors(tmp_path: Path) -> None:
    analyzer = PcapAnalyzer("10.0.0.1", "10.0.0.2")
    with pytest.raises(CaptureFormatError, match="cannot open"):
        analyzer.analyze(tmp_path / "missing.pcap", 4433)
    zero = tmp_path / "zero.pcap"
    zero.write_bytes(b"")
    with pytest.raises(CaptureFormatError, match="header truncated"):
        analyzer.analyze(zero, 4433)
    pcapng = tmp_path / "x.pcapng"
    pcapng.write_bytes(struct.pack("<I", 0x0A0D0D0A) + bytes(20))
    with pytest.raises(CaptureFormatError, match="pcapng"):
        analyzer.analyze(pcapng, 4433)
    unknown = tmp_path / "unknown.pcap"
    unknown.write_bytes(struct.pack("<I", 0xDEADBEEF) + bytes(20))
    with pytest.raises(CaptureFormatError, match="unknown pcap magic"):
        analyzer.analyze(unknown, 4433)
    badlink = tmp_path / "badlink.pcap"
    badlink.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147))
    with pytest.raises(CaptureFormatError, match="unsupported pcap link type"):
        analyzer.analyze(badlink, 4433)
    assert issubclass(CaptureFormatError, CaptureError)


def test_big_endian_header_is_accepted(tmp_path: Path) -> None:
    path = tmp_path / "be.pcap"
    path.write_bytes(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(path, 4433)
    assert s.anomalies == ("CAP_EMPTY",)
    with path.open("rb") as f:
        assert PcapFrameReader(f).ns_per_tick == 1000


# --------------------------------------------------------------------------- unit: reassembly and records


def test_reassemble_duplicates_partial_overlap_gap_and_mismatch() -> None:
    clean = reassemble([(1, b"abc"), (4, b"def")])
    assert (clean.data, clean.gap_at, clean.mismatched_overlap) == (b"abcdef", None, False)
    unordered = reassemble([(4, b"def"), (1, b"abc")])
    assert unordered.data == b"abcdef"
    dup = reassemble([(1, b"abc"), (1, b"abc"), (4, b"def")])
    assert (dup.data, dup.mismatched_overlap) == (b"abcdef", False)
    partial = reassemble([(1, b"abcd"), (3, b"cdef")])
    assert (partial.data, partial.mismatched_overlap) == (b"abcdef", False)
    gap = reassemble([(1, b"abc"), (7, b"ghi")])
    assert (gap.data, gap.gap_at) == (b"abc", 4)
    bad_dup = reassemble([(1, b"abc"), (1, b"abX")])
    assert bad_dup.mismatched_overlap is True
    bad_partial = reassemble([(1, b"abcd"), (3, b"XXef")])
    assert bad_partial.mismatched_overlap is True and bad_partial.data == b"abcdef"
    assert reassemble([]).data == b""


def test_byte_range_set() -> None:
    rs = ByteRangeSet()
    assert rs.add(1, 100) == (0, 99)
    assert rs.add(100, 200) == (0, 100)
    assert rs.max_end == 200
    assert rs.add(50, 150) == (100, 0)  # fully covered
    assert rs.add(150, 250) == (50, 50)  # partial overlap
    assert rs.max_end == 250
    assert rs.add(300, 310) == (0, 10)
    assert rs.add(250, 300) == (0, 50)  # fills the hole, merges everything
    assert rs.max_end == 310


def test_scan_records_and_desync() -> None:
    stream = tls_record(22, b"\x01" + bytes(3) + b"\x03\x03", version=0x0301) + tls_record(20, b"\x01") + tls_record(23, b"\xaa" * 50)
    recs = scan_records(stream)
    assert [(r.content_type, r.body_len, r.complete, r.handshake_type) for r in recs] == [
        (22, 6, True, 1), (20, 1, True, None), (23, 50, True, None),
    ]
    assert [r.offset for r in recs] == [0, 11, 17] and recs[0].wire_len == 11
    partial = scan_records(stream[:-10])
    assert partial[-1].complete is False and partial[-1].body_len == 50
    assert scan_records(b"\x99\x03\x03\x00\x05hello" + stream) == []
    assert scan_records(tls_record(23, b"x", version=0x0305)) == []
    assert scan_records(struct.pack(">BHH", 23, 0x0303, 16384 + 257)) == []


def test_parse_client_and_server_hello_roundtrip() -> None:
    ch = build_client_hello(groups=[X25519MLKEM768, X25519], share_lens=[1216, 32])
    info = parse_client_hello(ch)
    assert info["key_shares"] == [(X25519MLKEM768, 1216), (X25519, 32)]
    assert info["supported_groups"] == [X25519MLKEM768, X25519]
    assert info["extensions"][0] == 0 and 51 in info["extensions"]
    padded = build_client_hello(groups=[X25519], share_lens=[32], target_len=1900)
    assert len(tls_record(22, padded, version=0x0301)) == 1900
    sh = parse_server_hello(build_server_hello(group=X25519MLKEM768, ct_len=1120))
    assert sh == {"is_hrr": False, "selected_group": X25519MLKEM768, "key_exchange_len": 1120}
    hrr = parse_server_hello(build_server_hello(group=X25519MLKEM768, ct_len=0, hrr=True))
    assert hrr == {"is_hrr": True, "selected_group": X25519MLKEM768, "key_exchange_len": None}
    with pytest.raises(ValueError):
        parse_client_hello(b"\x02" + bytes(10))
    with pytest.raises(ValueError):
        parse_server_hello(b"\x01" + bytes(10))


@pytest.mark.parametrize("window", [502, 65535])
def test_first_ack_after_the_syn_ack_is_a_dup_ack_whatever_its_window(tmp_path: Path, window: int) -> None:
    """DESIGN.md §13.34: the SYN-ACK's window is unscaled (RFC 7323), so the server's first pure ACK
    repeating the SYN-ACK's ACK number -- its SACK for a lost first ClientHello segment -- is a
    duplicate ACK even though the raw window field differs."""
    pkts = HandshakeFixture().packets()
    i = next(k for k, p in enumerate(pkts) if p.haslayer("TCP") and p["TCP"].flags == 0x12)  # SYN-ACK
    synack = pkts[i]
    dup = synack.copy()
    dup["TCP"].flags = "A"
    dup["TCP"].seq = synack["TCP"].seq + 1
    dup["TCP"].window = window
    dup["TCP"].options = []
    del dup["IP"].chksum
    del dup["TCP"].chksum
    dup.time = synack.time + 0.000001
    s = PcapAnalyzer("10.0.0.1", "10.0.0.2").analyze(_write([*pkts[: i + 1], dup, *pkts[i + 1 :]], tmp_path / "sa.pcap"), 4433)
    dups = [p for p in s.packets if p.is_dup_ack]
    assert s.dup_ack_count == 1 and len(dups) == 1 and dups[0].direction == "s2c"
    assert s.retransmit_count == 0


# --------------------------------------------------------------------------- tail guard wire proof


def test_pre_reply_ccs_is_zero_without_a_guard(tmp_path: Path) -> None:
    """rustls's own CCS leaves with the Finished, after the server's reply: never counted (base = 0/0)."""
    s = _analyze(HandshakeFixture(), tmp_path)
    assert (s.pre_reply_ccs_records, s.pre_reply_ccs_frames) == (0, 0)
    row = s.to_row_dict()
    assert row["pre_reply_ccs_records"] == 0 and row["pre_reply_ccs_frames"] == 0


@pytest.mark.parametrize("guards", [1, 2])
def test_pre_reply_ccs_counts_guards_that_left_as_their_own_frame(tmp_path: Path, guards: int) -> None:
    fx = HandshakeFixture(tail_guards=guards, client_hello_target=1749)
    s = _analyze(fx, tmp_path)
    assert s.capture_ok, s.anomalies
    assert (s.pre_reply_ccs_records, s.pre_reply_ccs_frames) == (guards, guards)
    # the hello is still 2 segments; the guards are extra, 6-byte data frames
    c2s_data = _packets(s, "c2s", data_only=True)
    assert [p.payload_len for p in c2s_data[:2 + guards]] == [1448, 301] + [6] * guards


def test_pre_reply_ccs_flags_a_guard_coalesced_into_the_hello_tail(tmp_path: Path) -> None:
    """records > frames is the signature of a guard that did NOT get its own segment."""
    s = _analyze(HandshakeFixture(tail_guards=1, guard_coalesced=True, client_hello_target=1749), tmp_path)
    assert (s.pre_reply_ccs_records, s.pre_reply_ccs_frames) == (1, 0)


# --------------------------------------------------------------------------- arm-agnostic tail-loss classifier


def _delay_c2s_frame(fx: HandshakeFixture, payload_len: int, delay_s: float) -> list[Any]:
    """The fixture's frames with the c2s data frame of ``payload_len`` bytes first leaving ``delay_s``
    later -- what the post-qdisc tap sees when netem dropped it and the kernel re-sent it: the drop is
    invisible, only the lateness of the (single) captured copy remains."""
    pkts = fx.packets()
    hits = [p for p in pkts if p.haslayer("TCP") and p["IP"].src == fx.client_ip and len(bytes(p["TCP"].payload)) == payload_len]
    assert len(hits) == 1
    hits[0].time = hits[0].time + delay_s
    return pkts


@pytest.mark.parametrize("guards", [0, 1])
def test_hello_timing_on_a_clean_trial(tmp_path: Path, guards: int) -> None:
    """Clean: both bytes leave together, one client-egress delay (here RTT/2) after the SYN-ACK."""
    fx = HandshakeFixture(tail_guards=guards, client_hello_target=1749)
    s = _analyze(fx, tmp_path)
    assert s.hello_head_ns is not None and s.hello_tail_ns is not None
    assert 0 < s.hello_head_ns <= s.hello_tail_ns < s.hello_head_ns + 1_000_000
    row = s.to_row_dict()
    assert (row["hello_head_ns"], row["hello_tail_ns"]) == (s.hello_head_ns, s.hello_tail_ns)


@pytest.mark.parametrize("guards", [0, 1])
def test_hello_timing_flags_a_lost_tail_the_same_way_on_every_arm(tmp_path: Path, guards: int) -> None:
    """The dropped tail never reaches the tap, so its resend is NOT a retransmission at the capture --
    on base it is merely a late in-order frame, on a guard arm an out-of-order one.  Its lateness
    against the clean baseline is the one signal both arms share."""
    fx = HandshakeFixture(tail_guards=guards, client_hello_target=1749)
    clean = _analyze(fx, tmp_path, name="clean.pcap")
    s = PcapAnalyzer(fx.client_ip, fx.server_ip).analyze(_write(_delay_c2s_frame(fx, 301, 0.264), tmp_path / "t.pcap"), fx.server_port)
    tail = next(p for p in s.packets if p.direction == "c2s" and p.payload_len == 301)
    assert not tail.is_retransmit
    assert s.hello_head_ns == clean.hello_head_ns
    assert s.hello_tail_ns is not None and clean.hello_tail_ns is not None
    assert s.hello_tail_ns - clean.hello_tail_ns >= 264_000_000


def test_hello_timing_ignores_a_lost_guard(tmp_path: Path) -> None:
    """Guard-only loss must never enter the tail-loss subset (it does not exist on base)."""
    fx = HandshakeFixture(tail_guards=1, client_hello_target=1749)
    clean = _analyze(fx, tmp_path, name="clean.pcap")
    s = PcapAnalyzer(fx.client_ip, fx.server_ip).analyze(_write(_delay_c2s_frame(fx, 6, 0.05), tmp_path / "t.pcap"), fx.server_port)
    assert (s.hello_head_ns, s.hello_tail_ns) == (clean.hello_head_ns, clean.hello_tail_ns)


def test_hello_timing_one_segment_hello_head_equals_tail(tmp_path: Path) -> None:
    s = _analyze(HandshakeFixture(), tmp_path)
    assert s.client_hello_record_bytes is not None and s.client_hello_record_bytes <= 1448
    assert s.hello_head_ns is not None and s.hello_head_ns == s.hello_tail_ns


@pytest.mark.parametrize(("knobs", "expected"), [
    ({}, 6),  # base: rustls's compat CCS, riding with the Finished
    ({"compat_ccs_early": True}, 6),  # base: the compat CCS on its own, right after the ServerHello
    ({"tail_guards": 1}, 6),
    ({"tail_guards": 2}, 12),
    ({"tail_guards": 1, "guard_repair_after_s2c": 1}, 6),  # timing is irrelevant: the byte stream decides
    ({"tail_guards": 2, "guard_repair_after_s2c": 1}, 12),
    ({"hrr": True}, 0),  # the HRR fixture's second ClientHello follows directly, no CCS
])
def test_ccs_run_after_hello(tmp_path: Path, knobs: dict[str, Any], expected: int) -> None:
    """The CCS run right after the hello in the client's byte stream (DESIGN §13.42), which the
    first-flight attribution skips when it looks for the client's second flight."""
    from pqbench.capture import FrameDecoder, PcapFrameReader, TcpFlowAnalyzer, TlsRecordScanner, ccs_run_after_hello

    fx = HandshakeFixture(client_hello_target=1749, **knobs)
    path = fx.write(tmp_path / "g.pcap")
    with path.open("rb") as fh:
        reader = PcapFrameReader(fh)
        decoder = FrameDecoder(reader.linktype)
        frames = [d for d in (decoder.decode(raw) for raw in reader) if d is not None]
    flow = TcpFlowAnalyzer(fx.client_ip, fx.server_ip, fx.server_port).analyze(frames)
    tls = TlsRecordScanner().summarize(flow)
    assert ccs_run_after_hello(tls.client_records, tls.client_hello_bytes) == expected
    assert ccs_run_after_hello(tls.client_records, None) == 0
