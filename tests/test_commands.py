"""Tests for pqbench.commands: the CommandRunner protocol, FakeRunner/FakeProcess, RecordingRunner, SubprocessRunner."""

from __future__ import annotations

import signal
import subprocess
import sys

import pytest

from pqbench import PqbenchError
from pqbench.commands import (
    CommandError,
    CommandRunner,
    CommandTimeout,
    CompletedCommand,
    FakeProcess,
    FakeResponse,
    FakeRunner,
    ProcessHandle,
    RecordingRunner,
    SubprocessRunner,
)

# --------------------------------------------------------------------------------------
# CompletedCommand / errors
# --------------------------------------------------------------------------------------


def test_completed_command_ok_property() -> None:
    assert CompletedCommand(("true",), 0, "", "", 0.0).ok is True
    assert CompletedCommand(("false",), 1, "", "", 0.0).ok is False


def test_command_error_attributes_and_hierarchy() -> None:
    err = CommandError(["ip", "link"], 2, "out", "RTNETLINK answers: Operation not permitted")
    assert isinstance(err, PqbenchError)
    assert err.argv == ("ip", "link")
    assert err.returncode == 2
    assert err.stdout == "out"
    assert "Operation not permitted" in err.stderr
    assert "exited with code 2" in str(err)
    assert "Operation not permitted" in str(err)


def test_command_timeout_attributes() -> None:
    err = CommandTimeout(("ping",), 3.5, "partial", "")
    assert isinstance(err, PqbenchError)
    assert err.argv == ("ping",)
    assert err.timeout == 3.5
    assert err.stdout == "partial"
    assert "3.5" in str(err)


# --------------------------------------------------------------------------------------
# FakeRunner.run
# --------------------------------------------------------------------------------------


def test_fake_runner_records_every_call_in_order() -> None:
    runner = FakeRunner()
    runner.run(["ip", "netns", "add", "ns_a"])
    runner.popen(["tcpdump", "-i", "veth-c"])
    runner.run(("tc", "qdisc", "show"))
    assert runner.calls == [("ip", "netns", "add", "ns_a"), ("tcpdump", "-i", "veth-c"), ("tc", "qdisc", "show")]
    assert runner.run_calls == [("ip", "netns", "add", "ns_a"), ("tc", "qdisc", "show")]
    assert runner.popen_calls == [("tcpdump", "-i", "veth-c")]


def test_fake_runner_default_response_is_success() -> None:
    runner = FakeRunner()
    result = runner.run(["anything"])
    assert result.ok
    assert result.argv == ("anything",)
    assert result.stdout == "" and result.stderr == ""


def test_fake_runner_default_none_raises_for_unexpected_command() -> None:
    runner = FakeRunner(default=None)
    runner.expect(["ip"], FakeResponse())
    runner.run(["ip", "link"])
    with pytest.raises(AssertionError, match="unexpected command"):
        runner.run(["tc", "qdisc"])


def test_fake_runner_prefix_matching_first_match_wins() -> None:
    runner = FakeRunner()
    runner.expect(["ip", "-n", "ns_client"], FakeResponse(stdout="client"))
    runner.expect(["ip", "-n", "ns_server"], FakeResponse(stdout="server"))
    runner.expect(["ip"], FakeResponse(stdout="generic"))
    assert runner.run(["ip", "-n", "ns_client", "link", "show"]).stdout == "client"
    assert runner.run(["ip", "-n", "ns_server", "link", "show"]).stdout == "server"
    assert runner.run(["ip", "netns", "list"]).stdout == "generic"
    # a prefix longer than the argv never matches
    assert runner.run(["tc"]).stdout == ""


def test_fake_runner_callable_matcher() -> None:
    runner = FakeRunner()
    runner.expect(lambda argv: argv[-1].endswith(".pcap"), FakeResponse(stdout="pcap!"))
    assert runner.run(["tcpdump", "-w", "/tmp/x.pcap"]).stdout == "pcap!"
    assert runner.run(["tcpdump", "-w", "/tmp/x.txt"]).stdout == ""


def test_fake_runner_expect_contains_requires_all_tokens() -> None:
    runner = FakeRunner()
    runner.expect_contains("ethtool", "-k", response=FakeResponse(stdout="features"))
    assert runner.run(["ip", "netns", "exec", "ns_client", "ethtool", "-k", "veth-c"]).stdout == "features"
    assert runner.run(["ip", "netns", "exec", "ns_client", "ethtool", "-K", "veth-c"]).stdout == ""


def test_fake_runner_times_limits_consumption_then_falls_through() -> None:
    runner = FakeRunner()
    runner.expect(["tc", "show"], FakeResponse(stdout="netem"), times=2)
    runner.expect(["tc", "show"], FakeResponse(stdout="noqueue"))
    assert [runner.run(["tc", "show"]).stdout for _ in range(4)] == ["netem", "netem", "noqueue", "noqueue"]


def test_fake_runner_check_true_raises_command_error() -> None:
    runner = FakeRunner()
    runner.expect(["false"], FakeResponse(returncode=1, stderr="boom"))
    result = runner.run(["false"])  # check defaults to False
    assert result.returncode == 1 and result.stderr == "boom"
    with pytest.raises(CommandError) as excinfo:
        runner.run(["false"], check=True)
    assert excinfo.value.returncode == 1
    assert excinfo.value.stderr == "boom"


def test_fake_runner_raise_timeout() -> None:
    runner = FakeRunner()
    runner.expect(["ping"], FakeResponse(raise_timeout=True, stdout="partial"))
    with pytest.raises(CommandTimeout) as excinfo:
        runner.run(["ping", "10.0.0.2"], timeout=7.0)
    assert excinfo.value.timeout == 7.0
    assert excinfo.value.stdout == "partial"
    assert runner.calls == [("ping", "10.0.0.2")]


def test_fake_runner_capture_false_returns_empty_output() -> None:
    runner = FakeRunner()
    runner.expect(["echo"], FakeResponse(stdout="hello", stderr="warn", delay_s=0.25))
    result = runner.run(["echo"], capture=False)
    assert result.stdout == "" and result.stderr == ""
    assert result.duration_s == 0.25
    assert runner.run(["echo"]).stdout == "hello"


def test_fake_runner_coerces_argv_items_to_str() -> None:
    runner = FakeRunner()
    result = runner.run(["tc", 5, 2.5])  # type: ignore[list-item]
    assert result.argv == ("tc", "5", "2.5")


def test_fake_runner_assert_helpers() -> None:
    runner = FakeRunner()
    runner.run(["ip", "netns", "add", "a"])
    runner.run(["ip", "netns", "add", "b"])
    assert runner.assert_called(["ip", "netns", "add"]) == ("ip", "netns", "add", "a")
    assert runner.calls_matching(["ip", "netns"]) == [("ip", "netns", "add", "a"), ("ip", "netns", "add", "b")]
    runner.assert_not_called(["tc"])
    with pytest.raises(AssertionError):
        runner.assert_called(["tc"])
    with pytest.raises(AssertionError):
        runner.assert_not_called(["ip"])


def test_fake_runner_satisfies_protocol() -> None:
    assert isinstance(FakeRunner(), CommandRunner)
    assert isinstance(SubprocessRunner(), CommandRunner)
    assert isinstance(RecordingRunner(FakeRunner()), CommandRunner)


# --------------------------------------------------------------------------------------
# FakeRunner.popen / FakeProcess
# --------------------------------------------------------------------------------------


def test_fake_process_pids_unique_from_40000_and_recorded() -> None:
    runner = FakeRunner()
    p1 = runner.popen(["a"])
    p2 = runner.popen(["b"])
    assert (p1.pid, p2.pid) == (40000, 40001)
    assert runner.processes == [p1, p2]
    assert p1.args == ("a",)
    assert isinstance(p1, ProcessHandle)


def test_fake_process_streams_from_response() -> None:
    runner = FakeRunner()
    runner.expect(
        ["tcpdump"],
        FakeResponse(
            stderr_lines=("tcpdump: listening on veth-c, link-type EN10MB (Ethernet), snapshot length 262144 bytes",),
            stdout_text='{"ok": true}\n',
        ),
    )
    proc = runner.popen(["tcpdump", "-i", "veth-c"])
    assert proc.stderr is not None and proc.stdout is not None
    assert proc.stderr.readline() == "tcpdump: listening on veth-c, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
    assert proc.stderr.readline() == ""
    assert proc.stdout.read() == '{"ok": true}\n'


def test_fake_process_empty_stderr_lines_is_empty_stream() -> None:
    proc = FakeRunner().popen(["x"])
    assert proc.stderr is not None
    assert proc.stderr.read() == ""


def test_fake_process_devnull_streams_when_not_piped() -> None:
    proc = FakeRunner().popen(["x"], stdout=False, stderr=False)
    assert proc.stdout is None and proc.stderr is None


def test_fake_process_exits_immediately_by_default() -> None:
    runner = FakeRunner()
    runner.expect(["srv"], FakeResponse(returncode=3))
    proc = runner.popen(["srv"])
    assert proc.poll() == 3
    assert proc.returncode == 3
    assert proc.wait(timeout=0.01) == 3


def test_fake_process_never_exits_until_signalled() -> None:
    runner = FakeRunner()
    runner.expect(["tcpdump"], FakeResponse(exit_after_s=None))
    proc = runner.popen(["tcpdump"])
    assert proc.poll() is None
    assert proc.returncode is None
    with pytest.raises(subprocess.TimeoutExpired):
        proc.wait(timeout=5.0)  # returns immediately in the fake, never sleeps 5 s
    proc.send_signal(signal.SIGINT)
    assert proc.signals == [signal.SIGINT]
    assert proc.poll() == -signal.SIGINT
    assert proc.wait(timeout=1.0) == -signal.SIGINT


def test_fake_process_terminate_and_kill_record_signals() -> None:
    runner = FakeRunner()
    runner.expect(["srv"], FakeResponse(exit_after_s=None))
    proc = runner.popen(["srv"])
    proc.terminate()
    assert proc.returncode == -signal.SIGTERM
    proc.kill()  # after exit: still recorded, returncode unchanged (like a no-op os.kill)
    assert proc.signals == [signal.SIGTERM, signal.SIGKILL]
    assert proc.returncode == -signal.SIGTERM


def test_fake_process_nonzero_response_returncode_survives_signal() -> None:
    runner = FakeRunner()
    runner.expect(["srv"], FakeResponse(returncode=2, exit_after_s=None))
    proc = runner.popen(["srv"])
    proc.kill()
    assert proc.returncode == 2


def test_fake_process_explicit_signal_returncode() -> None:
    runner = FakeRunner()
    runner.expect(["tcpdump"], FakeResponse(exit_after_s=None, signal_returncode=0))
    proc = runner.popen(["tcpdump"])
    proc.send_signal(signal.SIGINT)
    assert proc.returncode == 0


def test_fake_process_exit_after_positive_delay() -> None:
    runner = FakeRunner()
    runner.expect(["slow"], FakeResponse(returncode=0, exit_after_s=0.05))
    proc = runner.popen(["slow"])
    assert proc.poll() is None
    with pytest.raises(subprocess.TimeoutExpired):
        proc.wait(timeout=0.001)
    assert proc.wait(timeout=2.0) == 0
    assert proc.poll() == 0


def test_fake_process_standalone_construction() -> None:
    proc = FakeProcess(1234, ["x", "y"], stdout_text="o", stderr_lines=["e1", "e2"], returncode=0)
    assert proc.pid == 1234 and proc.args == ("x", "y")
    assert proc.stderr is not None and proc.stderr.read() == "e1\ne2\n"


# --------------------------------------------------------------------------------------
# RecordingRunner
# --------------------------------------------------------------------------------------


def test_recording_runner_delegates_and_records() -> None:
    inner = FakeRunner()
    inner.expect(["ip"], FakeResponse(stdout="inner-out"))
    inner.expect(["srv"], FakeResponse(stdout_text="json\n"))
    rec = RecordingRunner(inner)
    result = rec.run(["ip", "-V"], check=True, timeout=1.0)
    proc = rec.popen(["srv", "--bind"], stdout=True, stderr=False)
    assert result.stdout == "inner-out"
    assert proc.stdout is not None and proc.stdout.read() == "json\n"
    assert rec.calls == [("ip", "-V"), ("srv", "--bind")]
    assert rec.run_calls == [("ip", "-V")]
    assert rec.popen_calls == [("srv", "--bind")]
    assert inner.calls == rec.calls
    assert rec.inner is inner


# --------------------------------------------------------------------------------------
# SubprocessRunner (real processes via the current interpreter; no root)
# --------------------------------------------------------------------------------------


def test_subprocess_runner_run_captures_output_and_duration() -> None:
    runner = SubprocessRunner()
    result = runner.run([sys.executable, "-c", "import sys; print('hello'); print('warn', file=sys.stderr)"])
    assert result.ok
    assert result.returncode == 0
    assert result.stdout == "hello\n"
    assert result.stderr == "warn\n"
    assert result.duration_s >= 0
    assert result.argv[0] == sys.executable


def test_subprocess_runner_check_raises_command_error() -> None:
    runner = SubprocessRunner()
    argv = [sys.executable, "-c", "import sys; print('bad', file=sys.stderr); sys.exit(3)"]
    result = runner.run(argv)
    assert result.returncode == 3 and result.stderr == "bad\n"
    with pytest.raises(CommandError) as excinfo:
        runner.run(argv, check=True)
    assert excinfo.value.returncode == 3
    assert excinfo.value.stderr == "bad\n"


def test_subprocess_runner_input_and_env() -> None:
    runner = SubprocessRunner()
    result = runner.run(
        [sys.executable, "-c", "import os, sys; print(sys.stdin.read().upper() + os.environ['PQB_X'])"],
        input="abc",
        env={"PQB_X": "-env", "PATH": "/usr/bin:/bin"},
    )
    assert result.stdout == "ABC-env\n"


def test_subprocess_runner_capture_false_returns_empty_strings() -> None:
    runner = SubprocessRunner()
    result = runner.run([sys.executable, "-c", "pass"], capture=False)
    assert result.ok and result.stdout == "" and result.stderr == ""


def test_subprocess_runner_timeout_kills_and_raises() -> None:
    runner = SubprocessRunner()
    with pytest.raises(CommandTimeout) as excinfo:
        runner.run([sys.executable, "-c", "import time, sys; print('x', flush=True); time.sleep(30)"], timeout=0.5)
    assert excinfo.value.timeout == 0.5
    assert excinfo.value.stdout == "x\n"


def test_subprocess_runner_missing_binary_is_reported_not_raised_as_oserror() -> None:
    runner = SubprocessRunner()
    result = runner.run(["/nonexistent/pqbench-binary-xyz", "--version"])
    assert result.returncode == 127
    assert "pqbench-binary-xyz" in result.stderr
    with pytest.raises(CommandError) as excinfo:
        runner.run(["/nonexistent/pqbench-binary-xyz"], check=True)
    assert excinfo.value.returncode == 127
    with pytest.raises(CommandError):
        runner.popen(["/nonexistent/pqbench-binary-xyz"])


def test_subprocess_runner_popen_pipes_are_text_and_line_readable() -> None:
    runner = SubprocessRunner()
    proc = runner.popen(
        [
            sys.executable,
            "-c",
            "import sys; print('READY 127.0.0.1:4242', file=sys.stderr, flush=True); print('{\"ok\":true}'); sys.exit(0)",
        ]
    )
    assert isinstance(proc, ProcessHandle)
    assert proc.stderr is not None and proc.stdout is not None
    assert proc.stderr.readline() == "READY 127.0.0.1:4242\n"
    assert proc.wait(timeout=10) == 0
    assert proc.stdout.read() == '{"ok":true}\n'
    assert proc.returncode == 0


def test_subprocess_runner_popen_devnull_when_not_piped() -> None:
    runner = SubprocessRunner()
    proc = runner.popen([sys.executable, "-c", "print('x')"], stdout=False, stderr=False)
    assert proc.stdout is None and proc.stderr is None
    assert proc.wait(timeout=10) == 0


def test_subprocess_runner_popen_new_session_and_signal() -> None:
    import os

    runner = SubprocessRunner()
    proc = runner.popen([sys.executable, "-c", "import os, sys, time; print(os.getpgid(0), flush=True); time.sleep(30)"])
    assert proc.stdout is not None
    pgid = int(proc.stdout.readline())
    assert pgid == proc.pid  # start_new_session=True makes the child its own group leader
    assert pgid != os.getpgid(0)
    proc.terminate()
    assert proc.wait(timeout=10) == -signal.SIGTERM
