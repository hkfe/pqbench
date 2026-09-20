"""Integration: the REAL ``pqbench-core`` binary driven through ``TrialRunner`` over 127.0.0.1.

Namespaces are disabled (``LoopbackEnvironment``: empty exec prefixes) and packet capture is off, so
no root is needed. This is a *functional* check of the Rust <-> Python contract (DESIGN.md §2.5 /
§8.2), never a benchmark (SPEC §2 forbids benchmarking over loopback). Every test skips when the
release binary or the certificate fixtures are absent (``core_binary_or_skip`` / ``certs_or_skip``).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqbench.commands import SubprocessRunner
from pqbench.profiles import KEX_CODEPOINTS, KEX_GROUP_NAMES, CertProfile, KexConfig, NetworkProfile, TrialConfig
from pqbench.runner import LoopbackEnvironment, TrialOutcome, TrialRunner

TIMEOUT_S = 15.0


@pytest.fixture(scope="module")
def available(core_binary_or_skip: Path, certs_or_skip: Path) -> tuple[list[str], list[str]]:
    """(available kex config names, available cert profile names) from the real binary + manifest."""
    listing = SubprocessRunner().run([str(core_binary_or_skip), "list-groups"], check=True, timeout=30)
    groups = json.loads(listing.stdout.strip().splitlines()[-1])
    kex = [c["config_name"] for c in groups["configs"] if c["available"]]
    manifest = json.loads((certs_or_skip / "manifest.json").read_text())
    certs = [name for name, entry in manifest["profiles"].items() if entry.get("available")]
    assert kex, "list-groups reports no available kex config"
    assert "ecdsa_p256" in certs
    return kex, certs


def _config(kex: str, cert: str = "ecdsa_p256", depth: int = 1) -> TrialConfig:
    return TrialConfig(
        profile=NetworkProfile(latency_ms=0.0),
        kex_config=KexConfig(kex),
        cert_profile=CertProfile(cert),
        chain_depth=depth,
        repetition_index=0,
        is_warmup=False,
        capture_packets=False,
    )


def _run(tmp_path: Path, core: Path, certs: Path, config: TrialConfig) -> TrialOutcome:
    runner = TrialRunner(SubprocessRunner(), LoopbackEnvironment(), core, certs, tmp_path / "pcaps", timeout_s=TIMEOUT_S)
    return runner.run(config, capture_packets=False, trial_index=0, configured_rtt_ms=None)


def _assert_successful(outcome: TrialOutcome, kex: str) -> None:
    assert outcome.success is True, (outcome.error_kind, outcome.error_message, outcome.server_stderr[-500:])
    assert outcome.error_kind is None and outcome.error_message is None
    assert outcome.client_exit_code == 0 and outcome.server_exit_code == 0
    assert outcome.capture is None and outcome.capture_stats is None and outcome.pcap_path is None
    assert outcome.capture_anomalies == ()
    assert outcome.server_port is not None and outcome.server_port > 0
    assert outcome.client_port is not None and outcome.client_port > 0
    assert outcome.wall_clock_ns > 0 and outcome.started_at.endswith("Z")

    client, server = outcome.client, outcome.server
    assert client is not None and server is not None
    assert client.role == "client" and server.role == "server"
    assert client.success and server.success
    assert client.kex_config == kex == server.kex_config
    expected_group = KEX_GROUP_NAMES[KexConfig(kex)]
    assert client.kex_groups_offered == (expected_group,)
    assert client.kex_group_name == expected_group == server.kex_group_name
    assert client.kex_codepoint == KEX_CODEPOINTS[KexConfig(kex)] == server.kex_codepoint
    assert client.tls_version == "TLSv1_3" and client.handshake_kind == "Full" == server.handshake_kind
    assert client.cipher_suite == "TLS13_AES_128_GCM_SHA256"
    assert client.transport == "tcp" and client.sni == "pqbench.local"

    # Timing fields (client-side is the authority; server has no tcp_connect_ns by design).
    assert client.tcp_connect_ns is not None and client.tcp_connect_ns > 0
    assert client.handshake_ns is not None and client.handshake_ns > 0
    assert client.total_ns is not None and client.total_ns >= client.handshake_ns
    assert server.tcp_connect_ns is None
    assert server.handshake_ns is not None and server.handshake_ns > 0
    assert server.total_ns is not None and server.total_ns > 0
    ts = client.timestamps
    assert ts["epoch_start_ns"] and ts["connect_start_ns"] is not None and ts["handshake_end_ns"] is not None
    assert ts["first_write_ns"] is not None and ts["first_write_ns"] <= ts["handshake_end_ns"]

    # Byte fields populated and identical on both sides of the wire.
    for name in ("bytes_client_to_server", "bytes_server_to_client", "client_hello_bytes", "server_flight_bytes"):
        c, s = getattr(client, name), getattr(server, name)
        assert c is not None and c > 0, name
        assert c == s, (name, c, s)
    assert client.client_hello_bytes is not None and client.bytes_client_to_server >= client.client_hello_bytes
    assert client.server_flight_bytes == client.bytes_server_to_client
    assert client.peer_cert_chain_bytes is not None and client.peer_cert_chain_bytes > 0
    assert client.peer_cert_chain_bytes == server.peer_cert_chain_bytes
    assert client.cert_chain_len == server.cert_chain_len
    assert client.read_calls > 0 and client.write_calls > 0
    assert client.local_port == outcome.client_port


def test_every_available_kex_config_handshakes(
    tmp_path: Path, core_binary_or_skip: Path, certs_or_skip: Path, available: tuple[list[str], list[str]]
) -> None:
    kex_names, _ = available
    outcomes: dict[str, TrialOutcome] = {}
    for kex in kex_names:
        outcome = _run(tmp_path / kex, core_binary_or_skip, certs_or_skip, _config(kex))
        _assert_successful(outcome, kex)
        outcomes[kex] = outcome
    # Known sizes over ecdsa_p256 depth 1 (DESIGN §3.6): a PQ key share is > 1 KB larger than X25519.
    if "classical" in outcomes and "hybrid" in outcomes:
        classical = outcomes["classical"].client
        hybrid = outcomes["hybrid"].client
        assert classical is not None and hybrid is not None
        assert classical.client_hello_bytes is not None and hybrid.client_hello_bytes is not None
        assert 150 <= classical.client_hello_bytes <= 300
        assert hybrid.client_hello_bytes > classical.client_hello_bytes + 1000


def test_mldsa44_chain_when_available(
    tmp_path: Path, core_binary_or_skip: Path, certs_or_skip: Path, available: tuple[list[str], list[str]]
) -> None:
    kex_names, certs = available
    if "mldsa44" not in certs:
        pytest.skip("mldsa44 certificates not available in fixtures/certs/manifest.json")
    kex = "hybrid" if "hybrid" in kex_names else kex_names[0]
    ecdsa = _run(tmp_path / "ecdsa", core_binary_or_skip, certs_or_skip, _config(kex, "ecdsa_p256"))
    mldsa = _run(tmp_path / "mldsa", core_binary_or_skip, certs_or_skip, _config(kex, "mldsa44"))
    _assert_successful(ecdsa, kex)
    _assert_successful(mldsa, kex)
    assert ecdsa.client is not None and mldsa.client is not None
    # Same ClientHello (size is a function of the kex group only), much bigger server flight.
    assert mldsa.client.client_hello_bytes == ecdsa.client.client_hello_bytes
    assert mldsa.client.server_flight_bytes is not None and ecdsa.client.server_flight_bytes is not None
    assert mldsa.client.server_flight_bytes > ecdsa.client.server_flight_bytes + 3000
    assert mldsa.client.peer_cert_chain_bytes is not None and mldsa.client.peer_cert_chain_bytes > 3500


def test_chain_depth_grows_server_flight(
    tmp_path: Path, core_binary_or_skip: Path, certs_or_skip: Path, available: tuple[list[str], list[str]]
) -> None:
    kex_names, _ = available
    kex = kex_names[0]
    flights: list[int] = []
    for depth in (1, 2, 3):
        cert_dir = certs_or_skip / "ecdsa_p256" / f"depth{depth}"
        if not (cert_dir / "chain.pem").is_file():
            pytest.skip(f"{cert_dir} not generated")
        outcome = _run(tmp_path / f"d{depth}", core_binary_or_skip, certs_or_skip, _config(kex, depth=depth))
        _assert_successful(outcome, kex)
        assert outcome.client is not None and outcome.client.cert_chain_len == depth
        assert outcome.client.server_flight_bytes is not None
        flights.append(outcome.client.server_flight_bytes)
    assert flights == sorted(flights) and flights[0] < flights[2]


def test_wrong_ca_is_a_tls_failure_not_an_exception(
    tmp_path: Path, core_binary_or_skip: Path, certs_or_skip: Path, available: tuple[list[str], list[str]]
) -> None:
    """A mismatched CA (depth-2 root vs depth-1 leaf) surfaces as success=False / error_kind 'tls'."""
    kex_names, _ = available
    wrong_root = tmp_path / "wrong-root"
    for depth in (1, 2):
        (wrong_root / "ecdsa_p256" / f"depth{depth}").mkdir(parents=True)
    src1 = certs_or_skip / "ecdsa_p256" / "depth1"
    src2 = certs_or_skip / "ecdsa_p256" / "depth2"
    dst = wrong_root / "ecdsa_p256" / "depth1"
    for name in ("chain.pem", "leaf.pem", "leaf.key"):
        (dst / name).write_bytes((src1 / name).read_bytes())
    (dst / "ca.pem").write_bytes((src2 / "ca.pem").read_bytes())
    outcome = _run(tmp_path, core_binary_or_skip, wrong_root, _config(kex_names[0]))
    assert outcome.success is False
    assert outcome.error_kind == "tls", (outcome.error_kind, outcome.error_message)
    assert outcome.client is not None and outcome.client.success is False
    assert outcome.client_exit_code == 1
