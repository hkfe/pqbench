//! End-to-end test of the built binary over 127.0.0.1 (functional check, not a benchmark).
//!
//! Generates certificates into a temp dir with `gen-certs`, then for every available
//! kex config × cert profile × chain depth: spawns `server --bind 127.0.0.1:0`, parses the
//! `READY ip:port` stderr line, runs `client`, and checks both `TrialResult` JSON documents.
//! Also exercises the failure paths (wrong CA → `tls`/exit 1, accept timeout → exit 3,
//! bad configuration → exit 2 without READY, IP-literal SNI → exit 2, refused connect → `io`,
//! chain/key mismatch and undecodable CA → `config`/exit 2, a stalled peer → `timeout`/exit 3
//! within the budget) and the timing anchors (server `handshake_ns` excludes the ClientHello wait).

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_pqbench-core");
const SNI: &str = "pqbench.local";
/// Must track `result::SCHEMA_VERSION` (an integration test cannot import the bin crate).
const SCHEMA_VERSION: u32 = 4;
/// Linux `TCP_RTO_MIN` = HZ/5; also `net.ipv4.tcp_rto_min_us`'s default.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const DEFAULT_RTO_MIN_US: u32 = 200_000;
/// `rto.rs::DEFAULT_RTO_MIN_US` (2 jiffies at CONFIG_HZ=250).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const LOW_RTO_MIN_US: u32 = 8_000;

fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!(
        "pqbench-loopback-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run_json(args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(BIN).args(args).output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let line = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_else(|| panic!("no stdout for {args:?}; stderr={stderr}"));
    assert_eq!(
        stdout.trim_end().lines().count(),
        1,
        "stdout must be exactly one line: {stdout:?}"
    );
    let v: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("bad json {line}: {e}"));
    (out.status.code().unwrap_or(-1), v, stderr)
}

struct Server {
    child: Child,
    port: u16,
    ready_line: String,
}

fn spawn_server(kex: &str, cert_dir: &Path, timeout_ms: u64) -> Server {
    spawn_server_with(kex, cert_dir, timeout_ms, &[])
}

fn spawn_server_with(kex: &str, cert_dir: &Path, timeout_ms: u64, extra: &[&str]) -> Server {
    let timeout = timeout_ms.to_string();
    let mut args: Vec<&str> = vec![
        "server",
        "--bind",
        "127.0.0.1:0",
        "--kex",
        kex,
        "--cert-dir",
        cert_dir.to_str().unwrap(),
        "--timeout-ms",
        &timeout,
        "--sni",
        SNI,
    ];
    args.extend_from_slice(extra);
    let mut child = Command::new(BIN)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 || line.starts_with("READY ") || Instant::now() > deadline {
            break;
        }
    }
    let ready_line = line.trim_end().to_string();
    let addr = ready_line
        .strip_prefix("READY ")
        .unwrap_or_else(|| panic!("no READY line, got {ready_line:?}"));
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");
    // Drain the rest of stderr in the background so the child can never block on it.
    std::thread::spawn(move || {
        let mut rest = String::new();
        while let Ok(n) = reader.read_line(&mut rest) {
            if n == 0 {
                break;
            }
        }
    });
    Server {
        child,
        port,
        ready_line,
    }
}

fn finish_server(mut server: Server) -> (i32, Value) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if server.child.try_wait().unwrap().is_some() || Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if server.child.try_wait().unwrap().is_none() {
        let _ = server.child.kill();
        panic!("server did not exit");
    }
    let out = server.child.wait_with_output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        stdout.trim_end().lines().count(),
        1,
        "server stdout: {stdout:?}"
    );
    let v: Value = serde_json::from_str(stdout.trim()).unwrap();
    (out.status.code().unwrap_or(-1), v)
}

fn gen_certs(out: &Path) -> Value {
    let (rc, manifest, stderr) = run_json(&["gen-certs", "--out", out.to_str().unwrap()]);
    assert_eq!(rc, 0, "gen-certs failed: {stderr}");
    assert!(out.join("manifest.json").is_file());
    assert_eq!(manifest["root_in_chain"], false);
    manifest
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn assert_success_pair(client: &Value, server: &Value, kex: &str, depth: u64, chain_bytes: u64) {
    for (role, v) in [("client", client), ("server", server)] {
        assert_eq!(v["schema_version"], SCHEMA_VERSION, "{role}");
        assert_eq!(v["role"], role);
        assert_eq!(v["success"], true, "{role}: {v}");
        assert!(v["error"].is_null(), "{role}");
        assert_eq!(v["kex_config"], kex, "{role}");
        assert_eq!(
            v["kex_groups_offered"].as_array().unwrap().len(),
            1,
            "{role}"
        );
        assert_eq!(v["tls_version"], "TLSv1_3", "{role}");
        assert_eq!(v["cipher_suite"], "TLS13_AES_128_GCM_SHA256", "{role}");
        assert_eq!(v["handshake_kind"], "Full", "{role}");
        assert_eq!(v["sni"], SNI, "{role}");
        // Default arm: the control. It records the floor it read but never changed it.
        assert_eq!(v["recovery"]["arm"], "base", "{role}");
        assert!(v["recovery"]["requested_us"].is_null(), "{role}");
        assert!(v["recovery"]["restored_us"].is_null(), "{role}");
        assert!(v["recovery"]["error"].is_null(), "{role}");
        // `TCP_RTO_MIN_US` is Linux-only (DESIGN.md §13.32): off Linux the control arm has
        // nothing to read, and says so with a null rather than a made-up default.
        #[cfg(target_os = "linux")]
        assert_eq!(v["recovery"]["applied_us"], DEFAULT_RTO_MIN_US, "{role}");
        #[cfg(not(target_os = "linux"))]
        assert!(v["recovery"]["applied_us"].is_null(), "{role}");
        assert_eq!(v["transport"], "tcp", "{role}");
        assert_eq!(v["cert_chain_len"], depth, "{role}");
        assert_eq!(u(&v["peer_cert_chain_bytes"]), chain_bytes, "{role}");
        assert!(u(&v["handshake_ns"]) > 0, "{role}");
        assert!(u(&v["total_ns"]) >= u(&v["handshake_ns"]), "{role}");
        assert!(u(&v["client_hello_bytes"]) > 0, "{role}");
        assert!(u(&v["server_flight_bytes"]) > 0, "{role}");
        assert!(
            u(&v["read_calls"]) > 0 && u(&v["write_calls"]) > 0,
            "{role}"
        );
        // The tcp_info block is always present. On Linux every field is populated; off Linux
        // the fields with no faithful equivalent are null and the retransmission counter --
        // the authoritative loss measurement -- is NEVER invented (DESIGN.md §13.32).
        assert!(v.get("tcp_info").is_some(), "{role}");
        #[cfg(target_os = "linux")]
        {
            assert!(v["tcp_info"].is_object(), "{role}");
            assert!(u(&v["tcp_info"]["snd_mss"]) > 0, "{role}");
        }
        #[cfg(not(target_os = "linux"))]
        assert!(
            v["tcp_info"].is_null() || v["tcp_info"]["total_retrans"].is_null(),
            "{role}: a retransmission count off Linux must be absent, not derived"
        );
        assert!(
            v["local_addr"].as_str().unwrap().starts_with("127.0.0.1:"),
            "{role}"
        );
        assert!(
            u(&v["timestamps"]["epoch_start_ns"]) > 1_600_000_000_000_000_000,
            "{role}"
        );
        assert!(u(&v["timestamps"]["handshake_end_ns"]) > 0, "{role}");
        assert!(
            u(&v["timestamps"]["close_ns"]) >= u(&v["timestamps"]["handshake_end_ns"]),
            "{role}"
        );
        assert!(u(&v["pid"]) > 0, "{role}");
        assert_eq!(v["rustls_version"], "0.23.45", "{role}");
        assert_eq!(v["provider_name"], "aws-lc-rs", "{role}");
        assert_eq!(v["provider_version"], "1.18.1", "{role}");
    }
    let expected_group = match kex {
        "classical" => ("X25519", 0x001d),
        "hybrid" => ("X25519MLKEM768", 0x11ec),
        "pq_only" => ("MLKEM768", 0x0201),
        "pq_only_1024" => ("MLKEM1024", 0x0202),
        "pq_only_512" => ("MLKEM512", 0x0200),
        "hybrid_p256" => ("secp256r1MLKEM768", 0x11eb),
        other => panic!("unknown kex {other}"),
    };
    for v in [client, server] {
        assert_eq!(v["kex_group_negotiated"]["name"], expected_group.0);
        assert_eq!(v["kex_group_negotiated"]["codepoint"], expected_group.1);
        assert_eq!(v["kex_groups_offered"][0], expected_group.0);
    }
    // Client-only / server-only fields.
    assert!(u(&client["tcp_connect_ns"]) > 0);
    assert!(server["tcp_connect_ns"].is_null());
    assert!(u(&client["timestamps"]["connect_start_ns"]) > 0);
    assert!(client["timestamps"]["accept_ns"].is_null());
    assert!(u(&server["timestamps"]["ready_ns"]) > 0);
    assert!(u(&server["timestamps"]["accept_ns"]) > 0);
    assert!(server["timestamps"]["connect_start_ns"].is_null());
    // Byte identities across the two sides.
    assert_eq!(
        client["bytes_client_to_server"],
        server["bytes_client_to_server"]
    );
    assert_eq!(
        client["bytes_server_to_client"],
        server["bytes_server_to_client"]
    );
    assert_eq!(client["client_hello_bytes"], server["client_hello_bytes"]);
    assert_eq!(client["server_flight_bytes"], server["server_flight_bytes"]);
    assert_eq!(
        client["server_flight_bytes"],
        client["bytes_server_to_client"]
    );
    assert!(u(&client["client_hello_bytes"]) <= u(&client["bytes_client_to_server"]));
    assert!(u(&client["server_flight_bytes"]) > chain_bytes);
    assert_eq!(client["local_addr"], server["peer_addr"]);
    assert_eq!(client["peer_addr"], server["local_addr"]);
    // close_notify exchange: both sides read and wrote the 24-byte alert record.
    assert!(u(&client["post_handshake_bytes_written"]) > 0);
    assert!(u(&client["post_handshake_bytes_read"]) > 0);
    assert!(u(&server["post_handshake_bytes_read"]) > 0);
    // Syscall shape (CountingStream forwards write_vectored): the whole server flight is ONE
    // writev — the kernel, not the TLS record boundaries, decides the segmentation. A blocking
    // socket completes the writev in full; allow one partial return for the ~15 KB ML-DSA
    // flights only. The client writes the ClientHello, then CCS + Finished together (2), or the
    // CCS alone first when the server flight arrived in several reads (3).
    let flight = u(&server["server_flight_bytes"]);
    let server_writes = u(&server["write_calls"]);
    if flight <= 8192 {
        assert_eq!(server_writes, 1, "server flight of {flight} B: {server}");
    } else {
        assert!(server_writes <= 2, "server flight of {flight} B: {server}");
    }
    let client_writes = u(&client["write_calls"]);
    assert!(
        (2..=3).contains(&client_writes),
        "client write_calls {client_writes}: {client}"
    );
    // Server handshake_ns starts at the first TLS byte READ (return of the first non-empty
    // read), which is at or after the first read() was issued (`first_read_ns`).
    let first_read = u(&server["timestamps"]["first_read_ns"]);
    let hs_end = u(&server["timestamps"]["handshake_end_ns"]);
    assert!(first_read <= hs_end);
    assert!(
        u(&server["handshake_ns"]) <= hs_end - first_read,
        "server handshake_ns anchored before the first read was issued: {server}"
    );
    assert!(u(&server["timestamps"]["accept_ns"]) <= first_read);
}

#[test]
fn list_groups_reports_every_config() {
    let (rc, v, _) = run_json(&["list-groups"]);
    assert_eq!(rc, 0);
    assert_eq!(v["schema_version"], SCHEMA_VERSION);
    assert_eq!(v["provider_name"], "aws-lc-rs");
    let configs = v["configs"].as_array().unwrap();
    assert_eq!(configs.len(), 6);
    let names: Vec<&str> = configs
        .iter()
        .map(|c| c["config_name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "classical",
            "hybrid",
            "pq_only",
            "pq_only_1024",
            "pq_only_512",
            "hybrid_p256"
        ]
    );
    assert!(v["groups"].as_array().unwrap().len() >= 3);
    for g in v["groups"].as_array().unwrap() {
        assert!(g["codepoint_hex"].as_str().unwrap().starts_with("0x"));
    }
    assert_eq!(v["cert_profiles"].as_array().unwrap().len(), 3);
    assert_eq!(v["cert_profiles"][2]["name"], "rsa2048");
    assert_eq!(v["cert_profiles"][0]["name"], "ecdsa_p256");
    assert_eq!(v["cert_profiles"][0]["available"], true);
}

/// TCP payload per segment on a 1500-byte-MTU link with RFC 7323 timestamps: 1500 - 20 (IPv4)
/// - 20 (TCP) - 12 (timestamp option).  A ClientHello above this occupies two segments.
const MSS_AT_MTU_1500: u64 = 1448;

#[test]
fn full_matrix_over_loopback() {
    let dir = scratch("matrix");
    let manifest = gen_certs(&dir);
    let (_, listing, _) = run_json(&["list-groups"]);
    let kexes: Vec<String> = listing["configs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["available"] == true)
        .map(|c| c["config_name"].as_str().unwrap().to_string())
        .collect();
    assert!(kexes.contains(&"classical".to_string()));
    assert!(kexes.contains(&"hybrid".to_string()));

    let mut client_hello: std::collections::HashMap<String, u64> = Default::default();
    let mut cells = 0;
    for (profile, entry) in manifest["profiles"].as_object().unwrap() {
        if entry["available"] != true {
            eprintln!("profile {profile} unavailable: {}", entry["reason"]);
            continue;
        }
        for (depth_str, dinfo) in entry["depths"].as_object().unwrap() {
            let depth: u64 = depth_str.parse().unwrap();
            let chain_bytes = u(&dinfo["chain_der_bytes"]);
            assert_eq!(u(&dinfo["cert_count"]), depth);
            let cert_dir = dir.join(dinfo["dir"].as_str().unwrap());
            for kex in &kexes {
                let server = spawn_server(kex, &cert_dir, 10_000);
                assert!(server.ready_line.starts_with("READY 127.0.0.1:"));
                let connect = format!("127.0.0.1:{}", server.port);
                let ca = cert_dir.join("ca.pem");
                let (rc, client, stderr) = run_json(&[
                    "client",
                    "--connect",
                    &connect,
                    "--kex",
                    kex,
                    "--ca",
                    ca.to_str().unwrap(),
                    "--sni",
                    SNI,
                    "--timeout-ms",
                    "10000",
                ]);
                assert_eq!(
                    rc, 0,
                    "client {kex}/{profile}/depth{depth}: {client} {stderr}"
                );
                let (src, server_json) = finish_server(server);
                assert_eq!(src, 0, "server {kex}/{profile}/depth{depth}: {server_json}");
                assert_success_pair(&client, &server_json, kex, depth, chain_bytes);
                client_hello
                    .entry(kex.clone())
                    .and_modify(|v| {
                        assert_eq!(
                            *v,
                            u(&client["client_hello_bytes"]),
                            "CH size varies within {kex}"
                        )
                    })
                    .or_insert(u(&client["client_hello_bytes"]));
                if profile == "mldsa44" {
                    assert!(u(&client["server_flight_bytes"]) > 4000);
                }
                cells += 1;
            }
        }
    }
    assert!(cells >= 6, "only {cells} cells ran");
    let classical = client_hello["classical"];
    let hybrid = client_hello["hybrid"];
    assert!(
        hybrid > classical + 1000,
        "hybrid CH {hybrid} vs classical {classical}"
    );
    assert!((150..=300).contains(&classical), "classical CH {classical}");
    assert!((1350..=1500).contains(&hybrid), "hybrid CH {hybrid}");
    // DESIGN.md §13.36: the new configs differ from their neighbours by exactly the FIPS 203 /
    // share-size difference -- ML-KEM-512's key is 384 B smaller than ML-KEM-768's (800 vs 1184),
    // and the P-256 hybrid's classical half is 33 B larger than X25519's (65 vs 32).
    if let (Some(&pq512), Some(&pq)) =
        (client_hello.get("pq_only_512"), client_hello.get("pq_only"))
    {
        assert_eq!(
            pq - pq512,
            1184 - 800,
            "pq_only_512 CH {pq512} vs pq_only {pq}"
        );
        assert!(pq512 <= MSS_AT_MTU_1500);
    }
    if let Some(&p256) = client_hello.get("hybrid_p256") {
        assert_eq!(
            p256 - hybrid,
            65 - 32,
            "hybrid_p256 CH {p256} vs hybrid {hybrid}"
        );
    }
    if let Some(&pq) = client_hello.get("pq_only") {
        assert!(pq > classical + 1000 && pq < hybrid, "pq_only CH {pq}");
        // Every ML-KEM-768-sized ClientHello still fits one segment at a 1500-byte MTU.
        assert!(
            pq <= MSS_AT_MTU_1500,
            "pq_only CH {pq} unexpectedly exceeds one MSS"
        );
    }
    // The whole point of `pq_only_1024`: ML-KEM-1024's 1568-byte encapsulation key (FIPS 203,
    // against ML-KEM-768's 1184) pushes the ClientHello PAST one MSS even at Ethernet MTU, so it
    // occupies TWO client-to-server segments where the other three occupy one.  Measured on this
    // machine: 1756 B, i.e. 308 B over the 1448-byte MSS.
    if let Some(&pq1024) = client_hello.get("pq_only_1024") {
        assert!(
            pq1024 > MSS_AT_MTU_1500,
            "pq_only_1024 CH {pq1024} does not exceed one 1448-byte MSS -- the packet-boundary \
             experiment depends on it crossing"
        );
        assert!(
            (1700..=1820).contains(&pq1024),
            "pq_only_1024 CH {pq1024} outside the expected 1756 B +- 60 B"
        );
        assert!(
            pq1024 > hybrid + 300,
            "pq_only_1024 CH {pq1024} vs hybrid {hybrid}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wrong_ca_is_a_tls_failure_with_exit_1() {
    let dir = scratch("wrongca");
    gen_certs(&dir);
    let server_dir = dir.join("ecdsa_p256/depth1");
    let other_ca = dir.join("ecdsa_p256/depth2/ca.pem"); // a different root
    let server = spawn_server("classical", &server_dir, 10_000);
    let connect = format!("127.0.0.1:{}", server.port);
    let (rc, client, _) = run_json(&[
        "client",
        "--connect",
        &connect,
        "--kex",
        "classical",
        "--ca",
        other_ca.to_str().unwrap(),
        "--sni",
        SNI,
    ]);
    assert_eq!(rc, 1, "{client}");
    assert_eq!(client["success"], false);
    assert_eq!(client["error"]["kind"], "tls");
    assert!(u(&client["tcp_connect_ns"]) > 0);
    assert!(
        u(&client["client_hello_bytes"]) > 0,
        "reached fields are kept"
    );
    assert!(
        client["handshake_ns"].is_null(),
        "unreached fields are null"
    );
    let (src, server_json) = finish_server(server);
    assert_eq!(src, 1, "{server_json}");
    assert_eq!(server_json["success"], false);
    assert_eq!(server_json["error"]["kind"], "tls");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn accept_timeout_is_exit_3_after_ready() {
    let dir = scratch("timeout");
    let (rc, _, _) = run_json(&[
        "gen-certs",
        "--out",
        dir.to_str().unwrap(),
        "--profiles",
        "ecdsa_p256",
        "--depths",
        "1",
    ]);
    assert_eq!(rc, 0);
    let server = spawn_server("hybrid", &dir.join("ecdsa_p256/depth1"), 300);
    assert!(server.ready_line.starts_with("READY 127.0.0.1:"));
    let (src, v) = finish_server(server);
    assert_eq!(src, 3, "{v}");
    assert_eq!(v["error"]["kind"], "timeout");
    assert_eq!(v["role"], "server");
    assert!(u(&v["timestamps"]["ready_ns"]) > 0);
    // Nothing past the accept wait was reached: all of it must be null (DESIGN §2.5 rule).
    assert!(v["timestamps"]["accept_ns"].is_null(), "{v}");
    assert!(v["timestamps"]["first_read_ns"].is_null(), "{v}");
    assert!(v["timestamps"]["handshake_end_ns"].is_null(), "{v}");
    assert!(v["handshake_ns"].is_null(), "{v}");
    assert!(v["total_ns"].is_null(), "{v}");
    assert!(v["peer_addr"].is_null(), "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_config_is_exit_2_without_ready() {
    let dir = scratch("badcfg");
    let out = Command::new(BIN)
        .args([
            "server",
            "--bind",
            "127.0.0.1:0",
            "--kex",
            "classical",
            "--cert-dir",
            dir.join("does-not-exist").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("READY"), "{stderr}");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"]["kind"], "config");
    assert_eq!(v["success"], false);
    assert_eq!(v["role"], "server");

    // IP-literal SNI is rejected before connecting.
    let (rc, v, _) = run_json(&[
        "client",
        "--connect",
        "127.0.0.1:1",
        "--kex",
        "classical",
        "--ca",
        "/nonexistent/ca.pem",
        "--sni",
        "10.0.0.2",
    ]);
    assert_eq!(rc, 2);
    assert_eq!(v["error"]["kind"], "config");

    // clap rejects the kebab spelling.
    let out = Command::new(BIN)
        .args([
            "client",
            "--connect",
            "127.0.0.1:1",
            "--kex",
            "pq-only",
            "--ca",
            "x",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Configuration-phase rustls errors are configuration errors (exit 2, kind `config`, no READY),
/// not `tls`/exit 1 trial failures — otherwise a bad certificate directory would burn through
/// the whole sweep as per-trial failures instead of aborting after three of them.
#[test]
fn chain_key_mismatch_and_bad_ca_der_are_config_exit_2() {
    let dir = scratch("cfgtls");
    let (rc, _, _) = run_json(&[
        "gen-certs",
        "--out",
        dir.to_str().unwrap(),
        "--profiles",
        "ecdsa_p256",
        "--depths",
        "1,2",
    ]);
    assert_eq!(rc, 0);
    // chain.pem of depth1 with the leaf.key of depth2: rustls `with_single_cert` -> KeyMismatch.
    let mixed = dir.join("mixed");
    std::fs::create_dir_all(&mixed).unwrap();
    std::fs::copy(
        dir.join("ecdsa_p256/depth1/chain.pem"),
        mixed.join("chain.pem"),
    )
    .unwrap();
    std::fs::copy(
        dir.join("ecdsa_p256/depth2/leaf.key"),
        mixed.join("leaf.key"),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args([
            "server",
            "--bind",
            "127.0.0.1:0",
            "--kex",
            "classical",
            "--cert-dir",
            mixed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(2), "{v} {stderr}");
    assert!(!stderr.contains("READY"), "{stderr}");
    assert_eq!(v["success"], false);
    assert_eq!(v["error"]["kind"], "config", "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("KeyMismatch"),
        "{v}"
    );
    assert_eq!(v["transport"], "tcp");

    // A well-formed PEM block whose body is not certificate DER: unreadable CA -> config.
    let bad_ca = dir.join("bad-ca.pem");
    std::fs::write(
        &bad_ca,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let (rc, v, _) = run_json(&[
        "client",
        "--connect",
        "127.0.0.1:1",
        "--kex",
        "classical",
        "--ca",
        bad_ca.to_str().unwrap(),
    ]);
    assert_eq!(rc, 2, "{v}");
    assert_eq!(v["error"]["kind"], "config", "{v}");
    assert!(v["tcp_connect_ns"].is_null(), "never connected: {v}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A peer that makes partial progress and then stalls must fail with `timeout` (exit 3) within
/// `--timeout-ms` (+ process start-up), not within ~2× of it: the socket timeouts are re-armed
/// to the remaining budget before every read/write beneath rustls' `complete_io`.
#[test]
fn stalled_peer_times_out_within_the_budget() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let dir = scratch("stall");
    let (rc, _, _) = run_json(&[
        "gen-certs",
        "--out",
        dir.to_str().unwrap(),
        "--profiles",
        "ecdsa_p256",
        "--depths",
        "1",
    ]);
    assert_eq!(rc, 0);
    let cert_dir = dir.join("ecdsa_p256/depth1");
    const BUDGET_MS: u64 = 1000;
    // Old behaviour: the 5 header bytes at 700 ms re-started a full ~1000 ms socket timeout,
    // so the process lived ~1.7 s. Now: ~1.0 s.
    const PARTIAL_AT_MS: u64 = 700;
    let bound = Duration::from_millis(BUDGET_MS + 400);

    // --- client side: a fake server sends 5 bytes of a record header late, then stalls.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let fake_server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).unwrap(); // the ClientHello
        std::thread::sleep(Duration::from_millis(PARTIAL_AT_MS));
        let _ = s.write_all(&[0x16, 0x03, 0x03, 0x00, 0x7a]);
        // Hold the connection open past the client's budget, then let it go.
        std::thread::sleep(Duration::from_millis(BUDGET_MS + 300));
        n
    });
    let t = Instant::now();
    let (rc, v, stderr) = run_json(&[
        "client",
        "--connect",
        &addr.to_string(),
        "--kex",
        "classical",
        "--ca",
        cert_dir.join("ca.pem").to_str().unwrap(),
        "--timeout-ms",
        &BUDGET_MS.to_string(),
    ]);
    let elapsed = t.elapsed();
    assert_eq!(rc, 3, "{v} {stderr}");
    assert_eq!(v["error"]["kind"], "timeout", "{v}");
    assert!(
        elapsed >= Duration::from_millis(PARTIAL_AT_MS),
        "{elapsed:?}: gave up before the stall"
    );
    assert!(elapsed < bound, "client overran the budget: {elapsed:?}");
    assert!(u(&v["client_hello_bytes"]) > 0, "reached fields kept: {v}");
    assert_eq!(u(&v["bytes_server_to_client"]), 5, "{v}");
    assert!(v["handshake_ns"].is_null(), "{v}");
    assert!(fake_server.join().unwrap() > 0);

    // --- server side: a fake client sends 5 bytes of a ClientHello header late, then stalls.
    let server = spawn_server("classical", &cert_dir, BUDGET_MS);
    let t = Instant::now();
    let mut c = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    std::thread::sleep(Duration::from_millis(PARTIAL_AT_MS));
    c.write_all(&[0x16, 0x03, 0x01, 0x00, 0xf0]).unwrap();
    let (src, v) = finish_server(server);
    let elapsed = t.elapsed();
    assert_eq!(src, 3, "{v}");
    assert_eq!(v["error"]["kind"], "timeout", "{v}");
    assert!(
        elapsed >= Duration::from_millis(PARTIAL_AT_MS),
        "{elapsed:?}"
    );
    assert!(elapsed < bound, "server overran the budget: {elapsed:?}");
    assert!(u(&v["timestamps"]["accept_ns"]) > 0, "{v}");
    assert_eq!(u(&v["bytes_client_to_server"]), 5, "{v}");
    assert!(v["handshake_ns"].is_null(), "{v}");
    drop(c);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The server `handshake_ns` starts at the first TLS byte READ, so the wait for the ClientHello
/// (RTO-scale under loss) is in `total_ns` but not in `handshake_ns`. A TCP relay that holds the
/// client's first chunk for 300 ms makes the two anchors ~300 ms apart.
#[test]
fn server_handshake_ns_excludes_the_client_hello_wait() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};

    let dir = scratch("relay");
    let (rc, _, _) = run_json(&[
        "gen-certs",
        "--out",
        dir.to_str().unwrap(),
        "--profiles",
        "ecdsa_p256",
        "--depths",
        "1",
    ]);
    assert_eq!(rc, 0);
    let cert_dir = dir.join("ecdsa_p256/depth1");
    const HOLD_MS: u64 = 300;

    let server = spawn_server("classical", &cert_dir, 10_000);
    let upstream = format!("127.0.0.1:{}", server.port);
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let relay_thread = std::thread::spawn(move || {
        let (mut down, _) = relay.accept().unwrap();
        let mut up = TcpStream::connect(&upstream).unwrap();
        let mut down_w = down.try_clone().unwrap();
        let mut up_r = up.try_clone().unwrap();
        let c2s = std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            let mut first = true;
            loop {
                match down.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if first {
                            std::thread::sleep(Duration::from_millis(HOLD_MS));
                            first = false;
                        }
                        if up.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = up.shutdown(Shutdown::Write);
        });
        let s2c = std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            loop {
                match up_r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if down_w.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = down_w.shutdown(Shutdown::Write);
        });
        c2s.join().unwrap();
        s2c.join().unwrap();
    });

    let (rc, client, stderr) = run_json(&[
        "client",
        "--connect",
        &relay_addr.to_string(),
        "--kex",
        "classical",
        "--ca",
        cert_dir.join("ca.pem").to_str().unwrap(),
        "--sni",
        SNI,
        "--timeout-ms",
        "10000",
    ]);
    assert_eq!(rc, 0, "{client} {stderr}");
    let (src, server_json) = finish_server(server);
    relay_thread.join().unwrap();
    assert_eq!(src, 0, "{server_json}");

    let hold = HOLD_MS * 1_000_000;
    // Client: the ClientHello left at first_write; the reply came back >= 300 ms later.
    assert!(u(&client["handshake_ns"]) > hold, "{client}");
    // Server: accept happened when the relay connected, the ClientHello arrived >= 300 ms later.
    let s_total = u(&server_json["total_ns"]);
    let s_hs = u(&server_json["handshake_ns"]);
    assert!(s_total > hold, "server total_ns {s_total}: {server_json}");
    assert!(
        s_hs < 100_000_000,
        "server handshake_ns {s_hs} includes the ClientHello wait: {server_json}"
    );
    assert!(s_total - s_hs >= hold, "{server_json}");
    // first_read_ns keeps its "call issued" meaning: right after accept, long before the data.
    let accept = u(&server_json["timestamps"]["accept_ns"]);
    let first_read = u(&server_json["timestamps"]["first_read_ns"]);
    let hs_end = u(&server_json["timestamps"]["handshake_end_ns"]);
    assert!(
        first_read >= accept && first_read - accept < 50_000_000,
        "{server_json}"
    );
    assert!(hs_end - first_read > hold, "{server_json}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refused_connect_is_io_exit_1() {
    let dir = scratch("refused");
    let (rc, _, _) = run_json(&[
        "gen-certs",
        "--out",
        dir.to_str().unwrap(),
        "--profiles",
        "ecdsa_p256",
        "--depths",
        "1",
    ]);
    assert_eq!(rc, 0);
    // Bind-then-drop to find a port that is (almost certainly) closed.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (rc, v, _) = run_json(&[
        "client",
        "--connect",
        &format!("127.0.0.1:{port}"),
        "--kex",
        "classical",
        "--ca",
        dir.join("ecdsa_p256/depth1/ca.pem").to_str().unwrap(),
        "--timeout-ms",
        "2000",
    ]);
    assert_eq!(rc, 1, "{v}");
    assert_eq!(v["error"]["kind"], "io");
    assert!(v["tcp_connect_ns"].is_null());
    assert!(u(&v["timestamps"]["connect_start_ns"]) > 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gen_certs_reuses_without_force_and_records_manifest() {
    let dir = scratch("reuse");
    let m1 = gen_certs(&dir);
    let key_before = std::fs::read(dir.join("mldsa44/depth1/leaf.key")).unwrap();
    let m2 = gen_certs(&dir);
    assert_eq!(
        m2["profiles"]["mldsa44"]["depths"]["1"]["regenerated"],
        false
    );
    assert_eq!(
        m1["profiles"]["mldsa44"]["depths"]["1"]["chain_der_bytes"],
        m2["profiles"]["mldsa44"]["depths"]["1"]["chain_der_bytes"]
    );
    assert_eq!(
        std::fs::read(dir.join("mldsa44/depth1/leaf.key")).unwrap(),
        key_before
    );
    let (rc, m3, _) = run_json(&["gen-certs", "--out", dir.to_str().unwrap(), "--force"]);
    assert_eq!(rc, 0);
    assert_eq!(
        m3["profiles"]["mldsa44"]["depths"]["1"]["regenerated"],
        true
    );
    assert_ne!(
        std::fs::read(dir.join("mldsa44/depth1/leaf.key")).unwrap(),
        key_before
    );
    assert_eq!(
        m3["profiles"]["ecdsa_p256"]["signature_algorithm"],
        "ECDSA_P256_SHA256"
    );
    assert_eq!(
        m3["profiles"]["mldsa44"]["signature_algorithm"],
        "ML_DSA_44"
    );
    assert_eq!(m3["rcgen_version"], "0.14.10");
    // bad depth → exit 2
    let (rc, v, _) = run_json(&["gen-certs", "--out", dir.to_str().unwrap(), "--depths", "9"]);
    assert_eq!(rc, 2);
    assert_eq!(v["error"]["kind"], "config");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Both recovery arms run a real handshake, and the JSON proves which floor the sockets used.
///
/// This is the end-to-end proof of the intervention: `rto_low` lowers `TCP_RTO_MIN_US` on BOTH
/// the connected and the accepted socket before the first TLS byte, the readback confirms the
/// kernel took it, and `restored_us` confirms the default is back before the connection is used
/// for anything else. `base` must be untouched.
/// Linux only: `TCP_RTO_MIN_US` exists nowhere else, so off Linux there is no `rto_low` arm to
/// exercise (DESIGN.md §13.32) — `an_impossible_rto_floor_fails_the_trial` covers what the
/// other platforms do instead, which is refuse the arm.
#[cfg(target_os = "linux")]
#[test]
fn both_recovery_arms_handshake_over_loopback() {
    let dir = scratch("arms");
    gen_certs(&dir);
    let cert_dir = dir.join("ecdsa_p256").join("depth1");
    let ca = cert_dir.join("ca.pem");
    let low = LOW_RTO_MIN_US.to_string();

    for arm in ["base", "rto_low"] {
        let server = spawn_server_with(
            "classical",
            &cert_dir,
            10_000,
            &["--recovery-arm", arm, "--rto-min-us", &low],
        );
        let connect = format!("127.0.0.1:{}", server.port);
        let (rc, client, stderr) = run_json(&[
            "client",
            "--connect",
            &connect,
            "--kex",
            "classical",
            "--ca",
            ca.to_str().unwrap(),
            "--sni",
            SNI,
            "--timeout-ms",
            "10000",
            "--recovery-arm",
            arm,
            "--rto-min-us",
            &low,
        ]);
        assert_eq!(rc, 0, "client failed on arm {arm}: {client} {stderr}");
        let (srv_rc, server_json) = finish_server(server);
        assert_eq!(srv_rc, 0, "server failed on arm {arm}: {server_json}");

        for (role, v) in [("client", &client), ("server", &server_json)] {
            let rec = &v["recovery"];
            assert_eq!(v["success"], true, "{role} {arm}: {v}");
            assert_eq!(rec["arm"], arm, "{role}");
            assert!(rec["error"].is_null(), "{role} {arm}: {rec}");
            // Both arms record the kernel default they found.
            assert_eq!(rec["default_us"], DEFAULT_RTO_MIN_US, "{role} {arm}");
            if arm == "base" {
                assert!(rec["requested_us"].is_null(), "{role}");
                assert_eq!(rec["applied_us"], DEFAULT_RTO_MIN_US, "{role}");
                assert!(rec["restored_us"].is_null(), "{role}: base never restores");
            } else {
                assert_eq!(rec["requested_us"], LOW_RTO_MIN_US, "{role}");
                // the value the handshake ACTUALLY ran with, read back off the socket
                assert_eq!(rec["applied_us"], LOW_RTO_MIN_US, "{role}");
                // and the default is back before the close
                assert_eq!(rec["restored_us"], DEFAULT_RTO_MIN_US, "{role}");
            }
            // The floor must be in place BEFORE the SYN exchange, or it barely moves the RTO.
            assert_eq!(
                rec["late_set"], false,
                "{role} {arm}: floor installed too late"
            );

            // Safety instrumentation must be present (not merely absent-and-assumed-zero), and a
            // lossless loopback handshake must show no retransmission of any kind.
            let info = &v["tcp_info"];
            assert_eq!(info["dsack_dups"], 0, "{role} {arm}: spurious retransmit");
            assert_eq!(info["total_rto"], 0, "{role} {arm}");
            assert_eq!(info["total_rto_time_ms"], 0, "{role} {arm}");
            assert_eq!(info["total_retrans"], 0, "{role} {arm}");

            // THE evidence that the arm changed TCP and not just a socket option: the effective
            // retransmission timeout the handshake ended with.
            let rto_us = u(&info["rto_us"]);
            if arm == "base" {
                assert!(
                    rto_us >= 200_000,
                    "{role}: the control must keep the 200 ms floor, got {rto_us} us"
                );
            } else {
                assert!(
                    rto_us < 50_000,
                    "{role}: rto_low must actually lower the RTO, got {rto_us} us"
                );
            }
        }
    }
}

/// A floor the kernel refuses must FAIL the trial (exit 2, `config`), never silently degrade to
/// the default: an `rto_low` row that actually ran at 200 ms would poison the comparison.
///
/// This holds on every platform: off Linux the option does not exist at all, so EVERY `rto_low`
/// floor is impossible and the trial fails the same way (DESIGN.md §13.32).
#[test]
fn an_impossible_rto_floor_fails_the_trial() {
    let dir = scratch("armbad");
    gen_certs(&dir);
    let cert_dir = dir.join("ecdsa_p256").join("depth1");
    let ca = cert_dir.join("ca.pem");

    // The server installs its floor on the LISTENER, before READY: an impossible floor is a
    // configuration error that exits 2 with no READY line and never accepts a connection.
    // 1 us rounds to a single jiffy, below the kernel's two-jiffy minimum -> EINVAL.
    let (rc, server, _) = run_json(&[
        "server",
        "--bind",
        "127.0.0.1:0",
        "--kex",
        "classical",
        "--cert-dir",
        cert_dir.to_str().unwrap(),
        "--timeout-ms",
        "5000",
        "--recovery-arm",
        "rto_low",
        "--rto-min-us",
        "1",
    ]);
    assert_eq!(rc, 2, "an unusable floor must be a config error: {server}");
    assert_eq!(server["success"], false);
    assert_eq!(server["error"]["kind"], "config");
    assert!(
        server["error"]["message"]
            .as_str()
            .unwrap()
            .contains("rto_low"),
        "{server}"
    );

    // The client fails the same way, against a server that is perfectly healthy.
    let good = spawn_server_with("classical", &cert_dir, 5_000, &["--recovery-arm", "base"]);
    let connect = format!("127.0.0.1:{}", good.port);
    let (rc, client, _) = run_json(&[
        "client",
        "--connect",
        &connect,
        "--kex",
        "classical",
        "--ca",
        ca.to_str().unwrap(),
        "--sni",
        SNI,
        "--timeout-ms",
        "5000",
        "--recovery-arm",
        "rto_low",
        "--rto-min-us",
        "1",
    ]);
    assert_eq!(rc, 2, "an unusable floor must be a config error: {client}");
    assert_eq!(client["error"]["kind"], "config");
    assert_eq!(client["recovery"]["arm"], "rto_low");
    assert!(client["recovery"]["applied_us"].is_null());
    // the client never connected, so the server times out waiting -- that is exit 3, not a crash
    let (srv_rc, _) = finish_server(good);
    assert_eq!(srv_rc, 3);
}

/// DESIGN.md §13.33: `--client-hello-extra N` grows the ClientHello by exactly N bytes for every
/// key exchange, the handshake still succeeds, and no ALPN protocol is negotiated.
#[test]
fn client_hello_extra_pads_by_exactly_n_bytes() {
    let dir = scratch("chpad");
    let manifest = gen_certs(&dir);
    let entry = &manifest["profiles"]["ecdsa_p256"]["depths"]["1"];
    let cert_dir = dir.join(entry["dir"].as_str().unwrap());
    let ca = cert_dir.join("ca.pem");
    for kex in ["classical", "hybrid", "pq_only"] {
        let mut sizes = Vec::new();
        for extra in ["0", "333"] {
            let server = spawn_server(kex, &cert_dir, 10_000);
            let connect = format!("127.0.0.1:{}", server.port);
            let (rc, client, stderr) = run_json(&[
                "client",
                "--connect",
                &connect,
                "--kex",
                kex,
                "--ca",
                ca.to_str().unwrap(),
                "--sni",
                SNI,
                "--timeout-ms",
                "10000",
                "--client-hello-extra",
                extra,
            ]);
            assert_eq!(rc, 0, "{kex} extra {extra}: {client} {stderr}");
            let (src, server_json) = finish_server(server);
            assert_eq!(src, 0, "{kex} extra {extra}: {server_json}");
            assert_eq!(
                client["client_hello_bytes"],
                server_json["client_hello_bytes"]
            );
            sizes.push(u(&client["client_hello_bytes"]));
        }
        assert_eq!(sizes[1] - sizes[0], 333, "{kex}: {sizes:?}");
    }
}

fn handshake_json(kex: &str, cert_dir: &Path, extra: &[&str]) -> (Value, Value) {
    let server = spawn_server(kex, cert_dir, 10_000);
    let connect = format!("127.0.0.1:{}", server.port);
    let ca = cert_dir.join("ca.pem");
    let mut args = vec![
        "client",
        "--connect",
        &connect,
        "--kex",
        kex,
        "--ca",
        ca.to_str().unwrap(),
        "--sni",
        SNI,
        "--timeout-ms",
        "10000",
    ];
    args.extend_from_slice(extra);
    let (rc, client, stderr) = run_json(&args);
    assert_eq!(rc, 0, "{kex} {extra:?}: {client} {stderr}");
    let (src, server_json) = finish_server(server);
    assert_eq!(src, 0, "{kex} {extra:?}: {server_json}");
    (client, server_json)
}

/// DESIGN.md §13.37: `--fallback-x25519` gives Chrome's key-share layout. For the hybrid, rustls
/// adds the hybrid's X25519 half as a second share (36 B entry) plus X25519 in supported_groups
/// (2 B) = +38 B, and the hybrid is still what is negotiated. Classical is unchanged.
#[test]
fn fallback_x25519_sends_chromes_second_share() {
    let dir = scratch("fallback");
    let manifest = gen_certs(&dir);
    let cert_dir = dir.join(
        manifest["profiles"]["ecdsa_p256"]["depths"]["1"]["dir"]
            .as_str()
            .unwrap(),
    );
    let (plain, _) = handshake_json("hybrid", &cert_dir, &[]);
    let (chrome, server) = handshake_json("hybrid", &cert_dir, &["--fallback-x25519"]);
    assert_eq!(
        u(&chrome["client_hello_bytes"]) - u(&plain["client_hello_bytes"]),
        38
    );
    assert_eq!(
        chrome["kex_groups_offered"],
        serde_json::json!(["X25519MLKEM768", "X25519"])
    );
    assert_eq!(chrome["kex_group_negotiated"]["codepoint"], 0x11ec);
    assert_eq!(server["kex_group_negotiated"]["codepoint"], 0x11ec);
    let (c0, _) = handshake_json("classical", &cert_dir, &[]);
    let (c1, _) = handshake_json("classical", &cert_dir, &["--fallback-x25519"]);
    assert_eq!(c0["client_hello_bytes"], c1["client_hello_bytes"]);
}

/// DESIGN.md §13.37: an RSA-2048 leaf + intermediate chain handshakes, and the server sends two
/// certificates that are larger than the ECDSA ones.
#[test]
fn rsa2048_chain_handshakes() {
    let dir = scratch("rsa");
    let manifest = gen_certs(&dir);
    let rsa = &manifest["profiles"]["rsa2048"];
    assert_eq!(rsa["available"], true, "{rsa}");
    let rsa_dir = dir.join(rsa["depths"]["2"]["dir"].as_str().unwrap());
    let ecdsa_dir = dir.join(
        manifest["profiles"]["ecdsa_p256"]["depths"]["2"]["dir"]
            .as_str()
            .unwrap(),
    );
    let (client, _) = handshake_json("hybrid", &rsa_dir, &[]);
    let (ecdsa, _) = handshake_json("hybrid", &ecdsa_dir, &[]);
    assert_eq!(u(&client["cert_chain_len"]), 2);
    assert!(
        u(&client["server_flight_bytes"]) > u(&ecdsa["server_flight_bytes"]) + 800,
        "{client}"
    );
}

/// DESIGN.md §13.39: the TLP-only floor arms. Over loopback (no loss) both handshake like `base`;
/// the client installs the floor after connect() and restores it on the first server bytes, the
/// server does so only on `tlp_floor_cs`, holding it until the client's Finished is read. Every
/// value is read back into the JSON. The floor exists on Linux only (DESIGN §13.32); elsewhere the
/// arm must fail loudly as a configuration error, exactly like `rto_low`.
#[test]
fn tlp_floor_arms_handshake_over_loopback() {
    let dir = scratch("tlpfloor");
    let manifest = gen_certs(&dir);
    let cert_dir = dir.join(
        manifest["profiles"]["ecdsa_p256"]["depths"]["1"]["dir"]
            .as_str()
            .unwrap(),
    );
    let (base, base_srv) = handshake_json("hybrid", &cert_dir, &[]);
    assert!(base["tlp_floor"].is_null() && base_srv["tlp_floor"].is_null());
    for arm in ["tlp_floor_c", "tlp_floor_cs"] {
        let server = spawn_server_with("hybrid", &cert_dir, 10_000, &["--recovery-arm", arm]);
        let connect = format!("127.0.0.1:{}", server.port);
        let ca = cert_dir.join("ca.pem");
        let args = vec![
            "client",
            "--connect",
            &connect,
            "--kex",
            "hybrid",
            "--ca",
            ca.to_str().unwrap(),
            "--sni",
            SNI,
            "--timeout-ms",
            "10000",
            "--recovery-arm",
            arm,
        ];
        let (rc, client, stderr) = run_json(&args);
        if !cfg!(target_os = "linux") {
            assert_eq!(
                rc, 2,
                "{arm}: off Linux the floor must fail as config: {client}"
            );
            assert_eq!(client["error"]["kind"], "config", "{client}");
            drop(finish_server(server));
            continue;
        }
        assert_eq!(rc, 0, "{arm}: {client} {stderr}");
        let (src, srv) = finish_server(server);
        assert_eq!(src, 0, "{arm}: server {srv}");
        assert_eq!(client["recovery"]["arm"], arm);
        assert_eq!(srv["recovery"]["arm"], arm);
        // the client: floor read back low at set, back at the default at restore, before any
        // write after the ClientHello flight
        let r = &client["recovery"];
        assert_eq!(u(&r["applied_us"]), 8_000, "{r}");
        assert_eq!(u(&r["restored_us"]), u(&r["default_us"]), "{r}");
        assert_eq!(r["late_set"], false, "late by design, not a fallback: {r}");
        let f = &client["tlp_floor"];
        assert_eq!(u(&f["floor_before_restore_us"]), 8_000, "{f}");
        assert_eq!(f["restore_trigger"], "first_server_bytes", "{f}");
        assert!(
            u(&f["restore_ns"]) >= u(&client["timestamps"]["first_write_ns"]),
            "{f}"
        );
        // decoupling: the RTO the SYN exchange seeded is untouched (~200 ms + RTT, not ~8 ms)
        assert!(u(&f["at_restore"]["rto_us"]) >= 200_000, "{f}");
        assert!(u(&f["at_set"]["rto_us"]) >= 200_000, "{f}");
        // the server: untouched on tlp_floor_c, its own late floor on tlp_floor_cs
        if arm == "tlp_floor_c" {
            assert!(srv["tlp_floor"].is_null(), "{srv}");
            assert!(srv["recovery"]["requested_us"].is_null(), "{srv}");
            assert!(srv["recovery"]["restored_us"].is_null(), "{srv}");
        } else {
            let sf = &srv["tlp_floor"];
            assert_eq!(u(&srv["recovery"]["applied_us"]), 8_000, "{srv}");
            assert_eq!(
                u(&srv["recovery"]["restored_us"]),
                u(&srv["recovery"]["default_us"])
            );
            assert_eq!(sf["restore_trigger"], "client_flight", "{sf}");
            assert_eq!(
                u(&sf["at_restore"]["unacked"]),
                0,
                "flight fully ACKed: {sf}"
            );
        }
        // same bytes as base: the arm changes no TLS byte
        assert_eq!(
            client["bytes_client_to_server"],
            base["bytes_client_to_server"]
        );
        assert_eq!(client["client_hello_bytes"], base["client_hello_bytes"]);
    }
}

/// DESIGN.md §13.42: the tail-guard arms (alone and combined with every other arm) handshake over loopback; the client records the guard it
/// sent, rustls's own compatibility CCS is suppressed (so a rustls server, which accepts at most two
/// CCS records, survives `guard_ccs_x2`), `client_hello_bytes` still means the ClientHello, and the
/// stream grows by exactly 0 (`guard_ccs`: the CCS only moves) or 6 bytes (`guard_ccs_x2`).
/// The browser-size hybrid hello (Chrome layout + padding) is the configuration the arm targets.
#[test]
fn tail_guard_arms_handshake_over_loopback() {
    let dir = scratch("guard");
    let manifest = gen_certs(&dir);
    let cert_dir = dir.join(
        manifest["profiles"]["ecdsa_p256"]["depths"]["1"]["dir"]
            .as_str()
            .unwrap(),
    );
    let browser = ["--fallback-x25519", "--client-hello-extra", "300"];
    let (base, _) = handshake_json("hybrid", &cert_dir, &browser);
    assert!(base["tail_guard"].is_null(), "base sends no guard: {base}");
    let base_c2s = u(&base["bytes_client_to_server"]);

    // The guard alone, and combined with each other arm. `ack_hold` is a tc tag (both processes
    // run the control's socket path), so it runs everywhere; the RTO floors and TCP_QUICKACK exist
    // on Linux only (DESIGN §13.32), so those combinations run there.
    let mut arms = vec!["tail_guard", "tail_guard_ack_hold"];
    if cfg!(target_os = "linux") {
        arms.extend([
            "tail_guard_rto_low",
            "tail_guard_tlp_floor_c",
            "tail_guard_tlp_floor_cs",
            "tail_guard_delack_srv",
        ]);
    }
    for arm in arms {
        for (variant, records) in [("guard_ccs", 1u64), ("guard_ccs_x2", 2)] {
            let server = spawn_server_with("hybrid", &cert_dir, 10_000, &["--recovery-arm", arm]);
            let connect = format!("127.0.0.1:{}", server.port);
            let ca = cert_dir.join("ca.pem");
            let mut args = vec![
                "client",
                "--connect",
                &connect,
                "--kex",
                "hybrid",
                "--ca",
                ca.to_str().unwrap(),
                "--sni",
                SNI,
                "--timeout-ms",
                "10000",
                "--recovery-arm",
                arm,
                "--tail-guard-variant",
                variant,
            ];
            args.extend_from_slice(&browser);
            let (rc, client, stderr) = run_json(&args);
            assert_eq!(rc, 0, "{arm}/{variant}: {client} {stderr}");
            let (src, server_json) = finish_server(server);
            assert_eq!(src, 0, "{arm}/{variant}: server {server_json}");
            assert_eq!(server_json["success"], true);
            assert!(server_json["tail_guard"].is_null(), "server sends no guard");
            assert_eq!(client["recovery"]["arm"], arm);
            assert_eq!(server_json["recovery"]["arm"], arm);

            let g = &client["tail_guard"];
            assert_eq!(g["variant"], variant, "{g}");
            assert_eq!(u(&g["records_sent"]), records, "{g}");
            assert_eq!(u(&g["bytes_sent"]), 6 * records, "{g}");
            assert_eq!(
                u(&g["compat_ccs_suppressed"]),
                1,
                "rustls's CCS dropped: {g}"
            );
            assert!(g["error"].is_null(), "{g}");
            // MSG_EOR is the separation guarantee; it exists (and is required) on Linux only.
            assert_eq!(g["eor"], cfg!(target_os = "linux"), "{g}");
            assert_eq!(u(&g["eor_requested_writes"]), 1 + records, "{g}");

            // the hello itself is unchanged by the arm, on both sides of the record layer
            assert_eq!(client["client_hello_bytes"], base["client_hello_bytes"]);
            assert_eq!(g["client_hello_bytes"], base["client_hello_bytes"]);
            // guard_ccs moves the one CCS; guard_ccs_x2 adds one more
            assert_eq!(
                u(&client["bytes_client_to_server"]),
                base_c2s + 6 * (records - 1),
                "{arm}/{variant}"
            );
            assert_eq!(
                client["bytes_client_to_server"], server_json["bytes_client_to_server"],
                "both peers count the same stream"
            );
            assert_eq!(
                client["tcp_info"]["total_retrans"],
                base["tcp_info"]["total_retrans"]
            );
            // the other component ran as on its own arm
            if arm.contains("tlp_floor") {
                let f = &client["tlp_floor"];
                assert_eq!(f["restore_trigger"], "first_server_bytes", "{arm}: {f}");
                assert_eq!(u(&f["floor_before_restore_us"]), 8_000, "{arm}: {f}");
            } else {
                assert!(client["tlp_floor"].is_null(), "{arm}: {client}");
            }
            if arm == "tail_guard_tlp_floor_cs" {
                let sf = &server_json["tlp_floor"];
                assert_eq!(sf["restore_trigger"], "client_flight", "{sf}");
            } else {
                assert!(server_json["tlp_floor"].is_null(), "{arm}: {server_json}");
            }
            if arm == "tail_guard_rto_low" {
                assert_eq!(u(&client["recovery"]["applied_us"]), 8_000);
                assert_eq!(u(&server_json["recovery"]["applied_us"]), 8_000);
            }
            assert_eq!(
                server_json["recovery"]["delack"].is_null(),
                arm != "tail_guard_delack_srv",
                "{arm}: {server_json}"
            );
        }
    }
}

/// DESIGN.md §13.47: the `srv_trailer` arm. The server writes exactly one 1-byte 0.5-RTT record
/// (23 B of TLS) after its first flight, with MSG_EOR on the flight and trailer writes; the client
/// (on `base`) completes as usual. On `base` the server reports no trailer block at all.
#[test]
fn srv_trailer_arm_sends_one_trailer_record() {
    let dir = scratch("srvtrailer");
    let manifest = gen_certs(&dir);
    let cert_dir = dir.join(
        manifest["profiles"]["rsa2048"]["depths"]["2"]["dir"]
            .as_str()
            .unwrap(),
    );
    for arm in ["base", "srv_trailer"] {
        let server = spawn_server_with("hybrid", &cert_dir, 10_000, &["--recovery-arm", arm]);
        let connect = format!("127.0.0.1:{}", server.port);
        let ca = cert_dir.join("ca.pem");
        let (rc, client, stderr) = run_json(&[
            "client",
            "--connect",
            &connect,
            "--kex",
            "hybrid",
            "--ca",
            ca.to_str().unwrap(),
            "--sni",
            SNI,
            "--timeout-ms",
            "10000",
        ]);
        assert_eq!(rc, 0, "{arm}: {client} {stderr}");
        let (src, server_json) = finish_server(server);
        assert_eq!(src, 0, "{arm}: {server_json}");
        assert_eq!(server_json["recovery"]["arm"], arm);
        assert!(client["recovery"].get("srv_trailer").is_none());
        let trailer = &server_json["recovery"]["srv_trailer"];
        if arm == "base" {
            assert!(trailer.is_null(), "{server_json}");
        } else {
            assert_eq!(u(&trailer["records_sent"]), 1, "{server_json}");
            assert_eq!(u(&trailer["bytes_sent"]), 23, "{server_json}");
            let requested = u(&trailer["eor_requested_writes"]);
            assert!(requested >= 2, "{server_json}");
            if cfg!(target_os = "linux") {
                assert_eq!(u(&trailer["eor_writes"]), requested, "{server_json}");
            }
        }
    }
}
