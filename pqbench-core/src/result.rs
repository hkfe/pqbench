//! `TrialResult`: the one JSON line every `server` / `client` invocation prints
//! (DESIGN.md §2.5). Both roles emit the identical shape; unmeasured fields are `null`.

use crate::config::KeyExchangeConfig;
use crate::error::PqbenchError;
use crate::rto::RecoveryInfo;
use crate::tail_guard::GuardInfo;
use crate::tcpinfo::TcpInfoSummary;
use crate::tlp_floor::FloorInfo;

/// Version strings baked in by `build.rs` from `Cargo.lock`.
pub const RUSTLS_VERSION: &str = env!("PQBENCH_RUSTLS_VERSION");
/// aws-lc-rs version (the crypto provider).
pub const PROVIDER_VERSION: &str = env!("PQBENCH_AWS_LC_RS_VERSION");
/// rcgen version used by `gen-certs`.
pub const RCGEN_VERSION: &str = env!("PQBENCH_RCGEN_VERSION");
/// This crate's version.
pub const PQBENCH_CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
/// JSON schema version of `TrialResult`, `list-groups` and `manifest.json`.
///
/// History: 1 = initial schema; 2 = the comparative recovery arm — `recovery`
/// (`crate::rto::RecoveryInfo`: the arm plus every `TCP_RTO_MIN_US` value read back off the
/// socket) and four new `tcp_info` counters (`dsack_dups`, `total_rto`, `total_rto_time_ms`,
/// `total_rto_recoveries`) without which a lower RTO floor cannot be told apart from a lower
/// floor that merely manufactures spurious retransmissions; 3 = the TLP-only floor — `tlp_floor`
/// (`crate::tlp_floor::FloorInfo`: the kernel timer state at set and at restore, the floor read
/// back just before the restore, when and why it was restored; `null` on every process that
/// installed no late floor) and the `tlp_floor_c` / `tlp_floor_cs` values of `recovery.arm` (the
/// `ack_hold` / `delack_srv` arms of DESIGN.md §13.40 added only optional keys and kept 3); 4 = the
/// tail guard (DESIGN.md §13.42) — `tail_guard` (`crate::tail_guard::GuardInfo`: guard records /
/// bytes written, the `MSG_EOR` read-back and rustls's suppressed compatibility CCS; `null` on the
/// server and on every arm without a guard) and the `tail_guard` / `tail_guard_<arm>` values of
/// `recovery.arm`.
pub const SCHEMA_VERSION: u32 = 4;

/// The key-exchange group the two peers agreed on.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct NegotiatedGroup {
    /// IANA / rustls name, e.g. `X25519MLKEM768`.
    pub name: String,
    /// TLS codepoint, e.g. `0x11ec` = 4588.
    pub codepoint: u16,
}

/// `{kind, message}` of a failed trial (`kind` ∈ DESIGN.md §2.6).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct ErrorInfo {
    pub kind: String,
    pub message: String,
}

/// Event offsets in nanoseconds from the process `t0` (`Instant`), plus the wall-clock
/// unix time of `t0` so pcap timestamps can be aligned.
#[derive(Clone, Copy, Debug, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Timestamps {
    pub epoch_start_ns: u64,
    pub ready_ns: Option<u64>,
    pub accept_ns: Option<u64>,
    pub connect_start_ns: Option<u64>,
    pub connect_end_ns: Option<u64>,
    pub first_write_ns: Option<u64>,
    pub first_read_ns: Option<u64>,
    pub handshake_end_ns: Option<u64>,
    pub close_ns: Option<u64>,
}

/// Which side produced the result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Server,
}

/// One handshake, fully instrumented. See DESIGN.md §2.5 for the meaning of every key.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct TrialResult {
    pub schema_version: u32,
    pub role: Role,
    pub success: bool,
    pub error: Option<ErrorInfo>,
    pub kex_config: KeyExchangeConfig,
    pub kex_groups_offered: Vec<String>,
    pub kex_group_negotiated: Option<NegotiatedGroup>,
    pub tls_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub handshake_kind: Option<String>,
    pub sni: String,
    pub local_addr: Option<String>,
    pub peer_addr: Option<String>,
    pub tcp_connect_ns: Option<u64>,
    pub handshake_ns: Option<u64>,
    pub total_ns: Option<u64>,
    pub bytes_client_to_server: Option<u64>,
    pub bytes_server_to_client: Option<u64>,
    pub client_hello_bytes: Option<u64>,
    pub server_flight_bytes: Option<u64>,
    pub peer_cert_chain_bytes: Option<u64>,
    pub cert_chain_len: Option<u32>,
    pub read_calls: u64,
    pub write_calls: u64,
    pub post_handshake_bytes_read: u64,
    pub post_handshake_bytes_written: u64,
    pub tcp_info: Option<TcpInfoSummary>,
    /// Which recovery arm ran and what the socket's RTO floor actually was (schema v2).
    pub recovery: RecoveryInfo,
    /// The late, flight-scoped floor of the `tlp_floor_*` arms (schema v3); `None` on every
    /// process that installed none (both peers on other arms, the server on `tlp_floor_c`).
    pub tlp_floor: Option<FloorInfo>,
    /// What the tail guard did (schema v4); `None` on the server and on arms without a guard.
    pub tail_guard: Option<GuardInfo>,
    pub timestamps: Timestamps,
    pub transport: String,
    pub rustls_version: String,
    pub provider_name: String,
    pub provider_version: String,
    pub pqbench_core_version: String,
    pub pid: u32,
}

impl TrialResult {
    /// A result with every measured field `None`, `success=false`, `error=None`,
    /// counters 0, and the version / pid / sni / transport fields filled in.
    pub fn empty(
        role: Role,
        kex: KeyExchangeConfig,
        sni: &str,
        transport: &str,
        epoch_start_ns: u64,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            role,
            success: false,
            error: None,
            kex_config: kex,
            kex_groups_offered: Vec::new(),
            kex_group_negotiated: None,
            tls_version: None,
            cipher_suite: None,
            handshake_kind: None,
            sni: sni.to_string(),
            local_addr: None,
            peer_addr: None,
            tcp_connect_ns: None,
            handshake_ns: None,
            total_ns: None,
            bytes_client_to_server: None,
            bytes_server_to_client: None,
            client_hello_bytes: None,
            server_flight_bytes: None,
            peer_cert_chain_bytes: None,
            cert_chain_len: None,
            read_calls: 0,
            write_calls: 0,
            post_handshake_bytes_read: 0,
            post_handshake_bytes_written: 0,
            tcp_info: None,
            recovery: RecoveryInfo::base(),
            tlp_floor: None,
            tail_guard: None,
            timestamps: Timestamps {
                epoch_start_ns,
                ..Timestamps::default()
            },
            transport: transport.to_string(),
            rustls_version: RUSTLS_VERSION.to_string(),
            provider_name: crate::config::PROVIDER_NAME.to_string(),
            provider_version: PROVIDER_VERSION.to_string(),
            pqbench_core_version: PQBENCH_CORE_VERSION.to_string(),
            pid: std::process::id(),
        }
    }

    /// Mark the result failed with `err`; every field measured so far is kept.
    pub fn fail(mut self, err: &PqbenchError) -> Self {
        self.success = false;
        self.error = Some(err.info());
        self
    }

    /// Serialise to one JSON line (trailing `\n`).
    pub fn to_json_line(&self) -> Result<String, serde_json::Error> {
        let mut s = serde_json::to_string(self)?;
        s.push('\n');
        Ok(s)
    }

    /// Exit code for this result: 0 when successful, otherwise derived from `error.kind`
    /// (`timeout` 3, `config` 2, else 1).
    pub fn exit_code(&self) -> i32 {
        if self.success {
            0
        } else {
            match &self.error {
                Some(e) => crate::error::exit_code_for_kind(&e.kind),
                None => 1,
            }
        }
    }
}

/// Current unix time in nanoseconds (0 if the clock is before the epoch).
pub fn unix_now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// `Duration` → nanoseconds as `u64` (saturating).
pub fn ns(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_KEYS: &[&str] = &[
        "schema_version",
        "role",
        "success",
        "error",
        "kex_config",
        "kex_groups_offered",
        "kex_group_negotiated",
        "tls_version",
        "cipher_suite",
        "handshake_kind",
        "sni",
        "local_addr",
        "peer_addr",
        "tcp_connect_ns",
        "handshake_ns",
        "total_ns",
        "bytes_client_to_server",
        "bytes_server_to_client",
        "client_hello_bytes",
        "server_flight_bytes",
        "peer_cert_chain_bytes",
        "cert_chain_len",
        "read_calls",
        "write_calls",
        "post_handshake_bytes_read",
        "post_handshake_bytes_written",
        "tcp_info",
        "recovery",
        "tlp_floor",
        "tail_guard",
        "timestamps",
        "transport",
        "rustls_version",
        "provider_name",
        "provider_version",
        "pqbench_core_version",
        "pid",
    ];

    #[test]
    fn empty_result_has_every_key_and_nulls() {
        let r = TrialResult::empty(
            Role::Client,
            KeyExchangeConfig::Hybrid,
            "pqbench.local",
            "tcp",
            42,
        );
        let line = r.to_json_line().unwrap();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        let obj = v.as_object().unwrap();
        for k in EXPECTED_KEYS {
            assert!(obj.contains_key(*k), "missing key {k}");
        }
        assert_eq!(obj.len(), EXPECTED_KEYS.len());
        assert_eq!(v["role"], "client");
        assert_eq!(v["kex_config"], "hybrid");
        assert_eq!(v["success"], false);
        assert!(v["error"].is_null());
        assert!(v["tcp_connect_ns"].is_null());
        assert!(v["tcp_info"].is_null());
        // The recovery block is always present: a trial that never reached a socket is still a
        // `base`-arm trial, and the dataset must say so rather than leave the arm unknown.
        assert_eq!(v["recovery"]["arm"], "base");
        assert!(v["recovery"]["requested_us"].is_null());
        assert!(v["recovery"]["applied_us"].is_null());
        assert!(v["recovery"]["error"].is_null());
        assert!(
            v["tlp_floor"].is_null(),
            "no late floor unless the arm sets one"
        );
        assert!(
            v["tail_guard"].is_null(),
            "no guard unless the arm sends one"
        );
        assert_eq!(v["timestamps"]["epoch_start_ns"], 42);
        assert!(v["timestamps"]["ready_ns"].is_null());
        assert_eq!(v["read_calls"], 0);
        assert_eq!(v["transport"], "tcp");
        assert_eq!(v["provider_name"], "aws-lc-rs");
        assert_eq!(v["pqbench_core_version"], PQBENCH_CORE_VERSION);
        assert!(!v["rustls_version"].as_str().unwrap().is_empty());
    }

    #[test]
    fn fail_sets_error_and_exit_code() {
        let r = TrialResult::empty(Role::Server, KeyExchangeConfig::PqOnly, "s", "tcp", 0);
        let r = r.fail(&PqbenchError::Timeout(std::time::Duration::from_millis(3)));
        assert!(!r.success);
        assert_eq!(r.error.as_ref().unwrap().kind, "timeout");
        assert_eq!(r.exit_code(), 3);
        let v: serde_json::Value = serde_json::from_str(&r.to_json_line().unwrap()).unwrap();
        assert_eq!(v["kex_config"], "pq_only");
        assert_eq!(v["role"], "server");
        assert_eq!(v["error"]["kind"], "timeout");
    }

    #[test]
    fn json_round_trip() {
        let mut r = TrialResult::empty(Role::Client, KeyExchangeConfig::Classical, "s", "tcp", 7);
        r.success = true;
        r.kex_group_negotiated = Some(NegotiatedGroup {
            name: "X25519".into(),
            codepoint: 0x001d,
        });
        r.tcp_info = Some(TcpInfoSummary {
            snd_mss: Some(1448),
            ..TcpInfoSummary::default()
        });
        r.client_hello_bytes = Some(230);
        let line = r.to_json_line().unwrap();
        let back: TrialResult = serde_json::from_str(&line).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.exit_code(), 0);
    }
}
