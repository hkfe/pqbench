//! `pqbench-core`: one TLS 1.3 handshake per invocation, JSON `TrialResult` on stdout.
//!
//! Subcommands: `server`, `client`, `list-groups`, `gen-certs` (DESIGN.md §2).
//! This file is the only place `std::process::exit` and `unwrap`/`expect` may appear.

mod certs;
mod config;
mod counting;
mod delack;
mod error;
mod handshake;
mod mlkem512;
mod result;
mod rto;
mod tail_guard;
mod tcpinfo;
mod tlp_floor;
mod transport;

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use crate::certs::GenCertsArgs;
use crate::config::{CertProfile, DEFAULT_SNI, HandshakeConfig, KeyExchangeConfig};
use crate::error::PqbenchError;
use crate::handshake::{ClientHandshaker, Handshaker, ServerHandshaker};
use crate::result::{Role, TrialResult};
use crate::rto::{DEFAULT_RTO_MIN_US, RecoveryArm};
use crate::tail_guard::GuardVariant;
use crate::transport::TcpTransport;

#[derive(Parser, Debug)]
#[command(
    name = "pqbench-core",
    version,
    about = "One instrumented TLS 1.3 handshake per invocation; JSON TrialResult on stdout"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Bind, print `READY ip:port` on stderr, serve exactly one handshake, print the result.
    Server(ServerArgs),
    /// Connect, perform one handshake, print the result.
    Client(ClientArgs),
    /// Enumerate every key-exchange group the linked provider offers.
    ListGroups,
    /// Generate the test certificate chains (per profile and chain depth).
    GenCerts(GenCertsCli),
}

#[derive(Args, Debug)]
struct ServerArgs {
    /// IP:PORT to listen on (port 0 = kernel-assigned, reported in READY).
    #[arg(long)]
    bind: SocketAddr,
    /// Key-exchange configuration.
    #[arg(long, value_enum)]
    kex: KeyExchangeConfig,
    /// One `DIR/<profile>/depth<N>` directory holding chain.pem and leaf.key.
    #[arg(long)]
    cert_dir: PathBuf,
    /// Whole-trial budget: accept wait + handshake + close (must be >= 1).
    #[arg(long, default_value_t = 30_000, value_parser = clap::value_parser!(u64).range(1..))]
    timeout_ms: u64,
    /// Recorded in the result (the server does not need it).
    #[arg(long, default_value = DEFAULT_SNI)]
    sni: String,
    /// Comparative recovery arm: `base` (control, the socket is left alone), `rto_low`
    /// (lower TCP_RTO_MIN_US for the handshake only, then restore the default), `tlp_floor_c`
    /// (the client lowers TCP_RTO_MIN_US after connect() and restores it on the first server
    /// bytes: a TLP-only floor), `tlp_floor_cs` (that, plus the server's floor until the
    /// client's Finished is read; DESIGN.md §13.39), `ack_hold` (a tag: the intervention is a tc
    /// program the orchestrator installs; sockets untouched), `delack_srv` (the server sets
    /// TCP_QUICKACK=0; the client is untouched; DESIGN.md §13.40), `tail_guard` (the client
    /// follows its ClientHello with a dummy CCS in its own segment; DESIGN.md §13.42), or
    /// `tail_guard_<arm>` for any of the non-control arms above (that arm plus the guard).
    #[arg(long, value_enum, default_value_t = RecoveryArm::Base)]
    recovery_arm: RecoveryArm,
    /// The TCP_RTO_MIN_US floor the `rto_low` / `tlp_floor_*` arms install, in microseconds
    /// (ignored by `base`).
    /// The kernel rounds up to a whole jiffy and refuses anything below two of them (2 ms at
    /// CONFIG_HZ=1000, the measurement VM; 8 ms at CONFIG_HZ=250) or above
    /// net.ipv4.tcp_rto_min_us; a refused value fails the trial (exit 2), never falls back.
    #[arg(long, default_value_t = DEFAULT_RTO_MIN_US, value_parser = clap::value_parser!(u32).range(1..=200_000))]
    rto_min_us: u32,
}

#[derive(Args, Debug)]
struct ClientArgs {
    /// IP:PORT of the server.
    #[arg(long)]
    connect: SocketAddr,
    /// Key-exchange configuration.
    #[arg(long, value_enum)]
    kex: KeyExchangeConfig,
    /// The ca.pem of the same (profile, depth) directory the server uses.
    #[arg(long)]
    ca: PathBuf,
    /// Server name sent as SNI; must be a DNS name.
    #[arg(long, default_value = DEFAULT_SNI)]
    sni: String,
    /// Whole-trial budget: connect + handshake + close (must be >= 1).
    #[arg(long, default_value_t = 15_000, value_parser = clap::value_parser!(u64).range(1..))]
    timeout_ms: u64,
    /// Comparative recovery arm: `base` (control, the socket is left alone), `rto_low`
    /// (lower TCP_RTO_MIN_US for the handshake only, then restore the default), `tlp_floor_c`
    /// (the client lowers TCP_RTO_MIN_US after connect() and restores it on the first server
    /// bytes: a TLP-only floor), `tlp_floor_cs` (that, plus the server's floor until the
    /// client's Finished is read; DESIGN.md §13.39), `ack_hold` (a tag: the intervention is a tc
    /// program the orchestrator installs; sockets untouched), `delack_srv` (the server sets
    /// TCP_QUICKACK=0; the client is untouched; DESIGN.md §13.40), `tail_guard` (the client
    /// follows its ClientHello with a dummy CCS in its own segment; DESIGN.md §13.42), or
    /// `tail_guard_<arm>` for any of the non-control arms above (that arm plus the guard).
    #[arg(long, value_enum, default_value_t = RecoveryArm::Base)]
    recovery_arm: RecoveryArm,
    /// The TCP_RTO_MIN_US floor the `rto_low` / `tlp_floor_*` arms install, in microseconds
    /// (ignored by `base`).
    /// The kernel rounds up to a whole jiffy and refuses anything below two of them (2 ms at
    /// CONFIG_HZ=1000, the measurement VM; 8 ms at CONFIG_HZ=250) or above
    /// net.ipv4.tcp_rto_min_us; a refused value fails the trial (exit 2), never falls back.
    #[arg(long, default_value_t = DEFAULT_RTO_MIN_US, value_parser = clap::value_parser!(u32).range(1..=200_000))]
    rto_min_us: u32,
    /// Bytes added to the ClientHello to reach browser size, carried as ignored ALPN filler
    /// (DESIGN.md §13.33). 0 (default) = the minimal hello; otherwise 8..=8192.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=8192))]
    client_hello_extra: u16,
    /// Also offer X25519 after the config's group, as Chrome does; for `hybrid` this sends
    /// Chrome's second (X25519) key share (DESIGN.md §13.37).
    #[arg(long, default_value_t = false)]
    fallback_x25519: bool,
    /// The guard the `tail_guard*` arms send after the ClientHello: `guard_ccs` (one 6-byte CCS
    /// segment) or `guard_ccs_x2` (two). Ignored by every arm without the guard (DESIGN.md §13.42).
    #[arg(long, value_enum, default_value_t = GuardVariant::GuardCcs)]
    tail_guard_variant: GuardVariant,
}

#[derive(Args, Debug)]
struct GenCertsCli {
    /// Output directory (`DIR/<profile>/depth<N>/…` + `DIR/manifest.json`).
    #[arg(long)]
    out: PathBuf,
    /// Comma-separated profiles.
    #[arg(long, value_enum, value_delimiter = ',', default_values_t = CertProfile::ALL)]
    profiles: Vec<CertProfile>,
    /// Comma-separated chain depths (number of certificates the server sends).
    #[arg(long, value_delimiter = ',', default_values_t = certs::DEFAULT_DEPTHS)]
    depths: Vec<u8>,
    /// Regenerate directories that already exist.
    #[arg(long, default_value_t = false)]
    force: bool,
}

fn print_line(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    if !line.ends_with('\n') {
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
}

/// Run the handshaker and turn its outcome into the `TrialResult` to print plus the exit code.
/// `transport_name` is the configured transport's `name()`, so an exit-2 result (produced
/// before the handshaker could build its own result) reports the real transport.
fn handshaker_outcome(
    h: &dyn Handshaker,
    role: Role,
    kex: KeyExchangeConfig,
    sni: &str,
    transport_name: &str,
) -> (TrialResult, i32) {
    match h.run() {
        Ok(r) => {
            let code = r.exit_code();
            (r, code)
        }
        Err(e) => {
            let r =
                TrialResult::empty(role, kex, sni, transport_name, result::unix_now_ns()).fail(&e);
            (r, e.exit_code())
        }
    }
}

fn run_handshaker(
    h: &dyn Handshaker,
    role: Role,
    kex: KeyExchangeConfig,
    sni: &str,
    transport_name: &str,
) -> i32 {
    let (result, code) = handshaker_outcome(h, role, kex, sni, transport_name);
    match result.to_json_line() {
        Ok(line) => {
            print_line(&line);
            code
        }
        Err(e) => {
            eprintln!("pqbench-core: cannot serialise result: {e}");
            1
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Cmd::Server(a) => {
            let h = ServerHandshaker {
                bind: a.bind,
                config: HandshakeConfig {
                    kex: a.kex,
                    sni: a.sni.clone(),
                    timeout: Duration::from_millis(a.timeout_ms),
                    recovery_arm: a.recovery_arm,
                    rto_min_us: a.rto_min_us,
                    client_hello_extra: 0,
                    fallback_x25519: false,
                    tail_guard_variant: GuardVariant::default(),
                },
                cert_dir: a.cert_dir,
                transport: Box::new(TcpTransport),
                ready_sink: Box::new(|addr: SocketAddr| {
                    let mut err = std::io::stderr().lock();
                    let _ = writeln!(err, "READY {addr}");
                    let _ = err.flush();
                }),
            };
            run_handshaker(&h, Role::Server, a.kex, &a.sni, h.transport.name())
        }
        Cmd::Client(a) => {
            let h = ClientHandshaker {
                connect: a.connect,
                config: HandshakeConfig {
                    kex: a.kex,
                    sni: a.sni.clone(),
                    timeout: Duration::from_millis(a.timeout_ms),
                    recovery_arm: a.recovery_arm,
                    rto_min_us: a.rto_min_us,
                    client_hello_extra: a.client_hello_extra,
                    fallback_x25519: a.fallback_x25519,
                    tail_guard_variant: a.tail_guard_variant,
                },
                ca: a.ca,
                transport: Box::new(TcpTransport),
            };
            run_handshaker(&h, Role::Client, a.kex, &a.sni, h.transport.name())
        }
        Cmd::ListGroups => match serde_json::to_string(&config::list_groups()) {
            Ok(s) => {
                print_line(&s);
                0
            }
            Err(e) => {
                eprintln!("pqbench-core: {e}");
                1
            }
        },
        Cmd::GenCerts(a) => {
            let args = GenCertsArgs {
                out: a.out,
                profiles: a.profiles,
                depths: a.depths,
                force: a.force,
            };
            match certs::generate(&args) {
                Ok(manifest) => match serde_json::to_string(&manifest) {
                    Ok(s) => {
                        print_line(&s);
                        0
                    }
                    Err(e) => {
                        eprintln!("pqbench-core: {e}");
                        1
                    }
                },
                Err(e) => {
                    let payload = serde_json::json!({
                        "schema_version": result::SCHEMA_VERSION,
                        "error": {"kind": e.kind(), "message": e.to_string()},
                        "profiles": {}
                    });
                    print_line(&payload.to_string());
                    eprintln!("pqbench-core gen-certs: {e}");
                    // DESIGN §2.2: exit 1 only when ecdsa_p256 generation itself fails (typed
                    // `CertGen`, kind `certgen`); I/O and argument problems exit 2 — deliberately
                    // NOT `e.exit_code()`, which would map `Io` to 1.
                    match e {
                        PqbenchError::CertGen(_) => 1,
                        _ => 2,
                    }
                }
            }
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_parses_pq_only_with_underscore() {
        let cli = Cli::try_parse_from([
            "pqbench-core",
            "client",
            "--connect",
            "10.0.0.2:4433",
            "--kex",
            "pq_only",
            "--ca",
            "/x/ca.pem",
            "--sni",
            "pqbench.local",
            "--timeout-ms",
            "1500",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::Client(a) => {
                assert_eq!(a.kex, KeyExchangeConfig::PqOnly);
                assert_eq!(a.timeout_ms, 1500);
            }
            _ => panic!("wrong subcommand"),
        }
        assert!(
            Cli::try_parse_from([
                "pqbench-core",
                "client",
                "--connect",
                "1.2.3.4:1",
                "--kex",
                "pq-only",
                "--ca",
                "x"
            ])
            .is_err()
        );
    }

    /// `--timeout-ms 0` is meaningless (a zero socket timeout means "block forever" and
    /// `connect_timeout` rejects it): clap must reject it as a usage error (exit 2) on both
    /// subcommands instead of letting it surface as an `io` trial failure.
    #[test]
    fn cli_rejects_zero_timeout() {
        let err = Cli::try_parse_from([
            "pqbench-core",
            "client",
            "--connect",
            "127.0.0.1:1",
            "--kex",
            "classical",
            "--ca",
            "x",
            "--timeout-ms",
            "0",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let err = Cli::try_parse_from([
            "pqbench-core",
            "server",
            "--bind",
            "127.0.0.1:0",
            "--kex",
            "classical",
            "--cert-dir",
            "x",
            "--timeout-ms",
            "0",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let cli = Cli::try_parse_from([
            "pqbench-core",
            "server",
            "--bind",
            "127.0.0.1:0",
            "--kex",
            "classical",
            "--cert-dir",
            "x",
            "--timeout-ms",
            "1",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::Server(a) => assert_eq!(a.timeout_ms, 1),
            _ => panic!(),
        }
    }

    /// The exit-2 result printed when `run()` fails before building its own result must carry
    /// the transport actually configured on the handshaker, not a hard-coded "tcp".
    #[test]
    fn config_failure_result_reports_the_configured_transport() {
        use crate::transport::{ReadWrite, Transport};
        struct Stub;
        impl Transport for Stub {
            fn name(&self) -> &'static str {
                "stub"
            }
            fn wrap(
                &self,
                stream: counting::CountingStream<std::net::TcpStream>,
            ) -> Result<Box<dyn ReadWrite>, PqbenchError> {
                Ok(Box::new(stream))
            }
        }
        let h = ClientHandshaker {
            connect: "127.0.0.1:1".parse().unwrap(),
            config: HandshakeConfig {
                kex: KeyExchangeConfig::Classical,
                sni: DEFAULT_SNI.to_string(),
                timeout: Duration::from_millis(500),
                recovery_arm: RecoveryArm::Base,
                rto_min_us: DEFAULT_RTO_MIN_US,
                client_hello_extra: 0,
                fallback_x25519: false,
                tail_guard_variant: GuardVariant::default(),
            },
            ca: PathBuf::from("/nonexistent/pqbench/ca.pem"),
            transport: Box::new(Stub),
        };
        let (r, code) = handshaker_outcome(
            &h,
            Role::Client,
            KeyExchangeConfig::Classical,
            DEFAULT_SNI,
            h.transport.name(),
        );
        assert_eq!(code, 2);
        assert!(!r.success);
        assert_eq!(r.transport, "stub");
        assert_eq!(r.error.as_ref().unwrap().kind, "config");
        assert_eq!(r.exit_code(), 2);
    }

    /// The `--recovery-arm` / `--rto-min-us` plumbing: both subcommands default to the control,
    /// the CLI spelling is `rto_low` (underscore, like `pq_only`), and both values land on the
    /// `HandshakeConfig` the handshaker is built from.
    #[test]
    fn cli_recovery_arm_plumbing() {
        // defaults on both subcommands
        for argv in [
            vec![
                "pqbench-core",
                "client",
                "--connect",
                "10.0.0.2:4433",
                "--kex",
                "hybrid",
                "--ca",
                "/x/ca.pem",
            ],
            vec![
                "pqbench-core",
                "server",
                "--bind",
                "10.0.0.2:0",
                "--kex",
                "hybrid",
                "--cert-dir",
                "/certs",
            ],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            let (arm, us) = match cli.cmd {
                Cmd::Client(a) => (a.recovery_arm, a.rto_min_us),
                Cmd::Server(a) => (a.recovery_arm, a.rto_min_us),
                _ => panic!("wrong subcommand"),
            };
            assert_eq!(arm, RecoveryArm::Base, "the default arm is the control");
            assert_eq!(us, DEFAULT_RTO_MIN_US);
            assert_eq!(DEFAULT_RTO_MIN_US, 8_000);
        }

        let cli = Cli::try_parse_from([
            "pqbench-core",
            "client",
            "--connect",
            "10.0.0.2:4433",
            "--kex",
            "hybrid",
            "--ca",
            "/x/ca.pem",
            "--recovery-arm",
            "rto_low",
            "--rto-min-us",
            "12000",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::Client(a) => {
                assert_eq!(a.recovery_arm, RecoveryArm::RtoLow);
                assert_eq!(a.rto_min_us, 12_000);
                // and it reaches the handshaker's config unchanged
                let h = ClientHandshaker {
                    connect: a.connect,
                    config: HandshakeConfig {
                        kex: a.kex,
                        sni: a.sni.clone(),
                        timeout: Duration::from_millis(a.timeout_ms),
                        recovery_arm: a.recovery_arm,
                        rto_min_us: a.rto_min_us,
                        client_hello_extra: a.client_hello_extra,
                        fallback_x25519: a.fallback_x25519,
                        tail_guard_variant: a.tail_guard_variant,
                    },
                    ca: a.ca,
                    transport: Box::new(TcpTransport),
                };
                assert_eq!(h.config.recovery_arm, RecoveryArm::RtoLow);
                assert_eq!(h.config.rto_min_us, 12_000);
            }
            _ => panic!(),
        }

        let cli = Cli::try_parse_from([
            "pqbench-core",
            "server",
            "--bind",
            "10.0.0.2:0",
            "--kex",
            "hybrid",
            "--cert-dir",
            "/certs",
            "--recovery-arm",
            "rto_low",
            "--rto-min-us",
            "8000",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::Server(a) => {
                assert_eq!(a.recovery_arm, RecoveryArm::RtoLow);
                assert_eq!(a.rto_min_us, 8_000);
            }
            _ => panic!(),
        }

        // every arm, combined tail-guard arms included, parses under its underscore spelling
        for arm in RecoveryArm::ALL {
            let name = arm.as_str();
            let cli = Cli::try_parse_from([
                "pqbench-core",
                "server",
                "--bind",
                "10.0.0.2:0",
                "--kex",
                "hybrid",
                "--cert-dir",
                "/certs",
                "--recovery-arm",
                name,
            ])
            .unwrap();
            match cli.cmd {
                Cmd::Server(a) => assert_eq!(a.recovery_arm, arm),
                _ => panic!(),
            }
        }

        // clap's kebab default must NOT be accepted (the DB and JSON spell it with an underscore)
        for bad in ["rto-low", "low", ""] {
            assert!(
                Cli::try_parse_from([
                    "pqbench-core",
                    "client",
                    "--connect",
                    "1.2.3.4:1",
                    "--kex",
                    "hybrid",
                    "--ca",
                    "x",
                    "--recovery-arm",
                    bad,
                ])
                .is_err(),
                "--recovery-arm {bad:?} must be rejected"
            );
        }
        // 0 us is not a floor; 200001 us is above net.ipv4.tcp_rto_min_us and can never be set
        for bad in ["0", "200001"] {
            let err = Cli::try_parse_from([
                "pqbench-core",
                "server",
                "--bind",
                "1.2.3.4:0",
                "--kex",
                "hybrid",
                "--cert-dir",
                "x",
                "--rto-min-us",
                bad,
            ])
            .unwrap_err();
            assert_eq!(
                err.exit_code(),
                2,
                "--rto-min-us {bad} must be a usage error"
            );
        }
    }

    /// The tail-guard arms and `--tail-guard-variant`: underscore spellings only, the variant
    /// defaults to `guard_ccs`, and both land on the `HandshakeConfig`.
    #[test]
    fn cli_tail_guard_plumbing() {
        let base = [
            "pqbench-core",
            "client",
            "--connect",
            "10.0.0.2:4433",
            "--kex",
            "hybrid",
            "--ca",
            "/x/ca.pem",
        ];
        let parse = |extra: &[&str]| {
            let mut argv = base.to_vec();
            argv.extend_from_slice(extra);
            Cli::try_parse_from(argv)
        };
        match parse(&[]).unwrap().cmd {
            Cmd::Client(a) => assert_eq!(a.tail_guard_variant, GuardVariant::GuardCcs),
            _ => panic!(),
        }
        for (arm, want) in [
            ("tail_guard", RecoveryArm::TailGuard),
            ("tail_guard_rto_low", RecoveryArm::TailGuardRtoLow),
        ] {
            match parse(&[
                "--recovery-arm",
                arm,
                "--tail-guard-variant",
                "guard_ccs_x2",
            ])
            .unwrap()
            .cmd
            {
                Cmd::Client(a) => {
                    assert_eq!(a.recovery_arm, want);
                    assert_eq!(a.tail_guard_variant, GuardVariant::GuardCcsX2);
                    let cfg = HandshakeConfig {
                        kex: a.kex,
                        sni: a.sni.clone(),
                        timeout: Duration::from_millis(a.timeout_ms),
                        recovery_arm: a.recovery_arm,
                        rto_min_us: a.rto_min_us,
                        client_hello_extra: a.client_hello_extra,
                        fallback_x25519: a.fallback_x25519,
                        tail_guard_variant: a.tail_guard_variant,
                    };
                    assert!(cfg.recovery_arm.sends_tail_guard());
                    assert_eq!(cfg.tail_guard_variant, GuardVariant::GuardCcsX2);
                }
                _ => panic!(),
            }
        }
        // the server accepts the arm too (both peers always run the same arm)
        let cli = Cli::try_parse_from([
            "pqbench-core",
            "server",
            "--bind",
            "10.0.0.2:0",
            "--kex",
            "hybrid",
            "--cert-dir",
            "/certs",
            "--recovery-arm",
            "tail_guard",
        ])
        .unwrap();
        assert!(matches!(cli.cmd, Cmd::Server(a) if a.recovery_arm == RecoveryArm::TailGuard));
        for bad in [
            ["--recovery-arm", "tail-guard"],
            ["--recovery-arm", "tail_guard+rto_low"],
            ["--tail-guard-variant", "guard-ccs"],
            ["--tail-guard-variant", "ccs"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn cli_defaults() {
        let cli = Cli::try_parse_from([
            "pqbench-core",
            "server",
            "--bind",
            "10.0.0.2:0",
            "--kex",
            "hybrid",
            "--cert-dir",
            "/certs/ecdsa_p256/depth1",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::Server(a) => {
                assert_eq!(a.timeout_ms, 30_000);
                assert_eq!(a.sni, "pqbench.local");
            }
            _ => panic!(),
        }
        let cli = Cli::try_parse_from(["pqbench-core", "gen-certs", "--out", "/tmp/x"]).unwrap();
        match cli.cmd {
            Cmd::GenCerts(a) => {
                assert_eq!(a.profiles, CertProfile::ALL.to_vec());
                assert_eq!(a.depths, vec![1, 2, 3]);
                assert!(!a.force);
            }
            _ => panic!(),
        }
        let cli = Cli::try_parse_from([
            "pqbench-core",
            "gen-certs",
            "--out",
            "/tmp/x",
            "--profiles",
            "mldsa44",
            "--depths",
            "1,3",
            "--force",
        ])
        .unwrap();
        match cli.cmd {
            Cmd::GenCerts(a) => {
                assert_eq!(a.profiles, vec![CertProfile::Mldsa44]);
                assert_eq!(a.depths, vec![1, 3]);
                assert!(a.force);
            }
            _ => panic!(),
        }
        Cli::command().debug_assert();
    }
}
