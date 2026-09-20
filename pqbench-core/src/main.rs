//! `pqbench-core`: one TLS 1.3 handshake per invocation, JSON `TrialResult` on stdout.
//!
//! Subcommands: `server`, `client`, `list-groups`, `gen-certs` (DESIGN.md §2).
//! This file is the only place `std::process::exit` and `unwrap`/`expect` may appear.

mod certs;
mod config;
mod counting;
mod error;
mod handshake;
mod result;
mod tcpinfo;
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
