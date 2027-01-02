# pqbench — Integration Design (authoritative contracts for the 7 parallel implementers)

Status: 2026-09-19. Derived from `docs/SPEC.md` and the three research documents in `docs/research/`
(`rust-api.md`, `netns-netem.md`, `pcap-analysis.md`). Where this document and a research document
differ, **this document wins**; where this document and SPEC.md differ, the difference is listed in
§13 (decisions log). Implementers own only the files assigned in §12 and may import from other
modules exclusively through the names and signatures written here. If a signature here is
impossible to implement, keep the name and the call shape and raise/return the documented error —
do not invent a different name.

Conventions used below:
- Python: 3.14, `from __future__ import annotations` in every module, everything type-annotated,
  `@dataclass(frozen=True, slots=True)` for value objects, no module-level mutable state, no
  `print` outside `cli.py` (use `logging.getLogger("pqbench.<module>")`). No raw SQL outside
  `pqbench/storage/repository.py`. matplotlib only through the `Figure` OO API with Agg.
- Rust: edition 2024, `cargo clippy --all-targets -- -D warnings` clean, `rustfmt` clean, no
  `unwrap()`/`expect()` outside `main.rs` and tests. All library errors are `PqbenchError`.
- Time units: every field ending in `_ns` is an integer nanosecond count; `_ms` is a float
  millisecond value; `_s` is a float second value.
- "Config name" means one of `classical | hybrid | pq_only`; "group name" means the IANA/rustls
  name (`X25519 | X25519MLKEM768 | MLKEM768`). Both appear in outputs; never mix them up.

---

## 1. Repository layout (every path assigned exactly once in §12)

```
pqbench/                                  (repo root: /home/heliosfr/pqbench)
  .gitignore                              (exists; keep)
  README.md
  Makefile
  pyproject.toml
  sweep.yaml
  configs/sweeps/sweep-smoke.yaml
  docs/
    SPEC.md, DESIGN.md, DEPENDENCIES.md, research/…
  fixtures/
    .gitkeep                              (generated certs land in fixtures/certs/, gitignored)
  pqbench-core/
    Cargo.toml
    build.rs                              (emits dependency versions from Cargo.lock as env vars)
    src/
      main.rs                             CLI dispatch: server | client | list-groups | gen-certs
      config.rs                           KeyExchangeConfig, CertProfile, HandshakeConfig, group listing
      transport.rs                        trait Transport; TcpTransport
      counting.rs                         CountingStream<S>, ByteCounters, CounterSnapshot
      tcpinfo.rs                          TCP_INFO via libc getsockopt
      certs.rs                            gen-certs implementation (rcgen)
      handshake/
        mod.rs                            trait Handshaker, shared helpers
        server.rs                         ServerHandshaker
        client.rs                         ClientHandshaker
      result.rs                           TrialResult (+ nested structs), serde
      error.rs                            PqbenchError (thiserror), exit codes
  pqbench/
    __init__.py                           __version__, PqbenchError base exception (exact text in §9.1)
    __main__.py
    cli.py
    commands.py                           CommandRunner protocol, SubprocessRunner, FakeRunner, RecordingRunner
    profiles.py                           NetworkProfile, TrialConfig, KexConfig, CertProfile
    netns.py                              NamespaceManager, NetemController, RttVerifier (+ argv builders)
    capture.py                            PacketCapture, PcapAnalyzer, CaptureSummary, CapturedPacket
    environment.py                        EnvironmentCapture, EnvironmentInfo
    runner.py                             TrialRunner, TrialOutcome, CoreResult, LoopbackEnvironment
    sweep.py                              SweepConfig, SweepPlanner, SweepExecutor, DurationEstimate
    storage/
      __init__.py
      schema.sql
      models.py                           Run, Trial, PacketRecord, ProfileVerification
      repository.py                       ResultRepository
    analysis/
      __init__.py
      queries.py                          percentile tables over fetched rows (numpy)
      plots.py                            Plotter
  tests/
    __init__.py
    conftest.py
    fake_core.py                          stdlib-only stand-in for pqbench-core
    pcap_synth.py                         scapy HandshakeFixture (port of the prototype)
    test_commands.py test_profiles.py test_netns.py test_capture.py test_storage.py
    test_runner.py test_sweep.py test_environment.py test_analysis.py test_cli.py
```

Runtime-generated, gitignored: `fixtures/certs/**`, `pqbench-core/target/`, `*.db`, `*.pcap`,
`figures/`, `runs/` (pcap directory per run: `runs/<run_id>/pcaps/trial-<n>.pcap`).

---

## 2. pqbench-core CLI contract (Rust, I1)

Binary path used by Python: `<repo>/pqbench-core/target/release/pqbench-core` (always absolute).
Global rule: **stdout carries exactly one line of JSON and nothing else** for every subcommand
(`clap` usage errors go to stderr). Stderr is free-form except the server's `READY` line.

### 2.1 `list-groups`

`pqbench-core list-groups` → stdout JSON (one line), exit 0:

```json
{"schema_version":1,"pqbench_core_version":"0.1.0","rustls_version":"0.23.45",
 "provider_name":"aws-lc-rs","provider_version":"1.18.1",
 "groups":[
   {"name":"X25519MLKEM768","codepoint":4588,"codepoint_hex":"0x11ec","config_name":"hybrid","available":true},
   {"name":"secp256r1MLKEM768","codepoint":4587,"codepoint_hex":"0x11eb","config_name":null,"available":true},
   {"name":"X25519","codepoint":29,"codepoint_hex":"0x001d","config_name":"classical","available":true},
   {"name":"secp256r1","codepoint":23,"codepoint_hex":"0x0017","config_name":null,"available":true},
   {"name":"secp384r1","codepoint":24,"codepoint_hex":"0x0018","config_name":null,"available":true},
   {"name":"MLKEM768","codepoint":513,"codepoint_hex":"0x0201","config_name":"pq_only","available":true},
   {"name":"MLKEM1024","codepoint":514,"codepoint_hex":"0x0202","config_name":null,"available":true}],
 "configs":[
   {"config_name":"classical","group":"X25519","codepoint":29,"available":true},
   {"config_name":"hybrid","group":"X25519MLKEM768","codepoint":4588,"available":true},
   {"config_name":"pq_only","group":"MLKEM768","codepoint":513,"available":true}],
 "cert_profiles":[
   {"name":"ecdsa_p256","available":true,"reason":null},
   {"name":"mldsa44","available":true,"reason":null}]}
```

- `groups` = every entry of `rustls::crypto::aws_lc_rs::ALL_KX_GROUPS` in that order; `name` =
  `NamedGroup::as_str()` (fallback `format!("0x{:04x}")`), `codepoint` = `u16::from(name)`.
- `configs` always lists the three config names; `available` = the expected codepoint was found
  in `ALL_KX_GROUPS`. (On rustls 0.23.45 all three are available; the code must still search.)
- `cert_profiles[].available`: `ecdsa_p256` = true; `mldsa44` = result of a runtime probe
  `rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_44).is_ok()`; on failure `reason` = the
  error `Display` text.

### 2.2 `gen-certs --out DIR [--profiles P,...] [--depths N,...] [--force]`

- `--profiles` default `ecdsa_p256,mldsa44`; `--depths` default `1,2,3`; `--force` overwrites.
- Depth semantics (**fixed**): `depth N` = the server sends N certificates: `1` = leaf only,
  `2` = leaf + 1 intermediate, `3` = leaf + 2 intermediates. The root is **never** in `chain.pem`
  (real-world behaviour; documented in decisions). A fresh root and fresh keys are generated per
  `(profile, depth)` directory; `ca.pem` is that directory's root.
- Files written per `(profile, depth)`: `DIR/<profile>/depth<N>/ca.pem` (root cert),
  `chain.pem` (leaf first, then intermediates nearest-leaf first — the order
  `with_single_cert` expects), `leaf.pem` (leaf alone), `leaf.key` (PKCS#8 PEM,
  `-----BEGIN PRIVATE KEY-----`). Leaf SANs: DNS `pqbench.local`, IP `10.0.0.2`, IP `127.0.0.1`.
  Leaf CN `pqbench.local`; CA CN `pqbench root` / `pqbench intermediate <i>`; ExtendedKeyUsage
  ServerAuth on the leaf; `IsCa::Ca(BasicConstraints::Constrained(remaining))` on CAs. Validity
  2025-01-01 .. 2045-01-01 (fixed, so byte sizes are stable).
- `DIR/manifest.json` (rewritten on every invocation):

```json
{"schema_version":1,"generated_at":"2026-09-19T17:00:00Z","pqbench_core_version":"0.1.0",
 "rustls_version":"0.23.45","provider_version":"1.18.1","rcgen_version":"0.14.10",
 "root_in_chain":false,
 "profiles":{
   "ecdsa_p256":{"available":true,"reason":null,"signature_algorithm":"ECDSA_P256_SHA256",
     "depths":{"1":{"dir":"ecdsa_p256/depth1","chain_der_bytes":512,"cert_count":1,"leaf_der_bytes":512},
               "2":{...},"3":{...}}},
   "mldsa44":{"available":true,"reason":null,"signature_algorithm":"ML_DSA_44","depths":{...}}}}
```

  If ML-DSA generation fails for any reason (key generation or signing returns `Err`), the profile
  entry is `{"available":false,"reason":"<Display of the error>","depths":{}}`, no directory is
  created for it, and the exit code is still **0** (unavailability is data, not failure). Exit 2
  only for I/O or argument errors, exit 1 if `ecdsa_p256` itself fails.
- stdout: the manifest JSON (one line). Python `generate-certs` reads it and copies
  `profiles[*].available/reason` into run metadata.

### 2.3 `server`

```
pqbench-core server --bind IP:PORT --kex {classical|hybrid|pq_only} --cert-dir DIR
                    [--timeout-ms N=30000] [--sni NAME=pqbench.local]
```

- `--cert-dir` is one `DIR/<profile>/depth<N>` directory; the server loads `chain.pem` and
  `leaf.key`. `--bind 10.0.0.2:0` is allowed; the kernel port is reported.
- Behaviour, in order: parse args → build `ServerConfig` (§3.1) → `TcpListener::bind` → print
  **exactly one line** `READY <ip>:<port>\n` to stderr and flush (`<ip>:<port>` =
  `listener.local_addr()`, e.g. `READY 10.0.0.2:38121`) → `libc::poll` on the listener fd with
  `timeout_ms` (accept-wait; no busy loop, no thread) → `accept()` exactly one connection (any
  later connection is never accepted) → `set_nodelay(true)`, read/write timeouts = remaining
  budget (re-armed to the remaining budget before every read/write by the counting stream, §3.3,
  so no single blocking call can outlive `timeout_ms`) → handshake (§3.6) → wait for the client's
  `close_notify`/EOF → send `close_notify`,
  flush, `shutdown(Both)` → print the server `TrialResult` JSON on stdout → exit.
- Exit codes (§2.6). The READY line is printed only when binding succeeded; on bind failure the
  JSON error is printed and the process exits 2 without READY.

### 2.4 `client`

```
pqbench-core client --connect IP:PORT --kex {classical|hybrid|pq_only} --ca FILE --sni NAME
                    [--timeout-ms N=15000]
```

- `--ca` is the `ca.pem` of the same `(profile, depth)` directory the server uses. `--sni` must be
  a DNS name (`pqbench.local`); an IP literal is rejected with a config error (SNI would be
  suppressed and ClientHello size would change).
- Behaviour: parse → build `ClientConfig` and `ClientConnection` **before** connecting (so the
  ClientHello is already queued and the connect→first-write gap is minimal) →
  `TcpStream::connect_timeout` → `set_nodelay(true)` → handshake (§3.6) → `send_close_notify`,
  write, then read until EOF or timeout (drains the server's `close_notify`) → print client
  `TrialResult` JSON → exit.

### 2.5 `TrialResult` JSON schema (identical shape for both roles; every key always present)

| key | type | unit / values | client | server |
|---|---|---|---|---|
| `schema_version` | int | `1` | ✓ | ✓ |
| `role` | str | `"client"` / `"server"` | ✓ | ✓ |
| `success` | bool | | ✓ | ✓ |
| `error` | null or `{"kind": str, "message": str}` | `kind` ∈ §2.6 list | ✓ | ✓ |
| `kex_config` | str | config name | ✓ | ✓ |
| `kex_groups_offered` | list[str] | group names in the provider's `kx_groups` order (exactly one element in this build) | ✓ | ✓ |
| `kex_group_negotiated` | null or `{"name": str, "codepoint": int}` | from `negotiated_key_exchange_group()` | ✓ | ✓ |
| `tls_version` | null or str | `"TLSv1_3"` (Debug of `ProtocolVersion`) | ✓ | ✓ |
| `cipher_suite` | null or str | e.g. `"TLS13_AES_128_GCM_SHA256"` (Debug of `CipherSuite`) | ✓ | ✓ |
| `handshake_kind` | null or str | `"Full"` / `"FullWithHelloRetryRequest"` / `"Resumed"` | ✓ | ✓ |
| `sni` | str | | ✓ | ✓ |
| `local_addr` / `peer_addr` | null or str | `"10.0.0.1:40000"` | ✓ | ✓ |
| `tcp_connect_ns` | null or int | ns; `connect_timeout()` call duration | ✓ | null |
| `handshake_ns` | null or int | ns; client: first TLS byte **written** → handshake complete; server: first TLS byte **read** → handshake complete, where "read" = the return of the first `read()` that delivered ≥ 1 byte (`first_data_read_at`, §3.3) — the wait for the ClientHello (RTO-scale under loss) is in `total_ns` only | ✓ | ✓ |
| `total_ns` | null or int | ns; client: connect start → handshake complete; server: `accept()` return → handshake complete | ✓ | ✓ |
| `bytes_client_to_server` | null or int | bytes; client: bytes written during handshake; server: bytes read during handshake | ✓ | ✓ |
| `bytes_server_to_client` | null or int | bytes; client: bytes read during handshake; server: bytes written during handshake | ✓ | ✓ |
| `client_hello_bytes` | null or int | bytes incl. 5-byte record header; client: bytes written before the first read; server: bytes read before the first write | ✓ | ✓ |
| `server_flight_bytes` | null or int | bytes; client: total bytes read during the handshake; server: total bytes written during the handshake (§3.6 explains why not "before second write") | ✓ | ✓ |
| `peer_cert_chain_bytes` | null or int | sum of DER lengths of the certificates the server sends (client: `peer_certificates()`; server: loaded `chain.pem`) | ✓ | ✓ |
| `cert_chain_len` | null or int | number of certificates in that chain | ✓ | ✓ |
| `read_calls` / `write_calls` | int | `read()` / `write()`+`write_vectored()` calls on the counting stream during the handshake — one per syscall. rustls writes a whole flight with ONE `write_vectored`, so the server flight is `write_calls = 1` and the client writes 2 (ClientHello; CCS+Finished) or 3 (CCS alone when the server flight arrived in several reads) | ✓ | ✓ |
| `post_handshake_bytes_read` / `post_handshake_bytes_written` | int | bytes after handshake end (close_notify exchange) | ✓ | ✓ |
| `tcp_info` | null or object | `{"total_retrans","lost","retrans","snd_mss","snd_cwnd","rtt_us","rttvar_us","rto_us"}` all int, read at handshake end | ✓ | ✓ |
| `timestamps` | object | all values null or int ns **offset from process `t0`** (`Instant`), plus `epoch_start_ns` = `SystemTime` unix ns at `t0`: keys `epoch_start_ns, ready_ns, accept_ns, connect_start_ns, connect_end_ns, first_write_ns, first_read_ns, handshake_end_ns, close_ns` | ✓ | ✓ |
| `transport` | str | `"tcp"` | ✓ | ✓ |
| `rustls_version` / `provider_name` / `provider_version` / `pqbench_core_version` | str | from `build.rs` env vars | ✓ | ✓ |
| `pid` | int | | ✓ | ✓ |

Rules: on failure, every measured field that was not reached is `null`, the reached ones keep
their values (a handshake that completed but negotiated the wrong group reports all timings and
`success=false, error.kind="kex_mismatch"`). Integers are emitted as JSON numbers (u64 fits).

### 2.6 Exit codes and error kinds

| exit | meaning | stdout |
|---|---|---|
| 0 | `success=true` | TrialResult |
| 1 | trial failed after configuration succeeded (`io`, `tls`, `hello_retry_request`, `kex_mismatch`, `protocol`) | TrialResult with `success=false` |
| 2 | configuration/usage error (`config`: bad args, unavailable group, unreadable cert/key/CA, bind failure, bad SNI) | TrialResult with `success=false` (clap parse errors: clap's own stderr message, no JSON) |
| 3 | `timeout` (accept wait, connect, read/write timeout) | TrialResult with `success=false` |

`error.kind` is exactly one of: `config`, `io`, `tls`, `timeout`, `hello_retry_request`,
`kex_mismatch`, `protocol`, `certgen`. `error.message` is the `Display` of the underlying error.

---

## 3. Rust module contracts (I1)

### 3.0 `Cargo.toml` (exact)

```toml
[package]
name = "pqbench-core"
version = "0.1.0"
edition = "2024"
build = "build.rs"

[dependencies]
rustls = "0.23.45"                       # default features: aws_lc_rs, prefer-post-quantum, std, tls12, logging
aws-lc-rs = "1.18.1"                     # direct dep only to pin/report the version
rcgen = { version = "0.14.10", default-features = false, features = ["aws_lc_rs", "pem"] }
rustls-pki-types = { version = "1.15.1", features = ["std"] }
serde = { version = "1.0.229", features = ["derive"] }
serde_json = "1.0.151"
clap = { version = "4.6.7", features = ["derive"] }
thiserror = "2.0.20"
libc = "0.2.189"                         # TCP_INFO getsockopt + poll() for the accept timeout

[profile.release]
debug = 1
```

No direct `rustls-webpki` dependency. `build.rs` (no build-dependencies) reads `Cargo.lock`
(`CARGO_MANIFEST_DIR/Cargo.lock`) with a minimal line scanner (`[[package]]` / `name = "…"` /
`version = "…"`) and emits `cargo:rustc-env=PQBENCH_RUSTLS_VERSION=…`,
`PQBENCH_AWS_LC_RS_VERSION=…`, `PQBENCH_RCGEN_VERSION=…`, plus `cargo:rerun-if-changed=Cargo.lock`.
If the lock file is missing (first `cargo build` generates it before build scripts run, so this
should not happen) emit `"unknown"`. `pqbench_core_version` = `env!("CARGO_PKG_VERSION")`.

### 3.1 `config.rs`

```rust
use std::sync::Arc;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

pub const DEFAULT_SNI: &str = "pqbench.local";
pub const PROVIDER_NAME: &str = "aws-lc-rs";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyExchangeConfig {
    #[value(name = "classical")] Classical,
    #[value(name = "hybrid")]    Hybrid,
    #[value(name = "pq_only")]   PqOnly,      // CLI spelling is pq_only (underscore), NOT pq-only
}

impl KeyExchangeConfig {
    pub const ALL: [KeyExchangeConfig; 3] = [Self::Classical, Self::Hybrid, Self::PqOnly];
    pub fn as_str(self) -> &'static str;                 // "classical" | "hybrid" | "pq_only"
    pub fn expected_codepoint(self) -> u16;              // 0x001d | 0x11ec | 0x0201
    pub fn expected_group_name(self) -> &'static str;    // "X25519" | "X25519MLKEM768" | "MLKEM768"
    /// Searches rustls::crypto::aws_lc_rs::ALL_KX_GROUPS for expected_codepoint();
    /// Err(PqbenchError::GroupUnavailable { config, group }) if absent.
    pub fn kx_group(self) -> Result<&'static dyn SupportedKxGroup, PqbenchError>;
    /// CryptoProvider { kx_groups: vec![self.kx_group()?],
    ///                  cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
    ///                  ..aws_lc_rs::default_provider() }
    pub fn crypto_provider(self) -> Result<Arc<CryptoProvider>, PqbenchError>;
    pub fn from_codepoint(cp: u16) -> Option<Self>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertProfile { #[value(name = "ecdsa_p256")] EcdsaP256, #[value(name = "mldsa44")] Mldsa44 }
impl CertProfile {
    pub const ALL: [CertProfile; 2];
    pub fn as_str(self) -> &'static str;                            // "ecdsa_p256" | "mldsa44"
    pub fn rcgen_algorithm(self) -> &'static rcgen::SignatureAlgorithm; // PKCS_ECDSA_P256_SHA256 | PKCS_ML_DSA_44
    pub fn signature_algorithm_label(self) -> &'static str;         // "ECDSA_P256_SHA256" | "ML_DSA_44"
    pub fn probe_available(self) -> Result<(), rcgen::Error>;       // KeyPair::generate_for(alg).map(|_| ())
}

#[derive(Clone, Debug)]
pub struct HandshakeConfig {
    pub kex: KeyExchangeConfig,
    pub sni: String,                     // validated DNS name
    pub timeout: std::time::Duration,
}

/// Every rustls::Error raised while BUILDING a config (roots.add on undecodable CA DER,
/// with_protocol_versions, with_single_cert chain/key mismatch) is a configuration error:
/// `.map_err(PqbenchError::config_tls)` → Config(...) → kind "config", exit 2 (§2.6). Never `?` into Tls here.
/// ClientConfig: builder_with_provider(kex.crypto_provider()?)
///   .with_protocol_versions(&[&rustls::version::TLS13]).map_err(PqbenchError::config_tls)?
///   .with_root_certificates(roots).with_no_client_auth();
///   cfg.resumption = Resumption::disabled(); cfg.enable_early_data = false; cfg.enable_sni = true.
pub fn build_client_config(kex: KeyExchangeConfig, ca_pem: &std::path::Path) -> Result<Arc<rustls::ClientConfig>, PqbenchError>;
/// ServerConfig: builder_with_provider(...).with_protocol_versions(&[&TLS13]).map_err(PqbenchError::config_tls)?
///   .with_no_client_auth().with_single_cert(chain, key).map_err(PqbenchError::config_tls)?;
///   cfg.send_tls13_tickets = 0; cfg.send_half_rtt_data = false;
///   cfg.max_early_data_size = 0. Returns the loaded chain too (for peer_cert_chain_bytes).
pub fn build_server_config(kex: KeyExchangeConfig, cert_dir: &std::path::Path)
    -> Result<(Arc<rustls::ServerConfig>, Vec<rustls::pki_types::CertificateDer<'static>>), PqbenchError>;

#[derive(serde::Serialize)] pub struct GroupEntry { pub name: String, pub codepoint: u16, pub codepoint_hex: String, pub config_name: Option<&'static str>, pub available: bool }
#[derive(serde::Serialize)] pub struct ConfigEntry { pub config_name: &'static str, pub group: &'static str, pub codepoint: u16, pub available: bool }
#[derive(serde::Serialize)] pub struct CertProfileEntry { pub name: &'static str, pub available: bool, pub reason: Option<String> }
#[derive(serde::Serialize)] pub struct GroupListing { pub schema_version: u32, pub pqbench_core_version: &'static str, pub rustls_version: &'static str, pub provider_name: &'static str, pub provider_version: &'static str, pub groups: Vec<GroupEntry>, pub configs: Vec<ConfigEntry>, pub cert_profiles: Vec<CertProfileEntry> }
pub fn list_groups() -> GroupListing;
```

### 3.2 `transport.rs`

```rust
use std::io::{Read, Write};
use std::net::TcpStream;

/// Object-safe Read+Write. Blanket impl so any Read+Write type qualifies.
pub trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// The extension point for the later FEC layer.
///
/// Layering (fixed, both roles):
///     rustls Connection  <->  Box<dyn ReadWrite> returned by Transport::wrap
///                        <->  CountingStream<TcpStream>   (wire-level byte counters)
///                        <->  TcpStream
/// The CountingStream sits *below* the transport so bytes_* always mean "bytes on the TCP
/// stream", i.e. on the wire. TcpTransport::wrap is the identity (returns the CountingStream
/// boxed). A future `FecTransport` will implement this trait by wrapping the same
/// CountingStream in an encoder/decoder: TLS records go in unchanged, wire bytes grow by the
/// FEC overhead, and the wire counters below it measure exactly that overhead — no changes to
/// the handshakers, the CLI or the JSON schema are needed (only `transport` changes value).
pub trait Transport: Send + Sync {
    /// Stable identifier written to TrialResult.transport ("tcp" for TcpTransport).
    fn name(&self) -> &'static str;
    /// Wrap the counted TCP stream. Must not perform network I/O.
    fn wrap(&self, stream: crate::counting::CountingStream<TcpStream>) -> Result<Box<dyn ReadWrite>, crate::error::PqbenchError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TcpTransport;
impl Transport for TcpTransport {
    fn name(&self) -> &'static str { "tcp" }
    fn wrap(&self, stream: CountingStream<TcpStream>) -> Result<Box<dyn ReadWrite>, PqbenchError> { Ok(Box::new(stream)) }
}
```

### 3.3 `counting.rs`

```rust
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Shared counters; the Handshaker keeps an Arc clone and reads it after the handshake.
#[derive(Debug)]
pub struct ByteCounters {
    base: Instant,                       // t0 passed at construction; all *_at are offsets from it
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
    read_calls: AtomicU64,
    write_calls: AtomicU64,
    /// bytes_written at the moment of the FIRST read() call (set before the read happens).
    written_before_first_read: OnceLock<u64>,
    /// bytes_read at the moment of the FIRST write()/write_vectored() call.
    read_before_first_write: OnceLock<u64>,
    first_read_at: OnceLock<Instant>,       // when the first read() call was ISSUED (server: ≈ accept — rustls issues the
                                            //   read at once and it blocks until the ClientHello arrives; NOT "first byte received")
    first_data_read_at: OnceLock<Instant>,  // when the first read() that returned >= 1 byte RETURNED (server: first TLS byte read;
                                            //   the server handshake_ns anchor). Never set on Ok(0) / Err.
    first_write_at: OnceLock<Instant>,      // when the first write()/write_vectored() call was made (client: first TLS byte sent)
    deadline_ns: AtomicU64,                 // trial deadline as ns offset from base; u64::MAX = none (see set_deadline)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CounterSnapshot {
    pub bytes_read: u64, pub bytes_written: u64, pub read_calls: u64, pub write_calls: u64,
    pub written_before_first_read: Option<u64>, pub read_before_first_write: Option<u64>,
    pub first_read_ns: Option<u64>, pub first_data_read_ns: Option<u64>, pub first_write_ns: Option<u64>,  // offsets from base
}

impl ByteCounters {
    pub fn new(base: Instant) -> Self;                       // no deadline
    pub fn snapshot(&self) -> CounterSnapshot;
    pub fn first_read_at(&self) -> Option<Instant>;
    pub fn first_data_read_at(&self) -> Option<Instant>;
    pub fn first_write_at(&self) -> Option<Instant>;
    /// Per-syscall deadline enforcement (rustls' complete_io runs the whole handshake in one call and swallows a
    /// socket timeout once bytes moved, so a once-off SO_RCVTIMEO could let a stalled handshake overrun the budget
    /// by up to 2x). Every read/write/write_vectored: Err(TimedOut) if now >= deadline (socket untouched, call still
    /// counted), else inner.arm_{read,write}_timeout(deadline - now) then the syscall. Callers move the deadline to
    /// now + min(remaining, CLOSE_BOUND) for the close phase. Cost: one setsockopt per call (~1 µs).
    pub fn set_deadline(&self, deadline: Instant);
    pub fn clear_deadline(&self);
    pub fn deadline(&self) -> Option<Instant>;
    pub fn remaining_before_deadline(&self) -> io::Result<Option<Duration>>;  // Ok(None) = no deadline
}

/// Socket-timeout re-arming used by the deadline. Implemented for TcpStream (SO_RCVTIMEO / SO_SNDTIMEO);
/// in-memory test doubles use the no-op defaults (`impl ArmTimeout for Duplex {}`).
pub trait ArmTimeout {
    fn arm_read_timeout(&self, remaining: Duration) -> io::Result<()> { Ok(()) }
    fn arm_write_timeout(&self, remaining: Duration) -> io::Result<()> { Ok(()) }
}
impl ArmTimeout for std::net::TcpStream { /* set_read_timeout(Some(remaining)) / set_write_timeout(...) */ }

pub struct CountingStream<S> { inner: S, counters: Arc<ByteCounters> }
impl<S> CountingStream<S> {
    pub fn new(inner: S, base: Instant) -> Self;
    pub fn counters(&self) -> Arc<ByteCounters>;
    pub fn snapshot(&self) -> CounterSnapshot;
    pub fn get_ref(&self) -> &S;
    pub fn into_inner(self) -> S;
}
impl<S: Read + ArmTimeout> Read for CountingStream<S> {
    // Order: set first_read_at / written_before_first_read (OnceLock::set, ignore Err), read_calls += 1, deadline
    // check + arm, then inner.read(); on Ok(n): if n > 0 set first_data_read_at, bytes_read += n. Errors propagate
    // unchanged (WouldBlock/TimedOut included).
}
impl<S: Write + ArmTimeout> Write for CountingStream<S> {
    // write: set first_write_at / read_before_first_write, write_calls += 1, deadline check + arm, inner.write();
    //        Ok(n) => bytes_written += n.
    // write_vectored: SAME as write but forwards to inner.write_vectored(bufs). MANDATORY: rustls writes every queued
    //        record of a flight with one write_vectored (ChunkVecBuffer::write_to, <= 64 iovecs); std's default would
    //        write only the first slice via write(), turning each TLS record into its own syscall and, with TCP_NODELAY,
    //        its own segment (server flight = 3 segments instead of 1). One write_calls per call = per syscall.
    //        Do NOT override is_write_vectored (unstable `can_vector`; rustls never queries it). Any future transport
    //        wrapper above the CountingStream (FecTransport) must forward write_vectored too.
    // flush: inner.flush() (not counted).
}
```

Unit tests (in-file): a `Cursor`/pipe-based test asserting markers and totals; a loopback test
(`TcpListener` on 127.0.0.1:0) running a full classical handshake through two `CountingStream`s in
two threads asserting `client.bytes_written == server.bytes_read`, `client_hello_bytes` equals the
5-byte-header-declared record length + 5, and `handshake_kind == Full`.

### 3.4 `tcpinfo.rs`

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct TcpInfoSummary { pub total_retrans: u32, pub lost: u32, pub retrans: u32, pub snd_mss: u32, pub snd_cwnd: u32, pub rtt_us: u32, pub rttvar_us: u32, pub rto_us: u32 }
/// getsockopt(fd, libc::SOL_TCP, libc::TCP_INFO, &mut libc::tcp_info, &mut len). Returns None (never Err) on any failure,
/// so a kernel quirk can never fail a trial. Take `fd` with `std::os::fd::AsRawFd` BEFORE the stream is boxed.
pub fn read_tcp_info(fd: std::os::fd::RawFd) -> Option<TcpInfoSummary>;
/// libc::poll on one fd for POLLIN with timeout; Ok(true)=readable, Ok(false)=timed out.
pub fn wait_readable(fd: std::os::fd::RawFd, timeout: std::time::Duration) -> std::io::Result<bool>;
```

### 3.5 `result.rs`

```rust
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct NegotiatedGroup { pub name: String, pub codepoint: u16 }
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct ErrorInfo { pub kind: &'static str /* serde: String on deserialize side; use String */, pub message: String }
#[derive(Clone, Copy, Debug, Default, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Timestamps { pub epoch_start_ns: u64, pub ready_ns: Option<u64>, pub accept_ns: Option<u64>, pub connect_start_ns: Option<u64>, pub connect_end_ns: Option<u64>, pub first_write_ns: Option<u64>, pub first_read_ns: Option<u64>, pub handshake_end_ns: Option<u64>, pub close_ns: Option<u64> }
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role { Client, Server }

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct TrialResult {
    pub schema_version: u32,                       // 1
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
    pub timestamps: Timestamps,
    pub transport: String,
    pub rustls_version: String,
    pub provider_name: String,
    pub provider_version: String,
    pub pqbench_core_version: String,
    pub pid: u32,
}
impl TrialResult {
    /// All Option fields None, success=false, error=None, counters 0, versions filled, pid filled.
    pub fn empty(role: Role, kex: KeyExchangeConfig, sni: &str, transport: &str, epoch_start_ns: u64) -> Self;
    pub fn fail(mut self, err: &PqbenchError) -> Self;     // success=false, error=Some(err.info())
    pub fn to_json_line(&self) -> Result<String, serde_json::Error>;  // serde_json::to_string + "\n"
}
```

### 3.6 `handshake/mod.rs`, `client.rs`, `server.rs`

```rust
pub trait Handshaker {
    /// Performs ONE handshake and returns the result. Measurement failures that still produce a
    /// TrialResult (kex mismatch, HRR, TLS alert) are returned as Ok(result with success=false);
    /// Err is reserved for failures before a TrialResult can be populated (config errors).
    fn run(&self) -> Result<TrialResult, PqbenchError>;
}

pub struct ClientHandshaker { pub connect: std::net::SocketAddr, pub config: HandshakeConfig, pub ca: std::path::PathBuf, pub transport: Box<dyn Transport> }
pub struct ServerHandshaker { pub bind: std::net::SocketAddr, pub config: HandshakeConfig, pub cert_dir: std::path::PathBuf, pub transport: Box<dyn Transport>,
                              pub ready_sink: Box<dyn Fn(std::net::SocketAddr) + Send> /* prints READY to stderr in main */ }
impl Handshaker for ClientHandshaker {}
impl Handshaker for ServerHandshaker {}

/// Shared post-handshake validation: handshake_kind must be Some(Full) (else HelloRetryRequest or Protocol error),
/// negotiated codepoint must equal config.kex.expected_codepoint() (else KexMismatch).
pub fn validate_negotiation(common: &rustls::CommonState, kex: KeyExchangeConfig) -> Result<NegotiatedGroup, PqbenchError>;
```

Client measurement procedure (normative):
1. `t0 = Instant::now()`, `epoch_start_ns = SystemTime::now()` unix ns. `result = TrialResult::empty(...)`.
2. Build `ClientConfig` (§3.1) and `ClientConnection::new(cfg, ServerName::try_from(sni.to_string())?)
   .map_err(PqbenchError::config_tls)?`. Any error here → `Err(PqbenchError::Config)` (rustls errors are
   mapped to `Config` via `config_tls`, never left as `Tls`) → main prints `result.fail(&e)` with exit 2.
3. `connect_start = Instant::now()`; `TcpStream::connect_timeout(&addr, remaining_budget(t0, timeout))`;
   `connect_end`. `tcp_connect_ns = connect_end - connect_start`. Timeout/refused → `io`/`timeout` failure
   (exit 1/3).
4. `set_nodelay(true)`, `set_read_timeout/set_write_timeout(Some(timeout - elapsed))` (upper bound only),
   take `fd`, `local_addr/peer_addr`. `counting = CountingStream::new(tcp, t0)`; `counters =
   counting.counters()`; `counters.set_deadline(t0 + timeout)` (per-syscall enforcement, §3.3);
   `io = transport.wrap(counting)?`.
5. `while conn.is_handshaking() { conn.complete_io(&mut io)?; }` — errors map: `io::ErrorKind::TimedOut |
   WouldBlock` → `Timeout`; `InvalidData` carrying a `rustls::Error` (via `get_ref().downcast_ref`) → `Tls`;
   other → `Io`. `handshake_end = Instant::now()`.
6. `snap = counters.snapshot()`. Then:
   `handshake_ns = handshake_end - first_write_at` (first TLS byte sent);
   `total_ns = handshake_end - connect_start`;
   `bytes_client_to_server = snap.bytes_written`; `bytes_server_to_client = snap.bytes_read`;
   `client_hello_bytes = snap.written_before_first_read`;
   `server_flight_bytes = snap.bytes_read` (**total bytes read during the handshake**. Rationale: the
   client queues its 6-byte CCS as soon as it processes ServerHello and `complete_io` writes it
   between reads, so "bytes read before the second write" undercounts multi-segment flights. Since
   the server sends nothing after its first flight until it has the client's Finished, and
   tickets are disabled, total-bytes-read-at-handshake-end equals the first flight exactly.)
   `read_calls/write_calls`, `tcp_info = read_tcp_info(fd)`, `peer_cert_chain_bytes/cert_chain_len` from
   `conn.peer_certificates()`, `tls_version/cipher_suite/handshake_kind` from `CommonState`.
7. `validate_negotiation` → on `Err` set `success=false, error`, still return `Ok(result)` (exit 1).
8. Close: `conn.send_close_notify()`; `while conn.wants_write() { conn.write_tls(&mut io)?; }`; then loop
   `conn.read_tls` + `process_new_packets` until `IoState::peer_has_closed()` or `read_tls` returns 0,
   bounded by `min(remaining timeout, 2 s)` (a timeout here is **not** a failure). `close_ns`.
   `post_handshake_bytes_* = snapshot − handshake-end snapshot`.
9. `success = true` unless set false above.

Server measurement procedure (normative):
1. `t0`, `epoch_start_ns`, `result = TrialResult::empty(Server, ...)`.
2. Build `ServerConfig` + chain (§3.1); `TcpListener::bind(bind)`; `ready_sink(local_addr)` (main prints
   `READY ip:port` to stderr and flushes); `ready_ns`.
3. `wait_readable(listener.as_raw_fd(), timeout)` → `Ok(false)` ⇒ `Timeout` failure. `accept()` → `accept_ns`.
   `set_nodelay(true)`, read/write timeouts = remaining (upper bound); `fd`, addrs; `CountingStream` +
   `counters.set_deadline(t0 + timeout)`; `transport.wrap`. `ServerConnection::new(cfg)` (after accept,
   i.e. after READY: a failure here is a trial error `tls`/exit 1, not exit 2; it cannot fail with the
   default fragment size).
4. `while conn.is_handshaking() { conn.complete_io(&mut io)?; }` → `handshake_end`.
5. `handshake_ns = handshake_end - first_data_read_at` (return of the first `read()` that delivered a
   byte — NOT `first_read_at`, which is ≈ accept because the first read is issued immediately and blocks
   for the ClientHello); `total_ns = handshake_end - accept_at`;
   `bytes_client_to_server = snap.bytes_read`; `bytes_server_to_client = snap.bytes_written`;
   `client_hello_bytes = snap.read_before_first_write`; `server_flight_bytes = snap.bytes_written`;
   `peer_cert_chain_bytes` = Σ DER lengths of the loaded chain; `cert_chain_len` = chain.len();
   `tcp_info`; negotiation fields; `validate_negotiation`.
6. Close: read (`read_tls`/`process_new_packets`) until `peer_has_closed()` or EOF, bounded by
   `min(remaining, 2 s)`; then `send_close_notify`, write out, `shutdown(Both)`; `close_ns`.

Known values to sanity-check in tests over 127.0.0.1 (ecdsa_p256 depth 1): classical
`client_hello_bytes` ≈ 200–260; hybrid ≈ 1400–1470 (one share of 1216 B); pq_only ≈ 1370–1440;
server flight ≈ 1.0–1.5 KB (classical) / ≈ 2.1–2.6 KB (hybrid/pq: 1120/1088 B server share).

### 3.7 `error.rs`

```rust
#[derive(Debug, thiserror::Error)]
pub enum PqbenchError {
    #[error("configuration: {0}")]                          Config(String),
    #[error("kx group {group} for config {config} is not offered by this provider")]
                                                            GroupUnavailable { config: &'static str, group: &'static str },
    #[error("io: {0}")]                                     Io(#[from] std::io::Error),
    #[error("tls: {0}")]                                    Tls(#[from] rustls::Error),
    #[error("pem: {0}")]                                    Pem(#[from] rustls::pki_types::pem::Error),
    #[error("invalid server name: {0}")]                    ServerName(#[from] rustls::pki_types::InvalidDnsNameError),
    #[error("certificate generation: {0}")]                 CertGen(#[from] rcgen::Error),
    #[error("timeout after {0:?}")]                         Timeout(std::time::Duration),
    #[error("handshake used HelloRetryRequest (kind {kind}); measurement invalid")]
                                                            HelloRetryRequest { kind: String },
    #[error("negotiated group {got} (0x{codepoint:04x}) != expected {expected}")]
                                                            KexMismatch { expected: &'static str, got: String, codepoint: u16 },
    #[error("protocol: {0}")]                               Protocol(String),
    #[error("json: {0}")]                                   Json(#[from] serde_json::Error),
}
impl PqbenchError {
    pub fn kind(&self) -> &'static str;   // config|config|io|tls|config|config|certgen|timeout|hello_retry_request|kex_mismatch|protocol|protocol
    pub fn exit_code(&self) -> i32;       // Config/GroupUnavailable/Pem/ServerName -> 2; Timeout -> 3; everything else -> 1
    pub fn info(&self) -> ErrorInfo;      // { kind: kind(), message: to_string() }
    /// Config(format!("tls configuration: {err}")): for rustls errors raised while BUILDING the configuration
    /// (§3.1 builders, ClientConnection::new) — deterministic, before READY / before connecting → kind config, exit 2.
    /// `Tls` (exit 1) is reserved for handshake-time errors, which arrive through `from_io`.
    pub fn config_tls(err: rustls::Error) -> Self;
    pub fn from_io(err: std::io::Error, budget: Duration) -> Self;  // TimedOut|WouldBlock -> Timeout; InvalidData(rustls) -> Tls; else Io
}
```

### 3.8 `main.rs`

`clap` derive: `Cli { #[command(subcommand)] cmd: Cmd }`,
`enum Cmd { Server(ServerArgs), Client(ClientArgs), ListGroups, GenCerts(GenCertsArgs) }` with the flags
of §2 (`--bind`/`--connect: SocketAddr`, `--kex: KeyExchangeConfig`, `--cert-dir/--ca: PathBuf`,
`--sni: String` default `pqbench.local`, `--timeout-ms: u64`). Dispatch:

```
match handshaker.run() {
    Ok(r)  => { print json line; exit(if r.success {0} else {r.error.exit_code_for_kind()}) }   // kind->code: timeout 3, config 2, else 1
    Err(e) => { print TrialResult::empty(..).fail(&e).to_json_line(); exit(e.exit_code()) }
}
```
`list-groups` → `serde_json::to_string(&list_groups())`, exit 0. `gen-certs` → `certs::generate(args)` → manifest JSON.
`main` is the only place `std::process::exit` and `unwrap/expect` may appear.

### 3.9 `certs.rs`

```rust
pub struct GenCertsArgs { pub out: PathBuf, pub profiles: Vec<CertProfile>, pub depths: Vec<u8>, pub force: bool }
pub struct GeneratedChain { pub chain_pem: Vec<String> /* leaf first */, pub root_pem: String, pub leaf_pem: String, pub leaf_key_pem: String, pub chain_der_bytes: u64, pub leaf_der_bytes: u64 }
pub fn generate_chain(profile: CertProfile, depth: u8) -> Result<GeneratedChain, PqbenchError>;   // depth 1..=3, intermediates = depth-1
pub fn generate(args: &GenCertsArgs) -> Result<serde_json::Value /* manifest */, PqbenchError>;
```
Implementation follows `rust-api.md` §8 (rcgen 0.14 `CertifiedIssuer::self_signed / signed_by`,
`params.signed_by(&leaf_key, &issuer)`). Include a unit test that generates `(ecdsa_p256, 3)` and
`(mldsa44, 2)` and completes an in-process loopback handshake with each (this is the ML-DSA gate).

---

## 4. `pqbench/commands.py` (I2)

```python
class CommandError(PqbenchError):
    def __init__(self, argv: Sequence[str], returncode: int, stdout: str, stderr: str) -> None  # attrs of same names
class CommandTimeout(PqbenchError):
    def __init__(self, argv: Sequence[str], timeout: float, stdout: str, stderr: str) -> None

@dataclass(frozen=True, slots=True)
class CompletedCommand:
    argv: tuple[str, ...]
    returncode: int
    stdout: str          # "" when capture=False
    stderr: str
    duration_s: float
    @property
    def ok(self) -> bool: return self.returncode == 0

class ProcessHandle(Protocol):           # subset of subprocess.Popen[str] we rely on
    pid: int
    args: Sequence[str]
    stdout: IO[str] | None
    stderr: IO[str] | None
    def poll(self) -> int | None: ...
    def wait(self, timeout: float | None = None) -> int: ...      # raises subprocess.TimeoutExpired
    def send_signal(self, sig: int) -> None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...
    @property
    def returncode(self) -> int | None: ...

class CommandRunner(Protocol):
    def run(self, argv: Sequence[str], *, check: bool = False, capture: bool = True,
            timeout: float | None = None, input: str | None = None,
            env: Mapping[str, str] | None = None) -> CompletedCommand: ...
        # check=True and rc!=0 -> CommandError; timeout -> CommandTimeout (process killed first).
        # text mode (utf-8, errors="replace"); never shell=True.
    def popen(self, argv: Sequence[str], *, stdout: bool = True, stderr: bool = True,
              stdin: bool = False, start_new_session: bool = True,
              env: Mapping[str, str] | None = None) -> ProcessHandle: ...
        # stdout/stderr True -> PIPE (text, line-buffered); False -> DEVNULL. stdin True -> PIPE else DEVNULL.

class SubprocessRunner:                 # real implementation of CommandRunner
    def __init__(self, *, logger: logging.Logger | None = None) -> None
    run / popen as above (subprocess.run / subprocess.Popen, start_new_session passed through)

@dataclass(frozen=True, slots=True)
class FakeResponse:
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""
    raise_timeout: bool = False           # run(): raise CommandTimeout instead of returning
    stderr_lines: tuple[str, ...] = ()    # popen(): lines made available on the fake process's stderr
    stdout_text: str = ""                 # popen(): full stdout text
    exit_after_s: float | None = 0.0      # popen(): None = never exits until killed
    delay_s: float = 0.0                  # run(): simulated duration (not slept)

Matcher = Callable[[tuple[str, ...]], bool]

class FakeRunner:                       # CommandRunner for tests; ALSO records every call
    def __init__(self, *, default: FakeResponse | None = FakeResponse()) -> None
        # default=None -> unmatched argv raises AssertionError(f"unexpected command: {argv}")
    def expect(self, prefix: Sequence[str] | Matcher, response: FakeResponse, *, times: int | None = None) -> None
        # prefix matches argv[:len(prefix)] == tuple(prefix); a callable matches when it returns True.
        # First matching expectation wins; `times` limits how often it is consumed (None = unlimited).
    def expect_contains(self, *tokens: str, response: FakeResponse) -> None   # all tokens present in argv
    calls: list[tuple[str, ...]]        # every argv, run() and popen(), in order
    run_calls: list[tuple[str, ...]]
    popen_calls: list[tuple[str, ...]]
    processes: list[FakeProcess]        # handles returned by popen, in order
    def run(...) -> CompletedCommand      # per protocol; check=True + rc!=0 -> CommandError
    def popen(...) -> FakeProcess
    def assert_called(self, prefix: Sequence[str]) -> tuple[str, ...]         # returns the first match or AssertionError
    def assert_not_called(self, prefix: Sequence[str]) -> None
    def calls_matching(self, prefix: Sequence[str]) -> list[tuple[str, ...]]

class FakeProcess:                      # satisfies ProcessHandle
    pid: int (unique, starts at 40000)
    args, stdout (io.StringIO of stdout_text), stderr (io.StringIO of "\n".join(stderr_lines)+"\n")
    signals: list[int]                  # every send_signal/terminate(SIGTERM)/kill(SIGKILL)
    def poll(): returncode if exited (exit_after_s == 0.0 -> immediately; None -> only after kill/terminate/send_signal)
    def wait(timeout=None): if never exits and no signal received -> raise subprocess.TimeoutExpired(args, timeout)
    # any signal makes the process "exit" with returncode = -signal (like Popen) unless a response returncode was given.

class RecordingRunner:                  # wraps a real runner, records argv like FakeRunner; used by check-env --verbose
    def __init__(self, inner: CommandRunner) -> None
    calls: list[tuple[str, ...]]
    run / popen delegate and append.
```

Every root-requiring class in this design takes a `CommandRunner` in its constructor and issues
**all** system commands through it. No `subprocess` import outside `commands.py` and
`tests/fake_core.py`.

---

## 5. `pqbench/profiles.py` (I2)

```python
class KexConfig(enum.StrEnum):     CLASSICAL = "classical"; HYBRID = "hybrid"; PQ_ONLY = "pq_only"
class CertProfile(enum.StrEnum):   ECDSA_P256 = "ecdsa_p256"; MLDSA44 = "mldsa44"
KEX_GROUP_NAMES: Final[Mapping[KexConfig, str]] = {CLASSICAL: "X25519", HYBRID: "X25519MLKEM768", PQ_ONLY: "MLKEM768"}
KEX_CODEPOINTS: Final[Mapping[KexConfig, int]] = {CLASSICAL: 0x001D, HYBRID: 0x11EC, PQ_ONLY: 0x0201}
DELAY_MODEL: Final[str] = "rtt_split_half_per_direction"
LOSS_MODEL: Final[str] = "per_direction"
JITTER_MODEL: Final[str] = "rtt_split_half_per_direction"

@dataclass(frozen=True, slots=True)
class NetworkProfile:
    """latency_ms is the TARGET ROUND-TRIP TIME. NetemController installs latency_ms/2 of delay on
    the egress of EACH veth end, so configured_rtt_ms == latency_ms. jitter_ms is likewise an RTT-level
    figure (per-direction jitter = jitter_ms/2, uniform). loss_pct is the PER-DIRECTION independent
    drop probability in percent (end-to-end round-trip loss = 100*(1-(1-p)^2))."""
    latency_ms: float
    jitter_ms: float = 0.0
    loss_pct: float = 0.0
    mtu: int = 1500
    bandwidth_mbit: float | None = None
    def __post_init__(self) -> None:
        # coerce latency_ms/jitter_ms/loss_pct to float, mtu to int, bandwidth to float|None via object.__setattr__
        # validate: latency_ms >= 0; 0 <= jitter_ms <= latency_ms; 0 <= loss_pct < 100; mtu == 1500 (ValueError otherwise —
        # this build only supports 1500; message must say so); bandwidth_mbit is None or > 0
    @property
    def profile_id(self) -> str:
        # hashlib.sha1(json.dumps({"bandwidth_mbit": self.bandwidth_mbit, "jitter_ms": self.jitter_ms,
        #   "latency_ms": self.latency_ms, "loss_pct": self.loss_pct, "mtu": self.mtu},
        #   sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:12]
        # NOTE floats serialise as 20.0 / 0.5 (post_init coercion makes this stable); None -> null.
    @property
    def per_direction_delay_ms(self) -> float: latency_ms / 2
    @property
    def per_direction_jitter_ms(self) -> float: jitter_ms / 2
    @property
    def configured_rtt_ms(self) -> float: latency_ms
    @property
    def loss_pct_e2e_roundtrip(self) -> float: 100 * (1 - (1 - loss_pct/100) ** 2)
    @property
    def rtt_jitter_std_ms(self) -> float: jitter_ms * 0.408  (sqrt(2)/sqrt(3)/2)
    def label(self) -> str: f"{latency_ms:g}ms/{loss_pct:g}%" (+ f"/j{jitter_ms:g}" if jitter, + f"/{bandwidth_mbit:g}mbit" if set)
    def to_dict(self) -> dict[str, float | int | None]
    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> NetworkProfile

@dataclass(frozen=True, slots=True)
class TrialConfig:
    profile: NetworkProfile
    kex_config: KexConfig
    cert_profile: CertProfile
    chain_depth: int                       # 1 | 2 | 3 (validated)
    repetition_index: int                  # 0-based, per cell, EXECUTION order (see §8.2)
    is_warmup: bool
    capture_packets: bool
    @property
    def cell_key(self) -> tuple[str, str, str, int]: (profile.profile_id, kex_config.value, cert_profile.value, chain_depth)
    @property
    def trial_key(self) -> tuple[str, str, str, int, int]: cell_key + (repetition_index,)
    def cert_dir(self, cert_root: Path) -> Path: cert_root / cert_profile.value / f"depth{chain_depth}"
```

---

## 6. `pqbench/netns.py` (I2)

All argv lists are produced by pure builder classes so tests assert them exactly. Constants:
`CLIENT_MAC = "02:50:51:00:00:01"`, `SERVER_MAC = "02:50:51:00:00:02"`.

```python
class NetnsError(PqbenchError)            # base for this module
class NotRootError(NetnsError)            # "RTNETLINK answers: Operation not permitted" or euid != 0 when require_root=True
class NetemVerificationError(NetnsError)
class RttVerificationError(NetnsError)

@dataclass(frozen=True, slots=True)
class NamespaceSpec:
    client_ns: str = "ns_client"; server_ns: str = "ns_server"
    veth_client: str = "veth-c"; veth_server: str = "veth-s"
    client_ip: str = "10.0.0.1"; server_ip: str = "10.0.0.2"; prefix_len: int = 24; mtu: int = 1500
    client_mac: str = CLIENT_MAC; server_mac: str = SERVER_MAC

class NetnsCommands:                      # pure argv builders (staticmethods), all return list[str]
    netns_del(ns) -> ["ip","netns","del",ns]
    netns_add(ns) -> ["ip","netns","add",ns]
    link_del_root(dev) -> ["ip","link","del",dev]
    veth_add_in_ns(spec) -> ["ip","link","add",spec.veth_client,"address",spec.client_mac,"mtu",str(spec.mtu),"netns",spec.client_ns,
                             "type","veth","peer","name",spec.veth_server,"address",spec.server_mac,"mtu",str(spec.mtu),"netns",spec.server_ns]
    veth_add_root(spec) -> ["ip","link","add",veth_client,"address",client_mac,"type","veth","peer","name",veth_server,"address",server_mac]   # fallback
    link_set_netns(dev, ns) -> ["ip","link","set","dev",dev,"netns",ns]
    link_set_mtu(ns, dev, mtu) -> ["ip","-n",ns,"link","set","dev",dev,"mtu",str(mtu)]
    disable_ipv6(ns) -> ["ip","netns","exec",ns,"sysctl","-q","-w","net.ipv6.conf.all.disable_ipv6=1","net.ipv6.conf.default.disable_ipv6=1"]
    link_up(ns, dev) -> ["ip","-n",ns,"link","set","dev",dev,"up"]
    addr_add(ns, dev, ip, prefix) -> ["ip","-n",ns,"addr","add",f"{ip}/{prefix}","dev",dev]
    offloads_off(ns, dev) -> ["ip","netns","exec",ns,"ethtool","-K",dev,"tso","off","gso","off","gro","off","tx","off"]
    offloads_show(ns, dev) -> ["ip","netns","exec",ns,"ethtool","-k",dev]
    neigh_replace(ns, ip, mac, dev) -> ["ip","-n",ns,"neigh","replace",ip,"lladdr",mac,"dev",dev,"nud","permanent"]
    link_show_json(ns, dev) -> ["ip","-n",ns,"-j","link","show","dev",dev]
    addr_show_json(ns, dev) -> ["ip","-n",ns,"-j","addr","show","dev",dev]
    netns_list() -> ["ip","netns","list"]
    tcp_metrics_flush(ns) -> ["ip","-n",ns,"tcp_metrics","flush"]
    sysctl_read(ns, keys) -> ["ip","netns","exec",ns,"sysctl","-n",*keys]
    exec_prefix(ns) -> ["ip","netns","exec",ns]

class NamespaceManager:                   # context manager; returns self
    def __init__(self, runner: CommandRunner, client_ns: str = "ns_client", server_ns: str = "ns_server",
                 veth_client: str = "veth-c", veth_server: str = "veth-s", client_ip: str = "10.0.0.1",
                 server_ip: str = "10.0.0.2", prefix_len: int = 24, mtu: int = 1500, *,
                 disable_offloads: bool = True, require_root: bool = True) -> None
    spec: NamespaceSpec
    client_ns, server_ns, veth_client, veth_server, client_ip, server_ip, mtu   # plain attributes mirroring spec
    @property client_exec_prefix -> list[str]: ["ip","netns","exec",client_ns]
    @property server_exec_prefix -> list[str]
    def __enter__(self) -> NamespaceManager:
        # 0. if require_root and os.geteuid() != 0 -> NotRootError (before any command)
        # 1. cleanup()  (idempotent, tolerant)
        # 2. netns_add x2; veth_add_in_ns — if rc != 0 and stderr does not contain "File exists": run veth_add_root +
        #    link_set_netns x2 (fallback); if "File exists": cleanup() once and retry the primary form once
        # 3. link_set_mtu both (ALWAYS, even though creation passed mtu — "the single most important line"),
        #    disable_ipv6 both, link_up lo both, addr_add both, link_up veth both
        # 4. if disable_offloads: offloads_off both, then offloads_show both and verify_offloads()
        # 5. neigh_replace both directions (client->server_ip/server_mac on veth-c; server->client_ip/client_mac on veth-s)
        # 6. verify(): link_show_json both -> mtu == 1500, "UP" in flags, address == expected MAC, qdisc == "noqueue"
        # Any exception -> cleanup() then re-raise (partial setup never leaks).
    def __exit__(self, *exc) -> None:  cleanup() in finally semantics (never raises on "already clean")
    def cleanup(self) -> None:
        # netns_del client_ns, netns_del server_ns (tolerate stderr containing 'No such file or directory');
        # link_del_root veth_client/veth_server (tolerate 'Cannot find device'); any other error -> NetnsError
        # (except "Operation not permitted" -> NotRootError)
    def verify(self) -> dict[str, Any]           # parsed JSON per device; raises NetnsError on any assertion
    def verify_offloads(self) -> None            # parse ethtool -k: the 4 top-level lines must be 'off'; regex ^(?P<name>[a-z0-9-]+): (?P<state>on|off)
    def flush_tcp_metrics(self) -> None          # tcp_metrics_flush both namespaces (called by SweepExecutor before every trial)
    def snapshot_tcp_sysctls(self) -> dict[str, str]   # sysctl_read in client_ns for the key list in netns-netem.md §9 (best effort; {} on failure)
    def exec_in_client(self, argv: Sequence[str]) -> list[str]: client_exec_prefix + list(argv)
    def exec_in_server(self, argv: Sequence[str]) -> list[str]

class NetemCommands:
    @staticmethod
    def netem_args(profile: NetworkProfile) -> list[str]:
        # ["limit","1000"] + (["delay", f"{round(profile.per_direction_delay_ms*1000)}us"] +
        #   ([f"{round(profile.per_direction_jitter_ms*1000)}us"] if jitter>0 else [])  if latency>0 or jitter>0 else [])
        # + (["loss","random",f"{profile.loss_pct:g}%"] if loss>0 else [])
        # + (["rate", f"{profile.bandwidth_mbit:g}mbit"] if bandwidth else (["rate","1gbit"] if jitter>0 else []))
        # Units are ALWAYS explicit ("25000us"); a bare number would be nanoseconds.
    replace(ns, dev, profile) -> ["tc","-n",ns,"qdisc","replace","dev",dev,"root","netem",*netem_args(profile)]
    delete(ns, dev) -> ["tc","-n",ns,"qdisc","del","dev",dev,"root"]
    show_json(ns, dev) -> ["tc","-n",ns,"-s","-j","qdisc","show","dev",dev]

@dataclass(frozen=True, slots=True)
class NetemCounters: packets: int; drops: int; bytes: int

class NetemController:                    # context manager nested inside NamespaceManager
    def __init__(self, runner: CommandRunner, namespaces: NamespaceManager, profile: NetworkProfile) -> None
    profile: NetworkProfile
    loss_model: Final[str] = "per_direction"; delay_model = DELAY_MODEL; jitter_model = JITTER_MODEL
    @property configured_rtt_ms -> float: profile.latency_ms
    @property per_direction_delay_ms -> float
    @property e2e_loss_pct -> float: profile.loss_pct_e2e_roundtrip
    @property reorder_guard -> str | None: "netem_rate:<x>mbit" | "netem_rate:1gbit" | None
    def __enter__(self) -> NetemController: replace on veth-c in client_ns AND veth-s in server_ns (same args), then verify()
    def __exit__(self, *exc) -> None: remove() in finally semantics; then assert_clean()
    def remove(self) -> None: delete both; tolerate stderr containing "handle of zero"
    def verify(self) -> None: show_json both; kind=="netem", root True; abs(options.delay.delay*1000 - per_direction_delay_ms) < 0.001 when delay>0
                              (key absent when 0); abs(options["loss-random"].loss*100 - loss_pct) < 1e-6 (absent when 0);
                              rate == round(bandwidth_mbit*125000) when set -> else NetemVerificationError
    def assert_clean(self) -> None: show_json both -> kind == "noqueue" else NetemVerificationError (leaked netem = worst failure mode)
    def read_counters(self) -> tuple[NetemCounters, NetemCounters]   # (client egress = c2s, server egress = s2c) from "packets","drops","bytes"
    def describe(self) -> dict[str, Any]   # stored in profile_verifications.netem_json: argv used, tc json both ends

class PingCommand:
    @staticmethod
    def build(ns: str, target_ip: str, count: int, interval_s: float, wait_s: float = 2.0) -> list[str]:
        ["ip","netns","exec",ns,"ping","-n","-c",str(count),"-i",f"{interval_s:g}","-W",f"{wait_s:g}",target_ip]   # NO -q, NO -w
    @staticmethod
    def timeout_s(count, interval_s, rtt_ms, wait_s=2.0) -> float: (count-1)*interval_s + 2*rtt_ms/1000 + wait_s + 3

@dataclass(frozen=True, slots=True)
class RttMeasurement:
    transmitted: int; received: int; loss_pct: float
    min_ms: float; avg_ms: float; max_ms: float; mdev_ms: float
    median_ms: float; p95_ms: float          # from per-reply "time=X ms" lines (numpy percentile linear, or statistics)
    samples_ms: tuple[float, ...]
    raw_output: str
    @property ok_replies -> bool: received >= 10

@dataclass(frozen=True, slots=True)
class RttTolerance: abs_ms: float = 2.0; rel: float = 0.10

@dataclass(frozen=True, slots=True)
class RttVerdict: ok: bool; reason: str; configured_rtt_ms: float; measured: RttMeasurement; tolerance_ms: float

class RttVerifier:
    STATS_RE / RTT_RE / REPLY_RE = re.compile(r"time=(?P<ms>\d+(?:\.(?P<frac>\d+))?) ms")
        # STATS_RE, RTT_RE verbatim from netns-netem.md §4. REPLY_RE captures the fractional
        # digits separately so the reply-line resolution is derived from what ping printed
        # (0 dp -> 1 ms at >= 100 ms RTT); see §13.29.
    def __init__(self, runner: CommandRunner, namespaces: NamespaceManager) -> None
    @staticmethod
    def ping_count(loss_pct: float, base: int = 20) -> int: base if loss==0 else max(base, ceil(base / (1-loss/100)**2))
    def measure(self, count: int = 20, interval_s: float = 0.1, expected_rtt_ms: float = 0.0) -> RttMeasurement
        # runs PingCommand in client_ns towards server_ip; rc 1 (no replies) -> RttMeasurement with received=0, NaN stats;
        # rc 2 or unparsable -> RttVerificationError
    def verify(self, configured_rtt_ms: float, tolerance: RttTolerance = RttTolerance(), *, per_direction_jitter_ms: float = 0.0,
               count: int = 20) -> RttVerdict
        # measurement = self.measure(count, expected_rtt_ms=configured); if received < 10: re-run once with 2*count; still < 10 -> ok=False
        # tol = max(tolerance.abs_ms, tolerance.rel*configured) + 2*J; ok iff |median - configured| <= tol and
        # (configured == 0 or min >= configured - 2*J - 0.5). Never raises for a tolerance miss (the executor decides).
    def measure_loss(self, count: int = 1000, interval_s: float = 0.005) -> RttMeasurement   # loss probe for loss>0 profiles
```

---

## 7. `pqbench/capture.py` (I3)

```python
class CaptureError(PqbenchError)
class CaptureFormatError(CaptureError)      # bad magic / pcapng / truncated header

class TcpdumpCommand:
    @staticmethod
    def build(ns: str, interface: str, pcap_path: Path, bpf_filter: str, *, snaplen: int = 0,
              nano: bool = True, buffer_kib: int = 4096) -> list[str]:
        ["ip","netns","exec",ns,"tcpdump","-i",interface,"-s",str(snaplen),"-n","-U","--immediate-mode","-B",str(buffer_kib),
         "-Z","root", *(["--time-stamp-precision=nano"] if nano else []), "-w",str(pcap_path), bpf_filter]
        # when ns == "" (loopback/functional mode) omit the "ip netns exec ns" prefix.
    @staticmethod
    def bpf_filter(client_ip: str, server_ip: str, server_port: int) -> str:
        f"arp or icmp or (tcp and host {client_ip} and host {server_ip} and port {server_port})"

READY_RE = re.compile(r"listening on (?P<iface>\S+), link-type (?P<lt>\w+)")
SUMMARY_RE = re.compile(r"(\d+) packets? captured, (\d+) packets? received by filter, (\d+) packets? dropped by kernel")

@dataclass(frozen=True, slots=True)
class CaptureProcessStats: captured: int | None; received_by_filter: int | None; dropped_by_kernel: int | None; stderr: str; returncode: int | None

class PacketCapture:                        # context manager; __enter__ starts, __exit__ stops (never raises on stop)
    def __init__(self, runner: CommandRunner, namespace: str, interface: str, pcap_path: Path, bpf_filter: str,
                 snaplen: int = 0, *, nano: bool = True, ready_timeout_s: float = 5.0, stop_grace_s: float = 0.2) -> None
    pcap_path: Path; argv: list[str]
    def start(self) -> None
        # popen via runner (stderr pipe); reader thread appends stderr lines; wait until READY_RE matches or ready_timeout_s
        # -> on timeout kill (SIGKILL) and raise CaptureError(f"tcpdump not ready: {stderr}"); process exited early -> CaptureError.
    def stop(self, *, grace_s: float | None = None) -> CaptureProcessStats
        # sleep grace (default stop_grace_s; TrialRunner passes rtt_s + 0.2), send_signal(SIGINT), wait(5) else kill();
        # join reader thread; parse SUMMARY_RE; idempotent (second call returns cached stats).
    def __enter__(self) -> PacketCapture: start(); return self
    def __exit__(self, *exc) -> None: stop()
    @property
    def stats(self) -> CaptureProcessStats | None

@dataclass(frozen=True, slots=True)
class CapturedPacket:
    sequence: int          # 0-based capture order among IN-FLOW frames
    direction: str         # "c2s" | "s2c"
    size_bytes: int        # Ethernet wire length (pcap len)
    timestamp_ns: int      # absolute epoch ns, exact int
    is_retransmit: bool
    payload_len: int
    tcp_flags: int
    rel_seq: int
    is_out_of_order: bool = False
    is_dup_ack: bool = False

@dataclass(frozen=True, slots=True)
class CaptureSummary:
    packet_count_c2s: int; packet_count_s2c: int               # all in-flow TCP frames (SYN/ACK/FIN/RST/data/retx)
    data_packet_count_c2s: int; data_packet_count_s2c: int     # payload>0 and not retransmit
    max_packet_size: int                                       # max wire length, both directions (0 if empty)
    retransmit_count: int                                      # Σ_d retransmits + syn_retransmits + fin_retransmits (LOWER BOUND at post-qdisc tap)
    direction_changes: int                                     # flights-1 over non-retransmitted data frames; 0 if none
    bytes_c2s_wire: int; bytes_s2c_wire: int                   # Σ wire length per direction
    client_hello_record_bytes: int | None                      # 5 + body of first c2s record iff complete type-22 handshake_type 1
    server_flight_payload_bytes: int | None                    # unique TCP payload bytes of the FIRST s2c flight (comparable to Rust server_flight_bytes)
    server_flight_wire_bytes: int | None                       # Σ wire length of the data frames of that first s2c flight
    server_flight_aligned: bool | None                         # flight boundary falls on a TLS record boundary
    hello_retry_request: bool | None
    offered_groups: tuple[int, ...]                            # key_share groups in the first ClientHello
    selected_group: int | None                                 # ServerHello key_share group
    syn_mss: int | None                                        # MSS option of the client SYN
    syn_to_synack_ns: int | None
    dup_ack_count: int; out_of_order_count: int; foreign_frames: int
    first_ts_ns: int | None; last_ts_ns: int | None
    client_port: int | None
    truncated_tail: bool
    anomalies: tuple[str, ...]                                 # codes below, sorted, unique
    packets: tuple[CapturedPacket, ...]
    @property
    def capture_ok(self) -> bool: no anomaly whose code starts with "CAP_" or "TLS_"
    def to_row_dict(self) -> dict[str, Any]    # everything except packets, keys == trials column names (§9.2)

Anomaly codes (exact strings): CAP_EMPTY, CAP_NO_SYN, CAP_NO_SYNACK, CAP_TRUNCATED, CAP_FOREIGN_FRAMES (warn),
TLS_PARSE_FAIL, TLS_STREAM_GAP, MTU_OVERSIZE, IP_FRAGMENTS, MSS_MISMATCH, HRR, ARP_SEEN, ICMP_SEEN, NO_CLOSE (info).
(KEX_MISMATCH, FLIGHT_MISMATCH, HANDSHAKE_FASTER_THAN_RTT, CAP_KERNEL_DROPS are computed by TrialRunner, which has the
Rust JSON, the configured RTT and the tcpdump stats; it appends them to the same list before storage.)

class PcapAnalyzer:
    def __init__(self, client_ip: str, server_ip: str, *, mtu: int = 1500) -> None
    def analyze(self, pcap_path: Path, server_port: int, *, client_port: int | None = None) -> CaptureSummary
        # raises CaptureFormatError only for a missing/unreadable header; every other problem is an anomaly code.
        # Implementation = port of docs/research/pcap_analysis_prototype.py (PcapFrameReader, FrameDecoder, ByteRangeSet,
        # TcpFlowAnalyzer, reassemble, scan_records, parse_client_hello, parse_server_hello, TlsRecordScanner) with the exact
        # rules of pcap-analysis.md §2.3/§2.4/§3. Non-IPv4 frames -> ARP_SEEN (ethertype 0x0806) ; ICMP -> ICMP_SEEN.
        # MSS_MISMATCH iff syn_mss is not None and syn_mss != mtu - 40. MTU_OVERSIZE iff max_packet_size > mtu + 14.
        # client_port: if given, use it to identify the flow; else learn from the first SYN to server_port.
```

`tests/pcap_synth.py` (I3) = `HandshakeFixture` from the prototype (§5.2 of pcap-analysis.md) with
`write(path: Path, nano: bool = True) -> Path` and `packets() -> list`, importing only
`scapy.layers.l2/inet`, `scapy.packet`, `scapy.utils`. I5's runner tests may import it.

---

## 8. Runner, sweep, environment (I5)

### 8.1 `pqbench/environment.py`

```python
@dataclass(frozen=True, slots=True)
class EnvironmentInfo:
    git_commit: str            # "<sha>" | "<sha>-dirty" | "uncommitted"
    rustls_version: str; provider_name: str; provider_version: str; pqbench_core_version: str
    kex_available: dict[str, bool]      # config name -> available (from list-groups "configs")
    cert_profiles_available: dict[str, bool]; cert_profiles_reason: dict[str, str | None]
    kernel_version: str        # platform.release()
    wsl_version: str           # `wslinfo --version` (WSL package release, e.g. "2.7.14.0"; legacy `--wsl-version` tried second) or "unknown" — never the /proc/version banner, which only restates kernel_version
    cpu_model: str             # /proc/cpuinfo "model name" first match or platform.processor()
    cpu_count: int
    ac_power: str              # "unknown" when /sys/class/power_supply is absent/empty (always on WSL2)
    python_version: str        # platform.python_version()
    initcwnd: int              # 10 unless a route line shows initcwnd N (parsed from `ip route show` in root ns; best effort)
    tcpdump_version: str       # first line of `tcpdump --version` stderr/stdout, or "missing"
    iproute2_version: str      # `ip -V`
    ethtool_version: str
    hostname: str; captured_at: str   # ISO 8601 UTC
    def to_json(self) -> str
    @classmethod
    def from_json(cls, s: str) -> EnvironmentInfo

class EnvironmentCapture:
    def __init__(self, runner: CommandRunner, *, core_binary: Path, repo_root: Path,
                 git_commit_override: str | None = None, proc_root: Path = Path("/proc"), sys_root: Path = Path("/sys")) -> None
    def capture(self) -> EnvironmentInfo    # never raises; unknown fields -> "unknown"/"missing"
    def git_commit(self) -> str             # override if given; else `git -c safe.directory=<repo> rev-parse HEAD` (+ "-dirty" if `git status --porcelain` non-empty); failure -> "uncommitted"
    def list_groups(self) -> dict[str, Any] # runs `<core_binary> list-groups`, json.loads(stdout); on failure {} and versions "unknown"
```

### 8.2 `pqbench/runner.py`

```python
class ExecEnvironment(Protocol):           # satisfied by NamespaceManager (I2) and LoopbackEnvironment (below)
    client_exec_prefix: Sequence[str]; server_exec_prefix: Sequence[str]
    client_ip: str; server_ip: str
    client_ns: str; veth_client: str       # for tcpdump; "" / "lo" in loopback mode

@dataclass(frozen=True, slots=True)
class LoopbackEnvironment:                 # root-free functional testing of the REAL binary over 127.0.0.1 (never for benchmarking)
    client_exec_prefix: tuple[str, ...] = (); server_exec_prefix: tuple[str, ...] = ()
    client_ip: str = "127.0.0.1"; server_ip: str = "127.0.0.1"; client_ns: str = ""; veth_client: str = "lo"

@dataclass(frozen=True, slots=True)
class CoreResult:                          # 1:1 mirror of TrialResult JSON (§2.5); all Optional fields Optional
    role: str; success: bool; error_kind: str | None; error_message: str | None
    kex_config: str; kex_groups_offered: tuple[str, ...]
    kex_group_name: str | None; kex_codepoint: int | None
    tls_version: str | None; cipher_suite: str | None; handshake_kind: str | None; sni: str
    local_addr: str | None; peer_addr: str | None
    tcp_connect_ns: int | None; handshake_ns: int | None; total_ns: int | None
    bytes_client_to_server: int | None; bytes_server_to_client: int | None
    client_hello_bytes: int | None; server_flight_bytes: int | None
    peer_cert_chain_bytes: int | None; cert_chain_len: int | None
    read_calls: int; write_calls: int; post_handshake_bytes_read: int; post_handshake_bytes_written: int
    tcp_info: dict[str, int] | None; timestamps: dict[str, int | None]
    transport: str; rustls_version: str; provider_name: str; provider_version: str; pqbench_core_version: str; pid: int
    raw_json: str
    @classmethod
    def parse(cls, stdout: str) -> CoreResult      # the LAST non-empty line of stdout must be the JSON; raises CoreOutputError
    @property
    def local_port(self) -> int | None

class RunnerError(PqbenchError); class CoreOutputError(RunnerError); class ServerNotReadyError(RunnerError)
READY_RE = re.compile(r"^READY (?P<ip>[\d.]+):(?P<port>\d+)\s*$", re.M)

@dataclass(frozen=True, slots=True)
class TrialOutcome:
    config: TrialConfig
    success: bool
    error_kind: str | None; error_message: str | None
    server_port: int | None; client_port: int | None
    client: CoreResult | None; server: CoreResult | None
    client_exit_code: int | None; server_exit_code: int | None
    client_stderr: str; server_stderr: str
    capture: CaptureSummary | None; capture_stats: CaptureProcessStats | None
    capture_anomalies: tuple[str, ...]      # capture.anomalies + runner-computed codes (KEX_MISMATCH, FLIGHT_MISMATCH, HANDSHAKE_FASTER_THAN_RTT, CAP_KERNEL_DROPS)
    pcap_path: Path | None
    netem_before: tuple[NetemCounters, NetemCounters] | None; netem_after: ...   # filled by SweepExecutor, not TrialRunner (default None)
    started_at: str                         # ISO 8601 UTC
    wall_clock_ns: int                      # server spawn -> outcome built
    @property
    def emulation_anomalies(self) -> tuple[str, ...]: codes in {HANDSHAKE_FASTER_THAN_RTT, MSS_MISMATCH, MTU_OVERSIZE, IP_FRAGMENTS, HRR, KEX_MISMATCH}

class TrialRunner:
    def __init__(self, runner: CommandRunner, namespaces: ExecEnvironment, core_binary: Path, cert_root: Path,
                 pcap_dir: Path, timeout_s: float = 20.0, *, interpreter: Sequence[str] = (), sni: str = "pqbench.local",
                 server_bind_port: int = 0, analyzer: PcapAnalyzer | None = None, clock: Callable[[], float] = time.monotonic) -> None
        # command = [*exec_prefix, *interpreter, str(core_binary), subcommand, ...]; interpreter=(sys.executable,) lets tests run tests/fake_core.py
    def run(self, config: TrialConfig, *, capture_packets: bool, trial_index: int = 0, configured_rtt_ms: float | None = None) -> TrialOutcome
        # capture_packets here means "run tcpdump + PcapAnalyzer for this trial" (the executor passes TrialConfig.capture_packets,
        # which the planner sets from SweepConfig.pcap); whether per-packet rows reach the `packets` table is the executor's decision.
        # NEVER raises for a failed trial; returns success=False with error_kind/message. Sequence:
        # 1. server = runner.popen(server_argv) (stdout+stderr pipes). Poll stderr in a thread until READY_RE or ready timeout
        #    (min(5.0, timeout_s)); server exited early -> read its stdout JSON if any -> failure "server_exit" (exit 2 -> "config").
        # 2. if capture_packets: PacketCapture(runner, namespaces.client_ns, namespaces.veth_client, pcap_dir/f"trial-{trial_index:06d}.pcap",
        #    TcpdumpCommand.bpf_filter(client_ip, server_ip, port)).start(); capture failure -> continue WITHOUT capture (capture=None, anomaly CAP_START_FAILED)
        # 3. client = runner.run(client_argv, timeout=timeout_s); CommandTimeout -> error_kind "timeout", kill server.
        #    Unparsable/empty stdout -> "core_output", EXCEPT exit 2 (clap parse error, §2.6: no JSON, message on stderr) -> "config"
        #    with the stderr tail in the message; the same rule applies to the server's stdout in step 4.
        # 4. server_exit = wait(server, timeout=min(5, timeout_s)) -> stdout JSON; on TimeoutExpired kill (SIGKILL) -> error "server_timeout".
        #    Only subprocess.TimeoutExpired means "still running"; any other exception from wait() is a "runner_error"
        #    (the server is still SIGKILLed in finally, and run() still returns).
        # 5. if capture: stats = capture.stop(grace_s=(configured_rtt_ms or 0)/1000 + 0.2); summary = analyzer.analyze(pcap, port, client_port=client.local_port)
        # 6. success = client.success and server.success and client rc == 0 and server rc == 0 and not emulation anomalies
        #    (an emulation anomaly makes success False with error_kind "emulation:<CODE>").
        # 7. runner-computed anomalies: KEX_MISMATCH (client.kex_codepoint != KEX_CODEPOINTS[config.kex_config] or pcap selected_group differs),
        #    FLIGHT_MISMATCH (client_hello_bytes != client_hello_record_bytes or server_flight_bytes != server_flight_payload_bytes, only when both known),
        #    HANDSHAKE_FASTER_THAN_RTT ((tcp_connect_ns or handshake_ns) < 0.9*(configured_rtt_ms - profile.jitter_ms)*1e6, only when
        #    configured_rtt_ms - jitter_ms > 0: netem's provable RTT floor is latency - jitter, the same floor RttVerifier uses;
        #    jitter == latency disables the per-trial check), CAP_KERNEL_DROPS (dropped_by_kernel>0).
        # finally: kill anything still alive in the order client -> tcpdump -> server (os.killpg on start_new_session handles, fallback proc.kill()).
    def server_argv(self, config: TrialConfig, port: int) -> list[str]
        # [*server_exec_prefix, *interpreter, core, "server", "--bind", f"{server_ip}:{port}", "--kex", kex, "--cert-dir", str(config.cert_dir(cert_root)),
        #  "--timeout-ms", str(int(timeout_s*1000)), "--sni", sni]
    def client_argv(self, config: TrialConfig, port: int) -> list[str]
        # [*client_exec_prefix, *interpreter, core, "client", "--connect", f"{server_ip}:{port}", "--kex", kex, "--ca", str(cert_dir/"ca.pem"),
        #  "--sni", sni, "--timeout-ms", str(int(timeout_s*1000))]
```

Exit-code 2 from either binary is a deterministic configuration problem: the outcome carries
`error_kind="config"`; `SweepExecutor` aborts the sweep after **3 consecutive** `config` failures.

### 8.3 `pqbench/sweep.py`

```python
@dataclass(frozen=True, slots=True)
class SweepConfig:
    latencies_ms: tuple[float, ...]; jitter_ms: tuple[float, ...] = (0.0,); losses_pct: tuple[float, ...] = (0.0,)
    mtu: int = 1500; bandwidth_mbit: float | None = None
    kex_configs: tuple[KexConfig, ...] = ("classical","hybrid","pq_only"); cert_profiles: tuple[CertProfile, ...] = ("ecdsa_p256","mldsa44")
    chain_depths: tuple[int, ...] = (1,)
    repetitions: int = 100; warmup: int = 10
    pcap: bool = True                       # run tcpdump + PcapAnalyzer per trial: packet-level trials columns, capture_ok, pcap emulation guards (§13.16)
    capture_packets: bool = False           # ALSO write per-packet rows to `packets` (SPEC §4.4 opt-in); requires pcap
    rtt_tolerance: RttTolerance = RttTolerance(); trial_timeout_s: float = 20.0
    loss_probe: bool = True                 # ~1000-ping probe on loss>0 profiles, bounded by a hard -w deadline (#30)
    notes: str = ""
    @classmethod
    def load(cls, path: Path) -> SweepConfig      # yaml.safe_load; unknown keys -> ValueError; kex/cert strings -> enums; warmup < repetitions required;
                                                  # duplicates in latencies_ms / jitter_ms / losses_pct (like chain_depths/kex/cert) -> ValueError
    def profiles(self) -> list[NetworkProfile]     # product(latencies, jitter, losses) -> NetworkProfile(l, j, p, mtu, bandwidth); invalid (jitter>latency) skipped with a warning
    def to_json(self) -> str                       # canonical (sort_keys) — stored in runs.sweep_config_json and compared on --resume

@dataclass(frozen=True, slots=True)
class DurationEstimate:
    trials: int; seconds: float; low_s: float; high_s: float
    fixed_s: float; network_s: float; loss_s: float; setup_s: float
    per_trial_overhead_s: float
    def format(self) -> str                        # "15000 trials, ≈ 2.8 h (2.4–4.2 h): fixed 1.67 h, network 0.78 h, loss 0.33 h, setup 0.02 h"

@dataclass(frozen=True, slots=True)
class CellProfile: data_frames: int; server_flight_bytes: int; crypto_s: float = 0.002
DEFAULT_CELL_PROFILES: Mapping[tuple[str, str, int], CellProfile]   # keys (kex, cert, depth); ECDSA: 7/9/9 frames, flights 1.3/2.4/2.4 KB; ML-DSA: +3 frames, +5.5 KB per cert

class SweepPlanner:
    def __init__(self, config: SweepConfig, available_kex: Collection[str], available_certs: Collection[str]) -> None
        # unavailable kex/cert values are dropped from the grid with a logged warning and recorded in run notes by the CLI
    def cells(self) -> list[tuple[NetworkProfile, KexConfig, CertProfile, int]]
    def plan(self, seed: int | None) -> list[TrialConfig]
        # seed None -> random.SystemRandom().randrange(2**31); the CLI/executor must record the seed actually used (planner exposes .seed_used)
        # ALGORITHM (fixed): rng = random.Random(seed); for each profile (in config order) build the list of its cells × repetitions,
        # rng.shuffle it; profile block order = rng.sample(profiles); then walk blocks in order and assign repetition_index per cell
        # in execution order (0,1,2,...), is_warmup = repetition_index < config.warmup. Result is a pure function of (config, seed).
    seed_used: int | None
    def estimate_duration(self, plan: Sequence[TrialConfig], per_trial_overhead_s: float = 0.40,
                          cell_profiles: Mapping[tuple[str,str,int], CellProfile] | None = None) -> DurationEstimate
        # model of pcap-analysis.md §7.1: per trial fixed + rtt*(2.5+extra_rtts) + crypto + p*(2*1.0 + N_data*(rtt+max(rtt/2,0.2)));
        # per profile 0.5 s netem + ping (n*0.1 + rtt + 0.2) (+ 1000*0.005+rtt+0.2 if loss probe and loss>0); low = 0.85*T, high = 1.5*T
    @staticmethod
    def load_calibration(path: Path) -> tuple[float, dict[tuple[str,str,int], CellProfile]] | None   # <db>.calibration.json

class SweepAborted(PqbenchError)

class SweepExecutor:
    def __init__(self, repository: ResultRepository, trial_runner_factory: Callable[[NamespaceManager], TrialRunner],
                 namespace_factory: Callable[[], NamespaceManager], netem_factory: Callable[[NamespaceManager, NetworkProfile], NetemController],
                 rtt_verifier_factory: Callable[[NamespaceManager], RttVerifier], *, config: SweepConfig, environment: EnvironmentInfo,
                 pcap_dir: Path, progress: Callable[[str], None] | None = None, max_consecutive_config_failures: int = 3,
                 capture_failure_abort_fraction: float = 0.05, on_trial_stored: Callable[[Path], None] | None = None) -> None
        # on_trial_stored(path) is the chown hook (cli passes OutputOwnership.adopt); called for each new pcap and once for the db.
    def execute(self, plan: Sequence[TrialConfig], run_id: int, *, resume: bool = False) -> SweepResult
        # 1. if resume: done = repository.completed_trial_keys(run_id); repository.reopen_run(run_id); else done = set()
        #    (resume + capture_packets: warn about stored trials with capture_ok=1, non-zero packet counts and no `packets` rows)
        # 2. with namespace_factory() as ns: for each profile block in plan order (groupby profile_id, preserving order):
        #      pending = [t for t in block if t.trial_key not in done]; skip block if empty
        #      resume only, first block with pending trials: run min(warmup, len(pending)) of its pending configs once more,
        #      discarded (capture off, nothing stored, only `config` failures feed the CONFIG_FAILURES counter), because the
        #      resumed process is cold again; append "resumed <iso>: N discarded warm-up handshake(s) before plan index I" to runs.notes
        #      with netem_factory(ns, profile) as netem:
        #         verdict = rtt_verifier_factory(ns).verify(netem.configured_rtt_ms, config.rtt_tolerance, per_direction_jitter_ms=..., count=RttVerifier.ping_count(loss))
        #         (a PqbenchError from verify() -> SweepAborted("RTT_VERIFICATION_ERROR ...") as before)
        #         loss = verifier.measure_loss() if config.loss_probe and profile.loss_pct > 0 else None
        #           (-w bounded; a PqbenchError here does NOT abort: loss_probe_* stay NULL, the reason is
        #            appended to `reason` behind sweep.LOSS_PROBE_UNAVAILABLE and the block runs on — decision #30)
        #         repository.insert_profile_verification(ProfileVerification(...verdict, loss, netem.describe()))
        #         if not verdict.ok: repository.finish_run(run_id, status="aborted"); raise SweepAborted(f"RTT_OUT_OF_TOLERANCE {profile.label()}: {verdict.reason}")
        #         runner = trial_runner_factory(ns)
        #         for t in pending: ns.flush_tcp_metrics(); before = netem.read_counters(); outcome = runner.run(t, capture_packets=t.capture_packets,
        #             trial_index=<global index in plan>, configured_rtt_ms=netem.configured_rtt_ms); after = netem.read_counters();
        #             (t.capture_packets == config.pcap: "run tcpdump for this trial")
        #             trial = build_trial(run_id, t, outcome, verdict, before, after); trial_id = repository.insert_trial(trial)   # immediate commit
        #             if config.capture_packets and t.capture_packets and outcome.capture is not None:
        #                 repository.insert_packets(trial_id, [PacketRecord(...) for p in outcome.capture.packets])   # immediately after, 2nd commit
        #             (two consecutive commits; a stored trial without its packets rows is reported on resume — see step 1)
        #             consecutive-config-failure and capture-failure-fraction bookkeeping -> SweepAborted when exceeded
        #             progress(...) every trial with a rolling re-estimate
        # 3. repository.finish_run(run_id, status="finished"); return SweepResult(run_id, executed, skipped, failed, aborted_reason=None)
        # Any exception inside propagates AFTER netem/namespace teardown (context managers) and after finish_run(status="aborted").
def build_trial(run_id: int, config: TrialConfig, outcome: TrialOutcome, verdict: RttVerdict | None,
                netem_before: tuple[NetemCounters, NetemCounters] | None, netem_after: ... ) -> Trial   # pure; fully unit-tested

@dataclass(frozen=True, slots=True)
class SweepResult: run_id: int; executed: int; skipped: int; failed: int; aborted_reason: str | None
```

---

## 9. Storage (I4) and `pqbench/__init__.py` (I7)

### 9.1 `pqbench/__init__.py` (exact content, I7)

```python
"""pqbench — post-quantum TLS handshake benchmark harness."""
from __future__ import annotations

__version__ = "0.1.0"


class PqbenchError(Exception):
    """Base class for every exception raised by the pqbench package."""


__all__ = ["PqbenchError", "__version__"]
```

### 9.2 `pqbench/storage/schema.sql` (exact columns; SPEC names verbatim, additions marked +)

```sql
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS runs (
  run_id            INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at        TEXT NOT NULL,            -- ISO 8601 UTC
  finished_at       TEXT,
  git_commit        TEXT NOT NULL,
  rustls_version    TEXT NOT NULL,
  provider_version  TEXT NOT NULL,
  kernel_version    TEXT NOT NULL,
  cpu_model         TEXT NOT NULL,
  notes             TEXT NOT NULL DEFAULT '',
  status            TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','finished','aborted')),   -- +
  provider_name     TEXT NOT NULL DEFAULT 'aws-lc-rs',   -- +
  wsl_version       TEXT, python_version TEXT, tcpdump_version TEXT, ac_power TEXT, initcwnd INTEGER,      -- +
  capture_point     TEXT NOT NULL DEFAULT 'veth-c-post-qdisc',                                             -- +
  timestamp_precision TEXT NOT NULL DEFAULT 'nano',                                                        -- +
  loss_model        TEXT NOT NULL DEFAULT 'per_direction',                                                 -- +
  delay_model       TEXT NOT NULL DEFAULT 'rtt_split_half_per_direction',                                  -- +
  plan_seed         INTEGER,                  -- +
  warmup_count      INTEGER NOT NULL,         -- +
  repetitions       INTEGER NOT NULL,         -- +
  sweep_config_json TEXT NOT NULL,            -- + SweepConfig.to_json()
  environment_json  TEXT NOT NULL,            -- + EnvironmentInfo.to_json()
  cert_profiles_json TEXT NOT NULL DEFAULT '{}', -- + gen-certs manifest availability {"mldsa44": {"available": bool, "reason": str|null}, ...}
  pqbench_version   TEXT NOT NULL DEFAULT ''  -- +
);
CREATE TABLE IF NOT EXISTS trials (
  trial_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(run_id),
  profile_id TEXT NOT NULL,
  latency_ms REAL NOT NULL, jitter_ms REAL NOT NULL, loss_pct REAL NOT NULL, mtu INTEGER NOT NULL,
  bandwidth_mbit REAL,                        -- +
  configured_rtt_ms REAL NOT NULL,            -- + (= latency_ms)
  measured_rtt_ms REAL,                       -- ping MEDIAN of the profile block
  measured_rtt_p95_ms REAL, measured_rtt_min_ms REAL, measured_rtt_mdev_ms REAL, ping_replies INTEGER, ping_sent INTEGER,  -- +
  kex_group TEXT NOT NULL,                    -- CONFIG name: classical|hybrid|pq_only (spec column; see decisions)
  kex_group_name TEXT, kex_codepoint INTEGER, -- + negotiated IANA name / codepoint
  cert_profile TEXT NOT NULL, chain_depth INTEGER NOT NULL,
  repetition_index INTEGER NOT NULL, is_warmup INTEGER NOT NULL CHECK (is_warmup IN (0,1)),
  tcp_connect_ns INTEGER, handshake_ns INTEGER, total_ns INTEGER,          -- client-side
  server_handshake_ns INTEGER, server_total_ns INTEGER,                     -- +
  bytes_c2s INTEGER, bytes_s2c INTEGER, client_hello_bytes INTEGER, server_flight_bytes INTEGER,   -- client-side
  server_bytes_c2s INTEGER, server_bytes_s2c INTEGER, server_client_hello_bytes INTEGER, server_server_flight_bytes INTEGER,  -- +
  peer_cert_chain_bytes INTEGER, cert_chain_len INTEGER,                    -- +
  tls_version TEXT, cipher_suite TEXT, handshake_kind TEXT, sni TEXT,       -- +
  packet_count_c2s INTEGER, packet_count_s2c INTEGER, max_packet_size INTEGER, retransmit_count INTEGER,
  data_packet_count_c2s INTEGER, data_packet_count_s2c INTEGER, direction_changes INTEGER,          -- +
  dup_ack_count INTEGER, out_of_order_count INTEGER, foreign_frames INTEGER,                          -- +
  bytes_c2s_wire INTEGER, bytes_s2c_wire INTEGER,                                                    -- +
  client_hello_record_bytes INTEGER, server_flight_payload_bytes INTEGER, server_flight_wire_bytes INTEGER, server_flight_aligned INTEGER,  -- +
  hello_retry_request INTEGER, offered_groups TEXT, selected_group INTEGER, syn_mss INTEGER, syn_to_synack_ns INTEGER,  -- + offered_groups: JSON list, '[]' when unknown
  capture_ok INTEGER, capture_issues TEXT, pcap_path TEXT,  -- + capture_ok/pcap_path NULL when not captured; capture_issues always a JSON list ('[]' when none); use capture_ok IS NULL to find un-captured trials
  tcpdump_captured INTEGER, tcpdump_received_by_filter INTEGER, tcpdump_dropped_by_kernel INTEGER,   -- +
  client_tcpi_total_retrans INTEGER, server_tcpi_total_retrans INTEGER, client_tcpi_snd_mss INTEGER, client_tcpi_snd_cwnd INTEGER, client_tcpi_rtt_us INTEGER,  -- +
  netem_pkts_c2s INTEGER, netem_drops_c2s INTEGER, netem_pkts_s2c INTEGER, netem_drops_s2c INTEGER, -- + deltas over the trial
  server_port INTEGER, client_port INTEGER,                                                          -- +
  started_at TEXT NOT NULL, wall_clock_ns INTEGER,                                                   -- +
  client_exit_code INTEGER, server_exit_code INTEGER, error_kind TEXT,                               -- +
  client_json TEXT, server_json TEXT,                                                                -- + raw TrialResult lines
  success INTEGER NOT NULL CHECK (success IN (0,1)),
  error_message TEXT,
  UNIQUE (run_id, profile_id, kex_group, cert_profile, chain_depth, repetition_index)
);
CREATE INDEX IF NOT EXISTS idx_trials_condition ON trials (run_id, profile_id, kex_group, cert_profile);
CREATE TABLE IF NOT EXISTS packets (
  packet_id INTEGER PRIMARY KEY AUTOINCREMENT,
  trial_id INTEGER NOT NULL REFERENCES trials(trial_id),
  sequence INTEGER NOT NULL, direction TEXT NOT NULL CHECK (direction IN ('c2s','s2c')),
  size_bytes INTEGER NOT NULL, timestamp_ns INTEGER NOT NULL, is_retransmit INTEGER NOT NULL CHECK (is_retransmit IN (0,1)),
  payload_len INTEGER, tcp_flags INTEGER, rel_seq INTEGER, is_out_of_order INTEGER, is_dup_ack INTEGER   -- +
);
CREATE INDEX IF NOT EXISTS idx_packets_trial ON packets (trial_id, sequence);
CREATE TABLE IF NOT EXISTS profile_verifications (      -- + one row per (run, profile block execution)
  verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(run_id), profile_id TEXT NOT NULL, verified_at TEXT NOT NULL,
  configured_rtt_ms REAL NOT NULL, tolerance_ms REAL NOT NULL, ok INTEGER NOT NULL, reason TEXT,
  ping_sent INTEGER, ping_received INTEGER, ping_loss_pct REAL,
  rtt_min_ms REAL, rtt_avg_ms REAL, rtt_max_ms REAL, rtt_mdev_ms REAL, rtt_median_ms REAL, rtt_p95_ms REAL,
  loss_probe_sent INTEGER, loss_probe_received INTEGER, loss_probe_loss_pct REAL, expected_e2e_loss_pct REAL,
  netem_json TEXT NOT NULL, ping_output TEXT
);
```

### 9.3 `pqbench/storage/models.py`

```python
@dataclass(frozen=True, slots=True)
class Run:            # one field per runs column, same names/order; run_id: int | None (None before insert)
@dataclass(frozen=True, slots=True)
class Trial:          # one field per trials column, same names; trial_id: int | None; is_warmup/success/capture_ok/... as bool | None
                      # capture_issues: tuple[str, ...] (stored as JSON text); offered_groups: tuple[int, ...] (JSON text)
@dataclass(frozen=True, slots=True)
class PacketRecord:   # packet_id: int | None; trial_id: int; sequence; direction; size_bytes; timestamp_ns; is_retransmit: bool;
                      # payload_len: int | None = None; tcp_flags: int | None = None; rel_seq: int | None = None; is_out_of_order: bool | None = None; is_dup_ack: bool | None = None
@dataclass(frozen=True, slots=True)
class ProfileVerification:   # one field per profile_verifications column; verification_id: int | None
TrialKey = tuple[str, str, str, int, int]    # (profile_id, kex_group, cert_profile, chain_depth, repetition_index)
```

### 9.4 `pqbench/storage/repository.py`

```python
class StorageError(PqbenchError)

class ResultRepository:                     # the ONLY module with SQL. sqlite3, journal_mode=DELETE (no WAL), isolation: explicit commits
    def __init__(self, path: Path, *, timeout_s: float = 30.0) -> None      # opens lazily; path may be ":memory:"
    def init_schema(self) -> None            # executescript(schema.sql via importlib.resources); idempotent
    def close(self) -> None; __enter__/__exit__ -> close
    # runs
    def create_run(self, run: Run) -> int    # returns run_id; started_at set by caller
    def finish_run(self, run_id: int, *, status: str, finished_at: str | None = None, notes_append: str | None = None) -> None
    def reopen_run(self, run_id: int) -> None            # status -> 'running', finished_at -> NULL (resume)
    def get_run(self, run_id: int) -> Run                # StorageError if missing
    def list_runs(self) -> list[Run]                     # newest first
    def update_run_notes(self, run_id: int, notes: str) -> None
    # trials
    def insert_trial(self, trial: Trial) -> int          # INSERT + commit immediately; returns trial_id; UNIQUE violation -> StorageError
    def has_trial(self, run_id: int, key: TrialKey) -> bool
    def completed_trial_keys(self, run_id: int) -> set[TrialKey]     # every stored trial (success or not) counts as completed
    def fetch_trials(self, run_id: int, *, include_warmup: bool = False, only_success: bool = False,
                     kex_group: str | None = None, cert_profile: str | None = None) -> list[Trial]
    def count_trials(self, run_id: int) -> int
    def trial_failure_summary(self, run_id: int) -> dict[str, int]    # error_kind -> count
    # packets
    def insert_packets(self, trial_id: int, packets: Sequence[PacketRecord]) -> int   # executemany + commit; returns count
    def fetch_packets(self, trial_id: int) -> list[PacketRecord]
    # verification
    def insert_profile_verification(self, v: ProfileVerification) -> int
    def fetch_profile_verifications(self, run_id: int) -> list[ProfileVerification]
    # aggregation helpers used by analysis (return plain rows, no statistics computed in SQL):
    def fetch_metric_rows(self, run_id: int, metrics: Sequence[str]) -> list[MetricRow]
        # MetricRow = (latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth, {metric: value|None}); excludes is_warmup=1 and success=0;
        # metrics validated against an allow-list of numeric trials columns (ValueError otherwise) — this is the one place a column list becomes SQL
    def conditions(self, run_id: int) -> list[tuple[float, float, float, str, str, int]]   # distinct (latency, loss, jitter, kex, cert, depth), sorted
```

Row ↔ dataclass conversion is by column name (`sqlite3.Row`), bools via `int()/bool()`, JSON
columns via `json.dumps/loads`. `insert_trial` must be safe to call ~15,000 times: a single
prepared INSERT with named parameters generated from `dataclasses.fields(Trial)`.

---

## 10. Analysis (I6)

### 10.1 `pqbench/analysis/queries.py` (numpy only, no pandas, no SQL)

```python
QUANTILES: Final[Mapping[str, float]] = {"p25": 25.0, "p50": 50.0, "p75": 75.0, "p95": 95.0, "p99": 99.0}
PERCENTILE_METHOD: Final[str] = "linear"          # numpy.percentile(method="linear") = Hyndman–Fan type 7; p50 == median exactly

@dataclass(frozen=True, slots=True)
class ConditionKey: latency_ms: float; loss_pct: float; jitter_ms: float; kex_group: str; cert_profile: str; chain_depth: int
    def label(self) -> str: f"{latency_ms:g}ms/{loss_pct:g}%"

@dataclass(frozen=True, slots=True)
class Summary: n: int; p25: float; p50: float; p75: float; p95: float; p99: float     # NaN when n == 0
def summarize(values: Sequence[float] | np.ndarray) -> Summary

@dataclass(frozen=True, slots=True)
class MetricTable:                 # one metric, all conditions
    metric: str; unit: str; rows: tuple[tuple[ConditionKey, Summary], ...]
    def by(self, **fixed: Any) -> list[tuple[ConditionKey, Summary]]                     # filter rows by field equality
    def series(self, x: str, *, where: Mapping[str, Any]) -> tuple[np.ndarray, list[Summary]]  # sorted x values and summaries

NS_TO_MS_METRICS = {"tcp_connect_ns": "tcp_connect_ms", "handshake_ns": "handshake_ms", "total_ns": "total_ms"}

class ConditionQueries:
    def __init__(self, repository: ResultRepository) -> None
    def metric_table(self, run_id: int, metric: str) -> MetricTable
        # repository.fetch_metric_rows(run_id, [metric]) (warm-up and failures already excluded); ns metrics converted to ms (float);
        # rows with None dropped; for packet metrics additionally requires capture_ok == 1 (fetch "capture_ok" alongside)
    def bytes_total_table(self, run_id: int) -> MetricTable          # metric "bytes_total" = bytes_c2s + bytes_s2c per trial
    def packet_count_histogram(self, run_id: int, *, direction: str = "both") -> dict[ConditionKey, dict[int, float]]
        # data_packet_count_c2s + data_packet_count_s2c (or one direction) -> {count: fraction of trials}
    def conditions(self, run_id: int) -> list[ConditionKey]
```

### 10.2 `pqbench/analysis/plots.py`

```python
KEX_STYLE: Final = {"classical": ("#2a78d6", "o"), "hybrid": ("#eb6834", "s"), "pq_only": ("#1baf7a", "^")}
CERT_LINESTYLE: Final = {"ecdsa_p256": "-", "mldsa44": "--"}
RC: Final = {"svg.hashsalt": "pqbench", "font.size": 9, "axes.grid": True, "legend.frameon": False}
FIGURES: Final[tuple[str, ...]] = ("fig1_handshake_vs_latency", "fig2_handshake_vs_loss", "fig3_bytes_on_wire",
                                   "fig4_packet_count_distribution", "fig5_tail_latency")
CSV_HEADER = ["figure","latency_ms","loss_pct","jitter_ms","kex_group","cert_profile","chain_depth","metric","statistic","bin","value","n"]

@dataclass(frozen=True, slots=True)
class FigureOutput: name: str; png: Path; svg: Path; csv: Path; rows: int

class Plotter:
    def __init__(self, repository: ResultRepository, out_dir: Path, *, queries: ConditionQueries | None = None, dpi: int = 300) -> None
    def handshake_time_vs_latency(self, run_id: int, *, loss_pct: float = 0.0) -> FigureOutput   # x = configured RTT, p50 line, yerr p25–p75, per kex (colour/marker) × cert (linestyle), one panel per chain depth, log y
    def handshake_time_vs_loss(self, run_id: int, *, latency_ms: float | None = None) -> FigureOutput  # x = loss %, panel per RTT (or the given one), same encoding
    def bytes_on_wire(self, run_id: int) -> FigureOutput            # grouped bars: x = cert × depth, bar per kex, value p50 of bytes_total; CSV also has bytes_c2s / bytes_s2c p50
    def packet_count_distribution(self, run_id: int) -> FigureOutput  # discrete histogram of data_packet_count_c2s+s2c, fraction of trials, bars per kex, panel per cert
    def tail_latency(self, run_id: int) -> FigureOutput            # p50/p95/p99 of handshake_ms per condition label, small multiples per kex
    def render_all(self, run_id: int) -> list[FigureOutput]        # all five, in FIGURES order; a figure with no data still writes its 3 files (empty axes + header-only CSV)
    # every method: with matplotlib.rc_context(RC): fig = Figure(figsize=..., constrained_layout=True); ...; fig.savefig(png, dpi=self.dpi);
    # fig.savefig(svg, metadata={"Date": None}); csv written with csv.DictWriter, values f"{v:.6g}", rows sorted by key columns.
    # Never plots or writes a mean. Basenames = FIGURES[i] + {.png,.svg,.csv} inside out_dir (created if missing).
```

Tidy CSV: one row per `(figure, latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth, metric, statistic[, bin])`;
`statistic ∈ {p25,p50,p75,p95,p99,fraction}`; `bin` empty except for fig4; `n` = trials behind the row.

---

## 11. CLI (I7): `pqbench/cli.py`, `__main__.py`, `pyproject.toml`, YAML, Makefile, README

```python
def main(argv: Sequence[str] | None = None) -> int          # argparse; returns exit code; never sys.exit inside except via SystemExit from argparse
def build_parser() -> argparse.ArgumentParser
# subcommands (all accept --repo-root PATH (default: parent of the package's parent), --verbose):
#   check-env  [--core PATH] [--cert-root PATH] [--full]
#   init-db    [--db PATH=results.db]   (--path is accepted as an alias: the SPEC §5 spelling, same destination; §13.21)
#   generate-certs [--out PATH=fixtures/certs] [--core PATH]
#   build-core [--release] (runs `cargo build --release` in pqbench-core with PATH+=~/.cargo/bin; never as root)
#   sweep      --config PATH [--db PATH] [--resume RUN_ID [--allow-env-drift]] [--seed N] [--dry-run] [--pcap-dir PATH] [--cert-root PATH] [--core PATH] [--notes TEXT]
#   analyse    --run-id N --out DIR [--db PATH]     (alias: analyze)
#   smoke      [--db PATH=smoke.db] [--out DIR=figures/smoke] [--seed N]   == sweep --config configs/sweeps/sweep-smoke.yaml then analyse (all five figures; must produce ≥ fig1)
#   list-runs  [--db PATH]
# hidden (used only by the root re-exec): --invoker-uid N --invoker-gid N --git-commit SHA --invoked-via-sudo

ROOT_REQUIRED = {"sweep", "smoke"}          # check-env does NOT auto-escalate

@dataclass(frozen=True, slots=True)
class OutputOwnership:
    uid: int; gid: int
    def adopt(self, path: Path) -> None      # os.chown if euid == 0 and owner differs; ignores errors on missing paths
    @classmethod
    def from_args_or_env(cls, args) -> OutputOwnership   # --invoker-uid/gid, else SUDO_UID/SUDO_GID, else stat(repo_root)

def reexec_with_sudo(args: argparse.Namespace, argv: Sequence[str]) -> NoReturn
    # preconditions: os.geteuid() != 0 and subcommand in ROOT_REQUIRED and not args.dry_run
    # if not os.isatty(0): print the exact command below and return exit 3 instead of exec'ing
    # cmd = ["sudo", "env", "PYTHONUNBUFFERED=1", sys.executable, "-m", "pqbench", *argv, "--invoker-uid", str(os.getuid()),
    #        "--invoker-gid", str(os.getgid()), "--repo-root", str(repo_root), "--git-commit", git_commit, "--invoked-via-sudo"]
    # every path argument (db, pcap dir, out dir, cert root, core binary) is resolved to absolute BEFORE re-exec; output dirs are
    # created by the user before re-exec so they stay user-owned; os.execvp("sudo", cmd)
```

`check-env` behaviour: as non-root it (1) checks tools on PATH (`ip tc ethtool ping tcpdump cargo`),
(2) checks `sch_netem.ko` exists under `/lib/modules/$(uname -r)/kernel/net/sched/`, (3) runs
`pqbench-core list-groups` and prints the table, (4) checks fixtures + manifest and reports ML-DSA
availability, (5) runs one loopback handshake per available (kex, cert) via `TrialRunner` with
`LoopbackEnvironment` (no root; explicitly labelled "functional check, not a benchmark"), (6)
prints: `Root-only checks skipped. Run: sudo <venv python> -m pqbench check-env --full`. As root
with `--full` it additionally runs the netns self-test through the real classes with throwaway
names (`NamespaceManager(client_ns="pqb_st_c", server_ns="pqb_st_s", veth_client="stc",
veth_server="sts", client_ip="10.99.0.1", server_ip="10.99.0.2")`, `NetemController` at 50 ms RTT
→ `RttVerifier.verify(50)`, a 20 % loss profile → netem drops > 0, `PacketCapture` readiness and a
max-frame ≤ 1514 check via `PcapAnalyzer`). Exit 0 iff everything checked passed.

`sweep` flow: load config → `EnvironmentCapture` → `cli.determine_availability` (available kex/cert
from list-groups + manifest; a configured `classical`/`hybrid` the provider lacks is a configuration
error, exit 2, also on `--dry-run` — §13.27; `pq_only`/`mldsa44` are dropped and noted) → planner →
`plan(seed)` → `estimate_duration` printed (with calibration file if present) → if
`--dry-run`: print plan size, first 10 trials, estimate; exit 0 → else re-exec if needed →
`ResultRepository(db).init_schema()` → `create_run` (or `--resume`: verify
`sweep_config_json == config.to_json()`, `plan_seed`, and the stored `environment_json` against the
fresh `EnvironmentCapture` (`cli.environment_drift`, §13.12); mismatch = error, `--allow-env-drift`
proceeds and appends the drift to `runs.notes`) → `SweepExecutor.execute` → `adopt()` db and pcaps →
print `SweepResult` and failure summary. The resume validation runs once, as `_resume_precheck`, both
before the sudo re-exec (best effort as the user) and authoritatively in the root process.

`check-env` emits a `python version` line first (`sys.version_info < (3, 11)` → FAIL): SPEC §1
targets Ubuntu 22.04, whose `python3` is 3.10, and the package uses `enum.StrEnum`, `typing.Self`
and `datetime.UTC`; `cli.py` itself imports siblings lazily so the check is reachable on 3.10.

`pyproject.toml`: `[project] name="pqbench" version="0.1.0" requires-python=">=3.11"
dependencies=["dpkt>=1.9.8","scapy>=2.7.0","matplotlib>=3.11","numpy>=2.0","pyyaml>=6.0"]`;
`[project.scripts] pqbench = "pqbench.cli:main"`; `[build-system] requires=["setuptools>=69"]`;
`[tool.setuptools.packages.find] include=["pqbench*"]`; `[tool.setuptools.package-data] pqbench.storage=["schema.sql"]`;
`[tool.pytest.ini_options] testpaths=["tests"] addopts="-q"`. Also runnable without install:
`python -m pqbench` from the repo root.

`sweep.yaml` (default grid, SPEC §5 — 5 × 5 × 3 × 2 × 100 = 15,000 trials):

```yaml
latencies_ms: [0, 20, 50, 100, 200]      # target RTT per profile (half installed on each veth egress)
jitter_ms: [0]
losses_pct: [0, 0.5, 1, 2, 5]           # per-direction independent loss; e2e round-trip ≈ 2x
mtu: 1500
bandwidth_mbit: null
kex_configs: [classical, hybrid, pq_only]
cert_profiles: [ecdsa_p256, mldsa44]
chain_depths: [1]                       # set to [1, 2, 3] for the chain-depth study (triples the run)
repetitions: 100
warmup: 10
pcap: true                              # tcpdump + pcap analysis per trial (packet columns, capture_ok, MTU/MSS/HRR guards); ~30 KB/pcap, ~0.5 GB for 15,000 trials
capture_packets: false                  # per-packet rows in `packets` (SPEC §4.4 opt-in; requires pcap: true)
rtt_tolerance: {abs_ms: 2.0, rel: 0.10}
trial_timeout_s: 20
loss_probe: true
notes: "default grid"
```

`configs/sweeps/sweep-smoke.yaml` (SPEC §7.5: 3 profiles × 2 kex × 5 reps = 30 trials):

```yaml
latencies_ms: [0, 20, 100]
jitter_ms: [0]
losses_pct: [0]
mtu: 1500
bandwidth_mbit: null
kex_configs: [classical, hybrid]
cert_profiles: [ecdsa_p256]
chain_depths: [1]
repetitions: 5
warmup: 1
pcap: true                              # the default, spelled out; ~30 KB per pcap
capture_packets: true                   # the smoke run also exercises the `packets` table
rtt_tolerance: {abs_ms: 2.0, rel: 0.10}
trial_timeout_s: 20
loss_probe: false
notes: "smoke"
```

`Makefile` targets: `build-core` (`export PATH=$$HOME/.cargo/bin:$$PATH; cd pqbench-core && cargo build --release`),
`test-core` (`cargo test` + `cargo clippy --all-targets -- -D warnings` + `cargo fmt --check`),
`test` (`.venv/bin/pytest`), `certs` (`.venv/bin/python -m pqbench generate-certs`), `check-env`,
`smoke`, `sweep`, `clean`. README: WSL2 setup, the §1.1 netem gate command, build order
(`make build-core && make certs && pqbench check-env && sudo … check-env --full && pqbench smoke`),
what every column means (link to this file), and the deviations in §13.

---

## 12. File ownership map (disjoint; every file of §1 appears exactly once)

| Implementer | Owns |
|---|---|
| **I1 rust** | `pqbench-core/**` (Cargo.toml, build.rs, src/main.rs, config.rs, transport.rs, counting.rs, tcpinfo.rs, certs.rs, handshake/{mod,server,client}.rs, result.rs, error.rs) |
| **I2 netns** | `pqbench/commands.py`, `pqbench/profiles.py`, `pqbench/netns.py`, `tests/test_commands.py`, `tests/test_profiles.py`, `tests/test_netns.py` |
| **I3 capture** | `pqbench/capture.py`, `tests/test_capture.py`, `tests/pcap_synth.py` |
| **I4 storage** | `pqbench/storage/__init__.py`, `pqbench/storage/schema.sql`, `pqbench/storage/models.py`, `pqbench/storage/repository.py`, `tests/test_storage.py` |
| **I5 runner** | `pqbench/runner.py`, `pqbench/sweep.py`, `pqbench/environment.py`, `tests/test_runner.py`, `tests/test_sweep.py`, `tests/test_environment.py`, `tests/fake_core.py` |
| **I6 analysis** | `pqbench/analysis/__init__.py`, `pqbench/analysis/queries.py`, `pqbench/analysis/plots.py`, `tests/test_analysis.py` |
| **I7 cli-docs** | `pqbench/__init__.py`, `pqbench/__main__.py`, `pqbench/cli.py`, `tests/__init__.py`, `tests/conftest.py`, `tests/test_cli.py`, `pyproject.toml`, `sweep.yaml`, `configs/sweeps/sweep-smoke.yaml`, `README.md`, `Makefile`, `docs/DEPENDENCIES.md`, `fixtures/.gitkeep` |

Import graph (arrows = "may import from"): commands ← profiles ← netns ← capture ← storage ←
environment ← runner ← sweep ← analysis ← cli; `tests/*` may import anything. `pqbench/__init__.py`
is imported by everyone (`from pqbench import PqbenchError`). No cycles: `capture` must not import
`runner`/`sweep`; `storage` must not import `capture`/`netns` (it only needs `profiles` enums for
typing, and even that only under `TYPE_CHECKING`).

Shared test fixtures I7 puts in `tests/conftest.py` (exact names, others rely on them):
`repo_root: Path`, `tmp_db(tmp_path) -> Path`, `fake_runner() -> FakeRunner`, `default_profile() ->
NetworkProfile(latency_ms=50)`, `smoke_config() -> SweepConfig` (loads `configs/sweeps/sweep-smoke.yaml`),
`fake_core_path() -> Path` (`tests/fake_core.py`), `core_binary_or_skip() -> Path` (skips when the
release binary is not built), `certs_or_skip() -> Path` (skips when `fixtures/certs/manifest.json` is
absent), `synthetic_populated_db(tmp_path) -> Path` (a DB with 1 run, 3 profiles × 2 kex × 1 cert ×
12 reps incl. 2 warm-ups and 1 failure per cell, built through `ResultRepository` only — I6's tests
depend on it, so I7 writes it from the storage contract).

### 12.1 Test strategy without root (per implementer)

- **I1**: `cargo test`: counting-stream unit tests; loopback handshake per (kex ∈ 3) × (cert profile
  × depth generated into a `tempfile` dir) asserting `Full`, expected codepoint, byte identities
  (`client.bytes_written == server.bytes_read`, `client_hello_bytes` equal on both sides,
  `server_flight_bytes` equal on both sides); JSON round-trip of `TrialResult`; `list-groups`
  contains the three configs. A `#[test]` that fails a handshake on purpose (client CA ≠ server
  root) and asserts `error.kind == "tls"`, exit code 1.
- **I2**: `FakeRunner` scripted with the verbatim JSON/text of netns-netem.md §1.2, §3.7, §4;
  assert exact argv sequences: MTU 1500 set on **both** ends after creation; `delay 25000us` on
  both ends for `latency_ms=50`; `loss random 1%` on both; zero profile → `netem limit 1000` only;
  jitter → `rate 1gbit` appended; teardown argv present in `finally` when `__enter__` fails midway
  (FakeRunner response rc=2 on `addr add`); "handle of zero" tolerated; `profile_id` stable across
  `NetworkProfile(20)` vs `NetworkProfile(20.0)`; `mtu != 1500` rejected; `RttVerifier` parses the
  §4 output and accepts 50.14 ms for configured 50, rejects 25.0.
- **I3**: `HandshakeFixture` scenarios (clean micro+nano, server_seg_dup, syn_retx, reorder,
  ch_seg_dup, hrr, mldsa_depth3, foreign RST, oversized frame, MSS 65483, truncated file, empty
  file) with the expectations of pcap-analysis.md §5.3; `PacketCapture` with `FakeRunner` (stderr
  line `tcpdump: listening on veth-c, link-type EN10MB (Ethernet), snapshot length 262144 bytes`,
  then summary) asserting SIGINT then wait, and the not-ready timeout path.
- **I4**: `tmp_path` SQLite: schema idempotent; `insert_trial` UNIQUE violation; `completed_trial_keys`;
  `fetch_trials` exclusion flags; packets round trip; `fetch_metric_rows` allow-list rejects
  `"drop table"`; `sqlite3` `PRAGMA journal_mode` is `delete`.
- **I5**: `tests/fake_core.py` is a stdlib-only script accepting the exact CLI of §2 and emitting
  READY + JSON of §2.5 (`FAKE_CORE_MODE` env: `ok | hang_ready | crash | bad_json | exit2 | slow_server`);
  runner tests use `SubprocessRunner` + `LoopbackEnvironment` + `interpreter=(sys.executable,)`,
  `capture_packets=False`; assert timeouts kill both processes, non-zero exits become
  `success=False`, READY port is parsed and passed to the client. Planner tests: plan is a pure
  function of `(config, seed)`; per-cell `repetition_index` is 0..reps-1 in execution order;
  `is_warmup` count per cell == warmup; estimate for the default grid is 2–5 h. Executor tests wire
  `FakeRunner`-backed netns classes and a fake `TrialRunner` factory returning canned outcomes;
  assert one netem configure per profile, RTT failure → `SweepAborted` + run status `aborted`,
  resume skips stored keys, each trial committed immediately (open a second connection mid-run).
  If `core_binary_or_skip`/`certs_or_skip` pass, one real loopback trial through `TrialRunner`.
- **I6**: `synthetic_populated_db` → `render_all` writes 15 files; CSV rows exclude warm-up and
  failures; `summarize([1,2,3,4])` p50 == 2.5; no CSV row has `statistic == "mean"`.
- **I7**: `main(["--help"])` for every subcommand exits 0; `sweep --config configs/sweeps/sweep-smoke.yaml --dry-run`
  prints 30 trials and an estimate without root; `check-env` (non-root) exits 0/1 deterministically
  with the sudo hint; `OutputOwnership.from_args_or_env` precedence.

---

## 13. Decisions log (ambiguities resolved; report these to the user)

1. **`latency_ms` = target RTT.** The spec's "half the target one-way delay on each" is
   self-contradictory; the grid values (0–200 ms) are typical RTTs, so each veth egress gets
   `latency_ms/2`, `configured_rtt_ms == latency_ms`, model name `rtt_split_half_per_direction`.
   Jitter uses the same RTT-level convention; loss is per direction as configured (`loss_model =
   'per_direction'`, e2e ≈ 2p recorded alongside).
2. **Warm-up = first `warmup` executions of each cell** (`repetition_index` assigned after
   shuffling, in execution order). Marking pre-shuffle indices would discard random trials and
   remove no first-run effect. No global warm-up burst. Warm-ups stay in the DB (`is_warmup=1`).
3. **Packet counts.** `packet_count_*` = every in-flow TCP frame (what the wire carried);
   `data_packet_count_*` (added) = payload-bearing non-retransmitted frames — the packet-boundary
   quantity used by figure 4. `max_packet_size` = Ethernet wire length (1514 expected).
4. **Capture point** is `veth-c` in `ns_client`, after the egress netem qdisc: outbound frames are
   stamped post-delay and netem-dropped frames never appear. Hence Rust `Instant` timers are the
   timing authority, pcap `retransmit_count` is a lower bound, and the authoritative retransmit
   counts are `TCP_INFO.tcpi_total_retrans` (both roles) plus netem `drops` deltas — all stored.
   `runs.capture_point = 'veth-c-post-qdisc'`. The clsact-mirror upgrade path is documented, not built.
5. **ML-DSA: implemented.** The research verified a complete chain (rcgen 0.14.10 `PKCS_ML_DSA_44`
   with the `aws_lc_rs` feature → PKCS#8 key → rustls `any_supported_type` → `SignatureScheme::
   ML_DSA_44` → webpki `ML_DSA_44` verifier, all stable/ungated). `gen-certs` still probes at runtime
   and writes `available:false` + reason into `manifest.json` (copied to `runs.cert_profiles_json`)
   if anything fails; the sweep then drops the profile and says so. Nothing is silently substituted.
6. **Hybrid offers exactly one key share** (`kx_groups = [X25519MLKEM768]`, not the Chrome-style
   extra X25519 share), so `client_hello_bytes` isolates the group under test; recorded in
   `kex_groups_offered`. Cipher suites restricted to `TLS13_AES_128_GCM_SHA256` so the ClientHello
   size is a function of the group only. Root cert never sent by the server.
7. **`server_flight_bytes` = total bytes read during the handshake** (client) / total bytes written
   (server), not "bytes read before the second write": rustls queues the client CCS after
   ServerHello, so the second write can land mid-flight. Because tickets are disabled and the server
   sends nothing else before the client's Finished, the total is exact. `client_hello_bytes` =
   bytes written before the first read (client) / read before the first write (server), including
   the 5-byte record header; the pcap cross-checks both (`FLIGHT_MISMATCH` otherwise).
8. **Server-side timing** is reported separately (`server_handshake_ns` starts at the first TLS byte
   read — the return of the first `read()` that delivered ≥ 1 byte, so the wait for the ClientHello,
   RTO-scale under loss, is in `server_total_ns` only; `server_total_ns` starts at `accept()` return)
   and never mixed with client values in figures.
9. **sudo strategy.** `sweep`/`smoke` re-exec themselves as `sudo env PYTHONUNBUFFERED=1 <venv
   python> -m pqbench …` with invoker uid/gid, repo root and git commit passed via argv (sudo-rs
   `HOME`/`--preserve-env` semantics are not relied upon); outputs are `chown`ed back. `check-env`
   never escalates; it prints the exact `sudo … check-env --full` command. Without a TTY the CLI
   prints the command and exits 3 instead of hanging on a password prompt. Rust is built as the
   user, never as root.
10. **Duration model** from pcap-analysis.md §7 (IW10 × MSS 1448 threshold, RTO_min 200 ms, SYN RTO
    1 s, `T_fixed` 0.40 s default, calibrated from the smoke run into `<db>.calibration.json`);
    printed as total + range + components before every sweep.
11. **Default grid keeps the spec's 15,000-trial arithmetic** (`chain_depths: [1]`); depth 2/3 are
    generated by `generate-certs` and enabled by editing one YAML line.
12. **Resume continues the same `run_id`** (status `aborted` → `running`), verifying that the YAML,
    the seed **and the environment** match: the fresh `EnvironmentCapture` is diffed against the
    stored `environment_json` (`cli.environment_drift`). Hard fields — `rustls_version`,
    `provider_name`, `provider_version`, `pqbench_core_version`, `kernel_version`, `wsl_version`,
    `cpu_model`, `kex_available`, `cert_profiles_available`, `initcwnd` and the git commit SHA —
    refuse the resume (exit 2) unless `--allow-env-drift`, which proceeds and appends a dated
    `resumed <iso> with environment drift: field: old -> new; …` line to `runs.notes`; soft fields
    (a bare `-dirty` flip of the commit, `ac_power`, `cpu_count`, tcpdump/iproute2/ethtool/Python
    versions) only append that note. `captured_at` and `hostname` are never compared; a stored
    environment that cannot be parsed (older/foreign database) degrades to a warning. The `runs`
    row keeps the environment the run was started in; the note carries the rest. Stored failures
    count as completed (they are data).
13. **`trials.kex_group` holds the config name** (`classical|hybrid|pq_only`), since that is what
    figures group by; the negotiated IANA name/codepoint are in `kex_group_name`/`kex_codepoint`.
14. **Per-trial `ip tcp_metrics flush`** in both namespaces (cached RTT seeds the next connection's
    RTO and couples loss-cell trials); recorded in run notes as the one deliberate "state reset".
15. **Always install netem** (even the zero profile) so every cell traverses the same qdisc path;
    `netem rate` (not tbf) for bandwidth and as the reorder guard when jitter > 0.
16. **Offload disabling is mandatory** (`ethtool -K … tso off gso off gro off tx off` both ends) and
    the `MTU_OVERSIZE` pcap check is always on — without it a whole PQ flight appears as one 64 KB
    "packet" and netem loss drops entire flights.
17. **Dependencies beyond the spec list**: Rust `libc` (TCP_INFO, `poll` for the accept timeout) and
    `rustls-pki-types` (already transitive; direct for `std` PEM helpers). Python adds nothing
    beyond the pre-installed set.
18. **Server port 0** (kernel-assigned, reported in `READY`) instead of a fixed port: no TIME_WAIT
    or stale-socket collisions; the tcpdump filter uses the reported port.
19. **Exit-code semantics**: 0 ok, 1 trial failure, 2 configuration, 3 timeout, JSON always on
    stdout once arguments parsed; three consecutive configuration failures abort the sweep.
20. **RTT verification uses the ping median** (per-reply parsing, no `-q`), tolerance
    `max(2 ms, 10 %) + 2·J_dir`, plus `min ≥ configured − 2·J_dir − 0.5 ms`; loss profiles add a
    1000-ping loss probe; a failed verification aborts the sweep (emulation broken ⇒ no data from
    that profile is trustworthy).
21. **`init-db` accepts `--db` and `--path`** as aliases for the same destination: `--db` is the
    canonical name shared by `sweep`, `analyse`, `smoke` and `list-runs`; `--path` is the SPEC §5
    spelling and is accepted by `init-db` only (SPEC lists it nowhere else).
22. **The custom-kernel fallback names a Windows-side file.** SPEC §1.1 mandates documenting the
    custom WSL2 kernel, and a custom kernel can only be activated through `.wslconfig` in the
    Windows user profile, so README §1.1 refers to that file (without drive-letter paths or any
    other Windows tooling) and flags it as the single unavoidable Windows-side step.
23. **pcap per trial is the default; only the `packets` table is opt-in.** `SweepConfig.pcap`
    (default true) runs tcpdump + `PcapAnalyzer` for every trial so `packet_count_*`,
    `max_packet_size`, `retransmit_count`, `capture_ok` are filled and the pcap emulation guards
    (`MTU_OVERSIZE`, `MSS_MISMATCH`, `IP_FRAGMENTS`, `HRR`, pcap `KEX_MISMATCH`) protect the whole
    dataset (#16 says they are always on); `capture_packets` (default false) only adds the
    per-packet rows SPEC §4.4 makes opt-in. `TrialConfig.capture_packets` carries the per-trial
    pcap decision. Cost: ~15–20 frames × ~1.5 KB ≈ 30 KB per pcap, ≈ 0.5 GB under
    `runs/<run_id>/pcaps/` for the default grid; `T_fixed` is calibrated from the smoke run, which
    already captures, so the duration model is unchanged. `pcap: false` is an explicit opt-out
    (`capture_ok` NULL): `cli.create_run` then records `runs.capture_point = 'none'` and appends
    `pcap=off (…)` to `runs.notes`, so the dataset never claims a tap that did not exist; the `plan:`
    line prints both `pcap=` and `capture_packets=`.
24. **`HANDSHAKE_FASTER_THAN_RTT` uses the jitter-aware floor** `0.9·(latency_ms − jitter_ms)`
    and is disabled when that floor is not positive. netem draws each direction uniformly from
    `[D−J, D+J)`, so RTTs down to `latency − jitter` are legitimate; the jitter-blind `0.9·latency`
    rule vetoed the fastest valid trials of every jitter cell (≈ 18 % at 20 ms / 5 ms) and biased
    its medians upward. The per-trial floor is deliberately looser than `RttVerifier`'s block-level
    `configured − 2·J_dir − 0.5 ms`: one handshake is a single draw, not a median of 20.
25. **Resume re-warms.** `is_warmup` is fixed by the plan, but after a crash or `wsl --shutdown`
    the resumed process is cold again; the executor therefore runs `min(warmup, pending)` of the
    first pending block's configs once more, discarded (never stored — storing them with
    `repetition_index ≥ repetitions` would break the `is_warmup count per cell == warmup`
    invariant and `runs.warmup_count`), and records the resume point in `runs.notes`.
26. **`runs.wsl_version` is the WSL package release** (`wslinfo --version`, e.g. `2.7.14.0`,
    legacy `--wsl-version` second), or `"unknown"`. The `/proc/version` banner is not a fallback:
    it restates `kernel_version` and would make the column heterogeneous.
27. **Required vs optional key-exchange groups are enforced where the provider is interrogated.**
    SPEC §3.1 says "verify available named groups at build time and fail loudly if the required ones
    are missing" and lets only `pq_only` be recorded-and-skipped. Group availability is a property of
    the *linked* provider (`config.rs` looks `ALL_KX_GROUPS` up by codepoint at run time), so
    `cargo build` cannot decide it; the verification therefore happens at the three points where the
    binary is actually interrogated, and the outcome depends on which group is missing:
    `classical` (X25519) or `hybrid` (X25519MLKEM768) missing ⇒ `cargo test`
    (`every_config_maps_to_an_available_group`) fails, `check-env` reports `pqbench-core FAIL`
    (exit 1), and `cli.determine_availability` raises exit 2 before anything is planned — also on
    `--dry-run`, and only when the missing group is *in the grid* (a deliberately classical-only YAML
    on such a build still runs). `pq_only` (MLKEM768) missing ⇒ WARN in `check-env`, dropped from the
    grid and recorded in `runs.notes` (`kex dropped (unavailable in provider): pq_only`). The set is
    `cli.REQUIRED_KEX_CONFIGS = {"classical", "hybrid"}`. `SweepPlanner` keeps its neutral
    drop-and-log behaviour: the policy lives in the CLI, which owns the exit codes.
28. **A read-only live monitor (`pqbench watch`) is added although SPEC §6 lists "No web UI".**
    The user explicitly requested it on 2026-09-20 ("can we also make a interactive server to
    watch when i do this run"). Scope is deliberately narrow: the harness stays CLI-driven; the
    dashboard is a standard-library `http.server` on `127.0.0.1` serving one self-contained HTML
    page and a JSON snapshot of the results database, opened `mode=ro`; it never writes to the
    results DB (the `--demo` generator writes to a separate, user-chosen file). The three
    key-exchange configs got display codenames (`pqbench/codenames.py`: Sparrow =
    classical/X25519, Osprey = hybrid/X25519MLKEM768, Falcon = pq_only/MLKEM768); the canonical
    names are unchanged in YAML, CLI, database and CSV. Only medians/percentiles are shown, as
    everywhere else.

29. **`ping` reply lines are quantised; the stored median says so.** iputils prints fewer decimals
    as the RTT grows (3 dp below 1 ms, 2 dp below ~10 ms, 1 dp below ~100 ms, whole milliseconds
    above it) while its `rtt min/avg/max/mdev` summary always keeps 3 dp. `RttVerifier` parsed both
    and mixed them: smoke run 1's 100 ms block stored `rtt_min_ms = 100.057` beside
    `rtt_median_ms = rtt_p95_ms = 100.0` — a median below the minimum, i.e. corrupt-looking data, in
    10 of the default grid's 25 profile blocks (the 100 ms and 200 ms rows). Resolution: the
    summary line stays the full-precision source (`min/avg/max/mdev` untouched), the reply-line
    order statistics are **projected onto `[min_ms, max_ms]`** — a move of at most one quantum,
    never outside what was measured, so `min <= median <= p95 <= max` holds by construction — and
    the quantum itself is recorded, derived from the decimals the replies actually carried (the
    coarsest line wins in a mixed burst), never from the configured RTT. It is stored in a new
    column, `profile_verifications.rtt_quantum_ms` (**`SCHEMA_VERSION` 1 → 2, no migration: a v1
    database must be regenerated**), and shown as `±res` in the CLI's emulation table and as a
    `reply res (ms)` column on the dashboard, because a median printed to 3 dp from
    whole-millisecond replies is a misleading figure. Nothing is relabelled: if ping printed no
    reply lines at all (`-q`, which `PingCommand` never asks for) there is no median and
    `rtt_median_ms`/`rtt_p95_ms` are NULL — `verify()` then compares the *mean* and says "mean RTT"
    in the verdict reason, rather than storing a mean under the name median as before. The verdict
    rule is unchanged (`tol = max(2 ms, 10 % of configured) + 2·J`, plus the netem floor on `min`):
    the widest quantum (1 ms) is far inside the smallest tolerance (2 ms), so no verdict flips, and
    every reason now ends with the reply-line resolution. `samples_ms` and `ping_output` keep the
    raw, quantised text, so the reconciliation is auditable.

30. **The loss probe gets a hard `ping -w` deadline, and a failed probe no longer aborts the
    sweep.** The first full-sweep attempt died in its first packet-loss block: the 1000-packet
    probe (`-c 1000 -i 0.005`) was given `(count-1)*interval + 2*RTT + W + 3 s = 10.03 s`, and
    `ping` needs ~9.8 s of *sending* alone for that burst, so the subprocess timeout fired and
    `RTT_VERIFICATION_ERROR 20ms/0.5%` aborted the run seconds after it started. Root cause: **`-i`
    is only honoured while nothing is outstanding.** Measured here (iputils 20250605): 5 ms interval
    to a 0 ms target = 4.98 ms/packet, but 9.79 / 9.77 / 9.80 ms/packet to targets at 27 / 210 /
    363 ms — the penalty is a flat ~+4.8 ms per send, *not* proportional to the RTT (10 ms interval
    at 210 ms gives 14.6 ms/packet, 100 ms interval gives ~97 ms, i.e. no penalty at all). The
    smoke config has no loss profiles, so `measure_loss` was never exercised before the real run.
    Resolution, in four parts:
    * **`PingCommand.build(..., deadline_s=...)` adds `-w`** and `PingCommand.timeout_s` derives the
      subprocess bound from the deadline (`deadline + 3 s`), not from `count × interval`. Verified
      that `-w` self-terminates exactly on time and still prints both the
      `N packets transmitted, M received, P% packet loss` summary and the `rtt min/avg/max/mdev`
      line (`-w 2` to a 210 ms target: 2.00 s, 204/158, exit status 1). The deadline is
      `RttVerifier.LOSS_PROBE_DEADLINE_S = 12 s`: 1000 sends cost 9.8 s at the measured rate, and
      because `-c` bounds *replies* once a deadline is set (iputils' `pinger()` ignores `npackets`
      while `rts->deadline` is set) the worst grid profile (5 % per direction ≈ 9.75 % round trip)
      must send ~1108 packets to collect 1000 replies — 10.9 s — leaving ~1 s of slack. Cost:
      ≤ 12 s × 20 loss blocks = 4 min on a ~3 h run (+2.2 %), against the 5 s/block the old
      arithmetic intended, so the fix *adds* ≤ 2.3 min. Accuracy kept: ~1000 packets at the
      finest grid loss (0.5 % per direction ≈ 1 % round trip) means ~10 expected drops, σ ≈ 3.1,
      i.e. round-trip loss resolved to ≈ ±30 % relative — enough for a cross-check that netem's
      loss is present, on both ends and of the right order, which is all this probe is.
    * **Truncation is a normal outcome, handled honestly.** `loss_probe_sent` is always what ping
      *transmitted* — fewer than requested when the deadline cut the burst short, more when loss
      made ping oversend — and `loss_probe_loss_pct` is ping's own
      `(transmitted − received) / transmitted`. Nothing assumes 1000: the CLI's emulation table
      prints the sample size (`0.99%/1.00% n=1008`). Under a deadline `measure()` also refuses to
      fall back to its synthetic "`count` transmitted, 0 received" measurement for unparsable
      exit-1 output, because `count` is then not what ping sent; the error propagates instead.
    * **The two ping checks now have separate failure policies.** A bad *delay* really does
      invalidate every number in the block, so `verify()` keeps `SweepAborted
      ("RTT_VERIFICATION_ERROR …")`. The loss probe is a cross-check of counters netem already
      reports exactly, so `SweepExecutor._loss_probe` catches `PqbenchError` (timeout, exit 2,
      unparsable output), logs a warning, emits one progress line, records the probe as NULL with
      the reason appended to `profile_verifications.reason` behind the shared marker
      `sweep.LOSS_PROBE_UNAVAILABLE` ("loss probe unavailable"), and continues. Losing one
      cross-check is not worth throwing away a three-hour run. **No schema change**
      (`SCHEMA_VERSION` stays 2): `reason` is exactly the free-text "why this row says what it
      says" column, and it is what tells "no probe was due" (no loss on the profile) apart from
      "the probe failed, here is why" — both leave `loss_probe_*` NULL. `ok` stays the RTT verdict.
    * **The 20-ping RTT check keeps its abort-on-failure behaviour but gets a wider timeout.** Its
      send phase is now budgeted at `2 × (count−1) × (interval + 5 ms)`
      (`PingCommand.send_budget_s`), doubling the measured effective interval because the
      measurements were taken on an idle box: 9.39 s instead of 7.30 s for the 200 ms block's 20
      pings (measured need ~2.4 s of sending plus up to 2 s of final linger), 10.02 s for its 23
      pings at 5 % loss. No `-w` there — a deadline would make `transmitted` stop being `count`
      for the one probe whose too-few-replies retry is written in terms of `count`. The
      `estimate_duration` setup term for the probe becomes the deadline (12 s), which is both the
      honest estimate and the worst case, instead of the 5 s `count × interval` fiction.
31. **One TCP segment per skb is enforced with two knobs, and the drop *granularity* is now a
    root check.** `ethtool -K … tso off gso off gro off tx off` (§2 of netns-netem.md) keeps the
    *wire frames* ≤ 1514 B, but it does **not** bound the skb the sender builds: with the kernel
    default `net.ipv4.tcp_min_tso_segs = 2`, `tcp_tso_autosize()` put **two** segments in every
    skb, and because netem enqueues *before* `validate_xmit_skb()` splits a GSO skb, one
    configured "per-packet" drop deleted **2 MSS**. Measured on a 400-trial slice with exactly one
    `netem_drops_s2c`: of the 39 trials with a measurable first-pass hole, 19 holes were 1.0 MSS
    and 20 were 2.0 MSS — at 1 % per-direction loss a 2-MSS hole should be ~p times *rarer*. The
    pcap showed correct 1514-byte frames throughout, so every existing check passed. Therefore:
    * **Both knobs, at namespace setup, in both namespaces and on both veth ends**:
      `ip netns exec <ns> sysctl -q -w net.ipv4.tcp_min_tso_segs=1` (removes the *floor* of
      `tcp_tso_autosize`) and `ip -n <ns> link set dev <veth> gso_max_segs 1` (removes the
      *ceiling*: the `min_t(u32, segs, sk->sk_gso_max_segs)` clamp in `tcp_tso_segs()`, which the
      pacing-rate term would otherwise raise above one segment on an unthrottled veth). Neither
      alone is sufficient in theory and the ethtool features are not sufficient in practice, so
      all three are applied. Both knobs are **read back** (`sysctl -n`, `ip -d -j link show` —
      the plain `ip -j link show` does not print `gso_max_segs`) and setup fails loudly if either
      did not take (`NamespaceManager.verify_segmentation`).
    * **`gso_max_size` is deliberately NOT changed**, only recorded. It is a byte cap read for
      IPv4 through `gso_ipv4_max_size` (≥ 6.3) minus `1 + MAX_TCP_HEADER`; bounding it to the MTU
      puts that below one MSS, i.e. into the regime where only `max(size_goal, mss_now)` keeps the
      sender emitting full segments — a sub-MSS sender would corrupt the packet-count measurement
      in a new way. The segment-count knob is the honest one.
    * **`tcp_autocorking` is left at 1** (recorded, not tuned). Corking appends to the tail skb
      only while `skb->len < size_goal`, and with `gso_max_segs 1` / `tcp_min_tso_segs 1`
      `size_goal == mss_now`, so it can never build a multi-segment skb. It does merge the
      client's CCS + Finished into one 64-byte segment (measured: the only c2s first-pass holes
      in 400 single-c2s-drop trials are 6 B, 58 B and 64 B — one small segment, never a multiple),
      which is realistic Linux behaviour, identical across arms, and one netem packet either way.
    * **Recorded, no schema change** (`SCHEMA_VERSION` stays 2): `NetemController.describe()` now
      carries a `segmentation` block (guard id, the sysctls set, both read-backs, the exact argv)
      into `profile_verifications.netem_json`, and `runs.notes` carries
      `segmentation_guard=one_segment_per_skb/v1`, so a dataset produced with the guard can be
      told apart from one produced before it.
    * **`check-env --full` gains the check that would have caught this**: the root self-test
      drives ~1 MiB **each way** through a 5 %-loss link, captures on `veth-c` (post-qdisc for
      c2s, post-drop for s2c, so both directions are visible in one capture) and asserts that
      first-pass sequence holes of **one** MSS dominate in both directions (`cli.first_pass_gaps`,
      a pure classifier; ≥ 3 holes needed before the histogram means anything). A frame-size
      assertion can never see this failure; hole sizes can.

32. **`pqbench-core` compiles and runs on macOS; `tcpinfo.rs` and `rto.rs` are `cfg`-split, and
    every field Darwin cannot supply is `null`, never derived.** Before this entry the crate did
    not build on either Apple target at all — `src/tcpinfo.rs` was *headed* "Linux-only" but
    carried no `#[cfg(target_os = …)]` guard — which blocked development on a Mac entirely. The
    measurement platform is unchanged and non-negotiable (§13.4, SPEC §1): **a non-Linux build is
    for development and functional testing only and must never produce a row in a results
    database.** What changed, and the rule each change follows:
    * **`tcpinfo.rs` is a dispatcher over three `platform` modules** — `target_os = "linux"`
      (`getsockopt(SOL_TCP, TCP_INFO)`, body unchanged), `target_vendor = "apple"`
      (`getsockopt(IPPROTO_TCP, TCP_CONNECTION_INFO)`), and a fallback that returns `None`. The
      `poll()`-based `wait_readable` in the same file is plain POSIX and is shared.
    * **Every field of `TcpInfoSummary` is now `Option<u32>`**, and `None` means *this kernel did
      not report it* — never zero, and never a value computed from a different quantity. On Linux
      all of them are populated exactly as before, so **the emitted JSON is byte-identical**: no
      key added, renamed, removed or reordered, and `SCHEMA_VERSION` stays **2**. (Verified by
      running a loopback handshake: the `tcp_info` block is the same twelve numeric keys in the
      same order.) The Python layer already treated every one of these as nullable
      (`runner._opt_int`, `trials.client_tcpi_*`), so nothing downstream changed.
    * **Exactly one field is mapped on Darwin: `snd_mss` ← `tcpi_maxseg`** (both are the send MSS
      in bytes). Everything else is `null`, each for a stated reason: `total_retrans` / `retrans` /
      `lost` because Darwin has **no retransmitted-segment counter at all** (`tcpi_txretransmitbytes`
      counts BYTES; `tcpi_rxretransmitpackets` counts what the peer retransmitted to *us*), and
      dividing bytes by an MSS would fabricate the project's single most load-bearing number;
      `snd_cwnd` because Linux counts it in segments and Darwin in bytes; `rtt_us` / `rttvar_us` /
      `rto_us` because xnu's `netinet/tcp.h` documents those as **milliseconds**, and a unit that
      is only probably right is a silent 1000× error in a latency field; the four RTO counters
      because they are Linux `tcp_info` extensions (4.18, 6.9) with no counterpart. **The
      authoritative loss measurement of §13.4 is therefore unobtainable on Darwin in principle** —
      which is a second, independent reason no dataset may be collected there.
    * **`rto.rs` gains `RTO_MIN_US_SUPPORTED = cfg!(target_os = "linux")`.** `TCP_RTO_MIN_US` is
      option number **45** in Linux's `IPPROTO_TCP` namespace and nothing at all in Darwin's, so
      off Linux `read_rto_min_us` returns `None` and `set_rto_min_us` returns
      `ErrorKind::Unsupported`. That propagates through `RecoveryInfo::error` into the existing
      hard configuration failure (exit 2), so the worked example's `rto_low` arm **refuses to run
      off Linux** rather than silently running at the kernel default — an `rto_low` row that
      actually ran at 200 ms would poison the comparison. The `base` control arm, which is what
      every published measurement uses, is unaffected: it performs no `setsockopt` and records
      `default_us: null` there.
    * **Two further Darwin compile blockers were found while proving this** (both outside
      `tcpinfo.rs`, which is why an earlier survey missed them): `socket(2)`'s `SOCK_CLOEXEC` /
      `SOCK_NONBLOCK` type flags are a Linux/\*BSD extension that Apple does not define (Darwin
      gets `fcntl(F_SETFD, FD_CLOEXEC)` + `fcntl(F_SETFL, O_NONBLOCK)` instead, non-atomically,
      which is harmless for a socket that has not been handed to anything yet), and BSD's
      `sockaddr_in` / `sockaddr_in6` carry a leading `sin_len` / `sin6_len` byte that Linux's do
      not have (`#[cfg]`-gated into the struct literals, so the Linux initialiser is untouched).
    * **Tests: the platform behaviour is asserted, not skipped.** Six tests that assert *Linux
      kernel* values (the five `rto.rs` floor tests and `tcpinfo.rs::tcp_info_on_connected_socket`)
      are `#[cfg(target_os = "linux")]`; one new non-Linux test asserts the honesty contract
      (block present on Apple, `snd_mss` mapped, every unmappable field `None`); and in
      `tests/loopback.rs` `assert_success_pair` asserts a *present* `tcp_info` on both platforms
      plus, off Linux, that `total_retrans` is null — i.e. the absence is tested, not assumed.
    * **Verification, and its limit.** There is no Mac in this build environment and
      `aws-lc-sys 0.45.0` cannot be cross-compiled here (its assembly needs the Apple SDK: `cc`
      rejects `-arch arm64 -mmacosx-version-min=11.0`), so the crate itself cannot be checked for
      a Darwin target. Instead the two files that touch `libc` were type-checked **as-is** against
      the real pinned `libc 0.2.189` for **both** `aarch64-apple-darwin` and `x86_64-apple-darwin`
      in a scratch crate carrying only their dependencies, with `--all-targets` (test code
      included) and `clippy -D warnings` clean; that is what caught the two extra blockers above.
      What remains unverified on real hardware: the whole-crate link, and whether
      `TCP_CONNECTION_INFO` succeeds on a loopback socket at run time (if it fails the block is
      `null`, which the tests accept).
33. **A browser-size ClientHello is the minimal hello plus a constant ALPN filler
    (`client_hello_extra_bytes` / `pqbench-core client --client-hello-extra N`).** Real browsers send
    ~1.7 kB PQ ClientHellos (GREASE, ECH GREASE, ALPN, a second key share, …), so this rig's minimal
    1,372–1,404 B hello never splits at MTU 1500 while Chrome's always does (HANDOFF §8, limitation 3 of
    the entry). The padding reproduces the one property that matters to this harness — **the hello's
    byte size, hence its TCP segment count** — and deliberately nothing else:
    * **Mechanism:** `N` bytes of ALPN protocol names (`alpn_filler` in `config.rs`: 4-byte extension
      header + 2-byte list length + entries of 1 + len bytes, 1 ≤ len ≤ 255), proved exact for every
      `N` in [8, 8192] by a unit test and on the wire by `client_hello_extra_pads_by_exactly_n_bytes`
      (`client_hello_bytes` grows by exactly N for classical, hybrid and pq_only). The server has no
      ALPN configured, so it ignores the names and no protocol is negotiated. rustls exposes no
      padding extension (RFC 7685), which is why ALPN carries the bytes.
    * **The same N for every kex config**, so §13.6 still holds: configs differ only by the key share.
      Browser semantics (ECH, GREASE values, two key shares) are **not** emulated; a padded hello is
      browser-*sized*, not browser-*shaped*. Say so wherever it is quoted.
    * **N = 0 is byte-identical to before**: the flag is omitted from the argv and the key is omitted
      from the canonical sweep JSON, so every earlier run's `--resume` comparison is unchanged. The
      hello actually sent is recorded per trial in `client_hello_bytes`; N is in `runs.sweep_config_json`.
34. **A duplicate ACK after a SYN-ACK is judged on the ACK number alone.** `capture.py` counted a pure
    ACK as a duplicate only if its window equalled the previous ACK's (RFC 5681 / Wireshark). But a
    SYN segment's window is never scaled (RFC 7323 §2.2), so the server's first ACK after its SYN-ACK
    — exactly the SACK it sends when the first segment of a split ClientHello is lost — could never
    match: `kem.db` showed 0 of 442 client→server-only-loss trials with a dup ACK while their timing
    showed ~1-RTT RACK recoveries (RESULTS-KEM §3.1). Now, when the previous ACK in that direction was
    on a SYN, the window comparison is skipped. Tested (`test_first_ack_after_the_syn_ack_is_a_dup_ack_
    whatever_its_window`, which fails on the old code). **`dup_ack_count` in every database written
    before this entry has the blind spot**, including `cliff.db`'s "0 of 69".
35. **The default capture root is per database, and a new run refuses a non-empty capture directory.**
    `run_id` restarts at 1 in every database, so the old default `runs/<run_id>/pcaps/` let the arms
    run overwrite `cliff.db`'s 4,500 captures (HANDOFF §3.2). The default is now
    `runs/<db stem>/<run_id>/pcaps/`, and a new (non-resume) run whose capture directory already holds
    files is closed as `aborted` and exits 2 before any trial. `pcap_path` values in databases written
    before this entry still point at the old shared layout.
36. **Two more key-exchange configs: `pq_only_512` (MLKEM512, 0x0200, "Kestrel") and `hybrid_p256`
    (SecP256r1MLKEM768, 0x11eb, "Harrier").** Added for the key-exchange suite, following the
    `pq_only_1024` precedent: optional (never in `REQUIRED_KEX_CONFIGS`), next free palette slots 5 and
    6 (no published colour moves), CLI spelling with underscores. Two facts a reader needs:
    * **rustls 0.23.45 names MLKEM512 but ships no group for it**, so `pqbench-core/src/mlkem512.rs` is
      a line-for-line mirror of rustls's own `pq/mlkem.rs` over `aws_lc_rs::kem::ML_KEM_512`; all
      cryptography is aws-lc's, and `fips()` is left `false`. A unit test checks the FIPS 203 sizes
      (800 B key, 768 B ciphertext) and a full client/server secret agreement; the loopback matrix runs
      real handshakes for all six configs and asserts the ClientHello differences are exactly
      1184 − 800 = 384 B (vs `pq_only`) and 65 − 32 = 33 B (vs `hybrid`).
    * **Group-name spelling follows rustls** (`secp256r1MLKEM768`) because the core reports rustls's
      names and the integration test compares them; the IANA spelling is SecP256r1MLKEM768.
    Palette slots 5–6 (`#8a5cd8`/`#9b6ee6`, `#d6337f`/`#e04a8f`) were **not** put through the all-pairs
    contrast validation slots 1–4 had; check them before publishing a figure that uses them.
37. **Realism options: an RSA-2048 certificate profile, Chrome's key-share layout, and bursty loss.**
    All three default off, and off leaves every earlier config, argv and canonical sweep JSON unchanged.
    * **`rsa2048`** (`CertProfile`, rcgen `PKCS_RSA_SHA256`, 2048-bit keys via aws-lc): most web chains
      are still RSA (e.g. Let's Encrypt's RSA intermediates). Our chains carry no SCTs or OCSP data and
      the root is RSA-2048 (Let's Encrypt's ISRG Root X1 is RSA-4096, so its real intermediate carries a
      512 B signature, not 256 B): a generated chain is **smaller than a real one**. The measured
      `server_flight_bytes` is recorded per trial; quote it, do not assume a real site's size.
    * **`client_fallback_x25519`** (`pqbench-core client --fallback-x25519`): the client offers X25519
      after the config's group, as Chrome does. For X25519MLKEM768 rustls then sends a second key share,
      the hybrid's own X25519 half (`ActiveKeyExchange::hybrid_component`) — Chrome's two-share layout,
      +38 B (36 B share entry + 2 B supported_groups entry), proved on the wire by
      `fallback_x25519_sends_chromes_second_share`. The server still offers only the config's group, so
      the hybrid is still negotiated (and `validate_negotiation` fails any trial where it is not). With
      it, the browser-size padding that reproduces Chrome's derived 1,749 B hybrid hello is **307 B**
      (1,404 + 38 + 307), which also gives Chrome's derived classical hello, 220 + 307 = 527 B.
    * **`loss_burst_packets`** (> 0): the same MEAN per-direction loss, delivered by netem's simple
      Gilbert model (`loss gemodel p r`, 1-h = 100 %, 1-k = 0 %) with r = 1/b and p = L·r/(1−L), so the
      stationary loss is L and the mean burst is b packets. `NetemController.verify` reads back
      `loss-gemodel` and checks the implied mean loss and burst to 1e-3 (tc keeps 32-bit fractions);
      `runs.loss_model` becomes `gilbert_elliott_burst<b>_per_direction`. The burst length is an
      assumption, not a measurement of any real path; the model is a sensitivity test of the
      independent-loss results, not a faithful internet model.
38. **First-flight loss attribution is a per-trial measurement, derived from the pcap at capture time
    (schema v4, the first bump with a migration).** Until now "the first ClientHello segment was lost
    (fast, SACK→RACK, ~1.25 RTT)" versus "the tail was lost (a full RTO)" was *inferred* from the
    handshake-time distribution. `capture.attribute_first_flights` now records it for every captured
    trial, for the client's first flight (`ch_*`) and the server's first flight (`sf_*`):
    `*_segments`, `*_lost_segments` (JSON list of 0-based indices; `'[]'` = none, NULL = not
    determined), `*_lost_count`, `*_head_lost`, `*_tail_lost`, `*_recovery_mode`
    (`fast`/`tlp`/`rto`/`unknown`; NULL = nothing lost) and `*_recovery_delay_us`; plus
    `syn_retransmits`, `synack_retransmits`, `syn_phase_loss` and `syn_rtt_us`.
    * **Why timing and not the retransmit flag.** The tap is after the client's egress netem, so a
      netem-dropped original never appears — in *either* direction — and its repair appears exactly
      once. A lost head therefore shows up as an *out-of-order original* (`out_of_order_count`), a lost
      tail as an in-order segment that is simply *late*; neither is ever `is_retransmit`. A segment is
      a first-pass hole when (a) a higher segment of the same flight reached the tap more than RTT/2
      before it (a repair needs the SACK's round trip; less than that is netem-jitter reordering), or
      (b) it arrived in order more than max(2 ms, RTT/2) after the previous on-time segment — unless a
      peer ACK seen at most RTT/2 + that gap earlier clocked it out (a cwnd-limited send: a flight
      beyond initcwnd, or cwnd = 1 after more than one SYN retransmission, Linux `tcp_init_transfer`;
      the first VM smoke run mis-read exactly that as a tail loss until this rule stopped being limited
      to indices ≥ initcwnd) — or (c), for the first on-time candidate, it is later than the anchor
      (client: SYN-ACK + RTT/2 + 5 ms; server: ClientHello completion + RTT/2 + 25 ms for the key
      exchange and signature). Segment boundaries are the start sequence numbers seen on the wire.
    * **A late head is a suspect, not a loss (rule (c) never cascades).** Compute time varies by kex,
      certificate and chain, and the server is a fresh process per trial, so a flight that is late
      against its anchor is far more often a *slow sender* than a lost-and-repaired one. The first
      version flagged the late head and then compared every later segment (none had an on-time
      predecessor) with the same anchor: at 0 ms RTT, 30 ms of server compute recorded the whole
      flight as lost (`'[0,1,2,3,4]'`, mode `tlp`) — an arm-correlated bias. Now the flight is
      attributed twice: by default the late head is a late *first send* and later segments are judged
      against it (rules (a)/(b)); the alternative, "the head is a repair, and so is every in-order
      segment after it" (an original sent on time would have overtaken a repaired head), is kept as
      `FlightAttribution.head_repair` and used only on independent evidence: the sending socket's
      `tcpi_total_retrans`, less the retransmissions it spent on the SYN exchange (visible SYN /
      SYN-ACK repeats; a hidden client SYN drop counts once), must cover every hole of the
      alternative. Without a counter (Darwin, missing tcp_info) only a timer-sized delay accepts it:
      ≥ 0.75 × the sender's `tcpi_rto` (RTT + 200 ms when unknown). Independently, a sender whose
      `tcpi_total_retrans` is 0 lost nothing, so all its holes are cleared (a netem-dropped original
      can only reach the tap as a retransmission). Tested with a `server_compute_ms` /
      `client_compute_ms` fixture knob at 0, 20 and 200 ms RTT, alone and with a real tail loss.
    * **Recovery mode** is the first repair's delay behind the time its original would have been seen
      (nearest on-time neighbour, else the anchor): `fast` ≤ 1.6·RTT + 2 ms; `rto` ≥ 0.75 × the
      *sending* socket's `tcpi_rto` (client for `ch_*`, server for `sf_*`; RTT + 200 ms when unknown);
      `tlp` in between (Linux's PTO is 2·SRTT + ≥ 2 jiffies). The RTT is the SYN RTT, 2 × (SYN-ACK −
      SYN) at the tap, when neither was repeated, else the configured RTT. The thresholds are a
      classification, not a kernel readout: a TLP at a large RTT can approach 0.75·RTO. With a single
      packet outstanding (`packets_out == 1`) Linux's PTO is 2·SRTT + rto_min, not 2·SRTT + 2 jiffies,
      so in the main case — a 2-segment ClientHello whose tail is lost, the head already ACKed — the
      PTO is never earlier than the RTO re-armed at the head's ACK and the repair is labelled `rto`
      even if the kernel's probe sent it. The fixture's `tail_recovery="tlp"` models the multi-packet
      PTO only; `tlp` therefore means "a probe with more than one packet outstanding".
    * **SYN phase.** A client SYN netem dropped is invisible at the tap (only its repair, 1 s later, is
      captured), so `syn_phase_loss` is 1 on any visible SYN/SYN-ACK repeat *or* when the client's
      `tcp_connect_ns` exceeds the RTT by more than half the 1 s SYN timer, 0 otherwise, NULL when
      neither the pcap nor the connect time can decide.
    * **Known limits.** netem jitter large enough to reorder by more than RTT/2 reads as loss; a lost
      segment in a later cwnd burst has its delay over-stated by up to an RTT; the delay is measured
      to the first repair that *reached the tap* (if the first repair was dropped too, it includes the
      backoff); re-segmented repairs
      (a retransmission that collapses two segments) can lower `*_segments` by one. The columns are
      NULL without a capture, and every database written before v4 has no attribution at all.
    * **Migration.** v4 only appends nullable columns, so unlike v3 it has one:
      `repository.MIGRATIONS[3]` (one `ALTER TABLE trials ADD COLUMN` per column). It never runs
      implicitly: a v3 file (or a never-stamped one laid out like v3) opens for **reading** with the
      new columns as NULL — the frozen `data/` databases stay analysable — and refuses every write,
      including `init_schema`, until `pqbench migrate-db --db PATH` (`--db` required, `--dry-run`
      available) upgrades it in one transaction. A migrated file is column-for-column identical to a
      fresh v4 schema (tested). Migrated rows read NULL: their pcaps cannot be re-analysed safely
      (HANDOFF §8, `pcap_path` lies across databases).
39. **The TLP-only floor: two more recovery arms, `tlp_floor_c` and `tlp_floor_cs`** (Spec 2 of
    `docs/swarm/WAVE1-IDEATION.md`; built and smoke-tested, no sweep has run it). `base` and `rto_low`
    are unchanged: their argv, socket syscalls and byte streams are what they were. `RecoveryArm::
    lowers_rto_floor()` (true for `rto_low` only) now gates every pre-SYN path, so the new arms connect
    with the control's `TcpStream::connect_timeout` and touch no listening socket.
    * **The kernel claim, checked against the source at upstream tag `v7.0`** (the VM runs
      `7.0.0-38-generic`). One per-socket value, `icsk_rto_min` (`TCP_RTO_MIN_US`), is read by two
      timers at different moments:
      - **RTO.** `net/ipv4/tcp_input.c:tcp_rtt_estimator` (called from `tcp_ack_update_rtt`, then
        `tcp_set_rto`) on the FIRST RTT sample sets `mdev_us = 2m` and `rttvar_us = max(mdev_us,
        tcp_rto_min_us(sk))`, and `include/net/tcp.h:__tcp_set_rto` gives `RTO = srtt/8 + rttvar_us`.
        For the client that sample is the SYN/SYN-ACK, taken before `connect()` returns; for the
        server, the handshake's final ACK, before `accept()` returns. Afterwards `rttvar_us` only moves
        a quarter of the way toward `mdev_max_us` once per RTT window, and `mdev_max_us` is reset to
        the LIVE `tcp_rto_min_us(sk)` at each window rollover. So the floor is "latched" at the SYN
        sample in the sense that matters for one round trip: a floor lowered after `connect()` leaves
        `tcpi_rto` at its base value for the ClientHello flight. It is NOT latched forever: a window
        rollover that happens while the floor is low lets the NEXT rollover take one quarter-step
        toward it (below).
      - **TLP.** `net/ipv4/tcp_output.c:tcp_schedule_loss_probe` recomputes the probe timeout every
        time it arms it: `srtt_us >> 2` (= 2·SRTT) plus `tcp_rto_min_us(sk)` when `packets_out == 1`,
        plus `TCP_TIMEOUT_MIN_US` (2 ms) otherwise, then `min(that, time to the RTO)`. The floor is
        read LIVE. This is upstream `1c2709cfff1d` ("tcp: fix excessive TLP and RACK timeouts from HZ
        rounding", Oct 2023), first in v6.6; v6.5 added the constant `TCP_RTO_MIN` (checked in both
        tags). The spec's "6.7" is off by one.
      - **TCP_RTO_MIN_US** itself is upstream `f38805c5d26f` ("tcp: support TCP_RTO_MIN_US for
        set/getsockopt use", Mar 2025): absent from the v6.14 uapi `linux/tcp.h`, present in v6.15's.
        The repo said 6.11 (`rto.rs`), which was wrong; corrected. `net/ipv4/tcp.c:do_tcp_setsockopt`
        refuses a value outside `[TCP_TIMEOUT_MIN, TCP_RTO_MIN]` jiffies with `EINVAL`.
      - Consequence: only the single-packet probe moves. A hybrid hello is 2 segments; with both
        outstanding the PTO is 2·SRTT + 2 ms whatever the floor. The floor binds when exactly one
        hello segment is outstanding: the classical 1-segment hello, or a hybrid hello whose head was
        ACKed and whose tail was lost (the tail-loss case §13.38 classifies as `rto` on `base`, where
        2·SRTT + 200 ms is never earlier than the re-armed RTO). There the probe moves to ~2·SRTT +
        8 ms and should be classified `tlp` by `ch_recovery_mode`.
    * **Scope of the floor.** Client (`tlp_floor_c`, `tlp_floor_cs`): `rto::apply_late` after
      `connect()` returns and before the first TLS byte (it reuses `set_rto_min_us` /
      `read_rto_min_us`; any refusal, `EINVAL` or `ENOPROTOOPT`, fails the trial as `config`, exit 2,
      exactly like `rto_low`; there is no fallback value). A sweep whose grid contains an arm that
      needs the option is refused before the run row exists on a kernel below v6.15
      (`cli.check_rto_min_us_kernel`). `tlp_floor.rs::
      FloorStream`, a pass-through layer between rustls and the transport (installed on these arms
      only), restores the default on the first `read()` that returns server bytes. Server
      (`tlp_floor_cs` only): set on the accepted socket, restored on the first read after the server
      wrote its flight that finds `tcpi_unacked == 0`. The extra condition matters: rustls's client
      sends its compatibility CCS on the ServerHello, before the certificate has arrived, so "first
      client bytes after the flight" can arrive with the flight half-unacknowledged; the client's
      Finished cannot. A floor still installed at handshake end (failure) is restored there
      (`restore_trigger = handshake_end`). `rto::restore` is idempotent, so the existing
      handshake-end restore is a no-op on these arms. A HelloRetryRequest would be the server's
      first write and CH2 the restoring read, before the real flight; pqbench never sends HRR,
      `handshake::validate` fails such a handshake and the pcap `HRR` guard flags it.
    * **Evidence per trial (core JSON v3, `tlp_floor` block; database schema v5).** At set and at
      restore: `tcpi_rto`, `tcpi_rttvar`, `tcpi_rtt`, `tcpi_backoff`, `tcpi_unacked`; the floor read back
      at set (`client_/server_rto_min_us`), just before the restore and after it
      (`*_rto_min_restored_us`); restore time and trigger. Stored: `client_tcpi_rto_at_set_us`,
      `client_tcpi_rto_at_restore_us` (the H2 decoupling signature), `client_tcpi_rttvar_at_restore_us`,
      `client_floor_window_ns` (restore minus first write), `server_tcpi_rto_at_set_us`,
      `server_tcpi_rto_at_restore_us`, `server_tcpi_unacked_at_restore`, `*_floor_restore_trigger`,
      `*_floor_before_restore_us` (the floor read back just before the restore) and
      `*_tcpi_backoff_at_restore` (non-zero = an RTO fired and doubled the timer; such trials are
      excluded from H2). Caveat: `tcpi_rttvar` is
      `mdev_us >> 2` (`net/ipv4/tcp.c:tcp_get_info`), not the floored `rttvar_us`, so it does not show
      the floor; `tcpi_rto` does.
    * **Ablation and safety knobs: per-namespace sysctl overrides.** `client_sysctls` /
      `server_sysctls` in the sweep YAML (closed allowlist `netns.SYSCTL_OVERRIDE_KEYS`:
      `net.ipv4.tcp_early_retrans`, `tcp_dsack`, `tcp_sack`, `tcp_recovery`) are written into the
      namespace at the start of EVERY profile block and read back; a mismatch aborts the sweep, and the
      read-back is stored on every trial of the block as JSON (`trials.client_sysctls` /
      `server_sysctls`, NULL when none was set). In the canonical config JSON only when set, so every
      older config hashes byte-identically. `tcp_early_retrans=0` disables TLP:
      `tcp_schedule_loss_probe` returns false unless it is 3 or 4 (default 3,
      `Documentation/networking/ip-sysctl.rst`).
    * **Schema v5 and its migration.** The `recovery_arm` CHECK admits the two arms and 17 nullable
      columns are appended after the v4 ones. SQLite cannot alter a CHECK, so `MIGRATIONS[4]` adds the
      columns and then rebuilds `trials` from its LIVE definition with the CHECK text substituted
      (`Migration.check_rewrite`): rows copied with their `trial_id`, indexes recreated from their
      stored SQL, foreign keys off around the transaction and `PRAGMA foreign_key_check` before the
      stamp, all in one transaction. A v3 file migrates through both steps at once. Explicit only
      (`pqbench migrate-db`), as for v4; a v4 file opens read-only (its first-flight rows are still
      served). `check_schema` now infers the from-version of a never-stamped file from exactly which
      columns it lacks. The tail-guard PR (#3) needs the same kind of step; whichever merges second
      renumbers (v6, §13.40) and rewrites the CHECK from the first one's text. Merge order agreed in
      review: this PR merges first and keeps v5 / §13.39; #3 and #5 (which also claimed §13.39)
      take the next numbers when they rebase.
    * **Smoke test (Lima VM, not data).** Throwaway DBs in `/tmp`, hybrid, RSA-2048 depth 2, +307 B,
      4 arms × 10 measured, 0 % loss. At **0 ms RTT** (no netem delay): client `tcpi_rto` at handshake
      end `base` 201 ms, `rto_low` 9 ms (= RTT + 8 ms + 1 jiffy), and `tlp_floor_c`'s `tcpi_rto` at
      restore 201 ms on all 10 trials (at set 200-201 ms): the decoupling the spec claims, directly.
      Floors read back 8,000 → 200,000 µs on every late-floor trial, triggers `first_server_bytes` /
      `client_flight`, `server_tcpi_unacked_at_restore = 0` on all `tlp_floor_cs` trials, 0
      retransmits, 0 D-SACKs, identical `client_hello_bytes` (1,749) and `bytes_c2s` (1,813) in all
      four arms. One `tlp_floor_cs` trial ended with client RTO 153 ms (restore 201 ms): the
      quarter-step below, (201 − 8)/4 ≈ 48 ms. At 20 and 100 ms the smoke RTTs were far off
      (`ping` across a bare veth pair with 10 ms netem each way: 37–219 ms, reproduced with raw
      `ip`/`tc`, so not this branch). The cause is NOT established: the original "VM netem broken"
      reading is withdrawn, because PR #5 measures only +5..7 ms of idle-vCPU timer lateness, and
      CPU contention from other agents' work on the shared VM is the likelier explanation. Under that
      noise `rto_low`'s RTO was dominated by `mdev`, and the smoke only shows `tlp_floor_c` at restore
      ≈ at set (302/302 ms at 20 ms, 486/504 at 100 ms). Those cells must be re-smoked on an idle VM
      (with #5's timer keeper once merged) before the main grid is scheduled.
    * **What the smoke does and does not show.** It shows the RTO half only: the late floor did NOT
      lower `tcpi_rto` during the ClientHello window. It does NOT show the TLP half: at 0 % loss no
      probe ever fires, so nothing here shows the probe moving to ~2·SRTT + 8 ms. The mechanism is
      therefore "kernel-source argument + RTO half observed", not confirmed. Required before the
      main grid: a dropped-tail mechanism trial with a pcap (hybrid hello, tail segment dropped,
      expect the tail retransmitted ~2·SRTT + 8 ms after it was sent on `tlp_floor_c` vs ~RTO on
      `base`); the deterministic seg2-drop cell is the natural vehicle once spec 1's drop rule exists,
      otherwise the 5 % rung's `ch_recovery_delay_us` on `tail_only` trials gives it statistically.
    * **The quarter-step happens on EVERY late-floor trial (review correction).** The client's first
      RTT-window rollover is the ACK of the ClientHello, processed while the floor is still 8 ms (the
      restore waits for userspace to read the server flight), so `tcp_rtt_estimator` sets
      `mdev_max_us = 8 ms`; the next rollover (the ACK of the CCS/Finished) then always takes
      `rttvar −= (rttvar − 8 ms)/4`: 200 → 152 ms, RTO 153 ms at 0 ms RTT, exactly the smoke value.
      So `tlp_floor_c` = TLP floor on the ClientHello flight + a deterministic one-quarter RTO step on
      the client's later flights (the Finished; outside client `handshake_ns`, which ends when the
      Finished is written). Whether the end-of-handshake `client_tcpi_rto_us` shows the step depends
      only on whether that ACK raced ahead of the final `tcp_info` read, so "end RTO < RTO at
      restore" measures a race, not a leak rate; it is not used as a metric. H2 is stated on
      `client_tcpi_rto_at_restore_us`, which precedes that ACK. The server on `tlp_floor_cs` can take
      the same step BEFORE its restore (its flight-completing ACK is processed while the floor is
      low); `server_tcpi_rto_at_set_us` vs `_at_restore_us` shows it per trial.
    * **Two corrections to the spec, carried into `configs/sweeps/sweep-tlpfloor.yaml`.** (1) `rto_low`'s RTO is
      `m + max(2m, 8 ms)`, measured 64 / 152 / 304 / 604 ms at 20 / 50 / 100 / 200 ms
      (`docs/RESULTS-ARMS.md` §1.4), not "RTT + 8-12 ms" (true at 0 ms only). At ≥ 100 ms it equals
      `base`, so H2's contrast with `rto_low` is informative at 20 and 50 ms only. (2) The VM kernel is
      `CONFIG_HZ=1000` (`/boot/config-7.0.0-38-generic`), not 250: the quantisation the data/ values
      carry (4 ms) is 1 ms here, 8 ms is 8 jiffies, and the kernel's lowest floor is 2 ms. Main's
      `rto::tests::rto_min_us_round_trips_on_a_connected_socket` asserts HZ=250 ("one jiffy is EINVAL"
      at 4 ms) and fails on this VM; it is unchanged here (pre-existing, not this arm's).
    * **Side effect, disclosed.** `net/ipv4/tcp_output.c:tcp_delack_max` is `min(icsk_delack_max,
      rto_min − 1 jiffy)` (upstream `bbf80d713fe7`), so while the floor is low the socket's own
      delayed-ACK ceiling drops too (7 ms at HZ=1000, 4 ms at HZ=250). The client's window is not
      data-free: the server flight arrives and is ACKed by the kernel before the restoring `read()`,
      so those ACKs fall under the cap (normally immediate anyway: quick-ACK at connection start).
      Cross-peer, undisclosed before review: on `tlp_floor_cs` the SERVER's lower cap applies to its
      ACKs of the client's flights, which can shorten what the client's timers wait for; that is part
      of `tlp_floor_cs − tlp_floor_c`, not only the server's own probe.
    * **Not built (gaps named in `configs/sweeps/sweep-tlpfloor.yaml`).** The spec's server-pingpong cell (60 ms server
      think time) and the deterministic seg2-drop cell need harness features that do not exist; nstat
      `TCPLossProbes` and `tcpi_snd_ssthresh` are not recorded (`tcpi_total_retrans` includes TLP
      retransmissions, so a spurious probe still shows).

40. **The `ack_hold` arm, the `delack_srv` baseline and deterministic forced-drop cells are tc/BPF
    and socket-option interventions, switched per trial inside one netem block (schema v6).**
    Spec 1 of `docs/swarm/WAVE1-IDEATION.md`. PR #6 (§13.39, the TLP-only floor) merged first with
    schema v5, so this is v6; an arm PR merging after this one takes v7 with `check_rewrite` old text
    equal to `_RECOVERY_ARM_CHECK_V6` (the tail guard did, §13.42).
    * **Oracle first, result kept.** `scripts/ackhold_oracle.sh` (own namespaces `ah_c`/`ah_s`) forces
      a ClientHello-tail drop and drops the server's partial ACK. Tail repair after the ClientHello
      head, p50: RTT 20 ms 248 → 54 ms, RTT 100 ms 436 → 224 ms (nft, 30 trials/mode); 254 → 50 ms
      and 405 → 223 ms with the production BPF programs (`IMPL=bpf`, 8 trials/mode). In base the
      repair is the client's TLP with `packets_out == 1` (2·SRTT + `rto_min`), `tcpi_total_rto == 0`
      in every trial, not an RTO. Evidence: `docs/swarm/ackhold-oracle/`.
    * **A forced drop must sit after the sender's stack.** An nft drop in the client's OUTPUT hook
      returns -EPERM to `ip_local_out`, TCP never marks the segment sent and re-sends it on the next
      ACK: local back-pressure, not loss. `TC_ACT_SHOT` on clsact egress is the same (NET_XMIT_DROP →
      CWR, segment not counted as sent). Every drop in `bpf/pqtc.bpf.c` therefore returns
      `TC_ACT_STOLEN` (NET_XMIT_SUCCESS: the stack believes it left). clsact egress runs before the
      root netem qdisc and before the capture tap, so a stolen packet is neither netem loss nor in the
      pcap — exactly the visibility of a netem drop.
    * **Forced drops are a property of the path**, so `NetworkProfile.drop_target`
      (`none|ch_seg1|ch_seg2|srv_tail`) joins `profile_id` only when not `none` (every existing id is
      unchanged), each target is its own profile block, and the arms interleave inside it. Non-`none`
      targets combine with 0 % loss only (`SweepConfig.profiles`). `ch_seg2` is the ClientHello
      TAIL (the segment completing the record), so a one-segment classical hello has none and
      records `drop_done = 0`. `srv_tail` is the server's first PSH data segment (the end of its
      flight's single write; verified on a pcap: the 3rd of 3 segments). Forced-drop trials are
      excluded from every condition-keyed reader (`fetch_metric_rows`, `fetch_arm_rows`,
      `fetch_boundary_rows`), because their condition key equals the clean 0 % cell's.
    * **One object, attached once.** `pqbench/tcbpf.py` loads the object with `bpftool prog loadall
      … pinmaps` (maps shared by the three programs), attaches `c_egress` (veth-c egress), `s_ingress`
      and `s_egress` (veth-s) via `nsenter --net` (`ip netns exec` remounts /sys and hides bpffs), and
      between trials only rewrites the one-entry config map and zeroes the counters. The programs are
      attached only when the sweep has an `ack_hold` arm or a forced-drop target; otherwise the qdisc
      path is exactly as before. With the config all-zero (the `base` arm of such a sweep) every
      program parses and returns `TC_ACT_OK`. A failure to arm or read the programs aborts the sweep:
      a trial whose drop silently did not happen must never be stored as if it had.
    * **The withholding rule** (`s_egress`): drop a segment only if it is a pure ACK (no payload,
      flags == ACK exactly), its options are NOP/EOL/timestamps only (no SACK, MPTCP, MD5, AO), its
      flow's record head was parsed at ISN+1 (`s_ingress`: first byte 0x16, end = ISN+1+5+len),
      ISN+1 < ack < record end, fewer than `hold_max = 1` ACKs were already withheld, and less than
      200 ms have passed since the head arrived. The flow is finished once an ACK covers the record.
      A lost head means the tail arrives first and is never parsed as a record, so nothing is held
      (H4's ch_seg1 cell). Counters per trial: `server_acks_withheld`, `server_partial_acks_passed`,
      `ack_hold_expired`, `tc_ch_record_len`, `drop_done`. Python mirror for the tests:
      `tcbpf.AckHoldModel` (constants and struct layouts cross-checked against the C source).
    * **`delack_srv`** sets `TCP_QUICKACK = 0` on the LISTENER before `accept` and again on the accepted
      socket. The first ClientHello segment usually arrives with the handshake-completing ACK and is
      processed before `accept` returns, so setting it only after accept is too late; on this kernel
      the listener's pingpong state is inherited (`server_delack_inherited = 1` in every smoke trial).
      On the wire (smoke pcaps): with no loss the server sends no partial ACK at all, because the tail
      arrives before the delayed-ACK timer, so `delack_srv` and `ack_hold` differ only when the tail
      is lost. pqbench-core treats `ack_hold` as a tag (both peers take the control's socket path)
      and `delack_srv` as a server-only socket option.
    * **Schema v6** widens the `recovery_arm` CHECK (old text: v5's, with the `tlp_floor_*` arms;
      new text: all six arms) and appends the columns above after the v5 ones. SQLite cannot alter
      a CHECK, so `MIGRATIONS[5]` rebuilds `trials` from its live definition (rows copied with their
      ids, indexes recreated, `foreign_key_check` before the stamp), in the same transaction as the
      `ALTER TABLE`s; a v4 file runs both rebuilds in one `migrate()` (tested).
    * **After review (before any sweep).** (i) An observe-only mode (`cfg.observe`, set on EVERY arm
      by `TcConfig.for_trial`) counts each pure partial ACK of the ClientHello and times the first
      one from the head's arrival (`server_partial_acks_seen`, `server_first_partial_ack_us`), so
      base, delack_srv and ack_hold are compared on the same read-back; it changes no packet. (ii)
      The programs assume one skb is one segment (offloads off); an skb with `gso_segs > 1` is passed
      untouched and counted (`tc_gso_skipped`, must be 0). (iii) Record-end validity is a flag bit,
      not a 0 sentinel: 0 is a legal sequence number. (iv) `srv_tail` records `drop_seq_rel` from the
      server ISN (learned off the SYN-ACK). (v) `scripts/ackhold_prog_test.py` runs the built object
      under `BPF_PROG_TEST_RUN` on the model's own scenarios and compares every verdict and counter;
      on kernel 7.0 it caught a remaining 0-sentinel in `record_end` (fixed), and all 11 scenarios
      now match. (vi) H3 was re-predicted: at RTT 20 the delayed ACK (~RTT/2 + 40 ms) races the
      ~42 ms PTO, so delack_srv should be bimodal; at RTT 100 it should equal base. H3 uses
      client-side metrics only (pingpong mode persists after the handshake). (vii) A double-loss
      failure criterion covers the GE cells: with the partial ACK withheld, a lost tail plus a lost
      probe makes the RTO resend the head from `snd_una` (spurious retransmission, DSACK, extra RTT).
    * **Not done:** the client-mirror program (Spec 1's 2x2 cell) and the safety cells that need
      features this branch does not add (per-direction rate, double loss). Per-namespace sysctls now
      exist on main (§13.39) and can be combined with these arms in a later config.

41. **Timing fidelity in a VM: a 1 ms timer keeper against idle-vCPU timer lateness, and a guard
    against wall-clock steps.** (PR #5; no schema change: the keeper regime and the clock-guard
    readings live in `runs.notes`, so schema stays at v7.)
    * **The defect.** In the Lima VM (Apple Virtualization.framework, aarch64, 8 vCPUs, kernel
      7.0.0-38, `CONFIG_HZ=1000`, no cpuidle driver: idle is WFI) a 50 ms netem RTT measured a median
      of +5..7 ms high with a p90 near +10 ms, so `check-env`'s ±5 ms self-test failed and every
      emulated RTT carried 0..10 ms of extra jitter.
    * **The cause, measured** (`scripts/rtt_offset_probe.sh`, `scripts/timer_overshoot.py`; raw
      rows in `docs/measurements/rtt-offset-2026-12-09.tsv`). A vCPU in WFI is woken by its
      programmed timer 0 .. ~5.3 ms late, about 20 % of the timeout with a cap (no network involved:
      a 25 ms `clock_nanosleep` at 1 ns slack overshoots by a median 2.2 ms, max 5.3 ms; a 1 ms sleep
      by 0.08 ms). netem's delay is a kernel hrtimer, so each direction is late once; the ping offset
      is about twice the per-timer lateness. What did **not** matter, at 50 ms unless noted:

      | variable | median offset (ms) |
      |---|---|
      | delay 1 / 5 / 10 / 20 / 50 / 100 / 200 ms (split) | +0.3 / +1.2 / +2.0 / +3.4 / +6.5 / +6.0 / +4.0 |
      | all delay on one veth end (c / s) | +2.7 / +4.2 (one late timer instead of two) |
      | netem on `lo` inside one namespace (25 ms per pass) | +6.3 |
      | netem `rate 1gbit` / `slot 0us` | +5.8 / +5.9 |
      | ping `-i` 0.01 / 0.05 / 0.2 / 1 | +1.2 / +4.5 / +5.6 / +4.9 (busier CPUs idle less) |
      | `/dev/cpu_dma_latency` = 0 held | +7.0 (no cpuidle driver: PM QoS has nothing to act on) |
      | one busy sibling CPU | +4.9 |
      | 1 vCPU online instead of 8 | +3.0 (10 ms: +1.6, 200 ms: +6.0) |
      | **busy loop on every CPU** | **+0.1** |
      | **SCHED_IDLE spinner on every CPU** | **+0.1..0.2** (100 % guest CPU) |
      | **1 ms keeper on every CPU** (2 ms / 0.5 ms) | **+0.2** (+0.4 / +0.2), ~3 % guest CPU (1.2 % / 7 %) |
      | idle, six repeats 10 s apart | +4.65 .. +6.8, p90 +8.2 .. +10.3 |

      So the offset depends on the delay (proportional, then capped), on the number of late timers
      in the path, and on whether the CPU holding the netem timer is idle -- not on placement,
      netem options or PM QoS. The vCPU count is not ruled out: one vCPU measured +3.0 ms against
      +4.65 .. +6.8 with eight, but with one vCPU the netem timer's CPU is also busier, so the two
      effects are not separated. The proportional-with-cap shape is that of host timer
      coalescing applied to the VMM's wait for the guest's timer; that host-side mechanism is an
      inference (`taskinfo` on the VMM needs root on the Mac and was not run).
    * **Why fix it instead of tolerating a stable offset.** The offset is not stable enough to
      cancel: it is a 0..10 ms *distribution* per round trip, so it inflates the kernel's `rttvar`
      and therefore every RTO the arms are compared on, and its median drifted by 2 ms between
      repeats. A constant would cancel between interleaved arms; this does not reliably.
    * **The fix: the timer keeper.** One process per online CPU, pinned with `sched_setaffinity`,
      timer slack 1 ns, sleeping 1 ms in a loop (`python -m pqbench.timing keep`). A CPU that wakes
      runs every hrtimer that has already expired, so netem's timer is at most ~1 ms late instead of
      ~5. Measured over 1..200 ms: offset +0.0..+0.3 ms, six repeats at 50 ms all +0.25..+0.4 ms.
      The keeper bounds the median, not host-side stalls: two of the six repeats still had a tail
      (p90 52.1 and 67.8 ms at 50 ms, max 131 ms) that no guest setting addresses. That tail feeds
      `rttvar` just as the offset did, and the per-block verification gates on the median only, so it
      is recorded rather than gated: every block's `profile_verifications` row keeps `rtt_p95_ms`,
      `rtt_max_ms` and `rtt_mdev_ms`, and the sweep's log line for each block now prints p95 and max
      next to the median. Compare those across runs before pooling them.
      Cost: ~3 % of guest CPU. **Handshake timing with the keeper depends on the host's state, so
      keeper and non-keeper runs are never pooled.** pq_only at 0 ms RTT, N=40 (TSV sections I, I7,
      I8), handshake median / p90 in ms:

      | host | idle | 1 ms keeper (shipped) | 0.5 ms keeper | SCHED_IDLE spin |
      |---|---|---|---|---|
      | quiet, first probe (I) | 0.988 / 1.92 | -- | 0.633 / 1.08 | 1.97 / 5.03 |
      | busy foreground app (I7) | 0.850 / 1.49 | 0.927 / 1.45 | 0.962 / 1.45 | 3.04 / 4.14 |
      | usual swarm load (I8) | 0.285 / 0.384 | 0.289 / 0.332 | 0.304 / 0.376 | 1.76 / 2.05 |

      In I8, the only probe of the shipped 1 ms keeper against idle on a host that was not starved,
      the median is unchanged (+0.004 ms) and the p90 is lower. The -36 % of the first probe was not
      reproduced. The absolute level also moved threefold between probes, so these numbers are a
      property of the host's state at the time. Within a run every arm and block sees the same
      keeper, so arm comparisons are unaffected. At 50 ms RTT in I8 the keeper also cut the handshake
      tail: idle p90 55.2 ms, 1 ms keeper 50.6 ms. SCHED_IDLE spinners fix the offset
      equally but multiply the handshake time by two to six (1.76..3.04 ms medians) by competing for
      host cores, so they were rejected; so was kernel `idle=poll` (same cost, and a
      permanent VM reconfiguration).
    * **When it runs.** `sweep`/`smoke --timer-keeper auto` (the default) measures the median
      overshoot of 20 idle 25 ms sleeps before the run and engages the keeper if it exceeds 0.5 ms
      **or** the host is a Lima guest (`systemctl is-active lima-guestagent` = `active`). The Lima
      rule is there because `auto` decides once, at start: a guest kept busy by another workload
      idles less, measures a low overshoot, and would otherwise run the whole sweep without the
      keeper. Bare metal and WSL2 are *expected* to overshoot by tens of µs and so to stay
      unchanged, but that is not yet measured: the first such run's `idle_overshoot_median` note
      will confirm or refute it. `on`/`off` force it. The keeper surrounds the whole executor (every block's RTT verification included)
      and is reaped on exit (children also get `PR_SET_PDEATHSIG`, so a SIGKILLed sweep leaves no
      sleepers behind). A keeper that fails to start closes the new run as `aborted`. A **resumed run
      keeps its regime**: `auto` follows the stored `timer_keeper=` note (a run with none predates the
      keeper and is resumed without it), and an explicit contradicting mode is refused unless
      `--allow-env-drift`, which records the change. `runs.notes` records `timer_keeper=on|off mode=… idle_overshoot_median=…`
      plus, when on, `period_us`, `cpus` and the overshoot re-measured with the keeper running.
      `check-env` prints a `timer lateness` WARN when auto would engage, and its netns self-test runs
      the 50 ms step under the same decision. The recovery arms are unaffected: the keeper is part of
      the environment, identical for every arm and block. **Comparability:** VM runs made before
      this decision carry the +5..7 ms offset and its jitter; do not pool them with keeper runs.
    * **A second regime: a busy host.** Later the same evening, with a CPU-heavy foreground
      application on the Mac (about 100 % of a core) and the VMM process at about 5 %, the same probe
      gave a 25 ms sleep a median 10.5 ms late (p90 65 ms, max 77 ms) and a 1 ms sleep 3.7 ms late.
      The keeper cut this to 4.2 ms (p90 11 ms) but could not remove it. A 100 ms block measured
      218.5 ms with the keeper off and 115 ms with it on, and the per-block RTT verification aborted
      both runs, which is correct. That lateness is the host starving the VM, and nothing inside the
      guest fixes it. When the overshoot re-measured with the keeper running is above 1 ms, the sweep
      therefore prints a warning and appends `WARNING host too busy` to the keeper note. **Run
      sweeps on a quiet host.**
    * **Clock-step guard.** Lima's guest agent steps `CLOCK_REALTIME` when the guest drifts from the
      host (journal `SyncTime: system time synchronized with host (drift was …)`), at times every
      ~70 s; ping and pcap timestamps are wall-clock, so a step corrupts them. Before any run row is
      created the sweep reads `systemctl is-active lima-guestagent` and this boot's journal for
      SyncTime and systemd's generic `Clock change detected` (fired on any `settimeofday`), and
      **refuses to start (exit 2) if a step happened in the last 300 s**, unless
      `--allow-clock-steps` is given. An unreadable journal (no systemd, WSL2) cannot refuse and says
      so. `runs.notes` gets a `clock_guard start:` and a `clock_guard end:` line (guest-agent state,
      totals, steps in the window, max drift), and a `clock_guard WARNING: N wall-clock step(s) during
      the run` line when steps are timestamped between the two snapshots (by timestamp, so journal
      rotation cannot hide one). A `Clock change detected` within 2 s of a SyncTime is the same step
      and is counted once. A journal the user may not read (journalctl's "not seeing messages" hint),
      a journalctl built without PCRE2 (it rejects `--grep` with "pattern matching" in the error),
      a timeout or a missing binary all count as unreadable. Nothing stops or reconfigures the guest agent; on
      2026-12-09 this boot had a single SyncTime, at boot. The decision logic is pure and unit-tested
      (`tests/test_timing.py`).

42. **The tail guard: the recovery arm `tail_guard` and its combinations `tail_guard_<arm>` with every
    other arm (schema v7)** (speculative; built so it is ready if chosen; no sweep has run it). The
    control and every earlier arm are unchanged: their argv, socket syscalls and byte streams are what
    they were. Drafted on PR #3 as §13.38 / schema v4, then §13.39 / v5; renumbered to §13.42 / v7 at
    integration because #2 (§13.38, v4), #6 (§13.39, v5) and #7 (§13.40, v6) merged first and §13.41
    is held by PR #5 (timing fidelity).
    * **Mechanism.** Immediately after the client's ClientHello, `pqbench-core` writes a 6-byte TLS 1.3
      dummy `change_cipher_spec` record (`14 03 03 00 01 01`) as its OWN TCP segment, so that when the
      hello's last segment is lost a later segment still reaches the server, gets SACKed, and RACK
      recovers it in ~1 RTT instead of a full RTO. RFC 8446 §5 obliges the server to drop the record
      unprocessed; Appendix D.4 names "immediately after the first ClientHello" as the dummy CCS's
      position when early data is offered.
    * **Arms are a value of `recovery_arm`, not a new axis; combinations are combined arms (integration
      decision).** `RecoveryArm` gains `tail_guard` and one combined arm per other non-control arm:
      `tail_guard_rto_low`, `tail_guard_tlp_floor_c`, `tail_guard_tlp_floor_cs`, `tail_guard_ack_hold`
      and `tail_guard_delack_srv` (underscore, not `+`, following `rto_low` / `pq_only`; the name is
      always `tail_guard_` + the component's name). Twelve arms in all. The alternative, orthogonal
      flags (a second `tail_guard` boolean column), was rejected: #6 and #7 both added their
      interventions as values of the one arm enum with per-component predicates
      (`lowers_rto_floor`, `late_floor_client`, `late_floor_server`, `delays_server_acks`, the tc
      `TC_RECOVERY_ARMS` set), and the arm string is in the UNIQUE key, `idx_trials_condition`, the
      planner's interleaving, every reader's `recovery_arm` filter and the figures' legend. Combined
      arms keep every one of those working unchanged, so a factorial {guard} x {X} is simply
      `recovery_arms: [base, tail_guard, X, tail_guard_X]` in the sweep YAML, interleaved inside every
      netem block like any arm list. The guard is orthogonal by construction:
      `RecoveryArm::without_tail_guard()` maps `tail_guard_X` -> `X` (`tail_guard` -> `base`), every
      other predicate is true of a combined arm exactly when it is true of its component (tested on
      both sides for all twelve arms), and `sends_tail_guard()` is true only on the six guard arms.
      Python mirrors this (`RecoveryArm.without_tail_guard`, `RecoveryArm.combine(inner,
      tail_guard=)`, `holds_server_acks`), and `TC_RECOVERY_ARMS` is derived, so the tc program
      withholds on `ack_hold` and `tail_guard_ack_hold` and nothing else. Every RTO code path still
      branches on `lowers_rto_floor()`, so `tail_guard`'s socket code IS the control's.
    * **How the components compose.** The guard lives on the client's write path only
      (`GuardStream`, outermost layer); the late floor's `FloorStream` restore hook sits under it and
      sees the same reads, so on `tail_guard_tlp_floor_c` the client floor is still restored on the first
      server bytes. The server never runs guard code: on `tail_guard_X` it runs `X`'s code
      (`tlp_floor_cs`'s server restore waits for `tcpi_unacked == 0`, which an early CCS cannot
      satisfy; `delack_srv` sets `TCP_QUICKACK = 0` as usual). `ack_hold` is a tc program on veth-s that
      withholds the server's pure partial ACK strictly INSIDE the ClientHello record; the guard is a
      separate record after it, so the program's record parse, its `ch_seg2` forced drop (the segment
      completing the ClientHello record) and its counters are unchanged, and a lost hello tail now
      gets the guard's SACK alongside the withheld ACK. A guard arm in a forced-drop cell is a valid
      cell: the drop targets name ClientHello / server-flight segments, never the guard. The variant (`guard_ccs`: one record; `guard_ccs_x2`: two separate records)
      is a run-level parameter like `rto_min_us` (`tail_guard_variant`, `--tail-guard-variant`, client
      only, passed only on the guard arms), recorded per trial in `trials.tail_guard_variant` as the
      client REPORTED it.
    * **rustls's own compatibility CCS is suppressed.** rustls 0.23.45 always emits one dummy CCS when
      it processes the ServerHello (no option turns it off), and a rustls server accepts at most TWO CCS
      records per handshake (`TemperCounters::allowed_middlebox_ccs = 2`); a third is fatal
      (`IllegalMiddleboxChangeCipherSpec`, pinned by `a_third_ccs_is_fatal_to_a_rustls_server`). The
      guard layer (`tail_guard.rs::GuardStream`, between rustls and the transport) therefore drops the
      first CCS record rustls writes after the guard. Consequence, verified on the wire: `guard_ccs`
      sends exactly the same bytes as `base` (the CCS only moves; the Finished flight shrinks from 64 to
      58 B), `guard_ccs_x2` sends 6 more, and the server never sees more than two CCS records.
    * **Own segment via `MSG_EOR`, verified on the wire.** `TCP_NODELAY` alone does not stop Linux from
      appending the guard to the hello's partially filled tail skb if it is still unsent (autocork).
      The hello (held back until its record is complete, so it is ONE write) and every guard record are
      sent with `MSG_EOR`; `tcp_sendmsg_locked` marks the skb end-of-record and
      `tcp_skb_can_collapse_to()` refuses to append to it (also exempting it from autocorking and from
      retransmission collapsing). `CountingStream` applies the flag on request
      (`ByteCounters::set_eor`, `ArmTimeout::send_eor`, Linux only) and counts requests vs acceptances;
      `GuardInfo.eor` is true iff every one was accepted, and on Linux a guard without it FAILS the
      trial (`config`, exit 2), as does a wrong record count or a write error — a treatment row that ran
      as the control would poison the comparison. Off Linux the guard is written without the mark,
      `eor: false`, and not failed (a Mac row is never a dataset row, §13.32).
    * **Proof per trial (schema v7).** From the client: `guard_records_sent`, `guard_bytes_sent`,
      `guard_eor_writes`, `guard_compat_ccs_suppressed`, `guard_error` (always NULL in a clean run).
      From the capture (`capture.pre_reply_ccs`): `pre_reply_ccs_records` = client CCS records that left
      before the server's first data frame, `pre_reply_ccs_frames` = those alone in a frame. 0/0 on
      `base` by construction; equal to the guard count when every guard was its own segment. The tap is
      post-qdisc (§13.4), so under loss they are lower bounds; at 0 % loss they are exact, which is why
      a guard sweep must keep zero-loss cells.
    * **Tail loss is classified by TIMING, the same way on every arm (`hello_head_ns`,
      `hello_tail_ns`).** The tap is post-qdisc on the client (§13.4) and c2s loss happens at that
      egress, so a dropped hello frame never reaches the capture and its resend is not flagged
      `is_retransmit` (on `tail_guard` it is out-of-order, on `base` merely a late in-order frame); and
      `client_tcpi_total_retrans > 0` is neither tail-specific nor arm-neutral (a lost guard counts, and
      only guard arms have one). `capture.hello_timing` therefore records, per trial, the ns from the
      first SYN-ACK to the first c2s frame covering the hello's first and last byte. A lost frame shows
      only as lateness against the zero-loss baseline of its cell (≥ ~1 RTT; a clean hello leaves
      within ~1 ms of it), and a lost guard -- which lies after the hello's last byte -- moves neither
      number. `configs/sweeps/sweep-guard.yaml` defines its tail-loss subset this way (late = baseline + 0.5 RTT,
      baseline pooled over all arms) and excludes guard-only loss explicitly.
    * **The guard's cost is server-side.** When only the guard is lost the client still completes on
      writing its Finished, but the server's TCP holds that Finished (and in real use the first
      request) behind the 6-byte hole for ~1 RTT or more. Client `handshake_ns` cannot see this, so the
      pre-registration adds harm criteria on `server_handshake_ns` (pooled over lossy cells, and on the
      hello-on-time subset where the guard can only cost); a client-side population gain does not count
      if the server side shows harm.
    * **Packet-boundary analysis reads the control arm only.** A guard arm adds one c2s data frame per
      trial; `fetch_boundary_rows` filters `recovery_arm = 'base'` by default so `data_packet_count_c2s`
      is never pooled across arms.
    * **`client_hello_bytes`.** The client's value is corrected by the guard bytes (they are written
      before the first read), so it still means the hello in every arm. The SERVER's
      `server_client_hello_bytes` is "bytes read before the first write" and may include the guard
      (observed: 1,755 / 1,761 B for a 1,749 B hello); do not use it as the hello size on guard arms.
    * **Schema v7 and its migration (`MIGRATIONS[6]`).** v7 appends the ten guard columns after the v6
      ack_hold / forced-drop columns and widens the `recovery_arm` CHECK from `_RECOVERY_ARM_CHECK_V6`
      to `_RECOVERY_ARM_CHECK_V7` (the twelve arms, in `RecoveryArm` order; a test pins the two
      equal). The migration chain is linear: 3 -> 4 (first-flight attribution), 4 -> 5 (TLP-only
      floor), 5 -> 6 (ack_hold), 6 -> 7 (this). SQLite cannot alter a CHECK, so the step adds the
      columns with `ALTER TABLE … ADD COLUMN` and
      then (`Migration.check_rewrite`) rebuilds `trials` from its LIVE definition in `sqlite_master`
      with only the CHECK text substituted: rows copied with their `trial_id` (so `packets` still
      points at them), indexes recreated from their stored SQL, `PRAGMA foreign_keys` off for the
      rebuild and a clean `foreign_key_check` required before the stamp — all in the same single
      transaction as every other step, so a failure leaves the file as it was (tested). Working from
      the live definition rather than `schema.sql` keeps the step valid when a later version appends
      columns of its own. A v3 file migrates through all four steps at once; a v3..v6 file (or a
      never-stamped one laid out like one) opens for reading with the absent columns as NULL and
      refuses writes until `pqbench migrate-db --db COPY`. A migrated file matches a fresh v7 schema
      column for column (tested).
    * **Interaction with the first-flight attribution (§13.38), and a fix to §13.38 on every arm.**
      The client's CCS records directly after the ClientHello belong to neither first flight: the
      guard on the guard arms, rustls's compatibility CCS on every other arm. `PcapAnalyzer` reads
      that run off the client's byte stream (`ccs_run_after_hello`, any timing) and the runner also
      passes the guard size the client REPORTED (`tail_guard.bytes_sent`, `None` off the guard arms);
      `attribute_first_flights(..., guard_bytes=, ccs_bytes=)` then (a) keeps the guard out of the
      `ch_*` segments, including the fallback without a parsed hello length, where the pre-reply c2s
      high-water mark is trimmed by a reported guard that rode its own frame(s) (a frame ends exactly
      where it starts and none straddles that point); and (b) starts the second flight at the first c2s
      data beyond the hello AND the CCS run that arrives after the first server data, in practice the
      Finished, which cannot leave before the whole server flight has arrived. PR #2 already ignored c2s
      data seen before the reply, so a guard that left on time was handled. Two cases were not, and
      both cut `sf_*` short without any signal (`sf_segments` = the segments seen before the CCS, and a
      lost server tail read as no loss): (1) a guard netem dropped is the client's tail (the server's
      ACKs show no hole), so the client's TLP/RTO timer repairs it, independently of the server's data,
      and the repair can land between server segments; (2) **on `base`**, rustls writes its compat CCS
      as soon as it processes the ServerHello, i.e. after the server's FIRST segment. When the server's
      tail is lost (or cwnd-limited), that 6-byte frame reaches the tap mid server flight. Case (2) was
      found in the VM smoke of this change (20 ms, 5 % loss, 58 base trials: 4 had `sf_segments` = 1 and
      `sf_lost_segments` = `[]` next to a visible ~400 ms RTO repair of the server tail). No shipped
      database carries v4 attribution (migrated rows read NULL), so no published number moves. Without
      a parsed hello length no CCS run can be read off the stream, so on a guard-less arm the fallback
      skips a lone 6-byte c2s frame that starts exactly at the hello's end and arrives after the first
      server data (no encrypted record is that short, and a CCS coalesced with the Finished rides a
      longer frame). **Caveat for the coordinator:** a v4 database written from `main` between #2 and
      this change carries the pre-fix `sf_*` on late-server-tail trials and migrates to v7 unchanged and
      unmarked. None is in `data/`; any such sweep must not be cited for `sf_*` unless its pcaps are
      re-analysed (there is no re-analysis command yet). Tested on synthetic captures
      (`tests/test_first_flight.py`: `HandshakeFixture(guard_repair_after_s2c=k)`,
      `HandshakeFixture(compat_ccs_early=True, server_drop=(4,))`, hand-built fallback captures).
    * **Measured so far (not data).** Loopback: every guard arm (alone and combined; the
      socket-option combinations on Linux only) × both variants handshake; wire check in
      throwaway namespaces in the Lima VM (20 ms target RTT, hybrid browser hello): first flight
      `1448 | 301 | 6` (`guard_ccs`) and `1448 | 301 | 6 | 6` (`guard_ccs_x2`), Finished flight 58 B.
      A deterministic single-frame drop at the server's ingress (n = 3 per row): tail lost 274–285 ms on
      `base`, 56–62 ms on `tail_guard`, first segment lost 55–59 ms on `base`. Pre-registered grid:
      `configs/sweeps/sweep-guard.yaml` (not run).
    * **Deployability caveat.** Every TLS 1.3 server must drop the CCS (RFC 8446 §5); rustls accepts at
      most two per handshake, BoringSSL 32. Other stacks and middleboxes were not tested; `guard_ccs`
      (one record, the same count as a normal compatibility-mode handshake) is the conservative variant.
      The out-of-band interop matrix (§13.43, `docs/INTEROP.md`) has since run both variants against
      OpenSSL, nginx, Go, GnuTLS and rustls servers.

43. **Deployability of a client- or server-side intervention is judged by an out-of-band interop
    matrix, not by the sweep (`scripts/interop/`, `docs/INTEROP.md`).** (Numbered 43:
    §13.39 is the TLP-only floor (#6), §13.40 the ack_hold arm (#7), §13.41 is timing
    fidelity (#5) and §13.42 is the tail guard (#3, integrated as #11).) The sweep only ever pairs
    pqbench-core with itself, so it cannot say whether an extra record (tail_guard's early CCS) or
    a changed segmentation breaks *other* TLS stacks. Two instruments:
    * **Probe (`probe.py`, `matrix.py run`).** Replays a ClientHello **captured from the real
      client** (pqbench-core, openssl s_client) byte for byte, then writes chosen extra records with
      a chosen segmentation, against real servers on loopback, and records the server's reaction:
      ServerHello / HelloRetryRequest, plaintext alert (decoded), encrypted records after the
      stimulus (by length only), and how the connection ended (open, FIN, RST). Every cell is
      compared with a control on the same (server, hello): `plain` for stimuli before the server's
      flight, `junk_after_flight` for the liveness probes. A cell is `same` only if every
      repetition of both the case and its control produced one identical outcome string
      (progress, plaintext alerts, record types/lengths after the mark, open/FIN/RST, and the
      count of every server record by content type, so that a pre-flight case, which has no
      mark, cannot hide an extra encrypted record from a server that kept the socket open); timings and
      the raw record list are kept per row but not compared. A probe whose later writes were never
      sent (the server had already closed) is marked "cut short" and never matches. A cell whose
      control already failed is `control-fails`, which is not a verdict.
    * **End to end (`matrix.py e2e`).** A real pqbench-core client binary that knows every arm in
      `E2E_ARMS` (today: main's build, which has the tail_guard arms, DESIGN §13.42; a new arm must be
      added there) completes
      handshakes per arm against the same servers. A TLS 1.3 client finishes before the server has
      checked its Finished, so each row also carries the server's side where one is observable:
      rustls's JSON, Go's and GnuTLS's logs. OpenSSL and nginx log nothing on success; for them
      the evidence is weaker and indirect -- the bytes read after the handshake, which an
      experiment (`-num_tickets 0` vs 2) identified as OpenSSL's two NewSessionTickets (sent only
      after it processed the client Finished) plus a close_notify. Each e2e row records the
      client binary (path, sha256, version, the git commit of its repository), the harness commit
      and each server's binary and version, because `versions.txt` from `setup.sh` may predate
      the run.
    Precision rules:
    * **Segmentation is enforced on the client and verified on the wire.** TCP_NODELAY + exactly
      one `send(MSG_EOR)` call per planned write (a short send is recorded as an error, never
      completed by a second call). `--pcap` matches every probe to its own connection (client
      port, server port, SYN: ephemeral ports are reused within a run) and checks that each write
      left as exactly one segment. What the *server's* `read()` sees is timing. The cases that need
      a part to be read alone put a 100 ms gap before the next write, and the immediate cases are
      reported as measured over repetitions, never as deterministic.
    * **Broken servers are labelled models.** `oneread` (the hello must arrive in one read) and
      `onerecord` (the first read must be exactly one record) are ~50-line Python models of known
      bug classes, not implementations. They answer a fake ServerHello. Their rows show which
      *bug class* an intervention would trip, not that any deployed server has the bug.
    * **The probe never completes a handshake** (it has no key-share secrets). The e2e run is the
      completion evidence, **for 1-RTT handshakes only**. pqbench-core aborts on a
      HelloRetryRequest by design, and every e2e hello carries an x25519 key share, so no e2e
      handshake went through an HRR. Through an HRR the probe shows only the server's reaction up
      to the HRR (it never sends a second ClientHello). A guard is therefore cleared through an HRR
      only by counting: rustls allows two CCS per handshake in total, so `guard_ccs_x2` (two before
      the HRR) is safe there only if the client sends **no** CCS after the second ClientHello
      (re-sending the guard, or a compatibility CCS before the second hello, makes three, and the
      probe's `ccs_x2_and_after_flight` row on the HRR hello shows rustls aborting on exactly
      that). No application data is exchanged and nothing later than the server's first
      post-handshake records (tickets, close_notify) is observed.
    * **Not a dataset.** Runs write to a work directory outside the repository and never touch a
      results database. A run that is cited as evidence is snapshotted (gzipped rows, rendered
      tables, exact versions) under `docs/interop/run-<date>/`, and `docs/INTEROP.md` records the
      commands.

44. **The combined arm `ack_hold_tlp_floor_cs` (and `tail_guard_ack_hold_tlp_floor_cs`), schema v8, and
    time-balanced sweep waves** (overnight combined sweep, `docs/swarm/PREREG-OVERNIGHT.md`).
    * The wave-2 pilot showed `ack_hold` and `tlp_floor_cs` repair disjoint losses: the hold the lost
      multi-segment ClientHello tail (269 -> 66 ms at 20 ms RTT), the floor a lost one-segment hello
      (230 -> 59) and a lost server-flight tail (259 -> 85). `ack_hold_tlp_floor_cs` is both, one enum
      value, following §13.42's pattern: `holds_server_acks`, `late_floor_client` and
      `late_floor_server` are all true; the tc program and the two late floors run exactly their
      component code. `tail_guard_ack_hold_tlp_floor_cs` adds the guard (decomposed by
      `without_tail_guard` like every guard arm). Mirrored in `pqbench-core` (`RecoveryArm::ALL` = 14).
    * Schema v8 widens the `trials.recovery_arm` CHECK only; no column is added. The v7 -> v8 step is a
      CHECK-only rebuild. Because the column comparison cannot see it, a STAMPED v7 file is flagged
      stale (`needs_migration`, writes refused) until `pqbench migrate-db` runs; reads work unchanged.
    * `waves: k` (YAML, default 1) splits each profile's block into k passes, each holding
      `repetitions / k` of every cell, arms still shuffled within each block, profile order re-drawn per
      wave. A run stopped after j complete waves is balanced across cells, so a time-based stopping
      rule costs no alpha. `waves: 1` consumes the RNG exactly as before (plans and canonical JSON of
      older configs unchanged). Warm-up repetitions fall in wave 1. The estimator now counts one netem
      setup per executed block rather than per profile.

45. **`ack_hold2`: the hold with a fresh-head gate (and `tail_guard_ack_hold2`), schema v9.
    Exploratory, post hoc** (`docs/swarm/ACKHOLD-REGRESSION.md`).
    * **Why.** The overnight N run showed `ack_hold` roughly doubling recovery on double-loss trials. The
      pcaps pin it: GE burst loss takes the ClientHello head AND tail (and the client's tail-loss probe);
      the client's RTO re-sends the head with `cwnd = 1`; the server's partial ACK of that re-sent head is
      the client's only way forward, and `s_egress` withheld it (it is still the first partial ACK, and the
      200 ms window counts from the head's FIRST arrival, which here is the re-sent copy). The client then
      waits a second, doubled RTO, re-sends the head again (DSACK), and only then the tail. 52 of the 57
      slow co-loss trials that withheld (A and AF, both RTTs) had a head re-sent by RTO.
    * **The gate.** `struct cfg` gains `fresh_ms` (7 x u32). `s_ingress` records the arrival of the client's
      first pure ACK before the record head (the handshake-completing ACK; `sflow.tack_ns`, flag 64). With
      `fresh_ms != 0`, `s_egress` withholds only if that ACK was seen AND the head arrived less than
      `fresh_ms` after it; otherwise the partial ACK passes and counts in `acks_passed_partial`. In every
      overnight pcap a fresh head follows the ACK by 0-1 ms; a re-sent head by >= 267 ms (>= `TCP_RTO_MIN`).
      `ACK_HOLD_FRESH_MS = 50`. A head whose handshake ACK was lost is never held (47 overnight trials, 5 with
      any excess). All 57 overnight tail-only wins had a fresh head and keep the hold.
    * **Plumbing** follows §13.44: one enum value each, `holds_server_acks` true, the new predicate
      `gates_hold_on_fresh_head` (Python; Rust only needs the tag), `TcConfig.for_trial` sets `fresh_ms`.
      `fresh_ms = 0` is the original `ack_hold` byte for byte. Schema v9 is a CHECK-only rebuild like v8.
      Not done: an `ack_hold2_tlp_floor_cs` combination.

46. **The forced double-loss cell `ch_all_probe`** (`docs/swarm/RESULTS-DOUBLE-LOSS.md`).
    * **Why.** The ack_hold2 confirmation could not settle the double-loss question with natural loss (12 vs
      19 co-loss trials). `ch_all_probe` reproduces the regression mechanism of ACKHOLD-REGRESSION.md §3
      deterministically, so every trial of the cell is the event.
    * **Definition.** `c_egress` steals the ClientHello head's FIRST transmission (rel 0) and the tail's
      first TWO transmissions (the same tail test as `ch_seg2`): the original flight and the client's
      tail-loss probe. The client must RTO-resend the head with `cwnd = 1`, and the server's partial ACK of
      that re-sent head is the only way forward. The handshake ACK is never dropped, so `ack_hold2`'s gate
      decides on head freshness, not on a missing ACK. Segments between head and tail are never dropped; a
      one-segment hello loses only its head. If an RTO re-sends the head before any probe (possible with
      `rto_low`), the second tail drop hits whichever tail copy comes next. `drop_done = 3` on a two-segment
      hello; `drop_seq_rel` is the tail's.
    * **Plumbing.** `DT_CH_ALL_PROBE = 4`; state in three new `cflow` flag bits (8 head, 16/32 tail once/twice),
      so no map layout changes. `trials.drop_target` has no CHECK, so no schema change. The other targets
      are unchanged byte for byte.

47. **The server-flight trailer arm `srv_trailer`** (`docs/swarm/prelim/PRELIM-SRV-TRAILER.md`, SIDE-PROPOSAL
    Tier 1 #2; replaces the env-gated `PQBENCH_SRV_TRAILER=1` prototype).
    * **Why.** A lost last segment of the server's first flight has no later segment behind it, so the
      client cannot SACK it and the server waits for its TLP / RTO (measured 246 / 406 ms at RTT 20 / 100).
      The prototype cut that to 29 / 129 ms, but its control and trailer runs were separate, non-interleaved
      sweeps told apart only by `runs.notes`. A real arm runs interleaved with `base` and is recorded per trial.
    * **Definition.** On `srv_trailer` the server sets rustls `send_half_rtt_data = true` and, right after
      the first write round of the handshake (ServerHello..Finished), writes one 1-byte 0.5-RTT
      application-data record (23 B on the wire) in a separate `write()`, once per connection. The
      flight's writes and the trailer's carry `MSG_EOR` (`ByteCounters::set_eor`, as the tail guard), so
      `tcp_skb_can_collapse_to` refuses to append the trailer to the flight's last skb even if that skb is
      still unsent; EOR is switched off right after the trailer. `TCP_NODELAY` is already set. The client
      runs `base` code and reads the byte as ordinary 0.5-RTT data. No tail-guard partner exists.
    * **Evidence (schema v10, APPENDED columns + CHECK rebuild).** From the server's
      `recovery.srv_trailer` block (a new optional key; the TrialResult schema stays 4, like the `delack`
      block): `srv_trailer_records` (1), `srv_trailer_bytes` (23), `srv_trailer_eor_writes` (NULL on every
      other arm: the kill switch). From the capture on every arm (`capture.srv_trailer_wire`):
      `srv_trailer_wire_records` = complete s2c application-data records of exactly 23 B (an encrypted
      close_notify is 24 B, handshake records are larger, so only the trailer matches) and
      `srv_trailer_wire_frames` = those whose frame range equals the record range (its own segment). The tap
      is on the client veth, so both are exact at 0 % loss and in `srv_tail` cells only.
    * **Notes.** `server_flight_bytes` / `server_server_flight_bytes` include the 23 trailer bytes on this arm.
      `srv_tail` still steals the first PSH data segment, which is the flight's last (the trailer is a later write).

48. **The PQ-sized server initial window `iw_fit` (PRELIMINARY)** (`docs/swarm/prelim/PRELIM-IW-FIT.md`).
    * **Why.** An ML-DSA chain can push the server's first flight past IW10 (about 14.5 KB at MSS 1448). The
      server then sends 10 segments and waits for ACKs before the rest: one extra RTT on EVERY handshake.
      Per-route `initcwnd` is a known technique; this arm measures it for PQ chains next to the other fixes.
    * **Definition.** Arms `iw_fit`, `iw_fit_ack_hold2`, `iw_fit_srv_trailer` are a Python-side modifier like the
      tail guard (`RecoveryArm.fits_server_iw`, `.core_arm`): the cores run the core arm (`base`, `ack_hold2`,
      `srv_trailer`), so no Rust change. Before every trial of a sweep that contains an `iw_fit` arm the orchestrator
      re-installs the connected route in the SERVER namespace with `initcwnd N` (`iw_fit` arms) or without the
      metric (every other arm), and reads it back (`NamespaceManager.set_server_initcwnd`; a mismatch aborts).
      `N = max(10, ceil(flight_bytes / MSS) + 1)` with `flight_bytes` from the sweep key `iw_fit_flight_bytes`
      (`"kex|cert|depth": bytes`, measured) or the duration model's rough default, so the window is never lowered
      below the default and a flight that fits IW10 runs exactly as the control.
    * **Receive side.** No `initrwnd` is set: Linux's initial receive window is ~64 KB by default, above any flight
      here; the experiment checks the client's SYN window in the pcap.
    * **Schema v11.** `trials.server_initcwnd` (INTEGER, CHECK 1..1000; the read-back, 10 on non-iw arms of an iw
      sweep, NULL when the sweep has no iw arm) and the arm CHECK admits the three arm names (rebuild).

49. **The combined server profile `profile` (`iw_fit` + `ack_hold2` + `srv_trailer`)** (`docs/swarm/PREREG-PROFILE.md`).
    * **Why.** The three server-side pieces were only ever tested alone or in pairs (the harness could not run
      `ack_hold2` together with `srv_trailer`: one core arm per process). The student's complete solution is all three.
    * **Definition.** One new arm, `profile`. Like the `iw_fit` arms it is a Python-side composition: the cores run
      `srv_trailer` (`RecoveryArm.core_arm`), which is the only component with a Rust side (the server writes the
      23-byte trailer in its own segment). `ack_hold2` is a tag the orchestrator acts on (`holds_server_acks`,
      `gates_hold_on_fresh_head`: the tc program withholds the partial ClientHello ACK with the fresh-head gate), and
      `iw_fit` is the per-trial server route `initcwnd` (`fits_server_iw`, same window as the `iw_fit` arm). No Rust
      change and no change to any component arm: every existing predicate returns what it did before.
    * **Evidence.** The arm records every component in the existing per-trial columns: `server_initcwnd` (iw_fit),
      `server_acks_withheld` / `server_partial_acks_seen` / `server_first_partial_ack_us` (ack_hold2), and
      `srv_trailer_records` / `_bytes` / `_eor_writes` plus the capture's `srv_trailer_wire_*` (srv_trailer).
    * **Schema v12.** The arm CHECK admits `profile` (CHECK-only rebuild, like v8 and v9).

50. **The bottleneck condition: a queue plus competing bulk traffic** (`docs/swarm/PREREG-PROFILE.md`).
    * **Why.** The netem lab has no queue, so a larger initial burst (`iw_fit`, the `profile`) can never cause
      congestion loss there. The safety question "does the bigger burst hurt?" needs a bottleneck with a buffer and
      another flow to hurt.
    * **Definition.** Sweep keys `bottleneck_mbit`, `bottleneck_queue_bdp` (default 1.5), `competing_flows` (0 or 1),
      `competing_warmup_s` (4), `server_port`. The profile carries the first three and its `profile_id` changes only
      when a bottleneck is set. On the SERVER's veth only, a `tbf` (rate, 6000 B bucket, `limit` = queue_bdp x rate x
      RTT bytes, never below three frames) is attached as the child of the `1:` netem, i.e. AFTER the netem delay, so
      the queue sits at the far end of the emulated path. It is checked by read-back (`NetemController.verify`), its
      counters are read at block start and end, and `describe()` records it. No symmetric netem `rate` is used, and
      `bandwidth_mbit` cannot be combined with it.
    * **Competing flow.** `pqbench/competing.py`: a stdlib sender (server namespace) and receiver (client namespace),
      default congestion control, one bulk TCP flow on port 5201. After each block's idle RTT check the flow is started
      and warmed up (`competing_warmup_s`); then a ping under load must show the queue filling (loaded RTT median at
      least 20 % of the full-queue drain time above the idle RTT, else `queue_fill_ok` is false). It runs through the
      block's trials and is stopped (goodput, bottleneck counter deltas and the probe are merged into that block's
      `profile_verifications.netem_json["competing"]`) before netem is removed. If it dies the sweep aborts.
    * **Per-trial goodput.** Around each trial the orchestrator takes a receiver sample before and after; schema v13
      `trials.competing_bytes` / `competing_ns` hold the byte and sample-time differences, so the competing flow's goodput
      can be compared between the interleaved arms.
    * **Fixed trial port.** `server_port` makes every trial's server listen on one port. The tc programs (`TcPrograms(port=)`)
      and the capture filter key on it, so the competing flow is invisible to both (ack_hold2 and forced drops act on the
      trial's connection only).
    * **Emulation checks.** The per-block RTT check runs BEFORE the competing flow starts and must still pass (an idle
      tbf adds well under a millisecond). The loaded-RTT probe is recorded, not gated.
