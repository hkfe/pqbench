//! Key-exchange configs, certificate profiles, TLS config builders and the
//! `list-groups` listing (DESIGN.md §3.1).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::error::PqbenchError;
use crate::rto::RecoveryArm;
use crate::tail_guard::GuardVariant;

/// SNI sent by the client and baked into the leaf certificate.
pub const DEFAULT_SNI: &str = "pqbench.local";
/// Name of the crypto provider reported in every JSON output.
pub const PROVIDER_NAME: &str = "aws-lc-rs";

/// The four key-exchange configurations under study. CLI spelling is `pq_only`
/// (underscore), NOT clap's default `pq-only`; `pq_only_1024` follows the same rule (serde's
/// `snake_case` would render the variant as `pq_only1024`, so both names are spelled out).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum KeyExchangeConfig {
    /// X25519 (0x001d) — classical baseline.
    #[value(name = "classical")]
    Classical,
    /// X25519MLKEM768 (0x11ec) — what browsers ship today.
    #[value(name = "hybrid")]
    Hybrid,
    /// MLKEM768 (0x0201) — pure post-quantum.
    #[value(name = "pq_only")]
    PqOnly,
    /// MLKEM1024 (0x0202) — pure post-quantum at the largest ML-KEM parameter set. Its
    /// encapsulation key is 1568 B (FIPS 203) against ML-KEM-768's 1184 B, which pushes the
    /// ClientHello past one 1448-byte MSS on a 1500-MTU link: the only config in this set that
    /// occupies two client-to-server segments.
    #[value(name = "pq_only_1024")]
    #[serde(rename = "pq_only_1024")]
    PqOnly1024,
    /// MLKEM512 (0x0200) — pure post-quantum at the smallest ML-KEM parameter set (800 B
    /// encapsulation key). rustls ships no group for it, so it is [`crate::mlkem512`]
    /// (DESIGN.md §13.36).
    #[value(name = "pq_only_512")]
    #[serde(rename = "pq_only_512")]
    PqOnly512,
    /// SecP256r1MLKEM768 (0x11eb) — the other standardised ML-KEM-768 hybrid (a 65 B P-256
    /// share in place of X25519's 32 B).
    #[value(name = "hybrid_p256")]
    #[serde(rename = "hybrid_p256")]
    HybridP256,
}

impl KeyExchangeConfig {
    /// Every config, in canonical order.
    pub const ALL: [KeyExchangeConfig; 6] = [
        Self::Classical,
        Self::Hybrid,
        Self::PqOnly,
        Self::PqOnly1024,
        Self::PqOnly512,
        Self::HybridP256,
    ];

    /// The config name: `classical` | `hybrid` | `pq_only` | `pq_only_1024`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Hybrid => "hybrid",
            Self::PqOnly => "pq_only",
            Self::PqOnly1024 => "pq_only_1024",
            Self::PqOnly512 => "pq_only_512",
            Self::HybridP256 => "hybrid_p256",
        }
    }

    /// TLS codepoint of the group this config must negotiate.
    pub fn expected_codepoint(self) -> u16 {
        match self {
            Self::Classical => 0x001d,
            Self::Hybrid => 0x11ec,
            Self::PqOnly => 0x0201,
            Self::PqOnly1024 => 0x0202,
            Self::PqOnly512 => 0x0200,
            Self::HybridP256 => 0x11eb,
        }
    }

    /// IANA / rustls name of the expected group.
    pub fn expected_group_name(self) -> &'static str {
        match self {
            Self::Classical => "X25519",
            Self::Hybrid => "X25519MLKEM768",
            Self::PqOnly => "MLKEM768",
            Self::PqOnly1024 => "MLKEM1024",
            Self::PqOnly512 => "MLKEM512",
            Self::HybridP256 => "secp256r1MLKEM768", // rustls's spelling of IANA SecP256r1MLKEM768
        }
    }

    /// Reverse lookup by codepoint.
    pub fn from_codepoint(cp: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.expected_codepoint() == cp)
    }

    /// Searches `rustls::crypto::aws_lc_rs::ALL_KX_GROUPS` for [`Self::expected_codepoint`].
    pub fn kx_group(self) -> Result<&'static dyn SupportedKxGroup, PqbenchError> {
        if self == Self::PqOnly512 {
            return Ok(crate::mlkem512::MLKEM512);
        }
        let want = self.expected_codepoint();
        aws_lc_rs::ALL_KX_GROUPS
            .iter()
            .copied()
            .find(|g| u16::from(g.name()) == want)
            .ok_or(PqbenchError::GroupUnavailable {
                config: self.as_str(),
                group: self.expected_group_name(),
            })
    }

    /// A provider offering exactly ONE key-exchange group (so exactly one key share is sent,
    /// and the hybrid config does not also send a Chrome-style X25519 share) and exactly one
    /// cipher suite (so the ClientHello size is a function of the group only).
    pub fn crypto_provider(self) -> Result<Arc<CryptoProvider>, PqbenchError> {
        let group = self.kx_group()?;
        Ok(Arc::new(CryptoProvider {
            kx_groups: vec![group],
            cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            ..aws_lc_rs::default_provider()
        }))
    }

    /// The CLIENT's provider (DESIGN.md §13.37). With `fallback_x25519` and a non-classical config,
    /// X25519 is offered after the config's group, as Chrome does: for X25519MLKEM768 rustls then
    /// sends a second key share (the hybrid's own X25519 half, `hybrid_component`) — Chrome's
    /// two-share layout. The server still offers only the config's group, so it still negotiates
    /// it; `validate_negotiation` fails the trial if it ever did not.
    pub fn client_crypto_provider(
        self,
        fallback_x25519: bool,
    ) -> Result<Arc<CryptoProvider>, PqbenchError> {
        let provider = self.crypto_provider()?;
        if !fallback_x25519 || self == Self::Classical {
            return Ok(provider);
        }
        let mut kx_groups = provider.kx_groups.clone();
        kx_groups.push(Self::Classical.kx_group()?);
        Ok(Arc::new(CryptoProvider {
            kx_groups,
            ..(*provider).clone()
        }))
    }
}

/// Certificate signature profiles (the second independent variable).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CertProfile {
    /// ECDSA P-256 / SHA-256 — classical baseline.
    #[value(name = "ecdsa_p256")]
    EcdsaP256,
    /// ML-DSA-44 — post-quantum signatures.
    #[value(name = "mldsa44")]
    Mldsa44,
    /// RSA-2048 / SHA-256 — what most web certificate chains still use (e.g. Let's Encrypt's
    /// RSA intermediates); DESIGN.md §13.37.
    #[value(name = "rsa2048")]
    Rsa2048,
}

impl CertProfile {
    /// Every profile, in canonical order.
    pub const ALL: [CertProfile; 3] = [Self::EcdsaP256, Self::Mldsa44, Self::Rsa2048];

    /// Profile name as used in directory names and JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa_p256",
            Self::Mldsa44 => "mldsa44",
            Self::Rsa2048 => "rsa2048",
        }
    }

    /// The rcgen algorithm used for every key in the chain.
    pub fn rcgen_algorithm(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            Self::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            Self::Mldsa44 => &rcgen::PKCS_ML_DSA_44,
            Self::Rsa2048 => &rcgen::PKCS_RSA_SHA256,
        }
    }

    /// Human label written to `manifest.json`.
    pub fn signature_algorithm_label(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ECDSA_P256_SHA256",
            Self::Mldsa44 => "ML_DSA_44",
            Self::Rsa2048 => "RSA_2048_SHA256",
        }
    }

    /// Runtime probe: can this provider generate a key for the profile?
    pub fn probe_available(self) -> Result<(), rcgen::Error> {
        rcgen::KeyPair::generate_for(self.rcgen_algorithm()).map(|_| ())
    }
}

/// Per-invocation handshake parameters shared by both roles.
#[derive(Clone, Debug)]
pub struct HandshakeConfig {
    pub kex: KeyExchangeConfig,
    /// Validated DNS name.
    pub sni: String,
    pub timeout: Duration,
    /// Which comparative recovery arm this trial runs (see [`crate::rto`]). [`RecoveryArm::Base`]
    /// is the control: it performs no `setsockopt` at all.
    pub recovery_arm: RecoveryArm,
    /// The `TCP_RTO_MIN_US` floor the `rto_low` arm installs, in microseconds. Ignored by
    /// [`RecoveryArm::Base`].
    pub rto_min_us: u32,
    /// Bytes added to the ClientHello to reach browser size (DESIGN.md §13.33); 0 = the minimal
    /// hello. Client only; the server ignores it.
    pub client_hello_extra: u16,
    /// Offer X25519 after the config's group, as Chrome does (DESIGN.md §13.37). Client only.
    pub fallback_x25519: bool,
    /// Which tail guard the `tail_guard*` arms send (DESIGN.md §13.42). Client only; ignored by
    /// every arm for which [`RecoveryArm::sends_tail_guard`] is false.
    pub tail_guard_variant: GuardVariant,
}

/// Smallest non-zero `client_hello_extra`: an ALPN extension carrying one 1-byte name costs
/// 4 (extension header) + 2 (list length) + 1 (name length) + 1 (name) bytes.
pub const MIN_CLIENT_HELLO_EXTRA: usize = 8;
/// Largest `client_hello_extra` accepted (well inside one TLS record).
pub const MAX_CLIENT_HELLO_EXTRA: usize = 8192;

/// ALPN protocol names whose encoded extension adds **exactly** `extra` bytes to the ClientHello
/// (DESIGN.md §13.33). The server is configured with no ALPN, so it ignores them and no protocol
/// is negotiated: the filler changes the hello's SIZE -- hence its TCP segment count -- and nothing
/// else. `extra == 0` returns no names (the minimal hello, byte-identical to before).
pub fn alpn_filler(extra: usize) -> Result<Vec<Vec<u8>>, PqbenchError> {
    if extra == 0 {
        return Ok(Vec::new());
    }
    if !(MIN_CLIENT_HELLO_EXTRA..=MAX_CLIENT_HELLO_EXTRA).contains(&extra) {
        return Err(PqbenchError::Config(format!(
            "--client-hello-extra must be 0 or within [{MIN_CLIENT_HELLO_EXTRA}, {MAX_CLIENT_HELLO_EXTRA}] bytes, got {extra}"
        )));
    }
    // Each entry costs 1 + len bytes with 1 <= len <= 255, so an entry is 2..=256 bytes; split
    // what is left after the 6-byte extension overhead so that no entry is ever 1 byte.
    let mut remaining = extra - 6;
    let mut names = Vec::new();
    while remaining > 0 {
        let mut take = remaining.min(256);
        if remaining - take == 1 {
            take -= 1;
        }
        names.push(vec![b'p'; take - 1]);
        remaining -= take;
    }
    Ok(names)
}

/// Load the CA root(s) from `ca_pem` and build a TLS 1.3-only `ClientConfig` offering exactly
/// one key share. Resumption and early data are disabled; SNI is enabled.
pub fn build_client_config(
    kex: KeyExchangeConfig,
    ca_pem: &Path,
    client_hello_extra: u16,
    fallback_x25519: bool,
) -> Result<Arc<rustls::ClientConfig>, PqbenchError> {
    let filler = alpn_filler(usize::from(client_hello_extra))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut n = 0usize;
    for item in CertificateDer::pem_file_iter(ca_pem)? {
        // A PEM block whose body is not a valid certificate is an unreadable CA: config / exit 2.
        roots.add(item?).map_err(PqbenchError::config_tls)?;
        n += 1;
    }
    if n == 0 {
        return Err(PqbenchError::Config(format!(
            "no certificates found in {}",
            ca_pem.display()
        )));
    }
    let mut cfg =
        rustls::ClientConfig::builder_with_provider(kex.client_crypto_provider(fallback_x25519)?)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(PqbenchError::config_tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    cfg.enable_sni = true;
    cfg.alpn_protocols = filler;
    Ok(Arc::new(cfg))
}

/// Load `chain.pem` + `leaf.key` from `cert_dir` (one `DIR/<profile>/depth<N>` directory) and
/// build a TLS 1.3-only `ServerConfig` with tickets, half-RTT data and early data disabled.
/// Returns the loaded chain too (for `peer_cert_chain_bytes`).
pub fn build_server_config(
    kex: KeyExchangeConfig,
    cert_dir: &Path,
) -> Result<(Arc<rustls::ServerConfig>, Vec<CertificateDer<'static>>), PqbenchError> {
    let chain_path = cert_dir.join("chain.pem");
    let key_path = cert_dir.join("leaf.key");
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&chain_path)?.collect::<Result<Vec<_>, _>>()?;
    if chain.is_empty() {
        return Err(PqbenchError::Config(format!(
            "no certificates found in {}",
            chain_path.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(&key_path)?;
    // Every rustls error here (unsupported version, chain/key mismatch, unusable key) is a
    // configuration error: it happens before READY and is deterministic → `config`, exit 2.
    let mut cfg = rustls::ServerConfig::builder_with_provider(kex.crypto_provider()?)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(PqbenchError::config_tls)?
        .with_no_client_auth()
        .with_single_cert(chain.clone(), key)
        .map_err(PqbenchError::config_tls)?;
    cfg.send_tls13_tickets = 0;
    cfg.send_half_rtt_data = false;
    cfg.max_early_data_size = 0;
    Ok((Arc::new(cfg), chain))
}

/// One entry of `ALL_KX_GROUPS` in the `list-groups` output.
#[derive(Debug, serde::Serialize)]
pub struct GroupEntry {
    pub name: String,
    pub codepoint: u16,
    pub codepoint_hex: String,
    pub config_name: Option<&'static str>,
    pub available: bool,
}

/// Availability of one of the three config names.
#[derive(Debug, serde::Serialize)]
pub struct ConfigEntry {
    pub config_name: &'static str,
    pub group: &'static str,
    pub codepoint: u16,
    pub available: bool,
}

/// Availability of one certificate profile (runtime key-generation probe).
#[derive(Debug, serde::Serialize)]
pub struct CertProfileEntry {
    pub name: &'static str,
    pub available: bool,
    pub reason: Option<String>,
}

/// The `list-groups` JSON document.
#[derive(Debug, serde::Serialize)]
pub struct GroupListing {
    pub schema_version: u32,
    pub pqbench_core_version: &'static str,
    pub rustls_version: &'static str,
    pub provider_name: &'static str,
    pub provider_version: &'static str,
    pub groups: Vec<GroupEntry>,
    pub configs: Vec<ConfigEntry>,
    pub cert_profiles: Vec<CertProfileEntry>,
}

/// Name of a rustls `NamedGroup` (`as_str()` with a hex fallback for unknown values).
pub fn group_name(g: rustls::NamedGroup) -> String {
    g.as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("0x{:04x}", u16::from(g)))
}

/// Enumerate every kx group the linked provider offers, mark which config names map to
/// available groups, and probe both certificate profiles.
pub fn list_groups() -> GroupListing {
    let groups = aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .map(|g| {
            let ng = g.name();
            let cp = u16::from(ng);
            GroupEntry {
                name: group_name(ng),
                codepoint: cp,
                codepoint_hex: format!("0x{cp:04x}"),
                config_name: KeyExchangeConfig::from_codepoint(cp).map(KeyExchangeConfig::as_str),
                available: true,
            }
        })
        .collect();
    let configs = KeyExchangeConfig::ALL
        .into_iter()
        .map(|c| ConfigEntry {
            config_name: c.as_str(),
            group: c.expected_group_name(),
            codepoint: c.expected_codepoint(),
            available: c.kx_group().is_ok(),
        })
        .collect();
    let cert_profiles = CertProfile::ALL
        .into_iter()
        .map(|p| match p.probe_available() {
            Ok(()) => CertProfileEntry {
                name: p.as_str(),
                available: true,
                reason: None,
            },
            Err(e) => CertProfileEntry {
                name: p.as_str(),
                available: false,
                reason: Some(e.to_string()),
            },
        })
        .collect();
    GroupListing {
        schema_version: crate::result::SCHEMA_VERSION,
        pqbench_core_version: crate::result::PQBENCH_CORE_VERSION,
        rustls_version: crate::result::RUSTLS_VERSION,
        provider_name: PROVIDER_NAME,
        provider_version: crate::result::PROVIDER_VERSION,
        groups,
        configs,
        cert_profiles,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::ValueEnum;

    /// The encoded ALPN extension is 4 (header) + 2 (list length) + sum(1 + len): it must equal
    /// the requested extra exactly, for EVERY accepted value, with every name 1..=255 bytes.
    #[test]
    fn alpn_filler_adds_exactly_the_requested_bytes() {
        assert!(alpn_filler(0).unwrap().is_empty());
        for extra in MIN_CLIENT_HELLO_EXTRA..=MAX_CLIENT_HELLO_EXTRA {
            let names = alpn_filler(extra).unwrap();
            assert!(
                names.iter().all(|n| (1..=255).contains(&n.len())),
                "{extra}"
            );
            let encoded: usize = 6 + names.iter().map(|n| 1 + n.len()).sum::<usize>();
            assert_eq!(encoded, extra, "extra {extra}");
        }
        for bad in [1, 7, MAX_CLIENT_HELLO_EXTRA + 1] {
            assert!(alpn_filler(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn config_names_and_codepoints() {
        assert_eq!(KeyExchangeConfig::PqOnly.as_str(), "pq_only");
        assert_eq!(
            KeyExchangeConfig::PqOnly
                .to_possible_value()
                .unwrap()
                .get_name(),
            "pq_only"
        );
        assert_eq!(
            KeyExchangeConfig::from_str("pq_only", false).unwrap(),
            KeyExchangeConfig::PqOnly
        );
        assert!(KeyExchangeConfig::from_str("pq-only", false).is_err());
        assert_eq!(
            KeyExchangeConfig::from_codepoint(0x11ec),
            Some(KeyExchangeConfig::Hybrid)
        );
        assert_eq!(KeyExchangeConfig::from_codepoint(0x0017), None);
        assert_eq!(
            serde_json::to_string(&KeyExchangeConfig::PqOnly).unwrap(),
            "\"pq_only\""
        );
        let back: KeyExchangeConfig = serde_json::from_str("\"classical\"").unwrap();
        assert_eq!(back, KeyExchangeConfig::Classical);
        assert_eq!(
            CertProfile::from_str("mldsa44", false).unwrap(),
            CertProfile::Mldsa44
        );
        assert_eq!(
            serde_json::to_string(&CertProfile::EcdsaP256).unwrap(),
            "\"ecdsa_p256\""
        );
    }

    #[test]
    fn every_config_maps_to_an_available_group() {
        for c in KeyExchangeConfig::ALL {
            let g = c.kx_group().unwrap();
            assert_eq!(u16::from(g.name()), c.expected_codepoint());
            assert_eq!(group_name(g.name()), c.expected_group_name());
            let p = c.crypto_provider().unwrap();
            assert_eq!(p.kx_groups.len(), 1);
            assert_eq!(p.cipher_suites.len(), 1);
        }
    }

    fn scratch_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!(
            "pqbench-config-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Configuration-phase rustls errors must surface as `Config` (exit 2), never as `Tls`.
    #[test]
    fn configuration_phase_rustls_errors_are_config_errors() {
        use crate::certs::generate_chain;
        let dir = scratch_dir("cfg");

        // chain.pem from one chain, leaf.key from another: `with_single_cert` -> KeyMismatch.
        let a = generate_chain(CertProfile::EcdsaP256, 1).unwrap();
        let b = generate_chain(CertProfile::EcdsaP256, 1).unwrap();
        std::fs::write(dir.join("chain.pem"), a.chain_pem.concat()).unwrap();
        std::fs::write(dir.join("leaf.key"), &b.leaf_key_pem).unwrap();
        let err = build_server_config(KeyExchangeConfig::Classical, &dir).unwrap_err();
        assert!(matches!(err, PqbenchError::Config(_)), "{err:?}");
        assert_eq!(err.kind(), "config");
        assert_eq!(err.exit_code(), 2);
        assert!(err.to_string().contains("KeyMismatch"), "{err}");

        // The matching key still works (sanity: the mismatch above was the only problem).
        std::fs::write(dir.join("leaf.key"), &a.leaf_key_pem).unwrap();
        let (_, chain) = build_server_config(KeyExchangeConfig::Classical, &dir).unwrap();
        assert_eq!(chain.len(), 1);

        // A well-formed PEM block whose body is not certificate DER: `roots.add` fails ->
        // "unreadable CA", config / exit 2 (was `tls` / exit 1).
        let bad_ca = dir.join("bad-ca.pem");
        std::fs::write(
            &bad_ca,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = build_client_config(KeyExchangeConfig::Classical, &bad_ca, 0, false).unwrap_err();
        assert!(matches!(err, PqbenchError::Config(_)), "{err:?}");
        assert_eq!(err.exit_code(), 2);

        // Malformed PEM (not even a block) stays a `Pem` error, also config / exit 2.
        let not_pem = dir.join("not.pem");
        std::fs::write(&not_pem, "hello\n").unwrap();
        let err =
            build_client_config(KeyExchangeConfig::Classical, &not_pem, 0, false).unwrap_err();
        assert_eq!(err.kind(), "config", "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `pq_only_1024` is the reason the packet-boundary study has a config that splits at Ethernet
    /// MTU: 1568-byte encapsulation key (FIPS 203) vs ML-KEM-768's 1184.
    #[test]
    fn pq_only_1024_maps_to_mlkem1024_and_spells_itself_with_underscores() {
        let c = KeyExchangeConfig::PqOnly1024;
        assert_eq!(c.as_str(), "pq_only_1024");
        assert_eq!(c.expected_codepoint(), 0x0202);
        assert_eq!(c.expected_group_name(), "MLKEM1024");
        assert_eq!(c.to_possible_value().unwrap().get_name(), "pq_only_1024");
        assert_eq!(
            KeyExchangeConfig::from_str("pq_only_1024", false).unwrap(),
            c
        );
        // clap's kebab default and serde's naive snake_case of `PqOnly1024` must both be refused.
        assert!(KeyExchangeConfig::from_str("pq-only-1024", false).is_err());
        assert!(KeyExchangeConfig::from_str("pq_only1024", false).is_err());
        assert_eq!(serde_json::to_string(&c).unwrap(), "\"pq_only_1024\"");
        assert_eq!(
            serde_json::from_str::<KeyExchangeConfig>("\"pq_only_1024\"").unwrap(),
            c
        );
        assert_eq!(
            KeyExchangeConfig::from_codepoint(0x0202),
            Some(KeyExchangeConfig::PqOnly1024)
        );
        // the existing three are unchanged, byte for byte
        assert_eq!(
            KeyExchangeConfig::ALL
                .map(KeyExchangeConfig::as_str)
                .to_vec(),
            vec![
                "classical",
                "hybrid",
                "pq_only",
                "pq_only_1024",
                "pq_only_512",
                "hybrid_p256"
            ]
        );
        assert_eq!(
            KeyExchangeConfig::ALL[..3]
                .iter()
                .map(|c| c.expected_codepoint())
                .collect::<Vec<_>>(),
            vec![0x001d, 0x11ec, 0x0201]
        );
    }

    /// DESIGN.md §13.36: the two added configs spell themselves with underscores, map to their
    /// FIPS 203 / IANA codepoints, and resolve to a usable group.
    #[test]
    fn pq_only_512_and_hybrid_p256_map_to_their_groups() {
        for (name, cp) in [("pq_only_512", 0x0200), ("hybrid_p256", 0x11eb)] {
            let c = KeyExchangeConfig::from_str(name, false).unwrap();
            assert_eq!(c.as_str(), name);
            assert_eq!(c.expected_codepoint(), cp);
            assert_eq!(KeyExchangeConfig::from_codepoint(cp), Some(c));
            assert_eq!(u16::from(c.kx_group().unwrap().name()), cp);
            assert_eq!(serde_json::to_string(&c).unwrap(), format!("\"{name}\""));
        }
        assert!(KeyExchangeConfig::from_str("pq-only-512", false).is_err());
    }

    #[test]
    fn listing_contains_every_config_and_probes_profiles() {
        let l = list_groups();
        assert_eq!(l.configs.len(), KeyExchangeConfig::ALL.len());
        assert!(l.configs.iter().all(|c| c.available));
        assert!(l.groups.len() >= 3);
        let hybrid = l
            .groups
            .iter()
            .find(|g| g.name == "X25519MLKEM768")
            .unwrap();
        assert_eq!(hybrid.config_name, Some("hybrid"));
        assert_eq!(hybrid.codepoint_hex, "0x11ec");
        assert_eq!(l.cert_profiles.len(), 3);
        assert!(
            l.cert_profiles.iter().all(|p| p.available),
            "every profile incl. rsa2048"
        );
        let json = serde_json::to_string(&l).unwrap();
        assert!(json.contains("\"config_name\":\"pq_only\""));
        assert!(json.contains("\"config_name\":\"pq_only_1024\""));
        let mlkem1024 = l.groups.iter().find(|g| g.name == "MLKEM1024").unwrap();
        assert_eq!(mlkem1024.config_name, Some("pq_only_1024"));
        assert_eq!(mlkem1024.codepoint_hex, "0x0202");
        assert!(!json.contains('\n'));
    }
}
