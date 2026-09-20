//! `gen-certs`: test certificate chains per (profile, depth) with rcgen 0.14 (DESIGN.md §2.2, §3.9).
//!
//! Depth semantics (fixed): `depth N` = the server sends N certificates — `1` = leaf only,
//! `2` = leaf + 1 intermediate, `3` = leaf + 2 intermediates. The root is never part of
//! `chain.pem` (real-world behaviour); the client trusts `ca.pem`.

use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::config::CertProfile;
use crate::error::PqbenchError;

/// Leaf subject alternative names.
pub const LEAF_SANS: [&str; 3] = ["pqbench.local", "10.0.0.2", "127.0.0.1"];
/// Default `--depths`.
pub const DEFAULT_DEPTHS: [u8; 3] = [1, 2, 3];
/// Maximum supported depth.
pub const MAX_DEPTH: u8 = 3;

/// Arguments of `gen-certs`.
#[derive(Debug, Clone)]
pub struct GenCertsArgs {
    pub out: PathBuf,
    pub profiles: Vec<CertProfile>,
    pub depths: Vec<u8>,
    pub force: bool,
}

/// One generated chain, PEM encoded.
#[derive(Debug, Clone)]
pub struct GeneratedChain {
    /// Leaf first, then intermediates nearest-leaf first (the order `with_single_cert` expects).
    pub chain_pem: Vec<String>,
    /// The root the client trusts (never sent by the server).
    pub root_pem: String,
    /// The leaf alone.
    pub leaf_pem: String,
    /// PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
    pub leaf_key_pem: String,
    /// Σ DER lengths of `chain_pem`.
    pub chain_der_bytes: u64,
    /// DER length of the leaf.
    pub leaf_der_bytes: u64,
}

fn fixed_serial(profile: CertProfile, depth: u8, index: u8) -> SerialNumber {
    // Constant length (16 bytes, first byte < 0x80) so DER sizes do not vary between runs.
    let mut bytes = vec![0x01u8, profile as u8 + 1, depth, index];
    bytes.extend_from_slice(b"pqbench-cert");
    SerialNumber::from(bytes)
}

fn ca_params(cn: &str, path_len_remaining: u8, serial: SerialNumber) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "pqbench");
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(path_len_remaining));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p.serial_number = Some(serial);
    p.not_before = rcgen::date_time_ymd(2025, 1, 1);
    p.not_after = rcgen::date_time_ymd(2045, 1, 1);
    p
}

fn leaf_params(serial: SerialNumber) -> Result<CertificateParams, PqbenchError> {
    let mut p =
        CertificateParams::new(LEAF_SANS.iter().map(|s| s.to_string()).collect::<Vec<_>>())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "pqbench");
    dn.push(DnType::CommonName, "pqbench.local");
    p.distinguished_name = dn;
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.serial_number = Some(serial);
    p.not_before = rcgen::date_time_ymd(2025, 1, 1);
    p.not_after = rcgen::date_time_ymd(2045, 1, 1);
    Ok(p)
}

/// Generate a fresh root → (depth-1) intermediates → leaf chain, all keys using the
/// profile's algorithm. `depth` must be in `1..=3`.
pub fn generate_chain(profile: CertProfile, depth: u8) -> Result<GeneratedChain, PqbenchError> {
    if depth == 0 || depth > MAX_DEPTH {
        return Err(PqbenchError::Config(format!(
            "chain depth must be 1..={MAX_DEPTH}, got {depth}"
        )));
    }
    let alg = profile.rcgen_algorithm();
    let intermediates = depth - 1;

    // Keys live here so the borrowing Issuers stay valid.
    let mut ca_keys: Vec<KeyPair> = Vec::with_capacity(usize::from(depth));
    for _ in 0..=intermediates {
        ca_keys.push(KeyPair::generate_for(alg)?);
    }

    let root = CertifiedIssuer::self_signed(
        ca_params(
            "pqbench root",
            intermediates,
            fixed_serial(profile, depth, 0),
        ),
        &ca_keys[0],
    )?;
    let root_pem = root.pem();

    let mut chain_pem: Vec<String> = Vec::with_capacity(usize::from(depth));
    let mut chain_der_bytes: u64 = 0;
    let mut issuer: CertifiedIssuer<'_, &KeyPair> = root;
    for i in 0..usize::from(intermediates) {
        let remaining = intermediates - u8::try_from(i).unwrap_or(u8::MAX) - 1;
        let params = ca_params(
            &format!("pqbench intermediate {}", i + 1),
            remaining,
            fixed_serial(profile, depth, u8::try_from(i + 1).unwrap_or(u8::MAX)),
        );
        let next = CertifiedIssuer::signed_by(params, &ca_keys[i + 1], &issuer)?;
        chain_der_bytes += next.der().len() as u64;
        chain_pem.push(next.pem());
        issuer = next;
    }

    let leaf_key = KeyPair::generate_for(alg)?;
    let leaf_cert =
        leaf_params(fixed_serial(profile, depth, depth))?.signed_by(&leaf_key, &issuer)?;
    let leaf_der_bytes = leaf_cert.der().len() as u64;
    chain_der_bytes += leaf_der_bytes;
    let leaf_pem = leaf_cert.pem();
    chain_pem.push(leaf_pem.clone());
    chain_pem.reverse(); // leaf, int_n, ..., int_1

    Ok(GeneratedChain {
        chain_pem,
        root_pem,
        leaf_pem,
        leaf_key_pem: leaf_key.serialize_pem(),
        chain_der_bytes,
        leaf_der_bytes,
    })
}

/// Files written per `(profile, depth)` directory.
const FILES: [&str; 4] = ["ca.pem", "chain.pem", "leaf.pem", "leaf.key"];

fn depth_dir(out: &Path, profile: CertProfile, depth: u8) -> PathBuf {
    out.join(profile.as_str()).join(format!("depth{depth}"))
}

fn dir_complete(dir: &Path) -> bool {
    FILES.iter().all(|f| dir.join(f).is_file())
}

/// Size information of an existing directory (used when reusing without `--force`).
fn measure_existing(dir: &Path) -> Result<(u64, u64, u32), PqbenchError> {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(dir.join("chain.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let leaf = CertificateDer::from_pem_file(dir.join("leaf.pem"))?;
    let total: u64 = chain.iter().map(|c| c.len() as u64).sum();
    Ok((
        total,
        leaf.len() as u64,
        u32::try_from(chain.len()).unwrap_or(u32::MAX),
    ))
}

fn write_chain(dir: &Path, chain: &GeneratedChain) -> Result<(), PqbenchError> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("ca.pem"), &chain.root_pem)?;
    std::fs::write(dir.join("chain.pem"), chain.chain_pem.concat())?;
    std::fs::write(dir.join("leaf.pem"), &chain.leaf_pem)?;
    std::fs::write(dir.join("leaf.key"), &chain.leaf_key_pem)?;
    Ok(())
}

/// ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) for a unix timestamp, without external crates.
pub fn format_utc(unix_secs: u64) -> String {
    let days = unix_secs / 86_400;
    let rem = unix_secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Run `gen-certs`: generate (or reuse, unless `--force`) every requested `(profile, depth)`,
/// write `DIR/manifest.json`, and return the manifest. An unavailable `mldsa44` is recorded as
/// `available:false` with the reason — it is data, not an error. Failure of `ecdsa_p256` is an
/// error.
pub fn generate(args: &GenCertsArgs) -> Result<serde_json::Value, PqbenchError> {
    use serde_json::{Map, Value, json};

    if args.profiles.is_empty() {
        return Err(PqbenchError::Config("--profiles must not be empty".into()));
    }
    if args.depths.is_empty() {
        return Err(PqbenchError::Config("--depths must not be empty".into()));
    }
    for &d in &args.depths {
        if d == 0 || d > MAX_DEPTH {
            return Err(PqbenchError::Config(format!(
                "--depths values must be 1..={MAX_DEPTH}, got {d}"
            )));
        }
    }
    std::fs::create_dir_all(&args.out)?;

    let mut profiles = Map::new();
    for &profile in &args.profiles {
        let probe = profile.probe_available();
        let mut depths = Map::new();
        // Kept typed: for `ecdsa_p256` it becomes `PqbenchError::CertGen` (kind `certgen`,
        // exit 1); for `mldsa44` only its `Display` text is data in the manifest.
        let mut failure: Option<rcgen::Error> = None;
        if let Err(e) = probe {
            failure = Some(e);
        } else {
            for &depth in &args.depths {
                let dir = depth_dir(&args.out, profile, depth);
                let rel = format!("{}/depth{depth}", profile.as_str());
                if !args.force && dir_complete(&dir) {
                    let (chain_bytes, leaf_bytes, count) = measure_existing(&dir)?;
                    depths.insert(
                        depth.to_string(),
                        json!({"dir": rel, "chain_der_bytes": chain_bytes, "cert_count": count,
                               "leaf_der_bytes": leaf_bytes, "regenerated": false}),
                    );
                    continue;
                }
                match generate_chain(profile, depth) {
                    Ok(chain) => {
                        write_chain(&dir, &chain)?;
                        depths.insert(
                            depth.to_string(),
                            json!({"dir": rel, "chain_der_bytes": chain.chain_der_bytes,
                                   "cert_count": chain.chain_pem.len(),
                                   "leaf_der_bytes": chain.leaf_der_bytes, "regenerated": true}),
                        );
                    }
                    Err(PqbenchError::CertGen(e)) => {
                        failure = Some(e);
                        break;
                    }
                    Err(other) => return Err(other),
                }
            }
        }
        match failure {
            Some(err) => {
                if profile == CertProfile::EcdsaP256 {
                    // The classical baseline failing is a real error (DESIGN §2.2: exit 1).
                    return Err(PqbenchError::CertGen(err));
                }
                let reason = err.to_string();
                // Do not leave a half-written directory behind for an unavailable profile.
                let _ = std::fs::remove_dir_all(args.out.join(profile.as_str()));
                profiles.insert(
                    profile.as_str().to_string(),
                    json!({"available": false, "reason": reason,
                           "signature_algorithm": profile.signature_algorithm_label(), "depths": {}}),
                );
            }
            None => {
                profiles.insert(
                    profile.as_str().to_string(),
                    json!({"available": true, "reason": Value::Null,
                           "signature_algorithm": profile.signature_algorithm_label(),
                           "depths": Value::Object(depths)}),
                );
            }
        }
    }

    let generated_at = format_utc(crate::result::unix_now_ns() / 1_000_000_000);
    let manifest = json!({
        "schema_version": crate::result::SCHEMA_VERSION,
        "generated_at": generated_at,
        "pqbench_core_version": crate::result::PQBENCH_CORE_VERSION,
        "rustls_version": crate::result::RUSTLS_VERSION,
        "provider_version": crate::result::PROVIDER_VERSION,
        "rcgen_version": crate::result::RCGEN_VERSION,
        "root_in_chain": false,
        "leaf_sans": LEAF_SANS,
        "profiles": Value::Object(profiles),
    });
    let mut text = serde_json::to_string(&manifest)?;
    text.push('\n');
    std::fs::write(args.out.join("manifest.json"), text)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyExchangeConfig;
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    fn scratch_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pqbench-core-certs-{tag}-{}-{}",
            std::process::id(),
            crate::result::unix_now_ns()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// In-process loopback handshake with the generated chain; returns
    /// (client peer-chain DER total, client cert count).
    fn loopback_handshake(chain: &GeneratedChain, kex: KeyExchangeConfig) -> (u64, usize) {
        let certs: Vec<CertificateDer<'static>> = chain
            .chain_pem
            .iter()
            .map(|p| CertificateDer::from_pem_slice(p.as_bytes()).unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(chain.leaf_key_pem.as_bytes()).unwrap();
        let mut sc = rustls::ServerConfig::builder_with_provider(kex.crypto_provider().unwrap())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        sc.send_tls13_tickets = 0;
        let sc = Arc::new(sc);
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(chain.root_pem.as_bytes()).unwrap())
            .unwrap();
        let cc = Arc::new(
            rustls::ClientConfig::builder_with_provider(kex.crypto_provider().unwrap())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(sc).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).unwrap();
            }
            let mut b = [0u8; 1];
            let _ = tcp.read(&mut b);
            conn.handshake_kind()
        });
        let mut conn = rustls::ClientConnection::new(
            cc,
            ServerName::try_from("pqbench.local".to_string()).unwrap(),
        )
        .unwrap();
        let mut tcp = TcpStream::connect(addr).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }
        let peer = conn.peer_certificates().unwrap();
        let total: u64 = peer.iter().map(|c| c.len() as u64).sum();
        let n = peer.len();
        let _ = tcp.shutdown(std::net::Shutdown::Both);
        let _ = tcp.write(&[0]);
        assert_eq!(server.join().unwrap(), Some(rustls::HandshakeKind::Full));
        (total, n)
    }

    #[test]
    fn ecdsa_depth3_chain_handshakes() {
        let chain = generate_chain(CertProfile::EcdsaP256, 3).unwrap();
        assert_eq!(chain.chain_pem.len(), 3);
        assert!(
            chain
                .leaf_key_pem
                .starts_with("-----BEGIN PRIVATE KEY-----")
        );
        assert_eq!(chain.chain_pem[0], chain.leaf_pem);
        let (total, n) = loopback_handshake(&chain, KeyExchangeConfig::Classical);
        assert_eq!(n, 3);
        assert_eq!(total, chain.chain_der_bytes);
        assert!(chain.leaf_der_bytes > 300 && chain.leaf_der_bytes < 800);
    }

    /// The ML-DSA gate: rcgen PKCS_ML_DSA_44 → rustls server → webpki client verification.
    #[test]
    fn mldsa44_depth2_chain_handshakes() {
        let chain = generate_chain(CertProfile::Mldsa44, 2).unwrap();
        assert_eq!(chain.chain_pem.len(), 2);
        let (total, n) = loopback_handshake(&chain, KeyExchangeConfig::Hybrid);
        assert_eq!(n, 2);
        assert_eq!(total, chain.chain_der_bytes);
        // ML-DSA-44: pubkey 1312 B + signature 2420 B => leaf ≈ 4 KB
        assert!(chain.leaf_der_bytes > 3500, "leaf {}", chain.leaf_der_bytes);
    }

    #[test]
    fn depth_validation() {
        assert!(matches!(
            generate_chain(CertProfile::EcdsaP256, 0),
            Err(PqbenchError::Config(_))
        ));
        assert!(matches!(
            generate_chain(CertProfile::EcdsaP256, 4),
            Err(PqbenchError::Config(_))
        ));
    }

    #[test]
    fn generate_writes_layout_and_manifest_and_reuses() {
        let out = scratch_dir("gen");
        let args = GenCertsArgs {
            out: out.clone(),
            profiles: vec![CertProfile::EcdsaP256],
            depths: vec![1, 2],
            force: false,
        };
        let m = generate(&args).unwrap();
        assert_eq!(m["root_in_chain"], false);
        assert_eq!(m["profiles"]["ecdsa_p256"]["available"], true);
        assert_eq!(m["profiles"]["ecdsa_p256"]["depths"]["2"]["cert_count"], 2);
        assert_eq!(
            m["profiles"]["ecdsa_p256"]["depths"]["1"]["regenerated"],
            true
        );
        for f in FILES {
            assert!(out.join("ecdsa_p256/depth1").join(f).is_file(), "{f}");
            assert!(out.join("ecdsa_p256/depth2").join(f).is_file(), "{f}");
        }
        let manifest_text = std::fs::read_to_string(out.join("manifest.json")).unwrap();
        let on_disk: serde_json::Value = serde_json::from_str(&manifest_text).unwrap();
        assert_eq!(on_disk, m);
        let ts = m["generated_at"].as_str().unwrap();
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));

        let before = std::fs::read(out.join("ecdsa_p256/depth1/leaf.key")).unwrap();
        let m2 = generate(&args).unwrap();
        assert_eq!(
            m2["profiles"]["ecdsa_p256"]["depths"]["1"]["regenerated"],
            false
        );
        assert_eq!(
            m2["profiles"]["ecdsa_p256"]["depths"]["1"]["chain_der_bytes"],
            m["profiles"]["ecdsa_p256"]["depths"]["1"]["chain_der_bytes"]
        );
        assert_eq!(
            std::fs::read(out.join("ecdsa_p256/depth1/leaf.key")).unwrap(),
            before
        );
        let forced = GenCertsArgs {
            force: true,
            ..args
        };
        generate(&forced).unwrap();
        assert_ne!(
            std::fs::read(out.join("ecdsa_p256/depth1/leaf.key")).unwrap(),
            before
        );
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn generate_rejects_bad_depths() {
        let out = scratch_dir("bad");
        let args = GenCertsArgs {
            out: out.clone(),
            profiles: vec![CertProfile::EcdsaP256],
            depths: vec![5],
            force: false,
        };
        assert!(matches!(generate(&args), Err(PqbenchError::Config(_))));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn utc_formatting() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_758_301_200), "2025-09-19T17:00:00Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
    }
}
