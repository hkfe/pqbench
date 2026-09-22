//! MLKEM512 (0x0200) as a rustls key-exchange group (DESIGN.md §13.36).
//!
//! rustls 0.23.45 names the codepoint (`NamedGroup::MLKEM512`) but its aws-lc-rs provider only
//! ships groups for ML-KEM-768 and ML-KEM-1024. This is a line-for-line mirror of rustls's own
//! `crypto/aws_lc_rs/pq/mlkem.rs` with the algorithm swapped for `aws_lc_rs::kem::ML_KEM_512`:
//! every cryptographic operation is aws-lc's, nothing here implements cryptography. The only
//! behavioural difference from rustls's groups is `fips()`, which is `false` (no claim is made).

use aws_lc_rs::kem;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// ML-KEM-512: 800 B encapsulation key, 768 B ciphertext (FIPS 203, security category 1).
#[derive(Debug)]
pub struct MlKem512;

/// The group object handed to the crypto provider.
pub static MLKEM512: &dyn SupportedKxGroup = &MlKem512;

impl SupportedKxGroup for MlKem512 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decaps_key = kem::DecapsulationKey::generate(&kem::ML_KEM_512)
            .map_err(|_| Error::General("key generation failed".into()))?;
        let pub_key_bytes = decaps_key
            .encapsulation_key()
            .and_then(|encaps_key| encaps_key.key_bytes())
            .map_err(|_| Error::General("encaps failed".into()))?;
        Ok(Box::new(Active {
            decaps_key: Box::new(decaps_key),
            encaps_key_bytes: Vec::from(pub_key_bytes.as_ref()),
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let encaps_key = kem::EncapsulationKey::new(&kem::ML_KEM_512, client_share)
            .map_err(|_| INVALID_KEY_SHARE)?;
        let (ciphertext, shared_secret) =
            encaps_key.encapsulate().map_err(|_| INVALID_KEY_SHARE)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: Vec::from(ciphertext.as_ref()),
            secret: SharedSecret::from(shared_secret.as_ref()),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM512
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    decaps_key: Box<kem::DecapsulationKey<kem::AlgorithmId>>,
    encaps_key_bytes: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    /// `peer_pub_key` is the ML-KEM ciphertext; decapsulating it yields the shared secret.
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let shared_secret = self
            .decaps_key
            .decapsulate(peer_pub_key.into())
            .map_err(|_| INVALID_KEY_SHARE)?;
        Ok(SharedSecret::from(shared_secret.as_ref()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.encaps_key_bytes
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM512
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 203 sizes, and a full client/server exchange agreeing on the secret.
    #[test]
    fn mlkem512_round_trip_and_sizes() {
        let client = MLKEM512.start().unwrap();
        assert_eq!(client.pub_key().len(), 800);
        let server = MLKEM512.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), 768);
        assert_eq!(u16::from(server.group), 0x0200);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert!(MLKEM512.start_and_complete(&[0u8; 10]).is_err());
    }
}
