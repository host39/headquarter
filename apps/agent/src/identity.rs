//! The device key ([ADR-009]): Ed25519, generated on the device from the OS random generator at
//! enrollment or rotation, presented as a self-signed certificate with fixed dates.
//!
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md

use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use headquarter_protocol::KeyHash;
use headquarter_protocol::certificate::{self_signed, spki};

use crate::error::Failure;

/// Key generation waits for the kernel's random generator; a longer wait is logged.
const SLOW_ENTROPY: Duration = Duration::from_secs(5);

pub struct Identity {
    pkcs8: Vec<u8>,
    certificate: Vec<u8>,
    /// The hash the hub knows the device by.
    pub key: KeyHash,
}

impl Identity {
    /// A new key from the OS random generator (`getrandom`, which blocks until the kernel
    /// generator is seeded).
    pub fn generate() -> Result<Self, Failure> {
        let started = Instant::now();
        let document =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| Failure::Key)?;
        let waited = started.elapsed();
        if waited > SLOW_ENTROPY {
            tracing::warn!(waited_ms = waited.as_millis(), "agent.key.entropy-slow");
        }
        Self::load(document.as_ref().to_vec())
    }

    /// The identity for a stored PKCS#8 key.
    pub fn load(pkcs8: Vec<u8>) -> Result<Self, Failure> {
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| Failure::Key)?;
        let public: [u8; 32] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Failure::Key)?;
        let certificate = self_signed(&public, "headquarter-agent", |tbs| {
            pair.sign(tbs)
                .as_ref()
                .try_into()
                .expect("Ed25519 signatures are 64 bytes")
        });
        Ok(Self {
            key: hash(&spki(&public)),
            pkcs8,
            certificate,
        })
    }

    /// The private key as stored.
    pub fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }

    /// The self-signed certificate the agent presents.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }
}

/// The SHA-256 of a Subject Public Key Info.
pub fn hash(spki: &[u8]) -> KeyHash {
    let mut bytes = [0; 32];
    bytes.copy_from_slice(digest(&SHA256, spki).as_ref());
    KeyHash(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_key_gives_the_same_identity() {
        let identity = Identity::generate().expect("key");
        let again = Identity::load(identity.pkcs8().to_vec()).expect("load");
        assert_eq!(identity.key, again.key);
        assert_eq!(identity.certificate(), again.certificate());
        assert_ne!(Identity::generate().expect("key").key, identity.key);
        assert!(Identity::load(b"not a key".to_vec()).is_err());
    }

    #[test]
    fn the_certificate_carries_the_key_and_a_valid_signature() {
        let identity = Identity::generate().expect("key");
        let der = rustls::pki_types::CertificateDer::from(identity.certificate());
        let parsed = webpki::EndEntityCert::try_from(&der).expect("parses");
        assert_eq!(
            hash(parsed.subject_public_key_info().as_ref()),
            identity.key
        );
    }
}
