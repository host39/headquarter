//! The hub's self-signed Ed25519 certificates and the key pins taken from certificates (ADR-009,
//! "Device Identity on the Wire"). The DER layout is shared with the agent in
//! [`headquarter_protocol::certificate`].

use headquarter_protocol::KeyHash;
use headquarter_protocol::certificate::is_ed25519;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};

/// The self-signed certificate for `pair`, issued to `CN=<name>`, with fixed dates.
pub fn self_signed(pair: &Ed25519KeyPair, name: &str) -> CertificateDer<'static> {
    let public: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .expect("Ed25519 public keys are 32 bytes");
    let certificate = headquarter_protocol::certificate::self_signed(&public, name, |tbs| {
        pair.sign(tbs)
            .as_ref()
            .try_into()
            .expect("Ed25519 signatures are 64 bytes")
    });
    CertificateDer::from(certificate)
}

/// The pin of a certificate's key: the SHA-256 of its Subject Public Key Info. `None` for a
/// certificate that does not parse or holds a key other than Ed25519.
pub fn pin(certificate: &CertificateDer<'_>) -> Option<KeyHash> {
    let parsed = webpki::EndEntityCert::try_from(certificate).ok()?;
    let spki = parsed.subject_public_key_info();
    let spki: &[u8] = spki.as_ref();
    is_ed25519(spki).then(|| KeyHash(Sha256::digest(spki).into()))
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::certificate::spki;
    use ring::rand::SystemRandom;

    use super::*;

    fn pair() -> Ed25519KeyPair {
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("key");
        Ed25519KeyPair::from_pkcs8(document.as_ref()).expect("parse")
    }

    #[test]
    fn pins_the_key_of_a_self_signed_certificate() {
        let pair = pair();
        let certificate = self_signed(&pair, "headquarter");
        let public: [u8; 32] = pair.public_key().as_ref().try_into().expect("32 bytes");
        let expected: [u8; 32] = Sha256::digest(spki(&public)).into();
        assert_eq!(pin(&certificate), Some(KeyHash(expected)));
    }

    #[test]
    fn the_certificate_carries_a_valid_signature() {
        let pair = pair();
        let certificate = self_signed(&pair, "device");
        let parsed = webpki::EndEntityCert::try_from(&certificate).expect("parses");
        let message = b"handshake transcript";
        let signature = pair.sign(message);
        parsed
            .verify_signature(webpki::aws_lc_rs::ED25519, message, signature.as_ref())
            .expect("verifies");
    }

    #[test]
    fn refuses_what_is_not_an_ed25519_certificate() {
        assert_eq!(pin(&CertificateDer::from(vec![0x30, 0x00])), None);
    }
}
