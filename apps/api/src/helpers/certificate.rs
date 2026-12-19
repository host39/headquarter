//! Self-signed Ed25519 certificates with fixed dates and the key pins taken from them (ADR-009,
//! "Device Identity on the Wire"). Nothing checks names or dates: a certificate only carries a key.

use headquarter_protocol::KeyHash;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};

/// The DER prefix of an Ed25519 Subject Public Key Info (RFC 8410); the 32-byte key follows.
const ED25519_SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER of a self-signed X.509 v3 certificate for `pair`, issued to and by `CN=<name>` and
/// valid from 1970 to 9999-12-31, RFC 5280's "no expiry".
pub fn self_signed(pair: &Ed25519KeyPair, name: &str) -> CertificateDer<'static> {
    let algorithm = der(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let common_name = [
        &[0x06, 0x03, 0x55, 0x04, 0x03][..],
        &der(0x0c, name.as_bytes()),
    ]
    .concat();
    let subject = der(0x30, &der(0x31, &der(0x30, &common_name)));
    let validity = der(
        0x30,
        &[der(0x17, b"700101000000Z"), der(0x18, b"99991231235959Z")].concat(),
    );
    let spki = [&ED25519_SPKI[..], pair.public_key().as_ref()].concat();
    let version = [0xa0, 0x03, 0x02, 0x01, 0x02];
    let serial = [0x02, 0x01, 0x01];
    let tbs = der(
        0x30,
        &[
            &version[..],
            &serial,
            &algorithm,
            &subject,
            &validity,
            &subject,
            &spki,
        ]
        .concat(),
    );
    let signature = [&[0][..], pair.sign(&tbs).as_ref()].concat();
    CertificateDer::from(der(0x30, &[tbs, algorithm, der(0x03, &signature)].concat()))
}

/// The pin of a certificate's key: the SHA-256 of its Subject Public Key Info. `None` for a
/// certificate that does not parse or holds a key other than Ed25519.
pub fn pin(certificate: &CertificateDer<'_>) -> Option<KeyHash> {
    let parsed = webpki::EndEntityCert::try_from(certificate).ok()?;
    let spki = parsed.subject_public_key_info();
    let spki: &[u8] = spki.as_ref();
    (spki.len() == ED25519_SPKI.len() + 32 && spki.starts_with(&ED25519_SPKI))
        .then(|| KeyHash(Sha256::digest(spki).into()))
}

/// One DER element. Lengths stay below 64 KiB here.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let mut element = vec![tag];
    match u8::try_from(length) {
        Ok(short) if short < 0x80 => element.push(short),
        Ok(long) => element.extend([0x81, long]),
        Err(_) => {
            let [high, low] = u16::try_from(length)
                .expect("certificate elements stay below 64 KiB")
                .to_be_bytes();
            element.extend([0x82, high, low]);
        }
    }
    element.extend_from_slice(content);
    element
}

#[cfg(test)]
mod tests {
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
        let spki = [ED25519_SPKI.as_slice(), pair.public_key().as_ref()].concat();
        let expected: [u8; 32] = Sha256::digest(&spki).into();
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

    #[test]
    fn encodes_long_lengths() {
        assert_eq!(der(0x04, &[0; 2])[..2], [0x04, 0x02]);
        assert_eq!(der(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(der(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
    }
}
