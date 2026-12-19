//! Self-signed Ed25519 certificates with fixed dates ([ADR-009], "Device Identity on the Wire").
//! The hub and the agent each present one; nothing checks its names or dates, so a certificate
//! only carries a key. Signing and hashing come from the caller's crypto library.
//!
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md

/// The DER prefix of an Ed25519 Subject Public Key Info (RFC 8410); the 32-byte key follows.
pub const ED25519_SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The Subject Public Key Info of an Ed25519 public key. Its SHA-256 is the key's
/// [`KeyHash`](crate::KeyHash).
pub fn spki(public: &[u8; 32]) -> [u8; 44] {
    let mut spki = [0; 44];
    spki[..12].copy_from_slice(&ED25519_SPKI);
    spki[12..].copy_from_slice(public);
    spki
}

/// Whether `spki` holds an Ed25519 key.
pub fn is_ed25519(spki: &[u8]) -> bool {
    spki.len() == ED25519_SPKI.len() + 32 && spki.starts_with(&ED25519_SPKI)
}

/// The DER of a self-signed X.509 v3 certificate for the Ed25519 key `public`, issued to and by
/// `CN=<name>` and valid from 1970 to 9999-12-31, RFC 5280's "no expiry". `sign` signs the
/// to-be-signed part with the matching private key.
pub fn self_signed(public: &[u8; 32], name: &str, sign: impl FnOnce(&[u8]) -> [u8; 64]) -> Vec<u8> {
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
            &spki(public),
        ]
        .concat(),
    );
    let signature = [&[0][..], &sign(&tbs)].concat();
    der(0x30, &[tbs, algorithm, der(0x03, &signature)].concat())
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
    use super::*;

    #[test]
    fn encodes_long_lengths() {
        assert_eq!(der(0x04, &[0; 2])[..2], [0x04, 0x02]);
        assert_eq!(der(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(der(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2c]);
    }

    #[test]
    fn recognises_ed25519_keys() {
        assert!(is_ed25519(&spki(&[7; 32])));
        assert!(!is_ed25519(&spki(&[7; 32])[..43]));
        assert!(!is_ed25519(&[0; 44]));
    }

    #[test]
    fn signs_the_to_be_signed_part() {
        let mut signed = Vec::new();
        let certificate = self_signed(&[1; 32], "device", |tbs| {
            signed = tbs.to_vec();
            [9; 64]
        });
        assert!(certificate.windows(signed.len()).any(|part| part == signed));
        assert!(certificate.ends_with(&[9; 64]));
        assert!(certificate.windows(44).any(|part| part == spki(&[1; 32])));
    }
}
