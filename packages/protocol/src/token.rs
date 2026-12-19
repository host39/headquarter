//! The enrollment token, key hashes and key fingerprints ([ADR-009]). Random bytes come from the
//! caller's OS random generator; this module only formats and parses them.
//!
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::Invalid;

/// Fixed-size bytes that travel as unpadded base64url.
macro_rules! bytes {
    ($(#[$meta:meta])* $name:ident, $size:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; $size]);

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&URL_SAFE_NO_PAD.encode(self.0))
            }
        }

        impl FromStr for $name {
            type Err = Invalid;

            fn from_str(text: &str) -> Result<Self, Invalid> {
                let mut bytes = [0; $size];
                // Exactly `size` bytes: the decoder rejects longer input, and the length check
                // rejects shorter input.
                match URL_SAFE_NO_PAD.decode_slice(text, &mut bytes) {
                    Ok($size) => Ok(Self(bytes)),
                    _ => Err(Invalid::Token),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer)?
                    .parse()
                    .map_err(serde::de::Error::custom)
            }
        }
    };
}

bytes! {
    /// The lookup handle of an enrollment token. Not secret.
    TokenId, 9
}

bytes! {
    /// The secret of an enrollment token: 128 random bits. The hub stores only its SHA-256.
    /// `Debug` never prints it.
    Secret, 16
}

bytes! {
    /// The SHA-256 of a public key's Subject Public Key Info. Names a device to the hub and the
    /// hub to the agent (the pin).
    KeyHash, 32
}

impl fmt::Debug for TokenId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "TokenId({self})")
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(..)")
    }
}

impl fmt::Debug for KeyHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "KeyHash({self})")
    }
}

impl KeyHash {
    /// The fingerprint an administrator compares before approving a device: the first 100 bits
    /// in base32 (RFC 4648 alphabet), in five groups of four characters joined by `-`.
    pub fn fingerprint(&self) -> String {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        // The first 13 bytes hold the first 104 bits; 20 characters of 5 bits use 100.
        let mut head = [0; 16];
        head[..13].copy_from_slice(&self.0[..13]);
        let bits = u128::from_be_bytes(head);
        let mut fingerprint = String::with_capacity(24);
        for index in 0..20 {
            if index > 0 && index % 4 == 0 {
                fingerprint.push('-');
            }
            let digit = (bits >> (123 - 5 * index)) & 0x1f;
            fingerprint.push(char::from(ALPHABET[digit as usize]));
        }
        fingerprint
    }
}

/// An enrollment token: `hq1.<id>.<secret>.<hub-pin>`. It carries the credential and the hub's
/// key pin in one string. `Debug` never prints the secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub id: TokenId,
    pub secret: Secret,
    pub pin: KeyHash,
}

const SCHEME: &str = "hq1";

impl fmt::Display for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{SCHEME}.{}.{}.{}",
            self.id, self.secret, self.pin
        )
    }
}

impl FromStr for Token {
    type Err = Invalid;

    /// Parses a token, ignoring surrounding whitespace (a trailing newline from a token file).
    fn from_str(text: &str) -> Result<Self, Invalid> {
        let mut parts = text.trim().split('.');
        let (Some(SCHEME), Some(id), Some(secret), Some(pin), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(Invalid::Token);
        };
        Ok(Self {
            id: id.parse()?,
            secret: secret.parse()?,
            pin: pin.parse()?,
        })
    }
}
