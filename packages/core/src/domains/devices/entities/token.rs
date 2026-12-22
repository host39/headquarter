//! Enrollment tokens (ADR-009, "Enrollment Token"): single use, short-lived, bound to the device
//! settings an administrator chose, stored only as a hash of the secret.

use headquarter_protocol::{Platform, Secret, TokenId};
use jiff::{SignedDuration, Timestamp};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

/// How long a token stays valid. The portal offers these three (#10).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Expiry {
    #[default]
    Hour,
    Day,
    Week,
}

impl Expiry {
    pub fn duration(self) -> SignedDuration {
        match self {
            Self::Hour => SignedDuration::from_hours(1),
            Self::Day => SignedDuration::from_hours(24),
            Self::Week => SignedDuration::from_hours(24 * 7),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentToken {
    pub id: TokenId,
    /// SHA-256 of the secret. The secret has full entropy, so a slow hash adds nothing.
    pub secret_hash: [u8; 32],
    pub name: String,
    pub platform: Platform,
    pub owner: Uuid,
    pub read_only: bool,
    pub require_approval: bool,
    pub replaces: Option<Uuid>,
    pub created_by: Uuid,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
}

impl EnrollmentToken {
    /// Compares `secret` with the stored hash in constant time.
    pub(crate) fn matches(&self, secret: &Secret) -> bool {
        hash(secret).ct_eq(&self.secret_hash).into()
    }

    /// The hub's clock judges expiry; the device clock plays no part.
    pub fn expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }
}

pub(crate) fn hash(secret: &Secret) -> [u8; 32] {
    Sha256::digest(secret.0).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(secret: &Secret, expires_at: Timestamp) -> EnrollmentToken {
        EnrollmentToken {
            id: TokenId([1; 9]),
            secret_hash: hash(secret),
            name: "nas".to_owned(),
            platform: Platform::Linux,
            owner: Uuid::nil(),
            read_only: false,
            require_approval: true,
            replaces: None,
            created_by: Uuid::nil(),
            created_at: expires_at - SignedDuration::from_hours(1),
            expires_at,
            used_at: None,
        }
    }

    #[test]
    fn matches_only_its_secret() {
        let secret = Secret([9; 16]);
        let token = token(&secret, Timestamp::now());
        assert!(token.matches(&secret));
        assert!(!token.matches(&Secret([8; 16])));
    }

    #[test]
    fn expires_at_its_deadline() {
        let now = Timestamp::now();
        let token = token(&Secret([9; 16]), now);
        assert!(!token.expired(now - SignedDuration::from_secs(1)));
        assert!(token.expired(now));
    }

    #[test]
    fn offers_the_portal_durations() {
        assert_eq!(Expiry::default(), Expiry::Hour);
        assert_eq!(Expiry::Day.duration(), SignedDuration::from_hours(24));
        assert_eq!(Expiry::Week.duration(), SignedDuration::from_hours(24 * 7));
    }
}
