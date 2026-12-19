//! The hub's device listener keys (ADR-009, "Hub Identity"). The adapter keeps the private keys
//! outside the database and serves the current one on the device listener.

use headquarter_protocol::KeyHash;

use crate::shared::errors::BoxError;

/// The pins of the hub's device listener keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pins {
    /// The key the listener serves; every new enrollment token carries its pin.
    pub current: KeyHash,
    /// The key a rotation will switch to, while one is in progress.
    pub next: Option<KeyHash>,
}

impl Pins {
    /// The pins agents accept: the current key and, during a rotation, the next.
    pub fn accepted(&self) -> Vec<KeyHash> {
        std::iter::once(self.current).chain(self.next).collect()
    }
}

pub trait HubKeys: Send + Sync {
    fn pins(&self) -> Pins;
    /// Generates the next key and returns its pin. Called only while no rotation is in progress.
    fn start(&self) -> Result<KeyHash, BoxError>;
    /// Makes the next key the current one, which the listener serves from then on, and deletes
    /// the old key. Called only during a rotation.
    fn complete(&self) -> Result<KeyHash, BoxError>;
    /// Deletes the next key. Called only during a rotation.
    fn cancel(&self) -> Result<(), BoxError>;
}
