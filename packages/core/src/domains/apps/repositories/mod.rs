//! Ports of the apps domain: the access level each app had at the last reload, for the Activity
//! log across restarts, and each person's pins.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::domains::devices::Audit;
use crate::shared::errors::DomainResult;
use crate::shared::types::Level;

/// A versioned app pin record sealed on the owner's device.
#[derive(Clone)]
pub struct PinEnvelope {
    pub version: i32,
    pub epoch: i64,
    pub kid: String,
    pub sealed: String,
}

/// The current account-owned preference and any plaintext pins awaiting a verified migration.
#[derive(Clone, Default)]
pub struct PinPreference {
    pub revision: i64,
    pub encrypted: bool,
    pub envelope: Option<PinEnvelope>,
    pub legacy_pins: Vec<String>,
}

#[async_trait]
pub trait AppRepository: Send + Sync {
    /// Each app's access level as of the last good reload.
    async fn levels(&self) -> DomainResult<BTreeMap<String, Level>>;
    /// Replaces the levels with those of a reload and stores its audit entries, in one
    /// transaction.
    async fn save_levels(
        &self,
        levels: &BTreeMap<String, Level>,
        audits: &[Audit],
    ) -> DomainResult<()>;
    async fn pins(&self, account: Uuid) -> DomainResult<BTreeSet<String>>;
    /// Pins an app for an account; pinning it again changes nothing.
    async fn pin(&self, account: Uuid, app: &str, at: Timestamp) -> DomainResult<()>;
    async fn unpin(&self, account: Uuid, app: &str) -> DomainResult<()>;
    async fn pin_preference(&self, account: Uuid) -> DomainResult<PinPreference>;
    async fn save_pin_envelope(
        &self,
        account: Uuid,
        expected: i64,
        encrypted: bool,
        envelope: &PinEnvelope,
    ) -> DomainResult<Option<i64>>;
    async fn finish_pin_migration(
        &self,
        account: Uuid,
        expected: i64,
        kid: &str,
        epoch: i64,
    ) -> DomainResult<bool>;
}
