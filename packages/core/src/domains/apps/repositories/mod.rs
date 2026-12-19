//! Ports of the apps domain: the access level each app had at the last reload, for the Activity
//! log across restarts, and each person's pins.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::domains::devices::Audit;
use crate::shared::errors::DomainResult;
use crate::shared::types::Level;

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
    async fn pin(&self, account: Uuid, app: &str, at: DateTime<Utc>) -> DomainResult<()>;
    async fn unpin(&self, account: Uuid, app: &str) -> DomainResult<()>;
}
