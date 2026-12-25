//! Persistence port of the alerts domain. Turning off the sharing of a field deletes its alerts in
//! [`DeviceRepository::share`](crate::domains::devices::DeviceRepository::share), in the same
//! transaction as the change.

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::domains::alerts::entities::{Alert, Notice, Resolution, Silence};
use crate::domains::devices::Audit;
use crate::shared::errors::DomainResult;
use crate::shared::types::{PaginatedResult, PaginationOptions};

#[async_trait]
pub trait AlertRepository: Send + Sync {
    /// Every open alert.
    async fn open(&self) -> DomainResult<Vec<Alert>>;
    /// Stores a new alert while its device is still at `revision`, so nothing is kept of a field
    /// that was just switched off; `false` when the device changed or the alert is already open.
    async fn raise(&self, alert: &Alert, revision: i32) -> DomainResult<bool>;
    /// Ends an open alert.
    async fn resolve(&self, id: Uuid, at: Timestamp, resolution: Resolution) -> DomainResult<()>;
    async fn alert(&self, id: Uuid) -> DomainResult<Option<Alert>>;
    /// Marks an open alert acknowledged, unless it already is; `false` when it is not open.
    async fn acknowledge(&self, id: Uuid, at: Timestamp, by: Uuid) -> DomainResult<bool>;
    /// Open alerts first, then newest first.
    async fn alerts(&self, query: AlertQuery) -> DomainResult<PaginatedResult<Alert>>;
    /// Deletes alerts that ended, and silences that ended, before `before`.
    async fn expire_alerts(&self, before: Timestamp) -> DomainResult<u64>;

    /// Alerts `channel` may still have to hear about, oldest first, with what it was last told:
    /// the open ones, and those ended since `since` that it was told were open.
    async fn untold(
        &self,
        channel: &str,
        since: Timestamp,
    ) -> DomainResult<Vec<(Alert, Option<Notice>)>>;
    /// Records what `channel` was told about each alert.
    async fn told(&self, channel: &str, notices: &[(Uuid, Notice)]) -> DomainResult<()>;

    /// Silences that have not ended at `now`, the first to end first.
    async fn silences(&self, now: Timestamp) -> DomainResult<Vec<Silence>>;
    /// Fails with a validation error on `deviceId` when there is no such device.
    async fn insert_silence(&self, silence: &Silence, audit: &Audit) -> DomainResult<()>;
    /// `false` when there is no such silence.
    async fn delete_silence(&self, id: Uuid, audit: &Audit) -> DomainResult<bool>;
}

/// Which alerts to list. Every filter narrows the list.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AlertQuery {
    /// Only alerts of devices this account owns.
    pub owner: Option<Uuid>,
    pub device: Option<Uuid>,
    /// Only open alerts, or only ended ones.
    pub open: Option<bool>,
    pub page: PaginationOptions,
}
