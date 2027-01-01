//! Persistence port of the devices domain. Every write stores its audit entries in the same
//! transaction. It holds the devices' commands ([`CommandRepository`]) and the agent releases
//! they update to ([`ReleaseRepository`]) too.

use async_trait::async_trait;
use headquarter_protocol::{KeyHash, TokenId};
use jiff::Timestamp;
use uuid::Uuid;

use crate::domains::commands::CommandRepository;
use crate::domains::devices::entities::{
    Audit, AuditAction, Device, EnrollmentToken, FirewallReadGrant, FirewallReadGrants, Forget,
};
use crate::domains::releases::ReleaseRepository;
use crate::shared::errors::DomainResult;
use crate::shared::types::{PaginatedResult, PaginationOptions};

#[async_trait]
pub trait DeviceRepository: CommandRepository + ReleaseRepository {
    /// Fails with a validation error on `ownerId` when the owner is not an account.
    async fn insert_token(&self, token: &EnrollmentToken, audit: &Audit) -> DomainResult<()>;
    async fn token(&self, id: TokenId) -> DomainResult<Option<EnrollmentToken>>;
    /// Unused tokens that have not expired at `now`, newest first.
    async fn open_tokens(&self, now: Timestamp) -> DomainResult<Vec<EnrollmentToken>>;
    /// `false` when there is no such token.
    async fn delete_token(&self, id: TokenId, audit: &Audit) -> DomainResult<bool>;
    /// Deletes the tokens that expired before `now`, used or not; returns how many.
    async fn purge_tokens(&self, now: Timestamp) -> DomainResult<u64>;

    /// Marks `token` used and inserts `device`, in one transaction.
    async fn enroll(
        &self,
        device: &Device,
        token: TokenId,
        audit: &Audit,
    ) -> DomainResult<Enrollment>;

    async fn get(&self, id: Uuid) -> DomainResult<Option<Device>>;
    /// Newest first.
    async fn list(&self, query: DeviceQuery) -> DomainResult<PaginatedResult<Device>>;
    /// Stores `device` when the stored row is still at `device.revision - 1`; `false` when another
    /// write came first or the device is gone. Fails with a validation error on `ownerId` when the
    /// owner is not an account. Leaves what the device shares (owner policy, interval, history)
    /// and the settings versions as stored.
    async fn update(&self, device: &Device, audits: &[Audit]) -> DomainResult<bool>;
    /// Stores `device` like [`DeviceRepository::update`] and deletes the data in `forget`, in one
    /// transaction: the device itself no longer allows it.
    async fn unshare(
        &self,
        device: &Device,
        forget: &Forget,
        audits: &[Audit],
    ) -> DomainResult<bool>;
    /// Stores `device` like [`DeviceRepository::update`], and also what it shares and Ask Me; moves its
    /// settings version on and deletes the telemetry in `forget`, in one transaction.
    async fn share(&self, device: &Device, forget: &Forget, audits: &[Audit])
    -> DomainResult<bool>;
    /// Approves a replacement, in one transaction: deletes the `pending` enrollment, retires the
    /// key of `target` and stores `target` (which carries the new key) under the same revision
    /// rule as [`DeviceRepository::update`]. `false` when either row changed.
    async fn replace(&self, pending: &Device, target: &Device, audit: &Audit)
    -> DomainResult<bool>;
    /// Deletes `device` (still at its revision) and retires its key; `false` when it changed.
    async fn delete(&self, device: &Device, audit: &Audit) -> DomainResult<bool>;

    /// One device and grant snapshot. `owner` limits the result to that current device owner.
    /// An optional grantee excludes other recipients' grants from the returned rows.
    async fn firewall_read_grants(
        &self,
        device: Uuid,
        owner: Uuid,
        grantee: Option<Uuid>,
    ) -> DomainResult<Option<StoredFirewallGrants>>;
    /// Applies a grant change and its audit only while the device, owner and grant revision match.
    /// An absent grant on revoke is a no-op that returns the current revision.
    async fn change_firewall_read_grant(
        &self,
        device: &Device,
        expected_revision: i64,
        change: FirewallGrantChange,
        audit: &Audit,
    ) -> DomainResult<Option<i64>>;

    /// The device whose current or announced next key is `key`.
    async fn by_key(&self, key: KeyHash) -> DomainResult<Option<Device>>;
    /// Records a request authenticated with `key`, unless the record moved on to another key: last seen, address, and the settings version the agent
    /// holds when it says. Leaves the revision alone, so it never conflicts with an
    /// administrator's write.
    async fn seen(
        &self,
        id: Uuid,
        key: KeyHash,
        at: Timestamp,
        address: Option<&str>,
        settings: Option<u64>,
    ) -> DomainResult<()>;
    /// Stores `device`, which carries the next key the agent announced, under the revision rule
    /// of [`DeviceRepository::update`].
    async fn announce(&self, device: &Device, audit: &Audit) -> DomainResult<Announcement>;
    /// Stores `device` after it switched to its announced key, under the revision rule of
    /// [`DeviceRepository::update`], and retires `previous`, in one transaction.
    async fn promote(
        &self,
        device: &Device,
        previous: KeyHash,
        audit: &Audit,
    ) -> DomainResult<bool>;
    /// Moves the settings version of every device on, so each agent fetches its settings again.
    async fn bump_settings(&self, audit: &Audit) -> DomainResult<()>;
    /// Pending and active devices whose agent does not hold its latest settings version.
    async fn behind(&self) -> DomainResult<Vec<Uuid>>;

    /// Writes one audit entry that goes with no other change.
    async fn note(&self, audit: &Audit) -> DomainResult<()>;
    /// Audit entries, newest first.
    async fn activity(&self, query: ActivityQuery) -> DomainResult<PaginatedResult<Audit>>;
}

pub struct StoredFirewallGrants {
    pub device_revision: i32,
    pub grants: FirewallReadGrants,
}

#[derive(Clone, Copy)]
pub enum FirewallGrantChange {
    Set(FirewallReadGrant),
    Revoke(Uuid),
}

/// Which audit entries to list. Every filter narrows the list.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ActivityQuery {
    /// Only entries recorded while this account owned a device that still exists.
    pub owner: Option<Uuid>,
    pub device: Option<Uuid>,
    /// Only entries of this account.
    pub actor: Option<Uuid>,
    /// Only these actions.
    pub actions: Vec<AuditAction>,
    /// Entries at or after this time.
    pub from: Option<Timestamp>,
    /// Entries before this time.
    pub to: Option<Timestamp>,
    pub page: PaginationOptions,
}

/// The result of [`DeviceRepository::announce`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Announcement {
    Stored,
    /// Another write came first.
    Changed,
    /// The key belongs to a device, or to a deleted or replaced one.
    KeyKnown,
}

/// The result of [`DeviceRepository::enroll`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enrollment {
    Enrolled,
    /// Another enrollment used the token first.
    TokenUsed,
    /// The key belongs to a device, or to a deleted or replaced one.
    KeyKnown,
}

/// Which devices to list.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeviceQuery {
    /// Only this owner's devices.
    pub owner: Option<Uuid>,
    /// Rejected and revoked devices (Archived) instead of pending and active ones.
    pub archived: bool,
    pub page: PaginationOptions,
}
