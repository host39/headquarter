//! Persistence port of the telemetry domain ([ADR-011]): latest state, raw samples in day
//! partitions, and hourly rollups. Deleting what a sharing change removes happens in
//! [`DeviceRepository::share`](crate::domains::devices::DeviceRepository::share), in the same
//! transaction as the change.
//!
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use headquarter_protocol::FieldId;
use uuid::Uuid;

use crate::domains::devices::Device;
use crate::domains::telemetry::entities::{Point, Reading, Series};
use crate::shared::errors::DomainResult;

/// The result of [`TelemetryRepository::store`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stored {
    Stored,
    /// The device changed since it was read (its sharing, for example), or is gone: read it
    /// again and keep only what it still shares.
    Changed,
}

#[async_trait]
pub trait TelemetryRepository: Send + Sync {
    /// Stores the readings and raw samples of one report while `device` is still at its revision.
    /// A reading replaces the stored one only when it is not older; a raw sample already stored
    /// is kept.
    async fn store(
        &self,
        device: &Device,
        readings: &[Reading],
        points: &[Point],
    ) -> DomainResult<Stored>;
    /// The device's latest readings.
    async fn readings(&self, device: Uuid) -> DomainResult<Vec<Reading>>;
    /// The latest reading of `field` on every device that has one.
    async fn latest(&self, field: FieldId) -> DomainResult<Vec<(Uuid, Reading)>>;
    /// Raw samples of `field` from `from` on, one series per instance.
    async fn raw(
        &self,
        device: Uuid,
        field: FieldId,
        from: DateTime<Utc>,
    ) -> DomainResult<Vec<Series>>;
    /// Hourly rollups of `field` from `from` on, grouped into buckets of `hours`, one series per
    /// instance.
    async fn rollups(
        &self,
        device: Uuid,
        field: FieldId,
        from: DateTime<Utc>,
        hours: u32,
    ) -> DomainResult<Vec<Series>>;

    /// Creates the raw sample partitions of the days `from` to `to`, both included, that do not
    /// exist yet.
    async fn prepare(&self, from: NaiveDate, to: NaiveDate) -> DomainResult<()>;
    /// Drops the raw sample partitions of days before `day`; returns how many.
    async fn drop_before(&self, day: NaiveDate) -> DomainResult<u64>;
    /// Recomputes the hourly rollups of every hour that received raw samples at or after `since`;
    /// returns how many rollups it wrote.
    async fn roll_up(&self, since: DateTime<Utc>) -> DomainResult<u64>;
    /// Deletes rollups older than each device's history for their field at `now`; returns how
    /// many.
    async fn expire(&self, now: DateTime<Utc>) -> DomainResult<u64>;
}
