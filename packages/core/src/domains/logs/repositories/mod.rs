//! Ports of the logs domain: the log store (VictoriaLogs) and the deletions the hub records in its
//! database until the store finishes them.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::domains::logs::entities::{Deletion, LogCounts, LogFilter, LogQuery, StoredLine};
use crate::shared::errors::DomainResult;

#[async_trait]
pub trait LogStore: Send + Sync {
    async fn insert(&self, lines: &[StoredLine]) -> DomainResult<()>;
    /// The newest matching lines, up to the query's limit, newest first.
    async fn query(&self, query: &LogQuery) -> DomainResult<Vec<StoredLine>>;
    /// How many lines match over time, whatever the query's limit: by the start of each step of
    /// `step` seconds, counted from the Unix epoch.
    async fn volume(
        &self,
        query: &LogQuery,
        step: u32,
    ) -> DomainResult<BTreeMap<Timestamp, LogCounts>>;
    /// Starts deleting the matching lines; returns the store's task id.
    async fn delete(&self, filter: &LogFilter) -> DomainResult<String>;
    /// Ids of the deletion tasks still running.
    async fn running(&self) -> DomainResult<BTreeSet<String>>;
    /// Bytes the stored lines and their indexes take on disk.
    async fn size(&self) -> DomainResult<u64>;
    /// Bytes the stored lines of one device take on disk.
    async fn device_size(&self, device: Uuid) -> DomainResult<u64>;
    /// How many bytes of fields the stored lines of one device hold, by the start of each hour.
    async fn hourly_bytes(&self, device: Uuid) -> DomainResult<BTreeMap<Timestamp, u64>>;
}

/// Deletions recorded by sharing changes ([`DeviceRepository::share`](crate::DeviceRepository::share))
/// and device deletions.
#[async_trait]
pub trait LogRepository: Send + Sync {
    /// Oldest first.
    async fn pending(&self) -> DomainResult<Vec<Deletion>>;
    async fn started(&self, id: Uuid, task: &str) -> DomainResult<()>;
    async fn finished(&self, id: Uuid) -> DomainResult<()>;
}
