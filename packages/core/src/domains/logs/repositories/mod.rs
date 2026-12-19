//! Ports of the logs domain: the log store (VictoriaLogs) and the deletions the hub records in its
//! database until the store finishes them.

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::domains::logs::entities::{Deletion, LogFilter, LogQuery, StoredLine};
use crate::shared::errors::DomainResult;

#[async_trait]
pub trait LogStore: Send + Sync {
    async fn insert(&self, lines: &[StoredLine]) -> DomainResult<()>;
    /// The newest matching lines, up to the query's limit, newest first.
    async fn query(&self, query: &LogQuery) -> DomainResult<Vec<StoredLine>>;
    /// Starts deleting the matching lines; returns the store's task id.
    async fn delete(&self, filter: &LogFilter) -> DomainResult<String>;
    /// Ids of the deletion tasks still running.
    async fn running(&self) -> DomainResult<BTreeSet<String>>;
    /// Bytes the stored lines and their indexes take on disk.
    async fn size(&self) -> DomainResult<u64>;
    /// The time of the oldest stored line.
    async fn oldest(&self) -> DomainResult<Option<DateTime<Utc>>>;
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
