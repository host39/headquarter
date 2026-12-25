//! Persistence port of the commands domain. Every write stores its audit entries in the same
//! transaction. Device repositories implement it too, since commands live and die with their
//! device.

use async_trait::async_trait;
use headquarter_protocol::KeyHash;
use jiff::Timestamp;
use uuid::Uuid;

use crate::domains::commands::entities::{Command, CommandState};
use crate::domains::devices::Audit;
use crate::shared::errors::DomainResult;
use crate::shared::types::{PaginatedResult, PaginationOptions};

#[async_trait]
pub trait CommandRepository: Send + Sync {
    /// Inserts `commands` and `audits` in one transaction.
    async fn insert_commands(&self, commands: &[Command], audits: &[Audit]) -> DomainResult<()>;
    async fn command(&self, id: Uuid) -> DomainResult<Option<Command>>;
    /// The device's commands, newest first.
    async fn commands(
        &self,
        device: Uuid,
        page: PaginationOptions,
    ) -> DomainResult<PaginatedResult<Command>>;
    /// The device's queued and awaiting commands, oldest first.
    async fn waiting(&self, device: Uuid) -> DomainResult<Vec<Command>>;
    /// The device's queued commands, oldest first, at most `limit`.
    async fn queued(&self, device: Uuid, limit: usize) -> DomainResult<Vec<Command>>;
    /// Stores `command` while the stored one is still in state `from`; `false` when it moved on.
    async fn transition(
        &self,
        command: &Command,
        from: CommandState,
        audit: &Audit,
    ) -> DomainResult<bool>;
    /// Stores `commands`, each now sent, where the stored one is still queued; returns the ids
    /// stored, so each command is handed out once. Stores none when the device no longer holds
    /// `key` or moved on from `revision`, under which the commands were judged.
    async fn send(
        &self,
        key: KeyHash,
        revision: i32,
        commands: &[Command],
    ) -> DomainResult<Vec<Uuid>>;
    /// Waiting and sent commands whose time ran out before `now`, oldest first, at most `limit`.
    async fn overdue(&self, now: Timestamp, limit: usize) -> DomainResult<Vec<Command>>;
}
