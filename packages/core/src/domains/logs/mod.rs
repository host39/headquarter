//! `logs`: device log lines (#36, #51, #52). Agents send lines from the sources the owner shares;
//! the hub checks them against both policies and keeps them in the optional log store
//! (VictoriaLogs, [ADR-011]) with per-source retention and a total size cap, oldest day first.
//! Without a log store the hub asks agents for no log source and keeps none.
//!
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

pub mod entities;
pub mod repositories;
pub mod services;

pub use crate::domains::logs::entities::{
    APP_FIELD, AppLines, AppRetention, AppTags, Deletion, DeviceLogs, HubLogs, LogCounts,
    LogFilter, LogMatch, LogQuery, LogSelector, LogStatus, LogTarget, LogsIngested, StoredLine,
};
pub use crate::domains::logs::repositories::{LogRepository, LogStore};
pub use crate::domains::logs::services::{HubLogRequest, LogConfig, LogRequest, LogService};
