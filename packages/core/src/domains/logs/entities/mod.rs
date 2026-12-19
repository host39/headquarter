//! Log lines as the hub keeps them, and how the log store is asked for and told to delete them.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use headquarter_protocol::{Level, Source};
use uuid::Uuid;

use crate::domains::devices::LogKey;

/// One stored line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredLine {
    /// On the hub's clock: the agent's time moved by its clock offset when that is over 5 seconds.
    pub time: DateTime<Utc>,
    pub device: Uuid,
    pub level: Level,
    pub source: Source,
    /// The journal unit, container, logread program or resolved file path.
    pub name: String,
    /// For a file: the pattern that admitted it.
    pub path: Option<String>,
    pub message: String,
    pub extra: BTreeMap<String, String>,
}

impl StoredLine {
    /// The source this line counts under for sharing and retention.
    pub fn key(&self) -> LogKey {
        match &self.path {
            Some(path) => LogKey::Path(path.clone()),
            None => LogKey::Source(self.source),
        }
    }
}

/// Lines of one device: `keys` only, or all of them while `keys` is empty, of `name` only when it
/// is set, less `except`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogSelector {
    pub device: Uuid,
    pub keys: Vec<LogKey>,
    /// One container, unit or file: an app's lines (#46).
    pub name: Option<String>,
    pub except: Vec<LogMatch>,
}

/// The lines of one source, or of one container, unit or file in it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LogMatch {
    pub key: LogKey,
    pub name: Option<String>,
}

impl LogMatch {
    pub fn matches(&self, line: &StoredLine) -> bool {
        line.key() == self.key && self.name.as_ref().is_none_or(|name| *name == line.name)
    }
}

/// How long an app's lines stay (#46): its `keep_days` from the apps file, which overrides its
/// device's retention for those lines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppRetention {
    pub device: Uuid,
    pub lines: LogMatch,
    pub days: u16,
}

impl From<LogKey> for LogMatch {
    fn from(key: LogKey) -> Self {
        Self { key, name: None }
    }
}

/// Which lines a deletion removes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LogFilter {
    /// Only lines before this time.
    pub before: Option<DateTime<Utc>>,
    /// Only lines one of these selects; `None` for every device.
    pub selectors: Option<Vec<LogSelector>>,
}

/// A search of one device's lines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogQuery {
    pub device: Uuid,
    /// The sources to read; never empty.
    pub keys: Vec<LogKey>,
    /// From, inclusive.
    pub from: DateTime<Utc>,
    /// To, exclusive.
    pub to: DateTime<Utc>,
    pub minimum: Level,
    /// Words or a phrase in the message, case ignored.
    pub search: Option<String>,
    /// The newest lines up to this many.
    pub limit: u32,
}

/// A deletion the hub recorded with a sharing change; it runs until the log store finishes it
/// ([ADR-011], "Consent Deletion").
///
/// [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Deletion {
    pub id: Uuid,
    pub device: Uuid,
    /// The sources removed; empty for every line of the device (a deleted device).
    pub keys: Vec<LogKey>,
    /// The log store's task while it runs.
    pub task: Option<String>,
}

/// Why a device's log view holds what it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogStatus {
    /// The hub has no log store: logs are off.
    Off,
    /// The owner shares no log source of this device.
    NotShared,
    Collecting,
}

/// A device's lines, newest first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceLogs {
    pub status: LogStatus,
    pub lines: Vec<StoredLine>,
}

/// What [`LogService::ingest`](crate::LogService::ingest) did with a batch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LogsIngested {
    pub stored: usize,
    /// Lines of a source the owner no longer shares, below its level, or with no log store.
    pub unshared: usize,
    /// Lines more than 5 minutes ahead of the hub's clock or past their retention.
    pub out_of_range: usize,
}
