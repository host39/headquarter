//! Log lines as the hub keeps them, and how the log store is asked for and told to delete them.

use std::collections::{BTreeMap, BTreeSet};

use headquarter_protocol::{Level, Source};
use jiff::Timestamp;
use uuid::Uuid;

use crate::domains::devices::LogKey;

/// One stored line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredLine {
    /// On the hub's clock: the agent's time moved by its clock offset when that is over 5 seconds.
    pub time: Timestamp,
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
    pub before: Option<Timestamp>,
    /// Only lines one of these selects; `None` for every device.
    pub selectors: Option<Vec<LogSelector>>,
}

/// The extra field that names the app a container's line belongs to (#99).
pub const APP_FIELD: &str = "app";

/// Which app each container's lines belong to (#99), from the apps file: an app's configured
/// container first, else a `headquarter.app` label that names an app without one.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AppTags {
    /// Configured containers by device, engine and name, to the app's key.
    pub containers: BTreeMap<(Uuid, Source, String), String>,
    /// The keys a label may name: apps without a configured container.
    pub labels: BTreeSet<String>,
}

impl AppTags {
    /// Sets the app key of a Docker or Podman line, or removes the agent's `app` value when it
    /// names no app, so a query by app finds exactly its lines.
    pub fn tag(&self, line: &mut StoredLine) {
        if !matches!(line.source, Source::Docker | Source::Podman) {
            // Only containers belong to apps, whatever another source claims.
            line.extra.remove(APP_FIELD);
            return;
        }
        let key = self
            .containers
            .get(&(line.device, line.source, line.name.clone()))
            .or_else(|| {
                line.extra
                    .get(APP_FIELD)
                    .filter(|label| self.labels.contains(*label))
            })
            .cloned();
        match key {
            Some(key) => line.extra.insert(APP_FIELD.to_owned(), key),
            None => line.extra.remove(APP_FIELD),
        };
    }
}

/// An app's lines on one device (#99): those tagged with its key, and those of its configured
/// container, also from before the link.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppLines {
    pub key: String,
    pub container: Option<LogMatch>,
}

/// The sources of one device that a search reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogTarget {
    pub device: Uuid,
    /// Never empty.
    pub keys: Vec<LogKey>,
    /// Only lines from this time on: older ones wait for their deletion.
    pub since: Option<Timestamp>,
}

/// A search of the lines of one or more devices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogQuery {
    /// Never empty.
    pub targets: Vec<LogTarget>,
    /// From, inclusive.
    pub from: Timestamp,
    /// To, exclusive.
    pub to: Timestamp,
    pub minimum: Level,
    /// Words or a phrase in the message, case ignored.
    pub search: Option<String>,
    /// The newest lines up to this many.
    pub limit: u32,
    /// Only one app's lines.
    pub app: Option<AppLines>,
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
    /// When the change removed them: a source shared again holds lines from then on.
    pub at: Timestamp,
    /// The log store's task while it runs.
    pub task: Option<String>,
}

/// Why a device's log view holds what it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogStatus {
    /// The hub has no log store: logs are off.
    Off,
    /// The owner shares no log source of this device, or for an app, no container log source
    /// of the devices it runs on.
    NotShared,
    /// An app's devices do not allow container logs in their agent's policy.
    SourceOff,
    /// The hub links the app to no container.
    NotLinked,
    Collecting,
}

/// A device's or an app's lines, newest first.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceLogs {
    pub status: LogStatus,
    pub lines: Vec<StoredLine>,
}

/// How many lines of each level one step of time holds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LogCounts {
    pub debug: u64,
    pub info: u64,
    pub warning: u64,
    pub error: u64,
}

impl LogCounts {
    pub fn add(&mut self, level: Level, lines: u64) {
        match level {
            Level::Debug => self.debug += lines,
            Level::Info => self.info += lines,
            Level::Warning => self.warning += lines,
            Level::Error => self.error += lines,
        }
    }
}

/// The lines of every device a person may read, newest first, with how many matched over time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubLogs {
    pub status: LogStatus,
    pub lines: Vec<StoredLine>,
    /// Seconds one entry of `volume` covers.
    pub step: u32,
    /// By the start of each step; steps without lines are left out.
    pub volume: BTreeMap<Timestamp, LogCounts>,
}

/// What [`LogService::ingest`](crate::LogService::ingest) did with a batch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LogsIngested {
    pub stored: usize,
    /// Lines of a source the owner no longer shares, below its level, or with no log store.
    pub unshared: usize,
    /// Lines more than 5 minutes ahead of the hub's clock or past their retention.
    pub out_of_range: usize,
    /// Lines the protocol does not allow, such as one with a name too long.
    pub rejected: usize,
}
