//! Log use cases (#36, #51, #52): storing what agents send within both policies, showing a
//! device's lines to its owner and administrators, the log file patterns administrators add,
//! and the storage jobs of [ADR-011] (consent deletions, retention per source, the size cap).
//!
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use headquarter_protocol::limits::{LOG_LINES, MAX_PATHS};
use headquarter_protocol::{Level, Line, Logs, Source, logs};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use uuid::Uuid;

use crate::domains::devices::services::changed;
use crate::domains::devices::{
    Audit, AuditAction, Device, DeviceQuery, DeviceRepository, DeviceState, Forget, LogKey,
    MAX_LOG_DAYS,
};
use crate::domains::logs::entities::{
    AppLines, AppRetention, AppTags, Deletion, DeviceLogs, HubLogs, LogFilter, LogMatch, LogQuery,
    LogSelector, LogStatus, LogTarget, LogsIngested, StoredLine,
};
use crate::domains::logs::repositories::{LogRepository, LogStore};
use crate::ports::clock::Clock;
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level as Access, PaginationOptions};

/// Lines further ahead of the hub's clock are dropped.
const AHEAD: SignedDuration = SignedDuration::from_mins(5);

/// A clock offset up to this many milliseconds is left alone (ADR-008).
const OFFSET_MS: i64 = 5_000;

/// Lines a read returns by default and at most.
const READ_LIMIT: u32 = 200;
const MAX_READ_LIMIT: u32 = 1_000;

/// The longest time one read covers: every line a source may keep, and a day for clocks that differ.
const MAX_RANGE: SignedDuration = SignedDuration::from_hours(24 * (MAX_LOG_DAYS as i64 + 1));

/// The steps a volume may have, in seconds, and how many steps a range is cut into at most.
const STEPS: [u32; 15] = [
    2, 10, 30, 60, 120, 300, 600, 900, 1_800, 3_600, 7_200, 10_800, 21_600, 43_200, 86_400,
];
const MAX_STEPS: i64 = 60;

/// Most selectors in one deletion, so that one filter stays of a size the log store takes.
const SELECTORS: usize = 64;

/// Devices read per page.
const PAGE: u32 = 500;

/// The hub's log settings ([ADR-011]).
///
/// [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogConfig {
    /// Days a source keeps its lines unless its owner chose otherwise.
    pub days: u16,
    /// Bytes the log store may use; above it the oldest day goes.
    pub cap: u64,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            days: 14,
            cap: 1024 * 1024 * 1024,
        }
    }
}

/// Input of [`LogService::read`].
#[derive(Clone, Debug, Default)]
pub struct LogRequest {
    /// Default: 24 hours before `to`.
    pub from: Option<Timestamp>,
    /// Default: now.
    pub to: Option<Timestamp>,
    /// Default: every level.
    pub minimum: Option<Level>,
    /// One source: a log field id or a file pattern. Default: every shared source.
    pub source: Option<String>,
    pub search: Option<String>,
    /// Default 200, at most 1000.
    pub limit: Option<u32>,
}

/// Input of [`LogService::all`]: which of the lines a person may read.
#[derive(Clone, Debug, Default)]
pub struct HubLogRequest {
    pub request: LogRequest,
    /// Only this device's lines.
    pub device: Option<Uuid>,
    /// Only the container lines of the app with this key.
    pub app: Option<String>,
}

/// A checked read: everything of a [`LogQuery`] but its targets and the app.
struct Window {
    from: Timestamp,
    to: Timestamp,
    minimum: Level,
    search: Option<String>,
    limit: u32,
}

impl Window {
    fn query(&self, targets: Vec<LogTarget>, app: Option<AppLines>) -> LogQuery {
        LogQuery {
            targets,
            from: self.from,
            to: self.to,
            minimum: self.minimum,
            search: self.search.clone(),
            limit: self.limit,
            app,
        }
    }
}

#[derive(Clone)]
pub struct LogService {
    devices: Arc<dyn DeviceRepository>,
    deletions: Arc<dyn LogRepository>,
    store: Option<Arc<dyn LogStore>>,
    clock: Arc<dyn Clock>,
    config: LogConfig,
    /// The size cap's deletion while it runs, so the next check waits for it.
    capping: Arc<Mutex<Option<String>>>,
}

impl LogService {
    pub fn new(
        devices: Arc<dyn DeviceRepository>,
        deletions: Arc<dyn LogRepository>,
        store: Option<Arc<dyn LogStore>>,
        clock: Arc<dyn Clock>,
        config: LogConfig,
    ) -> Self {
        Self {
            devices,
            deletions,
            store,
            clock,
            config,
            capping: Arc::default(),
        }
    }

    /// Whether the hub has a log store. Without one, agents are asked for no log source.
    pub fn enabled(&self) -> bool {
        self.store.is_some()
    }

    pub fn config(&self) -> LogConfig {
        self.config
    }

    /// Bytes the stored lines take, for Settings (#46); administrators only. `None` while logs
    /// are off.
    pub async fn used(&self, caller: &Caller) -> DomainResult<Option<u64>> {
        if !caller.reaches(Access::Administrator) {
            return Err(DomainError::forbidden(
                "Only administrators can see the log storage.",
            ));
        }
        match &self.store {
            Some(store) => store.size().await.map(Some),
            None => Ok(None),
        }
    }

    /// Bytes the stored lines of one device take (#45); its owner and administrators. `None` while
    /// logs are off.
    pub async fn device_used(&self, caller: &Caller, id: Uuid) -> DomainResult<Option<u64>> {
        let device = self.readable(caller, id).await?;
        match &self.store {
            Some(store) => store.device_size(device.id).await.map(Some),
            None => Ok(None),
        }
    }

    /// Stores the lines of an active device that both policies allow, at or above each source's
    /// minimum level. A line from a source or file outside the device policy means the agent broke
    /// its own ceiling, so the whole batch is refused. Lines the owner stopped sharing are dropped,
    /// since the agent may not have fetched that change yet. Container lines carry the key of the
    /// app they belong to (#99).
    pub async fn ingest(
        &self,
        device: &Device,
        mut message: Logs,
        tags: &AppTags,
    ) -> DomainResult<LogsIngested> {
        if device.state != DeviceState::Active {
            return Err(DomainError::forbidden(
                "This device is not active, so it sends no logs.",
            ));
        }
        if message.lines.len() > LOG_LINES {
            return Err(DomainError::validation(format!(
                "A batch holds at most {LOG_LINES} lines."
            ))
            .with_field("lines"));
        }
        // One bad line costs that line, not the batch around it.
        let sent = message.lines.len();
        for line in &mut message.lines {
            line.message = Line::clean(&line.message);
        }
        message.lines.retain(|line| line.validate().is_ok());
        let rejected = sent - message.lines.len();
        for line in &message.lines {
            let allowed = match (line.source.field(), &line.path) {
                (Some(field), _) => device.device_policy.fields.contains(&field),
                (None, Some(path)) => {
                    device.device_policy.allows(path) && device.device_policy.allows(&line.name)
                }
                (None, None) => false,
            };
            if !allowed {
                return Err(DomainError::validation(format!(
                    "Log source {} is off in the device policy.",
                    line.path.as_deref().unwrap_or(line.source.id())
                ))
                .with_field("lines"));
            }
        }
        let mut counts = LogsIngested {
            rejected,
            ..LogsIngested::default()
        };
        let Some(store) = &self.store else {
            counts.unshared = message.lines.len();
            return Ok(counts);
        };
        let now = self.clock.now();
        let offset = now.as_millisecond().saturating_sub(millis(message.sent));
        let shift = if offset.abs() > OFFSET_MS { offset } else { 0 };
        let effective = device.effective();
        let mut lines = Vec::with_capacity(message.lines.len());
        for line in message.lines {
            let minimum = match (line.source.field(), &line.path) {
                (Some(field), _) if effective.fields.contains(&field) => {
                    Some(effective.level(field))
                }
                (None, Some(path)) if logs::matches(path, &line.name) => {
                    effective.paths.get(path).copied()
                }
                _ => None,
            };
            if minimum.is_none_or(|minimum| line.level < minimum) {
                counts.unshared += 1;
                continue;
            }
            let key = match &line.path {
                Some(path) => LogKey::Path(path.clone()),
                None => LogKey::Source(line.source),
            };
            let oldest = now
                - SignedDuration::from_hours(
                    24 * i64::from(device.log_days(&key, self.config.days)),
                );
            match Timestamp::from_millisecond(millis(line.time).saturating_add(shift)).ok() {
                Some(time) if time <= now + AHEAD && time >= oldest => {
                    let mut stored = StoredLine {
                        // Never ahead of the hub, so a later sharing change covers it.
                        time: time.min(now),
                        device: device.id,
                        level: line.level,
                        source: line.source,
                        name: line.name,
                        path: line.path,
                        message: line.message,
                        extra: line.extra,
                    };
                    tags.tag(&mut stored);
                    lines.push(stored);
                }
                _ => counts.out_of_range += 1,
            }
        }
        counts.stored = lines.len();
        // The log says itself where lines are missing, beside the ones that did arrive.
        let missing = message.dropped.saturating_add(rejected as u64);
        if missing > 0
            && let Some(last) = lines.last().cloned()
        {
            lines.push(StoredLine {
                name: "headquarter".to_owned(),
                message: format!("Log lines missing from this device around here: {missing}"),
                extra: BTreeMap::new(),
                ..last
            });
        }
        if !lines.is_empty() {
            store.insert(&lines).await?;
        }
        Ok(counts)
    }

    /// A device's lines, newest first, from the sources its owner shares now; for its owner and
    /// administrators.
    pub async fn read(
        &self,
        caller: &Caller,
        id: Uuid,
        request: LogRequest,
    ) -> DomainResult<DeviceLogs> {
        let device = self.readable(caller, id).await?;
        let Some(store) = &self.store else {
            return Ok(DeviceLogs {
                status: LogStatus::Off,
                lines: Vec::new(),
            });
        };
        let mut keys = shared(&device);
        if let Some(source) = &request.source {
            let key = LogKey::parse(source).ok_or_else(|| {
                DomainError::validation(format!("{source} is not a log source."))
                    .with_field("source")
            })?;
            keys.retain(|shared| *shared == key);
        }
        if keys.is_empty() {
            return Ok(DeviceLogs {
                status: LogStatus::NotShared,
                lines: Vec::new(),
            });
        }
        let window = self.window(&request)?;
        let targets = targets(device.id, keys, &self.deletions.pending().await?);
        let lines = store.query(&window.query(targets, None)).await?;
        Ok(DeviceLogs {
            status: LogStatus::Collecting,
            lines,
        })
    }

    /// The lines of every device the caller may read, newest first, with how many matched over
    /// time: administrators read every device, others the ones they own. Only sources the
    /// owners share now count.
    pub async fn all(&self, caller: &Caller, wanted: HubLogRequest) -> DomainResult<HubLogs> {
        let window = self.window(&wanted.request)?;
        let step = step(window.from, window.to);
        let empty = |status| HubLogs {
            status,
            lines: Vec::new(),
            step,
            volume: BTreeMap::new(),
        };
        let Some(store) = &self.store else {
            return Ok(empty(LogStatus::Off));
        };
        let pending = self.deletions.pending().await?;
        let targets: Vec<LogTarget> = match wanted.device {
            Some(id) => vec![self.readable(caller, id).await?],
            None => self.all_readable(caller).await?,
        }
        .iter()
        .flat_map(|device| targets(device.id, shared(device), &pending))
        .collect();
        if targets.is_empty() {
            return Ok(empty(LogStatus::NotShared));
        }
        let app = wanted.app.map(|key| AppLines {
            key,
            container: None,
        });
        let query = window.query(targets, app);
        Ok(HubLogs {
            status: LogStatus::Collecting,
            lines: store.query(&query).await?,
            step,
            volume: store.volume(&query, step).await?,
        })
    }

    /// An app's container lines on the devices it runs on, newest first (#99): from each device
    /// whose owner shares Docker or Podman logs now. `devices` names each device and the app's
    /// lines there. The caller is checked by the apps, which only let administrators read these.
    pub async fn app(
        &self,
        devices: Vec<(Uuid, AppLines)>,
        request: LogRequest,
    ) -> DomainResult<DeviceLogs> {
        let empty = |status| DeviceLogs {
            status,
            lines: Vec::new(),
        };
        let Some(store) = &self.store else {
            return Ok(empty(LogStatus::Off));
        };
        if devices.is_empty() {
            return Ok(empty(LogStatus::NotLinked));
        }
        let window = self.window(&request)?;
        let mut status = LogStatus::SourceOff;
        let mut lines = Vec::new();
        let pending = self.deletions.pending().await?;
        for (id, app) in devices {
            let Some(device) = self.devices.get(id).await? else {
                continue;
            };
            let keys: Vec<LogKey> = shared(&device)
                .into_iter()
                .filter(|key| matches!(key, LogKey::Source(Source::Docker | Source::Podman)))
                .collect();
            if keys.is_empty() {
                let allowed = [Source::Docker, Source::Podman]
                    .iter()
                    .filter_map(|source| source.field())
                    .any(|field| device.device_policy.fields.contains(&field));
                if allowed && status == LogStatus::SourceOff {
                    status = LogStatus::NotShared;
                }
                continue;
            }
            status = LogStatus::Collecting;
            let targets = targets(id, keys, &pending);
            lines.extend(store.query(&window.query(targets, Some(app))).await?);
        }
        lines.sort_by_key(|line| std::cmp::Reverse(line.time));
        lines.truncate(window.limit as usize);
        Ok(DeviceLogs { status, lines })
    }

    /// The checked time range, level, search and limit of a read.
    fn window(&self, request: &LogRequest) -> DomainResult<Window> {
        let to = request.to.unwrap_or_else(|| self.clock.now());
        let from = request.from.unwrap_or(to - SignedDuration::from_hours(24));
        if from >= to {
            return Err(DomainError::validation("From must be before to.").with_field("from"));
        }
        if to.duration_since(from) > MAX_RANGE {
            return Err(DomainError::validation(format!(
                "From is at most {} days before to.",
                MAX_LOG_DAYS + 1
            ))
            .with_field("from"));
        }
        let limit = request.limit.unwrap_or(READ_LIMIT);
        if !(1..=MAX_READ_LIMIT).contains(&limit) {
            return Err(DomainError::validation(format!(
                "Limit must be between 1 and {MAX_READ_LIMIT}."
            ))
            .with_field("limit"));
        }
        let search = request
            .search
            .as_ref()
            .map(|search| search.trim().to_owned())
            .filter(|search| !search.is_empty());
        if search.as_ref().is_some_and(|search| search.len() > 256) {
            return Err(
                DomainError::validation("Search is at most 256 bytes.").with_field("search")
            );
        }
        Ok(Window {
            from,
            to,
            minimum: request.minimum.unwrap_or(Level::Debug),
            search,
            limit,
        })
    }

    /// Adds a log file pattern to a device; administrators only. It is shared at once when the
    /// administrator owns the device, and waits for the owner's choice otherwise (ADR-010:
    /// Personal data starts off on someone else's device). The agent still reads only files its
    /// own policy allows.
    pub async fn add_path(&self, caller: &Caller, id: Uuid, pattern: &str) -> DomainResult<Device> {
        let actor = administrator(caller)?;
        let device = self.changeable(id).await?;
        logs::pattern(pattern).map_err(|error| {
            DomainError::validation(format!("{pattern}: {error}.")).with_field("pattern")
        })?;
        if !device.platform.log_files() {
            return Err(DomainError::validation(
                "The agent reads no log files on this type of device.",
            )
            .with_field("pattern"));
        }
        if device.logs.paths.contains(pattern) {
            return Ok(device);
        }
        if device.logs.paths.len() >= MAX_PATHS {
            return Err(DomainError::business_rule(
                format!("A device has at most {MAX_PATHS} log paths."),
                "TOO_MANY_LOG_PATHS",
            ));
        }
        let mut next = device.clone();
        next.logs.paths.insert(pattern.to_owned());
        let shared = device.owned_by(caller);
        if shared {
            next.owner_policy
                .paths
                .insert(pattern.to_owned(), Level::default());
        }
        let audit = Audit::new(
            self.clock.now(),
            Some(actor),
            Some(id),
            AuditAction::LogPathAdded,
            json!({ "pattern": pattern, "shared": shared }),
        );
        self.save(next, &Forget::default(), audit).await
    }

    /// Removes a log file pattern and deletes its stored lines; administrators and the owner.
    pub async fn remove_path(
        &self,
        caller: &Caller,
        id: Uuid,
        pattern: &str,
    ) -> DomainResult<Device> {
        let device = self.changeable(id).await?;
        let actor = caller
            .id()
            .filter(|_| caller.reaches(Access::Administrator) || device.owned_by(caller))
            .ok_or_else(|| {
                DomainError::forbidden(
                    "Only administrators and the device's owner can remove log paths.",
                )
            })?;
        if !device.logs.paths.contains(pattern) {
            return Err(DomainError::not_found("Log path", pattern));
        }
        let mut next = device.clone();
        next.logs.paths.remove(pattern);
        next.owner_policy.paths.remove(pattern);
        let key = LogKey::Path(pattern.to_owned());
        next.logs.days.remove(&key);
        let forget = Forget {
            logs: BTreeSet::from([key]),
            ..Forget::default()
        };
        let audit = Audit::new(
            self.clock.now(),
            Some(actor),
            Some(id),
            AuditAction::LogPathRemoved,
            json!({ "pattern": pattern }),
        );
        self.save(next, &forget, audit).await
    }

    /// Starts the deletions sharing changes recorded and clears those the log store finished.
    /// Returns how many it started.
    pub async fn delete_pending(&self) -> DomainResult<usize> {
        let Some(store) = &self.store else {
            return Ok(0);
        };
        let pending = self.deletions.pending().await?;
        if pending.is_empty() {
            return Ok(0);
        }
        let running = store.running().await?;
        let mut started = 0;
        let mut failed = Ok(());
        for deletion in pending {
            match self.proceed(store.as_ref(), &running, deletion).await {
                Ok(true) => started += 1,
                Ok(false) => {}
                // The others still go; this one is tried again on the next run.
                Err(error) => failed = Err(error),
            }
        }
        failed.map(|()| started)
    }

    /// Starts one recorded deletion, or clears it once the store finished it. Returns whether it
    /// started one.
    async fn proceed(
        &self,
        store: &dyn LogStore,
        running: &BTreeSet<String>,
        deletion: Deletion,
    ) -> DomainResult<bool> {
        match &deletion.task {
            Some(task) if running.contains(task) => Ok(false),
            Some(_) => self.deletions.finished(deletion.id).await.map(|()| false),
            None => {
                // A source shared again since keeps what it sent after the change.
                let reshared = self
                    .devices
                    .get(deletion.device)
                    .await?
                    .is_some_and(|device| {
                        shared(&device)
                            .iter()
                            .any(|key| deletion.keys.contains(key))
                    });
                let task = store
                    .delete(&LogFilter {
                        before: reshared.then_some(deletion.at),
                        selectors: Some(vec![LogSelector {
                            device: deletion.device,
                            keys: deletion.keys,
                            name: None,
                            except: Vec::new(),
                        }]),
                    })
                    .await?;
                self.deletions.started(deletion.id, &task).await?;
                Ok(true)
            }
        }
    }

    /// Deletes lines past each source's retention: one deletion per distinct number of days in
    /// use (ADR-011). An app's `keep_days` overrides its device's retention for the app's lines
    /// (#46). Archived devices keep expiring. Returns how many deletions it started.
    pub async fn expire(&self, apps: &[AppRetention]) -> DomainResult<usize> {
        let Some(store) = &self.store else {
            return Ok(0);
        };
        let mut groups: BTreeMap<u16, Vec<LogSelector>> = BTreeMap::new();
        for archived in [false, true] {
            let mut offset = 0;
            loop {
                let page = self
                    .devices
                    .list(DeviceQuery {
                        owner: None,
                        archived,
                        page: PaginationOptions {
                            limit: PAGE,
                            offset,
                        },
                    })
                    .await?;
                let count = page.items.len();
                for device in page.items {
                    let overrides: Vec<&AppRetention> =
                        apps.iter().filter(|app| app.device == device.id).collect();
                    retention(&device, self.config.days, &overrides, &mut groups);
                }
                if count < PAGE as usize {
                    break;
                }
                offset += PAGE;
            }
        }
        let now = self.clock.now();
        let mut started = 0;
        let mut failed = Ok(());
        for (days, selectors) in groups {
            if days >= MAX_LOG_DAYS {
                continue;
            }
            let before = Some(now - SignedDuration::from_hours(24 * i64::from(days)));
            for selectors in selectors.chunks(SELECTORS) {
                let filter = LogFilter {
                    before,
                    selectors: Some(selectors.to_vec()),
                };
                match store.delete(&filter).await {
                    Ok(_) => started += 1,
                    // The other groups still expire.
                    Err(error) => failed = Err(error),
                }
            }
        }
        failed.map(|()| started)
    }

    /// Keeps the log store under the size cap: while it is over, the oldest lines of the device
    /// that takes the most space go, and Activity says so. As many hours go as hold what the
    /// store is over, counted in bytes, so that old lines of a few bytes cannot shield the rest.
    /// Returns whether it started a deletion.
    pub async fn cap(&self) -> DomainResult<bool> {
        let Some(store) = &self.store else {
            return Ok(false);
        };
        let previous = self
            .capping
            .lock()
            .map_err(|_| DomainError::internal("logs.cap.lock", "poisoned"))?
            .clone();
        if let Some(task) = previous
            && store.running().await?.contains(&task)
        {
            return Ok(false);
        }
        let excess = store.size().await?.saturating_sub(self.config.cap);
        if excess == 0 {
            return Ok(false);
        }
        let Some((disk, device)) = self.largest(store.as_ref()).await? else {
            return Ok(false);
        };
        let hours = store.hourly_bytes(device).await?;
        // The same share of the device's text as the excess is of what it takes on disk.
        let total: u64 = hours.values().sum();
        let share = u128::from(total) * u128::from(excess.min(disk));
        let target = share.div_ceil(u128::from(disk.max(1)));
        let mut freed = 0;
        let Some(hour) = hours.iter().find_map(|(hour, bytes)| {
            freed += u128::from(*bytes);
            (freed >= target).then_some(*hour)
        }) else {
            return Ok(false);
        };
        let now = self.clock.now();
        let before = hour + SignedDuration::from_hours(1);
        let task = store
            .delete(&LogFilter {
                before: Some(before),
                selectors: Some(vec![LogSelector {
                    device,
                    keys: Vec::new(),
                    name: None,
                    except: Vec::new(),
                }]),
            })
            .await?;
        if let Ok(mut capping) = self.capping.lock() {
            *capping = Some(task);
        }
        let audit = Audit::new(
            now,
            None,
            Some(device),
            AuditAction::LogsCapped,
            json!({ "before": before.to_string() }),
        )
        .hourly();
        self.devices.note(&audit).await?;
        Ok(true)
    }

    /// The device whose stored lines take the most space, and how much. Archived devices count
    /// too, since their lines stay until they expire.
    async fn largest(&self, store: &dyn LogStore) -> DomainResult<Option<(u64, Uuid)>> {
        let mut largest: Option<(u64, Uuid)> = None;
        for archived in [false, true] {
            let mut offset = 0;
            loop {
                let page = self
                    .devices
                    .list(DeviceQuery {
                        owner: None,
                        archived,
                        page: PaginationOptions {
                            limit: PAGE,
                            offset,
                        },
                    })
                    .await?;
                let count = page.items.len();
                for device in page.items {
                    let size = store.device_size(device.id).await?;
                    if size > largest.map_or(0, |(size, _)| size) {
                        largest = Some((size, device.id));
                    }
                }
                if count < PAGE as usize {
                    break;
                }
                offset += PAGE;
            }
        }
        Ok(largest)
    }

    async fn save(&self, next: Device, forget: &Forget, audit: Audit) -> DomainResult<Device> {
        let next = next.changed(audit.at);
        if !self.devices.share(&next, forget, &[audit]).await? {
            return Err(changed());
        }
        self.devices
            .get(next.id)
            .await?
            .ok_or_else(|| DomainError::not_found("Device", next.id.to_string()))
    }

    /// A device whose log paths may change: it exists and is not archived.
    async fn changeable(&self, id: Uuid) -> DomainResult<Device> {
        let device = self
            .devices
            .get(id)
            .await?
            .ok_or_else(|| DomainError::not_found("Device", id.to_string()))?;
        if device.state.archived() {
            return Err(DomainError::business_rule(
                "A rejected or revoked device shares nothing.",
                "DEVICE_STATE",
            ));
        }
        Ok(device)
    }

    /// The devices in use whose logs the caller may read.
    async fn all_readable(&self, caller: &Caller) -> DomainResult<Vec<Device>> {
        let owner = caller
            .id()
            .filter(|_| !caller.reaches(Access::Administrator));
        let mut devices = Vec::new();
        loop {
            let page = self
                .devices
                .list(DeviceQuery {
                    owner,
                    archived: false,
                    page: PaginationOptions {
                        limit: PAGE,
                        offset: u32::try_from(devices.len()).unwrap_or(u32::MAX),
                    },
                })
                .await?;
            let last = page.items.len() < PAGE as usize;
            devices.extend(page.items);
            if last {
                return Ok(devices);
            }
        }
    }

    /// The device when the caller may see its values: its owner or an administrator. Others who
    /// may see the device get 403; anyone else 404.
    async fn readable(&self, caller: &Caller, id: Uuid) -> DomainResult<Device> {
        let missing = || DomainError::not_found("Device", id.to_string());
        let device = self.devices.get(id).await?.ok_or_else(missing)?;
        if !device.visible_to(caller) {
            return Err(missing());
        }
        if !device.details_visible_to(caller) {
            return Err(DomainError::forbidden(
                "Only the device's owner and administrators can read its logs.",
            ));
        }
        Ok(device)
    }
}

/// The shortest of [`STEPS`] that cuts the range into at most [`MAX_STEPS`].
fn step(from: Timestamp, to: Timestamp) -> u32 {
    let seconds = to.as_second() - from.as_second();
    STEPS
        .into_iter()
        .find(|step| i64::from(*step) * MAX_STEPS >= seconds)
        .unwrap_or(STEPS[STEPS.len() - 1])
}

/// The log sources a device shares now: what the owner shares that its device policy allows.
fn shared(device: &Device) -> Vec<LogKey> {
    let effective = device.effective();
    effective
        .fields
        .iter()
        .filter_map(|field| Source::of(*field))
        .map(LogKey::Source)
        .chain(effective.paths.keys().cloned().map(LogKey::Path))
        .collect()
}

/// What a read of `keys` on a device looks at: a source whose deletion is still pending holds
/// only the lines from the change on, so that a new owner never sees the earlier one's.
fn targets(device: Uuid, keys: Vec<LogKey>, pending: &[Deletion]) -> Vec<LogTarget> {
    let mut groups: BTreeMap<Option<Timestamp>, Vec<LogKey>> = BTreeMap::new();
    for key in keys {
        let since = pending
            .iter()
            .filter(|deletion| deletion.device == device && deletion.keys.contains(&key))
            .map(|deletion| deletion.at)
            .max();
        groups.entry(since).or_default().push(key);
    }
    groups
        .into_iter()
        .map(|(since, keys)| LogTarget {
            device,
            keys,
            since,
        })
        .collect()
}

/// Adds a device's retention to `groups`: the lines of its apps with their own days under those
/// days, its sources with their own days under those days, and every other line of the device
/// under the hub default.
fn retention(
    device: &Device,
    default: u16,
    apps: &[&AppRetention],
    groups: &mut BTreeMap<u16, Vec<LogSelector>>,
) {
    let overrides: Vec<LogMatch> = apps.iter().map(|app| app.lines.clone()).collect();
    let mut chosen: BTreeMap<u16, Vec<LogKey>> = BTreeMap::new();
    for (key, days) in &device.logs.days {
        chosen.entry(*days).or_default().push(key.clone());
    }
    for (days, keys) in chosen {
        groups.entry(days).or_default().push(LogSelector {
            device: device.id,
            keys,
            name: None,
            except: overrides.clone(),
        });
    }
    groups.entry(default).or_default().push(LogSelector {
        device: device.id,
        keys: Vec::new(),
        name: None,
        except: device
            .logs
            .days
            .keys()
            .cloned()
            .map(LogMatch::from)
            .chain(overrides)
            .collect(),
    });
    for app in apps {
        groups.entry(app.days).or_default().push(LogSelector {
            device: device.id,
            keys: vec![app.lines.key.clone()],
            name: app.lines.name.clone(),
            except: Vec::new(),
        });
    }
}

/// The administrator's account id.
fn administrator(caller: &Caller) -> DomainResult<Uuid> {
    caller
        .id()
        .filter(|_| caller.reaches(Access::Administrator))
        .ok_or_else(|| DomainError::forbidden("Only administrators can add log paths."))
}

fn millis(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::{
        CapabilityId, DevicePolicy, FieldId, KeyHash, Line, Platform, Token,
    };

    use super::*;
    use crate::domains::devices::{DeviceService, Enroll, NewToken};
    use crate::domains::telemetry::{FieldChange, LogChange, SharingUpdate, TelemetryService};
    use crate::testing::{FixedClock, MemoryAccounts, MemoryDevices, MemoryHubKeys, MemoryLogs};

    struct Setup {
        logs: LogService,
        telemetry: TelemetryService,
        devices: DeviceService,
        repository: Arc<MemoryDevices>,
        store: Arc<MemoryLogs>,
        clock: Arc<FixedClock>,
        admin: Caller,
        owner: Caller,
    }

    fn account(level: Access) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    fn setup() -> Setup {
        let repository = Arc::new(MemoryDevices::default());
        let store = Arc::new(MemoryLogs::default());
        let clock = Arc::new(FixedClock::new());
        let keys = Arc::new(MemoryHubKeys::new(KeyHash([3; 32])));
        Setup {
            logs: LogService::new(
                repository.clone(),
                repository.clone(),
                Some(store.clone()),
                clock.clone(),
                LogConfig::default(),
            ),
            telemetry: TelemetryService::new(
                repository.clone(),
                repository.clone(),
                clock.clone(),
                45,
            ),
            devices: DeviceService::new(
                repository.clone(),
                Arc::new(MemoryAccounts::default()),
                clock.clone(),
                keys,
            ),
            repository,
            store,
            clock,
            admin: account(Access::Administrator),
            owner: account(Access::User),
        }
    }

    impl Setup {
        /// An active Linux server owned by `owner`, enrolled by an administrator, whose agent
        /// allows the journal, Docker logs and files under `/var/log/app/`.
        async fn device(&self) -> Device {
            let (token, _): (Token, _) = self
                .devices
                .create_token(
                    &self.admin,
                    NewToken {
                        name: Some("NAS".to_owned()),
                        platform: Some(Platform::Linux),
                        owner: self.owner.id(),
                        require_approval: Some(false),
                        ..NewToken::default()
                    },
                )
                .await
                .expect("token");
            self.devices
                .enroll(Enroll {
                    message: headquarter_protocol::Enroll {
                        token: token.id,
                        secret: token.secret,
                        platform: Platform::Linux,
                        hostname: "nas".to_owned(),
                        agent: "0.1.0".to_owned(),
                        supported: BTreeSet::from([CapabilityId::AgentUpdate]),
                        policy: DevicePolicy {
                            fields: BTreeSet::from([
                                FieldId::Hostname,
                                FieldId::Journal,
                                FieldId::DockerLogs,
                            ]),
                            paths: BTreeSet::from(["/var/log/app/*.log".to_owned()]),
                            ..Default::default()
                        },
                        sent: 0,
                    },
                    key: KeyHash({
                        let mut key = [0; 32];
                        key[..16].copy_from_slice(Uuid::now_v7().as_bytes());
                        key
                    }),
                    address: None,
                })
                .await
                .expect("enrolled")
        }

        async fn share(&self, device: &Device, fields: &[(FieldId, FieldChange)]) {
            self.telemetry
                .share(
                    &self.owner,
                    device.id,
                    SharingUpdate {
                        fields: fields
                            .iter()
                            .map(|(field, change)| (field.id().to_owned(), *change))
                            .collect(),
                        ..SharingUpdate::default()
                    },
                )
                .await
                .expect("shared");
        }

        async fn reload(&self, device: &Device) -> Device {
            self.repository
                .get(device.id)
                .await
                .expect("get")
                .expect("device")
        }

        fn sent(&self) -> u64 {
            u64::try_from(self.clock.now().as_millisecond()).expect("positive")
        }
    }

    fn on() -> FieldChange {
        FieldChange {
            shared: Some(true),
            ..FieldChange::default()
        }
    }

    fn line(time: u64, level: Level, source: Source, message: &str) -> Line {
        Line {
            time,
            level,
            source,
            name: "app".to_owned(),
            path: None,
            message: message.to_owned(),
            extra: BTreeMap::new(),
        }
    }

    fn file(time: u64, name: &str, path: &str) -> Line {
        Line {
            name: name.to_owned(),
            path: Some(path.to_owned()),
            ..line(time, Level::Info, Source::File, "file line")
        }
    }

    fn batch(lines: Vec<Line>, sent: u64) -> Logs {
        Logs {
            lines,
            dropped: 0,
            sent,
        }
    }

    #[tokio::test]
    async fn a_source_shared_again_shows_nothing_from_before_and_keeps_what_follows() {
        let setup = setup();
        let device = setup.device().await;
        setup.share(&device, &[(FieldId::Journal, on())]).await;
        let send = async |message: &str| {
            let device = setup.reload(&device).await;
            let line = line(setup.sent(), Level::Error, Source::Journal, message);
            setup
                .logs
                .ingest(
                    &device,
                    batch(vec![line], setup.sent()),
                    &AppTags::default(),
                )
                .await
                .expect("stored");
        };
        send("earlier").await;
        setup.clock.advance(SignedDuration::from_secs(60));
        let off = FieldChange {
            shared: Some(false),
            ..FieldChange::default()
        };
        setup.share(&device, &[(FieldId::Journal, off)]).await;
        setup.clock.advance(SignedDuration::from_secs(60));
        setup.share(&device, &[(FieldId::Journal, on())]).await;
        send("later").await;
        setup.clock.advance(SignedDuration::from_secs(1));

        // Before the deletion ran.
        let messages = async || -> Vec<String> {
            let request = LogRequest::default();
            let logs = setup.logs.read(&setup.owner, device.id, request).await;
            logs.expect("read")
                .lines
                .into_iter()
                .map(|line| line.message)
                .collect()
        };
        assert_eq!(messages().await, ["later"]);
        setup.logs.delete_pending().await.expect("started");
        setup.store.finish();
        let left: Vec<String> = setup.store.lines().into_iter().map(|l| l.message).collect();
        assert_eq!(left, ["later"]);
    }

    #[tokio::test]
    async fn stores_only_shared_sources_at_their_level() {
        let setup = setup();
        let device = setup.device().await;
        // Personal: an administrator enrolled it for someone else, so nothing is shared yet.
        let now = setup.sent();
        let counts = setup
            .logs
            .ingest(
                &device,
                batch(vec![line(now, Level::Error, Source::Journal, "a")], now),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        assert_eq!((counts.stored, counts.unshared), (0, 1));

        setup
            .share(
                &device,
                &[(
                    FieldId::Journal,
                    FieldChange {
                        log: LogChange {
                            minimum: Some(Level::Warning),
                            ..LogChange::default()
                        },
                        ..on()
                    },
                )],
            )
            .await;
        let device = setup.reload(&device).await;
        let counts = setup
            .logs
            .ingest(
                &device,
                batch(
                    vec![
                        line(now, Level::Info, Source::Journal, "quiet"),
                        line(now, Level::Error, Source::Journal, "loud"),
                        line(now, Level::Error, Source::Docker, "not shared"),
                    ],
                    now,
                ),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        assert_eq!((counts.stored, counts.unshared), (1, 2));
        let stored = setup.store.lines();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].message, "loud");

        // A bad line costs itself only, line breaks go, and the log says what is missing.
        let mut unnamed = line(now, Level::Error, Source::Journal, "nameless");
        unnamed.name = "x".repeat(300);
        let mut broken = line(now, Level::Error, Source::Journal, "one\ntwo");
        broken.extra.insert("app".to_owned(), "wiki".to_owned());
        let counts = setup
            .logs
            .ingest(
                &device,
                batch(vec![unnamed, broken], now),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        assert_eq!((counts.stored, counts.rejected), (1, 1));
        let stored = setup.store.lines();
        let added: Vec<_> = stored[1..]
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        assert_eq!(
            added,
            [
                "onetwo",
                "Log lines missing from this device around here: 1"
            ]
        );
        assert!(stored[1].extra.is_empty());
    }

    #[tokio::test]
    async fn refuses_sources_outside_the_device_policy() {
        let setup = setup();
        let device = setup.device().await;
        let now = setup.sent();
        let error = setup
            .logs
            .ingest(
                &device,
                batch(vec![line(now, Level::Info, Source::Podman, "x")], now),
                &AppTags::default(),
            )
            .await
            .expect_err("podman is off on the device");
        assert!(error.to_string().contains("podman"), "{error}");
        let error = setup
            .logs
            .ingest(
                &device,
                batch(vec![file(now, "/etc/shadow", "/etc/*")], now),
                &AppTags::default(),
            )
            .await
            .expect_err("file outside the device's patterns");
        assert!(error.to_string().contains("/etc/*"), "{error}");
    }

    #[tokio::test]
    async fn corrects_clock_offsets_and_drops_lines_out_of_range() {
        let setup = setup();
        let device = setup.device().await;
        setup.share(&device, &[(FieldId::Journal, on())]).await;
        let device = setup.reload(&device).await;
        let now = setup.sent();
        // The agent's clock runs an hour behind; its lines move forward by that hour.
        let behind = now - 3_600_000;
        let old = behind - 15 * 86_400_000;
        let counts = setup
            .logs
            .ingest(
                &device,
                batch(
                    vec![
                        line(behind, Level::Info, Source::Journal, "fresh"),
                        line(old, Level::Info, Source::Journal, "past retention"),
                    ],
                    behind,
                ),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        assert_eq!((counts.stored, counts.out_of_range), (1, 1));
        assert_eq!(setup.store.lines()[0].time, setup.clock.now());
    }

    #[tokio::test]
    async fn without_a_store_nothing_is_kept_and_reads_say_off() {
        let setup = setup();
        let device = setup.device().await;
        let logs = LogService::new(
            setup.repository.clone(),
            setup.repository.clone(),
            None,
            setup.clock.clone(),
            LogConfig::default(),
        );
        assert!(!logs.enabled());
        let now = setup.sent();
        let counts = logs
            .ingest(
                &device,
                batch(vec![line(now, Level::Info, Source::Journal, "x")], now),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        assert_eq!(counts.unshared, 1);
        let read = logs
            .read(&setup.owner, device.id, LogRequest::default())
            .await
            .expect("read");
        assert_eq!(read.status, LogStatus::Off);
    }

    #[test]
    fn cuts_a_range_into_at_most_sixty_steps() {
        let to = Timestamp::constant(1_797_552_000, 0);
        for (minutes, seconds) in [(2, 2), (60, 60), (24 * 60, 1_800), (90 * 24 * 60, 86_400)] {
            assert_eq!(step(to - SignedDuration::from_mins(minutes), to), seconds);
        }
    }

    #[test]
    fn refuses_ranges_no_source_keeps() {
        let logs = setup().logs;
        let to = Timestamp::constant(1_797_552_000, 0);
        let window = |from, to| {
            logs.window(&LogRequest {
                from: Some(from),
                to: Some(to),
                ..LogRequest::default()
            })
            .map(|window| window.from)
        };
        let days = |days: i64| to - SignedDuration::from_hours(24 * days);
        assert_eq!(window(days(90), to).expect("90 days"), days(90));
        assert!(window(days(92), to).is_err());
        assert!(window(Timestamp::MIN, Timestamp::MAX).is_err());
    }

    #[tokio::test]
    async fn reads_for_the_owner_and_administrators_only() {
        let setup = setup();
        let device = setup.device().await;
        let read = setup
            .logs
            .read(&setup.owner, device.id, LogRequest::default())
            .await
            .expect("read");
        assert_eq!(read.status, LogStatus::NotShared);

        setup.share(&device, &[(FieldId::Journal, on())]).await;
        let device = setup.reload(&device).await;
        let now = setup.sent();
        setup
            .logs
            .ingest(
                &device,
                batch(
                    vec![
                        line(now - 2, Level::Info, Source::Journal, "Disk full"),
                        line(now - 1, Level::Error, Source::Journal, "restart"),
                    ],
                    now,
                ),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        setup.clock.advance(SignedDuration::from_secs(1));
        for caller in [&setup.owner, &setup.admin] {
            let read = setup
                .logs
                .read(caller, device.id, LogRequest::default())
                .await
                .expect("read");
            assert_eq!(read.status, LogStatus::Collecting);
            assert_eq!(read.lines.len(), 2);
            assert_eq!(read.lines[0].message, "restart", "newest first");
        }
        for caller in [&setup.owner, &setup.admin] {
            let all = setup
                .logs
                .all(
                    caller,
                    HubLogRequest {
                        request: LogRequest {
                            from: Some(setup.clock.now() - SignedDuration::from_hours(1)),
                            limit: Some(1),
                            ..LogRequest::default()
                        },
                        ..HubLogRequest::default()
                    },
                )
                .await
                .expect("all");
            assert_eq!(all.lines.len(), 1);
            assert_eq!(all.step, 60);
            let counts = all.volume.values().fold((0, 0), |(info, error), counts| {
                (info + counts.info, error + counts.error)
            });
            assert_eq!(counts, (1, 1), "the volume counts past the limit");
        }
        for (request, status, lines) in [
            (
                HubLogRequest {
                    device: Some(device.id),
                    ..HubLogRequest::default()
                },
                LogStatus::Collecting,
                2,
            ),
            (
                HubLogRequest {
                    app: Some("media".to_owned()),
                    ..HubLogRequest::default()
                },
                LogStatus::Collecting,
                0,
            ),
        ] {
            let all = setup.logs.all(&setup.owner, request).await.expect("all");
            assert_eq!((all.status, all.lines.len()), (status, lines));
        }
        let nobody = setup
            .logs
            .all(&account(Access::Manager), HubLogRequest::default())
            .await
            .expect("all");
        assert_eq!(nobody.status, LogStatus::NotShared, "owns no device");
        let read = setup
            .logs
            .read(
                &setup.owner,
                device.id,
                LogRequest {
                    search: Some(" disk ".to_owned()),
                    ..LogRequest::default()
                },
            )
            .await
            .expect("read");
        assert_eq!(read.lines.len(), 1);
        let error = setup
            .logs
            .read(
                &setup.owner,
                device.id,
                LogRequest {
                    limit: Some(0),
                    ..LogRequest::default()
                },
            )
            .await
            .expect_err("limit");
        assert!(error.to_string().contains("Limit"), "{error}");
        let stranger = account(Access::User);
        assert!(
            setup
                .logs
                .read(&stranger, device.id, LogRequest::default())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn administrators_add_paths_and_owners_share_them() {
        let setup = setup();
        let device = setup.device().await;
        assert!(
            setup
                .logs
                .add_path(&setup.owner, device.id, "/var/log/app/*.log")
                .await
                .is_err(),
            "owners cannot add paths"
        );
        let error = setup
            .logs
            .add_path(&setup.admin, device.id, "var/log")
            .await
            .expect_err("relative");
        assert!(error.to_string().contains("var/log"), "{error}");
        let device = setup
            .logs
            .add_path(&setup.admin, device.id, "/var/log/app/*.log")
            .await
            .expect("added");
        assert!(device.logs.paths.contains("/var/log/app/*.log"));
        assert!(
            device.owner_policy.paths.is_empty(),
            "not shared on someone else's device"
        );

        setup
            .telemetry
            .share(
                &setup.owner,
                device.id,
                SharingUpdate {
                    paths: BTreeMap::from([(
                        "/var/log/app/*.log".to_owned(),
                        LogChange {
                            shared: Some(true),
                            ..LogChange::default()
                        },
                    )]),
                    ..SharingUpdate::default()
                },
            )
            .await
            .expect("shared");
        let device = setup.reload(&device).await;
        let now = setup.sent();
        let counts = setup
            .logs
            .ingest(
                &device,
                batch(
                    vec![file(now, "/var/log/app/web.log", "/var/log/app/*.log")],
                    now,
                ),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        assert_eq!(counts.stored, 1);

        let device = setup
            .logs
            .remove_path(&setup.owner, device.id, "/var/log/app/*.log")
            .await
            .expect("removed");
        assert!(device.logs.paths.is_empty());
        assert_eq!(setup.logs.delete_pending().await.expect("delete"), 1);
        setup.store.finish();
        assert!(setup.store.lines().is_empty());
        // The finished deletion is cleared on the next run.
        assert_eq!(setup.logs.delete_pending().await.expect("delete"), 0);
        assert!(
            setup
                .repository
                .pending()
                .await
                .expect("pending")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_owning_administrator_shares_a_new_path_at_once() {
        let setup = setup();
        let device = setup.device().await;
        let owner_admin = Caller::Account {
            id: setup.owner.id().expect("id"),
            level: Access::Administrator,
        };
        let device = setup
            .logs
            .add_path(&owner_admin, device.id, "/var/log/app/*.log")
            .await
            .expect("added");
        assert_eq!(
            device.owner_policy.paths.get("/var/log/app/*.log"),
            Some(&Level::Info)
        );
    }

    #[tokio::test]
    async fn turning_a_source_off_deletes_its_lines() {
        let setup = setup();
        let device = setup.device().await;
        setup.share(&device, &[(FieldId::Journal, on())]).await;
        let device = setup.reload(&device).await;
        let now = setup.sent();
        setup
            .logs
            .ingest(
                &device,
                batch(vec![line(now, Level::Info, Source::Journal, "x")], now),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        setup
            .share(
                &device,
                &[(
                    FieldId::Journal,
                    FieldChange {
                        shared: Some(false),
                        ..FieldChange::default()
                    },
                )],
            )
            .await;
        assert_eq!(setup.logs.delete_pending().await.expect("delete"), 1);
        setup.store.finish();
        assert!(setup.store.lines().is_empty());
    }

    #[tokio::test]
    async fn expires_by_each_sources_days() {
        let setup = setup();
        let device = setup.device().await;
        setup
            .share(
                &device,
                &[
                    (
                        FieldId::Journal,
                        FieldChange {
                            log: LogChange {
                                days: Some(3),
                                ..LogChange::default()
                            },
                            ..on()
                        },
                    ),
                    (FieldId::DockerLogs, on()),
                ],
            )
            .await;
        let device = setup.reload(&device).await;
        let now = setup.sent();
        let day = 86_400_000;
        setup
            .logs
            .ingest(
                &device,
                batch(
                    vec![
                        line(now - 5 * day, Level::Info, Source::Journal, "old journal"),
                        line(now - 5 * day, Level::Info, Source::Docker, "old docker"),
                        line(now, Level::Info, Source::Journal, "new journal"),
                    ],
                    now,
                ),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        // One group that cannot be deleted leaves the others to go.
        setup.store.fail_delete();
        assert!(setup.logs.expire(&[]).await.is_err());
        assert_eq!(setup.store.deletions().len(), 1);
        assert_eq!(setup.logs.expire(&[]).await.expect("expire"), 2);
        setup.store.finish();
        let left: Vec<String> = setup
            .store
            .lines()
            .into_iter()
            .map(|line| line.message)
            .collect();
        assert_eq!(left, ["old docker", "new journal"]);
    }

    #[tokio::test]
    async fn an_apps_keep_days_override_its_devices_retention() {
        let setup = setup();
        let device = setup.device().await;
        setup
            .share(
                &device,
                &[
                    (
                        FieldId::Journal,
                        FieldChange {
                            log: LogChange {
                                days: Some(3),
                                ..LogChange::default()
                            },
                            ..on()
                        },
                    ),
                    (FieldId::DockerLogs, on()),
                ],
            )
            .await;
        let device = setup.reload(&device).await;
        let now = setup.sent();
        let day = 86_400_000;
        let named = |source, name: &str, message: &str| Line {
            name: name.to_owned(),
            ..line(now - day, Level::Info, source, message)
        };
        setup
            .logs
            .ingest(
                &device,
                batch(
                    vec![
                        named(Source::Docker, "jellyfin", "jellyfin"),
                        named(Source::Docker, "other", "other container"),
                        named(Source::Journal, "backup.service", "backup"),
                        named(Source::Journal, "sshd.service", "sshd"),
                    ],
                    now,
                ),
                &AppTags::default(),
            )
            .await
            .expect("ingest");
        setup.clock.advance(SignedDuration::from_hours(24 * 4));
        let apps = [
            AppRetention {
                device: device.id,
                lines: LogMatch {
                    key: LogKey::Source(Source::Docker),
                    name: Some("jellyfin".to_owned()),
                },
                days: 2,
            },
            AppRetention {
                device: device.id,
                lines: LogMatch {
                    key: LogKey::Source(Source::Journal),
                    name: Some("backup.service".to_owned()),
                },
                days: 30,
            },
        ];
        setup.logs.expire(&apps).await.expect("expire");
        setup.store.finish();
        let left: Vec<String> = setup
            .store
            .lines()
            .into_iter()
            .map(|line| line.message)
            .collect();
        assert_eq!(left, ["other container", "backup"]);
    }

    #[tokio::test]
    async fn the_size_cap_takes_from_the_device_that_uses_most() {
        let setup = setup();
        let quiet = setup.device().await;
        let loud = setup.device().await;
        for device in [&quiet, &loud] {
            setup.share(device, &[(FieldId::Journal, on())]).await;
        }
        let (quiet, loud) = (setup.reload(&quiet).await, setup.reload(&loud).await);
        let now = setup.sent();
        let day = 86_400_000;
        let hour = 3_600_000;
        let journal = |time, message: &str| line(time, Level::Info, Source::Journal, message);
        let older = batch(vec![journal(now - 3 * day, "old")], now);
        let flood = batch(
            vec![
                journal(now - 2 * day, "a long line of the busy device"),
                journal(now - 2 * hour, "a long line of the busy device"),
                journal(now, "a long line of the busy device"),
            ],
            now,
        );
        for (device, lines) in [(&quiet, older), (&loud, flood)] {
            setup
                .logs
                .ingest(device, lines, &AppTags::default())
                .await
                .expect("ingest");
        }
        assert!(!setup.logs.cap().await.expect("cap"), "under the cap");
        setup.store.set_size(u64::MAX);
        assert!(setup.logs.cap().await.expect("cap"));
        assert!(
            !setup.logs.cap().await.expect("cap"),
            "waits for the running deletion"
        );
        setup.store.finish();
        // Over by far: everything of the busy device goes, today's flood with the old line.
        let left = setup.store.lines();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].device, quiet.id);
        let entries: Vec<_> = setup
            .repository
            .audit()
            .into_iter()
            .filter(|audit| audit.action == AuditAction::LogsCapped)
            .collect();
        assert_eq!(entries.len(), 1, "one entry for each device and hour");
        assert_eq!(entries[0].device, Some(loud.id));
    }
}
