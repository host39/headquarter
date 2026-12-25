//! Telemetry use cases ([ADR-008], [ADR-010], [ADR-011]): storing what agents report, showing it
//! to the owner and administrators, the owner's sharing choices, and the storage jobs.
//!
//! Users see the values of their own devices; administrators see shared values of every device
//! and "Hidden by owner" for the rest; managers see no values of other people's devices. Only the
//! owner changes what a device shares, and turning a field off deletes what the hub stored of it.
//!
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use crate::shared::time::utc_date;
use headquarter_protocol::limits::{MAX_INTERVAL, MIN_INTERVAL};
use headquarter_protocol::{CapabilityId, FieldId, Level, Sample, Source, Value};
use jiff::{SignedDuration, Timestamp, ToSpan};
use serde_json::json;
use uuid::Uuid;

use crate::domains::commands::withdraw;
use crate::domains::devices::services::changed;
use crate::domains::devices::{
    Audit, AuditAction, Device, DeviceRepository, History, LogKey, MAX_LOG_DAYS,
};
use crate::domains::telemetry::entities::{
    FieldState, Ingested, Overview, Point, Range, Reading, Series, SharedCapability, SharedField,
    Sharing, Status,
};
use crate::domains::telemetry::repositories::{Stored, TelemetryRepository};
use crate::ports::clock::Clock;
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::Caller;

/// How long raw samples are kept; charts of longer ranges read hourly rollups (ADR-011).
pub const RAW_WINDOW: SignedDuration = SignedDuration::from_hours(48);

/// Samples further ahead of the hub's clock are dropped (ADR-011, "Clock skew").
const AHEAD: SignedDuration = SignedDuration::from_mins(5);

/// A clock offset up to this many milliseconds is left alone (ADR-008).
const OFFSET_MS: i64 = 5_000;

/// Most mounts or sensors of one field that are kept as history; a field has at most this many
/// each hour, so a device adds a known number of rows.
pub const INSTANCES: usize = 64;

/// Tries to store a report before giving up on a device that keeps changing.
const ATTEMPTS: usize = 3;

/// Input of [`TelemetryService::share`]: changes by field id; `None` keeps a value.
#[derive(Clone, Debug, Default)]
pub struct SharingUpdate {
    pub fields: BTreeMap<String, FieldChange>,
    /// Seconds between reports.
    pub interval: Option<u32>,
    /// Write capabilities turned on or off, by id. Turning one off cancels its waiting commands.
    pub capabilities: BTreeMap<String, bool>,
    /// Ask Me Before Each Change.
    pub ask: Option<bool>,
    /// Changes to log file patterns administrators added, by pattern.
    pub paths: BTreeMap<String, LogChange>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FieldChange {
    pub shared: Option<bool>,
    pub history: Option<History>,
    /// Log sources only: the minimum level and the days lines are kept.
    pub log: LogChange,
}

/// A change to one log source or file pattern. Turning one off deletes its stored lines.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogChange {
    /// File patterns only; log sources are shared through [`FieldChange::shared`].
    pub shared: Option<bool>,
    pub minimum: Option<Level>,
    /// 1 to 90 days.
    pub days: Option<u16>,
}

#[derive(Clone)]
pub struct TelemetryService {
    devices: Arc<dyn DeviceRepository>,
    telemetry: Arc<dyn TelemetryRepository>,
    clock: Arc<dyn Clock>,
    /// Long poll wait in seconds, which sets the online window.
    wait: u32,
    /// Where the next rollup run starts: a minute before the last run began, or the whole raw
    /// window after a start (recomputing is idempotent).
    rolled: Arc<Mutex<Option<Timestamp>>>,
}

impl TelemetryService {
    pub fn new(
        devices: Arc<dyn DeviceRepository>,
        telemetry: Arc<dyn TelemetryRepository>,
        clock: Arc<dyn Clock>,
        wait: u32,
    ) -> Self {
        Self {
            devices,
            telemetry,
            clock,
            wait,
            rolled: Arc::default(),
        }
    }

    /// Whether the device made a request recently enough to count as online (ADR-008).
    pub fn online(&self, device: &Device) -> bool {
        device.online(self.clock.now(), self.wait)
    }

    /// The device's latest value of every catalog field, with each field's status.
    pub async fn overview(&self, caller: &Caller, id: Uuid) -> DomainResult<Overview> {
        let device = self.readable(caller, id).await?;
        let now = self.clock.now();
        let mut readings: BTreeMap<FieldId, Reading> = self
            .telemetry
            .readings(id)
            .await?
            .into_iter()
            .map(|reading| (reading.field, reading))
            .collect();
        let fields = FieldId::ALL
            .iter()
            .map(|&field| {
                let status = Status::of(&device, field);
                let reading = (status == Status::Shared)
                    .then(|| readings.remove(&field))
                    .flatten();
                FieldState {
                    field,
                    status,
                    history: device.history(field),
                    stale: reading
                        .as_ref()
                        .is_some_and(|reading| device.stale(reading.sampled_at, now)),
                    reading,
                }
            })
            .collect();
        Ok(Overview {
            online: device.online(now, self.wait),
            device,
            fields,
        })
    }

    /// The chart of one field over `range`, one series per instance.
    pub async fn history(
        &self,
        caller: &Caller,
        id: Uuid,
        field: &str,
        range: Range,
    ) -> DomainResult<Vec<Series>> {
        let device = self.readable(caller, id).await?;
        let field = FieldId::parse(field).ok_or_else(|| DomainError::not_found("Field", field))?;
        if !field.field().history {
            return Err(DomainError::business_rule(
                format!("{field} keeps its latest value only."),
                "NO_HISTORY",
            ));
        }
        if Status::of(&device, field) != Status::Shared {
            return Err(DomainError::business_rule(
                format!("{field} is not shared from this device."),
                "FIELD_NOT_SHARED",
            ));
        }
        let kept = device.history(field);
        if kept.days() < range.days() {
            return Err(DomainError::business_rule(
                format!(
                    "{field} keeps {} days of history on this device.",
                    kept.days()
                ),
                "HISTORY_TOO_SHORT",
            )
            .with_field("range"));
        }
        let from = self.clock.now() - range.duration();
        match range.bucket_hours() {
            None => self.telemetry.raw(id, field, from).await,
            Some(hours) => self.telemetry.rollups(id, field, from, hours).await,
        }
    }

    /// What the device shares, for its owner and administrators.
    pub async fn sharing(&self, caller: &Caller, id: Uuid) -> DomainResult<Sharing> {
        let device = self.readable(caller, id).await?;
        Ok(sharing(device, caller))
    }

    /// Changes what the device shares; for its owner only. Turning a field off, or setting it to
    /// keep its latest value only, deletes what the hub stored of it.
    pub async fn share(
        &self,
        caller: &Caller,
        id: Uuid,
        update: SharingUpdate,
    ) -> DomainResult<Sharing> {
        let device = self.readable(caller, id).await?;
        let Some(actor) = caller.id().filter(|_| device.owned_by(caller)) else {
            return Err(DomainError::forbidden(
                "Only the device's owner can change what it shares.",
            ));
        };
        if device.state.archived() {
            return Err(DomainError::business_rule(
                "A rejected or revoked device shares nothing.",
                "DEVICE_STATE",
            ));
        }
        let next = apply(&device, update)?;
        if next.owner_policy == device.owner_policy
            && next.history == device.history
            && next.logs == device.logs
            && next.interval == device.interval
            && next.ask == device.ask
        {
            return Ok(sharing(device, caller));
        }
        let forget = device.forget(&next);
        let now = self.clock.now();
        let audit = Audit::new(
            now,
            Some(actor),
            Some(device.id),
            AuditAction::SharingChanged,
            changes(&device, &next),
        );
        let next = next.changed(now);
        if !self.devices.share(&next, &forget, &[audit]).await? {
            return Err(changed());
        }
        let stored = self
            .devices
            .get(id)
            .await?
            .ok_or_else(|| DomainError::not_found("Device", id.to_string()))?;
        withdraw(self.devices.as_ref(), &stored, now).await?;
        Ok(sharing(stored, caller))
    }

    /// Stores what an active device reported, after the agent service checked it. `sent` is the
    /// agent's clock when it sent the report: sample times move by the clock offset when it is
    /// over 5 seconds. Samples more than 5 minutes ahead or older than the raw window are dropped.
    pub async fn ingest(
        &self,
        device: Device,
        samples: Vec<Sample>,
        sent: u64,
    ) -> DomainResult<Ingested> {
        let now = self.clock.now();
        let offset = now.as_millisecond().saturating_sub(millis(sent));
        let shift = if offset.abs() > OFFSET_MS { offset } else { 0 };
        let mut counts = Ingested::default();
        let mut kept = Vec::with_capacity(samples.len());
        for sample in samples {
            match Timestamp::from_millisecond(millis(sample.time).saturating_add(shift)).ok() {
                Some(time) if time > now + AHEAD => counts.future += 1,
                Some(time) if time >= now - RAW_WINDOW => kept.push((time, sample.values)),
                _ => counts.late += 1,
            }
        }
        if kept.is_empty() {
            return Ok(counts);
        }
        kept.sort_by_key(|(time, _)| *time);
        let mut device = device;
        let key = device.key;
        for _ in 0..ATTEMPTS {
            let (readings, points) = split(&device, &kept, now);
            if readings.is_empty() {
                return Ok(counts);
            }
            match self.telemetry.store(&device, &readings, &points).await? {
                Stored::Stored => {
                    counts.readings = readings.len();
                    counts.points = points.len();
                    return Ok(counts);
                }
                Stored::Changed => {
                    device = self
                        .devices
                        .get(device.id)
                        .await?
                        .filter(|device| !device.state.archived())
                        .ok_or_else(|| {
                            DomainError::forbidden("This device was rejected or revoked.")
                        })?;
                    // The record moved on to another key: these samples are not its own.
                    if device.key != key {
                        return Err(changed());
                    }
                }
            }
        }
        Err(changed())
    }

    /// Creates the raw sample partitions from two days back to two days ahead. Runs at start, so
    /// a report after downtime finds its days.
    pub async fn prepare(&self) -> DomainResult<()> {
        let today = utc_date(self.clock.now());
        self.telemetry
            .prepare(today - 2.days(), today + 2.days())
            .await
    }

    /// Creates the next days' partitions and recomputes the rollups of every hour that received
    /// samples since the last run. Returns how many rollups it wrote.
    pub async fn roll_up(&self) -> DomainResult<u64> {
        let now = self.clock.now();
        let today = utc_date(now);
        self.telemetry.prepare(today, today + 2.days()).await?;
        let since = self
            .rolled
            .lock()
            .map_err(|_| DomainError::internal("telemetry.roll-up.lock", "poisoned"))?
            .unwrap_or(now - RAW_WINDOW);
        let written = self.telemetry.roll_up(since).await?;
        if let Ok(mut rolled) = self.rolled.lock() {
            *rolled = Some(now - SignedDuration::from_mins(1));
        }
        Ok(written)
    }

    /// Drops raw sample partitions past the raw window and rollups past each field's history.
    /// Returns the partitions and rollups removed.
    pub async fn expire(&self) -> DomainResult<(u64, u64)> {
        let now = self.clock.now();
        let partitions = self
            .telemetry
            .drop_before(utc_date(now - RAW_WINDOW))
            .await?;
        let rollups = self.telemetry.expire(now).await?;
        Ok((partitions, rollups))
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
                "Only the device's owner and administrators can see what it reports.",
            ));
        }
        Ok(device)
    }
}

/// The sharing view of `device` for `caller`.
fn sharing(device: Device, caller: &Caller) -> Sharing {
    let fields = FieldId::ALL
        .iter()
        .map(|&id| {
            let field = id.field();
            SharedField {
                field: id,
                category: field.category,
                class: field.class,
                supported: field.supports(device.platform),
                available: !device.device_policy.unavailable.contains(&id),
                allowed: device.device_policy.fields.contains(&id),
                shared: device.owner_policy.fields.contains(&id),
                keeps_history: field.history,
                history: device.history(id),
            }
        })
        .collect();
    let read_only = device.read_only || device.device_policy.read_only;
    let capabilities = CapabilityId::ALL
        .iter()
        .map(|&capability| SharedCapability {
            capability,
            supported: capability.supports(device.platform)
                && device.supported.contains(&capability),
            allowed: !read_only && device.device_policy.capabilities.contains(&capability),
            on: device.owner_policy.capabilities.contains(&capability),
        })
        .collect();
    Sharing {
        editable: device.owned_by(caller),
        device,
        fields,
        capabilities,
    }
}

/// `device` with `update` applied, after checking every change.
fn apply(device: &Device, update: SharingUpdate) -> DomainResult<Device> {
    let mut next = device.clone();
    for (id, change) in update.fields {
        let field = FieldId::parse(&id).ok_or_else(|| {
            DomainError::validation(format!("{id} is not a field.")).with_field("fields")
        })?;
        if let Some(shared) = change.shared {
            if shared {
                match Status::of(device, field) {
                    Status::NotSupported | Status::Unavailable => {
                        return Err(DomainError::validation(format!(
                            "{field} is not available on this device."
                        ))
                        .with_field("fields"));
                    }
                    Status::DeviceOff => {
                        return Err(DomainError::business_rule(
                            format!(
                                "{field} is off on this device. Allow it in the agent's configuration first."
                            ),
                            "FIELD_OFF_ON_DEVICE",
                        ));
                    }
                    Status::OwnerOff | Status::Shared => {
                        next.owner_policy.fields.insert(field);
                    }
                }
            } else {
                next.owner_policy.fields.remove(&field);
            }
        }
        if change.log.minimum.is_some() || change.log.days.is_some() || change.log.shared.is_some()
        {
            let Some(source) = Source::of(field) else {
                return Err(
                    DomainError::validation(format!("{field} is not a log source."))
                        .with_field("fields"),
                );
            };
            if change.log.shared.is_some() {
                return Err(DomainError::validation(format!(
                    "Share {field} with shared, not log.shared."
                ))
                .with_field("fields"));
            }
            log(&mut next, LogKey::Source(source), change.log)?;
        }
        if let Some(history) = change.history {
            if history == History::Latest {
                next.history.remove(&field);
            } else if field.field().history && field.field().supports(device.platform) {
                next.history.insert(field, history);
            } else {
                return Err(DomainError::validation(format!(
                    "{field} keeps its latest value only."
                ))
                .with_field("fields"));
            }
        }
    }
    for (id, on) in update.capabilities {
        let capability = CapabilityId::parse(&id).ok_or_else(|| {
            DomainError::validation(format!("{id} is not a capability.")).with_field("capabilities")
        })?;
        if !on {
            next.owner_policy.capabilities.remove(&capability);
            continue;
        }
        if !capability.supports(device.platform) || !device.supported.contains(&capability) {
            return Err(DomainError::validation(format!(
                "{capability} is not supported on this device."
            ))
            .with_field("capabilities"));
        }
        if device.read_only || device.device_policy.read_only {
            return Err(DomainError::business_rule(
                "This device is Read Only, so it takes no changes.",
                "READ_ONLY",
            ));
        }
        if !device.device_policy.capabilities.contains(&capability) {
            return Err(DomainError::business_rule(
                format!(
                    "{capability} is off on this device. Allow it in the agent's configuration first."
                ),
                "CAPABILITY_OFF_ON_DEVICE",
            ));
        }
        next.owner_policy.capabilities.insert(capability);
    }
    for (pattern, change) in update.paths {
        if !device.logs.paths.contains(&pattern) {
            return Err(DomainError::validation(format!(
                "{pattern} is not a log path of this device. An administrator adds it first."
            ))
            .with_field("paths"));
        }
        match change.shared {
            Some(true) => {
                if !device.device_policy.allows(&pattern) {
                    return Err(DomainError::business_rule(
                        format!(
                            "{pattern} is off on this device. Allow it in the agent's configuration first."
                        ),
                        "PATH_OFF_ON_DEVICE",
                    ));
                }
                next.owner_policy.paths.entry(pattern.clone()).or_default();
            }
            Some(false) => {
                next.owner_policy.paths.remove(&pattern);
            }
            None => {}
        }
        log(&mut next, LogKey::Path(pattern), change)?;
    }
    if let Some(ask) = update.ask {
        next.ask = ask;
    }
    if let Some(interval) = update.interval {
        if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval) {
            return Err(DomainError::validation(format!(
                "The report interval must be between {MIN_INTERVAL} and {MAX_INTERVAL} seconds."
            ))
            .with_field("interval"));
        }
        next.interval = interval;
    }
    Ok(next)
}

/// Applies the level and the days of `change` to one log source of `next`.
fn log(next: &mut Device, key: LogKey, change: LogChange) -> DomainResult<()> {
    if let Some(days) = change.days {
        if !(1..=MAX_LOG_DAYS).contains(&days) {
            return Err(DomainError::validation(format!(
                "Logs are kept 1 to {MAX_LOG_DAYS} days."
            ))
            .with_field("days"));
        }
        next.logs.days.insert(key.clone(), days);
    }
    if let Some(minimum) = change.minimum {
        match &key {
            LogKey::Source(source) => {
                if let Some(field) = source.field() {
                    if minimum == Level::default() {
                        next.owner_policy.levels.remove(&field);
                    } else {
                        next.owner_policy.levels.insert(field, minimum);
                    }
                }
            }
            LogKey::Path(path) => {
                if let Some(level) = next.owner_policy.paths.get_mut(path) {
                    *level = minimum;
                } else {
                    return Err(DomainError::validation(format!(
                        "Share {path} before choosing its level."
                    ))
                    .with_field("paths"));
                }
            }
        }
    }
    Ok(())
}

/// The audit details of a sharing change: what was shared, unshared, history and interval.
fn changes(before: &Device, after: &Device) -> serde_json::Value {
    let ids = |fields: BTreeSet<&FieldId>| fields.iter().map(|id| id.id()).collect::<Vec<_>>();
    let capabilities = |capabilities: BTreeSet<&CapabilityId>| {
        capabilities.iter().map(|id| id.id()).collect::<Vec<_>>()
    };
    let history: BTreeMap<&str, serde_json::Value> = FieldId::ALL
        .iter()
        .filter(|id| before.history(**id) != after.history(**id))
        .map(|id| {
            (
                id.id(),
                json!({ "from": before.history(*id).days(), "to": after.history(*id).days() }),
            )
        })
        .collect();
    json!({
        "shared": ids(after.owner_policy.fields.difference(&before.owner_policy.fields).collect()),
        "unshared": ids(before.owner_policy.fields.difference(&after.owner_policy.fields).collect()),
        "historyDays": history,
        "interval": { "from": before.interval, "to": after.interval },
        "enabled": capabilities(after.owner_policy.capabilities.difference(&before.owner_policy.capabilities).collect()),
        "disabled": capabilities(before.owner_policy.capabilities.difference(&after.owner_policy.capabilities).collect()),
        "ask": { "from": before.ask, "to": after.ask },
        "logLevels": { "from": &before.owner_policy.levels, "to": &after.owner_policy.levels },
        "logPaths": { "from": &before.owner_policy.paths, "to": &after.owner_policy.paths },
        "logDays": {
            "from": days(before),
            "to": days(after),
        },
    })
}

/// Days kept per log source, by field id or pattern.
fn days(device: &Device) -> BTreeMap<&str, u16> {
    device
        .logs
        .days
        .iter()
        .map(|(key, days)| (key.id(), *days))
        .collect()
}

/// The readings and raw samples of `samples` (oldest first) that `device` shares.
fn split(
    device: &Device,
    samples: &[(Timestamp, BTreeMap<FieldId, Value>)],
    now: Timestamp,
) -> (Vec<Reading>, Vec<Point>) {
    let shared = device.effective().fields;
    let mut taken: BTreeSet<(FieldId, i64)> = BTreeSet::new();
    let mut latest: BTreeMap<FieldId, Reading> = BTreeMap::new();
    let mut points = Vec::new();
    for (time, values) in samples {
        for (field, value) in values.iter().filter(|(field, _)| shared.contains(field)) {
            let minute = time.as_second().div_euclid(60);
            if device.history(*field) != History::Latest && taken.insert((*field, minute)) {
                let time = &Timestamp::constant(minute * 60, 0);
                match value {
                    Value::Number(number) => points.push(Point {
                        field: *field,
                        instance: String::new(),
                        time: *time,
                        value: *number,
                    }),
                    Value::Gauges(gauges) => {
                        let gauges = gauges.iter().take(INSTANCES);
                        points.extend(gauges.map(|(instance, number)| Point {
                            field: *field,
                            instance: instance.clone(),
                            time: *time,
                            value: *number,
                        }));
                    }
                    Value::Text(_) | Value::List(_) | Value::Records(_) => {}
                }
            }
            latest.insert(
                *field,
                Reading {
                    field: *field,
                    value: value.clone(),
                    sampled_at: *time,
                    received_at: now,
                },
            );
        }
    }
    (latest.into_values().collect(), points)
}

fn millis(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::{CapabilityId, DevicePolicy, KeyHash, Platform, Token};

    use super::*;
    use crate::domains::devices::{DeviceService, DeviceUpdate, Enroll, NewToken};
    use crate::shared::types::Level;
    use crate::testing::{FixedClock, MemoryAccounts, MemoryDevices, MemoryHubKeys};

    struct Setup {
        telemetry: TelemetryService,
        devices: DeviceService,
        repository: Arc<MemoryDevices>,
        clock: Arc<FixedClock>,
        admin: Caller,
        owner: Caller,
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    fn setup() -> Setup {
        let repository = Arc::new(MemoryDevices::default());
        let clock = Arc::new(FixedClock::new());
        let keys = Arc::new(MemoryHubKeys::new(KeyHash([3; 32])));
        Setup {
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
            clock,
            admin: account(Level::Administrator),
            owner: account(Level::User),
        }
    }

    impl Setup {
        /// An active Linux server owned by `owner`, enrolled by an administrator, so Personal
        /// fields such as `containers.list` start unshared. `health.memory` is off on the device.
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
                            read_only: false,
                            unavailable: BTreeSet::from([FieldId::Battery]),
                            fields: BTreeSet::from([
                                FieldId::Hostname,
                                FieldId::Cpu,
                                FieldId::Disk,
                                FieldId::Dns,
                                FieldId::Containers,
                            ]),
                            capabilities: BTreeSet::new(),
                            ..Default::default()
                        },
                        sent: 0,
                    },
                    key: KeyHash([1; 32]),
                    address: None,
                })
                .await
                .expect("enrolled")
        }

        fn millis(&self, ago: SignedDuration) -> u64 {
            u64::try_from((self.clock.now() - ago).as_millisecond()).expect("positive")
        }

        fn sample(&self, ago: SignedDuration, cpu: f64) -> Sample {
            Sample {
                time: self.millis(ago),
                values: BTreeMap::from([
                    (FieldId::Cpu, Value::Number(cpu)),
                    (FieldId::Hostname, Value::Text("nas".to_owned())),
                    (
                        FieldId::Disk,
                        Value::Gauges(BTreeMap::from([
                            ("/".to_owned(), 40.0),
                            ("/data".to_owned(), 70.0),
                        ])),
                    ),
                    (FieldId::Dns, Value::List(vec!["10.0.0.1".to_owned()])),
                ]),
            }
        }

        async fn ingest(&self, device: &Device, samples: Vec<Sample>) -> Ingested {
            let sent = self.millis(SignedDuration::ZERO);
            self.telemetry
                .ingest(device.clone(), samples, sent)
                .await
                .expect("stored")
        }

        async fn share(
            &self,
            caller: &Caller,
            device: &Device,
            update: SharingUpdate,
        ) -> DomainResult<Sharing> {
            self.telemetry.share(caller, device.id, update).await
        }
    }

    fn change(id: FieldId, shared: Option<bool>, history: Option<History>) -> SharingUpdate {
        SharingUpdate {
            fields: BTreeMap::from([(
                id.id().to_owned(),
                FieldChange {
                    shared,
                    history,
                    ..Default::default()
                },
            )]),
            ..SharingUpdate::default()
        }
    }

    #[tokio::test]
    async fn stores_the_latest_values_and_raw_samples_of_shared_fields() {
        let setup = setup();
        let device = setup.device().await;
        let counts = setup
            .ingest(
                &device,
                vec![
                    setup.sample(SignedDuration::from_mins(30), 10.0),
                    setup.sample(SignedDuration::from_mins(15), 20.0),
                    setup.sample(SignedDuration::from_hours(49), 5.0),
                    setup.sample(-SignedDuration::from_mins(10), 99.0),
                ],
            )
            .await;
        assert_eq!((counts.late, counts.future), (1, 1));
        let readings = setup.repository.readings(device.id);
        assert_eq!(readings[&FieldId::Cpu].value, Value::Number(20.0));
        assert_eq!(
            readings[&FieldId::Cpu].sampled_at,
            setup.clock.now() - SignedDuration::from_mins(15)
        );
        assert!(readings.contains_key(&FieldId::Dns));
        // Gauges keep one series per instance; text and lists keep no history.
        let points = setup.repository.points(device.id);
        assert_eq!(points.len(), 6);
        assert!(points.iter().any(|point| point.instance == "/data"));
        assert!(points.iter().all(|point| point.field != FieldId::Dns));
    }

    #[tokio::test]
    async fn moves_samples_by_a_large_clock_offset() {
        let setup = setup();
        let device = setup.device().await;
        // The agent's clock is an hour behind.
        let behind = SignedDuration::from_hours(1);
        let sample = setup.sample(behind + SignedDuration::from_mins(1), 10.0);
        setup
            .telemetry
            .ingest(device.clone(), vec![sample], setup.millis(behind))
            .await
            .expect("stored");
        let readings = setup.repository.readings(device.id);
        assert_eq!(
            readings[&FieldId::Cpu].sampled_at,
            setup.clock.now() - SignedDuration::from_mins(1)
        );
    }

    #[tokio::test]
    async fn shows_values_to_the_owner_and_hides_unshared_fields() {
        let setup = setup();
        let device = setup.device().await;
        setup
            .ingest(
                &device,
                vec![setup.sample(SignedDuration::from_mins(1), 10.0)],
            )
            .await;
        let overview = setup
            .telemetry
            .overview(&setup.owner, device.id)
            .await
            .expect("owner");
        assert!(overview.online);
        let state = |field: FieldId| {
            overview
                .fields
                .iter()
                .find(|state| state.field == field)
                .expect("listed")
                .clone()
        };
        assert_eq!(state(FieldId::Cpu).status, Status::Shared);
        assert!(state(FieldId::Cpu).reading.is_some());
        assert_eq!(state(FieldId::Cpu).history, History::Month);
        assert_eq!(state(FieldId::Containers).status, Status::OwnerOff);
        assert_eq!(state(FieldId::Memory).status, Status::DeviceOff);
        assert_eq!(state(FieldId::Hosts).status, Status::NotSupported);
        assert_eq!(state(FieldId::Battery).status, Status::Unavailable);
        // Shared and never reported: no value, not stale.
        assert!(state(FieldId::Load).reading.is_none());

        setup.clock.advance(SignedDuration::from_mins(31));
        let later = setup
            .telemetry
            .overview(&setup.admin, device.id)
            .await
            .expect("administrator");
        assert!(!later.online);
        let cpu = later
            .fields
            .iter()
            .find(|state| state.field == FieldId::Cpu);
        assert!(cpu.expect("listed").stale);

        let (manager, stranger) = (account(Level::Manager), account(Level::User));
        let refused = setup.telemetry.overview(&manager, device.id).await;
        assert_eq!(refused.expect_err("no values").code(), "FORBIDDEN");
        let hidden = setup.telemetry.overview(&stranger, device.id).await;
        assert_eq!(hidden.expect_err("hidden").code(), "ENTITY_NOT_FOUND");
    }

    #[tokio::test]
    async fn only_the_owner_changes_sharing() {
        let setup = setup();
        let device = setup.device().await;
        let update = || change(FieldId::Containers, Some(true), None);
        let error = setup.share(&setup.admin, &device, update()).await;
        assert_eq!(error.expect_err("administrator").code(), "FORBIDDEN");
        let sharing = setup
            .share(&setup.owner, &device, update())
            .await
            .expect("owner");
        assert!(sharing.editable);
        let stored = setup.repository.device(device.id);
        assert!(stored.owner_policy.fields.contains(&FieldId::Containers));
        assert_eq!(stored.settings, device.settings + 1);
        assert_eq!(
            setup.repository.audit().last().expect("audited").action,
            AuditAction::SharingChanged
        );
        // Nothing changed: no new settings version.
        setup
            .share(&setup.owner, &stored, update())
            .await
            .expect("owner");
        assert_eq!(setup.repository.device(device.id).settings, stored.settings);
        let viewed = setup.telemetry.sharing(&setup.admin, device.id).await;
        assert!(!viewed.expect("administrator").editable);
    }

    #[tokio::test]
    async fn turning_a_field_off_deletes_what_was_stored() {
        let setup = setup();
        let device = setup.device().await;
        setup
            .ingest(
                &device,
                vec![setup.sample(SignedDuration::from_mins(1), 10.0)],
            )
            .await;
        setup
            .share(
                &setup.owner,
                &device,
                change(FieldId::Cpu, Some(false), None),
            )
            .await
            .expect("unshared");
        assert!(
            !setup
                .repository
                .readings(device.id)
                .contains_key(&FieldId::Cpu)
        );
        let points = setup.repository.points(device.id);
        assert!(points.iter().all(|point| point.field != FieldId::Cpu));
        assert!(!points.is_empty());

        // Latest Only keeps the value and deletes the history.
        let device = setup.repository.device(device.id);
        setup
            .share(
                &setup.owner,
                &device,
                change(FieldId::Disk, None, Some(History::Latest)),
            )
            .await
            .expect("latest only");
        assert!(
            setup
                .repository
                .readings(device.id)
                .contains_key(&FieldId::Disk)
        );
        assert!(setup.repository.points(device.id).is_empty());

        // A report from before the change is filtered by the stored sharing.
        setup
            .ingest(&device, vec![setup.sample(SignedDuration::ZERO, 30.0)])
            .await;
        assert!(
            !setup
                .repository
                .readings(device.id)
                .contains_key(&FieldId::Cpu)
        );
        assert!(setup.repository.points(device.id).is_empty());
    }

    #[tokio::test]
    async fn checks_sharing_changes() {
        let setup = setup();
        let device = setup.device().await;
        let off = setup
            .share(
                &setup.owner,
                &device,
                change(FieldId::Memory, Some(true), None),
            )
            .await;
        assert_eq!(off.expect_err("device off").code(), "FIELD_OFF_ON_DEVICE");
        let router = setup
            .share(
                &setup.owner,
                &device,
                change(FieldId::Hosts, Some(true), None),
            )
            .await;
        assert_eq!(router.expect_err("linux").code(), "VALIDATION_ERROR");
        let battery = setup
            .share(
                &setup.owner,
                &device,
                change(FieldId::Battery, Some(true), None),
            )
            .await;
        assert_eq!(battery.expect_err("no battery").code(), "VALIDATION_ERROR");
        let text = setup
            .share(
                &setup.owner,
                &device,
                change(FieldId::Dns, None, Some(History::Week)),
            )
            .await;
        assert_eq!(text.expect_err("no history").code(), "VALIDATION_ERROR");
        let unknown = SharingUpdate {
            fields: BTreeMap::from([("calls.log".to_owned(), FieldChange::default())]),
            ..SharingUpdate::default()
        };
        assert!(setup.share(&setup.owner, &device, unknown).await.is_err());
        let fast = SharingUpdate {
            interval: Some(10),
            ..SharingUpdate::default()
        };
        assert!(setup.share(&setup.owner, &device, fast).await.is_err());
        let hourly = SharingUpdate {
            interval: Some(3600),
            ..SharingUpdate::default()
        };
        setup
            .share(&setup.owner, &device, hourly)
            .await
            .expect("hourly");
        let stored = setup.repository.device(device.id);
        assert_eq!(stored.wire_settings(vec![], 45, true).interval, 3600);
    }

    #[tokio::test]
    async fn charts_raw_samples_and_rollups_within_the_history() {
        let setup = setup();
        let device = setup.device().await;
        setup
            .ingest(
                &device,
                vec![
                    setup.sample(SignedDuration::from_mins(50), 10.0),
                    setup.sample(SignedDuration::from_mins(20), 30.0),
                ],
            )
            .await;
        let history = |field: &'static str, range: Range| {
            let caller = setup.owner;
            let telemetry = setup.telemetry.clone();
            async move { telemetry.history(&caller, device.id, field, range).await }
        };
        let raw = history("health.cpu", Range::Day).await.expect("raw");
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].points.len(), 2);
        let disk = history("health.disk", Range::Week).await.expect("rollups");
        assert_eq!(disk.len(), 2);
        assert_eq!(
            history("health.cpu", Range::Quarter)
                .await
                .expect_err("30 days")
                .code(),
            "HISTORY_TOO_SHORT"
        );
        assert_eq!(
            history("net.dns", Range::Day)
                .await
                .expect_err("text")
                .code(),
            "NO_HISTORY"
        );
        assert_eq!(
            history("health.memory", Range::Day)
                .await
                .expect_err("off")
                .code(),
            "FIELD_NOT_SHARED"
        );
        assert_eq!(
            history("calls.log", Range::Day)
                .await
                .expect_err("unknown")
                .code(),
            "ENTITY_NOT_FOUND"
        );
    }

    #[tokio::test]
    async fn a_new_owner_starts_from_the_defaults() {
        let setup = setup();
        let device = setup.device().await;
        setup
            .share(
                &setup.owner,
                &device,
                change(FieldId::Containers, Some(true), None),
            )
            .await
            .expect("shared");
        setup
            .ingest(
                &setup.repository.device(device.id),
                vec![Sample {
                    time: setup.millis(SignedDuration::ZERO),
                    values: BTreeMap::from([(FieldId::Containers, Value::List(vec![]))]),
                }],
            )
            .await;
        assert!(
            setup
                .repository
                .readings(device.id)
                .contains_key(&FieldId::Containers)
        );
        let settings = setup.repository.device(device.id).settings;
        let moved = setup
            .devices
            .update(
                &setup.admin,
                device.id,
                DeviceUpdate {
                    owner: Some(Uuid::now_v7()),
                    ..DeviceUpdate::default()
                },
            )
            .await
            .expect("reassigned");
        assert!(!moved.owner_policy.fields.contains(&FieldId::Containers));
        assert_eq!(moved.settings, settings + 1);
        assert!(
            !setup
                .repository
                .readings(device.id)
                .contains_key(&FieldId::Containers)
        );
    }

    #[test]
    fn history_keeps_one_sample_a_minute_and_a_few_instances() {
        let mut device = crate::testing::device(Platform::Linux);
        device.owner_policy.fields.insert(FieldId::Disk);
        device.device_policy.fields.insert(FieldId::Disk);
        device.history.insert(FieldId::Disk, History::Week);
        let mounts: BTreeMap<String, f64> = (0..200).map(|n| (format!("/mnt/{n}"), 1.0)).collect();
        let start = Timestamp::constant(1_800_000_000, 0);
        let samples: Vec<(Timestamp, BTreeMap<FieldId, Value>)> = (0..120)
            .map(|second| {
                let values = BTreeMap::from([(FieldId::Disk, Value::Gauges(mounts.clone()))]);
                (start + SignedDuration::from_secs(second), values)
            })
            .collect();
        let (readings, points) = split(&device, &samples, start);
        assert_eq!(readings.len(), 1);
        assert_eq!(points.len(), 2 * INSTANCES);
    }
}
