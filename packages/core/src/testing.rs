//! In-memory fakes of the ports and a fixed clock, for tests here and in other crates (feature
//! `testing`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

use async_trait::async_trait;
use headquarter_protocol::limits::DEFAULT_INTERVAL;
use headquarter_protocol::{DevicePolicy, FieldId, KeyHash, Platform, Policy, TokenId};
use jiff::{SignedDuration, Timestamp, civil::Date};
use uuid::Uuid;

use crate::DomainError;
use crate::domains::alerts::{Alert, AlertQuery, AlertRepository, Notice, Resolution, Silence};
use crate::domains::apps::{AppRepository, PinEnvelope, PinPreference};
use crate::domains::commands::{Command, CommandRepository, CommandState};
use crate::domains::devices::{
    ActivityQuery, Announcement, Audit, Device, DeviceQuery, DeviceRepository, DeviceState,
    Enrollment, EnrollmentToken, FirewallGrantChange, FirewallReadGrants, Forget, LogSettings,
    StoredFirewallGrants,
};
use crate::domains::logs::{
    APP_FIELD, Deletion, LogCounts, LogFilter, LogQuery, LogRepository, LogStore, StoredLine,
};
use crate::domains::releases::{Release, ReleaseRepository};
use crate::domains::telemetry::{Bucket, Point, Reading, Series, Stored, TelemetryRepository};
use crate::ports::accounts::{Account, Accounts};
use crate::ports::clock::Clock;
use crate::ports::hub_keys::{HubKeys, Pins};
use crate::ports::notifier::{Message, Notifier};
use crate::shared::errors::{BoxError, DomainResult};
use crate::shared::types::{Level, PaginatedResult, PaginationOptions};

/// An active device of `platform` with agent 0.1.0, no owner and default policies.
pub fn device(platform: Platform) -> Device {
    let now = Timestamp::now();
    Device {
        id: Uuid::now_v7(),
        name: "router".to_owned(),
        platform,
        state: DeviceState::Active,
        owner: None,
        read_only: false,
        replaces: None,
        key: KeyHash([7; 32]),
        hostname: "OpenWrt".to_owned(),
        agent: "0.1.0".to_owned(),
        address: None,
        supported: BTreeSet::new(),
        device_policy: DevicePolicy::default(),
        background: None,
        owner_policy: Policy::default(),
        ask: false,
        interval: DEFAULT_INTERVAL,
        history: BTreeMap::new(),
        logs: LogSettings::default(),
        settings: 1,
        settings_seen: 0,
        next_key: None,
        rotation_requested_at: None,
        key_conflict_at: None,
        created_at: now,
        updated_at: now,
        last_seen_at: now,
        approved_at: None,
        archived_at: None,
        revision: 1,
    }
}

/// A clock that stands still until a test moves it.
#[derive(Debug)]
pub struct FixedClock(Mutex<Timestamp>);

impl FixedClock {
    pub fn new() -> Self {
        Self(Mutex::new(Timestamp::constant(1_797_681_600, 0)))
    }

    pub fn advance(&self, by: SignedDuration) {
        *self.0.lock().expect("clock lock") += by;
    }
}

impl Default for FixedClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().expect("clock lock")
    }
}

#[derive(Default)]
struct Store {
    tokens: HashMap<TokenId, EnrollmentToken>,
    devices: HashMap<Uuid, Device>,
    firewall_grants: HashMap<Uuid, FirewallReadGrants>,
    retired: HashSet<KeyHash>,
    audit: Vec<(Option<Uuid>, Audit)>,
    readings: HashMap<(Uuid, FieldId), Reading>,
    points: Vec<(Uuid, Point)>,
    commands: HashMap<Uuid, Command>,
    releases: HashMap<String, (Release, HashMap<String, Vec<u8>>)>,
    deletions: Vec<Deletion>,
    /// The next `bump_settings` fails.
    failing: bool,
}

impl Store {
    /// Writes audit entries; one with a held id takes its place.
    fn record(&mut self, audits: &[Audit]) {
        for audit in audits {
            let owner = audit.device.and_then(|id| self.devices.get(&id)?.owner);
            self.audit.retain(|(_, held)| held.id != audit.id);
            self.audit.push((owner, audit.clone()));
        }
    }
}

/// [`DeviceRepository`], [`CommandRepository`], [`ReleaseRepository`] and [`TelemetryRepository`] in memory, with the same transaction and
/// revision rules as Postgres. Owners are not checked against accounts. Rollups are computed
/// from the raw samples when read, which are never dropped.
#[derive(Default)]
pub struct MemoryDevices(Mutex<Store>);

impl MemoryDevices {
    /// Makes the next `bump_settings` fail.
    pub fn fail_bump(&self) {
        self.store().failing = true;
    }

    /// Stores `device` as it is, without the checks of a repository write.
    pub fn put(&self, device: Device) {
        self.store().devices.insert(device.id, device);
    }

    /// Every audit entry written so far, oldest first.
    pub fn audit(&self) -> Vec<Audit> {
        self.store()
            .audit
            .iter()
            .map(|(_, audit)| audit.clone())
            .collect()
    }

    /// The stored device; panics when there is none.
    pub fn device(&self, id: Uuid) -> Device {
        self.store().devices[&id].clone()
    }

    /// Whether `key` may never enroll again.
    pub fn retired(&self, key: KeyHash) -> bool {
        self.store().retired.contains(&key)
    }

    /// The device's stored readings, by field.
    pub fn readings(&self, id: Uuid) -> BTreeMap<FieldId, Reading> {
        self.store()
            .readings
            .iter()
            .filter(|((device, _), _)| *device == id)
            .map(|((_, field), reading)| (*field, reading.clone()))
            .collect()
    }

    /// The device's stored raw samples, in the order they were stored.
    pub fn points(&self, id: Uuid) -> Vec<Point> {
        self.store()
            .points
            .iter()
            .filter(|(device, _)| *device == id)
            .map(|(_, point)| point.clone())
            .collect()
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.0.lock().expect("store lock")
    }
}

impl Store {
    /// Whether `device` is the next revision of the stored row.
    fn current(&self, device: &Device) -> bool {
        self.devices
            .get(&device.id)
            .is_some_and(|stored| stored.revision + 1 == device.revision)
    }

    fn unchanged(&self, device: &Device) -> bool {
        self.devices.get(&device.id) == Some(device)
    }

    /// Whether `key` is retired or held by a device as its key or its next key.
    fn known(&self, key: KeyHash) -> bool {
        self.retired.contains(&key)
            || self
                .devices
                .values()
                .any(|device| device.key == key || device.next_key == Some(key))
    }

    /// Stores `device` like the Postgres `UPDATE`, which leaves the settings versions and what
    /// the device shares alone.
    fn write(&mut self, device: &Device) {
        let stored = &self.devices[&device.id];
        let device = Device {
            settings: stored.settings,
            settings_seen: stored.settings_seen,
            owner_policy: stored.owner_policy.clone(),
            ask: stored.ask,
            interval: stored.interval,
            history: stored.history.clone(),
            ..device.clone()
        };
        self.write_device(device);
    }

    fn write_device(&mut self, device: Device) {
        if self.devices.get(&device.id).is_some_and(|previous| {
            previous.owner != device.owner
                || (previous.state == DeviceState::Active && device.state != previous.state)
        }) {
            self.clear_firewall_grants(device.id);
        }
        self.devices.insert(device.id, device);
    }

    fn clear_firewall_grants(&mut self, device: Uuid) {
        let grants = self.firewall_grants.entry(device).or_default();
        grants.revision +=
            i64::try_from(grants.entries.len()).expect("test grant count fits i64") + 1;
        grants.entries.clear();
    }

    fn forget(&mut self, id: Uuid, forget: &Forget, at: Timestamp) {
        if !forget.logs.is_empty() {
            self.deletions.push(Deletion {
                id: Uuid::now_v7(),
                device: id,
                keys: forget.logs.iter().cloned().collect(),
                at,
                task: None,
            });
        }
        self.readings
            .retain(|(device, field), _| *device != id || !forget.fields.contains(field));
        self.points.retain(|(device, point)| {
            *device != id
                || !(forget.fields.contains(&point.field) || forget.history.contains(&point.field))
        });
    }
}

#[async_trait]
impl LogRepository for MemoryDevices {
    async fn pending(&self) -> DomainResult<Vec<Deletion>> {
        Ok(self.store().deletions.clone())
    }

    async fn started(&self, id: Uuid, task: &str) -> DomainResult<()> {
        if let Some(deletion) = self
            .store()
            .deletions
            .iter_mut()
            .find(|deletion| deletion.id == id)
        {
            deletion.task = Some(task.to_owned());
        }
        Ok(())
    }

    async fn finished(&self, id: Uuid) -> DomainResult<()> {
        self.store().deletions.retain(|deletion| deletion.id != id);
        Ok(())
    }
}

/// [`LogStore`] in memory. Deletions run when [`MemoryLogs::finish`] is called, so tests see the
/// task running first; `size` is set by the test, and a device's size is the length of its messages.
#[derive(Default)]
pub struct MemoryLogs(Mutex<LogsState>);

#[derive(Default)]
struct LogsState {
    lines: Vec<StoredLine>,
    tasks: Vec<(String, LogFilter)>,
    started: Vec<LogFilter>,
    size: u64,
    /// The next deletion fails to start.
    failing: bool,
}

impl MemoryLogs {
    fn state(&self) -> std::sync::MutexGuard<'_, LogsState> {
        self.0.lock().expect("memory logs")
    }

    fn matching(&self, query: &LogQuery) -> Vec<StoredLine> {
        self.state()
            .lines
            .iter()
            .filter(|line| {
                query.targets.iter().any(|target| {
                    target.device == line.device
                        && target.keys.contains(&line.key())
                        && target.since.is_none_or(|since| line.time >= since)
                }) && line.time >= query.from
                    && line.time < query.to
                    && line.level >= query.minimum
                    && query.search.as_ref().is_none_or(|search| {
                        line.message.to_lowercase().contains(&search.to_lowercase())
                    })
                    && query.app.as_ref().is_none_or(|app| {
                        line.extra.get(APP_FIELD) == Some(&app.key)
                            || app
                                .container
                                .as_ref()
                                .is_some_and(|container| container.matches(line))
                    })
            })
            .cloned()
            .collect()
    }

    pub fn lines(&self) -> Vec<StoredLine> {
        self.state().lines.clone()
    }

    /// Every deletion started so far, oldest first.
    pub fn deletions(&self) -> Vec<LogFilter> {
        self.state().started.clone()
    }

    /// Makes the next deletion fail to start.
    pub fn fail_delete(&self) {
        self.state().failing = true;
    }

    pub fn set_size(&self, size: u64) {
        self.state().size = size;
    }

    /// Runs every running deletion.
    pub fn finish(&self) {
        let mut state = self.state();
        let tasks = std::mem::take(&mut state.tasks);
        for (_, filter) in tasks {
            state.lines.retain(|line| !selects(&filter, line));
        }
    }
}

/// Whether a deletion `filter` removes `line`.
pub fn selects(filter: &LogFilter, line: &StoredLine) -> bool {
    filter.before.is_none_or(|before| line.time < before)
        && filter.selectors.as_ref().is_none_or(|selectors| {
            selectors.iter().any(|selector| {
                selector.device == line.device
                    && (selector.keys.is_empty() || selector.keys.contains(&line.key()))
                    && selector.name.as_ref().is_none_or(|name| *name == line.name)
                    && !selector.except.iter().any(|except| except.matches(line))
            })
        })
}

#[async_trait]
impl LogStore for MemoryLogs {
    async fn insert(&self, lines: &[StoredLine]) -> DomainResult<()> {
        self.state().lines.extend_from_slice(lines);
        Ok(())
    }

    async fn query(&self, query: &LogQuery) -> DomainResult<Vec<StoredLine>> {
        let mut lines = self.matching(query);
        lines.sort_by_key(|line| std::cmp::Reverse(line.time));
        lines.truncate(query.limit as usize);
        Ok(lines)
    }

    async fn volume(
        &self,
        query: &LogQuery,
        step: u32,
    ) -> DomainResult<BTreeMap<Timestamp, LogCounts>> {
        let mut volume: BTreeMap<Timestamp, LogCounts> = BTreeMap::new();
        for line in self.matching(query) {
            let second = line.time.as_second();
            let start = Timestamp::constant(second - second.rem_euclid(i64::from(step)), 0);
            volume.entry(start).or_default().add(line.level, 1);
        }
        Ok(volume)
    }

    async fn delete(&self, filter: &LogFilter) -> DomainResult<String> {
        let mut state = self.state();
        if std::mem::take(&mut state.failing) {
            return Err(DomainError::internal("memory.delete", "failing"));
        }
        let task = Uuid::now_v7().to_string();
        state.tasks.push((task.clone(), filter.clone()));
        state.started.push(filter.clone());
        Ok(task)
    }

    async fn running(&self) -> DomainResult<BTreeSet<String>> {
        Ok(self
            .state()
            .tasks
            .iter()
            .map(|(task, _)| task.clone())
            .collect())
    }

    async fn size(&self) -> DomainResult<u64> {
        Ok(self.state().size)
    }

    async fn device_size(&self, device: Uuid) -> DomainResult<u64> {
        let state = self.state();
        let lines = state.lines.iter().filter(|line| line.device == device);
        Ok(lines.map(|line| line.message.len() as u64).sum())
    }

    async fn hourly_bytes(&self, device: Uuid) -> DomainResult<BTreeMap<Timestamp, u64>> {
        let mut hours = BTreeMap::new();
        for line in self
            .state()
            .lines
            .iter()
            .filter(|line| line.device == device)
        {
            let second = line.time.as_second();
            let hour = Timestamp::constant(second - second.rem_euclid(3600), 0);
            *hours.entry(hour).or_default() += line.message.len() as u64;
        }
        Ok(hours)
    }
}

#[async_trait]
impl DeviceRepository for MemoryDevices {
    async fn note(&self, audit: &Audit) -> DomainResult<()> {
        let mut store = self.store();
        store.record(std::slice::from_ref(audit));
        Ok(())
    }

    async fn insert_token(&self, token: &EnrollmentToken, audit: &Audit) -> DomainResult<()> {
        let mut store = self.store();
        store.tokens.insert(token.id, token.clone());
        store.record(std::slice::from_ref(audit));
        Ok(())
    }

    async fn token(&self, id: TokenId) -> DomainResult<Option<EnrollmentToken>> {
        Ok(self.store().tokens.get(&id).cloned())
    }

    async fn open_tokens(&self, now: Timestamp) -> DomainResult<Vec<EnrollmentToken>> {
        let mut tokens: Vec<_> = self
            .store()
            .tokens
            .values()
            .filter(|token| token.used_at.is_none() && !token.expired(now))
            .cloned()
            .collect();
        tokens.sort_by_key(|token| std::cmp::Reverse(token.created_at));
        Ok(tokens)
    }

    async fn delete_token(&self, id: TokenId, audit: &Audit) -> DomainResult<bool> {
        let mut store = self.store();
        let deleted = store.tokens.remove(&id).is_some();
        if deleted {
            store.record(std::slice::from_ref(audit));
        }
        Ok(deleted)
    }

    async fn purge_tokens(&self, now: Timestamp) -> DomainResult<u64> {
        let mut store = self.store();
        let before = store.tokens.len();
        store.tokens.retain(|_, token| token.expires_at >= now);
        Ok((before - store.tokens.len()) as u64)
    }

    async fn enroll(
        &self,
        device: &Device,
        token: TokenId,
        audit: &Audit,
    ) -> DomainResult<Enrollment> {
        let mut store = self.store();
        let Some(stored) = store.tokens.get_mut(&token).filter(|t| t.used_at.is_none()) else {
            return Ok(Enrollment::TokenUsed);
        };
        stored.used_at = Some(device.created_at);
        if store.known(device.key) {
            // The transaction rolls back: the token stays unused.
            if let Some(stored) = store.tokens.get_mut(&token) {
                stored.used_at = None;
            }
            return Ok(Enrollment::KeyKnown);
        }
        store.devices.insert(device.id, device.clone());
        store.record(std::slice::from_ref(audit));
        Ok(Enrollment::Enrolled)
    }

    async fn get(&self, id: Uuid) -> DomainResult<Option<Device>> {
        Ok(self.store().devices.get(&id).cloned())
    }

    async fn list(&self, query: DeviceQuery) -> DomainResult<PaginatedResult<Device>> {
        let mut devices: Vec<_> = self
            .store()
            .devices
            .values()
            .filter(|device| device.state.archived() == query.archived)
            .filter(|device| query.owner.is_none() || device.owner == query.owner)
            .cloned()
            .collect();
        devices.sort_by_key(|device| std::cmp::Reverse((device.created_at, device.id)));
        let total = devices.len() as u64;
        let items = devices
            .into_iter()
            .skip(query.page.offset as usize)
            .take(query.page.limit as usize)
            .collect();
        Ok(PaginatedResult { items, total })
    }

    async fn update(&self, device: &Device, audits: &[Audit]) -> DomainResult<bool> {
        let mut store = self.store();
        if !store.current(device) {
            return Ok(false);
        }
        store.write(device);
        store.record(audits);
        Ok(true)
    }

    async fn unshare(
        &self,
        device: &Device,
        forget: &Forget,
        audits: &[Audit],
    ) -> DomainResult<bool> {
        let mut store = self.store();
        if !store.current(device) {
            return Ok(false);
        }
        store.write(device);
        store.forget(device.id, forget, device.updated_at);
        store.record(audits);
        Ok(true)
    }

    async fn share(
        &self,
        device: &Device,
        forget: &Forget,
        audits: &[Audit],
    ) -> DomainResult<bool> {
        let mut store = self.store();
        if !store.current(device) {
            return Ok(false);
        }
        let settings = store.devices[&device.id].settings + 1;
        store.write_device(Device {
            settings,
            ..device.clone()
        });
        store.forget(device.id, forget, device.updated_at);
        store.record(audits);
        Ok(true)
    }

    async fn replace(
        &self,
        pending: &Device,
        target: &Device,
        audit: &Audit,
    ) -> DomainResult<bool> {
        let mut store = self.store();
        if !store.unchanged(pending) || !store.current(target) {
            return Ok(false);
        }
        let previous = &store.devices[&target.id];
        let keys: Vec<_> = [Some(previous.key), previous.next_key]
            .into_iter()
            .flatten()
            .collect();
        let settings = previous.settings + 1;
        store.devices.remove(&pending.id);
        store.firewall_grants.remove(&pending.id);
        store.retired.extend(keys);
        store.write(target);
        store.clear_firewall_grants(target.id);
        if let Some(device) = store.devices.get_mut(&target.id) {
            device.settings = settings;
            device.settings_seen = 0;
        }
        store.record(std::slice::from_ref(audit));
        Ok(true)
    }

    async fn delete(&self, device: &Device, audit: &Audit) -> DomainResult<bool> {
        let mut store = self.store();
        if !store.unchanged(device) {
            return Ok(false);
        }
        store.devices.remove(&device.id);
        store.firewall_grants.remove(&device.id);
        store
            .commands
            .retain(|_, command| command.device != device.id);
        store.readings.retain(|(id, _), _| *id != device.id);
        store.points.retain(|(id, _)| *id != device.id);
        // Deleting a device deletes the pending enrollments that would replace it.
        store
            .devices
            .retain(|_, other| other.replaces != Some(device.id));
        store
            .tokens
            .retain(|_, token| token.replaces != Some(device.id));
        store.retired.insert(device.key);
        store.retired.extend(device.next_key);
        store.deletions.push(Deletion {
            id: Uuid::now_v7(),
            device: device.id,
            keys: Vec::new(),
            at: device.updated_at,
            task: None,
        });
        store.record(std::slice::from_ref(audit));
        Ok(true)
    }

    async fn firewall_read_grants(
        &self,
        device: Uuid,
        owner: Uuid,
        grantee: Option<Uuid>,
    ) -> DomainResult<Option<StoredFirewallGrants>> {
        let store = self.store();
        let Some(device) = store
            .devices
            .get(&device)
            .filter(|device| device.owner == Some(owner))
        else {
            return Ok(None);
        };
        let mut grants = store
            .firewall_grants
            .get(&device.id)
            .cloned()
            .unwrap_or_default();
        grants
            .entries
            .retain(|grant| grantee.is_none_or(|id| id == grant.grantee));
        grants.entries.sort_by_key(|grant| grant.grantee);
        Ok(Some(StoredFirewallGrants {
            device_revision: device.revision,
            grants,
        }))
    }

    async fn change_firewall_read_grant(
        &self,
        expected: &Device,
        expected_revision: i64,
        change: FirewallGrantChange,
        audit: &Audit,
    ) -> DomainResult<Option<i64>> {
        let mut store = self.store();
        let Some(device) = store.devices.get(&expected.id) else {
            return Ok(None);
        };
        if device.owner.is_none()
            || device.owner != expected.owner
            || device.revision != expected.revision
            || (matches!(change, FirewallGrantChange::Set(_))
                && (device.state != DeviceState::Active || device.platform != Platform::Linux))
        {
            return Ok(None);
        }
        let grants = store.firewall_grants.entry(expected.id).or_default();
        if grants.revision != expected_revision {
            return Ok(None);
        }
        match change {
            FirewallGrantChange::Set(grant) => {
                grants.entries.retain(|held| held.grantee != grant.grantee);
                grants.entries.push(grant);
            }
            FirewallGrantChange::Revoke(grantee) => {
                let count = grants.entries.len();
                grants.entries.retain(|held| held.grantee != grantee);
                if grants.entries.len() == count {
                    return Ok(Some(grants.revision));
                }
            }
        }
        grants.revision += 1;
        let revision = grants.revision;
        store.record(std::slice::from_ref(audit));
        Ok(Some(revision))
    }

    async fn by_key(&self, key: KeyHash) -> DomainResult<Option<Device>> {
        Ok(self
            .store()
            .devices
            .values()
            .find(|device| device.key == key || device.next_key == Some(key))
            .cloned())
    }

    async fn seen(
        &self,
        id: Uuid,
        key: KeyHash,
        at: Timestamp,
        address: Option<&str>,
        settings: Option<u64>,
    ) -> DomainResult<()> {
        if let Some(device) = self
            .store()
            .devices
            .get_mut(&id)
            .filter(|device| device.key == key)
        {
            device.last_seen_at = at;
            device.address = address.map(str::to_owned);
            if let Some(settings) = settings {
                device.settings_seen = settings;
            }
        }
        Ok(())
    }

    async fn announce(&self, device: &Device, audit: &Audit) -> DomainResult<Announcement> {
        let mut store = self.store();
        if !store.current(device) {
            return Ok(Announcement::Changed);
        }
        if device.next_key.is_some_and(|key| store.known(key)) {
            return Ok(Announcement::KeyKnown);
        }
        store.write(device);
        store.record(std::slice::from_ref(audit));
        Ok(Announcement::Stored)
    }

    async fn promote(
        &self,
        device: &Device,
        previous: KeyHash,
        audit: &Audit,
    ) -> DomainResult<bool> {
        let mut store = self.store();
        if !store.current(device) {
            return Ok(false);
        }
        store.write(device);
        store.retired.insert(previous);
        store.record(std::slice::from_ref(audit));
        Ok(true)
    }

    async fn bump_settings(&self, audit: &Audit) -> DomainResult<()> {
        let mut store = self.store();
        if std::mem::take(&mut store.failing) {
            return Err(DomainError::internal("memory.bump-settings", "failing"));
        }
        for device in store.devices.values_mut() {
            device.settings += 1;
        }
        store.record(std::slice::from_ref(audit));
        Ok(())
    }

    async fn behind(&self) -> DomainResult<Vec<Uuid>> {
        let mut behind: Vec<_> = self
            .store()
            .devices
            .values()
            .filter(|device| !device.state.archived() && device.settings_seen != device.settings)
            .map(|device| device.id)
            .collect();
        behind.sort();
        Ok(behind)
    }

    async fn activity(&self, query: ActivityQuery) -> DomainResult<PaginatedResult<Audit>> {
        let store = self.store();
        let mut entries: Vec<_> = store
            .audit
            .iter()
            .filter(|(owner, entry)| {
                query.owner.is_none()
                    || (*owner == query.owner
                        && entry
                            .device
                            .is_some_and(|id| store.devices.contains_key(&id)))
            })
            .map(|(_, entry)| entry)
            .filter(|entry| query.device.is_none() || entry.device == query.device)
            .filter(|entry| query.actor.is_none() || entry.actor == query.actor)
            .filter(|entry| query.actions.is_empty() || query.actions.contains(&entry.action))
            .filter(|entry| query.from.is_none_or(|from| entry.at >= from))
            .filter(|entry| query.to.is_none_or(|to| entry.at < to))
            .cloned()
            .collect();
        entries.sort_by_key(|entry| std::cmp::Reverse((entry.at, entry.id)));
        Ok(page(entries, query.page))
    }
}

#[async_trait]
impl ReleaseRepository for MemoryDevices {
    async fn insert_release(
        &self,
        release: &Release,
        files: &[(String, Vec<u8>)],
    ) -> DomainResult<()> {
        let files = files.iter().cloned().collect();
        self.store()
            .releases
            .insert(release.version().to_owned(), (release.clone(), files));
        Ok(())
    }

    async fn releases(&self) -> DomainResult<Vec<Release>> {
        Ok(self
            .store()
            .releases
            .values()
            .map(|(release, _)| release.clone())
            .collect())
    }

    async fn release_chunk(
        &self,
        version: &str,
        file: &str,
        manifest: &[u8],
        size: usize,
        range: std::ops::Range<usize>,
    ) -> DomainResult<Option<Vec<u8>>> {
        Ok(self
            .store()
            .releases
            .get(version)
            .filter(|(release, _)| release.raw == manifest)
            .and_then(|(_, files)| files.get(file))
            .filter(|bytes| bytes.len() == size)
            .and_then(|bytes| bytes.get(range))
            .map(<[u8]>::to_vec))
    }

    async fn delete_release(&self, version: &str) -> DomainResult<()> {
        self.store().releases.remove(version);
        Ok(())
    }
}

#[async_trait]
impl CommandRepository for MemoryDevices {
    async fn insert_commands(&self, commands: &[Command], audits: &[Audit]) -> DomainResult<()> {
        let mut store = self.store();
        for command in commands {
            store.commands.insert(command.id, command.clone());
        }
        store.record(audits);
        Ok(())
    }

    async fn command(&self, id: Uuid) -> DomainResult<Option<Command>> {
        Ok(self.store().commands.get(&id).cloned())
    }

    async fn commands(
        &self,
        device: Uuid,
        page_options: PaginationOptions,
    ) -> DomainResult<PaginatedResult<Command>> {
        let mut commands = self.device_commands(device, |_| true);
        commands.reverse();
        Ok(page(commands, page_options))
    }

    async fn waiting(&self, device: Uuid) -> DomainResult<Vec<Command>> {
        Ok(self.device_commands(device, CommandState::waiting))
    }

    async fn queued(&self, device: Uuid, limit: usize) -> DomainResult<Vec<Command>> {
        let mut queued = self.device_commands(device, |state| state == CommandState::Queued);
        queued.truncate(limit);
        Ok(queued)
    }

    async fn transition(
        &self,
        command: &Command,
        from: CommandState,
        audit: &Audit,
    ) -> DomainResult<bool> {
        let mut store = self.store();
        let Some(stored) = store.commands.get_mut(&command.id) else {
            return Ok(false);
        };
        if stored.state != from {
            return Ok(false);
        }
        *stored = command.clone();
        store.record(std::slice::from_ref(audit));
        Ok(true)
    }

    async fn send(
        &self,
        key: KeyHash,
        revision: i32,
        commands: &[Command],
    ) -> DomainResult<Vec<Uuid>> {
        let mut store = self.store();
        let mut sent = Vec::new();
        for command in commands {
            if store
                .devices
                .get(&command.device)
                .is_none_or(|device| device.key != key || device.revision != revision)
            {
                continue;
            }
            if let Some(stored) = store
                .commands
                .get_mut(&command.id)
                .filter(|stored| stored.state == CommandState::Queued)
            {
                *stored = command.clone();
                sent.push(command.id);
            }
        }
        Ok(sent)
    }

    async fn overdue(&self, now: Timestamp, limit: usize) -> DomainResult<Vec<Command>> {
        let mut overdue: Vec<_> = self
            .store()
            .commands
            .values()
            .filter(|command| {
                matches!(
                    command.state,
                    CommandState::AwaitingOwner | CommandState::Queued | CommandState::Sent
                ) && command.expires_at.is_some_and(|at| at < now)
            })
            .cloned()
            .collect();
        overdue.sort_by_key(|command| (command.created_at, command.id));
        overdue.truncate(limit);
        Ok(overdue)
    }
}

impl MemoryDevices {
    /// The device's commands in `states`, oldest first.
    fn device_commands(&self, device: Uuid, states: impl Fn(CommandState) -> bool) -> Vec<Command> {
        let mut commands: Vec<_> = self
            .store()
            .commands
            .values()
            .filter(|command| command.device == device && states(command.state))
            .cloned()
            .collect();
        commands.sort_by_key(|command| (command.created_at, command.id));
        commands
    }
}

/// One page of `items`, with their total.
fn page<T>(items: Vec<T>, options: PaginationOptions) -> PaginatedResult<T> {
    let total = items.len() as u64;
    let items = items
        .into_iter()
        .skip(options.offset as usize)
        .take(options.limit as usize)
        .collect();
    PaginatedResult { items, total }
}

#[async_trait]
impl TelemetryRepository for MemoryDevices {
    async fn store(
        &self,
        device: &Device,
        readings: &[Reading],
        points: &[Point],
    ) -> DomainResult<Stored> {
        let mut store = self.store();
        if store.devices.get(&device.id).map(|stored| stored.revision) != Some(device.revision) {
            return Ok(Stored::Changed);
        }
        for reading in readings {
            let key = (device.id, reading.field);
            if store
                .readings
                .get(&key)
                .is_none_or(|stored| stored.sampled_at <= reading.sampled_at)
            {
                store.readings.insert(key, reading.clone());
            }
        }
        for point in points {
            let duplicate = store.points.iter().any(|(id, stored)| {
                *id == device.id
                    && stored.field == point.field
                    && stored.instance == point.instance
                    && stored.time == point.time
            });
            if !duplicate {
                store.points.push((device.id, point.clone()));
            }
        }
        Ok(Stored::Stored)
    }

    async fn readings(&self, device: Uuid) -> DomainResult<Vec<Reading>> {
        Ok(self.readings(device).into_values().collect())
    }

    async fn latest(&self, field: FieldId) -> DomainResult<Vec<(Uuid, Reading)>> {
        Ok(self
            .store()
            .readings
            .iter()
            .filter(|((_, stored), _)| *stored == field)
            .map(|((device, _), reading)| (*device, reading.clone()))
            .collect())
    }

    async fn raw(
        &self,
        device: Uuid,
        field: FieldId,
        from: Timestamp,
    ) -> DomainResult<Vec<Series>> {
        Ok(self.series(device, field, from, |point| point.time))
    }

    async fn rollups(
        &self,
        device: Uuid,
        field: FieldId,
        from: Timestamp,
        hours: u32,
    ) -> DomainResult<Vec<Series>> {
        let width = i64::from(hours) * 3600;
        Ok(self.series(device, field, from, |point| {
            let seconds = point.time.as_second();
            Timestamp::from_second(seconds - seconds.rem_euclid(width)).expect("in range")
        }))
    }

    async fn prepare(&self, _from: Date, _to: Date) -> DomainResult<()> {
        Ok(())
    }

    async fn drop_before(&self, _day: Date) -> DomainResult<u64> {
        Ok(0)
    }

    async fn roll_up(&self, _since: Timestamp) -> DomainResult<u64> {
        Ok(0)
    }

    async fn expire(&self, _now: Timestamp) -> DomainResult<u64> {
        Ok(0)
    }
}

impl MemoryDevices {
    /// The stored samples of `field` from `from` on, grouped per instance by `bucket`.
    fn series(
        &self,
        device: Uuid,
        field: FieldId,
        from: Timestamp,
        bucket: impl Fn(&Point) -> Timestamp,
    ) -> Vec<Series> {
        let mut groups: BTreeMap<String, BTreeMap<Timestamp, Vec<f64>>> = BTreeMap::new();
        for point in self.points(device) {
            if point.field == field && point.time >= from {
                groups
                    .entry(point.instance.clone())
                    .or_default()
                    .entry(bucket(&point))
                    .or_default()
                    .push(point.value);
            }
        }
        groups
            .into_iter()
            .map(|(instance, buckets)| Series {
                instance,
                points: buckets
                    .into_iter()
                    .map(|(start, values)| Bucket {
                        start,
                        minimum: values.iter().copied().fold(f64::INFINITY, f64::min),
                        maximum: values.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                        average: values.iter().sum::<f64>() / values.len() as f64,
                    })
                    .collect(),
            })
            .collect()
    }
}

/// [`HubKeys`] in memory: each new key's pin counts up from the first one's last byte.
#[derive(Debug)]
pub struct MemoryHubKeys(Mutex<Pins>);

impl MemoryHubKeys {
    pub fn new(current: KeyHash) -> Self {
        Self(Mutex::new(Pins {
            current,
            next: None,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Pins> {
        self.0.lock().expect("keys lock")
    }
}

impl HubKeys for MemoryHubKeys {
    fn pins(&self) -> Pins {
        *self.lock()
    }

    fn start(&self) -> Result<KeyHash, BoxError> {
        let mut pins = self.lock();
        let mut next = pins.current;
        next.0[31] = next.0[31].wrapping_add(1);
        pins.next = Some(next);
        Ok(next)
    }

    fn complete(&self) -> Result<KeyHash, BoxError> {
        let mut pins = self.lock();
        pins.current = pins.next.take().ok_or("no rotation")?;
        Ok(pins.current)
    }

    fn cancel(&self) -> Result<(), BoxError> {
        self.lock().next = None;
        Ok(())
    }
}

/// Access levels and pins in memory.
#[derive(Default)]
pub struct MemoryApps {
    state: Mutex<AppsState>,
}

#[derive(Default)]
struct AppsState {
    levels: BTreeMap<String, Level>,
    audits: Vec<Audit>,
    pins: BTreeSet<(Uuid, String)>,
    preferences: HashMap<Uuid, PinPreference>,
}

impl MemoryApps {
    fn state(&self) -> std::sync::MutexGuard<'_, AppsState> {
        self.state.lock().expect("apps state")
    }

    pub fn audits(&self) -> Vec<Audit> {
        self.state().audits.clone()
    }
}

#[async_trait]
impl AppRepository for MemoryApps {
    async fn levels(&self) -> DomainResult<BTreeMap<String, Level>> {
        Ok(self.state().levels.clone())
    }

    async fn save_levels(
        &self,
        levels: &BTreeMap<String, Level>,
        audits: &[Audit],
    ) -> DomainResult<()> {
        let mut state = self.state();
        state.levels = levels.clone();
        state.audits.extend_from_slice(audits);
        Ok(())
    }

    async fn pins(&self, account: Uuid) -> DomainResult<BTreeSet<String>> {
        Ok(self
            .state()
            .pins
            .iter()
            .filter(|(owner, _)| *owner == account)
            .map(|(_, app)| app.clone())
            .collect())
    }

    async fn pin(&self, account: Uuid, app: &str, _: Timestamp) -> DomainResult<()> {
        self.state().change_pin(account, app, true)
    }

    async fn unpin(&self, account: Uuid, app: &str) -> DomainResult<()> {
        self.state().change_pin(account, app, false)
    }

    async fn pin_preference(&self, account: Uuid) -> DomainResult<PinPreference> {
        let state = self.state();
        let mut preference = state.preferences.get(&account).cloned().unwrap_or_default();
        if !preference.encrypted {
            preference.legacy_pins = state
                .pins
                .iter()
                .filter(|(owner, _)| *owner == account)
                .map(|(_, pin)| pin.clone())
                .collect();
        }
        Ok(preference)
    }

    async fn save_pin_envelope(
        &self,
        account: Uuid,
        expected: i64,
        encrypted: bool,
        envelope: &PinEnvelope,
    ) -> DomainResult<Option<i64>> {
        let mut state = self.state();
        let preference = state.preferences.entry(account).or_default();
        if preference.revision != expected || preference.encrypted != encrypted {
            return Ok(None);
        }
        preference.revision += 1;
        preference.envelope = Some(envelope.clone());
        Ok(Some(preference.revision))
    }

    async fn finish_pin_migration(
        &self,
        account: Uuid,
        expected: i64,
        kid: &str,
        epoch: i64,
    ) -> DomainResult<bool> {
        let mut state = self.state();
        let preference = state.preferences.entry(account).or_default();
        if preference.revision != expected
            || !preference
                .envelope
                .as_ref()
                .is_some_and(|record| record.kid == kid && record.epoch == epoch)
        {
            return Ok(false);
        }
        preference.encrypted = true;
        state.pins.retain(|(owner, _)| *owner != account);
        Ok(true)
    }
}

impl AppsState {
    fn change_pin(&mut self, account: Uuid, app: &str, pin: bool) -> DomainResult<()> {
        let preference = self.preferences.entry(account).or_default();
        if preference.encrypted {
            return Err(DomainError::business_rule(
                "Open your encrypted pins in the portal to make changes.",
                "APP_PINS_ENCRYPTED",
            ));
        }
        let changed = if pin {
            self.pins.insert((account, app.to_owned()))
        } else {
            self.pins.remove(&(account, app.to_owned()))
        };
        if changed {
            preference.revision += 1;
            preference.envelope = None;
        }
        Ok(())
    }
}

/// Accounts for tests: every id is an active administrator until [`MemoryAccounts::set`] or
/// [`MemoryAccounts::remove`] says otherwise.
#[derive(Default)]
pub struct MemoryAccounts(Mutex<HashMap<Uuid, Option<Account>>>);

impl MemoryAccounts {
    /// The account is at `level` now; `None` disables it.
    pub fn set(&self, id: Uuid, level: Option<Level>) {
        let mut accounts = self.0.lock().expect("accounts lock");
        let account = accounts
            .entry(id)
            .or_insert_with(|| Some(Self::administrator(id)));
        account.get_or_insert_with(|| Self::administrator(id)).level = level;
    }

    pub fn end_access(&self, id: Uuid, at: Timestamp) {
        let mut accounts = self.0.lock().expect("accounts lock");
        if let Some(account) = accounts
            .entry(id)
            .or_insert_with(|| Some(Self::administrator(id)))
        {
            account.access_ended_at = account.access_ended_at.max(Some(at));
        }
    }

    /// The account is deleted.
    pub fn remove(&self, id: Uuid) {
        self.0.lock().expect("accounts lock").insert(id, None);
    }

    fn administrator(id: Uuid) -> Account {
        Account {
            id,
            username: format!("account-{id}"),
            level: Some(Level::Administrator),
            access_ended_at: None,
        }
    }
}

#[async_trait]
impl Accounts for MemoryAccounts {
    async fn accounts(&self, ids: &[Uuid]) -> DomainResult<Vec<Account>> {
        let accounts = self.0.lock().expect("accounts lock");
        Ok(ids
            .iter()
            .filter_map(|id| {
                accounts
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| Some(Self::administrator(*id)))
            })
            .collect())
    }
}

/// [`AlertRepository`] in memory. It holds no devices: revisions, device ids of silences and the
/// owner filter are not checked, except through the owners given to [`MemoryAlerts::own`].
#[derive(Default)]
pub struct MemoryAlerts(Mutex<AlertsState>);

#[derive(Default)]
struct AlertsState {
    alerts: Vec<Alert>,
    notices: HashMap<(Uuid, String), Notice>,
    silences: Vec<Silence>,
    owners: HashMap<Uuid, Uuid>,
}

impl MemoryAlerts {
    fn state(&self) -> std::sync::MutexGuard<'_, AlertsState> {
        self.0.lock().expect("alerts lock")
    }

    /// Every alert, oldest first.
    pub fn all(&self) -> Vec<Alert> {
        self.state().alerts.clone()
    }

    pub fn own(&self, device: Uuid, owner: Uuid) {
        self.state().owners.insert(device, owner);
    }
}

#[async_trait]
impl AlertRepository for MemoryAlerts {
    async fn open(&self) -> DomainResult<Vec<Alert>> {
        let mut alerts = self.all();
        alerts.retain(|alert| alert.resolved_at.is_none());
        Ok(alerts)
    }

    async fn raise(&self, alert: &Alert, _: i32) -> DomainResult<bool> {
        let mut state = self.state();
        let known = state.alerts.iter().any(|held| {
            held.resolved_at.is_none()
                && (&held.rule, held.device, &held.instance)
                    == (&alert.rule, alert.device, &alert.instance)
        });
        if !known {
            state.alerts.push(alert.clone());
        }
        Ok(!known)
    }

    async fn resolve(&self, id: Uuid, at: Timestamp, resolution: Resolution) -> DomainResult<()> {
        let mut state = self.state();
        for alert in state.alerts.iter_mut().filter(|alert| alert.id == id) {
            alert.resolved_at = Some(at);
            alert.resolution = Some(resolution);
        }
        Ok(())
    }

    async fn alert(&self, id: Uuid) -> DomainResult<Option<Alert>> {
        Ok(self.all().into_iter().find(|alert| alert.id == id))
    }

    async fn acknowledge(&self, id: Uuid, at: Timestamp, by: Uuid) -> DomainResult<bool> {
        let mut state = self.state();
        let open = state
            .alerts
            .iter_mut()
            .find(|alert| alert.id == id && alert.resolved_at.is_none());
        let Some(alert) = open else {
            return Ok(false);
        };
        if alert.acknowledged_at.is_none() {
            alert.acknowledged_at = Some(at);
            alert.acknowledged_by = Some(by);
        }
        Ok(true)
    }

    async fn alerts(&self, query: AlertQuery) -> DomainResult<PaginatedResult<Alert>> {
        let state = self.state();
        let mut items: Vec<Alert> = state
            .alerts
            .iter()
            .filter(|alert| {
                query
                    .owner
                    .is_none_or(|owner| state.owners.get(&alert.device) == Some(&owner))
                    && query.device.is_none_or(|device| device == alert.device)
                    && query
                        .open
                        .is_none_or(|open| open == alert.resolved_at.is_none())
            })
            .cloned()
            .collect();
        items.sort_by_key(|alert| {
            (
                alert.resolved_at.is_some(),
                std::cmp::Reverse((alert.fired_at, alert.id)),
            )
        });
        let total = items.len() as u64;
        let items = items
            .into_iter()
            .skip(query.page.offset as usize)
            .take(query.page.limit as usize)
            .collect();
        Ok(PaginatedResult { items, total })
    }

    async fn expire_alerts(&self, before: Timestamp) -> DomainResult<u64> {
        let mut state = self.state();
        let count = state.alerts.len();
        state
            .alerts
            .retain(|alert| alert.resolved_at.is_none_or(|at| at >= before));
        state.silences.retain(|silence| silence.ends_at >= before);
        Ok((count - state.alerts.len()) as u64)
    }

    async fn untold(
        &self,
        channel: &str,
        since: Timestamp,
    ) -> DomainResult<Vec<(Alert, Option<Notice>)>> {
        let state = self.state();
        Ok(state
            .alerts
            .iter()
            .map(|alert| {
                let notice = state.notices.get(&(alert.id, channel.to_owned()));
                (alert.clone(), notice.copied())
            })
            .filter(|(alert, notice)| match alert.resolved_at {
                None => true,
                Some(at) => at >= since && notice.is_some_and(|notice| !notice.resolved),
            })
            .collect())
    }

    async fn told(&self, channel: &str, notices: &[(Uuid, Notice)]) -> DomainResult<()> {
        let mut state = self.state();
        for (alert, notice) in notices {
            state.notices.insert((*alert, channel.to_owned()), *notice);
        }
        Ok(())
    }

    async fn silences(&self, now: Timestamp) -> DomainResult<Vec<Silence>> {
        let mut silences = self.state().silences.clone();
        silences.retain(|silence| silence.ends_at > now);
        silences.sort_by_key(|silence| silence.ends_at);
        Ok(silences)
    }

    async fn insert_silence(&self, silence: &Silence, _: &Audit) -> DomainResult<()> {
        self.state().silences.push(silence.clone());
        Ok(())
    }

    async fn delete_silence(&self, id: Uuid, _: &Audit) -> DomainResult<bool> {
        let mut state = self.state();
        let count = state.silences.len();
        state.silences.retain(|silence| silence.id != id);
        Ok(state.silences.len() < count)
    }
}

/// The channel `test`, which keeps what it sends.
#[derive(Default)]
pub struct MemoryNotifier {
    sent: Mutex<Vec<Message>>,
    failing: std::sync::atomic::AtomicBool,
}

impl MemoryNotifier {
    /// What was sent since the last call.
    pub fn take(&self) -> Vec<Message> {
        std::mem::take(&mut *self.sent.lock().expect("sent lock"))
    }

    pub fn fail(&self, failing: bool) {
        self.failing
            .store(failing, std::sync::atomic::Ordering::Relaxed);
    }
}

#[async_trait]
impl Notifier for MemoryNotifier {
    fn channel(&self) -> &'static str {
        "test"
    }

    async fn send(&self, message: &Message) -> DomainResult<()> {
        if self.failing.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(DomainError::internal("memory.notify", "failing"));
        }
        self.sent.lock().expect("sent lock").push(message.clone());
        Ok(())
    }
}
