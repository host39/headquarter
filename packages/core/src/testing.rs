//! In-memory fakes of the ports and a fixed clock, for tests here and in other crates (feature
//! `testing`).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use headquarter_protocol::{KeyHash, TokenId};
use uuid::Uuid;

use crate::domains::devices::{
    Announcement, Audit, Device, DeviceQuery, DeviceRepository, Enrollment, EnrollmentToken,
};
use crate::ports::clock::Clock;
use crate::ports::hub_keys::{HubKeys, Pins};
use crate::shared::errors::{BoxError, DomainResult};
use crate::shared::types::PaginatedResult;

/// A clock that stands still until a test moves it.
#[derive(Debug)]
pub struct FixedClock(Mutex<DateTime<Utc>>);

impl FixedClock {
    pub fn new() -> Self {
        Self(Mutex::new(
            Utc.with_ymd_and_hms(2026, 12, 19, 12, 0, 0)
                .single()
                .expect("valid date"),
        ))
    }

    pub fn advance(&self, by: TimeDelta) {
        *self.0.lock().expect("clock lock") += by;
    }
}

impl Default for FixedClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().expect("clock lock")
    }
}

#[derive(Default)]
struct Store {
    tokens: HashMap<TokenId, EnrollmentToken>,
    devices: HashMap<Uuid, Device>,
    retired: HashSet<KeyHash>,
    audit: Vec<Audit>,
}

/// [`DeviceRepository`] in memory, with the same transaction and revision rules as Postgres.
/// Owners are not checked against accounts.
#[derive(Default)]
pub struct MemoryDevices(Mutex<Store>);

impl MemoryDevices {
    /// Every audit entry written so far, oldest first.
    pub fn audit(&self) -> Vec<Audit> {
        self.store().audit.clone()
    }

    /// The stored device; panics when there is none.
    pub fn device(&self, id: Uuid) -> Device {
        self.store().devices[&id].clone()
    }

    /// Whether `key` may never enroll again.
    pub fn retired(&self, key: KeyHash) -> bool {
        self.store().retired.contains(&key)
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

    /// Stores `device` like the Postgres `UPDATE`, which leaves the settings versions alone.
    fn write(&mut self, device: &Device) {
        let stored = &self.devices[&device.id];
        let device = Device {
            settings: stored.settings,
            settings_seen: stored.settings_seen,
            ..device.clone()
        };
        self.devices.insert(device.id, device);
    }
}

#[async_trait]
impl DeviceRepository for MemoryDevices {
    async fn insert_token(&self, token: &EnrollmentToken, audit: &Audit) -> DomainResult<()> {
        let mut store = self.store();
        store.tokens.insert(token.id, token.clone());
        store.audit.push(audit.clone());
        Ok(())
    }

    async fn token(&self, id: TokenId) -> DomainResult<Option<EnrollmentToken>> {
        Ok(self.store().tokens.get(&id).cloned())
    }

    async fn open_tokens(&self, now: DateTime<Utc>) -> DomainResult<Vec<EnrollmentToken>> {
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
            store.audit.push(audit.clone());
        }
        Ok(deleted)
    }

    async fn purge_tokens(&self, now: DateTime<Utc>) -> DomainResult<u64> {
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
        store.audit.push(audit.clone());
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
        store.audit.extend_from_slice(audits);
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
        let previous = store.devices[&target.id].key;
        store.devices.remove(&pending.id);
        store.retired.insert(previous);
        store.write(target);
        store.audit.push(audit.clone());
        Ok(true)
    }

    async fn delete(&self, device: &Device, audit: &Audit) -> DomainResult<bool> {
        let mut store = self.store();
        if !store.unchanged(device) {
            return Ok(false);
        }
        store.devices.remove(&device.id);
        // Deleting a device deletes the pending enrollments that would replace it.
        store
            .devices
            .retain(|_, other| other.replaces != Some(device.id));
        store
            .tokens
            .retain(|_, token| token.replaces != Some(device.id));
        store.retired.insert(device.key);
        store.audit.push(audit.clone());
        Ok(true)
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
        at: DateTime<Utc>,
        address: Option<&str>,
        settings: Option<u64>,
    ) -> DomainResult<()> {
        if let Some(device) = self.store().devices.get_mut(&id) {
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
        store.audit.push(audit.clone());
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
        store.audit.push(audit.clone());
        Ok(true)
    }

    async fn bump_settings(&self, audit: &Audit) -> DomainResult<()> {
        let mut store = self.store();
        for device in store.devices.values_mut() {
            device.settings += 1;
        }
        store.audit.push(audit.clone());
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
