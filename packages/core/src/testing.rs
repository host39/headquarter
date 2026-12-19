//! In-memory fakes of the ports and a fixed clock, for tests here and in other crates (feature
//! `testing`).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use headquarter_protocol::{KeyHash, TokenId};
use uuid::Uuid;

use crate::domains::devices::{
    Audit, Device, DeviceQuery, DeviceRepository, Enrollment, EnrollmentToken,
};
use crate::ports::clock::Clock;
use crate::shared::errors::DomainResult;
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
        let known = store.retired.contains(&device.key)
            || store.devices.values().any(|other| other.key == device.key);
        if known {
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
        store.devices.insert(device.id, device.clone());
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
        store.devices.insert(target.id, target.clone());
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
}
