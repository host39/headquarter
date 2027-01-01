//! Volatile firewall snapshots. A candidate is only an offer to ask the same live device to confirm
//! its revision and grant. Only a fresh, matching reply can release an entry to an authorized caller.

use std::collections::HashMap;
use std::sync::Arc;

use headquarter_core::FirewallReadAuthorization;
use headquarter_protocol::firewall_activity::{
    ActivityCacheStamp, ActivityHistoryPage, ActivityProjection, ActivityViewId,
};
use headquarter_protocol::firewall_policy::{
    FirewallPolicyResult, PolicyCacheProof, PolicyCacheSettings, PolicyCacheStamp,
    PolicyConditional, PolicySnapshot,
};
use headquarter_protocol::firewall_status::{StatusCacheStamp, StatusConditional};
use headquarter_protocol::{FirewallStatus, FirewallStatusReply, FirewallStatusResult};
use jiff::Timestamp;

use crate::helpers::firewall_cache::{StoredSnapshot, ValkeyReadCache};
use crate::helpers::firewall_reads::activity::ActivityView;
use crate::helpers::firewall_reads::{
    ConnectionId, DeviceStamp, Duration, Instant, Scope, Uuid, authority_current,
};

const MIB: usize = 1024 * 1024;
const MAX_BYTES: usize = 8 * MIB;
const MAX_ENTRIES: usize = 64;
const MAX_TTL_SECONDS: u64 = 3600;

pub(super) struct PolicyRead {
    pub scope: Scope,
    authority: FirewallReadAuthorization,
    pub condition: PolicyConditional,
    candidate: Option<u64>,
    pub(super) remote: Option<StoredSnapshot>,
    pub(super) loaded_remote: Option<PolicySnapshot>,
}

#[derive(Default)]
pub(super) struct PolicyQuery {
    pub refresh: bool,
    pub with_destinations: bool,
}

#[derive(Clone)]
pub(super) struct PolicyResult {
    pub result: FirewallPolicyResult,
    pub proof: Option<PolicyCacheProof>,
}

pub(super) struct StatusRead {
    scope: Scope,
    pub condition: StatusConditional,
    candidate: Option<u64>,
    pub(super) remote: Option<StoredSnapshot>,
    pub(super) loaded_remote: Option<FirewallStatus>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum CacheKind {
    Policy,
    Status,
    Activity,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey {
    scope: Scope,
    kind: CacheKind,
    view: Option<ActivityViewId>,
    with_destinations: bool,
}

impl CacheKey {
    fn policy(scope: Scope, with_destinations: bool) -> Self {
        Self {
            scope,
            kind: CacheKind::Policy,
            view: None,
            with_destinations,
        }
    }

    fn status(scope: Scope) -> Self {
        Self {
            scope,
            kind: CacheKind::Status,
            view: None,
            with_destinations: false,
        }
    }

    fn activity(view: &ActivityView) -> Self {
        Self {
            scope: view.scope,
            kind: CacheKind::Activity,
            view: Some(view.id),
            with_destinations: false,
        }
    }
}

#[derive(PartialEq, Eq)]
enum Stamp {
    Policy(PolicyCacheStamp),
    Status(StatusCacheStamp),
    Activity(ActivityCacheStamp),
}

impl Stamp {
    fn policy(&self) -> Option<&PolicyCacheStamp> {
        match self {
            Self::Policy(stamp) => Some(stamp),
            _ => None,
        }
    }

    fn status(&self) -> Option<&StatusCacheStamp> {
        match self {
            Self::Status(stamp) => Some(stamp),
            _ => None,
        }
    }

    fn context(&self) -> (&str, &str, &PolicyCacheSettings) {
        match self {
            Self::Policy(stamp) => (&stamp.device, &stamp.grant_generation, &stamp.cache),
            Self::Status(stamp) => (&stamp.device, &stamp.grant_generation, &stamp.cache),
            Self::Activity(stamp) => (&stamp.device, &stamp.grant_generation, &stamp.cache),
        }
    }

    fn agrees_with(&self, other: &Self) -> bool {
        let context = self.context();
        let other_context = other.context();
        match (self, other) {
            (Self::Policy(_), Self::Policy(_))
            | (Self::Status(_), Self::Status(_))
            | (Self::Activity(_), Self::Activity(_)) => self == other,
            (Self::Policy(policy), Self::Status(status))
            | (Self::Status(status), Self::Policy(policy)) => {
                context.0 != other_context.0
                    || (context == other_context
                        && policy.revisions.status_revision == status.status_revision)
            }
            _ => context.0 != other_context.0 || context == other_context,
        }
    }
}

enum Payload {
    Memory(Box<[u8]>),
    Valkey(StoredSnapshot),
}

impl Payload {
    fn size(&self) -> usize {
        match self {
            Self::Memory(bytes) => bytes.len(),
            Self::Valkey(key) => key.size(),
        }
    }

    fn remote(&self) -> Option<StoredSnapshot> {
        match self {
            Self::Memory(_) => None,
            Self::Valkey(key) => Some(key.clone()),
        }
    }

    fn matches_remote<T>(&self, remote: Option<&StoredSnapshot>, loaded: &Option<T>) -> bool {
        match self {
            Self::Memory(_) => true,
            Self::Valkey(key) => loaded.is_some() && remote.is_some_and(|remote| key.same(remote)),
        }
    }

    fn memory<T: serde::de::DeserializeOwned>(&self) -> Option<T> {
        match self {
            Self::Memory(bytes) => serde_json::from_slice(bytes).ok(),
            Self::Valkey(_) => None,
        }
    }
}

struct Entry {
    id: u64,
    connection: ConnectionId,
    device: DeviceStamp,
    authority: Option<FirewallReadAuthorization>,
    stamp: Stamp,
    limit: usize,
    payload: Payload,
    expiry: Instant,
    accessed: u64,
}

impl Entry {
    fn current(&self, now: Instant) -> bool {
        now < self.expiry && self.connection.live()
    }

    fn cost(&self) -> usize {
        // Reserve room for bounded revision strings, map bookkeeping, and the connection handle.
        self.payload.size() + 4096
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Payload::Valkey(key) = &self.payload {
            key.retire();
        }
    }
}

#[derive(Default)]
pub(super) struct ReadCache {
    entries: HashMap<CacheKey, Entry>,
    sequence: u64,
    bypass: bool,
    valkey: Option<Arc<ValkeyReadCache>>,
}

impl ReadCache {
    pub(super) fn use_valkey(&mut self, backend: Option<Arc<ValkeyReadCache>>) {
        self.bypass = true;
        self.entries.clear();
        self.valkey = backend;
    }

    fn enabled(&self) -> bool {
        !self.bypass
    }

    pub(super) fn can_replay_activity(&self, projection: ActivityProjection) -> bool {
        self.enabled() || (self.valkey.is_some() && projection == ActivityProjection::Redacted)
    }

    pub(super) fn observe(
        &mut self,
        device: Uuid,
        connection: &ConnectionId,
        state: Option<(CacheKind, bool, Option<DeviceStamp>)>,
        now: Instant,
        wall: Timestamp,
    ) {
        self.entries.retain(|key, entry| {
            entry.current(now)
                && entry
                    .authority
                    .is_none_or(|authority| authority_current(authority, wall))
                && (key.scope.device != device
                    || (entry.connection.same(connection)
                        && state.is_none_or(|(kind, supported, stamp)| {
                            key.kind != kind
                                || (supported
                                    && stamp.is_some_and(|stamp| {
                                        stamp == entry.device
                                            && entry
                                                .authority
                                                .is_none_or(|authority| stamp.authorizes(authority))
                                    }))
                        })))
        });
    }

    pub(super) fn invalidate(&mut self, device: Option<Uuid>) {
        self.entries
            .retain(|key, _| device.is_some_and(|id| id != key.scope.device));
    }

    pub(super) fn invalidate_kind(&mut self, device: Uuid, kind: CacheKind) {
        self.entries
            .retain(|key, _| key.scope.device != device || key.kind != kind);
    }

    pub(super) fn invalidate_stateless(&mut self, device: Option<Uuid>) {
        self.entries.retain(|key, _| {
            key.kind == CacheKind::Activity || device.is_some_and(|id| id != key.scope.device)
        });
    }

    pub(super) fn forget_activity(&mut self, view: &ActivityView) {
        self.entries.remove(&CacheKey::activity(view));
    }

    pub(super) fn has_activity(&self, view: &ActivityView, now: Instant) -> bool {
        self.activity_entry(view, now).is_some()
    }

    pub(super) fn activity_remote(
        &self,
        view: &ActivityView,
        now: Instant,
    ) -> Option<StoredSnapshot> {
        self.activity_entry(view, now)?.payload.remote()
    }

    pub(super) fn activity_candidate_current(
        &self,
        view: &ActivityView,
        key: Option<&StoredSnapshot>,
        page: &Option<ActivityHistoryPage>,
        now: Instant,
    ) -> bool {
        self.activity_entry(view, now)
            .is_some_and(|entry| entry.payload.matches_remote(key, page))
    }

    fn activity_entry(&self, view: &ActivityView, now: Instant) -> Option<&Entry> {
        self.entry(
            CacheKey::activity(view),
            &view.connection,
            view.stamp,
            Some(view.authority),
            now,
        )
    }

    pub(super) fn remember_activity(
        &mut self,
        view: &ActivityView,
        proof: ActivityCacheStamp,
        page: &ActivityHistoryPage,
        now: Instant,
        wall: Timestamp,
    ) {
        if !self.can_replay_activity(view.projection)
            || !proof.can_reuse()
            || page.has_older
            || !page.can_read_changes
            || page.generation != proof.activity_generation
        {
            return;
        }
        let ttl = proof.cache.activity_ttl_seconds;
        let mut expiry = expires(view.opened, ttl).min(view.expires);
        if self.valkey.is_some() {
            expiry = expiry
                .min(expires(view.opened, 60))
                .min(valkey_grant_expiry(now, wall, view.authority));
        }
        if now >= expiry {
            return;
        }
        let payload = if let Some(valkey) = &self.valkey {
            let Some(stored) = valkey.store_activity(page, expiry) else {
                return;
            };
            Payload::Valkey(stored)
        } else {
            let Ok(bytes) = serde_json::to_vec(page) else {
                return;
            };
            Payload::Memory(bytes.into_boxed_slice())
        };
        let limit = memory_limit(proof.cache.max_memory_mb);
        let stamp = Stamp::Activity(proof);
        self.observe_proof(view.scope.device, &stamp);
        let id = self.next();
        self.store(
            CacheKey::activity(view),
            Entry {
                id,
                connection: view.connection.clone(),
                device: view.stamp,
                authority: Some(view.authority),
                stamp,
                limit,
                payload,
                expiry,
                accessed: id,
            },
            now,
        );
    }

    pub(super) fn repeat_activity(
        &mut self,
        view: &ActivityView,
        proof: ActivityCacheStamp,
        now: Instant,
        remote: Option<(&StoredSnapshot, &mut Option<ActivityHistoryPage>)>,
    ) -> Option<ActivityHistoryPage> {
        let stamp = Stamp::Activity(proof);
        self.observe_proof(view.scope.device, &stamp);
        if self.activity_entry(view, now)?.stamp != stamp {
            return None;
        }
        let access = self.next();
        let entry = self.entries.get_mut(&CacheKey::activity(view))?;
        let page = match &entry.payload {
            Payload::Memory(_) => entry.payload.memory(),
            Payload::Valkey(key) => {
                let (candidate, loaded) = remote?;
                if !key.same(candidate) {
                    return None;
                }
                loaded.take()
            }
        };
        entry.accessed = access;
        page
    }

    fn observe_proof(&mut self, device: Uuid, stamp: &Stamp) {
        self.entries
            .retain(|key, entry| key.scope.device != device || entry.stamp.agrees_with(stamp));
    }

    pub(super) fn leave(&mut self, connection: &ConnectionId) {
        self.entries
            .retain(|_, entry| !entry.connection.same(connection));
    }

    pub(super) fn forget_policy_destinations(&mut self, device: Uuid) {
        self.entries
            .retain(|key, _| key.scope.device != device || !key.with_destinations);
    }

    pub(super) fn purge_sessions(&mut self, revoked: impl Fn(Scope) -> bool) {
        self.entries.retain(|key, _| !revoked(key.scope));
    }

    pub(super) fn revoke_account(&mut self, account: Uuid, keep_status_session: Option<Uuid>) {
        self.entries.retain(|key, entry| {
            entry
                .authority
                .is_none_or(|authority| authority.owner != account)
                && (key.scope.caller != account
                    || (key.kind == CacheKind::Status
                        && Some(key.scope.session) == keep_status_session))
        });
    }

    pub(super) fn prepare(
        &self,
        scope: Scope,
        connection: &ConnectionId,
        device: DeviceStamp,
        authority: FirewallReadAuthorization,
        query: PolicyQuery,
        now: Instant,
    ) -> PolicyRead {
        let entry = if query.refresh {
            None
        } else {
            self.entry(
                CacheKey::policy(scope, query.with_destinations),
                connection,
                device,
                Some(authority),
                now,
            )
        };
        PolicyRead {
            scope,
            authority,
            candidate: entry.map(|entry| entry.id),
            remote: entry.and_then(|entry| entry.payload.remote()),
            loaded_remote: None,
            condition: PolicyConditional {
                known: entry.and_then(|entry| entry.stamp.policy()).cloned(),
                with_destinations: query.with_destinations,
            },
        }
    }

    pub(super) fn recheck(
        &self,
        read: &mut PolicyRead,
        connection: &ConnectionId,
        device: DeviceStamp,
        now: Instant,
    ) {
        if !self.matches(read, connection, device, now) {
            read.candidate = None;
            read.condition.known = None;
            read.remote = None;
            read.loaded_remote = None;
        }
    }

    pub(super) fn deliver(
        &mut self,
        read: Option<&PolicyRead>,
        connection: &ConnectionId,
        device: DeviceStamp,
        packet: PolicyResult,
        time: (Instant, Timestamp),
    ) -> FirewallPolicyResult {
        let PolicyResult { result, proof } = packet;
        let Some(read) = read else {
            return match result {
                FirewallPolicyResult::Unchanged => FirewallPolicyResult::Unavailable,
                _ => result,
            };
        };
        let device_id = read.scope.device;
        let Some(proof) = proof else {
            // Lost grants, unsupported proof or a failed live read cannot leave a usable candidate.
            self.invalidate_kind(device_id, CacheKind::Policy);
            return match result {
                FirewallPolicyResult::Unchanged => FirewallPolicyResult::Unavailable,
                _ => result,
            };
        };
        self.observe_proof(device_id, &Stamp::Policy(proof.stamp.clone()));
        match result {
            FirewallPolicyResult::Available(snapshot) => {
                self.insert(
                    read,
                    connection.clone(),
                    device,
                    proof.stamp,
                    &snapshot,
                    time,
                );
                FirewallPolicyResult::Available(snapshot)
            }
            FirewallPolicyResult::Unchanged => {
                self.confirm(read, connection, device, &proof, time.0)
            }
            _ => {
                self.invalidate_kind(device_id, CacheKind::Policy);
                result
            }
        }
    }

    fn confirm(
        &mut self,
        read: &PolicyRead,
        connection: &ConnectionId,
        device: DeviceStamp,
        proof: &PolicyCacheProof,
        now: Instant,
    ) -> FirewallPolicyResult {
        if read.condition.known.as_ref() != Some(&proof.stamp)
            || !self.matches(read, connection, device, now)
        {
            return FirewallPolicyResult::Unavailable;
        }
        let access = self.next();
        let Some(entry) = self.entries.get_mut(&CacheKey::policy(
            read.scope,
            read.condition.with_destinations,
        )) else {
            return FirewallPolicyResult::Unavailable;
        };
        entry.accessed = access;
        let snapshot = match &entry.payload {
            Payload::Memory(_) => entry.payload.memory(),
            Payload::Valkey(_) => read.loaded_remote.clone(),
        };
        snapshot.map_or(
            FirewallPolicyResult::Unavailable,
            FirewallPolicyResult::Available,
        )
    }

    fn entry(
        &self,
        key: CacheKey,
        connection: &ConnectionId,
        device: DeviceStamp,
        authority: Option<FirewallReadAuthorization>,
        now: Instant,
    ) -> Option<&Entry> {
        self.entries.get(&key).filter(|entry| {
            entry.current(now)
                && entry.connection.same(connection)
                && entry.device == device
                && entry.authority == authority
                && authority.is_none_or(|authority| device.authorizes(authority))
        })
    }

    fn matches(
        &self,
        read: &PolicyRead,
        connection: &ConnectionId,
        device: DeviceStamp,
        now: Instant,
    ) -> bool {
        self.entry(
            CacheKey::policy(read.scope, read.condition.with_destinations),
            connection,
            device,
            Some(read.authority),
            now,
        )
        .is_some_and(|entry| {
            Some(entry.id) == read.candidate
                && read.condition.known.as_ref() == entry.stamp.policy()
                && entry
                    .payload
                    .matches_remote(read.remote.as_ref(), &read.loaded_remote)
        })
    }

    fn insert(
        &mut self,
        read: &PolicyRead,
        connection: ConnectionId,
        device: DeviceStamp,
        stamp: PolicyCacheStamp,
        snapshot: &PolicySnapshot,
        (now, wall): (Instant, Timestamp),
    ) {
        let key = CacheKey::policy(read.scope, read.condition.with_destinations);
        self.entries.remove(&key);
        if !stamp.can_reuse() || stamp.revisions != snapshot.revisions {
            return;
        }
        let ttl = stamp.cache.rules_ttl_seconds;
        let limit = memory_limit(stamp.cache.max_memory_mb);
        let (payload, expiry) = if let Some(valkey) = &self.valkey {
            if read.condition.with_destinations {
                return;
            }
            let expiry =
                expires(now, ttl.min(60)).min(valkey_grant_expiry(now, wall, read.authority));
            let Some(stored) = valkey.store_policy(snapshot, expiry) else {
                return;
            };
            (Payload::Valkey(stored), expiry)
        } else if self.enabled() {
            let Ok(bytes) = serde_json::to_vec(snapshot) else {
                return;
            };
            (Payload::Memory(bytes.into_boxed_slice()), expires(now, ttl))
        } else {
            return;
        };
        let id = self.next();
        self.store(
            key,
            Entry {
                id,
                connection,
                device,
                authority: Some(read.authority),
                stamp: Stamp::Policy(stamp),
                limit,
                payload,
                expiry,
                accessed: id,
            },
            now,
        );
    }

    pub(super) fn prepare_status(
        &self,
        scope: Scope,
        connection: &ConnectionId,
        device: DeviceStamp,
        refresh: bool,
        now: Instant,
    ) -> StatusRead {
        let entry = if refresh {
            None
        } else {
            self.entry(CacheKey::status(scope), connection, device, None, now)
        };
        StatusRead {
            scope,
            candidate: entry.map(|entry| entry.id),
            remote: entry.and_then(|entry| entry.payload.remote()),
            loaded_remote: None,
            condition: StatusConditional {
                known: entry.and_then(|entry| entry.stamp.status()).cloned(),
            },
        }
    }

    pub(super) fn recheck_status(
        &self,
        read: &mut StatusRead,
        connection: &ConnectionId,
        device: DeviceStamp,
        now: Instant,
    ) {
        if !self.matches_status(read, connection, device, now) {
            read.candidate = None;
            read.condition.known = None;
            read.remote = None;
            read.loaded_remote = None;
        }
    }

    pub(super) fn deliver_status(
        &mut self,
        read: Option<&StatusRead>,
        device_id: Uuid,
        connection: &ConnectionId,
        device: DeviceStamp,
        reply: &FirewallStatusReply,
        now: Instant,
    ) -> FirewallStatusResult {
        use FirewallStatusResult::{Available, Unavailable, Unchanged};

        let Some(read) = read else {
            return if reply.result == Unchanged {
                Unavailable
            } else {
                reply.result.clone()
            };
        };
        let Some(proof) = reply.cache_proof.as_ref() else {
            self.invalidate_kind(device_id, CacheKind::Status);
            return if reply.result == Unchanged {
                Unavailable
            } else {
                reply.result.clone()
            };
        };
        self.observe_proof(device_id, &Stamp::Status(proof.clone()));
        let key = CacheKey::status(read.scope);
        match &reply.result {
            Available(snapshot) => {
                self.insert_status(
                    key,
                    connection.clone(),
                    device,
                    proof.clone(),
                    snapshot,
                    now,
                );
                Available(snapshot.clone())
            }
            Unchanged
                if read.condition.known.as_ref() == Some(proof)
                    && self.matches_status(read, connection, device, now) =>
            {
                let access = self.next();
                let Some(entry) = self.entries.get_mut(&key) else {
                    return Unavailable;
                };
                entry.accessed = access;
                let snapshot = match &entry.payload {
                    Payload::Memory(_) => entry.payload.memory(),
                    Payload::Valkey(_) => read.loaded_remote.clone(),
                };
                snapshot.map_or(Unavailable, Available)
            }
            _ => Unavailable,
        }
    }

    fn matches_status(
        &self,
        read: &StatusRead,
        connection: &ConnectionId,
        device: DeviceStamp,
        now: Instant,
    ) -> bool {
        self.entry(CacheKey::status(read.scope), connection, device, None, now)
            .is_some_and(|entry| {
                Some(entry.id) == read.candidate
                    && read.condition.known.as_ref() == entry.stamp.status()
                    && entry
                        .payload
                        .matches_remote(read.remote.as_ref(), &read.loaded_remote)
            })
    }

    fn insert_status(
        &mut self,
        key: CacheKey,
        connection: ConnectionId,
        device: DeviceStamp,
        stamp: StatusCacheStamp,
        snapshot: &FirewallStatus,
        now: Instant,
    ) {
        self.entries.remove(&key);
        if !stamp.can_reuse() || stamp.status_revision != snapshot.status_revision() {
            return;
        }
        let limit = memory_limit(stamp.cache.max_memory_mb);
        let ttl = stamp.cache.status_ttl_seconds;
        let (payload, expiry) = if let Some(valkey) = &self.valkey {
            let expiry = expires(now, ttl.min(60));
            let Some(stored) = valkey.store_status(snapshot, expiry) else {
                return;
            };
            (Payload::Valkey(stored), expiry)
        } else if self.enabled() {
            let Ok(bytes) = serde_json::to_vec(snapshot) else {
                return;
            };
            (Payload::Memory(bytes.into_boxed_slice()), expires(now, ttl))
        } else {
            return;
        };
        let id = self.next();
        self.store(
            key,
            Entry {
                id,
                connection,
                device,
                authority: None,
                stamp: Stamp::Status(stamp),
                limit,
                payload,
                expiry,
                accessed: id,
            },
            now,
        );
    }

    fn store(&mut self, key: CacheKey, entry: Entry, now: Instant) {
        self.entries.retain(|_, entry| entry.current(now));
        let device = key.scope.device;
        let limit = self
            .entries
            .iter()
            .filter(|(candidate, _)| candidate.scope.device == device)
            .map(|(_, existing)| existing.limit)
            .fold(entry.limit, usize::min);
        if entry.cost() > limit {
            return;
        }
        while self.cost(Some(device)) + entry.cost() > limit {
            self.evict(Some(device));
        }
        while self.entries.len() >= MAX_ENTRIES || self.cost(None) + entry.cost() > MAX_BYTES {
            self.evict(None);
        }
        self.entries.insert(key, entry);
    }

    fn cost(&self, device: Option<Uuid>) -> usize {
        self.entries
            .iter()
            .filter(|(key, _)| device.is_none_or(|id| key.scope.device == id))
            .map(|(_, entry)| entry.cost())
            .sum()
    }

    fn evict(&mut self, device: Option<Uuid>) {
        let oldest = self
            .entries
            .iter()
            .filter(|(key, _)| device.is_none_or(|id| key.scope.device == id))
            .min_by_key(|(_, entry)| entry.accessed)
            .map(|(key, _)| *key);
        if let Some(oldest) = oldest {
            self.entries.remove(&oldest);
        }
    }

    fn next(&mut self) -> u64 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }
}

fn memory_limit(max_memory_mb: u64) -> usize {
    max_memory_mb
        .saturating_mul(MIB as u64)
        .min(MAX_BYTES as u64) as usize
}

fn valkey_grant_expiry(
    now: Instant,
    wall: Timestamp,
    authority: FirewallReadAuthorization,
) -> Instant {
    let remaining = authority
        .expires_at
        .map_or(Duration::from_secs(60), |expiry| {
            Duration::try_from(expiry.duration_since(wall))
                .unwrap_or_default()
                .min(Duration::from_secs(60))
        });
    now + remaining
}

fn expires(now: Instant, ttl: u64) -> Instant {
    now + Duration::from_secs(ttl.min(MAX_TTL_SECONDS))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use headquarter_protocol::Secret;
    use headquarter_protocol::firewall_policy::{PolicyCacheSettings, PolicyRevisions};

    use super::*;

    fn proof() -> PolicyCacheProof {
        PolicyCacheProof {
            version: PolicyCacheProof::VERSION,
            stamp: PolicyCacheStamp {
                device: "fixture-daemon".to_owned(),
                grant_generation: "grant:1".to_owned(),
                cache: PolicyCacheSettings {
                    enabled: true,
                    generation: "cache:1".to_owned(),
                    status_ttl_seconds: 30,
                    rules_ttl_seconds: 30,
                    activity_ttl_seconds: 30,
                    max_memory_mb: 1,
                },
                revisions: PolicyRevisions {
                    rules_revision: "rules:1".to_owned(),
                    status_revision: "status:1".to_owned(),
                    inventory_revision: None,
                },
            },
        }
    }

    fn snapshot(proof: &PolicyCacheProof) -> PolicySnapshot {
        PolicySnapshot {
            revisions: proof.stamp.revisions.clone(),
            policy_version: 1,
            saved_policy_version: 1,
            with_destinations: false,
            rules: Vec::new(),
            workloads: Vec::new(),
            image_rules: Vec::new(),
        }
    }

    #[test]
    fn status_proof_preserves_ttl_and_evicts_policy_on_the_same_daemon_revision_change() {
        let mut cache = ReadCache::default();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (device, authority) = DeviceStamp::test_authority();
        let scope = Scope {
            device: Uuid::now_v7(),
            caller: Uuid::now_v7(),
            session: Uuid::now_v7(),
        };
        let now = Instant::now();
        let mut policy = proof();
        policy.stamp.cache.status_ttl_seconds = 3;
        let seed = cache.prepare(
            scope,
            &connection,
            device,
            authority,
            PolicyQuery::default(),
            now,
        );
        cache.insert(
            &seed,
            connection.clone(),
            device,
            policy.stamp.clone(),
            &snapshot(&policy),
            (now, Timestamp::UNIX_EPOCH),
        );
        let proof = StatusCacheStamp {
            device: policy.stamp.device,
            grant_generation: "status-grant:1".to_owned(),
            cache: policy.stamp.cache,
            status_revision: "status:2".to_owned(),
        };
        let full = FirewallStatusReply {
            nonce: Secret([1; 16]),
            result: FirewallStatusResult::Available(
                FirewallStatus::new(true, true, proof.status_revision.clone()).unwrap(),
            ),
            sent: 1,
            cache_proof: Some(proof.clone()),
        };
        let status = cache.prepare_status(scope, &connection, device, false, now);
        assert_eq!(
            cache.deliver_status(Some(&status), scope.device, &connection, device, &full, now),
            full.result
        );
        assert!(
            cache
                .prepare(
                    scope,
                    &connection,
                    device,
                    authority,
                    PolicyQuery::default(),
                    now
                )
                .condition
                .known
                .is_none()
        );

        let hit = cache.prepare_status(scope, &connection, device, false, now);
        assert_eq!(hit.condition.known.as_ref(), Some(&proof));
        let unchanged = FirewallStatusReply {
            result: FirewallStatusResult::Unchanged,
            ..full.clone()
        };
        assert_eq!(
            cache.deliver_status(
                Some(&hit),
                scope.device,
                &connection,
                device,
                &unchanged,
                now + Duration::from_secs(2)
            ),
            full.result
        );
        assert_eq!(
            cache.deliver_status(
                Some(&hit),
                scope.device,
                &connection,
                device,
                &unchanged,
                now + Duration::from_secs(3)
            ),
            FirewallStatusResult::Unavailable,
        );
    }

    #[test]
    fn matching_live_proof_can_reuse_a_snapshot_without_extending_expiry() {
        let mut cache = ReadCache::default();
        let lifetime = Arc::new(());
        let other_lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let other = ConnectionId::new(&other_lifetime);
        let (device, authority) = DeviceStamp::test_authority();
        let scope = Scope {
            device: Uuid::now_v7(),
            caller: Uuid::now_v7(),
            session: Uuid::now_v7(),
        };
        let now = Instant::now();
        let proof = proof();
        let fresh = cache.prepare(
            scope,
            &connection,
            device,
            authority,
            PolicyQuery::default(),
            now,
        );
        assert!(fresh.condition.known.is_none());
        assert!(matches!(
            cache.deliver(
                Some(&fresh),
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Available(snapshot(&proof)),
                    proof: Some(proof.clone())
                },
                (now, Timestamp::UNIX_EPOCH)
            ),
            FirewallPolicyResult::Available(_)
        ));
        assert!(
            cache
                .prepare(
                    scope,
                    &other,
                    device,
                    authority,
                    PolicyQuery::default(),
                    now
                )
                .condition
                .known
                .is_none()
        );
        assert!(
            cache
                .prepare(
                    Scope {
                        session: Uuid::now_v7(),
                        ..scope
                    },
                    &connection,
                    device,
                    authority,
                    PolicyQuery::default(),
                    now
                )
                .condition
                .known
                .is_none()
        );
        assert!(
            cache
                .prepare(
                    scope,
                    &connection,
                    device,
                    authority,
                    PolicyQuery {
                        refresh: true,
                        ..PolicyQuery::default()
                    },
                    now
                )
                .condition
                .known
                .is_none()
        );
        let candidate = cache.prepare(
            scope,
            &connection,
            device,
            authority,
            PolicyQuery::default(),
            now,
        );
        assert_eq!(candidate.condition.known.as_ref(), Some(&proof.stamp));
        let reissued = FirewallReadAuthorization {
            revision: authority.revision + 1,
            ..authority
        };
        assert!(
            cache
                .prepare(
                    scope,
                    &connection,
                    device,
                    reissued,
                    PolicyQuery::default(),
                    now
                )
                .condition
                .known
                .is_none()
        );
        assert!(matches!(
            cache.deliver(
                Some(&candidate),
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Unchanged,
                    proof: Some(proof.clone())
                },
                (now + Duration::from_secs(29), Timestamp::UNIX_EPOCH)
            ),
            FirewallPolicyResult::Available(_)
        ));
        assert!(matches!(
            cache.deliver(
                Some(&candidate),
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Unchanged,
                    proof: Some(proof)
                },
                (now + Duration::from_secs(30), Timestamp::UNIX_EPOCH)
            ),
            FirewallPolicyResult::Unavailable
        ));
    }

    #[test]
    fn replaced_candidate_and_dead_connection_cannot_release_an_entry() {
        let mut cache = ReadCache::default();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (device, authority) = DeviceStamp::test_authority();
        let scope = Scope {
            device: Uuid::now_v7(),
            caller: Uuid::now_v7(),
            session: Uuid::now_v7(),
        };
        let now = Instant::now();
        let proof = proof();
        let insert = |cache: &mut ReadCache| {
            let read = cache.prepare(
                scope,
                &connection,
                device,
                authority,
                PolicyQuery {
                    refresh: true,
                    ..PolicyQuery::default()
                },
                now,
            );
            let _ = cache.deliver(
                Some(&read),
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Available(snapshot(&proof)),
                    proof: Some(proof.clone()),
                },
                (now, Timestamp::UNIX_EPOCH),
            );
        };
        insert(&mut cache);
        let old = cache.prepare(
            scope,
            &connection,
            device,
            authority,
            PolicyQuery::default(),
            now,
        );
        cache.invalidate(Some(scope.device));
        insert(&mut cache);
        assert!(matches!(
            cache.confirm(&old, &connection, device, &proof, now),
            FirewallPolicyResult::Unavailable
        ));
        assert!(
            cache
                .prepare(
                    scope,
                    &connection,
                    device,
                    authority,
                    PolicyQuery::default(),
                    now
                )
                .condition
                .known
                .is_some()
        );
        drop(lifetime);
        assert!(
            cache
                .prepare(
                    scope,
                    &connection,
                    device,
                    authority,
                    PolicyQuery::default(),
                    now
                )
                .condition
                .known
                .is_none()
        );
        cache.observe(scope.device, &connection, None, now, Timestamp::now());
        assert!(cache.entries.is_empty());
    }
    #[test]
    fn bounded_cache_evicts_the_least_recently_used_and_purges_on_sign_out() {
        let mut cache = ReadCache::default();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (device, authority) = DeviceStamp::test_authority();
        let now = Instant::now();
        let proof = proof();
        let scope = Scope {
            device: Uuid::now_v7(),
            caller: Uuid::now_v7(),
            session: Uuid::now_v7(),
        };
        let sessions: Vec<_> = (0..=MAX_ENTRIES)
            .map(|id| Scope {
                session: Uuid::from_u128(id as u128 + 1),
                ..scope
            })
            .collect();
        let insert = |cache: &mut ReadCache, scope| {
            let read = cache.prepare(
                scope,
                &connection,
                device,
                authority,
                PolicyQuery {
                    refresh: true,
                    ..PolicyQuery::default()
                },
                now,
            );
            cache.insert(
                &read,
                connection.clone(),
                device,
                proof.stamp.clone(),
                &snapshot(&proof),
                (now, Timestamp::UNIX_EPOCH),
            )
        };
        for &scope in &sessions[..MAX_ENTRIES] {
            insert(&mut cache, scope);
        }
        let first = cache.prepare(
            sessions[0],
            &connection,
            device,
            authority,
            PolicyQuery::default(),
            now,
        );
        assert!(matches!(
            cache.confirm(&first, &connection, device, &proof, now),
            FirewallPolicyResult::Available(_)
        ));
        let status_scope = sessions[MAX_ENTRIES];
        let status_proof = StatusCacheStamp {
            device: proof.stamp.device.clone(),
            grant_generation: proof.stamp.grant_generation.clone(),
            cache: proof.stamp.cache.clone(),
            status_revision: proof.stamp.revisions.status_revision.clone(),
        };
        let status_key = CacheKey::status(status_scope);
        let status =
            FirewallStatus::new(true, false, status_proof.status_revision.clone()).unwrap();
        let changed_grant = StatusCacheStamp {
            grant_generation: "another-grant".to_owned(),
            ..status_proof.clone()
        };
        assert!(!Stamp::Policy(proof.stamp.clone()).agrees_with(&Stamp::Status(changed_grant)));
        cache.insert_status(
            status_key,
            connection.clone(),
            device,
            status_proof,
            &status,
            now,
        );
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.entries.contains_key(&status_key));
        assert!(
            cache
                .entries
                .contains_key(&CacheKey::policy(sessions[0], false))
        );
        assert!(
            !cache
                .entries
                .contains_key(&CacheKey::policy(sessions[1], false))
        );
        cache.purge_sessions(|scope| scope.session == sessions[0].session);
        assert!(
            !cache
                .entries
                .contains_key(&CacheKey::policy(sessions[0], false))
        );
        cache.leave(&connection);
        assert!(cache.entries.is_empty());
    }
}
