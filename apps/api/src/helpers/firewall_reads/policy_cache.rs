//! Volatile policy snapshots. A candidate is only an offer to ask the same live device to confirm
//! its revision and grant. Only a fresh, matching reply can release an entry to an authorized caller.

use std::collections::HashMap;

use headquarter_core::FirewallReadAuthorization;
use headquarter_protocol::firewall_policy::{
    FirewallPolicyResult, PolicyCacheProof, PolicyCacheStamp, PolicyConditional, PolicySnapshot,
};
use jiff::Timestamp;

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
}

#[derive(Clone)]
pub(super) struct PolicyResult {
    pub result: FirewallPolicyResult,
    pub proof: Option<PolicyCacheProof>,
}

struct Entry {
    id: u64,
    connection: ConnectionId,
    device: DeviceStamp,
    authority: FirewallReadAuthorization,
    stamp: PolicyCacheStamp,
    bytes: Box<[u8]>,
    expiry: Instant,
    accessed: u64,
}

impl Entry {
    fn current(&self, now: Instant) -> bool {
        now < self.expiry && self.connection.live()
    }

    fn cost(&self) -> usize {
        // Reserve room for bounded revision strings, map bookkeeping, and the connection handle.
        self.bytes.len() + 4096
    }
}

#[derive(Default)]
pub(super) struct PolicyCache {
    entries: HashMap<Scope, Entry>,
    sequence: u64,
}

impl PolicyCache {
    pub(super) fn observe(
        &mut self,
        device: Uuid,
        connection: &ConnectionId,
        state: Option<(bool, Option<DeviceStamp>)>,
        now: Instant,
        wall: Timestamp,
    ) {
        self.entries.retain(|scope, entry| {
            entry.current(now)
                && authority_current(entry.authority, wall)
                && (scope.device != device
                    || (entry.connection.same(connection)
                        && state.is_none_or(|(supported, stamp)| {
                            supported
                                && stamp.is_some_and(|stamp| {
                                    stamp == entry.device && stamp.authorizes(entry.authority)
                                })
                        })))
        });
    }

    pub(super) fn invalidate(&mut self, device: Option<Uuid>) {
        self.entries
            .retain(|scope, _| device.is_some_and(|id| id != scope.device));
    }

    pub(super) fn leave(&mut self, connection: &ConnectionId) {
        self.entries
            .retain(|_, entry| !entry.connection.same(connection));
    }

    pub(super) fn purge_sessions(&mut self, revoked: impl Fn(Scope) -> bool) {
        self.entries.retain(|scope, _| !revoked(*scope));
    }

    pub(super) fn revoke_account(&mut self, account: Uuid) {
        self.entries
            .retain(|scope, entry| scope.caller != account && entry.authority.owner != account);
    }

    pub(super) fn prepare(
        &self,
        scope: Scope,
        connection: &ConnectionId,
        device: DeviceStamp,
        authority: FirewallReadAuthorization,
        refresh: bool,
        now: Instant,
    ) -> PolicyRead {
        let entry = if refresh {
            None
        } else {
            self.entry(scope, connection, device, authority, now)
        };
        PolicyRead {
            scope,
            authority,
            candidate: entry.map(|entry| entry.id),
            condition: PolicyConditional {
                known: entry.map(|entry| entry.stamp.clone()),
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
        }
    }

    pub(super) fn deliver(
        &mut self,
        read: Option<&PolicyRead>,
        device_id: Uuid,
        connection: &ConnectionId,
        device: DeviceStamp,
        packet: PolicyResult,
        now: Instant,
    ) -> FirewallPolicyResult {
        let PolicyResult { result, proof } = packet;
        let Some(read) = read else {
            return match result {
                FirewallPolicyResult::Unchanged => FirewallPolicyResult::Unavailable,
                _ => result,
            };
        };
        let Some(proof) = proof else {
            // Lost grants, unsupported proof or a failed live read cannot leave a usable candidate.
            self.invalidate(Some(device_id));
            return match result {
                FirewallPolicyResult::Unchanged => FirewallPolicyResult::Unavailable,
                _ => result,
            };
        };
        self.entries
            .retain(|scope, entry| scope.device != device_id || entry.stamp == proof.stamp);
        match result {
            FirewallPolicyResult::Available(snapshot) => {
                self.insert(
                    read,
                    connection.clone(),
                    device,
                    proof.stamp,
                    &snapshot,
                    now,
                );
                FirewallPolicyResult::Available(snapshot)
            }
            FirewallPolicyResult::Unchanged => self.confirm(read, connection, device, &proof, now),
            _ => {
                self.invalidate(Some(device_id));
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
        let Some(entry) = self.entries.get_mut(&read.scope) else {
            return FirewallPolicyResult::Unavailable;
        };
        entry.accessed = access;
        serde_json::from_slice(&entry.bytes).ok().map_or(
            FirewallPolicyResult::Unavailable,
            FirewallPolicyResult::Available,
        )
    }

    fn entry(
        &self,
        scope: Scope,
        connection: &ConnectionId,
        device: DeviceStamp,
        authority: FirewallReadAuthorization,
        now: Instant,
    ) -> Option<&Entry> {
        self.entries.get(&scope).filter(|entry| {
            entry.current(now)
                && entry.connection.same(connection)
                && entry.device == device
                && entry.authority == authority
                && device.authorizes(authority)
        })
    }

    fn matches(
        &self,
        read: &PolicyRead,
        connection: &ConnectionId,
        device: DeviceStamp,
        now: Instant,
    ) -> bool {
        self.entry(read.scope, connection, device, read.authority, now)
            .is_some_and(|entry| {
                Some(entry.id) == read.candidate
                    && read.condition.known.as_ref() == Some(&entry.stamp)
            })
    }

    fn insert(
        &mut self,
        read: &PolicyRead,
        connection: ConnectionId,
        device: DeviceStamp,
        stamp: PolicyCacheStamp,
        snapshot: &PolicySnapshot,
        now: Instant,
    ) {
        let scope = read.scope;
        self.entries.remove(&scope);
        if !stamp.can_reuse() || stamp.revisions != snapshot.revisions {
            return;
        }
        let ttl = stamp.cache.rules_ttl_seconds.min(MAX_TTL_SECONDS);
        let limit = stamp
            .cache
            .max_memory_mb
            .saturating_mul(MIB as u64)
            .min(MAX_BYTES as u64) as usize;
        let Ok(bytes) = serde_json::to_vec(snapshot) else {
            return;
        };
        let id = self.next();
        let entry = Entry {
            id,
            connection,
            device,
            authority: read.authority,
            stamp,
            bytes: bytes.into_boxed_slice(),
            expiry: now + Duration::from_secs(ttl),
            accessed: id,
        };
        if entry.cost() > limit {
            return;
        }
        self.entries.retain(|_, entry| entry.current(now));
        while self.cost(Some(scope.device)) + entry.cost() > limit {
            self.evict(Some(scope.device));
        }
        while self.entries.len() >= MAX_ENTRIES || self.cost(None) + entry.cost() > MAX_BYTES {
            self.evict(None);
        }
        self.entries.insert(scope, entry);
    }

    fn cost(&self, device: Option<Uuid>) -> usize {
        self.entries
            .iter()
            .filter(|(scope, _)| device.is_none_or(|id| scope.device == id))
            .map(|(_, entry)| entry.cost())
            .sum()
    }

    fn evict(&mut self, device: Option<Uuid>) {
        let oldest = self
            .entries
            .iter()
            .filter(|(scope, _)| device.is_none_or(|id| scope.device == id))
            .min_by_key(|(_, entry)| entry.accessed)
            .map(|(scope, _)| *scope);
        if let Some(oldest) = oldest {
            self.entries.remove(&oldest);
        }
    }

    fn next(&mut self) -> u64 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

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
            rules: Vec::new(),
            workloads: Vec::new(),
        }
    }

    #[test]
    fn matching_live_proof_can_reuse_a_snapshot_without_extending_expiry() {
        let mut cache = PolicyCache::default();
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
        let fresh = cache.prepare(scope, &connection, device, authority, false, now);
        assert!(fresh.condition.known.is_none());
        assert!(matches!(
            cache.deliver(
                Some(&fresh),
                scope.device,
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Available(snapshot(&proof)),
                    proof: Some(proof.clone())
                },
                now
            ),
            FirewallPolicyResult::Available(_)
        ));
        assert!(
            cache
                .prepare(scope, &other, device, authority, false, now)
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
                    false,
                    now
                )
                .condition
                .known
                .is_none()
        );
        assert!(
            cache
                .prepare(scope, &connection, device, authority, true, now)
                .condition
                .known
                .is_none()
        );
        let candidate = cache.prepare(scope, &connection, device, authority, false, now);
        assert_eq!(candidate.condition.known.as_ref(), Some(&proof.stamp));
        let reissued = FirewallReadAuthorization {
            revision: authority.revision + 1,
            ..authority
        };
        assert!(
            cache
                .prepare(scope, &connection, device, reissued, false, now)
                .condition
                .known
                .is_none()
        );
        assert!(matches!(
            cache.deliver(
                Some(&candidate),
                scope.device,
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Unchanged,
                    proof: Some(proof.clone())
                },
                now + Duration::from_secs(29)
            ),
            FirewallPolicyResult::Available(_)
        ));
        assert!(matches!(
            cache.deliver(
                Some(&candidate),
                scope.device,
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Unchanged,
                    proof: Some(proof)
                },
                now + Duration::from_secs(30)
            ),
            FirewallPolicyResult::Unavailable
        ));
    }

    #[test]
    fn replaced_candidate_and_dead_connection_cannot_release_an_entry() {
        let mut cache = PolicyCache::default();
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
        let insert = |cache: &mut PolicyCache| {
            let read = cache.prepare(scope, &connection, device, authority, true, now);
            let _ = cache.deliver(
                Some(&read),
                scope.device,
                &connection,
                device,
                PolicyResult {
                    result: FirewallPolicyResult::Available(snapshot(&proof)),
                    proof: Some(proof.clone()),
                },
                now,
            );
        };
        insert(&mut cache);
        let old = cache.prepare(scope, &connection, device, authority, false, now);
        cache.invalidate(Some(scope.device));
        insert(&mut cache);
        assert!(matches!(
            cache.confirm(&old, &connection, device, &proof, now),
            FirewallPolicyResult::Unavailable
        ));
        assert!(
            cache
                .prepare(scope, &connection, device, authority, false, now)
                .condition
                .known
                .is_some()
        );
        drop(lifetime);
        assert!(
            cache
                .prepare(scope, &connection, device, authority, false, now)
                .condition
                .known
                .is_none()
        );
        cache.observe(scope.device, &connection, None, now, Timestamp::now());
        assert!(cache.entries.is_empty());
    }
    #[test]
    fn bounded_cache_evicts_the_least_recently_used_and_purges_on_sign_out() {
        let mut cache = PolicyCache::default();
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
        let insert = |cache: &mut PolicyCache, scope| {
            let read = cache.prepare(scope, &connection, device, authority, true, now);
            cache.insert(
                &read,
                connection.clone(),
                device,
                proof.stamp.clone(),
                &snapshot(&proof),
                now,
            )
        };
        for &scope in &sessions[..MAX_ENTRIES] {
            insert(&mut cache, scope);
        }
        let first = cache.prepare(sessions[0], &connection, device, authority, false, now);
        assert!(matches!(
            cache.confirm(&first, &connection, device, &proof, now),
            FirewallPolicyResult::Available(_)
        ));
        insert(&mut cache, sessions[MAX_ENTRIES]);
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert!(cache.entries.contains_key(&sessions[0]));
        assert!(!cache.entries.contains_key(&sessions[1]));
        cache.purge_sessions(|scope| scope.session == sessions[0].session);
        assert!(!cache.entries.contains_key(&sessions[0]));
        cache.leave(&connection);
        assert!(cache.entries.is_empty());
    }
}
