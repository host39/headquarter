//! One-shot firewall reads admitted only by a currently held device poll.
//! Matching interactive status and policy requests can await the same callback. The leading
//! request owns dispatch approval. Once the device offer is dispatched, the remaining waiters
//! can receive the callback, subject to their own final authorization and connection checks.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use headquarter_core::{Clock, Device, DeviceState, FirewallReadAuthorization, SystemClock};
use headquarter_protocol::firewall_activity::{
    ActivityHistoryPage, ActivityProjection, ActivityQuery, FirewallActivityOffer,
    FirewallActivityReply, FirewallActivityResult,
};
use headquarter_protocol::firewall_management::{
    PolicyPreviewOffer, PolicyPreviewOutcome, PolicyPreviewReply, PolicyRulePreview,
};
use headquarter_protocol::firewall_policy::{
    FirewallPolicyReply, FirewallPolicyResult, PolicyConditional, PolicySnapshot,
};
use headquarter_protocol::firewall_status::StatusConditional;
use headquarter_protocol::{
    FirewallRead, FirewallStatus, FirewallStatusReply, FirewallStatusResult, KeyHash, Platform,
    Secret,
};
use jiff::Timestamp;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::oneshot;
use tokio::time::Instant;
use uuid::Uuid;

use crate::helpers::firewall_management::ManagementBinding;

mod activity;
mod activity_catalog;
mod activity_container;
mod cache;

use crate::config::FirewallValkeyUrl;
use crate::helpers::firewall_cache::{StoredSnapshot, ValkeyReadCache};
pub use crate::helpers::firewall_reads::activity::{
    ActivityDelivery, ActivityReject, ActivityRequest, ScopedActivity,
};
use crate::helpers::firewall_reads::activity::{ActivityView, PendingActivity};
use crate::helpers::firewall_reads::activity_catalog::ActivityCatalogs;
pub use crate::helpers::firewall_reads::activity_container::ActivityContainer;
use crate::helpers::firewall_reads::cache::{
    CacheKind, PolicyQuery, PolicyRead, PolicyResult, ReadCache, StatusRead,
};

/// A connection is live while its listener task owns the strong reference.
#[derive(Clone)]
pub struct ConnectionId(Weak<()>);

impl ConnectionId {
    pub fn new(lifetime: &Arc<()>) -> Self {
        Self(Arc::downgrade(lifetime))
    }

    pub fn live(&self) -> bool {
        self.0.strong_count() != 0
    }

    fn same(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

const MAX_PENDING: usize = 64;
/// Includes the leading browser request that approves the one device offer.
const MAX_FLIGHT_READERS: usize = 8;
const MAX_WAIT: Duration = Duration::from_millis(FirewallRead::MAX_BUDGET_MS as u64);

#[derive(Clone, Copy, Default)]
pub struct DeviceStamp(Option<(KeyHash, u64, Option<Uuid>)>, i32);

impl PartialEq for DeviceStamp {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for DeviceStamp {}

impl DeviceStamp {
    pub fn eligible(device: &Device) -> Option<Self> {
        (device.platform == Platform::Linux
            && device.state == DeviceState::Active
            && device.settings == device.settings_seen
            && device.next_key.is_none()
            && device.rotation_requested_at.is_none())
        .then_some(Self(
            Some((device.key, device.settings, device.owner)),
            device.revision,
        ))
    }

    // Status uses the enrollment stamp alone. Granted reads additionally bind the device row
    // revision to the owner's authorization snapshot.
    fn authorizes(self, authority: FirewallReadAuthorization) -> bool {
        self.1 == authority.device_revision
            && self
                .0
                .is_some_and(|(_, _, owner)| owner == Some(authority.owner))
    }

    #[cfg(test)]
    fn test_authority() -> (Self, FirewallReadAuthorization) {
        let owner = Uuid::nil();
        (
            Self(Some((KeyHash([1; 32]), 1, Some(owner))), 1),
            FirewallReadAuthorization {
                owner,
                device_revision: 1,
                revision: 1,
                destinations: true,
                expires_at: None,
            },
        )
    }
}

#[derive(Default)]
pub struct FirewallReads(Mutex<Slots>);

struct Slots {
    held: HashMap<Uuid, Held>,
    pending: HashMap<Uuid, Pending>,
    activity: HashMap<Secret, ActivityView>,
    container_catalogs: ActivityCatalogs,
    cache: ReadCache,
    clock: Arc<dyn Clock>,
}

impl Default for Slots {
    fn default() -> Self {
        Self {
            held: HashMap::new(),
            pending: HashMap::new(),
            activity: HashMap::new(),
            container_catalogs: ActivityCatalogs::default(),
            cache: ReadCache::default(),
            clock: Arc::new(SystemClock),
        }
    }
}

fn authority_current(authority: FirewallReadAuthorization, now: Timestamp) -> bool {
    authority.expires_at.is_none_or(|expires| now < expires)
}

impl Slots {
    fn supersede(&mut self, device: Uuid, connection: &ConnectionId) {
        self.prune_activity(device, connection, None);
        self.container_catalogs
            .retain(|scope, catalog| scope.device != device || catalog.connection.same(connection));
        self.cache
            .observe(device, connection, None, Instant::now(), self.clock.now());
        if self
            .pending
            .get(&device)
            .is_some_and(|pending| !pending.connection.same(connection))
        {
            self.pending.remove(&device);
        }
        if self
            .held
            .get(&device)
            .is_some_and(|held| !held.connection.same(connection))
        {
            self.held.remove(&device);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadKind {
    Status,
    Policy,
    Activity,
    PolicyPreview,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReadSupport {
    None,
    Basic,
    Conditional,
    FullPolicy,
}

impl ReadSupport {
    pub fn from_poll(enabled: bool, conditional: bool) -> Self {
        match (enabled, conditional) {
            (true, true) => Self::Conditional,
            (true, false) => Self::Basic,
            (false, _) => Self::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadUnavailable {
    NoLocalPoll,
    UnsupportedAgent,
    Unavailable,
}

pub struct ReadOffer {
    pub kind: ReadKind,
    pub read: FirewallRead,
    pub activity: Option<Box<FirewallActivityOffer>>,
    pub preview: Option<Box<PolicyPreviewOffer>>,
    pub status_conditional: Option<StatusConditional>,
    pub policy_conditional: Option<PolicyConditional>,
}

enum ReadResult {
    Status(Arc<FirewallStatusReply>),
    Policy(Arc<PolicyResult>),
    Activity(Box<FirewallActivityReply>),
    Preview(PolicyPreviewOutcome),
}

enum LoadedSnapshot {
    Status(FirewallStatus),
    Policy(PolicySnapshot),
    Activity(ActivityHistoryPage),
}

struct Held {
    status: ReadSupport,
    policy: ReadSupport,
    activity: ReadSupport,
    preview: bool,
    connection: ConnectionId,
    stamp: DeviceStamp,
    lease: Arc<()>,
    send: oneshot::Sender<ReadOffer>,
}

struct PreviewRead {
    binding: ManagementBinding,
    query: Option<PolicyRulePreview>,
}

impl PreviewRead {
    fn current(&self, stamp: DeviceStamp, wall: Timestamp) -> bool {
        let authority = self.binding.authority;
        stamp.1 == authority.device_revision
            && stamp
                .0
                .is_some_and(|(_, _, owner)| owner == Some(authority.owner))
            && authority.expires_at.is_none_or(|expires| wall < expires)
    }
}

enum SpecialRead {
    Activity(Box<ActivityRequest>, Option<ActivityProjection>),
    Preview(Box<PreviewRead>),
}

struct Pending {
    kind: ReadKind,
    activity: Option<PendingActivity>,
    policy: Option<PolicyRead>,
    status: Option<StatusRead>,
    preview: Option<Box<PreviewRead>>,
    flight: Option<ReadFlight>,
    connection: ConnectionId,
    stamp: DeviceStamp,
    authority: Option<FirewallReadAuthorization>,
    lease: Arc<()>,
    nonce: Secret,
    deadline: Instant,
    approved: bool,
    dispatched: bool,
    approval: Option<oneshot::Sender<oneshot::Sender<bool>>>,
    send: Option<oneshot::Sender<ReadResult>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Scope {
    device: Uuid,
    caller: Uuid,
    session: Uuid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlightKey {
    Status(Scope, bool),
    Policy(Scope, bool, bool),
}

impl FlightKey {
    fn scope(self) -> Scope {
        match self {
            Self::Status(scope, _) | Self::Policy(scope, _, _) => scope,
        }
    }
}

struct ReadFlight {
    key: FlightKey,
    readers: usize,
    followers: Vec<oneshot::Sender<ReadResult>>,
    cache_applied: bool,
}

pub struct HeldRead {
    broker: Arc<FirewallReads>,
    device: Uuid,
    lease: Arc<()>,
    pub offer: oneshot::Receiver<ReadOffer>,
}

pub struct LiveRead {
    broker: Arc<FirewallReads>,
    device: Uuid,
    nonce: Secret,
    deadline: Instant,
    answer: oneshot::Receiver<ReadResult>,
    approval: Option<oneshot::Receiver<oneshot::Sender<bool>>>,
    connection: ConnectionId,
}

pub struct ReadTimedOut;

pub struct LiveDelivery {
    read: LiveRead,
    result: ReadResult,
    valkey_verified: bool,
}

impl LiveDelivery {
    /// Classify a discarded reply after the caller has rechecked authorization.
    pub fn finish_before_deadline<T>(
        delivery: Option<Self>,
        finish: impl FnOnce(Self) -> Option<T>,
    ) -> Result<Option<T>, ReadTimedOut> {
        let Some(delivery) = delivery else {
            return Ok(None);
        };
        let deadline = delivery.read.deadline;
        if Instant::now() >= deadline {
            return Err(ReadTimedOut);
        }
        let result = finish(delivery);
        if Instant::now() >= deadline {
            return Err(ReadTimedOut);
        }
        Ok(result)
    }

    pub fn connection(&self) -> &ConnectionId {
        &self.read.connection
    }

    /// Recheck the Valkey instance before the route's final authorization.
    pub(crate) async fn verify_valkey(&mut self) {
        let kind = match &self.result {
            ReadResult::Status(reply) if reply.result == FirewallStatusResult::Unchanged => {
                ReadKind::Status
            }
            ReadResult::Policy(packet)
                if matches!(packet.result, FirewallPolicyResult::Unchanged) =>
            {
                ReadKind::Policy
            }
            ReadResult::Activity(reply)
                if matches!(reply.result, FirewallActivityResult::Unchanged) =>
            {
                ReadKind::Activity
            }
            _ => return,
        };
        let key = {
            let slots = self.read.broker.lock();
            slots
                .pending
                .get(&self.read.device)
                .filter(|pending| {
                    pending.nonce == self.read.nonce
                        && pending.connection.same(&self.read.connection)
                })
                .and_then(|pending| pending.remote(kind))
                .cloned()
        };
        if let Some(key) = key {
            self.valkey_verified =
                tokio::time::timeout_at(self.read.deadline, key.still_verified())
                    .await
                    .unwrap_or(false);
        }
    }

    /// Check after the final session and device authorization, just before returning the result.
    pub fn into_fresh_result(self) -> Option<FirewallStatusResult> {
        let ReadResult::Status(reply) = self.result else {
            return None;
        };
        let mut slots = self.read.broker.lock();
        let now = Instant::now();
        let wall = slots.clock.now();
        let Slots { pending, cache, .. } = &mut *slots;
        let pending = pending.get_mut(&self.read.device)?;
        if !pending.matches(
            &self.read.connection,
            pending.stamp,
            self.read.nonce,
            ReadKind::Status,
            now,
            wall,
        ) {
            return None;
        }
        if reply.result == FirewallStatusResult::Unchanged
            && pending.remote(ReadKind::Status).is_some()
            && !self.valkey_verified
        {
            cache.invalidate_kind(self.read.device, CacheKind::Status);
            return Some(FirewallStatusResult::Unavailable);
        }
        if let Some(flight) = &mut pending.flight {
            if flight.cache_applied && reply.result != FirewallStatusResult::Unchanged {
                return Some(reply.result.clone());
            }
            flight.cache_applied = true;
        }
        Some(cache.deliver_status(
            pending.status.as_ref(),
            self.read.device,
            &self.read.connection,
            pending.stamp,
            &reply,
            now,
        ))
    }

    pub fn into_preview_result(
        self,
        stamp: DeviceStamp,
        binding: ManagementBinding,
    ) -> Option<PolicyPreviewOutcome> {
        let ReadResult::Preview(result) = self.result else {
            return None;
        };
        let slots = self.read.broker.lock();
        let pending = slots.pending.get(&self.read.device)?;
        (pending
            .preview
            .as_ref()
            .is_some_and(|preview| preview.binding == binding)
            && pending.matches(
                &self.read.connection,
                stamp,
                self.read.nonce,
                ReadKind::PolicyPreview,
                Instant::now(),
                slots.clock.now(),
            ))
        .then_some(result)
    }

    pub fn into_policy_result(
        self,
        authority: FirewallReadAuthorization,
        container_bindings: bool,
    ) -> Option<FirewallPolicyResult> {
        let ReadResult::Policy(packet) = self.result else {
            return None;
        };
        let mut slots = self.read.broker.lock();
        let wall = slots.clock.now();
        let Slots {
            pending,
            cache,
            container_catalogs,
            ..
        } = &mut *slots;
        let pending = pending.get_mut(&self.read.device)?;
        let now = Instant::now();
        if pending.authority != Some(authority)
            || !pending.matches(
                &self.read.connection,
                pending.stamp,
                self.read.nonce,
                ReadKind::Policy,
                now,
                wall,
            )
        {
            return None;
        }
        let scope = pending.flight.as_ref().map(|flight| flight.key.scope());
        let already_applied = pending.flight.as_mut().is_some_and(|flight| {
            let applied = flight.cache_applied;
            flight.cache_applied = true;
            applied
        });
        let result = if matches!(packet.result, FirewallPolicyResult::Unchanged)
            && pending.remote(ReadKind::Policy).is_some()
            && !self.valkey_verified
        {
            cache.invalidate_kind(self.read.device, CacheKind::Policy);
            FirewallPolicyResult::Unavailable
        } else if already_applied && !matches!(packet.result, FirewallPolicyResult::Unchanged) {
            packet.result.clone()
        } else {
            cache.deliver(
                pending.policy.as_ref(),
                &self.read.connection,
                pending.stamp,
                Arc::unwrap_or_clone(packet),
                (now, wall),
            )
        };
        container_catalogs.observe(
            (self.read.device, scope),
            (pending.stamp, &self.read.connection),
            authority,
            &result,
            container_bindings,
            now,
        );
        Some(result)
    }

    pub fn into_activity_result(
        self,
        authority: FirewallReadAuthorization,
    ) -> Option<ActivityDelivery> {
        let ReadResult::Activity(reply) = self.result else {
            return None;
        };
        let mut slots = self.read.broker.lock();
        let wall = slots.clock.now();
        let Slots {
            pending,
            activity: views,
            container_catalogs,
            cache,
            ..
        } = &mut *slots;
        let pending = pending.get_mut(&self.read.device)?;
        let now = Instant::now();
        if pending.authority != Some(authority)
            || !pending.matches(
                &self.read.connection,
                pending.stamp,
                self.read.nonce,
                ReadKind::Activity,
                now,
                wall,
            )
        {
            return None;
        }
        let activity = pending.activity.as_mut()?;
        if !activity.current(now, wall) || !activity.view.has_binding(container_catalogs, now, wall)
        {
            return None;
        }
        if matches!(reply.result, FirewallActivityResult::Unchanged)
            && activity.remote.is_some()
            && !self.valkey_verified
        {
            cache.forget_activity(&activity.view);
            return Some(ActivityDelivery {
                receipt: None,
                result: FirewallActivityResult::CursorReset,
            });
        }
        activity.deliver(*reply, views, cache, now, wall)
    }
}

impl FirewallReads {
    /// Use the optional Valkey transport for Status and redacted firewall reads.
    pub(crate) fn use_valkey(&self, endpoint: Option<FirewallValkeyUrl>) {
        self.lock()
            .cache
            .use_valkey(endpoint.map(ValkeyReadCache::new));
    }

    pub(crate) fn authority_current_now(&self, authority: FirewallReadAuthorization) -> bool {
        authority_current(authority, self.lock().clock.now())
    }

    #[cfg(test)]
    pub(crate) fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self(Mutex::new(Slots {
            clock,
            ..Slots::default()
        }))
    }
    #[cfg(test)]
    pub(crate) fn is_held(&self, device: Uuid) -> bool {
        self.lock().held.contains_key(&device)
    }

    #[cfg(test)]
    pub(crate) fn readers(&self, device: Uuid) -> usize {
        self.lock()
            .pending
            .get(&device)
            .and_then(|pending| pending.flight.as_ref())
            .map_or(0, |flight| flight.readers)
    }

    /// Observe an authenticated newer poll, including polls that answer immediately.
    pub fn observe_poll(&self, device: Uuid, connection: &ConnectionId) {
        self.lock().supersede(device, connection);
    }

    pub fn observe_activity(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        support: ReadSupport,
        stamp: Option<DeviceStamp>,
    ) {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let enabled = support != ReadSupport::None;
        let repeat = support == ReadSupport::Conditional;
        slots.cache.observe(
            device,
            connection,
            Some((CacheKind::Activity, repeat, stamp)),
            Instant::now(),
            wall,
        );
        slots.prune_activity(device, connection, Some((enabled, stamp)));
        if slots.pending.get(&device).is_some_and(|pending| {
            pending.kind == ReadKind::Activity
                && (!enabled
                    || !stamp.is_some_and(|stamp| pending.matches_stamp(stamp, wall))
                    || (!repeat
                        && pending.activity.as_ref().is_some_and(|activity| {
                            matches!(activity.offer.query, ActivityQuery::RepeatFirst {})
                        })))
        }) {
            slots.pending.remove(&device);
        }
        if !repeat
            && let Some(pending) = slots.pending.get_mut(&device)
            && let Some(activity) = pending.activity.as_mut()
        {
            activity.may_cache = false;
        }
    }

    pub fn observe_policy(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        support: ReadSupport,
        stamp: Option<DeviceStamp>,
    ) {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        slots.container_catalogs.observe_connection(
            device,
            connection,
            stamp.filter(|_| support != ReadSupport::None),
        );
        let full = support == ReadSupport::FullPolicy;
        let conditional = full || support == ReadSupport::Conditional;
        if !full {
            slots.cache.forget_policy_destinations(device);
        }
        slots.cache.observe(
            device,
            connection,
            Some((CacheKind::Policy, conditional, stamp)),
            Instant::now(),
            wall,
        );
        if slots.pending.get(&device).is_some_and(|pending| {
            pending.kind == ReadKind::Policy
                && (support == ReadSupport::None
                    || !stamp.is_some_and(|stamp| pending.matches_stamp(stamp, wall))
                    || pending.policy.as_ref().is_some_and(|read| {
                        !conditional || (read.condition.with_destinations && !full)
                    }))
        }) {
            slots.pending.remove(&device);
        }
    }

    pub fn observe_status(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        support: ReadSupport,
        stamp: Option<DeviceStamp>,
    ) {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let conditional = support == ReadSupport::Conditional;
        slots.cache.observe(
            device,
            connection,
            Some((CacheKind::Status, conditional, stamp)),
            Instant::now(),
            wall,
        );
        if slots.pending.get(&device).is_some_and(|pending| {
            pending.kind == ReadKind::Status
                && (support == ReadSupport::None
                    || stamp != Some(pending.stamp)
                    || (pending.status.is_some() && !conditional))
        }) {
            slots.pending.remove(&device);
        }
    }

    pub fn invalidate(&self, device: Option<Uuid>) {
        let mut slots = self.lock();
        slots.cache.invalidate(device);
        slots
            .container_catalogs
            .retain(|scope, _| device.is_some_and(|id| id != scope.device));
        slots
            .activity
            .retain(|_, view| device.is_some_and(|id| id != view.scope.device));
        slots
            .pending
            .retain(|id, _| device.is_some_and(|target| target != *id));
    }

    pub fn invalidate_granted_reads(&self, device: Uuid) {
        let mut slots = self.lock();
        slots.cache.invalidate_kind(device, CacheKind::Policy);
        slots
            .container_catalogs
            .retain(|scope, _| scope.device != device);
        slots.cache.invalidate_kind(device, CacheKind::Activity);
        slots.activity.retain(|_, view| view.scope.device != device);
        slots
            .pending
            .retain(|&id, pending| id != device || pending.kind == ReadKind::Status);
    }

    pub fn invalidate_status_and_policy(&self, device: Option<Uuid>) {
        let mut slots = self.lock();
        slots.cache.invalidate_stateless(device);
        slots
            .container_catalogs
            .retain(|scope, _| device.is_some_and(|id| id != scope.device));
        slots.pending.retain(|id, pending| {
            !pending.is_status_or_policy() || device.is_some_and(|target| target != *id)
        });
    }

    pub(crate) fn leave_connection(&self, connection: &ConnectionId) {
        let mut slots = self.lock();
        slots.cache.leave(connection);
        slots
            .container_catalogs
            .retain(|_, entry| !entry.connection.same(connection));
        slots
            .activity
            .retain(|_, view| !view.connection.same(connection));
        slots
            .pending
            .retain(|_, pending| !pending.connection.same(connection));
    }

    pub(crate) fn sign_out_session(&self, session: Uuid) {
        self.purge_sessions(|scope| scope.session == session);
    }

    pub(crate) fn sign_out_account(&self, caller: Uuid, keep: Option<Uuid>) {
        self.purge_sessions(|scope| scope.caller == caller && Some(scope.session) != keep);
    }

    pub(crate) fn revoke_account(&self, account: Uuid, keep_status_session: Option<Uuid>) {
        let mut slots = self.lock();
        slots.cache.revoke_account(account, keep_status_session);
        slots
            .container_catalogs
            .retain(|scope, entry| scope.caller != account && entry.authority.owner != account);
        slots
            .activity
            .retain(|_, view| view.scope.caller != account && view.authority.owner != account);
        slots.pending.retain(|&device, pending| {
            let scope = pending
                .flight
                .as_ref()
                .map(|flight| flight.key.scope())
                .or_else(|| {
                    pending
                        .activity
                        .as_ref()
                        .map(|activity| activity.view.scope)
                });
            if let Some(preview) = &pending.preview {
                let authority = preview.binding.authority;
                return authority.device == device
                    && authority.administrator != account
                    && authority.owner != account;
            }
            if pending.kind == ReadKind::Status {
                return scope.is_none_or(|scope| {
                    scope.caller != account || Some(scope.session) == keep_status_session
                });
            }
            scope.is_none_or(|scope| scope.caller != account)
                && pending
                    .authority
                    .is_none_or(|authority| authority.owner != account)
        });
    }

    fn purge_sessions(&self, revoked: impl Fn(Scope) -> bool) {
        let mut slots = self.lock();
        slots.cache.purge_sessions(&revoked);
        slots.container_catalogs.retain(|scope, _| !revoked(*scope));
        slots.activity.retain(|_, view| !revoked(view.scope));
        slots.pending.retain(|&device, pending| {
            pending.preview.as_ref().is_none_or(|preview| {
                !revoked(Scope {
                    device,
                    caller: preview.binding.authority.administrator,
                    session: preview.binding.session,
                })
            }) && pending
                .flight
                .as_ref()
                .is_none_or(|flight| !revoked(flight.key.scope()))
                && pending
                    .activity
                    .as_ref()
                    .is_none_or(|activity| !revoked(activity.view.scope))
        });
    }

    pub fn hold(
        self: &Arc<Self>,
        device: Uuid,
        connection: ConnectionId,
        stamp: DeviceStamp,
    ) -> HeldRead {
        self.hold_reads(
            device,
            connection,
            stamp,
            ReadSupport::Basic,
            ReadSupport::None,
            ReadSupport::None,
        )
    }

    pub fn hold_reads(
        self: &Arc<Self>,
        device: Uuid,
        connection: ConnectionId,
        stamp: DeviceStamp,
        status: ReadSupport,
        policy: ReadSupport,
        activity: ReadSupport,
    ) -> HeldRead {
        self.hold_reads_with_preview(device, connection, stamp, status, policy, (activity, false))
    }

    pub(super) fn hold_reads_with_preview(
        self: &Arc<Self>,
        device: Uuid,
        connection: ConnectionId,
        stamp: DeviceStamp,
        status: ReadSupport,
        policy: ReadSupport,
        (activity, preview): (ReadSupport, bool),
    ) -> HeldRead {
        let lease = Arc::new(());
        let (send, offer) = oneshot::channel();
        let mut slots = self.lock();
        slots.supersede(device, &connection);
        slots.held.insert(
            device,
            Held {
                status,
                policy,
                activity,
                preview,
                connection,
                stamp,
                lease: lease.clone(),
                send,
            },
        );
        HeldRead {
            broker: self.clone(),
            device,
            lease,
            offer,
        }
    }

    pub fn start_status(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        session: Option<(Uuid, Uuid)>,
        refresh: bool,
    ) -> Result<LiveRead, ReadUnavailable> {
        let flight = session.map(|(caller, session)| {
            FlightKey::Status(
                Scope {
                    device,
                    caller,
                    session,
                },
                refresh,
            )
        });
        self.start_read(device, stamp, ReadKind::Status, None, flight, None)
            .map_err(ActivityReject::availability)
    }

    pub fn start_policy(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        session: Option<(Uuid, Uuid)>,
        refresh: bool,
        authority: FirewallReadAuthorization,
        with_destinations: bool,
    ) -> Result<LiveRead, ReadUnavailable> {
        if with_destinations && (session.is_none() || !authority.destinations) {
            return Err(ReadUnavailable::Unavailable);
        }
        let flight = session.map(|(caller, session)| {
            FlightKey::Policy(
                Scope {
                    device,
                    caller,
                    session,
                },
                refresh,
                with_destinations,
            )
        });
        self.start_read(
            device,
            stamp,
            ReadKind::Policy,
            None,
            flight,
            Some(authority),
        )
        .map_err(ActivityReject::availability)
    }

    pub fn has_activity_receipt(
        &self,
        device: Uuid,
        stamp: DeviceStamp,
        caller: Uuid,
        session: Uuid,
        receipt: Secret,
        authority: FirewallReadAuthorization,
    ) -> bool {
        self.lock().has_receipt(
            Scope {
                device,
                caller,
                session,
            },
            stamp,
            receipt,
            authority,
        )
    }

    pub fn start_activity(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        request: ActivityRequest,
    ) -> Result<LiveRead, ActivityReject> {
        self.start_activity_with_projection(device, stamp, request, None)
    }

    pub(crate) fn start_redacted_activity(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        request: ActivityRequest,
    ) -> Result<LiveRead, ActivityReject> {
        self.start_activity_with_projection(
            device,
            stamp,
            request,
            Some(ActivityProjection::Redacted),
        )
    }

    fn start_activity_with_projection(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        request: ActivityRequest,
        projection: Option<ActivityProjection>,
    ) -> Result<LiveRead, ActivityReject> {
        let authority = request.authority;
        self.start_read(
            device,
            stamp,
            ReadKind::Activity,
            Some(SpecialRead::Activity(Box::new(request), projection)),
            None,
            Some(authority),
        )
    }

    pub fn start_preview(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        binding: ManagementBinding,
        query: PolicyRulePreview,
    ) -> Result<LiveRead, ReadUnavailable> {
        if binding.authority.device != device || !query.valid() {
            return Err(ReadUnavailable::Unavailable);
        }
        self.start_read(
            device,
            stamp,
            ReadKind::PolicyPreview,
            Some(SpecialRead::Preview(Box::new(PreviewRead {
                binding,
                query: Some(query),
            }))),
            None,
            None,
        )
        .map_err(ActivityReject::availability)
    }

    pub fn observe_preview(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        enabled: bool,
        stamp: Option<DeviceStamp>,
    ) {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        if slots.pending.get(&device).is_some_and(|pending| {
            pending.kind == ReadKind::PolicyPreview
                && pending.connection.same(connection)
                && (!enabled || !stamp.is_some_and(|stamp| pending.matches_stamp(stamp, wall)))
        }) {
            slots.pending.remove(&device);
        }
    }

    fn start_read(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        kind: ReadKind,
        special: Option<SpecialRead>,
        flight_key: Option<FlightKey>,
        authority: Option<FirewallReadAuthorization>,
    ) -> Result<LiveRead, ActivityReject> {
        let (activity_request, preview) = match special {
            Some(SpecialRead::Activity(activity, projection)) => {
                (Some((*activity, projection)), None)
            }
            Some(SpecialRead::Preview(preview)) => (None, Some(preview)),
            None => (None, None),
        };
        let mut slots = self.lock();
        let now = Instant::now();
        let wall = slots.clock.now();
        slots
            .pending
            .retain(|_, pending| !pending.is_status_or_policy() || now < pending.deadline);
        if let Some((request, projection)) = &activity_request {
            slots.check_activity_scope(device, stamp, request, *projection)?;
        }
        if authority.is_some_and(|authority| {
            !stamp.authorizes(authority) || !authority_current(authority, wall)
        }) {
            return Err(ReadUnavailable::Unavailable.into());
        }
        if preview
            .as_ref()
            .is_some_and(|preview| !preview.current(stamp, wall))
        {
            return Err(ReadUnavailable::Unavailable.into());
        }
        if let Some(pending) = slots.pending.get_mut(&device) {
            return flight_key
                .and_then(|key| pending.join(self, key, stamp, authority, wall))
                .ok_or(ReadUnavailable::Unavailable.into());
        }
        if slots.pending.len() >= MAX_PENDING {
            return Err(ReadUnavailable::Unavailable.into());
        }
        let held = slots
            .held
            .get(&device)
            .ok_or(ReadUnavailable::NoLocalPoll)?;
        if held.stamp != stamp
            || authority.is_some_and(|authority| !held.stamp.authorizes(authority))
            || preview
                .as_ref()
                .is_some_and(|preview| !preview.current(held.stamp, wall))
        {
            return Err(ReadUnavailable::Unavailable.into());
        }
        if !held.connection.live() {
            return Err(ReadUnavailable::NoLocalPoll.into());
        }
        let support = match kind {
            ReadKind::Status => held.status,
            ReadKind::Policy => held.policy,
            ReadKind::Activity => held.activity,
            ReadKind::PolicyPreview => ReadSupport::from_poll(held.preview, false),
        };
        let with_destinations = matches!(flight_key, Some(FlightKey::Policy(_, _, true)));
        if support == ReadSupport::None || (with_destinations && support != ReadSupport::FullPolicy)
        {
            return Err(ReadUnavailable::UnsupportedAgent.into());
        }
        let connection = held.connection.clone();
        let repeat_activity = held.activity == ReadSupport::Conditional;
        let flight = flight_key.map(|key| ReadFlight {
            key,
            readers: 1,
            followers: Vec::new(),
            cache_applied: false,
        });
        let status = match (flight_key, held.status) {
            (Some(FlightKey::Status(scope, refresh)), ReadSupport::Conditional) => Some(
                slots
                    .cache
                    .prepare_status(scope, &connection, stamp, refresh, now),
            ),
            _ => None,
        };
        let policy = match (flight_key, held.policy, authority) {
            (
                Some(FlightKey::Policy(scope, refresh, with_destinations)),
                ReadSupport::Conditional | ReadSupport::FullPolicy,
                Some(authority),
            ) => Some(slots.cache.prepare(
                scope,
                &connection,
                stamp,
                authority,
                PolicyQuery {
                    refresh,
                    with_destinations,
                },
                Instant::now(),
            )),
            _ => None,
        };
        let nonce = random_secret().ok_or(ReadUnavailable::Unavailable)?;
        let read = FirewallRead {
            nonce,
            budget_ms: FirewallRead::MAX_BUDGET_MS,
        };
        let activity = activity_request
            .map(|(request, _)| {
                slots.prepare_activity(device, stamp, &connection, read, request, repeat_activity)
            })
            .transpose()?;
        let held = slots
            .held
            .remove(&device)
            .ok_or(ReadUnavailable::Unavailable)?;
        let deadline = Instant::now() + MAX_WAIT;
        let deadline = activity
            .as_ref()
            .map_or(deadline, |view| deadline.min(view.expires()));
        let (send, answer) = oneshot::channel();
        let (approve, approval) = oneshot::channel();
        held.send
            .send(ReadOffer {
                kind,
                read,
                activity: activity
                    .as_ref()
                    .map(|pending| Box::new(pending.offer.clone())),
                status_conditional: None,
                policy_conditional: None,
                preview: None,
            })
            .map_err(|_| ReadUnavailable::Unavailable)?;
        slots.pending.insert(
            device,
            Pending {
                kind,
                activity,
                policy,
                status,
                preview,
                flight,
                connection: held.connection,
                stamp,
                authority,
                lease: held.lease,
                nonce,
                deadline,
                approved: false,
                dispatched: false,
                approval: Some(approve),
                send: Some(send),
            },
        );
        Ok(LiveRead {
            broker: self.clone(),
            device,
            nonce,
            deadline,
            answer,
            approval: Some(approval),
            connection,
        })
    }

    pub async fn approve_dispatch(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        nonce: Secret,
    ) -> bool {
        let (approve, deadline, kind, remote) = {
            let mut slots = self.lock();
            let wall = slots.clock.now();
            let Some(pending) = slots.pending.get_mut(&device) else {
                return false;
            };
            if !pending.connection.same(connection)
                || !connection.live()
                || pending.nonce != nonce
                || !pending.authorization_current(wall)
            {
                return false;
            }
            let remote = pending.remote(pending.kind).cloned();
            (
                pending.approval.take(),
                pending.deadline,
                pending.kind,
                remote,
            )
        };
        let Some(approve) = approve else {
            return false;
        };
        if let Some(key) = remote {
            let loaded = tokio::time::timeout_at(deadline, async {
                match kind {
                    ReadKind::Status => key.load_status().await.map(LoadedSnapshot::Status),
                    ReadKind::Policy => key.load_policy().await.map(LoadedSnapshot::Policy),
                    ReadKind::Activity => key.load_activity().await.map(LoadedSnapshot::Activity),
                    ReadKind::PolicyPreview => None,
                }
            })
            .await
            .ok()
            .flatten();
            let mut slots = self.lock();
            let Some(pending) = slots.pending.get_mut(&device).filter(|pending| {
                pending.nonce == nonce
                    && pending.connection.same(connection)
                    && pending
                        .remote(kind)
                        .is_some_and(|expected| key.same(expected))
            }) else {
                return false;
            };
            match loaded {
                Some(LoadedSnapshot::Status(snapshot)) => {
                    let Some(status) = &mut pending.status else {
                        return false;
                    };
                    status.loaded_remote = Some(snapshot);
                }
                Some(LoadedSnapshot::Policy(snapshot)) => {
                    let Some(policy) = &mut pending.policy else {
                        return false;
                    };
                    policy.loaded_remote = Some(snapshot);
                }
                Some(LoadedSnapshot::Activity(page)) => {
                    let Some(activity) = &mut pending.activity else {
                        return false;
                    };
                    activity.loaded_remote = Some(page);
                }
                None => {}
            }
        }
        let (send, received) = oneshot::channel();
        if approve.send(send).is_err()
            || !matches!(
                tokio::time::timeout_at(deadline, received).await,
                Ok(Ok(true))
            )
        {
            return false;
        }
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let Some(pending) = slots.pending.get_mut(&device) else {
            return false;
        };
        if !pending.connection.same(connection)
            || !connection.live()
            || pending.nonce != nonce
            || !pending.authorization_current(wall)
            || Instant::now() >= deadline
        {
            return false;
        }
        pending.approved = true;
        true
    }

    /// Recompute the remaining budget after the poll has reloaded the device.
    pub fn for_dispatch(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        nonce: Secret,
    ) -> Option<ReadOffer> {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let Slots {
            pending,
            activity: views,
            container_catalogs,
            cache,
            ..
        } = &mut *slots;
        let pending = pending.get_mut(&device)?;
        if !pending.approved
            || pending.dispatched
            || !pending.connection.same(connection)
            || !connection.live()
            || !pending.matches_stamp(stamp, wall)
            || pending.nonce != nonce
        {
            return None;
        }
        let budget_ms = u16::try_from(
            pending
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .ok()?;
        let read = FirewallRead { nonce, budget_ms };
        read.validate().ok()?;
        let activity = if let Some(activity) = &pending.activity {
            let now = Instant::now();
            if !activity.current(now, wall)
                || !activity.view.has_binding(container_catalogs, now, wall)
            {
                return None;
            }
            if matches!(activity.offer.query, ActivityQuery::RepeatFirst {})
                && !cache.activity_candidate_current(
                    &activity.view,
                    activity.remote.as_ref(),
                    &activity.loaded_remote,
                    Instant::now(),
                )
            {
                return None;
            }
            if let Some(receipt) = activity.previous {
                views.remove(&receipt)?;
                if !matches!(activity.offer.query, ActivityQuery::RepeatFirst {}) {
                    cache.forget_activity(&activity.view);
                }
            }
            let mut offer = activity.offer.clone();
            offer.read = read;
            offer.replay &= activity.may_cache;
            Some(Box::new(offer))
        } else {
            None
        };
        let status_conditional = pending.status.as_mut().map(|status| {
            cache.recheck_status(status, connection, stamp, Instant::now());
            status.condition.clone()
        });
        let policy_conditional = pending.policy.as_mut().map(|policy| {
            cache.recheck(policy, connection, stamp, Instant::now());
            policy.condition.clone()
        });
        let preview = pending
            .preview
            .as_mut()
            .and_then(|pending| pending.query.take())
            .map(|preview| Box::new(PolicyPreviewOffer { read, preview }));
        pending.dispatched = true;
        Some(ReadOffer {
            kind: pending.kind,
            read,
            activity,
            status_conditional,
            policy_conditional,
            preview,
        })
    }

    /// The caller must reload and authorize the enrolled device on this connection first.
    pub fn callback_device(
        &self,
        connection: &ConnectionId,
        nonce: Secret,
        kind: ReadKind,
    ) -> Option<Uuid> {
        let now = Instant::now();
        let slots = self.lock();
        let wall = slots.clock.now();
        slots.pending.iter().find_map(|(device, pending)| {
            (pending.dispatched
                && pending.kind == kind
                && pending.send.is_some()
                && pending.nonce == nonce
                && pending.connection.same(connection)
                && connection.live()
                && pending.authorization_current(wall)
                && now < pending.deadline)
                .then_some(*device)
        })
    }

    /// The caller must reload and authorize the enrolled device on this connection first.
    pub fn complete(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        reply: FirewallStatusReply,
    ) -> bool {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let Some(pending) = slots.pending.get_mut(&device) else {
            return false;
        };
        if !pending.matches(
            connection,
            stamp,
            reply.nonce,
            ReadKind::Status,
            Instant::now(),
            wall,
        ) {
            return false;
        }
        if !reply.validate_cache_proof(pending.status.as_ref().map(|read| &read.condition)) {
            slots.cache.invalidate_kind(device, CacheKind::Status);
            return false;
        }
        let reply = Arc::new(reply);
        pending.deliver_shared(|| ReadResult::Status(reply.clone()))
    }

    pub fn complete_policy(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        reply: FirewallPolicyReply,
    ) -> bool {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let Some(pending) = slots.pending.get_mut(&device) else {
            return false;
        };
        if pending.send.is_none()
            || !pending.matches(
                connection,
                stamp,
                reply.nonce,
                ReadKind::Policy,
                Instant::now(),
                wall,
            )
        {
            return false;
        }
        let condition = pending.policy.as_ref().map(|policy| &policy.condition);
        if !reply.validate_cache_proof(condition) {
            slots.cache.invalidate_kind(device, CacheKind::Policy);
            return false;
        }
        let packet = Arc::new(PolicyResult {
            result: reply.result,
            proof: reply.proof,
        });
        pending.deliver_shared(|| ReadResult::Policy(packet.clone()))
    }

    pub fn complete_preview(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        reply: PolicyPreviewReply,
    ) -> bool {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let Some(pending) = slots.pending.get_mut(&device) else {
            return false;
        };
        if !pending.matches(
            connection,
            stamp,
            reply.nonce,
            ReadKind::PolicyPreview,
            Instant::now(),
            wall,
        ) || matches!(reply.result, PolicyPreviewOutcome::Available(result) if !result.valid())
        {
            return false;
        }
        pending.deliver(ReadResult::Preview(reply.result))
    }

    pub fn complete_activity(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        reply: FirewallActivityReply,
    ) -> bool {
        let mut slots = self.lock();
        let wall = slots.clock.now();
        let Some(pending) = slots.pending.get_mut(&device) else {
            return false;
        };
        let now = Instant::now();
        if !pending.matches(
            connection,
            stamp,
            reply.nonce,
            ReadKind::Activity,
            now,
            wall,
        ) || !pending
            .activity
            .as_ref()
            .is_some_and(|activity| activity.accepts(&reply, now, wall))
        {
            return false;
        }
        let changed = matches!(&reply.result, FirewallActivityResult::CursorReset)
            || matches!(&reply.result, FirewallActivityResult::Changes(changes)
                if changes.has_more || !changes.upserts.is_empty() || !changes.deleted.is_empty());
        let delivered = pending.deliver(ReadResult::Activity(Box::new(reply)));
        if delivered && changed {
            slots.cache.invalidate_kind(device, CacheKind::Activity);
        }
        delivered
    }

    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Pending {
    fn remote(&self, kind: ReadKind) -> Option<&StoredSnapshot> {
        match kind {
            ReadKind::Status => self.status.as_ref()?.remote.as_ref(),
            ReadKind::Policy => self.policy.as_ref()?.remote.as_ref(),
            ReadKind::Activity => self.activity.as_ref()?.remote.as_ref(),
            ReadKind::PolicyPreview => None,
        }
    }

    fn is_status_or_policy(&self) -> bool {
        matches!(self.kind, ReadKind::Status | ReadKind::Policy)
    }

    fn join(
        &mut self,
        broker: &Arc<FirewallReads>,
        key: FlightKey,
        stamp: DeviceStamp,
        authority: Option<FirewallReadAuthorization>,
        wall: Timestamp,
    ) -> Option<LiveRead> {
        if self.authority != authority
            || !self.matches_stamp(stamp, wall)
            || self.send.is_none()
            || !self.connection.live()
            || Instant::now() >= self.deadline
        {
            return None;
        }
        let flight = self.flight.as_mut().filter(|flight| flight.key == key)?;
        flight.followers.retain(|send| !send.is_closed());
        if flight.followers.len() >= MAX_FLIGHT_READERS - 1 {
            return None;
        }
        let (send, answer) = oneshot::channel();
        flight.followers.push(send);
        flight.readers += 1;
        Some(LiveRead {
            broker: broker.clone(),
            device: key.scope().device,
            nonce: self.nonce,
            deadline: self.deadline,
            answer,
            approval: None,
            connection: self.connection.clone(),
        })
    }

    fn matches(
        &self,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        nonce: Secret,
        kind: ReadKind,
        now: Instant,
        wall: Timestamp,
    ) -> bool {
        self.dispatched
            && self.connection.same(connection)
            && connection.live()
            && self.matches_stamp(stamp, wall)
            && self.kind == kind
            && self.nonce == nonce
            && now < self.deadline
    }

    fn matches_stamp(&self, stamp: DeviceStamp, wall: Timestamp) -> bool {
        self.stamp == stamp
            && self
                .authority
                .is_none_or(|authority| stamp.authorizes(authority))
            && self
                .preview
                .as_ref()
                .is_none_or(|preview| preview.current(stamp, wall))
            && self.authorization_current(wall)
    }

    fn authorization_current(&self, wall: Timestamp) -> bool {
        self.authority
            .is_none_or(|authority| authority_current(authority, wall))
            && self
                .preview
                .as_ref()
                .is_none_or(|preview| preview.current(self.stamp, wall))
    }

    fn deliver(&mut self, result: ReadResult) -> bool {
        self.send
            .take()
            .is_some_and(|send| send.send(result).is_ok())
    }

    fn deliver_shared(&mut self, reply: impl Fn() -> ReadResult) -> bool {
        let Some(send) = self.send.take() else {
            return false;
        };
        let mut delivered = send.send(reply()).is_ok();
        if let Some(flight) = &mut self.flight {
            for follower in flight.followers.drain(..) {
                delivered |= follower.send(reply()).is_ok();
            }
        }
        delivered
    }
}

fn random_secret() -> Option<Secret> {
    let mut secret = Secret([0; 16]);
    SystemRandom::new().fill(&mut secret.0).ok()?;
    Some(secret)
}

impl LiveRead {
    pub async fn response(self, authorize: impl AsyncFnOnce() -> bool) -> Option<LiveDelivery> {
        self.response_with_deadline(authorize).await.ok().flatten()
    }

    pub async fn response_with_deadline(
        mut self,
        authorize: impl AsyncFnOnce() -> bool,
    ) -> Result<Option<LiveDelivery>, ReadTimedOut> {
        let result = tokio::time::timeout_at(self.deadline, async {
            let Some(approval) = &mut self.approval else {
                return (&mut self.answer).await.ok();
            };
            tokio::select! {
                request = approval => {
                    let request = request.ok()?;
                    if !authorize().await || request.send(true).is_err() { return None; }
                    (&mut self.answer).await.ok()
                }
                answer = &mut self.answer => answer.ok(),
            }
        })
        .await
        .map_err(|_| ReadTimedOut)?;
        if result.is_none() && Instant::now() >= self.deadline {
            return Err(ReadTimedOut);
        }
        Ok(result.map(|result| LiveDelivery {
            read: self,
            result,
            valkey_verified: false,
        }))
    }
}

impl Drop for HeldRead {
    fn drop(&mut self) {
        let mut slots = self.broker.lock();
        if slots
            .pending
            .get(&self.device)
            .is_some_and(|pending| !pending.dispatched && Arc::ptr_eq(&pending.lease, &self.lease))
        {
            slots.pending.remove(&self.device);
        }
        if slots
            .held
            .get(&self.device)
            .is_some_and(|held| Arc::ptr_eq(&held.lease, &self.lease))
        {
            slots.held.remove(&self.device);
        }
    }
}

impl Drop for LiveRead {
    fn drop(&mut self) {
        let mut slots = self.broker.lock();
        let Some(pending) = slots.pending.get_mut(&self.device) else {
            return;
        };
        if pending.nonce != self.nonce {
            return;
        }
        let remove = match &mut pending.flight {
            // Before dispatch, a follower cannot replace its leader's approval.
            Some(flight) if self.approval.is_none() || pending.dispatched => {
                flight.readers -= 1;
                flight.readers == 0
            }
            _ => true,
        };
        if remove
            && let Some(pending) = slots.pending.remove(&self.device)
            && pending.dispatched
            && let Some(activity) = pending.activity
            && !slots
                .activity
                .values()
                .any(|view| view.id == activity.view.id)
        {
            slots.cache.forget_activity(&activity.view);
        }
    }
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::FirewallStatus;

    use super::*;

    #[test]
    fn account_access_reset_revokes_delegated_policy_and_keeps_only_the_requested_status_session() {
        let broker = Arc::new(FirewallReads::default());
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (stamp, authority) = DeviceStamp::test_authority();
        let (policy, kept, logged_out) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let session = Uuid::now_v7();
        let _policy_hold = broker.hold_reads(
            policy,
            connection.clone(),
            stamp,
            ReadSupport::None,
            ReadSupport::Basic,
            ReadSupport::None,
        );
        let _delegated = broker
            .start_policy(
                policy,
                stamp,
                Some((Uuid::now_v7(), Uuid::now_v7())),
                false,
                authority,
                false,
            )
            .unwrap();
        let _kept_hold = broker.hold(kept, connection.clone(), stamp);
        let _kept = broker
            .start_status(kept, stamp, Some((authority.owner, session)), false)
            .unwrap();
        let _lost_hold = broker.hold(logged_out, connection, stamp);
        let _lost = broker
            .start_status(
                logged_out,
                stamp,
                Some((authority.owner, Uuid::now_v7())),
                false,
            )
            .unwrap();

        broker.revoke_account(authority.owner, Some(session));
        let slots = broker.lock();
        assert!(!slots.pending.contains_key(&policy));
        assert!(slots.pending.contains_key(&kept));
        assert!(!slots.pending.contains_key(&logged_out));
    }

    #[test]
    fn stale_held_grant_stamp_never_classifies_agent_support() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let lifetime = Arc::new(());
        let (stamp, authority) = DeviceStamp::test_authority();
        let stale = DeviceStamp(stamp.0, stamp.1 - 1);
        let _held = broker.hold_reads(
            device,
            ConnectionId::new(&lifetime),
            stale,
            ReadSupport::None,
            ReadSupport::None,
            ReadSupport::None,
        );
        assert!(matches!(
            broker.start_policy(device, stamp, None, false, authority, false),
            Err(ReadUnavailable::Unavailable)
        ));
        assert!(matches!(
            broker.start_status(device, stamp, None, false),
            Err(ReadUnavailable::UnsupportedAgent)
        ));
    }

    #[tokio::test]
    async fn policy_expiry_between_approval_callback_and_delivery_fails_closed() {
        let clock = Arc::new(headquarter_core::testing::FixedClock::new());
        let broker = Arc::new(FirewallReads::with_clock(clock.clone()));
        let device = Uuid::now_v7();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (stamp, base) = DeviceStamp::test_authority();
        let second = jiff::SignedDuration::from_secs(1);
        for expire_before in ["dispatch", "callback", "delivery"] {
            let authority = FirewallReadAuthorization {
                expires_at: Some(clock.now() + second),
                ..base
            };
            let mut held = broker.hold_reads(
                device,
                connection.clone(),
                stamp,
                ReadSupport::None,
                ReadSupport::Basic,
                ReadSupport::None,
            );
            let read = broker
                .start_policy(device, stamp, None, false, authority, false)
                .unwrap();
            let nonce = (&mut held.offer).await.unwrap().read.nonce;
            let browser = tokio::spawn(read.response(async || true));
            assert!(broker.approve_dispatch(device, &connection, nonce).await);
            if expire_before == "dispatch" {
                clock.advance(second);
                assert!(
                    broker
                        .for_dispatch(device, &connection, stamp, nonce)
                        .is_none()
                );
                drop(held);
                assert!(browser.await.unwrap().is_none());
                continue;
            }
            assert!(
                broker
                    .for_dispatch(device, &connection, stamp, nonce)
                    .is_some()
            );
            if expire_before == "callback" {
                clock.advance(second);
            }
            assert_eq!(
                broker.complete_policy(
                    device,
                    &connection,
                    stamp,
                    FirewallPolicyReply {
                        nonce,
                        result: FirewallPolicyResult::Stopped,
                        sent: 1,
                        proof: None
                    },
                ),
                expire_before == "delivery"
            );
            if expire_before == "callback" {
                broker.invalidate_granted_reads(device);
                assert!(browser.await.unwrap().is_none());
            } else {
                let delivery = browser.await.unwrap().unwrap();
                clock.advance(second);
                assert!(delivery.into_policy_result(authority, false).is_none());
            }
        }
    }

    #[tokio::test]
    async fn a_received_firewall_reply_can_expire_before_final_authorization() {
        let broker = Arc::new(FirewallReads::default());
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let device = Uuid::now_v7();
        let stamp = DeviceStamp::default();
        let mut held = broker.hold(device, connection.clone(), stamp);
        let read = broker.start_status(device, stamp, None, false).unwrap();
        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let browser = tokio::spawn(read.response(async || true));
        assert!(broker.approve_dispatch(device, &connection, nonce).await);
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, nonce)
                .is_some()
        );
        assert!(broker.complete(
            device,
            &connection,
            stamp,
            FirewallStatusReply {
                cache_proof: None,
                nonce,
                result: FirewallStatusResult::Stopped,
                sent: 1,
            },
        ));
        let mut delivery = browser.await.unwrap().unwrap();
        delivery.read.deadline = Instant::now();
        assert!(matches!(
            LiveDelivery::finish_before_deadline(Some(delivery), LiveDelivery::into_fresh_result),
            Err(ReadTimedOut)
        ));
    }

    #[tokio::test]
    async fn status_followers_share_the_original_deadline_and_are_revoked_before_delivery() {
        let broker = Arc::new(FirewallReads::default());
        let (device, caller, session) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (stamp, authority) = DeviceStamp::test_authority();
        let mut held = broker.hold(device, connection.clone(), stamp);
        let start = || broker.start_status(device, stamp, Some((caller, session)), false);
        let leader = start().unwrap();
        let follower = start().unwrap();
        assert_eq!(follower.deadline, leader.deadline);
        assert!(broker.start_status(device, stamp, None, false).is_err());
        assert!(
            broker
                .start_policy(
                    device,
                    stamp,
                    Some((caller, session)),
                    false,
                    authority,
                    false
                )
                .is_err()
        );

        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let leader = tokio::spawn(leader.response(async || true));
        assert!(broker.approve_dispatch(device, &connection, nonce).await);
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, nonce)
                .is_some()
        );
        assert!(broker.complete(
            device,
            &connection,
            stamp,
            FirewallStatusReply {
                cache_proof: None,
                nonce,
                result: FirewallStatusResult::Stopped,
                sent: 1
            },
        ));
        let leader = leader.await.unwrap().unwrap();
        let follower = follower
            .response(async || panic!("only the leader approves"))
            .await
            .unwrap();
        assert!(start().is_err());
        broker.sign_out_session(session);
        assert!(leader.into_fresh_result().is_none());
        assert!(follower.into_fresh_result().is_none());
    }

    #[tokio::test]
    async fn an_unbound_status_result_cannot_outlive_capability_or_device_stamp_changes() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let stamp = DeviceStamp::default();
        let changed = DeviceStamp(Some((KeyHash([1; 32]), 1, None)), 1);
        for (advertised, updated) in [(false, stamp), (true, changed)] {
            let mut held = broker.hold(device, connection.clone(), stamp);
            let read = broker.start_status(device, stamp, None, false).unwrap();
            let nonce = (&mut held.offer).await.unwrap().read.nonce;
            let task = tokio::spawn(read.response(async || true));
            assert!(broker.approve_dispatch(device, &connection, nonce).await);
            assert!(
                broker
                    .for_dispatch(device, &connection, stamp, nonce)
                    .is_some()
            );
            assert!(broker.complete(
                device,
                &connection,
                stamp,
                FirewallStatusReply {
                    cache_proof: None,
                    nonce,
                    result: FirewallStatusResult::Stopped,
                    sent: 1
                },
            ));
            let delivery = task.await.unwrap().unwrap();
            broker.observe_status(
                device,
                &connection,
                ReadSupport::from_poll(advertised, false),
                Some(updated),
            );
            assert!(delivery.into_fresh_result().is_none());
        }
    }

    #[tokio::test]
    async fn policy_followers_share_only_the_matching_outstanding_offer() {
        let broker = Arc::new(FirewallReads::default());
        let (device, caller, session) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (stamp, authority) = DeviceStamp::test_authority();
        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            ReadSupport::Basic,
            ReadSupport::Basic,
            ReadSupport::None,
        );
        let start = || {
            broker.start_policy(
                device,
                stamp,
                Some((caller, session)),
                false,
                authority,
                false,
            )
        };

        let leader = start().unwrap();
        let follower = start().unwrap();
        assert!(
            broker
                .start_policy(device, stamp, None, false, authority, false)
                .is_err()
        );
        assert!(broker.start_status(device, stamp, None, false).is_err());
        assert!(
            broker
                .start_policy(
                    device,
                    stamp,
                    Some((caller, session)),
                    true,
                    authority,
                    false
                )
                .is_err()
        );
        assert!(
            broker
                .start_policy(
                    device,
                    stamp,
                    Some((caller, Uuid::now_v7())),
                    false,
                    authority,
                    false
                )
                .is_err()
        );
        assert!(
            broker
                .start_policy(
                    device,
                    stamp,
                    Some((Uuid::now_v7(), session)),
                    false,
                    authority,
                    false
                )
                .is_err()
        );
        let other_stamp = DeviceStamp(stamp.0, stamp.1 + 1);
        assert!(
            broker
                .start_policy(
                    device,
                    other_stamp,
                    Some((caller, session)),
                    false,
                    authority,
                    false
                )
                .is_err()
        );
        let followers: Vec<_> = (2..MAX_FLIGHT_READERS).map(|_| start().unwrap()).collect();
        assert!(start().is_err());
        drop(followers);

        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let leader = tokio::spawn(leader.response(async || true));
        let follower = tokio::spawn(follower.response(async || panic!("only the leader approves")));
        assert!(broker.approve_dispatch(device, &connection, nonce).await);
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, nonce)
                .is_some()
        );
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, nonce)
                .is_none()
        );
        drop(held);
        let reply = FirewallPolicyReply {
            nonce,
            result: FirewallPolicyResult::Stopped,
            sent: 1,
            proof: None,
        };
        assert!(broker.complete_policy(device, &connection, stamp, reply.clone()));
        assert!(!broker.complete_policy(device, &connection, stamp, reply));
        assert!(start().is_err());
        let leader = leader.await.unwrap().unwrap();
        let follower = follower.await.unwrap().unwrap();
        assert_eq!(
            leader.into_policy_result(authority, false),
            Some(FirewallPolicyResult::Stopped)
        );
        assert_eq!(
            follower.into_policy_result(authority, false),
            Some(FirewallPolicyResult::Stopped)
        );
        assert_eq!(broker.readers(device), 0);
    }

    #[tokio::test]
    async fn policy_followers_are_released_on_leader_cancellation_and_invalidated_before_delivery()
    {
        let broker = Arc::new(FirewallReads::default());
        let (device, caller, session) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let (original, replacement) = (Arc::new(()), Arc::new(()));
        let connection = ConnectionId::new(&original);
        let (stamp, authority) = DeviceStamp::test_authority();
        let start = || {
            broker.start_policy(
                device,
                stamp,
                Some((caller, session)),
                false,
                authority,
                false,
            )
        };
        let hold = || {
            broker.hold_reads(
                device,
                connection.clone(),
                stamp,
                ReadSupport::Basic,
                ReadSupport::Basic,
                ReadSupport::None,
            )
        };

        let mut cancelled = hold();
        let leader = start().unwrap();
        let follower = start().unwrap();
        let nonce = (&mut cancelled.offer).await.unwrap().read.nonce;
        drop(leader);
        assert!(!broker.approve_dispatch(device, &connection, nonce).await);
        assert!(follower.response(async || true).await.is_none());
        drop(cancelled);

        let mut held = hold();
        let leader = start().unwrap();
        let follower = start().unwrap();
        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let leader = tokio::spawn(leader.response(async || true));
        let follower = tokio::spawn(follower.response(async || true));
        assert!(broker.approve_dispatch(device, &connection, nonce).await);
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, nonce)
                .is_some()
        );
        assert!(broker.complete_policy(
            device,
            &connection,
            stamp,
            FirewallPolicyReply {
                nonce,
                result: FirewallPolicyResult::Stopped,
                sent: 1,
                proof: None,
            },
        ));
        let leader = leader.await.unwrap().unwrap();
        let follower = follower.await.unwrap().unwrap();
        broker.observe_poll(device, &ConnectionId::new(&replacement));
        assert!(connection.live());
        assert!(leader.into_policy_result(authority, false).is_none());
        assert!(follower.into_policy_result(authority, false).is_none());
    }

    #[tokio::test]
    async fn policy_followers_survive_leader_cancellation_after_dispatch() {
        let broker = Arc::new(FirewallReads::default());
        let (device, caller, session) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (stamp, authority) = DeviceStamp::test_authority();
        let start = || {
            broker.start_policy(
                device,
                stamp,
                Some((caller, session)),
                false,
                authority,
                false,
            )
        };
        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            ReadSupport::Basic,
            ReadSupport::Basic,
            ReadSupport::None,
        );
        let leader = start().unwrap();
        let follower = start().unwrap();
        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let leader = tokio::spawn(leader.response(async || true));
        assert!(broker.approve_dispatch(device, &connection, nonce).await);
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, nonce)
                .is_some()
        );
        leader.abort();
        assert!(matches!(leader.await, Err(error) if error.is_cancelled()));
        assert_eq!(broker.readers(device), 1);
        assert!(broker.complete_policy(
            device,
            &connection,
            stamp,
            FirewallPolicyReply {
                nonce,
                result: FirewallPolicyResult::Stopped,
                sent: 1,
                proof: None,
            },
        ));
        let follower = follower.response(async || true).await.unwrap();
        assert_eq!(
            follower.into_policy_result(authority, false),
            Some(FirewallPolicyResult::Stopped)
        );
        assert_eq!(broker.readers(device), 0);
    }

    #[tokio::test]
    async fn read_requires_a_held_poll_and_returns_once_on_its_connection() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let (one, two) = (Arc::new(()), Arc::new(()));
        let (one_id, two_id) = (ConnectionId::new(&one), ConnectionId::new(&two));
        assert!(
            broker
                .start_status(device, DeviceStamp::default(), None, false)
                .is_err()
        );
        let mut held = broker.hold(device, one_id.clone(), DeviceStamp::default());
        let read = broker
            .start_status(device, DeviceStamp::default(), None, false)
            .expect("held poll");
        assert!(
            broker
                .start_status(device, DeviceStamp::default(), None, false)
                .is_err()
        );
        let nonce = (&mut held.offer).await.expect("one offer").read.nonce;
        let result = FirewallStatusResult::Available(
            FirewallStatus::new(true, false, "epoch:status:1:false".into()).unwrap(),
        );
        let reply = FirewallStatusReply {
            cache_proof: None,
            nonce,
            result: result.clone(),
            sent: 1,
        };
        assert!(!broker.complete(
            Uuid::now_v7(),
            &one_id,
            DeviceStamp::default(),
            reply.clone()
        ));
        assert!(!broker.complete(device, &two_id, DeviceStamp::default(), reply.clone()));
        assert!(!broker.complete(device, &one_id, DeviceStamp::default(), reply.clone()));
        assert!(
            broker
                .for_dispatch(device, &one_id, DeviceStamp::default(), nonce)
                .is_none()
        );
        let result_task = tokio::spawn(read.response(async || true));
        assert!(broker.approve_dispatch(device, &one_id, nonce).await);
        assert!(
            broker
                .for_dispatch(device, &one_id, DeviceStamp::default(), nonce)
                .is_some()
        );
        assert!(
            broker
                .for_dispatch(device, &one_id, DeviceStamp::default(), nonce)
                .is_none()
        );
        drop(held);
        assert!(broker.complete(device, &one_id, DeviceStamp::default(), reply.clone()));
        assert!(!broker.complete(device, &one_id, DeviceStamp::default(), reply));
        let _next_poll = broker.hold(device, one_id, DeviceStamp::default());
        assert_eq!(
            result_task
                .await
                .unwrap()
                .and_then(LiveDelivery::into_fresh_result),
            Some(result)
        );
    }

    #[tokio::test]
    async fn a_callback_cannot_outlive_its_connection_at_delivery() {
        let broker = Arc::new(FirewallReads::default());
        let connection = Arc::new(());
        let id = ConnectionId::new(&connection);
        let device = Uuid::now_v7();
        let mut held = broker.hold(device, id.clone(), DeviceStamp::default());
        let read = broker
            .start_status(device, DeviceStamp::default(), None, false)
            .unwrap();
        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let result_task = tokio::spawn(read.response(async || true));
        assert!(broker.approve_dispatch(device, &id, nonce).await);
        broker
            .for_dispatch(device, &id, DeviceStamp::default(), nonce)
            .unwrap();
        assert!(broker.complete(
            device,
            &id,
            DeviceStamp::default(),
            FirewallStatusReply {
                cache_proof: None,
                nonce,
                result: FirewallStatusResult::Unavailable,
                sent: 1
            }
        ));
        let delivery = result_task.await.unwrap().unwrap();
        drop(connection);
        assert_eq!(delivery.into_fresh_result(), None);
    }

    #[tokio::test]
    async fn abandoned_or_superseded_polls_do_not_leave_a_request() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let (one, two) = (Arc::new(()), Arc::new(()));
        let (one_id, two_id) = (ConnectionId::new(&one), ConnectionId::new(&two));
        drop(broker.hold(device, one_id.clone(), DeviceStamp::default()));
        assert!(
            broker
                .start_status(device, DeviceStamp::default(), None, false)
                .is_err()
        );
        let old = broker.hold(device, one_id.clone(), DeviceStamp::default());
        let mut current = broker.hold(device, two_id.clone(), DeviceStamp::default());
        drop(old);
        let read = broker
            .start_status(device, DeviceStamp::default(), None, false)
            .expect("new hold survived");
        let nonce = (&mut current.offer).await.expect("offer").read.nonce;
        drop(current);
        let reply = FirewallStatusReply {
            cache_proof: None,
            nonce,
            result: FirewallStatusResult::Unavailable,
            sent: 1,
        };
        assert!(!broker.complete(device, &two_id, DeviceStamp::default(), reply));
        assert!(read.response(async || true).await.is_none());
        assert!(
            broker
                .start_status(device, DeviceStamp::default(), None, false)
                .is_err()
        );
    }

    #[tokio::test]
    async fn denied_dispatch_never_reaches_the_device() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let stamp = DeviceStamp::default();
        let mut held = broker.hold(device, connection.clone(), stamp);
        let read = broker.start_status(device, stamp, None, false).unwrap();
        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let result = tokio::spawn(read.response(async || false));
        assert!(!broker.approve_dispatch(device, &connection, nonce).await);
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, nonce)
                .is_none()
        );
        assert!(result.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_new_connection_invalidates_a_completed_read_before_delivery() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let (original, replacement) = (Arc::new(()), Arc::new(()));
        let id = ConnectionId::new(&original);
        let mut held = broker.hold(device, id.clone(), DeviceStamp::default());
        let read = broker
            .start_status(device, DeviceStamp::default(), None, false)
            .unwrap();
        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        let result_task = tokio::spawn(read.response(async || true));
        assert!(broker.approve_dispatch(device, &id, nonce).await);
        broker
            .for_dispatch(device, &id, DeviceStamp::default(), nonce)
            .unwrap();
        assert!(broker.complete(
            device,
            &id,
            DeviceStamp::default(),
            FirewallStatusReply {
                cache_proof: None,
                nonce,
                result: FirewallStatusResult::Stopped,
                sent: 1,
            }
        ));
        let delivery = result_task.await.unwrap().unwrap();
        broker.observe_poll(device, &ConnectionId::new(&replacement));
        assert!(id.live());
        assert_eq!(delivery.into_fresh_result(), None);
    }
}
