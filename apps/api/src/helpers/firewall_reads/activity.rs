//! One-use browser receipts for agent-local Activity views. The hub retains scope and position
//! metadata only. A read that was sent to the agent consumes its receipt, even if delivery fails.

use headquarter_core::FirewallReadAuthorization;
use headquarter_protocol::firewall_activity::{
    ActivityHistoryPage, ActivityProjection, ActivityQuery, ActivityViewId, FirewallActivityOffer,
    FirewallActivityReply, FirewallActivityResult,
};
use jiff::Timestamp;

use crate::helpers::firewall_cache::StoredSnapshot;
use crate::helpers::firewall_reads::activity_catalog::ActivityCatalogs;
use crate::helpers::firewall_reads::activity_container::{
    ActivityContainer, DeliveredActivityRows,
};
use crate::helpers::firewall_reads::cache::ReadCache;
use crate::helpers::firewall_reads::{
    ConnectionId, DeviceStamp, Duration, FirewallRead, Instant, ReadUnavailable, Scope, Secret,
    Slots, Uuid, authority_current, random_secret,
};

const VIEW_LIFETIME: Duration = Duration::from_secs(45);
const MAX_VIEWS: usize = 64;

#[derive(Clone, PartialEq, Eq)]
pub struct ScopedActivity {
    pub selection: ActivityContainer,
    pub policy: FirewallReadAuthorization,
}

pub struct ActivityRequest {
    pub caller: Uuid,
    pub session: Uuid,
    pub authority: FirewallReadAuthorization,
    pub receipt: Option<Secret>,
    pub query: ActivityQuery,
    pub container: Option<ScopedActivity>,
}

impl ActivityRequest {
    pub(super) fn scope(&self, device: Uuid) -> Scope {
        Scope {
            device,
            caller: self.caller,
            session: self.session,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ActivityReject {
    Read(ReadUnavailable),
    ReplayMiss,
    Reset,
    Invalid,
    Denied,
}

impl From<ReadUnavailable> for ActivityReject {
    fn from(error: ReadUnavailable) -> Self {
        Self::Read(error)
    }
}

impl ActivityReject {
    pub(super) fn availability(self) -> ReadUnavailable {
        match self {
            Self::Read(error) => error,
            _ => ReadUnavailable::Unavailable,
        }
    }
}

#[derive(Clone)]
pub(super) struct ActivityView {
    pub(super) scope: Scope,
    pub(super) stamp: DeviceStamp,
    pub(super) authority: FirewallReadAuthorization,
    pub(super) connection: ConnectionId,
    pub(super) id: ActivityViewId,
    pub(super) opened: Instant,
    pub(super) expires: Instant,
    pub(super) projection: ActivityProjection,
    container: Option<ScopedActivity>,
    binding_epoch: Option<Secret>,
    delivered_rows: DeliveredActivityRows,
    generation: Option<String>,
    has_older: bool,
    incremental: bool,
}

pub(super) struct PendingActivity {
    pub(super) previous: Option<Secret>,
    pub(super) offer: FirewallActivityOffer,
    pub(super) view: ActivityView,
    pub(super) may_cache: bool,
    pub(super) remote: Option<StoredSnapshot>,
    pub(super) loaded_remote: Option<ActivityHistoryPage>,
}

pub struct ActivityDelivery {
    pub receipt: Option<Secret>,
    pub result: FirewallActivityResult,
}

impl Slots {
    pub(super) fn has_receipt(
        &self,
        scope: Scope,
        stamp: DeviceStamp,
        receipt: Secret,
        authority: FirewallReadAuthorization,
    ) -> bool {
        self.current_view(scope, stamp, receipt, authority)
            .is_some()
    }

    fn current_view(
        &self,
        scope: Scope,
        stamp: DeviceStamp,
        receipt: Secret,
        authority: FirewallReadAuthorization,
    ) -> Option<&ActivityView> {
        let now = Instant::now();
        let wall = self.clock.now();
        self.activity.get(&receipt).filter(|view| {
            view.scope == scope
                && view.stamp == stamp
                && view.authority == authority
                && view.current(now, wall)
                && view.has_binding(&self.container_catalogs, now, wall)
        })
    }

    pub(super) fn check_activity_scope(
        &self,
        device: Uuid,
        stamp: DeviceStamp,
        request: &ActivityRequest,
        projection: Option<ActivityProjection>,
    ) -> Result<(), ActivityReject> {
        if let Some(receipt) = request.receipt {
            let view = self
                .current_view(request.scope(device), stamp, receipt, request.authority)
                .ok_or(ActivityReject::Reset)?;
            if view.container != request.container
                || (view.container.is_some() && !view.permits(&request.query))
                || projection.is_some_and(|expected| view.projection != expected)
            {
                return Err(ActivityReject::Reset);
            }
        } else if let (Some(expected), ActivityQuery::Start { projection, .. }) =
            (projection, &request.query)
            && expected != *projection
        {
            return Err(ActivityReject::Denied);
        }
        Ok(())
    }

    pub(super) fn prune_activity(
        &mut self,
        device: Uuid,
        connection: &ConnectionId,
        advertised: Option<(bool, Option<DeviceStamp>)>,
    ) {
        let now = Instant::now();
        let wall = self.clock.now();
        self.activity.retain(|_, view| {
            view.current(now, wall)
                && (view.scope.device != device
                    || (view.connection.same(connection)
                        && advertised.is_none_or(|(enabled, stamp)| {
                            enabled
                                && stamp.is_some_and(|stamp| {
                                    stamp == view.stamp && stamp.authorizes(view.authority)
                                })
                        })))
        });
    }

    pub(super) fn prepare_activity(
        &mut self,
        device: Uuid,
        stamp: DeviceStamp,
        connection: &ConnectionId,
        read: FirewallRead,
        request: ActivityRequest,
        replay: bool,
    ) -> Result<PendingActivity, ActivityReject> {
        let now = Instant::now();
        let wall = self.clock.now();
        self.activity.retain(|_, view| view.current(now, wall));
        let scope = request.scope(device);
        let binding_epoch = request
            .container
            .as_ref()
            .map(|binding| {
                self.container_catalogs
                    .epoch(scope, (stamp, connection), binding, now, wall)
                    .ok_or(ActivityReject::Reset)
            })
            .transpose()?;
        let view = match (&request.query, request.receipt) {
            (ActivityQuery::Start { projection, .. }, None) => {
                if *projection == ActivityProjection::WithDestinations
                    && !request.authority.destinations
                {
                    return Err(ActivityReject::Denied);
                }
                self.new_activity(
                    scope,
                    stamp,
                    connection,
                    request.authority,
                    *projection,
                    (request.container.clone(), binding_epoch),
                )?
            }
            (ActivityQuery::Start { .. }, Some(_)) | (_, None) => {
                return Err(ActivityReject::Invalid);
            }
            (query, Some(receipt)) => {
                let view = self.activity.get(&receipt).ok_or(ActivityReject::Reset)?;
                if view.scope != scope
                    || view.stamp != stamp
                    || view.authority != request.authority
                    || view.container != request.container
                    || view.binding_epoch != binding_epoch
                    || !view.connection.same(connection)
                    || !view.permits(query)
                {
                    return Err(ActivityReject::Reset);
                }
                if matches!(query, ActivityQuery::RepeatFirst {})
                    && (!replay
                        || !self.cache.can_replay_activity(view.projection)
                        || !self.cache.has_activity(view, now))
                {
                    return Err(ActivityReject::ReplayMiss);
                }
                view.clone()
            }
        };
        let remote = if matches!(request.query, ActivityQuery::RepeatFirst {}) {
            self.cache.activity_remote(&view, now)
        } else {
            None
        };
        let offer = FirewallActivityOffer {
            read,
            view: view.id,
            replay: replay
                && self.cache.can_replay_activity(view.projection)
                && view.container.is_none()
                && matches!(
                    request.query,
                    ActivityQuery::Start { .. } | ActivityQuery::RepeatFirst {}
                ),
            query: request.query,
        };
        offer.validate().map_err(|_| ActivityReject::Invalid)?;
        Ok(PendingActivity {
            previous: request.receipt,
            may_cache: offer.replay,
            remote,
            loaded_remote: None,
            offer,
            view,
        })
    }

    fn new_activity(
        &self,
        scope: Scope,
        stamp: DeviceStamp,
        connection: &ConnectionId,
        authority: FirewallReadAuthorization,
        projection: ActivityProjection,
        binding: (Option<ScopedActivity>, Option<Secret>),
    ) -> Result<ActivityView, ActivityReject> {
        // Include starts already admitted but not delivered so parallel devices cannot exceed the cap.
        let initializing = self
            .pending
            .values()
            .filter(|pending| {
                pending
                    .activity
                    .as_ref()
                    .is_some_and(|activity| activity.previous.is_none() || pending.dispatched)
            })
            .count();
        if self.activity.len() + initializing >= MAX_VIEWS {
            return Err(ReadUnavailable::Unavailable.into());
        }
        let id = random_secret()
            .map(|secret| ActivityViewId::new(secret.0))
            .ok_or(ReadUnavailable::Unavailable)?;
        let opened = Instant::now();
        Ok(ActivityView {
            scope,
            stamp,
            authority,
            connection: connection.clone(),
            id,
            projection,
            container: binding.0,
            binding_epoch: binding.1,
            delivered_rows: DeliveredActivityRows::default(),
            opened,
            expires: opened + VIEW_LIFETIME,
            generation: None,
            has_older: false,
            incremental: false,
        })
    }
}

impl PendingActivity {
    pub(super) fn expires(&self) -> Instant {
        self.view.expires
    }

    pub(super) fn current(&self, now: Instant, wall: Timestamp) -> bool {
        self.view.current(now, wall)
    }

    pub(super) fn accepts(
        &self,
        reply: &FirewallActivityReply,
        now: Instant,
        wall: Timestamp,
    ) -> bool {
        if !self.current(now, wall)
            || reply
                .validate_for(&self.offer, self.view.projection)
                .is_err()
        {
            return false;
        }
        let generation = match &reply.result {
            FirewallActivityResult::Page(page) => Some(&page.generation),
            FirewallActivityResult::Changes(changes) => Some(&changes.generation),
            _ => None,
        };
        self.view
            .generation
            .as_ref()
            .zip(generation)
            .is_none_or(|(old, new)| old == new)
    }

    pub(super) fn deliver(
        &mut self,
        reply: FirewallActivityReply,
        views: &mut std::collections::HashMap<Secret, ActivityView>,
        cache: &mut ReadCache,
        now: Instant,
        wall: Timestamp,
    ) -> Option<ActivityDelivery> {
        let mut view = self.view.clone();
        let FirewallActivityReply {
            result,
            cache_proof,
            ..
        } = reply;
        let result = if matches!(result, FirewallActivityResult::Unchanged) {
            let remote = self
                .remote
                .as_ref()
                .map(|key| (key, &mut self.loaded_remote));
            let Some(page) =
                cache_proof.and_then(|proof| cache.repeat_activity(&view, proof, now, remote))
            else {
                cache.forget_activity(&view);
                return Some(ActivityDelivery {
                    receipt: None,
                    result: FirewallActivityResult::CursorReset,
                });
            };
            FirewallActivityResult::Page(page)
        } else {
            if self.may_cache
                && let (
                    ActivityQuery::Start { .. },
                    FirewallActivityResult::Page(page),
                    Some(proof),
                ) = (&self.offer.query, &result, cache_proof)
            {
                cache.remember_activity(&view, proof, page, now, wall);
            }
            result
        };
        let result = if let Some(binding) = &view.container {
            binding.selection.project(result, &mut view.delivered_rows)
        } else {
            result
        };
        match &result {
            FirewallActivityResult::Page(page) => {
                view.generation = Some(page.generation.clone());
                view.has_older = page.has_older;
                view.incremental |= page.can_read_changes;
            }
            FirewallActivityResult::Changes(_) => {}
            _ => {
                cache.forget_activity(&view);
                return Some(ActivityDelivery {
                    receipt: None,
                    result,
                });
            }
        }
        let receipt = random_secret()?;
        if views.contains_key(&receipt) || views.len() >= MAX_VIEWS {
            return None;
        }
        views.insert(receipt, view);
        Some(ActivityDelivery {
            receipt: Some(receipt),
            result,
        })
    }
}

impl ActivityView {
    pub(super) fn has_binding(
        &self,
        catalogs: &ActivityCatalogs,
        now: Instant,
        wall: Timestamp,
    ) -> bool {
        let Some(binding) = &self.container else {
            return true;
        };
        self.binding_epoch.is_some_and(|epoch| {
            catalogs.epoch(
                self.scope,
                (self.stamp, &self.connection),
                binding,
                now,
                wall,
            ) == Some(epoch)
        })
    }

    fn current(&self, now: Instant, wall: Timestamp) -> bool {
        now < self.expires && self.connection.live() && authority_current(self.authority, wall)
    }

    fn permits(&self, query: &ActivityQuery) -> bool {
        match query {
            ActivityQuery::Start { .. } => false,
            ActivityQuery::OlderPage { .. } => self.has_older,
            ActivityQuery::Incremental { .. } => !self.has_older && self.incremental,
            ActivityQuery::RepeatFirst {} => {
                self.container.is_none() && !self.has_older && self.incremental
            }
            ActivityQuery::Close {} => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use headquarter_protocol::firewall_activity::{
        ActivityCacheStamp, ActivityFilter, ActivityHistoryPage,
    };
    use headquarter_protocol::firewall_policy::PolicyCacheSettings;

    use super::*;
    use crate::helpers::firewall_reads::{FirewallReads, ReadSupport};

    fn proof(ttl: u64) -> ActivityCacheStamp {
        ActivityCacheStamp {
            device: "palladium:device".to_owned(),
            grant_generation: "grant:1".to_owned(),
            cache: PolicyCacheSettings {
                enabled: true,
                generation: "cache:1".to_owned(),
                status_ttl_seconds: 0,
                rules_ttl_seconds: 0,
                activity_ttl_seconds: ttl,
                max_memory_mb: 1,
            },
            activity_generation: "activity:1".to_owned(),
            activity_sequence: "7".to_owned(),
        }
    }

    fn page() -> ActivityHistoryPage {
        ActivityHistoryPage {
            generation: "activity:1".to_owned(),
            entries: Vec::new(),
            recovered: false,
            has_older: false,
            can_read_changes: true,
        }
    }

    #[test]
    fn repeated_activity_pages_keep_the_earlier_of_cache_and_view_expiry() {
        let mut slots = Slots::default();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (device, authority) = DeviceStamp::test_authority();
        let scope = Scope {
            device: Uuid::now_v7(),
            caller: Uuid::now_v7(),
            session: Uuid::now_v7(),
        };
        let now = Instant::now();
        let wall = slots.clock.now();
        for (ttl, expiry) in [(1, 1), (60, 2)] {
            let mut view = slots
                .new_activity(
                    scope,
                    device,
                    &connection,
                    authority,
                    ActivityProjection::Redacted,
                    (None, None),
                )
                .unwrap();
            view.opened = now;
            view.expires = now + Duration::from_secs(2);
            let proof = proof(ttl);
            let page = ActivityHistoryPage {
                recovered: true,
                ..page()
            };
            slots.cache.remember_activity(
                &view,
                proof.clone(),
                &page,
                now + Duration::from_millis(500),
                wall,
            );
            let deadline = now + Duration::from_secs(expiry);
            assert!(
                slots
                    .cache
                    .repeat_activity(
                        &view,
                        proof.clone(),
                        deadline - Duration::from_millis(1),
                        None
                    )
                    .unwrap()
                    .recovered
            );
            assert!(
                slots
                    .cache
                    .repeat_activity(&view, proof, deadline, None)
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn activity_capability_downgrade_keeps_the_view_closable_without_retaining_its_page() {
        let broker = Arc::new(FirewallReads::default());
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (stamp, authority) = DeviceStamp::test_authority();
        let (device, caller, session) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let hold = || {
            broker.hold_reads(
                device,
                connection.clone(),
                stamp,
                ReadSupport::None,
                ReadSupport::None,
                ReadSupport::Conditional,
            )
        };
        let request = |receipt, query| ActivityRequest {
            caller,
            session,
            authority,
            container: None,
            receipt,
            query,
        };
        let mut held = hold();
        let read = broker
            .start_activity(
                device,
                stamp,
                request(
                    None,
                    ActivityQuery::Start {
                        filter: ActivityFilter::default(),
                        projection: ActivityProjection::Redacted,
                        limit: 1,
                    },
                ),
            )
            .unwrap();
        let nonce = (&mut held.offer).await.unwrap().read.nonce;
        broker.lock().pending.get_mut(&device).unwrap().approved = true;
        let offer = broker
            .for_dispatch(device, &connection, stamp, nonce)
            .unwrap()
            .activity
            .unwrap();
        assert!(offer.replay);

        broker.observe_activity(device, &connection, ReadSupport::Basic, Some(stamp));
        assert!(broker.complete_activity(
            device,
            &connection,
            stamp,
            FirewallActivityReply {
                nonce,
                view: offer.view,
                result: FirewallActivityResult::Page(page()),
                cache_proof: Some(proof(30)),
                sent: 1,
            }
        ));
        let receipt = read
            .response(async || true)
            .await
            .unwrap()
            .into_activity_result(authority)
            .unwrap()
            .receipt
            .unwrap();
        drop(held);
        let _held = hold();
        assert_eq!(
            broker
                .start_activity(
                    device,
                    stamp,
                    request(Some(receipt), ActivityQuery::RepeatFirst {})
                )
                .err(),
            Some(ActivityReject::ReplayMiss),
        );
        assert!(broker.has_activity_receipt(device, stamp, caller, session, receipt, authority));
        assert!(
            broker
                .start_activity(
                    device,
                    stamp,
                    request(Some(receipt), ActivityQuery::Close {})
                )
                .is_ok()
        );
    }

    #[tokio::test]
    async fn continuation_reserves_without_spending_until_dispatch() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let caller = Uuid::now_v7();
        let session = Uuid::now_v7();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let (stamp, authority) = DeviceStamp::test_authority();
        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            ReadSupport::None,
            ReadSupport::None,
            ReadSupport::Basic,
        );
        let initial = broker
            .start_activity(
                device,
                stamp,
                ActivityRequest {
                    caller,
                    session,
                    authority,
                    container: None,
                    receipt: None,
                    query: ActivityQuery::Start {
                        filter: ActivityFilter::default(),
                        projection: ActivityProjection::Redacted,
                        limit: 1,
                    },
                },
            )
            .ok()
            .unwrap();
        let offer = (&mut held.offer).await.unwrap();
        broker.lock().pending.get_mut(&device).unwrap().approved = true;
        let first = broker
            .for_dispatch(device, &connection, stamp, offer.read.nonce)
            .unwrap();
        let activity = first.activity.unwrap();
        assert!(broker.complete_activity(
            device,
            &connection,
            stamp,
            FirewallActivityReply {
                cache_proof: None,
                nonce: first.read.nonce,
                view: activity.view,
                sent: 1,
                result: FirewallActivityResult::Page(ActivityHistoryPage {
                    generation: "fixture:activity:1".into(),
                    entries: Vec::new(),
                    recovered: false,
                    has_older: false,
                    can_read_changes: true,
                }),
            }
        ));
        let receipt = initial
            .response(async || true)
            .await
            .unwrap()
            .into_activity_result(authority)
            .unwrap()
            .receipt
            .unwrap();
        drop(held);

        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            ReadSupport::None,
            ReadSupport::None,
            ReadSupport::Basic,
        );
        let request = |session| ActivityRequest {
            caller,
            session,
            authority,
            container: None,
            receipt: Some(receipt),
            query: ActivityQuery::Incremental { limit: 1 },
        };
        assert_eq!(
            broker
                .start_activity(device, stamp, request(Uuid::now_v7()))
                .err(),
            Some(ActivityReject::Reset)
        );
        let view_expiry = Instant::now() + Duration::from_secs(2);
        broker.lock().activity.get_mut(&receipt).unwrap().expires = view_expiry;
        let before_dispatch = broker
            .start_activity(device, stamp, request(session))
            .ok()
            .unwrap();
        let _ = (&mut held.offer).await.unwrap();
        assert_eq!(before_dispatch.deadline, view_expiry);
        drop(held);
        assert!(before_dispatch.response(async || true).await.is_none());
        assert!(broker.has_activity_receipt(device, stamp, caller, session, receipt, authority));

        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            ReadSupport::None,
            ReadSupport::None,
            ReadSupport::Basic,
        );
        let dispatched = broker
            .start_activity(device, stamp, request(session))
            .ok()
            .unwrap();
        let offer = (&mut held.offer).await.unwrap();
        broker.lock().pending.get_mut(&device).unwrap().approved = true;
        assert!(
            broker
                .for_dispatch(device, &connection, stamp, offer.read.nonce)
                .is_some()
        );
        drop(dispatched);
        assert!(!broker.has_activity_receipt(device, stamp, caller, session, receipt, authority));
    }
}
