//! One-use browser receipts for agent-local Activity views. The hub retains scope and position
//! metadata only. A read that was sent to the agent consumes its receipt, even if delivery fails.

use headquarter_protocol::firewall_activity::{
    ActivityProjection, ActivityQuery, ActivityViewId, FirewallActivityOffer,
    FirewallActivityReply, FirewallActivityResult,
};

use crate::helpers::firewall_reads::{
    ConnectionId, DeviceStamp, Duration, FirewallRead, Instant, Scope, Secret, Slots, Uuid,
    random_secret,
};

const VIEW_LIFETIME: Duration = Duration::from_secs(45);
const MAX_VIEWS: usize = 64;

pub struct ActivityRequest {
    pub caller: Uuid,
    pub session: Uuid,
    pub receipt: Option<Secret>,
    pub query: ActivityQuery,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ActivityReject {
    Unavailable,
    Reset,
    Invalid,
}

#[derive(Clone)]
pub(super) struct ActivityView {
    pub(super) scope: Scope,
    stamp: DeviceStamp,
    pub(super) connection: ConnectionId,
    id: ActivityViewId,
    expires: Instant,
    projection: ActivityProjection,
    generation: Option<String>,
    has_older: bool,
    incremental: bool,
}

pub(super) struct PendingActivity {
    pub(super) previous: Option<Secret>,
    pub(super) offer: FirewallActivityOffer,
    pub(super) view: ActivityView,
}

pub struct ActivityDelivery {
    pub receipt: Option<Secret>,
    pub result: FirewallActivityResult,
}

impl Slots {
    pub(super) fn has_receipt(
        &self,
        device: Uuid,
        stamp: DeviceStamp,
        session: Uuid,
        receipt: Secret,
    ) -> bool {
        self.activity.get(&receipt).is_some_and(|view| {
            view.scope.device == device
                && view.stamp == stamp
                && view.scope.session == session
                && view.current(Instant::now())
        })
    }

    pub(super) fn prune_activity(
        &mut self,
        device: Uuid,
        connection: &ConnectionId,
        advertised: Option<(bool, Option<DeviceStamp>)>,
    ) {
        let now = Instant::now();
        self.activity.retain(|_, view| {
            view.current(now)
                && (view.scope.device != device
                    || (view.connection.same(connection)
                        && advertised
                            .is_none_or(|(enabled, stamp)| enabled && stamp == Some(view.stamp))))
        });
    }

    pub(super) fn prepare_activity(
        &mut self,
        device: Uuid,
        stamp: DeviceStamp,
        connection: &ConnectionId,
        read: FirewallRead,
        request: ActivityRequest,
    ) -> Result<PendingActivity, ActivityReject> {
        let now = Instant::now();
        self.activity.retain(|_, view| view.current(now));
        let scope = Scope {
            device,
            caller: request.caller,
            session: request.session,
        };
        let view = match (&request.query, request.receipt) {
            (ActivityQuery::Start { projection, .. }, None) => {
                self.new_activity(scope, stamp, connection, *projection, now)?
            }
            (ActivityQuery::Start { .. }, Some(_)) | (_, None) => {
                return Err(ActivityReject::Invalid);
            }
            (query, Some(receipt)) => {
                let view = self.activity.get(&receipt).ok_or(ActivityReject::Reset)?;
                if view.scope != scope
                    || view.stamp != stamp
                    || !view.connection.same(connection)
                    || !view.permits(query)
                {
                    return Err(ActivityReject::Reset);
                }
                view.clone()
            }
        };
        let offer = FirewallActivityOffer {
            read,
            view: view.id,
            query: request.query,
        };
        offer.validate().map_err(|_| ActivityReject::Invalid)?;
        Ok(PendingActivity {
            previous: request.receipt,
            offer,
            view,
        })
    }

    fn new_activity(
        &self,
        scope: Scope,
        stamp: DeviceStamp,
        connection: &ConnectionId,
        projection: ActivityProjection,
        now: Instant,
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
            return Err(ActivityReject::Unavailable);
        }
        let id = random_secret()
            .map(|secret| ActivityViewId::new(secret.0))
            .ok_or(ActivityReject::Unavailable)?;
        Ok(ActivityView {
            scope,
            stamp,
            connection: connection.clone(),
            id,
            projection,
            expires: now + VIEW_LIFETIME,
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

    pub(super) fn current(&self, now: Instant) -> bool {
        self.view.current(now)
    }

    pub(super) fn accepts(&self, reply: &FirewallActivityReply, now: Instant) -> bool {
        if !self.current(now)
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
        &self,
        result: FirewallActivityResult,
        views: &mut std::collections::HashMap<Secret, ActivityView>,
    ) -> Option<ActivityDelivery> {
        let mut view = self.view.clone();
        match &result {
            FirewallActivityResult::Page(page) => {
                view.generation = Some(page.generation.clone());
                view.has_older = page.has_older;
                view.incremental |= page.can_read_changes;
            }
            FirewallActivityResult::Changes(_) => {}
            _ => {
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
    fn current(&self, now: Instant) -> bool {
        now < self.expires && self.connection.live()
    }

    fn permits(&self, query: &ActivityQuery) -> bool {
        match query {
            ActivityQuery::Start { .. } => false,
            ActivityQuery::OlderPage { .. } => self.has_older,
            ActivityQuery::Incremental { .. } => !self.has_older && self.incremental,
            ActivityQuery::Close {} => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use headquarter_protocol::firewall_activity::{ActivityFilter, ActivityHistoryPage};

    use super::*;
    use crate::helpers::firewall_reads::{FirewallReads, PolicySupport};

    #[tokio::test]
    async fn continuation_reserves_without_spending_until_dispatch() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let caller = Uuid::now_v7();
        let session = Uuid::now_v7();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let stamp = DeviceStamp::default();
        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            false,
            PolicySupport::None,
            true,
        );
        let initial = broker
            .start_activity(
                device,
                stamp,
                ActivityRequest {
                    caller,
                    session,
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
                nonce: first.read.nonce,
                view: activity.view,
                sent: 1,
                result: FirewallActivityResult::Page(ActivityHistoryPage {
                    generation: "fixture:activity:1".into(),
                    entries: Vec::new(),
                    has_older: false,
                    can_read_changes: true,
                }),
            }
        ));
        let receipt = initial
            .response(async || true)
            .await
            .unwrap()
            .into_activity_result()
            .unwrap()
            .receipt
            .unwrap();
        drop(held);

        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            false,
            PolicySupport::None,
            true,
        );
        let request = |session| ActivityRequest {
            caller,
            session,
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
        assert!(broker.has_activity_receipt(device, stamp, session, receipt));

        let mut held = broker.hold_reads(
            device,
            connection.clone(),
            stamp,
            false,
            PolicySupport::None,
            true,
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
        assert!(!broker.has_activity_receipt(device, stamp, session, receipt));
    }
}
