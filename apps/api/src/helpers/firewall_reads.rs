//! One-shot firewall reads admitted only by a currently held device poll.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use headquarter_core::{Device, DeviceState};
use headquarter_protocol::firewall_policy::{FirewallPolicyReply, FirewallPolicyResult};
use headquarter_protocol::{
    FirewallRead, FirewallStatusReply, FirewallStatusResult, KeyHash, Platform, Secret,
};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::sync::oneshot;
use tokio::time::Instant;
use uuid::Uuid;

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
const MAX_WAIT: Duration = Duration::from_millis(FirewallRead::MAX_BUDGET_MS as u64);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct DeviceStamp(Option<(KeyHash, u64, Option<Uuid>)>);

impl DeviceStamp {
    pub fn eligible(device: &Device) -> Option<Self> {
        (device.platform == Platform::Linux
            && device.state == DeviceState::Active
            && device.settings == device.settings_seen
            && device.next_key.is_none()
            && device.rotation_requested_at.is_none())
        .then_some(Self(Some((device.key, device.settings, device.owner))))
    }
}

#[derive(Default)]
pub struct FirewallReads(Mutex<Slots>);

#[derive(Default)]
struct Slots {
    held: HashMap<Uuid, Held>,
    pending: HashMap<Uuid, Pending>,
}

impl Slots {
    fn supersede(&mut self, device: Uuid, connection: &ConnectionId) {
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
}

#[derive(Clone, Copy)]
pub struct ReadOffer {
    pub kind: ReadKind,
    pub read: FirewallRead,
}

enum ReadResult {
    Status(FirewallStatusResult),
    Policy(FirewallPolicyResult),
}

struct Held {
    status: bool,
    policy: bool,
    connection: ConnectionId,
    stamp: DeviceStamp,
    lease: Arc<()>,
    send: oneshot::Sender<ReadOffer>,
}

struct Pending {
    kind: ReadKind,
    connection: ConnectionId,
    stamp: DeviceStamp,
    lease: Arc<()>,
    nonce: Secret,
    deadline: Instant,
    approved: bool,
    dispatched: bool,
    approval: Option<oneshot::Sender<oneshot::Sender<bool>>>,
    send: Option<oneshot::Sender<ReadResult>>,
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
    approval: oneshot::Receiver<oneshot::Sender<bool>>,
    connection: ConnectionId,
}

pub struct LiveDelivery {
    read: LiveRead,
    result: ReadResult,
}

impl LiveDelivery {
    pub fn connection(&self) -> &ConnectionId {
        &self.read.connection
    }

    /// Check after the final session and device authorization, just before returning the result.
    pub fn into_fresh_result(self) -> Option<FirewallStatusResult> {
        match self.into_result()? {
            ReadResult::Status(result) => Some(result),
            _ => None,
        }
    }

    pub fn into_policy_result(self) -> Option<FirewallPolicyResult> {
        match self.into_result()? {
            ReadResult::Policy(result) => Some(result),
            _ => None,
        }
    }

    fn into_result(self) -> Option<ReadResult> {
        let current = self
            .read
            .broker
            .lock()
            .pending
            .get(&self.read.device)
            .is_some_and(|pending| pending.nonce == self.read.nonce);
        (current && self.read.connection.live() && Instant::now() < self.read.deadline)
            .then_some(self.result)
    }
}

impl FirewallReads {
    #[cfg(test)]
    pub(crate) fn is_held(&self, device: Uuid) -> bool {
        self.lock().held.contains_key(&device)
    }

    /// Observe an authenticated newer poll, including polls that answer immediately.
    pub fn observe_poll(&self, device: Uuid, connection: &ConnectionId) {
        self.lock().supersede(device, connection);
    }

    pub fn hold(
        self: &Arc<Self>,
        device: Uuid,
        connection: ConnectionId,
        stamp: DeviceStamp,
    ) -> HeldRead {
        self.hold_reads(device, connection, stamp, true, false)
    }

    pub fn hold_reads(
        self: &Arc<Self>,
        device: Uuid,
        connection: ConnectionId,
        stamp: DeviceStamp,
        status: bool,
        policy: bool,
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

    pub fn start(self: &Arc<Self>, device: Uuid, stamp: DeviceStamp) -> Option<LiveRead> {
        self.start_read(device, stamp, ReadKind::Status)
    }

    pub fn start_policy(self: &Arc<Self>, device: Uuid, stamp: DeviceStamp) -> Option<LiveRead> {
        self.start_read(device, stamp, ReadKind::Policy)
    }

    fn start_read(
        self: &Arc<Self>,
        device: Uuid,
        stamp: DeviceStamp,
        kind: ReadKind,
    ) -> Option<LiveRead> {
        let mut nonce = Secret([0; 16]);
        SystemRandom::new().fill(&mut nonce.0).ok()?;
        let mut slots = self.lock();
        if slots.pending.len() >= MAX_PENDING || slots.pending.contains_key(&device) {
            return None;
        }
        let held = slots.held.get(&device)?;
        if held.stamp != stamp
            || !match kind {
                ReadKind::Status => held.status,
                ReadKind::Policy => held.policy,
            }
        {
            return None;
        }
        let held = slots.held.remove(&device)?;
        if !held.connection.live() {
            return None;
        }
        let connection = held.connection.clone();
        let deadline = Instant::now() + MAX_WAIT;
        let (send, answer) = oneshot::channel();
        let (approve, approval) = oneshot::channel();
        held.send
            .send(ReadOffer {
                kind,
                read: FirewallRead {
                    nonce,
                    budget_ms: FirewallRead::MAX_BUDGET_MS,
                },
            })
            .ok()?;
        slots.pending.insert(
            device,
            Pending {
                kind,
                connection: held.connection,
                stamp,
                lease: held.lease,
                nonce,
                deadline,
                approved: false,
                dispatched: false,
                approval: Some(approve),
                send: Some(send),
            },
        );
        Some(LiveRead {
            broker: self.clone(),
            device,
            nonce,
            deadline,
            answer,
            approval,
            connection,
        })
    }

    pub async fn approve_dispatch(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        nonce: Secret,
    ) -> bool {
        let (approve, deadline) = {
            let mut slots = self.lock();
            let Some(pending) = slots.pending.get_mut(&device) else {
                return false;
            };
            if !pending.connection.same(connection) || !connection.live() || pending.nonce != nonce
            {
                return false;
            }
            (pending.approval.take(), pending.deadline)
        };
        let Some(approve) = approve else {
            return false;
        };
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
        let Some(pending) = slots.pending.get_mut(&device) else {
            return false;
        };
        if !pending.connection.same(connection)
            || !connection.live()
            || pending.nonce != nonce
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
        let pending = slots.pending.get_mut(&device)?;
        if !pending.approved
            || pending.dispatched
            || !pending.connection.same(connection)
            || !connection.live()
            || pending.stamp != stamp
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
        pending.dispatched = true;
        Some(ReadOffer {
            kind: pending.kind,
            read,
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
        self.lock().pending.iter().find_map(|(device, pending)| {
            (pending.dispatched
                && pending.kind == kind
                && pending.send.is_some()
                && pending.nonce == nonce
                && pending.connection.same(connection)
                && connection.live()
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
        self.complete_read(
            device,
            connection,
            stamp,
            reply.nonce,
            ReadKind::Status,
            ReadResult::Status(reply.result),
        )
    }

    pub fn complete_policy(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        reply: FirewallPolicyReply,
    ) -> bool {
        self.complete_read(
            device,
            connection,
            stamp,
            reply.nonce,
            ReadKind::Policy,
            ReadResult::Policy(reply.result),
        )
    }

    fn complete_read(
        &self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: DeviceStamp,
        nonce: Secret,
        kind: ReadKind,
        result: ReadResult,
    ) -> bool {
        let mut slots = self.lock();
        let Some(pending) = slots.pending.get_mut(&device) else {
            return false;
        };
        if !pending.dispatched
            || !pending.connection.same(connection)
            || !connection.live()
            || pending.stamp != stamp
            || pending.kind != kind
            || pending.nonce != nonce
            || Instant::now() >= pending.deadline
        {
            return false;
        }
        pending
            .send
            .take()
            .is_some_and(|send| send.send(result).is_ok())
    }

    fn lock(&self) -> MutexGuard<'_, Slots> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl LiveRead {
    pub async fn response(mut self, authorize: impl AsyncFnOnce() -> bool) -> Option<LiveDelivery> {
        let result = tokio::time::timeout_at(self.deadline, async {
            tokio::select! {
                request = &mut self.approval => {
                    let request = request.ok()?;
                    if !authorize().await || request.send(true).is_err() { return None; }
                    (&mut self.answer).await.ok()
                }
                answer = &mut self.answer => answer.ok(),
            }
        })
        .await
        .ok()??;
        Some(LiveDelivery { read: self, result })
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
        if slots
            .pending
            .get(&self.device)
            .is_some_and(|pending| pending.nonce == self.nonce)
        {
            slots.pending.remove(&self.device);
        }
    }
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::FirewallStatus;

    use super::*;

    #[tokio::test]
    async fn read_requires_a_held_poll_and_returns_once_on_its_connection() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let (one, two) = (Arc::new(()), Arc::new(()));
        let (one_id, two_id) = (ConnectionId::new(&one), ConnectionId::new(&two));
        assert!(broker.start(device, DeviceStamp::default()).is_none());
        let mut held = broker.hold(device, one_id.clone(), DeviceStamp::default());
        let read = broker
            .start(device, DeviceStamp::default())
            .expect("held poll");
        assert!(broker.start(device, DeviceStamp::default()).is_none());
        let nonce = (&mut held.offer).await.expect("one offer").read.nonce;
        let result = FirewallStatusResult::Available(
            FirewallStatus::new(true, false, "epoch:status:1:false".into()).unwrap(),
        );
        let reply = FirewallStatusReply {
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
        let read = broker.start(device, DeviceStamp::default()).unwrap();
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
        assert!(broker.start(device, DeviceStamp::default()).is_none());
        let old = broker.hold(device, one_id.clone(), DeviceStamp::default());
        let mut current = broker.hold(device, two_id.clone(), DeviceStamp::default());
        drop(old);
        let read = broker
            .start(device, DeviceStamp::default())
            .expect("new hold survived");
        let nonce = (&mut current.offer).await.expect("offer").read.nonce;
        drop(current);
        let reply = FirewallStatusReply {
            nonce,
            result: FirewallStatusResult::Unavailable,
            sent: 1,
        };
        assert!(!broker.complete(device, &two_id, DeviceStamp::default(), reply));
        assert!(read.response(async || true).await.is_none());
        assert!(broker.start(device, DeviceStamp::default()).is_none());
    }

    #[tokio::test]
    async fn denied_dispatch_never_reaches_the_device() {
        let broker = Arc::new(FirewallReads::default());
        let device = Uuid::now_v7();
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let stamp = DeviceStamp::default();
        let mut held = broker.hold(device, connection.clone(), stamp);
        let read = broker.start(device, stamp).unwrap();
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
        let read = broker.start(device, DeviceStamp::default()).unwrap();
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
