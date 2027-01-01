//! Held long polls (ADR-008, "Transport"). A device holds at most one: a new poll ends the older
//! one. Administrator actions wake the held poll so its answer, or its refusal after a
//! revocation, goes out at once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use uuid::Uuid;

use crate::helpers::firewall_reads::{
    ConnectionId, DeviceStamp, FirewallReads, HeldRead, ReadSupport,
};

#[derive(Default)]
pub struct Polls {
    slots: Mutex<HashMap<Uuid, Slot>>,
    pub firewall: Arc<FirewallReads>,
}

struct Slot {
    generation: u64,
    notify: Arc<Notify>,
}

/// One held poll.
pub struct Hold {
    pub notify: Arc<Notify>,
    generation: u64,
    device: Uuid,
}

impl Polls {
    #[cfg(test)]
    pub(crate) fn with_clock(clock: Arc<dyn headquarter_core::Clock>) -> Self {
        Self {
            slots: Mutex::default(),
            firewall: Arc::new(FirewallReads::with_clock(clock)),
        }
    }

    /// Starts holding a poll for `device`, ending the one it held before.
    pub fn hold(&self, device: Uuid) -> Hold {
        self.hold_poll(device, None)
    }

    pub fn hold_on(&self, device: Uuid, connection: &ConnectionId) -> Hold {
        self.hold_poll(device, Some(connection))
    }

    fn hold_poll(&self, device: Uuid, connection: Option<&ConnectionId>) -> Hold {
        let mut slots = self.lock();
        if let Some(connection) = connection {
            self.firewall.observe_poll(device, connection);
        }
        let slot = slots.entry(device).or_insert_with(|| Slot {
            generation: 0,
            notify: Arc::new(Notify::new()),
        });
        slot.generation += 1;
        slot.notify.notify_waiters();
        Hold {
            notify: slot.notify.clone(),
            generation: slot.generation,
            device,
        }
    }

    pub fn hold_firewall(
        &self,
        hold: &Hold,
        connection: ConnectionId,
        stamp: DeviceStamp,
        status: ReadSupport,
        policy: ReadSupport,
        activity_and_preview: (ReadSupport, bool),
    ) -> Option<HeldRead> {
        let slots = self.lock();
        let current = slots
            .get(&hold.device)
            .is_some_and(|slot| slot.generation == hold.generation);
        current.then(|| {
            self.firewall.hold_reads_with_preview(
                hold.device,
                connection,
                stamp,
                status,
                policy,
                activity_and_preview,
            )
        })
    }

    /// Whether `hold` is still the device's latest poll.
    pub fn current(&self, hold: &Hold) -> bool {
        self.lock()
            .get(&hold.device)
            .is_some_and(|slot| slot.generation == hold.generation)
    }

    /// Wakes the held poll of `device`.
    pub fn wake(&self, device: Uuid) {
        self.firewall.invalidate_status_and_policy(Some(device));
        self.notify(device);
    }

    /// Invalidates live reads after a device lifecycle or ownership change.
    pub fn wake_device_change(&self, device: Uuid) {
        self.firewall.invalidate(Some(device));
        self.notify(device);
    }

    fn notify(&self, device: Uuid) {
        if let Some(slot) = self.lock().get(&device) {
            slot.notify.notify_waiters();
        }
    }

    /// Wakes every held poll, after a change that concerns all devices.
    pub fn wake_all(&self) {
        self.firewall.invalidate(None);
        for slot in self.lock().values() {
            slot.notify.notify_waiters();
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Slot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn a_new_poll_ends_the_older_one() {
        let polls = Polls::default();
        let device = Uuid::now_v7();
        let first = polls.hold(device);
        let mut woken = pin!(first.notify.notified());
        woken.as_mut().enable();
        let second = polls.hold(device);
        tokio::time::timeout(Duration::from_secs(1), woken)
            .await
            .expect("woken");
        assert!(!polls.current(&first));
        assert!(polls.current(&second));
    }

    #[tokio::test]
    async fn wakes_one_device_or_all() {
        let polls = Polls::default();
        let (one, two) = (Uuid::now_v7(), Uuid::now_v7());
        let (first, second) = (polls.hold(one), polls.hold(two));
        let mut woken = pin!(first.notify.notified());
        woken.as_mut().enable();
        let mut asleep = pin!(second.notify.notified());
        asleep.as_mut().enable();
        polls.wake(one);
        tokio::time::timeout(Duration::from_secs(1), woken.as_mut())
            .await
            .expect("woken");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), asleep.as_mut())
                .await
                .is_err()
        );
        polls.wake_all();
        tokio::time::timeout(Duration::from_secs(1), asleep)
            .await
            .expect("woken by all");
        assert!(polls.current(&first) && polls.current(&second));
    }
}
