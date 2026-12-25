//! Clone detection (ADR-009, "Compromised Device"): a device key whose requests come from two
//! addresses in turn. Moving to another network once is normal; switching back within the
//! window is not, so only a second switch inside the window counts.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use headquarter_protocol::KeyHash;

pub struct Addresses {
    window: Duration,
    seen: Mutex<HashMap<KeyHash, Seen>>,
}

struct Seen {
    address: IpAddr,
    switched: Option<Instant>,
}

impl Addresses {
    /// `window` is how long a device counts as online after a request.
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Records a request with `key` from `address`, and returns the address the key switched away
    /// from when this is its second switch within the window.
    pub fn record(&self, key: KeyHash, address: IpAddr, now: Instant) -> Option<IpAddr> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = seen.entry(key).or_insert(Seen {
            address,
            switched: None,
        });
        if entry.address == address {
            return None;
        }
        let conflict = entry
            .switched
            .is_some_and(|at| now.saturating_duration_since(at) < self.window);
        let previous = std::mem::replace(&mut entry.address, address);
        entry.switched = Some(now);
        conflict.then_some(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn flags_a_key_used_from_two_places_in_turn() {
        let addresses = Addresses::new(Duration::from_secs(105));
        let key = KeyHash([1; 32]);
        let start = Instant::now();
        assert_eq!(addresses.record(key, ip(1), start), None);
        assert_eq!(addresses.record(key, ip(1), start), None);
        // Moving once is roaming.
        assert_eq!(addresses.record(key, ip(2), start), None);
        let back = start + Duration::from_secs(30);
        assert_eq!(addresses.record(key, ip(1), back), Some(ip(2)));
    }

    #[test]
    fn switches_far_apart_are_roaming() {
        let addresses = Addresses::new(Duration::from_secs(105));
        let key = KeyHash([1; 32]);
        let start = Instant::now();
        addresses.record(key, ip(1), start);
        addresses.record(key, ip(2), start);
        let later = start + Duration::from_secs(600);
        assert_eq!(addresses.record(key, ip(1), later), None);
        assert_eq!(addresses.record(KeyHash([2; 32]), ip(3), later), None);
    }
}
