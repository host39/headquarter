//! Wrong sign-ins counted for each visitor of the hosted server, so that one stranger cannot use
//! up what the hub allows this server, or the places to sign in.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Wrong or unfinished sign-ins one visitor has in [`WINDOW`].
const ATTEMPTS: u32 = 10;
const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Visitors remembered; past it the ones whose window began first make room.
const TABLE: usize = 10_000;

#[derive(Default)]
pub struct Visitors(Mutex<HashMap<IpAddr, (Instant, u32)>>);

impl Visitors {
    /// Counts an attempt of `visitor` before it runs, so that attempts at once count too.
    /// `false` when the visitor used up theirs.
    pub fn attempt(&self, visitor: IpAddr) -> bool {
        let mut table = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let key = network(visitor);
        if table.len() >= TABLE && !table.contains_key(&key) {
            table.retain(|_, (began, _)| now.duration_since(*began) < WINDOW);
            if table.len() >= TABLE
                && let Some(oldest) = table
                    .iter()
                    .min_by_key(|(_, (began, _))| *began)
                    .map(|(key, _)| *key)
            {
                table.remove(&oldest);
            }
        }
        let entry = table.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= ATTEMPTS {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// Gives back an attempt that guessed nothing: a sign-in that succeeded or never ran.
    pub fn give_back(&self, visitor: IpAddr) {
        let mut table = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = table.get_mut(&network(visitor)) {
            entry.1 = entry.1.saturating_sub(1);
        }
    }
}

/// An IPv6 visitor counts with the rest of its /56, which one household or host holds.
fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & (u128::MAX << 72)))
        }
        address => address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_visitor_uses_up_only_their_own_attempts() {
        let visitors = Visitors::default();
        let stranger: IpAddr = "2001:db8:1:100::1".parse().expect("address");
        let neighbor: IpAddr = "2001:db8:1:1ff::2".parse().expect("address");
        let other: IpAddr = "192.0.2.7".parse().expect("address");
        for _ in 0..ATTEMPTS {
            assert!(visitors.attempt(stranger));
        }
        assert!(!visitors.attempt(stranger));
        assert!(!visitors.attempt(neighbor));
        assert!(visitors.attempt(other));
        visitors.give_back(stranger);
        assert!(visitors.attempt(stranger));
    }
}
