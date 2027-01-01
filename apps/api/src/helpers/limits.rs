//! Limits of the device listener (ADR-008, "Limits"; ADR-009, threat model): token buckets per
//! device and per address, and the networks the listener accepts connections from.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Bound the number of tracked keys and the work of reclaiming idle buckets.
const MAX_BUCKETS: usize = 4096;
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// A token bucket per key: `capacity` requests at once, one more every `every`.
pub struct Buckets<K> {
    capacity: f64,
    every: Duration,
    state: Mutex<BucketState<K>>,
}

struct BucketState<K> {
    buckets: HashMap<K, Bucket>,
    last_prune: Option<Instant>,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl<K: Copy + Eq + Hash> Buckets<K> {
    pub fn new(capacity: u32, every: Duration) -> Self {
        Self {
            capacity: f64::from(capacity),
            every,
            state: Mutex::new(BucketState {
                buckets: HashMap::new(),
                last_prune: None,
            }),
        }
    }

    /// Takes a token for `key`, or returns how long to wait before retrying.
    pub fn take(&self, key: K, now: Instant) -> Result<(), Duration> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.buckets.len() >= MAX_BUCKETS && !state.buckets.contains_key(&key) {
            if let Some(last) = state.last_prune {
                let elapsed = now.saturating_duration_since(last);
                if elapsed < PRUNE_INTERVAL {
                    return Err(PRUNE_INTERVAL - elapsed);
                }
            }
            // Only a fully replenished bucket has the same budget as a new one.
            state.last_prune = Some(now);
            state
                .buckets
                .retain(|_, bucket| self.level(*bucket, now) < self.capacity);
            if state.buckets.len() >= MAX_BUCKETS {
                return Err(PRUNE_INTERVAL);
            }
        }
        let bucket = state.buckets.entry(key).or_insert(Bucket {
            tokens: self.capacity,
            at: now,
        });
        let tokens = self.level(*bucket, now);
        if tokens >= 1.0 {
            *bucket = Bucket {
                tokens: tokens - 1.0,
                at: now,
            };
            Ok(())
        } else {
            *bucket = Bucket { tokens, at: now };
            Err(self.every.mul_f64(1.0 - tokens))
        }
    }

    fn level(&self, bucket: Bucket, now: Instant) -> f64 {
        let refilled =
            now.saturating_duration_since(bucket.at).as_secs_f64() / self.every.as_secs_f64();
        (bucket.tokens + refilled).min(self.capacity)
    }
}

/// The key an address's budget is kept under: the address itself for IPv4, its /64 for IPv6,
/// since one host commonly holds a whole /64.
pub fn source(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => IpAddr::V6((address.to_bits() & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

/// An address range in CIDR notation, such as `10.0.0.0/8` or `fc00::/7`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// Loopback, private, shared (CGNAT, used by some VPNs), link-local and unique local ranges.
    pub const PRIVATE: &'static str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,\
         100.64.0.0/10,169.254.0.0/16,::1/128,fc00::/7,fe80::/10";

    /// Whether `address` is in this range; IPv4-mapped IPv6 addresses count as IPv4.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => prefixed(
                network.to_bits().into(),
                address.to_bits().into(),
                32,
                self.prefix,
            ),
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                prefixed(network.to_bits(), address.to_bits(), 128, self.prefix)
            }
            _ => false,
        }
    }

    /// A single trusted proxy address or a CIDR range.
    pub(crate) fn proxy(entry: &str) -> Option<Self> {
        if entry.contains('/') {
            return entry.parse().ok();
        }
        let address = entry.parse::<IpAddr>().ok()?.to_canonical();
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        Some(Self { address, prefix })
    }

    /// Parses a comma-separated list; `None` when an entry is not a range.
    pub fn list(value: &str) -> Option<Vec<Self>> {
        value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| entry.parse().ok())
            .collect()
    }
}

/// Whether the first `prefix` of `width` bits agree.
fn prefixed(network: u128, address: u128, width: u32, prefix: u8) -> bool {
    let shift = width - u32::from(prefix);
    shift >= width || network >> shift == address >> shift
}

impl FromStr for Network {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let (address, prefix) = text.split_once('/').ok_or(())?;
        let address: IpAddr = address.parse().map_err(|_| ())?;
        let prefix: u8 = prefix.parse().map_err(|_| ())?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        if prefix > width {
            return Err(());
        }
        Ok(Self { address, prefix })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("address")
    }

    #[test]
    fn a_bucket_refills_over_time() {
        let buckets = Buckets::new(2, Duration::from_secs(10));
        let start = Instant::now();
        assert!(buckets.take(1, start).is_ok());
        assert!(buckets.take(1, start).is_ok());
        assert_eq!(buckets.take(1, start), Err(Duration::from_secs(10)));
        // Another key has its own bucket.
        assert!(buckets.take(2, start).is_ok());
        assert!(buckets.take(1, start + Duration::from_secs(10)).is_ok());
        let wait = buckets
            .take(1, start + Duration::from_secs(15))
            .expect_err("empty");
        assert_eq!(wait, Duration::from_secs(5));
    }

    #[test]
    fn a_full_map_keeps_active_budgets_and_reclaims_only_full_buckets() {
        let every = Duration::from_secs(10);
        let buckets = Buckets::new(2, every);
        let start = Instant::now();
        for key in 0..MAX_BUCKETS {
            assert_eq!(buckets.take(key, start), Ok(()));
        }

        assert_eq!(buckets.take(MAX_BUCKETS, start), Err(PRUNE_INTERVAL));
        assert_eq!(buckets.take(0, start), Ok(()));
        assert_eq!(buckets.take(0, start), Err(every));
        let delay = PRUNE_INTERVAL / 4;
        assert_eq!(
            buckets.take(MAX_BUCKETS + 1, start + delay),
            Err(PRUNE_INTERVAL - delay)
        );
        assert_eq!(
            buckets.state.lock().expect("lock").buckets.len(),
            MAX_BUCKETS
        );
        // A known key does not start a scan just before the others replenish.
        let ready = start + every;
        assert_eq!(buckets.take(1, ready - delay), Ok(()));
        assert_eq!(buckets.take(MAX_BUCKETS, ready), Ok(()));
        assert_eq!(buckets.state.lock().expect("lock").buckets.len(), 3);
        assert_eq!(buckets.take(0, ready), Ok(()));
        assert_eq!(buckets.take(0, ready), Err(every));
    }

    #[test]
    fn ipv6_addresses_share_their_64() {
        assert_eq!(source(ip("fd12:1:2:3:aaaa::1")), ip("fd12:1:2:3::"));
        assert_eq!(source(ip("fd12:1:2:3:bbbb::2")), ip("fd12:1:2:3::"));
        assert_ne!(source(ip("fd12:1:2:4::1")), ip("fd12:1:2:3::"));
        assert_eq!(source(ip("192.168.1.20")), ip("192.168.1.20"));
        assert_eq!(source(ip("::ffff:192.168.1.20")), ip("192.168.1.20"));
    }

    #[test]
    fn the_default_networks_are_private() {
        let private = Network::list(Network::PRIVATE).expect("valid");
        let allowed = |text| private.iter().any(|network| network.contains(ip(text)));
        for inside in [
            "127.0.0.1",
            "10.1.2.3",
            "172.31.255.1",
            "192.168.1.20",
            "100.64.0.5",
            "::1",
            "fd12::1",
            "fe80::1",
            "::ffff:192.168.1.20",
        ] {
            assert!(allowed(inside), "{inside}");
        }
        for outside in ["8.8.8.8", "172.32.0.1", "2001:db8::1", "::ffff:8.8.8.8"] {
            assert!(!allowed(outside), "{outside}");
        }
    }

    #[test]
    fn parses_ranges() {
        assert_eq!(
            Network::list("10.8.0.0/24, 0.0.0.0/0,").map(|list| list.len()),
            Some(2)
        );
        let everything: Network = "0.0.0.0/0".parse().expect("valid");
        assert!(everything.contains(ip("8.8.8.8")));
        let host: Network = "10.0.0.1/32".parse().expect("valid");
        assert!(host.contains(ip("10.0.0.1")) && !host.contains(ip("10.0.0.2")));
        for invalid in ["10.0.0.0", "10.0.0.0/33", "fc00::/129", "lan/8"] {
            assert_eq!(Network::list(invalid), None, "{invalid}");
        }
    }
}
