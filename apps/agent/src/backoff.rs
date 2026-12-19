//! Exponential backoff with full jitter ([ADR-008], "Reconnect and Backoff").
//!
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md

use std::time::Duration;

use crate::system::random;

pub struct Backoff {
    base: Duration,
    attempts: u32,
}

impl Backoff {
    pub fn new(base: Duration) -> Self {
        Self { base, attempts: 0 }
    }

    /// The next delay: a random time up to `base * 2^attempts`, capped at `cap`.
    pub fn next(&mut self, cap: Duration) -> Duration {
        let ceiling = self
            .base
            .saturating_mul(1 << self.attempts.min(20))
            .min(cap);
        self.attempts = self.attempts.saturating_add(1);
        let millis = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(random(millis))
    }

    /// After a success the next failure starts from `base` again.
    pub fn reset(&mut self) {
        self.attempts = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_to_the_cap_and_resets() {
        let mut backoff = Backoff::new(Duration::from_secs(5));
        let cap = Duration::from_secs(300);
        for attempt in 0..30 {
            let ceiling = Duration::from_secs(5 << attempt.min(6)).min(cap);
            assert!(backoff.next(cap) <= ceiling);
        }
        backoff.reset();
        assert!(backoff.next(cap) <= Duration::from_secs(5));
    }
}
