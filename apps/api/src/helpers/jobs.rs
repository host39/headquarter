//! How the upkeep jobs did since the server started, for administrators. A job that keeps failing
//! shows in the portal; `/health/ready` leaves it out, so that one device cannot take the hub out
//! of service.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use jiff::Timestamp;

/// One job's runs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobRuns {
    pub last_success: Option<Timestamp>,
    /// Runs that failed or timed out since the last success.
    pub failures: u32,
}

/// Every job that ran, by its name.
#[derive(Debug, Default)]
pub struct Jobs(Mutex<BTreeMap<&'static str, JobRuns>>);

impl Jobs {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<&'static str, JobRuns>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn record(&self, job: &'static str, succeeded: bool) {
        let mut jobs = self.lock();
        let runs = jobs.entry(job).or_default();
        if succeeded {
            runs.last_success = Some(Timestamp::now());
            runs.failures = 0;
        } else {
            runs.failures = runs.failures.saturating_add(1);
        }
    }

    pub fn list(&self) -> Vec<(&'static str, JobRuns)> {
        self.lock()
            .iter()
            .map(|(job, runs)| (*job, *runs))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_failures_until_the_next_success() {
        let jobs = Jobs::default();
        jobs.record("log-cap", false);
        jobs.record("log-cap", false);
        assert_eq!(jobs.list()[0].1.failures, 2);
        jobs.record("log-cap", true);
        let (_, runs) = jobs.list()[0];
        assert_eq!(runs.failures, 0);
        assert!(runs.last_success.is_some());
    }
}
