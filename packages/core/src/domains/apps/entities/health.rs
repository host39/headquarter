//! An app's health as the hub measures it (#35).

use chrono::{DateTime, Utc};

/// Answers slower than this are Degraded.
pub const SLOW_MS: u64 = 2_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthStatus {
    Up,
    Degraded,
    Down,
}

impl HealthStatus {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Degraded => "degraded",
            Self::Down => "down",
        }
    }
}

/// One health check's answer, as the HTTP client saw it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Probe {
    /// The HTTP status, or `None` without an answer.
    pub code: Option<u16>,
    pub millis: u64,
    /// Why there was no answer: refused, timed out, a TLS error.
    pub error: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Health {
    pub status: HealthStatus,
    pub code: Option<u16>,
    pub millis: u64,
    pub error: Option<String>,
    pub checked: DateTime<Utc>,
}

impl Health {
    /// Up: a 2xx or 3xx answer within [`SLOW_MS`]. Degraded: a slower 2xx or 3xx, or a 4xx, so the
    /// app answers but not as it should. Down: a 5xx or no answer.
    pub fn judge(probe: Probe, checked: DateTime<Utc>) -> Self {
        let status = match probe.code {
            Some(200..=399) if probe.millis <= SLOW_MS => HealthStatus::Up,
            Some(200..=499) => HealthStatus::Degraded,
            _ => HealthStatus::Down,
        };
        Self {
            status,
            code: probe.code,
            millis: probe.millis,
            error: probe.error,
            checked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: Option<u16>, millis: u64) -> HealthStatus {
        Health::judge(
            Probe {
                code,
                millis,
                error: None,
            },
            DateTime::UNIX_EPOCH,
        )
        .status
    }

    #[test]
    fn judges_answers() {
        assert_eq!(status(Some(200), 40), HealthStatus::Up);
        assert_eq!(status(Some(302), SLOW_MS), HealthStatus::Up);
        assert_eq!(status(Some(200), SLOW_MS + 1), HealthStatus::Degraded);
        assert_eq!(status(Some(404), 10), HealthStatus::Degraded);
        assert_eq!(status(Some(503), 10), HealthStatus::Down);
        assert_eq!(status(None, 10_000), HealthStatus::Down);
    }
}
