//! An alert, its silences and what channels were told of it.

use headquarter_protocol::FieldId;
use jiff::Timestamp;
use uuid::Uuid;

/// How bad it is. A critical alert is pushed with high priority.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Severity {
    Warning,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 2] = [Self::Warning, Self::Critical];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|severity| severity.id() == id)
    }
}

/// Why an alert ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    /// The device reports that all is well again.
    Recovered,
    /// Nobody can tell any more: the disk or container is no longer reported, the rule is gone or
    /// the device left. Never told as good news.
    Unwatched,
}

impl Resolution {
    pub const ALL: [Self; 2] = [Self::Recovered, Self::Unwatched];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::Unwatched => "unwatched",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|resolution| resolution.id() == id)
    }
}

/// One thing wrong with one device. At most one alert is open per rule, device and instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Alert {
    pub id: Uuid,
    /// The rule's key.
    pub rule: String,
    pub severity: Severity,
    pub device: Uuid,
    /// The field it came from; `None` for a device that stopped reporting.
    pub field: Option<FieldId>,
    /// The mount, sensor, disk, service or container; empty when there is only one.
    pub instance: String,
    /// What is wrong, as of the time it was raised.
    pub summary: String,
    pub fired_at: Timestamp,
    pub acknowledged_at: Option<Timestamp>,
    pub acknowledged_by: Option<Uuid>,
    pub resolved_at: Option<Timestamp>,
    pub resolution: Option<Resolution>,
}

/// What a channel was last told about an alert.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notice {
    pub sent_at: Timestamp,
    /// Told that it ended; otherwise that it is open.
    pub resolved: bool,
}

/// Holds back messages, not alerts, until it ends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Silence {
    pub id: Uuid,
    /// Only this device; `None` for every device.
    pub device: Option<Uuid>,
    /// Only this rule; `None` for every rule.
    pub rule: Option<String>,
    pub created_by: Option<Uuid>,
    pub created_at: Timestamp,
    pub ends_at: Timestamp,
}

impl Silence {
    pub fn covers(&self, alert: &Alert, now: Timestamp) -> bool {
        now < self.ends_at
            && self.device.is_none_or(|device| device == alert.device)
            && self.rule.as_ref().is_none_or(|rule| *rule == alert.rule)
    }
}
