//! Stored telemetry: the latest value per field, raw samples of numeric gauges, and the buckets
//! charts read ([ADR-011]).
//!
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

use headquarter_protocol::{FieldId, Value};
use jiff::{SignedDuration, Timestamp};

/// The latest value of one field of one device.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    pub field: FieldId,
    pub value: Value,
    /// When the agent read it, on the hub's clock.
    pub sampled_at: Timestamp,
    pub received_at: Timestamp,
}

/// One raw sample of a numeric field. `instance` names the mount or sensor of a gauge field and
/// is empty for a single number.
#[derive(Clone, Debug, PartialEq)]
pub struct Point {
    pub field: FieldId,
    pub instance: String,
    pub time: Timestamp,
    pub value: f64,
}

/// One chart point: a raw sample (minimum, maximum and average equal) or a rollup over a bucket
/// starting at `start`.
#[derive(Clone, Debug, PartialEq)]
pub struct Bucket {
    pub start: Timestamp,
    pub minimum: f64,
    pub maximum: f64,
    pub average: f64,
}

/// The chart of one instance of a field, oldest first.
#[derive(Clone, Debug, PartialEq)]
pub struct Series {
    pub instance: String,
    pub points: Vec<Bucket>,
}

/// The span a chart covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Range {
    /// Raw samples.
    Day,
    /// Hourly rollups.
    Week,
    /// Rollups grouped into 6 hour buckets.
    Month,
    Quarter,
}

impl Range {
    pub const fn duration(self) -> SignedDuration {
        SignedDuration::from_hours(
            24 * match self {
                Self::Day => 1,
                Self::Week => 7,
                Self::Month => 30,
                Self::Quarter => 90,
            },
        )
    }

    /// Hours per bucket read from the rollups; `None` reads raw samples.
    pub const fn bucket_hours(self) -> Option<u32> {
        match self {
            Self::Day => None,
            Self::Week => Some(1),
            Self::Month | Self::Quarter => Some(6),
        }
    }

    /// Days of history the field must keep for this chart.
    pub const fn days(self) -> u16 {
        match self {
            Self::Day => 1,
            Self::Week => 7,
            Self::Month => 30,
            Self::Quarter => 90,
        }
    }
}

/// What a report left out, for the log.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ingested {
    /// Readings stored or replaced.
    pub readings: usize,
    /// Raw samples stored.
    pub points: usize,
    /// Samples more than 5 minutes ahead of the hub's clock.
    pub future: usize,
    /// Samples older than the raw window.
    pub late: usize,
}
