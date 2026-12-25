//! `telemetry`: what devices report, how long the hub keeps it, and what the owner shares
//! ([ADR-010], [ADR-011]). The latest value of every shared field, history for numeric gauges
//! (raw samples for 48 hours, hourly rollups for the owner's chosen days), online state and
//! staleness, and the owner's sharing choices.
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md
//! [ADR-011]: https://github.com/host39/headquarter/blob/main/docs/adr/011-metric-and-log-storage.md

pub mod entities;
pub mod repositories;
pub mod services;

pub use crate::domains::telemetry::entities::{
    Bucket, FieldState, Ingested, Overview, Point, Range, Reading, Series, SharedCapability,
    SharedField, Sharing, Status,
};
pub use crate::domains::telemetry::repositories::{Stored, TelemetryRepository};
pub use crate::domains::telemetry::services::{
    FieldChange, INSTANCES, LogChange, RAW_WINDOW, SharingUpdate, TelemetryService,
};
