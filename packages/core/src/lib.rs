//! Domain layer: entities, services, repository ports, and shared errors.
//!
//! Business domains live under `src/domains/<name>/` and are re-exported here.
//! See `docs/adr/001-domain-driven-design.md` for the layout and workflow.
//!
//! This crate must not depend on HTTP, database, or logging implementations.

pub mod domains;
pub mod ports;
pub mod shared;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

// Domains
pub use crate::domains::alerts::{
    Alert, AlertQuery, AlertRepository, AlertService, AlertView, Check, NewSilence, Notice,
    Resolution, Rule, RulesFile, RulesView, Severity, Silence,
};
pub use crate::domains::apps::{
    App, AppFile, AppLogs, AppRepository, AppService, AppView, Configuration, Container,
    ContainerService, Detected, FileError, Health, HealthStatus, Icon, Link, LinkStatus, Links,
    MAX_APPS, PinEnvelope, PinPreference, Probe, Report,
};
pub use crate::domains::commands::{
    Command, CommandRepository, CommandService, CommandState, DECLINED, MAX_WAITING,
    PERMISSION_REMOVED, RESULT_WAIT, SENDER_REMOVED, WAIT, WITHDRAWN, queue_full,
};
pub use crate::domains::devices::{
    ActivityFilter, ActivityQuery, AgentService, Announcement, Audit, AuditAction, Device,
    DeviceQuery, DeviceRepository, DeviceService, DeviceState, DeviceUpdate, Enroll, Enrollment,
    EnrollmentToken, Expiry, FirewallGrantChange, FirewallManagementAuthorization,
    FirewallReadAuthorization, FirewallReadGrant, FirewallReadGrantInput, FirewallReadGrants,
    FirewallReadKind, FirewallReadScope, Forget, History, HubKey, LogKey, LogSettings,
    MAX_LOG_DAYS, NewToken, StoredFirewallGrants,
};
pub use crate::domains::logs::{
    APP_FIELD, AppLines, AppRetention, AppTags, Deletion, DeviceLogs, HubLogRequest, HubLogs,
    LogConfig, LogCounts, LogFilter, LogMatch, LogQuery, LogRepository, LogRequest, LogSelector,
    LogService, LogStatus, LogStore, LogTarget, LogsIngested, StoredLine,
};
pub use crate::domains::releases::{
    ArtifactReader, KEEP, Release, ReleaseDownload, ReleaseRepository, ReleaseService,
};
pub use crate::domains::telemetry::{
    Bucket, FieldChange, FieldState, INSTANCES, Ingested, LogChange, Overview, Point, RAW_WINDOW,
    Range, Reading, Series, SharedCapability, SharedField, Sharing, SharingUpdate, Status, Stored,
    TelemetryRepository, TelemetryService,
};
// Ports (interfaces implemented by adapters in other crates)
pub use crate::ports::accounts::{Account, Accounts};
pub use crate::ports::clock::{Clock, SystemClock};
pub use crate::ports::hub_keys::{HubKeys, Pins};
pub use crate::ports::logger::LogLevel;
pub use crate::ports::notifier::{Message, Notifier};
// Shared errors and types
pub use crate::shared::constants::DEFAULT_PAGE_SIZE;
pub use crate::shared::errors::{BoxError, Context, DomainError, DomainResult};
pub use crate::shared::time::{parse_rfc3339, rfc3339};
pub use crate::shared::types::{Caller, Environment, Level, PaginatedResult, PaginationOptions};
