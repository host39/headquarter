//! `devices`: enrollment tokens, enrolled devices, their approval, ownership, revocation and key
//! rotation, the agent's authenticated calls, and the audit entries these write ([ADR-009], [ADR-010]).
//!
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

pub mod entities;
pub mod repositories;
pub mod services;

pub use crate::domains::devices::entities::{
    Audit, AuditAction, Device, DeviceState, EnrollmentToken, Expiry,
    FirewallManagementAuthorization, FirewallReadAuthorization, FirewallReadGrant,
    FirewallReadGrantInput, FirewallReadGrants, FirewallReadKind, FirewallReadScope, Forget,
    History, LogKey, LogSettings, MAX_LOG_DAYS,
};
pub use crate::domains::devices::repositories::{
    ActivityQuery, Announcement, DeviceQuery, DeviceRepository, Enrollment, FirewallGrantChange,
    StoredFirewallGrants,
};
pub use crate::domains::devices::services::{
    ActivityFilter, AgentService, DeviceService, DeviceUpdate, Enroll, HubKey, NewToken,
};
