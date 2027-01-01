//! The wire protocol between the Headquarter agent and the hub ([ADR-008]), compiled into both.
//!
//! - [`messages`]: every request and answer body under `/agent/v{VERSION}`.
//! - [`catalog`]: the field catalog and the write capabilities ([ADR-010]).
//! - [`command`]: typed command arguments and their validation.
//! - [`logs`]: log lines, levels, sources and log file patterns (#36).
//! - [`policy`]: the device and owner policies and their intersection.
//! - [`token`]: the enrollment token, key hashes and fingerprints ([ADR-009]).
//! - [`certificate`]: the self-signed Ed25519 certificates both sides present ([ADR-009]).
//! - [`release`]: signed agent releases and the release keys ([ADR-012]).
//!
//! The crate does no IO and reads no clock: times and random bytes come from the caller.
//!
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md
//! [ADR-012]: https://github.com/host39/headquarter/blob/main/docs/adr/012-agent-packaging-signing-and-updates.md

pub mod catalog;
pub mod certificate;
pub mod command;
pub mod error;
#[cfg(feature = "firewall-activity")]
pub mod firewall_activity;
pub mod firewall_management;
pub mod firewall_policy;
pub mod firewall_status;
mod ids;
pub mod limits;
pub mod logs;
pub mod messages;
pub mod paths;
pub mod policy;
pub mod release;
pub mod token;
pub mod value;

pub use crate::catalog::{CapabilityId, Category, Class, Field, FieldId, Kind, Platform, Unit};
pub use crate::command::{
    Action, ArgumentError, DnsServers, HostChange, Network, Refresh, RouteChange, Update,
};
pub use crate::error::Invalid;
pub use crate::firewall_status::{
    FirewallRead, FirewallStatus, FirewallStatusReply, FirewallStatusResult, LivePoll,
    LivePollAnswer,
};
pub use crate::logs::{Level, Line, Logs, Source};
pub use crate::messages::{
    Background, Bucket, Capabilities, Command, CommandResult, Download, Enroll, Enrolled, Outcome,
    Poll, PollAnswer, Refusal, Report, Results, Rotate, Sample, Settings, State, VersionMismatch,
};
pub use crate::policy::{DevicePolicy, Policy};
pub use crate::release::{Artifact, Keys, Manifest, Package, ReleaseError, Version, newer};
pub use crate::token::{KeyHash, Secret, Token, TokenId};
pub use crate::value::Value;

/// The protocol version `N` in `/agent/v{N}`. The hub serves exactly this version and answers any
/// other with 426 and a [`VersionMismatch`] body.
///
/// Adding an optional message field, a catalog field or a capability keeps `N`: both sides ignore
/// unknown JSON fields and skip ids they do not know. Removing or changing the meaning of a field,
/// an id, a message or a route, or adding a [`Refusal`] or [`Outcome`] variant, bumps `N`.
pub const VERSION: u32 = 1;
