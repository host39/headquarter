//! The Headquarter device agent's core ([ADR-007], [ADR-008], [ADR-009], [ADR-010]): one blocking
//! thread that enrolls with a one-time token, keeps an Ed25519 identity in its state directory,
//! holds one mutual TLS connection to the hub's device listener, long polls, reports on the
//! owner's cadence and runs commands, all within the consent filter. Capability modules
//! ([`modules`]) plug in behind Cargo features.
//!
//! [ADR-007]: https://github.com/host39/headquarter/blob/main/docs/adr/007-agent-language-and-footprint.md
//! [ADR-008]: https://github.com/host39/headquarter/blob/main/docs/adr/008-agent-transport-and-wire-protocol.md
//! [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

pub mod agent;
pub mod backoff;
pub mod buffer;
pub mod config;
pub mod enroll;
pub mod error;
pub mod http;
pub mod identity;
pub mod log;
pub mod modules;
#[cfg(all(target_os = "linux", any(feature = "network", feature = "router")))]
pub mod netlink;
#[cfg(all(windows, not(feature = "update")))]
compile_error!("the Windows agent installs its updater, so it needs the `update` feature");
mod private;
#[cfg(any(
    windows,
    feature = "router",
    feature = "services",
    feature = "update",
    feature = "logs"
))]
pub mod process;
pub mod store;
pub mod system;
pub mod tls;
pub mod uci;
#[cfg(feature = "update")]
pub mod update;
#[cfg(windows)]
pub mod windows;
#[cfg(all(target_os = "linux", feature = "router"))]
pub mod wireguard;

pub use crate::agent::{Agent, Cycle, Timing};
pub use crate::config::{Config, ConfigError};
pub use crate::enroll::enroll;
pub use crate::error::Failure;
pub use crate::modules::{Actuator, Collector, Modules};
pub use crate::store::{Saved, Store};

/// The agent's version, sent in Enroll and Capabilities.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
