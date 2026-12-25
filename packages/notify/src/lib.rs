//! The channels that bring alerts to people ([ADR-019]): [`Ntfy`] pushes to phones through an ntfy
//! server, [`Email`] sends mail over SMTP. Both implement the core's
//! [`Notifier`](headquarter_core::Notifier).
//!
//! [ADR-019]: https://github.com/host39/headquarter/blob/main/docs/adr/019-alerts.md

mod email;
mod ntfy;

pub use crate::email::Email;
pub use crate::ntfy::Ntfy;

use std::time::Duration;

/// Time one message may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Why a channel cannot be set up. It never quotes the setting, which may hold a password.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct SetupError(&'static str);
