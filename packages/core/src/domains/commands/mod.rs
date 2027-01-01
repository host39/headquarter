//! `commands`: changes an administrator sends to devices, the owner's approval, the agent's
//! results and their audit entries ([ADR-010]).
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

pub mod entities;
pub mod repositories;
pub mod services;

pub use crate::domains::commands::entities::{
    Command, CommandState, DECLINED, PERMISSION_REMOVED, RESULT_WAIT, SENDER_REMOVED, WAIT,
    WITHDRAWN,
};
pub use crate::domains::commands::repositories::{CommandRepository, MAX_WAITING, queue_full};
pub use crate::domains::commands::services::CommandService;
pub(crate) use crate::domains::commands::services::withdraw;
