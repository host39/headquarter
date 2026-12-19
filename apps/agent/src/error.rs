use std::io;
use std::time::Duration;

use thiserror::Error;

/// Why a call to the hub failed.
#[derive(Debug, Error)]
pub enum Failure {
    /// Connecting, the TLS handshake (a pin mismatch included), reading or writing failed.
    #[error("agent.hub.unreachable {0}")]
    Network(#[from] io::Error),
    /// The hub closed a kept-alive connection before answering; a new connection may succeed.
    #[error("agent.hub.closed")]
    Closed,
    /// The hub answered with an error status.
    #[error("agent.hub.status {status} {message}")]
    Status {
        status: u16,
        retry_after: Option<Duration>,
        message: String,
    },
    /// The hub's answer did not parse or failed validation.
    #[error("agent.hub.answer.invalid {0}")]
    Answer(String),
    /// The state directory could not be read or written.
    #[error("agent.state.failed {0}")]
    State(io::Error),
    /// A key could not be generated or read.
    #[error("agent.key.failed")]
    Key,
    /// A message the agent built failed the protocol's checks.
    #[error("agent.message.invalid {0}")]
    Message(#[from] headquarter_protocol::Invalid),
    /// The state directory holds no enrollment.
    #[error("agent.state.not-enrolled")]
    NotEnrolled,
}

impl Failure {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}
