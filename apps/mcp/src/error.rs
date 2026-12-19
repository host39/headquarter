//! What can go wrong, in words a person (or the model reading a tool result) can act on.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum McpError {
    /// No profile is saved on this machine.
    #[error("Not signed in. Run `headquarter-mcp login` in a terminal first.")]
    SignedOut,
    /// The API refused the session token.
    #[error("The Headquarter session expired or was revoked. Run `headquarter-mcp login` again.")]
    Expired,
    /// The account needs a second sign-in step, which `login` does not offer.
    #[error(
        "This account needs a second sign-in step. Sign in elsewhere and run `headquarter-mcp login --token`."
    )]
    SecondStep,
    /// A bad argument on the command line, a bad server address, or a tool argument the API
    /// would refuse anyway.
    #[error("{0}")]
    Usage(String),
    /// The API answered with an error.
    #[error("Headquarter answered {status}: {message}")]
    Server { status: u16, message: String },
    /// The API sent an answer that cannot be used.
    #[error("Headquarter sent an answer that cannot be used: {0}")]
    Refused(String),
    /// The network or TLS failed.
    #[error("Could not reach Headquarter: {0}")]
    Network(String),
    /// The profile file could not be read or written.
    #[error("The profile could not be saved or read: {0}")]
    Store(String),
    /// Anything else, without secrets.
    #[error("{0}")]
    Internal(String),
}

pub type McpResult<T> = Result<T, McpError>;
