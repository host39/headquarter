use thiserror::Error;

use crate::{CapabilityId, FieldId, Platform};

/// Why a message failed validation. The hub answers 400 with the message; the agent logs it.
#[derive(Clone, Debug, Error, PartialEq)]
#[non_exhaustive]
pub enum Invalid {
    #[error("{0} must be 1 to {max} bytes without control characters", max = crate::limits::TEXT_BYTES)]
    Text(&'static str),
    #[error("{0} is not a valid version")]
    Version(&'static str),
    #[error("{0} is not a valid host name")]
    Hostname(&'static str),
    #[error("{0} is not a valid interface name")]
    Interface(&'static str),
    #[error("{0} has too many entries")]
    TooMany(&'static str),
    #[error("{0} is out of range")]
    Range(&'static str),
    #[error("{0} mixes IPv4 and IPv6")]
    Family(&'static str),
    #[error("field {0} does not hold this kind of value")]
    Kind(FieldId),
    #[error("field {field} has an unknown column {column}")]
    Column { field: FieldId, column: String },
    #[error("field {0} does not exist on {1}")]
    FieldPlatform(FieldId, Platform),
    #[error("field {0} is listed as both readable and unavailable")]
    Unavailable(FieldId),
    #[error("capability {0} does not exist on {1}")]
    CapabilityPlatform(CapabilityId, Platform),
    #[error("{0} reports no background limits")]
    Background(Platform),
    #[error("a read-only device allows no capability")]
    ReadOnly,
    #[error("a log path must be absolute, without . or .. components, at most {max} bytes", max = crate::limits::PATH_BYTES)]
    Path,
    #[error("field {0} is not a log source")]
    NotLog(FieldId),
    #[error("enrollment token is malformed")]
    Token,
}
