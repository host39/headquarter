//! Audit entries for enrollment and device administration (ADR-010, "Audit"). The log is
//! append-only and never holds a secret.

use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

/// What an audit entry records. The id is stored and shown in the Activity log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditAction {
    TokenCreated,
    TokenCancelled,
    DeviceEnrolled,
    DeviceApproved,
    /// A replacement enrollment was approved: the device took the new key.
    DeviceReplaced,
    DeviceRejected,
    DeviceRevoked,
    DeviceRenamed,
    OwnerChanged,
    DeviceDeleted,
}

impl AuditAction {
    pub const fn id(self) -> &'static str {
        match self {
            Self::TokenCreated => "token.created",
            Self::TokenCancelled => "token.cancelled",
            Self::DeviceEnrolled => "device.enrolled",
            Self::DeviceApproved => "device.approved",
            Self::DeviceReplaced => "device.replaced",
            Self::DeviceRejected => "device.rejected",
            Self::DeviceRevoked => "device.revoked",
            Self::DeviceRenamed => "device.renamed",
            Self::OwnerChanged => "device.owner-changed",
            Self::DeviceDeleted => "device.deleted",
        }
    }
}

/// One audit entry. `actor` is the account that acted, or `None` when a device did (enrollment).
#[derive(Clone, Debug, PartialEq)]
pub struct Audit {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub actor: Option<Uuid>,
    pub device: Option<Uuid>,
    pub action: AuditAction,
    pub details: Value,
}

impl Audit {
    pub(crate) fn new(
        at: DateTime<Utc>,
        actor: Option<Uuid>,
        device: Option<Uuid>,
        action: AuditAction,
        details: Value,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            at,
            actor,
            device,
            action,
            details,
        }
    }
}
