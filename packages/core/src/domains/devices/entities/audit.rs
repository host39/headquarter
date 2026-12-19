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
    /// The owner changed what the device shares, how long it keeps history or how often it
    /// reports.
    SharingChanged,
    DeviceDeleted,
    /// An administrator asked the device for a new key.
    KeyRotationRequested,
    /// The agent announced its next key.
    KeyAnnounced,
    /// The agent connected with its next key, which replaced the old one.
    KeyRotated,
    /// The device key was used from two addresses in turn.
    KeyConflict,
    HubRotationStarted,
    HubRotationCompleted,
    HubRotationCancelled,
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
            Self::SharingChanged => "device.sharing-changed",
            Self::DeviceDeleted => "device.deleted",
            Self::KeyRotationRequested => "device.key-rotation-requested",
            Self::KeyAnnounced => "device.key-announced",
            Self::KeyRotated => "device.key-rotated",
            Self::KeyConflict => "device.key-conflict",
            Self::HubRotationStarted => "hub-key.rotation-started",
            Self::HubRotationCompleted => "hub-key.rotation-completed",
            Self::HubRotationCancelled => "hub-key.rotation-cancelled",
        }
    }
}

/// One audit entry. `actor` is the account that acted, or `None` when a device or the hub did.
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
