//! Audit entries for enrollment and device administration (ADR-010, "Audit"). The log is
//! append-only and never holds a secret.

use jiff::Timestamp;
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
    /// The agent reported a different device policy: changed on the device.
    DevicePolicyChanged,
    /// An administrator set or cleared Read Only.
    ReadOnlyChanged,
    /// A command was queued for the device.
    CommandQueued,
    /// A command waits for the owner's approval (Ask Me Before Each Change).
    CommandAwaitingOwner,
    CommandApproved,
    /// The owner declined a command; it is cancelled.
    CommandDeclined,
    /// The hub or the agent refused a command; `details.reason` says why.
    CommandRefused,
    CommandApplied,
    CommandFailed,
    /// A command was not sent, or not approved, in time.
    CommandExpired,
    /// The agent sent no result in time.
    CommandNoResult,
    /// A waiting command lost its permission and was cancelled.
    CommandCancelled,
    /// An administrator added a log file path; `details.pattern` names it.
    LogPathAdded,
    /// A log file path was removed, and its stored lines with it.
    LogPathRemoved,
    /// A reload of the apps file changed an app's access level; `details` has the app, `from`
    /// and `to` (#35).
    AppAccessChanged,
    /// The log store reached its size cap, and the hub removed the oldest lines of this device,
    /// which used the most; `details.before` is the time up to which they went.
    LogsCapped,
    /// An administrator held back alert messages; `details` has the rule, if only one, and the
    /// minutes.
    AlertsSilenced,
    /// An administrator ended a silence early.
    SilenceEnded,
    FirewallReadGranted,
    FirewallReadRevoked,
}

impl AuditAction {
    pub const ALL: [Self; 38] = [
        Self::TokenCreated,
        Self::TokenCancelled,
        Self::DeviceEnrolled,
        Self::DeviceApproved,
        Self::DeviceReplaced,
        Self::DeviceRejected,
        Self::DeviceRevoked,
        Self::DeviceRenamed,
        Self::OwnerChanged,
        Self::SharingChanged,
        Self::DeviceDeleted,
        Self::KeyRotationRequested,
        Self::KeyAnnounced,
        Self::KeyRotated,
        Self::KeyConflict,
        Self::HubRotationStarted,
        Self::HubRotationCompleted,
        Self::HubRotationCancelled,
        Self::DevicePolicyChanged,
        Self::ReadOnlyChanged,
        Self::CommandQueued,
        Self::CommandAwaitingOwner,
        Self::CommandApproved,
        Self::CommandDeclined,
        Self::CommandRefused,
        Self::CommandApplied,
        Self::CommandFailed,
        Self::CommandExpired,
        Self::CommandNoResult,
        Self::CommandCancelled,
        Self::LogPathAdded,
        Self::LogPathRemoved,
        Self::AppAccessChanged,
        Self::LogsCapped,
        Self::AlertsSilenced,
        Self::SilenceEnded,
        Self::FirewallReadGranted,
        Self::FirewallReadRevoked,
    ];

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|action| action.id() == id)
    }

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
            Self::DevicePolicyChanged => "device.policy-changed",
            Self::ReadOnlyChanged => "device.read-only-changed",
            Self::CommandQueued => "command.queued",
            Self::CommandAwaitingOwner => "command.awaiting-owner",
            Self::CommandApproved => "command.approved",
            Self::CommandDeclined => "command.declined",
            Self::CommandRefused => "command.refused",
            Self::CommandApplied => "command.applied",
            Self::CommandFailed => "command.failed",
            Self::CommandExpired => "command.expired",
            Self::CommandNoResult => "command.no-result",
            Self::CommandCancelled => "command.cancelled",
            Self::LogPathAdded => "device.log-path-added",
            Self::LogPathRemoved => "device.log-path-removed",
            Self::AppAccessChanged => "app.access-changed",
            Self::LogsCapped => "device.logs-capped",
            Self::AlertsSilenced => "alerts.silenced",
            Self::SilenceEnded => "alerts.silence-ended",
            Self::FirewallReadGranted => "firewall.read-granted",
            Self::FirewallReadRevoked => "firewall.read-revoked",
        }
    }
}

/// One audit entry. `actor` is the account that acted, or `None` when a device or the hub did.
#[derive(Clone, Debug, PartialEq)]
pub struct Audit {
    pub id: Uuid,
    pub at: Timestamp,
    pub actor: Option<Uuid>,
    pub device: Option<Uuid>,
    pub action: AuditAction,
    pub details: Value,
}

impl Audit {
    pub(crate) fn new(
        at: Timestamp,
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

    /// One entry for each device, action and hour: a later one in the same hour takes its place,
    /// so that a device cannot fill the log.
    pub(crate) fn hourly(mut self) -> Self {
        let mut bytes = self.device.unwrap_or_default().into_bytes();
        // The hour goes where the version and variant marks below leave every bit of it.
        let hour = u32::try_from(self.at.as_second().div_euclid(3600)).unwrap_or(u32::MAX);
        let mix = hour.to_be_bytes().into_iter().chain([self.action as u8]);
        bytes
            .iter_mut()
            .zip(mix)
            .for_each(|(byte, mix)| *byte ^= mix);
        // Marked version 8, so that it never meets the id of an entry written only once.
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        self.id = Uuid::from_bytes(bytes);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_round_trip() {
        for action in AuditAction::ALL {
            assert_eq!(AuditAction::parse(action.id()), Some(action));
        }
        assert_eq!(AuditAction::parse("command"), None);
    }
}
