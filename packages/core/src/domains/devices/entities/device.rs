//! An enrolled device and its states (ADR-009, "Device States").

use chrono::{DateTime, Utc};
use headquarter_protocol::{KeyHash, Platform};
use uuid::Uuid;

use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level};

/// Where a device is in its life. Rejected and revoked devices are archived: refused on every
/// request, their key never accepted again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceState {
    /// Enrolled, waiting for an administrator's approval.
    Pending,
    Active,
    Rejected,
    Revoked,
}

impl DeviceState {
    const ALL: [Self; 4] = [Self::Pending, Self::Active, Self::Rejected, Self::Revoked];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.id() == id)
    }

    pub const fn archived(self) -> bool {
        matches!(self, Self::Rejected | Self::Revoked)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    pub platform: Platform,
    pub state: DeviceState,
    /// `None` after the owner's account was deleted, until an administrator assigns another.
    pub owner: Option<Uuid>,
    pub read_only: bool,
    /// The device whose record this pending enrollment takes over once approved.
    pub replaces: Option<Uuid>,
    /// SHA-256 of the device key's Subject Public Key Info.
    pub key: KeyHash,
    pub hostname: String,
    /// Agent version.
    pub agent: String,
    /// The address the device enrolled from.
    pub address: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub approved_at: Option<DateTime<Utc>>,
    /// When the device was rejected or revoked.
    pub archived_at: Option<DateTime<Utc>>,
    /// Counts writes: a repository stores a change only on top of the revision it was made from.
    pub revision: i32,
}

impl Device {
    /// Administrators and managers see every device; users see the devices they own (ADR-010).
    pub fn visible_to(&self, caller: &Caller) -> bool {
        caller.reaches(Level::Manager) || self.owned_by(caller)
    }

    /// Hostname, address, agent version and key fingerprint: for administrators and the owner.
    /// Managers see the rest of other people's devices (ADR-010, awaiting the owner's choice).
    pub fn details_visible_to(&self, caller: &Caller) -> bool {
        caller.reaches(Level::Administrator) || self.owned_by(caller)
    }

    fn owned_by(&self, caller: &Caller) -> bool {
        caller.id().is_some() && caller.id() == self.owner
    }

    /// This device after a write at `now`.
    pub(crate) fn changed(self, now: DateTime<Utc>) -> Self {
        Self {
            updated_at: now,
            revision: self.revision + 1,
            ..self
        }
    }

    pub(crate) fn approve(self, now: DateTime<Utc>) -> DomainResult<Self> {
        self.expect(
            DeviceState::Pending,
            "Only a pending device can be approved.",
        )?;
        Ok(Self {
            state: DeviceState::Active,
            approved_at: Some(now),
            ..self.changed(now)
        })
    }

    pub(crate) fn reject(self, now: DateTime<Utc>) -> DomainResult<Self> {
        self.expect(
            DeviceState::Pending,
            "Only a pending device can be rejected.",
        )?;
        Ok(Self {
            state: DeviceState::Rejected,
            replaces: None,
            archived_at: Some(now),
            ..self.changed(now)
        })
    }

    pub(crate) fn revoke(self, now: DateTime<Utc>) -> DomainResult<Self> {
        self.expect(
            DeviceState::Active,
            "Only an active device can be revoked. Reject a pending device instead.",
        )?;
        Ok(Self {
            state: DeviceState::Revoked,
            archived_at: Some(now),
            ..self.changed(now)
        })
    }

    fn expect(&self, state: DeviceState, message: &str) -> DomainResult<()> {
        if self.state == state {
            Ok(())
        } else {
            Err(DomainError::business_rule(message, "DEVICE_STATE")
                .with_context("state", self.state.id()))
        }
    }
}

/// The longest device name, in characters.
const NAME_CHARS: usize = 64;

/// A device name as an administrator typed it: trimmed, 1 to 64 characters, no control characters.
pub(crate) fn name(value: &str) -> DomainResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(DomainError::validation("Enter a device name.").with_field("name"));
    }
    if value.chars().count() > NAME_CHARS {
        return Err(DomainError::validation(format!(
            "Use at most {NAME_CHARS} characters for the name."
        ))
        .with_field("name"));
    }
    if value.chars().any(char::is_control) {
        return Err(
            DomainError::validation("The name cannot contain control characters.")
                .with_field("name"),
        );
    }
    Ok(value.to_owned())
}

/// Text a device sent: at most `bytes` long, no control characters.
pub(crate) fn text(value: &str, bytes: usize, field: &str) -> DomainResult<String> {
    if value.len() > bytes || value.chars().any(char::is_control) {
        return Err(
            DomainError::validation(format!("The {field} is not valid.")).with_field(field),
        );
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    fn device(state: DeviceState, owner: Option<Uuid>) -> Device {
        let now = Utc::now();
        Device {
            id: Uuid::now_v7(),
            name: "router".to_owned(),
            platform: Platform::OpenWrt,
            state,
            owner,
            read_only: false,
            replaces: None,
            key: KeyHash([7; 32]),
            hostname: "OpenWrt".to_owned(),
            agent: "0.1.0".to_owned(),
            address: None,
            created_at: now,
            updated_at: now,
            last_seen_at: now,
            approved_at: None,
            archived_at: None,
            revision: 1,
        }
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    #[test]
    fn states_round_trip() {
        for state in DeviceState::ALL {
            assert_eq!(DeviceState::parse(state.id()), Some(state));
        }
        assert_eq!(DeviceState::parse("archived"), None);
        assert!(DeviceState::Rejected.archived());
        assert!(DeviceState::Revoked.archived());
        assert!(!DeviceState::Pending.archived());
    }

    #[test]
    fn users_see_only_their_own_devices() {
        let user = account(Level::User);
        let own = device(DeviceState::Active, user.id());
        let other = device(DeviceState::Active, Some(Uuid::now_v7()));
        assert!(own.visible_to(&user) && own.details_visible_to(&user));
        assert!(!other.visible_to(&user) && !other.details_visible_to(&user));
        assert!(!own.visible_to(&Caller::Guest));
        // A device without an owner is nobody's.
        assert!(!device(DeviceState::Active, None).visible_to(&user));
    }

    #[test]
    fn managers_see_every_device_without_details() {
        let manager = account(Level::Manager);
        let other = device(DeviceState::Active, Some(Uuid::now_v7()));
        assert!(other.visible_to(&manager));
        assert!(!other.details_visible_to(&manager));
        let administrator = account(Level::Administrator);
        assert!(other.visible_to(&administrator) && other.details_visible_to(&administrator));
    }

    #[test]
    fn moves_through_the_states() {
        let now = Utc::now() + TimeDelta::minutes(1);
        let approved = device(DeviceState::Pending, None)
            .approve(now)
            .expect("pending");
        assert_eq!(approved.state, DeviceState::Active);
        assert_eq!(approved.approved_at, Some(now));
        assert_eq!((approved.revision, approved.updated_at), (2, now));

        let revoked = approved.clone().revoke(now).expect("active");
        assert_eq!(revoked.state, DeviceState::Revoked);
        assert_eq!(revoked.archived_at, Some(now));

        let error = approved.clone().approve(now).expect_err("already active");
        assert_eq!(error.code(), "DEVICE_STATE");
        assert!(approved.reject(now).is_err());
        assert!(device(DeviceState::Pending, None).revoke(now).is_err());
    }

    #[test]
    fn rejecting_a_replacement_drops_the_link() {
        let mut pending = device(DeviceState::Pending, None);
        pending.replaces = Some(Uuid::now_v7());
        let rejected = pending.reject(Utc::now()).expect("pending");
        assert_eq!(rejected.state, DeviceState::Rejected);
        assert_eq!(rejected.replaces, None);
        assert!(rejected.archived_at.is_some());
    }

    #[test]
    fn validates_names() {
        assert_eq!(name("  Living room  ").expect("valid"), "Living room");
        assert!(name(" ").is_err());
        assert!(name(&"x".repeat(65)).is_err());
        assert_eq!(
            name(&"é".repeat(64))
                .expect("64 characters")
                .chars()
                .count(),
            64
        );
        assert!(name("bad\nname").is_err());
    }

    #[test]
    fn validates_device_text() {
        assert_eq!(text("OpenWrt", 8, "hostname").expect("valid"), "OpenWrt");
        assert!(text("too-long-name", 8, "hostname").is_err());
        assert!(text("tab\there", 64, "hostname").is_err());
    }
}
