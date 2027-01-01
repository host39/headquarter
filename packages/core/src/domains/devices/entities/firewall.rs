//! Owner-issued firewall consent on one enrolled device.

use jiff::Timestamp;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirewallReadKind {
    Policy,
    Activity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirewallReadScope {
    pub policy: bool,
    pub activity: bool,
    /// Owner consent for Activity destinations. The local firewall must independently authorize it.
    pub destinations: bool,
    /// Owner consent for Policy destinations. The local firewall must independently authorize it.
    pub policy_destinations: bool,
    /// Independent owner consent for management. Read authorization uses only the read scopes.
    pub management: bool,
}

impl FirewallReadScope {
    pub const fn reads(self, kind: FirewallReadKind) -> bool {
        match kind {
            FirewallReadKind::Policy => self.policy,
            FirewallReadKind::Activity => self.activity,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirewallReadGrant {
    pub grantee: Uuid,
    pub scope: FirewallReadScope,
    pub issued_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirewallReadGrantInput {
    pub grantee: Uuid,
    pub scope: FirewallReadScope,
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FirewallReadGrants {
    pub revision: i64,
    pub entries: Vec<FirewallReadGrant>,
}

/// Bind this authority to the device, resource and recipient that were just checked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirewallReadAuthorization {
    pub owner: Uuid,
    pub device_revision: i32,
    pub revision: i64,
    /// Owner consent for destinations in the authorized read kind.
    pub destinations: bool,
    pub expires_at: Option<Timestamp>,
}

/// The snapshot checked before a live firewall management request. Recheck it before dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirewallManagementAuthorization {
    pub device: Uuid,
    pub administrator: Uuid,
    pub owner: Uuid,
    pub device_revision: i32,
    pub grant_revision: i64,
    pub expires_at: Option<Timestamp>,
    /// A delegated change still needs the owner's approval when the device asks for it.
    pub requires_owner_approval: bool,
}
