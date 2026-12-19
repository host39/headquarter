//! What people see of a device's telemetry and sharing, filtered by who asks (ADR-010).

use headquarter_protocol::{CapabilityId, Category, Class, FieldId};

use crate::domains::devices::{Device, History};
use crate::domains::telemetry::entities::Reading;

/// Whether a field's value can be seen, in the order the hub checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// The platform has no such field.
    NotSupported,
    /// The device has no source for it (no battery, no sensors).
    Unavailable,
    /// The device policy (the agent's config file) does not allow it.
    DeviceOff,
    /// The owner does not share it: "Hidden by owner" for others.
    OwnerOff,
    Shared,
}

impl Status {
    pub fn of(device: &Device, field: FieldId) -> Self {
        if !field.field().supports(device.platform) {
            Self::NotSupported
        } else if device.device_policy.unavailable.contains(&field) {
            Self::Unavailable
        } else if !device.device_policy.fields.contains(&field) {
            Self::DeviceOff
        } else if !device.owner_policy.fields.contains(&field) {
            Self::OwnerOff
        } else {
            Self::Shared
        }
    }
}

/// One catalog field on one device.
#[derive(Clone, Debug, PartialEq)]
pub struct FieldState {
    pub field: FieldId,
    pub status: Status,
    pub history: History,
    /// The latest value, only while shared; `None` before the first report.
    pub reading: Option<Reading>,
    /// The value is older than twice the report interval.
    pub stale: bool,
}

/// A device's latest telemetry.
#[derive(Clone, Debug, PartialEq)]
pub struct Overview {
    pub device: Device,
    pub online: bool,
    pub fields: Vec<FieldState>,
}

/// One field of the owner's sharing choices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedField {
    pub field: FieldId,
    pub category: Category,
    pub class: Class,
    pub supported: bool,
    /// The device has a source for it.
    pub available: bool,
    /// The device policy allows it.
    pub allowed: bool,
    pub shared: bool,
    /// Whether the field can keep history at all.
    pub keeps_history: bool,
    pub history: History,
}

/// One write capability of the owner's choices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedCapability {
    pub capability: CapabilityId,
    /// The platform and the agent build have it.
    pub supported: bool,
    /// The device policy allows it and the device is not Read Only.
    pub allowed: bool,
    /// The owner turned it on.
    pub on: bool,
}

/// What a device shares, which changes it takes, its report interval, and whether the caller may
/// change them.
#[derive(Clone, Debug, PartialEq)]
pub struct Sharing {
    pub device: Device,
    pub fields: Vec<SharedField>,
    pub capabilities: Vec<SharedCapability>,
    /// Only the owner edits sharing.
    pub editable: bool,
}
