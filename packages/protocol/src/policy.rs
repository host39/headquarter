//! The two policy layers of [ADR-010]: the device policy (the agent's config file, the ceiling)
//! and the owner policy (the hub). What the agent collects and runs is their intersection.
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::Invalid;
use crate::ids::known_set;
use crate::{CapabilityId, FieldId, Platform, Refusal};

/// The owner policy the hub sends in [`Settings`](crate::Settings), and the effective policy.
/// Ids this build does not know are skipped when reading it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Fields that are shared.
    #[serde(deserialize_with = "known_set")]
    pub fields: BTreeSet<FieldId>,
    /// Capabilities that are on.
    #[serde(deserialize_with = "known_set")]
    pub capabilities: BTreeSet<CapabilityId>,
}

/// The summary of the agent's local policy, sent in [`Enroll`](crate::Enroll) and
/// [`Capabilities`](crate::Capabilities).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePolicy {
    /// Read Only, bound by the enrollment token: no capability may run.
    pub read_only: bool,
    /// Fields the device allows and can read.
    #[serde(deserialize_with = "known_set")]
    pub fields: BTreeSet<FieldId>,
    /// Fields the device allows but has no source for (no battery, no sensors): shown as
    /// Unavailable rather than guessed. Never in `fields`.
    #[serde(deserialize_with = "known_set")]
    pub unavailable: BTreeSet<FieldId>,
    /// Capabilities the device allows; empty while `read_only` is set.
    #[serde(deserialize_with = "known_set")]
    pub capabilities: BTreeSet<CapabilityId>,
}

impl DevicePolicy {
    /// The effective policy: what both layers allow. Read Only allows no capability.
    pub fn effective(&self, owner: &Policy) -> Policy {
        Policy {
            fields: self.fields.intersection(&owner.fields).copied().collect(),
            capabilities: if self.read_only {
                BTreeSet::new()
            } else {
                self.capabilities
                    .intersection(&owner.capabilities)
                    .copied()
                    .collect()
            },
        }
    }

    /// Whether `capability` may run, and if not, the reason the agent reports and the hub shows.
    /// Checked in the order Read Only, device, owner.
    pub fn permit(&self, owner: &Policy, capability: CapabilityId) -> Result<(), Refusal> {
        if self.read_only {
            Err(Refusal::ReadOnly)
        } else if !self.capabilities.contains(&capability) {
            Err(Refusal::DeviceOff)
        } else if !owner.capabilities.contains(&capability) {
            Err(Refusal::OwnerOff)
        } else {
            Ok(())
        }
    }

    /// Checks that every listed field and capability exists on `platform`, that no field is
    /// both readable and unavailable, and that a read-only device lists no capability.
    pub fn validate(&self, platform: Platform) -> Result<(), Invalid> {
        if self.read_only && !self.capabilities.is_empty() {
            return Err(Invalid::ReadOnly);
        }
        if let Some(field) = self.fields.intersection(&self.unavailable).next() {
            return Err(Invalid::Unavailable(*field));
        }
        if let Some(field) = self
            .fields
            .iter()
            .chain(&self.unavailable)
            .find(|field| !field.field().supports(platform))
        {
            return Err(Invalid::FieldPlatform(*field, platform));
        }
        supported(&self.capabilities, platform)
    }
}

/// Checks that every capability exists on `platform`.
pub(crate) fn supported(
    capabilities: &BTreeSet<CapabilityId>,
    platform: Platform,
) -> Result<(), Invalid> {
    match capabilities
        .iter()
        .find(|capability| !capability.supports(platform))
    {
        Some(capability) => Err(Invalid::CapabilityPlatform(*capability, platform)),
        None => Ok(()),
    }
}
