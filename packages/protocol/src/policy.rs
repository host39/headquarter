//! The two policy layers of [ADR-010]: the device policy (the agent's config file, the ceiling)
//! and the owner policy (the hub). What the agent collects and runs is their intersection.
//!
//! [ADR-010]: https://github.com/host39/headquarter/blob/main/docs/adr/010-consent-and-permission-model.md

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::Invalid;
use crate::ids::{known_map, known_set};
use crate::limits::{MAX_INTERVAL, MAX_PATHS, MIN_INTERVAL};
use crate::logs::{matches, pattern};
use crate::{CapabilityId, FieldId, Level, Platform, Refusal};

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
    /// The minimum level of each log source; a source left out reads Info And Above.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "known_map"
    )]
    pub levels: BTreeMap<FieldId, Level>,
    /// Log file patterns that are shared, each with its minimum level (#36). An administrator
    /// adds a pattern; the owner shares it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub paths: BTreeMap<String, Level>,
}

impl Policy {
    /// The minimum level of a log source.
    pub fn level(&self, field: FieldId) -> Level {
        self.levels.get(&field).copied().unwrap_or_default()
    }

    /// Checks that levels are set only for log sources and that the log file patterns are valid
    /// and few enough.
    pub fn validate(&self) -> Result<(), Invalid> {
        if let Some(field) = self.levels.keys().find(|field| !field.is_log()) {
            return Err(Invalid::NotLog(*field));
        }
        paths(self.paths.keys())
    }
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
    /// Log file patterns the device allows (none by default). A file is read only when its
    /// resolved path matches one of these and a pattern the owner shares.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub paths: BTreeSet<String>,
    /// The shortest report interval in seconds the device accepts. It reports at the longer of
    /// this and the hub's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u32>,
}

impl DevicePolicy {
    /// The effective policy: what both layers allow. Read Only allows no capability.
    pub fn effective(&self, owner: &Policy) -> Policy {
        let fields: BTreeSet<FieldId> = self.fields.intersection(&owner.fields).copied().collect();
        Policy {
            levels: owner
                .levels
                .iter()
                .filter(|(field, _)| fields.contains(field))
                .map(|(field, level)| (*field, *level))
                .collect(),
            paths: owner
                .paths
                .iter()
                .filter(|(path, _)| self.allows(path))
                .map(|(path, level)| (path.clone(), *level))
                .collect(),
            fields,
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

    /// Whether a log file pattern, or a resolved file path, is inside a pattern the device allows.
    pub fn allows(&self, path: &str) -> bool {
        self.paths.iter().any(|allowed| matches(allowed, path))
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
        if !self.paths.is_empty() && platform == Platform::Android {
            return Err(Invalid::Path);
        }
        if self
            .interval
            .is_some_and(|interval| !(MIN_INTERVAL..=MAX_INTERVAL).contains(&interval))
        {
            return Err(Invalid::Range("interval"));
        }
        paths(self.paths.iter())?;
        supported(&self.capabilities, platform)
    }
}

/// Checks a list of log file patterns.
fn paths<'a>(patterns: impl ExactSizeIterator<Item = &'a String>) -> Result<(), Invalid> {
    if patterns.len() > MAX_PATHS {
        return Err(Invalid::TooMany("paths"));
    }
    patterns.into_iter().try_for_each(|path| pattern(path))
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
