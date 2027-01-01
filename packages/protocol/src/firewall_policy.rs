//! Typed, bounded policy data for the opted-in live read.

use std::collections::BTreeSet;
#[cfg(feature = "firewall-policy-cache")]
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Secret;

const MAX_ROWS: usize = 1024;
pub const MAX_POLICY_REPLY_BYTES: usize = 252 * 1024;

/// Only fields needed to describe saved rules, observed enforcement, and workload identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    pub revisions: PolicyRevisions,
    pub policy_version: u8,
    pub saved_policy_version: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub with_destinations: bool,
    pub rules: Vec<PolicyRule>,
    pub workloads: Vec<PolicyWorkload>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_rules: Vec<PolicyImageRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRevisions {
    pub rules_revision: String,
    pub status_revision: String,
    pub inventory_revision: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTarget {
    pub kind: PolicyTargetKind,
    pub id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTargetKind {
    Application,
    Container,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Allow,
    Block,
    Limit,
    Except,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCoverage {
    Active,
    Inactive,
    Unsupported,
    Offline,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub target: PolicyTarget,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub saved_mode: Option<PolicyMode>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub effective_mode: Option<PolicyMode>,
    pub coverage: PolicyCoverage,
    pub pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<PolicyCoverageReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destinations: Option<PolicyRuleDestinations>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRuleDestinations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_sites: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_sites: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_networks: Option<PolicyNetworks>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_skip_exit: Option<bool>,
}

impl std::fmt::Debug for PolicyRuleDestinations {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PolicyRuleDestinations")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyNetworks {
    pub wifi: bool,
    pub mobile: bool,
}

/// Saved repository-wide rules from Palladium. These rules have no live enforcement coverage.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyImageRule {
    pub repository: String,
    pub saved_mode: Option<PolicyMode>,
    pub pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_sites: Option<Vec<String>>,
}

impl std::fmt::Debug for PolicyImageRule {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PolicyImageRule")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyWorkload {
    pub target: PolicyTarget,
    pub display_name: String,
    pub runtime: Option<PolicyRuntime>,
    pub instance: Option<String>,
    pub owner_uid: Option<u32>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub incarnation: Option<String>,
    pub coverage: Option<PolicyCoverage>,
    pub reason: Option<PolicyCoverageReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRuntime {
    Docker,
    Podman,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCoverageReason {
    FirstPacketUnverified,
    ContainerStopped,
    RuntimeOffline,
    MissingContainer,
    RepairBinding,
    Unbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidPolicySnapshot {
    Invalid,
    Oversized,
}

impl PolicySnapshot {
    pub fn validate(&self) -> Result<(), InvalidPolicySnapshot> {
        if self.rules.len() + self.image_rules.len() > MAX_ROWS || self.workloads.len() > MAX_ROWS {
            return Err(InvalidPolicySnapshot::Oversized);
        }
        let revisions = &self.revisions;
        let inventory_available = revisions.inventory_revision.is_some();
        let live_bindings: BTreeSet<_> = self
            .workloads
            .iter()
            .filter(|row| {
                row.reason == Some(PolicyCoverageReason::FirstPacketUnverified)
                    && row.incarnation.is_some()
            })
            .map(|row| &row.target)
            .collect();
        let mut repositories = BTreeSet::new();
        if ![&revisions.rules_revision, &revisions.status_revision]
            .into_iter()
            .chain(revisions.inventory_revision.as_ref())
            .all(|stamp| bounded(stamp, 256))
            || ![self.policy_version, self.saved_policy_version]
                .iter()
                .all(|version| matches!(version, 1 | 2))
            || !distinct_targets(self.rules.iter().map(|row| &row.target))
            || !distinct_targets(self.workloads.iter().map(|row| &row.target))
            || !self.image_rules.iter().all(|row| {
                bounded(&row.repository, 512)
                    && repositories.insert(&row.repository)
                    && if self.with_destinations {
                        valid_sites(row.saved_mode, row.saved_sites.as_deref())
                    } else {
                        row.saved_sites.is_none()
                    }
            })
            || !self.rules.iter().all(|row| {
                row.destinations.is_some() == self.with_destinations
                    && valid_rule(row, &live_bindings)
            })
            || !self
                .workloads
                .iter()
                .all(|row| valid_workload(row, inventory_available))
        {
            return Err(InvalidPolicySnapshot::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "state",
    content = "snapshot",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum FirewallPolicyResult {
    Available(PolicySnapshot),
    #[cfg(feature = "firewall-policy-cache")]
    Unchanged,
    Changed,
    Stopped,
    Denied,
    Incompatible,
    Oversized,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallPolicyReply {
    pub nonce: Secret,
    pub result: FirewallPolicyResult,
    pub sent: u64,
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<PolicyCacheProof>,
}

#[cfg(feature = "firewall-policy-cache")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConditional {
    /// An absent stamp requests a fresh full snapshot and optional proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<PolicyCacheStamp>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub with_destinations: bool,
}

/// Evidence for the read-only policy projection, obtained from a scoped local capabilities read.
#[cfg(feature = "firewall-policy-cache")]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCacheStamp {
    pub device: String,
    pub grant_generation: String,
    pub cache: PolicyCacheSettings,
    pub revisions: PolicyRevisions,
}

#[cfg(feature = "firewall-policy-cache")]
impl fmt::Debug for PolicyCacheStamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PolicyCacheStamp")
            .finish_non_exhaustive()
    }
}

#[cfg(any(feature = "firewall-policy-cache", feature = "firewall-activity"))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCacheSettings {
    pub enabled: bool,
    pub generation: String,
    pub status_ttl_seconds: u64,
    pub rules_ttl_seconds: u64,
    pub activity_ttl_seconds: u64,
    pub max_memory_mb: u64,
}

#[cfg(feature = "firewall-policy-cache")]
impl PolicyCacheStamp {
    /// Consumers still apply their own smaller lifetime and memory bounds before use.
    pub fn can_reuse(&self) -> bool {
        let cache = &self.cache;
        let revisions = &self.revisions;
        cache.enabled
            && cache.rules_ttl_seconds > 0
            && cache.max_memory_mb > 0
            && cache.max_memory_mb.checked_mul(1024 * 1024).is_some()
            && [
                cache.rules_ttl_seconds,
                cache.status_ttl_seconds,
                cache.activity_ttl_seconds,
            ]
            .into_iter()
            .all(|seconds| i64::try_from(seconds).is_ok())
            && [
                &self.device,
                &self.grant_generation,
                &cache.generation,
                &revisions.rules_revision,
                &revisions.status_revision,
            ]
            .into_iter()
            .chain(revisions.inventory_revision.as_ref())
            .all(|value| bounded(value, crate::limits::TEXT_BYTES))
    }
}

#[cfg(feature = "firewall-policy-cache")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCacheProof {
    pub version: u8,
    pub stamp: PolicyCacheStamp,
}

#[cfg(feature = "firewall-policy-cache")]
impl PolicyCacheProof {
    pub const VERSION: u8 = 1;
}

#[cfg(feature = "firewall-policy-cache")]
impl FirewallPolicyReply {
    /// Correlation, authorization, snapshot validity and cache age are checked separately.
    /// An unchanged reply never renews the cached snapshot's original lifetime.
    pub fn validate_cache_proof(&self, condition: Option<&PolicyConditional>) -> bool {
        if let FirewallPolicyResult::Available(snapshot) = &self.result
            && snapshot.with_destinations != condition.is_some_and(|query| query.with_destinations)
        {
            return false;
        }
        match (&self.result, &self.proof) {
            (FirewallPolicyResult::Unchanged, Some(proof)) => {
                proof.version == PolicyCacheProof::VERSION
                    && proof.stamp.can_reuse()
                    && condition.and_then(|query| query.known.as_ref()) == Some(&proof.stamp)
            }
            (FirewallPolicyResult::Unchanged, None) => false,
            (FirewallPolicyResult::Available(snapshot), Some(proof)) => {
                condition.is_some()
                    && proof.version == PolicyCacheProof::VERSION
                    && proof.stamp.can_reuse()
                    && proof.stamp.revisions == snapshot.revisions
            }
            (_, None) => true,
            (_, Some(_)) => false,
        }
    }
}

fn distinct_targets<'a>(targets: impl Iterator<Item = &'a PolicyTarget>) -> bool {
    let mut seen = BTreeSet::new();
    targets
        .into_iter()
        .all(|target| bounded(&target.id, 255) && seen.insert(target))
}

fn bounded(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

fn valid_sites(mode: Option<PolicyMode>, sites: Option<&[String]>) -> bool {
    match (mode, sites) {
        (None, None) => true,
        (Some(PolicyMode::Allow | PolicyMode::Block), Some(sites)) => sites.is_empty(),
        (Some(PolicyMode::Limit | PolicyMode::Except), Some(sites)) => {
            !sites.is_empty()
                && sites
                    .iter()
                    .all(|site| bounded(site, crate::limits::TEXT_BYTES))
        }
        _ => false,
    }
}

fn valid_rule(rule: &PolicyRule, live_bindings: &BTreeSet<&PolicyTarget>) -> bool {
    if rule.reason.is_some() && rule.target.kind != PolicyTargetKind::Container {
        return false;
    }
    if let Some(fields) = &rule.destinations
        && (!valid_sites(rule.saved_mode, fields.saved_sites.as_deref())
            || !valid_sites(rule.effective_mode, fields.effective_sites.as_deref())
            || fields.saved_skip_exit.is_some()
                != (rule.target.kind == PolicyTargetKind::Application && rule.saved_mode.is_some())
            || (fields.saved_networks.is_some() && fields.saved_skip_exit.is_none()))
    {
        return false;
    }
    match (rule.target.kind, rule.coverage) {
        (PolicyTargetKind::Application, PolicyCoverage::Active) => rule.effective_mode.is_some(),
        (PolicyTargetKind::Container, PolicyCoverage::Unsupported) => {
            live_bindings.contains(&rule.target) && rule.effective_mode.is_none()
        }
        (PolicyTargetKind::Container, PolicyCoverage::Offline) => {
            !live_bindings.contains(&rule.target) && rule.effective_mode.is_none()
        }
        (PolicyTargetKind::Application, PolicyCoverage::Inactive) => rule.effective_mode.is_none(),
        _ => false,
    }
}

fn valid_workload(row: &PolicyWorkload, inventory_available: bool) -> bool {
    if !bounded(&row.display_name, 256) {
        return false;
    }
    match row.target.kind {
        PolicyTargetKind::Application => {
            row.runtime.is_none()
                && row.instance.is_none()
                && row.owner_uid.is_none()
                && row.incarnation.is_none()
                && row.coverage.is_none()
                && row.reason.is_none()
        }
        PolicyTargetKind::Container => {
            inventory_available
                && row.runtime.is_some()
                && row
                    .instance
                    .as_deref()
                    .is_some_and(|instance| bounded(instance, 256))
                && row.owner_uid.is_some()
                && match (&row.incarnation, row.coverage, row.reason) {
                    (
                        Some(incarnation),
                        Some(PolicyCoverage::Unsupported),
                        Some(
                            PolicyCoverageReason::FirstPacketUnverified
                            | PolicyCoverageReason::Unbound,
                        ),
                    ) => bounded(incarnation, 256),
                    (
                        None,
                        Some(PolicyCoverage::Offline),
                        Some(
                            PolicyCoverageReason::ContainerStopped
                            | PolicyCoverageReason::RuntimeOffline
                            | PolicyCoverageReason::MissingContainer
                            | PolicyCoverageReason::RepairBinding
                            | PolicyCoverageReason::Unbound,
                        ),
                    ) => true,
                    _ => false,
                }
        }
    }
}
