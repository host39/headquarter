//! Device-scoped firewall reads and owner consent contracts.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FirewallReadScopeDto {
    pub policy: bool,
    pub activity: bool,
    pub destinations: bool,
    #[serde(default)]
    #[cfg_attr(test, ts(optional, as = "Option<_>"))]
    pub policy_destinations: bool,
    #[serde(default)]
    #[cfg_attr(test, ts(optional, as = "Option<_>"))]
    pub management: bool,
}

/// The owner edits grants using the decimal revision from their latest list.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetFirewallReadGrantRequest {
    pub revision: String,
    pub scope: FirewallReadScopeDto,
    pub expires_at: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallReadGrantDto {
    pub account_id: String,
    pub scope: FirewallReadScopeDto,
    pub issued_at: String,
    pub expires_at: Option<String>,
}

/// The grant list and its decimal revision for edits to this device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallReadGrantsDto {
    pub revision: String,
    pub grants: Vec<FirewallReadGrantDto>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(tag = "state", content = "policy", rename_all = "camelCase")]
pub enum FirewallPolicyDto {
    Available(FirewallPolicySnapshotDto),
    Changed,
    Stopped,
    Denied,
    Incompatible,
    Oversized,
    Unavailable,
    TimedOut,
    Offline,
    UnsupportedAgent,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicySnapshotDto {
    pub revisions: FirewallPolicyRevisionsDto,
    pub policy_version: u8,
    pub saved_policy_version: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(test, ts(optional, as = "Option<_>"))]
    pub with_destinations: bool,
    pub rules: Vec<FirewallPolicyRuleDto>,
    pub workloads: Vec<FirewallPolicyWorkloadDto>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(test, ts(optional, as = "Option<_>"))]
    pub image_rules: Vec<FirewallPolicyImageRuleDto>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyRevisionsDto {
    pub rules_revision: String,
    pub status_revision: String,
    pub inventory_revision: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyTargetDto {
    pub kind: FirewallPolicyTargetKindDto,
    pub id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum FirewallPolicyTargetKindDto {
    Application,
    Container,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum FirewallPolicyModeDto {
    Allow,
    Block,
    Limit,
    Except,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum FirewallPolicyCoverageDto {
    Active,
    Inactive,
    Unsupported,
    Offline,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum FirewallPolicyRuntimeDto {
    Docker,
    Podman,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum FirewallPolicyCoverageReasonDto {
    FirstPacketUnverified,
    ContainerStopped,
    RuntimeOffline,
    MissingContainer,
    RepairBinding,
    Unbound,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyRuleDto {
    pub target: FirewallPolicyTargetDto,
    pub saved_mode: Option<FirewallPolicyModeDto>,
    pub effective_mode: Option<FirewallPolicyModeDto>,
    pub coverage: FirewallPolicyCoverageDto,
    pub pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub reason: Option<FirewallPolicyCoverageReasonDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub destinations: Option<FirewallPolicyRuleDestinationsDto>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyRuleDestinationsDto {
    pub saved_sites: Option<Vec<String>>,
    pub effective_sites: Option<Vec<String>>,
    pub saved_networks: Option<FirewallPolicyNetworksDto>,
    pub saved_skip_exit: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyNetworksDto {
    pub wifi: bool,
    pub mobile: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyImageRuleDto {
    pub repository: String,
    pub saved_mode: Option<FirewallPolicyModeDto>,
    pub pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub saved_sites: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicyWorkloadDto {
    pub target: FirewallPolicyTargetDto,
    pub display_name: String,
    pub runtime: Option<FirewallPolicyRuntimeDto>,
    pub instance: Option<String>,
    pub owner_uid: Option<u32>,
    pub incarnation: Option<String>,
    pub coverage: Option<FirewallPolicyCoverageDto>,
    pub reason: Option<FirewallPolicyCoverageReasonDto>,
}
