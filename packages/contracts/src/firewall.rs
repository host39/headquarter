//! Live, device-scoped firewall policy reads.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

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
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicySnapshotDto {
    pub revisions: FirewallPolicyRevisionsDto,
    pub policy_version: u8,
    pub saved_policy_version: u8,
    pub rules: Vec<FirewallPolicyRuleDto>,
    pub workloads: Vec<FirewallPolicyWorkloadDto>,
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
