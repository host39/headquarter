//! Bounded request and result for previewing a firewall rule on its device.

use serde::{Deserialize, Serialize};

use crate::firewall_policy::{PolicyMode, PolicyTarget, PolicyTargetKind};
use crate::{FirewallRead, Secret};

/// Leave space for the poll envelope within the Agent's 64 KiB receive limit.
pub const MAX_POLICY_PREVIEW_BYTES: usize = 48 * 1024;
pub const MAX_POLICY_PREVIEW_REPLY_BYTES: usize = 1024;

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPreviewOffer {
    pub read: FirewallRead,
    pub preview: PolicyRulePreview,
}

impl std::fmt::Debug for PolicyPreviewOffer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PolicyPreviewOffer")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPreviewReply {
    pub nonce: Secret,
    pub sent: u64,
    pub result: PolicyPreviewOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(
    tag = "state",
    content = "preview",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum PolicyPreviewOutcome {
    Available(PolicyRulePreviewResult),
    Invalid,
    StaleRevision,
    StaleTarget,
    Denied,
    Stopped,
    Incompatible,
    Unsupported,
    Unavailable,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRulePreview {
    pub target: PolicyTarget,
    pub expected_revision: String,
    pub expected_incarnation: Option<String>,
    pub rule: PolicyRuleInput,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRuleInput {
    pub mode: PolicyMode,
    #[serde(default)]
    pub sites: Vec<String>,
}

impl PolicyRulePreview {
    pub fn valid(&self) -> bool {
        let incarnation = self.expected_incarnation.as_deref();
        valid_text(&self.target.id, 255)
            && valid_text(&self.expected_revision, crate::limits::TEXT_BYTES)
            && match self.target.kind {
                PolicyTargetKind::Application => incarnation.is_none(),
                PolicyTargetKind::Container => {
                    incarnation.is_some_and(|value| valid_text(value, crate::limits::TEXT_BYTES))
                }
            }
            && match self.rule.mode {
                PolicyMode::Allow | PolicyMode::Block => self.rule.sites.is_empty(),
                PolicyMode::Limit | PolicyMode::Except => {
                    !self.rule.sites.is_empty()
                        && self.rule.sites.iter().map(String::len).sum::<usize>()
                            <= MAX_POLICY_PREVIEW_BYTES
                        && self
                            .rule
                            .sites
                            .iter()
                            .all(|site| valid_text(site, crate::limits::TEXT_BYTES))
                }
            }
            && serde_json::to_vec(self).is_ok_and(|bytes| bytes.len() <= MAX_POLICY_PREVIEW_BYTES)
    }
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRulePreviewResult {
    pub can_activate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<PolicyPreviewReason>,
}

impl PolicyRulePreviewResult {
    pub fn valid(self) -> bool {
        self.can_activate == self.reason.is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyPreviewReason {
    FirstPacketUnverified,
    ContainerEnforcementUnavailable,
}
