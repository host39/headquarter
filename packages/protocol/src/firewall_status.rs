//! Opt-in poll extensions and wire types for the live Palladium status exchange.

use serde::{Deserialize, Serialize};

#[cfg(feature = "firewall-activity")]
use crate::firewall_activity::FirewallActivityOffer;
#[cfg(feature = "firewall-policy-cache")]
use crate::firewall_policy::PolicyConditional;
use crate::{Invalid, Poll, PollAnswer, Secret};

/// A v1 poll with optional live firewall read capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivePoll {
    #[serde(flatten)]
    pub poll: Poll,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_status: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_policy: bool,
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_policy_conditional: bool,
    #[cfg(feature = "firewall-activity")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_activity: bool,
}

/// A v1 answer carrying an offer only for a poll that opted in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LivePollAnswer {
    #[serde(flatten)]
    pub answer: PollAnswer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_status: Option<FirewallRead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_policy: Option<FirewallRead>,
    /// Valid only as a companion to a policy offer on a poll that advertised support.
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_policy_conditional: Option<PolicyConditional>,
    #[cfg(feature = "firewall-activity")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_activity: Option<FirewallActivityOffer>,
}

/// The device returns this nonce on the connection that received the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRead {
    pub nonce: Secret,
    pub budget_ms: u16,
}

impl FirewallRead {
    pub const MAX_BUDGET_MS: u16 = 5_000;

    pub fn validate(&self) -> Result<(), Invalid> {
        if (1..=Self::MAX_BUDGET_MS).contains(&self.budget_ms) {
            Ok(())
        } else {
            Err(Invalid::Range("budget_ms"))
        }
    }
}

/// The projection of a firewall status read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallStatus {
    pub on: bool,
    pub enforcing: bool,
    #[serde(deserialize_with = "status_revision")]
    status_revision: String,
}

impl FirewallStatus {
    pub fn new(on: bool, enforcing: bool, status_revision: String) -> Option<Self> {
        valid_status_revision(&status_revision).then_some(Self {
            on,
            enforcing,
            status_revision,
        })
    }

    pub fn status_revision(&self) -> &str {
        &self.status_revision
    }
}

fn valid_status_revision(revision: &str) -> bool {
    !revision.is_empty()
        && revision.len() <= 128
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':'))
}

fn status_revision<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let revision = String::deserialize(deserializer)?;
    if !valid_status_revision(&revision) {
        return Err(serde::de::Error::custom("invalid firewall status revision"));
    }
    Ok(revision)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "state",
    content = "status",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum FirewallStatusResult {
    Available(FirewallStatus),
    Stopped,
    Denied,
    Incompatible,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallStatusReply {
    pub nonce: Secret,
    pub result: FirewallStatusResult,
    pub sent: u64,
}
