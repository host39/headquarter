//! Opt-in poll extensions and wire types for the live Palladium status exchange.

#[cfg(feature = "firewall-policy-cache")]
use std::fmt;

use serde::{Deserialize, Serialize};

#[cfg(feature = "firewall-activity")]
use crate::firewall_activity::FirewallActivityOffer;
use crate::firewall_management::PolicyPreviewOffer;
#[cfg(feature = "firewall-policy-cache")]
use crate::firewall_policy::{PolicyCacheSettings, PolicyConditional};
use crate::{Invalid, Poll, PollAnswer, Secret};

/// A v1 poll with optional live firewall read capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivePoll {
    #[serde(flatten)]
    pub poll: Poll,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_status: bool,
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_status_conditional: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_policy: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_policy_preview: bool,
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_policy_conditional: bool,
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_policy_destinations: bool,
    #[cfg(feature = "firewall-activity")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_activity: bool,
    #[cfg(feature = "firewall-activity")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_activity_repeat: bool,
}

/// A v1 answer carrying an offer only for a poll that opted in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LivePollAnswer {
    #[serde(flatten)]
    pub answer: PollAnswer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_status: Option<FirewallRead>,
    /// Valid only with a status offer on a poll that advertised conditional support.
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_status_conditional: Option<StatusConditional>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_policy: Option<FirewallRead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_policy_preview: Option<PolicyPreviewOffer>,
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
    #[cfg(feature = "firewall-policy-cache")]
    Unchanged,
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
    #[cfg(feature = "firewall-policy-cache")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_proof: Option<StatusCacheStamp>,
}

#[cfg(feature = "firewall-policy-cache")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusConditional {
    /// An absent stamp requests a full status read and optional proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<StatusCacheStamp>,
}

/// Evidence from a fresh local capability read for the status projection.
#[cfg(feature = "firewall-policy-cache")]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusCacheStamp {
    pub device: String,
    pub grant_generation: String,
    pub cache: PolicyCacheSettings,
    #[serde(deserialize_with = "status_revision")]
    pub status_revision: String,
}

#[cfg(feature = "firewall-policy-cache")]
impl fmt::Debug for StatusCacheStamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StatusCacheStamp")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "firewall-policy-cache")]
impl StatusCacheStamp {
    /// Consumers apply their own smaller lifetime and memory bounds before reuse.
    pub fn can_reuse(&self) -> bool {
        let cache = &self.cache;
        cache.enabled
            && cache.status_ttl_seconds > 0
            && cache.max_memory_mb > 0
            && cache.max_memory_mb.checked_mul(1024 * 1024).is_some()
            && [
                cache.status_ttl_seconds,
                cache.rules_ttl_seconds,
                cache.activity_ttl_seconds,
            ]
            .into_iter()
            .all(|seconds| i64::try_from(seconds).is_ok())
            && [&self.device, &self.grant_generation, &cache.generation]
                .into_iter()
                .all(|value| {
                    !value.is_empty()
                        && value.len() <= crate::limits::TEXT_BYTES
                        && !value.chars().any(char::is_control)
                })
            && valid_status_revision(&self.status_revision)
    }
}

#[cfg(feature = "firewall-policy-cache")]
impl FirewallStatusReply {
    /// Correlation, authorization, and cache age are checked separately.
    /// An unchanged reply does not renew the original cache lifetime.
    pub fn validate_cache_proof(&self, condition: Option<&StatusConditional>) -> bool {
        match (&self.result, &self.cache_proof) {
            (FirewallStatusResult::Unchanged, Some(stamp)) => {
                stamp.can_reuse() && condition.and_then(|query| query.known.as_ref()) == Some(stamp)
            }
            (FirewallStatusResult::Unchanged, None) => false,
            (FirewallStatusResult::Available(status), Some(stamp)) => {
                condition.is_some()
                    && stamp.can_reuse()
                    && stamp.status_revision == status.status_revision()
            }
            (_, None) => true,
            (_, Some(_)) => false,
        }
    }
}
