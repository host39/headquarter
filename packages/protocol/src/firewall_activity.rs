//! Transient, read-only Activity messages for an explicitly opted-in live connection.
//!
//! The issuer binds each view to its enrolled connection, caller and device, filter, and
//! projection. It serializes offers within a view and rechecks authorization before dispatch
//! and delivery. A nonce identifies one pending offer and is consumed at most once. Replies
//! for a continuation must match the view's retained generation. If a continuation has an
//! uncertain outcome, invalidate the view and have the caller start a new one.
//!
//! Both endpoints enforce [`MAX_ACTIVITY_REPLY_BYTES`] on the complete uncompressed JSON
//! envelope before sending or deserializing. Semantic validation below is an additional
//! check. The agent keeps all upstream session tokens and cursors.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::firewall_policy::PolicyCacheSettings;
pub use crate::firewall_policy::{
    PolicyTarget as ActivityTarget, PolicyTargetKind as ActivityTargetKind,
};
use crate::{FirewallRead, Invalid, Secret, limits};

/// Matches the largest local Palladium Activity page or change batch.
pub const MAX_ACTIVITY_ROWS: u16 = 256;
/// Same search length limit as the local Palladium API.
pub const MAX_ACTIVITY_SEARCH_BYTES: usize = 256;
/// Maximum JSON callback envelope, including its nonce and view.
pub const MAX_ACTIVITY_REPLY_BYTES: usize = limits::BODY_BYTES - 4 * 1024;
/// Maximum lifetime of an agent Activity view, in seconds since it was opened.
pub const ACTIVITY_VIEW_SECONDS: u64 = 60;

/// Stable within a logical view. The issuer creates this from independent random bytes.
/// Possession of this identifier does not authorize an Activity read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ActivityViewId(Secret);

impl ActivityViewId {
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(Secret(bytes))
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallActivityOffer {
    pub read: FirewallRead,
    pub view: ActivityViewId,
    pub query: ActivityQuery,
    /// This offer supports a proof for a complete first page.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replay: bool,
}

impl fmt::Debug for FirewallActivityOffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FirewallActivityOffer")
            .finish_non_exhaustive()
    }
}

impl FirewallActivityOffer {
    pub fn validate(&self) -> Result<(), Invalid> {
        self.read.validate()?;
        if self.view.0 == self.read.nonce {
            return Err(Invalid::Range("activity view id"));
        }
        if matches!(&self.query, ActivityQuery::RepeatFirst {}) && !self.replay {
            return Err(Invalid::Range("activity replay"));
        }
        self.query.validate()
    }
}

/// Continuations advance the agent's retained position for the indicated operation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActivityQuery {
    Start {
        #[serde(default)]
        filter: ActivityFilter,
        projection: ActivityProjection,
        limit: u16,
    },
    OlderPage {
        limit: u16,
    },
    Incremental {
        limit: u16,
    },
    /// Confirm the original complete first page without advancing the view.
    RepeatFirst {},
    Close {},
}

impl ActivityQuery {
    /// Validate the query independently of the transport, receipt, and Agent offer.
    pub fn validate(&self) -> Result<(), Invalid> {
        if let Self::Start { filter, .. } = self
            && !filter.valid()
        {
            return Err(Invalid::Range("activity search"));
        }
        if self
            .limit()
            .is_some_and(|limit| !(1..=MAX_ACTIVITY_ROWS).contains(&limit))
        {
            return Err(Invalid::Range("activity page limit"));
        }
        Ok(())
    }

    fn limit(&self) -> Option<u16> {
        match self {
            Self::Start { limit, .. } | Self::OlderPage { limit } | Self::Incremental { limit } => {
                Some(*limit)
            }
            Self::RepeatFirst {} | Self::Close {} => None,
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityFilter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<ActivityKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
}

impl ActivityFilter {
    fn valid(&self) -> bool {
        self.search
            .as_ref()
            .is_none_or(|search| search.len() <= MAX_ACTIVITY_SEARCH_BYTES)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    Allowed,
    Blocked,
    Change,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityProjection {
    Redacted,
    WithDestinations,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallActivityReply {
    pub nonce: Secret,
    pub view: ActivityViewId,
    pub result: FirewallActivityResult,
    pub sent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_proof: Option<ActivityCacheStamp>,
}

/// Local evidence for reuse of one complete first page of Activity.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityCacheStamp {
    pub device: String,
    pub grant_generation: String,
    pub cache: PolicyCacheSettings,
    pub activity_generation: String,
    pub activity_sequence: String,
}

impl fmt::Debug for ActivityCacheStamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ActivityCacheStamp")
            .finish_non_exhaustive()
    }
}

impl ActivityCacheStamp {
    /// Consumers apply independent session, age, and memory bounds before reuse.
    pub fn can_reuse(&self) -> bool {
        let cache = &self.cache;
        cache.enabled
            && cache.activity_ttl_seconds > 0
            && cache.max_memory_mb > 0
            && cache.max_memory_mb.checked_mul(1024 * 1024).is_some()
            && [
                cache.status_ttl_seconds,
                cache.rules_ttl_seconds,
                cache.activity_ttl_seconds,
            ]
            .into_iter()
            .all(|ttl| i64::try_from(ttl).is_ok())
            && [
                &self.device,
                &self.grant_generation,
                &cache.generation,
                &self.activity_generation,
            ]
            .into_iter()
            .all(|value| valid_identifier(value))
            && !self.activity_sequence.is_empty()
            && self.activity_sequence.len() <= 20
            && self
                .activity_sequence
                .bytes()
                .all(|byte| byte.is_ascii_digit())
            && self.activity_sequence.parse::<u64>().is_ok()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "state",
    content = "activity",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum FirewallActivityResult {
    Page(ActivityHistoryPage),
    Changes(ActivityChangePage),
    Unchanged,
    Closed,
    CursorReset,
    Denied,
    Unsupported,
    Unavailable,
    Stopped,
    Incompatible,
    Oversized,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityHistoryPage {
    pub generation: String,
    pub entries: Vec<ActivityRecord>,
    /// Storage recovery may have removed some earlier records.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recovered: bool,
    pub has_older: bool,
    /// Only the initial page advertises the independent incremental continuation.
    pub can_read_changes: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityChangePage {
    pub generation: String,
    pub upserts: Vec<ActivityRecord>,
    pub deleted: Vec<String>,
    /// Continue even after an empty batch if this flag is set.
    pub has_more: bool,
}

#[derive(Serialize, Deserialize)]
pub struct ActivityRecord {
    pub id: String,
    /// Unix seconds.
    pub first: u64,
    pub last: u64,
    pub count: u64,
    #[serde(flatten)]
    pub event: ActivityEvent,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActivityEvent {
    Allowed {
        #[serde(flatten)]
        traffic: ActivityTraffic,
    },
    Blocked {
        #[serde(flatten)]
        traffic: ActivityTraffic,
        reason: ActivityBlockReason,
    },
    Change {
        change: ActivityChange,
    },
}

#[derive(Serialize, Deserialize)]
pub struct ActivityTraffic {
    pub target: ActivityTarget,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityBlockReason {
    App,
    Network,
    Sites,
    Except,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityChange {
    Network,
    VpnUp,
    VpnDown,
    Rules,
    FirewallOn,
    FirewallOff,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidActivityReply {
    Mismatched,
    Invalid,
    Projection,
    Oversized,
}

impl FirewallActivityReply {
    /// Decode an uncompressed callback envelope. The transport must also bound the body read.
    pub fn from_wire(body: &[u8]) -> Result<Self, InvalidActivityReply> {
        if body.len() > MAX_ACTIVITY_REPLY_BYTES {
            return Err(InvalidActivityReply::Oversized);
        }
        serde_json::from_slice(body).map_err(|_| InvalidActivityReply::Invalid)
    }

    /// Encode the callback as uncompressed JSON. The caller validates the reply against its offer.
    pub fn to_wire(&self) -> Result<Vec<u8>, InvalidActivityReply> {
        let body = serde_json::to_vec(self).map_err(|_| InvalidActivityReply::Invalid)?;
        if body.len() > MAX_ACTIVITY_REPLY_BYTES {
            return Err(InvalidActivityReply::Oversized);
        }
        Ok(body)
    }

    /// Check a decoded reply against the outstanding offer and the view's authorized projection.
    /// The caller also checks connection, expiry, authorization, generation, and single delivery.
    pub fn validate_for(
        &self,
        offer: &FirewallActivityOffer,
        projection: ActivityProjection,
    ) -> Result<(), InvalidActivityReply> {
        offer
            .validate()
            .map_err(|_| InvalidActivityReply::Invalid)?;
        if self.nonce != offer.read.nonce || self.view != offer.view {
            return Err(InvalidActivityReply::Mismatched);
        }
        if matches!(&offer.query, ActivityQuery::Start { projection: requested, .. } if *requested != projection)
        {
            return Err(InvalidActivityReply::Projection);
        }
        use ActivityQuery::{Close, Incremental, OlderPage, RepeatFirst, Start};
        use FirewallActivityResult as Reply;
        if let Some(proof) = &self.cache_proof {
            if !offer.replay || !proof.can_reuse() {
                return Err(InvalidActivityReply::Invalid);
            }
            match (&offer.query, &self.result) {
                (Start { .. }, Reply::Page(page))
                    if !page.has_older
                        && page.can_read_changes
                        && page.generation == proof.activity_generation => {}
                (RepeatFirst {}, Reply::Unchanged) => {}
                _ => return Err(InvalidActivityReply::Mismatched),
            }
        }
        match (&offer.query, &self.result) {
            (Start { limit, .. }, Reply::Page(page)) => page.validate(*limit, projection),
            (OlderPage { limit }, Reply::Page(page)) if !page.can_read_changes => {
                page.validate(*limit, projection)
            }
            (Incremental { limit }, Reply::Changes(page)) => validate_rows(
                &page.generation,
                &page.upserts,
                &page.deleted,
                *limit,
                projection,
            ),
            (RepeatFirst {}, Reply::Unchanged) if self.cache_proof.is_some() => Ok(()),
            (Close {}, Reply::Closed) => Ok(()),
            (_, Reply::Page(_) | Reply::Changes(_) | Reply::Closed | Reply::Unchanged) => {
                Err(InvalidActivityReply::Mismatched)
            }
            (
                _,
                Reply::CursorReset
                | Reply::Denied
                | Reply::Unsupported
                | Reply::Unavailable
                | Reply::Stopped
                | Reply::Incompatible
                | Reply::Oversized,
            ) => Ok(()),
        }
    }
}

impl ActivityHistoryPage {
    /// Check the payload of a complete redacted first page eligible for replay.
    ///
    /// The caller checks the view, actual request limit, and freshness proof.
    pub fn validate_redacted_replay(&self) -> Result<(), InvalidActivityReply> {
        if self.has_older || !self.can_read_changes {
            return Err(InvalidActivityReply::Mismatched);
        }
        self.validate(MAX_ACTIVITY_ROWS, ActivityProjection::Redacted)
    }

    fn validate(
        &self,
        limit: u16,
        projection: ActivityProjection,
    ) -> Result<(), InvalidActivityReply> {
        if self.has_older && self.entries.is_empty() {
            return Err(InvalidActivityReply::Invalid);
        }
        validate_rows(&self.generation, &self.entries, &[], limit, projection)
    }
}

fn validate_rows(
    generation: &str,
    rows: &[ActivityRecord],
    deleted: &[String],
    limit: u16,
    projection: ActivityProjection,
) -> Result<(), InvalidActivityReply> {
    if rows.len().saturating_add(deleted.len()) > usize::from(limit) {
        return Err(InvalidActivityReply::Oversized);
    }
    let mut ids = BTreeSet::new();
    if !valid_identifier(generation)
        || !rows
            .iter()
            .map(|row| row.id.as_str())
            .chain(deleted.iter().map(String::as_str))
            .all(|id| valid_identifier(id) && ids.insert(id))
    {
        return Err(InvalidActivityReply::Invalid);
    }
    for row in rows {
        if row.count == 0 || row.first > row.last {
            return Err(InvalidActivityReply::Invalid);
        }
        if let ActivityEvent::Allowed { traffic } | ActivityEvent::Blocked { traffic, .. } =
            &row.event
        {
            if traffic.target.id.is_empty() {
                return Err(InvalidActivityReply::Invalid);
            }
            if projection == ActivityProjection::Redacted
                && (traffic.destination.is_some() || traffic.domain.is_some())
            {
                return Err(InvalidActivityReply::Projection);
            }
        }
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= limits::TEXT_BYTES && !value.chars().any(char::is_control)
}
