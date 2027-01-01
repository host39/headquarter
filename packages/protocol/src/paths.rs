//! Routes of the device listener for protocol [`VERSION`](crate::VERSION) 1. Every route is a
//! `POST` with a JSON body and a JSON answer, except [`UPDATE`], which stays outside the versioned
//! prefix so that an agent the hub no longer speaks to can still update ([ADR-012]).
//!
//! [ADR-012]: https://github.com/host39/headquarter/blob/main/docs/adr/012-agent-packaging-signing-and-updates.md

/// The versioned prefix every route below starts with.
pub const PREFIX: &str = "/agent/v1";

/// [`Enroll`](crate::Enroll), answered with [`Enrolled`](crate::Enrolled).
pub const ENROLL: &str = "/agent/v1/enroll";

/// [`Poll`](crate::Poll), answered with [`PollAnswer`](crate::PollAnswer). The long poll and the
/// heartbeat.
pub const POLL: &str = "/agent/v1/poll";

/// [`FirewallStatusReply`](crate::FirewallStatusReply), answered with 204.
pub const FIREWALL_STATUS: &str = "/agent/v1/firewall/status";

/// [`FirewallPolicyReply`](crate::firewall_policy::FirewallPolicyReply), answered with 204.
pub const FIREWALL_POLICY: &str = "/agent/v1/firewall/policy";
pub const FIREWALL_POLICY_PREVIEW_REPLY: &str = "/agent/v1/firewall/policy/preview";

/// [`FirewallActivityReply`](crate::firewall_activity::FirewallActivityReply), answered with 204.
#[cfg(feature = "firewall-activity")]
pub const FIREWALL_ACTIVITY_REPLY: &str = "/agent/v1/firewall-activity-reply";

/// No body, answered with [`Settings`](crate::Settings).
pub const SETTINGS: &str = "/agent/v1/settings";

/// [`Capabilities`](crate::Capabilities), answered with 204.
pub const CAPABILITIES: &str = "/agent/v1/capabilities";

/// [`Report`](crate::Report), answered with 204.
pub const REPORTS: &str = "/agent/v1/reports";

/// [`Results`](crate::Results), answered with 204.
pub const RESULTS: &str = "/agent/v1/results";

/// [`Logs`](crate::Logs), answered with 204.
pub const LOGS: &str = "/agent/v1/logs";

/// [`Rotate`](crate::Rotate), answered with 204.
pub const ROTATE: &str = "/agent/v1/rotate";

/// [`Download`](crate::Download), answered with the file's bytes: the manifest, its signature or
/// an artifact of a release the hub holds. Its shape never changes with the protocol version.
pub const UPDATE: &str = "/agent/update";
