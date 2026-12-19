//! Routes of the device listener for protocol [`VERSION`](crate::VERSION) 1. Every route is a
//! `POST` with a JSON body and a JSON answer. The agent update endpoint (`/agent/update`, #31)
//! stays outside the versioned prefix and is not defined here.

/// The versioned prefix every route below starts with.
pub const PREFIX: &str = "/agent/v1";

/// [`Enroll`](crate::Enroll), answered with [`Enrolled`](crate::Enrolled).
pub const ENROLL: &str = "/agent/v1/enroll";

/// [`Poll`](crate::Poll), answered with [`PollAnswer`](crate::PollAnswer). The long poll and the
/// heartbeat.
pub const POLL: &str = "/agent/v1/poll";

/// No body, answered with [`Settings`](crate::Settings).
pub const SETTINGS: &str = "/agent/v1/settings";

/// [`Capabilities`](crate::Capabilities), answered with 204.
pub const CAPABILITIES: &str = "/agent/v1/capabilities";

/// [`Report`](crate::Report), answered with 204.
pub const REPORTS: &str = "/agent/v1/reports";

/// [`Results`](crate::Results), answered with 204.
pub const RESULTS: &str = "/agent/v1/results";

/// [`Rotate`](crate::Rotate), answered with 204.
pub const ROTATE: &str = "/agent/v1/rotate";
