//! Request and answer bodies of the device listener (routes in [`paths`](crate::paths)).
//!
//! Every request carries `sent`, the agent's clock in Unix milliseconds, so the hub can measure
//! the clock offset. Unknown JSON fields are ignored on both sides.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::command::ArgumentError;
use crate::error::Invalid;
use crate::ids::{ids, known_map, known_set};
use crate::limits::{MAX_INTERVAL, MAX_PINS, MAX_RESULTS, MAX_WAIT, MIN_INTERVAL};
use crate::policy::supported;
use crate::value::{text, version};
use crate::{
    Action, CapabilityId, DevicePolicy, FieldId, KeyHash, Platform, Policy, Secret, TokenId, Value,
};

/// Agent to hub, once: redeems an enrollment token. The TLS client certificate carries the
/// device key, so the body holds no key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Enroll {
    pub token: TokenId,
    pub secret: Secret,
    pub platform: Platform,
    pub hostname: String,
    /// Agent version.
    pub agent: String,
    /// Capabilities this agent build supports on this platform.
    #[serde(deserialize_with = "known_set")]
    pub supported: BTreeSet<CapabilityId>,
    pub policy: DevicePolicy,
    pub sent: u64,
}

impl Enroll {
    pub fn validate(&self) -> Result<(), Invalid> {
        text(&self.hostname, "hostname")?;
        version(&self.agent, "agent")?;
        supported(&self.supported, self.platform)?;
        self.policy.validate(self.platform)
    }
}

/// Answer to [`Enroll`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrolled {
    pub device: Uuid,
    pub state: State,
    /// Enrolled as Read Only. The agent keeps this and takes no change until somebody ends it on
    /// the device, whatever the hub says later.
    pub read_only: bool,
    pub settings: Settings,
}

/// The device states an agent can see. Rejected and revoked devices get 403 instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Waiting for an administrator's approval: poll only.
    Pending,
    Active,
}

/// Agent to hub, continuous: the long poll and the heartbeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Poll {
    /// The settings version the agent holds.
    pub settings: u64,
    /// The longest the agent wants to wait, in seconds, when its next report is due before the
    /// hub's wait ends. The hub holds the poll for the shorter of the two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<u32>,
    /// This poll can accept a one-shot local firewall status read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub firewall_status: bool,
    pub sent: u64,
}

impl Poll {
    /// Checked by the hub, which stores the version in a signed column.
    pub fn validate(&self) -> Result<(), Invalid> {
        if i64::try_from(self.settings).is_err() {
            return Err(Invalid::Range("settings"));
        }
        Ok(())
    }
}

/// Answer to [`Poll`]: at once when something is pending, otherwise empty when the wait ends.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PollAnswer {
    pub state: State,
    /// The current settings version; the agent fetches [`Settings`] when it differs from its own.
    pub settings: u64,
    /// At most [`POLL_COMMANDS`](crate::limits::POLL_COMMANDS), each handed out once.
    pub commands: Vec<Command>,
    /// An administrator asked for a new device key: the agent generates one and sends [`Rotate`].
    #[serde(default)]
    pub rotate: bool,
    /// A read tied to this poll's live connection. Never a queued command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_status: Option<FirewallStatusRead>,
}

/// The device returns this nonce on the connection that received the read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallStatusRead {
    pub nonce: Secret,
    pub budget_ms: u16,
}

impl FirewallStatusRead {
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

/// Agent to hub, when a [`PollAnswer`] asks for it: the hash of the device's next key. The agent
/// then reconnects with that key; the hub makes it the device key on its first request and
/// refuses the old key from then on ([ADR-009], "Device Key Rotation").
///
/// [ADR-009]: https://github.com/host39/headquarter/blob/main/docs/adr/009-device-enrollment-identity-and-trust.md
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotate {
    pub key: KeyHash,
    pub sent: u64,
}

/// Hub to agent: what the hub wants from this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Changes with every change below; doubles as the owner policy version.
    pub version: u64,
    /// Seconds between reports, set by the owner.
    pub interval: u32,
    /// Long poll wait in seconds; 0 turns the loop into plain periodic polling.
    pub wait: u32,
    /// The owner policy. The agent works within its intersection with the device policy.
    pub policy: Policy,
    /// Accepted hub key hashes: the current key and, during a rotation, the next.
    pub pins: Vec<KeyHash>,
}

impl Settings {
    /// Checked by the agent before it adopts new settings.
    pub fn validate(&self) -> Result<(), Invalid> {
        if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&self.interval) {
            return Err(Invalid::Range("interval"));
        }
        if self.wait > MAX_WAIT {
            return Err(Invalid::Range("wait"));
        }
        if !(1..=MAX_PINS).contains(&self.pins.len()) {
            return Err(Invalid::Range("pins"));
        }
        self.policy.validate()
    }
}

/// Agent to hub, after enrollment, after every start and whenever it changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// Agent version.
    pub agent: String,
    #[serde(deserialize_with = "known_set")]
    pub supported: BTreeSet<CapabilityId>,
    pub policy: DevicePolicy,
    /// How the system limits the agent's background work: Android only, where it decides how
    /// often the agent runs at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<Background>,
    pub sent: u64,
}

impl Capabilities {
    /// Checked by the hub against the platform recorded at enrollment.
    pub fn validate(&self, platform: Platform) -> Result<(), Invalid> {
        version(&self.agent, "agent")?;
        supported(&self.supported, platform)?;
        if self.background.is_some() && platform != Platform::Android {
            return Err(Invalid::Background(platform));
        }
        self.policy.validate(platform)
    }
}

/// How Android limits the agent's background work ([ADR-013]). Operational data like the agent
/// version: always shared, outside the catalog, so the portal can say "Limited by battery
/// settings" instead of guessing why a phone reports rarely.
///
/// [ADR-013]: https://github.com/host39/headquarter/blob/main/docs/adr/013-android-agent-without-ui.md
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Background {
    /// The App Standby bucket the system put the app in.
    pub bucket: Bucket,
    /// Whether battery use is Unrestricted (on the battery optimization exemption list), which
    /// lifts the bucket's limits.
    pub exempt: bool,
}

ids! {
    /// Android's App Standby buckets, from least to most limited.
    pub enum Bucket {
        Exempted => "exempted",
        Active => "active",
        WorkingSet => "working_set",
        Frequent => "frequent",
        Rare => "rare",
        /// Jobs about once a day: where an app nobody opens ends up after 8 days.
        Restricted => "restricted",
    }
}

/// Agent to hub: a batch of samples, oldest first.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub samples: Vec<Sample>,
    pub sent: u64,
}

impl Report {
    /// Checks every value against the catalog. The hub drops fields outside the effective policy
    /// on its own.
    pub fn validate(&self) -> Result<(), Invalid> {
        self.samples
            .iter()
            .flat_map(|sample| &sample.values)
            .try_for_each(|(field, value)| value.check(*field))
    }
}

/// The values of the fields the effective policy allows, read at one time.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    /// Agent clock in Unix milliseconds.
    pub time: u64,
    /// Values by field. Fields this build does not know are skipped when reading.
    #[serde(deserialize_with = "known_map")]
    pub values: BTreeMap<FieldId, Value>,
}

/// Hub to agent, in a [`PollAnswer`]. The capability travels as a plain string so that an agent
/// that does not know it can still answer [`Refusal::Unsupported`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Command {
    pub id: Uuid,
    pub capability: String,
    pub arguments: serde_json::Value,
}

impl Command {
    pub fn new(id: Uuid, action: &Action) -> Self {
        Self {
            id,
            capability: action.capability().id().to_owned(),
            arguments: action.arguments(),
        }
    }

    /// The typed action, if this build knows the capability, `platform` has it and the arguments
    /// are valid. The caller still checks the policy with
    /// [`DevicePolicy::permit`](crate::DevicePolicy::permit).
    pub fn action(&self, platform: Platform) -> Result<Action, Refusal> {
        let capability = CapabilityId::parse(&self.capability)
            .filter(|capability| capability.supports(platform))
            .ok_or(Refusal::Unsupported)?;
        Action::parse(capability, self.arguments.clone())
            .map_err(|_: ArgumentError| Refusal::Invalid)
    }
}

/// Agent to hub: results of commands, in the order they finished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Results {
    pub results: Vec<CommandResult>,
    pub sent: u64,
}

impl Results {
    pub fn validate(&self) -> Result<(), Invalid> {
        if self.results.len() > MAX_RESULTS {
            return Err(Invalid::TooMany("results"));
        }
        self.results
            .iter()
            .try_for_each(|result| match &result.outcome {
                Outcome::Failed { reason } => text(reason, "reason"),
                Outcome::Applied | Outcome::Refused { .. } => Ok(()),
            })
    }
}

/// The result of one command. Every command the agent receives gets exactly one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandResult {
    pub id: Uuid,
    #[serde(flatten)]
    pub outcome: Outcome,
}

/// How a command ended on the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    /// The agent tried and the change did not take effect.
    Failed {
        reason: String,
    },
    /// The agent did not try.
    Refused {
        reason: Refusal,
    },
}

ids! {
    /// Why the agent refused a command. The hub uses the same reasons when it refuses early.
    pub enum Refusal {
        /// The device is Read Only.
        ReadOnly => "read_only",
        /// The device policy does not allow the capability.
        DeviceOff => "policy.device_off",
        /// The owner policy does not allow the capability.
        OwnerOff => "policy.owner_off",
        /// This agent does not know the capability, or the platform lacks it.
        Unsupported => "unsupported",
        /// The arguments do not match the capability or fail validation.
        Invalid => "invalid",
    }
}

/// Agent to hub, at [`UPDATE`](crate::paths::UPDATE): one file of a release the hub holds. The
/// agent checks every byte against the signed manifest, so the hub needs no trust.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Download {
    pub version: String,
    /// [`MANIFEST`](crate::release::MANIFEST), [`SIGNATURE`](crate::release::SIGNATURE) or an
    /// artifact's file name.
    pub file: String,
    pub sent: u64,
}

impl Download {
    pub fn validate(&self) -> Result<(), Invalid> {
        version(&self.version, "version")?;
        if crate::release::file_name(&self.file) {
            Ok(())
        } else {
            Err(Invalid::Text("file"))
        }
    }
}

/// The body of a 426 answer: the only protocol version the hub speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionMismatch {
    pub version: u32,
}
