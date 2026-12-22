//! An enrolled device and its states (ADR-009, "Device States").

use std::collections::{BTreeMap, BTreeSet};

use headquarter_protocol::limits::DEFAULT_INTERVAL;
use headquarter_protocol::{
    Background, CapabilityId, DevicePolicy, FieldId, KeyHash, Platform, Policy, Refusal, Settings,
    Source, State,
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::domains::devices::entities::sharing::{
    Forget, History, LogKey, LogSettings, default_history,
};
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level};

/// Where a device is in its life. Rejected and revoked devices are archived: refused on every
/// request, their key never accepted again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceState {
    /// Enrolled, waiting for an administrator's approval.
    Pending,
    Active,
    Rejected,
    Revoked,
}

impl DeviceState {
    const ALL: [Self; 4] = [Self::Pending, Self::Active, Self::Rejected, Self::Revoked];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.id() == id)
    }

    pub const fn archived(self) -> bool {
        matches!(self, Self::Rejected | Self::Revoked)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    pub platform: Platform,
    pub state: DeviceState,
    /// `None` after the owner's account was deleted, until an administrator assigns another.
    pub owner: Option<Uuid>,
    pub read_only: bool,
    /// The device whose record this pending enrollment takes over once approved.
    pub replaces: Option<Uuid>,
    /// SHA-256 of the device key's Subject Public Key Info.
    pub key: KeyHash,
    pub hostname: String,
    /// Agent version.
    pub agent: String,
    /// The address of the device's latest request.
    pub address: Option<String>,
    /// Capabilities the agent build supports, from Enroll and Capabilities.
    pub supported: BTreeSet<CapabilityId>,
    /// The agent's local policy: the ceiling of what it collects and runs (ADR-010).
    pub device_policy: DevicePolicy,
    /// How Android limits the agent's background work, from Capabilities (ADR-013).
    pub background: Option<Background>,
    /// What the owner shares and which capabilities are on (ADR-010). Starts at the catalog
    /// defaults.
    pub owner_policy: Policy,
    /// Ask Me Before Each Change: a command from anyone but the owner waits for the owner's
    /// approval (ADR-010). Set by the owner, off by default.
    pub ask: bool,
    /// Seconds between reports, set by the owner.
    pub interval: u32,
    /// How long each field keeps history; a field left out keeps its latest value only.
    pub history: BTreeMap<FieldId, History>,
    /// Log retention per source and the log file patterns administrators added (#36).
    pub logs: LogSettings,
    /// The version of what [`Settings`] holds; changes with every change to it.
    pub settings: u64,
    /// The settings version the agent last said it holds.
    pub settings_seen: u64,
    /// The key the agent announced with Rotate; it becomes the device key on its first use.
    pub next_key: Option<KeyHash>,
    /// When an administrator asked for a new device key, until the agent switches to it.
    pub rotation_requested_at: Option<Timestamp>,
    /// When the hub saw the device key used from two addresses in turn (ADR-009, clone detection).
    /// A mark for administrators; the device keeps working.
    pub key_conflict_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub approved_at: Option<Timestamp>,
    /// When the device was rejected or revoked.
    pub archived_at: Option<Timestamp>,
    /// Counts writes: a repository stores a change only on top of the revision it was made from.
    pub revision: i32,
}

impl Device {
    /// Administrators and managers see every device; users see the devices they own (ADR-010).
    pub fn visible_to(&self, caller: &Caller) -> bool {
        caller.reaches(Level::Manager) || self.owned_by(caller)
    }

    /// Hostname, address, agent version and key fingerprint: for administrators and the owner.
    /// Managers see the rest of other people's devices (ADR-010, awaiting the owner's choice).
    pub fn details_visible_to(&self, caller: &Caller) -> bool {
        caller.reaches(Level::Administrator) || self.owned_by(caller)
    }

    /// What the agent may collect and run: the intersection of both policies. Read Only from the
    /// enrollment token allows no capability, whatever the agent's own setting says.
    pub fn effective(&self) -> Policy {
        self.ceiling().effective(&self.owner_policy)
    }

    /// Whether the hub may send a `capability` command now, and if not, why (ADR-010,
    /// "Enforcement"): the device must be active, the platform and the agent build must have the
    /// capability, and Read Only, the device policy and the owner policy must allow it.
    pub fn permit(&self, capability: CapabilityId) -> Result<(), Refusal> {
        if !capability.supports(self.platform) || !self.supported.contains(&capability) {
            return Err(Refusal::Unsupported);
        }
        self.ceiling().permit(&self.owner_policy, capability)
    }

    /// The capabilities whose commands may still wait to be sent: none unless the device is
    /// active.
    pub fn permitted(&self) -> BTreeSet<CapabilityId> {
        if self.state != DeviceState::Active {
            return BTreeSet::new();
        }
        CapabilityId::ALL
            .iter()
            .copied()
            .filter(|capability| self.permit(*capability).is_ok())
            .collect()
    }

    /// The device policy with Read Only from the enrollment token added.
    fn ceiling(&self) -> DevicePolicy {
        DevicePolicy {
            read_only: self.read_only || self.device_policy.read_only,
            ..self.device_policy.clone()
        }
    }

    /// The state an agent sees; `None` for a rejected or revoked device, which is refused.
    pub fn wire_state(&self) -> Option<State> {
        match self.state {
            DeviceState::Pending => Some(State::Pending),
            DeviceState::Active => Some(State::Active),
            DeviceState::Rejected | DeviceState::Revoked => None,
        }
    }

    /// What the hub wants from the agent. `pins` are the hub keys the agent should accept.
    /// Without `logs` (no log store configured, ADR-011) the agent is asked for no log source.
    pub fn wire_settings(&self, pins: Vec<KeyHash>, wait: u32, logs: bool) -> Settings {
        let wait = self.wait(wait);
        let mut policy = self.owner_policy.clone();
        if self.read_only {
            policy.capabilities.clear();
        }
        if !logs {
            policy.fields.retain(|field| !field.is_log());
            policy.levels.clear();
            policy.paths.clear();
        }
        Settings {
            version: self.settings,
            interval: self.interval,
            wait,
            policy,
            pins,
        }
    }

    /// How long the hub keeps `field`'s history.
    pub fn history(&self, field: FieldId) -> History {
        self.history.get(&field).copied().unwrap_or(History::Latest)
    }

    /// The long poll wait this device gets from the hub's `wait`: 0 on a platform that does not
    /// long poll (ADR-013), where the agent polls once per report instead.
    pub fn wait(&self, wait: u32) -> u32 {
        if self.platform.long_polls() { wait } else { 0 }
    }

    /// Seconds between the device's reports: the longer of what the owner set and what the device
    /// itself accepts.
    pub fn report_interval(&self) -> u32 {
        self.interval.max(self.device_policy.interval.unwrap_or(0))
    }

    /// Online: a request within twice the long poll wait plus 15 seconds (ADR-008). A device that
    /// polls once per report (ADR-013) gets twice its report interval plus 15 seconds instead.
    pub fn online(&self, now: Timestamp, wait: u32) -> bool {
        let window = match self.wait(wait) {
            0 => self.report_interval(),
            wait => wait,
        };
        now.duration_since(self.last_seen_at)
            <= SignedDuration::from_secs(2 * i64::from(window) + 15)
    }

    /// Whether a value sampled at `at` is stale: older than twice the report interval (ADR-008).
    pub fn stale(&self, at: Timestamp, now: Timestamp) -> bool {
        now.duration_since(at) > SignedDuration::from_secs(2 * i64::from(self.report_interval()))
    }

    /// Whether `caller` owns the device. Only the owner edits what it shares (ADR-010).
    pub fn owned_by(&self, caller: &Caller) -> bool {
        caller.id().is_some() && caller.id() == self.owner
    }

    /// The stored data that goes when this device's sharing becomes `next`'s.
    pub fn forget(&self, next: &Self) -> Forget {
        Forget {
            fields: self
                .owner_policy
                .fields
                .difference(&next.owner_policy.fields)
                .copied()
                .collect(),
            history: next
                .owner_policy
                .fields
                .iter()
                .copied()
                .filter(|field| {
                    self.history(*field) != History::Latest
                        && next.history(*field) == History::Latest
                })
                .collect(),
            logs: self
                .owner_policy
                .fields
                .difference(&next.owner_policy.fields)
                .filter_map(|field| Source::of(*field))
                .map(LogKey::Source)
                .chain(
                    self.owner_policy
                        .paths
                        .keys()
                        .filter(|path| !next.owner_policy.paths.contains_key(*path))
                        .map(|path| LogKey::Path(path.clone())),
                )
                .collect(),
        }
    }

    /// Days the hub keeps a log source's lines: the owner's choice or `default`.
    pub fn log_days(&self, key: &LogKey, default: u16) -> u16 {
        self.logs.days.get(key).copied().unwrap_or(default)
    }

    /// The device with the catalog defaults for a new owner (ADR-010, "Changing the owner").
    /// `owner_chose` says whether the owner made the change themselves, which shares Personal
    /// fields like a token the owner created.
    pub(crate) fn reset_sharing(self, owner_chose: bool) -> Self {
        Self {
            owner_policy: default_policy(self.platform, owner_chose),
            ask: false,
            interval: DEFAULT_INTERVAL,
            history: default_history(self.platform),
            logs: LogSettings {
                paths: self.logs.paths,
                ..LogSettings::default()
            },
            ..self
        }
    }

    /// Whether the agent should generate a new key: asked for and not yet announced.
    pub fn rotation_due(&self) -> bool {
        self.rotation_requested_at.is_some() && self.next_key.is_none()
    }

    /// This device after a write at `now`.
    pub(crate) fn changed(self, now: Timestamp) -> Self {
        Self {
            updated_at: now,
            revision: self.revision + 1,
            ..self
        }
    }

    pub(crate) fn approve(self, now: Timestamp) -> DomainResult<Self> {
        self.expect(
            DeviceState::Pending,
            "Only a pending device can be approved.",
        )?;
        Ok(Self {
            state: DeviceState::Active,
            approved_at: Some(now),
            ..self.changed(now)
        })
    }

    pub(crate) fn reject(self, now: Timestamp) -> DomainResult<Self> {
        self.expect(
            DeviceState::Pending,
            "Only a pending device can be rejected.",
        )?;
        Ok(Self {
            state: DeviceState::Rejected,
            replaces: None,
            archived_at: Some(now),
            ..self.changed(now)
        })
    }

    pub(crate) fn revoke(self, now: Timestamp) -> DomainResult<Self> {
        self.expect(
            DeviceState::Active,
            "Only an active device can be revoked. Reject a pending device instead.",
        )?;
        Ok(Self {
            state: DeviceState::Revoked,
            archived_at: Some(now),
            ..self.changed(now)
        })
    }

    /// Asks the agent for a new key on its next poll; drops a key it announced earlier.
    pub(crate) fn request_rotation(self, now: Timestamp) -> DomainResult<Self> {
        self.expect(
            DeviceState::Active,
            "Only an active device can rotate its key.",
        )?;
        if self.key_conflict_at.is_some() {
            return Err(cloned());
        }
        Ok(Self {
            rotation_requested_at: Some(now),
            next_key: None,
            ..self.changed(now)
        })
    }

    /// The device after its agent's first request with the announced key: the old key is retired.
    /// A key conflict stays marked: a copy of the old key may have announced the new one.
    pub(crate) fn promote(self, now: Timestamp) -> Option<Self> {
        let next = self.next_key?;
        Some(Self {
            key: next,
            next_key: None,
            rotation_requested_at: None,
            ..self.changed(now)
        })
    }

    fn expect(&self, state: DeviceState, message: &str) -> DomainResult<()> {
        if self.state == state {
            Ok(())
        } else {
            Err(DomainError::business_rule(message, "DEVICE_STATE")
                .with_context("state", self.state.id()))
        }
    }
}

/// A device whose key was used from two places cannot rotate it: either copy could announce the
/// next key and keep the identity (ADR-009, "Compromised Device").
pub(crate) fn cloned() -> DomainError {
    DomainError::business_rule(
        "This device's key was used from two places. Revoke the device and enroll it again \
         with a replacement token.",
        "KEY_CONFLICT",
    )
}

/// The owner policy a new device starts with (ADR-010): Standard fields shared, Personal fields
/// shared only when the owner created the token, every capability off.
pub(crate) fn default_policy(platform: Platform, owner_created_token: bool) -> Policy {
    Policy {
        fields: FieldId::ALL
            .iter()
            .copied()
            .filter(|id| {
                let field = id.field();
                field.supports(platform) && field.class.shared_by_default(owner_created_token)
            })
            .collect(),
        capabilities: BTreeSet::new(),
        ..Default::default()
    }
}

/// The longest device name, in characters.
const NAME_CHARS: usize = 64;

/// A device name as an administrator typed it: trimmed, 1 to 64 characters, no control characters.
pub(crate) fn name(value: &str) -> DomainResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(DomainError::validation("Enter a device name.").with_field("name"));
    }
    if value.chars().count() > NAME_CHARS {
        return Err(DomainError::validation(format!(
            "Use at most {NAME_CHARS} characters for the name."
        ))
        .with_field("name"));
    }
    if value.chars().any(char::is_control) {
        return Err(
            DomainError::validation("The name cannot contain control characters.")
                .with_field("name"),
        );
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    fn device(state: DeviceState, owner: Option<Uuid>) -> Device {
        Device {
            state,
            owner,
            ..crate::testing::device(Platform::OpenWrt)
        }
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    #[test]
    fn states_round_trip() {
        for state in DeviceState::ALL {
            assert_eq!(DeviceState::parse(state.id()), Some(state));
        }
        assert_eq!(DeviceState::parse("archived"), None);
        assert!(DeviceState::Rejected.archived());
        assert!(DeviceState::Revoked.archived());
        assert!(!DeviceState::Pending.archived());
    }

    #[test]
    fn users_see_only_their_own_devices() {
        let user = account(Level::User);
        let own = device(DeviceState::Active, user.id());
        let other = device(DeviceState::Active, Some(Uuid::now_v7()));
        assert!(own.visible_to(&user) && own.details_visible_to(&user));
        assert!(!other.visible_to(&user) && !other.details_visible_to(&user));
        assert!(!own.visible_to(&Caller::Guest));
        // A device without an owner is nobody's.
        assert!(!device(DeviceState::Active, None).visible_to(&user));
    }

    #[test]
    fn managers_see_every_device_without_details() {
        let manager = account(Level::Manager);
        let other = device(DeviceState::Active, Some(Uuid::now_v7()));
        assert!(other.visible_to(&manager));
        assert!(!other.details_visible_to(&manager));
        let administrator = account(Level::Administrator);
        assert!(other.visible_to(&administrator) && other.details_visible_to(&administrator));
    }

    #[test]
    fn moves_through_the_states() {
        let now = Timestamp::now() + SignedDuration::from_mins(1);
        let approved = device(DeviceState::Pending, None)
            .approve(now)
            .expect("pending");
        assert_eq!(approved.state, DeviceState::Active);
        assert_eq!(approved.approved_at, Some(now));
        assert_eq!((approved.revision, approved.updated_at), (2, now));

        let revoked = approved.clone().revoke(now).expect("active");
        assert_eq!(revoked.state, DeviceState::Revoked);
        assert_eq!(revoked.archived_at, Some(now));

        let error = approved.clone().approve(now).expect_err("already active");
        assert_eq!(error.code(), "DEVICE_STATE");
        assert!(approved.reject(now).is_err());
        assert!(device(DeviceState::Pending, None).revoke(now).is_err());
    }

    #[test]
    fn rejecting_a_replacement_drops_the_link() {
        let mut pending = device(DeviceState::Pending, None);
        pending.replaces = Some(Uuid::now_v7());
        let rejected = pending.reject(Timestamp::now()).expect("pending");
        assert_eq!(rejected.state, DeviceState::Rejected);
        assert_eq!(rejected.replaces, None);
        assert!(rejected.archived_at.is_some());
    }

    #[test]
    fn effective_policy_honours_read_only_from_the_token() {
        let mut subject = device(DeviceState::Active, None);
        subject.device_policy = DevicePolicy {
            read_only: false,
            unavailable: Default::default(),
            fields: BTreeSet::from([FieldId::Cpu, FieldId::Hosts]),
            capabilities: BTreeSet::from([CapabilityId::HostsEntries]),
            ..Default::default()
        };
        subject.owner_policy = Policy {
            fields: BTreeSet::from([FieldId::Cpu]),
            capabilities: BTreeSet::from([CapabilityId::HostsEntries]),
            ..Default::default()
        };
        assert_eq!(
            subject.effective().capabilities,
            BTreeSet::from([CapabilityId::HostsEntries])
        );
        assert_eq!(subject.effective().fields, BTreeSet::from([FieldId::Cpu]));
        subject.read_only = true;
        assert!(subject.effective().capabilities.is_empty());
        assert!(
            subject
                .wire_settings(vec![], 45, true)
                .policy
                .capabilities
                .is_empty()
        );
    }

    #[test]
    fn default_policy_follows_the_field_classes() {
        let shared = default_policy(Platform::OpenWrt, true);
        let withheld = default_policy(Platform::OpenWrt, false);
        assert!(
            shared.fields.contains(&FieldId::Hosts) && !withheld.fields.contains(&FieldId::Hosts)
        );
        assert!(withheld.fields.contains(&FieldId::Cpu));
        assert!(
            !default_policy(Platform::Linux, true)
                .fields
                .contains(&FieldId::Hosts)
        );
        assert!(shared.capabilities.is_empty());
    }

    #[test]
    fn phones_get_platform_defaults() {
        let phone = default_policy(Platform::Android, true);
        assert!(phone.fields.contains(&FieldId::Lock) && phone.fields.contains(&FieldId::Battery));
        assert!(!phone.fields.contains(&FieldId::Cpu) && !phone.fields.contains(&FieldId::Load));
        assert!(
            !default_policy(Platform::Linux, true)
                .fields
                .contains(&FieldId::Lock)
        );
    }

    #[test]
    fn phones_poll_once_per_report() {
        let now = Timestamp::now();
        let mut phone = Device {
            interval: 900,
            ..crate::testing::device(Platform::Android)
        };
        assert_eq!(phone.wire_settings(vec![], 45, true).wait, 0);
        phone.last_seen_at = now - SignedDuration::from_secs(1800);
        assert!(phone.online(now, 45));
        phone.last_seen_at = now - SignedDuration::from_secs(1816);
        assert!(!phone.online(now, 45));
        phone.device_policy.interval = Some(3600);
        assert!(
            phone.online(now, 45),
            "the phone reports hourly by its own choice"
        );

        let mut server = device(DeviceState::Active, None);
        assert_eq!(server.wire_settings(vec![], 45, true).wait, 45);
        server.last_seen_at = now - SignedDuration::from_secs(105);
        assert!(server.online(now, 45));
        server.last_seen_at = now - SignedDuration::from_secs(106);
        assert!(!server.online(now, 45));
    }

    #[test]
    fn rotation_switches_to_the_announced_key() {
        let now = Timestamp::now();
        let requested = device(DeviceState::Active, None)
            .request_rotation(now)
            .expect("active");
        assert!(requested.rotation_due());
        assert!(requested.clone().promote(now).is_none());
        let announced = Device {
            next_key: Some(KeyHash([9; 32])),
            ..requested
        };
        assert!(!announced.rotation_due());
        let promoted = announced.promote(now).expect("announced");
        assert_eq!(promoted.key, KeyHash([9; 32]));
        assert_eq!(
            (promoted.next_key, promoted.rotation_requested_at),
            (None, None)
        );
        assert!(
            device(DeviceState::Pending, None)
                .request_rotation(now)
                .is_err()
        );
    }

    #[test]
    fn validates_names() {
        assert_eq!(name("  Living room  ").expect("valid"), "Living room");
        assert!(name(" ").is_err());
        assert!(name(&"x".repeat(65)).is_err());
        assert_eq!(
            name(&"é".repeat(64))
                .expect("64 characters")
                .chars()
                .count(),
            64
        );
        assert!(name("bad\nname").is_err());
    }
}
