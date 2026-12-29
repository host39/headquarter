//! What an enrolled agent may do on the device listener (ADR-008, ADR-009, ADR-010).
//!
//! The listener names the device by the key hash of its TLS client certificate, never by a field
//! in the body. Every request reloads the device, so a rejected or revoked device is refused at
//! once. A pending device may only poll and fetch its settings.

use std::collections::BTreeSet;
use std::sync::Arc;

use headquarter_protocol::{
    Capabilities, CapabilityId, Command as Wire, DevicePolicy, Enrolled, FieldId, Invalid, KeyHash,
    PollAnswer, Report, Results, Rotate, Sample, Settings, Source,
};
use jiff::Timestamp;
use serde_json::json;
use uuid::Uuid;

use crate::domains::commands::{CommandService, withdraw};
use crate::domains::devices::entities::LogKey;
use crate::domains::devices::entities::{Audit, AuditAction, Device, DeviceState, Forget, cloned};
use crate::domains::devices::repositories::{ActivityQuery, Announcement, DeviceRepository};
use crate::domains::devices::services::device_service::changed;
use crate::ports::accounts::Accounts;
use crate::ports::clock::Clock;
use crate::ports::hub_keys::HubKeys;
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::PaginationOptions;

#[derive(Clone)]
pub struct AgentService {
    devices: Arc<dyn DeviceRepository>,
    clock: Arc<dyn Clock>,
    keys: Arc<dyn HubKeys>,
    commands: CommandService,
    /// Long poll wait in seconds, sent in the settings and held by the listener.
    wait: u32,
    /// The hub stores logs (ADR-011): only then are agents asked for log sources.
    logs: bool,
}

impl AgentService {
    pub fn new(
        devices: Arc<dyn DeviceRepository>,
        accounts: Arc<dyn Accounts>,
        clock: Arc<dyn Clock>,
        keys: Arc<dyn HubKeys>,
        wait: u32,
    ) -> Self {
        Self {
            commands: CommandService::new(devices.clone(), accounts, clock.clone()),
            devices,
            clock,
            keys,
            wait,
            logs: false,
        }
    }

    /// Asks agents for the log sources their owners share; off until a log store is configured.
    #[must_use]
    pub fn with_logs(self, logs: bool) -> Self {
        Self { logs, ..self }
    }

    /// Long poll wait in seconds.
    pub fn wait(&self) -> u32 {
        self.wait
    }

    /// The device for the key of a TLS client certificate, after recording the request. `None`
    /// when no device holds the key: only Enroll accepts such a key. The first request with a
    /// key the agent announced makes it the device key and retires the old one. `settings` is the
    /// version a poll says the agent holds.
    pub async fn authenticate(
        &self,
        key: KeyHash,
        address: Option<String>,
        settings: Option<u64>,
    ) -> DomainResult<Option<Device>> {
        let Some(mut device) = self.devices.by_key(key).await? else {
            return Ok(None);
        };
        refuse_archived(&device)?;
        let now = self.clock.now();
        if device.key != key
            && let Some(promoted) = device.clone().promote(now)
        {
            let audit = Audit::new(
                now,
                None,
                Some(device.id),
                AuditAction::KeyRotated,
                json!({
                    "fingerprint": promoted.key.fingerprint(),
                    "previousFingerprint": device.key.fingerprint(),
                }),
            );
            if !self.devices.promote(&promoted, device.key, &audit).await? {
                return Err(changed());
            }
            device = promoted;
        }
        self.devices
            .seen(device.id, key, now, address.as_deref(), settings)
            .await?;
        device.last_seen_at = now;
        device.address = address;
        if let Some(settings) = settings {
            device.settings_seen = settings;
        }
        Ok(Some(device))
    }

    /// The device again, for a held poll that woke up: refused once it is rejected, revoked or
    /// deleted, or once the record moved on to another key than the poll's.
    pub async fn reload(&self, id: Uuid, key: KeyHash) -> DomainResult<Device> {
        let device = self.devices.get(id).await?.ok_or_else(archived)?;
        refuse_archived(&device)?;
        if device.key != key {
            return Err(DomainError::forbidden(
                "This device key was replaced. Enroll again with a new token.",
            ));
        }
        Ok(device)
    }

    /// The answer to Enroll.
    pub fn enrolled(&self, device: &Device) -> DomainResult<Enrolled> {
        Ok(Enrolled {
            device: device.id,
            state: device.wire_state().ok_or_else(archived)?,
            read_only: device.read_only,
            settings: self.settings(device),
        })
    }

    /// The answer to a poll from an agent that holds settings version `held`, and whether it
    /// should go out at once instead of after the wait. Commands go out once the agent holds the
    /// latest settings; the ones in the answer are marked sent, so call this only for an answer
    /// that is sent right away, or once the wait is over.
    pub async fn answer(&self, device: &Device, held: u64) -> DomainResult<(PollAnswer, bool)> {
        let state = device.wire_state().ok_or_else(archived)?;
        let commands: Vec<Wire> = self
            .commands
            .deliver(device, held)
            .await?
            .iter()
            .map(|command| Wire::new(command.id, &command.action))
            .collect();
        let answer = PollAnswer {
            state,
            settings: device.settings,
            rotate: device.rotation_due(),
            commands,
            firewall_status: None,
        };
        let ready = answer.settings != held || answer.rotate || !answer.commands.is_empty();
        Ok((answer, ready))
    }

    pub fn settings(&self, device: &Device) -> Settings {
        device.wire_settings(self.keys.pins().accepted(), self.wait, self.logs)
    }

    /// Stores the capabilities and local policy the agent reports after each start.
    pub async fn capabilities(&self, device: Device, message: Capabilities) -> DomainResult<()> {
        active(&device)?;
        message
            .validate(device.platform)
            .map_err(|error| DomainError::validation(error.to_string()))?;
        if device.agent == message.agent
            && device.supported == message.supported
            && device.device_policy == message.policy
            && device.background == message.background
        {
            return Ok(());
        }
        let now = self.clock.now();
        let audits = if device.device_policy == message.policy {
            Vec::new()
        } else {
            // The entry of this hour tells the change since the hour began, so that a later
            // change does not hide an earlier one.
            let before = self.before_this_hour(&device, now).await?;
            let mut details = difference(&before, &message.policy);
            details["before"] = json!(before);
            vec![
                Audit::new(
                    now,
                    None,
                    Some(device.id),
                    AuditAction::DevicePolicyChanged,
                    details,
                )
                .hourly(),
            ]
        };
        let mut gone = no_longer_allowed(&device.device_policy, &message.policy);
        // File patterns the device's config no longer covers, of those the hub knows about.
        gone.logs.extend(
            device
                .logs
                .paths
                .iter()
                .chain(device.owner_policy.paths.keys())
                .filter(|path| device.device_policy.allows(path) && !message.policy.allows(path))
                .map(|path| LogKey::Path(path.clone())),
        );
        let device = Device {
            agent: message.agent,
            supported: message.supported,
            device_policy: message.policy,
            background: message.background,
            ..device.changed(now)
        };
        if !self.devices.unshare(&device, &gone, &audits).await? {
            return Err(changed());
        }
        withdraw(self.devices.as_ref(), &device, now).await
    }

    /// The device policy as it was when the hour of `now` began: the one this hour's entry
    /// started from, else the current one.
    async fn before_this_hour(
        &self,
        device: &Device,
        now: Timestamp,
    ) -> DomainResult<DevicePolicy> {
        let second = now.as_second();
        let entries = self
            .devices
            .activity(ActivityQuery {
                device: Some(device.id),
                actions: vec![AuditAction::DevicePolicyChanged],
                from: Some(Timestamp::constant(second - second.rem_euclid(3600), 0)),
                page: PaginationOptions {
                    limit: 1,
                    offset: 0,
                },
                ..ActivityQuery::default()
            })
            .await?;
        let held = entries
            .items
            .first()
            .and_then(|entry| serde_json::from_value(entry.details["before"].clone()).ok());
        Ok(held.unwrap_or_else(|| device.device_policy.clone()))
    }

    /// Checks a report and returns the values the owner shares. A field outside the device
    /// policy means the agent broke its own ceiling, so the whole report is refused. A field the
    /// owner stopped sharing is dropped, since the agent may not have fetched that change yet.
    pub fn report(&self, device: &Device, mut report: Report) -> DomainResult<Vec<Sample>> {
        active(device)?;
        // A number out of range is dropped and the rest is kept: the agent deletes a report the
        // hub refuses.
        for sample in &mut report.samples {
            sample
                .values
                .retain(|field, value| !matches!(value.check(*field), Err(Invalid::Range(_))));
        }
        report
            .validate()
            .map_err(|error| DomainError::validation(error.to_string()))?;
        if let Some(field) = report
            .samples
            .iter()
            .flat_map(|sample| sample.values.keys())
            .find(|field| !device.device_policy.fields.contains(field))
        {
            return Err(DomainError::validation(format!(
                "Field {field} is off in the device policy."
            ))
            .with_field("samples"));
        }
        let shared = device.effective().fields;
        Ok(report
            .samples
            .into_iter()
            .map(|mut sample| {
                sample.values.retain(|field, _| shared.contains(field));
                sample
            })
            .filter(|sample| !sample.values.is_empty())
            .collect())
    }

    /// Records command results; returns how many were skipped (unknown, another device's, or
    /// already ended).
    pub async fn results(&self, device: &Device, results: Results) -> DomainResult<u64> {
        active(device)?;
        results
            .validate()
            .map_err(|error| DomainError::validation(error.to_string()))?;
        self.commands.record(device, results.results).await
    }

    /// Records the next key the agent generated after an administrator asked for one.
    pub async fn rotate(&self, device: Device, message: Rotate) -> DomainResult<()> {
        active(&device)?;
        if device.rotation_requested_at.is_none() {
            return Err(DomainError::business_rule(
                "No key rotation was requested for this device.",
                "ROTATION_NOT_REQUESTED",
            ));
        }
        if device.key_conflict_at.is_some() {
            return Err(cloned());
        }
        if message.key == device.key {
            return Err(
                DomainError::validation("The next key must be a new key.").with_field("key")
            );
        }
        // The first announcement stands until the agent uses it or an administrator asks again,
        // so a second holder of the current key cannot replace it.
        match device.next_key {
            Some(next) if next == message.key => return Ok(()),
            Some(_) => {
                return Err(DomainError::business_rule(
                    "This device already announced its next key.",
                    "KEY_ANNOUNCED",
                ));
            }
            None => {}
        }
        let now = self.clock.now();
        let device = Device {
            next_key: Some(message.key),
            ..device.changed(now)
        };
        let audit = Audit::new(
            now,
            None,
            Some(device.id),
            AuditAction::KeyAnnounced,
            json!({ "fingerprint": message.key.fingerprint() }),
        );
        match self.devices.announce(&device, &audit).await? {
            Announcement::Stored => Ok(()),
            Announcement::Changed => Err(changed()),
            Announcement::KeyKnown => Err(DomainError::business_rule(
                "This device key is already known. Generate a new key.",
                "KEY_KNOWN",
            )),
        }
    }

    /// Marks a device whose key was used from two addresses in turn (ADR-009, "Compromised
    /// Device"). The device keeps working; an administrator decides. A device marked already, or
    /// changed meanwhile, is left as it is.
    pub async fn conflict(&self, device: Device, addresses: [&str; 2]) -> DomainResult<()> {
        if device.key_conflict_at.is_some() {
            return Ok(());
        }
        let now = self.clock.now();
        let audit = Audit::new(
            now,
            None,
            Some(device.id),
            AuditAction::KeyConflict,
            json!({
                "fingerprint": device.key.fingerprint(),
                "addresses": addresses,
            }),
        );
        let device = Device {
            key_conflict_at: Some(now),
            ..device.changed(now)
        };
        self.devices.update(&device, &[audit]).await?;
        Ok(())
    }
}

/// What changed between two device policies, for the audit log ("changed on the device").
fn difference(before: &DevicePolicy, after: &DevicePolicy) -> serde_json::Value {
    json!({
        "readOnly": { "from": before.read_only, "to": after.read_only },
        "fieldsAllowed": missing(&after.fields, &before.fields, FieldId::id),
        "fieldsRemoved": missing(&before.fields, &after.fields, FieldId::id),
        "capabilitiesAllowed": missing(&after.capabilities, &before.capabilities, CapabilityId::id),
        "capabilitiesRemoved": missing(&before.capabilities, &after.capabilities, CapabilityId::id),
        "pathsAllowed": after.paths.difference(&before.paths).collect::<Vec<_>>(),
        "pathsRemoved": before.paths.difference(&after.paths).collect::<Vec<_>>(),
    })
}

/// The ids in `from` that `to` lacks.
fn missing<T: Ord + Copy>(
    from: &BTreeSet<T>,
    to: &BTreeSet<T>,
    id: fn(T) -> &'static str,
) -> Vec<&'static str> {
    from.difference(to).map(|item| id(*item)).collect()
}

fn refuse_archived(device: &Device) -> DomainResult<()> {
    if device.state.archived() {
        Err(archived())
    } else {
        Ok(())
    }
}

fn archived() -> DomainError {
    DomainError::forbidden("This device was rejected or revoked. Enroll it again with a new token.")
}

fn active(device: &Device) -> DomainResult<()> {
    match device.state {
        DeviceState::Active => Ok(()),
        DeviceState::Pending => Err(DomainError::forbidden(
            "The device is waiting for an administrator's approval.",
        )),
        DeviceState::Rejected | DeviceState::Revoked => Err(archived()),
    }
}

/// The stored data of the fields a device's own config switched off: allowed before, and now
/// neither readable nor listed as unavailable. A sensor missing at one start is unavailable, so its
/// history stays.
fn no_longer_allowed(old: &DevicePolicy, new: &DevicePolicy) -> Forget {
    let fields: BTreeSet<FieldId> = old
        .fields
        .union(&old.unavailable)
        .filter(|field| !new.fields.contains(field) && !new.unavailable.contains(field))
        .copied()
        .collect();
    let logs = fields
        .iter()
        .filter_map(|field| Source::of(*field))
        .map(LogKey::Source)
        .collect();
    Forget {
        fields,
        history: BTreeSet::new(),
        logs,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use headquarter_protocol::{
        CapabilityId, CommandResult, DevicePolicy, FieldId, Outcome, Platform, Token, Value,
    };
    use jiff::SignedDuration;

    use super::*;
    use crate::domains::devices::services::device_service::{DeviceService, Enroll, NewToken};
    use crate::shared::types::{Caller, Level};
    use crate::testing::{FixedClock, MemoryAccounts, MemoryDevices, MemoryHubKeys};

    const PIN: KeyHash = KeyHash([3; 32]);

    struct Setup {
        agent: AgentService,
        admin_service: DeviceService,
        repository: Arc<MemoryDevices>,
        clock: Arc<FixedClock>,
        keys: Arc<MemoryHubKeys>,
        admin: Caller,
    }

    fn setup() -> Setup {
        let repository = Arc::new(MemoryDevices::default());
        let clock = Arc::new(FixedClock::new());
        let keys = Arc::new(MemoryHubKeys::new(PIN));
        Setup {
            agent: AgentService::new(
                repository.clone(),
                Arc::new(MemoryAccounts::default()),
                clock.clone(),
                keys.clone(),
                45,
            ),
            admin_service: DeviceService::new(
                repository.clone(),
                Arc::new(MemoryAccounts::default()),
                clock.clone(),
                keys.clone(),
            ),
            repository,
            clock,
            keys,
            admin: Caller::Account {
                id: Uuid::now_v7(),
                level: Level::Administrator,
            },
        }
    }

    fn policy() -> DevicePolicy {
        DevicePolicy {
            read_only: false,
            unavailable: Default::default(),
            fields: BTreeSet::from([FieldId::Cpu, FieldId::Hosts]),
            capabilities: BTreeSet::from([CapabilityId::HostsEntries]),
            ..Default::default()
        }
    }

    impl Setup {
        /// A device enrolled with key `key` through a token owned by someone else, so Personal
        /// fields such as `router.hosts` start unshared.
        async fn device(&self, key: u8, approve: bool) -> Device {
            let (token, _): (Token, _) = self
                .admin_service
                .create_token(
                    &self.admin,
                    NewToken {
                        name: Some("Router".to_owned()),
                        platform: Some(Platform::OpenWrt),
                        owner: Some(Uuid::now_v7()),
                        ..NewToken::default()
                    },
                )
                .await
                .expect("token");
            let device = self
                .admin_service
                .enroll(Enroll {
                    message: headquarter_protocol::Enroll {
                        token: token.id,
                        secret: token.secret,
                        platform: Platform::OpenWrt,
                        hostname: "OpenWrt".to_owned(),
                        agent: "0.1.0".to_owned(),
                        supported: BTreeSet::from([CapabilityId::HostsEntries]),
                        policy: policy(),
                        sent: 0,
                    },
                    key: KeyHash([key; 32]),
                    address: Some("192.168.1.2".to_owned()),
                })
                .await
                .expect("enrolled");
            if approve {
                self.admin_service
                    .approve(&self.admin, device.id)
                    .await
                    .expect("approved")
            } else {
                device
            }
        }

        async fn login(&self, key: u8) -> DomainResult<Option<Device>> {
            self.agent
                .authenticate(KeyHash([key; 32]), Some("192.168.1.2".to_owned()), None)
                .await
        }

        fn actions(&self) -> Vec<&'static str> {
            self.repository
                .audit()
                .iter()
                .map(|entry| entry.action.id())
                .collect()
        }
    }

    fn report(fields: &[FieldId]) -> Report {
        Report {
            samples: vec![Sample {
                time: 1,
                values: fields
                    .iter()
                    .map(|field| {
                        let value = match field {
                            FieldId::Hosts => Value::Records(vec![BTreeMap::from([(
                                "name".to_owned(),
                                "nas".to_owned(),
                            )])]),
                            _ => Value::Number(12.0),
                        };
                        (*field, value)
                    })
                    .collect(),
            }],
            sent: 2,
        }
    }

    #[tokio::test]
    async fn knows_devices_by_key_and_records_each_request() {
        let setup = setup();
        assert_eq!(setup.login(9).await.expect("lookup"), None);
        let device = setup.device(1, true).await;
        setup.clock.advance(SignedDuration::from_secs(30));
        let seen = setup
            .agent
            .authenticate(KeyHash([1; 32]), Some("10.0.0.2".to_owned()), Some(1))
            .await
            .expect("lookup")
            .expect("known");
        assert_eq!(seen.id, device.id);
        let stored = setup.repository.device(device.id);
        assert_eq!(stored.last_seen_at, setup.clock.now());
        assert_eq!(stored.address.as_deref(), Some("10.0.0.2"));
        assert_eq!(stored.settings_seen, 1);
        // Recording a request leaves the revision alone.
        assert_eq!(stored.revision, device.revision);
    }

    #[tokio::test]
    async fn refuses_rejected_and_revoked_devices_at_once() {
        let setup = setup();
        let rejected = setup.device(1, false).await;
        setup
            .admin_service
            .reject(&setup.admin, rejected.id)
            .await
            .expect("rejected");
        let revoked = setup.device(2, true).await;
        setup
            .admin_service
            .revoke(&setup.admin, revoked.id)
            .await
            .expect("revoked");
        for key in [1, 2] {
            assert_eq!(
                setup.login(key).await.expect_err("refused").code(),
                "FORBIDDEN"
            );
        }
        assert!(
            setup
                .agent
                .reload(revoked.id, KeyHash([2; 32]))
                .await
                .is_err()
        );
        assert!(
            setup
                .agent
                .reload(Uuid::now_v7(), KeyHash([2; 32]))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_pending_device_may_only_poll() {
        let setup = setup();
        let device = setup.device(1, false).await;
        let (answer, ready) = setup.agent.answer(&device, 1).await.expect("answer");
        assert_eq!(answer.state, headquarter_protocol::State::Pending);
        assert!(!ready);
        assert_eq!(setup.agent.settings(&device).pins, [PIN]);
        let refused = setup.agent.report(&device, report(&[FieldId::Cpu]));
        assert_eq!(refused.expect_err("pending").code(), "FORBIDDEN");
        assert!(
            setup
                .agent
                .results(
                    &device,
                    Results {
                        results: vec![],
                        sent: 0
                    }
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn answers_at_once_when_settings_changed() {
        let setup = setup();
        let device = setup.device(1, true).await;
        let enrolled = setup.agent.enrolled(&device).expect("enrolled");
        assert_eq!(enrolled.settings.version, 1);
        assert_eq!(enrolled.settings.wait, 45);
        assert!(!setup.agent.answer(&device, 1).await.expect("answer").1);
        assert!(setup.agent.answer(&device, 0).await.expect("answer").1);
    }

    #[tokio::test]
    async fn keeps_only_the_shared_fields_of_a_report() {
        let setup = setup();
        let device = setup.device(1, true).await;
        // `router.hosts` is in the device policy, but the owner has not shared it.
        let samples = setup
            .agent
            .report(&device, report(&[FieldId::Cpu, FieldId::Hosts]))
            .expect("accepted");
        assert_eq!(samples.len(), 1);
        assert_eq!(
            samples[0].values.keys().copied().collect::<Vec<_>>(),
            [FieldId::Cpu]
        );
        // A number out of range is dropped and the rest is kept.
        let mut odd = report(&[FieldId::Cpu]);
        odd.samples[0]
            .values
            .insert(FieldId::Cpu, Value::Number(1e200));
        assert!(
            setup
                .agent
                .report(&device, odd)
                .expect("accepted")
                .is_empty()
        );
        // A sample left with no shared value is dropped.
        let none = setup
            .agent
            .report(&device, report(&[FieldId::Hosts]))
            .expect("accepted");
        assert!(none.is_empty());
        // A field outside the device policy breaks the agent's own ceiling.
        let error = setup
            .agent
            .report(&device, report(&[FieldId::Memory]))
            .expect_err("refused");
        assert_eq!(error.code(), "VALIDATION_ERROR");
        // A value of the wrong kind is refused too.
        let mut wrong = report(&[FieldId::Cpu]);
        wrong.samples[0]
            .values
            .insert(FieldId::Cpu, Value::Text("high".to_owned()));
        assert!(setup.agent.report(&device, wrong).is_err());
    }

    #[tokio::test]
    async fn validates_results() {
        let setup = setup();
        let device = setup.device(1, true).await;
        let results = |reason: &str| Results {
            results: vec![CommandResult {
                id: Uuid::now_v7(),
                outcome: Outcome::Failed {
                    reason: reason.to_owned(),
                },
            }],
            sent: 0,
        };
        // A result for a command the hub never sent is skipped.
        assert_eq!(
            setup
                .agent
                .results(&device, results("disk full"))
                .await
                .expect("valid"),
            1
        );
        assert!(setup.agent.results(&device, results("")).await.is_err());
    }

    #[tokio::test]
    async fn stores_changed_capabilities() {
        let setup = setup();
        let device = setup.device(1, true).await;
        let message = |agent: &str, policy: DevicePolicy| Capabilities {
            agent: agent.to_owned(),
            supported: BTreeSet::from([CapabilityId::HostsEntries]),
            policy,
            background: None,
            sent: 0,
        };
        setup
            .agent
            .capabilities(device.clone(), message("0.1.0", policy()))
            .await
            .expect("unchanged");
        assert_eq!(setup.repository.device(device.id).revision, device.revision);
        let read_only = DevicePolicy {
            read_only: true,
            unavailable: Default::default(),
            capabilities: BTreeSet::new(),
            ..policy()
        };
        setup
            .agent
            .capabilities(device.clone(), message("0.2.0", read_only.clone()))
            .await
            .expect("stored");
        let stored = setup.repository.device(device.id);
        assert_eq!(stored.agent, "0.2.0");
        assert_eq!(stored.device_policy, read_only);
        let mut invalid = policy();
        invalid.fields.insert(FieldId::Containers);
        let error = setup
            .agent
            .capabilities(stored, message("0.2.0", invalid))
            .await
            .expect_err("not on OpenWrt");
        assert_eq!(error.code(), "VALIDATION_ERROR");
    }

    #[tokio::test]
    async fn rotates_the_device_key() {
        let setup = setup();
        let device = setup.device(1, true).await;
        let rotate = |key: u8| Rotate {
            key: KeyHash([key; 32]),
            sent: 0,
        };
        let error = setup
            .agent
            .rotate(device.clone(), rotate(2))
            .await
            .expect_err("not requested");
        assert_eq!(error.code(), "ROTATION_NOT_REQUESTED");

        let other = setup.device(3, true).await;
        let device = setup
            .admin_service
            .rotate_key(&setup.admin, device.id)
            .await
            .expect("requested");
        assert!(
            setup
                .agent
                .answer(&device, 1)
                .await
                .expect("answer")
                .0
                .rotate
        );
        let known = setup
            .agent
            .rotate(device.clone(), rotate(other.key.0[0]))
            .await;
        assert_eq!(known.expect_err("known").code(), "KEY_KNOWN");
        assert!(setup.agent.rotate(device.clone(), rotate(1)).await.is_err());
        setup
            .agent
            .rotate(device.clone(), rotate(2))
            .await
            .expect("announced");
        let announced = setup.repository.device(device.id);
        setup
            .agent
            .rotate(announced.clone(), rotate(2))
            .await
            .expect("the same key again");
        let replaced = setup.agent.rotate(announced.clone(), rotate(4)).await;
        assert_eq!(replaced.expect_err("announced").code(), "KEY_ANNOUNCED");
        assert!(
            !setup
                .agent
                .answer(&announced, 1)
                .await
                .expect("answer")
                .0
                .rotate
        );

        // The old key still works until the agent uses the new one.
        assert!(setup.login(1).await.expect("old key").is_some());
        let switched = setup.login(2).await.expect("new key").expect("known");
        assert_eq!(switched.key, KeyHash([2; 32]));
        assert_eq!(switched.rotation_requested_at, None);
        assert_eq!(setup.login(1).await.expect("old key"), None);
        assert!(setup.repository.retired(KeyHash([1; 32])));
        assert!(
            setup
                .actions()
                .ends_with(&["device.key-announced", "device.key-rotated"])
        );
    }

    #[tokio::test]
    async fn marks_a_key_conflict_once() {
        let setup = setup();
        let device = setup.device(1, true).await;
        setup
            .agent
            .conflict(device.clone(), ["10.0.0.2", "10.0.0.3"])
            .await
            .expect("marked");
        let marked = setup.repository.device(device.id);
        assert_eq!(marked.key_conflict_at, Some(setup.clock.now()));
        assert_eq!(marked.state, DeviceState::Active);
        setup
            .agent
            .conflict(marked, ["10.0.0.3", "10.0.0.2"])
            .await
            .expect("already marked");
        let conflicts = setup
            .actions()
            .into_iter()
            .filter(|action| *action == "device.key-conflict")
            .count();
        assert_eq!(conflicts, 1);
    }

    #[tokio::test]
    async fn a_conflicting_key_cannot_rotate() {
        let setup = setup();
        let device = setup.device(1, true).await;
        let device = setup
            .admin_service
            .rotate_key(&setup.admin, device.id)
            .await
            .expect("requested");
        // A conflict marked after the request: no announcement is taken.
        setup
            .agent
            .conflict(device.clone(), ["10.0.0.2", "10.0.0.3"])
            .await
            .expect("marked");
        let marked = setup.repository.device(device.id);
        let rotate = Rotate {
            key: KeyHash([2; 32]),
            sent: 0,
        };
        let refused = setup.agent.rotate(marked.clone(), rotate).await;
        assert_eq!(refused.expect_err("conflict").code(), "KEY_CONFLICT");
        let requested = setup
            .admin_service
            .rotate_key(&setup.admin, device.id)
            .await;
        assert_eq!(requested.expect_err("conflict").code(), "KEY_CONFLICT");
    }

    #[tokio::test]
    async fn promotion_keeps_a_key_conflict() {
        let setup = setup();
        let device = setup.device(1, true).await;
        let device = setup
            .admin_service
            .rotate_key(&setup.admin, device.id)
            .await
            .expect("requested");
        let rotate = Rotate {
            key: KeyHash([2; 32]),
            sent: 0,
        };
        setup
            .agent
            .rotate(device.clone(), rotate)
            .await
            .expect("announced");
        let announced = setup.repository.device(device.id);
        setup
            .agent
            .conflict(announced, ["10.0.0.2", "10.0.0.3"])
            .await
            .expect("marked");
        let switched = setup.login(2).await.expect("new key").expect("known");
        assert_eq!(switched.key, KeyHash([2; 32]));
        assert!(switched.key_conflict_at.is_some());
    }

    #[tokio::test]
    async fn a_replacement_leaves_nothing_of_the_old_device() {
        let setup = setup();
        let original = setup.device(1, true).await;
        setup
            .admin_service
            .rotate_key(&setup.admin, original.id)
            .await
            .expect("requested");
        let device = setup.login(1).await.expect("known").expect("device");
        setup
            .agent
            .rotate(
                device,
                Rotate {
                    key: KeyHash([2; 32]),
                    sent: 0,
                },
            )
            .await
            .expect("announced");
        let device = setup.repository.get(original.id).await.expect("stored");
        setup
            .agent
            .conflict(device.expect("device"), ["10.0.0.1", "10.0.0.2"])
            .await
            .expect("marked");

        let (token, _) = setup
            .admin_service
            .create_token(
                &setup.admin,
                NewToken {
                    replaces: Some(original.id),
                    ..NewToken::default()
                },
            )
            .await
            .expect("token");
        let pending = setup
            .admin_service
            .enroll(Enroll {
                message: headquarter_protocol::Enroll {
                    token: token.id,
                    secret: token.secret,
                    platform: Platform::OpenWrt,
                    hostname: "router".to_owned(),
                    agent: "0.1.0".to_owned(),
                    supported: [CapabilityId::HostsEntries].into(),
                    policy: policy(),
                    sent: 0,
                },
                key: KeyHash([3; 32]),
                address: None,
            })
            .await
            .expect("enrolled");
        let replaced = setup
            .admin_service
            .approve(&setup.admin, pending.id)
            .await
            .expect("approved");
        assert_eq!(replaced.next_key, None);
        assert_eq!(replaced.rotation_requested_at, None);
        assert_eq!(replaced.key_conflict_at, None);
        assert!(replaced.settings_seen == 0 || replaced.settings > original.settings);

        for old in [1, 2] {
            assert!(setup.login(old).await.expect("no error").is_none());
        }
        assert!(
            setup
                .agent
                .reload(original.id, KeyHash([1; 32]))
                .await
                .is_err()
        );
        // The fresh installation goes on and can change its key.
        setup.login(3).await.expect("known").expect("device");
        setup
            .admin_service
            .rotate_key(&setup.admin, original.id)
            .await
            .expect("can rotate");
    }

    #[tokio::test]
    async fn sends_both_pins_during_a_hub_rotation() {
        let setup = setup();
        let device = setup.device(1, true).await;
        setup
            .admin_service
            .start_hub_rotation(&setup.admin)
            .await
            .expect("started");
        let next = setup.keys.pins().next.expect("next");
        let device = setup.repository.device(device.id);
        assert_eq!(device.settings, 2);
        assert_eq!(setup.agent.settings(&device).pins, [PIN, next]);
        assert!(setup.agent.answer(&device, 1).await.expect("answer").1);
    }

    #[test]
    fn keeps_the_history_of_a_field_that_is_only_unavailable() {
        let old = DevicePolicy {
            fields: BTreeSet::from([FieldId::Cpu, FieldId::Disk, FieldId::Journal]),
            ..DevicePolicy::default()
        };
        let new = DevicePolicy {
            fields: BTreeSet::from([FieldId::Cpu]),
            unavailable: BTreeSet::from([FieldId::Disk]),
            ..DevicePolicy::default()
        };
        let gone = no_longer_allowed(&old, &new);
        assert_eq!(gone.fields, BTreeSet::from([FieldId::Journal]));
        assert_eq!(gone.logs, BTreeSet::from([LogKey::Source(Source::Journal)]));
        assert!(no_longer_allowed(&new, &new).is_empty());
    }
}
