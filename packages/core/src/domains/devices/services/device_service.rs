//! Enrollment and device administration use cases (ADR-009, ADR-010).
//!
//! Administrators create tokens; approve, reject, revoke, rename, reassign and delete devices;
//! ask a device for a new key; and rotate the hub's device listener key.
//! Users see the devices they own; managers see every device without its details. The route
//! guards check the same levels; the service checks them again, so no caller depends on wiring.

mod firewall;

use std::sync::Arc;

use crate::shared::time::rfc3339;
use headquarter_protocol::limits::DEFAULT_INTERVAL;
use headquarter_protocol::{KeyHash, Platform, Secret, Token, TokenId};
use jiff::Timestamp;
use serde_json::json;
use uuid::Uuid;

use crate::domains::commands::withdraw;
use crate::domains::devices::entities::{
    Audit, AuditAction, Device, DeviceState, EnrollmentToken, Expiry, Forget, LogSettings,
    default_history, default_policy, hash, name,
};
use crate::domains::devices::repositories::{
    ActivityQuery, DeviceQuery, DeviceRepository, Enrollment,
};
use crate::ports::accounts::Accounts;
use crate::ports::clock::Clock;
use crate::ports::hub_keys::{HubKeys, Pins};
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level, PaginatedResult, PaginationOptions};

/// Input of [`DeviceService::create_token`]. Without `replaces`, `name` and `platform` are
/// required and the rest default to the caller as owner, not Read Only, approval required. A
/// replacement token takes the name, type, owner and Read Only of the device it replaces and
/// always needs approval, so it accepts none of them.
#[derive(Clone, Debug, Default)]
pub struct NewToken {
    pub name: Option<String>,
    pub platform: Option<Platform>,
    pub owner: Option<Uuid>,
    pub expiry: Expiry,
    pub read_only: Option<bool>,
    pub require_approval: Option<bool>,
    pub replaces: Option<Uuid>,
}

/// Input of [`DeviceService::enroll`]: the agent's Enroll message, with the key hash and address
/// from its TLS connection.
#[derive(Clone, Debug)]
pub struct Enroll {
    pub message: headquarter_protocol::Enroll,
    pub key: KeyHash,
    pub address: Option<String>,
}

/// The hub's device listener keys and the devices that have not fetched the latest pins.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HubKey {
    pub pins: Pins,
    /// Pending and active devices whose agent has not fetched its latest settings. During a
    /// rotation these have not stored the next pin yet.
    pub behind: Vec<Uuid>,
    /// Whether the agents were told about the next key; `false` when starting the rotation
    /// stopped half way. `true` without a rotation.
    pub announced: bool,
}

/// Input of [`DeviceService::update`]; `None` keeps a value.
#[derive(Clone, Debug, Default)]
pub struct DeviceUpdate {
    pub name: Option<String>,
    pub owner: Option<Uuid>,
    /// Read Only on the hub. Clearing it lets commands through only once the device's own
    /// configuration allows them too (ADR-010).
    pub read_only: Option<bool>,
}

/// Input of [`DeviceService::activity`]: filters of the Activity log.
#[derive(Clone, Debug, Default)]
pub struct ActivityFilter {
    pub device: Option<Uuid>,
    pub actor: Option<Uuid>,
    pub actions: Vec<AuditAction>,
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
}

#[derive(Clone)]
pub struct DeviceService {
    devices: Arc<dyn DeviceRepository>,
    accounts: Arc<dyn Accounts>,
    clock: Arc<dyn Clock>,
    /// The hub's device listener keys; every token carries the current pin.
    keys: Arc<dyn HubKeys>,
}

impl DeviceService {
    pub fn new(
        devices: Arc<dyn DeviceRepository>,
        accounts: Arc<dyn Accounts>,
        clock: Arc<dyn Clock>,
        keys: Arc<dyn HubKeys>,
    ) -> Self {
        Self {
            devices,
            accounts,
            clock,
            keys,
        }
    }

    /// Creates a token. The returned [`Token`] holds the secret, which is shown once and never
    /// stored.
    pub async fn create_token(
        &self,
        caller: &Caller,
        input: NewToken,
    ) -> DomainResult<(Token, EnrollmentToken)> {
        let actor = administrator(caller)?;
        let now = self.clock.now();
        let (name, platform, owner, read_only) = match input.replaces {
            Some(target) => {
                if input.name.is_some()
                    || input.platform.is_some()
                    || input.owner.is_some()
                    || input.read_only.is_some()
                    || input.require_approval == Some(false)
                {
                    return Err(DomainError::validation(
                        "A replacement token takes the name, type, owner and Read Only setting of \
                         the device it replaces, and always needs approval.",
                    )
                    .with_field("replaces"));
                }
                let target = self.find(target).await?;
                if !replaceable(target.state) {
                    return Err(DomainError::business_rule(
                        "Only an active or revoked device can be replaced.",
                        "DEVICE_STATE",
                    )
                    .with_context("state", target.state.id()));
                }
                (
                    target.name,
                    target.platform,
                    target.owner.unwrap_or(actor),
                    target.read_only,
                )
            }
            None => (
                name(input.name.as_deref().unwrap_or_default())?,
                input.platform.ok_or_else(|| {
                    DomainError::validation("Choose the device type.").with_field("platform")
                })?,
                input.owner.unwrap_or(actor),
                input.read_only.unwrap_or(false),
            ),
        };
        let token = Token {
            id: TokenId(random()?),
            secret: Secret(random()?),
            pin: self.keys.pins().current,
        };
        let record = EnrollmentToken {
            id: token.id,
            secret_hash: hash(&token.secret),
            name,
            platform,
            owner,
            read_only,
            require_approval: input.replaces.is_some() || input.require_approval.unwrap_or(true),
            replaces: input.replaces,
            created_by: actor,
            created_at: now,
            expires_at: now + input.expiry.duration(),
            used_at: None,
        };
        let audit = Audit::new(
            now,
            Some(actor),
            record.replaces,
            AuditAction::TokenCreated,
            json!({
                "token": record.id.to_string(),
                "name": record.name,
                "platform": record.platform.id(),
                "owner": record.owner,
                "readOnly": record.read_only,
                "requireApproval": record.require_approval,
                "expiresAt": rfc3339(record.expires_at),
            }),
        );
        self.devices.insert_token(&record, &audit).await?;
        Ok((token, record))
    }

    /// Unused tokens that have not expired, newest first.
    pub async fn tokens(&self, caller: &Caller) -> DomainResult<Vec<EnrollmentToken>> {
        administrator(caller)?;
        self.devices.open_tokens(self.clock.now()).await
    }

    /// Deletes a token so it can no longer enroll a device.
    pub async fn cancel_token(&self, caller: &Caller, id: &str) -> DomainResult<()> {
        let actor = administrator(caller)?;
        let missing = || DomainError::not_found("Enrollment token", id);
        let token = id.parse::<TokenId>().map_err(|_| missing())?;
        let audit = Audit::new(
            self.clock.now(),
            Some(actor),
            None,
            AuditAction::TokenCancelled,
            json!({ "token": id }),
        );
        if self.devices.delete_token(token, &audit).await? {
            Ok(())
        } else {
            Err(missing())
        }
    }

    /// Deletes expired tokens; for the hourly cleanup.
    pub async fn purge(&self) -> DomainResult<u64> {
        self.devices.purge_tokens(self.clock.now()).await
    }

    /// Redeems a token for a device key (ADR-009, "Enrollment Flow"). The secret is checked before
    /// anything else about the token is revealed.
    pub async fn enroll(&self, input: Enroll) -> DomainResult<Device> {
        let now = self.clock.now();
        let Enroll {
            message,
            key,
            address,
        } = input;
        message
            .validate()
            .map_err(|error| DomainError::validation(error.to_string()))?;
        let invalid = || DomainError::forbidden("The enrollment token is not valid.");
        let token = self
            .devices
            .token(message.token)
            .await?
            .ok_or_else(invalid)?;
        if !token.matches(&message.secret) {
            return Err(invalid());
        }
        if token.used_at.is_some() {
            return Err(used());
        }
        if token.expired(now) {
            return Err(DomainError::business_rule(
                "The enrollment token has expired. Ask an administrator for a new one.",
                "TOKEN_EXPIRED",
            ));
        }
        if token.platform != message.platform {
            return Err(DomainError::validation(format!(
                "The token is for a {} device, but this agent runs on {}.",
                token.platform, message.platform
            ))
            .with_field("platform"));
        }
        // A token without approval counts only while its maker is still an administrator.
        let approval =
            token.require_approval || !self.accounts.is_administrator(token.created_by).await?;
        let state = if approval {
            DeviceState::Pending
        } else {
            DeviceState::Active
        };
        let device = Device {
            id: Uuid::now_v7(),
            name: token.name,
            platform: token.platform,
            state,
            owner: Some(token.owner),
            read_only: token.read_only,
            replaces: token.replaces,
            key,
            hostname: message.hostname,
            agent: message.agent,
            address,
            supported: message.supported,
            device_policy: message.policy,
            background: None,
            owner_policy: default_policy(token.platform, token.created_by == token.owner),
            ask: false,
            interval: DEFAULT_INTERVAL,
            history: default_history(token.platform),
            logs: LogSettings::default(),
            settings: 1,
            settings_seen: 0,
            next_key: None,
            rotation_requested_at: None,
            key_conflict_at: None,
            created_at: now,
            updated_at: now,
            last_seen_at: now,
            approved_at: (state == DeviceState::Active).then_some(now),
            archived_at: None,
            revision: 1,
        };
        let audit = Audit::new(
            now,
            None,
            Some(device.id),
            AuditAction::DeviceEnrolled,
            json!({
                "token": token.id.to_string(),
                "createdBy": token.created_by,
                "state": state.id(),
                "fingerprint": device.key.fingerprint(),
                "hostname": device.hostname,
                "address": device.address,
            }),
        );
        match self.devices.enroll(&device, token.id, &audit).await? {
            Enrollment::Enrolled => Ok(device),
            Enrollment::TokenUsed => Err(used()),
            Enrollment::KeyKnown => Err(DomainError::business_rule(
                "This device key is already known. Enroll with a new key.",
                "KEY_KNOWN",
            )),
        }
    }

    pub async fn list(
        &self,
        caller: &Caller,
        archived: bool,
        page: PaginationOptions,
    ) -> DomainResult<PaginatedResult<Device>> {
        let owner = if caller.reaches(Level::Manager) {
            None
        } else {
            Some(caller.id().ok_or_else(signed_out)?)
        };
        self.devices
            .list(DeviceQuery {
                owner,
                archived,
                page,
            })
            .await
    }

    /// A device the caller may see; others answer as not found, so ids reveal nothing.
    pub async fn get(&self, caller: &Caller, id: Uuid) -> DomainResult<Device> {
        let device = self.find(id).await?;
        if device.visible_to(caller) {
            Ok(device)
        } else {
            Err(missing(id))
        }
    }

    /// Approves a pending device. A replacement enrollment hands its key to the device it
    /// replaces, active or revoked, which keeps its history. Nothing of the old installation
    /// stays: its keys are retired and its rotation and key conflict are cleared.
    pub async fn approve(&self, caller: &Caller, id: Uuid) -> DomainResult<Device> {
        let actor = administrator(caller)?;
        let now = self.clock.now();
        let pending = self.find(id).await?;
        let Some(target) = pending.replaces else {
            let device = pending.approve(now)?;
            let audit = self.audit(
                actor,
                &device,
                AuditAction::DeviceApproved,
                json!({
                    "fingerprint": device.key.fingerprint(),
                }),
            );
            return self.store(device, &[audit]).await;
        };
        // Checks the state of the pending enrollment.
        pending.clone().approve(now)?;
        let target = self.find(target).await?;
        if !replaceable(target.state) {
            return Err(DomainError::business_rule(
                "The device this enrollment replaces cannot be replaced. Reject the enrollment.",
                "DEVICE_STATE",
            )
            .with_context("state", target.state.id()));
        }
        let previous = target.key;
        let device = Device {
            state: DeviceState::Active,
            archived_at: None,
            key: pending.key,
            next_key: None,
            rotation_requested_at: None,
            // A mark the new key earned while it was pending stays.
            key_conflict_at: pending.key_conflict_at,
            hostname: pending.hostname.clone(),
            agent: pending.agent.clone(),
            address: pending.address.clone(),
            last_seen_at: pending.last_seen_at,
            ..target.changed(now)
        };
        let audit = self.audit(
            actor,
            &device,
            AuditAction::DeviceReplaced,
            json!({
                "enrollment": pending.id,
                "fingerprint": device.key.fingerprint(),
                "previousFingerprint": previous.fingerprint(),
            }),
        );
        if self.devices.replace(&pending, &device, &audit).await? {
            Ok(device)
        } else {
            Err(changed())
        }
    }

    pub async fn reject(&self, caller: &Caller, id: Uuid) -> DomainResult<Device> {
        let actor = administrator(caller)?;
        let device = self.find(id).await?.reject(self.clock.now())?;
        let audit = self.audit(
            actor,
            &device,
            AuditAction::DeviceRejected,
            json!({
                "fingerprint": device.key.fingerprint(),
            }),
        );
        self.store(device, &[audit]).await
    }

    /// Revokes an active device: its key is refused from the next request on (#26).
    pub async fn revoke(&self, caller: &Caller, id: Uuid) -> DomainResult<Device> {
        let actor = administrator(caller)?;
        let device = self.find(id).await?.revoke(self.clock.now())?;
        let audit = self.audit(
            actor,
            &device,
            AuditAction::DeviceRevoked,
            json!({
                "fingerprint": device.key.fingerprint(),
            }),
        );
        self.store(device, &[audit]).await
    }

    /// The Activity log, newest first (ADR-010, "Audit"): administrators see every entry; others
    /// see entries written during their ownership of devices that still exist.
    pub async fn activity(
        &self,
        caller: &Caller,
        filter: ActivityFilter,
        page: PaginationOptions,
    ) -> DomainResult<PaginatedResult<Audit>> {
        let owner = if caller.reaches(Level::Administrator) {
            None
        } else {
            Some(caller.id().ok_or_else(signed_out)?)
        };
        if let (Some(from), Some(to)) = (filter.from, filter.to)
            && from >= to
        {
            return Err(DomainError::validation("`from` must be before `to`.").with_field("from"));
        }
        self.devices
            .activity(ActivityQuery {
                owner,
                device: filter.device,
                actor: filter.actor,
                actions: filter.actions,
                from: filter.from,
                to: filter.to,
                page,
            })
            .await
    }

    /// Renames a device, assigns its owner or sets Read Only on the hub.
    pub async fn update(
        &self,
        caller: &Caller,
        id: Uuid,
        changes: DeviceUpdate,
    ) -> DomainResult<Device> {
        let actor = administrator(caller)?;
        let mut device = self.find(id).await?;
        let mut audits = Vec::new();
        if let Some(value) = changes.name {
            let value = name(&value)?;
            if value != device.name {
                audits.push(self.audit(
                    actor,
                    &device,
                    AuditAction::DeviceRenamed,
                    json!({
                        "from": device.name,
                        "to": value,
                    }),
                ));
                device.name = value;
            }
        }
        let mut forget = None;
        if let Some(owner) = changes.owner
            && device.owner != Some(owner)
        {
            audits.push(self.audit(
                actor,
                &device,
                AuditAction::OwnerChanged,
                json!({
                    "from": device.owner,
                    "to": owner,
                }),
            ));
            // Assigning an owner does not grant consent to share Personal fields (ADR-010).
            let next = Device {
                owner: Some(owner),
                ..device.clone().reset_sharing(false)
            };
            forget = Some(device.forget(&next));
            device = next;
        }
        if let Some(read_only) = changes.read_only
            && read_only != device.read_only
        {
            audits.push(self.audit(
                actor,
                &device,
                AuditAction::ReadOnlyChanged,
                json!({
                    "from": device.read_only,
                    "to": read_only,
                }),
            ));
            device.read_only = read_only;
            // The agent learns it with its next settings, which leave out every capability.
            forget.get_or_insert_with(Forget::default);
        }
        if audits.is_empty() {
            return Ok(device);
        }
        let device = device.changed(self.clock.now());
        let Some(forget) = forget else {
            return self.store(device, &audits).await;
        };
        if !self.devices.share(&device, &forget, &audits).await? {
            return Err(changed());
        }
        let stored = self.find(device.id).await?;
        withdraw(self.devices.as_ref(), &stored, self.clock.now()).await?;
        Ok(stored)
    }

    /// Deletes a rejected or revoked device and everything stored for it except its audit
    /// entries. Its key can never enroll again.
    pub async fn delete(&self, caller: &Caller, id: Uuid) -> DomainResult<()> {
        let actor = administrator(caller)?;
        let device = self.find(id).await?;
        if !device.state.archived() {
            return Err(DomainError::business_rule(
                "Revoke or reject the device before deleting it.",
                "DEVICE_STATE",
            )
            .with_context("state", device.state.id()));
        }
        let audit = self.audit(
            actor,
            &device,
            AuditAction::DeviceDeleted,
            json!({
                "name": device.name,
                "fingerprint": device.key.fingerprint(),
            }),
        );
        if self.devices.delete(&device, &audit).await? {
            Ok(())
        } else {
            Err(changed())
        }
    }

    /// Asks an active device for a new key on its next poll (ADR-009, "Device Key Rotation").
    pub async fn rotate_key(&self, caller: &Caller, id: Uuid) -> DomainResult<Device> {
        let actor = administrator(caller)?;
        let device = self.find(id).await?.request_rotation(self.clock.now())?;
        let audit = self.audit(
            actor,
            &device,
            AuditAction::KeyRotationRequested,
            json!({
                "fingerprint": device.key.fingerprint(),
            }),
        );
        self.store(device, &[audit]).await
    }

    pub async fn hub_key(&self, caller: &Caller) -> DomainResult<HubKey> {
        administrator(caller)?;
        let pins = self.keys.pins();
        Ok(HubKey {
            announced: match pins.next {
                Some(next) => self.announced(next).await?,
                None => true,
            },
            pins,
            behind: self.devices.behind().await?,
        })
    }

    /// Generates the hub's next device listener key; agents learn its pin with their settings
    /// (ADR-009, "Hub Key Rotation").
    pub async fn start_hub_rotation(&self, caller: &Caller) -> DomainResult<HubKey> {
        let actor = administrator(caller)?;
        // A start that stopped before the agents were told goes on with the same key.
        let next = match self.keys.pins().next {
            Some(next) if !self.announced(next).await? => next,
            Some(_) => return Err(rotation_state("A hub key rotation is already in progress.")),
            None => self
                .keys
                .start()
                .map_err(|error| DomainError::internal("devices.hub-key.start.failed", error))?,
        };
        self.hub_changed(
            actor,
            AuditAction::HubRotationStarted,
            json!({ "next": next.fingerprint() }),
        )
        .await?;
        self.hub_key(caller).await
    }

    /// Switches the device listener to the next key. Agents that have not stored its pin must
    /// enroll again. Starting and completing at once is the emergency rotation.
    pub async fn complete_hub_rotation(&self, caller: &Caller) -> DomainResult<HubKey> {
        let actor = administrator(caller)?;
        let Some(next) = self.keys.pins().next else {
            return Err(rotation_state("No hub key rotation is in progress."));
        };
        if !self.announced(next).await? {
            return Err(rotation_state(
                "The start of this rotation did not finish. Start it again first.",
            ));
        }
        let behind = self.devices.behind().await?.len();
        self.keys
            .complete()
            .map_err(|error| DomainError::internal("devices.hub-key.complete.failed", error))?;
        self.hub_changed(
            actor,
            AuditAction::HubRotationCompleted,
            json!({ "current": next.fingerprint(), "behind": behind }),
        )
        .await?;
        self.hub_key(caller).await
    }

    pub async fn cancel_hub_rotation(&self, caller: &Caller) -> DomainResult<HubKey> {
        let actor = administrator(caller)?;
        let Some(next) = self.keys.pins().next else {
            return Err(rotation_state("No hub key rotation is in progress."));
        };
        self.keys
            .cancel()
            .map_err(|error| DomainError::internal("devices.hub-key.cancel.failed", error))?;
        self.hub_changed(
            actor,
            AuditAction::HubRotationCancelled,
            json!({ "next": next.fingerprint() }),
        )
        .await?;
        self.hub_key(caller).await
    }

    /// Records a change of the hub keys and moves every device's settings version on, so each
    /// agent fetches the new pins.
    async fn hub_changed(
        &self,
        actor: Uuid,
        action: AuditAction,
        details: serde_json::Value,
    ) -> DomainResult<()> {
        let audit = Audit::new(self.clock.now(), Some(actor), None, action, details);
        self.devices.bump_settings(&audit).await
    }

    /// Whether the agents were told about `next`: the entry of the start is written in the same
    /// step that moves their settings on.
    async fn announced(&self, next: KeyHash) -> DomainResult<bool> {
        let entries = self
            .devices
            .activity(ActivityQuery {
                actions: vec![AuditAction::HubRotationStarted],
                owner: None,
                device: None,
                actor: None,
                from: None,
                to: None,
                page: PaginationOptions {
                    limit: 1,
                    offset: 0,
                },
            })
            .await?;
        let fingerprint = next.fingerprint();
        Ok(entries
            .items
            .first()
            .is_some_and(|entry| entry.details["next"] == fingerprint.as_str()))
    }

    async fn find(&self, id: Uuid) -> DomainResult<Device> {
        self.devices.get(id).await?.ok_or_else(|| missing(id))
    }

    /// Stores `device` and cancels the waiting commands it no longer permits.
    async fn store(&self, device: Device, audits: &[Audit]) -> DomainResult<Device> {
        if !self.devices.update(&device, audits).await? {
            return Err(changed());
        }
        withdraw(self.devices.as_ref(), &device, self.clock.now()).await?;
        Ok(device)
    }

    fn audit(
        &self,
        actor: Uuid,
        device: &Device,
        action: AuditAction,
        details: serde_json::Value,
    ) -> Audit {
        Audit::new(
            self.clock.now(),
            Some(actor),
            Some(device.id),
            action,
            details,
        )
    }
}

/// The caller's account id when it is an administrator.
fn administrator(caller: &Caller) -> DomainResult<Uuid> {
    match caller {
        Caller::Account {
            id,
            level: Level::Administrator,
        } => Ok(*id),
        Caller::Account { .. } => Err(DomainError::forbidden(
            "Only administrators can enroll and manage devices.",
        )),
        Caller::Guest => Err(signed_out()),
    }
}

fn signed_out() -> DomainError {
    DomainError::forbidden("Sign in to see devices.")
}

fn missing(id: Uuid) -> DomainError {
    DomainError::not_found("Device", id.to_string())
}

fn used() -> DomainError {
    DomainError::business_rule(
        "The enrollment token was already used. Ask an administrator for a new one.",
        "TOKEN_USED",
    )
}

fn rotation_state(message: &str) -> DomainError {
    DomainError::business_rule(message, "HUB_ROTATION_STATE")
}

pub(crate) fn changed() -> DomainError {
    DomainError::business_rule(
        "The device changed while this request ran. Reload it and try again.",
        "DEVICE_CHANGED",
    )
}

/// Random bytes from the OS generator.
fn random<const N: usize>() -> DomainResult<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)
        .map_err(|error| DomainError::internal("devices.random.failed", error.to_string()))?;
    Ok(bytes)
}

/// Whether a replacement enrollment may take over a device's record (ADR-009, "Re-Enrollment").
fn replaceable(state: DeviceState) -> bool {
    matches!(state, DeviceState::Active | DeviceState::Revoked)
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use headquarter_protocol::{DevicePolicy, FieldId};

    use super::*;
    use crate::testing::{FixedClock, MemoryAccounts, MemoryDevices, MemoryHubKeys};

    const PIN: KeyHash = KeyHash([3; 32]);

    struct Setup {
        service: DeviceService,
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
            service: DeviceService::new(
                repository.clone(),
                Arc::new(MemoryAccounts::default()),
                clock.clone(),
                keys.clone(),
            ),
            repository,
            clock,
            keys,
            admin: account(Level::Administrator),
        }
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    fn router() -> NewToken {
        NewToken {
            name: Some("Router".to_owned()),
            platform: Some(Platform::OpenWrt),
            ..NewToken::default()
        }
    }

    fn enroll(token: &Token, key: u8) -> Enroll {
        Enroll {
            message: headquarter_protocol::Enroll {
                token: token.id,
                secret: token.secret,
                platform: Platform::OpenWrt,
                hostname: "OpenWrt".to_owned(),
                agent: "0.1.0".to_owned(),
                supported: Default::default(),
                policy: DevicePolicy {
                    read_only: false,
                    unavailable: Default::default(),
                    fields: [FieldId::Cpu].into(),
                    capabilities: Default::default(),
                    ..Default::default()
                },
                sent: 0,
            },
            key: KeyHash([key; 32]),
            address: Some("192.168.1.1".to_owned()),
        }
    }

    fn with(input: Enroll, change: impl FnOnce(&mut headquarter_protocol::Enroll)) -> Enroll {
        let mut input = input;
        change(&mut input.message);
        input
    }

    impl Setup {
        async fn token(&self, input: NewToken) -> Token {
            self.service
                .create_token(&self.admin, input)
                .await
                .expect("token")
                .0
        }

        /// An enrolled device, approved when `approve` is set.
        async fn device(&self, owner: Option<Uuid>, key: u8, approve: bool) -> Device {
            let token = self.token(NewToken { owner, ..router() }).await;
            let device = self
                .service
                .enroll(enroll(&token, key))
                .await
                .expect("enrolled");
            if approve {
                self.service
                    .approve(&self.admin, device.id)
                    .await
                    .expect("approved")
            } else {
                device
            }
        }

        fn actions(&self) -> Vec<&'static str> {
            self.repository
                .audit()
                .iter()
                .map(|entry| entry.action.id())
                .collect()
        }
    }

    #[tokio::test]
    async fn activity_keeps_each_owners_entries_after_a_transfer() {
        let setup = setup();
        let first = account(Level::User);
        let second = account(Level::User);
        let device = setup.device(first.id(), 1, true).await;
        let transfer = DeviceUpdate {
            owner: second.id(),
            ..DeviceUpdate::default()
        };
        setup
            .service
            .update(&setup.admin, device.id, transfer)
            .await
            .expect("transfer");

        let filter = ActivityFilter {
            device: Some(device.id),
            ..ActivityFilter::default()
        };
        let page = PaginationOptions::default();
        for (caller, expected) in [
            (&first, &["device.approved", "device.enrolled"][..]),
            (&second, &["device.owner-changed"][..]),
            (
                &setup.admin,
                &["device.owner-changed", "device.approved", "device.enrolled"][..],
            ),
        ] {
            let entries = setup
                .service
                .activity(caller, filter.clone(), page)
                .await
                .expect("activity");
            let actions: Vec<_> = entries
                .items
                .iter()
                .map(|entry| entry.action.id())
                .collect();
            assert_eq!(actions, expected);
        }
    }

    #[tokio::test]
    async fn only_administrators_manage_tokens_and_devices() {
        let setup = setup();
        let device = setup.device(None, 1, false).await;
        for caller in [Caller::Guest, account(Level::User), account(Level::Manager)] {
            let service = &setup.service;
            let refused = [
                service.create_token(&caller, router()).await.err(),
                service.tokens(&caller).await.err(),
                service.cancel_token(&caller, "AAAAAAAAAAAA").await.err(),
                service.approve(&caller, device.id).await.err(),
                service.reject(&caller, device.id).await.err(),
                service.revoke(&caller, device.id).await.err(),
                service
                    .update(&caller, device.id, DeviceUpdate::default())
                    .await
                    .err(),
                service.delete(&caller, device.id).await.err(),
            ];
            for error in refused {
                assert_eq!(error.expect("refused").code(), "FORBIDDEN", "{caller:?}");
            }
        }
    }

    #[tokio::test]
    async fn creates_a_token_with_the_safe_defaults() {
        let setup = setup();
        let (token, record) = setup
            .service
            .create_token(&setup.admin, router())
            .await
            .expect("token");
        assert_eq!(token.pin, PIN);
        assert_eq!(token.to_string().parse::<Token>(), Ok(token));
        assert_eq!(record.owner, setup.admin.id().expect("account"));
        assert!(record.require_approval && !record.read_only);
        assert_eq!(
            record.expires_at.duration_since(record.created_at),
            SignedDuration::from_hours(1)
        );
        assert!(record.matches(&token.secret));

        let audit = setup.repository.audit();
        assert_eq!(audit[0].action, AuditAction::TokenCreated);
        assert_eq!(audit[0].actor, setup.admin.id());
        let details = audit[0].details.to_string();
        assert!(!details.contains(&token.secret.to_string()), "{details}");
    }

    #[tokio::test]
    async fn a_token_needs_a_name_and_a_type() {
        let setup = setup();
        let missing_name = NewToken {
            name: None,
            ..router()
        };
        let missing_type = NewToken {
            platform: None,
            ..router()
        };
        let errors = [
            setup.service.create_token(&setup.admin, missing_name).await,
            setup.service.create_token(&setup.admin, missing_type).await,
        ];
        let fields: Vec<_> = errors
            .into_iter()
            .map(|result| match result.expect_err("invalid") {
                DomainError::Validation { field, .. } => field,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            fields,
            [Some("name".to_owned()), Some("platform".to_owned())]
        );
    }

    #[tokio::test]
    async fn enrolls_a_pending_device_bound_to_the_token() {
        let setup = setup();
        let owner = Uuid::now_v7();
        let token = setup
            .token(NewToken {
                owner: Some(owner),
                read_only: Some(true),
                ..router()
            })
            .await;
        let device = setup
            .service
            .enroll(enroll(&token, 1))
            .await
            .expect("enrolled");
        assert_eq!(device.state, DeviceState::Pending);
        assert_eq!(device.name, "Router");
        assert_eq!(device.owner, Some(owner));
        assert!(device.read_only);
        assert_eq!(device.approved_at, None);
        assert_eq!(device.device_policy.fields, [FieldId::Cpu].into());
        // The administrator created the token for someone else: Personal fields start off.
        assert!(device.owner_policy.fields.contains(&FieldId::Cpu));
        assert!(!device.owner_policy.fields.contains(&FieldId::Hosts));
        assert_eq!(setup.actions(), ["token.created", "device.enrolled"]);
        assert_eq!(setup.repository.audit()[1].actor, None);

        // Single use: the same token fails with a message for the administrator.
        let again = setup.service.enroll(enroll(&token, 2)).await;
        assert_eq!(again.expect_err("used").code(), "TOKEN_USED");
        // Used tokens are no longer open.
        assert!(
            setup
                .service
                .tokens(&setup.admin)
                .await
                .expect("tokens")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn enrolls_an_active_device_without_approval() {
        let setup = setup();
        let token = setup
            .token(NewToken {
                require_approval: Some(false),
                ..router()
            })
            .await;
        let device = setup
            .service
            .enroll(enroll(&token, 1))
            .await
            .expect("enrolled");
        assert_eq!(device.state, DeviceState::Active);
        assert_eq!(device.approved_at, Some(device.created_at));
    }

    #[tokio::test]
    async fn refuses_bad_tokens() {
        let setup = setup();
        let token = setup.token(router()).await;

        let wrong_secret = with(enroll(&token, 1), |message| {
            message.secret = Secret([0; 16])
        });
        let unknown = with(enroll(&token, 1), |message| message.token = TokenId([0; 9]));
        for input in [wrong_secret, unknown] {
            let error = setup.service.enroll(input).await.expect_err("refused");
            assert_eq!(error.code(), "FORBIDDEN");
        }

        let linux = with(enroll(&token, 1), |message| {
            message.platform = Platform::Linux;
            message.policy.fields.clear();
        });
        let error = setup.service.enroll(linux).await.expect_err("wrong type");
        assert_eq!(
            error.to_string(),
            "The token is for a openwrt device, but this agent runs on linux."
        );

        setup.clock.advance(SignedDuration::from_hours(1));
        let error = setup
            .service
            .enroll(enroll(&token, 1))
            .await
            .expect_err("expired");
        assert_eq!(error.code(), "TOKEN_EXPIRED");
    }

    #[tokio::test]
    async fn refuses_an_invalid_enroll_message() {
        let setup = setup();
        let token = setup.token(router()).await;
        let linux_field = with(enroll(&token, 1), |message| {
            message.policy.fields.insert(FieldId::Containers);
        });
        let error = setup
            .service
            .enroll(linux_field)
            .await
            .expect_err("invalid");
        assert_eq!(error.code(), "VALIDATION_ERROR");
        let hostname = with(enroll(&token, 1), |message| {
            message.hostname = "a\nb".to_owned()
        });
        assert!(setup.service.enroll(hostname).await.is_err());
        // The token is still unused.
        setup
            .service
            .enroll(enroll(&token, 1))
            .await
            .expect("valid");
    }

    #[tokio::test]
    async fn the_owner_shares_personal_fields_on_own_tokens() {
        let setup = setup();
        let device = setup.device(setup.admin.id(), 1, false).await;
        assert!(device.owner_policy.fields.contains(&FieldId::Hosts));
    }

    #[tokio::test]
    async fn assigning_a_device_to_yourself_starts_with_personal_fields_off() {
        let setup = setup();
        let device = setup.device(Some(Uuid::now_v7()), 1, true).await;
        let owner = setup.admin.id().expect("administrator");
        let reassigned = setup
            .service
            .update(
                &setup.admin,
                device.id,
                DeviceUpdate {
                    owner: Some(owner),
                    ..DeviceUpdate::default()
                },
            )
            .await
            .expect("reassigned");
        assert_eq!(reassigned.owner, Some(owner));
        assert!(reassigned.owner_policy.fields.contains(&FieldId::Cpu));
        assert!(!reassigned.owner_policy.fields.contains(&FieldId::Hosts));
    }

    #[tokio::test]
    async fn asks_an_active_device_for_a_new_key() {
        let setup = setup();
        let pending = setup.device(None, 1, false).await;
        let error = setup
            .service
            .rotate_key(&setup.admin, pending.id)
            .await
            .expect_err("pending");
        assert_eq!(error.code(), "DEVICE_STATE");
        let active = setup.device(None, 2, true).await;
        let device = setup
            .service
            .rotate_key(&setup.admin, active.id)
            .await
            .expect("active");
        assert!(device.rotation_due());
        assert_eq!(
            setup.actions().last(),
            Some(&"device.key-rotation-requested")
        );
        let user = account(Level::User);
        assert!(setup.service.rotate_key(&user, active.id).await.is_err());
    }

    #[tokio::test]
    async fn a_half_started_hub_rotation_cannot_finish() {
        let setup = setup();
        setup.device(None, 1, true).await;
        setup.repository.fail_bump();
        let start = setup.service.start_hub_rotation(&setup.admin).await;
        assert!(start.is_err());
        let half = setup.service.hub_key(&setup.admin).await.expect("key");
        assert!(half.pins.next.is_some() && !half.announced);
        let error = setup
            .service
            .complete_hub_rotation(&setup.admin)
            .await
            .expect_err("unfinished");
        assert_eq!(error.code(), "HUB_ROTATION_STATE");
        // Starting again tells the agents about the same key.
        let repaired = setup
            .service
            .start_hub_rotation(&setup.admin)
            .await
            .expect("repaired");
        assert!(repaired.announced);
        assert_eq!(repaired.pins, half.pins);
        setup
            .service
            .complete_hub_rotation(&setup.admin)
            .await
            .expect("completed");
    }

    #[tokio::test]
    async fn rotates_the_hub_key() {
        let setup = setup();
        let device = setup.device(None, 1, true).await;
        let error = setup
            .service
            .complete_hub_rotation(&setup.admin)
            .await
            .expect_err("not started");
        assert_eq!(error.code(), "HUB_ROTATION_STATE");

        let started = setup
            .service
            .start_hub_rotation(&setup.admin)
            .await
            .expect("started");
        let next = started.pins.next.expect("next key");
        assert_eq!(started.pins.current, PIN);
        // The settings moved on, so the device has not fetched the next pin yet.
        assert_eq!(started.behind, [device.id]);
        assert!(
            setup
                .service
                .start_hub_rotation(&setup.admin)
                .await
                .is_err()
        );
        let (token, _) = setup
            .service
            .create_token(&setup.admin, router())
            .await
            .expect("token");
        assert_eq!(
            token.pin, PIN,
            "tokens carry the current key until completion"
        );

        let completed = setup
            .service
            .complete_hub_rotation(&setup.admin)
            .await
            .expect("completed");
        assert_eq!((completed.pins.current, completed.pins.next), (next, None));
        assert_eq!(setup.keys.pins().current, next);
        assert!(setup.actions().ends_with(&[
            "hub-key.rotation-started",
            "token.created",
            "hub-key.rotation-completed"
        ]));

        setup
            .service
            .start_hub_rotation(&setup.admin)
            .await
            .expect("started again");
        let cancelled = setup
            .service
            .cancel_hub_rotation(&setup.admin)
            .await
            .expect("cancelled");
        assert_eq!((cancelled.pins.current, cancelled.pins.next), (next, None));
        let user = account(Level::Manager);
        assert!(setup.service.hub_key(&user).await.is_err());
    }

    #[tokio::test]
    async fn a_known_key_cannot_enroll_again() {
        let setup = setup();
        setup.device(None, 1, true).await;
        let token = setup.token(router()).await;
        let error = setup
            .service
            .enroll(enroll(&token, 1))
            .await
            .expect_err("known");
        assert_eq!(error.code(), "KEY_KNOWN");
        // The failed enrollment leaves the token usable with a new key.
        setup
            .service
            .enroll(enroll(&token, 2))
            .await
            .expect("new key");
    }

    #[tokio::test]
    async fn approves_rejects_and_revokes() {
        let setup = setup();
        let device = setup.device(None, 1, true).await;
        assert_eq!(device.state, DeviceState::Active);
        assert_eq!(device.revision, 2);

        let revoked = setup
            .service
            .revoke(&setup.admin, device.id)
            .await
            .expect("revoked");
        assert_eq!(revoked.state, DeviceState::Revoked);

        let pending = setup.device(None, 2, false).await;
        let rejected = setup
            .service
            .reject(&setup.admin, pending.id)
            .await
            .expect("rejected");
        assert_eq!(rejected.state, DeviceState::Rejected);

        let error = setup
            .service
            .approve(&setup.admin, rejected.id)
            .await
            .expect_err("archived");
        assert_eq!(error.code(), "DEVICE_STATE");
        assert_eq!(
            setup.actions()[2..],
            [
                "device.approved",
                "device.revoked",
                "token.created",
                "device.enrolled",
                "device.rejected",
            ]
        );
    }

    #[tokio::test]
    async fn a_replacement_takes_over_the_device_record() {
        let setup = setup();
        let owner = Uuid::now_v7();
        let original = setup.device(Some(owner), 1, true).await;
        let token = setup
            .token(NewToken {
                replaces: Some(original.id),
                ..NewToken::default()
            })
            .await;
        let pending = setup
            .service
            .enroll(enroll(&token, 2))
            .await
            .expect("enrolled");
        assert_eq!(pending.state, DeviceState::Pending);
        assert_eq!(pending.replaces, Some(original.id));
        assert_eq!(pending.owner, Some(owner));

        let replaced = setup
            .service
            .approve(&setup.admin, pending.id)
            .await
            .expect("approved");
        assert_eq!(replaced.id, original.id);
        assert_eq!(replaced.key, KeyHash([2; 32]));
        assert_eq!(replaced.state, DeviceState::Active);
        assert_eq!(replaced.created_at, original.created_at);
        let missing = setup.service.get(&setup.admin, pending.id).await;
        assert_eq!(missing.expect_err("gone").code(), "ENTITY_NOT_FOUND");
        assert_eq!(setup.actions().last(), Some(&"device.replaced"));

        // The old key is retired.
        let token = setup.token(router()).await;
        let error = setup
            .service
            .enroll(enroll(&token, 1))
            .await
            .expect_err("retired");
        assert_eq!(error.code(), "KEY_KNOWN");
    }

    #[tokio::test]
    async fn replacement_tokens_take_the_device_settings() {
        let setup = setup();
        let original = setup.device(None, 1, true).await;
        for input in [
            router(),
            NewToken {
                require_approval: Some(false),
                ..NewToken::default()
            },
        ] {
            let input = NewToken {
                replaces: Some(original.id),
                ..input
            };
            let error = setup.service.create_token(&setup.admin, input).await;
            assert_eq!(error.expect_err("conflict").code(), "VALIDATION_ERROR");
        }

        let pending = setup.device(None, 2, false).await;
        let input = NewToken {
            replaces: Some(pending.id),
            ..NewToken::default()
        };
        let error = setup.service.create_token(&setup.admin, input).await;
        assert_eq!(error.expect_err("not active").code(), "DEVICE_STATE");

        let input = NewToken {
            replaces: Some(original.id),
            ..NewToken::default()
        };
        let (_, record) = setup
            .service
            .create_token(&setup.admin, input)
            .await
            .expect("replacement token");
        assert_eq!(record.name, original.name);
        assert!(record.require_approval);
    }

    #[tokio::test]
    async fn a_revoked_device_can_be_replaced() {
        let setup = setup();
        let original = setup.device(None, 1, true).await;
        setup
            .service
            .revoke(&setup.admin, original.id)
            .await
            .expect("revoked");
        let token = setup
            .token(NewToken {
                replaces: Some(original.id),
                ..NewToken::default()
            })
            .await;
        let pending = setup
            .service
            .enroll(enroll(&token, 2))
            .await
            .expect("enrolled");
        let replaced = setup
            .service
            .approve(&setup.admin, pending.id)
            .await
            .expect("approved");
        assert_eq!(replaced.id, original.id);
        assert_eq!(replaced.state, DeviceState::Active);
        assert_eq!(replaced.archived_at, None);
    }

    #[tokio::test]
    async fn a_rejected_device_cannot_be_replaced() {
        let setup = setup();
        let original = setup.device(None, 1, false).await;
        setup
            .service
            .reject(&setup.admin, original.id)
            .await
            .expect("rejected");
        let input = NewToken {
            replaces: Some(original.id),
            ..NewToken::default()
        };
        let error = setup.service.create_token(&setup.admin, input).await;
        assert_eq!(error.expect_err("rejected").code(), "DEVICE_STATE");
    }

    #[tokio::test]
    async fn lists_by_level_and_ownership() {
        let setup = setup();
        let user = account(Level::User);
        let manager = account(Level::Manager);
        let own = setup.device(user.id(), 1, true).await;
        let other = setup.device(None, 2, true).await;
        setup
            .service
            .revoke(&setup.admin, other.id)
            .await
            .expect("revoked");
        setup.device(manager.id(), 3, false).await;

        let page = PaginationOptions::default();
        let ids = |result: PaginatedResult<Device>| {
            result
                .items
                .into_iter()
                .map(|device| device.id)
                .collect::<Vec<_>>()
        };
        let mine = setup.service.list(&user, false, page).await.expect("list");
        assert_eq!(ids(mine), [own.id]);
        assert_eq!(
            setup
                .service
                .list(&manager, false, page)
                .await
                .expect("list")
                .total,
            2
        );
        let archived = setup
            .service
            .list(&setup.admin, true, page)
            .await
            .expect("list");
        assert_eq!(ids(archived), [other.id]);
        assert_eq!(
            setup
                .service
                .list(&Caller::Guest, false, page)
                .await
                .expect_err("guest")
                .code(),
            "FORBIDDEN"
        );

        assert_eq!(
            setup.service.get(&user, own.id).await.expect("own").id,
            own.id
        );
        let hidden = setup
            .service
            .get(&user, other.id)
            .await
            .expect_err("hidden");
        assert_eq!(hidden.code(), "ENTITY_NOT_FOUND");
        setup
            .service
            .get(&manager, own.id)
            .await
            .expect("managers see every device");
    }

    #[tokio::test]
    async fn renames_and_reassigns_with_audit_entries() {
        let setup = setup();
        let device = setup.device(None, 1, true).await;
        let owner = Uuid::now_v7();
        let updated = setup
            .service
            .update(
                &setup.admin,
                device.id,
                DeviceUpdate {
                    name: Some(" Office router ".to_owned()),
                    owner: Some(owner),
                    read_only: None,
                },
            )
            .await
            .expect("updated");
        assert_eq!(updated.name, "Office router");
        assert_eq!(updated.owner, Some(owner));
        assert_eq!(updated.revision, device.revision + 1);
        let audit = setup.repository.audit();
        let renamed = &audit[audit.len() - 2];
        assert_eq!(renamed.action, AuditAction::DeviceRenamed);
        assert_eq!(
            renamed.details,
            json!({ "from": "Router", "to": "Office router" })
        );
        assert_eq!(audit[audit.len() - 1].action, AuditAction::OwnerChanged);

        // Nothing changes: nothing is written.
        let same = DeviceUpdate {
            name: Some("Office router".to_owned()),
            owner: Some(owner),
            read_only: None,
        };
        let unchanged = setup
            .service
            .update(&setup.admin, device.id, same)
            .await
            .expect("same");
        assert_eq!(unchanged.revision, updated.revision);
        assert_eq!(setup.repository.audit().len(), audit.len());

        let blank = DeviceUpdate {
            name: Some(" ".to_owned()),
            owner: None,
            read_only: None,
        };
        let error = setup.service.update(&setup.admin, device.id, blank).await;
        assert_eq!(error.expect_err("blank").code(), "VALIDATION_ERROR");
    }

    #[tokio::test]
    async fn deletes_only_archived_devices() {
        let setup = setup();
        let device = setup.device(None, 1, true).await;
        let error = setup.service.delete(&setup.admin, device.id).await;
        assert_eq!(error.expect_err("active").code(), "DEVICE_STATE");

        setup
            .service
            .revoke(&setup.admin, device.id)
            .await
            .expect("revoked");
        setup
            .service
            .delete(&setup.admin, device.id)
            .await
            .expect("deleted");
        let missing = setup.service.get(&setup.admin, device.id).await;
        assert_eq!(missing.expect_err("gone").code(), "ENTITY_NOT_FOUND");
        assert_eq!(setup.actions().last(), Some(&"device.deleted"));

        let token = setup.token(router()).await;
        let error = setup
            .service
            .enroll(enroll(&token, 1))
            .await
            .expect_err("retired");
        assert_eq!(error.code(), "KEY_KNOWN");
    }

    #[tokio::test]
    async fn cancels_and_purges_tokens() {
        let setup = setup();
        let kept = setup.token(router()).await;
        let cancelled = setup.token(router()).await;
        setup
            .service
            .cancel_token(&setup.admin, &cancelled.id.to_string())
            .await
            .expect("cancelled");
        let open = setup.service.tokens(&setup.admin).await.expect("tokens");
        assert_eq!(
            open.iter().map(|token| token.id).collect::<Vec<_>>(),
            [kept.id]
        );
        let error = setup.service.enroll(enroll(&cancelled, 1)).await;
        assert_eq!(error.expect_err("cancelled").code(), "FORBIDDEN");
        for id in [cancelled.id.to_string(), "not-a-token".to_owned()] {
            let error = setup.service.cancel_token(&setup.admin, &id).await;
            assert_eq!(error.expect_err("missing").code(), "ENTITY_NOT_FOUND");
        }

        setup.clock.advance(SignedDuration::from_hours(1));
        assert!(
            setup
                .service
                .tokens(&setup.admin)
                .await
                .expect("tokens")
                .is_empty()
        );
        setup.clock.advance(SignedDuration::from_secs(1));
        assert_eq!(setup.service.purge().await.expect("purged"), 1);
    }
}
