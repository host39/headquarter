//! Command use cases (ADR-010): administrators send changes to one or several devices, owners
//! approve or decline them under Ask Me Before Each Change, agents fetch them with their poll and
//! report results, and a job ends commands whose time ran out.
//!
//! The hub checks first so the portal can say why at once; the agent decides last. Every state a
//! command reaches is written to the audit log.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use headquarter_protocol::limits::POLL_COMMANDS;
use headquarter_protocol::{Action, CommandResult, newer};
use jiff::Timestamp;
use uuid::Uuid;

use crate::domains::commands::entities::{Command, CommandState};
use crate::domains::devices::{Audit, AuditAction, Device, DeviceRepository, DeviceState};
use crate::ports::accounts::Accounts;
use crate::ports::clock::Clock;
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::types::{Caller, Level, PaginatedResult, PaginationOptions};

/// Most devices one change goes to.
pub const MAX_TARGETS: usize = 50;

/// Most commands a device may have waiting at once.
pub const MAX_WAITING: usize = 100;

/// Commands the expiry job ends in one run.
const OVERDUE_BATCH: usize = 500;

#[derive(Clone)]
pub struct CommandService {
    devices: Arc<dyn DeviceRepository>,
    accounts: Arc<dyn Accounts>,
    clock: Arc<dyn Clock>,
}

impl CommandService {
    pub fn new(
        devices: Arc<dyn DeviceRepository>,
        accounts: Arc<dyn Accounts>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            devices,
            accounts,
            clock,
        }
    }

    /// Sends `action` to each of `targets`, for administrators. Every target must be active.
    /// Each device gets its own command: refused at once when its policy does not allow the
    /// change, waiting for its owner under Ask Me, queued otherwise.
    pub async fn send(
        &self,
        caller: &Caller,
        targets: &[Uuid],
        action: Action,
    ) -> DomainResult<Vec<Command>> {
        let actor = administrator(caller)?;
        action
            .validate()
            .map_err(|error| DomainError::validation(error.to_string()).with_field("arguments"))?;
        let mut seen = BTreeSet::new();
        let targets: Vec<Uuid> = targets
            .iter()
            .copied()
            .filter(|id| seen.insert(*id))
            .collect();
        if targets.is_empty() || targets.len() > MAX_TARGETS {
            return Err(
                DomainError::validation(format!("Choose 1 to {MAX_TARGETS} devices."))
                    .with_field("deviceIds"),
            );
        }
        if let Action::AgentUpdate(update) = &action {
            let held = self.devices.releases().await?;
            if !held
                .iter()
                .any(|release| release.version() == update.version)
            {
                return Err(DomainError::business_rule(
                    format!(
                        "Release {} is not on the hub. Import it first.",
                        update.version
                    ),
                    "RELEASE_MISSING",
                )
                .with_field("arguments"));
            }
        }
        let now = self.clock.now();
        let mut commands = Vec::with_capacity(targets.len());
        for id in targets {
            let device = self.device(id).await?;
            if device.state != DeviceState::Active {
                return Err(DomainError::business_rule(
                    format!(
                        "{} is not active. Only active devices take changes.",
                        device.name
                    ),
                    "DEVICE_STATE",
                )
                .with_context("deviceId", id.to_string()));
            }
            if self.devices.waiting(id).await?.len() >= MAX_WAITING {
                return Err(DomainError::business_rule(
                    format!(
                        "{} has {MAX_WAITING} changes waiting. Wait for them to finish.",
                        device.name
                    ),
                    "TOO_MANY_COMMANDS",
                )
                .with_context("deviceId", id.to_string()));
            }
            if let Action::AgentUpdate(update) = &action
                && !newer(&update.version, &device.agent)
            {
                return Err(DomainError::business_rule(
                    format!(
                        "{} runs agent {}, which is not older than {}.",
                        device.name, device.agent, update.version
                    ),
                    "NOT_NEWER",
                )
                .with_context("deviceId", id.to_string()));
            }
            commands.push(Command::new(&device, action.clone(), actor, now));
        }
        let audits: Vec<_> = commands
            .iter()
            .map(|command| command.recorded(Some(actor), now))
            .collect();
        self.devices.insert_commands(&commands, &audits).await?;
        Ok(commands)
    }

    /// The usernames of the accounts that still exist, to name who sent a change.
    pub async fn usernames(&self, ids: &[Uuid]) -> DomainResult<BTreeMap<Uuid, String>> {
        let ids: BTreeSet<Uuid> = ids.iter().copied().collect();
        if ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let ids: Vec<Uuid> = ids.into_iter().collect();
        Ok(self
            .accounts
            .accounts(&ids)
            .await?
            .into_iter()
            .map(|account| (account.id, account.username))
            .collect())
    }

    /// A command, for its device's owner and administrators.
    pub async fn get(&self, caller: &Caller, id: Uuid) -> DomainResult<Command> {
        let command = self.find(id).await?;
        self.readable(caller, command.device).await?;
        Ok(command)
    }

    /// A device's commands, newest first, for its owner and administrators.
    pub async fn list(
        &self,
        caller: &Caller,
        device: Uuid,
        page: PaginationOptions,
    ) -> DomainResult<PaginatedResult<Command>> {
        self.readable(caller, device).await?;
        self.devices.commands(device, page).await
    }

    /// The owner approves a command that waits for them. It is queued; or refused when the
    /// device no longer permits it or its sender is no longer an administrator; or expired when
    /// its time has passed.
    pub async fn approve(&self, caller: &Caller, id: Uuid) -> DomainResult<Command> {
        let (owner, command, device) = self.awaiting(caller, id).await?;
        let now = self.clock.now();
        let approved = if command.overdue(now) {
            command.lapse(now)
        } else if !self.accounts.is_administrator(command.requested_by).await? {
            command.drop_sender(now)
        } else {
            command.approve(&device, owner, now)
        };
        let audit = match approved.state {
            CommandState::Queued => approved.audit(AuditAction::CommandApproved, Some(owner), now),
            _ => approved.recorded(Some(owner), now),
        };
        self.store(&approved, CommandState::AwaitingOwner, &audit)
            .await?;
        Ok(approved)
    }

    /// The owner declines a command that waits for them: it is cancelled.
    pub async fn decline(&self, caller: &Caller, id: Uuid) -> DomainResult<Command> {
        let (owner, command, _) = self.awaiting(caller, id).await?;
        let now = self.clock.now();
        let declined = command.decline(owner, now);
        let audit = declined.audit(AuditAction::CommandDeclined, Some(owner), now);
        self.store(&declined, CommandState::AwaitingOwner, &audit)
            .await?;
        Ok(declined)
    }

    /// Takes one waiting command back, for administrators and the device's owner.
    pub async fn cancel(&self, caller: &Caller, id: Uuid) -> DomainResult<Command> {
        let command = self.find(id).await?;
        let device = self.readable(caller, command.device).await?;
        let Some(actor) = caller
            .id()
            .filter(|_| device.owned_by(caller) || caller.level() == Level::Administrator)
        else {
            return Err(DomainError::forbidden(
                "Only administrators and the device's owner can cancel its changes.",
            ));
        };
        if !command.state.waiting() {
            return Err(DomainError::business_rule(
                "Only a change that was not sent yet can be cancelled.",
                "COMMAND_STATE",
            )
            .with_context("state", command.state.id()));
        }
        let now = self.clock.now();
        let from = command.state;
        let cancelled = command.withdraw(now);
        let audit = cancelled.recorded(Some(actor), now);
        self.store(&cancelled, from, &audit).await?;
        Ok(cancelled)
    }

    /// The commands to hand to the agent with its poll answer, marked sent. Only for an active
    /// device whose agent holds its latest settings, so it judges them by the policy the hub
    /// judged them by. Everything that allowed a queued command is checked again here: one that
    /// ran out of time expires, one whose sender is no longer an administrator or whose
    /// capability the device no longer permits is refused, and one the owner now has to approve
    /// waits for them.
    pub async fn deliver(&self, device: &Device, held: u64) -> DomainResult<Vec<Command>> {
        if device.state != DeviceState::Active || held != device.settings {
            return Ok(Vec::new());
        }
        let now = self.clock.now();
        let mut ready = Vec::new();
        for command in self.devices.queued(device.id, POLL_COMMANDS).await? {
            let held_back = if command.overdue(now) {
                command.lapse(now)
            } else if !self.accounts.is_administrator(command.requested_by).await? {
                command.drop_sender(now)
            } else if let Err(refusal) = device.permit(command.capability()) {
                command.refuse(refusal, now)
            } else if command.needs_owner(device) {
                command.hold(now)
            } else {
                ready.push(command.send(now));
                continue;
            };
            let audit = held_back.recorded(None, now);
            self.devices
                .transition(&held_back, CommandState::Queued, &audit)
                .await?;
        }
        if ready.is_empty() {
            return Ok(ready);
        }
        let sent = self
            .devices
            .send(device.key, device.revision, &ready)
            .await?;
        ready.retain(|command| sent.contains(&command.id));
        Ok(ready)
    }

    /// Records the agent's results. A result for an unknown command, another device's, or one
    /// that already ended is skipped; returns how many were skipped.
    pub async fn record(&self, device: &Device, results: Vec<CommandResult>) -> DomainResult<u64> {
        let mut skipped = 0;
        for result in results {
            let command = self
                .devices
                .command(result.id)
                .await?
                .filter(|command| command.device == device.id)
                .filter(|command| {
                    matches!(command.state, CommandState::Sent | CommandState::NoResult)
                });
            let Some(command) = command else {
                skipped += 1;
                continue;
            };
            let now = self.clock.now();
            let from = command.state;
            let finished = command.finish(result.outcome, now);
            let audit = finished.recorded(None, now);
            if !self.devices.transition(&finished, from, &audit).await? {
                skipped += 1;
            }
        }
        Ok(skipped)
    }

    /// Ends commands whose time ran out: Expired while waiting, No Result once sent. Returns how
    /// many ended.
    pub async fn expire(&self) -> DomainResult<u64> {
        let now = self.clock.now();
        let mut ended = 0;
        for command in self.devices.overdue(now, OVERDUE_BATCH).await? {
            let from = command.state;
            let lapsed = command.lapse(now);
            let audit = lapsed.recorded(None, now);
            if self.devices.transition(&lapsed, from, &audit).await? {
                ended += 1;
            }
        }
        Ok(ended)
    }

    /// The caller (the owner), the command and its device, while the command awaits the owner.
    async fn awaiting(&self, caller: &Caller, id: Uuid) -> DomainResult<(Uuid, Command, Device)> {
        let command = self.find(id).await?;
        let device = self.readable(caller, command.device).await?;
        let Some(owner) = caller.id().filter(|_| device.owned_by(caller)) else {
            return Err(DomainError::forbidden(
                "Only the device's owner can approve or decline its changes.",
            ));
        };
        command.expect(
            CommandState::AwaitingOwner,
            "Only a change that waits for the owner can be approved or declined.",
        )?;
        Ok((owner, command, device))
    }

    async fn store(
        &self,
        command: &Command,
        from: CommandState,
        audit: &Audit,
    ) -> DomainResult<()> {
        if self.devices.transition(command, from, audit).await? {
            Ok(())
        } else {
            Err(DomainError::business_rule(
                "The change moved on while this request ran. Reload it and try again.",
                "COMMAND_CHANGED",
            ))
        }
    }

    async fn find(&self, id: Uuid) -> DomainResult<Command> {
        self.devices
            .command(id)
            .await?
            .ok_or_else(|| DomainError::not_found("Command", id.to_string()))
    }

    async fn device(&self, id: Uuid) -> DomainResult<Device> {
        self.devices
            .get(id)
            .await?
            .ok_or_else(|| DomainError::not_found("Device", id.to_string()))
    }

    /// The device when the caller may see its commands: its owner or an administrator. Others
    /// who may see the device get 403; anyone else 404.
    async fn readable(&self, caller: &Caller, id: Uuid) -> DomainResult<Device> {
        let device = self.device(id).await?;
        if !device.visible_to(caller) {
            return Err(DomainError::not_found("Device", id.to_string()));
        }
        if !device.details_visible_to(caller) {
            return Err(DomainError::forbidden(
                "Only the device's owner and administrators can see its changes.",
            ));
        }
        Ok(device)
    }
}

/// Cancels the device's waiting commands whose capability it no longer permits, after a change
/// to its policy, Read Only, owner or state (ADR-010, "Revocation of Consent"). A command queued
/// meanwhile is still checked when it is delivered or approved.
pub(crate) async fn withdraw(
    devices: &dyn DeviceRepository,
    device: &Device,
    now: Timestamp,
) -> DomainResult<()> {
    let permitted = device.permitted();
    for command in devices.waiting(device.id).await? {
        if permitted.contains(&command.capability()) {
            continue;
        }
        let from = command.state;
        let cancelled = command.cancel(now);
        let audit = cancelled.recorded(None, now);
        devices.transition(&cancelled, from, &audit).await?;
    }
    Ok(())
}

fn administrator(caller: &Caller) -> DomainResult<Uuid> {
    match caller {
        Caller::Account {
            id,
            level: Level::Administrator,
        } => Ok(*id),
        _ => Err(DomainError::forbidden(
            "Only administrators can send changes to devices.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use headquarter_protocol::{
        CapabilityId, DevicePolicy, FieldId, HostChange, KeyHash, Outcome, Platform, Refusal,
    };
    use jiff::SignedDuration;

    use super::*;
    use crate::domains::commands::{
        CommandRepository, DECLINED, RESULT_WAIT, SENDER_REMOVED, WAIT, WITHDRAWN,
    };
    use crate::domains::devices::{DeviceService, DeviceUpdate, Enroll, NewToken};
    use crate::domains::releases::ReleaseRepository;
    use crate::domains::telemetry::{SharingUpdate, TelemetryService};
    use crate::testing::{FixedClock, MemoryAccounts, MemoryDevices, MemoryHubKeys};

    struct Setup {
        commands: CommandService,
        devices: DeviceService,
        telemetry: TelemetryService,
        repository: Arc<MemoryDevices>,
        clock: Arc<FixedClock>,
        accounts: Arc<MemoryAccounts>,
        admin: Caller,
        owner: Caller,
    }

    fn account(level: Level) -> Caller {
        Caller::Account {
            id: Uuid::now_v7(),
            level,
        }
    }

    fn setup() -> Setup {
        let repository = Arc::new(MemoryDevices::default());
        let clock = Arc::new(FixedClock::new());
        let keys = Arc::new(MemoryHubKeys::new(KeyHash([3; 32])));
        let accounts = Arc::new(MemoryAccounts::default());
        Setup {
            commands: CommandService::new(repository.clone(), accounts.clone(), clock.clone()),
            devices: DeviceService::new(repository.clone(), accounts.clone(), clock.clone(), keys),
            telemetry: TelemetryService::new(
                repository.clone(),
                repository.clone(),
                clock.clone(),
                45,
            ),
            repository,
            clock,
            accounts,
            admin: account(Level::Administrator),
            owner: account(Level::User),
        }
    }

    fn host(name: &str) -> Action {
        Action::HostsEntries(HostChange::Put {
            name: name.to_owned(),
            address: "192.168.1.20".parse().expect("address"),
        })
    }

    impl Setup {
        /// An active router owned by `owner` whose agent allows host entries (or nothing, when
        /// `read_only`), with host entries turned on by the owner unless it is Read Only.
        async fn router(&self, key: u8, read_only: bool) -> Device {
            let (token, _) = self
                .devices
                .create_token(
                    &self.admin,
                    NewToken {
                        name: Some("Router".to_owned()),
                        platform: Some(Platform::OpenWrt),
                        owner: self.owner.id(),
                        read_only: Some(read_only),
                        ..NewToken::default()
                    },
                )
                .await
                .expect("token");
            let capabilities = if read_only {
                BTreeSet::new()
            } else {
                BTreeSet::from([CapabilityId::HostsEntries])
            };
            let device = self
                .devices
                .enroll(Enroll {
                    message: headquarter_protocol::Enroll {
                        token: token.id,
                        secret: token.secret,
                        platform: Platform::OpenWrt,
                        hostname: "OpenWrt".to_owned(),
                        agent: "0.1.0".to_owned(),
                        supported: BTreeSet::from([CapabilityId::HostsEntries]),
                        policy: DevicePolicy {
                            read_only,
                            fields: BTreeSet::from([FieldId::Cpu]),
                            unavailable: BTreeSet::new(),
                            capabilities,
                            ..Default::default()
                        },
                        sent: 0,
                    },
                    key: KeyHash([key; 32]),
                    address: None,
                })
                .await
                .expect("enrolled");
            let device = self
                .devices
                .approve(&self.admin, device.id)
                .await
                .expect("approved");
            if !read_only {
                self.share(
                    &device,
                    SharingUpdate {
                        capabilities: BTreeMap::from([("hosts.entries".to_owned(), true)]),
                        ..SharingUpdate::default()
                    },
                )
                .await;
            }
            self.repository.device(device.id)
        }

        /// The owner asks to approve each change.
        async fn ask(&self, device: &Device) -> Device {
            self.share(
                device,
                SharingUpdate {
                    ask: Some(true),
                    ..SharingUpdate::default()
                },
            )
            .await;
            self.repository.device(device.id)
        }

        async fn share(&self, device: &Device, update: SharingUpdate) {
            self.telemetry
                .share(&self.owner, device.id, update)
                .await
                .expect("shared");
        }

        async fn send(&self, devices: &[Uuid]) -> Vec<Command> {
            self.commands
                .send(&self.admin, devices, host("nas"))
                .await
                .expect("sent")
        }

        async fn state(&self, id: Uuid) -> CommandState {
            self.commands
                .get(&self.admin, id)
                .await
                .expect("command")
                .state
        }

        fn actions(&self) -> Vec<&'static str> {
            self.repository
                .audit()
                .iter()
                .map(|entry| entry.action.id())
                .filter(|id| id.starts_with("command."))
                .collect()
        }
    }

    #[tokio::test]
    async fn updates_need_a_newer_release_on_the_hub() {
        let setup = setup();
        let router = setup.router(1, false).await;
        let update = |version: &str| {
            Action::AgentUpdate(headquarter_protocol::Update {
                version: version.to_owned(),
            })
        };
        let error = setup
            .commands
            .send(&setup.admin, &[router.id], update("0.2.0"))
            .await
            .expect_err("no release");
        assert!(error.to_string().contains("not on the hub"), "{error}");
        for version in ["0.1.0", "0.2.0"] {
            let release = crate::domains::releases::Release {
                manifest: headquarter_protocol::Manifest {
                    name: "headquarter-agent".to_owned(),
                    version: version.to_owned(),
                    artifacts: Vec::new(),
                },
                raw: Vec::new(),
                signature: String::new(),
                files: BTreeSet::new(),
                imported: setup.clock.now(),
            };
            setup
                .repository
                .insert_release(&release, &[])
                .await
                .expect("release");
        }
        let error = setup
            .commands
            .send(&setup.admin, &[router.id], update("0.1.0"))
            .await
            .expect_err("same version");
        assert!(error.to_string().contains("not older"), "{error}");
        // The owner has not allowed updates, so the hub refuses it at once, with the reason.
        let sent = setup
            .commands
            .send(&setup.admin, &[router.id], update("0.2.0"))
            .await
            .expect("sent");
        assert_eq!(sent[0].state, CommandState::Refused);
    }

    #[tokio::test]
    async fn a_read_only_device_refuses_and_an_allowed_change_reports_its_outcome() {
        let setup = setup();
        let router = setup.router(1, false).await;
        let locked = setup.router(2, true).await;
        let sent = setup.send(&[router.id, locked.id]).await;
        assert_eq!(sent[0].state, CommandState::Queued);
        assert_eq!(sent[1].state, CommandState::Refused);
        assert_eq!(sent[1].reason.as_deref(), Some(Refusal::ReadOnly.id()));

        // Nothing goes out to an agent behind on its settings.
        let behind = setup.commands.deliver(&router, router.settings - 1).await;
        assert!(behind.expect("delivered").is_empty());
        let delivered = setup
            .commands
            .deliver(&router, router.settings)
            .await
            .expect("delivered");
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].state, CommandState::Sent);
        // Each command is handed out once.
        let again = setup.commands.deliver(&router, router.settings).await;
        assert!(again.expect("delivered").is_empty());

        let result = CommandResult {
            id: sent[0].id,
            outcome: Outcome::Applied,
        };
        // Another device cannot report it.
        let skipped = setup.commands.record(&locked, vec![result.clone()]).await;
        assert_eq!(skipped.expect("recorded"), 1);
        let skipped = setup.commands.record(&router, vec![result]).await;
        assert_eq!(skipped.expect("recorded"), 0);
        assert_eq!(setup.state(sent[0].id).await, CommandState::Applied);
        assert_eq!(
            setup.actions(),
            ["command.queued", "command.refused", "command.applied"]
        );
    }

    #[tokio::test]
    async fn only_administrators_send_to_active_devices() {
        let setup = setup();
        let router = setup.router(1, false).await;
        let error = setup
            .commands
            .send(&setup.owner, &[router.id], host("nas"))
            .await;
        assert_eq!(error.expect_err("owner").code(), "FORBIDDEN");
        let invalid = setup
            .commands
            .send(&setup.admin, &[router.id], host("-bad-"))
            .await;
        assert_eq!(invalid.expect_err("invalid").code(), "VALIDATION_ERROR");
        assert!(
            setup
                .commands
                .send(&setup.admin, &[], host("nas"))
                .await
                .is_err()
        );
        setup
            .devices
            .revoke(&setup.admin, router.id)
            .await
            .expect("revoked");
        let revoked = setup
            .commands
            .send(&setup.admin, &[router.id], host("nas"))
            .await;
        assert_eq!(revoked.expect_err("revoked").code(), "DEVICE_STATE");
    }

    #[tokio::test]
    async fn the_owner_approves_or_declines_when_asked() {
        let setup = setup();
        let router = setup.router(1, false).await;
        setup
            .share(
                &router,
                SharingUpdate {
                    ask: Some(true),
                    ..SharingUpdate::default()
                },
            )
            .await;
        let first = setup.send(&[router.id]).await.remove(0);
        let second = setup.send(&[router.id]).await.remove(0);
        assert_eq!(first.state, CommandState::AwaitingOwner);
        let router = setup.repository.device(router.id);
        let waiting = setup.commands.deliver(&router, router.settings).await;
        assert!(waiting.expect("delivered").is_empty());

        // Only the owner decides.
        let admin = setup.commands.approve(&setup.admin, first.id).await;
        assert_eq!(admin.expect_err("not the owner").code(), "FORBIDDEN");
        let approved = setup
            .commands
            .approve(&setup.owner, first.id)
            .await
            .expect("approved");
        assert_eq!(approved.state, CommandState::Queued);
        assert_eq!(approved.approved_by, setup.owner.id());
        let declined = setup
            .commands
            .decline(&setup.owner, second.id)
            .await
            .expect("declined");
        assert_eq!(declined.state, CommandState::Cancelled);
        assert_eq!(declined.reason.as_deref(), Some(DECLINED));
        let twice = setup.commands.approve(&setup.owner, second.id).await;
        assert_eq!(twice.expect_err("cancelled").code(), "COMMAND_STATE");
        assert_eq!(
            setup.actions(),
            [
                "command.awaiting-owner",
                "command.awaiting-owner",
                "command.approved",
                "command.declined"
            ]
        );
    }

    #[tokio::test]
    async fn removing_a_permission_cancels_waiting_commands() {
        let setup = setup();
        let router = setup.router(1, false).await;
        let other = setup.router(2, false).await;
        let queued = setup.send(&[router.id, other.id]).await;
        setup
            .share(
                &router,
                SharingUpdate {
                    capabilities: BTreeMap::from([("hosts.entries".to_owned(), false)]),
                    ..SharingUpdate::default()
                },
            )
            .await;
        assert_eq!(setup.state(queued[0].id).await, CommandState::Cancelled);
        let before = setup.repository.device(other.id).settings;
        setup
            .devices
            .update(
                &setup.admin,
                other.id,
                DeviceUpdate {
                    read_only: Some(true),
                    ..DeviceUpdate::default()
                },
            )
            .await
            .expect("read only");
        assert_eq!(setup.state(queued[1].id).await, CommandState::Cancelled);
        // The agent learns Read Only with its next settings.
        assert!(setup.repository.device(other.id).settings > before);
        let refused = setup.send(&[other.id]).await.remove(0);
        assert_eq!(refused.reason.as_deref(), Some(Refusal::ReadOnly.id()));
    }

    #[tokio::test]
    async fn unanswered_commands_expire() {
        let setup = setup();
        let router = setup.router(1, false).await;
        let sent = setup.send(&[router.id]).await.remove(0);
        let unanswered = setup.send(&[router.id]).await.remove(0);
        let router = setup.repository.device(router.id);
        let delivered = setup.commands.deliver(&router, router.settings).await;
        assert_eq!(delivered.expect("delivered").len(), 2);
        setup
            .clock
            .advance(RESULT_WAIT + SignedDuration::from_secs(1));
        assert_eq!(setup.commands.expire().await.expect("expired"), 2);
        assert_eq!(setup.state(sent.id).await, CommandState::NoResult);
        // A late result still counts.
        let late = CommandResult {
            id: sent.id,
            outcome: Outcome::Failed {
                reason: "uci commit returned exit code 1".to_owned(),
            },
        };
        assert_eq!(
            setup
                .commands
                .record(&router, vec![late])
                .await
                .expect("recorded"),
            0
        );
        let failed = setup
            .commands
            .get(&setup.admin, sent.id)
            .await
            .expect("command");
        assert_eq!(failed.state, CommandState::Failed);
        assert_eq!(
            failed.reason.as_deref(),
            Some("uci commit returned exit code 1")
        );
        assert_eq!(setup.state(unanswered.id).await, CommandState::NoResult);

        let queued = setup.send(&[router.id]).await.remove(0);
        setup.clock.advance(WAIT + SignedDuration::from_secs(1));
        assert_eq!(setup.commands.expire().await.expect("expired"), 1);
        assert_eq!(setup.state(queued.id).await, CommandState::Expired);
    }

    #[tokio::test]
    async fn a_change_past_its_time_is_not_handed_out_or_approved() {
        let setup = setup();
        let device = setup.router(1, false).await;
        let queued = setup.send(&[device.id]).await.remove(0);
        setup.clock.advance(WAIT);
        let sent = setup
            .commands
            .deliver(&device, device.settings)
            .await
            .expect("poll");
        assert!(sent.is_empty());
        assert_eq!(setup.state(queued.id).await, CommandState::Expired);

        let device = setup.ask(&device).await;
        let waiting = setup.send(&[device.id]).await.remove(0);
        setup.clock.advance(WAIT);
        let approved = setup
            .commands
            .approve(&setup.owner, waiting.id)
            .await
            .expect("answered");
        assert_eq!(approved.state, CommandState::Expired);
    }

    #[tokio::test]
    async fn a_queued_change_waits_for_the_owner_who_turned_on_ask_me() {
        let setup = setup();
        let device = setup.router(1, false).await;
        let queued = setup.send(&[device.id]).await.remove(0);
        let device = setup.ask(&device).await;
        let sent = setup
            .commands
            .deliver(&device, device.settings)
            .await
            .expect("poll");
        assert!(sent.is_empty());
        assert_eq!(setup.state(queued.id).await, CommandState::AwaitingOwner);

        setup
            .commands
            .approve(&setup.owner, queued.id)
            .await
            .expect("approved");
        let sent = setup
            .commands
            .deliver(&device, device.settings)
            .await
            .expect("poll");
        assert_eq!(sent.len(), 1);
    }

    #[tokio::test]
    async fn a_change_is_refused_once_its_sender_is_no_administrator() {
        for level in [Some(Level::User), None] {
            let setup = setup();
            let device = setup.router(1, false).await;
            let queued = setup.send(&[device.id]).await.remove(0);
            let admin = setup.admin.id().expect("id");
            setup.accounts.set(admin, level);
            let sent = setup
                .commands
                .deliver(&device, device.settings)
                .await
                .expect("poll");
            assert!(sent.is_empty());
            let refused = setup.repository.command(queued.id).await.expect("read");
            let refused = refused.expect("command");
            assert_eq!(refused.state, CommandState::Refused);
            assert_eq!(refused.reason.as_deref(), Some(SENDER_REMOVED));
        }

        let setup = setup();
        let device = setup.router(1, false).await;
        let device = setup.ask(&device).await;
        let waiting = setup.send(&[device.id]).await.remove(0);
        setup.accounts.remove(setup.admin.id().expect("id"));
        let answered = setup
            .commands
            .approve(&setup.owner, waiting.id)
            .await
            .expect("answered");
        assert_eq!(answered.state, CommandState::Refused);
    }

    #[tokio::test]
    async fn an_administrator_or_the_owner_cancels_one_waiting_change() {
        let setup = setup();
        let device = setup.router(1, false).await;
        let first = setup.send(&[device.id]).await.remove(0);
        let second = setup.send(&[device.id]).await.remove(0);
        let third = setup.send(&[device.id]).await.remove(0);
        let other = account(Level::User);
        assert!(setup.commands.cancel(&other, first.id).await.is_err());

        for (caller, id) in [(setup.admin, first.id), (setup.owner, second.id)] {
            let cancelled = setup.commands.cancel(&caller, id).await.expect("cancelled");
            assert_eq!(cancelled.state, CommandState::Cancelled);
            assert_eq!(cancelled.reason.as_deref(), Some(WITHDRAWN));
        }
        assert_eq!(setup.state(third.id).await, CommandState::Queued);

        setup
            .commands
            .deliver(&device, device.settings)
            .await
            .expect("poll");
        assert!(setup.commands.cancel(&setup.admin, third.id).await.is_err());
    }

    #[tokio::test]
    async fn a_token_without_approval_needs_it_once_its_maker_is_no_administrator() {
        let setup = setup();
        let (token, _) = setup
            .devices
            .create_token(
                &setup.admin,
                NewToken {
                    name: Some("Router".to_owned()),
                    platform: Some(Platform::OpenWrt),
                    owner: setup.owner.id(),
                    require_approval: Some(false),
                    ..NewToken::default()
                },
            )
            .await
            .expect("token");
        setup
            .accounts
            .set(setup.admin.id().expect("id"), Some(Level::User));
        let device = setup
            .devices
            .enroll(Enroll {
                message: headquarter_protocol::Enroll {
                    token: token.id,
                    secret: token.secret,
                    platform: Platform::OpenWrt,
                    hostname: "OpenWrt".to_owned(),
                    agent: "0.1.0".to_owned(),
                    supported: BTreeSet::new(),
                    policy: DevicePolicy::default(),
                    sent: 0,
                },
                key: KeyHash([9; 32]),
                address: None,
            })
            .await
            .expect("enrolled");
        assert_eq!(device.state, DeviceState::Pending);
    }
}
