//! Owner-controlled delegation of firewall policy and retained Activity reads.

use headquarter_protocol::Platform;
use serde_json::json;
use uuid::Uuid;

use crate::domains::devices::entities::{
    Audit, AuditAction, Device, DeviceState, FirewallManagementAuthorization,
    FirewallReadAuthorization, FirewallReadGrant, FirewallReadGrantInput, FirewallReadGrants,
    FirewallReadKind, FirewallReadScope,
};
use crate::domains::devices::repositories::{FirewallGrantChange, StoredFirewallGrants};
use crate::domains::devices::services::device_service::{DeviceService, changed};
use crate::shared::errors::{DomainError, DomainResult};
use crate::shared::time::rfc3339;
use crate::shared::types::{Caller, Level};

impl DeviceService {
    /// Lists the grants that the active owner can manage, including expired grants.
    pub async fn firewall_read_grants(
        &self,
        caller: &Caller,
        id: Uuid,
    ) -> DomainResult<FirewallReadGrants> {
        let (owner, _) = self.firewall_grant_owner(caller, id).await?;
        self.active_grant_owner(owner).await?;
        self.devices
            .firewall_read_grants(id, owner, None)
            .await?
            .map(|state| state.grants)
            .ok_or_else(changed)
    }

    /// Issues or replaces consent. Even an identical reissue creates a new revision.
    pub async fn set_firewall_read_grant(
        &self,
        caller: &Caller,
        id: Uuid,
        expected_revision: i64,
        input: FirewallReadGrantInput,
    ) -> DomainResult<i64> {
        let (owner, device) = self.firewall_grant_owner(caller, id).await?;
        if device.state != DeviceState::Active || device.platform != Platform::Linux {
            return Err(unavailable());
        }
        let issued_at = self.clock.now();
        let FirewallReadGrantInput {
            grantee,
            scope,
            expires_at,
        } = input;
        if !scope.policy && !scope.activity && !scope.management {
            return Err(
                DomainError::validation("Choose policy, Activity, or management access.")
                    .with_field("scope"),
            );
        }
        if scope.destinations && !scope.activity {
            return Err(
                DomainError::validation("Destination consent requires Activity access.")
                    .with_field("destinations"),
            );
        }
        if scope.policy_destinations && !scope.policy {
            return Err(DomainError::validation(
                "Policy destination consent requires Policy access.",
            )
            .with_field("policyDestinations"));
        }
        if expires_at.is_some_and(|expiry| expiry <= issued_at) {
            return Err(
                DomainError::validation("The expiration must be in the future.")
                    .with_field("expiresAt"),
            );
        }
        let accounts = self.accounts.accounts(&[owner, grantee]).await?;
        if !accounts
            .iter()
            .any(|account| account.id == owner && account.admits(issued_at))
        {
            return Err(owner_required());
        }
        if grantee == owner
            || !accounts.iter().any(|account| {
                account.id == grantee
                    && account.level == Some(Level::Administrator)
                    && account.admits(issued_at)
            })
        {
            return Err(
                DomainError::validation("Choose another active administrator.")
                    .with_field("grantee"),
            );
        }
        let grant = FirewallReadGrant {
            grantee,
            scope,
            issued_at,
            expires_at,
        };
        let audit = Audit::new(
            issued_at,
            Some(owner),
            Some(id),
            AuditAction::FirewallReadGranted,
            json!({
                "grantee": grantee,
                "policy": scope.policy,
                "activity": scope.activity,
                "destinations": scope.destinations,
                "policyDestinations": scope.policy_destinations,
                "management": scope.management,
                "expiresAt": expires_at.map(rfc3339),
            }),
        );
        self.devices
            .change_firewall_read_grant(
                &device,
                expected_revision,
                FirewallGrantChange::Set(grant),
                &audit,
            )
            .await?
            .ok_or_else(grants_changed)
    }

    pub async fn revoke_firewall_read_grant(
        &self,
        caller: &Caller,
        id: Uuid,
        expected_revision: i64,
        grantee: Uuid,
    ) -> DomainResult<i64> {
        let (owner, device) = self.firewall_grant_owner(caller, id).await?;
        self.active_grant_owner(owner).await?;
        let audit = Audit::new(
            self.clock.now(),
            Some(owner),
            Some(id),
            AuditAction::FirewallReadRevoked,
            json!({ "grantee": grantee }),
        );
        self.devices
            .change_firewall_read_grant(
                &device,
                expected_revision,
                FirewallGrantChange::Revoke(grantee),
                &audit,
            )
            .await?
            .ok_or_else(grants_changed)
    }

    /// Rechecks the current authorization for this resource. The caller must independently
    /// validate the interactive session and apply the daemon's own destination grant.
    pub async fn authorize_firewall_read(
        &self,
        caller: &Caller,
        id: Uuid,
        kind: FirewallReadKind,
    ) -> DomainResult<FirewallReadAuthorization> {
        let (device, state, grant) = self
            .firewall_access(caller, id, |scope| scope.reads(kind), read_denied)
            .await?;
        let destinations = grant.is_none_or(|grant| match kind {
            FirewallReadKind::Policy => grant.scope.policy_destinations,
            FirewallReadKind::Activity => grant.scope.destinations,
        });
        Ok(FirewallReadAuthorization {
            owner: device.owner.ok_or_else(read_denied)?,
            device_revision: state.device_revision,
            revision: state.grants.revision,
            destinations,
            expires_at: grant.and_then(|grant| grant.expires_at),
        })
    }

    /// Checks the owner or delegated management grant for a writable active Linux device.
    /// The caller must independently verify the interactive session and local daemon permission.
    pub async fn authorize_firewall_management(
        &self,
        caller: &Caller,
        id: Uuid,
    ) -> DomainResult<FirewallManagementAuthorization> {
        let (device, state, grant) = self
            .firewall_access(caller, id, |scope| scope.management, management_denied)
            .await?;
        if device.revision != state.device_revision {
            return Err(grants_changed());
        }
        if device.state != DeviceState::Active
            || device.platform != Platform::Linux
            || device.read_only
            || device.device_policy.read_only
        {
            return Err(DomainError::business_rule(
                "Firewall management requires a writable, active Linux device.",
                "DEVICE_STATE",
            ));
        }
        Ok(FirewallManagementAuthorization {
            device: id,
            administrator: caller.id().ok_or_else(management_denied)?,
            owner: device.owner.ok_or_else(management_denied)?,
            device_revision: state.device_revision,
            grant_revision: state.grants.revision,
            expires_at: grant.and_then(|grant| grant.expires_at),
            requires_owner_approval: device.ask && grant.is_some(),
        })
    }

    async fn firewall_access(
        &self,
        caller: &Caller,
        id: Uuid,
        permits: impl Fn(FirewallReadScope) -> bool,
        denied: fn() -> DomainError,
    ) -> DomainResult<(Device, StoredFirewallGrants, Option<FirewallReadGrant>)> {
        let reader = caller
            .id()
            .filter(|_| caller.reaches(Level::Administrator))
            .ok_or_else(denied)?;
        let device = self.find(id).await?;
        let owner = device.owner.ok_or_else(denied)?;
        let accounts = self.accounts.accounts(&[owner, reader]).await?;
        let owner_account = accounts
            .iter()
            .find(|account| account.id == owner && account.level.is_some())
            .ok_or_else(denied)?;
        let reader_account = accounts
            .iter()
            .find(|account| account.id == reader && account.level == Some(Level::Administrator))
            .ok_or_else(denied)?;
        let state = self
            .devices
            .firewall_read_grants(id, owner, Some(reader))
            .await?
            .ok_or_else(denied)?;
        let grant = if owner == reader {
            None
        } else {
            let now = self.clock.now();
            Some(
                *state
                    .grants
                    .entries
                    .iter()
                    .find(|grant| {
                        grant.grantee == reader
                            && permits(grant.scope)
                            && grant.issued_at <= now
                            && grant.expires_at.is_none_or(|expiry| expiry > now)
                            && owner_account.admits(grant.issued_at)
                            && reader_account.admits(grant.issued_at)
                    })
                    .ok_or_else(denied)?,
            )
        };
        Ok((device, state, grant))
    }

    async fn firewall_grant_owner(
        &self,
        caller: &Caller,
        id: Uuid,
    ) -> DomainResult<(Uuid, Device)> {
        let owner = caller.id().ok_or_else(owner_required)?;
        let device = self.find(id).await?;
        if device.owner != Some(owner) {
            return Err(owner_required());
        }
        Ok((owner, device))
    }

    async fn active_grant_owner(&self, owner: Uuid) -> DomainResult<()> {
        if self
            .accounts
            .accounts(&[owner])
            .await?
            .iter()
            .any(|account| account.id == owner && account.level.is_some())
        {
            Ok(())
        } else {
            Err(owner_required())
        }
    }
}

fn owner_required() -> DomainError {
    DomainError::forbidden("Only the active device owner may manage firewall read grants.")
}

fn read_denied() -> DomainError {
    DomainError::forbidden("This administrator may not read the device's firewall data.")
}

fn management_denied() -> DomainError {
    DomainError::forbidden("This administrator may not manage the device’s firewall.")
}

fn unavailable() -> DomainError {
    DomainError::business_rule(
        "Firewall reads require an active Linux device.",
        "DEVICE_STATE",
    )
}

fn grants_changed() -> DomainError {
    DomainError::business_rule(
        "The device or its firewall grants changed. Reload and try again.",
        "FIREWALL_GRANTS_CHANGED",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use headquarter_protocol::KeyHash;
    use jiff::SignedDuration;

    use super::*;
    use crate::ports::clock::Clock;
    use crate::testing::{FixedClock, MemoryAccounts, MemoryDevices, MemoryHubKeys};

    struct Setup {
        service: DeviceService,
        devices: Arc<MemoryDevices>,
        accounts: Arc<MemoryAccounts>,
        clock: Arc<FixedClock>,
        device: Uuid,
        owner: Caller,
        reader: Caller,
        grantee: Uuid,
    }

    impl Setup {
        fn new() -> Self {
            let devices = Arc::new(MemoryDevices::default());
            let accounts = Arc::new(MemoryAccounts::default());
            let clock = Arc::new(FixedClock::new());
            let owner = Uuid::now_v7();
            let grantee = Uuid::now_v7();
            accounts.set(owner, Some(Level::User));
            let device = Device {
                owner: Some(owner),
                ..crate::testing::device(Platform::Linux)
            };
            let id = device.id;
            devices.put(device);
            Self {
                service: DeviceService::new(
                    devices.clone(),
                    accounts.clone(),
                    clock.clone(),
                    Arc::new(MemoryHubKeys::new(KeyHash([1; 32]))),
                ),
                devices,
                accounts,
                clock,
                device: id,
                owner: Caller::Account {
                    id: owner,
                    level: Level::User,
                },
                reader: Caller::Account {
                    id: grantee,
                    level: Level::Administrator,
                },
                grantee,
            }
        }

        fn input(
            &self,
            policy: bool,
            activity: bool,
            destinations: bool,
        ) -> FirewallReadGrantInput {
            FirewallReadGrantInput {
                grantee: self.grantee,
                scope: FirewallReadScope {
                    policy,
                    activity,
                    destinations,
                    policy_destinations: false,
                    management: false,
                },
                expires_at: None,
            }
        }

        async fn set(&self, revision: i64, input: FirewallReadGrantInput) -> DomainResult<i64> {
            self.service
                .set_firewall_read_grant(&self.owner, self.device, revision, input)
                .await
        }

        async fn access(&self, kind: FirewallReadKind) -> DomainResult<FirewallReadAuthorization> {
            self.service
                .authorize_firewall_read(&self.reader, self.device, kind)
                .await
        }
    }

    #[tokio::test]
    async fn a_non_admin_owner_can_delegate_independent_reads_to_named_administrators() {
        let setup = Setup::new();
        let policy = FirewallReadKind::Policy;
        let activity = FirewallReadKind::Activity;
        assert!(
            setup
                .service
                .authorize_firewall_read(&setup.owner, setup.device, policy)
                .await
                .is_err()
        );
        assert!(
            setup
                .service
                .firewall_read_grants(&setup.reader, setup.device)
                .await
                .is_err()
        );
        assert!(setup.set(0, setup.input(true, false, true)).await.is_err());
        setup.accounts.set(setup.grantee, Some(Level::Manager));
        assert!(setup.set(0, setup.input(true, false, false)).await.is_err());
        setup
            .accounts
            .set(setup.grantee, Some(Level::Administrator));

        let initial = setup.set(0, setup.input(true, false, false)).await.unwrap();
        let authorized = setup.access(policy).await.unwrap();
        assert_eq!(authorized.revision, initial);
        assert_eq!(Some(authorized.owner), setup.owner.id());
        assert_eq!(authorized.device_revision, 1);
        assert!(!authorized.destinations);
        assert!(setup.access(activity).await.is_err());

        let expiry = setup.clock.now() + SignedDuration::from_secs(60);
        let input = FirewallReadGrantInput {
            expires_at: Some(expiry),
            ..setup.input(true, true, true)
        };
        let next = setup.set(initial, input).await.unwrap();
        assert!(next > initial);
        assert!(!setup.access(policy).await.unwrap().destinations);
        let authorized = setup.access(activity).await.unwrap();
        assert!(authorized.destinations);
        assert_eq!(authorized.expires_at, Some(expiry));
        setup.clock.advance(SignedDuration::from_secs(60));
        assert!(setup.access(activity).await.is_err());
        assert_eq!(
            setup
                .service
                .firewall_read_grants(&setup.owner, setup.device)
                .await
                .unwrap()
                .entries
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn management_consent_is_independent_revisioned_and_expires() {
        let setup = Setup::new();
        let authorize = || {
            setup
                .service
                .authorize_firewall_management(&setup.reader, setup.device)
        };
        let read = setup.set(0, setup.input(true, true, true)).await.unwrap();
        assert!(authorize().await.is_err());

        let mut device = setup.devices.device(setup.device);
        device.ask = true;
        device.revision += 1;
        setup.devices.put(device);
        let expiry = setup.clock.now() + SignedDuration::from_secs(60);
        let mut input = setup.input(false, false, false);
        input.scope.management = true;
        input.expires_at = Some(expiry);
        let management = setup.set(read, input).await.unwrap();
        let authority = authorize().await.unwrap();
        assert_eq!(authority.administrator, setup.grantee);
        assert_eq!(authority.device, setup.device);
        assert_eq!(Some(authority.owner), setup.owner.id());
        assert_eq!(authority.device_revision, 2);
        assert_eq!(authority.grant_revision, management);
        assert_eq!(authority.expires_at, Some(expiry));
        assert!(authority.requires_owner_approval);
        for kind in [FirewallReadKind::Policy, FirewallReadKind::Activity] {
            assert!(setup.access(kind).await.is_err());
        }
        setup.clock.advance(SignedDuration::from_secs(60));
        assert!(authorize().await.is_err());
        input.expires_at = None;
        let renewed = setup.set(management, input).await.unwrap();
        assert!(renewed > management);
        assert_eq!(authorize().await.unwrap().grant_revision, renewed);
        setup
            .service
            .revoke_firewall_read_grant(&setup.owner, setup.device, renewed, setup.grantee)
            .await
            .unwrap();
        assert!(authorize().await.is_err());
    }

    #[tokio::test]
    async fn management_checks_the_current_owner_administrator_and_device_write_ceiling() {
        let setup = Setup::new();
        let owner_id = setup.owner.id().unwrap();
        let administrator = Caller::Account {
            id: owner_id,
            level: Level::Administrator,
        };
        let authorize = || {
            setup
                .service
                .authorize_firewall_management(&administrator, setup.device)
        };
        assert!(authorize().await.is_err());
        setup.accounts.set(owner_id, Some(Level::Administrator));
        assert!(!authorize().await.unwrap().requires_owner_approval);

        let active = setup.devices.device(setup.device);
        let mut device = active.clone();
        device.device_policy.read_only = true;
        setup.devices.put(device);
        assert_eq!(authorize().await.unwrap_err().code(), "DEVICE_STATE");
        for device in [
            Device {
                read_only: true,
                ..active.clone()
            },
            Device {
                state: DeviceState::Pending,
                ..active.clone()
            },
            Device {
                platform: Platform::OpenWrt,
                ..active.clone()
            },
        ] {
            setup.devices.put(device);
            assert_eq!(authorize().await.unwrap_err().code(), "DEVICE_STATE");
        }
        setup.devices.put(Device {
            owner: Some(setup.grantee),
            ..active
        });
        assert!(authorize().await.is_err());
    }

    #[tokio::test]
    async fn policy_destination_consent_is_revisioned_and_independent_of_activity() {
        let setup = Setup::new();
        let mut input = setup.input(false, true, false);
        input.scope.policy_destinations = true;
        assert!(setup.set(0, input).await.is_err());

        let expiry = setup.clock.now() + SignedDuration::from_secs(60);
        input.scope.policy = true;
        input.expires_at = Some(expiry);
        let revision = setup.set(0, input).await.unwrap();
        let policy = setup.access(FirewallReadKind::Policy).await.unwrap();
        assert!(policy.destinations);
        assert_eq!(policy.revision, revision);
        assert_eq!(policy.expires_at, Some(expiry));
        assert!(
            !setup
                .access(FirewallReadKind::Activity)
                .await
                .unwrap()
                .destinations
        );
        setup.clock.advance(SignedDuration::from_secs(60));
        assert!(setup.access(FirewallReadKind::Policy).await.is_err());
    }

    #[tokio::test]
    async fn management_only_consent_neither_reads_nor_exposes_destinations() {
        let setup = Setup::new();
        let initial = setup.set(0, setup.input(true, true, true)).await.unwrap();
        let expires_at = setup.clock.now() + SignedDuration::from_secs(60);
        let mut input = setup.input(false, false, false);
        input.scope.management = true;
        input.expires_at = Some(expires_at);

        let mut invalid = input;
        invalid.scope.destinations = true;
        assert!(setup.set(initial, invalid).await.is_err());
        let revision = setup.set(initial, input).await.unwrap();
        assert!(revision > initial);
        for kind in [FirewallReadKind::Policy, FirewallReadKind::Activity] {
            assert!(setup.access(kind).await.is_err());
        }
        let stored = setup
            .service
            .firewall_read_grants(&setup.owner, setup.device)
            .await
            .unwrap();
        assert_eq!(stored.revision, revision);
        assert_eq!(stored.entries[0].scope, input.scope);
        assert_eq!(stored.entries[0].expires_at, Some(expires_at));
    }

    #[tokio::test]
    async fn ended_owner_and_grantee_access_cannot_revive_old_consent() {
        let setup = Setup::new();
        let policy = FirewallReadKind::Policy;
        let input = setup.input(true, false, false);
        let initial = setup.set(0, input).await.unwrap();
        assert!(setup.access(policy).await.is_ok());
        setup.accounts.end_access(setup.grantee, setup.clock.now());
        setup.accounts.set(setup.grantee, None);
        assert!(setup.access(policy).await.is_err());
        setup
            .accounts
            .set(setup.grantee, Some(Level::Administrator));
        assert!(setup.access(policy).await.is_err());
        setup.clock.advance(SignedDuration::from_secs(1));
        let renewed = setup.set(initial, input).await.unwrap();
        assert!(renewed > initial);
        assert!(setup.access(policy).await.is_ok());

        setup
            .accounts
            .end_access(setup.owner.id().unwrap(), setup.clock.now());
        assert!(setup.access(policy).await.is_err());
        setup.clock.advance(SignedDuration::from_secs(1));
        assert!(setup.set(renewed, input).await.unwrap() > renewed);
        assert!(setup.access(policy).await.is_ok());
    }

    #[tokio::test]
    async fn an_administrator_owner_has_implicit_reads_and_destination_consent() {
        let setup = Setup::new();
        let id = setup.owner.id().unwrap();
        setup.accounts.set(id, Some(Level::Administrator));
        let owner = Caller::Account {
            id,
            level: Level::Administrator,
        };
        let policy = setup
            .service
            .authorize_firewall_read(&owner, setup.device, FirewallReadKind::Policy)
            .await
            .unwrap();
        let activity = setup
            .service
            .authorize_firewall_read(&owner, setup.device, FirewallReadKind::Activity)
            .await
            .unwrap();
        assert_eq!(policy.revision, activity.revision);
        assert_eq!(policy.revision, 0);
        assert!(policy.destinations);
        assert!(activity.destinations);
    }

    #[tokio::test]
    async fn a_stale_regrant_cannot_undo_revocation() {
        let setup = Setup::new();
        let input = setup.input(false, true, true);
        let issued = setup.set(0, input).await.unwrap();
        let revoked = setup
            .service
            .revoke_firewall_read_grant(&setup.owner, setup.device, issued, setup.grantee)
            .await
            .unwrap();
        assert!(revoked > issued);
        assert_eq!(
            setup.set(issued, input).await.err().unwrap().code(),
            "FIREWALL_GRANTS_CHANGED"
        );
        assert!(setup.access(FirewallReadKind::Activity).await.is_err());
        assert_eq!(
            setup
                .service
                .revoke_firewall_read_grant(&setup.owner, setup.device, revoked, setup.grantee)
                .await
                .unwrap(),
            revoked
        );
        assert!(setup.set(revoked, input).await.unwrap() > revoked);
    }
}
