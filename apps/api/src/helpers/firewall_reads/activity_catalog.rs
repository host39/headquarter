//! Short-lived container binding proof from an authorized live Policy read.

use std::collections::HashMap;

use headquarter_core::FirewallReadAuthorization;
use headquarter_protocol::firewall_policy::FirewallPolicyResult;
use jiff::Timestamp;

use crate::helpers::firewall_reads::activity::ScopedActivity;
use crate::helpers::firewall_reads::activity_container::ContainerBindings;
use crate::helpers::firewall_reads::{
    ConnectionId, DeviceStamp, Duration, Instant, Scope, Secret, Uuid, authority_current,
    random_secret,
};

const LIFETIME: Duration = Duration::from_secs(30);
const MAX_CATALOGS: usize = 64;

pub(super) struct Catalog {
    pub(super) connection: ConnectionId,
    pub(super) authority: FirewallReadAuthorization,
    stamp: DeviceStamp,
    inventory: String,
    bindings: ContainerBindings,
    epoch: Secret,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct ActivityCatalogs(HashMap<Scope, Catalog>);

impl ActivityCatalogs {
    pub(super) fn observe(
        &mut self,
        destination: (Uuid, Option<Scope>),
        enrollment: (DeviceStamp, &ConnectionId),
        authority: FirewallReadAuthorization,
        result: &FirewallPolicyResult,
        requested: bool,
        now: Instant,
    ) {
        let (device, scope) = destination;
        if !requested && !self.0.keys().any(|key| key.device == device) {
            return;
        }
        let (stamp, connection) = enrollment;
        let FirewallPolicyResult::Available(snapshot) = result else {
            self.0
                .retain(|key, _| key.device != device || scope.is_some_and(|scope| scope != *key));
            return;
        };
        let Some(inventory) = &snapshot.revisions.inventory_revision else {
            self.0.retain(|key, _| key.device != device);
            return;
        };
        let bindings = ContainerBindings::from_policy(snapshot);
        self.0.retain(|key, entry| {
            now < entry.expires
                && entry.connection.live()
                && (key.device != device
                    || (entry.connection.same(connection)
                        && entry.stamp == stamp
                        && entry.inventory == *inventory
                        && entry.bindings == bindings))
        });
        let Some(scope) = scope.filter(|_| requested) else {
            return;
        };
        if self.0.len() >= MAX_CATALOGS && !self.0.contains_key(&scope) {
            return;
        }
        let Some(epoch) = random_secret() else {
            self.0.remove(&scope);
            return;
        };

        self.0.insert(
            scope,
            Catalog {
                connection: connection.clone(),
                authority,
                stamp,
                inventory: inventory.clone(),
                bindings,
                epoch,
                expires: now + LIFETIME,
            },
        );
    }

    pub(super) fn epoch(
        &self,
        scope: Scope,
        enrollment: (DeviceStamp, &ConnectionId),
        binding: &ScopedActivity,
        now: Instant,
        wall: Timestamp,
    ) -> Option<Secret> {
        let (stamp, connection) = enrollment;
        self.0
            .get(&scope)
            .filter(|catalog| {
                now < catalog.expires
                    && catalog.connection.live()
                    && catalog.connection.same(connection)
                    && catalog.stamp == stamp
                    && catalog.authority == binding.policy
                    && authority_current(catalog.authority, wall)
                    && catalog.bindings.contains(&binding.selection)
            })
            .map(|catalog| catalog.epoch)
    }

    pub(super) fn observe_connection(
        &mut self,
        device: Uuid,
        connection: &ConnectionId,
        stamp: Option<DeviceStamp>,
    ) {
        self.0.retain(|scope, catalog| {
            scope.device != device
                || (catalog.connection.same(connection) && Some(catalog.stamp) == stamp)
        });
    }

    pub(super) fn retain(&mut self, keep: impl FnMut(&Scope, &mut Catalog) -> bool) {
        self.0.retain(keep);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use headquarter_protocol::firewall_policy::PolicySnapshot;
    use serde_json::json;

    use super::*;
    use crate::helpers::firewall_reads::ActivityContainer;

    #[test]
    fn sessionless_policy_replacement_cannot_revive_a_scoped_receipt() {
        let owner = Uuid::now_v7();
        let scope = Scope {
            device: Uuid::now_v7(),
            caller: owner,
            session: Uuid::now_v7(),
        };
        let lifetime = Arc::new(());
        let connection = ConnectionId::new(&lifetime);
        let stamp = DeviceStamp::default();
        let now = Instant::now();
        let wall = Timestamp::now();
        let binding = ScopedActivity {
            selection: serde_json::from_value::<ActivityContainer>(json!({
                "targetId":"job","runtime":"docker","instance":"system","ownerUid":0,"incarnation":"first"
            })).unwrap(),
            policy: FirewallReadAuthorization {
                owner, device_revision: 0, revision: 1, destinations: false, expires_at: None,
            },
        };
        let snapshot = |incarnation, reason| {
            FirewallPolicyResult::Available(
            serde_json::from_value::<PolicySnapshot>(json!({
                "revisions":{"rules_revision":"r1","status_revision":"s1","inventory_revision":"i1"},
                "policy_version":1,"saved_policy_version":1,"rules":[],
                "workloads":[{
                    "target":{"kind":"container","id":"job"},"display_name":"Job","runtime":"docker",
                    "instance":"system","owner_uid":0,"incarnation":incarnation,
                    "coverage":"unsupported","reason":reason
                }]
            })).unwrap(),
        )
        };
        let mut catalogs = ActivityCatalogs::default();
        let enrollment = (stamp, &connection);
        catalogs.observe(
            (scope.device, Some(scope)),
            enrollment,
            binding.policy,
            &snapshot("first", "first_packet_unverified"),
            true,
            now,
        );
        let first = catalogs
            .epoch(scope, enrollment, &binding, now, wall)
            .unwrap();
        assert!(
            catalogs
                .epoch(scope, enrollment, &binding, now + LIFETIME, wall)
                .is_none()
        );
        catalogs.observe(
            (scope.device, None),
            enrollment,
            binding.policy,
            &snapshot("second", "first_packet_unverified"),
            false,
            now,
        );
        assert!(
            catalogs
                .epoch(scope, enrollment, &binding, now, wall)
                .is_none()
        );
        catalogs.observe(
            (scope.device, Some(scope)),
            enrollment,
            binding.policy,
            &snapshot("first", "first_packet_unverified"),
            true,
            now,
        );
        assert!(
            catalogs
                .epoch(scope, enrollment, &binding, now, wall)
                .is_some_and(|current| current != first)
        );
        catalogs.observe(
            (scope.device, Some(scope)),
            enrollment,
            binding.policy,
            &snapshot("first", "unbound"),
            true,
            now,
        );
        assert!(
            catalogs
                .epoch(scope, enrollment, &binding, now, wall)
                .is_none()
        );
    }
}
