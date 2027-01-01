use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use headquarter_protocol::firewall_activity::{
    ActivityEvent, ActivityRecord, ActivityTargetKind, FirewallActivityResult,
};
use headquarter_protocol::firewall_policy::{
    PolicyCoverage, PolicyCoverageReason, PolicyRuntime, PolicySnapshot, PolicyWorkload,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

// These bounds mirror the agent's policy snapshot limits.
const MAX_WORKLOAD_ROWS: usize = 1024;
const MAX_TARGET_ID_BYTES: usize = 255;
const MAX_BINDING_TEXT_BYTES: usize = 256;
// Cap per-view memory without forgetting any row the browser can still display.
const MAX_DELIVERED_ROWS: usize = 2048;

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActivityContainer {
    #[schema(max_length = 255)]
    pub target_id: String,
    #[serde(deserialize_with = "deserialize_runtime")]
    #[schema(pattern = "^(docker|podman)$")]
    pub runtime: String,
    #[schema(max_length = 256)]
    pub instance: String,
    pub owner_uid: u32,
    #[schema(max_length = 256)]
    pub incarnation: String,
}

impl ActivityContainer {
    pub fn valid(&self) -> bool {
        matches!(self.runtime.as_str(), "docker" | "podman")
            && valid_binding_text(&self.target_id, MAX_TARGET_ID_BYTES)
            && valid_binding_text(&self.instance, MAX_BINDING_TEXT_BYTES)
            && valid_binding_text(&self.incarnation, MAX_BINDING_TEXT_BYTES)
    }

    pub(crate) fn project(
        &self,
        mut result: FirewallActivityResult,
        delivered: &mut DeliveredActivityRows,
    ) -> FirewallActivityResult {
        let (rows, deletions) = match &mut result {
            FirewallActivityResult::Page(page) => (&mut page.entries, None),
            FirewallActivityResult::Changes(page) => (&mut page.upserts, Some(&mut page.deleted)),
            FirewallActivityResult::Unchanged => return FirewallActivityResult::CursorReset,
            _ => return result,
        };
        if !self.valid()
            || rows
                .iter()
                .any(|row| !self.matches(row) && delivered.contains(&row.id))
        {
            return FirewallActivityResult::CursorReset;
        }

        // Stage changes so an oversized batch cannot partially advance tracking.
        let mut next = delivered.clone();
        if let Some(deletions) = deletions {
            deletions.retain(|id| next.remove(id));
        }
        rows.retain(|row| self.matches(row));
        if !next.record(rows) {
            return FirewallActivityResult::Oversized;
        }
        *delivered = next;
        result
    }

    fn matches(&self, row: &ActivityRecord) -> bool {
        let traffic = match &row.event {
            ActivityEvent::Allowed { traffic } | ActivityEvent::Blocked { traffic, .. } => traffic,
            ActivityEvent::Change { .. } => return false,
        };
        traffic.target.kind == ActivityTargetKind::Container
            && traffic.target.id == self.target_id
            && traffic.incarnation.as_deref() == Some(self.incarnation.as_str())
    }
}

/// Retain fingerprints only so deletion authorization does not require storing activity rows.
#[derive(Clone, Default)]
pub(crate) struct DeliveredActivityRows(Arc<HashSet<[u8; 32]>>);

impl DeliveredActivityRows {
    fn contains(&self, id: &str) -> bool {
        let fingerprint: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        self.0.contains(&fingerprint)
    }

    fn remove(&mut self, id: &str) -> bool {
        let fingerprint: [u8; 32] = Sha256::digest(id.as_bytes()).into();
        self.0.contains(&fingerprint) && Arc::make_mut(&mut self.0).remove(&fingerprint)
    }

    fn record(&mut self, rows: &[ActivityRecord]) -> bool {
        for row in rows {
            let fingerprint: [u8; 32] = Sha256::digest(row.id.as_bytes()).into();
            if self.0.contains(&fingerprint) {
                continue;
            }
            if self.0.len() == MAX_DELIVERED_ROWS {
                return false;
            }
            Arc::make_mut(&mut self.0).insert(fingerprint);
        }
        true
    }
}

/// Fixed-size fingerprints keep the catalog independent of the snapshot's display and rule data.
#[derive(PartialEq, Eq)]
pub struct ContainerBindings {
    bindings: HashSet<[u8; 32]>,
}

impl ContainerBindings {
    pub fn from_policy(snapshot: &PolicySnapshot) -> Self {
        if snapshot.workloads.len() > MAX_WORKLOAD_ROWS
            || !snapshot
                .revisions
                .inventory_revision
                .as_deref()
                .is_some_and(|revision| valid_binding_text(revision, MAX_BINDING_TEXT_BYTES))
        {
            return Self {
                bindings: HashSet::new(),
            };
        }

        let containers = snapshot
            .workloads
            .iter()
            .filter(|row| row.target.kind == ActivityTargetKind::Container);
        let mut target_counts = HashMap::new();
        for row in containers.clone() {
            *target_counts.entry(row.target.id.as_str()).or_insert(0) += 1;
        }
        let bindings = containers
            .filter(|row| target_counts.get(row.target.id.as_str()) == Some(&1))
            .filter_map(workload_fingerprint)
            .collect();
        Self { bindings }
    }

    pub fn contains(&self, container: &ActivityContainer) -> bool {
        container.valid()
            && self.bindings.contains(&binding_fingerprint(
                &container.target_id,
                &container.runtime,
                &container.instance,
                container.owner_uid,
                &container.incarnation,
            ))
    }
}

fn deserialize_runtime<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let runtime = String::deserialize(deserializer)?;
    if matches!(runtime.as_str(), "docker" | "podman") {
        Ok(runtime)
    } else {
        Err(D::Error::custom("expected docker or podman runtime"))
    }
}

fn valid_binding_text(text: &str, max_bytes: usize) -> bool {
    text.len() <= max_bytes && !text.trim().is_empty() && !text.chars().any(char::is_control)
}

fn workload_fingerprint(workload: &PolicyWorkload) -> Option<[u8; 32]> {
    if workload.target.kind != ActivityTargetKind::Container
        || workload.coverage != Some(PolicyCoverage::Unsupported)
        || workload.reason != Some(PolicyCoverageReason::FirstPacketUnverified)
    {
        return None;
    }
    let runtime = match workload.runtime? {
        PolicyRuntime::Docker => "docker",
        PolicyRuntime::Podman => "podman",
    };
    let target_id = workload.target.id.as_str();
    let instance = workload.instance.as_deref()?;
    let owner_uid = workload.owner_uid?;
    let incarnation = workload.incarnation.as_deref()?;
    if !valid_binding_text(target_id, MAX_TARGET_ID_BYTES)
        || !valid_binding_text(instance, MAX_BINDING_TEXT_BYTES)
        || !valid_binding_text(incarnation, MAX_BINDING_TEXT_BYTES)
    {
        return None;
    }
    Some(binding_fingerprint(
        target_id,
        runtime,
        instance,
        owner_uid,
        incarnation,
    ))
}

fn binding_fingerprint(
    target_id: &str,
    runtime: &str,
    instance: &str,
    owner_uid: u32,
    incarnation: &str,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    for field in [target_id, runtime, instance, incarnation] {
        digest.update(field.as_bytes());
        // Validated fields cannot contain NUL.
        digest.update([0]);
    }
    digest.update(owner_uid.to_be_bytes());
    digest.finalize().into()
}

#[cfg(test)]
mod tests {
    use headquarter_protocol::firewall_activity::{
        ActivityBlockReason, ActivityChange, ActivityChangePage, ActivityHistoryPage,
        ActivityTarget, ActivityTraffic,
    };
    use headquarter_protocol::firewall_policy::PolicyRevisions;
    use serde_json::json;

    use super::*;

    fn container() -> ActivityContainer {
        ActivityContainer {
            target_id: "workload".into(),
            runtime: "docker".into(),
            instance: "local".into(),
            owner_uid: 1000,
            incarnation: "current".into(),
        }
    }

    fn policy(container: &ActivityContainer) -> PolicySnapshot {
        PolicySnapshot {
            revisions: PolicyRevisions {
                rules_revision: "rules".into(),
                status_revision: "status".into(),
                inventory_revision: Some("inventory".into()),
            },
            policy_version: 2,
            saved_policy_version: 2,
            with_destinations: false,
            rules: vec![],
            workloads: vec![PolicyWorkload {
                target: ActivityTarget {
                    kind: ActivityTargetKind::Container,
                    id: container.target_id.clone(),
                },
                display_name: "Workload name".into(),
                runtime: Some(PolicyRuntime::Docker),
                instance: Some(container.instance.clone()),
                owner_uid: Some(container.owner_uid),
                incarnation: Some(container.incarnation.clone()),
                coverage: Some(PolicyCoverage::Unsupported),
                reason: Some(PolicyCoverageReason::FirstPacketUnverified),
            }],
            image_rules: vec![],
        }
    }

    #[test]
    fn catalog_requires_exact_unique_current_binding() {
        let container = container();
        let mut policy = policy(&container);
        let bindings = ContainerBindings::from_policy(&policy);
        assert!(bindings.contains(&container));
        policy.workloads[0].reason = Some(PolicyCoverageReason::Unbound);
        assert!(policy.validate().is_ok());
        assert!(!ContainerBindings::from_policy(&policy).contains(&container));
        policy.workloads[0].reason = Some(PolicyCoverageReason::FirstPacketUnverified);

        for other in [
            ActivityContainer {
                target_id: "other".into(),
                ..container.clone()
            },
            ActivityContainer {
                runtime: "podman".into(),
                ..container.clone()
            },
            ActivityContainer {
                instance: "remote".into(),
                ..container.clone()
            },
            ActivityContainer {
                owner_uid: 1001,
                ..container.clone()
            },
            ActivityContainer {
                incarnation: "old".into(),
                ..container.clone()
            },
        ] {
            assert!(!bindings.contains(&other));
        }

        policy.workloads.push(PolicyWorkload {
            target: ActivityTarget {
                kind: ActivityTargetKind::Application,
                id: container.target_id.clone(),
            },
            display_name: "Application with the same ID".into(),
            runtime: None,
            instance: None,
            owner_uid: None,
            incarnation: None,
            coverage: None,
            reason: None,
        });
        assert!(policy.validate().is_ok());
        assert!(ContainerBindings::from_policy(&policy).contains(&container));
        policy.workloads.pop();

        let mut duplicate = policy.workloads[0].clone();
        duplicate.incarnation = None;
        policy.workloads.push(duplicate);
        assert!(!ContainerBindings::from_policy(&policy).contains(&container));
        policy.workloads.pop();

        let inventory_revision = policy.revisions.inventory_revision.take();
        assert!(!ContainerBindings::from_policy(&policy).contains(&container));
        policy.revisions.inventory_revision = inventory_revision;

        policy.workloads[0].incarnation = Some(" ".into());
        assert!(
            !ContainerBindings::from_policy(&policy).contains(&ActivityContainer {
                incarnation: " ".into(),
                ..container
            })
        );
    }

    #[test]
    fn binding_json_enforces_runtime_and_rejects_unknown_fields() {
        let mut input = json!({
            "targetId": "workload",
            "runtime": "docker",
            "instance": "local",
            "ownerUid": 1000,
            "incarnation": "current",
        });
        assert!(
            serde_json::from_value::<ActivityContainer>(input.clone())
                .unwrap()
                .valid()
        );
        input["runtime"] = json!("Docker");
        assert!(serde_json::from_value::<ActivityContainer>(input.clone()).is_err());
        input["runtime"] = json!("podman");
        assert!(
            serde_json::from_value::<ActivityContainer>(input.clone())
                .unwrap()
                .valid()
        );
        input["unexpected"] = json!(true);
        assert!(serde_json::from_value::<ActivityContainer>(input).is_err());
    }

    fn traffic(kind: ActivityTargetKind, id: &str, incarnation: Option<&str>) -> ActivityTraffic {
        ActivityTraffic {
            target: ActivityTarget {
                kind,
                id: id.into(),
            },
            incarnation: incarnation.map(str::to_owned),
            destination: None,
            domain: None,
        }
    }

    fn allowed(kind: ActivityTargetKind, id: &str, incarnation: Option<&str>) -> ActivityEvent {
        ActivityEvent::Allowed {
            traffic: traffic(kind, id, incarnation),
        }
    }

    #[test]
    fn history_projection_keeps_exact_traffic_and_preserves_empty_page_continuation() {
        use ActivityTargetKind::{Application, Container};

        let container = container();
        let events = [
            allowed(Container, "workload", Some("current")),
            allowed(Application, "workload", Some("current")),
            allowed(Container, "other", Some("current")),
            allowed(Container, "workload", None),
            allowed(Container, "workload", Some(" ")),
            allowed(Container, "workload", Some("old")),
            ActivityEvent::Change {
                change: ActivityChange::Rules,
            },
            ActivityEvent::Blocked {
                traffic: traffic(Container, "workload", Some("current")),
                reason: ActivityBlockReason::App,
            },
        ];
        let entries = events
            .into_iter()
            .enumerate()
            .map(|(index, event)| record(&index.to_string(), event))
            .collect();

        let mut delivered = DeliveredActivityRows::default();
        let result = container.project(
            FirewallActivityResult::Page(ActivityHistoryPage {
                generation: "generation".into(),
                entries,
                recovered: true,
                has_older: true,
                can_read_changes: true,
            }),
            &mut delivered,
        );
        let FirewallActivityResult::Page(page) = result else {
            panic!("expected history page")
        };
        assert_eq!(
            page.entries
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            ["0", "7"]
        );
        assert_eq!(page.generation, "generation");
        assert!(page.recovered);
        assert!(page.has_older);
        assert!(page.can_read_changes);
        assert!(delivered.contains("0"));
        assert!(delivered.contains("7"));
        assert!(!delivered.contains("5"));

        let other = ActivityContainer {
            incarnation: "different".into(),
            ..container
        };
        let mut other_delivered = DeliveredActivityRows::default();
        let result = other.project(FirewallActivityResult::Page(page), &mut other_delivered);
        let FirewallActivityResult::Page(page) = result else {
            panic!("expected empty history page")
        };
        assert!(page.entries.is_empty());
        assert_eq!(page.generation, "generation");
        assert!(page.recovered);
        assert!(page.has_older);
        assert!(page.can_read_changes);
        assert!(matches!(
            other.project(FirewallActivityResult::Unchanged, &mut other_delivered),
            FirewallActivityResult::CursorReset
        ));
        assert!(matches!(
            other.project(FirewallActivityResult::Closed, &mut other_delivered),
            FirewallActivityResult::Closed
        ));
    }

    fn record(id: &str, event: ActivityEvent) -> ActivityRecord {
        ActivityRecord {
            id: id.into(),
            first: 1,
            last: 2,
            count: 3,
            event,
        }
    }

    fn matching_row(id: &str) -> ActivityRecord {
        record(
            id,
            allowed(ActivityTargetKind::Container, "workload", Some("current")),
        )
    }

    fn history(entries: Vec<ActivityRecord>) -> FirewallActivityResult {
        FirewallActivityResult::Page(ActivityHistoryPage {
            generation: "generation".into(),
            entries,
            recovered: false,
            has_older: false,
            can_read_changes: true,
        })
    }

    fn changes(
        upserts: Vec<ActivityRecord>,
        deleted: &[&str],
        has_more: bool,
    ) -> FirewallActivityResult {
        FirewallActivityResult::Changes(ActivityChangePage {
            generation: "generation".into(),
            upserts,
            deleted: deleted.iter().copied().map(str::to_owned).collect(),
            has_more,
        })
    }

    #[test]
    fn changes_send_only_scoped_upserts_and_delivered_deletions() {
        use ActivityTargetKind::{Application, Container};

        let container = container();
        let mut delivered = DeliveredActivityRows::default();
        let result = container.project(history(vec![matching_row("history-row")]), &mut delivered);
        assert!(matches!(result, FirewallActivityResult::Page(_)));

        let result = container.project(
            changes(
                vec![
                    matching_row("new-row"),
                    record("old", allowed(Container, "workload", Some("old"))),
                    record("missing", allowed(Container, "workload", None)),
                    record("other", allowed(Container, "other", Some("current"))),
                    record("app", allowed(Application, "workload", Some("current"))),
                    record(
                        "change",
                        ActivityEvent::Change {
                            change: ActivityChange::Rules,
                        },
                    ),
                ],
                &["history-row", "hidden-row"],
                false,
            ),
            &mut delivered,
        );
        let FirewallActivityResult::Changes(page) = result else {
            panic!("expected change page")
        };
        assert_eq!(page.generation, "generation");
        assert!(!page.has_more);
        assert_eq!(page.deleted, ["history-row"]);
        assert_eq!(page.upserts.len(), 1);
        assert_eq!(page.upserts[0].id, "new-row");

        let result = container.project(
            changes(vec![], &["history-row", "new-row", "old"], false),
            &mut delivered,
        );
        let FirewallActivityResult::Changes(page) = result else {
            panic!("expected change page")
        };
        assert_eq!(page.deleted, ["new-row"]);
    }

    #[test]
    fn changes_reset_when_a_delivered_id_changes_binding() {
        use ActivityTargetKind::{Application, Container};

        let container = container();
        let mut delivered = DeliveredActivityRows::default();
        assert!(matches!(
            container.project(history(vec![matching_row("delivered")]), &mut delivered),
            FirewallActivityResult::Page(_)
        ));

        for event in [
            allowed(Container, "workload", Some("old")),
            allowed(Container, "other", Some("current")),
            allowed(Application, "workload", Some("current")),
            ActivityEvent::Change {
                change: ActivityChange::Rules,
            },
        ] {
            let result = container.project(
                changes(
                    vec![matching_row("extra"), record("delivered", event)],
                    &[],
                    true,
                ),
                &mut delivered,
            );
            assert!(matches!(result, FirewallActivityResult::CursorReset));
            assert!(delivered.contains("delivered"));
            assert!(!delivered.contains("extra"));
        }

        let result = container.project(
            history(vec![record(
                "delivered",
                allowed(Container, "workload", Some("old")),
            )]),
            &mut delivered,
        );
        assert!(matches!(result, FirewallActivityResult::CursorReset));
    }

    #[test]
    fn changes_preserve_empty_batches_with_more() {
        let mut delivered = DeliveredActivityRows::default();
        let result = container().project(
            changes(
                vec![record(
                    "hidden",
                    allowed(ActivityTargetKind::Container, "other", Some("current")),
                )],
                &["hidden-deletion"],
                true,
            ),
            &mut delivered,
        );
        let FirewallActivityResult::Changes(page) = result else {
            panic!("expected change page")
        };
        assert_eq!(page.generation, "generation");
        assert!(page.has_more);
        assert!(page.deleted.is_empty());
        assert!(page.upserts.is_empty());
    }

    #[test]
    fn delivered_rows_overflow_without_partial_tracking() {
        let container = container();
        let mut delivered = DeliveredActivityRows::default();
        let entries = (0..MAX_DELIVERED_ROWS)
            .map(|index| matching_row(&index.to_string()))
            .collect();
        assert!(matches!(
            container.project(history(entries), &mut delivered),
            FirewallActivityResult::Page(_)
        ));
        assert!(matches!(
            container.project(history(vec![matching_row("older")]), &mut delivered),
            FirewallActivityResult::Oversized
        ));

        let result = container.project(
            changes(
                vec![matching_row("first"), matching_row("second")],
                &["0"],
                false,
            ),
            &mut delivered,
        );
        assert!(matches!(result, FirewallActivityResult::Oversized));
        assert!(!delivered.contains("older"));
        assert!(!delivered.contains("first"));
        assert!(!delivered.contains("second"));

        let result = container.project(
            changes(vec![matching_row("new")], &["0"], false),
            &mut delivered,
        );
        let FirewallActivityResult::Changes(page) = result else {
            panic!("a deletion should free capacity for a new upsert")
        };
        assert_eq!(page.deleted, ["0"]);
        assert_eq!(page.upserts[0].id, "new");
    }
}
