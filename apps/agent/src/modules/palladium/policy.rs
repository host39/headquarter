//! One short, locally scoped policy snapshot. Destination details are outside this contract.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::modules::palladium::{
    MAX_WAIT, ReadError, ReadQuery, close_session, exchange, read_query, session_token,
};

const MAX_ROWS: usize = 1024;
const POLICY_READ: &str = "policy.read";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicySnapshotError {
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error("firewall policy or inventory changed during the read")]
    Changed,
}

/// Only fields needed to describe saved rules, observed enforcement, and workload identity.
#[derive(Debug, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub revisions: PolicyRevisions,
    pub policy_version: u8,
    pub saved_policy_version: u8,
    pub rules: Vec<PolicyRule>,
    pub workloads: Vec<PolicyWorkload>,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct PolicyRevisions {
    pub rules_revision: String,
    pub status_revision: String,
    pub inventory_revision: Option<String>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct PolicyTarget {
    pub kind: PolicyTargetKind,
    pub id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyTargetKind {
    Application,
    Container,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    Allow,
    Block,
    Limit,
    Except,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCoverage {
    Active,
    Inactive,
    Unsupported,
    Offline,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct PolicyRule {
    pub target: PolicyTarget,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub saved_mode: Option<PolicyMode>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub effective_mode: Option<PolicyMode>,
    pub coverage: PolicyCoverage,
    pub pending: bool,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct PolicyWorkload {
    pub target: PolicyTarget,
    pub display_name: String,
    pub runtime: Option<PolicyRuntime>,
    pub instance: Option<String>,
    pub owner_uid: Option<u32>,
    pub incarnation: Option<String>,
    pub coverage: Option<PolicyCoverage>,
    pub reason: Option<PolicyCoverageReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRuntime {
    Docker,
    Podman,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyCoverageReason {
    FirstPacketUnverified,
    ContainerStopped,
    RuntimeOffline,
    MissingContainer,
    RepairBinding,
    Unbound,
}

#[derive(Deserialize)]
struct Rules {
    #[serde(flatten)]
    revisions: PolicyRevisions,
    policy_version: u8,
    saved_policy_version: u8,
    rules: Vec<PolicyRule>,
}

#[derive(Deserialize)]
struct Workloads {
    #[serde(flatten)]
    revisions: PolicyRevisions,
    workloads: Vec<PolicyWorkload>,
}

#[derive(PartialEq, Eq, Deserialize)]
struct Capabilities {
    device: String,
    grant_generation: String,
    permissions: Vec<String>,
    operations: Vec<String>,
    revisions: PolicyRevisions,
}

#[derive(Serialize)]
struct OpenPolicyScope {
    op: &'static str,
    grants: [&'static str; 1],
}

/// Reads rules and workloads in a session restricted to `policy.read`. A single deadline
/// bounds the entire exchange. No broader session or unscoped read is attempted on failure.
pub fn read_policy_snapshot(
    path: &Path,
    deadline: Instant,
) -> Result<PolicySnapshot, PolicySnapshotError> {
    let now = Instant::now();
    let deadline = deadline.min(now + MAX_WAIT);
    let close_budget =
        (deadline.saturating_duration_since(now) / 4).min(Duration::from_millis(250));
    let read_deadline = deadline - close_budget;
    let scope = exchange(
        path,
        OpenPolicyScope {
            op: "open_scoped_session",
            grants: [POLICY_READ],
        },
        None,
        read_deadline,
        |result| session_token(result).is_some(),
    )?;
    let token = session_token(&scope).ok_or(ReadError::Incompatible)?;
    let result = snapshot(|query| read_query(path, query, Some(token), read_deadline));
    let closed = close_session(path, token, deadline);
    let snapshot = result?;
    closed?;
    Ok(snapshot)
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ReadError> {
    serde_json::from_value(value).map_err(|_| ReadError::Incompatible)
}

fn snapshot(
    mut read: impl FnMut(ReadQuery<'static>) -> Result<Value, ReadError>,
) -> Result<PolicySnapshot, PolicySnapshotError> {
    let before = capabilities(read(ReadQuery::Capabilities)?)?;
    let rules: Rules = decode(read(ReadQuery::Rules)?)?;
    let workload_reply = read(ReadQuery::Workloads)?;
    let workload_rows = workload_reply["workloads"]
        .as_array()
        .ok_or(ReadError::Incompatible)?;
    if workload_rows
        .iter()
        .any(|row| row["target"]["kind"] == "container" && row.get("incarnation").is_none())
    {
        return Err(ReadError::Incompatible.into());
    }
    let workloads: Workloads = decode(workload_reply)?;
    let after = capabilities(read(ReadQuery::Capabilities)?)?;
    if before != after
        || before.revisions != rules.revisions
        || before.revisions != workloads.revisions
    {
        return Err(PolicySnapshotError::Changed);
    }
    if rules.rules.len() > MAX_ROWS || workloads.workloads.len() > MAX_ROWS {
        return Err(ReadError::Oversized.into());
    }
    let live_bindings: BTreeSet<_> = workloads
        .workloads
        .iter()
        .filter(|row| {
            row.reason == Some(PolicyCoverageReason::FirstPacketUnverified)
                && row.incarnation.is_some()
        })
        .map(|row| &row.target)
        .collect();
    if ![rules.policy_version, rules.saved_policy_version]
        .iter()
        .all(|version| matches!(version, 1 | 2))
        || !distinct_targets(rules.rules.iter().map(|row| &row.target))
        || !distinct_targets(workloads.workloads.iter().map(|row| &row.target))
        || !rules
            .rules
            .iter()
            .all(|row| valid_rule(row, &live_bindings))
        || !workloads
            .workloads
            .iter()
            .all(|row| valid_workload(row, before.revisions.inventory_revision.is_some()))
    {
        return Err(ReadError::Incompatible.into());
    }
    Ok(PolicySnapshot {
        revisions: before.revisions,
        policy_version: rules.policy_version,
        saved_policy_version: rules.saved_policy_version,
        rules: rules.rules,
        workloads: workloads.workloads,
    })
}

fn capabilities(value: Value) -> Result<Capabilities, ReadError> {
    let capability: Capabilities = decode(value)?;
    let revisions = &capability.revisions;
    if capability.permissions != [POLICY_READ]
        || !["rules", "workloads"]
            .iter()
            .all(|op| capability.operations.iter().any(|item| item == op))
    {
        return Err(ReadError::PermissionDenied);
    }
    if ![
        &capability.device,
        &capability.grant_generation,
        &revisions.rules_revision,
        &revisions.status_revision,
    ]
    .into_iter()
    .chain(revisions.inventory_revision.as_ref())
    .all(|value| bounded(value, 256))
    {
        return Err(ReadError::Incompatible);
    }
    Ok(capability)
}

fn distinct_targets<'a>(targets: impl Iterator<Item = &'a PolicyTarget>) -> bool {
    let mut seen = BTreeSet::new();
    targets
        .into_iter()
        .all(|target| bounded(&target.id, 255) && seen.insert(target))
}

fn bounded(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

fn valid_rule(rule: &PolicyRule, live_bindings: &BTreeSet<&PolicyTarget>) -> bool {
    match (rule.target.kind, rule.coverage) {
        (PolicyTargetKind::Application, PolicyCoverage::Active) => rule.effective_mode.is_some(),
        (PolicyTargetKind::Container, PolicyCoverage::Unsupported) => {
            live_bindings.contains(&rule.target) && rule.effective_mode.is_none()
        }
        (PolicyTargetKind::Container, PolicyCoverage::Offline) => {
            !live_bindings.contains(&rule.target) && rule.effective_mode.is_none()
        }
        (PolicyTargetKind::Application, PolicyCoverage::Inactive) => rule.effective_mode.is_none(),
        _ => false,
    }
}

fn valid_workload(row: &PolicyWorkload, inventory_available: bool) -> bool {
    if !bounded(&row.display_name, 256) {
        return false;
    }
    match row.target.kind {
        PolicyTargetKind::Application => {
            row.runtime.is_none()
                && row.instance.is_none()
                && row.owner_uid.is_none()
                && row.incarnation.is_none()
                && row.coverage.is_none()
                && row.reason.is_none()
        }
        PolicyTargetKind::Container => {
            inventory_available
                && row.runtime.is_some()
                && row
                    .instance
                    .as_deref()
                    .is_some_and(|instance| bounded(instance, 256))
                && row.owner_uid.is_some()
                && match (&row.incarnation, row.coverage, row.reason) {
                    (
                        Some(incarnation),
                        Some(PolicyCoverage::Unsupported),
                        Some(
                            PolicyCoverageReason::FirstPacketUnverified
                            | PolicyCoverageReason::Unbound,
                        ),
                    ) => bounded(incarnation, 256),
                    (
                        None,
                        Some(PolicyCoverage::Offline),
                        Some(
                            PolicyCoverageReason::ContainerStopped
                            | PolicyCoverageReason::RuntimeOffline
                            | PolicyCoverageReason::MissingContainer
                            | PolicyCoverageReason::RepairBinding
                            | PolicyCoverageReason::Unbound,
                        ),
                    ) => true,
                    _ => false,
                }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::modules::palladium::tests::{wire, with_exchanges};

    fn example(inventory: bool) -> [Value; 4] {
        let mut revisions =
            json!({"rules_revision":"device:rules:1", "status_revision":"device:status:1:true"});
        if inventory {
            revisions["inventory_revision"] = json!("watcher:report");
        }
        let capabilities = json!({
            "version":2, "device":"local", "grant_generation":"device:grants:1",
            "permissions":["policy.read"], "operations":["capabilities", "rules", "workloads"],
            "revisions":revisions, "cache":{"enabled":false,"generation":"device",
                "status_ttl_seconds":0, "rules_ttl_seconds":0, "activity_ttl_seconds":0, "max_memory_mb":0}
        });
        let container = json!({"kind":"container","id":"example-container"});
        let mut rules = revisions.clone();
        if !inventory {
            rules["inventory_revision"] = Value::Null;
        }
        rules["policy_version"] = json!(2);
        rules["saved_policy_version"] = json!(1);
        rules["rules"] = json!([
            {"target":{"kind":"application","id":"/usr/bin/pending"},"saved_mode":null,
                "effective_mode":"limit","coverage":"active","pending":true},
            {"target":container,"saved_mode":"allow","effective_mode":null,
                "coverage": if inventory { "unsupported" } else { "offline" },"pending":false}
        ]);
        let mut workloads = revisions;
        workloads["workloads"] = if inventory {
            json!([{"target":container,"display_name":"worker","runtime":"podman","instance":"podman-user",
                "owner_uid":1001,"incarnation":"watcher:incarnation","coverage":"unsupported","reason":"first_packet_unverified"}])
        } else {
            json!([])
        };
        [capabilities.clone(), rules, workloads, capabilities]
    }

    #[test]
    fn opens_policy_only_scope_and_keeps_reported_policy_semantics() {
        let operations = ["capabilities", "rules", "workloads", "capabilities"];
        let mut exchanges = vec![wire(
            json!({"version":2,"op":"open_scoped_session","grants":["policy.read"]}),
            json!({"ok":true,"result":{"session":"policy-fixture"}}),
        )];
        for (op, result) in operations.into_iter().zip(example(true)) {
            exchanges.push(wire(
                json!({"version":2,"op":op,"session":"policy-fixture"}),
                json!({"ok":true,"result":result}),
            ));
        }
        exchanges.push(wire(
            json!({"version":2,"op":"close_session","session":"policy-fixture"}),
            json!({"ok":true,"result":{"closed":true}}),
        ));
        let snapshot = with_exchanges(exchanges, |path| {
            read_policy_snapshot(path, Instant::now() + MAX_WAIT).unwrap()
        });
        assert_eq!(
            (snapshot.policy_version, snapshot.saved_policy_version),
            (2, 1)
        );
        assert_eq!(snapshot.rules[0].saved_mode, None);
        assert_eq!(snapshot.rules[0].effective_mode, Some(PolicyMode::Limit));
        assert!(snapshot.rules[0].pending);
        assert_eq!(snapshot.rules[1].coverage, PolicyCoverage::Unsupported);
        assert_eq!(snapshot.rules[1].effective_mode, None);
        assert_eq!(
            snapshot.workloads[0].incarnation.as_deref(),
            Some("watcher:incarnation")
        );
    }

    fn project(replies: [Value; 4]) -> Result<PolicySnapshot, PolicySnapshotError> {
        let mut replies = replies.into_iter();
        snapshot(|_| Ok(replies.next().expect("read fixture")))
    }

    #[test]
    fn fails_closed_on_changed_or_broader_scope_and_inconsistent_coverage() {
        let mut replies = example(true);
        replies[3]["revisions"]["inventory_revision"] = json!("watcher:new");
        assert_eq!(project(replies), Err(PolicySnapshotError::Changed));
        let mut replies = example(true);
        replies[2]["status_revision"] = json!("device:status:2:false");
        assert_eq!(project(replies), Err(PolicySnapshotError::Changed));
        let mut replies = example(true);
        replies[0]["permissions"] = json!(["policy.read", "destinations.read"]);
        assert_eq!(project(replies), Err(ReadError::PermissionDenied.into()));
        let mut replies = example(true);
        replies[1]["rules"][1]["coverage"] = json!("active");
        assert_eq!(project(replies), Err(ReadError::Incompatible.into()));
        let mut replies = example(true);
        replies[2]["workloads"][0]["reason"] = json!("unbound");
        assert_eq!(project(replies), Err(ReadError::Incompatible.into()));
        let mut replies = example(true);
        replies[2]["workloads"][0]
            .as_object_mut()
            .unwrap()
            .remove("incarnation");
        assert_eq!(project(replies), Err(ReadError::Incompatible.into()));
    }

    #[test]
    fn closes_a_scope_after_a_denied_read_without_falling_back() {
        let exchanges = vec![
            wire(
                json!({"version":2,"op":"open_scoped_session","grants":["policy.read"]}),
                json!({"ok":true,"result":{"session":"policy-fixture"}}),
            ),
            wire(
                json!({"version":2,"op":"capabilities","session":"policy-fixture"}),
                json!({"ok":false,"error":{"code":"permission_denied"}}),
            ),
            wire(
                json!({"version":2,"op":"close_session","session":"policy-fixture"}),
                json!({"ok":true,"result":{"closed":true}}),
            ),
        ];
        let result = with_exchanges(exchanges, |path| {
            read_policy_snapshot(path, Instant::now() + MAX_WAIT)
        });
        assert_eq!(result, Err(ReadError::PermissionDenied.into()));
    }

    #[test]
    fn keeps_offline_saved_rules_for_an_unavailable_inventory() {
        let snapshot = project(example(false)).unwrap();
        assert!(snapshot.revisions.inventory_revision.is_none());
        assert!(snapshot.workloads.is_empty());
        assert_eq!(snapshot.rules[1].saved_mode, Some(PolicyMode::Allow));
        assert_eq!(snapshot.rules[1].coverage, PolicyCoverage::Offline);
        assert_eq!(snapshot.rules[1].effective_mode, None);
    }
}
