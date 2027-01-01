//! One short, locally scoped policy snapshot. Destination details are outside this contract.

use std::path::Path;
use std::time::{Duration, Instant};

use headquarter_protocol::firewall_policy::{
    PolicyCacheSettings, PolicyCacheStamp, PolicyConditional,
};
pub use headquarter_protocol::firewall_policy::{
    PolicyCoverage, PolicyCoverageReason, PolicyMode, PolicyRevisions, PolicyRule, PolicyRuntime,
    PolicySnapshot, PolicyTarget, PolicyTargetKind, PolicyWorkload,
};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use crate::modules::palladium::{
    MAX_WAIT, ReadError, ReadQuery, close_session, open_scoped_session, read_query,
};

const POLICY_READ: &str = "policy.read";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicySnapshotError {
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error("firewall policy or inventory changed during the read")]
    Changed,
}

#[derive(Deserialize)]
struct Rules {
    revisions: PolicyRevisions,
    policy_version: u8,
    saved_policy_version: u8,
    rules: Vec<PolicyRule>,
}

#[derive(Deserialize)]
struct Workloads {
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

struct CapabilityReply {
    scope: Capabilities,
    cache: Option<PolicyCacheSettings>,
}

impl CapabilityReply {
    fn stamp(&self) -> Option<PolicyCacheStamp> {
        let stamp = PolicyCacheStamp {
            device: self.scope.device.clone(),
            grant_generation: self.scope.grant_generation.clone(),
            cache: self.cache.clone()?,
            revisions: self.scope.revisions.clone(),
        };
        stamp.can_reuse().then_some(stamp)
    }
}

pub(crate) enum ConditionalSnapshot {
    Full(PolicySnapshot, Option<PolicyCacheStamp>),
    Unchanged(PolicyCacheStamp),
}

type ScopedRead<'a> = dyn FnMut(ReadQuery<'static>) -> Result<Value, ReadError> + 'a;

/// Reads rules and workloads in a session restricted to `policy.read`. A single deadline
/// bounds the entire exchange. No broader session or unscoped read is attempted on failure.
pub fn read_policy_snapshot(
    path: &Path,
    deadline: Instant,
) -> Result<PolicySnapshot, PolicySnapshotError> {
    with_policy_session(path, deadline, snapshot)
}

pub(crate) fn read_conditional_policy(
    path: &Path,
    condition: &PolicyConditional,
    deadline: Instant,
) -> Result<ConditionalSnapshot, PolicySnapshotError> {
    with_policy_session(path, deadline, |read| conditional_snapshot(read, condition))
}

fn with_policy_session<T>(
    path: &Path,
    deadline: Instant,
    run: impl FnOnce(&mut ScopedRead<'_>) -> Result<T, PolicySnapshotError>,
) -> Result<T, PolicySnapshotError> {
    let now = Instant::now();
    let deadline = deadline.min(now + MAX_WAIT);
    let close_budget =
        (deadline.saturating_duration_since(now) / 4).min(Duration::from_millis(250));
    let read_deadline = deadline - close_budget;
    let token = open_scoped_session(path, &[POLICY_READ], read_deadline)?;
    let result = run(&mut |query| read_query(path, query, Some(&token), read_deadline));
    let closed = close_session(path, &token, deadline);
    let value = result?;
    closed?;
    Ok(value)
}

fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ReadError> {
    serde_json::from_value(value).map_err(|_| ReadError::Incompatible)
}

fn snapshot(read: &mut ScopedRead<'_>) -> Result<PolicySnapshot, PolicySnapshotError> {
    let before = capabilities(read(ReadQuery::Capabilities)?)?;
    read_snapshot(read, &before.scope).map(|(snapshot, _)| snapshot)
}

fn conditional_snapshot(
    mut read: impl FnMut(ReadQuery<'static>) -> Result<Value, ReadError>,
    condition: &PolicyConditional,
) -> Result<ConditionalSnapshot, PolicySnapshotError> {
    let before = capabilities(read(ReadQuery::Capabilities)?)?;
    let stamp = match before.stamp() {
        Some(stamp) if condition.known.as_ref() == Some(&stamp) => {
            return Ok(ConditionalSnapshot::Unchanged(stamp));
        }
        stamp => stamp,
    };
    let (snapshot, after) = read_snapshot(read, &before.scope)?;
    let proof = stamp.filter(|stamp| after.stamp().as_ref() == Some(stamp));
    Ok(ConditionalSnapshot::Full(snapshot, proof))
}

fn read_snapshot(
    mut read: impl FnMut(ReadQuery<'static>) -> Result<Value, ReadError>,
    before: &Capabilities,
) -> Result<(PolicySnapshot, CapabilityReply), PolicySnapshotError> {
    let mut rules = read(ReadQuery::Rules)?;
    for row in rules["rules"]
        .as_array_mut()
        .ok_or(ReadError::Incompatible)?
    {
        let row = row.as_object_mut().ok_or(ReadError::Incompatible)?;
        row.remove("sites");
        row.remove("effective_sites");
    }
    let rules: Rules = decode(nest_revisions(rules))?;
    let mut workload_reply = read(ReadQuery::Workloads)?;
    let workload_rows = workload_reply["workloads"]
        .as_array_mut()
        .ok_or(ReadError::Incompatible)?;
    if workload_rows
        .iter()
        .any(|row| row["target"]["kind"] == "container" && row.get("incarnation").is_none())
    {
        return Err(ReadError::Incompatible.into());
    }
    for row in workload_rows {
        if row["target"]["kind"] == "application" && row.get("incarnation").is_none() {
            row["incarnation"] = Value::Null;
        }
    }
    let workloads: Workloads = decode(nest_revisions(workload_reply))?;
    let after = capabilities(read(ReadQuery::Capabilities)?)?;
    if *before != after.scope
        || before.revisions != rules.revisions
        || before.revisions != workloads.revisions
    {
        return Err(PolicySnapshotError::Changed);
    }
    let snapshot = PolicySnapshot {
        revisions: before.revisions.clone(),
        policy_version: rules.policy_version,
        saved_policy_version: rules.saved_policy_version,
        rules: rules.rules,
        workloads: workloads.workloads,
    };
    snapshot.validate().map_err(|error| match error {
        headquarter_protocol::firewall_policy::InvalidPolicySnapshot::Oversized => {
            ReadError::Oversized
        }
        headquarter_protocol::firewall_policy::InvalidPolicySnapshot::Invalid => {
            ReadError::Incompatible
        }
    })?;
    Ok((snapshot, after))
}

fn nest_revisions(mut value: Value) -> Value {
    if let Some(map) = value.as_object_mut() {
        let revisions: serde_json::Map<_, _> =
            ["rules_revision", "status_revision", "inventory_revision"]
                .into_iter()
                .filter_map(|key| map.remove(key).map(|field| (key.to_owned(), field)))
                .collect();
        map.insert("revisions".to_owned(), Value::Object(revisions));
    }
    value
}

fn capabilities(mut value: Value) -> Result<CapabilityReply, ReadError> {
    let cache = value
        .as_object_mut()
        .and_then(|object| object.remove("cache"))
        .and_then(|cache| decode(cache).ok());
    let scope: Capabilities = decode(value)?;
    let revisions = &scope.revisions;
    if scope.permissions != [POLICY_READ]
        || !["rules", "workloads"]
            .iter()
            .all(|op| scope.operations.iter().any(|item| item == op))
    {
        return Err(ReadError::PermissionDenied);
    }
    if ![
        &scope.device,
        &scope.grant_generation,
        &revisions.rules_revision,
        &revisions.status_revision,
    ]
    .into_iter()
    .chain(revisions.inventory_revision.as_ref())
    .all(|value| !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control))
    {
        return Err(ReadError::Incompatible);
    }
    Ok(CapabilityReply { scope, cache })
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
        snapshot(&mut |_| Ok(replies.next().expect("read fixture")))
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

    fn cache_enabled() -> [Value; 4] {
        let mut replies = example(true);
        let settings = json!({
            "enabled":true, "generation":"device:cache:1", "status_ttl_seconds":300,
            "rules_ttl_seconds":900, "activity_ttl_seconds":600, "max_memory_mb":64,
        });
        replies[0]["cache"] = settings.clone();
        replies[3]["cache"] = settings;
        replies
    }

    fn conditional_project(
        replies: [Value; 4],
        known: Option<PolicyCacheStamp>,
    ) -> Result<ConditionalSnapshot, PolicySnapshotError> {
        let mut replies = replies.into_iter();
        conditional_snapshot(
            |_| Ok(replies.next().expect("read fixture")),
            &PolicyConditional { known },
        )
    }

    fn conditional_exchanges(capability: &Value, close: Value) -> Vec<(Value, Vec<u8>)> {
        vec![
            wire(
                json!({"version":2,"op":"open_scoped_session","grants":["policy.read"]}),
                json!({"ok":true,"result":{"session":"policy-cache-fixture"}}),
            ),
            wire(
                json!({"version":2,"op":"capabilities","session":"policy-cache-fixture"}),
                json!({"ok":true,"result":capability}),
            ),
            wire(
                json!({"version":2,"op":"close_session","session":"policy-cache-fixture"}),
                close,
            ),
        ]
    }

    #[test]
    fn matching_policy_stamp_requires_a_fresh_scoped_capability_read_and_close() {
        let [capability, ..] = cache_enabled();
        let expected = capabilities(capability.clone()).unwrap().stamp().unwrap();
        let condition = PolicyConditional {
            known: Some(expected.clone()),
        };
        let exchanges =
            conditional_exchanges(&capability, json!({"ok":true,"result":{"closed":true}}));
        with_exchanges(exchanges, |path| {
            let result =
                read_conditional_policy(path, &condition, Instant::now() + MAX_WAIT).unwrap();
            let ConditionalSnapshot::Unchanged(stamp) = result else {
                panic!("expected matching cache proof");
            };
            assert_eq!(stamp, expected);
        });

        let exchanges = conditional_exchanges(
            &capability,
            json!({"ok":false,"error":{"code":"permission_denied"}}),
        );
        with_exchanges(exchanges, |path| {
            let result = read_conditional_policy(path, &condition, Instant::now() + MAX_WAIT);
            assert_eq!(result.err(), Some(ReadError::PermissionDenied.into()));
        });
    }

    #[test]
    fn policy_stamp_mismatches_and_forced_reads_fetch_coherent_full_data() {
        let replies = cache_enabled();
        let fresh = capabilities(replies[0].clone()).unwrap().stamp().unwrap();
        let mutations: [fn(&mut PolicyCacheStamp); 8] = [
            |stamp| stamp.device.push_str(":other"),
            |stamp| stamp.grant_generation.push_str(":new"),
            |stamp| stamp.cache.generation.push_str(":new"),
            |stamp| stamp.cache.status_ttl_seconds += 1,
            |stamp| stamp.cache.max_memory_mb += 1,
            |stamp| stamp.revisions.rules_revision.push_str(":new"),
            |stamp| stamp.revisions.status_revision.push_str(":new"),
            |stamp| stamp.revisions.inventory_revision = None,
        ];
        let known_stamps = mutations.into_iter().map(|mutate| {
            let mut outdated = fresh.clone();
            mutate(&mut outdated);
            Some(outdated)
        });
        for known in std::iter::once(None).chain(known_stamps) {
            let result = conditional_project(replies.clone(), known).unwrap();
            let ConditionalSnapshot::Full(snapshot, stamp) = result else {
                panic!("expected fresh policy snapshot");
            };
            assert_eq!(snapshot.revisions, fresh.revisions);
            assert_eq!(stamp.as_ref(), Some(&fresh));
        }
    }

    #[test]
    fn a_disabled_unstable_or_unsafe_cache_cannot_attest_to_policy_reuse() {
        let fresh = capabilities(cache_enabled()[0].clone())
            .unwrap()
            .stamp()
            .unwrap();
        let invalid: [fn(&mut [Value; 4]); 4] = [
            |replies| replies[0]["cache"]["enabled"] = json!(false),
            |replies| replies[0]["cache"]["rules_ttl_seconds"] = json!(0),
            |replies| replies[0]["cache"]["max_memory_mb"] = json!(u64::MAX),
            |replies| replies[3]["cache"]["generation"] = json!("device:cache:2"),
        ];
        for invalidate in invalid {
            let mut replies = cache_enabled();
            invalidate(&mut replies);
            let mut outdated = fresh.clone();
            outdated.cache.generation.push_str(":old");
            let result = conditional_project(replies, Some(outdated)).unwrap();
            assert!(matches!(result, ConditionalSnapshot::Full(_, None)));
        }
        let mut replies = cache_enabled();
        replies[0]["permissions"] = json!(["policy.read", "destinations.read"]);
        let result = conditional_project(replies, Some(fresh));
        assert_eq!(result.err(), Some(ReadError::PermissionDenied.into()));
    }
}
