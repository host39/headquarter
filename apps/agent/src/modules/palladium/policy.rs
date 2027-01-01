//! One short policy snapshot under the exact grants of the requested projection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use headquarter_protocol::firewall_policy::{
    PolicyCacheSettings, PolicyCacheStamp, PolicyConditional, PolicyImageRule, PolicyNetworks,
    PolicyRuleDestinations,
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
const DESTINATIONS_READ: &str = "destinations.read";

fn grants(with_destinations: bool) -> &'static [&'static str] {
    if with_destinations {
        &[POLICY_READ, DESTINATIONS_READ]
    } else {
        &[POLICY_READ]
    }
}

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
    #[serde(default)]
    image_rules: Vec<ObservedImageRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedImageRule {
    repository: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    saved_mode: Option<PolicyMode>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    effective_mode: Option<PolicyMode>,
    coverage: PolicyCoverage,
    pending: bool,
    sites: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Workloads {
    revisions: PolicyRevisions,
    workloads: Vec<PolicyWorkload>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmedExport {
    version: u8,
    policy: ExportPolicy,
    containers: Vec<ExportContainer>,
    image_policy: Option<ExportImagePolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportImagePolicy {
    version: u8,
    image_rules: BTreeMap<String, ExportRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportPolicy {
    #[serde(default = "legacy_policy_version")]
    version: u8,
    apps: Vec<ExportApp>,
}

fn legacy_policy_version() -> u8 {
    // Palladium omits the policy version for the legacy semantics inside a v2 backup.
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportApp {
    app: String,
    mode: PolicyMode,
    #[serde(default)]
    sites: Vec<String>,
    networks: Option<PolicyNetworks>,
    #[serde(default)]
    skip_exit: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportContainer {
    id: String,
    rule: ExportRule,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportRule {
    mode: PolicyMode,
    #[serde(default)]
    sites: Vec<String>,
}

struct SavedRule {
    mode: PolicyMode,
    sites: Vec<String>,
    networks: Option<PolicyNetworks>,
    skip_exit: Option<bool>,
}

struct RuleSites {
    saved: Option<Vec<String>>,
    effective: Option<Vec<String>>,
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
    with_policy_session(path, false, deadline, snapshot)
}

pub(crate) fn read_conditional_policy(
    path: &Path,
    condition: &PolicyConditional,
    deadline: Instant,
) -> Result<ConditionalSnapshot, PolicySnapshotError> {
    with_policy_session(path, condition.with_destinations, deadline, |read| {
        conditional_snapshot(read, condition)
    })
}

fn with_policy_session<T>(
    path: &Path,
    with_destinations: bool,
    deadline: Instant,
    run: impl FnOnce(&mut ScopedRead<'_>) -> Result<T, PolicySnapshotError>,
) -> Result<T, PolicySnapshotError> {
    let now = Instant::now();
    let deadline = deadline.min(now + MAX_WAIT);
    let close_budget =
        (deadline.saturating_duration_since(now) / 4).min(Duration::from_millis(250));
    let read_deadline = deadline - close_budget;
    let token = open_scoped_session(path, grants(with_destinations), read_deadline)?;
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
    let before = capabilities(read(ReadQuery::Capabilities)?, false)?;
    read_snapshot(read, &before.scope, false).map(|(snapshot, _)| snapshot)
}

fn conditional_snapshot(
    mut read: impl FnMut(ReadQuery<'static>) -> Result<Value, ReadError>,
    condition: &PolicyConditional,
) -> Result<ConditionalSnapshot, PolicySnapshotError> {
    let with_destinations = condition.with_destinations;
    let before = capabilities(read(ReadQuery::Capabilities)?, with_destinations)?;
    let stamp = match before.stamp() {
        Some(stamp) if condition.known.as_ref() == Some(&stamp) => {
            return Ok(ConditionalSnapshot::Unchanged(stamp));
        }
        stamp => stamp,
    };
    let (snapshot, after) = read_snapshot(read, &before.scope, with_destinations)?;
    let proof = stamp.filter(|stamp| after.stamp().as_ref() == Some(stamp));
    Ok(ConditionalSnapshot::Full(snapshot, proof))
}

fn read_snapshot(
    mut read: impl FnMut(ReadQuery<'static>) -> Result<Value, ReadError>,
    before: &Capabilities,
    with_destinations: bool,
) -> Result<(PolicySnapshot, CapabilityReply), PolicySnapshotError> {
    let (mut rules, observed_sites) = read_rules(read(ReadQuery::Rules)?, with_destinations)?;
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
    let export: Option<ConfirmedExport> = with_destinations
        .then(|| decode(read(ReadQuery::PolicyExport)?))
        .transpose()?;
    let after = capabilities(read(ReadQuery::Capabilities)?, with_destinations)?;
    if *before != after.scope
        || before.revisions != rules.revisions
        || before.revisions != workloads.revisions
    {
        return Err(PolicySnapshotError::Changed);
    }
    let image_rules = project_image_rules(
        std::mem::take(&mut rules.image_rules),
        export
            .as_ref()
            .and_then(|export| export.image_policy.as_ref()),
        with_destinations,
    )?;
    if let Some(export) = export {
        attach_destinations(&mut rules, observed_sites, export)?;
    }
    let snapshot = PolicySnapshot {
        with_destinations,
        revisions: before.revisions.clone(),
        policy_version: rules.policy_version,
        saved_policy_version: rules.saved_policy_version,
        rules: rules.rules,
        image_rules,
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

fn read_rules(
    mut value: Value,
    with_destinations: bool,
) -> Result<(Rules, Vec<RuleSites>), ReadError> {
    let mut observed_sites = Vec::new();
    for row in value["rules"]
        .as_array_mut()
        .ok_or(ReadError::Incompatible)?
    {
        let row = row.as_object_mut().ok_or(ReadError::Incompatible)?;
        let saved = row.remove("sites");
        let effective = row.remove("effective_sites");
        // This is Headquarter's wire field. Only a verified export can populate it.
        row.remove("destinations");
        if with_destinations {
            observed_sites.push(RuleSites {
                saved: saved.map(decode).transpose()?,
                effective: effective.map(decode).transpose()?,
            });
        }
    }
    if !with_destinations && let Some(images) = value.get_mut("image_rules") {
        for row in images.as_array_mut().ok_or(ReadError::Incompatible)? {
            let row = row.as_object_mut().ok_or(ReadError::Incompatible)?;
            row.remove("sites");
            row.remove("saved_sites");
        }
    }
    Ok((decode(nest_revisions(value))?, observed_sites))
}

fn project_image_rules(
    observed: Vec<ObservedImageRule>,
    export: Option<&ExportImagePolicy>,
    with_destinations: bool,
) -> Result<Vec<PolicyImageRule>, PolicySnapshotError> {
    if export.is_some_and(|export| export.version != 1) {
        return Err(ReadError::Incompatible.into());
    }
    let mut repositories = BTreeSet::new();
    let mut saved_rows = 0;
    for row in &observed {
        if row.effective_mode.is_some()
            || row.coverage != PolicyCoverage::Unsupported
            || !repositories.insert(&row.repository)
        {
            return Err(ReadError::Incompatible.into());
        }
        if with_destinations {
            let saved = export.and_then(|policy| policy.image_rules.get(&row.repository));
            if saved.map(|rule| rule.mode) != row.saved_mode
                || saved.map(|rule| rule.sites.as_slice()) != row.sites.as_deref()
            {
                return Err(PolicySnapshotError::Changed);
            }
            saved_rows += usize::from(saved.is_some());
        }
    }
    if export.is_some_and(|export| export.image_rules.len() != saved_rows) {
        return Err(PolicySnapshotError::Changed);
    }
    Ok(observed
        .into_iter()
        .map(|row| PolicyImageRule {
            repository: row.repository,
            saved_mode: row.saved_mode,
            pending: row.pending,
            saved_sites: row.sites,
        })
        .collect())
}

fn attach_destinations(
    rules: &mut Rules,
    observed_sites: Vec<RuleSites>,
    export: ConfirmedExport,
) -> Result<(), PolicySnapshotError> {
    if export.version != 2 {
        return Err(ReadError::Incompatible.into());
    }
    let saved_count = rules
        .rules
        .iter()
        .filter(|row| row.saved_mode.is_some())
        .count();
    if export.policy.version != rules.saved_policy_version
        || export.policy.apps.len() + export.containers.len() != saved_count
    {
        return Err(PolicySnapshotError::Changed);
    }
    let mut saved = export.saved_rules()?;
    for (row, observed) in rules.rules.iter_mut().zip(observed_sites) {
        let exported = saved.remove(&row.target);
        if exported.as_ref().map(|rule| rule.mode) != row.saved_mode {
            return Err(PolicySnapshotError::Changed);
        }
        let application = row.target.kind == PolicyTargetKind::Application;
        let saved_sites = exported.as_ref().map(|rule| rule.sites.as_slice());
        if (application
            && (observed.saved.as_deref() != saved_sites
                || observed.effective.is_some() != row.effective_mode.is_some()))
            || (!application && (observed.saved.is_some() || observed.effective.is_some()))
        {
            return Err(PolicySnapshotError::Changed);
        }
        let (saved_sites, saved_networks, saved_skip_exit) = exported
            .map_or((None, None, None), |rule| {
                (Some(rule.sites), rule.networks, rule.skip_exit)
            });
        row.destinations = Some(PolicyRuleDestinations {
            saved_sites,
            effective_sites: observed.effective,
            saved_networks,
            saved_skip_exit,
        });
    }
    if !saved.is_empty() {
        return Err(PolicySnapshotError::Changed);
    }
    Ok(())
}

impl ConfirmedExport {
    fn saved_rules(self) -> Result<BTreeMap<PolicyTarget, SavedRule>, ReadError> {
        let apps = self.policy.apps.into_iter().map(|app| {
            (
                PolicyTarget {
                    kind: PolicyTargetKind::Application,
                    id: app.app,
                },
                SavedRule {
                    mode: app.mode,
                    sites: app.sites,
                    networks: app.networks,
                    skip_exit: Some(app.skip_exit),
                },
            )
        });
        let containers = self.containers.into_iter().map(|container| {
            (
                PolicyTarget {
                    kind: PolicyTargetKind::Container,
                    id: container.id,
                },
                SavedRule {
                    mode: container.rule.mode,
                    sites: container.rule.sites,
                    networks: None,
                    skip_exit: None,
                },
            )
        });
        let mut saved = BTreeMap::new();
        for (target, rule) in apps.chain(containers) {
            if saved.insert(target, rule).is_some() {
                return Err(ReadError::Incompatible);
            }
        }
        Ok(saved)
    }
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

fn capabilities(mut value: Value, with_destinations: bool) -> Result<CapabilityReply, ReadError> {
    let cache = value
        .as_object_mut()
        .and_then(|object| object.remove("cache"))
        .and_then(|cache| decode(cache).ok());
    let scope: Capabilities = decode(value)?;
    let revisions = &scope.revisions;
    let required = grants(with_destinations);
    if scope.permissions.len() != required.len()
        || !required
            .iter()
            .all(|grant| scope.permissions.iter().any(|actual| actual == grant))
        || (with_destinations && !scope.operations.iter().any(|op| op == "export"))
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

    #[test]
    fn redacted_policy_never_relays_daemon_supplied_destinations() {
        let mut replies = example(true);
        let row = &mut replies[1]["rules"][0];
        row["sites"] = json!(["private-daemon.test"]);
        row["effective_sites"] = json!({"unexpected":"private-daemon.test"});
        row["destinations"] =
            json!({"saved_sites":["private-daemon.test"], "saved_skip_exit":true});
        let snapshot = project(replies).unwrap();
        assert!(!snapshot.with_destinations);
        assert!(snapshot.rules.iter().all(|row| row.destinations.is_none()));
        assert!(
            !serde_json::to_string(&snapshot)
                .unwrap()
                .contains("private-daemon")
        );
    }

    fn full_example() -> [Value; 5] {
        let [mut capabilities, mut rules, workloads, _] = cache_enabled();
        capabilities["permissions"] = json!(["destinations.read", "policy.read"]);
        capabilities["operations"] = json!(["capabilities", "rules", "workloads", "export"]);
        rules["rules"][0]["effective_sites"] = json!(["staged.test"]);
        rules["rules"].as_array_mut().unwrap().extend([
            json!({"target":{"kind":"application","id":"example-container"},"saved_mode":"allow",
                "effective_mode":null,"coverage":"inactive","pending":false,"sites":[]}),
            json!({"target":{"kind":"application","id":"limited-app"},"saved_mode":"limit",
                "effective_mode":"limit","coverage":"active","pending":false,
                "sites":["saved.test"],"effective_sites":["saved.test"]}),
            json!({"target":{"kind":"container","id":"staged-container"},"saved_mode":null,
                "effective_mode":null,"coverage":"offline","pending":true}),
        ]);
        let export = json!({
            "version":2,
            "policy":{"apps":[
                {"app":"example-container","mode":"allow"},
                {"app":"limited-app","mode":"limit","sites":["saved.test"],
                    "networks":{"wifi":true,"mobile":false},"skip_exit":true}
            ]},
            "containers":[{"id":"example-container","rule":{"mode":"allow","sites":[]}}]
        });
        [capabilities.clone(), rules, workloads, export, capabilities]
    }

    fn full_query(known: Option<PolicyCacheStamp>) -> PolicyConditional {
        PolicyConditional {
            known,
            with_destinations: true,
        }
    }

    fn scoped_reply(op: &str, result: Value) -> (Value, Vec<u8>) {
        wire(
            json!({"version":2,"op":op,"session":"policy-full-fixture"}),
            json!({"ok":true,"result":result}),
        )
    }

    fn full_exchanges(reads: Vec<(Value, Vec<u8>)>) -> Vec<(Value, Vec<u8>)> {
        let mut exchanges = vec![wire(
            json!({"version":2,"op":"open_scoped_session","grants":["policy.read","destinations.read"]}),
            json!({"ok":true,"result":{"session":"policy-full-fixture"}}),
        )];
        exchanges.extend(reads);
        exchanges.push(scoped_reply("close_session", json!({"closed":true})));
        exchanges
    }

    #[test]
    fn full_policy_joins_the_confirmed_export_and_preserves_absent_or_empty_sites() {
        let replies = full_example();
        let stamp = capabilities(replies[0].clone(), true)
            .unwrap()
            .stamp()
            .unwrap();
        let reads = [
            "capabilities",
            "rules",
            "workloads",
            "export",
            "capabilities",
        ]
        .into_iter()
        .zip(replies)
        .map(|(op, result)| scoped_reply(op, result))
        .collect();
        with_exchanges(full_exchanges(reads), |path| {
            let result =
                read_conditional_policy(path, &full_query(None), Instant::now() + MAX_WAIT)
                    .unwrap();
            let ConditionalSnapshot::Full(snapshot, proof) = result else {
                panic!("expected full current Policy");
            };
            assert_eq!(proof, Some(stamp));
            assert!(snapshot.with_destinations);
            let projected = serde_json::to_value(snapshot).unwrap();
            let rows = projected["rules"].as_array().unwrap();
            assert_eq!(
                rows[0]["destinations"],
                json!({"effective_sites":["staged.test"]})
            );
            assert_eq!(rows[1]["destinations"], json!({"saved_sites":[]}));
            assert_eq!(
                rows[2]["destinations"],
                json!({"saved_sites":[],"saved_skip_exit":false})
            );
            assert_eq!(
                rows[3]["destinations"],
                json!({"saved_sites":["saved.test"],"effective_sites":["saved.test"],
                    "saved_networks":{"wifi":true,"mobile":false},"saved_skip_exit":true})
            );
            assert_eq!(rows[4]["destinations"], json!({}));
        });
    }

    const IMAGE: &str = "docker.io/atb00ker/palladium";

    fn image_example() -> [Value; 5] {
        let mut replies = full_example();
        replies[1]["rules"][1]["reason"] = json!("first_packet_unverified");
        replies[1]["image_rules"] = json!([
            {"repository":IMAGE,"saved_mode":"limit","effective_mode":null,"coverage":"unsupported",
                "pending":false,"sites":["192.0.2.10"]},
            {"repository":"docker.io/library/block","saved_mode":"block","effective_mode":null,
                "coverage":"unsupported","pending":false,"sites":[]},
            {"repository":"docker.io/library/trial","saved_mode":null,"effective_mode":null,
                "coverage":"unsupported","pending":true},
        ]);
        replies[3]["image_policy"] = json!({"version":1,"image_rules":{
            (IMAGE):{"mode":"limit","sites":["192.0.2.10"]},
            "docker.io/library/block":{"mode":"block","sites":[]},
        }});
        replies
    }

    fn image_project(replies: [Value; 5]) -> Result<PolicySnapshot, PolicySnapshotError> {
        let mut replies = replies.into_iter();
        match conditional_snapshot(
            |_| Ok(replies.next().expect("full Policy reply")),
            &full_query(None),
        )? {
            ConditionalSnapshot::Full(snapshot, _) => Ok(snapshot),
            ConditionalSnapshot::Unchanged(_) => panic!("no cached proof was offered"),
        }
    }

    #[test]
    fn full_policy_keeps_container_reasons_and_verified_saved_image_sites() {
        let snapshot = image_project(image_example()).unwrap();
        assert_eq!(
            snapshot.rules[1].reason,
            Some(PolicyCoverageReason::FirstPacketUnverified)
        );
        assert_eq!(snapshot.image_rules.len(), 3);
        let wire = serde_json::to_value(snapshot).unwrap();
        assert_eq!(
            wire["image_rules"],
            json!([
                {"repository":IMAGE,"saved_mode":"limit","pending":false,"saved_sites":["192.0.2.10"]},
                {"repository":"docker.io/library/block","saved_mode":"block","pending":false,"saved_sites":[]},
                {"repository":"docker.io/library/trial","saved_mode":null,"pending":true},
            ])
        );
    }

    #[test]
    fn redacted_policy_strips_image_sites_and_only_reads_scoped_rules_and_workloads() {
        let mut replies = example(false);
        replies[1]["rules"][1]["reason"] = json!("missing_container");
        replies[1]["image_rules"] = json!([
            {"repository":IMAGE,"saved_mode":"limit","effective_mode":null,"coverage":"unsupported",
                "pending":false,"sites":{"malformed":"private-image.test"},
                "saved_sites":["private-image.test"]}
        ]);
        let exchanges = [
            ("capabilities", replies[0].clone()),
            ("rules", replies[1].clone()),
            ("workloads", replies[2].clone()),
            ("capabilities", replies[3].clone()),
            ("close_session", json!({"closed":true})),
        ];
        let reads = std::iter::once(wire(
            json!({"version":2,"op":"open_scoped_session","grants":["policy.read"]}),
            json!({"ok":true,"result":{"session":"policy-image-redacted"}}),
        ))
        .chain(exchanges.into_iter().map(|(op, result)| {
            wire(
                json!({"version":2,"op":op,"session":"policy-image-redacted"}),
                json!({"ok":true,"result":result}),
            )
        }))
        .collect();
        with_exchanges(reads, |path| {
            let snapshot = read_policy_snapshot(path, Instant::now() + MAX_WAIT).unwrap();
            assert_eq!(
                snapshot.rules[1].reason,
                Some(PolicyCoverageReason::MissingContainer)
            );
            assert_eq!(snapshot.image_rules[0].repository, IMAGE);
            assert!(snapshot.image_rules[0].saved_sites.is_none());
            assert!(
                !serde_json::to_string(&snapshot)
                    .unwrap()
                    .contains("private-image")
            );
        });
    }

    #[test]
    fn image_policy_rejects_duplicate_repositories_and_nonplaceholder_effective_state() {
        let invalid: [fn(&mut [Value; 5]); 5] = [
            |replies| replies[1]["image_rules"][1]["repository"] = json!(IMAGE),
            |replies| replies[1]["image_rules"][0]["effective_mode"] = json!("limit"),
            |replies| replies[1]["image_rules"][0]["coverage"] = json!("active"),
            |replies| {
                replies[1]["image_rules"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("effective_mode");
            },
            |replies| replies[3]["image_policy"]["version"] = json!(2),
        ];
        for mutate in invalid {
            let mut replies = image_example();
            mutate(&mut replies);
            assert_eq!(image_project(replies), Err(ReadError::Incompatible.into()));
        }
    }

    #[test]
    fn image_policy_requires_an_exact_match_with_the_confirmed_export() {
        let mismatches: [fn(&mut [Value; 5]); 5] = [
            |replies| replies[1]["image_rules"][0]["repository"] = json!("docker.io/library/other"),
            |replies| replies[3]["image_policy"]["image_rules"][IMAGE]["mode"] = json!("except"),
            |replies| {
                replies[3]["image_policy"]["image_rules"][IMAGE]["sites"] = json!(["192.0.2.11"])
            },
            |replies| {
                replies[1]["image_rules"][1]
                    .as_object_mut()
                    .unwrap()
                    .remove("sites");
            },
            |replies| {
                replies[3]["image_policy"]["image_rules"]["docker.io/library/extra"] =
                    json!({"mode":"allow","sites":[]});
            },
        ];
        for mutate in mismatches {
            let mut replies = image_example();
            mutate(&mut replies);
            assert_eq!(image_project(replies), Err(PolicySnapshotError::Changed));
        }
    }

    #[test]
    fn full_policy_requires_a_matching_export_inside_the_revision_bracket() {
        let mismatches: [fn(&mut [Value; 5]); 6] = [
            |replies| replies[3]["policy"]["version"] = json!(2),
            |replies| replies[3]["policy"]["apps"][0]["mode"] = json!("block"),
            |replies| replies[3]["policy"]["apps"][1]["sites"] = json!(["changed.test"]),
            |replies| replies[3]["containers"][0]["id"] = json!("other"),
            |replies| {
                replies[1]["rules"][2]
                    .as_object_mut()
                    .unwrap()
                    .remove("sites");
            },
            |replies| replies[4]["revisions"]["rules_revision"] = json!("device:rules:2"),
        ];
        for mutate in mismatches {
            let mut replies = full_example();
            mutate(&mut replies);
            let mut replies = replies.into_iter();
            let err = conditional_snapshot(
                |_| Ok(replies.next().expect("full Policy reply")),
                &full_query(None),
            )
            .err();
            assert_eq!(err, Some(PolicySnapshotError::Changed));
        }
    }

    #[test]
    fn full_policy_cache_requires_the_same_scope_and_does_not_read_export_on_a_hit() {
        let [capability, ..] = full_example();
        let stamp = capabilities(capability.clone(), true)
            .unwrap()
            .stamp()
            .unwrap();
        let condition = full_query(Some(stamp.clone()));
        let same = full_exchanges(vec![scoped_reply("capabilities", capability.clone())]);
        with_exchanges(same, |path| {
            let result =
                read_conditional_policy(path, &condition, Instant::now() + MAX_WAIT).unwrap();
            assert!(matches!(result, ConditionalSnapshot::Unchanged(proof) if proof == stamp));
        });
        let mut narrowed = capability.clone();
        narrowed["permissions"] = json!(["policy.read"]);
        let mut broader = capability.clone();
        broader["permissions"] = json!(["policy.read", "destinations.read", "policy.manage"]);
        let mut no_export = capability;
        no_export["operations"] = json!(["rules", "workloads"]);
        for denied in [narrowed, broader, no_export] {
            let exchanges = full_exchanges(vec![scoped_reply("capabilities", denied)]);
            with_exchanges(exchanges, |path| {
                let result = read_conditional_policy(path, &condition, Instant::now() + MAX_WAIT);
                assert_eq!(result.err(), Some(ReadError::PermissionDenied.into()));
            });
        }
    }

    #[test]
    fn a_denied_export_closes_the_full_scope_without_downgrading() {
        let [capabilities, rules, workloads, _, _] = full_example();
        let reads = vec![
            scoped_reply("capabilities", capabilities),
            scoped_reply("rules", rules),
            scoped_reply("workloads", workloads),
            wire(
                json!({"version":2,"op":"export","session":"policy-full-fixture"}),
                json!({"ok":false,"error":{"code":"permission_denied"}}),
            ),
        ];
        with_exchanges(full_exchanges(reads), |path| {
            let result =
                read_conditional_policy(path, &full_query(None), Instant::now() + MAX_WAIT);
            assert_eq!(result.err(), Some(ReadError::PermissionDenied.into()));
        });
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
            &PolicyConditional {
                known,
                with_destinations: false,
            },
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
        let expected = capabilities(capability.clone(), false)
            .unwrap()
            .stamp()
            .unwrap();
        let condition = PolicyConditional {
            known: Some(expected.clone()),
            with_destinations: false,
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
        let fresh = capabilities(replies[0].clone(), false)
            .unwrap()
            .stamp()
            .unwrap();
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
        let fresh = capabilities(cache_enabled()[0].clone(), false)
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
