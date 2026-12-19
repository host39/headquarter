//! Versioning and schema evolution: what an older peer does with a newer peer's messages.

use headquarter_protocol::{
    Command, FieldId, Platform, PollAnswer, Refusal, Report, Results, Settings, VERSION, paths,
};
use serde_json::json;

#[test]
fn every_route_is_under_the_versioned_prefix() {
    assert_eq!(paths::PREFIX, format!("/agent/v{VERSION}"));
    for route in [
        paths::ENROLL,
        paths::POLL,
        paths::SETTINGS,
        paths::CAPABILITIES,
        paths::REPORTS,
        paths::RESULTS,
        paths::ROTATE,
    ] {
        let name = route
            .strip_prefix(paths::PREFIX)
            .and_then(|rest| rest.strip_prefix('/'))
            .expect("route under the prefix");
        assert!(!name.is_empty() && !name.contains('/'), "{route}");
    }
}

#[test]
fn unknown_json_fields_are_ignored() {
    let answer: PollAnswer = serde_json::from_value(json!({
        "state": "active",
        "settings": 3,
        "commands": [],
        "added_later": { "anything": true },
    }))
    .expect("poll answer with an unknown field");
    assert!(answer.commands.is_empty());

    let results: Results = serde_json::from_value(json!({
        "results": [{ "id": "00000000-0000-0000-0000-000000000001", "outcome": "applied", "took": 3 }],
        "sent": 1,
    }))
    .expect("results with an unknown field");
    assert_eq!(results.results.len(), 1);
}

#[test]
fn unknown_ids_in_a_policy_are_skipped() {
    let settings: Settings = serde_json::from_value(json!({
        "version": 4,
        "interval": 900,
        "wait": 45,
        "policy": {
            "fields": ["health.cpu", "health.gpu"],
            "capabilities": ["agent.update", "containers.restart"],
        },
        "pins": ["BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"],
    }))
    .expect("settings from a newer hub");
    assert_eq!(settings.policy.fields.len(), 1);
    assert_eq!(settings.policy.capabilities.len(), 1);
}

#[test]
fn unknown_fields_in_a_report_are_skipped_whatever_their_value() {
    let report: Report = serde_json::from_value(json!({
        "samples": [{
            "time": 1,
            "values": {
                "health.cpu": 10,
                "health.gpu": { "nested": [1, 2, { "deep": null }] },
            },
        }],
        "sent": 1,
    }))
    .expect("report from a newer agent");
    let values = &report.samples[0].values;
    assert_eq!(values.len(), 1);
    assert!(values.contains_key(&FieldId::Cpu));
}

#[test]
fn a_known_field_with_the_wrong_shape_fails_the_report() {
    let report = serde_json::from_value::<Report>(json!({
        "samples": [{ "time": 1, "values": { "health.cpu": { "nested": [1, { "deep": true }] } } }],
        "sent": 1,
    }));
    assert!(report.is_err());
}

#[test]
fn an_unknown_capability_is_refused_as_unsupported() {
    let command: Command = serde_json::from_value(json!({
        "id": "00000000-0000-0000-0000-000000000001",
        "capability": "containers.restart",
        "arguments": { "name": "web" },
    }))
    .expect("command from a newer hub");
    assert_eq!(command.action(Platform::Linux), Err(Refusal::Unsupported));
}

#[test]
fn a_capability_the_platform_lacks_is_refused_as_unsupported() {
    let command: Command = serde_json::from_value(json!({
        "id": "00000000-0000-0000-0000-000000000001",
        "capability": "dns.servers",
        "arguments": { "servers": ["9.9.9.9"] },
    }))
    .expect("command");
    assert_eq!(command.action(Platform::Linux), Err(Refusal::Unsupported));
    assert!(command.action(Platform::OpenWrt).is_ok());
}

#[test]
fn bad_arguments_are_refused_as_invalid() {
    for arguments in [
        json!({ "servers": "9.9.9.9" }),
        json!({ "servers": ["not an address"] }),
        json!({ "servers": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "94.140.14.14", "94.140.15.15", "76.76.2.0"] }),
    ] {
        let command: Command = serde_json::from_value(json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "capability": "dns.servers",
            "arguments": arguments,
        }))
        .expect("command");
        assert_eq!(
            command.action(Platform::OpenWrt),
            Err(Refusal::Invalid),
            "{arguments}"
        );
    }
}

#[test]
fn unknown_enum_values_are_errors() {
    let unknown_refusal = serde_json::from_value::<Results>(json!({
        "results": [{ "id": "00000000-0000-0000-0000-000000000001", "outcome": "refused", "reason": "tired" }],
        "sent": 1,
    }));
    assert!(unknown_refusal.is_err());

    let unknown_state = serde_json::from_value::<PollAnswer>(json!({
        "state": "sleeping",
        "settings": 1,
        "commands": [],
    }));
    assert!(unknown_state.is_err());
}
