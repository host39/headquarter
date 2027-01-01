//! Revision-bound policy preview through a dedicated local management grant.

use std::path::Path;
use std::time::{Duration, Instant};

use headquarter_protocol::firewall_management::{PolicyRulePreview, PolicyRulePreviewResult};
use serde::Serialize;

use crate::modules::palladium::{
    MAX_WAIT, ReadError, close_session, exchange, open_scoped_session,
};

const POLICY_MANAGE: &str = "policy.manage";

#[derive(Serialize)]
struct Validate<'a> {
    op: &'static str,
    #[serde(flatten)]
    preview: &'a PolicyRulePreview,
}

/// Validates a proposed rule against Palladium's current revision and workload incarnation.
/// The scoped session cannot read policy or perform a mutation through this adapter.
pub fn preview_rule(
    socket_path: &Path,
    preview: &PolicyRulePreview,
    deadline: Instant,
) -> Result<PolicyRulePreviewResult, ReadError> {
    if !preview.valid() {
        return Err(ReadError::InvalidRequest);
    }

    let now = Instant::now();
    let deadline = deadline.min(now + MAX_WAIT);
    let close_budget =
        (deadline.saturating_duration_since(now) / 4).min(Duration::from_millis(250));
    let preview_deadline = deadline - close_budget;
    let session = open_scoped_session(socket_path, &[POLICY_MANAGE], preview_deadline)?;
    let operation = Validate {
        op: "validate",
        preview,
    };
    let result = exchange(
        socket_path,
        operation,
        Some(&session),
        preview_deadline,
        serde_json::Value::is_object,
    )
    .and_then(|value| serde_json::from_value(value).map_err(|_| ReadError::Incompatible))
    .and_then(|result: PolicyRulePreviewResult| {
        if result.valid() {
            Ok(result)
        } else {
            Err(ReadError::Incompatible)
        }
    });
    let closed = close_session(socket_path, &session, deadline);
    let result = result?;
    closed?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::palladium::tests::{wire, with_exchanges};
    use headquarter_protocol::firewall_management::PolicyPreviewReason;
    use serde_json::json;

    fn preview() -> PolicyRulePreview {
        serde_json::from_value(json!({
            "target":{"kind":"container","id":"fixture-container"},
            "expected_revision":"rule:7",
            "expected_incarnation":"instance:2",
            "rule":{"mode":"limit","sites":["example.test"]}
        }))
        .unwrap()
    }

    #[test]
    fn preview_uses_only_the_management_grant_and_closes_the_session() {
        let preview = preview();
        let mut request = serde_json::to_value(&preview).unwrap();
        request["version"] = json!(2);
        request["op"] = json!("validate");
        request["session"] = json!("preview-token");
        with_exchanges(
            vec![
                wire(
                    json!({"version":2,"op":"open_scoped_session","grants":["policy.manage"]}),
                    json!({"ok":true,"result":{"session":"preview-token"}}),
                ),
                wire(
                    request,
                    json!({"ok":true,"result":{"can_activate":false,"reason":"first_packet_unverified"}}),
                ),
                wire(
                    json!({"version":2,"op":"close_session","session":"preview-token"}),
                    json!({"ok":true,"result":{"closed":true}}),
                ),
            ],
            |socket| {
                let result = preview_rule(socket, &preview, Instant::now() + MAX_WAIT).unwrap();
                assert!(!result.can_activate);
                assert_eq!(
                    result.reason,
                    Some(PolicyPreviewReason::FirstPacketUnverified)
                );
            },
        );
    }

    #[test]
    fn preview_reports_stale_target_and_closes_the_session() {
        let preview = preview();
        let mut request = serde_json::to_value(&preview).unwrap();
        request["version"] = json!(2);
        request["op"] = json!("validate");
        request["session"] = json!("preview-token");
        with_exchanges(
            vec![
                wire(
                    json!({"version":2,"op":"open_scoped_session","grants":["policy.manage"]}),
                    json!({"ok":true,"result":{"session":"preview-token"}}),
                ),
                wire(
                    request,
                    json!({"ok":false,"error":{"code":"stale_target","message":"fixture only"}}),
                ),
                wire(
                    json!({"version":2,"op":"close_session","session":"preview-token"}),
                    json!({"ok":true,"result":{"closed":true}}),
                ),
            ],
            |socket| {
                assert_eq!(
                    preview_rule(socket, &preview, Instant::now() + MAX_WAIT),
                    Err(ReadError::StaleTarget)
                );
            },
        );
    }

    #[test]
    fn preview_refuses_an_unbound_container_before_connecting() {
        let mut preview = preview();
        preview.expected_incarnation = None;
        with_exchanges(Vec::new(), |socket| {
            assert_eq!(
                preview_rule(socket, &preview, Instant::now() + MAX_WAIT),
                Err(ReadError::InvalidRequest)
            );
        });
    }
}
