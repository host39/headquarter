//! Direct live status and optional revision evidence from the configured v2 socket.

use std::path::Path;
use std::time::Instant;

use headquarter_protocol::FirewallStatus;
use headquarter_protocol::firewall_status::{StatusCacheStamp, StatusConditional};
use serde_json::Value;

use crate::modules::palladium::{ReadError, ReadQuery, exchange, read};

const STATUS_READ: &str = "status.read";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StatusRead {
    Full(FirewallStatus, Option<StatusCacheStamp>),
    Unchanged(StatusCacheStamp),
}

pub(crate) fn read_status(
    path: &Path,
    condition: Option<&StatusConditional>,
    deadline: Instant,
) -> Result<StatusRead, ReadError> {
    let stamp = if let Some(condition) = condition {
        let stamp = capabilities(path, deadline)?;
        match stamp {
            Some(stamp) if condition.known.as_ref() == Some(&stamp) => {
                return Ok(StatusRead::Unchanged(stamp));
            }
            stamp => stamp,
        }
    } else {
        None
    };

    let value = read(path, ReadQuery::Status, deadline)?;
    let boolean = |name: &str| value[name].as_bool().ok_or(ReadError::Incompatible);
    let revision = value["status_revision"]
        .as_str()
        .ok_or(ReadError::Incompatible)?;
    let status = FirewallStatus::new(boolean("on")?, boolean("enforcing")?, revision.to_owned())
        .ok_or(ReadError::Incompatible)?;
    let proof = stamp.filter(|stamp| stamp.status_revision == status.status_revision());
    Ok(StatusRead::Full(status, proof))
}

fn capabilities(path: &Path, deadline: Instant) -> Result<Option<StatusCacheStamp>, ReadError> {
    // Read permission independently of optional proof fields. An incomplete proof cannot make an
    // explicit denial look like an old daemon that should be asked for status directly.
    let value = match exchange(path, ReadQuery::Capabilities, None, deadline, |value| {
        value["version"] == 2 && value["permissions"].is_array()
    }) {
        Ok(value) => value,
        Err(ReadError::Incompatible | ReadError::Unsupported | ReadError::Rejected) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    if !value["permissions"].as_array().is_some_and(|permissions| {
        permissions.iter().all(Value::is_string)
            && permissions.iter().any(|grant| grant == STATUS_READ)
    }) {
        return Err(ReadError::PermissionDenied);
    }
    Ok(stamp(&value))
}

fn stamp(value: &Value) -> Option<StatusCacheStamp> {
    let operations = value["operations"].as_array()?;
    if !operations.iter().all(Value::is_string) || !operations.iter().any(|op| op == "status") {
        return None;
    }
    let stamp = StatusCacheStamp {
        device: value["device"].as_str()?.to_owned(),
        grant_generation: value["grant_generation"].as_str()?.to_owned(),
        cache: serde_json::from_value(value["cache"].clone()).ok()?,
        status_revision: value["revisions"]["status_revision"].as_str()?.to_owned(),
    };
    stamp.can_reuse().then_some(stamp)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::modules::palladium::MAX_WAIT;
    use crate::modules::palladium::tests::{wire, with_exchanges};

    fn capabilities_reply() -> Value {
        json!({
            "version": 2, "device": "palladium-device", "grant_generation": "grant:1",
            "permissions": ["status.read"], "operations": ["capabilities", "status"],
            "revisions": {"status_revision": "status:9"},
            "cache": {
                "enabled": true, "generation": "cache:1", "status_ttl_seconds": 30,
                "rules_ttl_seconds": 0, "activity_ttl_seconds": 0, "max_memory_mb": 1
            }
        })
    }

    fn result(op: &str, value: Value) -> (Value, Vec<u8>) {
        wire(
            json!({"version": 2, "op": op}),
            json!({"ok": true, "result": value}),
        )
    }

    fn status(revision: &str) -> (Value, Vec<u8>) {
        result(
            "status",
            json!({"on": true, "enforcing": false, "status_revision": revision}),
        )
    }

    fn deadline() -> Instant {
        Instant::now() + MAX_WAIT
    }

    #[test]
    fn exact_status_stamp_avoids_the_full_read() {
        let capabilities = capabilities_reply();
        let known = stamp(&capabilities).expect("usable cache stamp");
        with_exchanges(vec![result("capabilities", capabilities)], |path| {
            assert_eq!(
                read_status(
                    path,
                    Some(&StatusConditional {
                        known: Some(known.clone())
                    }),
                    deadline(),
                ),
                Ok(StatusRead::Unchanged(known))
            );
        });
    }

    #[test]
    fn full_status_proof_requires_the_live_revision_to_match() {
        for revision in ["status:9", "status:10"] {
            let capabilities = capabilities_reply();
            let known = stamp(&capabilities).expect("usable cache stamp");
            let mut older = known.clone();
            older.grant_generation = "grant:0".to_owned();
            with_exchanges(
                vec![result("capabilities", capabilities), status(revision)],
                |path| {
                    let condition = StatusConditional { known: Some(older) };
                    let status = FirewallStatus::new(true, false, revision.to_owned()).unwrap();
                    let proof = (revision == known.status_revision).then_some(known);
                    assert_eq!(
                        read_status(path, Some(&condition), deadline()),
                        Ok(StatusRead::Full(status, proof))
                    );
                },
            );
        }
    }

    #[test]
    fn legacy_status_and_unsupported_proofs_keep_the_direct_read() {
        let projection = FirewallStatus::new(true, false, "status:9".to_owned()).unwrap();
        with_exchanges(vec![status("status:9")], |path| {
            assert_eq!(
                read_status(path, None, deadline()),
                Ok(StatusRead::Full(projection.clone(), None))
            );
        });
        let mut no_ttl = capabilities_reply();
        no_ttl["cache"]["status_ttl_seconds"] = json!(0);
        let mut old = capabilities_reply();
        old.as_object_mut().unwrap().remove("operations");
        let mut no_operation = capabilities_reply();
        no_operation["operations"] = json!(["capabilities", "rules"]);
        let unsupported = wire(
            json!({"version": 2, "op": "capabilities"}),
            json!({"ok": false, "error": {"code": "unsupported"}}),
        );
        let cases = [no_ttl, old, no_operation]
            .into_iter()
            .map(|capabilities| result("capabilities", capabilities))
            .chain([unsupported]);
        for capabilities in cases {
            with_exchanges(vec![capabilities, status("status:9")], |path| {
                assert_eq!(
                    read_status(path, Some(&StatusConditional { known: None }), deadline()),
                    Ok(StatusRead::Full(projection.clone(), None))
                );
            });
        }
    }

    #[test]
    fn explicit_capability_denial_does_not_attempt_status() {
        let capability_request = json!({"version": 2, "op": "capabilities"});
        let denied = wire(
            capability_request,
            json!({"ok": false, "error": {"code": "permission_denied"}}),
        );
        let other_grant = result(
            "capabilities",
            json!({"version": 2, "permissions": ["policy.read"]}),
        );
        for exchange in [denied, other_grant] {
            with_exchanges(vec![exchange], |path| {
                assert_eq!(
                    read_status(path, Some(&StatusConditional { known: None }), deadline()),
                    Err(ReadError::PermissionDenied)
                );
            });
        }
    }
}
