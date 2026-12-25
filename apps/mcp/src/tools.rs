//! The tools: their names, input schemas, who may run them, and the API request each one makes.
//!
//! Every tool is one API call with the person's own session, so the API decides what the caller
//! sees (scoped reads) and refuses what the caller may not do. The tools only cover what an AI
//! client should reach: device state, telemetry, commands, the Activity log and app logs. Enrollment,
//! approval, revocation, key rotation, deletion and the owner's sharing switches stay with people
//! in the API's own clients (ADR-010: only the owner edits sharing).

use hyper::Method;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::error::{McpError, McpResult};

/// Who may run a tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Any signed-in account; the API scopes what it returns.
    Read,
    /// Any signed-in account that is not read-only; the API checks that the caller owns the
    /// device.
    Owner,
    /// Administrators that are not read-only.
    Administrator,
    /// Administrators, also on a read-only connection: reads only they may make.
    ReadAdministrator,
}

impl Need {
    /// Whether the tool never changes anything.
    pub fn reads(self) -> bool {
        matches!(self, Self::Read | Self::ReadAdministrator)
    }

    /// Whether only administrators may run the tool.
    pub fn administrator(self) -> bool {
        matches!(self, Self::Administrator | Self::ReadAdministrator)
    }
}

/// What this connection may do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Access {
    /// The profile lists and runs only the tools that never change anything.
    pub read_only: bool,
    /// The signed-in account is an administrator.
    pub administrator: bool,
}

impl Access {
    /// Whether this connection may list and run a tool that needs `need`.
    pub fn allows(self, need: Need) -> bool {
        match need {
            Need::Read => true,
            Need::Owner => !self.read_only,
            Need::Administrator => !self.read_only && self.administrator,
            Need::ReadAdministrator => self.administrator,
        }
    }

    /// Why a tool that needs `need` is not available, in words the model can pass on.
    pub fn refusal(self, need: Need) -> &'static str {
        if need == Need::ReadAdministrator {
            "Only administrators can read app logs."
        } else if self.read_only {
            "This connection is read-only, so it cannot change anything. Connect again without read only to allow changes."
        } else if need == Need::Administrator {
            "Only administrators can send changes to devices."
        } else {
            "This tool is not available on this connection."
        }
    }
}

pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: Value,
    pub need: Need,
    /// It changes a device, so clients ask the person first.
    pub destructive: bool,
}

/// One API request.
#[derive(Debug, PartialEq)]
pub struct Call {
    pub method: Method,
    pub path: String,
    pub query: Vec<(&'static str, String)>,
    pub body: Option<Value>,
}

/// Capabilities `send_command` can use (the protocol's write capabilities, ADR-010).
const CAPABILITIES: [&str; 5] = [
    "agent.update",
    "dns.servers",
    "hosts.entries",
    "routes.static",
    "tailnet.refresh",
];
/// Levels of `app_logs`.
const LEVELS: [&str; 4] = ["debug", "info", "warning", "error"];
/// History ranges of `get_history`.
const RANGES: [&str; 4] = ["24h", "7d", "30d", "90d"];
/// Most devices in one `send_command`, as the API allows.
const MAX_DEVICES: usize = 50;

fn uuid_schema(description: &str) -> Value {
    json!({ "type": "string", "format": "uuid", "description": description })
}

fn page_schema() -> [(&'static str, Value); 2] {
    [
        (
            "limit",
            json!({ "type": "integer", "minimum": 1, "maximum": 100, "description": "Page size (default 25)." }),
        ),
        (
            "offset",
            json!({ "type": "integer", "minimum": 0, "description": "Items to skip." }),
        ),
    ]
}

fn object(properties: Vec<(&str, Value)>, required: &[&str]) -> Value {
    let properties: Map<String, Value> = properties
        .into_iter()
        .map(|(name, schema)| (name.to_owned(), schema))
        .collect();
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn device_only() -> Value {
    object(
        vec![("deviceId", uuid_schema("The device's id."))],
        &["deviceId"],
    )
}

fn command_only() -> Value {
    object(
        vec![("commandId", uuid_schema("The command's id."))],
        &["commandId"],
    )
}

/// Every tool, read-only ones first.
pub fn tools() -> Vec<Tool> {
    let [limit, offset] = page_schema();
    vec![
        Tool {
            name: "whoami",
            description: "The signed-in Headquarter account: username, display name and role (administrator, manager or user).",
            schema: object(Vec::new(), &[]),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "list_devices",
            description: "Devices the account may see, newest first, with state (pending, active, rejected, revoked), platform, owner, online and Read Only. `archived` lists rejected and revoked devices instead.",
            schema: object(
                vec![
                    (
                        "archived",
                        json!({ "type": "boolean", "description": "Rejected and revoked devices instead of pending and active ones." }),
                    ),
                    limit.clone(),
                    offset.clone(),
                ],
                &[],
            ),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "get_device",
            description: "One device with its details (hostname, agent version, address, supported changes); details are empty for managers on other people's devices.",
            schema: device_only(),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "get_telemetry",
            description: "A device's latest telemetry: every catalog field (device.*, health.*, net.*, apps.*, containers.*, services.*, router.*) with its status, its value while the owner shares it, and whether it is stale.",
            schema: device_only(),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "get_history",
            description: "History of one numeric field of a device (such as health.cpu, health.memory, health.disk, health.load, health.temperature) over a range: one series per instance, oldest point first.",
            schema: object(
                vec![
                    ("deviceId", uuid_schema("The device's id.")),
                    (
                        "fieldId",
                        json!({ "type": "string", "description": "A numeric field that keeps history, such as health.cpu." }),
                    ),
                    (
                        "range",
                        json!({ "type": "string", "enum": RANGES, "description": "24h (raw samples, default), 7d (hourly), 30d or 90d (6 hour buckets)." }),
                    ),
                ],
                &["deviceId", "fieldId"],
            ),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "get_sharing",
            description: "What a device shares with the hub, which changes it accepts, whether the owner approves each change (Ask Me), how long fields keep history, and the report interval. Only the owner changes these, in Headquarter itself.",
            schema: device_only(),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "list_commands",
            description: "Changes sent to a device, newest first, with their state (awaitingOwner, queued, sent, applied, failed, refused, expired, noResult, cancelled) and reason.",
            schema: object(
                vec![
                    ("deviceId", uuid_schema("The device's id.")),
                    limit.clone(),
                    offset.clone(),
                ],
                &["deviceId"],
            ),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "get_command",
            description: "One change sent to a device and where it is.",
            schema: command_only(),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "list_activity",
            description: "The Activity log, newest first: every entry for administrators, the entries of their own devices for everyone else.",
            schema: object(
                vec![
                    ("deviceId", uuid_schema("Only this device's entries.")),
                    ("actorId", uuid_schema("Only entries of this account.")),
                    (
                        "action",
                        json!({ "type": "string", "description": "Comma-separated action ids (command.applied) or areas (command, device)." }),
                    ),
                    (
                        "from",
                        json!({ "type": "string", "format": "date-time", "description": "Entries at or after this time (RFC 3339)." }),
                    ),
                    (
                        "to",
                        json!({ "type": "string", "format": "date-time", "description": "Entries before this time (RFC 3339)." }),
                    ),
                    limit,
                    offset,
                ],
                &[],
            ),
            need: Need::Read,
            destructive: false,
        },
        Tool {
            name: "app_logs",
            description: "Administrators: the newest log lines of the Docker or Podman containers an app runs in, to help debug it. The app comes from the apps file; its key is in the hub's app list. `status` explains an empty list: off (the hub stores no logs), notLinked (no container is linked to the app), sourceOff (the device's agent does not allow container logs), notShared (the device's owner does not share them).",
            schema: object(
                vec![
                    (
                        "appKey",
                        json!({ "type": "string", "description": "The app's key, such as jellyfin." }),
                    ),
                    (
                        "from",
                        json!({ "type": "string", "format": "date-time", "description": "RFC 3339; default 24 hours before `to`." }),
                    ),
                    (
                        "to",
                        json!({ "type": "string", "format": "date-time", "description": "RFC 3339, exclusive; default now." }),
                    ),
                    (
                        "minimum",
                        json!({ "type": "string", "enum": LEVELS, "description": "The lowest level returned; default every level." }),
                    ),
                    (
                        "search",
                        json!({ "type": "string", "description": "Words or a phrase in the message, case ignored." }),
                    ),
                    (
                        "limit",
                        json!({ "type": "integer", "minimum": 1, "maximum": 1000, "description": "Lines, newest first (default 200)." }),
                    ),
                ],
                &["appKey"],
            ),
            need: Need::ReadAdministrator,
            destructive: false,
        },
        Tool {
            name: "send_command",
            description: "Administrators: sends one change to 1 to 50 active devices. Ask the person to confirm first. Each device answers on its own: queued, awaitingOwner when its owner approves each change, or refused with the reason when the device does not allow it. Arguments per capability: agent.update { version }; dns.servers { servers: [addresses] } (empty goes back to the uplink's servers); hosts.entries { op: put, name, address } or { op: remove, name }; routes.static { op: put, target: CIDR, gateway, interface? } or { op: remove, target }; tailnet.refresh {} (a router with ZTNET reads the tailnet's device names now).",
            schema: object(
                vec![
                    (
                        "deviceIds",
                        json!({ "type": "array", "items": { "type": "string", "format": "uuid" }, "minItems": 1, "maxItems": MAX_DEVICES }),
                    ),
                    (
                        "capability",
                        json!({ "type": "string", "enum": CAPABILITIES }),
                    ),
                    (
                        "arguments",
                        json!({ "type": "object", "description": "The capability's arguments, as described above." }),
                    ),
                ],
                &["deviceIds", "capability", "arguments"],
            ),
            need: Need::Administrator,
            destructive: true,
        },
        Tool {
            name: "approve_command",
            description: "The device's owner: approves a change that waits for them (awaitingOwner), so it goes to the device. Ask the person to confirm first.",
            schema: command_only(),
            need: Need::Owner,
            destructive: true,
        },
        Tool {
            name: "decline_command",
            description: "The device's owner: declines a change that waits for them, so it never reaches the device.",
            schema: command_only(),
            need: Need::Owner,
            destructive: false,
        },
    ]
}

/// The API request of tool `name` with `arguments`, or `None` for an unknown tool. Arguments
/// that go into a path are checked here, so nothing but an id or a field id ever lands there.
pub fn request(name: &str, arguments: &Value) -> McpResult<Option<Call>> {
    let get = |path: String, query| Call {
        method: Method::GET,
        path,
        query,
        body: None,
    };
    let post = |path: String, body| Call {
        method: Method::POST,
        path,
        query: Vec::new(),
        body,
    };
    let call = match name {
        "whoami" => get("api/auth/me".into(), Vec::new()),
        "list_devices" => {
            let mut query = page(arguments)?;
            if flag(arguments, "archived")? {
                query.push(("archived", "true".into()));
            }
            get("api/v1/devices".into(), query)
        }
        "get_device" => get(
            format!("api/v1/devices/{}", id(arguments, "deviceId")?),
            Vec::new(),
        ),
        "get_telemetry" => get(
            format!("api/v1/devices/{}/telemetry", id(arguments, "deviceId")?),
            Vec::new(),
        ),
        "get_history" => {
            let device = id(arguments, "deviceId")?;
            let field = field(arguments)?;
            let mut query = Vec::new();
            if let Some(range) = text(arguments, "range")? {
                if !RANGES.contains(&range.as_str()) {
                    return Err(invalid("range", "one of 24h, 7d, 30d or 90d"));
                }
                query.push(("range", range));
            }
            get(format!("api/v1/devices/{device}/telemetry/{field}"), query)
        }
        "get_sharing" => get(
            format!("api/v1/devices/{}/sharing", id(arguments, "deviceId")?),
            Vec::new(),
        ),
        "list_commands" => get(
            format!("api/v1/devices/{}/commands", id(arguments, "deviceId")?),
            page(arguments)?,
        ),
        "get_command" => get(
            format!("api/v1/commands/{}", id(arguments, "commandId")?),
            Vec::new(),
        ),
        "list_activity" => {
            let mut query = page(arguments)?;
            for (key, uuid) in [
                ("deviceId", true),
                ("actorId", true),
                ("action", false),
                ("from", false),
                ("to", false),
            ] {
                let value = if uuid {
                    optional_id(arguments, key)?
                } else {
                    text(arguments, key)?
                };
                if let Some(value) = value {
                    query.push((key, value));
                }
            }
            get("api/v1/activity".into(), query)
        }
        "app_logs" => {
            let key = app(arguments)?;
            let mut query = Vec::new();
            for name in ["from", "to", "search"] {
                if let Some(value) = text(arguments, name)? {
                    query.push((name, value));
                }
            }
            if let Some(minimum) = text(arguments, "minimum")? {
                if !LEVELS.contains(&minimum.as_str()) {
                    return Err(invalid("minimum", "one of debug, info, warning or error"));
                }
                query.push(("minimum", minimum));
            }
            match arguments.get("limit") {
                None | Some(Value::Null) => {}
                Some(value) => match value.as_u64().filter(|limit| (1..=1_000).contains(limit)) {
                    Some(limit) => query.push(("limit", limit.to_string())),
                    None => return Err(invalid("limit", "a whole number from 1 to 1000")),
                },
            }
            get(format!("api/v1/apps/{key}/logs"), query)
        }
        "send_command" => post("api/v1/commands".into(), Some(command(arguments)?)),
        "approve_command" => post(
            format!("api/v1/commands/{}/approve", id(arguments, "commandId")?),
            None,
        ),
        "decline_command" => post(
            format!("api/v1/commands/{}/decline", id(arguments, "commandId")?),
            None,
        ),
        _ => return Ok(None),
    };
    Ok(Some(call))
}

fn invalid(name: &str, expected: &str) -> McpError {
    McpError::Usage(format!("`{name}` must be {expected}."))
}

fn text(arguments: &Value, name: &str) -> McpResult<Option<String>> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(invalid(name, "a string")),
    }
}

fn flag(arguments: &Value, name: &str) -> McpResult<bool> {
    match arguments.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(invalid(name, "true or false")),
    }
}

fn optional_id(arguments: &Value, name: &str) -> McpResult<Option<String>> {
    text(arguments, name)?
        .map(|value| {
            Uuid::parse_str(&value)
                .map(|parsed| parsed.to_string())
                .map_err(|_| invalid(name, "an id (a UUID)"))
        })
        .transpose()
}

fn id(arguments: &Value, name: &str) -> McpResult<String> {
    optional_id(arguments, name)?.ok_or_else(|| invalid(name, "an id (a UUID)"))
}

/// An app's key in the apps file: 1 to 64 lowercase letters, digits and dashes.
fn app(arguments: &Value) -> McpResult<String> {
    let key = text(arguments, "appKey")?.unwrap_or_default();
    let valid = (1..=64).contains(&key.len())
        && key
            .chars()
            .all(|letter| letter.is_ascii_lowercase() || letter.is_ascii_digit() || letter == '-');
    if valid {
        Ok(key)
    } else {
        Err(invalid("appKey", "an app key such as jellyfin"))
    }
}

/// A catalog field id: lowercase words joined by dots, as `health.cpu`.
fn field(arguments: &Value) -> McpResult<String> {
    let field = text(arguments, "fieldId")?.unwrap_or_default();
    let valid = !field.is_empty()
        && field.len() <= 64
        && field.split('.').all(|part| {
            !part.is_empty()
                && part.chars().all(|letter| {
                    letter.is_ascii_lowercase() || letter.is_ascii_digit() || letter == '-'
                })
        });
    if valid {
        Ok(field)
    } else {
        Err(invalid("fieldId", "a field id such as health.cpu"))
    }
}

fn page(arguments: &Value) -> McpResult<Vec<(&'static str, String)>> {
    let mut query = Vec::new();
    for (name, range) in [("limit", 1..=100), ("offset", 0..=u64::from(u32::MAX))] {
        match arguments.get(name) {
            None | Some(Value::Null) => {}
            Some(value) => match value.as_u64().filter(|number| range.contains(number)) {
                Some(number) => query.push((name, number.to_string())),
                None => {
                    return Err(invalid(
                        name,
                        &format!("a whole number from {} to {}", range.start(), range.end()),
                    ));
                }
            },
        }
    }
    Ok(query)
}

/// The body of `POST /api/v1/commands`: the API checks the arguments against the capability.
fn command(arguments: &Value) -> McpResult<Value> {
    let devices = arguments
        .get("deviceIds")
        .and_then(Value::as_array)
        .filter(|devices| (1..=MAX_DEVICES).contains(&devices.len()))
        .ok_or_else(|| invalid("deviceIds", "a list of 1 to 50 device ids"))?
        .iter()
        .map(|device| {
            device
                .as_str()
                .and_then(|device| Uuid::parse_str(device).ok())
                .map(|device| Value::String(device.to_string()))
                .ok_or_else(|| invalid("deviceIds", "a list of 1 to 50 device ids"))
        })
        .collect::<McpResult<Vec<_>>>()?;
    let capability = text(arguments, "capability")?
        .filter(|capability| CAPABILITIES.contains(&capability.as_str()))
        .ok_or_else(|| {
            invalid(
                "capability",
                "agent.update, dns.servers, hosts.entries, routes.static or tailnet.refresh",
            )
        })?;
    let parameters = arguments
        .get("arguments")
        .filter(|parameters| parameters.is_object())
        .cloned()
        .ok_or_else(|| invalid("arguments", "an object"))?;
    Ok(json!({ "deviceIds": devices, "capability": capability, "arguments": parameters }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "0193d5c4-5a7e-7000-8000-000000000001";

    #[test]
    fn names_are_unique_and_schemas_are_objects() {
        let tools = tools();
        let mut names: Vec<_> = tools.iter().map(|tool| tool.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), tools.len());
        for tool in &tools {
            assert_eq!(tool.schema["type"], "object", "{}", tool.name);
            // Every listed tool has a request: none answers as unknown.
            let empty = request(tool.name, &json!({}));
            assert!(!matches!(empty, Ok(None)), "{}", tool.name);
        }
    }

    #[test]
    fn access_hides_changes() {
        let user = Access::default();
        let admin = Access {
            administrator: true,
            ..Access::default()
        };
        let read_only = Access {
            read_only: true,
            administrator: true,
        };
        assert!(user.allows(Need::Read) && user.allows(Need::Owner));
        assert!(!user.allows(Need::Administrator));
        assert!(admin.allows(Need::Administrator));
        assert!(read_only.allows(Need::Read));
        assert!(read_only.allows(Need::ReadAdministrator) && admin.allows(Need::ReadAdministrator));
        assert!(!user.allows(Need::ReadAdministrator));
        assert!(!read_only.allows(Need::Owner) && !read_only.allows(Need::Administrator));
    }

    #[test]
    fn ids_never_reach_a_path_unchecked() {
        for bad in ["../hub-key", "1", "", "0193d5c4/../x"] {
            assert!(
                request("get_device", &json!({ "deviceId": bad })).is_err(),
                "{bad}"
            );
        }
        for bad in ["../x", "health/cpu", "Health.cpu", "health..cpu"] {
            let arguments = json!({ "deviceId": DEVICE, "fieldId": bad });
            assert!(request("get_history", &arguments).is_err(), "{bad}");
        }
        let call = request("get_device", &json!({ "deviceId": DEVICE.to_uppercase() }))
            .expect("valid")
            .expect("known");
        assert_eq!(call.path, format!("api/v1/devices/{DEVICE}"));
    }

    #[test]
    fn builds_requests() {
        let call = request("list_devices", &json!({ "archived": true, "limit": 10 }))
            .expect("valid")
            .expect("known");
        assert_eq!(call.method, Method::GET);
        assert_eq!(
            call.query,
            vec![("limit", "10".to_owned()), ("archived", "true".to_owned())]
        );
        let call = request(
            "get_history",
            &json!({ "deviceId": DEVICE, "fieldId": "health.cpu", "range": "7d" }),
        )
        .expect("valid")
        .expect("known");
        assert_eq!(
            call.path,
            format!("api/v1/devices/{DEVICE}/telemetry/health.cpu")
        );
        assert!(
            request(
                "get_history",
                &json!({ "deviceId": DEVICE, "fieldId": "health.cpu", "range": "1y" })
            )
            .is_err()
        );
        assert!(request("list_devices", &json!({ "limit": 0 })).is_err());
        assert!(request("list_devices", &json!({ "limit": 101 })).is_err());
        assert!(request("nothing", &json!({})).expect("valid").is_none());
        let call = request(
            "app_logs",
            &json!({ "appKey": "jellyfin", "minimum": "warning", "limit": 50 }),
        )
        .expect("valid")
        .expect("known");
        assert_eq!(call.path, "api/v1/apps/jellyfin/logs");
        assert_eq!(
            call.query,
            vec![
                ("minimum", "warning".to_owned()),
                ("limit", "50".to_owned())
            ]
        );
        for bad in [
            json!({ "appKey": "../hub-key" }),
            json!({ "appKey": "Jellyfin" }),
            json!({ "appKey": "jellyfin", "minimum": "fatal" }),
            json!({ "appKey": "jellyfin", "limit": 1001 }),
        ] {
            assert!(request("app_logs", &bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn commands_carry_checked_devices_and_capabilities() {
        let arguments = json!({
            "deviceIds": [DEVICE],
            "capability": "hosts.entries",
            "arguments": { "op": "put", "name": "nas", "address": "192.168.1.20" },
        });
        let call = request("send_command", &arguments)
            .expect("valid")
            .expect("known");
        assert_eq!(call.method, Method::POST);
        assert_eq!(call.path, "api/v1/commands");
        assert_eq!(call.body, Some(arguments));
        let shell = json!({ "deviceIds": [DEVICE], "capability": "shell.run", "arguments": {} });
        assert!(request("send_command", &shell).is_err());
        let empty = json!({ "deviceIds": [], "capability": "dns.servers", "arguments": {} });
        assert!(request("send_command", &empty).is_err());
    }
}
