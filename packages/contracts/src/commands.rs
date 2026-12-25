//! Changes sent to devices (`/api/v1/commands`, `/api/v1/devices/{deviceId}/commands`).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Where a change is. `applied`, `failed`, `refused`, `expired` and `cancelled` are final;
/// `noResult` still takes a late result from the device.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum CommandState {
    /// Waiting for the owner's approval (Ask Me Before Each Change).
    AwaitingOwner,
    /// Waiting for the device's next poll.
    Queued,
    /// Handed to the device; waiting for its result.
    Sent,
    Applied,
    Failed,
    Refused,
    Expired,
    NoResult,
    Cancelled,
}

/// `POST /api/v1/commands`: one change for one or several devices; each gets its own command.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateCommandRequest {
    /// 1 to 50 active devices.
    pub device_ids: Vec<String>,
    /// `agent.update`, `dns.servers`, `hosts.entries`, `routes.static` or `tailnet.refresh`.
    pub capability: String,
    /// The capability's arguments, for example `{ "op": "put", "name": "nas", "address":
    /// "192.168.1.20" }` for `hosts.entries`.
    #[schema(value_type = Object)]
    pub arguments: serde_json::Value,
}

/// One change on one device.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct CommandDto {
    pub id: String,
    pub device_id: String,
    pub capability: String,
    #[schema(value_type = Object)]
    pub arguments: serde_json::Value,
    pub state: CommandState,
    /// Why it was refused (`read_only`, `policy.device_off`, `policy.owner_off`, `unsupported`,
    /// `invalid`), failed (the device's words) or cancelled (`owner.declined`,
    /// `permission.removed`, `withdrawn`).
    pub reason: Option<String>,
    /// The administrator who sent it.
    pub requested_by: String,
    /// Their username; `null` when the account was deleted.
    pub requested_by_name: Option<String>,
    /// The owner who approved or declined it.
    pub approved_by: Option<String>,
    pub created_at: String,
    pub approved_at: Option<String>,
    pub sent_at: Option<String>,
    pub finished_at: Option<String>,
    /// While it runs: when it expires waiting, or shows No Result once sent.
    pub expires_at: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn uses_the_wire_ids() {
        assert_eq!(
            serde_json::to_value([CommandState::AwaitingOwner, CommandState::NoResult])
                .expect("json"),
            json!(["awaitingOwner", "noResult"])
        );
        assert!(
            serde_json::from_value::<CreateCommandRequest>(json!({
                "deviceIds": [],
                "capability": "hosts.entries",
                "arguments": {},
                "devices": []
            }))
            .is_err()
        );
    }
}
