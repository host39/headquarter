//! The Activity log (`/api/v1/activity`): the append-only audit entries of ADR-010.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// One audit entry.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct ActivityDto {
    pub id: String,
    pub at: String,
    /// The account that acted; `null` when a device or the hub did.
    pub actor_id: Option<String>,
    pub device_id: Option<String>,
    /// A dotted id such as `device.approved`, `device.sharing-changed` or `command.applied`.
    pub action: String,
    /// What changed, by action; never a secret.
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
    /// For an entry about a change: the username of the administrator who sent it.
    pub sender_name: Option<String>,
}
