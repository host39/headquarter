//! Enrollment tokens and devices (`/api/v1/enrollment-tokens`, `/api/v1/devices`).

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The operating system family a device runs.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum DevicePlatform {
    Linux,
    #[serde(rename = "openwrt")]
    OpenWrt,
    Android,
    Windows,
    MacOs,
}

/// Android's App Standby bucket, from least to most limited.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "snake_case")]
pub enum StandbyBucket {
    Exempted,
    Active,
    WorkingSet,
    Frequent,
    Rare,
    /// About one report a day.
    Restricted,
}

/// How Android limits the agent's background work. Unless battery use is Unrestricted
/// (`exempt`), the bucket throttles how often the phone reports: "Limited by battery settings".
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct BackgroundDto {
    pub bucket: StandbyBucket,
    pub exempt: bool,
}

/// `pending` waits for approval; `rejected` and `revoked` are archived.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum DeviceState {
    Pending,
    Active,
    Rejected,
    Revoked,
}

/// The local firewall's live state at the time of the read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct FirewallStatusDetailsDto {
    pub on: bool,
    pub enforcing: bool,
    pub status_revision: String,
}

/// The result of requesting live firewall status for a single device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(tag = "state", content = "status", rename_all = "camelCase")]
pub enum FirewallStatusDto {
    Available(FirewallStatusDetailsDto),
    Stopped,
    Denied,
    Incompatible,
    Unavailable,
    TimedOut,
    Offline,
    UnsupportedAgent,
}

/// How long a new token stays valid.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub enum TokenExpiry {
    #[default]
    #[serde(rename = "1h")]
    Hour,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

/// `POST /api/v1/enrollment-tokens`. Without `replaces`, `name` and `platform` are required; the
/// owner defaults to the caller, Read Only to off and Require Approval to on. With `replaces`,
/// the token takes the replaced device's name, type, owner and Read Only setting, always needs
/// approval, and accepts none of those fields.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateEnrollmentTokenRequest {
    pub name: Option<String>,
    pub platform: Option<DevicePlatform>,
    /// An account id.
    pub owner_id: Option<String>,
    pub expiry: Option<TokenExpiry>,
    pub read_only: Option<bool>,
    pub require_approval: Option<bool>,
    /// The id of an active device whose record the new enrollment takes over.
    pub replaces: Option<String>,
}

/// An enrollment token as stored. The secret is never part of it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct EnrollmentTokenDto {
    pub id: String,
    pub name: String,
    pub platform: DevicePlatform,
    pub owner_id: String,
    pub read_only: bool,
    pub require_approval: bool,
    pub replaces: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub expires_at: String,
}

/// A new token. `token` (`hq1.<id>.<secret>.<hub-pin>`) is shown once: the hub keeps only a hash
/// of its secret.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct CreatedEnrollmentTokenDto {
    pub token: String,
    pub enrollment: EnrollmentTokenDto,
}

/// What the agent reports, for administrators and the device's owner.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct DeviceDetailsDto {
    pub hostname: String,
    pub agent_version: String,
    /// The hub holds a newer agent release than this agent runs.
    pub needs_update: Option<bool>,
    /// The address of the device's latest request.
    pub address: Option<String>,
    /// The key fingerprint to compare with `headquarter-agent status` before approving.
    pub fingerprint: String,
    /// When an administrator asked for a new device key, until the agent switches to it.
    pub key_rotation_requested_at: Option<String>,
    /// When the key was used from two addresses in turn: a copied or stolen key, or a device
    /// that moves between networks. The device keeps working; revoke it or rotate its key.
    pub key_conflict_at: Option<String>,
    /// Android only, once the agent reported it; `null` elsewhere.
    pub background: Option<BackgroundDto>,
}

/// A device visible to the caller. `firewallPreview` is present on the device detail when this
/// interactive caller can request a live rule preview. `palladium` is present only on the
/// authorized single-device read when Palladium is enabled.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct DeviceDto {
    pub id: String,
    pub name: String,
    pub platform: DevicePlatform,
    pub state: DeviceState,
    /// `null` after the owner's account was deleted.
    pub owner_id: Option<String>,
    pub read_only: bool,
    /// For a pending replacement: the device whose record it takes over once approved.
    pub replaces: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_seen_at: String,
    /// A request within the last 105 seconds (twice the long poll wait plus 15 seconds); for a
    /// phone, which polls once per report, within twice its report interval plus 15 seconds.
    pub online: bool,
    pub approved_at: Option<String>,
    /// When the device was rejected or revoked.
    pub archived_at: Option<String>,
    /// `null` for managers looking at someone else's device.
    pub details: Option<DeviceDetailsDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub firewall_preview: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub palladium: Option<DevicePalladiumDto>,
}

/// Authorized Palladium integration for one device. An administrator may configure an optional
/// browser destination in `browserUrl`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct DevicePalladiumDto {
    pub browser_url: Option<String>,
    pub policy: bool,
    pub policy_destinations: bool,
    pub activity: bool,
}

/// One upkeep job since the server started (`/api/v1/jobs`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct JobDto {
    pub job: String,
    pub last_succeeded_at: Option<String>,
    /// Runs that failed since the last one that succeeded.
    pub failures: u32,
}

/// The hub's device listener key and its rotation (`/api/v1/hub-key`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct HubKeyDto {
    /// The pin of the key the device listener serves; new enrollment tokens carry it.
    pub pin: String,
    pub fingerprint: String,
    /// The key a rotation will switch to, while one is in progress.
    pub next_pin: Option<String>,
    pub next_fingerprint: Option<String>,
    /// Pending and active devices that have not fetched their latest settings. During a
    /// rotation these have not stored the next pin yet and must enroll again if it completes.
    pub behind: Vec<String>,
    /// `false` when starting the rotation stopped before the agents were told; start it again.
    pub announced: bool,
}

/// `PATCH /api/v1/devices/{deviceId}`: rename a device, assign its owner or set Read Only on the
/// hub.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateDeviceRequest {
    pub name: Option<String>,
    /// An account id.
    pub owner_id: Option<String>,
    /// Read Only on the hub: no change reaches the device. Clearing it takes effect once the
    /// device's own configuration allows changes too.
    pub read_only: Option<bool>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn uses_the_wire_ids() {
        assert_eq!(
            serde_json::to_value([
                DevicePlatform::Linux,
                DevicePlatform::OpenWrt,
                DevicePlatform::Android,
                DevicePlatform::Windows,
                DevicePlatform::MacOs
            ])
            .expect("json"),
            json!(["linux", "openwrt", "android", "windows", "macos"])
        );
        assert_eq!(
            serde_json::to_value([TokenExpiry::Hour, TokenExpiry::Day, TokenExpiry::Week])
                .expect("json"),
            json!(["1h", "24h", "7d"])
        );
        assert_eq!(
            serde_json::to_value(DeviceState::Revoked).expect("json"),
            json!("revoked")
        );
    }

    #[test]
    fn requests_default_missing_fields_and_refuse_unknown_ones() {
        let request: CreateEnrollmentTokenRequest =
            serde_json::from_value(json!({ "name": "NAS", "platform": "linux" })).expect("valid");
        assert_eq!(request.platform, Some(DevicePlatform::Linux));
        assert_eq!(request.expiry, None);
        assert!(serde_json::from_value::<UpdateDeviceRequest>(json!({ "nmae": "typo" })).is_err());
    }
}
