//! Device logs (#36): the lines a device shares, and the log file paths administrators add.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::telemetry::LogLevel;

/// Why the list holds what it holds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum LogsStatus {
    /// The hub has no log store configured: Logs Storage Off.
    Off,
    /// Not Shared By Owner: the owner shares no log source of this device, or for an app, no
    /// container log source of the devices it runs on.
    NotShared,
    /// Source Off: an app's devices do not allow container logs in their agent's policy.
    SourceOff,
    /// Not Linked: the hub links the app to no container.
    NotLinked,
    Collecting,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct LogLineDto {
    pub time: String,
    pub device_id: String,
    pub level: LogLevel,
    /// `journal`, `docker`, `podman`, `logread` or `file`.
    pub source: String,
    /// The journal unit, container, program or file.
    pub name: String,
    /// For a file: the log path that admitted it.
    pub path: Option<String>,
    pub message: String,
    /// Extra fields the source gives, such as `pid`.
    pub extra: BTreeMap<String, String>,
}

/// `GET /api/v1/devices/{deviceId}/logs`: the newest lines first.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct DeviceLogsDto {
    pub device_id: String,
    pub status: LogsStatus,
    pub lines: Vec<LogLineDto>,
}

/// `GET /api/v1/apps/{appKey}/logs`: the lines of the containers an app runs in, newest first
/// (#99); administrators only. The live stream sends the same lines one by one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppLogsResponseDto {
    pub app_key: String,
    pub status: LogsStatus,
    pub lines: Vec<LogLineDto>,
}

/// `POST /api/v1/devices/{deviceId}/log-paths`: administrators only.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AddLogPathRequest {
    /// An absolute path; `*` and `?` match within one folder, as in `/var/log/nginx/*.log`.
    pub pattern: String,
}

/// `GET /api/v1/settings/logs`: the hub's log storage for Settings (#46); administrators only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct LogStorageDto {
    /// Whether the hub stores logs (VictoriaLogs).
    pub enabled: bool,
    /// Default Log Retention: days a source keeps its lines where no device or app value is set.
    pub default_days: u16,
    /// The total size cap in MiB; above it the oldest day goes first.
    pub cap_mb: u32,
    /// MiB the stored lines take now; `null` while logs are off.
    pub used_mb: Option<u32>,
}
