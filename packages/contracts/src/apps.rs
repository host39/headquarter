//! Apps (#35, #39, #46): the apps each person may see, and the administrators' App Configuration.
//! Apps come from the hub's apps file; no route creates, changes or deletes one.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Who sees an app: this level and the ones above it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "kebab-case")]
pub enum AppAccess {
    /// Anyone, signed in or not.
    Public,
    SignedIn,
    /// Managers and administrators.
    Managers,
    Administrators,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum AppStatus {
    /// A 2xx or 3xx answer within 2 seconds.
    Up,
    /// A slower 2xx or 3xx answer, or a 4xx.
    Degraded,
    /// A 5xx or no answer.
    Down,
}

/// The last health check.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppHealthDto {
    pub status: AppStatus,
    /// The HTTP status, or `null` without an answer.
    pub code: Option<u16>,
    pub millis: u32,
    /// Why there was no answer.
    pub error: Option<String>,
    pub checked_at: String,
}

/// The app's own log lines (#46). The device's owner still decides whether the source is shared.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppLogsDto {
    pub device_id: String,
    /// `docker`, `podman`, `journal` or `file`.
    pub source: String,
    /// The container, the systemd unit or the file pattern.
    pub name: String,
    /// Days the app's lines stay; `null` for the device's retention.
    pub keep_days: Option<u16>,
}

/// Whether the hub found a container an app runs in (#99).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum AppContainerStatus {
    Found,
    /// Not Found On Device: the device's latest report has no container of the configured engine
    /// and name.
    NotFound,
    /// The device reports no containers the hub may show: the owner does not share
    /// `containers.list`, the agent cannot read it, no report came yet, or the device is unknown.
    Unknown,
}

/// A Docker or Podman container as its device reports it (#37).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct ContainerDto {
    /// `docker` or `podman`.
    pub engine: String,
    pub name: String,
    pub image: String,
    /// The engine's state, such as `running` or `exited`.
    pub state: String,
    /// `null` when the agent could not read the count.
    pub restarts: Option<u32>,
}

/// One device and container an app runs in (#99).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppContainerDto {
    pub device_id: String,
    /// `null` for a configured device the hub does not know.
    pub device_name: Option<String>,
    pub status: AppContainerStatus,
    /// The container as reported; `null` unless found.
    pub container: Option<ContainerDto>,
}

/// `GET /api/v1/app-configuration/containers`: a reported container that no app links to, for
/// the administrator to add to the apps file. It never shows as an app by itself.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct DetectedContainerDto {
    pub device_id: String,
    pub device_name: String,
    pub container: ContainerDto,
}

/// What administrators see beyond the tile.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppDetailsDto {
    pub access: AppAccess,
    /// The path the hub checks, or `null` when the check is off.
    pub health_check: Option<String>,
    /// `null` while the check is off or has not run yet.
    pub health: Option<AppHealthDto>,
    pub logs: Option<AppLogsDto>,
    /// Where the app runs (#99): its configured container, or every container whose
    /// `headquarter.app` label names it; empty without a link.
    pub containers: Vec<AppContainerDto>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppDto {
    /// The app's key in the apps file.
    pub key: String,
    pub name: String,
    pub description: String,
    pub address: String,
    /// A built-in icon the client draws, or `null`.
    pub icon: Option<String>,
    /// The app's own icon file (SVG or PNG), or `null`.
    pub icon_url: Option<String>,
    /// Whether Open opens a new tab.
    pub new_tab: bool,
    /// `null` while the check is off or has not run yet.
    pub status: Option<AppStatus>,
    /// Pinned by the caller; always `false` for a signed-out guest.
    pub pinned: bool,
    /// For administrators; `null` for everyone else.
    pub details: Option<AppDetailsDto>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppFileErrorDto {
    pub message: String,
    /// The line in the file, when known.
    pub line: Option<u32>,
}

/// How many apps are at each access level.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppCountsDto {
    pub public: u32,
    pub signed_in: u32,
    pub managers: u32,
    pub administrators: u32,
}

/// `GET /api/v1/app-configuration`: administrators only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppConfigurationDto {
    /// The apps file, or `null` when the hub has none.
    pub path: Option<String>,
    /// When the hub last loaded the file without an error.
    pub loaded_at: Option<String>,
    /// The error of the last read, `null` for No Errors. The hub keeps the last good list.
    pub error: Option<AppFileErrorDto>,
    /// Whether the hub stores logs (VictoriaLogs). Without it every app's Logs Kept is Off.
    pub logs_enabled: bool,
    pub counts: AppCountsDto,
    pub apps: Vec<AppDto>,
}

/// The portal validates version 1 and seals the pin list for the owning account and revision.
#[derive(Deserialize, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppPinEnvelopeDto {
    pub version: i32,
    #[cfg_attr(test, ts(type = "number"))]
    pub epoch: i64,
    pub kid: String,
    pub sealed: String,
}

/// Personal preferences are retrieved separately from the authorized app catalogue. Legacy keys
/// represent only the owner’s previous choices during migration.
#[derive(Deserialize, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AppPinPreferenceDto {
    #[cfg_attr(test, ts(type = "number"))]
    pub revision: i64,
    pub encrypted: bool,
    pub envelope: Option<AppPinEnvelopeDto>,
    pub legacy_pins: Vec<String>,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SaveAppPinPreference {
    #[cfg_attr(test, ts(type = "number"))]
    pub revision: i64,
    pub encrypted: bool,
    pub envelope: AppPinEnvelopeDto,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppPinRevision {
    #[cfg_attr(test, ts(type = "number"))]
    pub revision: i64,
}
