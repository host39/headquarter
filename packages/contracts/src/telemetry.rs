//! What devices report and what their owners share (`/api/v1/devices/{deviceId}/telemetry`,
//! `/api/v1/devices/{deviceId}/sharing`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Whether a field's value can be seen, in the order the hub checks.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum FieldStatus {
    /// The device's platform has no such field.
    NotSupported,
    /// The device has no source for it: no battery, no sensors.
    Unavailable,
    /// The agent's configuration on the device does not allow it.
    DeviceOff,
    /// The owner does not share it: "Hidden by owner" for everyone else.
    OwnerOff,
    Shared,
}

/// The group a field is listed under.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum FieldCategory {
    Device,
    Health,
    Network,
    Apps,
    Containers,
    Services,
    Router,
    Logs,
}

/// `standard` fields describe the machine; `personal` ones describe people or what they do.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum FieldClass {
    Standard,
    Personal,
}

/// How long the hub keeps a field's history.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub enum HistoryChoice {
    /// The latest value only.
    #[serde(rename = "latest")]
    Latest,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
    #[serde(rename = "90d")]
    Quarter,
}

/// The span of a chart: 24 hours of raw samples, 7 days of hourly points, 30 or 90 days of
/// 6 hour points.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub enum HistoryRange {
    #[default]
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
    #[serde(rename = "30d")]
    Month,
    #[serde(rename = "90d")]
    Quarter,
}

/// A field's value: a number, text, a list of text, numbers by instance (disk use per mount),
/// or rows of text.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(untagged)]
pub enum TelemetryValue {
    Number(f64),
    Text(String),
    List(Vec<String>),
    Gauges(BTreeMap<String, f64>),
    Records(Vec<BTreeMap<String, String>>),
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct TelemetryFieldDto {
    /// The catalog id, such as `health.cpu`.
    pub id: String,
    pub category: FieldCategory,
    pub status: FieldStatus,
    pub history: HistoryChoice,
    /// Only for shared fields that have reported; a device without a battery reports none.
    pub value: Option<TelemetryValue>,
    pub sampled_at: Option<String>,
    /// The value is older than twice the report interval.
    pub stale: bool,
}

/// `GET /api/v1/devices/{deviceId}/telemetry`: every catalog field of the device.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct TelemetryDto {
    pub device_id: String,
    pub online: bool,
    pub last_seen_at: String,
    /// Seconds between reports.
    pub interval: u32,
    pub fields: Vec<TelemetryFieldDto>,
}

/// One chart point: a raw sample (all three equal) or the values over a bucket from `time`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct HistoryPointDto {
    pub time: String,
    pub minimum: f64,
    pub maximum: f64,
    pub average: f64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct HistorySeriesDto {
    /// The mount or sensor; `null` for a field with one number.
    pub instance: Option<String>,
    /// Oldest first.
    pub points: Vec<HistoryPointDto>,
}

/// `GET /api/v1/devices/{deviceId}/telemetry/{fieldId}`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct TelemetryHistoryDto {
    pub field: String,
    pub range: HistoryRange,
    pub series: Vec<HistorySeriesDto>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct SharingFieldDto {
    pub id: String,
    pub category: FieldCategory,
    pub class: FieldClass,
    /// The device's platform has the field.
    pub supported: bool,
    /// The device has a source for it (a battery, a sensor).
    pub available: bool,
    /// The agent's configuration on the device allows it.
    pub allowed_on_device: bool,
    pub shared: bool,
    /// Whether the field can keep history; the others keep their latest value only.
    pub keeps_history: bool,
    pub history: HistoryChoice,
    /// Log sources only (`logs` category): the minimum level and the days lines are kept.
    pub log: Option<LogSettingsDto>,
}

/// The minimum level of a log source and how long the hub keeps its lines.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct LogSettingsDto {
    pub minimum: LogLevel,
    /// 1 to 90; the hub default unless the owner chose.
    pub keep_days: u16,
}

/// A log line's level; as a minimum, `debug` means All Levels.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
}

/// A log file pattern an administrator added to the device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct SharingLogPathDto {
    /// An absolute path; `*` and `?` match within one folder, as in `/var/log/nginx/*.log`.
    pub pattern: String,
    /// The agent's configuration on the device allows the pattern; otherwise its files are never
    /// read.
    pub allowed_on_device: bool,
    pub shared: bool,
    pub log: LogSettingsDto,
}

/// One write capability on one device.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct SharingCapabilityDto {
    /// `agent.update`, `dns.servers`, `hosts.entries`, `routes.static` or `tailnet.refresh`.
    pub id: String,
    /// The device's platform and agent have it; otherwise shown as Not Supported.
    pub supported: bool,
    /// The agent's configuration on the device allows it and the device is not Read Only.
    pub allowed_on_device: bool,
    /// The owner turned it on.
    pub on: bool,
}

/// `GET /api/v1/devices/{deviceId}/sharing`: what the device shares, which changes it takes and
/// how often it reports.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct SharingDto {
    pub device_id: String,
    /// Seconds between reports.
    pub interval: u32,
    pub read_only: bool,
    /// Only the owner may change it.
    pub editable: bool,
    pub fields: Vec<SharingFieldDto>,
    pub capabilities: Vec<SharingCapabilityDto>,
    /// Ask Me Before Each Change: changes from others wait for the owner's approval.
    pub ask_before_change: bool,
    /// The hub stores logs. Without a log store, log sources may be shared but nothing is
    /// collected.
    pub logs_enabled: bool,
    pub log_paths: Vec<SharingLogPathDto>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct SharingFieldChange {
    /// Turning a field off deletes what the hub stored of it.
    pub shared: Option<bool>,
    /// `latest` deletes the field's history.
    pub history: Option<HistoryChoice>,
    /// Log sources only: the lowest level collected.
    pub minimum: Option<LogLevel>,
    /// Log sources only: days the hub keeps lines, 1 to 90.
    pub keep_days: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct SharingLogPathChange {
    /// Turning a path off deletes its stored lines.
    pub shared: Option<bool>,
    pub minimum: Option<LogLevel>,
    /// 1 to 90.
    pub keep_days: Option<u16>,
}

/// `PATCH /api/v1/devices/{deviceId}/sharing`: for the device's owner only.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct UpdateSharingRequest {
    /// Seconds between reports, 60 to 86400; the apps offer 900, 3600 and 21600.
    pub interval: Option<u32>,
    /// Changes by field id.
    pub fields: Option<BTreeMap<String, SharingFieldChange>>,
    /// Write capabilities on or off, by id. Turning one off cancels its waiting changes.
    pub capabilities: Option<BTreeMap<String, bool>>,
    /// Ask Me Before Each Change.
    pub ask_before_change: Option<bool>,
    /// Changes to log file paths, by pattern.
    pub log_paths: Option<BTreeMap<String, SharingLogPathChange>>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn uses_the_wire_ids() {
        assert_eq!(
            serde_json::to_value([
                HistoryChoice::Latest,
                HistoryChoice::Week,
                HistoryChoice::Month,
                HistoryChoice::Quarter
            ])
            .expect("json"),
            json!(["latest", "7d", "30d", "90d"])
        );
        assert_eq!(
            serde_json::to_value([FieldStatus::NotSupported, FieldStatus::OwnerOff]).expect("json"),
            json!(["notSupported", "ownerOff"])
        );
        assert_eq!(
            serde_json::to_value(TelemetryValue::Gauges(BTreeMap::from([(
                "/".to_owned(),
                40.0
            )])))
            .expect("json"),
            json!({ "/": 40.0 })
        );
    }

    #[test]
    fn sharing_changes_refuse_unknown_fields() {
        let request: UpdateSharingRequest =
            serde_json::from_value(json!({ "fields": { "health.cpu": { "shared": false } } }))
                .expect("valid");
        let fields = request.fields.expect("fields");
        assert_eq!(fields["health.cpu"].shared, Some(false));
        assert!(
            serde_json::from_value::<UpdateSharingRequest>(
                json!({ "fields": { "health.cpu": { "shard": false } } })
            )
            .is_err()
        );
    }
}
