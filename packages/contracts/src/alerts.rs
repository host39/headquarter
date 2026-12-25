//! Alerts (`/api/v1/alerts`, #167), their rules, silences and channels.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::apps::AppFileErrorDto;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum AlertSeverity {
    Warning,
    Critical,
}

/// Why an alert ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub enum AlertResolution {
    /// The device reports that all is well again.
    Recovered,
    /// Nobody can tell any more: the thing is no longer reported or the rule is gone.
    Unwatched,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AlertDto {
    pub id: String,
    /// The rule's key, such as `disk-full`.
    pub rule: String,
    pub severity: AlertSeverity,
    pub device_id: String,
    pub device_name: String,
    /// What is wrong, as of the time the alert was raised.
    pub summary: String,
    pub fired_at: String,
    pub acknowledged_at: Option<String>,
    /// The username of the account that acknowledged it.
    pub acknowledged_by: Option<String>,
    /// `null` while the alert is open.
    pub resolved_at: Option<String>,
    pub resolution: Option<AlertResolution>,
    /// Open, and messages about it are held back now.
    pub silenced: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AlertRuleDto {
    pub key: String,
    pub severity: AlertSeverity,
    pub enabled: bool,
    /// When it raises an alert, such as `Memory use above 70% for 10 minutes`.
    pub condition: String,
}

/// `GET /api/v1/alert-rules`: the rules in force and where alerts are sent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AlertRulesDto {
    /// The rules file, or `null` when only the built-in rules apply.
    pub path: Option<String>,
    /// The error of the last read; the last good rules stay in force meanwhile.
    pub error: Option<AppFileErrorDto>,
    pub rules: Vec<AlertRuleDto>,
    /// The channels that are set up: `push`, `email`. Empty when alerts show in the portal only.
    pub channels: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AlertSilenceDto {
    pub id: String,
    /// `null` for every device.
    pub device_id: Option<String>,
    /// `null` for every rule.
    pub rule: Option<String>,
    pub created_at: String,
    pub ends_at: String,
}

/// `POST /api/v1/alert-silences`: holds back messages; alerts are still raised and listed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateAlertSilenceRequest {
    /// Left out or `null` for every device.
    #[serde(default)]
    pub device_id: Option<String>,
    /// Left out or `null` for every rule.
    #[serde(default)]
    pub rule: Option<String>,
    /// 1 to 525600 (a year).
    pub minutes: u32,
}

/// `POST /api/v1/alert-channels/test`: what came of a channel's test message.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
pub struct AlertChannelTestDto {
    pub channel: String,
    /// `false` when it failed; the hub's log says why.
    pub sent: bool,
}
