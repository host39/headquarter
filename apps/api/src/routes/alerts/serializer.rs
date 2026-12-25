use std::collections::BTreeMap;

use headquarter_contracts::{
    AlertDto, AlertResolution, AlertRuleDto, AlertRulesDto, AlertSeverity, AlertSilenceDto,
    AppFileErrorDto,
};
use headquarter_core::{AlertView, Resolution, RulesView, Severity, Silence, rfc3339};
use uuid::Uuid;

pub fn alert(view: AlertView, names: &BTreeMap<Uuid, String>) -> AlertDto {
    let alert = view.alert;
    AlertDto {
        id: alert.id.to_string(),
        rule: alert.rule,
        severity: severity(alert.severity),
        device_id: alert.device.to_string(),
        device_name: view.device_name,
        summary: alert.summary,
        fired_at: rfc3339(alert.fired_at),
        acknowledged_at: alert.acknowledged_at.map(rfc3339),
        acknowledged_by: alert.acknowledged_by.and_then(|id| names.get(&id).cloned()),
        resolved_at: alert.resolved_at.map(rfc3339),
        resolution: alert.resolution.map(|resolution| match resolution {
            Resolution::Recovered => AlertResolution::Recovered,
            Resolution::Unwatched => AlertResolution::Unwatched,
        }),
        silenced: view.silenced,
    }
}

fn severity(severity: Severity) -> AlertSeverity {
    match severity {
        Severity::Warning => AlertSeverity::Warning,
        Severity::Critical => AlertSeverity::Critical,
    }
}

pub fn rules(view: RulesView) -> AlertRulesDto {
    AlertRulesDto {
        path: view.file.path,
        error: view.file.error.map(|error| AppFileErrorDto {
            message: error.message,
            line: error.line.and_then(|line| u32::try_from(line).ok()),
        }),
        rules: view
            .rules
            .into_iter()
            .map(|rule| AlertRuleDto {
                condition: rule.condition(),
                severity: severity(rule.severity),
                enabled: rule.enabled,
                key: rule.key,
            })
            .collect(),
        channels: view.channels.into_iter().map(str::to_owned).collect(),
    }
}

pub fn silence(silence: Silence) -> AlertSilenceDto {
    AlertSilenceDto {
        id: silence.id.to_string(),
        device_id: silence.device.map(|id| id.to_string()),
        rule: silence.rule,
        created_at: rfc3339(silence.created_at),
        ends_at: rfc3339(silence.ends_at),
    }
}
