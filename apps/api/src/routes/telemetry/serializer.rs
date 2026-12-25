//! Maps telemetry views to the wire contracts and wire values to domain types.

use std::collections::BTreeMap;

use headquarter_contracts::{
    FieldCategory, FieldClass, FieldStatus, HistoryChoice, HistoryPointDto, HistoryRange,
    HistorySeriesDto, LogLevel, LogSettingsDto, SharingCapabilityDto, SharingDto,
    SharingFieldChange, SharingFieldDto, SharingLogPathDto, TelemetryDto, TelemetryFieldDto,
    TelemetryHistoryDto, TelemetryValue, UpdateSharingRequest,
};
use headquarter_core::{
    FieldChange, History, LogChange, LogKey, Overview, Range, Series, Sharing, SharingUpdate,
    Status, rfc3339,
};
use headquarter_protocol::{Category, Class, FieldId, Level, Source, Value};

pub fn overview(overview: Overview) -> TelemetryDto {
    TelemetryDto {
        device_id: overview.device.id.to_string(),
        online: overview.online,
        last_seen_at: rfc3339(overview.device.last_seen_at),
        interval: overview.device.interval,
        fields: overview
            .fields
            .into_iter()
            .map(|state| TelemetryFieldDto {
                id: state.field.id().to_owned(),
                category: category(state.field.field().category),
                status: status(state.status),
                history: history(state.history),
                sampled_at: state
                    .reading
                    .as_ref()
                    .map(|reading| rfc3339(reading.sampled_at)),
                value: state.reading.map(|reading| value(reading.value)),
                stale: state.stale,
            })
            .collect(),
    }
}

pub fn chart(field: FieldId, range: HistoryRange, series: Vec<Series>) -> TelemetryHistoryDto {
    TelemetryHistoryDto {
        field: field.id().to_owned(),
        range,
        series: series
            .into_iter()
            .map(|series| HistorySeriesDto {
                instance: (!series.instance.is_empty()).then_some(series.instance),
                points: series
                    .points
                    .into_iter()
                    .map(|bucket| HistoryPointDto {
                        time: rfc3339(bucket.start),
                        minimum: bucket.minimum,
                        maximum: bucket.maximum,
                        average: bucket.average,
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// The sharing view; `logs` says whether the hub stores logs and `days` is its default retention.
pub fn sharing(sharing: Sharing, logs: bool, days: u16) -> SharingDto {
    let device = &sharing.device;
    let log_paths = device
        .logs
        .paths
        .iter()
        .map(|pattern| SharingLogPathDto {
            pattern: pattern.clone(),
            allowed_on_device: device.device_policy.allows(pattern),
            shared: device.owner_policy.paths.contains_key(pattern),
            log: LogSettingsDto {
                minimum: level(
                    device
                        .owner_policy
                        .paths
                        .get(pattern)
                        .copied()
                        .unwrap_or_default(),
                ),
                keep_days: device.log_days(&LogKey::Path(pattern.clone()), days),
            },
        })
        .collect();
    let log = |field: FieldId| {
        Source::of(field).map(|source| LogSettingsDto {
            minimum: level(device.owner_policy.level(field)),
            keep_days: device.log_days(&LogKey::Source(source), days),
        })
    };
    let fields = sharing
        .fields
        .iter()
        .map(|field| SharingFieldDto {
            id: field.field.id().to_owned(),
            category: category(field.category),
            class: match field.class {
                Class::Standard => FieldClass::Standard,
                Class::Personal => FieldClass::Personal,
            },
            supported: field.supported,
            available: field.available,
            allowed_on_device: field.allowed,
            shared: field.shared,
            keeps_history: field.keeps_history,
            history: history(field.history),
            log: log(field.field),
        })
        .collect();
    SharingDto {
        logs_enabled: logs,
        log_paths,
        fields,
        device_id: sharing.device.id.to_string(),
        interval: sharing.device.interval,
        read_only: sharing.device.read_only || sharing.device.device_policy.read_only,
        editable: sharing.editable,
        ask_before_change: sharing.device.ask,
        capabilities: sharing
            .capabilities
            .into_iter()
            .map(|capability| SharingCapabilityDto {
                id: capability.capability.id().to_owned(),
                supported: capability.supported,
                allowed_on_device: capability.allowed,
                on: capability.on,
            })
            .collect(),
    }
}

pub fn update(request: UpdateSharingRequest) -> SharingUpdate {
    SharingUpdate {
        interval: request.interval,
        fields: request
            .fields
            .unwrap_or_default()
            .into_iter()
            .map(|(id, change): (String, SharingFieldChange)| {
                let change = FieldChange {
                    shared: change.shared,
                    history: change.history.map(to_history),
                    log: LogChange {
                        shared: None,
                        minimum: change.minimum.map(to_level),
                        days: change.keep_days,
                    },
                };
                (id, change)
            })
            .collect::<BTreeMap<_, _>>(),
        capabilities: request.capabilities.unwrap_or_default(),
        ask: request.ask_before_change,
        paths: request
            .log_paths
            .unwrap_or_default()
            .into_iter()
            .map(|(pattern, change)| {
                let change = LogChange {
                    shared: change.shared,
                    minimum: change.minimum.map(to_level),
                    days: change.keep_days,
                };
                (pattern, change)
            })
            .collect(),
    }
}

pub fn level(level: Level) -> LogLevel {
    match level {
        Level::Debug => LogLevel::Debug,
        Level::Info => LogLevel::Info,
        Level::Warning => LogLevel::Warning,
        Level::Error => LogLevel::Error,
    }
}

pub fn to_level(level: LogLevel) -> Level {
    match level {
        LogLevel::Debug => Level::Debug,
        LogLevel::Info => Level::Info,
        LogLevel::Warning => Level::Warning,
        LogLevel::Error => Level::Error,
    }
}

pub fn range(range: HistoryRange) -> Range {
    match range {
        HistoryRange::Day => Range::Day,
        HistoryRange::Week => Range::Week,
        HistoryRange::Month => Range::Month,
        HistoryRange::Quarter => Range::Quarter,
    }
}

fn value(value: Value) -> TelemetryValue {
    match value {
        Value::Number(number) => TelemetryValue::Number(number),
        Value::Text(text) => TelemetryValue::Text(text),
        Value::List(items) => TelemetryValue::List(items),
        Value::Gauges(gauges) => TelemetryValue::Gauges(gauges),
        Value::Records(rows) => TelemetryValue::Records(rows),
    }
}

fn status(status: Status) -> FieldStatus {
    match status {
        Status::NotSupported => FieldStatus::NotSupported,
        Status::Unavailable => FieldStatus::Unavailable,
        Status::DeviceOff => FieldStatus::DeviceOff,
        Status::OwnerOff => FieldStatus::OwnerOff,
        Status::Shared => FieldStatus::Shared,
    }
}

fn category(category: Category) -> FieldCategory {
    match category {
        Category::Device => FieldCategory::Device,
        Category::Health => FieldCategory::Health,
        Category::Network => FieldCategory::Network,
        Category::Apps => FieldCategory::Apps,
        Category::Containers => FieldCategory::Containers,
        Category::Services => FieldCategory::Services,
        Category::Router => FieldCategory::Router,
        Category::Logs => FieldCategory::Logs,
    }
}

fn history(history: History) -> HistoryChoice {
    match history {
        History::Latest => HistoryChoice::Latest,
        History::Week => HistoryChoice::Week,
        History::Month => HistoryChoice::Month,
        History::Quarter => HistoryChoice::Quarter,
    }
}

fn to_history(choice: HistoryChoice) -> History {
    match choice {
        HistoryChoice::Latest => History::Latest,
        HistoryChoice::Week => History::Week,
        HistoryChoice::Month => History::Month,
        HistoryChoice::Quarter => History::Quarter,
    }
}
