//! Alerts while the server runs (#167, ADR-019): the channels that are set up, and the job that
//! reads the rules file, judges the latest readings and tells the channels, every minute.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use headquarter_core::{AlertService, DomainError, FileError, Notifier};
use headquarter_notify::{Email, Ntfy, SetupError};

use crate::config::AlertsConfig;
use crate::helpers::apps::read;
use crate::helpers::jobs::Jobs;

const EVERY: Duration = Duration::from_secs(60);

/// Time one step may take, so that a stuck one does not end the watch.
const TIMEOUT: Duration = Duration::from_secs(30);

/// The channels with an address. Without one, alerts show in the portal only.
pub fn channels(config: &AlertsConfig) -> Result<Vec<Arc<dyn Notifier>>, SetupError> {
    let mut channels: Vec<Arc<dyn Notifier>> = Vec::new();
    if let Some(url) = &config.ntfy_url {
        channels.push(Arc::new(Ntfy::new(url, config.ntfy_token.as_deref())?));
    }
    if let Some(url) = &config.smtp_url {
        channels.push(Arc::new(Email::new(
            url,
            &config.smtp_from,
            &config.email_to,
        )?));
    }
    let names: Vec<&str> = channels.iter().map(|channel| channel.channel()).collect();
    tracing::info!(channels = names.join(","), "api.alerts.channels");
    Ok(channels)
}

/// Watches the devices. The job list of the portal shows a step that fails: `alert-rules`, and
/// `alert-push` or `alert-email` for a channel.
pub async fn watch(alerts: AlertService, file: Option<PathBuf>, jobs: Arc<Jobs>) {
    let mut every = tokio::time::interval(EVERY);
    // After a pause, one run is enough.
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut seen = None;
    loop {
        every.tick().await;
        if let Some(path) = &file {
            reload(&alerts, path, &mut seen).await;
        }
        let run = limited(alerts.evaluate()).await;
        report(&jobs, "alert-rules", &run);
        for channel in alerts.channels() {
            let told = limited(alerts.tell(channel)).await;
            // While it waits after a failure, nothing was tried.
            if !matches!(told, Ok(None)) {
                report(&jobs, job(channel), &told);
            }
        }
    }
}

const fn job(channel: &'static str) -> &'static str {
    match channel.as_bytes() {
        b"push" => "alert-push",
        b"email" => "alert-email",
        _ => channel,
    }
}

async fn limited<T>(step: impl Future<Output = Result<T, DomainError>>) -> Result<T, DomainError> {
    tokio::time::timeout(TIMEOUT, step)
        .await
        .unwrap_or_else(|_| Err(DomainError::internal("api.alerts.timeout", "timed out")))
}

fn report<T>(jobs: &Jobs, job: &'static str, result: &Result<T, DomainError>) {
    if let Err(error) = result {
        let reason = std::error::Error::source(error).map(ToString::to_string);
        tracing::warn!(job, error = %error, reason, "api.alerts.failed");
    }
    jobs.record(job, result.is_ok());
}

/// Loads the rules file at `path` when it changed since `seen`.
pub async fn reload(
    alerts: &AlertService,
    path: &Path,
    seen: &mut Option<Result<Vec<u8>, String>>,
) {
    let current = read(path).await;
    if seen.as_ref() == Some(&current) {
        return;
    }
    let text = match &current {
        Ok(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| FileError::new("The file is not UTF-8 text.", None)),
        Err(message) => Err(FileError::new(message.clone(), None)),
    };
    match alerts.load(text) {
        None => tracing::info!(path = %path.display(), "api.alerts.rules.loaded"),
        Some(error) => tracing::warn!(
            path = %path.display(),
            line = error.line,
            error = error.message,
            "api.alerts.rules.invalid"
        ),
    }
    *seen = Some(current);
}

#[cfg(test)]
mod tests {
    use headquarter_core::{Caller, Level};
    use uuid::Uuid;

    use super::*;
    use crate::helpers::testing::services;

    #[tokio::test]
    async fn sets_up_the_channels_with_an_address() {
        let names = |config: &AlertsConfig| {
            channels(config).map(|channels| {
                channels
                    .iter()
                    .map(|channel| job(channel.channel()))
                    .collect::<Vec<_>>()
            })
        };
        assert!(names(&AlertsConfig::default()).expect("none").is_empty());
        let both = AlertsConfig {
            ntfy_url: Some("https://ntfy.example.com/alerts".to_owned()),
            smtp_url: Some("smtps://user:secret@mail.example.com".to_owned()),
            smtp_from: "hq@example.com".to_owned(),
            email_to: vec!["someone@example.com".to_owned()],
            ..AlertsConfig::default()
        };
        assert_eq!(names(&both).expect("both"), ["alert-push", "alert-email"]);
        let bad = AlertsConfig {
            smtp_from: "nobody".to_owned(),
            ..both
        };
        assert!(names(&bad).is_err());
    }

    #[tokio::test]
    async fn an_edited_rules_file_takes_effect() {
        let path = std::env::temp_dir().join(format!("hq-alerts-{}.yaml", std::process::id()));
        let alerts = services().alerts;
        let admin = Caller::Account {
            id: Uuid::now_v7(),
            level: Level::Administrator,
        };
        let mut seen = None;
        reload(&alerts, &path, &mut seen).await;
        let view = alerts.rules(&admin).expect("rules");
        assert!(view.file.error.is_some(), "a missing file shows");
        assert!(!view.rules.is_empty(), "the built-in rules hold");

        std::fs::write(&path, "rules:\n  disk-full:\n    above: 95\n").expect("written");
        reload(&alerts, &path, &mut seen).await;
        let view = alerts.rules(&admin).expect("rules");
        assert_eq!(view.file.error, None);
        let disk = view.rules.iter().find(|rule| rule.key == "disk-full");
        assert_eq!(disk.expect("rule").condition(), "Disk use above 95%");
        std::fs::remove_file(&path).expect("removed");
    }
}
