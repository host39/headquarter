//! The composition root prepares the schema and RSAuth before building the HTTP app.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use headquarter_core::{
    AgentService, AlertService, AppService, BoxError, CommandService, ContainerService,
    DeviceService, LogConfig, LogService, LogStore, ReleaseService, SystemClock, TelemetryService,
};
use headquarter_database::operations::migrate;
use headquarter_database::repositories::{
    SqlxAlertRepository, SqlxDeviceRepository, SqlxTelemetryRepository,
};
use headquarter_database::{DbPool, Env};
use headquarter_logger::{LoggerOptions, Output};
use headquarter_middleware::{AuthConfig, RsAuth};
use headquarter_protocol::Keys;
use headquarter_protocol::limits::DEFAULT_WAIT;
use headquarter_protocol::release::{MANIFEST, SIGNATURE};
use headquarter_victorialogs::VictoriaLogs;
use rsauth::smtp::SmtpMailer;
use rustls::ServerConfig;

use crate::config::{AppConfig, account_mail};
use crate::helpers::accounts::AuthAccounts;
use crate::helpers::alerts;
use crate::helpers::apps::{self, Seen};
use crate::helpers::hub_keys::HubKeyFiles;
use crate::helpers::jobs::Jobs;
use crate::helpers::listener;
use crate::helpers::polls::Polls;
use crate::{AppDependencies, create_app, create_device_app};

pub struct ApiContext {
    pub config: AppConfig,
    pub app: Router,
    /// The device listener's app and TLS configuration.
    pub device_app: Router,
    pub polls: Arc<Polls>,
    pub tls: Arc<ServerConfig>,
    pub db: DbPool,
    pub auth: RsAuth,
    pub devices: DeviceService,
    pub telemetry: TelemetryService,
    pub logs: LogService,
    pub commands: CommandService,
    pub apps: AppService,
    pub alerts: AlertService,
    pub jobs: Arc<Jobs>,
    /// The apps file and what its first read found, for the watcher.
    pub apps_file: Option<(PathBuf, Seen)>,
}

/// What the server and the operator's account commands share: the configuration, the logger,
/// the pool with the schema prepared, and RSAuth.
pub struct Accounts {
    pub config: AppConfig,
    pub db: DbPool,
    pub auth: RsAuth,
}

impl Accounts {
    /// Reads the process environment, installs the logger writing to `output`, prepares the
    /// schema and builds RSAuth. Must run inside a Tokio runtime.
    pub async fn open(output: Output) -> Result<Self, BoxError> {
        let env = Env::load();
        let config = AppConfig::parse(&env)?;
        let auth_config = AuthConfig::parse(env.as_ref())?;
        crate::config::account_keys(&auth_config)?;
        let smtp = account_mail(&env, config.environment, &auth_config)?;
        let db = open_database(&config, output).await?;
        // Checks the `auth` schema; logs a one-time setup token while no administrator exists
        // and `AUTH_SETUP_TOKEN` is unset.
        let mut auth = RsAuth::builder()
            .pool(headquarter_database::create_auth_pool(&config.db))
            .config(auth_config);
        if let Some(smtp) = smtp {
            auth = auth.mailer(Arc::new(SmtpMailer::start(&smtp).await?));
        }
        let auth = auth.build().await?;
        Ok(Self { config, db, auth })
    }
}

/// Prepares the application database without starting RSAuth or account mail.
pub async fn open_database(config: &AppConfig, output: Output) -> Result<DbPool, BoxError> {
    headquarter_logger::init(LoggerOptions {
        environment: config.environment,
        level: config.log_level,
        output,
    })?;
    let db = headquarter_database::create_pool(&config.db);
    migrate::prepare(&db, config.auto_migrate).await?;
    Ok(db)
}

impl ApiContext {
    /// Builds the context from the process environment. Must run inside a Tokio runtime.
    pub async fn create() -> Result<Self, BoxError> {
        let Accounts { config, db, auth } = Accounts::open(Output::Stdout).await?;
        // Device TLS uses aws-lc-rs with hybrid post-quantum key exchange; the provider is passed
        // explicitly, never installed process-wide.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let keys = Arc::new(
            HubKeyFiles::open(&config.device_key_file, provider.clone())
                .map_err(|error| format!("api.hub-key.failed {error}"))?,
        );
        let tls = Arc::new(listener::tls(provider, keys.clone())?);
        let repository = Arc::new(SqlxDeviceRepository::new(db.clone()));
        let accounts = Arc::new(AuthAccounts(auth.clone()));
        let devices = DeviceService::new(
            repository.clone(),
            accounts.clone(),
            Arc::new(SystemClock),
            keys.clone(),
        );
        // Logs are optional (ADR-011): only with a VictoriaLogs address.
        let store = match &config.logs.url {
            Some(url) => {
                let store: Arc<dyn LogStore> =
                    Arc::new(VictoriaLogs::new(url, &config.logs.password)?);
                tracing::info!(url, "api.logs.enabled");
                Some(store)
            }
            None => {
                tracing::info!("api.logs.off");
                None
            }
        };
        let logs = LogService::new(
            repository.clone(),
            repository.clone(),
            store,
            Arc::new(SystemClock),
            LogConfig {
                days: config.logs.days,
                cap: config.logs.cap,
            },
        );
        let agent = AgentService::new(
            repository.clone(),
            accounts.clone(),
            Arc::new(SystemClock),
            keys,
            DEFAULT_WAIT,
        )
        .with_logs(logs.enabled());
        let commands = CommandService::new(repository.clone(), accounts, Arc::new(SystemClock));
        let releases =
            ReleaseService::new(repository.clone(), Arc::new(SystemClock), Keys::builtin());
        let readings = Arc::new(SqlxTelemetryRepository::new(db.clone()));
        let telemetry = TelemetryService::new(
            repository.clone(),
            readings.clone(),
            Arc::new(SystemClock),
            DEFAULT_WAIT,
        );
        // Reports after downtime need the partitions of the last two days.
        if !config.firewall_worker.is_forwarder() {
            telemetry
                .prepare()
                .await
                .map_err(|error| format!("api.telemetry.prepare.failed {error}"))?;
        }
        // Only the owner loads access levels from the apps file into the shared repository.
        let apps_path = if config.firewall_worker.is_forwarder() {
            None
        } else {
            config.apps_file.as_deref()
        };
        let (apps, apps_file) = apps::open(repository.clone(), apps_path).await;
        let alerts = AlertService::new(
            Arc::new(SqlxAlertRepository::new(db.clone())),
            repository.clone(),
            readings.clone(),
            Arc::new(SystemClock),
            alerts::channels(&config.alerts)
                .map_err(|error| format!("api.alerts.channels.invalid {error}"))?,
            DEFAULT_WAIT,
            config
                .alerts
                .file
                .as_ref()
                .map(|path| path.display().to_string()),
        );
        let containers = ContainerService::new(apps.clone(), repository, readings, logs.clone());
        let polls = Arc::new(Polls::default());
        let jobs = Arc::new(Jobs::default());
        let app = create_app(AppDependencies {
            config: config.clone(),
            db: db.clone(),
            auth: auth.clone(),
            devices: devices.clone(),
            telemetry: telemetry.clone(),
            logs: logs.clone(),
            commands: commands.clone(),
            releases: releases.clone(),
            apps: apps.clone(),
            containers,
            alerts: alerts.clone(),
            polls: polls.clone(),
            jobs: jobs.clone(),
        });
        let device_app = create_device_app(
            agent,
            devices.clone(),
            telemetry.clone(),
            releases,
            logs.clone(),
            apps.clone(),
            polls.clone(),
        );

        Ok(Self {
            config,
            app,
            device_app,
            polls,
            tls,
            db,
            auth,
            devices,
            telemetry,
            logs,
            commands,
            apps,
            alerts,
            apps_file,
            jobs,
        })
    }
}

/// Imports the agent release in `directory` (a GitHub release downloaded as it is): checks
/// `release.json` against the release keys built into this hub, and stores it with every artifact
/// it lists that the directory holds. Leave out the files of platforms no device uses. Returns the
/// release's version and how many artifacts were stored.
pub async fn import_release(directory: &Path) -> Result<(String, usize), BoxError> {
    let read = |name: &str| {
        fs::read(directory.join(name))
            .map_err(|error| format!("api.release.unreadable {name}: {error}"))
    };
    let manifest = read(MANIFEST)?;
    let signature = String::from_utf8(read(SIGNATURE)?)?;
    let listed: headquarter_protocol::Manifest = serde_json::from_slice(&manifest)?;
    let mut files = Vec::new();
    for artifact in &listed.artifacts {
        let path = directory.join(&artifact.file);
        if path.is_file() {
            files.push((artifact.file.clone(), read(&artifact.file)?));
        }
    }
    let env = Env::load();
    let config = AppConfig::parse(&env)?;
    let db = headquarter_database::create_pool(&config.db);
    let releases = ReleaseService::new(
        Arc::new(SqlxDeviceRepository::new(db.clone())),
        Arc::new(SystemClock),
        Keys::builtin(),
    );
    let release = releases.import(manifest, signature, files).await;
    db.close().await;
    let release = release?;
    Ok((release.version().to_owned(), release.files.len()))
}

/// The telemetry storage jobs of ADR-011 while the server runs: every 5 minutes the next days'
/// sample partitions and the rollups of hours that received samples; every hour the raw samples
/// past 48 hours and the rollups past each field's history.
pub async fn telemetry(telemetry: TelemetryService, jobs: Arc<Jobs>) {
    let mut every = tokio::time::interval(Duration::from_secs(5 * 60));
    let mut runs: u32 = 0;
    loop {
        every.tick().await;
        let succeeded =
            match tokio::time::timeout(Duration::from_secs(120), telemetry.roll_up()).await {
                Ok(Ok(_)) => true,
                Ok(Err(error)) => {
                    tracing::warn!(error = %error, "api.telemetry.roll-up.failed");
                    false
                }
                Err(_) => {
                    tracing::warn!("api.telemetry.roll-up.timeout");
                    false
                }
            };
        jobs.record("history-roll-up", succeeded);
        if runs.is_multiple_of(12) {
            cleanup(&jobs, "history-expiry", telemetry.expire()).await;
        }
        runs = runs.wrapping_add(1);
    }
}

/// The log storage jobs of ADR-011 while the server runs, when logs are on: every 10 minutes the
/// deletions sharing changes recorded and the size cap (oldest day first), and once a day the
/// retention of each source, with each app's `keep_days` over its device's (#46).
pub async fn logs(logs: LogService, apps: AppService, jobs: Arc<Jobs>) {
    if !logs.enabled() {
        return;
    }
    let mut every = tokio::time::interval(Duration::from_secs(10 * 60));
    let mut runs: u32 = 0;
    loop {
        every.tick().await;
        cleanup(&jobs, "log-deletions", logs.delete_pending()).await;
        if runs.is_multiple_of(6 * 24) {
            cleanup(&jobs, "log-retention", logs.expire(&apps.retention())).await;
        }
        cleanup(&jobs, "log-size-cap", logs.cap()).await;
        runs = runs.wrapping_add(1);
    }
}

/// Ends commands whose time ran out every minute while the server runs: Expired while waiting,
/// No Result once sent (ADR-010).
pub async fn commands(commands: CommandService, jobs: Arc<Jobs>) {
    let mut every = tokio::time::interval(Duration::from_secs(60));
    loop {
        every.tick().await;
        cleanup(&jobs, "command-expiry", commands.expire()).await;
    }
}

/// Deletes expired sessions, stale sign-in failures and expired enrollment tokens every hour
/// while the server runs.
pub async fn purge(auth: RsAuth, devices: DeviceService, jobs: Arc<Jobs>) {
    let mut hourly = tokio::time::interval(Duration::from_secs(60 * 60));
    loop {
        hourly.tick().await;
        cleanup(&jobs, "session-cleanup", auth.service().purge()).await;
        cleanup(&jobs, "token-cleanup", devices.purge()).await;
    }
}

/// Runs one cleanup with a 30 second limit, logging and recording a failure.
async fn cleanup<T, E: std::fmt::Display>(
    jobs: &Jobs,
    job: &'static str,
    task: impl Future<Output = Result<T, E>>,
) {
    let succeeded = match tokio::time::timeout(Duration::from_secs(30), task).await {
        Ok(Ok(_)) => true,
        Ok(Err(error)) => {
            tracing::warn!(job, error = %error, "api.purge.failed");
            false
        }
        Err(_) => {
            tracing::warn!(job, "api.purge.timeout");
            false
        }
    };
    jobs.record(job, succeeded);
}
