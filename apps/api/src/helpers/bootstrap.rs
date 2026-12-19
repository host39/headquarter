//! The composition root prepares the schema and RSAuth before building the HTTP app.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use headquarter_core::{BoxError, DeviceService, SystemClock};
use headquarter_database::operations::migrate;
use headquarter_database::repositories::SqlxDeviceRepository;
use headquarter_database::{DbPool, Env};
use headquarter_logger::LoggerOptions;
use headquarter_middleware::{AuthConfig, RsAuth};

use crate::config::AppConfig;
use crate::helpers::device_key;
use crate::{AppDependencies, create_app};

pub struct ApiContext {
    pub config: AppConfig,
    pub app: Router,
    pub db: DbPool,
    pub auth: RsAuth,
    pub devices: DeviceService,
}

impl ApiContext {
    /// Builds the context from the process environment. Must run inside a Tokio runtime.
    pub async fn create() -> Result<Self, BoxError> {
        let env = Env::load();
        let config = AppConfig::parse(&env)?;
        let auth_config = AuthConfig::parse(env.as_ref())?;
        headquarter_logger::init(LoggerOptions {
            environment: config.environment,
            level: config.log_level,
        })?;

        let db = headquarter_database::create_pool(&config.db);
        migrate::prepare(&db, config.auto_migrate).await?;
        // Checks the `auth` schema; logs a one-time setup token while no administrator exists
        // and `AUTH_SETUP_TOKEN` is unset.
        let auth = RsAuth::builder()
            .pool(db.clone())
            .config(auth_config)
            .build()
            .await?;
        let pin = device_key::pin(&config.device_key_file)
            .map_err(|error| format!("api.device-key.failed {error}"))?;
        let devices = DeviceService::new(
            Arc::new(SqlxDeviceRepository::new(db.clone())),
            Arc::new(SystemClock),
            pin,
        );
        let app = create_app(AppDependencies {
            config: config.clone(),
            db: db.clone(),
            auth: auth.clone(),
            devices: devices.clone(),
        });

        Ok(Self {
            config,
            app,
            db,
            auth,
            devices,
        })
    }
}

/// Deletes expired sessions, stale sign-in failures and expired enrollment tokens every hour
/// while the server runs.
pub async fn purge(auth: RsAuth, devices: DeviceService) {
    let mut hourly = tokio::time::interval(Duration::from_secs(60 * 60));
    loop {
        hourly.tick().await;
        cleanup("api.sessions", auth.service().purge()).await;
        cleanup("api.enrollment-tokens", devices.purge()).await;
    }
}

/// Runs one cleanup with a 30 second limit, logging a failure under `area`.
async fn cleanup<T, E: std::fmt::Display>(area: &str, task: impl Future<Output = Result<T, E>>) {
    match tokio::time::timeout(Duration::from_secs(30), task).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => tracing::warn!(area, error = %error, "api.purge.failed"),
        Err(_) => tracing::warn!(area, "api.purge.timeout"),
    }
}
