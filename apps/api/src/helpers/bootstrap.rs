//! The composition root prepares the schema and RSAuth before building the HTTP app.

use std::time::Duration;

use axum::Router;
use headquarter_core::BoxError;
use headquarter_database::operations::migrate;
use headquarter_database::{DbPool, Env};
use headquarter_logger::LoggerOptions;
use headquarter_middleware::{AuthConfig, RsAuth};

use crate::config::AppConfig;
use crate::{AppDependencies, create_app};

pub struct ApiContext {
    pub config: AppConfig,
    pub app: Router,
    pub db: DbPool,
    pub auth: RsAuth,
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
        let app = create_app(AppDependencies {
            config: config.clone(),
            db: db.clone(),
            auth: auth.clone(),
        });

        Ok(Self {
            config,
            app,
            db,
            auth,
        })
    }
}

/// Deletes expired sessions and stale sign-in failures every hour while the server runs.
pub async fn purge(auth: RsAuth) {
    let mut hourly = tokio::time::interval(Duration::from_secs(60 * 60));
    loop {
        hourly.tick().await;
        match tokio::time::timeout(Duration::from_secs(30), auth.service().purge()).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::warn!(error = %error, "api.sessions.purge-failed"),
            Err(_) => tracing::warn!("api.sessions.purge-timeout"),
        }
    }
}
