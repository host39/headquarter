use std::time::Duration;

use crate::config::{connect_options, pool_options};
use crate::types::{DbConfig, DbPool};

/// Readiness checks give up after this long so a down database cannot stall the probe.
const PING_TIMEOUT: Duration = Duration::from_secs(3);
const AUTH_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const AUTH_STATEMENT_TIMEOUT: &str = "10s";

/// Connections open on first use, including the server's startup schema check.
pub fn create_pool(config: &DbConfig) -> DbPool {
    pool_options(config).connect_lazy_with(connect_options(config))
}

/// Keeps RSAuth queries within the HTTP request deadline. Schema preparation and operator
/// commands that use the application pool have their own budget.
pub fn create_auth_pool(config: &DbConfig) -> DbPool {
    pool_options(config)
        .acquire_timeout(config.connection_timeout.min(AUTH_ACQUIRE_TIMEOUT))
        .connect_lazy_with(
            connect_options(config).options([("statement_timeout", AUTH_STATEMENT_TIMEOUT)]),
        )
}

/// `true` when the database answers `SELECT 1` in time.
pub async fn ping(pool: &DbPool) -> bool {
    let query = sqlx::query("SELECT 1").execute(pool);
    matches!(tokio::time::timeout(PING_TIMEOUT, query).await, Ok(Ok(_)))
}
