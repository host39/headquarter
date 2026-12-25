//! What an operator runs after restoring a dump and before agents can connect again
//! (docs/deployment-container.md, "Backups"): a dump brings back whatever was ended after it was
//! made. This ends what the hub can tell is temporary, and lists the devices for the operator to
//! go through.

use headquarter_core::{DomainError, DomainResult};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;

use crate::DbPool;

/// A device that may connect or waits for approval, as the dump has it.
#[derive(Debug, sqlx::FromRow)]
pub struct RestoredDevice {
    pub name: String,
    pub hostname: String,
    pub state: String,
    /// The last entry of Activity about it, to tell how old the dump's view of it is.
    pub last_activity: Option<jiff_sqlx::Timestamp>,
}

/// What [`end`] ended, and the devices that are left.
#[derive(Debug)]
pub struct Restored {
    pub sessions: u64,
    pub access_tokens: u64,
    pub changes: u64,
    pub enrollment_tokens: u64,
    /// Invitation and password reset links, which a dump makes unused again.
    pub account_links: u64,
    pub devices: Vec<RestoredDevice>,
}

/// Ends all sessions and access tokens, cancels waiting changes (with an entry in Activity for
/// each), unused enrollment tokens and invitation and password reset links, and has every agent
/// fetch its settings anew, all in one transaction.
pub async fn end(pool: &DbPool, now: Timestamp) -> DomainResult<Restored> {
    let failed = |error: sqlx::Error| DomainError::internal("database.restored.failed", error);
    let mut tx = pool.begin().await.map_err(failed)?;
    let sessions = sqlx::query("DELETE FROM auth.sessions")
        .execute(&mut *tx)
        .await
        .map_err(failed)?
        .rows_affected();
    let access_tokens = sqlx::query("DELETE FROM auth.access_tokens")
        .execute(&mut *tx)
        .await
        .map_err(failed)?
        .rows_affected();
    let changes = sqlx::query(
        "WITH cancelled AS (UPDATE commands SET state = 'cancelled', reason = 'restored', \
           finished_at = $1, expires_at = NULL \
           WHERE state IN ('awaiting_owner', 'queued', 'sent') \
           RETURNING id, device_id, capability, arguments) \
         INSERT INTO audit_log (created_at, id, actor_id, device_id, action, details) \
         SELECT $1, gen_random_uuid(), NULL, device_id, 'command.cancelled', \
           jsonb_build_object('command', id, 'capability', capability, 'arguments', arguments, \
             'state', 'cancelled', 'reason', 'restored') \
         FROM cancelled",
    )
    .bind(now.to_sqlx())
    .execute(&mut *tx)
    .await
    .map_err(failed)?
    .rows_affected();
    let enrollment_tokens = sqlx::query("DELETE FROM enrollment_tokens WHERE used_at IS NULL")
        .execute(&mut *tx)
        .await
        .map_err(failed)?
        .rows_affected();
    let account_links = sqlx::query("DELETE FROM auth.opaque_enrollments")
        .execute(&mut *tx)
        .await
        .map_err(failed)?
        .rows_affected();
    sqlx::query("DELETE FROM auth.opaque_states")
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    // An agent may hold settings newer than the dump's under a number the hub would hand out
    // again. A number far past any handed out makes every agent fetch what the hub now holds.
    sqlx::query(
        "UPDATE devices SET settings_version = greatest(settings_version + 1, $1), \
         settings_seen = 0",
    )
    .bind(now.as_second())
    .execute(&mut *tx)
    .await
    .map_err(failed)?;
    let devices = sqlx::query_as::<_, RestoredDevice>(
        "SELECT d.name, d.hostname, d.state, \
           (SELECT max(a.created_at) FROM audit_log a WHERE a.device_id = d.id) AS last_activity \
         FROM devices d WHERE d.state IN ('active', 'pending') ORDER BY d.name, d.id",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(failed)?;
    tx.commit().await.map_err(failed)?;
    Ok(Restored {
        sessions,
        access_tokens,
        changes,
        enrollment_tokens,
        account_links,
        devices,
    })
}
