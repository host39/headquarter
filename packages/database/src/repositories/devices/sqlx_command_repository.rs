//! `CommandRepository` on Postgres (`commands`, `audit_log`), implemented by the device
//! repository since commands are deleted with their device.

use async_trait::async_trait;
use headquarter_core::{
    Audit, Command, CommandRepository, CommandState, DomainError, DomainResult, MAX_WAITING,
    PaginatedResult, PaginationOptions, queue_full,
};
use headquarter_protocol::{Action, CapabilityId, KeyHash};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::repositories::devices::sqlx_device_repository::{
    SqlxDeviceRepository, commit, failed, invalid, record,
};

const COLUMNS: &str = "created_at, approved_at, sent_at, finished_at, expires_at, id, device_id, \
     requested_by, approved_by, state, capability, reason, arguments";

#[derive(sqlx::FromRow)]
struct CommandRow {
    created_at: jiff_sqlx::Timestamp,
    approved_at: Option<jiff_sqlx::Timestamp>,
    sent_at: Option<jiff_sqlx::Timestamp>,
    finished_at: Option<jiff_sqlx::Timestamp>,
    expires_at: Option<jiff_sqlx::Timestamp>,
    id: Uuid,
    device_id: Uuid,
    requested_by: Uuid,
    approved_by: Option<Uuid>,
    state: String,
    capability: String,
    reason: Option<String>,
    arguments: serde_json::Value,
}

impl TryFrom<CommandRow> for Command {
    type Error = DomainError;

    fn try_from(row: CommandRow) -> DomainResult<Self> {
        let capability =
            CapabilityId::parse(&row.capability).ok_or_else(|| invalid("commands.capability"))?;
        Ok(Self {
            id: row.id,
            device: row.device_id,
            action: Action::parse(capability, row.arguments)
                .map_err(|_| invalid("commands.arguments"))?,
            state: CommandState::parse(&row.state).ok_or_else(|| invalid("commands.state"))?,
            reason: row.reason,
            requested_by: row.requested_by,
            approved_by: row.approved_by,
            created_at: row.created_at.to_jiff(),
            approved_at: row.approved_at.map(jiff_sqlx::Timestamp::to_jiff),
            sent_at: row.sent_at.map(jiff_sqlx::Timestamp::to_jiff),
            finished_at: row.finished_at.map(jiff_sqlx::Timestamp::to_jiff),
            expires_at: row.expires_at.map(jiff_sqlx::Timestamp::to_jiff),
        })
    }
}

fn commands(rows: Vec<CommandRow>) -> DomainResult<Vec<Command>> {
    rows.into_iter().map(Command::try_from).collect()
}

/// Writes the state of `command` over the stored row while it is still in `from`.
async fn write(
    tx: &mut Transaction<'_, Postgres>,
    command: &Command,
    from: CommandState,
    key: &'static str,
) -> DomainResult<bool> {
    let result = sqlx::query(
        "UPDATE commands SET approved_at = $3, sent_at = $4, finished_at = $5, expires_at = $6, \
         approved_by = $7, state = $8, reason = $9 WHERE id = $1 AND state = $2",
    )
    .bind(command.id)
    .bind(from.id())
    .bind(command.approved_at.map(ToSqlx::to_sqlx))
    .bind(command.sent_at.map(ToSqlx::to_sqlx))
    .bind(command.finished_at.map(ToSqlx::to_sqlx))
    .bind(command.expires_at.map(ToSqlx::to_sqlx))
    .bind(command.approved_by)
    .bind(command.state.id())
    .bind(command.reason.as_deref())
    .execute(&mut **tx)
    .await
    .map_err(failed(key))?;
    Ok(result.rows_affected() == 1)
}

#[async_trait]
impl CommandRepository for SqlxDeviceRepository {
    async fn insert_commands(&self, commands: &[Command], audits: &[Audit]) -> DomainResult<()> {
        const KEY: &str = "database.commands.insert.failed";
        let mut tx = self.begin(KEY).await?;
        // Re-read the queue after acquiring each device lock, including when a server's
        // default isolation would keep the older transaction snapshot.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        // Lock devices in one order so concurrent batches cannot race the capacity check
        // or deadlock when their target lists overlap in different orders.
        let mut ordered: Vec<_> = commands.iter().collect();
        ordered.sort_by_key(|command| command.device);
        for command in ordered {
            let name: String =
                sqlx::query_scalar("SELECT name FROM devices WHERE id = $1 FOR NO KEY UPDATE")
                    .bind(command.device)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(failed(KEY))?
                    .ok_or_else(|| DomainError::not_found("Device", command.device.to_string()))?;
            let full: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM commands WHERE device_id = $1 \
                 AND state IN ('awaiting_owner', 'queued') OFFSET $2)",
            )
            .bind(command.device)
            .bind(i64::from(MAX_WAITING - 1))
            .fetch_one(&mut *tx)
            .await
            .map_err(failed(KEY))?;
            if full {
                return Err(queue_full(command.device, &name));
            }
            sqlx::query(
                "INSERT INTO commands (created_at, approved_at, sent_at, finished_at, \
                 expires_at, id, device_id, requested_by, approved_by, state, capability, reason, \
                 arguments) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            )
            .bind(command.created_at.to_sqlx())
            .bind(command.approved_at.map(ToSqlx::to_sqlx))
            .bind(command.sent_at.map(ToSqlx::to_sqlx))
            .bind(command.finished_at.map(ToSqlx::to_sqlx))
            .bind(command.expires_at.map(ToSqlx::to_sqlx))
            .bind(command.id)
            .bind(command.device)
            .bind(command.requested_by)
            .bind(command.approved_by)
            .bind(command.state.id())
            .bind(command.capability().id())
            .bind(command.reason.as_deref())
            .bind(command.action.arguments())
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        }
        record(&mut tx, audits, KEY).await?;
        commit(tx, KEY).await
    }

    async fn command(&self, id: Uuid) -> DomainResult<Option<Command>> {
        let sql = format!("SELECT {COLUMNS} FROM commands WHERE id = $1");
        sqlx::query_as::<_, CommandRow>(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(failed("database.commands.get.failed"))?
            .map(Command::try_from)
            .transpose()
    }

    async fn commands(
        &self,
        device: Uuid,
        page: PaginationOptions,
    ) -> DomainResult<PaginatedResult<Command>> {
        const KEY: &str = "database.commands.list.failed";
        let sql = format!(
            "SELECT {COLUMNS} FROM commands WHERE device_id = $1 \
             ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3"
        );
        let rows = sqlx::query_as::<_, CommandRow>(sqlx::AssertSqlSafe(sql))
            .bind(device)
            .bind(i64::from(page.limit))
            .bind(i64::from(page.offset))
            .fetch_all(&self.pool);
        let total =
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM commands WHERE device_id = $1")
                .bind(device)
                .fetch_one(&self.pool);
        let (rows, total) = tokio::try_join!(rows, total).map_err(failed(KEY))?;
        Ok(PaginatedResult {
            items: commands(rows)?,
            total: u64::try_from(total).unwrap_or_default(),
        })
    }

    async fn waiting(&self, device: Uuid) -> DomainResult<Vec<Command>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM commands WHERE device_id = $1 \
             AND state IN ('awaiting_owner', 'queued') ORDER BY created_at, id"
        );
        let rows = sqlx::query_as::<_, CommandRow>(sqlx::AssertSqlSafe(sql))
            .bind(device)
            .fetch_all(&self.pool)
            .await
            .map_err(failed("database.commands.waiting.failed"))?;
        commands(rows)
    }

    async fn queued(&self, device: Uuid, limit: usize) -> DomainResult<Vec<Command>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM commands WHERE device_id = $1 AND state = 'queued' \
             ORDER BY created_at, id LIMIT $2"
        );
        let rows = sqlx::query_as::<_, CommandRow>(sqlx::AssertSqlSafe(sql))
            .bind(device)
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
            .await
            .map_err(failed("database.commands.queued.failed"))?;
        commands(rows)
    }

    async fn transition(
        &self,
        command: &Command,
        from: CommandState,
        audit: &Audit,
    ) -> DomainResult<bool> {
        const KEY: &str = "database.commands.transition.failed";
        let mut tx = self.begin(KEY).await?;
        if !write(&mut tx, command, from, KEY).await? {
            return Ok(false);
        }
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn send(
        &self,
        key: KeyHash,
        revision: i32,
        commands: &[Command],
    ) -> DomainResult<Vec<Uuid>> {
        const KEY: &str = "database.commands.send.failed";
        let mut tx = self.begin(KEY).await?;
        let Some(device) = commands.first().map(|command| command.device) else {
            return Ok(Vec::new());
        };
        // Locks the record against any change until the commands are marked.
        let holds: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM devices WHERE id = $1 AND key_hash = $2 AND revision = $3 FOR SHARE",
        )
        .bind(device)
        .bind(key.0.as_slice())
        .bind(revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        if holds.is_none() {
            return Ok(Vec::new());
        }
        let mut sent = Vec::with_capacity(commands.len());
        for command in commands {
            if write(&mut tx, command, CommandState::Queued, KEY).await? {
                sent.push(command.id);
            }
        }
        commit(tx, KEY).await?;
        Ok(sent)
    }

    async fn overdue(&self, now: Timestamp, limit: usize) -> DomainResult<Vec<Command>> {
        let sql = format!(
            "SELECT {COLUMNS} FROM commands WHERE state IN ('awaiting_owner', 'queued', 'sent') \
             AND expires_at < $1 ORDER BY created_at, id LIMIT $2"
        );
        let rows = sqlx::query_as::<_, CommandRow>(sqlx::AssertSqlSafe(sql))
            .bind(now.to_sqlx())
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&self.pool)
            .await
            .map_err(failed("database.commands.overdue.failed"))?;
        commands(rows)
    }
}
