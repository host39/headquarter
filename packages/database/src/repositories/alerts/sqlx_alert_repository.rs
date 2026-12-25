//! `AlertRepository` on Postgres (`alerts`, `alert_notices`, `alert_silences`), ADR-019.

use async_trait::async_trait;
use headquarter_core::{
    Alert, AlertQuery, AlertRepository, Audit, DomainError, DomainResult, Notice, PaginatedResult,
    Resolution, Severity, Silence,
};
use headquarter_protocol::FieldId;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use uuid::Uuid;

use crate::repositories::devices::{failed, invalid, record};
use crate::types::DbPool;

const ALERT_COLUMNS: &str = "fired_at, acknowledged_at, resolved_at, id, device_id, \
    acknowledged_by, rule, severity, field, instance, summary, resolution";

pub struct SqlxAlertRepository {
    pool: DbPool,
}

impl SqlxAlertRepository {
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct AlertRow {
    fired_at: jiff_sqlx::Timestamp,
    acknowledged_at: Option<jiff_sqlx::Timestamp>,
    resolved_at: Option<jiff_sqlx::Timestamp>,
    id: Uuid,
    device_id: Uuid,
    acknowledged_by: Option<Uuid>,
    rule: String,
    severity: String,
    field: Option<String>,
    instance: String,
    summary: String,
    resolution: Option<String>,
}

impl TryFrom<AlertRow> for Alert {
    type Error = DomainError;

    fn try_from(row: AlertRow) -> DomainResult<Self> {
        Ok(Self {
            id: row.id,
            rule: row.rule,
            severity: Severity::parse(&row.severity).ok_or_else(|| invalid("alerts.severity"))?,
            device: row.device_id,
            field: row
                .field
                .map(|id| FieldId::parse(&id).ok_or_else(|| invalid("alerts.field")))
                .transpose()?,
            instance: row.instance,
            summary: row.summary,
            fired_at: row.fired_at.to_jiff(),
            acknowledged_at: row.acknowledged_at.map(|at| at.to_jiff()),
            acknowledged_by: row.acknowledged_by,
            resolved_at: row.resolved_at.map(|at| at.to_jiff()),
            resolution: row
                .resolution
                .map(|id| Resolution::parse(&id).ok_or_else(|| invalid("alerts.resolution")))
                .transpose()?,
        })
    }
}

#[derive(sqlx::FromRow)]
struct UntoldRow {
    #[sqlx(flatten)]
    alert: AlertRow,
    notice_at: Option<jiff_sqlx::Timestamp>,
    notice_resolved: Option<bool>,
}

#[derive(sqlx::FromRow)]
struct SilenceRow {
    created_at: jiff_sqlx::Timestamp,
    ends_at: jiff_sqlx::Timestamp,
    id: Uuid,
    device_id: Option<Uuid>,
    created_by: Option<Uuid>,
    rule: Option<String>,
}

fn alerts(rows: Vec<AlertRow>) -> DomainResult<Vec<Alert>> {
    rows.into_iter().map(Alert::try_from).collect()
}

#[async_trait]
impl AlertRepository for SqlxAlertRepository {
    async fn open(&self) -> DomainResult<Vec<Alert>> {
        let sql = format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE resolved_at IS NULL");
        let rows = sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.pool)
            .await
            .map_err(failed("database.alerts.open.failed"))?;
        alerts(rows)
    }

    async fn raise(&self, alert: &Alert, revision: i32) -> DomainResult<bool> {
        // The lock holds off a sharing change, which deletes the alerts of a field, until this
        // one is stored.
        let result = sqlx::query(
            "INSERT INTO alerts (fired_at, id, device_id, rule, severity, field, instance, \
               summary) \
             SELECT $1, $2, device.id, $4, $5, $6, $7, $8 \
             FROM (SELECT id FROM devices WHERE id = $3 AND revision = $9 FOR SHARE) AS device \
             ON CONFLICT (device_id, rule, instance) WHERE resolved_at IS NULL DO NOTHING",
        )
        .bind(alert.fired_at.to_sqlx())
        .bind(alert.id)
        .bind(alert.device)
        .bind(&alert.rule)
        .bind(alert.severity.id())
        .bind(alert.field.map(FieldId::id))
        .bind(&alert.instance)
        .bind(&alert.summary)
        .bind(revision)
        .execute(&self.pool)
        .await
        .map_err(failed("database.alerts.raise.failed"))?;
        Ok(result.rows_affected() == 1)
    }

    async fn resolve(&self, id: Uuid, at: Timestamp, resolution: Resolution) -> DomainResult<()> {
        sqlx::query(
            "UPDATE alerts SET resolved_at = $2, resolution = $3 \
             WHERE id = $1 AND resolved_at IS NULL",
        )
        .bind(id)
        .bind(at.to_sqlx())
        .bind(resolution.id())
        .execute(&self.pool)
        .await
        .map_err(failed("database.alerts.resolve.failed"))?;
        Ok(())
    }

    async fn alert(&self, id: Uuid) -> DomainResult<Option<Alert>> {
        let sql = format!("SELECT {ALERT_COLUMNS} FROM alerts WHERE id = $1");
        sqlx::query_as::<_, AlertRow>(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(failed("database.alerts.get.failed"))?
            .map(Alert::try_from)
            .transpose()
    }

    async fn acknowledge(&self, id: Uuid, at: Timestamp, by: Uuid) -> DomainResult<bool> {
        // The first one to acknowledge stays on record.
        let result = sqlx::query(
            "UPDATE alerts SET acknowledged_at = COALESCE(acknowledged_at, $2), \
               acknowledged_by = CASE WHEN acknowledged_at IS NULL THEN $3 \
                 ELSE acknowledged_by END \
             WHERE id = $1 AND resolved_at IS NULL",
        )
        .bind(id)
        .bind(at.to_sqlx())
        .bind(by)
        .execute(&self.pool)
        .await
        .map_err(failed("database.alerts.acknowledge.failed"))?;
        Ok(result.rows_affected() == 1)
    }

    async fn alerts(&self, query: AlertQuery) -> DomainResult<PaginatedResult<Alert>> {
        const KEY: &str = "database.alerts.list.failed";
        const FILTER: &str = "WHERE ($1::uuid IS NULL OR device_id IN \
             (SELECT id FROM devices WHERE owner_id = $1)) \
             AND ($2::uuid IS NULL OR device_id = $2) \
             AND ($3::boolean IS NULL OR (resolved_at IS NULL) = $3)";
        let rows_sql = format!(
            "SELECT {ALERT_COLUMNS} FROM alerts {FILTER} \
             ORDER BY (resolved_at IS NOT NULL), fired_at DESC, id DESC LIMIT $4 OFFSET $5"
        );
        let count_sql = format!("SELECT count(*) FROM alerts {FILTER}");
        let rows = sqlx::query_as(sqlx::AssertSqlSafe(rows_sql))
            .bind(query.owner)
            .bind(query.device)
            .bind(query.open)
            .bind(i64::from(query.page.limit))
            .bind(i64::from(query.page.offset))
            .fetch_all(&self.pool);
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql))
            .bind(query.owner)
            .bind(query.device)
            .bind(query.open)
            .fetch_one(&self.pool);
        let (rows, total) = tokio::try_join!(rows, total).map_err(failed(KEY))?;
        Ok(PaginatedResult {
            items: alerts(rows)?,
            total: u64::try_from(total).unwrap_or_default(),
        })
    }

    async fn expire_alerts(&self, before: Timestamp) -> DomainResult<u64> {
        const KEY: &str = "database.alerts.expire.failed";
        let deleted = sqlx::query("DELETE FROM alerts WHERE resolved_at < $1")
            .bind(before.to_sqlx())
            .execute(&self.pool)
            .await
            .map_err(failed(KEY))?;
        sqlx::query("DELETE FROM alert_silences WHERE ends_at < $1")
            .bind(before.to_sqlx())
            .execute(&self.pool)
            .await
            .map_err(failed(KEY))?;
        Ok(deleted.rows_affected())
    }

    async fn untold(
        &self,
        channel: &str,
        since: Timestamp,
    ) -> DomainResult<Vec<(Alert, Option<Notice>)>> {
        let sql = format!(
            "SELECT {ALERT_COLUMNS}, notice.sent_at AS notice_at, \
               notice.resolved AS notice_resolved \
             FROM alerts LEFT JOIN alert_notices notice \
               ON notice.alert_id = alerts.id AND notice.channel = $1 \
             WHERE resolved_at IS NULL OR (resolved_at >= $2 AND NOT notice.resolved) \
             ORDER BY fired_at, id"
        );
        let rows = sqlx::query_as::<_, UntoldRow>(sqlx::AssertSqlSafe(sql))
            .bind(channel)
            .bind(since.to_sqlx())
            .fetch_all(&self.pool)
            .await
            .map_err(failed("database.alerts.untold.failed"))?;
        rows.into_iter()
            .map(|row| {
                let notice = row
                    .notice_at
                    .zip(row.notice_resolved)
                    .map(|(at, resolved)| Notice {
                        sent_at: at.to_jiff(),
                        resolved,
                    });
                Ok((Alert::try_from(row.alert)?, notice))
            })
            .collect()
    }

    async fn told(&self, channel: &str, notices: &[(Uuid, Notice)]) -> DomainResult<()> {
        // An alert deleted meanwhile, with its field or device, needs no record.
        sqlx::query(
            "INSERT INTO alert_notices (sent_at, alert_id, resolved, channel) \
             SELECT given.sent_at, alerts.id, given.resolved, $1 \
             FROM unnest($2::timestamptz[], $3::uuid[], $4::boolean[]) \
               AS given (sent_at, alert_id, resolved) \
             JOIN alerts ON alerts.id = given.alert_id \
             ON CONFLICT (alert_id, channel) DO UPDATE SET sent_at = EXCLUDED.sent_at, \
               resolved = EXCLUDED.resolved",
        )
        .bind(channel)
        .bind(
            notices
                .iter()
                .map(|(_, notice)| notice.sent_at.to_sqlx())
                .collect::<Vec<_>>(),
        )
        .bind(notices.iter().map(|(id, _)| *id).collect::<Vec<_>>())
        .bind(
            notices
                .iter()
                .map(|(_, notice)| notice.resolved)
                .collect::<Vec<_>>(),
        )
        .execute(&self.pool)
        .await
        .map_err(failed("database.alerts.told.failed"))?;
        Ok(())
    }

    async fn silences(&self, now: Timestamp) -> DomainResult<Vec<Silence>> {
        let rows = sqlx::query_as::<_, SilenceRow>(
            "SELECT created_at, ends_at, id, device_id, created_by, rule FROM alert_silences \
             WHERE ends_at > $1 ORDER BY ends_at, id",
        )
        .bind(now.to_sqlx())
        .fetch_all(&self.pool)
        .await
        .map_err(failed("database.alert-silences.list.failed"))?;
        Ok(rows
            .into_iter()
            .map(|row| Silence {
                id: row.id,
                device: row.device_id,
                rule: row.rule,
                created_by: row.created_by,
                created_at: row.created_at.to_jiff(),
                ends_at: row.ends_at.to_jiff(),
            })
            .collect())
    }

    async fn insert_silence(&self, silence: &Silence, audit: &Audit) -> DomainResult<()> {
        const KEY: &str = "database.alert-silences.insert.failed";
        let mut tx = self.pool.begin().await.map_err(failed(KEY))?;
        sqlx::query(
            "INSERT INTO alert_silences (created_at, ends_at, id, device_id, created_by, rule) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(silence.created_at.to_sqlx())
        .bind(silence.ends_at.to_sqlx())
        .bind(silence.id)
        .bind(silence.device)
        .bind(silence.created_by)
        .bind(&silence.rule)
        .execute(&mut *tx)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database)
                if database.constraint() == Some("alert_silences_device_id_fkey") =>
            {
                DomainError::validation("There is no such device.").with_field("deviceId")
            }
            _ => failed(KEY)(error),
        })?;
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        tx.commit().await.map_err(failed(KEY))
    }

    async fn delete_silence(&self, id: Uuid, audit: &Audit) -> DomainResult<bool> {
        const KEY: &str = "database.alert-silences.delete.failed";
        let mut tx = self.pool.begin().await.map_err(failed(KEY))?;
        let deleted = sqlx::query("DELETE FROM alert_silences WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        if deleted.rows_affected() == 0 {
            return Ok(false);
        }
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        tx.commit().await.map_err(failed(KEY))?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use headquarter_core::{AuditAction, BoxError, Clock, PaginationOptions, SystemClock};
    use jiff::SignedDuration;

    use super::*;
    use crate::{DbConfig, Env, create_pool};

    /// A repository on the development or CI database, a new account and its new device.
    async fn setup() -> Result<(SqlxAlertRepository, Uuid, Uuid), BoxError> {
        let pool = create_pool(&DbConfig::parse(&Env::load())?);
        let (owner, id) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query(
            "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
             VALUES (now(), now(), $1, $2, $3, 'user')",
        )
        .bind(owner)
        .bind(format!("alert-test-{owner}"))
        .bind(vec![0_u8; 16])
        .execute(&pool)
        .await?;
        let mut key = [0; 32];
        key[..16].copy_from_slice(id.as_bytes());
        sqlx::query(
            "INSERT INTO devices (created_at, updated_at, last_seen_at, settings_version, \
               settings_seen, revision, report_interval, id, owner_id, read_only, \
               ask_before_change, state, platform, name, hostname, agent_version, key_hash, \
               supported, device_policy, owner_policy, field_history, log_settings) \
             VALUES (now(), now(), now(), 1, 0, 1, 60, $1, $2, false, false, 'active', 'linux', \
               'nas', 'nas', '0.1.0', $3, '{}', '{}', '{}', '{}', '{}')",
        )
        .bind(id)
        .bind(owner)
        .bind(key.as_slice())
        .execute(&pool)
        .await?;
        Ok((SqlxAlertRepository::new(pool), owner, id))
    }

    fn alert(device: Uuid) -> Alert {
        Alert {
            id: Uuid::now_v7(),
            rule: "disk-full".to_owned(),
            severity: Severity::Critical,
            device,
            field: Some(FieldId::Disk),
            instance: "/home".to_owned(),
            summary: "Disk use of /home is 91%, above 85%".to_owned(),
            fired_at: SystemClock.now(),
            acknowledged_at: None,
            acknowledged_by: None,
            resolved_at: None,
            resolution: None,
        }
    }

    #[tokio::test]
    #[ignore = "needs a migrated Postgres"]
    async fn keeps_one_open_alert_through_its_life() -> Result<(), BoxError> {
        let (repository, owner, device) = setup().await?;
        let first = alert(device);
        assert!(!repository.raise(&first, 2).await?, "the device changed");
        assert!(repository.raise(&first, 1).await?);
        assert!(!repository.raise(&alert(device), 1).await?, "already open");
        assert!(repository.open().await?.contains(&first));

        let now = SystemClock.now();
        assert!(repository.acknowledge(first.id, now, owner).await?);
        let later = now + SignedDuration::from_mins(1);
        assert!(repository.acknowledge(first.id, later, device).await?);
        let known = repository.alert(first.id).await?.ok_or("alert")?;
        assert_eq!(known.acknowledged_at, Some(now));
        assert_eq!(known.acknowledged_by, Some(owner), "the first one stays");

        repository
            .resolve(first.id, now, Resolution::Recovered)
            .await?;
        assert!(!repository.acknowledge(first.id, now, owner).await?);
        assert!(repository.raise(&alert(device), 1).await?, "open again");

        let list = async |open| {
            let query = AlertQuery {
                owner: Some(owner),
                device: Some(device),
                open,
                page: PaginationOptions::default(),
            };
            repository.alerts(query).await
        };
        let all = list(None).await?;
        assert_eq!(all.total, 2);
        assert_eq!(all.items[0].resolved_at, None, "open ones first");
        assert_eq!(list(Some(false)).await?.items[0].id, first.id);
        let stranger = AlertQuery {
            owner: Some(device),
            ..AlertQuery::default()
        };
        assert_eq!(repository.alerts(stranger).await?.total, 0);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "needs a migrated Postgres"]
    async fn remembers_what_a_channel_was_told() -> Result<(), BoxError> {
        let (repository, _, device) = setup().await?;
        let channel = format!("test-{device}");
        let first = alert(device);
        repository.raise(&first, 1).await?;
        let now = SystemClock.now();
        let since = now - SignedDuration::from_hours(1);
        let untold = async || -> DomainResult<Vec<Option<Notice>>> {
            let untold = repository.untold(&channel, since).await?;
            let mine = untold.into_iter().filter(|(alert, _)| alert.id == first.id);
            Ok(mine.map(|(_, notice)| notice).collect())
        };
        assert_eq!(untold().await?, [None]);
        let told = Notice {
            sent_at: now,
            resolved: false,
        };
        // One deleted meanwhile is passed over.
        let notices = [(first.id, told), (Uuid::now_v7(), told)];
        repository.told(&channel, &notices).await?;
        assert_eq!(untold().await?, [Some(told)]);
        repository
            .resolve(first.id, now, Resolution::Unwatched)
            .await?;
        assert_eq!(untold().await?, [Some(told)]);
        let over = Notice {
            resolved: true,
            ..told
        };
        repository.told(&channel, &[(first.id, over)]).await?;
        assert!(untold().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "needs a migrated Postgres"]
    async fn silences_end() -> Result<(), BoxError> {
        let (repository, owner, device) = setup().await?;
        let now = SystemClock.now();
        let silence = Silence {
            id: Uuid::now_v7(),
            device: Some(device),
            rule: None,
            created_by: Some(owner),
            created_at: now,
            ends_at: now + SignedDuration::from_mins(5),
        };
        let audit = |action| Audit {
            id: Uuid::now_v7(),
            at: now,
            actor: Some(owner),
            device: Some(device),
            action,
            details: serde_json::json!({}),
        };
        let silenced = audit(AuditAction::AlertsSilenced);
        repository.insert_silence(&silence, &silenced).await?;
        assert!(repository.silences(now).await?.contains(&silence));
        assert!(
            !repository
                .silences(silence.ends_at)
                .await?
                .contains(&silence)
        );
        let unknown = Silence {
            id: Uuid::now_v7(),
            device: Some(Uuid::now_v7()),
            ..silence.clone()
        };
        let refused = repository.insert_silence(&unknown, &silenced).await;
        assert!(matches!(refused, Err(DomainError::Validation { .. })));
        let ended = audit(AuditAction::SilenceEnded);
        assert!(repository.delete_silence(silence.id, &ended).await?);
        assert!(!repository.delete_silence(silence.id, &ended).await?);
        Ok(())
    }
}
