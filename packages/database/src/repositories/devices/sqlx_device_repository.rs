//! `DeviceRepository` on Postgres (`devices`, `enrollment_tokens`, `retired_keys`, `audit_log`).
//! Every write stores its audit entries in the same transaction.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use headquarter_core::{
    ActivityQuery, Announcement, Audit, AuditAction, Device, DeviceQuery, DeviceRepository,
    DeviceState, DomainError, DomainResult, Enrollment, EnrollmentToken, FirewallGrantChange,
    Forget, History, LogKey, LogSettings, PaginatedResult, StoredFirewallGrants,
};
use headquarter_protocol::{
    Background, CapabilityId, DevicePolicy, FieldId, KeyHash, Platform, Policy, TokenId,
};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::types::Json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::repositories::devices::sqlx_firewall_grants;
use crate::types::DbPool;

const DEVICE_COLUMNS: &str = "created_at, updated_at, last_seen_at, approved_at, archived_at, \
     rotation_requested_at, key_conflict_at, settings_version, settings_seen, revision, id, \
     owner_id, replaces, read_only, ask_before_change, state, platform, name, hostname, agent_version, address, \
     key_hash, next_key_hash, supported, device_policy, background, owner_policy, \
     report_interval, field_history, log_settings";

const TOKEN_COLUMNS: &str = "created_at, expires_at, used_at, created_by, owner_id, replaces, \
     read_only, require_approval, id, platform, name, secret_hash";

/// Open tokens listed at most; tokens expire within a week, so a real hub holds a handful.
const TOKEN_LIST_LIMIT: i64 = 500;

pub struct SqlxDeviceRepository {
    pub(crate) pool: DbPool,
}

impl SqlxDeviceRepository {
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }

    pub(crate) async fn begin(
        &self,
        key: &'static str,
    ) -> DomainResult<Transaction<'static, Postgres>> {
        self.pool.begin().await.map_err(failed(key))
    }
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    created_at: jiff_sqlx::Timestamp,
    updated_at: jiff_sqlx::Timestamp,
    last_seen_at: jiff_sqlx::Timestamp,
    approved_at: Option<jiff_sqlx::Timestamp>,
    archived_at: Option<jiff_sqlx::Timestamp>,
    rotation_requested_at: Option<jiff_sqlx::Timestamp>,
    key_conflict_at: Option<jiff_sqlx::Timestamp>,
    settings_version: i64,
    settings_seen: i64,
    revision: i32,
    id: Uuid,
    owner_id: Option<Uuid>,
    replaces: Option<Uuid>,
    read_only: bool,
    ask_before_change: bool,
    state: String,
    platform: String,
    name: String,
    hostname: String,
    agent_version: String,
    address: Option<String>,
    key_hash: Vec<u8>,
    next_key_hash: Option<Vec<u8>>,
    supported: Vec<String>,
    device_policy: Json<DevicePolicy>,
    background: Option<Json<Background>>,
    owner_policy: Json<Policy>,
    report_interval: i32,
    field_history: Json<BTreeMap<String, u16>>,
    log_settings: Json<serde_json::Value>,
}

impl TryFrom<DeviceRow> for Device {
    type Error = DomainError;

    fn try_from(row: DeviceRow) -> DomainResult<Self> {
        Ok(Self {
            id: row.id,
            name: row.name,
            platform: platform(&row.platform)?,
            state: DeviceState::parse(&row.state).ok_or_else(|| invalid("devices.state"))?,
            owner: row.owner_id,
            read_only: row.read_only,
            replaces: row.replaces,
            key: KeyHash(hash(row.key_hash, "devices.key-hash")?),
            hostname: row.hostname,
            agent: row.agent_version,
            address: row.address,
            supported: row
                .supported
                .iter()
                .map(|id| CapabilityId::parse(id).ok_or_else(|| invalid("devices.supported")))
                .collect::<DomainResult<_>>()?,
            device_policy: row.device_policy.0,
            background: row.background.map(|background| background.0),
            owner_policy: row.owner_policy.0,
            ask: row.ask_before_change,
            interval: u32::try_from(row.report_interval)
                .map_err(|_| invalid("devices.report-interval"))?,
            history: stored_history(row.field_history.0)?,
            logs: stored_logs(row.log_settings.0)?,
            settings: version(row.settings_version, "devices.settings-version")?,
            settings_seen: version(row.settings_seen, "devices.settings-seen")?,
            next_key: row
                .next_key_hash
                .map(|bytes| hash(bytes, "devices.next-key-hash").map(KeyHash))
                .transpose()?,
            rotation_requested_at: row.rotation_requested_at.map(jiff_sqlx::Timestamp::to_jiff),
            key_conflict_at: row.key_conflict_at.map(jiff_sqlx::Timestamp::to_jiff),
            created_at: row.created_at.to_jiff(),
            updated_at: row.updated_at.to_jiff(),
            last_seen_at: row.last_seen_at.to_jiff(),
            approved_at: row.approved_at.map(jiff_sqlx::Timestamp::to_jiff),
            archived_at: row.archived_at.map(jiff_sqlx::Timestamp::to_jiff),
            revision: row.revision,
        })
    }
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    created_at: jiff_sqlx::Timestamp,
    expires_at: jiff_sqlx::Timestamp,
    used_at: Option<jiff_sqlx::Timestamp>,
    created_by: Uuid,
    owner_id: Uuid,
    replaces: Option<Uuid>,
    read_only: bool,
    require_approval: bool,
    id: String,
    platform: String,
    name: String,
    secret_hash: Vec<u8>,
}

impl TryFrom<TokenRow> for EnrollmentToken {
    type Error = DomainError;

    fn try_from(row: TokenRow) -> DomainResult<Self> {
        Ok(Self {
            id: row
                .id
                .parse()
                .map_err(|_| invalid("enrollment-tokens.id"))?,
            secret_hash: hash(row.secret_hash, "enrollment-tokens.secret-hash")?,
            name: row.name,
            platform: platform(&row.platform)?,
            owner: row.owner_id,
            read_only: row.read_only,
            require_approval: row.require_approval,
            replaces: row.replaces,
            created_by: row.created_by,
            created_at: row.created_at.to_jiff(),
            expires_at: row.expires_at.to_jiff(),
            used_at: row.used_at.map(jiff_sqlx::Timestamp::to_jiff),
        })
    }
}

fn platform(id: &str) -> DomainResult<Platform> {
    Platform::parse(id).ok_or_else(|| invalid("platform"))
}

fn version(value: i64, column: &str) -> DomainResult<u64> {
    u64::try_from(value).map_err(|_| invalid(column))
}

/// History by field from the stored days.
fn stored_history(stored: BTreeMap<String, u16>) -> DomainResult<BTreeMap<FieldId, History>> {
    let mut history = BTreeMap::new();
    for (id, days) in stored {
        let bad = || invalid("devices.field-history");
        let field = FieldId::parse(&id).ok_or_else(bad)?;
        history.insert(field, History::parse(days).ok_or_else(bad)?);
    }
    Ok(history)
}

/// Log settings as stored: `{"days": {"logs.journal": 30, "/var/log/x.log": 7}, "paths": [...]}`.
fn stored_logs(stored: serde_json::Value) -> DomainResult<LogSettings> {
    let bad = || invalid("devices.log-settings");
    let mut logs = LogSettings::default();
    if let Some(days) = stored.get("days") {
        for (id, days) in days.as_object().ok_or_else(bad)? {
            let days = days
                .as_u64()
                .and_then(|days| u16::try_from(days).ok())
                .ok_or_else(bad)?;
            logs.days.insert(LogKey::parse(id).ok_or_else(bad)?, days);
        }
    }
    if let Some(paths) = stored.get("paths") {
        for path in paths.as_array().ok_or_else(bad)? {
            logs.paths.insert(path.as_str().ok_or_else(bad)?.to_owned());
        }
    }
    Ok(logs)
}

/// The log settings as stored.
fn logs(device: &Device) -> serde_json::Value {
    let days: serde_json::Map<String, serde_json::Value> = device
        .logs
        .days
        .iter()
        .map(|(key, days)| (key.id().to_owned(), (*days).into()))
        .collect();
    serde_json::json!({ "days": days, "paths": device.logs.paths })
}

/// Records a deletion of `keys` (all of the device's lines when empty) for the log store.
pub(crate) async fn delete_logs(
    tx: &mut Transaction<'static, Postgres>,
    device: Uuid,
    keys: &BTreeSet<LogKey>,
    at: Timestamp,
    key: &'static str,
) -> DomainResult<()> {
    sqlx::query(
        "INSERT INTO log_deletions (created_at, id, device_id, keys) VALUES ($1, $2, $3, $4)",
    )
    .bind(at.to_sqlx())
    .bind(Uuid::now_v7())
    .bind(device)
    .bind(keys.iter().map(LogKey::id).collect::<Vec<_>>())
    .execute(&mut **tx)
    .await
    .map_err(failed(key))?;
    Ok(())
}

/// History days by field id, as stored.
fn history(device: &Device) -> BTreeMap<&'static str, u16> {
    device
        .history
        .iter()
        .map(|(field, history)| (field.id(), history.days()))
        .collect()
}

fn ids(fields: &BTreeSet<FieldId>) -> Vec<&'static str> {
    fields.iter().map(|field| field.id()).collect()
}

fn supported(device: &Device) -> Vec<&'static str> {
    device.supported.iter().map(|id| id.id()).collect()
}

fn hash(bytes: Vec<u8>, column: &str) -> DomainResult<[u8; 32]> {
    bytes.try_into().map_err(|_| invalid(column))
}

/// A stored value this build cannot read.
pub(crate) fn invalid(column: &str) -> DomainError {
    DomainError::internal(
        format!("database.{column}.invalid"),
        "stored value out of range",
    )
}

/// Maps a driver error under `key`, and a missing owner account to a validation error.
pub(crate) fn failed(key: &'static str) -> impl Fn(sqlx::Error) -> DomainError {
    move |error| match &error {
        sqlx::Error::Database(database)
            if database.is_foreign_key_violation()
                && database
                    .constraint()
                    .is_some_and(|name| name.ends_with("owner_id_fkey")) =>
        {
            DomainError::validation("The owner must be an existing account.").with_field("ownerId")
        }
        _ => DomainError::internal(key, error),
    }
}

fn interval(device: &Device, key: &'static str) -> DomainResult<i32> {
    i32::try_from(device.interval).map_err(failed_value(key))
}

/// A value that does not fit its column.
pub(crate) fn failed_value<E: std::error::Error + Send + Sync + 'static>(
    key: &'static str,
) -> impl Fn(E) -> DomainError {
    move |error| DomainError::internal(key, error)
}

pub(crate) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    audits: &[Audit],
    key: &'static str,
) -> DomainResult<()> {
    // Take the owner from the same statement snapshot, including this transaction's writes.
    // An hourly replacement belongs to the owner at the time of the replacement.
    for audit in audits {
        sqlx::query(
            "INSERT INTO audit_log (created_at, id, actor_id, device_id, action, details, owner_at_write) \
             VALUES ($1, $2, $3, $4, $5, $6, (SELECT owner_id FROM devices WHERE id = $4)) \
             ON CONFLICT (id) DO UPDATE SET created_at = EXCLUDED.created_at, \
               details = EXCLUDED.details, owner_at_write = EXCLUDED.owner_at_write",
        )
        .bind(audit.at.to_sqlx())
        .bind(audit.id)
        .bind(audit.actor)
        .bind(audit.device)
        .bind(audit.action.id())
        .bind(&audit.details)
        .execute(&mut **tx)
        .await
        .map_err(failed(key))?;
    }
    Ok(())
}

/// Writes `device` over the stored row at the previous revision; `false` when it moved on. The
/// settings versions and what the device shares stay as stored: only requests, hub key rotations
/// and sharing changes move them.
async fn write(
    tx: &mut Transaction<'_, Postgres>,
    device: &Device,
    key: &'static str,
) -> DomainResult<bool> {
    let result = sqlx::query(
        "UPDATE devices SET updated_at = $3, last_seen_at = $4, approved_at = $5, \
         archived_at = $6, revision = $2, owner_id = $7, replaces = $8, read_only = $9, \
         state = $10, name = $11, hostname = $12, agent_version = $13, address = $14, \
         key_hash = $15, next_key_hash = $16, supported = $17, device_policy = $18, \
         rotation_requested_at = $19, key_conflict_at = $20, background = $21 \
         WHERE id = $1 AND revision = $2 - 1",
    )
    .bind(device.id)
    .bind(device.revision)
    .bind(device.updated_at.to_sqlx())
    .bind(device.last_seen_at.to_sqlx())
    .bind(device.approved_at.map(ToSqlx::to_sqlx))
    .bind(device.archived_at.map(ToSqlx::to_sqlx))
    .bind(device.owner)
    .bind(device.replaces)
    .bind(device.read_only)
    .bind(device.state.id())
    .bind(&device.name)
    .bind(&device.hostname)
    .bind(&device.agent)
    .bind(device.address.as_deref())
    .bind(device.key.0.as_slice())
    .bind(device.next_key.as_ref().map(|key| key.0.as_slice()))
    .bind(supported(device))
    .bind(Json(&device.device_policy))
    .bind(device.rotation_requested_at.map(ToSqlx::to_sqlx))
    .bind(device.key_conflict_at.map(ToSqlx::to_sqlx))
    .bind(device.background.map(Json))
    .execute(&mut **tx)
    .await
    .map_err(failed(key))?;
    Ok(result.rows_affected() == 1)
}

async fn retire(
    tx: &mut Transaction<'_, Postgres>,
    key_hash: &[u8],
    now: Timestamp,
    key: &'static str,
) -> DomainResult<()> {
    sqlx::query(
        "INSERT INTO retired_keys (retired_at, key_hash) VALUES ($1, $2) \
         ON CONFLICT (key_hash) DO NOTHING",
    )
    .bind(now.to_sqlx())
    .bind(key_hash)
    .execute(&mut **tx)
    .await
    .map_err(failed(key))?;
    Ok(())
}

/// Whether `key` is retired or is some device's announced next key. A device's current key is
/// caught by the unique index instead.
async fn known(
    tx: &mut Transaction<'_, Postgres>,
    key: &KeyHash,
    error: &'static str,
) -> DomainResult<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM retired_keys WHERE key_hash = $1) \
         OR EXISTS (SELECT 1 FROM devices WHERE next_key_hash = $1)",
    )
    .bind(key.0.as_slice())
    .fetch_one(&mut **tx)
    .await
    .map_err(failed(error))
}

pub(crate) async fn commit(tx: Transaction<'_, Postgres>, key: &'static str) -> DomainResult<()> {
    tx.commit().await.map_err(failed(key))
}

/// Deletes the stored data in `forget`, and records the deletion of its log lines.
async fn delete_forgotten(
    tx: &mut Transaction<'static, Postgres>,
    device: &Device,
    forget: &Forget,
    key: &'static str,
) -> DomainResult<()> {
    if !forget.logs.is_empty() {
        delete_logs(tx, device.id, &forget.logs, device.updated_at, key).await?;
    }
    if !forget.fields.is_empty() {
        for table in ["telemetry_latest", "alerts"] {
            let sql = format!("DELETE FROM {table} WHERE device_id = $1 AND field = ANY($2)");
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(device.id)
                .bind(ids(&forget.fields))
                .execute(&mut **tx)
                .await
                .map_err(failed(key))?;
        }
    }
    let mut history = forget.fields.clone();
    history.extend(forget.history.iter().copied());
    if !history.is_empty() {
        for table in [
            "telemetry_samples",
            "telemetry_instances",
            "telemetry_hourly",
        ] {
            let sql = format!("DELETE FROM {table} WHERE device_id = $1 AND field = ANY($2)");
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(device.id)
                .bind(ids(&history))
                .execute(&mut **tx)
                .await
                .map_err(failed(key))?;
        }
    }
    Ok(())
}

#[async_trait]
impl DeviceRepository for SqlxDeviceRepository {
    async fn insert_token(&self, token: &EnrollmentToken, audit: &Audit) -> DomainResult<()> {
        const KEY: &str = "database.enrollment-tokens.insert.failed";
        let mut tx = self.begin(KEY).await?;
        sqlx::query(
            "INSERT INTO enrollment_tokens (created_at, expires_at, used_at, created_by, \
             owner_id, replaces, read_only, require_approval, id, platform, name, secret_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(token.created_at.to_sqlx())
        .bind(token.expires_at.to_sqlx())
        .bind(token.used_at.map(ToSqlx::to_sqlx))
        .bind(token.created_by)
        .bind(token.owner)
        .bind(token.replaces)
        .bind(token.read_only)
        .bind(token.require_approval)
        .bind(token.id.to_string())
        .bind(token.platform.id())
        .bind(&token.name)
        .bind(token.secret_hash.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await
    }

    async fn token(&self, id: TokenId) -> DomainResult<Option<EnrollmentToken>> {
        let sql = format!("SELECT {TOKEN_COLUMNS} FROM enrollment_tokens WHERE id = $1");
        sqlx::query_as::<_, TokenRow>(sqlx::AssertSqlSafe(sql))
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(failed("database.enrollment-tokens.get.failed"))?
            .map(EnrollmentToken::try_from)
            .transpose()
    }

    async fn open_tokens(&self, now: Timestamp) -> DomainResult<Vec<EnrollmentToken>> {
        let sql = format!(
            "SELECT {TOKEN_COLUMNS} FROM enrollment_tokens \
             WHERE used_at IS NULL AND expires_at > $1 ORDER BY created_at DESC, id LIMIT $2"
        );
        sqlx::query_as::<_, TokenRow>(sqlx::AssertSqlSafe(sql))
            .bind(now.to_sqlx())
            .bind(TOKEN_LIST_LIMIT)
            .fetch_all(&self.pool)
            .await
            .map_err(failed("database.enrollment-tokens.list.failed"))?
            .into_iter()
            .map(EnrollmentToken::try_from)
            .collect()
    }

    async fn delete_token(&self, id: TokenId, audit: &Audit) -> DomainResult<bool> {
        const KEY: &str = "database.enrollment-tokens.delete.failed";
        let mut tx = self.begin(KEY).await?;
        let deleted = sqlx::query("DELETE FROM enrollment_tokens WHERE id = $1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?
            .rows_affected()
            == 1;
        if !deleted {
            return Ok(false);
        }
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn purge_tokens(&self, now: Timestamp) -> DomainResult<u64> {
        Ok(
            sqlx::query("DELETE FROM enrollment_tokens WHERE expires_at < $1")
                .bind(now.to_sqlx())
                .execute(&self.pool)
                .await
                .map_err(failed("database.enrollment-tokens.purge.failed"))?
                .rows_affected(),
        )
    }

    async fn enroll(
        &self,
        device: &Device,
        token: TokenId,
        audit: &Audit,
    ) -> DomainResult<Enrollment> {
        const KEY: &str = "database.devices.enroll.failed";
        let mut tx = self.begin(KEY).await?;
        // The row lock makes a concurrent second use wait, then find the token used.
        let claimed = sqlx::query(
            "UPDATE enrollment_tokens SET used_at = $2 WHERE id = $1 AND used_at IS NULL",
        )
        .bind(token.to_string())
        .bind(device.created_at.to_sqlx())
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?
        .rows_affected()
            == 1;
        if !claimed {
            return Ok(Enrollment::TokenUsed);
        }
        if known(&mut tx, &device.key, KEY).await? {
            return Ok(Enrollment::KeyKnown);
        }
        let inserted = sqlx::query(
            "INSERT INTO devices (created_at, updated_at, last_seen_at, approved_at, \
             archived_at, revision, id, owner_id, replaces, read_only, state, platform, name, \
             hostname, agent_version, address, key_hash, settings_version, settings_seen, \
             supported, device_policy, owner_policy, report_interval, field_history, \
             ask_before_change, log_settings) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
             $18, $19, $20, $21, $22, $23, $24, $25, $26) \
             ON CONFLICT (key_hash) DO NOTHING",
        )
        .bind(device.created_at.to_sqlx())
        .bind(device.updated_at.to_sqlx())
        .bind(device.last_seen_at.to_sqlx())
        .bind(device.approved_at.map(ToSqlx::to_sqlx))
        .bind(device.archived_at.map(ToSqlx::to_sqlx))
        .bind(device.revision)
        .bind(device.id)
        .bind(device.owner)
        .bind(device.replaces)
        .bind(device.read_only)
        .bind(device.state.id())
        .bind(device.platform.id())
        .bind(&device.name)
        .bind(&device.hostname)
        .bind(&device.agent)
        .bind(device.address.as_deref())
        .bind(device.key.0.as_slice())
        .bind(i64::try_from(device.settings).map_err(failed_value(KEY))?)
        .bind(i64::try_from(device.settings_seen).map_err(failed_value(KEY))?)
        .bind(supported(device))
        .bind(Json(&device.device_policy))
        .bind(Json(&device.owner_policy))
        .bind(interval(device, KEY)?)
        .bind(Json(history(device)))
        .bind(device.ask)
        .bind(Json(logs(device)))
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?
        .rows_affected()
            == 1;
        if !inserted {
            return Ok(Enrollment::KeyKnown);
        }
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await?;
        Ok(Enrollment::Enrolled)
    }

    async fn get(&self, id: Uuid) -> DomainResult<Option<Device>> {
        let sql = format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE id = $1");
        sqlx::query_as::<_, DeviceRow>(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(failed("database.devices.get.failed"))?
            .map(Device::try_from)
            .transpose()
    }

    async fn list(&self, query: DeviceQuery) -> DomainResult<PaginatedResult<Device>> {
        const KEY: &str = "database.devices.list.failed";
        const FILTER: &str = "WHERE ($1::uuid IS NULL OR owner_id = $1) \
             AND (state IN ('rejected', 'revoked')) = $2";
        let rows_sql = format!(
            "SELECT {DEVICE_COLUMNS} FROM devices {FILTER} \
             ORDER BY created_at DESC, id DESC LIMIT $3 OFFSET $4"
        );
        let count_sql = format!("SELECT count(*) FROM devices {FILTER}");
        let rows = sqlx::query_as::<_, DeviceRow>(sqlx::AssertSqlSafe(rows_sql))
            .bind(query.owner)
            .bind(query.archived)
            .bind(i64::from(query.page.limit))
            .bind(i64::from(query.page.offset))
            .fetch_all(&self.pool);
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql))
            .bind(query.owner)
            .bind(query.archived)
            .fetch_one(&self.pool);
        let (rows, total) = tokio::try_join!(rows, total).map_err(failed(KEY))?;
        Ok(PaginatedResult {
            items: rows
                .into_iter()
                .map(Device::try_from)
                .collect::<DomainResult<_>>()?,
            total: u64::try_from(total).unwrap_or_default(),
        })
    }

    async fn update(&self, device: &Device, audits: &[Audit]) -> DomainResult<bool> {
        const KEY: &str = "database.devices.update.failed";
        let mut tx = self.begin(KEY).await?;
        if !write(&mut tx, device, KEY).await? {
            return Ok(false);
        }
        record(&mut tx, audits, KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn unshare(
        &self,
        device: &Device,
        forget: &Forget,
        audits: &[Audit],
    ) -> DomainResult<bool> {
        const KEY: &str = "database.devices.unshare.failed";
        let mut tx = self.begin(KEY).await?;
        if !write(&mut tx, device, KEY).await? {
            return Ok(false);
        }
        delete_forgotten(&mut tx, device, forget, KEY).await?;
        record(&mut tx, audits, KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn share(
        &self,
        device: &Device,
        forget: &Forget,
        audits: &[Audit],
    ) -> DomainResult<bool> {
        const KEY: &str = "database.devices.share.failed";
        let mut tx = self.begin(KEY).await?;
        if !write(&mut tx, device, KEY).await? {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE devices SET owner_policy = $2, report_interval = $3, field_history = $4, \
             ask_before_change = $5, log_settings = $6, \
             settings_version = settings_version + 1 WHERE id = $1",
        )
        .bind(device.id)
        .bind(Json(&device.owner_policy))
        .bind(interval(device, KEY)?)
        .bind(Json(history(device)))
        .bind(device.ask)
        .bind(Json(logs(device)))
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        delete_forgotten(&mut tx, device, forget, KEY).await?;
        record(&mut tx, audits, KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn replace(
        &self,
        pending: &Device,
        target: &Device,
        audit: &Audit,
    ) -> DomainResult<bool> {
        const KEY: &str = "database.devices.replace.failed";
        let mut tx = self.begin(KEY).await?;
        let removed = sqlx::query("DELETE FROM devices WHERE id = $1 AND revision = $2")
            .bind(pending.id)
            .bind(pending.revision)
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?
            .rows_affected()
            == 1;
        let previous: Option<(Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT key_hash, next_key_hash FROM devices WHERE id = $1 AND revision = $2 - 1",
        )
        .bind(target.id)
        .bind(target.revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        let Some((current, next)) = previous.filter(|_| removed) else {
            return Ok(false);
        };
        retire(&mut tx, &current, target.updated_at, KEY).await?;
        if let Some(next) = next {
            retire(&mut tx, &next, target.updated_at, KEY).await?;
        }
        if !write(&mut tx, target, KEY).await? {
            return Ok(false);
        }
        // The record is reused, but the new installation inherits neither grants nor settings.
        sqlx::query("DELETE FROM firewall_read_grants WHERE device_id = $1")
            .bind(target.id)
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        sqlx::query(
            "UPDATE devices SET settings_version = settings_version + 1, settings_seen = 0, \
             firewall_grant_revision = firewall_grant_revision + 1 \
             WHERE id = $1",
        )
        .bind(target.id)
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn delete(&self, device: &Device, audit: &Audit) -> DomainResult<bool> {
        const KEY: &str = "database.devices.delete.failed";
        let mut tx = self.begin(KEY).await?;
        let deleted = sqlx::query("DELETE FROM devices WHERE id = $1 AND revision = $2")
            .bind(device.id)
            .bind(device.revision)
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?
            .rows_affected()
            == 1;
        if !deleted {
            return Ok(false);
        }
        retire(&mut tx, &device.key.0, audit.at, KEY).await?;
        if let Some(next) = device.next_key {
            retire(&mut tx, &next.0, audit.at, KEY).await?;
        }
        delete_logs(&mut tx, device.id, &BTreeSet::new(), audit.at, KEY).await?;
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn firewall_read_grants(
        &self,
        device: Uuid,
        owner: Uuid,
        grantee: Option<Uuid>,
    ) -> DomainResult<Option<StoredFirewallGrants>> {
        sqlx_firewall_grants::read(&self.pool, device, owner, grantee).await
    }

    async fn change_firewall_read_grant(
        &self,
        device: &Device,
        expected_revision: i64,
        change: FirewallGrantChange,
        audit: &Audit,
    ) -> DomainResult<Option<i64>> {
        sqlx_firewall_grants::change(self, device, expected_revision, change, audit).await
    }

    async fn by_key(&self, key: KeyHash) -> DomainResult<Option<Device>> {
        let sql = format!(
            "SELECT {DEVICE_COLUMNS} FROM devices WHERE key_hash = $1 OR next_key_hash = $1"
        );
        sqlx::query_as::<_, DeviceRow>(sqlx::AssertSqlSafe(sql))
            .bind(key.0.as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(failed("database.devices.by-key.failed"))?
            .map(Device::try_from)
            .transpose()
    }

    async fn seen(
        &self,
        id: Uuid,
        key: KeyHash,
        at: Timestamp,
        address: Option<&str>,
        settings: Option<u64>,
    ) -> DomainResult<()> {
        const KEY: &str = "database.devices.seen.failed";
        let settings = settings
            .map(i64::try_from)
            .transpose()
            .map_err(failed_value(KEY))?;
        sqlx::query(
            "UPDATE devices SET last_seen_at = $2, address = $3, \
             settings_seen = coalesce($4, settings_seen) WHERE id = $1 AND key_hash = $5",
        )
        .bind(id)
        .bind(at.to_sqlx())
        .bind(address)
        .bind(settings)
        .bind(key.0.as_slice())
        .execute(&self.pool)
        .await
        .map_err(failed(KEY))?;
        Ok(())
    }

    async fn announce(&self, device: &Device, audit: &Audit) -> DomainResult<Announcement> {
        const KEY: &str = "database.devices.announce.failed";
        let Some(next) = device.next_key else {
            return Ok(Announcement::Changed);
        };
        let mut tx = self.begin(KEY).await?;
        let held: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM devices WHERE key_hash = $1)")
                .bind(next.0.as_slice())
                .fetch_one(&mut *tx)
                .await
                .map_err(failed(KEY))?;
        if held || known(&mut tx, &next, KEY).await? {
            return Ok(Announcement::KeyKnown);
        }
        if !write(&mut tx, device, KEY).await? {
            return Ok(Announcement::Changed);
        }
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await?;
        Ok(Announcement::Stored)
    }

    async fn promote(
        &self,
        device: &Device,
        previous: KeyHash,
        audit: &Audit,
    ) -> DomainResult<bool> {
        const KEY: &str = "database.devices.promote.failed";
        let mut tx = self.begin(KEY).await?;
        if !write(&mut tx, device, KEY).await? {
            return Ok(false);
        }
        retire(&mut tx, &previous.0, device.updated_at, KEY).await?;
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await?;
        Ok(true)
    }

    async fn bump_settings(&self, audit: &Audit) -> DomainResult<()> {
        const KEY: &str = "database.devices.bump-settings.failed";
        let mut tx = self.begin(KEY).await?;
        // Rows are locked in id order, so two runs at once (two hub key changes) wait for each
        // other instead of deadlocking.
        sqlx::query(
            "UPDATE devices SET settings_version = settings_version + 1 \
             WHERE id IN (SELECT id FROM devices ORDER BY id FOR UPDATE)",
        )
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        commit(tx, KEY).await
    }

    async fn behind(&self) -> DomainResult<Vec<Uuid>> {
        sqlx::query_scalar(
            "SELECT id FROM devices WHERE state IN ('pending', 'active') \
             AND settings_seen <> settings_version ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(failed("database.devices.behind.failed"))
    }

    async fn note(&self, audit: &Audit) -> DomainResult<()> {
        const KEY: &str = "database.devices.note.failed";
        let mut tx = self.pool.begin().await.map_err(failed(KEY))?;
        record(&mut tx, std::slice::from_ref(audit), KEY).await?;
        tx.commit().await.map_err(failed(KEY))
    }

    async fn activity(&self, query: ActivityQuery) -> DomainResult<PaginatedResult<Audit>> {
        const KEY: &str = "database.audit-log.list.failed";
        // Device ids survive deletion for administrators. Check existence, never current ownership.
        const FILTER: &str = "WHERE ($1::uuid IS NULL OR (owner_at_write = $1 AND \
             EXISTS (SELECT 1 FROM devices WHERE id = audit_log.device_id))) \
             AND ($2::uuid IS NULL OR device_id = $2) \
             AND ($3::uuid IS NULL OR actor_id = $3) \
             AND (cardinality($4::text[]) = 0 OR action = ANY($4)) \
             AND ($5::timestamptz IS NULL OR created_at >= $5) \
             AND ($6::timestamptz IS NULL OR created_at < $6)";
        let actions: Vec<&str> = query.actions.iter().map(|action| action.id()).collect();
        let rows_sql = format!(
            "SELECT created_at, id, actor_id, device_id, action, details FROM audit_log {FILTER} \
             ORDER BY created_at DESC, id DESC LIMIT $7 OFFSET $8"
        );
        let count_sql = format!("SELECT count(*) FROM audit_log {FILTER}");
        let rows = sqlx::query_as::<_, AuditRow>(sqlx::AssertSqlSafe(rows_sql))
            .bind(query.owner)
            .bind(query.device)
            .bind(query.actor)
            .bind(&actions)
            .bind(query.from.map(ToSqlx::to_sqlx))
            .bind(query.to.map(ToSqlx::to_sqlx))
            .bind(i64::from(query.page.limit))
            .bind(i64::from(query.page.offset))
            .fetch_all(&self.pool);
        let total = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql))
            .bind(query.owner)
            .bind(query.device)
            .bind(query.actor)
            .bind(&actions)
            .bind(query.from.map(ToSqlx::to_sqlx))
            .bind(query.to.map(ToSqlx::to_sqlx))
            .fetch_one(&self.pool);
        let (rows, total) = tokio::try_join!(rows, total).map_err(failed(KEY))?;
        Ok(PaginatedResult {
            items: rows
                .into_iter()
                .map(Audit::try_from)
                .collect::<DomainResult<_>>()?,
            total: u64::try_from(total).unwrap_or_default(),
        })
    }
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    created_at: jiff_sqlx::Timestamp,
    id: Uuid,
    actor_id: Option<Uuid>,
    device_id: Option<Uuid>,
    action: String,
    details: serde_json::Value,
}

impl TryFrom<AuditRow> for Audit {
    type Error = DomainError;

    fn try_from(row: AuditRow) -> DomainResult<Self> {
        Ok(Self {
            id: row.id,
            at: row.created_at.to_jiff(),
            actor: row.actor_id,
            device: row.device_id,
            action: AuditAction::parse(&row.action).ok_or_else(|| invalid("audit-log.action"))?,
            details: row.details,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use headquarter_core::testing::{MemoryAccounts, MemoryHubKeys};
    use headquarter_core::{
        AgentService, BoxError, Caller, CommandRepository, CommandService, CommandState,
        DeviceService, DeviceUpdate, Enroll, Level, NewToken, PaginationOptions, Release,
        ReleaseRepository, SystemClock,
    };
    use headquarter_protocol::{
        Action, Bucket, CommandResult, FieldId, Manifest, Outcome, Rotate, Token, Update,
    };

    use super::*;
    use crate::{DbConfig, Env, create_pool};

    struct Setup {
        pool: DbPool,
        service: DeviceService,
        agent: AgentService,
        repository: SqlxDeviceRepository,
        admin: Caller,
    }

    /// The migrated development or CI database, with a new administrator account.
    async fn setup() -> Result<Setup, BoxError> {
        let pool = create_pool(&DbConfig::parse(&Env::load())?);
        let admin = Caller::Account {
            id: account(&pool).await?,
            level: Level::Administrator,
        };
        let repository = SqlxDeviceRepository::new(pool.clone());
        let devices = Arc::new(SqlxDeviceRepository::new(pool.clone()));
        let keys = Arc::new(MemoryHubKeys::new(KeyHash([3; 32])));
        let service = DeviceService::new(
            devices.clone(),
            Arc::new(MemoryAccounts::default()),
            Arc::new(SystemClock),
            keys.clone(),
        );
        let agent = AgentService::new(
            devices,
            Arc::new(MemoryAccounts::default()),
            Arc::new(SystemClock),
            keys,
            45,
        );
        Ok(Setup {
            pool,
            service,
            agent,
            repository,
            admin,
        })
    }

    /// The device without its settings version: a hub key rotation in a test running beside
    /// this one bumps the settings of every device in the shared database.
    fn steady(device: Option<Device>) -> Option<Device> {
        device.map(|device| Device {
            settings: 0,
            ..device
        })
    }

    /// Inserts an RSAuth account row and returns its id.
    async fn account(pool: &DbPool) -> Result<Uuid, BoxError> {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
             VALUES (now(), now(), $1, $2, $3, 'user')",
        )
        .bind(id)
        .bind(format!("device-test-{id}"))
        .bind(vec![0_u8; 16])
        .execute(pool)
        .await?;
        Ok(id)
    }

    /// A key hash no other test run uses.
    fn key() -> KeyHash {
        let mut key = [0; 32];
        key[..16].copy_from_slice(Uuid::now_v7().as_bytes());
        key[16..].copy_from_slice(Uuid::now_v7().as_bytes());
        KeyHash(key)
    }

    fn enroll(token: &Token, key: KeyHash) -> Enroll {
        Enroll {
            message: headquarter_protocol::Enroll {
                token: token.id,
                secret: token.secret,
                platform: Platform::Linux,
                hostname: "nas".to_owned(),
                agent: "0.1.0".to_owned(),
                supported: [CapabilityId::AgentUpdate].into(),
                policy: DevicePolicy {
                    read_only: false,
                    unavailable: Default::default(),
                    fields: [FieldId::Cpu, FieldId::Containers].into(),
                    capabilities: [CapabilityId::AgentUpdate].into(),
                    ..Default::default()
                },
                sent: 0,
            },
            key,
            address: Some("10.0.0.2".to_owned()),
        }
    }

    impl Setup {
        async fn token(&self, owner: Option<Uuid>, approval: bool) -> Result<Token, BoxError> {
            let input = NewToken {
                name: Some("NAS".to_owned()),
                platform: Some(Platform::Linux),
                owner,
                require_approval: Some(approval),
                ..NewToken::default()
            };
            Ok(self.service.create_token(&self.admin, input).await?.0)
        }

        async fn actions(&self, device: Uuid) -> Result<Vec<String>, BoxError> {
            Ok(sqlx::query_scalar(
                "SELECT action FROM audit_log WHERE device_id = $1 ORDER BY created_at, id",
            )
            .bind(device)
            .fetch_all(&self.pool)
            .await?)
        }
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn concurrent_command_batches_respect_queue_capacity() -> Result<(), BoxError> {
        use headquarter_core::{Command, MAX_WAITING};

        let setup = setup().await?;
        let token = setup.token(None, false).await?;
        let device = setup.service.enroll(enroll(&token, key())).await?;
        let Caller::Account { id: actor, .. } = setup.admin else {
            unreachable!("the fixture creates an administrator");
        };
        let now = Timestamp::now();
        let queued = || Command {
            id: Uuid::now_v7(),
            device: device.id,
            action: Action::AgentUpdate(Update {
                version: "999.0.0".to_owned(),
            }),
            state: CommandState::Queued,
            reason: None,
            requested_by: actor,
            approved_by: None,
            created_at: now,
            approved_at: None,
            sent_at: None,
            finished_at: None,
            expires_at: Some(now + jiff::SignedDuration::from_hours(1)),
        };
        let existing: Vec<_> = (1..MAX_WAITING).map(|_| queued()).collect();
        setup.repository.insert_commands(&existing, &[]).await?;

        let first = [queued()];
        let second = [queued()];
        let (left, right) = tokio::join!(
            setup.repository.insert_commands(&first, &[]),
            setup.repository.insert_commands(&second, &[]),
        );
        let waiting = setup.repository.waiting(device.id).await?.len();
        sqlx::query("DELETE FROM commands WHERE device_id = $1")
            .bind(device.id)
            .execute(&setup.pool)
            .await?;

        let rejected = match (left, right) {
            (Ok(()), Err(error)) | (Err(error), Ok(())) => error,
            other => panic!("expected exactly one accepted command, got {other:?}"),
        };
        assert_eq!(rejected.code(), "TOO_MANY_COMMANDS");
        assert_eq!(waiting, usize::from(MAX_WAITING));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn runs_commands_and_lists_activity() -> Result<(), BoxError> {
        let setup = setup().await?;
        let owner = account(&setup.pool).await?;
        let token = setup.token(Some(owner), false).await?;
        let device = setup.service.enroll(enroll(&token, key())).await?;
        // The owner turns the agent update on and asks to approve each change.
        let shared = Device {
            owner_policy: Policy {
                capabilities: [CapabilityId::AgentUpdate].into(),
                ..device.owner_policy.clone()
            },
            ask: true,
            revision: device.revision + 1,
            ..device.clone()
        };
        assert!(
            setup
                .repository
                .share(&shared, &Forget::default(), &[])
                .await?
        );
        let device = setup.repository.get(device.id).await?.expect("device");
        assert!(device.ask);
        assert_eq!(device.permit(CapabilityId::AgentUpdate), Ok(()));

        let commands = CommandService::new(
            Arc::new(SqlxDeviceRepository::new(setup.pool.clone())),
            Arc::new(MemoryAccounts::default()),
            Arc::new(SystemClock),
        );
        // The release must be on the hub; a version no other test uses.
        let version = format!("0.2.0-test{}", Uuid::now_v7().simple());
        let manifest = Manifest {
            name: "headquarter-agent".to_owned(),
            version: version.clone(),
            artifacts: Vec::new(),
        };
        let release = Release {
            raw: serde_json::to_vec(&manifest)?,
            manifest,
            signature: String::new(),
            files: BTreeSet::new(),
            imported: Timestamp::now(),
        };
        setup.repository.insert_release(&release, &[]).await?;
        let update = Action::AgentUpdate(Update {
            version: version.clone(),
        });
        let waiting = commands
            .send(&setup.admin, &[device.id], update.clone())
            .await?
            .remove(0);
        assert_eq!(waiting.state, CommandState::AwaitingOwner);
        assert_eq!(
            setup.repository.command(waiting.id).await?,
            Some(waiting.clone())
        );
        let caller = Caller::Account {
            id: owner,
            level: Level::User,
        };
        let queued = commands.approve(&caller, waiting.id).await?;
        assert_eq!(queued.state, CommandState::Queued);
        assert_eq!(
            setup.repository.waiting(device.id).await?,
            std::slice::from_ref(&queued)
        );

        // A request whose key the record has moved on from takes no commands.
        let stale = Device {
            key: key(),
            ..device.clone()
        };
        assert!(commands.deliver(&stale, device.settings).await?.is_empty());
        let sent = commands.deliver(&device, device.settings).await?;
        assert_eq!(sent.len(), 1);
        assert!(commands.deliver(&device, device.settings).await?.is_empty());
        let result = CommandResult {
            id: queued.id,
            outcome: Outcome::Failed {
                reason: "disk full".to_owned(),
            },
        };
        assert_eq!(commands.record(&device, vec![result]).await?, 0);
        let failed = setup.repository.command(queued.id).await?.expect("command");
        assert_eq!(
            (failed.state, failed.reason.as_deref(), failed.expires_at),
            (CommandState::Failed, Some("disk full"), None)
        );
        let page = PaginationOptions::default();
        assert_eq!(setup.repository.commands(device.id, page).await?.total, 1);

        // A second change waits; it is overdue a day later.
        let second = commands
            .send(&setup.admin, &[device.id], update)
            .await?
            .remove(0);
        let later = Timestamp::now() + jiff::SignedDuration::from_hours(24 * 2);
        let overdue = setup.repository.overdue(later, 500).await?;
        assert!(overdue.iter().any(|command| command.id == second.id));

        let activity = setup
            .repository
            .activity(ActivityQuery {
                owner: Some(owner),
                actions: vec![AuditAction::CommandApproved, AuditAction::CommandFailed],
                page,
                ..ActivityQuery::default()
            })
            .await?;
        let actions: Vec<_> = activity.items.iter().map(|entry| entry.action).collect();
        assert_eq!(
            actions,
            [AuditAction::CommandFailed, AuditAction::CommandApproved]
        );
        let none = setup
            .repository
            .activity(ActivityQuery {
                owner: Some(account(&setup.pool).await?),
                page,
                ..ActivityQuery::default()
            })
            .await?;
        assert_eq!(none.total, 0);
        setup.repository.delete_release(&version).await?;
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn activity_keeps_the_owner_at_write_across_transfers() -> Result<(), BoxError> {
        let setup = setup().await?;
        let first = account(&setup.pool).await?;
        let second = account(&setup.pool).await?;
        let token = setup.token(Some(first), true).await?;
        let device = setup.service.enroll(enroll(&token, key())).await?.id;
        setup.service.approve(&setup.admin, device).await?;

        // Rows from before the migration have no reliable owner, even for an existing device.
        sqlx::query(
            "INSERT INTO audit_log (created_at, id, device_id, action, details) \
             VALUES (now(), gen_random_uuid(), $1, 'device.renamed', '{}')",
        )
        .bind(device)
        .execute(&setup.pool)
        .await?;
        let hourly = Audit {
            at: Timestamp::now(),
            id: Uuid::now_v7(),
            actor: None,
            device: Some(device),
            action: AuditAction::LogsCapped,
            details: serde_json::json!({"before": "first"}),
        };
        setup.repository.note(&hourly).await?;

        let activity = |owner, page| {
            setup.repository.activity(ActivityQuery {
                owner,
                device: Some(device),
                page,
                ..ActivityQuery::default()
            })
        };
        let page = PaginationOptions::default();
        assert_eq!(activity(Some(first), page).await?.total, 3);

        let transfer = DeviceUpdate {
            owner: Some(second),
            ..DeviceUpdate::default()
        };
        setup.service.update(&setup.admin, device, transfer).await?;
        let replacement = Audit {
            at: Timestamp::now(),
            details: serde_json::json!({"before": "second"}),
            ..hourly
        };
        setup.repository.note(&replacement).await?;

        let old = activity(Some(first), page).await?;
        assert_eq!(old.total, 2);
        assert_eq!(old.items[0].action, AuditAction::DeviceApproved);
        assert_eq!(old.items[1].action, AuditAction::DeviceEnrolled);
        let new = activity(Some(second), page).await?;
        assert_eq!(new.total, 2);
        assert_eq!(new.items[0].details, replacement.details);
        assert_eq!(new.items[1].action, AuditAction::OwnerChanged);
        let next = activity(
            Some(second),
            PaginationOptions {
                limit: 1,
                offset: 1,
            },
        )
        .await?;
        assert_eq!(next.total, 2);
        assert_eq!(next.items, new.items[1..]);
        let all = activity(None, page).await?;
        assert_eq!(all.total, 5);
        assert!(
            all.items
                .iter()
                .any(|entry| entry.action == AuditAction::DeviceRenamed)
        );

        sqlx::query("DELETE FROM auth.users WHERE id = $1")
            .bind(first)
            .execute(&setup.pool)
            .await?;
        assert_eq!(activity(Some(first), page).await?.total, 0);
        assert_eq!(activity(Some(second), page).await?.total, 2);

        setup.service.revoke(&setup.admin, device).await?;
        setup.service.delete(&setup.admin, device).await?;
        assert_eq!(activity(Some(second), page).await?.total, 0);
        assert_eq!(activity(None, page).await?.total, 7);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn enrolls_and_administers_a_device() -> Result<(), BoxError> {
        let setup = setup().await?;
        let owner = account(&setup.pool).await?;
        let token = setup.token(Some(owner), true).await?;
        let stored = setup.repository.token(token.id).await?.expect("stored");
        assert_eq!((stored.owner, stored.used_at), (owner, None));
        assert!(
            setup
                .repository
                .open_tokens(Timestamp::now())
                .await?
                .contains(&stored)
        );

        let key = key();
        let pending = setup.service.enroll(enroll(&token, key)).await?;
        assert_eq!(
            steady(setup.repository.get(pending.id).await?),
            steady(Some(pending.clone()))
        );
        let again = setup.service.enroll(enroll(&token, self::key())).await;
        assert_eq!(again.expect_err("used").code(), "TOKEN_USED");

        let user = Caller::Account {
            id: owner,
            level: Level::User,
        };
        let page = PaginationOptions::default();
        let mine = setup.service.list(&user, false, page).await?;
        assert_eq!((mine.total, mine.items[0].id), (1, pending.id));

        let active = setup.service.approve(&setup.admin, pending.id).await?;
        let other = account(&setup.pool).await?;
        let changes = DeviceUpdate {
            name: Some("Storage".to_owned()),
            owner: Some(other),
            read_only: None,
        };
        let updated = setup
            .service
            .update(&setup.admin, active.id, changes)
            .await?;
        assert_eq!(
            steady(setup.repository.get(active.id).await?),
            steady(Some(updated.clone()))
        );
        assert_eq!(setup.service.list(&user, false, page).await?.total, 0);

        let unknown = DeviceUpdate {
            name: None,
            owner: Some(Uuid::now_v7()),
            read_only: None,
        };
        let error = setup.service.update(&setup.admin, active.id, unknown).await;
        assert!(matches!(
            error.expect_err("no such account"),
            DomainError::Validation { field: Some(field), .. } if field == "ownerId"
        ));

        setup.service.revoke(&setup.admin, active.id).await?;
        setup.service.delete(&setup.admin, active.id).await?;
        assert_eq!(setup.repository.get(active.id).await?, None);
        let token = setup.token(None, true).await?;
        let error = setup.service.enroll(enroll(&token, key)).await;
        assert_eq!(error.expect_err("retired").code(), "KEY_KNOWN");
        // The failed enrollment rolled back: the token still works.
        setup.service.enroll(enroll(&token, self::key())).await?;

        assert_eq!(
            setup.actions(active.id).await?,
            [
                "device.enrolled",
                "device.approved",
                "device.renamed",
                "device.owner-changed",
                "device.revoked",
                "device.deleted",
            ]
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn a_token_enrolls_once_under_concurrency() -> Result<(), BoxError> {
        let setup = setup().await?;
        let token = setup.token(None, false).await?;
        let (first, second) = tokio::join!(
            setup.service.enroll(enroll(&token, key())),
            setup.service.enroll(enroll(&token, key())),
        );
        let codes: Vec<_> = [first, second]
            .iter()
            .map(|result| {
                result
                    .as_ref()
                    .map_or_else(|e| e.code().to_owned(), |_| "ok".to_owned())
            })
            .collect();
        assert!(
            codes == ["ok", "TOKEN_USED"] || codes == ["TOKEN_USED", "ok"],
            "{codes:?}"
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn a_stale_write_is_refused() -> Result<(), BoxError> {
        let setup = setup().await?;
        let token = setup.token(None, true).await?;
        let pending = setup.service.enroll(enroll(&token, key())).await?;
        let next = Device {
            revision: pending.revision + 1,
            updated_at: Timestamp::now(),
            ..pending
        };
        let renamed = Device {
            name: "First".to_owned(),
            ..next.clone()
        };
        let other = Device {
            name: "Second".to_owned(),
            ..next
        };
        assert!(setup.repository.update(&renamed, &[]).await?);
        assert!(!setup.repository.update(&other, &[]).await?);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn a_phone_keeps_its_background_limits() -> Result<(), BoxError> {
        let setup = setup().await?;
        let input = NewToken {
            name: Some("Phone".to_owned()),
            platform: Some(Platform::Android),
            require_approval: Some(false),
            ..NewToken::default()
        };
        let token = setup.service.create_token(&setup.admin, input).await?.0;
        let mut message = enroll(&token, key());
        message.message.platform = Platform::Android;
        message.message.policy.fields = [FieldId::Lock, FieldId::Battery].into();
        let phone = setup.service.enroll(message).await?;
        assert_eq!(phone.platform, Platform::Android);
        let limited = Device {
            background: Some(Background {
                bucket: Bucket::Restricted,
                exempt: false,
            }),
            revision: phone.revision + 1,
            ..phone
        };
        assert!(setup.repository.update(&limited, &[]).await?);
        let stored = setup.repository.get(limited.id).await?.expect("stored");
        assert_eq!(stored.background, limited.background);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn a_replacement_keeps_the_record_and_retires_the_old_key() -> Result<(), BoxError> {
        let setup = setup().await?;
        let token = setup.token(None, false).await?;
        let old = key();
        let original = setup.service.enroll(enroll(&token, old)).await?;
        setup.service.rotate_key(&setup.admin, original.id).await?;
        let announced = key();
        let device = setup.agent.authenticate(old, None, None).await?;
        let rotate = Rotate {
            key: announced,
            sent: 0,
        };
        setup.agent.rotate(device.expect("device"), rotate).await?;
        setup.service.revoke(&setup.admin, original.id).await?;
        let input = NewToken {
            replaces: Some(original.id),
            ..NewToken::default()
        };
        let (token, _) = setup.service.create_token(&setup.admin, input).await?;
        let new = key();
        let pending = setup.service.enroll(enroll(&token, new)).await?;
        let replaced = setup.service.approve(&setup.admin, pending.id).await?;
        assert_eq!((replaced.id, replaced.key), (original.id, new));
        let stored = setup.repository.get(original.id).await?.expect("device");
        assert!(stored.settings > original.settings);
        assert_eq!(stored.settings_seen, 0);
        assert_eq!(stored.next_key, None);
        assert_eq!(steady(Some(stored)), steady(Some(replaced)));
        assert_eq!(setup.repository.get(pending.id).await?, None);

        for retired in [old, announced] {
            assert_eq!(setup.agent.authenticate(retired, None, None).await?, None);
            let token = setup.token(None, true).await?;
            let error = setup.service.enroll(enroll(&token, retired)).await;
            assert_eq!(error.expect_err("retired").code(), "KEY_KNOWN");
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn a_deleted_owner_leaves_the_device_without_one() -> Result<(), BoxError> {
        let setup = setup().await?;
        let owner = account(&setup.pool).await?;
        let token = setup.token(Some(owner), false).await?;
        let device = setup.service.enroll(enroll(&token, key())).await?;
        // The token is consumed; deleting the account removes it with the device's owner.
        sqlx::query("DELETE FROM auth.users WHERE id = $1")
            .bind(owner)
            .execute(&setup.pool)
            .await?;
        let stored = setup.repository.get(device.id).await?.expect("kept");
        assert_eq!(stored.owner, None);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn firewall_grants_are_revisioned_and_clear_after_transfer_or_replacement()
    -> Result<(), BoxError> {
        use headquarter_core::{FirewallReadGrantInput, FirewallReadScope};

        let setup = setup().await?;
        let owner_id = account(&setup.pool).await?;
        let next_id = account(&setup.pool).await?;
        let grantee = account(&setup.pool).await?;
        let owner = Caller::Account {
            id: owner_id,
            level: Level::User,
        };
        let next_owner = Caller::Account {
            id: next_id,
            level: Level::User,
        };
        let token = setup.token(Some(owner_id), false).await?;
        let device = setup.service.enroll(enroll(&token, key())).await?;
        let grant = FirewallReadGrantInput {
            grantee,
            scope: FirewallReadScope {
                policy: true,
                activity: true,
                destinations: true,
                policy_destinations: true,
                management: false,
            },
            expires_at: None,
        };
        let revision = setup
            .service
            .set_firewall_read_grant(&owner, device.id, 0, grant)
            .await?;
        assert!(revision > 0);
        let revoked = setup
            .service
            .revoke_firewall_read_grant(&owner, device.id, revision, grantee)
            .await?;
        assert!(revoked > revision);
        let stale = setup
            .service
            .set_firewall_read_grant(&owner, device.id, revision, grant)
            .await;
        assert_eq!(
            stale.expect_err("stale grant").code(),
            "FIREWALL_GRANTS_CHANGED"
        );
        let issued = setup
            .service
            .set_firewall_read_grant(&owner, device.id, revoked, grant)
            .await?;
        assert!(issued > revoked);
        assert_eq!(
            setup
                .actions(device.id)
                .await?
                .iter()
                .filter(|action| *action == "firewall.read-granted")
                .count(),
            2
        );

        setup
            .service
            .update(
                &setup.admin,
                device.id,
                DeviceUpdate {
                    owner: Some(next_id),
                    ..DeviceUpdate::default()
                },
            )
            .await?;
        assert!(
            setup
                .service
                .firewall_read_grants(&owner, device.id)
                .await
                .is_err()
        );
        let transferred = setup
            .service
            .firewall_read_grants(&next_owner, device.id)
            .await?;
        assert!(transferred.entries.is_empty() && transferred.revision > issued);
        let stale = setup
            .repository
            .change_firewall_read_grant(
                &device,
                transferred.revision,
                FirewallGrantChange::Revoke(grantee),
                &Audit {
                    id: Uuid::now_v7(),
                    at: Timestamp::now(),
                    actor: Some(owner_id),
                    device: Some(device.id),
                    action: AuditAction::FirewallReadRevoked,
                    details: serde_json::Value::Null,
                },
            )
            .await?;
        assert!(stale.is_none());
        let renewed = setup
            .service
            .set_firewall_read_grant(&next_owner, device.id, transferred.revision, grant)
            .await?;
        let (replacement, _) = setup
            .service
            .create_token(
                &setup.admin,
                NewToken {
                    replaces: Some(device.id),
                    ..NewToken::default()
                },
            )
            .await?;
        let pending = setup.service.enroll(enroll(&replacement, key())).await?;
        let replaced = setup.service.approve(&setup.admin, pending.id).await?;
        assert_eq!(replaced.id, device.id);
        let final_grants = setup
            .service
            .firewall_read_grants(&next_owner, device.id)
            .await?;
        assert!(final_grants.entries.is_empty() && final_grants.revision > renewed);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn firewall_grants_follow_account_cascades_and_device_revocation() -> Result<(), BoxError>
    {
        use headquarter_core::{FirewallReadGrantInput, FirewallReadScope};

        let setup = setup().await?;
        let owner_id = account(&setup.pool).await?;
        let deleted = account(&setup.pool).await?;
        let other = account(&setup.pool).await?;
        let owner = Caller::Account {
            id: owner_id,
            level: Level::Manager,
        };
        let token = setup.token(Some(owner_id), false).await?;
        let device = setup.service.enroll(enroll(&token, key())).await?;
        let grant = |grantee| FirewallReadGrantInput {
            grantee,
            scope: FirewallReadScope {
                policy: false,
                activity: false,
                destinations: false,
                policy_destinations: false,
                management: true,
            },
            expires_at: None,
        };
        let first = setup
            .service
            .set_firewall_read_grant(&owner, device.id, 0, grant(deleted))
            .await?;
        let second = setup
            .service
            .set_firewall_read_grant(&owner, device.id, first, grant(other))
            .await?;
        sqlx::query("DELETE FROM auth.users WHERE id = $1")
            .bind(deleted)
            .execute(&setup.pool)
            .await?;
        let remaining = setup
            .service
            .firewall_read_grants(&owner, device.id)
            .await?;
        assert!(remaining.revision > second);
        assert_eq!(remaining.entries[0].scope, grant(other).scope);
        assert_eq!(
            remaining
                .entries
                .iter()
                .map(|grant| grant.grantee)
                .collect::<Vec<_>>(),
            [other]
        );

        setup.service.revoke(&setup.admin, device.id).await?;
        let revoked = setup
            .service
            .firewall_read_grants(&owner, device.id)
            .await?;
        assert!(revoked.entries.is_empty() && revoked.revision > remaining.revision);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn agent_requests_and_key_rotation() -> Result<(), BoxError> {
        let setup = setup().await?;
        let token = setup.token(None, false).await?;
        let old = key();
        let device = setup.service.enroll(enroll(&token, old)).await?;
        let stored = setup.repository.get(device.id).await?.expect("stored");
        assert_eq!(stored, device);
        assert_eq!(
            stored.device_policy.fields,
            [FieldId::Cpu, FieldId::Containers].into()
        );

        let seen = setup
            .agent
            .authenticate(old, Some("10.0.0.9".to_owned()), Some(1))
            .await?
            .expect("known");
        let stored = setup.repository.get(device.id).await?.expect("stored");
        assert_eq!(stored.address.as_deref(), Some("10.0.0.9"));
        assert_eq!(
            (stored.settings_seen, stored.revision),
            (1, device.revision)
        );
        assert!(!setup.repository.behind().await?.contains(&device.id));

        let requested = setup.service.rotate_key(&setup.admin, seen.id).await?;
        let new = key();
        setup
            .agent
            .rotate(requested.clone(), Rotate { key: new, sent: 0 })
            .await?;
        let announced = setup.repository.by_key(new).await?.expect("by next key");
        assert_eq!(announced.next_key, Some(new));
        // A full-row write keeps the settings versions the requests stored.
        assert_eq!(announced.settings_seen, 1);
        let switched = setup
            .agent
            .authenticate(new, None, None)
            .await?
            .expect("new key");
        assert_eq!((switched.key, switched.next_key), (new, None));
        assert_eq!(setup.repository.by_key(old).await?, None);
        let token = setup.token(None, true).await?;
        let error = setup.service.enroll(enroll(&token, old)).await;
        assert_eq!(error.expect_err("retired").code(), "KEY_KNOWN");

        setup.service.start_hub_rotation(&setup.admin).await?;
        let bumped = setup.repository.get(device.id).await?.expect("stored");
        assert_eq!(bumped.settings, device.settings + 1);
        assert!(setup.repository.behind().await?.contains(&device.id));
        setup.service.cancel_hub_rotation(&setup.admin).await?;

        assert_eq!(
            setup.actions(device.id).await?,
            [
                "device.enrolled",
                "device.key-rotation-requested",
                "device.key-announced",
                "device.key-rotated",
            ]
        );
        Ok(())
    }
}
