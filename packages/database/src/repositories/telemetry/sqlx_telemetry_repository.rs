//! `TelemetryRepository` on Postgres (`telemetry_latest`, `telemetry_samples` in day partitions,
//! `telemetry_hourly`), following ADR-011.

use std::collections::BTreeMap;

use async_trait::async_trait;
use headquarter_core::{
    Bucket, Device, DomainError, DomainResult, INSTANCES, Point, Reading, Series, Stored,
    TelemetryRepository,
};
use headquarter_protocol::{FieldId, Value};
use jiff::{Timestamp, ToSpan, civil::Date};
use jiff_sqlx::ToSqlx;
use sqlx::types::Json;
use uuid::Uuid;

use crate::repositories::devices::invalid;
use crate::types::DbPool;

/// Day partitions of `telemetry_samples` are named with this prefix and the day as `YYYYMMDD`.
const PARTITION: &str = "telemetry_samples_";

/// One point per instance per minute, including both ends of a 24-hour chart.
const MAX_RAW_POINTS: usize = INSTANCES * (24 * 60 + 1);

pub struct SqlxTelemetryRepository {
    pool: DbPool,
}

impl SqlxTelemetryRepository {
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }
}

#[derive(sqlx::FromRow)]
struct ReadingRow {
    sampled_at: jiff_sqlx::Timestamp,
    received_at: jiff_sqlx::Timestamp,
    field: String,
    value: Json<Value>,
}

#[derive(sqlx::FromRow)]
struct LatestRow {
    device_id: Uuid,
    sampled_at: jiff_sqlx::Timestamp,
    received_at: jiff_sqlx::Timestamp,
    value: Json<Value>,
}

#[derive(sqlx::FromRow)]
struct BucketRow {
    start: jiff_sqlx::Timestamp,
    minimum: f64,
    maximum: f64,
    average: f64,
    instance: String,
}

impl SqlxTelemetryRepository {
    /// The rollups of one device's hours that received samples since `since`.
    async fn roll_up_device(&self, since: Timestamp, device: Uuid) -> DomainResult<u64> {
        const KEY: &str = "database.telemetry.roll-up.failed";
        let mut tx = self.pool.begin().await.map_err(failed(KEY))?;
        // Holds off a sharing change until the rollups are written, and waits for one under way,
        // so that the history of a field just switched off is not written back.
        sqlx::query("SELECT 1 FROM devices WHERE id = $1 FOR SHARE")
            .bind(device)
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        let result = sqlx::query(
            "WITH touched AS ( \
               SELECT DISTINCT device_id, field, instance, \
                 date_trunc('hour', sampled_at, 'UTC') AS hour \
               FROM telemetry_samples WHERE received_at >= $1 AND device_id = $2) \
             INSERT INTO telemetry_hourly \
               (hour, minimum, maximum, average, samples, device_id, field, instance) \
             SELECT touched.hour, min(s.value), max(s.value), avg(s.value), count(*), \
               s.device_id, s.field, s.instance \
             FROM touched JOIN telemetry_samples s \
               ON s.device_id = touched.device_id AND s.field = touched.field \
               AND s.instance = touched.instance \
               AND s.sampled_at >= touched.hour \
               AND s.sampled_at < touched.hour + INTERVAL '1 hour' \
             GROUP BY touched.hour, s.device_id, s.field, s.instance \
             ON CONFLICT (device_id, field, instance, hour) DO UPDATE SET \
               minimum = EXCLUDED.minimum, maximum = EXCLUDED.maximum, \
               average = EXCLUDED.average, samples = EXCLUDED.samples",
        )
        .bind(since.to_sqlx())
        .bind(device)
        .execute(&mut *tx)
        .await
        .map_err(failed(KEY))?;
        tx.commit().await.map_err(failed(KEY))?;
        Ok(result.rows_affected())
    }
}

#[async_trait]
impl TelemetryRepository for SqlxTelemetryRepository {
    async fn store(
        &self,
        device: &Device,
        readings: &[Reading],
        points: &[Point],
    ) -> DomainResult<Stored> {
        const KEY: &str = "database.telemetry.store.failed";
        let mut tx = self.pool.begin().await.map_err(failed(KEY))?;
        // Holds off a sharing change until this report is stored, so a field turned off is never
        // stored after its data was deleted, and other reports of the device, so that two cannot
        // both fill the same hour.
        let revision: Option<i32> =
            sqlx::query_scalar("SELECT revision FROM devices WHERE id = $1 FOR NO KEY UPDATE")
                .bind(device.id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(failed(KEY))?;
        if revision != Some(device.revision) {
            return Ok(Stored::Changed);
        }
        if !readings.is_empty() {
            sqlx::query(
                "INSERT INTO telemetry_latest (sampled_at, received_at, device_id, field, value) \
                 SELECT sampled_at, received_at, $1, field, value \
                 FROM unnest($2::timestamptz[], $3::timestamptz[], $4::text[], $5::jsonb[]) \
                   AS reading (sampled_at, received_at, field, value) \
                 ON CONFLICT (device_id, field) DO UPDATE SET sampled_at = EXCLUDED.sampled_at, \
                   received_at = EXCLUDED.received_at, value = EXCLUDED.value \
                 WHERE telemetry_latest.sampled_at <= EXCLUDED.sampled_at",
            )
            .bind(device.id)
            .bind(
                readings
                    .iter()
                    .map(|r| r.sampled_at.to_sqlx())
                    .collect::<Vec<_>>(),
            )
            .bind(
                readings
                    .iter()
                    .map(|r| r.received_at.to_sqlx())
                    .collect::<Vec<_>>(),
            )
            .bind(readings.iter().map(|r| r.field.id()).collect::<Vec<_>>())
            .bind(
                readings
                    .iter()
                    .map(|r| Json(r.value.clone()))
                    .collect::<Vec<_>>(),
            )
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        }
        if !points.is_empty() {
            let received = readings
                .first()
                .map_or_else(Timestamp::now, |r| r.received_at);
            sqlx::query(
                // Instances already stored in an hour stay; new ones fill up to the limit.
                "WITH point AS ( \
                   SELECT sampled_at, value, field, instance, \
                     date_trunc('hour', sampled_at, 'UTC') AS hour \
                   FROM unnest($3::timestamptz[], $4::float8[], $5::text[], $6::text[]) \
                     AS given (sampled_at, value, field, instance)), \
                 fresh AS ( \
                   SELECT field, hour, instance, \
                     row_number() OVER (PARTITION BY field, hour ORDER BY instance) AS place \
                   FROM (SELECT DISTINCT field, hour, instance FROM point WHERE NOT EXISTS ( \
                     SELECT 1 FROM telemetry_instances i WHERE i.device_id = $1 \
                       AND i.field = point.field AND i.hour = point.hour \
                       AND i.instance = point.instance)) AS new), \
                 added AS ( \
                   INSERT INTO telemetry_instances (hour, device_id, field, instance) \
                   SELECT hour, $1, field, instance FROM fresh WHERE place <= $7 - ( \
                     SELECT count(*) FROM telemetry_instances i WHERE i.device_id = $1 \
                       AND i.field = fresh.field AND i.hour = fresh.hour) \
                   ON CONFLICT DO NOTHING \
                   RETURNING field, hour, instance), \
                 allowed AS ( \
                   SELECT field, hour, instance FROM added \
                   UNION \
                   SELECT i.field, i.hour, i.instance FROM telemetry_instances i \
                   JOIN (SELECT DISTINCT field, hour FROM point) AS touched USING (field, hour) \
                   WHERE i.device_id = $1) \
                 INSERT INTO telemetry_samples \
                   (sampled_at, received_at, value, device_id, field, instance) \
                 SELECT sampled_at, $2, value, $1, field, instance \
                 FROM point JOIN allowed USING (field, hour, instance) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(device.id)
            .bind(received.to_sqlx())
            .bind(points.iter().map(|p| p.time.to_sqlx()).collect::<Vec<_>>())
            .bind(points.iter().map(|p| p.value).collect::<Vec<_>>())
            .bind(points.iter().map(|p| p.field.id()).collect::<Vec<_>>())
            .bind(
                points
                    .iter()
                    .map(|p| p.instance.as_str())
                    .collect::<Vec<_>>(),
            )
            .bind(i64::try_from(INSTANCES).unwrap_or(i64::MAX))
            .execute(&mut *tx)
            .await
            .map_err(failed(KEY))?;
        }
        tx.commit().await.map_err(failed(KEY))?;
        Ok(Stored::Stored)
    }

    async fn readings(&self, device: Uuid) -> DomainResult<Vec<Reading>> {
        const KEY: &str = "database.telemetry.readings.failed";
        let rows: Vec<ReadingRow> = sqlx::query_as(
            "SELECT sampled_at, received_at, field, value FROM telemetry_latest \
             WHERE device_id = $1",
        )
        .bind(device)
        .fetch_all(&self.pool)
        .await
        .map_err(failed(KEY))?;
        rows.into_iter()
            .map(|row| {
                Ok(Reading {
                    field: FieldId::parse(&row.field)
                        .ok_or_else(|| invalid("telemetry_latest.field"))?,
                    value: row.value.0,
                    sampled_at: row.sampled_at.to_jiff(),
                    received_at: row.received_at.to_jiff(),
                })
            })
            .collect()
    }

    async fn latest(&self, field: FieldId) -> DomainResult<Vec<(Uuid, Reading)>> {
        const KEY: &str = "database.telemetry.latest.failed";
        let rows: Vec<LatestRow> = sqlx::query_as(
            "SELECT device_id, sampled_at, received_at, value FROM telemetry_latest \
             WHERE field = $1",
        )
        .bind(field.id())
        .fetch_all(&self.pool)
        .await
        .map_err(failed(KEY))?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row.device_id,
                    Reading {
                        field,
                        value: row.value.0,
                        sampled_at: row.sampled_at.to_jiff(),
                        received_at: row.received_at.to_jiff(),
                    },
                )
            })
            .collect())
    }

    async fn raw(
        &self,
        device: Uuid,
        field: FieldId,
        from: Timestamp,
    ) -> DomainResult<Vec<Series>> {
        let rows: Vec<BucketRow> = sqlx::query_as(
            "SELECT sampled_at AS start, value AS minimum, value AS maximum, value AS average, \
             instance FROM telemetry_samples \
             WHERE device_id = $1 AND field = $2 AND sampled_at >= $3 \
             ORDER BY sampled_at DESC, instance LIMIT $4",
        )
        .bind(device)
        .bind(field.id())
        .bind(from.to_sqlx())
        .bind(i64::try_from(MAX_RAW_POINTS).expect("one day of minute samples fits in i64"))
        .fetch_all(&self.pool)
        .await
        .map_err(failed("database.telemetry.raw.failed"))?;
        // Keep the newest points across all instances, then group them oldest first.
        Ok(series(rows.into_iter().rev()))
    }

    async fn rollups(
        &self,
        device: Uuid,
        field: FieldId,
        from: Timestamp,
        hours: u32,
    ) -> DomainResult<Vec<Series>> {
        let rows: Vec<BucketRow> = sqlx::query_as(
            "SELECT date_bin(make_interval(hours => $4), hour, \
               TIMESTAMPTZ '1970-01-01 00:00:00+00') AS start, \
             min(minimum) AS minimum, max(maximum) AS maximum, \
             sum(average * samples) / sum(samples) AS average, instance \
             FROM telemetry_hourly WHERE device_id = $1 AND field = $2 AND hour >= $3 \
             GROUP BY instance, start ORDER BY instance, start",
        )
        .bind(device)
        .bind(field.id())
        .bind(from.to_sqlx())
        .bind(i32::try_from(hours).unwrap_or(i32::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(failed("database.telemetry.rollups.failed"))?;
        Ok(series(rows))
    }

    async fn prepare(&self, from: Date, to: Date) -> DomainResult<()> {
        const KEY: &str = "database.telemetry.partitions.create.failed";
        let mut day = from;
        while day <= to {
            let next = day + 1.days();
            let name = format!("{PARTITION}{}", day.strftime("%Y%m%d"));
            // Most calls find the partition: skip the DDL and its locks.
            let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
                .bind(&name)
                .fetch_one(&self.pool)
                .await
                .map_err(failed(KEY))?;
            if !exists {
                // A new partition adds a foreign key to `devices`, which locks it. Taking that
                // lock first keeps a concurrent device delete (whose cascade locks the
                // partitions) from deadlocking with it. The name and bounds come from dates,
                // never from input.
                let sql = format!(
                    "CREATE TABLE IF NOT EXISTS {name} PARTITION OF telemetry_samples \
                     FOR VALUES FROM ('{} 00:00:00+00') TO ('{} 00:00:00+00')",
                    day.strftime("%Y-%m-%d"),
                    next.strftime("%Y-%m-%d"),
                );
                let mut transaction = self.pool.begin().await.map_err(failed(KEY))?;
                sqlx::query("LOCK TABLE devices IN SHARE ROW EXCLUSIVE MODE")
                    .execute(&mut *transaction)
                    .await
                    .map_err(failed(KEY))?;
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(&mut *transaction)
                    .await
                    .map_err(failed(KEY))?;
                transaction.commit().await.map_err(failed(KEY))?;
            }
            day = next;
        }
        Ok(())
    }

    async fn drop_before(&self, day: Date) -> DomainResult<u64> {
        const KEY: &str = "database.telemetry.partitions.drop.failed";
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT child.relname::text FROM pg_inherits \
             JOIN pg_class parent ON parent.oid = pg_inherits.inhparent \
             JOIN pg_class child ON child.oid = pg_inherits.inhrelid \
             WHERE parent.relname = 'telemetry_samples'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(failed(KEY))?;
        let mut dropped = 0;
        for name in names {
            let Some(partition) = name
                .strip_prefix(PARTITION)
                .and_then(|suffix| Date::strptime("%Y%m%d", suffix).ok())
            else {
                continue;
            };
            if partition < day {
                let sql = format!(
                    "DROP TABLE IF EXISTS {PARTITION}{}",
                    partition.strftime("%Y%m%d")
                );
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(&self.pool)
                    .await
                    .map_err(failed(KEY))?;
                dropped += 1;
            }
        }
        let midnight = day
            .to_zoned(jiff::tz::TimeZone::UTC)
            .map_err(|error| DomainError::internal(KEY, error))?;
        sqlx::query("DELETE FROM telemetry_instances WHERE hour < $1")
            .bind(midnight.timestamp().to_sqlx())
            .execute(&self.pool)
            .await
            .map_err(failed(KEY))?;
        Ok(dropped)
    }

    async fn roll_up(&self, since: Timestamp) -> DomainResult<u64> {
        let devices: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT device_id FROM telemetry_samples WHERE received_at >= $1",
        )
        .bind(since.to_sqlx())
        .fetch_all(&self.pool)
        .await
        .map_err(failed("database.telemetry.roll-up.failed"))?;
        // Each device on its own: a failure for one leaves the history of the others current.
        let mut written = 0;
        let mut outcome = Ok(());
        for device in devices {
            match self.roll_up_device(since, device).await {
                Ok(rows) => written += rows,
                Err(error) => outcome = Err(error),
            }
        }
        outcome.map(|()| written)
    }

    async fn expire(&self, now: Timestamp) -> DomainResult<u64> {
        let result = sqlx::query(
            "DELETE FROM telemetry_hourly AS rollup USING devices \
             WHERE rollup.device_id = devices.id \
             AND rollup.hour < $1 - make_interval(days => \
               COALESCE((devices.field_history ->> rollup.field)::integer, 0))",
        )
        .bind(now.to_sqlx())
        .execute(&self.pool)
        .await
        .map_err(failed("database.telemetry.expire.failed"))?;
        Ok(result.rows_affected())
    }
}

/// Rows in chronological order within each instance, as one series per instance.
fn series(rows: impl IntoIterator<Item = BucketRow>) -> Vec<Series> {
    let mut grouped: BTreeMap<String, Vec<Bucket>> = BTreeMap::new();
    for row in rows {
        grouped.entry(row.instance).or_default().push(Bucket {
            start: row.start.to_jiff(),
            minimum: row.minimum,
            maximum: row.maximum,
            average: row.average,
        });
    }
    grouped
        .into_iter()
        .map(|(instance, points)| Series { instance, points })
        .collect()
}

fn failed(key: &'static str) -> impl Fn(sqlx::Error) -> DomainError {
    move |error| DomainError::internal(key, error)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use headquarter_core::testing::{MemoryAccounts, MemoryHubKeys};
    use headquarter_core::{
        BoxError, Caller, DeviceService, Enroll, FieldChange, History, Level, NewToken, Range,
        SharingUpdate, SystemClock, TelemetryService,
    };
    use headquarter_protocol::{DevicePolicy, KeyHash, Platform, Sample};
    use jiff::SignedDuration;

    use super::*;
    use crate::repositories::SqlxDeviceRepository;
    use crate::{DbConfig, Env, create_pool};

    struct Setup {
        pool: DbPool,
        telemetry: TelemetryService,
        owner: Caller,
        device: Device,
    }

    /// The migrated development or CI database with a new owner and an active Linux device.
    async fn setup() -> Result<Setup, BoxError> {
        let pool = create_pool(&DbConfig::parse(&Env::load())?);
        let devices = Arc::new(SqlxDeviceRepository::new(pool.clone()));
        let keys = Arc::new(MemoryHubKeys::new(KeyHash([3; 32])));
        let service = DeviceService::new(
            devices.clone(),
            Arc::new(MemoryAccounts::default()),
            Arc::new(SystemClock),
            keys,
        );
        let telemetry = TelemetryService::new(
            devices,
            Arc::new(SqlxTelemetryRepository::new(pool.clone())),
            Arc::new(SystemClock),
            45,
        );
        let owner = account(&pool).await?;
        let admin = Caller::Account {
            id: owner,
            level: Level::Administrator,
        };
        let (token, _) = service
            .create_token(
                &admin,
                NewToken {
                    name: Some("NAS".to_owned()),
                    platform: Some(Platform::Linux),
                    require_approval: Some(false),
                    ..NewToken::default()
                },
            )
            .await?;
        let mut key = [0; 32];
        key[..16].copy_from_slice(Uuid::now_v7().as_bytes());
        key[16..].copy_from_slice(Uuid::now_v7().as_bytes());
        let device = service
            .enroll(Enroll {
                message: headquarter_protocol::Enroll {
                    token: token.id,
                    secret: token.secret,
                    platform: Platform::Linux,
                    hostname: "nas".to_owned(),
                    agent: "0.1.0".to_owned(),
                    supported: BTreeSet::new(),
                    policy: DevicePolicy {
                        read_only: false,
                        unavailable: Default::default(),
                        fields: [FieldId::Cpu, FieldId::Disk, FieldId::Dns].into(),
                        capabilities: BTreeSet::new(),
                        ..Default::default()
                    },
                    sent: 0,
                },
                key: KeyHash(key),
                address: None,
            })
            .await?;
        telemetry.prepare().await?;
        Ok(Setup {
            pool,
            telemetry,
            owner: admin,
            device,
        })
    }

    async fn account(pool: &DbPool) -> Result<Uuid, BoxError> {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
             VALUES (now(), now(), $1, $2, $3, 'administrator')",
        )
        .bind(id)
        .bind(format!("telemetry-test-{id}"))
        .bind(vec![0_u8; 16])
        .execute(pool)
        .await?;
        Ok(id)
    }

    fn millis(time: Timestamp) -> u64 {
        u64::try_from(time.as_millisecond()).expect("positive")
    }

    fn sample(time: Timestamp, cpu: f64) -> Sample {
        Sample {
            time: millis(time),
            values: BTreeMap::from([
                (FieldId::Cpu, Value::Number(cpu)),
                (
                    FieldId::Disk,
                    Value::Gauges(BTreeMap::from([("/".to_owned(), 50.0)])),
                ),
                (FieldId::Dns, Value::List(vec!["10.0.0.1".to_owned()])),
            ]),
        }
    }

    async fn count(pool: &DbPool, table: &str, device: Uuid) -> Result<i64, BoxError> {
        let sql = format!("SELECT count(*) FROM {table} WHERE device_id = $1");
        Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(device)
            .fetch_one(pool)
            .await?)
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn raw_history_keeps_the_newest_day_for_every_instance() -> Result<(), BoxError> {
        // Keep the oversized fixture local to this connection, outside the rollup jobs.
        let mut config = DbConfig::parse(&Env::load())?;
        config.pool_max = 1;
        let pool = create_pool(&config);
        let device = Uuid::now_v7();
        sqlx::query(
            "CREATE TEMP TABLE telemetry_samples AS \
             SELECT $1::uuid AS device_id, $2::text AS field, mount::text AS instance, \
               TIMESTAMPTZ 'epoch' + n * INTERVAL '1 minute' AS sampled_at, n::float8 AS value \
             FROM generate_series(0, 1441) n CROSS JOIN generate_series(1, $3::int) mount",
        )
        .bind(device)
        .bind(FieldId::Disk.id())
        .bind(i32::try_from(INSTANCES)?)
        .execute(&pool)
        .await?;

        let raw = SqlxTelemetryRepository::new(pool)
            .raw(device, FieldId::Disk, Timestamp::UNIX_EPOCH)
            .await?;
        assert_eq!(raw.len(), INSTANCES);
        for series in raw {
            assert_eq!(series.points.len(), 1441);
            for (minute, point) in (1..=1441).zip(series.points) {
                assert_eq!(
                    point.start,
                    Timestamp::UNIX_EPOCH + SignedDuration::from_mins(minute)
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn a_field_has_a_few_instances_each_hour() -> Result<(), BoxError> {
        let setup = setup().await?;
        let id = setup.device.id;
        let now = Timestamp::now();
        // Every report names new mounts.
        for report in 0..3 {
            let mounts = (0..INSTANCES)
                .map(|n| (format!("/mnt/{report}/{n}"), 1.0))
                .collect();
            let sample = Sample {
                time: millis(now - SignedDuration::from_mins(10)),
                values: BTreeMap::from([(FieldId::Disk, Value::Gauges(mounts))]),
            };
            setup
                .telemetry
                .ingest(setup.device.clone(), vec![sample], millis(now))
                .await?;
        }
        let rows = count(&setup.pool, "telemetry_samples", id).await?;
        assert_eq!(rows, i64::try_from(INSTANCES)?);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn a_roll_up_waits_for_a_sharing_change() -> Result<(), BoxError> {
        let setup = setup().await?;
        let id = setup.device.id;
        let now = Timestamp::now();
        setup
            .telemetry
            .ingest(
                setup.device.clone(),
                vec![sample(now - SignedDuration::from_mins(10), 10.0)],
                millis(now),
            )
            .await?;
        // A sharing change under way: it writes the device, then deletes what it forgets.
        let mut change = setup.pool.begin().await?;
        for sql in [
            "UPDATE devices SET revision = revision WHERE id = $1",
            "DELETE FROM telemetry_samples WHERE device_id = $1",
        ] {
            sqlx::query(sql).bind(id).execute(&mut *change).await?;
        }
        let repository = SqlxTelemetryRepository::new(setup.pool.clone());
        let since = now - SignedDuration::from_hours(1);
        let roll_up = tokio::spawn(async move { repository.roll_up_device(since, id).await });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        change.commit().await?;
        assert_eq!(roll_up.await??, 0);
        assert_eq!(count(&setup.pool, "telemetry_hourly", id).await?, 0);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn stores_rolls_up_and_forgets_telemetry() -> Result<(), BoxError> {
        let setup = setup().await?;
        let id = setup.device.id;
        let now = Timestamp::now();
        let samples = vec![
            sample(now - SignedDuration::from_mins(20), 10.0),
            sample(now - SignedDuration::from_mins(10), 30.0),
        ];
        let counts = setup
            .telemetry
            .ingest(setup.device.clone(), samples.clone(), millis(now))
            .await?;
        assert_eq!((counts.readings, counts.points), (3, 4));
        // The same report again stores nothing new.
        setup
            .telemetry
            .ingest(setup.device.clone(), samples, millis(now))
            .await?;
        assert_eq!(count(&setup.pool, "telemetry_samples", id).await?, 4);

        let overview = setup.telemetry.overview(&setup.owner, id).await?;
        let cpu = overview
            .fields
            .iter()
            .find(|state| state.field == FieldId::Cpu)
            .and_then(|state| state.reading.clone())
            .expect("stored");
        assert_eq!(cpu.value, Value::Number(30.0));
        let latest = SqlxTelemetryRepository::new(setup.pool.clone())
            .latest(FieldId::Cpu)
            .await?;
        let mine: Vec<_> = latest.iter().filter(|(device, _)| *device == id).collect();
        assert_eq!(mine.len(), 1, "one latest reading per device");
        assert_eq!(mine[0].1.value, Value::Number(30.0));

        let raw = setup
            .telemetry
            .history(&setup.owner, id, "health.cpu", Range::Day)
            .await?;
        assert_eq!(raw[0].points.len(), 2);
        assert!(setup.telemetry.roll_up().await? >= 2);
        let week = setup
            .telemetry
            .history(&setup.owner, id, "health.disk", Range::Week)
            .await?;
        assert_eq!(week[0].instance, "/");
        let month = setup
            .telemetry
            .history(&setup.owner, id, "health.cpu", Range::Month)
            .await?;
        let average: f64 = month[0].points.iter().map(|bucket| bucket.average).sum();
        assert!(average > 0.0);
        assert!(count(&setup.pool, "telemetry_hourly", id).await? >= 2);

        // Rollups inside the history stay.
        setup.telemetry.expire().await?;
        assert!(count(&setup.pool, "telemetry_hourly", id).await? >= 2);

        for field in ["health.cpu", "health.disk"] {
            sqlx::query(
                "INSERT INTO alerts (fired_at, id, device_id, rule, severity, field, instance, \
                   summary) \
                 VALUES (now(), $1, $2, $3, 'warning', $3, '', 'High')",
            )
            .bind(Uuid::now_v7())
            .bind(id)
            .bind(field)
            .execute(&setup.pool)
            .await?;
        }

        let update = SharingUpdate {
            fields: BTreeMap::from([
                (
                    "health.cpu".to_owned(),
                    FieldChange {
                        shared: Some(false),
                        history: None,
                        ..Default::default()
                    },
                ),
                (
                    "health.disk".to_owned(),
                    FieldChange {
                        shared: None,
                        history: Some(History::Latest),
                        ..Default::default()
                    },
                ),
            ]),
            interval: Some(3600),
            ..SharingUpdate::default()
        };
        let sharing = setup.telemetry.share(&setup.owner, id, update).await?;
        assert_eq!(sharing.device.interval, 3600);
        // Greater, not exactly one more: a hub key rotation in a test running beside this one
        // bumps the settings of every device in the shared database.
        assert!(sharing.device.settings > setup.device.settings);
        assert_eq!(count(&setup.pool, "telemetry_samples", id).await?, 0);
        assert_eq!(count(&setup.pool, "telemetry_hourly", id).await?, 0);
        // Disk keeps its latest value and its alert; CPU is gone.
        assert_eq!(count(&setup.pool, "alerts", id).await?, 1);
        assert_eq!(count(&setup.pool, "telemetry_latest", id).await?, 2);

        // A report read before the change stores only what is still shared.
        setup
            .telemetry
            .ingest(setup.device.clone(), vec![sample(now, 50.0)], millis(now))
            .await?;
        assert_eq!(count(&setup.pool, "telemetry_latest", id).await?, 2);
        assert_eq!(count(&setup.pool, "telemetry_samples", id).await?, 0);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn creates_and_drops_day_partitions() -> Result<(), BoxError> {
        let pool = create_pool(&DbConfig::parse(&Env::load())?);
        let repository = SqlxTelemetryRepository::new(pool.clone());
        let old = jiff::civil::date(2001, 1, 1);
        repository.prepare(old, old + 1.days()).await?;
        let exists = |name: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, bool>("SELECT to_regclass($1) IS NOT NULL")
                    .bind(name)
                    .fetch_one(&pool)
                    .await
            }
        };
        assert!(exists("telemetry_samples_20010101").await?);
        let dropped = repository.drop_before(old + 1.days()).await?;
        assert!(dropped >= 1);
        assert!(!exists("telemetry_samples_20010101").await?);
        assert!(exists("telemetry_samples_20010102").await?);
        repository.drop_before(old + 2.days()).await?;
        assert!(!exists("telemetry_samples_20010102").await?);
        Ok(())
    }
}
