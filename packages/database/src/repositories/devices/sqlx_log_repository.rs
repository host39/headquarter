//! `LogRepository` on Postgres (`log_deletions`), implemented by the device repository, whose
//! sharing changes and deletions record the deletions in the same transaction.

use async_trait::async_trait;
use headquarter_core::{Deletion, DomainResult, LogKey, LogRepository};
use uuid::Uuid;

use crate::repositories::devices::sqlx_device_repository::{SqlxDeviceRepository, failed, invalid};

#[derive(sqlx::FromRow)]
struct DeletionRow {
    id: Uuid,
    device_id: Uuid,
    keys: Vec<String>,
    created_at: jiff_sqlx::Timestamp,
    task_id: Option<String>,
}

#[async_trait]
impl LogRepository for SqlxDeviceRepository {
    async fn pending(&self) -> DomainResult<Vec<Deletion>> {
        let rows = sqlx::query_as::<_, DeletionRow>(
            "SELECT id, device_id, keys, created_at, task_id FROM log_deletions ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(failed("database.log-deletions.pending.failed"))?;
        rows.into_iter()
            .map(|row| {
                Ok(Deletion {
                    id: row.id,
                    device: row.device_id,
                    at: row.created_at.to_jiff(),
                    keys: row
                        .keys
                        .iter()
                        .map(|key| LogKey::parse(key).ok_or_else(|| invalid("log_deletions.keys")))
                        .collect::<DomainResult<_>>()?,
                    task: row.task_id,
                })
            })
            .collect()
    }

    async fn started(&self, id: Uuid, task: &str) -> DomainResult<()> {
        sqlx::query("UPDATE log_deletions SET task_id = $2 WHERE id = $1")
            .bind(id)
            .bind(task)
            .execute(&self.pool)
            .await
            .map_err(failed("database.log-deletions.start.failed"))?;
        Ok(())
    }

    async fn finished(&self, id: Uuid) -> DomainResult<()> {
        sqlx::query("DELETE FROM log_deletions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(failed("database.log-deletions.finish.failed"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use headquarter_core::testing::{MemoryAccounts, MemoryHubKeys};
    use headquarter_core::{
        BoxError, Caller, DeviceRepository, DeviceService, Enroll, Level, LogConfig, LogService,
        NewToken, SystemClock,
    };
    use headquarter_protocol::{DevicePolicy, FieldId, KeyHash, Platform};

    use super::*;
    use crate::{DbConfig, Env, create_pool};

    /// A key hash no other test run uses.
    fn key() -> KeyHash {
        let mut key = [0; 32];
        key[..16].copy_from_slice(Uuid::now_v7().as_bytes());
        key[16..].copy_from_slice(Uuid::now_v7().as_bytes());
        KeyHash(key)
    }

    #[tokio::test]
    #[ignore = "requires Postgres; see the local checks in CLAUDE.md"]
    async fn stores_log_paths_and_records_deletions() -> Result<(), BoxError> {
        let pool = create_pool(&DbConfig::parse(&Env::load())?);
        let admin_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO auth.users (created_at, updated_at, id, username, display_name, role) \
             VALUES (now(), now(), $1, $2, $3, 'administrator')",
        )
        .bind(admin_id)
        .bind(format!("log-test-{admin_id}"))
        .bind(vec![0_u8; 16])
        .execute(&pool)
        .await?;
        let admin = Caller::Account {
            id: admin_id,
            level: Level::Administrator,
        };
        let repository = Arc::new(SqlxDeviceRepository::new(pool.clone()));
        let devices = DeviceService::new(
            repository.clone(),
            Arc::new(MemoryAccounts::default()),
            Arc::new(SystemClock),
            Arc::new(MemoryHubKeys::new(KeyHash([3; 32]))),
        );
        let logs = LogService::new(
            repository.clone(),
            repository.clone(),
            None,
            Arc::new(SystemClock),
            LogConfig::default(),
        );
        let (token, _) = devices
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
        let device = devices
            .enroll(Enroll {
                message: headquarter_protocol::Enroll {
                    token: token.id,
                    secret: token.secret,
                    platform: Platform::Linux,
                    hostname: "nas".to_owned(),
                    agent: "0.1.0".to_owned(),
                    supported: BTreeSet::new(),
                    policy: DevicePolicy {
                        fields: [FieldId::Journal].into(),
                        paths: ["/var/log/app/*.log".to_owned()].into(),
                        ..Default::default()
                    },
                    sent: 0,
                },
                key: key(),
                address: None,
            })
            .await?;

        let added = logs
            .add_path(&admin, device.id, "/var/log/app/*.log")
            .await?;
        let stored = repository.get(device.id).await?.expect("stored");
        assert_eq!(stored.logs, added.logs);
        assert!(stored.logs.paths.contains("/var/log/app/*.log"));
        assert_eq!(stored.device_policy.paths, device.device_policy.paths);
        assert_eq!(
            stored.owner_policy.paths.get("/var/log/app/*.log"),
            Some(&headquarter_protocol::Level::Info),
            "the administrator owns the device it enrolled without an owner"
        );

        logs.remove_path(&admin, device.id, "/var/log/app/*.log")
            .await?;
        let mine = |all: Vec<Deletion>| -> Vec<Deletion> {
            all.into_iter()
                .filter(|deletion| deletion.device == device.id)
                .collect()
        };
        let pending = mine(repository.pending().await?);
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].keys,
            [LogKey::Path("/var/log/app/*.log".to_owned())]
        );
        repository.started(pending[0].id, "42").await?;
        assert_eq!(
            mine(repository.pending().await?)[0].task.as_deref(),
            Some("42")
        );
        repository.finished(pending[0].id).await?;
        assert!(mine(repository.pending().await?).is_empty());

        devices.revoke(&admin, device.id).await?;
        devices.delete(&admin, device.id).await?;
        let pending = mine(repository.pending().await?);
        assert_eq!(pending.len(), 1, "the whole device's lines go");
        assert!(pending[0].keys.is_empty());
        repository.finished(pending[0].id).await?;
        Ok(())
    }
}
